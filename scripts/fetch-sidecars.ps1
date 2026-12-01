<#
.SYNOPSIS
    Downloads and/or verifies pinned sidecar binaries (xray.exe, wintun.dll) for AgentAIProxy.

.DESCRIPTION
    Uses the exact release URLs and SHA-256 checksums pinned in crates/core/src/sidecars.rs.
    Verifies archive SHA-256 before extraction, extracts only the target binary safely
    (rejecting path traversal entries), verifies the extracted binary SHA-256, and moves
    it into place atomically.

.PARAMETER OutDir
    Destination directory for verified sidecars. Defaults to %LOCALAPPDATA%\AgentAIProxy\bin.

.PARAMETER Force
    Re-download and replace sidecars even when existing binaries already match pinned hashes.

.PARAMETER VerifyOnly
    Verify existing binaries in OutDir against pinned SHA-256 hashes without network access.

.PARAMETER ProxyUrl
    Optional local AgentAIProxy HTTP bridge fallback URL (with X-AgentAIProxy-Sidecar: 1) used if direct download fails or stalls.
#>
[CmdletBinding()]
param(
    [string]$OutDir = (Join-Path $env:LOCALAPPDATA "AgentAIProxy\bin"),
    [switch]$Force,
    [switch]$VerifyOnly,
    [string]$ProxyUrl = "http://127.0.0.1:18080"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)

# Ensure TLS 1.2 is enabled for GitHub / wintun.net downloads on Windows PowerShell 5.1.
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$MaxExtractedBytes = 128MB

# Pinned release metadata matching crates/core/src/sidecars.rs
$PinnedSidecars = @(
    [pscustomobject]@{
        Id            = "xray-core"
        Version       = "v26.11.9"
        FileName      = "xray.exe"
        ArchiveEntry  = "xray.exe"
        ArchiveUrl    = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip"
        ArchiveSha256 = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"
        BinarySha256  = "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185"
    },
    [pscustomobject]@{
        Id            = "wintun"
        Version       = "0.14.1"
        FileName      = "wintun.dll"
        ArchiveEntry  = "wintun/bin/amd64/wintun.dll"
        ArchiveUrl    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
        ArchiveSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
        BinarySha256  = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
    }
)

function Get-Sha256Lower {
    param([Parameter(Mandatory)][string]$Path)
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Test-SafeZipEntryPath {
    param([Parameter(Mandatory)][string]$NormalizedEntry)

    if ([string]::IsNullOrWhiteSpace($NormalizedEntry)) {
        return $false
    }
    if ($NormalizedEntry.StartsWith("/") -or $NormalizedEntry -match '^[A-Za-z]:') {
        return $false
    }
    foreach ($segment in $NormalizedEntry.Split('/')) {
        if ($segment -eq '..') {
            return $false
        }
    }
    return $true
}

function Expand-PinnedZipEntry {
    param(
        [Parameter(Mandatory)][string]$ZipPath,
        [Parameter(Mandatory)][string]$ExpectedEntry,
        [Parameter(Mandatory)][string]$DestinationFile,
        [Parameter(Mandatory)][long]$MaxBytes
    )

    $archive = [System.IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        $matchedEntry = $null
        foreach ($entry in $archive.Entries) {
            $norm = $entry.FullName.Replace('\', '/')
            if ($norm.EndsWith('/')) {
                continue
            }
            if (-not (Test-SafeZipEntryPath -NormalizedEntry $norm)) {
                throw "Unsafe zip entry path detected: '$($entry.FullName)'"
            }
            if ($norm.Equals($ExpectedEntry, [System.StringComparison]::OrdinalIgnoreCase)) {
                $matchedEntry = $entry
                break
            }
        }

        if ($null -eq $matchedEntry) {
            throw "Expected archive entry '$ExpectedEntry' not found in '$ZipPath'."
        }

        $inStream = $matchedEntry.Open()
        try {
            $outStream = [System.IO.File]::Open(
                $DestinationFile,
                [System.IO.FileMode]::CreateNew,
                [System.IO.FileAccess]::Write,
                [System.IO.FileShare]::None
            )
            try {
                $buffer = New-Object byte[] 65536
                [long]$total = 0
                while (($read = $inStream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $total += $read
                    if ($total -gt $MaxBytes) {
                        throw "Extracted file '$ExpectedEntry' exceeded safety limit ($MaxBytes bytes)."
                    }
                    $outStream.Write($buffer, 0, $read)
                }
                $outStream.Flush($true)
            }
            finally {
                $outStream.Dispose()
            }
        }
        finally {
            $inStream.Dispose()
        }
    }
    finally {
        $archive.Dispose()
    }
}

function Move-FileAtomic {
    param(
        [Parameter(Mandatory)][string]$SourcePath,
        [Parameter(Mandatory)][string]$DestinationPath
    )

    $destDir = Split-Path -Parent $DestinationPath
    $destName = Split-Path -Leaf $DestinationPath
    $stageInDest = Join-Path $destDir (".{0}.part.{1}.{2}" -f $destName, $PID, ([Guid]::NewGuid().ToString("N")))

    try {
        [System.IO.File]::Copy($SourcePath, $stageInDest, $false)
        if (Test-Path -LiteralPath $DestinationPath) {
            [System.IO.File]::Replace($stageInDest, $DestinationPath, [NullString]::Value)
        }
        else {
            [System.IO.File]::Move($stageInDest, $DestinationPath)
        }
    }
    finally {
        if (Test-Path -LiteralPath $stageInDest) {
            Remove-Item -LiteralPath $stageInDest -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($VerifyOnly) {
    $allOk = $true
    Write-Host "Verifying pinned sidecars in: $OutDir"
    foreach ($item in $PinnedSidecars) {
        $targetPath = Join-Path $OutDir $item.FileName
        if (-not (Test-Path -LiteralPath $targetPath -PathType Leaf)) {
            Write-Host ("[MISSING]  {0} ({1} {2}) -> {3}" -f $item.FileName, $item.Id, $item.Version, $targetPath)
            $allOk = $false
            continue
        }
        $actual = Get-Sha256Lower -Path $targetPath
        if ($actual -eq $item.BinarySha256) {
            Write-Host ("[OK]       {0} ({1} {2}) sha256={3}" -f $item.FileName, $item.Id, $item.Version, $actual)
        }
        else {
            Write-Host ("[MISMATCH] {0} ({1} {2}) expected={3} actual={4}" -f $item.FileName, $item.Id, $item.Version, $item.BinarySha256, $actual)
            $allOk = $false
        }
    }

    if (-not $allOk) {
        exit 1
    }
    exit 0
}

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
Write-Host "Target sidecar directory: $OutDir"

foreach ($item in $PinnedSidecars) {
    $targetPath = Join-Path $OutDir $item.FileName

    if ((-not $Force) -and (Test-Path -LiteralPath $targetPath -PathType Leaf)) {
        $existingHash = Get-Sha256Lower -Path $targetPath
        if ($existingHash -eq $item.BinarySha256) {
            Write-Host ("[OK]       {0} ({1} {2}) already verified sha256={3}" -f $item.FileName, $item.Id, $item.Version, $existingHash)
            continue
        }
        Write-Host ("[REPLACE]  {0} hash mismatch (actual={1}); re-downloading pinned {2}" -f $item.FileName, $existingHash, $item.Version)
    }

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("AgentAIProxy-sidecar-{0}-{1}" -f $item.Id, ([Guid]::NewGuid().ToString("N")))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

    try {
        $zipPath = Join-Path $tempDir ("{0}-{1}.zip" -f $item.Id, $item.Version)
        $extractedPath = Join-Path $tempDir $item.FileName

        Write-Host ("[DOWNLOAD] {0} {1} <- {2}" -f $item.Id, $item.Version, $item.ArchiveUrl)
        $iwrParams = @{
            Uri        = $item.ArchiveUrl
            OutFile    = $zipPath
            Headers    = @{ "User-Agent" = "AgentAIProxy" }
            TimeoutSec = 30
        }
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $iwrParams["UseBasicParsing"] = $true
        }
        try {
            Invoke-WebRequest @iwrParams
        }
        catch {
            $directErr = $_.Exception.Message
            $curlCmd = Get-Command "curl.exe" -ErrorAction SilentlyContinue
            if (-not [string]::IsNullOrWhiteSpace($ProxyUrl) -and $null -ne $curlCmd) {
                Write-Host ("[FALLBACK] Direct download failed ({0}); retrying via local bridge {1}" -f $directErr, $ProxyUrl)
                & $curlCmd.Source --proxy $ProxyUrl --proxy-header "X-AgentAIProxy-Sidecar: 1" -fL --max-time 60 -o $zipPath $item.ArchiveUrl
                if ($LASTEXITCODE -ne 0) {
                    throw "Both direct download ($directErr) and bridge fallback ($ProxyUrl) failed (curl exit $LASTEXITCODE)."
                }
            }
            else {
                throw
            }
        }

        $archiveHash = Get-Sha256Lower -Path $zipPath
        if ($archiveHash -ne $item.ArchiveSha256) {
            throw ("Archive SHA-256 mismatch for {0} {1}: expected {2}, got {3}" -f $item.Id, $item.Version, $item.ArchiveSha256, $archiveHash)
        }
        Write-Host ("[VERIFIED] Archive {0} sha256={1}" -f $item.Id, $archiveHash)

        Expand-PinnedZipEntry -ZipPath $zipPath -ExpectedEntry $item.ArchiveEntry -DestinationFile $extractedPath -MaxBytes $MaxExtractedBytes

        $binHash = Get-Sha256Lower -Path $extractedPath
        if ($binHash -ne $item.BinarySha256) {
            throw ("Extracted binary SHA-256 mismatch for {0}: expected {1}, got {2}" -f $item.FileName, $item.BinarySha256, $binHash)
        }

        Move-FileAtomic -SourcePath $extractedPath -DestinationPath $targetPath
        $finalHash = Get-Sha256Lower -Path $targetPath
        Write-Host ("[INSTALLED] {0} ({1} {2}) -> {3} sha256={4}" -f $item.FileName, $item.Id, $item.Version, $targetPath, $finalHash)
    }
    finally {
        if (Test-Path -LiteralPath $tempDir) {
            Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Write-Host "All pinned sidecars are installed and verified."

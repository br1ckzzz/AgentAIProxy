<#
.SYNOPSIS
    Builds and packages the portable Windows x64 archive and SHA256SUMS.txt for AgentAIProxy.

.DESCRIPTION
    Reads the application version from crates/desktop/tauri.conf.json, optionally builds the
    React/Vite frontend and Rust release workspace, verifies all required binaries and
    browser-extension assets, stages them in the flat layout expected by
    agent-ai-shim.exe --apply-update, writes AgentAIProxy-v<version>-windows-x64.zip,
    and generates UTF-8 (without BOM) SHA256SUMS.txt.

.PARAMETER OutDir
    Destination directory for the release zip and SHA256SUMS.txt. Defaults to <repo>\dist.

.PARAMETER SkipUiBuild
    Skip running `npm run build` in ui/ (assumes ui/dist is already up to date).

.PARAMETER SkipRustBuild
    Skip running `cargo build --release --workspace` (assumes target/release binaries exist).
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [switch]$SkipUiBuild,
    [switch]$SkipRustBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$RepoRoot = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot "..")).Path
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $RepoRoot "dist"
}
$OutDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutDir)
$TauriConfPath = Join-Path $RepoRoot "crates\desktop\tauri.conf.json"

if (-not (Test-Path -LiteralPath $TauriConfPath -PathType Leaf)) {
    throw "Missing Tauri config at '$TauriConfPath'."
}

$TauriConf = Get-Content -LiteralPath $TauriConfPath -Raw -Encoding UTF8 | ConvertFrom-Json
$Version = [string]$TauriConf.version
if ($Version -notmatch '^\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$') {
    throw "Invalid semver version '$Version' in '$TauriConfPath'."
}

Write-Host "Packaging AgentAIProxy v$Version (windows-x64)"
Write-Host "Repository root: $RepoRoot"
Write-Host "Output directory: $OutDir"

if (-not $SkipUiBuild) {
    $UiDir = Join-Path $RepoRoot "ui"
    Write-Host "[1/5] Building frontend (npm run build) in $UiDir..."
    Push-Location $UiDir
    try {
        & npm run build
        if ($LASTEXITCODE -ne 0) {
            throw "Frontend build failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }
}
else {
    Write-Host "[1/5] Skipping frontend build (-SkipUiBuild)."
}

if (-not $SkipRustBuild) {
    Write-Host "[2/5] Building Rust workspace (cargo build --release --workspace)..."
    Push-Location $RepoRoot
    $prevEncodedRustFlags = $env:CARGO_ENCODED_RUSTFLAGS
    try {
        $us = [char]0x1f
        $encodedFlags = @()
        if (-not [string]::IsNullOrWhiteSpace($prevEncodedRustFlags)) {
            $encodedFlags += $prevEncodedRustFlags.Split($us)
        }
        elseif (-not [string]::IsNullOrWhiteSpace($env:RUSTFLAGS)) {
            $encodedFlags += ($env:RUSTFLAGS -split '\s+' | Where-Object { $_ })
        }
        $encodedFlags += "--remap-path-prefix=$RepoRoot=/src"
        if ($env:USERPROFILE) {
            $encodedFlags += "--remap-path-prefix=$($env:USERPROFILE)=/user"
        }
        if ($env:CARGO_HOME) {
            $encodedFlags += "--remap-path-prefix=$($env:CARGO_HOME)=/cargo"
        }
        if ($env:RUSTUP_HOME) {
            $encodedFlags += "--remap-path-prefix=$($env:RUSTUP_HOME)=/rustup"
        }
        $env:CARGO_ENCODED_RUSTFLAGS = $encodedFlags -join $us

        & cargo build --release --workspace
        if ($LASTEXITCODE -ne 0) {
            throw "Rust release build failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        $env:CARGO_ENCODED_RUSTFLAGS = $prevEncodedRustFlags
        Pop-Location
    }
}
else {
    Write-Host "[2/5] Skipping Rust release build (-SkipRustBuild)."
}

Write-Host "[3/5] Verifying required release artifacts and provisioning verified sidecars..."
$RequiredBinaries = @(
    "AgentAIProxy.exe",
    "agent-ai-shim.exe",
    "agent-ai-elevated-helper.exe"
)
$RequiredExtensionFiles = @(
    "manifest.json",
    "background.js",
    "popup.html",
    "popup.js",
    "icons\icon16.png",
    "icons\icon32.png",
    "icons\icon48.png",
    "icons\icon128.png"
)
$PinnedSidecars = @(
    @{
        Name          = "xray.exe"
        BinarySha256  = "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185"
        ArchiveUrl    = "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-windows-64.zip"
        ArchiveSha256 = "1262522266337b824f07beb8e1375786b437683b3890105469088f8e17e0a69d"
        ArchiveEntry  = "xray.exe"
    },
    @{
        Name          = "wintun.dll"
        BinarySha256  = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"
        ArchiveUrl    = "https://www.wintun.net/builds/wintun-0.14.1.zip"
        ArchiveSha256 = "07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51"
        ArchiveEntry  = "wintun/bin/amd64/wintun.dll"
    },
    @{
        Name          = "wireproxy.exe"
        BinarySha256  = "c5890fedddc63a97ad123e2d490edbf5fd2a0edfccbc7db99b1c53c72efcb2f3"
        ArchiveUrl    = "https://github.com/bropines/awg-wireproxy/releases/download/v2.1.0/awg-wireproxy_2.1.0_windows_amd64.zip"
        ArchiveSha256 = "6d86151aea7befce55ebb2a1b74e0ccaf553c4ae44f224a4e4ceb0c8362ebd40"
        ArchiveEntry  = "wireproxy.exe"
    }
)

function Test-Sha256Match {
    param(
        [string]$Path,
        [string]$ExpectedSha256
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        return $false
    }
    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    return ($actual -eq $ExpectedSha256.ToLowerInvariant())
}

function Resolve-VerifiedSidecar {
    param(
        [hashtable]$Spec,
        [string]$RepoRoot
    )
    $name = $Spec.Name
    $expectedBinSha = $Spec.BinarySha256
    $localAppCandidate = if ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA "AgentAIProxy\bin\$name"
    }
    else {
        ""
    }
    $cacheDir = Join-Path $RepoRoot "target\sidecar-cache"
    $cacheCandidate = Join-Path $cacheDir $name

    foreach ($candidate in @($localAppCandidate, $cacheCandidate)) {
        if (-not [string]::IsNullOrWhiteSpace($candidate) -and (Test-Sha256Match -Path $candidate -ExpectedSha256 $expectedBinSha)) {
            Write-Host ("  Sidecar {0}: verified cache hit ({1})" -f $name, $candidate)
            return $candidate
        }
    }

    Write-Host ("  Sidecar {0}: downloading pinned archive {1}..." -f $name, $Spec.ArchiveUrl)
    New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
    $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("aap-sidecar-" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Path $tmpRoot -Force | Out-Null
    try {
        $zipTmp = Join-Path $tmpRoot "archive.zip"
        Invoke-WebRequest -Uri $Spec.ArchiveUrl -OutFile $zipTmp -UseBasicParsing
        if (-not (Test-Sha256Match -Path $zipTmp -ExpectedSha256 $Spec.ArchiveSha256)) {
            $actualArchiveSha = (Get-FileHash -LiteralPath $zipTmp -Algorithm SHA256).Hash.ToLowerInvariant()
            throw ("Archive SHA-256 mismatch for {0}: expected {1}, got {2}" -f $name, $Spec.ArchiveSha256, $actualArchiveSha)
        }
        $archive = [System.IO.Compression.ZipFile]::OpenRead($zipTmp)
        try {
            $entry = $archive.Entries | Where-Object {
                $norm = $_.FullName.Replace('\', '/')
                ($norm -ieq $Spec.ArchiveEntry) -or ($Spec.ArchiveEntry -notlike '*/*' -and [System.IO.Path]::GetFileName($norm) -ieq $Spec.ArchiveEntry)
            } | Select-Object -First 1
            if ($null -eq $entry) {
                throw ("Entry '{0}' not found inside archive for {1}." -f $Spec.ArchiveEntry, $name)
            }
            $tmpBin = Join-Path $tmpRoot ($name + ".part")
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $tmpBin, $true)
            if (-not (Test-Sha256Match -Path $tmpBin -ExpectedSha256 $expectedBinSha)) {
                $actualBinSha = (Get-FileHash -LiteralPath $tmpBin -Algorithm SHA256).Hash.ToLowerInvariant()
                throw ("Binary SHA-256 mismatch for {0}: expected {1}, got {2}" -f $name, $expectedBinSha, $actualBinSha)
            }
            Copy-Item -LiteralPath $tmpBin -Destination $cacheCandidate -Force
            return $cacheCandidate
        }
        finally {
            $archive.Dispose()
        }
    }
    finally {
        if (Test-Path -LiteralPath $tmpRoot) {
            Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$ReleaseDir = Join-Path $RepoRoot "target\release"
foreach ($bin in $RequiredBinaries) {
    $binPath = Join-Path $ReleaseDir $bin
    if (-not (Test-Path -LiteralPath $binPath -PathType Leaf)) {
        throw "Required release binary missing: '$binPath'."
    }
}

$ExtSourceDir = Join-Path $RepoRoot "browser-extension"
foreach ($extFile in $RequiredExtensionFiles) {
    $extPath = Join-Path $ExtSourceDir $extFile
    if (-not (Test-Path -LiteralPath $extPath -PathType Leaf)) {
        throw "Required browser-extension file missing: '$extPath'."
    }
}

$ResolvedSidecars = @{}
foreach ($spec in $PinnedSidecars) {
    $ResolvedSidecars[$spec.Name] = Resolve-VerifiedSidecar -Spec $spec -RepoRoot $RepoRoot
}

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$ZipName = "AgentAIProxy-v$Version-windows-x64.zip"
$ZipPath = Join-Path $OutDir $ZipName
$ZipPartPath = Join-Path $OutDir (".{0}.part.{1}.{2}" -f $ZipName, $PID, ([Guid]::NewGuid().ToString("N")))
$SumsPath = Join-Path $OutDir "SHA256SUMS.txt"
$StagingDir = Join-Path $OutDir "staging"

if (Test-Path -LiteralPath $StagingDir) {
    Remove-Item -LiteralPath $StagingDir -Recurse -Force
}

Write-Host "[4/5] Staging flat update layout and running privacy hygiene checks..."
try {
    New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null
    $StagedExtDir = Join-Path $StagingDir "browser-extension"
    $StagedBinDir = Join-Path $StagingDir "bin"
    New-Item -ItemType Directory -Path $StagedExtDir -Force | Out-Null
    New-Item -ItemType Directory -Path $StagedBinDir -Force | Out-Null

    foreach ($bin in $RequiredBinaries) {
        Copy-Item -LiteralPath (Join-Path $ReleaseDir $bin) -Destination (Join-Path $StagingDir $bin) -Force
    }

    foreach ($extFile in $RequiredExtensionFiles) {
        $dstExtPath = Join-Path $StagedExtDir $extFile
        $dstExtParent = Split-Path -Parent $dstExtPath
        if (-not (Test-Path -LiteralPath $dstExtParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstExtParent -Force | Out-Null
        }
        Copy-Item -LiteralPath (Join-Path $ExtSourceDir $extFile) -Destination $dstExtPath -Force
    }

    foreach ($spec in $PinnedSidecars) {
        $srcPath = $ResolvedSidecars[$spec.Name]
        $destPath = Join-Path $StagedBinDir $spec.Name
        Copy-Item -LiteralPath $srcPath -Destination $destPath -Force
        if (-not (Test-Sha256Match -Path $destPath -ExpectedSha256 $spec.BinarySha256)) {
            throw ("Staged sidecar '{0}' failed post-copy SHA-256 verification." -f $destPath)
        }
    }

    $StagingRootFull = (Resolve-Path -LiteralPath $StagingDir).Path
    $StagedFiles = Get-ChildItem -LiteralPath $StagingRootFull -Recurse -File | Sort-Object FullName

    # Privacy & distribution hygiene gate: reject user configs, logs, keys, or personal paths.
    $ForbiddenFilePatterns = @(
        '^config\.js$',
        '^config\.v1\.json$',
        '^secrets\.dpapi\.json$',
        '^\.env(\.|$)',
        '\.(log|db|bak|reg)$'
    )
    $SecretTextRegex = '(C:\\Users\\(?!Public\b|Default\b|runneradmin\b)[^\\/"''\s]+|GOCSPX-[A-Za-z0-9_-]{10,}|ya29\.[A-Za-z0-9_-]{10,}|ghp_[A-Za-z0-9]{10,}|gho_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,}|"client_secret"\s*:\s*"[^"]+")'
    foreach ($file in $StagedFiles) {
        foreach ($pat in $ForbiddenFilePatterns) {
            if ($file.Name -match $pat) {
                throw ("Privacy gate rejected forbidden staged file '{0}' (matched '{1}')." -f $file.FullName, $pat)
            }
        }
        if ($file.Extension -in @('.js', '.json', '.html', '.md', '.txt')) {
            $text = [System.IO.File]::ReadAllText($file.FullName, [System.Text.Encoding]::UTF8)
            if ($text -match $SecretTextRegex) {
                throw ("Privacy gate detected potential personal path or secret token in staged text file '{0}'." -f $file.FullName)
            }
        }
        elseif ($file.Name -in $RequiredBinaries) {
            $binBytes = [System.IO.File]::ReadAllBytes($file.FullName)
            $binAscii = [System.Text.Encoding]::ASCII.GetString($binBytes)
            if ($binAscii -match 'C:\\Users\\(?!Public\b|Default\b|runneradmin\b)[^\\/"''\s\x00]+') {
                throw ("Privacy gate detected personal Windows user path in compiled binary '{0}': {1}" -f $file.Name, $Matches[0])
            }
        }
    }

    Write-Host "[5/5] Creating archive '$ZipName'..."
    $zip = [System.IO.Compression.ZipFile]::Open($ZipPartPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in $StagedFiles) {
            $relPath = $file.FullName.Substring($StagingRootFull.Length).TrimStart('\', '/')
            $entryName = $relPath.Replace('\', '/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $zip,
                $file.FullName,
                $entryName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    }
    finally {
        $zip.Dispose()
    }

    if (Test-Path -LiteralPath $ZipPath) {
        [System.IO.File]::Replace($ZipPartPath, $ZipPath, [NullString]::Value)
    }
    else {
        [System.IO.File]::Move($ZipPartPath, $ZipPath)
    }
}
finally {
    if (Test-Path -LiteralPath $ZipPartPath) {
        Remove-Item -LiteralPath $ZipPartPath -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $StagingDir) {
        Remove-Item -LiteralPath $StagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$ZipHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$SumsContent = "{0}  {1}`n" -f $ZipHash, $ZipName
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($SumsPath, $SumsContent, $Utf8NoBom)

$ZipInfo = Get-Item -LiteralPath $ZipPath
Write-Host ""
Write-Host "Portable package created successfully:"
Write-Host ("  Archive : {0} ({1:N0} bytes)" -f $ZipPath, $ZipInfo.Length)
Write-Host ("  Sums    : {0}" -f $SumsPath)
Write-Host ("  SHA-256 : {0}" -f $ZipHash)

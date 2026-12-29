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

.PARAMETER ExtensionOnly
    Package only AgentAIProxy-v<version>-browser-extension.zip (skips UI/Rust builds and desktop binaries).

.PARAMETER KeepOldVersions
    Keep older AgentAIProxy-v*.zip archives in OutDir instead of removing them before packaging.
#>
[CmdletBinding()]
param(
    [string]$OutDir = "",
    [switch]$SkipUiBuild,
    [switch]$SkipRustBuild,
    [switch]$ExtensionOnly,
    [switch]$KeepOldVersions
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

if ($ExtensionOnly) {
    $SkipUiBuild = $true
    $SkipRustBuild = $true
}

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
    "AgentAIProxy-Recovery.exe",
    "agent-ai-shim.exe",
    "agent-ai-elevated-helper.exe"
)
$RequiredExtensionFiles = @(
    "manifest.json",
    "background.js",
    "popup.html",
    "popup.js",
    "unlock-hook.js",
    "unlock-status.js",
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
    },
    @{
        Name          = "usque.exe"
        BinarySha256  = "e4e2dad55da5527b40a726d7baa22684ceb389f25ad25a1987052b04703e59ff"
        ArchiveUrl    = "https://github.com/Diniboy1123/usque/releases/download/v5.0.0/usque_5.0.0_windows_amd64.zip"
        ArchiveSha256 = "0d0f9d9083386a3e73922839d9ade8bcdd1347d12534a5b944e1850865484dd3"
        ArchiveEntry  = "usque.exe"
        Optional      = $true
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
    $isOptional = [bool]($Spec.ContainsKey("Optional") -and $Spec.Optional)
    $localAppCandidate = if ($env:LOCALAPPDATA) {
        Join-Path $env:LOCALAPPDATA "AgentAIProxy\bin\$name"
    }
    else {
        ""
    }
    $resourceCandidate = Join-Path $RepoRoot "crates\desktop\resources\bin\$name"
    $cacheDir = Join-Path $RepoRoot "target\sidecar-cache"
    $cacheCandidate = Join-Path $cacheDir $name

    foreach ($candidate in @($localAppCandidate, $resourceCandidate, $cacheCandidate)) {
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
        try {
            Invoke-WebRequest -Uri $Spec.ArchiveUrl -OutFile $zipTmp -UseBasicParsing
        }
        catch {
            if ($isOptional) {
                Write-Warning ("  Sidecar {0}: download unavailable ({1}); continuing without optional sidecar." -f $name, $_.Exception.Message)
                return $null
            }
            throw
        }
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
if (-not $ExtensionOnly) {
    foreach ($bin in $RequiredBinaries) {
        $binPath = Join-Path $ReleaseDir $bin
        if (-not (Test-Path -LiteralPath $binPath -PathType Leaf)) {
            throw "Required release binary missing: '$binPath'."
        }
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
if (-not $ExtensionOnly) {
    foreach ($spec in $PinnedSidecars) {
        $ResolvedSidecars[$spec.Name] = Resolve-VerifiedSidecar -Spec $spec -RepoRoot $RepoRoot
    }
}

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$ZipName = "AgentAIProxy-v$Version-windows-x64.zip"
$ZipPath = Join-Path $OutDir $ZipName
$ZipPartPath = Join-Path $OutDir (".{0}.part.{1}.{2}" -f $ZipName, $PID, ([Guid]::NewGuid().ToString("N")))
$ExtZipName = "AgentAIProxy-v$Version-browser-extension.zip"
$ExtZipPath = Join-Path $OutDir $ExtZipName
$ExtZipPartPath = Join-Path $OutDir (".{0}.part.{1}.{2}" -f $ExtZipName, $PID, ([Guid]::NewGuid().ToString("N")))
$SumsPath = Join-Path $OutDir "SHA256SUMS.txt"
$StagingDir = Join-Path $OutDir "staging"

if (-not $KeepOldVersions) {
    $OldArchives = @(Get-ChildItem -LiteralPath $OutDir -File -Filter "AgentAIProxy-v*.zip" -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -ne $ZipName) -and ($_.Name -ne $ExtZipName)
    })
    foreach ($old in $OldArchives) {
        Write-Host ("  Removing old archive: {0}" -f $old.Name)
        Remove-Item -LiteralPath $old.FullName -Force
    }
}

if (Test-Path -LiteralPath $StagingDir) {
    Remove-Item -LiteralPath $StagingDir -Recurse -Force
}

Write-Host "[4/5] Staging flat update layout and running privacy hygiene checks..."
try {
    New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null
    $StagedExtDir = Join-Path $StagingDir "browser-extension"
    New-Item -ItemType Directory -Path $StagedExtDir -Force | Out-Null

    if (-not $ExtensionOnly) {
        $StagedBinDir = Join-Path $StagingDir "bin"
        New-Item -ItemType Directory -Path $StagedBinDir -Force | Out-Null

        foreach ($bin in $RequiredBinaries) {
            Copy-Item -LiteralPath (Join-Path $ReleaseDir $bin) -Destination (Join-Path $StagingDir $bin) -Force
        }

        foreach ($spec in $PinnedSidecars) {
            $srcPath = $ResolvedSidecars[$spec.Name]
            if ([string]::IsNullOrWhiteSpace($srcPath)) {
                if ($spec.ContainsKey("Optional") -and $spec.Optional) {
                    Write-Warning ("  Skipping optional sidecar '{0}' (not cached and offline)." -f $spec.Name)
                    continue
                }
                throw ("Required sidecar '{0}' was not resolved." -f $spec.Name)
            }
            $destPath = Join-Path $StagedBinDir $spec.Name
            Copy-Item -LiteralPath $srcPath -Destination $destPath -Force
            if (-not (Test-Sha256Match -Path $destPath -ExpectedSha256 $spec.BinarySha256)) {
                throw ("Staged sidecar '{0}' failed post-copy SHA-256 verification." -f $destPath)
            }
        }

        # Emergency recovery launcher next to AgentAIProxy.exe (UTF-8 without BOM; ASCII-safe Base64 literals).
        $Utf8NoBomRecovery = [System.Text.UTF8Encoding]::new($false)
        $RecoveryCmdName = $Utf8NoBomRecovery.GetString([System.Convert]::FromBase64String('0JLQvtGB0YHRgtCw0L3QvtCy0LjRgtGMINC40L3RgtC10YDQvdC10YIuY21k'))
        $RecoveryCmdBody = $Utf8NoBomRecovery.GetString([System.Convert]::FromBase64String('QGVjaG8gb2ZmDQpjaGNwIDY1MDAxID5udWwNCnRpdGxlIEFnZW50QUlQcm94eSDigJQg0JLQvtGB0YHRgtCw0L3QvtCy0LvQtdC90LjQtSDQuNC90YLQtdGA0L3QtdGC0LANCmlmIC9pICIlfjEiPT0ibnJwdCIgZ290byBucnB0DQppZiAvaSAiJX4xIj09ImRlZXAiIGdvdG8gZGVlcA0KOm1lbnUNCmNscw0KZWNobyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09DQplY2hvICAgQWdlbnRBSVByb3h5IOKAlCDQkNCy0LDRgNC40LnQvdC+0LUg0LLQvtGB0YHRgtCw0L3QvtCy0LvQtdC90LjQtSDQuNC90YLQtdGA0L3QtdGC0LAg0LggRE5TDQplY2hvID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0NCmVjaG8uDQplY2hvICBbMV0g0JHRi9GB0YLRgNC+0LUg0LLQvtGB0YHRgtCw0L3QvtCy0LvQtdC90LjQtSDQvdCw0YHRgtGA0L7QtdC6IEFnZW50QUlQcm94eSAo0LHQtdC3INC/0YDQsNCyINCw0LTQvNC40L3QsCkNCmVjaG8gICAgICDQodC90LjQvNCw0LXRgiBQQUMsIFByb3h5IEVOViDQuCDQvtGC0LrQsNGC0YvQstCw0LXRgiDRj9GA0LvRi9C60Lgv0YjQuNC80YsuDQplY2hvLg0KZWNobyAgWzJdINCj0LTQsNC70LjRgtGMINC+0YHRgtCw0LLRiNC40LXRgdGPINC/0YDQsNCy0LjQu9CwIE5SUFQgQWdlbnRBSVByb3h5INC4INGB0LHRgNC+0YHQuNGC0Ywg0LrRjdGIIEROUw0KZWNobyAgICAgINCf0L7RgtGA0LXQsdGD0Y7RgtGB0Y8g0L/RgNCw0LLQsCDQsNC00LzQuNC90LjRgdGC0YDQsNGC0L7RgNCwIChVQUMpLiDQp9GD0LbQuNC1INC/0YDQsNCy0LjQu9CwINC4IGhvc3RzINC90LUg0YLRgNC+0LPQsNC10LwuDQplY2hvLg0KZWNobyAgWzNdINCT0LvRg9Cx0L7QutC40Lkg0YHQsdGA0L7RgSDRgdC10YLQtdCy0L7Qs9C+INGB0YLQtdC60LAgV2luZG93cyAoV2luSFRUUCwgV2luc29jaywgSVApDQplY2hvICAgICAg0J/QvtGC0YDQtdCx0YPRjtGC0YHRjyDQv9GA0LDQstCwINCw0LTQvNC40L3QuNGB0YLRgNCw0YLQvtGA0LAgKFVBQykg0Lgg0L/QtdGA0LXQt9Cw0LPRgNGD0LfQutCwINCf0JouDQplY2hvLg0KZWNobyAgWzBdINCS0YvRhdC+0LQNCmVjaG8uDQpzZXQgL3AgIkNIT0lDRT3QktGL0LHQtdGA0LjRgtC1INC00LXQudGB0YLQstC40LUgKDEtMywgMCk6ICINCmlmICIlQ0hPSUNFJSI9PSIxIiBnb3RvIHF1aWNrDQppZiAiJUNIT0lDRSUiPT0iMiIgZ290byBucnB0DQppZiAiJUNIT0lDRSUiPT0iMyIgZ290byBkZWVwDQppZiAiJUNIT0lDRSUiPT0iMCIgZXhpdCAvYiAwDQpnb3RvIG1lbnUNCg0KOnF1aWNrDQplY2hvLg0KZWNobyDQktGL0L/QvtC70L3Rj9C10Lwg0LHRi9GB0YLRgNC+0LUg0LLQvtGB0YHRgtCw0L3QvtCy0LvQtdC90LjQtSBBZ2VudEFJUHJveHkuLi4NCiIlfmRwMEFnZW50QUlQcm94eS5leGUiIC0tcmVjb3Zlcg0KZWNoby4NCmVjaG8g0JPQvtGC0L7QstC+LiDQldGB0LvQuCDQuNC90YLQtdGA0L3QtdGCINC90LUg0LLQtdGA0L3Rg9C70YHRjywg0L/QvtC/0YDQvtCx0YPQudGC0LUg0L/Rg9C90LrRgiBbMl0uDQpwYXVzZQ0KZ290byBtZW51DQoNCjpucnB0DQpuZXQgc2Vzc2lvbiA+bnVsIDI+JjENCmlmICVlcnJvckxldmVsJSBuZXEgMCAoDQogICAgZWNobyDQl9Cw0L/RgNCw0YjQuNCy0LDQtdC8INC/0YDQsNCy0LAg0LDQtNC80LjQvdC40YHRgtGA0LDRgtC+0YDQsCDQtNC70Y8g0L7Rh9C40YHRgtC60LggTlJQVC4uLg0KICAgIHBvd2Vyc2hlbGwuZXhlIC1Ob1Byb2ZpbGUgLUNvbW1hbmQgIlN0YXJ0LVByb2Nlc3MgLUZpbGVQYXRoICclfmYwJyAtQXJndW1lbnRMaXN0ICducnB0JyAtVmVyYiBSdW5BcyINCiAgICBleGl0IC9iIDANCikNCmVjaG8uDQplY2hvINCj0LTQsNC70Y/QtdC8INC+0YHRgtCw0LLRiNC40LXRgdGPINC/0YDQsNCy0LjQu9CwIE5SUFQgQWdlbnRBSVByb3h5INC4INGB0LHRgNCw0YHRi9Cy0LDQtdC8INC60Y3RiCBETlMuLi4NCiIlfmRwMEFnZW50QUlQcm94eS5leGUiIC0tcmVjb3Zlcg0KaXBjb25maWcgL2ZsdXNoZG5zDQplY2hvLg0KZWNobyDQk9C+0YLQvtCy0L4uINCf0YDQvtCy0LXRgNGM0YLQtSDQv9C+0LTQutC70Y7Rh9C10L3QuNC1Lg0KcGF1c2UNCmlmIC9pICIlfjEiPT0ibnJwdCIgZXhpdCAvYiAwDQpnb3RvIG1lbnUNCg0KOmRlZXANCmVjaG8uDQplY2hvINCS0J3QmNCc0JDQndCY0JU6INCx0YPQtNC10YIg0LLRi9C/0L7Qu9C90LXQvSDRgdCx0YDQvtGBIFdpbkhUVFAt0L/RgNC+0LrRgdC4LCBXaW5zb2NrINC4IElQLdGB0YLQtdC60LAgV2luZG93cy4NCmVjaG8g0J/QvtGB0LvQtSDRjdGC0L7Qs9C+INC80L7QttC10YIg0L/QvtGC0YDQtdCx0L7QstCw0YLRjNGB0Y8g0L/QtdGA0LXQt9Cw0LPRgNGD0LfQutCwINC60L7QvNC/0YzRjtGC0LXRgNCwLg0KbmV0IHNlc3Npb24gPm51bCAyPiYxDQppZiAlZXJyb3JMZXZlbCUgZXF1IDAgaWYgL2kgIiV+MSI9PSJkZWVwIiBnb3RvIGRlZXBfcnVuDQpzZXQgL3AgIkNPTkZJUk090J/RgNC+0LTQvtC70LbQuNGC0Yw/IChZL04pOiAiDQppZiAvaSBub3QgIiVDT05GSVJNJSI9PSJZIiBnb3RvIG1lbnUNCm5ldCBzZXNzaW9uID5udWwgMj4mMQ0KaWYgJWVycm9yTGV2ZWwlIG5lcSAwICgNCiAgICBlY2hvINCX0LDQv9GA0LDRiNC40LLQsNC10Lwg0L/RgNCw0LLQsCDQsNC00LzQuNC90LjRgdGC0YDQsNGC0L7RgNCwLi4uDQogICAgcG93ZXJzaGVsbC5leGUgLU5vUHJvZmlsZSAtQ29tbWFuZCAiU3RhcnQtUHJvY2VzcyAtRmlsZVBhdGggJyV+ZjAnIC1Bcmd1bWVudExpc3QgJ2RlZXAnIC1WZXJiIFJ1bkFzIg0KICAgIGV4aXQgL2IgMA0KKQ0KZWNoby4NCjpkZWVwX3J1bg0KZWNobyDQktGL0L/QvtC70L3Rj9C10Lwg0LPQu9GD0LHQvtC60LjQuSDRgdCx0YDQvtGBINGB0LXRgtC10LLQvtCz0L4g0YHRgtC10LrQsCBXaW5kb3dzLi4uDQppcGNvbmZpZyAvZmx1c2hkbnMNCm5ldHNoIHdpbmh0dHAgcmVzZXQgcHJveHkNCm5ldHNoIHdpbnNvY2sgcmVzZXQNCm5ldHNoIGludCBpcCByZXNldA0KZWNoby4NCmVjaG8g0JPQvtGC0L7QstC+LiDQldGB0LvQuCDQuNC90YLQtdGA0L3QtdGCINC90LUg0L/QvtGP0LLQuNC70YHRjyDRgdGA0LDQt9GDIOKAlCDQv9C10YDQtdC30LDQs9GA0YPQt9C40YLQtSDQutC+0LzQv9GM0Y7RgtC10YAuDQpwYXVzZQ0KaWYgL2kgIiV+MSI9PSJkZWVwIiBleGl0IC9iIDANCmdvdG8gbWVudQ0K'))
        $RecoveryCmdPath = Join-Path $StagingDir $RecoveryCmdName
        [System.IO.File]::WriteAllText($RecoveryCmdPath, $RecoveryCmdBody, $Utf8NoBomRecovery)
    }

    foreach ($extFile in $RequiredExtensionFiles) {
        $dstExtPath = Join-Path $StagedExtDir $extFile
        $dstExtParent = Split-Path -Parent $dstExtPath
        if (-not (Test-Path -LiteralPath $dstExtParent -PathType Container)) {
            New-Item -ItemType Directory -Path $dstExtParent -Force | Out-Null
        }
        Copy-Item -LiteralPath (Join-Path $ExtSourceDir $extFile) -Destination $dstExtPath -Force
    }

    $StagingRootFull = (Resolve-Path -LiteralPath $StagingDir).Path
    $StagedExtRootFull = (Resolve-Path -LiteralPath $StagedExtDir).Path
    $StagedFiles = Get-ChildItem -LiteralPath $StagingRootFull -Recurse -File | Sort-Object FullName
    $StagedExtFiles = Get-ChildItem -LiteralPath $StagedExtRootFull -Recurse -File | Sort-Object FullName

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

    if (-not $ExtensionOnly) {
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

    Write-Host "[5/5] Creating standalone extension archive '$ExtZipName'..."
    $extZip = [System.IO.Compression.ZipFile]::Open($ExtZipPartPath, [System.IO.Compression.ZipArchiveMode]::Create)
    try {
        foreach ($file in $StagedExtFiles) {
            $relPath = $file.FullName.Substring($StagedExtRootFull.Length).TrimStart('\', '/')
            $entryName = $relPath.Replace('\', '/')
            [System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile(
                $extZip,
                $file.FullName,
                $entryName,
                [System.IO.Compression.CompressionLevel]::Optimal
            ) | Out-Null
        }
    }
    finally {
        $extZip.Dispose()
    }

    if (Test-Path -LiteralPath $ExtZipPath) {
        [System.IO.File]::Replace($ExtZipPartPath, $ExtZipPath, [NullString]::Value)
    }
    else {
        [System.IO.File]::Move($ExtZipPartPath, $ExtZipPath)
    }
}
finally {
    if (Test-Path -LiteralPath $ZipPartPath) {
        Remove-Item -LiteralPath $ZipPartPath -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $ExtZipPartPath) {
        Remove-Item -LiteralPath $ExtZipPartPath -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $StagingDir) {
        Remove-Item -LiteralPath $StagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$ExtZipHash = (Get-FileHash -LiteralPath $ExtZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ExtZipInfo = Get-Item -LiteralPath $ExtZipPath
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

if ($ExtensionOnly) {
    $SumsContent = "{0}  {1}`n" -f $ExtZipHash, $ExtZipName
    if (Test-Path -LiteralPath $ZipPath -PathType Leaf) {
        $ZipHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $SumsContent = ("{0}  {1}`n{2}  {3}`n" -f $ZipHash, $ZipName, $ExtZipHash, $ExtZipName)
    }
    [System.IO.File]::WriteAllText($SumsPath, $SumsContent, $Utf8NoBom)
    Write-Host ""
    Write-Host "Standalone browser extension package created successfully:"
    Write-Host ("  Extension: {0} ({1:N0} bytes)" -f $ExtZipPath, $ExtZipInfo.Length)
    Write-Host ("  Sums     : {0}" -f $SumsPath)
    Write-Host ("  SHA-256  : {0}" -f $ExtZipHash)
}
else {
    $ZipHash = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $SumsContent = ("{0}  {1}`n{2}  {3}`n" -f $ZipHash, $ZipName, $ExtZipHash, $ExtZipName)
    [System.IO.File]::WriteAllText($SumsPath, $SumsContent, $Utf8NoBom)

    $ZipInfo = Get-Item -LiteralPath $ZipPath
    Write-Host ""
    Write-Host "Portable package created successfully:"
    Write-Host ("  Archive  : {0} ({1:N0} bytes)" -f $ZipPath, $ZipInfo.Length)
    Write-Host ("  SHA-256  : {0}" -f $ZipHash)
    Write-Host ("  Extension: {0} ({1:N0} bytes)" -f $ExtZipPath, $ExtZipInfo.Length)
    Write-Host ("  SHA-256  : {0}" -f $ExtZipHash)
    Write-Host ("  Sums     : {0}" -f $SumsPath)
}

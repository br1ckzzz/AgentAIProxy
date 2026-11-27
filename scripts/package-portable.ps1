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
    Write-Host "[1/4] Building frontend (npm run build) in $UiDir..."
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
    Write-Host "[1/4] Skipping frontend build (-SkipUiBuild)."
}

if (-not $SkipRustBuild) {
    Write-Host "[2/4] Building Rust workspace (cargo build --release --workspace)..."
    Push-Location $RepoRoot
    try {
        & cargo build --release --workspace
        if ($LASTEXITCODE -ne 0) {
            throw "Rust release build failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        Pop-Location
    }
}
else {
    Write-Host "[2/4] Skipping Rust release build (-SkipRustBuild)."
}

Write-Host "[3/4] Verifying required release artifacts..."
$RequiredBinaries = @(
    "AgentAIProxy.exe",
    "agent-ai-shim.exe",
    "agent-ai-elevated-helper.exe"
)
$RequiredExtensionFiles = @(
    "manifest.json",
    "background.js",
    "popup.html",
    "popup.js"
)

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

New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

$ZipName = "AgentAIProxy-v$Version-windows-x64.zip"
$ZipPath = Join-Path $OutDir $ZipName
$ZipPartPath = Join-Path $OutDir (".{0}.part.{1}.{2}" -f $ZipName, $PID, ([Guid]::NewGuid().ToString("N")))
$SumsPath = Join-Path $OutDir "SHA256SUMS.txt"
$StagingDir = Join-Path $OutDir "staging"

if (Test-Path -LiteralPath $StagingDir) {
    Remove-Item -LiteralPath $StagingDir -Recurse -Force
}

Write-Host "[4/4] Staging flat update layout and creating archive '$ZipName'..."
try {
    New-Item -ItemType Directory -Path $StagingDir -Force | Out-Null
    $StagedExtDir = Join-Path $StagingDir "browser-extension"
    New-Item -ItemType Directory -Path $StagedExtDir -Force | Out-Null

    foreach ($bin in $RequiredBinaries) {
        Copy-Item -LiteralPath (Join-Path $ReleaseDir $bin) -Destination (Join-Path $StagingDir $bin) -Force
    }

    foreach ($extFile in $RequiredExtensionFiles) {
        Copy-Item -LiteralPath (Join-Path $ExtSourceDir $extFile) -Destination (Join-Path $StagedExtDir $extFile) -Force
    }

    $StagingRootFull = (Resolve-Path -LiteralPath $StagingDir).Path
    $StagedFiles = Get-ChildItem -LiteralPath $StagingRootFull -Recurse -File | Sort-Object FullName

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

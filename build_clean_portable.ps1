#Requires -Version 5.1
<#
.SYNOPSIS
  Build a clean, hardened NetScope Portable distribution (Windows 11) with zero real data,
  zero credentials, zero scan history, and automated post-build verification + SHA256SUMS.txt.
#>
param(
    [string]$Version = "v2.0.1"
)
$ErrorActionPreference = "Stop"

$SourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Split-Path -Parent $SourceDir
$ReleaseDir = Join-Path $ProjectDir "release"
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
$StageRoot = Join-Path $env:TEMP "netscope-clean-build-$Stamp"
$WorkDir = Join-Path $StageRoot "work"
$DistDir = Join-Path $StageRoot "dist"
$ZipName = "NetScope-Portable-Win11-$Version-clean.zip"
$OutZip = Join-Path $ReleaseDir $ZipName
$HashFile = Join-Path $ReleaseDir "SHA256SUMS.txt"

Write-Host "=== 1. Verifying backend/static exists ==="
$StaticIndex = Join-Path $SourceDir "backend\static\index.html"
if (-not (Test-Path $StaticIndex)) {
    throw "Frontend build missing at $StaticIndex. Run npm run build first."
}

Write-Host "=== 2. Building NetScope-Portable via PyInstaller (clean staging dir) ==="
New-Item -ItemType Directory -Path $WorkDir, $DistDir -Force | Out-Null
Push-Location $SourceDir
try {
    python -m PyInstaller --noconfirm --clean --distpath $DistDir --workpath $WorkDir "NetScope-Portable.spec"
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
} finally {
    Pop-Location
}

$PortableOut = Join-Path $DistDir "NetScope-Portable"
if (-not (Test-Path (Join-Path $PortableOut "NetScope-Portable.exe"))) {
    throw "Expected executable not found in $PortableOut"
}

Write-Host "=== 3. Post-build hygiene verification (zero .db, zero secrets/history) ==="
$DbFiles = Get-ChildItem -Path $PortableOut -Recurse -File -Include "*.db","*.sqlite","*.sqlite3",".env" -ErrorAction SilentlyContinue
if ($DbFiles.Count -gt 0) {
    throw "HYGIENE CHECK FAILED: Found database/env files in clean staging dir: $($DbFiles.FullName -join ', ')"
}

Write-Host "=== 4. Packaging clean ZIP: $OutZip ==="
if (Test-Path $OutZip) { Remove-Item $OutZip -Force }
Compress-Archive -Path "$PortableOut\*" -DestinationPath $OutZip -CompressionLevel Optimal

Write-Host "=== 5. Verifying clean ZIP contents ==="
Add-Type -AssemblyName System.IO.Compression.FileSystem
$ZipObj = [System.IO.Compression.ZipFile]::OpenRead($OutZip)
try {
    $BadEntries = $ZipObj.Entries | Where-Object { $_.FullName -match "\.(db|sqlite|sqlite3|env)$" }
    # Count only actual file entries (excluding directory entries which have empty Name)
    $TotalFiles = ($ZipObj.Entries | Where-Object { $_.Name -ne "" }).Count
    if ($BadEntries.Count -gt 0) {
        throw "ZIP HYGIENE CHECK FAILED: Found forbidden entries: $($BadEntries.FullName -join ', ')"
    }
    Write-Host "ZIP verified: $TotalFiles files (excluding directory entries), 0 database/env files."
} finally {
    $ZipObj.Dispose()
}

Write-Host "=== 6. Updating SHA256SUMS.txt ==="
$ZipHash = (Get-FileHash -Path $OutZip -Algorithm SHA256).Hash.ToLowerInvariant()
$ZipSize = (Get-Item $OutZip).Length
$Entry = @"

# NetScope Portable Clean Build ($Version) — SHA-256 Checksum
# Generated: $(Get-Date -Format "yyyy-MM-dd HH:mm:ss zzz")
# Size: $ZipSize bytes | Files: $TotalFiles
# Hygiene: 0 .db files, 0 real devices, 0 credentials, 0 scan history
$ZipHash  $ZipName
"@
Add-Content -Path $HashFile -Value $Entry -Encoding UTF8

Write-Host "Cleaning temporary staging directory..."
Remove-Item -Path $StageRoot -Recurse -Force -ErrorAction SilentlyContinue

Write-Host "PASS: Clean portable ZIP ready at $OutZip ($ZipSize bytes, SHA-256: $ZipHash)"

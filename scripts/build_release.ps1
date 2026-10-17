<#
.SYNOPSIS
Builds reproducible engineering bundles for the collector and Dock.

.DESCRIPTION
This is not a production-signing or media-provisioning workflow. It fails on missing outputs and
keeps collector and analyst application artifacts separate.

.EXAMPLE
.\build_release.ps1
#>

$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path "$PSScriptRoot\..").ProviderPath
$ReleaseDir = "$RepoRoot\artifacts\release"
$CollectorDir = "$ReleaseDir\collector"
$DockDir = "$ReleaseDir\dock"

Write-Host "[1] Cleaning engineering release directory..."
if (Test-Path $ReleaseDir) { Remove-Item -Recurse -Force $ReleaseDir }
New-Item -ItemType Directory -Force -Path $CollectorDir | Out-Null
New-Item -ItemType Directory -Force -Path $DockDir | Out-Null

Write-Host "[2] Publishing local-only collector..."
dotnet publish "$RepoRoot\VaxAgent\VaxAgent.csproj" -f net8.0-windows -c Release -r win-x64 --self-contained -o $CollectorDir
if ($LASTEXITCODE -ne 0) { throw "Collector publish failed." }

Write-Host "[3] Publishing analyst application..."
dotnet publish "$RepoRoot\VaxDock\VaxDock.csproj" -c Release -r win-x64 --self-contained -o $DockDir
if ($LASTEXITCODE -ne 0) { throw "Dock publish failed." }

Copy-Item "$RepoRoot\Hardware\launcher.bat" "$CollectorDir\launcher.bat"

if (!(Test-Path "$CollectorDir\VaxAgent.exe" -PathType Leaf)) { throw "Collector executable is missing." }
if (!(Test-Path "$DockDir\VaxDock.exe" -PathType Leaf)) { throw "Dock executable is missing." }

Write-Host "[4] Generating engineering manifests..."
& "$RepoRoot\build\PackagePayload.ps1" -PayloadDir $CollectorDir -Component "collector"
& "$RepoRoot\build\PackagePayload.ps1" -PayloadDir $DockDir -Component "dock"

Write-Host "ENGINEERING BUNDLES READY: $ReleaseDir"
Write-Host "These artifacts are unsigned and are not approved for field deployment."

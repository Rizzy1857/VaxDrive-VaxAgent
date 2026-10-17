param (
    [Parameter(Mandatory=$true)]
    [ValidatePattern("^[A-Za-z]$")]
    [string]$DriveLetter,

    [Parameter(Mandatory=$false)]
    [string]$BundlePath = "artifacts\release\collector"
)

$ErrorActionPreference = "Stop"

$source = (Resolve-Path $BundlePath).ProviderPath
$manifestPath = Join-Path $source "manifest.json"
$agentPath = Join-Path $source "VaxAgent.exe"

if (!(Test-Path $manifestPath -PathType Leaf) -or !(Test-Path $agentPath -PathType Leaf)) {
    throw "Collector bundle is incomplete. Build it with scripts/build_release.ps1 first."
}

$volume = Get-Volume -DriveLetter $DriveLetter -ErrorAction Stop
if ($volume.DriveType -ne "Removable") {
    throw "Drive $DriveLetter is not reported by Windows as removable. No files were written."
}

$manifest = Get-Content -Path $manifestPath -Raw | ConvertFrom-Json
if ($manifest.component -ne "collector" -or $manifest.trust -ne "engineering-unsigned") {
    throw "Unsupported collector manifest. No files were written."
}

foreach ($entry in $manifest.files) {
    $candidate = Join-Path $source ([string]$entry.path).Replace('/', '\')
    if (!(Test-Path $candidate -PathType Leaf)) {
        throw "Bundle file is missing: $($entry.path)"
    }

    $actualHash = (Get-FileHash -Path $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $entry.sha256) {
        throw "Bundle hash mismatch: $($entry.path)"
    }
}

$manifestHash = (Get-FileHash -Path $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$destination = "$DriveLetter`:\VaxDriveCollector-$($manifestHash.Substring(0, 12))"
if (Test-Path $destination) {
    throw "Destination already exists: $destination. Existing files were not changed."
}

New-Item -ItemType Directory -Path $destination | Out-Null
try {
    Copy-Item -Path (Join-Path $source "*") -Destination $destination -Recurse

    foreach ($entry in $manifest.files) {
        $copied = Join-Path $destination ([string]$entry.path).Replace('/', '\')
        $actualHash = (Get-FileHash -Path $copied -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $entry.sha256) {
            throw "Copied file failed verification: $($entry.path)"
        }
    }
}
catch {
    Write-Error "Copy failed. The partial directory is preserved for inspection: $destination"
    throw
}

Write-Host "ENGINEERING COLLECTOR COPIED: $destination"
Write-Host "The bundle is unsigned and is not approved for field deployment."

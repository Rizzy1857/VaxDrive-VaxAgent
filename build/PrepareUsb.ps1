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

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.component -ne "collector" -or $manifest.trust -ne "engineering-unsigned") {
    throw "Unsupported collector manifest. No files were written."
}

$declared = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($entry in $manifest.files) {
    $relative = ([string]$entry.path).Replace('/', '\')
    if ($relative -notmatch '^[\w.-]+(?:\\[\w.-]+)*$' -or
        ($relative.Split('\') | Where-Object { $_.EndsWith('.') -or $_ -match '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)' }) -or
        $relative -eq 'manifest.json' -or !$declared.Add($relative)) {
        throw "Invalid or duplicate bundle path."
    }
    $candidate = Join-Path $source ([string]$entry.path).Replace('/', '\')
    if (!(Test-Path -LiteralPath $candidate -PathType Leaf)) {
        throw "Bundle file is missing: $($entry.path)"
    }

    $actualHash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualHash -ne $entry.sha256) {
        throw "Bundle hash mismatch: $($entry.path)"
    }
}

$inventory = Get-ChildItem -LiteralPath $source -Recurse -Force
foreach ($item in $inventory) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Bundle contains a link."
    }
    if (!$item.PSIsContainer -and $item.FullName -ne $manifestPath -and
        !$declared.Contains($item.FullName.Substring($source.Length + 1))) {
        throw "Bundle contains an undeclared file."
    }
}
if (!$declared.Contains('VaxAgent.exe')) {
    throw "The manifest must declare VaxAgent.exe."
}

$manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
$destination = "$DriveLetter`:\VaxDriveCollector-$($manifestHash.Substring(0, 12))"
if (Test-Path $destination) {
    throw "Destination already exists: $destination. Existing files were not changed."
}

New-Item -ItemType Directory -Path $destination | Out-Null
try {
    Copy-Item -LiteralPath $manifestPath -Destination $destination
    if ((Get-FileHash -LiteralPath (Join-Path $destination 'manifest.json') -Algorithm SHA256).Hash -ne $manifestHash) {
        throw "Copied manifest failed verification."
    }

    foreach ($relative in $declared) {
        $target = Join-Path $destination $relative
        $null = New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force
        Copy-Item -LiteralPath (Join-Path $source $relative) -Destination $target
    }

    foreach ($entry in $manifest.files) {
        $copied = Join-Path $destination ([string]$entry.path).Replace('/', '\')
        $actualHash = (Get-FileHash -LiteralPath $copied -Algorithm SHA256).Hash.ToLowerInvariant()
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

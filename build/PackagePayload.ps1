param (
    [Parameter(Mandatory=$true)]
    [string]$PayloadDir,

    [Parameter(Mandatory=$true)]
    [ValidateSet("collector", "dock")]
    [string]$Component,

    [ValidateSet("win-x64", "win-arm64")]
    [string]$Target = "win-x64"
)

$ErrorActionPreference = "Stop"
$payloadRoot = (Resolve-Path $PayloadDir).ProviderPath

if ((Get-Item -LiteralPath $payloadRoot -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) {
    throw "Bundle root must not be a reparse point."
}

$inventory = Get-ChildItem -LiteralPath $payloadRoot -Recurse -Force
foreach ($item in $inventory) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Bundle contains a reparse point."
    }

    if (!$item.PSIsContainer -and $item.Name -match '^(\.env(?:\..*)?|testhost(?:\..*)?|xunit\..*|nunit\..*|Microsoft\.TestPlatform\..*)$|\.Tests\.|\.(pfx|p12|snk|trx)$') {
        throw "Bundle contains a forbidden credential or test artifact."
    }
}

$files = @($inventory | Where-Object {
    !$_.PSIsContainer -and $_.FullName -ne (Join-Path $payloadRoot "manifest.json")
} | Sort-Object FullName)

if ($env:BUILD_INCLUDE_PDB -ne "1") {
    foreach ($debugFile in ($files | Where-Object Extension -eq ".pdb")) {
        Remove-Item -LiteralPath $debugFile.FullName -Force
    }
    $files = @($files | Where-Object Extension -ne ".pdb")
}
if (!$files) { throw "Cannot manifest an empty payload." }

$manifestList = @()

foreach ($f in $files) {
    $relPath = $f.FullName.Substring($payloadRoot.Length + 1).Replace('\', '/')
    $sha256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower()
    $manifestList += @{
        path = $relPath
        sha256 = $sha256
        size_bytes = $f.Length
    }
}

$finalManifest = @{
    manifest_version = 1
    trust = "engineering-unsigned"
    component = $Component
    target = $Target
    files = $manifestList
}

$manifestPath = Join-Path $payloadRoot "manifest.json"
$finalJson = $finalManifest | ConvertTo-Json -Depth 5
Set-Content -LiteralPath $manifestPath -Value $finalJson -Encoding UTF8

$manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLower()
Write-Host "MANIFEST OK component=$Component sha256=$manifestSha256 trust=engineering-unsigned"

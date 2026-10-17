param (
    [Parameter(Mandatory=$true)]
    [string]$PayloadDir,

    [Parameter(Mandatory=$true)]
    [ValidateSet("collector", "dock")]
    [string]$Component
)

$ErrorActionPreference = "Stop"
$payloadRoot = (Resolve-Path $PayloadDir).ProviderPath

# Strip PDBs unless requested
if ($env:BUILD_INCLUDE_PDB -ne "1") {
    Get-ChildItem -Path $payloadRoot -Filter "*.pdb" -File -Recurse | Remove-Item -Force
}

$forbidden = Get-ChildItem -Path $payloadRoot -File -Recurse | Where-Object {
    $_.Name -eq ".env" -or $_.Name -like "*.pfx" -or $_.Name -like "*.snk"
}
if ($forbidden) { throw "Bundle contains forbidden secret-bearing files." }

$files = Get-ChildItem -Path $payloadRoot -File -Recurse |
    Where-Object { $_.Name -ne "manifest.json" } |
    Sort-Object FullName
if (!$files) { throw "Cannot manifest an empty payload." }

$manifestList = @()

foreach ($f in $files) {
    $relPath = $f.FullName.Substring($payloadRoot.Length + 1).Replace('\', '/')
    $sha256 = (Get-FileHash -Path $f.FullName -Algorithm SHA256).Hash.ToLower()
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
    target = "win-x64"
    files = $manifestList
}

$manifestPath = Join-Path $payloadRoot "manifest.json"
$finalJson = $finalManifest | ConvertTo-Json -Depth 5
Set-Content -Path $manifestPath -Value $finalJson -Encoding UTF8

$manifestSha256 = (Get-FileHash -Path $manifestPath -Algorithm SHA256).Hash.ToLower()
Write-Host "MANIFEST OK component=$Component sha256=$manifestSha256 trust=engineering-unsigned"

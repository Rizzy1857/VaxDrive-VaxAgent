#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$AgentPath,
    [Parameter(Mandatory)][ValidatePattern('^[0-9A-Fa-f]{64}$')][string]$ExpectedSha256
)
$ErrorActionPreference = 'Stop'
$agent = Get-Item -LiteralPath $AgentPath -Force
$programFiles = [Environment]::GetFolderPath('ProgramFiles')
if ($agent.PSIsContainer -or $agent.Name -ne 'VaxAgent.exe' -or
    !$agent.FullName.StartsWith($programFiles.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($agent.FullName))).DriveType -ne 'Fixed') {
    throw 'Install VaxAgent.exe in an IT-controlled Program Files directory first.'
}
$item = $agent
while ($item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Linked installation paths are unsupported.' }
    $item = if ($item -is [IO.FileInfo]) { $item.Directory } else { $item.Parent }
}
if ((Get-FileHash -LiteralPath $agent.FullName -Algorithm SHA256).Hash -ne $ExpectedSha256) {
    throw 'Agent does not match the independently approved release digest.'
}
if ((Get-AuthenticodeSignature -LiteralPath $agent.FullName).Status -ne 'Valid') {
    throw 'Agent requires a valid Authenticode signature trusted by this workstation.'
}
$programs = [Environment]::GetFolderPath('CommonPrograms')
if (!$programs) { throw 'The all-users Start menu is unavailable.' }
$path = Join-Path $programs 'VaxDrive Start Scan.lnk'
if (Test-Path -LiteralPath $path) { throw 'The shortcut already exists. Have IT review it before replacement.' }
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($path)
$shortcut.TargetPath = $agent.FullName
$shortcut.Arguments = '--start-scan'
$shortcut.WorkingDirectory = $agent.DirectoryName
$shortcut.Description = 'Start a checked-out VaxDrive USB visit'
$shortcut.Save()
Write-Host 'Created the VaxDrive Start Scan shortcut. Workstation enrollment is required before scanning.'

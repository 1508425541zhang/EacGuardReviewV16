# Sets variables for this PowerShell process only. Does not start a service.
[CmdletBinding()]
param(
    [string]$LabRoot = (Join-Path $PSScriptRoot '..\..'),
    [string]$Python = $env:EG_LABV9_PYTHON,
    [string]$Deps = $env:EG_LABV9_DEPS
)
$ErrorActionPreference='Stop'
$resolvedRoot=(Resolve-Path -LiteralPath $LabRoot).Path
if (!$Python) {
    $local=Join-Path $env:USERPROFILE '.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe'
    if (Test-Path -LiteralPath $local -PathType Leaf) { $Python=$local }
    else { $Python=(Get-Command python -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source }
}
$exe=(Resolve-Path -LiteralPath $Python).Path
if (!(Test-Path -LiteralPath $exe -PathType Leaf)) {throw 'Expected a Python interpreter file'}
foreach ($name in @('EacGuardLabV9\match9.py','EacGuardLabV9\out\m01\match.pt',
    'EacGuardLabV9\out\a01\local.pt','EacGuardLabV8\out\local01\local.pt',
    'EacGuardLabV7\out\run02b\dual.pt','EacGuardLabV3\out\run02\shadow.pt')) {
    if (!(Test-Path -LiteralPath (Join-Path $resolvedRoot $name) -PathType Leaf)) {throw "Missing model file $name"}
}
if (!$Deps) {
    $gpu=Join-Path $resolvedRoot 'EacGuardLabV2\.gpu'
    if (Test-Path -LiteralPath $gpu -PathType Container) { $Deps=$gpu }
}
if ($Deps) { $Deps=(Resolve-Path -LiteralPath $Deps).Path }
$env:EG_LABV9_PYTHON=$exe
$env:EG_LABV9_ROOT=$resolvedRoot
$env:EG_LABV9_DEPS=$Deps
Write-Output 'LabV9 paths configured for this shell. Start or restart the server to use them. Weights are verified on first inference.'

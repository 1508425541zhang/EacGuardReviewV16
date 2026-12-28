# Launch the isolated loopback demo using the local, trusted Lab installation.
[CmdletBinding()]
param([switch]$Check,[switch]$NoLab,[switch]$RequireLab,
      [string]$LabRoot=$env:EG_LABV9_ROOT,
      [string]$Python=$env:EG_LABV9_PYTHON,[string]$Deps=$env:EG_LABV9_DEPS)
$ErrorActionPreference='Stop'
if ($NoLab -and $RequireLab) { throw 'Choose only one model option.' }
$prior=@($env:EG_LABV9_ROOT,$env:EG_LABV9_PYTHON,$env:EG_LABV9_DEPS)
try {
    $options=@()
    if ($Check) { $options+='--check' }
    if (!$NoLab) {
        if (!$LabRoot) { $LabRoot=Split-Path $PSScriptRoot -Parent }
        try {
            & "$PSScriptRoot\tools\enable_labv9.ps1" -LabRoot $LabRoot -Python $Python -Deps $Deps | Out-Null
            if ($RequireLab) { $options+='--labv9' }
        } catch {
            if ($RequireLab) { throw }
            Write-Warning '未找到完整的本地 LabV9，保留规则和游戏行为分析。'
            $NoLab=$true
        }
    }
    if ($NoLab) { $options+='--no-labv9' }
    & node "$PSScriptRoot\tools\local_range_demo.mjs" @options
    if ($LASTEXITCODE -ne 0) { throw "V14 demo exited with $LASTEXITCODE" }
} finally {
    $env:EG_LABV9_ROOT,$env:EG_LABV9_PYTHON,$env:EG_LABV9_DEPS=$prior
}

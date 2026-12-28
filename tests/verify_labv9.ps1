# After verify.ps1, run the held-out synthetic replay and the optional GPU loopback.
[CmdletBinding()]
param([string]$LabRoot=(Join-Path $PSScriptRoot '..\..'),
      [string]$Python=$env:EG_LABV9_PYTHON,[string]$Deps=$env:EG_LABV9_DEPS)
$ErrorActionPreference='Stop'
$base=Split-Path $PSScriptRoot -Parent
if (!(Test-Path -LiteralPath "$base\.verify\cjson.obj") -or
    !(Test-Path -LiteralPath "$base\.verify\cloud-fixtures\ok.json")) { throw 'Run verify.ps1 first' }
& "$base\tools\enable_labv9.ps1" -LabRoot $LabRoot -Python $Python -Deps $Deps
$report=Join-Path $base 'lab-replay.json'
& $env:EG_LABV9_PYTHON -B -I "$PSScriptRoot\lab_replay.py" --root "$env:EG_LABV9_ROOT" --fixture "$base\.verify\lab_fixture.json" --output $report
if ($LASTEXITCODE -ne 0) { throw 'Replay failed' }
$stats=Get-Content -LiteralPath $report -Raw -Encoding utf8 | ConvertFrom-Json
if (!$stats.model_loaded -or $stats.total.queries -ne 1392 -or $stats.total.windows -ne 14464 -or
    $stats.total.review.wrong_auto_normal -or $stats.total.review.wrong_auto_root -or
    $stats.total.review.missed_required -or $stats.total.review.manual -ge $stats.total.wire_only.manual) {
    throw 'Review synthetic replay regression'
}
Push-Location $base
try {
    cmd.exe /d /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && node tests\cloud_loopback.mjs --labv9' |
        Tee-Object -FilePath "$base\gpu-loopback.txt"
    if ($LASTEXITCODE -ne 0 -or !(Select-String -LiteralPath "$base\gpu-loopback.txt" -SimpleMatch 'PASS V11 real worker confirmed by private counters')) {
        throw 'LabV9 loopback failed'
    }
    & node tests\range_transfer.mjs | Tee-Object -FilePath "$base\transfer.txt"
    if ($LASTEXITCODE -ne 0) { throw 'Range sensor transfer controls failed' }
} finally { Pop-Location }

#Requires -Version 7.2
# Offline user-mode checks only. No driver, agent, service, desktop session, or server is started.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'out'
$reports = Join-Path $root 'reports'
$summary = Join-Path $reports 'user-tests.txt'
$lines = [System.Collections.Generic.List[string]]::new()
function Write-Result([string]$Result) {
    $lines.Add($Result)
    Write-Output $Result
}
function Test-ToolResult([string]$Stage, [int]$Code, [object[]]$Output) {
    if ($Code -ne 0) {
        $Output | Select-Object -Last 16 | ForEach-Object { Write-Result "$_" }
        throw "$Stage failed with exit code $Code"
    }
    Write-Result "PASS $Stage (exit $Code)"
}
New-Item -ItemType Directory -Path $out,$reports -Force | Out-Null
Push-Location -LiteralPath $root
try {
    Write-Result "V16 offline user-mode checks, UTC $([DateTime]::UtcNow.ToString('o'))"
    Write-Result 'Scope: x64 user SDK, in-memory fake driver/service responses, and synthetic range --self-test.'
    Write-Result 'Excluded: kernel driver loading, kernel callbacks, live PCI, cloud traffic and real game sessions.'
    $build = & '.\build_sdk.cmd' 2>&1
    Test-ToolResult 'build_sdk.cmd, static libraries, cloud agent link and game link' $LASTEXITCODE $build
    $compile = & $env:ComSpec /d /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /Isrc /Isdk\local /Fo:out\local_contract.obj /Fe:out\local_contract.exe tests\local_contract.cpp && cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /Isrc /Igame /Fo:out\driver_status.obj /Fe:out\driver_status.exe tests\driver_status.cpp' 2>&1
    Test-ToolResult 'MSVC x64 compilation of offline fixtures' $LASTEXITCODE $compile
    foreach ($test in 'local_contract','driver_status') {
        $result = & "$out\$test.exe" 2>&1
        Test-ToolResult $test $LASTEXITCODE $result
        $result | ForEach-Object { Write-Result "$_" }
    }
    Write-Result 'V16 headers and launcher handoff checks were used.'
    $game = Start-Process -FilePath "$out\eac_guard_range.exe" -ArgumentList '--self-test' -WorkingDirectory $out -WindowStyle Hidden -Wait -PassThru
    Test-ToolResult 'eac_guard_range.exe --self-test' $game.ExitCode @()
    foreach ($name in 'eac_guard_local_sdk.lib','eac_guard_cloud_sdk.lib','eac_guard_session.lib','eac_guard_cloud_agent.exe','eac_guard_range.exe') {
        Write-Result "SHA256 $((Get-FileHash -LiteralPath "$out\$name").Hash)  out\$name"
    }
    Write-Result 'PASS all offline user-mode checks'
} catch {
    Write-Result "FAIL $($_.Exception.Message)"
    throw
} finally {
    Pop-Location
    $lines | Set-Content -LiteralPath $summary -Encoding utf8
}

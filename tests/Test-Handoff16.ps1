#Requires -Version 7.2
# Extract the real game device wrapper. No local SDK library, driver, or SCM access.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'obj\handoff16'
$reports = Join-Path $root 'reports'
New-Item -ItemType Directory -Path $out,$reports -Force | Out-Null
$report = [System.Collections.Generic.List[string]]::new()
$report.Add("V16 launcher to game handoff, UTC $([DateTime]::UtcNow.ToString('o'))")
$report.Add('Real Device and driver_status.hpp with simulated SDK responses. No live service, device or game.')
Push-Location -LiteralPath $root
try {
    $digests = @{}
    foreach ($path in 'game\game_session.cpp','game\driver_status.hpp','src\eac_guard_ioctl.h',
                       'sdk\local\eac_guard_local_sdk.h','tests\handoff16.cpp','tests\Test-Handoff16.ps1') {
        $digests[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $report.Add("SHA256 $($digests[$path])  $path")
    }
    $code = [IO.File]::ReadAllText((Join-Path $root 'game\game_session.cpp'))
    $matchesFound = [regex]::Matches($code,'(?ms)^struct Device \{.*?^\};')
    if ($matchesFound.Count -ne 1) { throw 'Missing or ambiguous game Device definition.' }
    $body = $matchesFound[0].Value
    if ($body -match '\b(CreateFile\w*|DeviceIoControl|OpenProcess|OpenSCManager\w*)\s*\(') {
        throw 'Unexpected OS access in Device. Review the fixture before testing.'
    }
    [IO.File]::WriteAllText((Join-Path $out 'device.inl'),$body)
    $report.Add("Extracted Device SHA256 $((Get-FileHash -LiteralPath (Join-Path $out 'device.inl')).Hash)")
    $log = & $env:ComSpec /d /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /MT /Igame /Isrc /Isdk\local /Iobj\handoff16 /Fo:obj\handoff16\handoff16.obj /Fe:obj\handoff16\handoff16.exe tests\handoff16.cpp' 2>&1
    $rc = $LASTEXITCODE
    foreach ($line in $log) { $report.Add("$line") }
    if ($rc) { throw "MSVC returned $rc" }
    $report.Add('PASS MSVC x64 /std:c++17 /W4 /WX /O2')
    $result = & "$out\handoff16.exe" 2>&1
    $rc = $LASTEXITCODE
    foreach ($line in $result) { $report.Add("$line") }
    if ($rc) { throw "Simulation returned $rc" }
    foreach ($path in $digests.Keys) {
        if ((Get-FileHash -LiteralPath $path).Hash -ne $digests[$path]) { throw "Changed during test: $path" }
    }
} catch {
    $report.Add("FAIL $($_.Exception.Message)")
    throw
} finally {
    Pop-Location
    $report | Set-Content -LiteralPath "$reports\handoff16.txt" -Encoding utf8
    $report | Write-Output
}

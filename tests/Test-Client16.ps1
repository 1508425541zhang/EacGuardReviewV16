#Requires -Version 7.2
# Build the V16 CLI, then exercise its real dispatch with a synthetic device.
# Neither the real controller nor the test connects to a running driver here.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path $root 'obj\client16'
$out = Join-Path $root 'out'
$reports = Join-Path $root 'reports'
New-Item -ItemType Directory -Path $work,$out,$reports -Force | Out-Null
$log = [System.Collections.Generic.List[string]]::new()
$log.Add("V16 x64 client test, UTC $([datetime]::UtcNow.ToString('o'))")
$log.Add('Local tests only. All commands receiving a device handle run under the test harness.')
Push-Location -LiteralPath $root
try {
    $build = & $env:ComSpec /d /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /MT /Isrc /Fo:obj\client16\client.obj /Fe:out\eac_guard_client.exe client\eac_guard_client.cpp && cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /MT /Isrc /Fo:obj\client16\dispatch.obj /Fe:obj\client16\dispatch.exe client\tests\client_dispatch.cpp && dumpbin /nologo /imports obj\client16\dispatch.exe >obj\client16\imports.txt' 2>&1
    if ($LASTEXITCODE) { throw "MSVC build or import check failed ($LASTEXITCODE) $build" }
    $log.Add('PASS MSVC x64 /W4 /WX /O2 controller and offline harness')
    $imports = Get-Content "$work\imports.txt" -Raw
    if (!$imports -or $imports -match '\b(DeviceIoControl|FilterConnectCommunicationPort|FilterSendMessage|EnumWindows)\b') {
        throw 'Offline test has an unexpected device, filter or window enumeration import.'
    }
    $log.Add('PASS offline harness does not import DeviceIoControl, filter communication, or EnumWindows')
    $client = Join-Path $out 'eac_guard_client.exe'
    $usage = & $client 2>&1
    if ($LASTEXITCODE -ne 1) { throw 'Expected CLI usage and status 1' }
    $expected = 'ping','scan','hwid','protect','enforce','read','kill','phys','filter','status','procs','modules','pmodules','threads','screen','dma'
    $seen = @(foreach ($s in $usage) { if ("$s" -match '^\s+eac_guard_client (\w+)') { $Matches[1] } })
    if (($expected -join ',') -cne ($seen -join ',')) { throw "Command names differ: $seen" }
    $log.Add("PASS $($seen.Count) command names in original order. Four are marked unsupported.")
    $fixture = Join-Path $work 'dispatch.exe'
    $test = & $fixture 2>&1
    if ($LASTEXITCODE -ne 0 -or !($test -match 'PASS CLI offline dispatch')) { throw "Dispatch failed ($LASTEXITCODE) $test" }
    $log.Add('PASS simulated protect and release, scan --pid --deep, scan --all --deep, target modules and threads, status, DMA, filter, screen, ping, module list and HWID failure')
    $log.Add('PASS read, PHYS, Kill, enforce each return ERROR_NOT_SUPPORTED without attempting a device open')
    $reference = $null
    foreach ($mode in 'classic','--iocp','--shared') {
        $cliArgs = @('procs')
        if ($mode -ne 'classic') { $cliArgs += $mode }
        $rows = @(& $fixture @cliArgs 2>&1)
        if ($LASTEXITCODE -ne 0 -or $rows.Count -ne 130 -or $rows[0] -ne 'processes: total=129') {
            throw "Synthetic paging failed in $mode ($LASTEXITCODE) $($rows.Count) rows"
        }
        for ($i=1; $i -le 129; ++$i) {
            if (!$rows[$i].EndsWith("name=test-$(999+$i)")) { throw "Invalid row $i in $mode" }
        }
        if ($mode -eq 'classic') { $reference = $rows -join [char]10 }
        elseif ($reference -cne ($rows -join [char]10)) { throw "Pagination output differs in $mode" }
        $log.Add("PASS $mode, 129 simulated rows in three pages, ordered and equal to classic")
    }
    $log.Add("SHA256 $((Get-FileHash -LiteralPath $client).Hash)  out/eac_guard_client.exe")
} catch {
    $log.Add("FAIL $($_.Exception.Message)")
    throw
} finally {
    Pop-Location
    $log | Set-Content -LiteralPath "$reports\client16.txt" -Encoding utf8
    $log | Write-Output
}

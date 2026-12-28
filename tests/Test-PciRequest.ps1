#Requires -Version 7.2
# Compile a user-mode test translation unit only. No driver or PCI hardware is opened.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'out\tests-pci'
$reports = Join-Path $root 'reports'
New-Item -ItemType Directory -Path $out,$reports -Force | Out-Null
$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add("V16 PCI request simulation, UTC $([DateTime]::UtcNow.ToString('o'))")
$lines.Add('Scope: V16 request, full PCI scan and name bounds compiled with in-memory WDK stubs, no live kernel or hardware tests.')
Push-Location -LiteralPath $root
try {
    $digests = @{}
    foreach ($source in 'src\pci_request.inl','src\pci_scan.inl','src\returned_name.inl',
                         'tests\pci_request_test.cpp','tests\pci_scan_mock.inl') {
        $digests[$source] = (Get-FileHash -LiteralPath $source).Hash
        $lines.Add("SHA256 $($digests[$source])  $source")
    }
    $build = & $env:ComSpec /d /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /MT /Fo:out\tests-pci\pci_request_test.obj /Fe:out\tests-pci\pci_request_test.exe tests\pci_request_test.cpp' 2>&1
    $result = $LASTEXITCODE
    foreach ($line in $build) { $lines.Add("$line") }
    if ($result -ne 0) { throw "MSVC failed, exit $result" }
    $lines.Add('PASS MSVC x64 /W4 /WX /O2')
    $run = & "$out\pci_request_test.exe" 2>&1
    $result = $LASTEXITCODE
    foreach ($line in $run) { $lines.Add("$line") }
    if ($result -ne 0) { throw "PCI request test failed, exit $result" }
    foreach ($source in $digests.Keys) {
        if ($digests[$source] -ne (Get-FileHash -LiteralPath $source).Hash) { throw "Changed during test $source" }
    }
} catch {
    $lines.Add("FAIL $($_.Exception.Message)")
    throw
} finally {
    Pop-Location
    $lines | Set-Content -LiteralPath "$reports\pci-request.txt" -Encoding utf8
    $lines | Write-Output
}

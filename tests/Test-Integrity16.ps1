#Requires -Version 7.2
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$work=Join-Path $root ('obj\integrity16\'+[guid]::NewGuid().ToString('N'))
$report=Join-Path $root 'reports\integrity16-tests.txt'
New-Item -ItemType Directory -Path "$work\plugins" | Out-Null
New-Item -ItemType Directory -Force -Path (Split-Path -Parent $report) | Out-Null
$lines=[Collections.Generic.List[string]]::new()
$lines.Add("V16 in-process game integrity tests UTC $([DateTime]::UtcNow.ToString('o'))")
$lines.Add('Scope: local x64 fixtures and SHA-256 test data. No driver, service or network operations.')
$script:passed=0
$script:fixturePin=$null
function Test-GameFixture {
    param([string]$Label,[string]$Pattern,[switch]$SkipDll,[switch]$DiscardPin,[switch]$Alternate)
    $mode=if ($SkipDll) {'main'} elseif ($Alternate) {'alternate'} else {'load'}
    $extra=if ($DiscardPin) {'discard-pin'} else {'verify'}
    $start=[Diagnostics.ProcessStartInfo]::new("$work\host.exe")
    $start.WorkingDirectory=$work
    $start.UseShellExecute=$false
    $start.CreateNoWindow=$true
    $start.RedirectStandardOutput=$true
    $start.StandardOutputEncoding=[Text.Encoding]::UTF8
    $start.ArgumentList.Add($mode)
    $start.ArgumentList.Add($extra)
    [void]$start.Environment.Remove('EG_GAME_MANIFEST_SHA256')
    if ($null -ne $script:fixturePin) { $start.Environment['EG_GAME_MANIFEST_SHA256']=$script:fixturePin }
    $process=[Diagnostics.Process]::Start($start)
    try {
        $output=$process.StandardOutput.ReadToEnd().Trim()
        $process.WaitForExit()
        if ($process.ExitCode -ne 0 -or $output -notmatch $Pattern) {
            throw "$Label expected $Pattern, exit $($process.ExitCode), actual $output"
        }
    } finally {
        $process.Dispose()
    }
    $script:passed++
    $lines.Add("PASS $Label -> $output")
}
function Write-GameList([string]$Content) {
    [IO.File]::WriteAllText("$work\game-integrity.sha256",$Content,[Text.UTF8Encoding]::new($false))
}
Push-Location -LiteralPath $work
try {
    foreach ($file in 'game\integrity16.cpp','game\integrity16.hpp','tests\integrity16_host.cpp',
                         'tests\integrity16_dll.cpp','tests\integrity16_sections.cpp','tests\Test-Integrity16.ps1') {
        $lines.Add("SHA256 $((Get-FileHash -LiteralPath (Join-Path $root $file)).Hash)  $file")
    }
    $vc='call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul'
    $cl='cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /MT '
    $steps=@(
        $vc
        ($cl+'/LD ..\..\..\tests\integrity16_dll.cpp /Fe:plugins\fixture.dll /link /DYNAMICBASE')
        ($cl+'/LD /DFIXTURE_NUMBER=17 /Fo:alternate.obj ..\..\..\tests\integrity16_dll.cpp /Fe:alternate.dll /link /DYNAMICBASE')
        ($cl+'..\..\..\tests\integrity16_host.cpp ..\..\..\game\integrity16.cpp /Fe:host.exe')
        ($cl+'..\..\..\tests\integrity16_sections.cpp /Fe:sections.exe')
    )
    $build=& $env:ComSpec /d /c ($steps -join ' && ') 2>&1
    $build | ForEach-Object { $lines.Add("$_") }
    if ($LASTEXITCODE -ne 0) { throw "MSVC build failed. $build" }
    $tests=& '.\sections.exe'
    if ($LASTEXITCODE -ne 0) { throw "section test failed $LASTEXITCODE" }
    $lines.Add("$tests")
    $hostHash=(Get-FileHash -LiteralPath '.\host.exe').Hash
    $dllHash=(Get-FileHash -LiteralPath '.\plugins\fixture.dll').Hash
    $exe="$hostHash  host.exe"
    $dll="$dllHash  plugins/fixture.dll"
    $bad='0'*64
    $lf=[char]10
    $crlf=[Environment]::NewLine
    Test-GameFixture 'manifest missing' '^incomplete 0 0 0 '
    Write-GameList "$exe$lf$dll$lf"
    Test-GameFixture 'EXE + loaded DLL' '^verified 2 2 [3-9][0-9]* '
    Test-GameFixture 'EXE + unloaded DLL' '^verified 2 1 [1-9][0-9]* ' -SkipDll
    Write-GameList "$([char]0xfeff)$($exe.ToLowerInvariant())$crlf$($dll.ToUpperInvariant())$crlf"
    Test-GameFixture 'BOM, CRLF and case folding' '^verified 2 2 [3-9][0-9]* '
    Write-GameList $exe
    Test-GameFixture 'unlisted loaded DLL' '^incomplete 1 1 '
    Test-GameFixture 'EXE only' '^verified 1 1 ' -SkipDll
    Write-GameList "$bad  host.exe$lf$dll"
    Test-GameFixture 'bad EXE hash' '^mismatch 2 2 '
    Write-GameList "$exe$lf$bad  plugins/fixture.dll"
    Test-GameFixture 'bad DLL hash' '^mismatch 2 2 '
    Write-GameList "$exe$lf$dll$lf$dllHash  plugins/absent.dll"
    Test-GameFixture 'listed DLL missing' '^incomplete 2 2 '
    Write-GameList "$bad  host.exe$lf$dllHash  plugins/absent.dll"
    Test-GameFixture 'mismatch wins over incomplete' '^mismatch 1 1 '
    Copy-Item -LiteralPath '.\plugins\fixture.dll' -Destination '.\plugins\样本.dll'
    Write-GameList "$exe$lf$dll$lf$dllHash  plugins\样本.dll"
    Test-GameFixture 'UTF-8 nested DLL' '^verified 3 2 '
    [IO.File]::AppendAllText("$work\plugins\样本.dll",'changed')
    Test-GameFixture 'modified bytes on disk' '^mismatch 3 2 '
    Write-GameList $dll
    Test-GameFixture 'EXE omitted' '^incomplete 0 0 0 '
    Write-GameList "$exe$lf$dll$lf$bad  PLUGINS\Fixture.DLL"
    Test-GameFixture 'duplicate/conflicting DLL entry' '^incomplete 0 0 0 '
    foreach ($name in '..\file.dll','plugins/../file.dll','C:\x.dll','\\host\folder\x.dll',
        'file.dll:extra.dll','plugins//x.dll','AUX.dll','trailing.\x.dll','a.exe','thing.txt') {
        Write-GameList "$exe$lf$dll$lf$dllHash  $name"
        Test-GameFixture "invalid path $name" '^incomplete 0 0 0 '
    }
    Write-GameList "$exe$lf$('z'*64)  plugins/fixture.dll"
    Test-GameFixture 'nonhex digest' '^incomplete 0 0 0 '
    [IO.File]::WriteAllBytes("$work\game-integrity.sha256",
        [byte[]]([Text.Encoding]::ASCII.GetBytes("$exe$lf$dllHash  ")+0xff))
    Test-GameFixture 'malformed UTF-8' '^incomplete 0 0 0 '
    Write-GameList "$([char]0xfeff)$exe$crlf$dll$crlf"
    $pin=(Get-FileHash -LiteralPath '.\game-integrity.sha256').Hash
    $script:fixturePin=$pin.ToLowerInvariant()
    Test-GameFixture 'trusted pin including BOM and CRLF' '^verified 2 2 .*已固定并匹配'
    Test-GameFixture 'pin remains fixed after environment changes' '^verified 2 2 .*已固定并匹配' -DiscardPin
    Write-GameList "$exe$lf$dll$lf"
    Test-GameFixture 'same entries with different raw bytes' '^mismatch 0 0 0 .*清单 SHA-256'
    foreach ($wrong in @($pin.Substring(0,63),($pin+'0'),('G'*64),('Ｈ'*64),(' '+$pin.Substring(1)))) {
        $script:fixturePin=$wrong
        Test-GameFixture 'invalid pin syntax' '^incomplete 0 0 0 .*固定值格式错误'
    }
    $script:fixturePin=(Get-FileHash -LiteralPath '.\game-integrity.sha256').Hash
    # Replace only our generated fixture in this unique scratch directory.
    Copy-Item -LiteralPath '.\alternate.dll' -Destination '.\plugins\fixture.dll' -Force
    Test-GameFixture 'recompiled DLL with fixed manifest' '^mismatch 2 2 .*文件 SHA-256.*已固定并匹配' -Alternate
    $newDllHash=(Get-FileHash -LiteralPath '.\plugins\fixture.dll').Hash
    Write-GameList "$exe$lf$newDllHash  plugins/fixture.dll$lf"
    Test-GameFixture 'recompiled DLL and manifest replaced together' '^mismatch 0 0 0 .*清单 SHA-256' -Alternate -DiscardPin
    $script:fixturePin=$null
    Test-GameFixture 'same replaced pair without pin reports local consistency only' '^verified 2 2 .*未固定' -Alternate
    $lines.Add("PASS $script:passed host cases and section tests")
} catch {
    $lines.Add("FAIL $($_.Exception.Message)")
    throw
} finally {
    Pop-Location
    $lines | Set-Content -LiteralPath $report -Encoding UTF8
    $lines | Write-Output
}

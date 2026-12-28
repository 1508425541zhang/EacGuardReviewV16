#Requires -Version 7.2
param([string]$Dumpbin = 'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe')
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
if (![Environment]::Is64BitProcess) { throw 'Use x64 PowerShell' }
function Read-Image([string]$flag,[string]$path) {
    $output = & $Dumpbin /nologo $flag $path
    if ($LASTEXITCODE -ne 0) { throw "DUMPBIN failed for $path" }
    $output
}
$files = @{}
$runtimeNames = @('ExAllocatePool2','ExAllocatePoolWithTag','PsGetCurrentProcessId',
    'PsSetCreateThreadNotifyRoutine','PsRemoveCreateThreadNotifyRoutine',
    'PsSetLoadImageNotifyRoutine','PsRemoveLoadImageNotifyRoutine','RtlPcToFileHeader')
foreach ($file in 'out\x64\Release\EacGuard.sys','out\eac_guard_range.exe') {
    $path = Join-Path $root $file
    $modules = [ordered]@{}
    $current = $null
    foreach ($line in (Read-Image '/imports' $path)) {
        if ($line -match '^    ([\w.-]+\.(?:sys|exe|dll))\s*$') {
            $current = $Matches[1]
            $modules[$current] = [Collections.Generic.List[string]]::new()
        } elseif ($current -and $line -match '^\s+[\dA-F]{1,5}\s+([\w?@]+)\s*$') {
            $modules[$current].Add($Matches[1])
        } elseif ($line -match '^\s*Summary\s*$') {break}
    }
    if (!$modules.Count) { throw "No modules in $file" }
    $results = @()
    foreach ($key in $modules.Keys) {
        $dll = Join-Path ([Environment]::SystemDirectory) $key
        if ($key.EndsWith('.sys',[StringComparison]::OrdinalIgnoreCase)) {
            $dll = Join-Path ([Environment]::SystemDirectory) "drivers\$key"
        }
        $exports = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        foreach ($line in (Read-Image '/exports' $dll)) {
            if ($line -match '^\s+\d+\s+[\dA-F]+\s+(?:[\dA-F]{8}\s+)?([\w?@]+)(?:\s|$)') {
                $null = $exports.Add($Matches[1])
            }
        }
        $missing = @($modules[$key] | Where-Object { !$exports.Contains($_) })
        if ($key -eq 'ntoskrnl.exe') {
            $missing += @($runtimeNames | Where-Object { !$exports.Contains($_) })
        }
        if ($missing.Count -or !$modules[$key].Count) { throw "Unresolved import or empty table in $key $missing" }
        $results += [ordered]@{module=$key; version=(Get-Item -LiteralPath $dll).VersionInfo.FileVersion
            count=$modules[$key].Count; missing=$missing; names=$modules[$key]}
    }
    $files[$file] = [ordered]@{sha256=(Get-FileHash $path).Hash
        imports=($results | Measure-Object -Property count -Sum).Sum; modules=$results}
}
$services = @(Get-Service -Name BFE,FltMgr | ForEach-Object { @{name=$_.Name;status=$_.Status.ToString()} })
[ordered]@{os=[Environment]::OSVersion.Version.ToString(); type='Static direct named imports, including exported forwarders, plus runtime kernel export names. No driver load test.';services=$services;runtime_kernel_names=$runtimeNames;files=$files} | ConvertTo-Json -Depth 9

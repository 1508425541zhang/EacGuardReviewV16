#Requires -Version 7.2
# Inspect an existing build. Never installs a package, accesses a device, or changes system settings.
param([string]$Kit='C:\Program Files (x86)\Windows Kits\10',
      [string]$Dumpbin='C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe')
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$out="$root\out\x64\Release"
$sys="$out\EacGuard.sys"
$hash=(Get-FileHash -LiteralPath $sys).Hash
$headers=& $Dumpbin /nologo /headers $sys
if ($LASTEXITCODE -or ($headers -join " ") -notmatch '8664 machine') { throw 'Not an x64 PE image' }
foreach ($expected in 'subsystem \(Native\)','Check integrity','Dynamic base','NX compatible','Control Flow Guard') {
    if(!($headers -match $expected)){ throw "Missing PE flag $expected" }
}
$headers | Set-Content "$root\reports\driver-headers.txt"
$sym=& "$Kit\Debuggers\x64\symchk.exe" /v $sys /s $out 2>&1 | ForEach-Object ToString
if($LASTEXITCODE -or !($sym -match 'PdbSignature') -or !($sym -match 'PdbFilename\s+.*EacGuard.pdb')){throw 'Symbol mismatch'}
$sym | Set-Content "$root\reports\symbols.txt"
$json=& "$PSScriptRoot\Check-Imports.ps1" -Dumpbin $Dumpbin
$json | Set-Content "$root\reports\imports.json"
$info=($json | ConvertFrom-Json -AsHashtable).files['out\x64\Release\EacGuard.sys']
if($info.sha256 -ne $hash){throw 'Binary changed during import review'}
$names=@($info.modules | ForEach-Object {$_.names})
foreach($required in 'IoGetDevicePropertyData','IoGetDeviceProperty','IoGetDeviceAttachmentBaseRef',
        'IoGetAttachedDeviceReference','IoEnumerateDeviceObjectList','ObRegisterCallbacks',
        'PsSetCreateProcessNotifyRoutineEx','FltRegisterFilter','CmRegisterCallbackEx'){
    if($required -cnotin $names){throw "Missing dependency $required"}
}
$driver=Get-Content "$root\src\EacGuard.cpp" -Raw
$abi=Get-Content "$root\src\eac_guard_ioctl.h" -Raw
$client=Get-Content "$root\sdk\local\eac_guard_local_sdk.cpp" -Raw
$codes=@([regex]::Matches($driver,'if \(code == (IOCTL_EAC_\w+)\)') | ForEach-Object {$_.Groups[1].Value} | Sort-Object -Unique)
if ($codes.Count -ne 11) {throw 'Unexpected command count'}
foreach($code in $codes){
    if($abi -cnotmatch "(?m)^#define $code\s" -or !$client.Contains($code)){throw "Inconsistent command $code"}
}
$catalog=Get-Content "$root\cloud\feature_catalog.json" -Raw | ConvertFrom-Json
$targetCode=Get-Content "$root\src\target_guard.inl" -Raw
if ($catalog.features.Count -ne 14 -or $targetCode -notmatch 'OBJ_FORCE_ACCESS_CHECK' -or
    $targetCode -notmatch 'GrantedAccess' -or $driver -notmatch 'EAC_CAP_TARGET_PID' -or
    $driver -notmatch 'EAC_CAP_RESTRICTED_IO') {throw 'Incomplete target policy or catalog'}
foreach ($feature in $catalog.features) {
    $slot='IOCTL_EAC_'+$feature.name
    if ($abi -cnotmatch "(?m)^#define $slot\s" -or $feature.implemented -ne ($slot -cin $codes)) {
        throw "Catalog implementation mismatch $slot"
    }
}
$reject='(?s)if \(code == IOCTL_EAC_ENFORCE \|\| code == IOCTL_EAC_PHYS_RW \|\| code == IOCTL_EAC_READ_PROCESS\) \{\s*EgCompleteIrp\(Irp, STATUS_NOT_SUPPORTED, 0\);\s*return STATUS_NOT_SUPPORTED;\s*\}'
if ($driver -notmatch $reject -or ([regex]::Replace($driver,$reject,'')+$client) -match 'IOCTL_EAC_(ENFORCE|READ_PROCESS|PHYS_RW)' -or
    ($names -match 'MmMapIoSpace|PsSuspendProcess|PsResumeProcess|ZwTerminateProcess')) {throw 'Unexpected legacy operation'}
$symbols=($sym | Where-Object {$_ -match 'PdbSignature'} | Select-Object -First 1)
Write-Output "PASS x64 Native PE, integrity, ASLR, NX, CFG. $symbols"
Write-Output "PASS direct imports $($info.imports) and local OS runtime symbol checks"
Write-Output "PASS 14 wire names, $($codes.Count) implemented, 3 explicitly rejected. Matches catalog."
Write-Output "SHA256 $hash  EacGuard.sys"
Write-Output "Windows signature status $((Get-AuthenticodeSignature -LiteralPath $sys).Status)"
Write-Output 'Scope is static. Kernel loading, Windows runtime behavior and stress on physical devices were not tested.'

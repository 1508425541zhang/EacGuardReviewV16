#Requires -Version 7.2
# Build a user-mode fixture from the checked-in dispatch, policy, and routing code.
# No Windows device handle, process-access API, or driver is used.
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$out = Join-Path $root 'obj\target16'
$reports = Join-Path $root 'reports'
New-Item -ItemType Directory -Path $out,$reports -Force | Out-Null
$report = [System.Collections.Generic.List[string]]::new()
$report.Add("V16 target routing and authorization, UTC $([DateTime]::UtcNow.ToString('o'))")
$report.Add('All OS services, IRPs, process objects, and scan probes are in-memory doubles. No live kernel, latency, or concurrency validation.')
Push-Location -LiteralPath $root
try {
    $digests = @{}
    foreach ($path in 'src\EacGuard.cpp','src\target_guard.inl','src\eac_guard_ioctl.h',
                       'tests\target16.cpp','tests\Test-Target16.ps1') {
        $digests[$path] = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        $report.Add("SHA256 $($digests[$path])  $path")
    }
    $code = [IO.File]::ReadAllText((Join-Path $root 'src\EacGuard.cpp')).Replace("`r`n","`n")
    # Require each boundary to be unique. Do not silently switch to a matching declaration.
    function Get-TargetSourceBlock([string]$begin, [string]$end) {
        $first = $code.IndexOf($begin,[StringComparison]::Ordinal)
        if ($first -lt 0 -or $first -ne $code.LastIndexOf($begin,[StringComparison]::Ordinal)) {
            throw "Absent or ambiguous start: $begin"
        }
        $last = $code.IndexOf($end,$first+$begin.Length,[StringComparison]::Ordinal)
        if ($last -lt 0) { throw "Missing end for $begin" }
        return $code.Substring($first,$last-$first).TrimEnd()
    }
    $blocks = @(
        Get-TargetSourceBlock '#define EG_IOCTL_SCAN ' 'typedef enum _EG_LIFECYCLE_STATE'
        Get-TargetSourceBlock 'static VOID EgAuthSetReasonLocked(' 'static VOID EgLogInitFailure('
        '#include "target_guard.inl"'
        Get-TargetSourceBlock 'static VOID EgReleasePendingWork(' 'static VOID EgWaitForPendingWork('
        Get-TargetSourceBlock 'static VOID EgCompleteIrp(' 'static IO_WORKITEM_ROUTINE EgWorkItemRoutine;'
        Get-TargetSourceBlock 'VOID EgRunScan(EAC_SCAN_OUTPUT *Out,' '// ===================== eg_util.c'
        Get-TargetSourceBlock 'static VOID EgWorkItemRoutine(PDEVICE_OBJECT' 'static NTSTATUS EgQueueWork('
        Get-TargetSourceBlock 'static NTSTATUS EgQueueWork(' "`n}`n"
        '}'
        # Only retain common entry checks, unsupported legacy slots, PROTECT and SCAN.
        Get-TargetSourceBlock 'static NTSTATUS EgDispatchDeviceControlInner(' '    if (code == IOCTL_EAC_PING)'
        Get-TargetSourceBlock '    if (code == IOCTL_EAC_SCAN)' '    if (code == IOCTL_EAC_HWID)'
        Get-TargetSourceBlock '    EgCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);' 'extern "C" _Use_decl_annotations_ NTSTATUS DriverEntry('
        Get-TargetSourceBlock 'static OB_PREOP_CALLBACK_STATUS EgObPreOperation(' 'NTSTATUS EgInitObCallbacks(VOID) {'
    )
    [IO.File]::WriteAllText((Join-Path $out 'production.inl'), ($blocks -join "`n`n"))
    $report.Add("Extracted-source SHA256 $((Get-FileHash -LiteralPath (Join-Path $out 'production.inl')).Hash)")
    $log = & $env:ComSpec /d /c 'call "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" >nul && cl.exe /nologo /std:c++17 /utf-8 /EHsc /W4 /WX /O2 /MT /Isrc /Iobj\target16 /Fo:obj\target16\target16.obj /Fe:obj\target16\target16.exe tests\target16.cpp' 2>&1
    $rc = $LASTEXITCODE
    foreach ($line in $log) { $report.Add("$line") }
    if ($rc) { throw "MSVC returned $rc" }
    $report.Add('PASS MSVC x64 /std:c++17 /W4 /WX /O2')
    $result = & "$out\target16.exe" 2>&1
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
    $report | Set-Content -LiteralPath "$reports\target16.txt" -Encoding utf8
    $report | Write-Output
}

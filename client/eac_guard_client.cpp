// eac_guard_client.exe - user-mode controller for EacGuard.sys
#define _CRT_SECURE_NO_WARNINGS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")
#include <windows.h>
#include <winioctl.h>
#include <tbs.h>
#include <bcrypt.h>
#include <vector>
#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "bcrypt.lib")
#include <stdio.h>
#include <stdlib.h>
#include <wchar.h>
#include <string.h>
#include <fltUser.h>
#pragma comment(lib, "fltLib.lib")
#pragma comment(lib, "user32.lib")
#include "eac_guard_ioctl.h"
#include "process_client.hpp"

#ifndef WDA_NONE
#define WDA_NONE 0x00000000
#endif
#ifndef WDA_MONITOR
#define WDA_MONITOR 0x00000001
#endif
#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

static const wchar_t *kDevice = L"\\\\.\\EacGuard";

static const wchar_t *IdName(unsigned id) {
    switch (id) {
    case EacFindingInfo: return L"INFO";
    case EacFindingHiddenProcess: return L"HiddenProcess";
    case EacFindingThreadStartOutsideModule: return L"ThreadStartOutsideModule";
    case EacFindingSuspiciousModule: return L"SuspiciousModule";
    case EacFindingSuspiciousProcess: return L"SuspiciousProcess";
    case EacFindingOpenedHandle: return L"OpenedHandle";
    case EacFindingWorkingSetRwx: return L"WorkingSetRWX";
    case EacFindingProcessPeAnomaly: return L"ProcessPeAnomaly";
    case EacFindingDriverUnbacked: return L"DriverUnbacked";
    case EacFindingSuspiciousDriver: return L"SuspiciousDriver";
    case EacFindingDriverDispatchHook: return L"DriverDispatchHook";
    case EacFindingSsdtAnomaly: return L"SSDTAnomaly";
    case EacFindingKernelPatch: return L"KernelPatch";
    case EacFindingPhysicalMemoryHandle: return L"PhysicalMemoryHandle";
    case EacFindingTdlBigPool: return L"TDLBigPool";
    case EacFindingBannedPoolTag: return L"BannedPoolTag";
    case EacFindingHardwareBreakpoint: return L"HardwareBreakpoint";
    case EacFindingVmDetected: return L"VMDetected";
    case EacFindingDebuggerDetected: return L"DebuggerDetected";
    case EacFindingUnlinkedModule: return L"UnlinkedModule";
    case EacFindingRegistryTamper: return L"RegistryTamper";
    case EacFindingSelfIntegrity: return L"SelfIntegrity";
    case EacFindingPhysicalMemoryImage: return L"PhysicalMemoryImage";
    case EacFindingUnbackedKernelThread: return L"UnbackedKernelThread";
    case EacFindingRemoteThread: return L"RemoteThread";
    case EacFindingSuspiciousImage: return L"SuspiciousImage";
    case EacFindingFileTamper: return L"FileTamper";
    case EacFindingHalDispatchHook: return L"HalDispatchHook";
    case EacFindingKernelModuleTamper: return L"KernelModuleTamper";
    case EacFindingPciDevice: return L"PciDevice";
    case EacFindingBootConfig: return L"BootConfig";
    case EacFindingSecureBoot: return L"SecureBoot";
    case EacFindingTpm: return L"Tpm";
    case EacFindingScreenCaptureTool: return L"ScreenCaptureTool";
    case EacFindingScreenCaptureModule: return L"ScreenCaptureModule";
    case EacFindingDmaProtection: return L"DmaProtection";
    case EacFindingPcieAnomaly: return L"PcieAnomaly";
    case EacFindingDmaHelperDriver: return L"DmaHelperDriver";
    case EacFindingHardwareModuleIntegrity: return L"HardwareModuleIntegrity";
    case EacFindingEptTimingAnomaly: return L"EptTimingAnomaly";
    case EacFindingNmiThreadInconsistent: return L"NmiThreadInconsistent";
    case EacFindingNmiThreadAttached: return L"NmiThreadAttached";
    case EacFindingNmiStackUnbacked: return L"NmiStackUnbacked";
    case EacFindingStackBoundsAnomaly: return L"StackBoundsAnomaly";
    case EacFindingCidTableMissingThread: return L"CidTableMissingThread";
    case EacFindingDpcStackUnbacked: return L"DpcStackUnbacked";
    case EacFindingInstrumentationCallback: return L"InstrumentationCallback";
    case EacFindingVmReadProbe: return L"VmReadProbe";
    case EacFindingApcStackUnbacked: return L"ApcStackUnbacked";
    case EacFindingVmxCapability: return L"VmxCapability";
    case EacFindingHandleTableInconsistency: return L"HandleTableInconsistency";
    case EacFindingWin32kDxgInterface: return L"Win32kDxgInterface";
    case EacFindingDwmDxgiModule: return L"DwmDxgiModule";
    case EacFindingPageTableAnomaly: return L"PageTableAnomaly";
    case EacFindingExecutionLatency: return L"ExecutionLatency";
    default: return L"Unknown";
    }
}

static const wchar_t *SevName(unsigned s) {
    switch (s) {
    case EacSeverityInfo: return L"INFO";
    case EacSeverityLow: return L"LOW";
    case EacSeverityMedium: return L"MEDIUM";
    case EacSeverityHigh: return L"HIGH";
    default: return L"?";
    }
}

static const wchar_t *IdSource(unsigned id) {
    switch (id) {
    case EacFindingHiddenProcess: return L"hiddenprocess.c: FindHiddenProcess/Get512RunningProcessesFromThreads";
    case EacFindingThreadStartOutsideModule: return L"systemthread.c: ScanSystemThreads";
    case EacFindingSuspiciousModule: return L"suspiciousmodules.c: CheckForSuspiciousModules";
    case EacFindingSuspiciousProcess: return L"suspiciousmodules.c: CheckRunningPrograms";
    case EacFindingOpenedHandle: return L"handles.c: CheckOpenedHandles";
    case EacFindingWorkingSetRwx: return L"cheatpages.c: ScanProcessWorkingSet";
    case EacFindingProcessPeAnomaly: return L"process.c: CheckCurrentProcess/CopyProcessInformation";
    case EacFindingDriverUnbacked: return L"driver.c: CheckDriverObjects/IsDriverNotBackedByModule";
    case EacFindingSuspiciousDriver: return L"suspiciousmodules.c: CheckRunningPrograms (driver names)";
    case EacFindingDriverDispatchHook: return L"dispatchhook.c: CheckDriverDispatch";
    case EacFindingSsdtAnomaly: return L"servicetable.c: CheckServiceTable";
    case EacFindingKernelPatch: return L"kernelpatch.c: CheckForKernelPatches";
    case EacFindingPhysicalMemoryHandle: return L"physmem.c: CheckForPhysicalHandle";
    case EacFindingTdlBigPool: return L"tdl.c: CheckForTDL";
    case EacFindingBannedPoolTag: return L"pooltags.c: CheckForBannedPooltags";
    case EacFindingHardwareBreakpoint: return L"dr.c: CheckDebugRegisters";
    case EacFindingVmDetected: return L"vm.asm: CheckVM";
    case EacFindingDebuggerDetected: return L"systemthread.c/process.c debug indicators";
    case EacFindingUnlinkedModule: return L"suspiciousmodules.c + process.c module integrity";
    case EacFindingRegistryTamper: return L"ACE-BOOT: CmRegisterCallbackEx service registry guard";
    case EacFindingSelfIntegrity: return L"ACE-BASE: self-image SHA-256 + physical page check";
    case EacFindingPhysicalMemoryImage: return L"ACE-BASE/tdl: MmCopyMemory + MmMapIoSpace physical image scan";
    case EacFindingUnbackedKernelThread: return L"EAC systemthread.c: kernel thread start outside modules";
    case EacFindingRemoteThread: return L"BE thread notify: remote thread in protected process";
    case EacFindingSuspiciousImage: return L"BE PsSetLoadImageNotifyRoutine";
    case EacFindingFileTamper: return L"BE/ACE FltMgr file filter";
    case EacFindingHalDispatchHook: return L"ACE-BASE: HalDispatchTable hook check";
    case EacFindingKernelModuleTamper: return L"loaded driver header vs disk image";
    case EacFindingPciDevice: return L"ACE-CORE: PCI config space device inventory";
    case EacFindingBootConfig: return L"ACE-BOOT: boot options/MBR check";
    case EacFindingSecureBoot: return L"SystemSecureBootInformation 0x91 + SecureBoot State registry";
    case EacFindingTpm: return L"ACPI TPM2/TCPA firmware table";
    case EacFindingScreenCaptureTool: return L"EacGuard screen capture/recording tool process detection";
    case EacFindingScreenCaptureModule: return L"EacGuard image-notify capture module detection";
    case EacFindingDmaProtection: return L"EacGuard IOMMU/DMA protection and VBS/HVCI platform check";
    case EacFindingPcieAnomaly: return L"EacGuard PCIe configuration-space DMA forensics";
    case EacFindingDmaHelperDriver: return L"EacGuard loaded DMA helper driver detection";
    case EacFindingHardwareModuleIntegrity: return L"EacGuard ntoskrnl/ci/pci/ACPI/hal .text SHA-256 baseline integrity";
    case EacFindingEptTimingAnomaly: return L"EacGuard CPUID timing frequency / EPT hypervisor anomaly";
    case EacFindingNmiThreadInconsistent: return L"EacGuard NMI cross-processor thread object consistency validation";
    case EacFindingNmiThreadAttached: return L"EacGuard NMI thread attach state validation";
    case EacFindingNmiStackUnbacked: return L"EacGuard NMI kernel call-stack module provenance validation";
    case EacFindingStackBoundsAnomaly: return L"EacGuard current-thread stack pointer/bounds validation";
    case EacFindingCidTableMissingThread: return L"EacGuard thread RB-tree vs PspCidTable consistency validation";
    case EacFindingDpcStackUnbacked: return L"EacGuard DPC broadcast kernel stack provenance validation";
    case EacFindingInstrumentationCallback: return L"EacGuard process instrumentation callback detection";
    case EacFindingVmReadProbe: return L"EacGuard VMREAD non-faulting probe (VMM emulation)";
    case EacFindingApcStackUnbacked: return L"EacGuard APC target-thread kernel stack provenance validation";
    case EacFindingVmxCapability: return L"EacGuard VMX MSR capability / consistency probe";
    case EacFindingHandleTableInconsistency: return L"EacGuard ExEnumHandleTable direct handle-table consistency validation";
    case EacFindingWin32kDxgInterface: return L"EacGuard Win32kBase gDxgkInterface table validation";
    case EacFindingDwmDxgiModule: return L"EacGuard DWM/DXGI module-load event monitoring";
    case EacFindingPageTableAnomaly: return L"EacGuard page-table/physical-page/shadow-view consistency validation";
    case EacFindingExecutionLatency: return L"EacGuard execution-latency frequency anomaly";
    default: return L"eac_guard";
    }
}

static void PrintFinding(const EAC_FINDING *f) {
    wprintf(L"[%ls] %ls  id=%u pid=%u tid=%u aux=0x%x addr=0x%llx\n",
            SevName(f->Severity), IdName(f->Id), f->Id, f->Pid, f->ThreadId,
            f->Aux, f->Address);
    if (f->Name[0]) wprintf(L"    name   : %ls\n", f->Name);
    if (f->Detail[0]) wprintf(L"    detail : %ls\n", f->Detail);
    wprintf(L"    eac    : %ls\n", IdSource(f->Id));
}

static void JsonEscape(FILE *fp, const wchar_t *s) {
    const wchar_t *p;
    fputc('"', fp);
    for (p = s ? s : L""; *p; p++) {
        if (*p == L'"') fputs("\\\"", fp);
        else if (*p == L'\\') fputs("\\\\", fp);
        else if (*p == L'\n') fputs("\\n", fp);
        else if (*p == L'\r') fputs("\\r", fp);
        else if (*p == L'\t') fputs("\\t", fp);
        else if (*p < 32) fprintf(fp, "\\u%04x", (unsigned)*p);
        else {
            char mb[8];
            int n = WideCharToMultiByte(CP_UTF8, 0, p, 1, mb, sizeof(mb), NULL, NULL);
            if (n > 0) fwrite(mb, 1, n, fp);
        }
    }
    fputc('"', fp);
}

static int WriteScanJson(const wchar_t *path, const EAC_SCAN_OUTPUT *out) {
    FILE *fp = _wfopen(path, L"wb");
    unsigned i;
    if (!fp) { fwprintf(stderr, L"cannot write %ls\n", path); return 1; }
    fputs("{\n", fp);
    fprintf(fp, "  \"version\": \"0x%x\",\n", out->Version);
    fprintf(fp, "  \"target_pid\": %u,\n", out->TargetPid);
    fprintf(fp, "  \"flags\": %u,\n", out->Flags);
    fprintf(fp, "  \"timestamp\": %llu,\n", (unsigned long long)out->Timestamp);
    fprintf(fp, "  \"finding_count\": %u,\n", out->FindingCount);
    fputs("  \"findings\": [\n", fp);
    for (i = 0; i < out->FindingCount; i++) {
        const EAC_FINDING *f = &out->Findings[i];
        fputs("    {\"id\": ", fp);
        JsonEscape(fp, IdName(f->Id));
        fprintf(fp, ", \"id_num\": %u, \"severity\": ", f->Id);
        JsonEscape(fp, SevName(f->Severity));
        fprintf(fp, ", \"pid\": %u, \"tid\": %u, \"aux\": %u, \"address\": %llu, \"name\": ",
                f->Pid, f->ThreadId, f->Aux, f->Address);
        JsonEscape(fp, f->Name);
        fputs(", \"detail\": ", fp);
        JsonEscape(fp, f->Detail);
        fputs(", \"eac_source\": ", fp);
        JsonEscape(fp, IdSource(f->Id));
        fputs("}", fp);
        if (i + 1 < out->FindingCount) fputc(',', fp);
        fputc('\n', fp);
    }
    fputs("  ]\n}\n", fp);
    fclose(fp);
    return 0;
}

static const wchar_t *FilterOpName(unsigned op) {
    switch (op) {
    case 1: return L"open-write"; 
    case 2: return L"write";
    case 3: return L"setinfo";
    case 4: return L"driver-write-attempt";
    default: return L"other";
    }
}

static int DoFilter(void) {
    HANDLE port = NULL;
    HRESULT hr;
    EAC_FILTER_OUTPUT *out;
    DWORD bytes = 0;
    unsigned i;
    hr = FilterConnectCommunicationPort(EAC_FILTER_PORT_NAME, 0, NULL, 0, NULL, &port);
    if (FAILED(hr)) {
        fwprintf(stderr, L"filter port connect failed: 0x%08x (is EacGuard.sys (unified driver) running?)\n", (unsigned)hr);
        return 1;
    }
    out = (EAC_FILTER_OUTPUT *)calloc(1, sizeof(*out));
    if (!out) { CloseHandle(port); return 1; }
    hr = FilterSendMessage(port, NULL, 0, out, sizeof(*out), &bytes);
    if (FAILED(hr)) {
        fwprintf(stderr, L"filter query failed: 0x%08x\n", (unsigned)hr);
        free(out); CloseHandle(port);
        return 1;
    }
    if (out->Magic != EAC_FILTER_OUTPUT_MAGIC) {
        fwprintf(stderr, L"filter response magic mismatch: 0x%x\n", out->Magic);
        free(out); CloseHandle(port);
        return 1;
    }
    wprintf(L"=== EacGuard filter events=%u ===\n", out->Count);
    for (i = 0; i < out->Count && i < EAC_FILTER_MAX_EVENTS; i++) {
        wprintf(L"[%ls] pid=%u op=%ls blocked=%u name=%ls\n",
                out->Events[i].Blocked ? L"BLOCKED" : L"EVENT",
                out->Events[i].Pid, FilterOpName(out->Events[i].Operation),
                out->Events[i].Blocked, out->Events[i].Name);
    }
    free(out);
    CloseHandle(port);
    return 0;
}

static int QueryStatus(HANDLE h, EAC_STATUS_OUTPUT *st) {
    DWORD ret = 0;
    memset(st, 0, sizeof(*st));
    if (!DeviceIoControl(h, IOCTL_EAC_STATUS, NULL, 0, st, sizeof(*st), &ret, NULL))
        return 0;
    if (ret < sizeof(*st) || st->Magic != EAC_RESPONSE_MAGIC) return 0;
    return 1;
}

static const wchar_t *SelfResultName(unsigned v) {
    switch (v) {
    case EAC_SELF_RESULT_CONSISTENT: return L"CONSISTENT";
    case EAC_SELF_RESULT_MISMATCH: return L"MISMATCH";
    case EAC_SELF_RESULT_INCONCLUSIVE: return L"INCONCLUSIVE";
    case EAC_SELF_RESULT_NOT_CHECKED:
    default: return L"NOT_CHECKED";
    }
}

static const wchar_t *SelfMemoryName(unsigned v) {
    switch (v) {
    case EAC_SELF_MEM_CONSISTENT: return L"CONSISTENT";
    case EAC_SELF_MEM_MISMATCH: return L"MISMATCH";
    case EAC_SELF_MEM_UNCHECKED:
    default: return L"UNCHECKED";
    }
}

static const wchar_t *SelfPhysicalName(unsigned v) {
    switch (v) {
    case EAC_SELF_PHYS_CONSISTENT: return L"CONSISTENT";
    case EAC_SELF_PHYS_MISMATCH: return L"MISMATCH";
    case EAC_SELF_PHYS_INCOMPLETE: return L"INCOMPLETE";
    case EAC_SELF_PHYS_UNCHECKED:
    default: return L"UNCHECKED";
    }
}

static const wchar_t *SelfDiskName(unsigned v) {
    switch (v) {
    case EAC_SELF_DISK_CONSISTENT: return L"CONSISTENT";
    case EAC_SELF_DISK_MISMATCH: return L"MISMATCH";
    case EAC_SELF_DISK_READ_FAILED: return L"READ_FAILED";
    case EAC_SELF_DISK_VERSION_CHANGED: return L"VERSION_CHANGED";
    case EAC_SELF_DISK_NO_BASELINE: return L"NO_BASELINE";
    case EAC_SELF_DISK_VERSION_UNKNOWN: return L"VERSION_UNKNOWN";
    case EAC_SELF_DISK_UNCHECKED:
    default: return L"UNCHECKED";
    }
}

static const wchar_t *SelfBaselineName(unsigned v) {
    switch (v) {
    case EAC_SELF_BASELINE_OK: return L"OK";
    case EAC_SELF_BASELINE_NO_PATH: return L"NO_PATH";
    case EAC_SELF_BASELINE_HEADER_FAILED: return L"HEADER_FAILED";
    case EAC_SELF_BASELINE_NO_TEXT: return L"NO_TEXT";
    case EAC_SELF_BASELINE_VERSION_UNKNOWN: return L"VERSION_UNKNOWN";
    case EAC_SELF_BASELINE_UNCHECKED:
    default: return L"UNCHECKED";
    }
}

static void PrintStatus(const EAC_STATUS_OUTPUT *st) {
    const wchar_t *auth;
    unsigned int flags = st->AuthFlags;
    auth = (flags & EAC_AUTH_FLAG_REVOKED) ? L"REVOKED" :
           ((flags & EAC_AUTH_FLAG_PROTECTED) ? L"ACTIVE" : L"NONE");
    wprintf(L"driver: online (state=%u, version=0x%08x, capabilities=0x%08x)\n",
            st->DriverState, st->Version, st->Capabilities);
    wprintf(L"authorization: %ls (flags=0x%x, integrity_revoked=%ls)\n",
            auth, flags, (flags & EAC_AUTH_FLAG_REVOKED) ? L"yes" : L"no");
    wprintf(L"target: pid=%u auto_follow=%ls client_pid=%u pending_work=%u open_count=%u\n",
            st->ProtectedPid, (flags & EAC_AUTH_FLAG_AUTO_FOLLOW) ? L"on" : L"off",
            st->ClientPid, st->PendingWork, st->OpenCount);
    wprintf(L"last_reason: code=%u text=%ls\n", st->LastReasonCode,
            st->LastReason[0] ? st->LastReason : L"(none)");
    wprintf(L"self_integrity: completed=%ls result=%ls result_valid=%ls environment_skipped=%ls\n",
            st->SelfCheckCompleted ? L"yes" : L"no",
            SelfResultName(st->SelfOverallResult),
            st->SelfResultValid ? L"yes" : L"no",
            st->SelfEnvironmentSkipped ? L"yes" : L"no");
    wprintf(L"self_detail: memory=%ls physical=%ls disk=%ls baseline=%ls\n",
            SelfMemoryName(st->SelfMemoryState),
            SelfPhysicalName(st->SelfPhysicalState),
            SelfDiskName(st->SelfDiskState),
            SelfBaselineName(st->SelfBaselineState));
    if (st->SelfLastCheckTime) {
        ULARGE_INTEGER u;
        FILETIME ft, lft;
        SYSTEMTIME stime;
        u.QuadPart = st->SelfLastCheckTime;
        ft.dwLowDateTime = u.LowPart;
        ft.dwHighDateTime = u.HighPart;
        if (FileTimeToLocalFileTime(&ft, &lft) && FileTimeToSystemTime(&lft, &stime))
            wprintf(L"self_last_check: %04u-%02u-%02u %02u:%02u:%02u (local)\n",
                    stime.wYear, stime.wMonth, stime.wDay,
                    stime.wHour, stime.wMinute, stime.wSecond);
        else
            wprintf(L"self_last_check: 0x%016I64x\n", st->SelfLastCheckTime);
    } else {
        wprintf(L"self_last_check: (none)\n");
    }
}

static int DoStatus(HANDLE h) {
    EAC_STATUS_OUTPUT st;
    if (!QueryStatus(h, &st)) {
        fwprintf(stderr, L"status query failed: %lu\n", GetLastError());
        return 1;
    }
    PrintStatus(&st);
    {
        EAC_DMA_OUTPUT dma;
        DWORD ret = 0;
        memset(&dma, 0, sizeof(dma));
        if (DeviceIoControl(h, IOCTL_EAC_DMA_STATUS, NULL, 0, &dma, sizeof(dma), &ret, NULL) &&
            ret >= sizeof(dma) && dma.Magic == EAC_RESPONSE_MAGIC) {
            if (dma.LastCheckTime == 0) {
                wprintf(L"dma: no completed scan yet (run scan to populate DMA telemetry)\n");
                return 0;
            }
            wprintf(L"dma: risk=%u (%ls) protections_available=%ls in_use=%ls pcie_suspicious=%u\n",
                    dma.DmaRiskScore,
                    dma.DmaRiskScore >= 60 ? L"HIGH" : (dma.DmaRiskScore >= 30 ? L"MEDIUM" : L"LOW"),
                    dma.DmaProtectionsAvailable ? L"yes" : L"no",
                    dma.DmaProtectionsInUse ? L"yes" : L"no",
                    dma.SuspiciousPcieCount);
        } else {
            wprintf(L"dma: status unavailable (error %lu)\n", GetLastError());
        }
    }
    return 0;
}

static int DoProtect(HANDLE h, unsigned pid, unsigned flags) {
    EAC_PROTECT_INPUT in;
    EAC_PROTECT_OUTPUT out;
    DWORD ret = 0;
    memset(&in, 0, sizeof(in));
    memset(&out, 0, sizeof(out));
    in.Size = sizeof(in);
    in.Pid = pid;
    in.Magic = EAC_IOCTL_MAGIC;
    in.Flags = flags;
    if (!DeviceIoControl(h, IOCTL_EAC_PROTECT, &in, sizeof(in), &out, sizeof(out), &ret, NULL)) {
        DWORD err = GetLastError();
        EAC_STATUS_OUTPUT st;
        fwprintf(stderr, L"protect failed: %lu\n", err);
        if (QueryStatus(h, &st)) {
            PrintStatus(&st);
            if (st.AuthFlags & EAC_AUTH_FLAG_REVOKED)
                fwprintf(stderr, L"authorization is revoked for the driver lifetime; reload EacGuard.sys to clear it\n");
            else
                fwprintf(stderr, L"hint: Secure Boot must be enabled unless --allow-unsecure; --require-tpm also needs a TPM\n");
        } else {
            fwprintf(stderr, L"hint: Secure Boot must be enabled unless --allow-unsecure; --require-tpm also needs a TPM\n");
        }
        return 1;
    }
    if (ret != sizeof(out) || out.Size != sizeof(out) || out.Version != EAC_GUARD_VERSION ||
        out.Magic != EAC_RESPONSE_MAGIC ||
        ((pid || !(flags & EAC_PROTECT_FLAG_AUTO_FOLLOW)) && out.ProtectedPid != pid)) {
        fwprintf(stderr, L"protect response size, version, magic or PID mismatch\n");
        return 1;
    }
    if (!out.ProtectedPid) {
        wprintf((flags & EAC_PROTECT_FLAG_AUTO_FOLLOW)
                ? L"Waiting for a child of this controller. Pending follow ends at last close.\n"
                : L"Game protection cleared.\n");
        return 0;
    }
    wprintf(L"EacGuard protected PID: %u (handle-strip active, auto-follow=%s, secure-boot-enforcement=%s, require-tpm=%s)\n",
            out.ProtectedPid, (flags & EAC_PROTECT_FLAG_AUTO_FOLLOW) ? L"on" : L"off",
            (flags & EAC_PROTECT_FLAG_ALLOW_UNSECURE_BOOT) ? L"bypassed" : L"on",
            (flags & EAC_PROTECT_FLAG_REQUIRE_TPM) ? L"on" : L"off");
    return 0;
}

static int DoPing(HANDLE h) {
    EAC_PING_OUTPUT ping;
    DWORD ret = 0;
    memset(&ping, 0, sizeof(ping));
    if (!DeviceIoControl(h, IOCTL_EAC_PING, NULL, 0, &ping, sizeof(ping), &ret, NULL)) {
        fwprintf(stderr, L"ping failed: %lu\n", GetLastError());
        return 1;
    }
    if (ping.Reserved != EAC_RESPONSE_MAGIC) {
        fwprintf(stderr, L"ping response magic mismatch: 0x%x\n", ping.Reserved);
        return 1;
    }
    wprintf(L"EacGuard driver version 0x%x capabilities 0x%x\n", ping.Version, ping.Capabilities);
    return 0;
}

static int DoScan(HANDLE h, unsigned pid, unsigned flags, const wchar_t *jsonPath) {
    EAC_SCAN_INPUT in;
    EAC_SCAN_OUTPUT *out;
    DWORD ret = 0;
    unsigned i;
    memset(&in, 0, sizeof(in));
    in.Size = sizeof(in);
    in.TargetPid = pid;
    in.Flags = flags;
    in.Magic = EAC_IOCTL_MAGIC;
    out = (EAC_SCAN_OUTPUT *)calloc(1, sizeof(*out));
    if (!out) return 1;
    if (!DeviceIoControl(h, IOCTL_EAC_SCAN, &in, sizeof(in), out, sizeof(*out), &ret, NULL)) {
        fwprintf(stderr, L"scan failed: %lu\n", GetLastError());
        free(out);
        return 1;
    }
    if (out->Reserved != EAC_RESPONSE_MAGIC) {
        fwprintf(stderr, L"scan response magic mismatch: 0x%x\n", out->Reserved);
        free(out);
        return 1;
    }
    wprintf(L"=== EacGuard scan targetPID=%u flags=0x%x findings=%u ===\n",
            out->TargetPid, out->Flags, out->FindingCount);
    for (i = 0; i < out->FindingCount; i++) PrintFinding(&out->Findings[i]);
    if (jsonPath) WriteScanJson(jsonPath, out);
    free(out);
    return 0;
}

typedef struct _TpmInfoState {
    int tbs_available;
    int has_caps;
    int has_id;
    wchar_t manufacturer[16];
    wchar_t vendor[64];
    wchar_t firmware[32];
    wchar_t id_source[32];
    unsigned char id_hash[32];
} TpmInfoState;

static unsigned TpmBe32(const unsigned char *p) {
    return ((unsigned)p[0] << 24) | ((unsigned)p[1] << 16) | ((unsigned)p[2] << 8) | p[3];
}
static unsigned TpmBe16(const unsigned char *p) {
    return ((unsigned)p[0] << 8) | p[1];
}
static void TpmPutBe16(std::vector<unsigned char> &v, unsigned x) {
    v.push_back((unsigned char)(x >> 8));
    v.push_back((unsigned char)x);
}
static void TpmPutBe32(std::vector<unsigned char> &v, unsigned x) {
    v.push_back((unsigned char)(x >> 24));
    v.push_back((unsigned char)(x >> 16));
    v.push_back((unsigned char)(x >> 8));
    v.push_back((unsigned char)x);
}

static bool Sha256Bytes(const unsigned char *data, size_t len, unsigned char out[32]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    PUCHAR obj = NULL;
    DWORD objLen = 0, cb = 0;
    NTSTATUS st;
    st = BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0);
    if (st < 0) return false;
    st = BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&objLen, sizeof(objLen), &cb, 0);
    if (st >= 0 && objLen > 0) {
        obj = (PUCHAR)malloc(objLen);
        if (obj && BCryptCreateHash(alg, &hash, obj, objLen, NULL, 0, 0) >= 0) {
            if (BCryptHashData(hash, (PUCHAR)data, (ULONG)len, 0) >= 0)
                st = BCryptFinishHash(hash, out, 32, 0);
            else
                st = -1;
            BCryptDestroyHash(hash);
        } else {
            st = -1;
        }
    } else {
        st = -1;
    }
    if (obj) free(obj);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st >= 0;
}

static bool TpmSubmit(TBS_HCONTEXT ctx, const std::vector<unsigned char> &cmd, std::vector<unsigned char> &resp) {
    UINT32 len;
    TBS_RESULT r;
    resp.assign(8192, 0);
    len = (UINT32)resp.size();
    r = Tbsip_Submit_Command(ctx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                             cmd.data(), (UINT32)cmd.size(), resp.data(), &len);
    if (r != TBS_SUCCESS || len < 10 || len > resp.size()) return false;
    if (TpmBe32(resp.data() + 6) != 0) return false;
    resp.resize(len);
    return true;
}

static bool TpmGetCapability(TBS_HCONTEXT ctx, TpmInfoState *info) {
    std::vector<unsigned char> cmd = { 0x80, 0x01, 0, 0, 0, 22, 0, 0, 0x01, 0x7A,
                                       0, 0, 0, 6, 0, 0, 0x01, 0x05, 0, 0, 0, 8 };
    std::vector<unsigned char> resp;
    unsigned cap, count, i;
    char mfg[5] = { 0, 0, 0, 0, 0 };
    int have_mfg = 0, have_fw1 = 0, have_fw2 = 0;
    unsigned fw1 = 0, fw2 = 0;
    size_t vpos = 0;
    if (!TpmSubmit(ctx, cmd, resp)) return false;
    if (resp.size() < 19) return false;
    cap = TpmBe32(resp.data() + 11);
    count = TpmBe32(resp.data() + 15);
    if (cap != 6) return false;
    if (count > 16) count = 16;
    for (i = 0; i < count; i++) {
        size_t off = 19 + (size_t)i * 8;
        unsigned prop, val;
        if (off + 8 > resp.size()) break;
        prop = TpmBe32(resp.data() + off);
        val = TpmBe32(resp.data() + off + 4);
        if (prop == 0x105) {
            mfg[0] = (char)(val >> 24); mfg[1] = (char)(val >> 16);
            mfg[2] = (char)(val >> 8); mfg[3] = (char)val;
            have_mfg = 1;
        } else if (prop >= 0x106 && prop <= 0x109) {
            char chunk[4];
            int k;
            chunk[0] = (char)(val >> 24); chunk[1] = (char)(val >> 16);
            chunk[2] = (char)(val >> 8); chunk[3] = (char)val;
            for (k = 0; k < 4 && vpos + 1 < 64; k++) {
                if (chunk[k] == 0) break;
                info->vendor[vpos++] = (wchar_t)(unsigned char)chunk[k];
            }
            info->vendor[vpos] = 0;
        } else if (prop == 0x10A) { fw1 = val; have_fw1 = 1; }
        else if (prop == 0x10B) { fw2 = val; have_fw2 = 1; }
    }
    if (have_mfg) {
        unsigned k;
        for (k = 0; k < 4; k++) info->manufacturer[k] = (wchar_t)(unsigned char)mfg[k];
        info->manufacturer[4] = 0;
    }
    if (have_fw1 || have_fw2)
        swprintf(info->firmware, 32, L"%08X.%08X", fw1, fw2);
    info->has_caps = 1;
    return true;
}

static bool TpmReadPublicHash(TBS_HCONTEXT ctx, unsigned handle, unsigned char hash[32]) {
    std::vector<unsigned char> cmd = { 0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x73 };
    std::vector<unsigned char> resp;
    unsigned outSize;
    TpmPutBe32(cmd, handle);
    if (!TpmSubmit(ctx, cmd, resp)) return false;
    if (resp.size() < 12) return false;
    outSize = TpmBe16(resp.data() + 10);
    if (outSize == 0 || 12 + (size_t)outSize > resp.size()) return false;
    return Sha256Bytes(resp.data() + 12, outSize, hash);
}

static bool TpmReadNvDataSize(TBS_HCONTEXT ctx, unsigned index, unsigned *dataSize) {
    std::vector<unsigned char> cmd = { 0x80, 0x01, 0, 0, 0, 12, 0, 0, 0x01, 0x69 };
    std::vector<unsigned char> resp;
    unsigned nvPubSize, policySize;
    size_t base, dataOff;
    TpmPutBe32(cmd, index);
    if (!TpmSubmit(ctx, cmd, resp)) return false;
    if (resp.size() < 14) return false;
    nvPubSize = TpmBe16(resp.data() + 10);
    base = 12;
    if (nvPubSize < 14 || base + nvPubSize > resp.size()) return false;
    policySize = TpmBe16(resp.data() + base + 10);
    dataOff = base + 12 + policySize;
    if (dataOff + 2 > resp.size()) return false;
    *dataSize = TpmBe16(resp.data() + dataOff);
    return true;
}

static bool TpmReadNvBytes(TBS_HCONTEXT ctx, unsigned index, unsigned size, std::vector<unsigned char> &out) {
    unsigned off;
    if (size == 0 || size > 8192) return false;
    out.clear();
    out.reserve(size);
    for (off = 0; off < size; ) {
        unsigned chunk = size - off;
        std::vector<unsigned char> cmd = { 0x80, 0x02, 0, 0, 0, 0x23, 0, 0, 0x01, 0x4E };
        std::vector<unsigned char> resp;
        unsigned got;
        if (chunk > 512) chunk = 512;
        TpmPutBe32(cmd, index);
        TpmPutBe32(cmd, index);
        TpmPutBe32(cmd, 9);
        TpmPutBe32(cmd, 0x40000009); // TPM_RS_PW
        TpmPutBe16(cmd, 0);
        cmd.push_back(0);
        TpmPutBe16(cmd, 0);
        TpmPutBe16(cmd, off);
        TpmPutBe16(cmd, chunk);
        if (!TpmSubmit(ctx, cmd, resp)) return false;
        if (resp.size() < 12) return false;
        got = TpmBe16(resp.data() + 10);
        if (got == 0 || got > chunk || 12 + (size_t)got > resp.size()) return false;
        out.insert(out.end(), resp.begin() + 12, resp.begin() + 12 + got);
        off += got;
        if (got < chunk) break;
    }
    return out.size() == size;
}

static bool TpmReadEkCertHash(TBS_HCONTEXT ctx, TpmInfoState *info) {
    static const unsigned indices[] = { 0x01C00002, 0x01C0000A, 0x01C00012, 0x01C00014 };
    unsigned i;
    for (i = 0; i < (unsigned)(sizeof(indices) / sizeof(indices[0])); i++) {
        unsigned size = 0;
        std::vector<unsigned char> cert;
        if (!TpmReadNvDataSize(ctx, indices[i], &size)) continue;
        if (size == 0 || size > 8192) continue;
        if (!TpmReadNvBytes(ctx, indices[i], size, cert)) continue;
        if (cert.size() != size) continue;
        if (!Sha256Bytes(cert.data(), cert.size(), info->id_hash)) continue;
        swprintf(info->id_source, 32, L"ek-cert-%08X", indices[i]);
        info->has_id = 1;
        return true;
    }
    return false;
}

static bool TpmReadSrkHash(TBS_HCONTEXT ctx, TpmInfoState *info) {
    static const unsigned handles[] = { 0x81000001, 0x81000009 };
    unsigned i;
    for (i = 0; i < (unsigned)(sizeof(handles) / sizeof(handles[0])); i++) {
        if (TpmReadPublicHash(ctx, handles[i], info->id_hash)) {
            swprintf(info->id_source, 32, L"srk-%08X", handles[i]);
            info->has_id = 1;
            return true;
        }
    }
    return false;
}

static void CollectTpmInfo(TpmInfoState *info) {
    TBS_CONTEXT_PARAMS2 params;
    TBS_HCONTEXT ctx = NULL;
    TBS_RESULT r;
    memset(info, 0, sizeof(*info));
    memset(&params, 0, sizeof(params));
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.includeTpm20 = 1;
    r = Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&params, &ctx);
    if (r != TBS_SUCCESS || !ctx) { info->tbs_available = 0; return; }
    info->tbs_available = 1;
    TpmGetCapability(ctx, info);
    if (!TpmReadEkCertHash(ctx, info)) TpmReadSrkHash(ctx, info);
    Tbsip_Context_Close(ctx);
}

static void BytesToHexW(const unsigned char *in, unsigned n, wchar_t *out) {
    static const wchar_t *hex = L"0123456789abcdef";
    unsigned i;
    for (i = 0; i < n; i++) {
        out[i * 2] = hex[(in[i] >> 4) & 15];
        out[i * 2 + 1] = hex[in[i] & 15];
    }
    out[n * 2] = 0;
}

static unsigned long long Fnv1a64Raw(unsigned long long h, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static ULONG GetMacStrings(wchar_t macs[8][32]) {
    ULONG size = 0;
    PIP_ADAPTER_INFO info = NULL;
    ULONG count = 0;
    if (GetAdaptersInfo(NULL, &size) != ERROR_BUFFER_OVERFLOW || size == 0) return 0;
    info = (PIP_ADAPTER_INFO)malloc(size);
    if (!info) return 0;
    if (GetAdaptersInfo(info, &size) == NO_ERROR) {
        PIP_ADAPTER_INFO a;
        for (a = info; a && count < 8; a = a->Next) {
            if (a->AddressLength != 6) continue;
            if (a->Address[0] == 0 && a->Address[1] == 0 && a->Address[2] == 0 &&
                a->Address[3] == 0 && a->Address[4] == 0 && a->Address[5] == 0) continue;
            swprintf(macs[count], 32, L"%02X-%02X-%02X-%02X-%02X-%02X",
                     a->Address[0], a->Address[1], a->Address[2],
                     a->Address[3], a->Address[4], a->Address[5]);
            count++;
        }
    }
    free(info);
    return count;
}

static int DoHwid(HANDLE h, const wchar_t *jsonPath) {
    EAC_HWID_OUTPUT *out = (EAC_HWID_OUTPUT *)calloc(1, sizeof(*out));
    DWORD ret = 0;
    if (!out) return 1;
    if (!DeviceIoControl(h, IOCTL_EAC_HWID, NULL, 0, out, sizeof(*out), &ret, NULL)) {
        fwprintf(stderr, L"hwid failed: %lu\n", GetLastError());
        free(out);
        return 1;
    }
    if (out->Reserved != EAC_RESPONSE_MAGIC) {
        fwprintf(stderr, L"hwid response magic mismatch: 0x%x\n", out->Reserved);
        free(out);
        return 1;
    }
    wprintf(L"HWID fingerprint : %016llx\n", out->Fingerprint);
    wprintf(L"MachineGuid      : %ls\n", out->MachineGuid);
    wprintf(L"ComputerName     : %ls\n", out->ComputerName);
    wprintf(L"CPU vendor/brand : %ls / %ls\n", out->CpuVendor, out->CpuBrand);
    wprintf(L"BIOS             : %ls %ls %ls\n", out->BiosVendor, out->BiosVersion, out->BiosDate);
    wprintf(L"System           : %ls / %ls\n", out->SystemManufacturer, out->SystemProduct);
    wprintf(L"Board            : %ls / %ls\n", out->BoardManufacturer, out->BoardProduct);
    wprintf(L"Volume serial    : 0x%08x\n", out->VolumeSerial);
    wprintf(L"Disk serial      : %ls\n", out->DiskSerial);
    {
        TpmInfoState tpm;
        wchar_t tpmIdHex[65] = { 0 };
        wchar_t tpmBoundHex[32] = { 0 };
        CollectTpmInfo(&tpm);
        if (tpm.has_id) {
            BytesToHexW(tpm.id_hash, 32, tpmIdHex);
            {
                unsigned long long boundValue = 1469598103934665603ULL;
                boundValue = Fnv1a64Raw(boundValue, &out->Fingerprint, sizeof(out->Fingerprint));
                boundValue = Fnv1a64Raw(boundValue, tpm.id_hash, sizeof(tpm.id_hash));
                swprintf(tpmBoundHex, 32, L"%016llx", boundValue);
            }
        }
        wprintf(L"Secure Boot      : %ls (capable=%u)\n",
                out->SecureBootEnabled ? L"enabled" : L"disabled", out->SecureBootCapable);
        wprintf(L"TPM (ACPI)       : %ls version=%u startMethod=%u flags=0x%x controlArea=0x%llX\n",
                out->TpmPresent ? L"present" : L"absent", out->TpmVersion,
                out->TpmStartMethod, out->TpmFlags, out->TpmControlArea);
        wprintf(L"TPM TBS          : %ls\n", tpm.tbs_available ? L"available" : L"unavailable");
        if (tpm.has_caps) {
            wprintf(L"TPM manufacturer : %ls\n", tpm.manufacturer);
            wprintf(L"TPM vendor       : %ls\n", tpm.vendor);
            wprintf(L"TPM firmware     : %ls\n", tpm.firmware);
        }
        if (tpm.has_id) {
            wprintf(L"TPM ID source    : %ls\n", tpm.id_source);
            wprintf(L"TPM ID SHA-256   : %ls\n", tpmIdHex);
            wprintf(L"TPM-bound HWID   : %ls\n", tpmBoundHex);
        } else {
            wprintf(L"TPM ID           : unavailable (TBS %ls)\n",
                    tpm.tbs_available ? L"denied these commands" : L"context unavailable; run elevated");
        }
        if (jsonPath) {
            FILE *fp = _wfopen(jsonPath, L"wb");
            if (fp) {
                fprintf(fp, "{\"fingerprint\":\"%016llx\",\"volume_serial\":\"0x%08x\",\"machine_guid\":",
                        out->Fingerprint, out->VolumeSerial);
                JsonEscape(fp, out->MachineGuid);
                fputs(",\"computer_name\":", fp);
                JsonEscape(fp, out->ComputerName);
                fputs(",\"cpu_vendor\":", fp);
                JsonEscape(fp, out->CpuVendor);
                fputs(",\"cpu_brand\":", fp);
                JsonEscape(fp, out->CpuBrand);
                fputs(",\"bios_vendor\":", fp);
                JsonEscape(fp, out->BiosVendor);
                fputs(",\"bios_version\":", fp);
                JsonEscape(fp, out->BiosVersion);
                fputs(",\"bios_date\":", fp);
                JsonEscape(fp, out->BiosDate);
                fputs(",\"system_manufacturer\":", fp);
                JsonEscape(fp, out->SystemManufacturer);
                fputs(",\"system_product\":", fp);
                JsonEscape(fp, out->SystemProduct);
                fputs(",\"board_manufacturer\":", fp);
                JsonEscape(fp, out->BoardManufacturer);
                fputs(",\"board_product\":", fp);
                JsonEscape(fp, out->BoardProduct);
                fputs(",\"disk_serial\":", fp);
                JsonEscape(fp, out->DiskSerial);
                {
                    wchar_t macs[8][32];
                    ULONG mc = GetMacStrings(macs);
                    ULONG mi;
                    fputs(",\"mac_addresses\":[", fp);
                    for (mi = 0; mi < mc; mi++) {
                        if (mi) fputc(',', fp);
                        JsonEscape(fp, macs[mi]);
                    }
                    fputc(']', fp);
                }
                fputs(",\"secure_boot_enabled\":", fp);
                fprintf(fp, "%u", out->SecureBootEnabled);
                fputs(",\"secure_boot_capable\":", fp);
                fprintf(fp, "%u", out->SecureBootCapable);
                fputs(",\"tpm_present\":", fp);
                fprintf(fp, "%u", out->TpmPresent);
                fputs(",\"tpm_version\":", fp);
                fprintf(fp, "%u", out->TpmVersion);
                fputs(",\"tpm_start_method\":", fp);
                fprintf(fp, "%u", out->TpmStartMethod);
                fputs(",\"tpm_acpi_flags\":", fp);
                fprintf(fp, "\"%x\"", out->TpmFlags);
                fputs(",\"tpm_control_area\":", fp);
                fprintf(fp, "\"%llx\"", out->TpmControlArea);
                fputs(",\"tpm_tbs_available\":", fp);
                fprintf(fp, "%u", (unsigned)tpm.tbs_available);
                fputs(",\"tpm_has_caps\":", fp);
                fprintf(fp, "%u", (unsigned)tpm.has_caps);
                fputs(",\"tpm_manufacturer\":", fp);
                JsonEscape(fp, tpm.manufacturer);
                fputs(",\"tpm_vendor\":", fp);
                JsonEscape(fp, tpm.vendor);
                fputs(",\"tpm_firmware\":", fp);
                JsonEscape(fp, tpm.firmware);
                fputs(",\"tpm_id_source\":", fp);
                JsonEscape(fp, tpm.id_source);
                fputs(",\"tpm_id_sha256\":", fp);
                JsonEscape(fp, tpmIdHex);
                fputs(",\"tpm_bound_hwid\":", fp);
                JsonEscape(fp, tpmBoundHex);
                fputs("}\n", fp);
                fclose(fp);
            }
        }
    }
    free(out);
    return 0;
}
static int DoProcessList(HANDLE h) {
    EAC_PROCESS_LIST_OUTPUT *out = (EAC_PROCESS_LIST_OUTPUT *)calloc(1, sizeof(*out));
    EAC_PROCESS_LIST_INPUT in;
    unsigned int start = 0, total = 0;
    int pages = 0;
    if (!out) return 1;
    for (;;) {
        DWORD ret = 0;
        memset(&in, 0, sizeof(in));
        in.Size = sizeof(in);
        in.Magic = EAC_IOCTL_MAGIC;
        in.Version = EAC_GUARD_VERSION;
        in.StartIndex = start;
        in.MaxCount = EAC_MAX_PROCESS_ENTRIES;
        if (!DeviceIoControl(h, IOCTL_EAC_PROCESS_LIST, &in, sizeof(in),
                             out, sizeof(*out), &ret, NULL)) {
            fwprintf(stderr, L"process list query failed: %lu\n", GetLastError());
            free(out);
            return 1;
        }
        if (ret < sizeof(*out) || out->Magic != EAC_RESPONSE_MAGIC) {
            fwprintf(stderr, L"process list returned invalid response\n");
            free(out);
            return 1;
        }
        if ((int)out->Status < 0) {
            fwprintf(stderr, L"process list status=0x%08x\n", out->Status);
            free(out);
            return 1;
        }
        if (pages == 0) wprintf(L"processes: total=%u\n", out->TotalCount);
        for (unsigned int i = 0; i < out->Count; i++) {
            const EAC_PROCESS_INFO *e = &out->Entries[i];
            wprintf(L"  pid=%5u ppid=%5u threads=%3u handles=%4u created=0x%016llx name=%ls\n",
                    e->Pid, e->Ppid, e->Threads, e->Handles, e->CreateTime,
                    e->Name[0] ? e->Name : L"(unknown)");
        }
        total = out->TotalCount;
        start += out->Count;
        pages++;
        if (out->Count == 0 || start >= total || pages > 4096) break;
    }
    free(out);
    return 0;
}

static int DoModuleList(HANDLE h) {
    EAC_MODULE_LIST_OUTPUT *out = (EAC_MODULE_LIST_OUTPUT *)calloc(1, sizeof(*out));
    EAC_MODULE_LIST_INPUT in;
    unsigned int start = 0, total = 0;
    int pages = 0;
    if (!out) return 1;
    for (;;) {
        DWORD ret = 0;
        memset(&in, 0, sizeof(in));
        in.Size = sizeof(in);
        in.Magic = EAC_IOCTL_MAGIC;
        in.Version = EAC_GUARD_VERSION;
        in.StartIndex = start;
        in.MaxCount = EAC_MAX_KERNEL_MODULE_ENTRIES;
        if (!DeviceIoControl(h, IOCTL_EAC_MODULE_LIST, &in, sizeof(in),
                             out, sizeof(*out), &ret, NULL)) {
            fwprintf(stderr, L"module list query failed: %lu\n", GetLastError());
            free(out);
            return 1;
        }
        if (ret < sizeof(*out) || out->Magic != EAC_RESPONSE_MAGIC) {
            fwprintf(stderr, L"module list returned invalid response\n");
            free(out);
            return 1;
        }
        if ((int)out->Status < 0) {
            fwprintf(stderr, L"module list status=0x%08x\n", out->Status);
            free(out);
            return 1;
        }
        if (pages == 0) wprintf(L"kernel modules: total=%u\n", out->TotalCount);
        for (unsigned int i = 0; i < out->Count; i++) {
            const EAC_MODULE_INFO *e = &out->Entries[i];
            wprintf(L"  base=0x%016llx size=0x%x name=%ls path=%ls\n",
                    e->Base, e->Size, e->Name[0] ? e->Name : L"(unknown)",
                    e->Path[0] ? e->Path : L"(unknown)");
        }
        total = out->TotalCount;
        start += out->Count;
        pages++;
        if (out->Count == 0 || start >= total || pages > 4096) break;
    }
    free(out);
    return 0;
}

static int DoProcessModules(HANDLE h, unsigned int pid) {
    EAC_PROCESS_MODULES_OUTPUT *out =
        (EAC_PROCESS_MODULES_OUTPUT *)calloc(1, sizeof(*out));
    EAC_PROCESS_MODULES_INPUT in;
    DWORD ret = 0;
    if (!out) return 1;
    memset(&in, 0, sizeof(in));
    in.Size = sizeof(in);
    in.Magic = EAC_IOCTL_MAGIC;
    in.Version = EAC_GUARD_VERSION;
    in.Pid = pid;
    in.MaxCount = EAC_MAX_PROCESS_MODULE_ENTRIES;
    if (!DeviceIoControl(h, IOCTL_EAC_PROCESS_MODULES, &in, sizeof(in),
                         out, sizeof(*out), &ret, NULL)) {
        fwprintf(stderr, L"process modules query failed: %lu\n", GetLastError());
        free(out);
        return 1;
    }
    if (ret < sizeof(*out) || out->Magic != EAC_RESPONSE_MAGIC) {
        fwprintf(stderr, L"process modules returned invalid response\n");
        free(out);
        return 1;
    }
    if ((int)out->Status < 0) {
        fwprintf(stderr, L"process modules pid=%u status=0x%08x\n", pid, out->Status);
        free(out);
        return 1;
    }
    wprintf(L"process modules: pid=%u count=%u\n", out->Pid, out->Count);
    for (unsigned int i = 0; i < out->Count; i++) {
        const EAC_MODULE_INFO *e = &out->Entries[i];
        wprintf(L"  base=0x%016llx size=0x%x name=%ls path=%ls\n",
                e->Base, e->Size, e->Name[0] ? e->Name : L"(unknown)",
                e->Path[0] ? e->Path : L"(unknown)");
    }
    free(out);
    return 0;
}

static int DoProcessThreads(HANDLE h, unsigned int pid) {
    EAC_THREAD_LIST_OUTPUT *out = (EAC_THREAD_LIST_OUTPUT *)calloc(1, sizeof(*out));
    EAC_THREAD_LIST_INPUT in;
    DWORD ret = 0;
    if (!out) return 1;
    memset(&in, 0, sizeof(in));
    in.Size = sizeof(in);
    in.Magic = EAC_IOCTL_MAGIC;
    in.Version = EAC_GUARD_VERSION;
    in.Pid = pid;
    in.MaxCount = EAC_MAX_THREAD_ENTRIES;
    if (!DeviceIoControl(h, IOCTL_EAC_PROCESS_THREADS, &in, sizeof(in),
                         out, sizeof(*out), &ret, NULL)) {
        fwprintf(stderr, L"process thread query failed: %lu\n", GetLastError());
        free(out);
        return 1;
    }
    if (ret < sizeof(*out) || out->Magic != EAC_RESPONSE_MAGIC) {
        fwprintf(stderr, L"process thread query returned invalid response\n");
        free(out);
        return 1;
    }
    if ((int)out->Status < 0) {
        fwprintf(stderr, L"process thread query pid=%u status=0x%08x\n", pid, out->Status);
        free(out);
        return 1;
    }
    wprintf(L"process threads: pid=%u count=%u\n", out->Pid, out->Count);
    for (unsigned int i = 0; i < out->Count; i++) {
        wprintf(L"  tid=%u\n", out->Entries[i].Tid);
    }
    free(out);
    return 0;
}

struct ScreenScanState {
    unsigned int total;
    unsigned int printed;
    unsigned int truncated;
};

static BOOL CALLBACK ScreenWindowProc(HWND hwnd, LPARAM lParam) {
    ScreenScanState *state = (ScreenScanState *)lParam;
    DWORD affinity = 0, pid = 0;
    WCHAR title[256];
    WCHAR cls[128];
    WCHAR process[MAX_PATH];
    if (!state) return TRUE;
    if (!GetWindowDisplayAffinity(hwnd, &affinity) || affinity == WDA_NONE) return TRUE;
    state->total++;
    if (state->printed >= 64) {
        if (!state->truncated) {
            wprintf(L"  ... more than 64 display-affinity windows; output truncated\n");
            state->truncated = 1;
        }
        return TRUE;
    }
    title[0] = 0;
    cls[0] = 0;
    process[0] = 0;
    GetWindowThreadProcessId(hwnd, &pid);
    GetWindowTextW(hwnd, title, RTL_NUMBER_OF(title));
    GetClassNameW(hwnd, cls, RTL_NUMBER_OF(cls));
    if (pid) {
        HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hp) {
            DWORD chars = RTL_NUMBER_OF(process);
            QueryFullProcessImageNameW(hp, 0, process, &chars);
            CloseHandle(hp);
        }
    }
    {
        const wchar_t *aff = affinity == WDA_EXCLUDEFROMCAPTURE ? L"WDA_EXCLUDEFROMCAPTURE" :
                             affinity == WDA_MONITOR ? L"WDA_MONITOR" : L"WDA_OTHER";
        wprintf(L"  hwnd=0x%p pid=%u affinity=0x%x(%ls) title=\"%ls\" class=\"%ls\" process=\"%ls\"\n",
                (void *)hwnd, pid, affinity, aff,
                title[0] ? title : L"", cls[0] ? cls : L"",
                process[0] ? process : L"(unknown)");
    }
    state->printed++;
    return TRUE;
}

static int DoScreen(HANDLE h) {
    EAC_CAPTURE_OUTPUT *cap = (EAC_CAPTURE_OUTPUT *)calloc(1, sizeof(*cap));
    DWORD ret = 0;
    int rc = 0;
    ScreenScanState scan;
    if (!cap) return 1;
    if (!DeviceIoControl(h, IOCTL_EAC_CAPTURE_STATUS, NULL, 0,
                         cap, sizeof(*cap), &ret, NULL)) {
        fwprintf(stderr, L"capture status query failed: %lu\n", GetLastError());
        rc = 1;
    } else if (ret < sizeof(*cap) || cap->Magic != EAC_RESPONSE_MAGIC ||
               (int)cap->Status < 0) {
        fwprintf(stderr, L"capture status returned invalid response (status=0x%08x)\n",
                 cap->Status);
        rc = 1;
    } else {
        unsigned int i;
        wprintf(L"screen_capture: running=%u recent_events=%u dropped=%u flags=0x%x protected_pid=%u\n",
                cap->RunningCount, cap->EventCount, cap->DroppedEvents,
                cap->Flags, cap->ProtectedPid);
        if (cap->Flags & EAC_CAPTURE_FLAG_RUNNING_TRUNCATED)
            wprintf(L"  running capture tools are truncated at %u entries\n", EAC_CAPTURE_MAX_RUNNING);
        for (i = 0; i < cap->RunningCount; i++) {
            const EAC_CAPTURE_INFO *e = &cap->Running[i];
            wprintf(L"  running_tool: pid=%u name=%ls\n", e->Pid, e->Name);
        }
        if (cap->EventCount == 0) {
            wprintf(L"  recent_events: (none)\n");
        }
        for (i = 0; i < cap->EventCount; i++) {
            const EAC_CAPTURE_INFO *e = &cap->Events[i];
            const wchar_t *kind = e->Kind == EAC_CAPTURE_KIND_MODULE ? L"module" :
                                  (e->Kind == EAC_CAPTURE_KIND_PROCESS ? L"process" : L"other");
            wprintf(L"  event: kind=%ls pid=%u name=%ls time=0x%016llx\n",
                    kind, e->Pid, e->Name, e->Timestamp);
        }
    }
    free(cap);

    memset(&scan, 0, sizeof(scan));
    wprintf(L"anti-screenshot windows (GetWindowDisplayAffinity != WDA_NONE):\n");
    EnumWindows(ScreenWindowProc, (LPARAM)&scan);
    wprintf(L"anti-screenshot windows: matched=%u displayed=%u\n",
            scan.total, scan.printed);
    return rc;
}

static int DoDmaStatus(HANDLE h) {
    EAC_DMA_OUTPUT *out = (EAC_DMA_OUTPUT *)calloc(1, sizeof(*out));
    DWORD ret = 0;
    if (!out) return 1;
    if (!DeviceIoControl(h, IOCTL_EAC_DMA_STATUS, NULL, 0,
                         out, sizeof(*out), &ret, NULL)) {
        fwprintf(stderr, L"dma status query failed: %lu\n", GetLastError());
        free(out);
        return 1;
    }
    if (ret < sizeof(*out) || out->Magic != EAC_RESPONSE_MAGIC || (int)out->Status < 0) {
        fwprintf(stderr, L"dma status returned invalid response (status=0x%08x)\n", out->Status);
        free(out);
        return 1;
    }
    if (out->LastCheckTime == 0) {
        wprintf(L"dma: no completed scan yet (run scan to populate DMA telemetry)\n");
    }
    wprintf(L"dma_protection: available=%ls in_use=%ls vbs=%ls hvci=%ls secure_boot=%ls tpm=%ls\n",
            out->DmaProtectionsAvailable ? L"yes" : L"no",
            out->DmaProtectionsInUse ? L"yes" : L"no",
            out->VbsEnabled ? L"yes" : L"no",
            out->HvciEnabled ? L"yes" : L"no",
            out->SecureBootEnabled ? L"yes" : L"no",
            out->TpmPresent ? L"yes" : L"no");
    wprintf(L"pcie: devices=%u suspicious=%u flags=0x%x\n",
            out->PcieDeviceCount, out->SuspiciousPcieCount, out->Flags);
    wprintf(L"dma_evidence: helper_drivers=%u physical_memory_handles=%u\n",
            out->DmaHelperCount, out->PhysicalMemoryHandleCount);
    wprintf(L"dma_risk: score=%u level=%ls last_check=0x%016llx\n",
            out->DmaRiskScore,
            out->DmaRiskScore >= 60 ? L"HIGH" : (out->DmaRiskScore >= 30 ? L"MEDIUM" : L"LOW"),
            out->LastCheckTime);
    free(out);
    return 0;
}

static void Usage(void) {
    wprintf(L"usage:\n");
    wprintf(L"  eac_guard_client ping\n");
    wprintf(L"  eac_guard_client scan [--pid <pid>] [--all] [--deep] [--json <file>]\n");
    wprintf(L"  eac_guard_client hwid [--json <file>]\n");
    wprintf(L"  eac_guard_client protect <pid> [--auto] [--allow-unsecure] [--require-tpm]\n");
    wprintf(L"  eac_guard_client enforce (unsupported in V16)\n");
    wprintf(L"  eac_guard_client read (unsupported in V16)\n");
    wprintf(L"  eac_guard_client kill (unsupported in V16)\n");
    wprintf(L"  eac_guard_client phys (unsupported in V16)\n");
    wprintf(L"  eac_guard_client filter\n");
    wprintf(L"  eac_guard_client status\n");
    wprintf(L"  eac_guard_client procs [--iocp|--shared]\n");
    wprintf(L"  eac_guard_client modules\n");
    wprintf(L"  eac_guard_client pmodules <pid>\n");
    wprintf(L"  eac_guard_client threads <pid>\n");
    wprintf(L"  eac_guard_client screen\n");
    wprintf(L"  eac_guard_client dma\n");
}

int wmain(int argc, wchar_t **argv) {
    HANDLE h;
    int i;
    if (egpages::IsReader(argc, argv))
        return static_cast<int>(egpages::Reader(argc, argv, egpages::Print, nullptr));
    if (argc < 2) { Usage(); return 1; }
    // Reject retired command names before opening the device, including on a V14 host.
    if (_wcsicmp(argv[1], L"read") == 0 || _wcsicmp(argv[1], L"phys") == 0 ||
        _wcsicmp(argv[1], L"kill") == 0 || _wcsicmp(argv[1], L"enforce") == 0) {
        fwprintf(stderr, L"%ls is not supported in V16. No device was opened.\n", argv[1]);
        return ERROR_NOT_SUPPORTED;
    }
    h = CreateFileW(kDevice, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                    FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) {
        fwprintf(stderr, L"cannot open %ls (error %lu). Is EacGuard.sys loaded?\n",
                 kDevice, GetLastError());
        return 1;
    }
    if (_wcsicmp(argv[1], L"ping") == 0) {
        int rc = DoPing(h);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"status") == 0) {
        int rc = DoStatus(h);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"procs") == 0) {
        const bool shared = argc == 3 && _wcsicmp(argv[2], L"--shared") == 0;
        const bool iocp = argc == 3 && _wcsicmp(argv[2], L"--iocp") == 0;
        int rc = shared || iocp ? egpages::Run(h, shared) : DoProcessList(h);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"modules") == 0) {
        int rc = DoModuleList(h);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"pmodules") == 0) {
        unsigned int pid;
        int rc;
        if (argc < 3) { Usage(); CloseHandle(h); return 1; }
        pid = (unsigned int)wcstoul(argv[2], NULL, 0);
        rc = DoProcessModules(h, pid);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"threads") == 0) {
        unsigned int pid;
        int rc;
        if (argc < 3) { Usage(); CloseHandle(h); return 1; }
        pid = (unsigned int)wcstoul(argv[2], NULL, 0);
        rc = DoProcessThreads(h, pid);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"screen") == 0) {
        int rc = DoScreen(h);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"dma") == 0) {
        int rc = DoDmaStatus(h);
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"filter") == 0) {
        int rc = DoFilter();
        CloseHandle(h);
        return rc;
    }
    if (_wcsicmp(argv[1], L"protect") == 0) {
        unsigned pid, flags = 0;
        int j;
        if (argc < 3) { Usage(); CloseHandle(h); return 1; }
        pid = (unsigned)wcstoul(argv[2], NULL, 0);
        for (j = 3; j < argc; j++) {
            if (_wcsicmp(argv[j], L"--auto") == 0) flags |= EAC_PROTECT_FLAG_AUTO_FOLLOW;
            else if (_wcsicmp(argv[j], L"--allow-unsecure") == 0) flags |= EAC_PROTECT_FLAG_ALLOW_UNSECURE_BOOT;
            else if (_wcsicmp(argv[j], L"--require-tpm") == 0) flags |= EAC_PROTECT_FLAG_REQUIRE_TPM;
            else { Usage(); CloseHandle(h); return 1; }
        }
        {
            int rc = DoProtect(h, pid, flags);
            CloseHandle(h);
            return rc;
        }
    }
    if (_wcsicmp(argv[1], L"scan") == 0) {
        unsigned pid = 0, flags = 0;
        const wchar_t *json = NULL;
        for (i = 2; i < argc; i++) {
            if (_wcsicmp(argv[i], L"--pid") == 0 && i + 1 < argc) pid = (unsigned)wcstoul(argv[++i], NULL, 0);
            else if (_wcsicmp(argv[i], L"--deep") == 0) flags |= EAC_SCAN_FLAG_DEEP;
            else if (_wcsicmp(argv[i], L"--all") == 0) flags |= EAC_SCAN_FLAG_SCAN_ALL;
            else if (_wcsicmp(argv[i], L"--json") == 0 && i + 1 < argc) json = argv[++i];
            else { Usage(); CloseHandle(h); return 1; }
        }
        {
            int rc = DoScan(h, pid, flags, json);
            CloseHandle(h);
            return rc;
        }
    }
    if (_wcsicmp(argv[1], L"hwid") == 0) {
        const wchar_t *json = NULL;
        for (i = 2; i < argc; i++) {
            if (_wcsicmp(argv[i], L"--json") == 0 && i + 1 < argc) json = argv[++i];
            else { Usage(); CloseHandle(h); return 1; }
        }
        {
            int rc = DoHwid(h, json);
            CloseHandle(h);
            return rc;
        }
    }
    Usage();
    CloseHandle(h);
    return 1;
}

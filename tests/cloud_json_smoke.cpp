#define _CRT_SECURE_NO_WARNINGS
// Stub local-SDK layer used only to smoke-test the cloud evidence JSON builder
// without loading the driver. It is not part of the shipping SDK.
#include <windows.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include "eac_guard_local_sdk.h"
#include "eac_guard_cloud_sdk.h"

static const char *mode = "ok";
static int targetCalls, allocations, releases;
static bool isMode(const char *s) { return strcmp(mode, s) == 0; }
static void *allocateRows(size_t count, size_t size) {
    void *rows = calloc(count, size);
    if (rows) ++allocations;
    return rows;
}

BOOL EgLocalPing(EG_LOCAL_CTX *, EAC_PING_OUTPUT *Out) {
    if (!Out || isMode("failed")) return FALSE;
    memset(Out, 0, sizeof(*Out));
    Out->Size = sizeof(*Out); Out->Version = EAC_GUARD_VERSION;
    Out->Capabilities = EAC_CAP_DMA_GUARD | EAC_CAP_SCREEN_CAPTURE;
    Out->Reserved = EAC_RESPONSE_MAGIC;
    return TRUE;
}
BOOL EgLocalStatus(EG_LOCAL_CTX *, EAC_STATUS_OUTPUT *Out) {
    if (!Out || isMode("status-failure")) return FALSE;
    memset(Out, 0, sizeof(*Out));
    Out->Size = sizeof(*Out); Out->Version = EAC_GUARD_VERSION;
    Out->Magic = EAC_RESPONSE_MAGIC; Out->DriverState = 3; Out->AuthFlags = 1;
    Out->ProtectedPid = isMode("no-pid") ? 0 : 1234; Out->Capabilities = EAC_CAP_DMA_GUARD;
    Out->SelfCheckCompleted = 1; Out->SelfResultValid = 1; Out->SelfOverallResult = 1;
    Out->SelfLastCheckTime = 0x0123456789abcdefULL;
    return TRUE;
}
BOOL EgLocalDmaStatus(EG_LOCAL_CTX *, EAC_DMA_OUTPUT *Out) {
    if (!Out || isMode("failed")) return FALSE;
    memset(Out, 0, sizeof(*Out));
    Out->Size = sizeof(*Out); Out->Version = EAC_GUARD_VERSION; Out->Magic = EAC_RESPONSE_MAGIC;
    Out->DmaProtectionsAvailable = 1; Out->DmaProtectionsInUse = 1;
    Out->VbsEnabled = 1; Out->HvciEnabled = 1; Out->SecureBootEnabled = 1; Out->TpmPresent = 1;
    Out->PcieDeviceCount = 10; Out->SuspiciousPcieCount = 1; Out->DmaRiskScore = 25;
    Out->Flags = EAC_DMA_FLAG_PCIE_ANOMALY;
    return TRUE;
}
BOOL EgLocalCaptureStatus(EG_LOCAL_CTX *, EAC_CAPTURE_OUTPUT *Out) {
    if (!Out || isMode("failed")) return FALSE;
    memset(Out, 0, sizeof(*Out));
    Out->Size = sizeof(*Out); Out->Version = EAC_GUARD_VERSION; Out->Magic = EAC_RESPONSE_MAGIC;
    Out->RunningCount = 1; Out->EventCount = 1;
    Out->Running[0].Pid = 2222; Out->Running[0].Kind = EAC_CAPTURE_KIND_PROCESS;
    Out->Events[0].Pid = 3333; Out->Events[0].Kind = EAC_CAPTURE_KIND_MODULE;
    wcscpy_s(Out->Running[0].Name, EAC_CAPTURE_NAME_CHARS, L"snipaste.exe");
    wcscpy_s(Out->Events[0].Name, EAC_CAPTURE_NAME_CHARS, L"obs-hook64.dll");
    if (isMode("all-arrays")) {
        Out->RunningCount = Out->EventCount = 2;
        Out->Running[1] = Out->Running[0];
        Out->Events[1] = Out->Events[0];
    }
    return TRUE;
}
BOOL EgLocalHwid(EG_LOCAL_CTX *, EAC_HWID_OUTPUT *Out) {
    if (!Out || isMode("failed")) return FALSE;
    memset(Out, 0, sizeof(*Out));
    Out->Size = sizeof(*Out); Out->Version = EAC_GUARD_VERSION;
    Out->Fingerprint = 0x41424344ULL;
    wcscpy_s(Out->MachineGuid, 64, L"00000000-0000-0000-0000-000000000000");
    wcscpy_s(Out->SmbiosUuid, 64, L"00000000-0000-0000-0000-000000000001");
    wcscpy_s(Out->DiskSerial, 64, L"TEST-DISK");
    Out->MacCount = 1; wcscpy_s(Out->MacAddresses[0], 32, L"00:11:22:33:44:55");
    if (isMode("all-arrays")) {
        Out->MacCount = 2;
        wcscpy_s(Out->MacAddresses[1], 32, Out->MacAddresses[0]);
    }
    Out->SecureBootEnabled = 1; Out->SecureBootCapable = 1; Out->TpmPresent = 1; Out->TpmVersion = 2;
    return TRUE;
}
BOOL EgLocalScan(EG_LOCAL_CTX *, unsigned int pid, unsigned int flags, EAC_SCAN_OUTPUT **Out) {
    EAC_SCAN_OUTPUT *o;
    if (!Out) return FALSE;
    if (isMode("failed")) return FALSE;
    o = (EAC_SCAN_OUTPUT *)allocateRows(1, sizeof(*o));
    if (!o) return FALSE;
    o->Size = sizeof(*o); o->Version = EAC_GUARD_VERSION; o->Reserved = EAC_RESPONSE_MAGIC;
    o->TargetPid = pid; o->Flags = flags;
    o->FindingCount = 1;
    o->Findings[0].Id = EacFindingHardwareModuleIntegrity;
    o->Findings[0].Severity = EacSeverityHigh;
    o->Findings[0].Address = 0xdeadbeefULL;
    wcscpy_s(o->Findings[0].Name, EAC_NAME_CHARS, L"pci.sys");
    wcscpy_s(o->Findings[0].Detail, EAC_DETAIL_CHARS, L"test detail");
    if (isMode("empty")) o->FindingCount = 0;
    if (isMode("dups") || isMode("all-arrays")) {
        o->FindingCount = 4;
        o->Findings[2] = o->Findings[1] = o->Findings[0];
        wcscpy_s(o->Findings[2].Detail, EAC_DETAIL_CHARS, L"another detail");
        wcscpy_s(o->Findings[3].Name, EAC_NAME_CHARS, L"scan diagnostics");
        wcscpy_s(o->Findings[3].Detail, EAC_DETAIL_CHARS,
                 L"overwritten=18446744073709551615 peakDeferred=2 allocationFailures=3 omittedFindings=4 fullReports=5");
    }
    *Out = o;
    return TRUE;
}
BOOL EgLocalGetProcesses(EG_LOCAL_CTX *, EAC_PROCESS_INFO **Out, unsigned int *Count) {
    if (isMode("failed")) return FALSE;
    if (isMode("empty")) { *Out = nullptr; *Count = 0; return TRUE; }
    EAC_PROCESS_INFO *p = (EAC_PROCESS_INFO *)allocateRows(3, sizeof(*p));
    if (!p || !Out || !Count) { free(p); return FALSE; }
    p[0].Pid = 1234; p[0].Ppid = 4; p[0].Threads = 1; p[0].Handles = 10;
    p[0].CreateTime = 0x123456789ULL; wcscpy_s(p[0].Name, EAC_PROCESS_NAME_CHARS, L"game.exe");
    p[2] = p[1] = p[0];
    ++p[2].CreateTime;
    *Out = p; *Count = (isMode("dups") || isMode("all-arrays")) ? 3 : 1; return TRUE;
}
BOOL EgLocalGetKernelModules(EG_LOCAL_CTX *, EAC_MODULE_INFO **Out, unsigned int *Count) {
    if (isMode("failed")) return FALSE;
    if (isMode("empty")) { *Out = nullptr; *Count = 0; return TRUE; }
    EAC_MODULE_INFO *m = (EAC_MODULE_INFO *)allocateRows(2, sizeof(*m));
    if (!m || !Out || !Count) { free(m); return FALSE; }
    m[0].Base = 0xfffff80000000000ULL; m[0].Size = 0x10000;
    wcscpy_s(m[0].Name, EAC_MODULE_NAME_CHARS, L"EacGuard.sys");
    wcscpy_s(m[0].Path, EAC_MODULE_NAME_CHARS, L"\\SystemRoot\\System32\\drivers\\EacGuard.sys");
    m[1] = m[0]; *Out = m; *Count = isMode("all-arrays") ? 2 : 1; return TRUE;
}
BOOL EgLocalGetProcessModules(EG_LOCAL_CTX *, unsigned int, EAC_MODULE_INFO **Out, unsigned int *Count) {
    ++targetCalls;
    if (isMode("failed")) return FALSE;
    if (isMode("empty")) { *Out = nullptr; *Count = 0; return TRUE; }
    EAC_MODULE_INFO *m = (EAC_MODULE_INFO *)allocateRows(2, sizeof(*m));
    if (!m || !Out || !Count) { free(m); return FALSE; }
    m[0].Base = 0x7ff000000000ULL; m[0].Size = 0x1000;
    wcscpy_s(m[0].Name, EAC_MODULE_NAME_CHARS, L"game.exe");
    wcscpy_s(m[0].Path, EAC_MODULE_NAME_CHARS, L"C:\\game.exe");
    m[1] = m[0]; *Out = m; *Count = isMode("all-arrays") ? 2 : 1; return TRUE;
}
BOOL EgLocalGetProcessThreads(EG_LOCAL_CTX *, unsigned int, EAC_THREAD_INFO **Out, unsigned int *Count) {
    ++targetCalls;
    if (isMode("failed")) return FALSE;
    if (isMode("empty")) { *Out = nullptr; *Count = 0; return TRUE; }
    EAC_THREAD_INFO *t = (EAC_THREAD_INFO *)allocateRows(2, sizeof(*t));
    if (!t || !Out || !Count) { free(t); return FALSE; }
    t[1].Tid = t[0].Tid = 5555; *Out = t; *Count = isMode("all-arrays") ? 2 : 1; return TRUE;
}
VOID EgLocalFree(void *Ptr) { if (Ptr) ++releases; free(Ptr); }

#ifndef EG_FIXTURES_ONLY
int main(int argc, char **argv) {
    EG_LOCAL_CTX ctx;
    EG_CLOUD_OPTIONS opt;
    char *json = NULL;
    unsigned int len = 0;
    FILE *f;
    memset(&ctx, 0, sizeof(ctx));
    memset(&opt, 0, sizeof(opt));
    opt.Cohort = "dev";
    opt.SessionId = "smoke-session";
    opt.IncludeDeepScan = 1;
    if (argc > 2) mode = argv[2];
    opt.IncludeTargetDetails = !isMode("skipped");
    const bool compact = isMode("compact") || isMode("compact-single") || isMode("all-arrays");
    if (isMode("compact")) mode = "dups";
    if (isMode("compact-single")) mode = "ok";
    int rc = (compact ? EgCloudCollectCompactEvidenceJson : EgCloudCollectEvidenceJson)(
        &ctx, &opt, &json, &len);
    if (allocations != releases || targetCalls !=
        ((isMode("skipped") || isMode("no-pid") || isMode("status-failure")) ? 0 : 2)) return 2;
    if (isMode("status-failure")) return rc == EG_CLOUD_ERR_LOCAL_STATUS && !json && !len ? 0 : 3;
    if (rc != 0) { fprintf(stderr, "build failed rc=%d\n", rc); return 1; }
    f = fopen(argc > 1 ? argv[1] : "cloud_json_smoke.json", "wb");
    if (!f) { fprintf(stderr, "open output failed\n"); EgCloudFree(json); return 1; }
    const size_t written = fwrite(json, 1, len, f);
    const int closed = fclose(f);
    EgCloudFree(json);
    return written == len && !closed ? 0 : 4;
}
#endif

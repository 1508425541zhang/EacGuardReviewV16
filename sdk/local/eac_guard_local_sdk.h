// EacGuard local SDK - user-mode wrappers for the EacGuard driver ABI.
#pragma once
#include <windows.h>
#include "eac_guard_ioctl.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct _EG_LOCAL_CTX {
    HANDLE Device;
} EG_LOCAL_CTX;

#define EG_LOCAL_DEVICE_PATH L"\\\\.\\EacGuard"

BOOL EgLocalOpen(EG_LOCAL_CTX *Ctx, const wchar_t *DevicePath);
VOID EgLocalClose(EG_LOCAL_CTX *Ctx);
BOOL EgLocalPing(EG_LOCAL_CTX *Ctx, EAC_PING_OUTPUT *Out);
BOOL EgLocalStatus(EG_LOCAL_CTX *Ctx, EAC_STATUS_OUTPUT *Out);
BOOL EgLocalDmaStatus(EG_LOCAL_CTX *Ctx, EAC_DMA_OUTPUT *Out);
BOOL EgLocalCaptureStatus(EG_LOCAL_CTX *Ctx, EAC_CAPTURE_OUTPUT *Out);
BOOL EgLocalHwid(EG_LOCAL_CTX *Ctx, EAC_HWID_OUTPUT *Out);
BOOL EgLocalScan(EG_LOCAL_CTX *Ctx, unsigned int TargetPid, unsigned int Flags,
                 EAC_SCAN_OUTPUT **Out);
BOOL EgLocalGetProcesses(EG_LOCAL_CTX *Ctx, EAC_PROCESS_INFO **Out, unsigned int *Count);
BOOL EgLocalGetKernelModules(EG_LOCAL_CTX *Ctx, EAC_MODULE_INFO **Out, unsigned int *Count);
BOOL EgLocalGetProcessModules(EG_LOCAL_CTX *Ctx, unsigned int Pid,
                              EAC_MODULE_INFO **Out, unsigned int *Count);
BOOL EgLocalGetProcessThreads(EG_LOCAL_CTX *Ctx, unsigned int Pid,
                              EAC_THREAD_INFO **Out, unsigned int *Count);
BOOL EgLocalProtect(EG_LOCAL_CTX *Ctx, unsigned int Pid, unsigned int Flags);
// V16 keeps the V14 symbol for linking. Returns FALSE and ERROR_NOT_SUPPORTED.
BOOL EgLocalEnforce(EG_LOCAL_CTX *Ctx, unsigned int Command, unsigned int Pid);
VOID EgLocalFree(void *Ptr);

#ifdef __cplusplus
}
#endif

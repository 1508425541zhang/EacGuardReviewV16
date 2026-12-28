// EacGuard.cpp - single unified C++ kernel driver for EacGuard.sys
// Combines the former EacGuard.sys control/scan driver and EacGuardFilter.sys minifilter.
#define NDIS60 1
#include "eg_shared.h"
#include <wdmsec.h>
#include <fltKernel.h>
#include <ndis.h>
#include <fwpsk.h>
#include <fwpmk.h>
#include <netioapi.h>
#include <intrin.h>
EXTERN_C ULONG64 EgVmReadProbe(VOID);
EXTERN_C NTSTATUS PsAcquireProcessExitSynchronization(PEPROCESS Process);
EXTERN_C VOID PsReleaseProcessExitSynchronization(PEPROCESS Process);
EXTERN_C LIST_ENTRY PsLoadedModuleList;
static BOOLEAN EgIsDwmDxgiModuleName(const WCHAR *Name);


// ===================== EacGuard.c =====================

#define EG_IOCTL_SCAN 0
#define EG_IOCTL_HWID 1

typedef struct _EG_WORK_CONTEXT {
    PIO_WORKITEM WorkItem;
    PIRP Irp;
    ULONG Kind;
    EAC_SCAN_INPUT Input;
    PEPROCESS Target;
} EG_WORK_CONTEXT;

typedef enum _EG_LIFECYCLE_STATE {
    EgStateUninitialized = 0,
    EgStateInitializing,
    EgStateRunning,
    EgStateFailed,
    EgStateUnloading
} EG_LIFECYCLE_STATE;

static volatile LONG g_LifecycleState = EgStateUninitialized;
static PDEVICE_OBJECT g_DeviceObject = NULL;
static BOOLEAN g_SymlinkCreated = FALSE;
static KSPIN_LOCK g_WorkLock;
static BOOLEAN g_WorkLockInit = FALSE;
static KEVENT g_WorkDrained;
static EX_RUNDOWN_REF g_ControlRundown;
static volatile LONG g_ScanBusy = 0;
static volatile LONG g_PendingWork = 0;
static volatile LONG g_Unloading = 0;
static volatile LONG g_KillSwitch = 1;   // closed until initialization succeeds
static volatile LONG g_Armed = 0;        // set only after all components are ready
static volatile LONG g_OpenCount = 0;    // reference-counted handle opens
static volatile LONG g_FltActiveConnections = 0; // filter port connections; updated under g_WorkLock
volatile LONG g_ClientPid = 0;           // one controlling client process
volatile LONG g_ProtectedPid = 0;        // BE-style protected game PID
volatile LONG g_AutoProtect = 0;         // BE-style follow children of client PID
static volatile LONG g_IntegrityRevoked = 0;  // set on self-integrity failure; blocks new game authorization
static volatile LONG g_NmiSampling = 0;      // NMI sampling window is active
static volatile LONG g_NmiActive = 0;        // NMI callbacks currently executing
static PVOID g_NmiCallbackHandle = NULL;    // KeRegisterNmiCallback handle
static volatile LONG g_ApcPending = 0;      // slots owning a thread reference, including late completions

typedef enum _EG_RESOURCE_STATE {
    EgResourceNotNeeded = 0,
    EgResourceActive,
    EgResourceReleased,
    EgResourcePending
} EG_RESOURCE_STATE;

typedef struct _EG_CLEANUP_STATE {
    NTSTATUS FirstError;
    NTSTATUS LastError;
    EG_RESOURCE_STATE Filter;
    EG_RESOURCE_STATE ProcessNotify;
    EG_RESOURCE_STATE ThreadNotify;
    EG_RESOURCE_STATE ImageNotify;
    EG_RESOURCE_STATE NmiCallback;
    EG_RESOURCE_STATE ObCallbacks;
    EG_RESOURCE_STATE RegistryCallback;
    EG_RESOURCE_STATE WfpEngine;
    EG_RESOURCE_STATE WfpCallout;
    EG_RESOURCE_STATE WfpCalloutObject;
    EG_RESOURCE_STATE WfpFilter;
    EG_RESOURCE_STATE ControlDevice;
    EG_RESOURCE_STATE ControlSymlink;
} EG_CLEANUP_STATE;

static EG_CLEANUP_STATE g_CleanupState;
static BOOLEAN EgThreadTreePending(VOID);
static NTSTATUS g_InitFailureStatus = STATUS_SUCCESS;
static const char *g_InitFailureStage = NULL;
static NTSTATUS g_FinalCleanupStatus = STATUS_SUCCESS;
static BOOLEAN g_FinalCleanupPending = FALSE;


typedef struct _EG_SELF_STATUS_SNAPSHOT {
    ULONG CheckCompleted;
    ULONG ResultValid;
    ULONG EnvironmentSkipped;
    ULONG OverallResult;
    ULONG MemoryState;
    ULONG PhysicalState;
    ULONG DiskState;
    ULONG BaselineState;
    ULONGLONG LastCheckTime;
} EG_SELF_STATUS_SNAPSHOT;

static VOID EgGetSelfIntegrityStatus(EG_SELF_STATUS_SNAPSHOT *Out);

static const GUID g_EacGuardDeviceClassGuid =
    { 0x6f3d5c8e, 0x2a41, 0x4d7b, { 0x9e, 0x21, 0x8c, 0x77, 0x14, 0x2a, 0xb0, 0x59 } };


static KSPIN_LOCK g_AuthLock;
static KSPIN_LOCK g_SelfStatusLock;
static LONG g_AuthReasonCode = EAC_AUTH_REASON_NONE;
static WCHAR g_AuthReason[EAC_STATUS_REASON_CHARS];

static VOID EgAuthSetReasonLocked(LONG Code, const WCHAR *Text) {
    InterlockedExchange(&g_AuthReasonCode, Code);
    if (Text) RtlStringCchCopyW(g_AuthReason, RTL_NUMBER_OF(g_AuthReason), Text);
    else g_AuthReason[0] = 0;
}

static BOOLEAN EgAuthIsRevoked(VOID) {
    return InterlockedCompareExchange(&g_IntegrityRevoked, 0, 0) != 0;
}

static LONG EgAuthGetProtectedPid(VOID) {
    KIRQL oldIrql;
    LONG pid;
    KeAcquireSpinLock(&g_AuthLock, &oldIrql);
    pid = InterlockedCompareExchange(&g_ProtectedPid, 0, 0);
    KeReleaseSpinLock(&g_AuthLock, oldIrql);
    return pid;
}

static BOOLEAN EgAuthSetTarget(LONG Pid, BOOLEAN AutoFollow) {
    KIRQL oldIrql;
    BOOLEAN ok = FALSE;
    KeAcquireSpinLock(&g_AuthLock, &oldIrql);
    if (InterlockedCompareExchange(&g_IntegrityRevoked, 0, 0) == 0) {
        InterlockedExchange(&g_ProtectedPid, Pid);
        InterlockedExchange(&g_AutoProtect, AutoFollow ? 1 : 0);
        EgAuthSetReasonLocked(EAC_AUTH_REASON_AUTHORIZED, L"game protection authorized");
        ok = TRUE;
    } else {
        InterlockedExchange(&g_ProtectedPid, 0);
        InterlockedExchange(&g_AutoProtect, 0);
    }
    KeReleaseSpinLock(&g_AuthLock, oldIrql);
    return ok;
}

static VOID EgAuthClearTarget(VOID) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_AuthLock, &oldIrql);
    InterlockedExchange(&g_ProtectedPid, 0);
    InterlockedExchange(&g_AutoProtect, 0);
    KeReleaseSpinLock(&g_AuthLock, oldIrql);
}

static VOID EgAuthTargetExited(ULONG Pid) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_AuthLock, &oldIrql);
    if (Pid != 0 && (ULONG)InterlockedCompareExchange(&g_ProtectedPid, 0, 0) == Pid) {
        InterlockedExchange(&g_ProtectedPid, 0);
        InterlockedExchange(&g_AutoProtect, 0);
        EgAuthSetReasonLocked(EAC_AUTH_REASON_TARGET_EXITED, L"protected target exited");
    }
    KeReleaseSpinLock(&g_AuthLock, oldIrql);
}

static VOID EgAuthTryAutoFollow(ULONG ChildPid, ULONG CreatorPid, ULONG ClientPid) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_AuthLock, &oldIrql);
    if (InterlockedCompareExchange(&g_IntegrityRevoked, 0, 0) == 0 &&
        InterlockedCompareExchange(&g_AutoProtect, 0, 0) != 0 &&
        InterlockedCompareExchange(&g_ProtectedPid, 0, 0) == 0 &&
        ClientPid != 0 && CreatorPid == ClientPid &&
        ClientPid == (ULONG)InterlockedCompareExchange(&g_ClientPid, 0, 0) &&
        ChildPid != 0 && ChildPid != ClientPid) {
        InterlockedExchange(&g_ProtectedPid, (LONG)ChildPid);
        EgAuthSetReasonLocked(EAC_AUTH_REASON_AUTHORIZED, L"protection active (auto-follow)");
    }
    KeReleaseSpinLock(&g_AuthLock, oldIrql);
}

static LONG EgAuthRevoke(VOID) {
    KIRQL oldIrql;
    LONG previous;
    KeAcquireSpinLock(&g_AuthLock, &oldIrql);
    InterlockedExchange(&g_IntegrityRevoked, 1);
    previous = InterlockedExchange(&g_ProtectedPid, 0);
    InterlockedExchange(&g_AutoProtect, 0);
    EgAuthSetReasonLocked(EAC_AUTH_REASON_SELF_INTEGRITY,
        L"self-integrity verification failed; new authorization blocked until driver reload");
    KeReleaseSpinLock(&g_AuthLock, oldIrql);
    return previous;
}

static VOID EgAuthGetStatus(ULONG *Flags, ULONG *ProtectedPid, ULONG *AutoFollow,
    ULONG *Revoked, ULONG *ReasonCode, WCHAR *Reason, ULONG ReasonChars) {
    KIRQL oldIrql;
    LONG revoked, pid, autoFollow, reasonCode;
    KeAcquireSpinLock(&g_AuthLock, &oldIrql);
    revoked = InterlockedCompareExchange(&g_IntegrityRevoked, 0, 0);
    pid = InterlockedCompareExchange(&g_ProtectedPid, 0, 0);
    autoFollow = InterlockedCompareExchange(&g_AutoProtect, 0, 0);
    reasonCode = InterlockedCompareExchange(&g_AuthReasonCode, 0, 0);
    if (Reason && ReasonChars) RtlStringCchCopyW(Reason, ReasonChars, g_AuthReason);
    KeReleaseSpinLock(&g_AuthLock, oldIrql);
    if (Flags) {
        ULONG flags = 0;
        if (revoked) flags |= EAC_AUTH_FLAG_REVOKED;
        if (pid != 0) flags |= EAC_AUTH_FLAG_PROTECTED;
        if (autoFollow != 0) flags |= EAC_AUTH_FLAG_AUTO_FOLLOW;
        *Flags = flags;
    }
    if (ProtectedPid) *ProtectedPid = (ULONG)pid;
    if (AutoFollow) *AutoFollow = (ULONG)(autoFollow != 0);
    if (Revoked) *Revoked = (ULONG)(revoked != 0);
    if (ReasonCode) *ReasonCode = (ULONG)reasonCode;
}

static BOOLEAN EgGateOpen(VOID) {
    return InterlockedCompareExchange(&g_LifecycleState, EgStateRunning, EgStateRunning) == EgStateRunning &&
           InterlockedCompareExchange(&g_KillSwitch, 0, 0) == 0 &&
           InterlockedCompareExchange(&g_Armed, 0, 0) != 0;
}

static VOID EgLogInitFailure(const char *Stage, NTSTATUS Status) {
    if (NT_SUCCESS(g_InitFailureStatus)) {
        g_InitFailureStatus = Status;
        g_InitFailureStage = Stage;
    }
    DbgPrint("[EacGuard] initialization failed at %s: 0x%08X\n", Stage, Status);
}

static VOID EgRecordCleanupError(NTSTATUS Status) {
    if (NT_SUCCESS(Status)) return;
    if (NT_SUCCESS(g_CleanupState.FirstError)) g_CleanupState.FirstError = Status;
    g_CleanupState.LastError = Status;
}

static VOID EgLogCleanupFailure(const char *Component, NTSTATUS Status) {
    EgRecordCleanupError(Status);
    DbgPrint("[EacGuard] cleanup: %s failed 0x%08X\n", Component, Status);
}

static BOOLEAN EgStateActiveOrPending(EG_RESOURCE_STATE State) {
    return State == EgResourceActive || State == EgResourcePending;
}

static BOOLEAN EgAuxCleanupHasPending(VOID) {
    return EgThreadTreePending() ||
           EgStateActiveOrPending(g_CleanupState.ProcessNotify) ||
           EgStateActiveOrPending(g_CleanupState.ThreadNotify) ||
           EgStateActiveOrPending(g_CleanupState.ImageNotify) ||
           EgStateActiveOrPending(g_CleanupState.NmiCallback) ||
           EgStateActiveOrPending(g_CleanupState.ObCallbacks) ||
           EgStateActiveOrPending(g_CleanupState.RegistryCallback) ||
           EgStateActiveOrPending(g_CleanupState.WfpEngine) ||
           EgStateActiveOrPending(g_CleanupState.WfpCallout) ||
           EgStateActiveOrPending(g_CleanupState.WfpCalloutObject) ||
           EgStateActiveOrPending(g_CleanupState.WfpFilter);
}

static BOOLEAN EgRuntimeCleanupHasPending(VOID) {
    return EgAuxCleanupHasPending() ||
           EgStateActiveOrPending(g_CleanupState.Filter);
}

static BOOLEAN EgCleanupHasPending(VOID) {
    return EgRuntimeCleanupHasPending() ||
           EgStateActiveOrPending(g_CleanupState.ControlDevice) ||
           EgStateActiveOrPending(g_CleanupState.ControlSymlink);
}

static BOOLEAN EgRuntimeCallbackPending(VOID) {
    return EgThreadTreePending() ||
           EgStateActiveOrPending(g_CleanupState.Filter) ||
           EgStateActiveOrPending(g_CleanupState.ProcessNotify) ||
           EgStateActiveOrPending(g_CleanupState.ThreadNotify) ||
           EgStateActiveOrPending(g_CleanupState.ImageNotify) ||
           EgStateActiveOrPending(g_CleanupState.NmiCallback) ||
           EgStateActiveOrPending(g_CleanupState.ObCallbacks) ||
           EgStateActiveOrPending(g_CleanupState.RegistryCallback) ||
           EgStateActiveOrPending(g_CleanupState.WfpCallout) ||
           InterlockedCompareExchange(&g_FltActiveConnections, 0, 0) != 0 ||
           InterlockedCompareExchange(&g_NmiActive, 0, 0) != 0 ||
           InterlockedCompareExchange(&g_ApcPending, 0, 0) != 0;
}

static VOID EgLogCleanupSummary(const char *Context) {
    DbgPrint("[EacGuard] cleanup summary (%s): initStage=%s initStatus=0x%08X "
             "finalStatus=0x%08X pending=%u first=0x%08X last=0x%08X "
             "filter=%u proc=%u thread=%u image=%u nmi=%u ob=%u reg=%u "
             "wfpEngine=%u wfpCallout=%u wfpCalloutObj=%u wfpFilter=%u "
             "device=%u symlink=%u conns=%u opens=%u scan=%u work=%u\n",
             Context,
             g_InitFailureStage ? g_InitFailureStage : "none",
             (unsigned)g_InitFailureStatus,
             (unsigned)g_FinalCleanupStatus,
             (unsigned)g_FinalCleanupPending,
             (unsigned)g_CleanupState.FirstError,
             (unsigned)g_CleanupState.LastError,
             (unsigned)g_CleanupState.Filter,
             (unsigned)g_CleanupState.ProcessNotify,
             (unsigned)g_CleanupState.ThreadNotify,
             (unsigned)g_CleanupState.ImageNotify,
             (unsigned)g_CleanupState.NmiCallback,
             (unsigned)g_CleanupState.ObCallbacks,
             (unsigned)g_CleanupState.RegistryCallback,
             (unsigned)g_CleanupState.WfpEngine,
             (unsigned)g_CleanupState.WfpCallout,
             (unsigned)g_CleanupState.WfpCalloutObject,
             (unsigned)g_CleanupState.WfpFilter,
             (unsigned)g_CleanupState.ControlDevice,
             (unsigned)g_CleanupState.ControlSymlink,
             (unsigned)InterlockedCompareExchange(&g_FltActiveConnections, 0, 0),
             (unsigned)InterlockedCompareExchange(&g_OpenCount, 0, 0),
             (unsigned)InterlockedCompareExchange(&g_ScanBusy, 0, 0),
             (unsigned)InterlockedCompareExchange(&g_PendingWork, 0, 0));
}

// Invariant after EgMarkShutdown: g_WorkDrained is signaled iff g_PendingWork == 0.
// New submissions are refused under g_WorkLock once g_Unloading is set.
static VOID EgReleasePendingWork(BOOLEAN ScanWork = TRUE) {
    KIRQL oldIrql;
    LONG remaining;
    if (!g_WorkLockInit) return;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    // Detail work shares the drain event, but never owns the scan gate.
    if (ScanWork) InterlockedExchange(&g_ScanBusy, 0);
    remaining = InterlockedDecrement(&g_PendingWork);
    if (remaining < 0) {
        remaining = 0;
        InterlockedExchange(&g_PendingWork, 0);
    }
    // Event is signaled again only when shutdown is in progress and the count is zero.
    // Once g_Unloading is set under this lock no new work can be submitted.
    if (remaining == 0 && InterlockedCompareExchange(&g_Unloading, 0, 0) != 0)
        KeSetEvent(&g_WorkDrained, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
}

static VOID EgWaitForPendingWork(VOID) {
    if (!g_WorkLockInit) return;
    for (;;) {
        KIRQL oldIrql;
        LONG pending;
        KeAcquireSpinLock(&g_WorkLock, &oldIrql);
        pending = InterlockedCompareExchange(&g_PendingWork, 0, 0);
        KeReleaseSpinLock(&g_WorkLock, oldIrql);
        if (pending == 0) break;
        KeWaitForSingleObject(&g_WorkDrained, Executive, KernelMode, FALSE, NULL);
    }
}

// Admission checks and the shutdown commit must share the same lock.
static VOID EgCommitShutdownLocked(LONG FinalState) {
    InterlockedExchange(&g_LifecycleState, FinalState);
    InterlockedExchange(&g_Armed, 0);
    InterlockedExchange(&g_KillSwitch, 1);
    InterlockedExchange(&g_Unloading, 1);
    if (InterlockedCompareExchange(&g_PendingWork, 0, 0) == 0)
        KeSetEvent(&g_WorkDrained, IO_NO_INCREMENT, FALSE);
    else
        KeClearEvent(&g_WorkDrained);
}

static VOID EgMarkShutdown(LONG FinalState) {
    KIRQL oldIrql;
    // DriverEntry initializes the work lock before every rollback edge.
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    EgCommitShutdownLocked(FinalState);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
}

static VOID EgDeleteControlDevice(VOID) {
    UNICODE_STRING symName;
    NTSTATUS st;
    if (g_SymlinkCreated) {
        RtlInitUnicodeString(&symName, EAC_GUARD_SYMLINK_NAME);
        st = IoDeleteSymbolicLink(&symName);
        if (!NT_SUCCESS(st)) {
            g_CleanupState.ControlSymlink = EgResourcePending;
            EgLogCleanupFailure("IoDeleteSymbolicLink", st);
            // Preserve ownership for the next cleanup pass.
        } else {
            g_SymlinkCreated = FALSE;
            g_CleanupState.ControlSymlink = EgResourceReleased;
        }
    } else if (g_CleanupState.ControlSymlink == EgResourceActive) {
        g_CleanupState.ControlSymlink = EgResourcePending;
        EgLogCleanupFailure("EgDeleteControlDevice: missing symbolic link state", STATUS_INVALID_HANDLE);
    }
    if (g_DeviceObject) {
        PDEVICE_OBJECT device = g_DeviceObject;
        g_DeviceObject = NULL;
        IoDeleteDevice(device);
        g_CleanupState.ControlDevice = EgResourceReleased;
    } else if (g_CleanupState.ControlDevice == EgResourceActive) {
        g_CleanupState.ControlDevice = EgResourcePending;
        EgLogCleanupFailure("EgDeleteControlDevice: missing device object", STATUS_INVALID_HANDLE);
    }
}

static VOID EgCancelApcSamples(VOID);

static NTSTATUS EgStopAuxComponents(VOID) {
    NTSTATUS observed = STATUS_SUCCESS;
    NTSTATUS st;
    EgCancelApcSamples();
    st = EgUnregisterNmiMonitor();
    if (!NT_SUCCESS(st) && NT_SUCCESS(observed)) observed = st;
    st = EgUnregisterRegistryMonitor();
    if (!NT_SUCCESS(st) && NT_SUCCESS(observed)) observed = st;
    st = EgUnregisterObCallbacks();
    if (!NT_SUCCESS(st) && NT_SUCCESS(observed)) observed = st;
    st = EgUnregisterThreadImageMonitor();
    if (!NT_SUCCESS(st) && NT_SUCCESS(observed)) observed = st;
    st = EgUnregisterProcessMonitor();
    if (!NT_SUCCESS(st) && NT_SUCCESS(observed)) observed = st;
    st = EgUnregisterWfp();
    if (!NT_SUCCESS(st) && NT_SUCCESS(observed)) observed = st;
    if (!EgAuxCleanupHasPending()) return STATUS_SUCCESS;
    if (!NT_SUCCESS(g_CleanupState.LastError)) return g_CleanupState.LastError;
    if (!NT_SUCCESS(observed)) return observed;
    return STATUS_UNSUCCESSFUL;
}

static VOID EgFinalizeCleanup(VOID) {
    // Do not release a dependency while a callback, port connection or worker
    // can still execute driver code.
    if (EgRuntimeCallbackPending()) return;
    EgDeleteControlDevice();
    if (EgCleanupHasPending() || EgRuntimeCallbackPending()) return;
    EgResetSelfIntegrityState();
    InterlockedExchange(&g_ClientPid, 0);
    InterlockedExchange(&g_OpenCount, 0);
    InterlockedExchange(&g_ScanBusy, 0);
    EgAuthClearTarget();
}


static NTSTATUS EgRunCleanup(BOOLEAN LogResult) {
    NTSTATUS filterStatus;
    NTSTATUS auxStatus;
    NTSTATUS finalStatus = STATUS_SUCCESS;
    // Drain workers before callbacks/filter resources are released.
    EgWaitForPendingWork();
    filterStatus = EgUnregisterMinifilter();
    auxStatus = EgStopAuxComponents();
    EgFinalizeCleanup();
    if (EgCleanupHasPending()) {
        if (!NT_SUCCESS(auxStatus)) finalStatus = auxStatus;
        else if (!NT_SUCCESS(filterStatus)) finalStatus = filterStatus;
        else if (!NT_SUCCESS(g_CleanupState.LastError)) finalStatus = g_CleanupState.LastError;
        else finalStatus = STATUS_UNSUCCESSFUL;
    }
    g_FinalCleanupStatus = finalStatus;
    g_FinalCleanupPending = EgCleanupHasPending();
    if (LogResult) EgLogCleanupSummary("cleanup");
    return finalStatus;
}

static BOOLEAN EgRuntimeSafetyPending(VOID) {
    // Runtime callback/port registrations, plus the device dispatch path, must
    // be gone before the unload callback can return. WFP management objects and
    // the symbolic link are recorded residues; they hold no driver code path.
    return EgRuntimeCallbackPending() ||
           EgStateActiveOrPending(g_CleanupState.ControlDevice);
}

static VOID EgEnsureRuntimeCallbacksStopped(VOID) {
    ULONG poll = 0;
    while (EgRuntimeSafetyPending()) {
        (VOID)EgRunCleanup(FALSE);
        if (!EgRuntimeSafetyPending()) break;
        if ((poll % 1000) == 0) {
            DbgPrint("[EacGuard] waiting for runtime callback exit: filter=%u proc=%u thread=%u image=%u ob=%u reg=%u wfpCallout=%u device=%u conns=%u\n",
                     (unsigned)g_CleanupState.Filter,
                     (unsigned)g_CleanupState.ProcessNotify,
                     (unsigned)g_CleanupState.ThreadNotify,
                     (unsigned)g_CleanupState.ImageNotify,
                     (unsigned)g_CleanupState.ObCallbacks,
                     (unsigned)g_CleanupState.RegistryCallback,
                     (unsigned)g_CleanupState.WfpCallout,
                     (unsigned)g_CleanupState.ControlDevice,
                     (unsigned)InterlockedCompareExchange(&g_FltActiveConnections, 0, 0));
        }
        poll++;
        {
            LARGE_INTEGER interval;
            interval.QuadPart = -10000; // 1 ms
            KeDelayExecutionThread(KernelMode, FALSE, &interval);
        }
    }
    EgLogCleanupSummary("runtime-safe");
}


typedef PVOID (NTAPI *PFN_ExAllocatePool2)(POOL_FLAGS Flags, SIZE_T NumberOfBytes, ULONG Tag);
typedef PVOID (NTAPI *PFN_ExAllocatePoolWithTag)(POOL_TYPE PoolType, SIZE_T NumberOfBytes, ULONG Tag);
static PFN_ExAllocatePool2 g_ExAllocatePool2 = NULL;
static PFN_ExAllocatePoolWithTag g_ExAllocatePoolWithTag = NULL;

static BOOLEAN EgInitPoolAllocator(VOID) {
    UNICODE_STRING name;
    RtlInitUnicodeString(&name, L"ExAllocatePool2");
    g_ExAllocatePool2 = (PFN_ExAllocatePool2)MmGetSystemRoutineAddress(&name);
    RtlInitUnicodeString(&name, L"ExAllocatePoolWithTag");
    g_ExAllocatePoolWithTag = (PFN_ExAllocatePoolWithTag)MmGetSystemRoutineAddress(&name);
    return (g_ExAllocatePool2 != NULL) || (g_ExAllocatePoolWithTag != NULL);
}

static VOID EgCompleteIrp(PIRP Irp, NTSTATUS Status, ULONG_PTR Info) {
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

static IO_WORKITEM_ROUTINE EgWorkItemRoutine;
extern "C" DRIVER_INITIALIZE DriverEntry;
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLEANUP)
_Dispatch_type_(IRP_MJ_CLOSE)
static DRIVER_DISPATCH EgDispatchCreateClose;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
static DRIVER_DISPATCH EgDispatchDeviceControl;
static NMI_CALLBACK EgNmiCallback;
static KDEFERRED_ROUTINE EgDpcCaptureRoutine;
static EX_CALLBACK_FUNCTION EgRegistryCallback;

// Only the serialized scan worker updates these totals. Producers update
// their ring's overwrite counter under the existing per-ring lock instead.
struct EG_SCAN_DIAGNOSTICS {
    ULONGLONG Overwritten;
    ULONG Deferred;
    ULONG AllocationFailures;
    ULONG OmittedFindings;
    ULONG FullReports;
};
static EG_SCAN_DIAGNOSTICS g_ScanDiagnostics;
static EG_SCAN_DIAGNOSTICS g_PendingDiagnostics;

static ULONG EgSaturatingAdd(ULONG Total, ULONG Delta) {
    return Delta > MAXULONG - Total ? MAXULONG : Total + Delta;
}

#include "target_guard.inl"
static VOID EgAppendBlockedFileFinding(EAC_SCAN_OUTPUT *Out);
static VOID EgFinishScanDiagnostics(EAC_SCAN_OUTPUT *Out) {
    if (!Out) return;
    // The worker is serialized by g_ScanBusy. Carry only counts across full
    // reports. A deferred event may still be queued on several scans.
    EG_SCAN_DIAGNOSTICS *d = &g_PendingDiagnostics;
    const EG_SCAN_DIAGNOSTICS *now = &g_ScanDiagnostics;
    if (now->Overwritten > MAXULONGLONG - d->Overwritten) d->Overwritten = MAXULONGLONG;
    else d->Overwritten += now->Overwritten;
    if (now->Deferred > d->Deferred) d->Deferred = now->Deferred;
    d->AllocationFailures = EgSaturatingAdd(d->AllocationFailures, now->AllocationFailures);
    d->OmittedFindings = EgSaturatingAdd(d->OmittedFindings, now->OmittedFindings);
    if (!(d->Overwritten || d->Deferred || d->AllocationFailures || d->OmittedFindings)) return;
    if (Out->FindingCount >= EAC_MAX_FINDINGS) {
        d->FullReports = EgSaturatingAdd(d->FullReports, 1);
        // Do not evict a finding to make room for diagnostics.
        DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_WARNING_LEVEL,
            "[EacGuard] report full: overwritten=%I64u deferred=%u allocationFailures=%u omitted=%u\n",
            now->Overwritten, now->Deferred, now->AllocationFailures, now->OmittedFindings);
        return;
    }
    EG_REPORT report = {};
    report.Out = Out;
    WCHAR detail[EAC_DETAIL_CHARS];
    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
        L"overwritten=%I64u peakDeferred=%u allocationFailures=%u omittedFindings=%u fullReports=%u",
        d->Overwritten, d->Deferred, d->AllocationFailures, d->OmittedFindings, d->FullReports);
    EgAddFinding(&report, EacFindingInfo, EacSeverityLow, 0, 0, 0, 0, L"scan diagnostics", detail);
    RtlZeroMemory(d, sizeof(*d));
}

static VOID EgWorkItemRoutine(PDEVICE_OBJECT DeviceObject, PVOID Context) {
    EG_WORK_CONTEXT *ctx = (EG_WORK_CONTEXT *)Context;
    PIRP Irp;
    PVOID outBuf;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG_PTR info = 0;
    if (!ctx) return;
    Irp = ctx->Irp;
    outBuf = Irp->AssociatedIrp.SystemBuffer;
    if (ctx->Kind == EG_IOCTL_SCAN) {
        EAC_SCAN_OUTPUT *out = (EAC_SCAN_OUTPUT *)outBuf;
        LARGE_INTEGER now;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Flags = ctx->Input.Flags;
        out->TargetPid = ctx->Input.TargetPid;
        out->Reserved = EAC_RESPONSE_MAGIC;
        KeQuerySystemTime(&now);
        out->Timestamp = (ULONGLONG)now.QuadPart;
        RtlZeroMemory(&g_ScanDiagnostics, sizeof(g_ScanDiagnostics));
        EgRunScan(out, &ctx->Input, ctx->Target);
        if (ctx->Target) ObDereferenceObject(ctx->Target);
        EgFinishScanDiagnostics(out);
        EgAppendBlockedFileFinding(out);
        info = sizeof(EAC_SCAN_OUTPUT);
    } else {
        EAC_HWID_OUTPUT *out = (EAC_HWID_OUTPUT *)outBuf;
        RtlZeroMemory(out, sizeof(*out));
        EgCollectHwid(out);
        out->Reserved = EAC_RESPONSE_MAGIC;
        info = sizeof(EAC_HWID_OUTPUT);
    }
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    if (ctx->WorkItem) IoFreeWorkItem(ctx->WorkItem);
    EgFree(ctx);
    (VOID)status;
    EgReleasePendingWork();
}

_Use_decl_annotations_
static NTSTATUS EgDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    UNREFERENCED_PARAMETER(DeviceObject);
    if (stack->MajorFunction == IRP_MJ_CREATE) {
        LONG myPid = (LONG)(ULONG_PTR)PsGetCurrentProcessId();
        LONG prev = 0;
        BOOLEAN admitted = FALSE;
        KIRQL oldIrql;
        if (g_WorkLockInit) {
            KeAcquireSpinLock(&g_WorkLock, &oldIrql);
            if (InterlockedCompareExchange(&g_Unloading, 0, 0) == 0 && EgGateOpen()) {
                prev = InterlockedCompareExchange(&g_ClientPid, myPid, 0);
                if (prev == 0 || prev == myPid) {
                    InterlockedIncrement(&g_OpenCount);
                    admitted = TRUE;
                }
            }
            KeReleaseSpinLock(&g_WorkLock, oldIrql);
        }
        if (!admitted) {
            Irp->IoStatus.Status = STATUS_ACCESS_DENIED;
            Irp->IoStatus.Information = 0;
            IoCompleteRequest(Irp, IO_NO_INCREMENT);
            return STATUS_ACCESS_DENIED;
        }
        Irp->IoStatus.Information = FILE_OPENED;
    } else if (stack->MajorFunction == IRP_MJ_CLOSE) {
        if (g_WorkLockInit) {
            KIRQL oldIrql;
            KeAcquireSpinLock(&g_WorkLock, &oldIrql);
            if (InterlockedDecrement(&g_OpenCount) <= 0) {
                InterlockedExchange(&g_OpenCount, 0);
                // Bound games outlive the launcher. Do not pass a pending
                // child subscription to an unrelated future controller.
                KeAcquireSpinLockAtDpcLevel(&g_AuthLock);
                InterlockedExchange(&g_ClientPid, 0);
                if (!g_ProtectedPid) InterlockedExchange(&g_AutoProtect, 0);
                KeReleaseSpinLockFromDpcLevel(&g_AuthLock);
            }
            KeReleaseSpinLock(&g_WorkLock, oldIrql);
        }
        Irp->IoStatus.Information = 0;
    } else {
        Irp->IoStatus.Information = 0;
    }
    Irp->IoStatus.Status = STATUS_SUCCESS;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS EgQueueWork(PIRP Irp, ULONG Kind, EAC_SCAN_INPUT *Input) {
    EG_WORK_CONTEXT *ctx;
    PIO_WORKITEM wi;
    KIRQL oldIrql;
    NTSTATUS st;
    if (!Irp || !g_WorkLockInit) return STATUS_INVALID_PARAMETER;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    if (InterlockedCompareExchange(&g_Unloading, 0, 0) != 0 || !g_DeviceObject) {
        KeReleaseSpinLock(&g_WorkLock, oldIrql);
        return STATUS_DELETE_PENDING;
    }
    if (InterlockedCompareExchange(&g_ScanBusy, 0, 0) != 0) {
        KeReleaseSpinLock(&g_WorkLock, oldIrql);
        // The project's STATUS_BUSY fallback is positive and passes NT_SUCCESS.
        return STATUS_DEVICE_BUSY;
    }
    InterlockedExchange(&g_ScanBusy, 1);
    InterlockedIncrement(&g_PendingWork);
    KeClearEvent(&g_WorkDrained);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);

    ctx = (EG_WORK_CONTEXT *)EgAlloc(sizeof(*ctx), EG_TAG_TEMP);
    if (!ctx) {
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    RtlZeroMemory(ctx, sizeof(*ctx));
    ctx->Irp = Irp;
    ctx->Kind = Kind;
    if (Input) ctx->Input = *Input;
    wi = IoAllocateWorkItem(g_DeviceObject);
    if (!wi) {
        EgFree(ctx);
        st = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    ctx->WorkItem = wi;
    if (Kind == EG_IOCTL_SCAN && ctx->Input.TargetPid) {
        st = EgReferenceAllowedTarget(ctx->Input.TargetPid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                                      &ctx->Target);
        if (!NT_SUCCESS(st)) {
            IoFreeWorkItem(wi);
            EgFree(ctx);
            goto fail;
        }
    }
    IoMarkIrpPending(Irp);
    IoQueueWorkItem(wi, EgWorkItemRoutine, DelayedWorkQueue, ctx);
    return STATUS_PENDING;

fail:
    EgReleasePendingWork();
    return st;
}

// ---------------- DMA telemetry state ----------------
typedef struct _EG_DMA_STATE {
    ULONG DmaProtectionsAvailable;
    ULONG DmaProtectionsInUse;
    ULONG VbsEnabled;
    ULONG HvciEnabled;
    ULONG SecureBootEnabled;
    ULONG TpmPresent;
    ULONG PcieDeviceCount;
    ULONG SuspiciousPcieCount;
    ULONG DmaHelperCount;
    ULONG PhysicalMemoryHandleCount;
    ULONG Flags;
    ULONG RiskScore;
    ULONGLONG LastCheckTime;
} EG_DMA_STATE;

static KSPIN_LOCK g_DmaLock;
static BOOLEAN g_DmaLockInit = FALSE;
static EG_DMA_STATE g_DmaState;

static VOID EgDmaBeginScan(VOID) {
    KIRQL oldIrql;
    if (!g_DmaLockInit) return;
    KeAcquireSpinLock(&g_DmaLock, &oldIrql);
    RtlZeroMemory(&g_DmaState, sizeof(g_DmaState));
    KeReleaseSpinLock(&g_DmaLock, oldIrql);
}

static VOID EgDmaPlatformUpdate(ULONG Available, ULONG InUse, ULONG Vbs,
                                ULONG Hvci, ULONG SecureBoot, ULONG Tpm) {
    KIRQL oldIrql;
    if (!g_DmaLockInit) return;
    KeAcquireSpinLock(&g_DmaLock, &oldIrql);
    g_DmaState.DmaProtectionsAvailable = Available ? 1u : 0u;
    g_DmaState.DmaProtectionsInUse = InUse ? 1u : 0u;
    g_DmaState.VbsEnabled = Vbs ? 1u : 0u;
    g_DmaState.HvciEnabled = Hvci ? 1u : 0u;
    g_DmaState.SecureBootEnabled = SecureBoot ? 1u : 0u;
    g_DmaState.TpmPresent = Tpm ? 1u : 0u;
    if (Available) g_DmaState.Flags |= EAC_DMA_FLAG_IOMMU_AVAILABLE;
    if (InUse) g_DmaState.Flags |= EAC_DMA_FLAG_IOMMU_ACTIVE;
    if (Vbs) g_DmaState.Flags |= EAC_DMA_FLAG_VBS;
    if (Hvci) g_DmaState.Flags |= EAC_DMA_FLAG_HVCI;
    if (SecureBoot) g_DmaState.Flags |= EAC_DMA_FLAG_SECURE_BOOT;
    if (Tpm) g_DmaState.Flags |= EAC_DMA_FLAG_TPM;
    KeReleaseSpinLock(&g_DmaLock, oldIrql);
}

static VOID EgDmaPcieUpdate(ULONG Devices, ULONG Suspicious, ULONG Flags) {
    KIRQL oldIrql;
    if (!g_DmaLockInit) return;
    KeAcquireSpinLock(&g_DmaLock, &oldIrql);
    g_DmaState.PcieDeviceCount = Devices;
    g_DmaState.SuspiciousPcieCount = Suspicious;
    g_DmaState.Flags |= Flags;
    if (Suspicious != 0) g_DmaState.Flags |= EAC_DMA_FLAG_PCIE_ANOMALY;
    KeReleaseSpinLock(&g_DmaLock, oldIrql);
}

static VOID EgDmaHelperUpdate(ULONG Count) {
    KIRQL oldIrql;
    if (!g_DmaLockInit) return;
    KeAcquireSpinLock(&g_DmaLock, &oldIrql);
    g_DmaState.DmaHelperCount = Count;
    if (Count != 0) g_DmaState.Flags |= EAC_DMA_FLAG_DMA_HELPER_DRIVER;
    KeReleaseSpinLock(&g_DmaLock, oldIrql);
}

static VOID EgDmaPhysicalMemoryUpdate(ULONG Count) {
    KIRQL oldIrql;
    if (!g_DmaLockInit) return;
    KeAcquireSpinLock(&g_DmaLock, &oldIrql);
    g_DmaState.PhysicalMemoryHandleCount = Count;
    if (Count != 0) g_DmaState.Flags |= EAC_DMA_FLAG_PHYSICAL_MEMORY_HANDLE;
    KeReleaseSpinLock(&g_DmaLock, oldIrql);
}

static VOID EgDmaFinalizeScan(VOID) {
    KIRQL oldIrql;
    LARGE_INTEGER now;
    ULONG score = 0;
    if (!g_DmaLockInit) return;
    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_DmaLock, &oldIrql);
    if (g_DmaState.DmaProtectionsAvailable) {
        g_DmaState.Flags |= EAC_DMA_FLAG_IOMMU_AVAILABLE;
        if (g_DmaState.DmaProtectionsInUse) g_DmaState.Flags |= EAC_DMA_FLAG_IOMMU_ACTIVE;
    }
    if (g_DmaState.VbsEnabled) g_DmaState.Flags |= EAC_DMA_FLAG_VBS;
    if (g_DmaState.HvciEnabled) g_DmaState.Flags |= EAC_DMA_FLAG_HVCI;
    if (g_DmaState.SecureBootEnabled) g_DmaState.Flags |= EAC_DMA_FLAG_SECURE_BOOT;
    if (g_DmaState.TpmPresent) g_DmaState.Flags |= EAC_DMA_FLAG_TPM;
    if (g_DmaState.SuspiciousPcieCount != 0) g_DmaState.Flags |= EAC_DMA_FLAG_PCIE_ANOMALY;
    if (g_DmaState.DmaHelperCount != 0) g_DmaState.Flags |= EAC_DMA_FLAG_DMA_HELPER_DRIVER;
    if (g_DmaState.PhysicalMemoryHandleCount != 0) g_DmaState.Flags |= EAC_DMA_FLAG_PHYSICAL_MEMORY_HANDLE;

    if (!g_DmaState.DmaProtectionsAvailable) score += 20;
    else if (!g_DmaState.DmaProtectionsInUse) score += 30;
    if (!g_DmaState.VbsEnabled) score += 10;
    if (!g_DmaState.HvciEnabled) score += 10;
    if (!g_DmaState.SecureBootEnabled) score += 20;
    if (!g_DmaState.TpmPresent) score += 10;
    if (g_DmaState.SuspiciousPcieCount != 0) score += 25;
    if (g_DmaState.Flags & EAC_DMA_FLAG_PCIE_FPGA_CANDIDATE) score += 20;
    if (g_DmaState.Flags & EAC_DMA_FLAG_PCIE_UNCLASSIFIED) score += 15;
    if (g_DmaState.Flags & EAC_DMA_FLAG_PCIE_NO_DSN) score += 10;
    if (g_DmaState.DmaHelperCount != 0) score += 30;
    if (g_DmaState.PhysicalMemoryHandleCount != 0) score += 30;
    if (score > 100) score = 100;
    g_DmaState.RiskScore = score;
    g_DmaState.LastCheckTime = (ULONGLONG)now.QuadPart;
    KeReleaseSpinLock(&g_DmaLock, oldIrql);
}

static VOID EgDmaGetStatus(EAC_DMA_OUTPUT *Out) {
    KIRQL oldIrql;
    if (!Out) return;
    if (!g_DmaLockInit) {
        Out->Status = STATUS_SUCCESS;
        return;
    }
    KeAcquireSpinLock(&g_DmaLock, &oldIrql);
    Out->Flags = g_DmaState.Flags;
    Out->DmaProtectionsAvailable = g_DmaState.DmaProtectionsAvailable;
    Out->DmaProtectionsInUse = g_DmaState.DmaProtectionsInUse;
    Out->VbsEnabled = g_DmaState.VbsEnabled;
    Out->HvciEnabled = g_DmaState.HvciEnabled;
    Out->SecureBootEnabled = g_DmaState.SecureBootEnabled;
    Out->TpmPresent = g_DmaState.TpmPresent;
    Out->PcieDeviceCount = g_DmaState.PcieDeviceCount;
    Out->SuspiciousPcieCount = g_DmaState.SuspiciousPcieCount;
    Out->DmaHelperCount = g_DmaState.DmaHelperCount;
    Out->PhysicalMemoryHandleCount = g_DmaState.PhysicalMemoryHandleCount;
    Out->DmaRiskScore = g_DmaState.RiskScore;
    Out->LastCheckTime = g_DmaState.LastCheckTime;
    KeReleaseSpinLock(&g_DmaLock, oldIrql);
}

// ---------------- screen capture detection ----------------
// Caller holds the corresponding event lock. Zero-initialized, fixed size.
// Logical index zero is always the oldest item. No allocation or shifting on push.
template<class T, ULONG Capacity>
struct EG_EVENT_RING {
    static_assert(Capacity > 0, "empty event ring");
    T Items[Capacity];
    ULONG Head;
    ULONG Count;
    ULONG Overwritten;

    T& operator[](ULONG logical) { return Items[(Head + logical) % Capacity]; }

    ULONG Append() {
        if (Count < Capacity) return Count++;
        if (Overwritten != MAXULONG) ++Overwritten;
        Head = (Head + 1) % Capacity;
        return Capacity - 1;
    }

    VOID Discard(ULONG n) {
        if (n > Count) n = Count;
        Head = (Head + n) % Capacity;
        Count -= n;
    }

    LONG Drain(T *out, ULONG limit = Capacity) {
        if (!out || !limit) return 0;
        ULONG n = Count < limit ? Count : limit;
        ULONG first = Capacity - Head;
        if (first > n) first = n;
        if (first) RtlCopyMemory(out, Items + Head, first * sizeof(T));
        if (n > first) RtlCopyMemory(out + first, Items, (n - first) * sizeof(T));
        Discard(n);
        if (!Count) Head = 0;
        return (LONG)n;
    }
};

// Each of these five queues produces at most one finding per event. Leave
// undeliverable events in FIFO order and never allocate while holding a lock.
template<class T, ULONG Capacity>
static T *EgTakeEventBatch(EG_REPORT *Report, EG_EVENT_RING<T, Capacity> &Ring,
                           KSPIN_LOCK *Lock, LONG *Count) {
    *Count = 0;
    if (!Report || !Report->Out || KeGetCurrentIrql() != PASSIVE_LEVEL) return NULL;
    ULONG used = Report->Out->FindingCount;
    ULONG room = used < EAC_MAX_FINDINGS ? EAC_MAX_FINDINGS - used : 0;
    KIRQL oldIrql;
    KeAcquireSpinLock(Lock, &oldIrql);
    ULONG n = Ring.Count < room ? Ring.Count : room;
    if (!n) {
        g_ScanDiagnostics.Overwritten += Ring.Overwritten;
        Ring.Overwritten = 0;
        g_ScanDiagnostics.Deferred += Ring.Count;
        KeReleaseSpinLock(Lock, oldIrql);
        return NULL;
    }
    KeReleaseSpinLock(Lock, oldIrql);
    T *batch = (T *)EgAlloc(sizeof(T) * n, EG_TAG_TEMP);
    KeAcquireSpinLock(Lock, &oldIrql);
    g_ScanDiagnostics.Overwritten += Ring.Overwritten;
    Ring.Overwritten = 0;
    if (batch) *Count = Ring.Drain(batch, n);
    else ++g_ScanDiagnostics.AllocationFailures;
    g_ScanDiagnostics.Deferred += Ring.Count;
    KeReleaseSpinLock(Lock, oldIrql);
    return batch;
}

static EG_EVENT_RING<EAC_CAPTURE_INFO, EAC_CAPTURE_MAX_EVENTS> g_CaptureEvents;
static ULONG g_CaptureDroppedEvents = 0;
static KSPIN_LOCK g_CaptureLock;
static BOOLEAN g_CaptureLockInit = FALSE;

static BOOLEAN EgIsScreenCaptureProcessName(const WCHAR *Name) {
    static const WCHAR *names[] = {
        L"snippingtool", L"screenclippinghost", L"snipaste", L"sharex",
        L"greenshot", L"lightshot", L"picpick", L"snagit", L"camtasia",
        L"bandicam", L"fraps", L"dxtory", L"streamlabs", L"obs64",
        L"obs32", L"obs.exe", L"gamebar", L"xboxgamebar", L"nvspcap",
        L"nvidia share", L"faststone", L"psr.exe", L"screenrec",
        L"movavi", L"mirillis"
    };
    ULONG i;
    if (!Name) return FALSE;
    for (i = 0; i < RTL_NUMBER_OF(names); i++) {
        if (EgContainsIW(Name, names[i])) return TRUE;
    }
    return FALSE;
}

static BOOLEAN EgIsScreenCaptureModuleName(const WCHAR *Name) {
    static const WCHAR *names[] = {
        L"nvspcap64.dll", L"nvspcap32.dll", L"obs-hook64.dll",
        L"obs-hook32.dll", L"gameoverlayrenderer64.dll",
        L"gameoverlayrenderer.dll", L"discordhook64.dll",
        L"discordhook.dll", L"bandicam-hook.dll", L"bdcam.dll",
        L"sharexhook", L"snagit", L"steamoverlayvulkanlayer64.dll",
        L"steamoverlayvulkanlayer.dll", L"reshade64.dll", L"reshade32.dll",
        L"rtsshooks64.dll", L"rtsshooks.dll", L"specialk64.dll",
        L"specialk32.dll", L"nahimicosd.dll", L"discord_game_sdk.dll"
    };
    ULONG i;
    if (!Name) return FALSE;
    for (i = 0; i < RTL_NUMBER_OF(names); i++) {
        if (EgContainsIW(Name, names[i])) return TRUE;
    }
    return FALSE;
}

static VOID EgCaptureRecordEvent(ULONG Pid, ULONG Kind, const WCHAR *Name) {
    KIRQL oldIrql;
    ULONG idx;
    if (!g_CaptureLockInit || !Name) return;
    KeAcquireSpinLock(&g_CaptureLock, &oldIrql);
    if (g_CaptureEvents.Count == EAC_CAPTURE_MAX_EVENTS && g_CaptureDroppedEvents != MAXULONG)
        ++g_CaptureDroppedEvents;
    idx = g_CaptureEvents.Append();
    RtlZeroMemory(&g_CaptureEvents[idx], sizeof(EAC_CAPTURE_INFO));
    g_CaptureEvents[idx].Pid = Pid;
    g_CaptureEvents[idx].Kind = Kind;
    KeQuerySystemTime((PLARGE_INTEGER)&g_CaptureEvents[idx].Timestamp);
    RtlStringCchCopyW(g_CaptureEvents[idx].Name, EAC_CAPTURE_NAME_CHARS, Name);
    KeReleaseSpinLock(&g_CaptureLock, oldIrql);
}

static VOID EgGetCaptureStatus(EAC_CAPTURE_OUTPUT *Out) {
    EG_PROCESS_ENTRY *procs = NULL;
    ULONG procCount = 0, i, copied = 0;
    KIRQL oldIrql;
    if (!Out) return;

    Out->ProtectedPid = (ULONG)InterlockedCompareExchange(&g_ProtectedPid, 0, 0);
    if (Out->ProtectedPid != 0) Out->Flags |= EAC_CAPTURE_FLAG_PROTECTED_TARGET;

    if (NT_SUCCESS(EgGetProcessList(&procs, &procCount)) && procs) {
        for (i = 0; i < procCount; i++) {
            if (!EgIsScreenCaptureProcessName(procs[i].Name)) continue;
            if (copied < EAC_CAPTURE_MAX_RUNNING) {
                EAC_CAPTURE_INFO *e = &Out->Running[copied++];
                RtlZeroMemory(e, sizeof(*e));
                e->Pid = procs[i].Pid;
                e->Kind = EAC_CAPTURE_KIND_PROCESS;
                KeQuerySystemTime((PLARGE_INTEGER)&e->Timestamp);
                RtlStringCchCopyW(e->Name, EAC_CAPTURE_NAME_CHARS, procs[i].Name);
            } else {
                Out->Flags |= EAC_CAPTURE_FLAG_RUNNING_TRUNCATED;
            }
        }
        EgFree(procs);
    }
    Out->RunningCount = copied;
    if (copied != 0) Out->Flags |= EAC_CAPTURE_FLAG_RUNNING;

    if (g_CaptureLockInit) {
        KeAcquireSpinLock(&g_CaptureLock, &oldIrql);
        Out->DroppedEvents = g_CaptureDroppedEvents;
        Out->EventCount = 0;
        for (i = 0; i < g_CaptureEvents.Count; i++) {
            Out->Events[i] = g_CaptureEvents[i];
            Out->EventCount++;
        }
        KeReleaseSpinLock(&g_CaptureLock, oldIrql);
        if (Out->EventCount != 0) Out->Flags |= EAC_CAPTURE_FLAG_RECENT;
    }
}

static VOID EgCheckScreenCaptureTools(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount) {
    ULONG i, reported = 0;
    if (!Report) return;
    if (Procs) {
        for (i = 0; i < ProcCount && reported < 8; i++) {
            WCHAR detail[EAC_DETAIL_CHARS];
            if (!EgIsScreenCaptureProcessName(Procs[i].Name)) continue;
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"screen capture/recording tool process detected: pid=%u name=%s",
                Procs[i].Pid, Procs[i].Name);
            EgAddFinding(Report, EacFindingScreenCaptureTool, EacSeverityMedium,
                         Procs[i].Pid, 0, 0, 0, Procs[i].Name, detail);
            reported++;
            EgCaptureRecordEvent(Procs[i].Pid, EAC_CAPTURE_KIND_PROCESS, Procs[i].Name);
        }
    }
    if (g_CaptureLockInit && reported < 8) {
        ULONG eventCount, j;
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_CaptureLock, &oldIrql);
        eventCount = g_CaptureEvents.Count;
        if (eventCount > EAC_CAPTURE_MAX_EVENTS) eventCount = EAC_CAPTURE_MAX_EVENTS;
        KeReleaseSpinLock(&g_CaptureLock, oldIrql);
        for (j = 0; j < eventCount && reported < 8; j++) {
            EAC_CAPTURE_INFO ev;
            WCHAR detail[EAC_DETAIL_CHARS];
            KeAcquireSpinLock(&g_CaptureLock, &oldIrql);
            if (j >= g_CaptureEvents.Count) {
                KeReleaseSpinLock(&g_CaptureLock, oldIrql);
                break;
            }
            ev = g_CaptureEvents[j];
            KeReleaseSpinLock(&g_CaptureLock, oldIrql);
            if (ev.Kind != EAC_CAPTURE_KIND_MODULE) continue;
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"screen capture module loaded: pid=%u module=%s", ev.Pid, ev.Name);
            EgAddFinding(Report, EacFindingScreenCaptureModule, EacSeverityLow,
                         ev.Pid, 0, 0, 0, ev.Name, detail);
            reported++;
        }
    }
}

static ULONG EgBuildCapabilities(VOID) {
    ULONG caps = EAC_CAP_DEEP | EAC_CAP_KERNEL_CHECKS | EAC_CAP_HWID | EAC_CAP_SCREEN_CAPTURE |
                 EAC_CAP_DMA_GUARD | EAC_CAP_TARGET_PID | EAC_CAP_RESTRICTED_IO;
    BOOLEAN sbEnabled = FALSE, sbCapable = FALSE;
    EG_TPM_INFO tpmInfo;
    if (EgQuerySecureBootState(&sbEnabled, &sbCapable) && sbEnabled)
        caps |= EAC_CAP_SECUREBOOT;
    EgQueryTpmInfo(&tpmInfo);
    if (tpmInfo.Present) caps |= EAC_CAP_TPM;
    return caps;
}

static NTSTATUS EgReadProcessPage(ULONG Start, ULONG MaxCount, EAC_PROCESS_LIST_OUTPUT *Out);

static NTSTATUS EgDispatchDeviceControlInner(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = Irp->AssociatedIrp.SystemBuffer;
    UNREFERENCED_PARAMETER(DeviceObject);

    if (!EgGateOpen() || Irp->RequestorMode != UserMode ||
        (LONG)(ULONG_PTR)PsGetCurrentProcessId() !=
            InterlockedCompareExchange(&g_ClientPid, 0, 0)) {
        EgCompleteIrp(Irp, STATUS_ACCESS_DENIED, 0);
        return STATUS_ACCESS_DENIED;
    }
    {
        NTSTATUS accessStatus = IoValidateDeviceIoControlAccess(Irp, FILE_READ_DATA | FILE_WRITE_DATA);
        if (!NT_SUCCESS(accessStatus)) {
            EgCompleteIrp(Irp, accessStatus, 0);
            return accessStatus;
        }
    }

    // Retained ABI slots. Legacy operations do not accept inputs or return data.
    if (code == IOCTL_EAC_ENFORCE || code == IOCTL_EAC_PHYS_RW || code == IOCTL_EAC_READ_PROCESS) {
        EgCompleteIrp(Irp, STATUS_NOT_SUPPORTED, 0);
        return STATUS_NOT_SUPPORTED;
    }

    if (code == IOCTL_EAC_PROTECT) {
        EAC_PROTECT_INPUT in;
        EAC_PROTECT_OUTPUT *out;
        if (inLen < sizeof(EAC_PROTECT_INPUT) || outLen < sizeof(EAC_PROTECT_OUTPUT) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlCopyMemory(&in, buffer, sizeof(in));
        if (in.Magic != EAC_IOCTL_MAGIC ||
            (in.Flags & ~EAC_PROTECT_FLAGS_SUPPORTED) != 0) {
            EgCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        const NTSTATUS bindStatus = EgBindGame(in.Pid, in.Flags);
        if (!NT_SUCCESS(bindStatus)) {
            EgCompleteIrp(Irp, bindStatus, 0);
            return bindStatus;
        }
        out = (EAC_PROTECT_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        out->ProtectedPid = (ULONG)EgAuthGetProtectedPid();
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_PING) {
        EAC_PING_OUTPUT *ping;
        if (outLen < sizeof(EAC_PING_OUTPUT) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        ping = (EAC_PING_OUTPUT *)buffer;
        RtlZeroMemory(ping, sizeof(*ping));
        ping->Size = sizeof(*ping);
        ping->Version = EAC_GUARD_VERSION;
        ping->Capabilities = EgBuildCapabilities();
        ping->Reserved = EAC_RESPONSE_MAGIC;
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*ping));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_STATUS) {
        EAC_STATUS_OUTPUT *out;
        EG_SELF_STATUS_SNAPSHOT self;
        ULONG flags = 0, pid = 0, reasonCode = 0;
        RtlZeroMemory(&self, sizeof(self));
        if (outLen < sizeof(EAC_STATUS_OUTPUT) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        out = (EAC_STATUS_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        out->DriverState = (unsigned int)InterlockedCompareExchange((volatile LONG *)&g_LifecycleState, 0, 0);
        out->PendingWork = (unsigned int)InterlockedCompareExchange(&g_PendingWork, 0, 0);
        out->OpenCount = (unsigned int)InterlockedCompareExchange(&g_OpenCount, 0, 0);
        out->ClientPid = (unsigned int)InterlockedCompareExchange(&g_ClientPid, 0, 0);
        out->Capabilities = EgBuildCapabilities();
        EgAuthGetStatus(&flags, &pid, NULL, NULL, &reasonCode,
                        out->LastReason, EAC_STATUS_REASON_CHARS);
        out->AuthFlags = (unsigned int)flags;
        out->ProtectedPid = (unsigned int)pid;
        out->LastReasonCode = (unsigned int)reasonCode;
        EgGetSelfIntegrityStatus(&self);
        out->SelfCheckCompleted = (unsigned int)self.CheckCompleted;
        out->SelfResultValid = (unsigned int)self.ResultValid;
        out->SelfEnvironmentSkipped = (unsigned int)self.EnvironmentSkipped;
        out->SelfOverallResult = (unsigned int)self.OverallResult;
        out->SelfMemoryState = (unsigned int)self.MemoryState;
        out->SelfPhysicalState = (unsigned int)self.PhysicalState;
        out->SelfDiskState = (unsigned int)self.DiskState;
        out->SelfBaselineState = (unsigned int)self.BaselineState;
        out->SelfLastCheckTime = self.LastCheckTime;
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_CAPTURE_STATUS) {
        EAC_CAPTURE_OUTPUT *out;
        if (outLen < sizeof(EAC_CAPTURE_OUTPUT) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        out = (EAC_CAPTURE_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        out->Status = STATUS_SUCCESS;
        EgGetCaptureStatus(out);
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_DMA_STATUS) {
        EAC_DMA_OUTPUT *out;
        if (outLen < sizeof(EAC_DMA_OUTPUT) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        out = (EAC_DMA_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        out->Status = STATUS_SUCCESS;
        EgDmaGetStatus(out);
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_PROCESS_LIST) {
        EAC_PROCESS_LIST_INPUT in;
        EAC_PROCESS_LIST_OUTPUT *out;
        if (inLen < sizeof(in) || outLen < sizeof(*out) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlCopyMemory(&in, buffer, sizeof(in));
        if (in.Magic != EAC_IOCTL_MAGIC || in.Version != EAC_GUARD_VERSION) {
            EgCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        out = (EAC_PROCESS_LIST_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        out->StartIndex = in.StartIndex;
        out->Status = (unsigned int)EgReadProcessPage(in.StartIndex, in.MaxCount, out);
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_MODULE_LIST) {
        EAC_MODULE_LIST_INPUT in;
        EAC_MODULE_LIST_OUTPUT *out;
        EG_KERNEL_MODULE_INFO *mods = NULL;
        ULONG total = 0, i, maxCount, start, copied = 0;
        NTSTATUS st;
        if (inLen < sizeof(in) || outLen < sizeof(*out) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlCopyMemory(&in, buffer, sizeof(in));
        if (in.Magic != EAC_IOCTL_MAGIC || in.Version != EAC_GUARD_VERSION) {
            EgCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        out = (EAC_MODULE_LIST_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        st = EgGetKernelModules(&mods, &total);
        out->Status = (unsigned int)st;
        out->TotalCount = total;
        out->StartIndex = in.StartIndex;
        maxCount = in.MaxCount ? in.MaxCount : EAC_MAX_KERNEL_MODULE_ENTRIES;
        if (maxCount > EAC_MAX_KERNEL_MODULE_ENTRIES) maxCount = EAC_MAX_KERNEL_MODULE_ENTRIES;
        start = in.StartIndex;
        if (NT_SUCCESS(st) && mods) {
            for (i = 0; i < maxCount && start + i < total; i++) {
                EG_KERNEL_MODULE_INFO *m = &mods[start + i];
                EAC_MODULE_INFO *e = &out->Entries[copied++];
                e->Base = (unsigned long long)m->Base;
                e->Size = m->Size;
                RtlStringCchCopyW(e->Name, EAC_MODULE_NAME_CHARS, m->Name);
                RtlStringCchCopyW(e->Path, EAC_MODULE_NAME_CHARS, m->Path);
            }
        }
        out->Count = copied;
        if (mods) EgFree(mods);
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_PROCESS_MODULES) {
        EAC_PROCESS_MODULES_INPUT in;
        EAC_PROCESS_MODULES_OUTPUT *out;
        PEPROCESS target = NULL;
        EG_MODULE_RANGE *mods = NULL;
        ULONG maxCount, i, found = 0;
        NTSTATUS st = STATUS_SUCCESS;
        if (inLen < sizeof(in) || outLen < sizeof(*out) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlCopyMemory(&in, buffer, sizeof(in));
        if (in.Magic != EAC_IOCTL_MAGIC || in.Version != EAC_GUARD_VERSION || in.Pid <= 4) {
            EgCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        out = (EAC_PROCESS_MODULES_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        out->Pid = in.Pid;
        maxCount = in.MaxCount ? in.MaxCount : EAC_MAX_PROCESS_MODULE_ENTRIES;
        if (maxCount > EAC_MAX_PROCESS_MODULE_ENTRIES) maxCount = EAC_MAX_PROCESS_MODULE_ENTRIES;
        st = EgReferenceAllowedTarget(in.Pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, &target);
        if (NT_SUCCESS(st)) {
            mods = (EG_MODULE_RANGE *)EgAlloc(sizeof(*mods) * maxCount, EG_TAG_TEMP);
            if (!mods) {
                st = STATUS_INSUFFICIENT_RESOURCES;
            } else if (NT_SUCCESS(st = PsAcquireProcessExitSynchronization(target))) {
                if (!EgReadModulesFromPeb(target, mods, maxCount, &found)) st = STATUS_UNSUCCESSFUL;
                PsReleaseProcessExitSynchronization(target);
            }
            ObDereferenceObject(target);
        }
        out->Status = (unsigned int)st;
        if (NT_SUCCESS(st) && mods) {
            for (i = 0; i < found && i < maxCount; i++) {
                EAC_MODULE_INFO *e = &out->Entries[i];
                e->Base = (unsigned long long)mods[i].Base;
                e->Size = mods[i].Size;
                RtlStringCchCopyW(e->Name, EAC_MODULE_NAME_CHARS, mods[i].Name);
                RtlStringCchCopyW(e->Path, EAC_MODULE_NAME_CHARS, mods[i].Path);
            }
            out->Count = found;
        }
        if (mods) EgFree(mods);
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_PROCESS_THREADS) {
        EAC_THREAD_LIST_INPUT in;
        EAC_THREAD_LIST_OUTPUT *out;
        PEPROCESS target = NULL;
        PULONG tids = NULL;
        ULONG maxCount, found = 0, i;
        NTSTATUS st = STATUS_SUCCESS;
        if (inLen < sizeof(in) || outLen < sizeof(*out) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlCopyMemory(&in, buffer, sizeof(in));
        if (in.Magic != EAC_IOCTL_MAGIC || in.Version != EAC_GUARD_VERSION || in.Pid <= 4) {
            EgCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        out = (EAC_THREAD_LIST_OUTPUT *)buffer;
        RtlZeroMemory(out, sizeof(*out));
        out->Size = sizeof(*out);
        out->Version = EAC_GUARD_VERSION;
        out->Magic = EAC_RESPONSE_MAGIC;
        out->Pid = in.Pid;
        maxCount = in.MaxCount ? in.MaxCount : EAC_MAX_THREAD_ENTRIES;
        if (maxCount > EAC_MAX_THREAD_ENTRIES) maxCount = EAC_MAX_THREAD_ENTRIES;
        st = EgReferenceAllowedTarget(in.Pid, PROCESS_QUERY_INFORMATION, &target);
        if (NT_SUCCESS(st)) {
            tids = (PULONG)EgAlloc(sizeof(ULONG) * maxCount, EG_TAG_TEMP);
            if (!tids) {
                st = STATUS_INSUFFICIENT_RESOURCES;
            } else if (NT_SUCCESS(st = PsAcquireProcessExitSynchronization(target))) {
                st = EgGetProcessThreadIds(in.Pid, tids, maxCount, &found);
                PsReleaseProcessExitSynchronization(target);
            }
            ObDereferenceObject(target);
        }
        out->Status = (unsigned int)st;
        if (NT_SUCCESS(st) && tids) {
            for (i = 0; i < found && i < maxCount; i++) out->Entries[i].Tid = tids[i];
            out->Count = found;
        }
        if (tids) EgFree(tids);
        EgCompleteIrp(Irp, STATUS_SUCCESS, sizeof(*out));
        return STATUS_SUCCESS;
    }

    if (code == IOCTL_EAC_SCAN) {
        EAC_SCAN_INPUT input;
        NTSTATUS st;
        if (inLen < sizeof(EAC_SCAN_INPUT) || outLen < sizeof(EAC_SCAN_OUTPUT) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlCopyMemory(&input, buffer, sizeof(input));
        if (input.Size != sizeof(EAC_SCAN_INPUT)) input.Size = sizeof(EAC_SCAN_INPUT);
        if (input.Magic != EAC_IOCTL_MAGIC) {
            EgCompleteIrp(Irp, STATUS_INVALID_PARAMETER, 0);
            return STATUS_INVALID_PARAMETER;
        }
        st = EgQueueWork(Irp, EG_IOCTL_SCAN, &input);
        if (st != STATUS_PENDING) {
            EgCompleteIrp(Irp, st, 0);
            return st;
        }
        return STATUS_PENDING;
    }

    if (code == IOCTL_EAC_HWID) {
        NTSTATUS st;
        if (outLen < sizeof(EAC_HWID_OUTPUT) || !buffer) {
            EgCompleteIrp(Irp, STATUS_BUFFER_TOO_SMALL, 0);
            return STATUS_BUFFER_TOO_SMALL;
        }
        st = EgQueueWork(Irp, EG_IOCTL_HWID, NULL);
        if (st != STATUS_PENDING) {
            EgCompleteIrp(Irp, st, 0);
            return st;
        }
        return STATUS_PENDING;
    }

    EgCompleteIrp(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    return STATUS_INVALID_DEVICE_REQUEST;
}

// Synchronous controls also touch shared state. Queued requests transfer
// ownership to g_PendingWork before this dispatch reference is released.
_Use_decl_annotations_
static NTSTATUS EgDispatchDeviceControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || KeAreAllApcsDisabled()) {
        EgCompleteIrp(Irp, STATUS_INVALID_DEVICE_STATE, 0);
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (!ExAcquireRundownProtection(&g_ControlRundown)) {
        EgCompleteIrp(Irp, STATUS_DELETE_PENDING, 0);
        return STATUS_DELETE_PENDING;
    }
    NTSTATUS status = EgDispatchDeviceControlInner(DeviceObject, Irp);
    ExReleaseRundownProtection(&g_ControlRundown);
    return status;
}

extern "C" _Use_decl_annotations_ NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNICODE_STRING devName, symName, sddl;
    PDEVICE_OBJECT device = NULL;
    NTSTATUS st;
    NTSTATUS cleanupStatus;
    UNREFERENCED_PARAMETER(RegistryPath);

    InterlockedExchange(&g_LifecycleState, EgStateInitializing);
    g_InitFailureStatus = STATUS_SUCCESS;
    g_InitFailureStage = NULL;
    g_FinalCleanupStatus = STATUS_SUCCESS;
    g_FinalCleanupPending = FALSE;
    InterlockedExchange(&g_Unloading, 0);
    InterlockedExchange(&g_Armed, 0);
    InterlockedExchange(&g_KillSwitch, 1);
    InterlockedExchange(&g_ScanBusy, 0);
    InterlockedExchange(&g_PendingWork, 0);
    InterlockedExchange(&g_OpenCount, 0);
    InterlockedExchange(&g_ClientPid, 0);
    ExInitializeRundownProtection(&g_ControlRundown);
    KeInitializeSpinLock(&g_AuthLock);
    KeInitializeSpinLock(&g_SelfStatusLock);
    if (!g_CaptureLockInit) {
        KeInitializeSpinLock(&g_CaptureLock);
        g_CaptureLockInit = TRUE;
    }
    if (!g_DmaLockInit) {
        KeInitializeSpinLock(&g_DmaLock);
        g_DmaLockInit = TRUE;
    }
    InterlockedExchange(&g_ProtectedPid, 0);
    InterlockedExchange(&g_AutoProtect, 0);
    InterlockedExchange(&g_IntegrityRevoked, 0);
    InterlockedExchange(&g_AuthReasonCode, EAC_AUTH_REASON_NONE);
    g_AuthReason[0] = 0;
    if (!g_WorkLockInit) {
        KeInitializeSpinLock(&g_WorkLock);
        KeInitializeEvent(&g_WorkDrained, NotificationEvent, TRUE);
        g_WorkLockInit = TRUE;
    }
    if (!EgInitPoolAllocator()) {
        EgLogInitFailure("EgInitPoolAllocator", STATUS_PROCEDURE_NOT_FOUND);
        InterlockedExchange(&g_LifecycleState, EgStateFailed);
        return STATUS_PROCEDURE_NOT_FOUND;
    }

    RtlInitUnicodeString(&devName, EAC_GUARD_DEVICE_NAME);
    RtlInitUnicodeString(&symName, EAC_GUARD_SYMLINK_NAME);
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    st = IoCreateDeviceSecure(DriverObject, 0, &devName, FILE_DEVICE_UNKNOWN,
                              FILE_DEVICE_SECURE_OPEN, FALSE, &sddl,
                              &g_EacGuardDeviceClassGuid, &device);
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("IoCreateDeviceSecure", st);
        InterlockedExchange(&g_LifecycleState, EgStateFailed);
        return st;
    }
    g_DeviceObject = device;
    g_CleanupState.ControlDevice = EgResourceActive;
    st = IoCreateSymbolicLink(&symName, &devName);
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("IoCreateSymbolicLink", st);
        goto rollback;
    }
    g_SymlinkCreated = TRUE;
    g_CleanupState.ControlSymlink = EgResourceActive;
    device->Flags |= DO_BUFFERED_IO;

    DriverObject->MajorFunction[IRP_MJ_CREATE] = EgDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = EgDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLEANUP] = EgDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = EgDispatchDeviceControl;
    // Filter Manager installs the unload entry point at FltRegisterFilter and invokes
    // EgfUnload for normal unload; failed DriverEntry is rolled back explicitly below.

    st = EgInitMinifilter(DriverObject);
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitMinifilter", st);
        goto rollback;
    }
    st = EgInitWfp(device);
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitWfp", st);
        goto rollback;
    }
    st = EgInitProcessMonitor();
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitProcessMonitor", st);
        goto rollback;
    }
    st = EgInitThreadImageMonitor();
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitThreadImageMonitor", st);
        goto rollback;
    }
    st = EgInitNmiMonitor();
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitNmiMonitor", st);
        goto rollback;
    }
    st = EgInitObCallbacks();
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitObCallbacks", st);
        goto rollback;
    }
    st = EgInitRegistryMonitor(DriverObject);
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitRegistryMonitor", st);
        goto rollback;
    }
    st = EgInitSelfIntegrity(DriverObject);
    if (!NT_SUCCESS(st)) {
        EgLogInitFailure("EgInitSelfIntegrity", st);
        goto rollback;
    }

    InterlockedExchange(&g_LifecycleState, EgStateRunning);
    InterlockedExchange(&g_KillSwitch, 0);
    InterlockedExchange(&g_Armed, 1);
    return STATUS_SUCCESS;

rollback:
    EgMarkShutdown(EgStateFailed);
    ExWaitForRundownProtectionRelease(&g_ControlRundown);
    cleanupStatus = EgRunCleanup(TRUE);
    EgEnsureRuntimeCallbacksStopped();
    cleanupStatus = EgRunCleanup(TRUE);
    DbgPrint("[EacGuard] rollback: initStage=%s initStatus=0x%08X cleanupStatus=0x%08X cleanupPending=%u\n",
             g_InitFailureStage ? g_InitFailureStage : "none", st, cleanupStatus, g_FinalCleanupPending);
    InterlockedExchange(&g_LifecycleState, EgStateFailed);
    return st;
}

static VOID EgProcessIndexRefreshFromList(const EG_PROCESS_ENTRY *Procs, ULONG Count);
static VOID EgThreadTreeRefresh(VOID);
static VOID EgIncompleteSnapshot(EG_REPORT *Report, const WCHAR *Name, ULONG_PTR Address);
static VOID EgCheckNmiSampling(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
static VOID EgCheckThreadCidTable(EG_REPORT *Report);
static VOID EgCheckDpcStackSampling(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
static VOID EgCheckApcStackSampling(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
static VOID EgCheckLoadedModuleChain(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
static VOID EgCheckWin32kDxgInterface(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount, EG_PROCESS_ENTRY *Procs, ULONG ProcCount);
static VOID EgCheckDwmModuleSnapshot(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount);
static VOID EgFlushDwmDxgiEvents(EG_REPORT *Report);
static VOID EgCheckPageTableConsistency(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);

VOID EgRunScan(EAC_SCAN_OUTPUT *Out, EAC_SCAN_INPUT *Input, PEPROCESS Target) {
    EG_REPORT report;
    EG_PROCESS_ENTRY *procs = NULL;
    EG_KERNEL_MODULE_INFO *mods = NULL;
    ULONG procCount = 0, modCount = 0;
    if (!Out || !Input) return;
    RtlZeroMemory(&report, sizeof(report));
    report.Out = Out;
    report.TargetPid = Input->TargetPid;
    report.Flags = Input->Flags;
    EgDmaBeginScan();

    EgFlushProcessEvents(&report);
    EgFlushThreadEvents(&report);
    EgFlushImageEvents(&report);
    EgFlushDwmDxgiEvents(&report);
    EgFlushRegistryEvents(&report);
    EgCheckSelfIntegrity(&report);

    if (NT_SUCCESS(EgGetProcessList(&procs, &procCount)) && procs) {
        EgCheckHiddenProcesses(&report, procs, procCount);
        EgCheckSuspiciousProcessNames(&report, procs, procCount);
        EgCheckScreenCaptureTools(&report, procs, procCount);
    }
    /* Active enumeration repairs any process/thread callback gaps in the indexes. */
    EgProcessIndexRefreshFromList(procs, procCount);
    EgThreadTreeRefresh();
    EgCheckThreadCidTable(&report);

    if (Input->TargetPid != 0) {
        if (EgTargetStillActive(Target, Input->TargetPid) &&
            NT_SUCCESS(PsAcquireProcessExitSynchronization(Target))) {
            EgScanTargetProcess(&report, Input->TargetPid, Target);
            PsReleaseProcessExitSynchronization(Target);
            if (EgTargetStillActive(Target, Input->TargetPid))
                EgCheckHandlesToProcess(&report, Input->TargetPid);
            else
                EgIncompleteSnapshot(&report, L"target exited before handle check", 0);
        } else {
            EgIncompleteSnapshot(&report, L"target exited before scan", 0);
        }
    }

    if (NT_SUCCESS(EgGetKernelModules(&mods, &modCount)) && mods) {
        EgCheckKernelModules(&report, mods, modCount);
        EgCheckLoadedModuleChain(&report, mods, modCount);
        EgCheckWin32kDxgInterface(&report, mods, modCount, procs, procCount);
        EgCheckDwmModuleSnapshot(&report, procs, procCount);
        EgCheckPageTableConsistency(&report, mods, modCount);
        EgCheckDriverObjects(&report, mods, modCount);
        EgCheckSsdt(&report, mods, modCount);
        EgCheckKernelPatches(&report, mods, modCount);
        EgCheckLoadedModuleHeaders(&report, mods, modCount);
        EgCheckHardwareModuleIntegrity(&report, mods, modCount);
        EgCheckDmaHelperDrivers(&report, mods, modCount);
        EgCheckHalDispatchTable(&report, mods, modCount);
        EgCheckPhysicalMemoryImages(&report, mods, modCount);
        EgCheckUnbackedKernelThreads(&report, mods, modCount);
        EgCheckCurrentStack(&report, mods, modCount);
    }

    /* NMI and DPC cross-processor execution/stack validation (same module map). */
    EgCheckNmiSampling(&report, mods, modCount);
    EgCheckDpcStackSampling(&report, mods, modCount);
    EgCheckApcStackSampling(&report, mods, modCount);

    EgCheckPoolTags(&report);
    EgCheckBigPoolTdl(&report);
    EgCheckVmAndDebugger(&report);
    EgCheckDmaPlatform(&report);
    EgCheckPciDevices(&report);
    EgCheckBootConfiguration(&report);
    EgCheckHardwareTrust(&report);

    if ((Input->Flags & EAC_SCAN_FLAG_SCAN_ALL) || Input->TargetPid == 0) {
        if (procs) EgScanProcessModulesAll(&report, procs, procCount);
    }
    EgCheckPhysicalMemoryHandlesLimited(&report,
        (Input->Flags & EAC_SCAN_FLAG_DEEP) ? 50000 : 5000);
    EgDmaFinalizeScan();

    {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"scan complete: %u processes, %u kernel modules, target PID %u, flags=0x%x",
            procCount, modCount, Input->TargetPid, Input->Flags);
        EgAddFinding(&report, EacFindingInfo, EacSeverityInfo, 0, 0, 0, 0,
                     L"eac_guard", detail);
    }
    if (procs) EgFree(procs);
    if (mods) EgFree(mods);
}


// ===================== eg_util.c =====================

// ntoskrnl functions not declared by the WDK public headers in all toolchains.

PVOID EgAlloc(SIZE_T Size, ULONG Tag) {
    if (Size == 0) return NULL;
    // Prefer ExAllocatePool2: NX non-paged, zero-initialized, HVCI-friendly.
    // Fall back to NonPagedPoolNx on downlevel Windows 10 builds where ExAllocatePool2
    // is unavailable; both paths stay non-executable and compatible with NTDDI_WIN10.
    if (g_ExAllocatePool2)
        return g_ExAllocatePool2(POOL_FLAG_NON_PAGED, Size, Tag);
    if (g_ExAllocatePoolWithTag) {
        PVOID p = g_ExAllocatePoolWithTag(NonPagedPoolNx, Size, Tag);
        // Keep the initialization contract identical to ExAllocatePool2 (zeroed memory).
        if (p) RtlZeroMemory(p, Size);
        return p;
    }
    return NULL;
}

VOID EgFree(PVOID P) {
    if (P) ExFreePool(P);
}

VOID EgZero(PVOID P, SIZE_T Size) {
    RtlZeroMemory(P, Size);
}

VOID EgWidenAscii(const UCHAR *Src, WCHAR *Dst, ULONG DstChars) {
    ULONG i = 0;
    if (!Dst || DstChars == 0) return;
    if (Src) {
        while (i + 1 < DstChars && Src[i] != 0) {
            Dst[i] = (WCHAR)Src[i];
            i++;
        }
    }
    Dst[i] = 0;
}

VOID EgCopyUnicode(UNICODE_STRING *Dst, const WCHAR *Src, const WCHAR *Fallback) {
    if (!Dst) return;
    RtlZeroMemory(Dst, sizeof(*Dst));
    if (Src && Src[0]) {
        size_t len = 0;
        while (len < 259 && Src[len]) len++;
        Dst->Buffer = (PWSTR)Src;
        Dst->Length = (USHORT)(len * sizeof(WCHAR));
        Dst->MaximumLength = (USHORT)((len + 1) * sizeof(WCHAR));
    } else if (Fallback) {
        EgCopyUnicode(Dst, Fallback, NULL);
    }
}

VOID EgBaseNameW(const WCHAR *Path, WCHAR *Out, ULONG OutChars) {
    const WCHAR *p, *last = NULL;
    if (!Out || OutChars == 0) return;
    Out[0] = 0;
    if (!Path) return;
    for (p = Path; *p; p++) {
        if (*p == L'\\' || *p == L'/') last = p;
    }
    RtlStringCchCopyW(Out, OutChars, last ? last + 1 : Path);
}

static WCHAR EgUpW(WCHAR c) {
    if (c >= L'a' && c <= L'z') return (WCHAR)(c - L'a' + L'A');
    return c;
}

static WCHAR EgLowW(WCHAR c) {
    if (c >= L'A' && c <= L'Z') return (WCHAR)(c - L'A' + L'a');
    return c;
}

BOOLEAN EgEqualsIW(const WCHAR *A, const WCHAR *B) {
    if (!A || !B) return FALSE;
    while (*A && *B) {
        if (EgLowW(*A) != EgLowW(*B)) return FALSE;
        A++; B++;
    }
    return (*A == 0 && *B == 0);
}

BOOLEAN EgContainsIW(const WCHAR *Haystack, const WCHAR *Needle) {
    size_t nlen;
    const WCHAR *h;
    if (!Haystack || !Needle) return FALSE;
    nlen = 0;
    while (Needle[nlen]) nlen++;
    if (nlen == 0) return TRUE;
    for (h = Haystack; *h; h++) {
        size_t i = 0;
        while (i < nlen && h[i] && EgLowW(h[i]) == EgLowW(Needle[i])) i++;
        if (i == nlen) return TRUE;
    }
    return FALSE;
}

BOOLEAN EgEndsWithIW(const WCHAR *Str, const WCHAR *Suffix) {
    size_t slen = 0, tlen = 0;
    if (!Str || !Suffix) return FALSE;
    while (Suffix[slen]) slen++;
    while (Str[tlen]) tlen++;
    if (tlen < slen) return FALSE;
    return EgEqualsIW(Str + tlen - slen, Suffix);
}

VOID EgAddFinding(EG_REPORT *Report, ULONG Id, ULONG Severity, ULONG Pid, ULONG Tid,
                  ULONG Aux, ULONGLONG Address, const WCHAR *Name, const WCHAR *Detail) {
    EAC_SCAN_OUTPUT *out;
    EAC_FINDING *f;
    if (!Report || !Report->Out) return;
    out = Report->Out;
    if (out->FindingCount >= EAC_MAX_FINDINGS) {
        if (g_ScanDiagnostics.OmittedFindings != MAXULONG) ++g_ScanDiagnostics.OmittedFindings;
        return;
    }
    f = &out->Findings[out->FindingCount++];
    RtlZeroMemory(f, sizeof(*f));
    f->Id = Id;
    f->Severity = Severity;
    f->Pid = Pid;
    f->ThreadId = Tid;
    f->Aux = Aux;
    f->Address = Address;
    if (Name) RtlStringCchCopyW(f->Name, EAC_NAME_CHARS, Name);
    if (Detail) RtlStringCchCopyW(f->Detail, EAC_DETAIL_CHARS, Detail);
}

static BOOLEAN EgSystemSnapshotFits(ULONG Class, const VOID *Buffer, ULONG Bytes);

NTSTATUS EgQuerySystemInformation(ULONG Class, PVOID *Buffer, ULONG *SizeOut) {
    ULONG size = 0x100000;
    int i;
    if (!Buffer || !SizeOut) return STATUS_INVALID_PARAMETER;
    *Buffer = NULL;
    *SizeOut = 0;
    for (i = 0; i < 8; i++) {
        PVOID buf = EgAlloc(size, EG_TAG_TEMP);
        ULONG ret = 0;
        NTSTATUS st;
        if (!buf) return STATUS_INSUFFICIENT_RESOURCES;
        st = ZwQuerySystemInformation(Class, buf, size, &ret);
        if (st == STATUS_INFO_LENGTH_MISMATCH || st == STATUS_BUFFER_TOO_SMALL) {
            EgFree(buf);
            if (ret == 0) ret = size * 2;
            if (ret > 64u * 1024u * 1024u) return STATUS_INSUFFICIENT_RESOURCES;
            size = ret + 0x10000;
            continue;
        }
        if (!NT_SUCCESS(st)) {
            EgFree(buf);
            return st;
        }
        // Callers parse counted lists. Reject truncated fixed headers.
        if (ret > size || (ret != 0 && ret < 2 * sizeof(ULONG_PTR)) ||
            !EgSystemSnapshotFits(Class, buf, ret ? ret : size)) {
            EgFree(buf);
            return STATUS_INFO_LENGTH_MISMATCH;
        }
        *Buffer = buf;
        *SizeOut = ret ? ret : size;
        return STATUS_SUCCESS;
    }
    return STATUS_INSUFFICIENT_RESOURCES;
}

static ULONG EgProcessRecordBytes(const EG_SYSTEM_PROCESS_INFORMATION *Record, SIZE_T Remaining) {
    if (Remaining < sizeof(*Record) || Remaining > MAXULONG) return 0;
    ULONG next = Record->NextEntryOffset;
    if (!next) return (ULONG)Remaining;
    if (next < sizeof(*Record) || next > Remaining || (next % sizeof(ULONG_PTR))) return 0;
    return next;
}

// An incomplete enumeration cannot be used as evidence that an object is absent.
static BOOLEAN EgSystemSnapshotFits(ULONG Class, const VOID *Buffer, ULONG Bytes) {
    if (!Buffer) return FALSE;
    if (Class == 11) {
        const ULONG header = FIELD_OFFSET(EG_RTL_PROCESS_MODULES, Modules);
        const EG_RTL_PROCESS_MODULES *modules = (const EG_RTL_PROCESS_MODULES *)Buffer;
        return Bytes >= header && modules->NumberOfModules != 0 &&
               modules->NumberOfModules <= (Bytes - header) / sizeof(modules->Modules[0]);
    }
    if (Class != 5) return TRUE;
    const UCHAR *p = (const UCHAR *)Buffer;
    while (Bytes >= sizeof(EG_SYSTEM_PROCESS_INFORMATION)) {
        const EG_SYSTEM_PROCESS_INFORMATION *record = (const EG_SYSTEM_PROCESS_INFORMATION *)p;
        ULONG span = EgProcessRecordBytes(record, Bytes);
        if (!span || record->NumberOfThreads >
            (span - sizeof(*record)) / sizeof(EG_SYSTEM_THREAD_INFORMATION)) return FALSE;
        if (!record->NextEntryOffset) return TRUE;
        Bytes -= span;
        p += span;
    }
    return FALSE;
}

// Both output structures contain only values and a fixed-size UTF-16 name.
// The caller supplies zeroed storage. Never publish a pointer into a snapshot.
template<class T>
static VOID EgCopyProcessRow(T *e, const EG_SYSTEM_PROCESS_INFORMATION *spi, ULONG recordBytes) {
    static_assert(sizeof(e->Name) == 260 * sizeof(WCHAR), "Process name ABI changed");
    e->Pid = (ULONG)(ULONG_PTR)spi->UniqueProcessId;
    e->Ppid = (ULONG)(ULONG_PTR)spi->InheritedFromUniqueProcessId;
    e->Threads = spi->NumberOfThreads;
    e->Handles = spi->HandleCount;
    e->CreateTime = (ULONGLONG)spi->CreateTime.QuadPart;
    ULONG_PTR base = (ULONG_PTR)spi;
    ULONG_PTR name = (ULONG_PTR)spi->ImageName.Buffer;
    if (name >= base && name - base < recordBytes &&
        name % sizeof(WCHAR) == 0 && spi->ImageName.Length <= spi->ImageName.MaximumLength &&
        spi->ImageName.Length <= recordBytes - (name - base) &&
        spi->ImageName.Length && !(spi->ImageName.Length % sizeof(WCHAR))) {
        size_t chars = spi->ImageName.Length / sizeof(WCHAR);
        if (chars >= 260) chars = 259;
        RtlStringCchCopyNW(e->Name, 260, spi->ImageName.Buffer, chars);
    }
}

// EgQuerySystemInformation validates the complete record chain before use.
// Walk the visible prefix to count all entries, decoding only the requested
// interval. Test total >= Start before subtracting, including for MAXULONG.
template<class T>
static ULONG EgProjectProcessList(const VOID *Buffer, ULONG Bytes, ULONG Start,
                                   T *Rows, ULONG Capacity) {
    const UCHAR *p = (const UCHAR *)Buffer;
    ULONG total = 0;
    if (!p) return 0;
    while (total < EG_MAX_PROCESSES && Bytes >= sizeof(EG_SYSTEM_PROCESS_INFORMATION)) {
        const EG_SYSTEM_PROCESS_INFORMATION *record = (const EG_SYSTEM_PROCESS_INFORMATION *)p;
        ULONG span = EgProcessRecordBytes(record, Bytes);
        if (!span) return 0;
        if (Rows && total >= Start && total - Start < Capacity)
            EgCopyProcessRow(&Rows[total - Start], record, span);
        ++total;
        if (!record->NextEntryOffset) return total;
        Bytes -= span;
        p += span;
    }
    return total == EG_MAX_PROCESSES ? total : 0;
}

static ULONG EgProcessListCapacity(const VOID *Buffer, ULONG Bytes) {
    return EgProjectProcessList<EG_PROCESS_ENTRY>(Buffer, Bytes, 0, NULL, 0);
}

// Surface only a single page in the existing zeroed METHOD_BUFFERED output.
// Preserve a fresh system snapshot per call and the original count cap.
static NTSTATUS EgReadProcessPage(ULONG Start, ULONG MaxCount, EAC_PROCESS_LIST_OUTPUT *Out) {
    PVOID buf = NULL;
    ULONG size = 0;
    NTSTATUS st = EgQuerySystemInformation(5, &buf, &size);
    if (!NT_SUCCESS(st)) return st;
    ULONG limit = MaxCount;
    if (!limit || limit > EAC_MAX_PROCESS_ENTRIES) limit = EAC_MAX_PROCESS_ENTRIES;
    ULONG total = EgProjectProcessList(buf, size, Start, Out->Entries, limit);
    EgFree(buf);
    if (!total) {
        RtlZeroMemory(Out->Entries, sizeof(Out->Entries));
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    Out->TotalCount = total;
    ULONG remaining = Start < total ? total - Start : 0;
    Out->Count = remaining < limit ? remaining : limit;
    return STATUS_SUCCESS;
}

NTSTATUS EgGetProcessList(EG_PROCESS_ENTRY **List, PULONG Count) {
    PVOID buf = NULL;
    ULONG size = 0;
    if (!List || !Count) return STATUS_INVALID_PARAMETER;
    *List = NULL;
    *Count = 0;
    NTSTATUS st = EgQuerySystemInformation(5, &buf, &size);
    if (!NT_SUCCESS(st)) return st;
    const ULONG capacity = EgProcessListCapacity(buf, size);
    if (!capacity) {
        EgFree(buf);
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    // Both EgAlloc paths return zeroed memory, including unused name bytes.
    EG_PROCESS_ENTRY *arr = (EG_PROCESS_ENTRY *)EgAlloc(sizeof(*arr) * capacity, EG_TAG_PROCLIST);
    if (!arr) {
        EgFree(buf);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ULONG count = EgProjectProcessList(buf, size, 0, arr, capacity);
    EgFree(buf);
    if (count != capacity) {
        EgFree(arr);
        return STATUS_INFO_LENGTH_MISMATCH;
    }
    *List = arr;
    *Count = count;
    return STATUS_SUCCESS;
}

NTSTATUS EgGetProcessThreadIds(ULONG Pid, PULONG Tids, ULONG MaxTids, PULONG Count) {
    PVOID buf = NULL;
    ULONG size = 0;
    PUCHAR p, end;
    NTSTATUS st;
    ULONG found = 0;
    if (!Tids || !Count) return STATUS_INVALID_PARAMETER;
    *Count = 0;
    st = EgQuerySystemInformation(5, &buf, &size);
    if (!NT_SUCCESS(st)) return st;
    p = (PUCHAR)buf;
    end = p + size;
    while (p < end) {
        EG_SYSTEM_PROCESS_INFORMATION *spi = (EG_SYSTEM_PROCESS_INFORMATION *)p;
        ULONG recordBytes = EgProcessRecordBytes(spi, (SIZE_T)(end - p));
        if (!recordBytes) break;
        if ((ULONG)(ULONG_PTR)spi->UniqueProcessId == Pid) {
            ULONG i;
            PUCHAR t = p + sizeof(EG_SYSTEM_PROCESS_INFORMATION);
            for (i = 0; i < spi->NumberOfThreads && found < MaxTids; i++) {
                EG_SYSTEM_THREAD_INFORMATION *ti;
                if ((SIZE_T)((p + recordBytes) - t) < sizeof(*ti)) break;
                ti = (EG_SYSTEM_THREAD_INFORMATION *)t;
                Tids[found++] = (ULONG)(ULONG_PTR)ti->ClientId.UniqueThread;
                t += sizeof(EG_SYSTEM_THREAD_INFORMATION);
            }
            break;
        }
        if (spi->NextEntryOffset == 0) break;
        p += recordBytes;
    }
    EgFree(buf);
    *Count = found;
    return STATUS_SUCCESS;
}

/* ================= process hash index / thread red-black tree ================= */
/*
 * Process and thread monitoring use two independent indexes in addition to the
 * notify callbacks and active enumeration:
 *   - process hash table (PID -> process record) for O(1) lookups/updates
 *   - thread red-black tree (TID -> thread record) for O(log n) lookups/updates
 * The indexes are maintained by callbacks, populated/refreshed by active
 * enumeration, and released only after the corresponding notify routines have
 * been removed (the unload barrier waits for workers before this point).
 */

#define EG_PROCESS_HASH_BUCKETS 512u
#define EG_PROCESS_INDEX_NAME_CHARS 64

typedef struct _EG_PROCESS_INDEX_ENTRY {
    LIST_ENTRY Link;
    ULONG Pid;
    ULONG Ppid;
    ULONG Threads;
    ULONG Flags;
    ULONGLONG CreateTime;
    WCHAR Name[EG_PROCESS_INDEX_NAME_CHARS];
} EG_PROCESS_INDEX_ENTRY;

static LIST_ENTRY g_ProcessHashBuckets[EG_PROCESS_HASH_BUCKETS];
static KSPIN_LOCK g_ProcessHashLock;
// Odd generations are open, even generations are closed. Readers check
// their admission token again under the lock after each allocation gap.
static volatile LONG g_ProcessHashGeneration;
static LONG g_ProcessHashCount = 0;

static ULONG EgProcessHashBucket(ULONG Pid) {
    // Preserve entropy in the high bits when real PIDs are multiples of four.
    static_assert(EG_PROCESS_HASH_BUCKETS == (1u << 9), "Update the hash shift for another bucket count");
    return (Pid * 2654435761u) >> 23;
}

static VOID EgProcessIndexInit(VOID) {
    // Driver initialization is serialized before callback registration.
    LONG generation = ReadAcquire(&g_ProcessHashGeneration);
    if (generation & 1) return;
    if (!generation) {
        KeInitializeSpinLock(&g_ProcessHashLock);
        for (ULONG i = 0; i < EG_PROCESS_HASH_BUCKETS; i++)
            InitializeListHead(&g_ProcessHashBuckets[i]);
    }
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProcessHashLock, &oldIrql);
    if (generation == ReadAcquire(&g_ProcessHashGeneration))
        WriteRelease(&g_ProcessHashGeneration, (LONG)((ULONG)generation + 1u));
    KeReleaseSpinLock(&g_ProcessHashLock, oldIrql);
}

static VOID EgProcessIndexCleanup(VOID) {
    LONG generation = ReadAcquire(&g_ProcessHashGeneration);
    if (!(generation & 1)) return;
    LIST_ENTRY freeList;
    InitializeListHead(&freeList);
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProcessHashLock, &oldIrql);
    if (generation == ReadAcquire(&g_ProcessHashGeneration)) {
        WriteRelease(&g_ProcessHashGeneration, (LONG)((ULONG)generation + 1u));
        // Splice entire buckets to avoid a node-by-node walk at DISPATCH_LEVEL.
        for (ULONG i = 0; i < EG_PROCESS_HASH_BUCKETS; ++i) {
            PLIST_ENTRY head = &g_ProcessHashBuckets[i];
            if (IsListEmpty(head)) continue;
            freeList.Blink->Flink = head->Flink;
            head->Flink->Blink = freeList.Blink;
            freeList.Blink = head->Blink;
            freeList.Blink->Flink = &freeList;
            InitializeListHead(head);
        }
        g_ProcessHashCount = 0;
    }
    KeReleaseSpinLock(&g_ProcessHashLock, oldIrql);
    for (PLIST_ENTRY link = freeList.Flink; link != &freeList; ) {
        PLIST_ENTRY next = link->Flink;
        EgFree(CONTAINING_RECORD(link, EG_PROCESS_INDEX_ENTRY, Link));
        link = next;
    }
}

static EG_PROCESS_INDEX_ENTRY *EgProcessIndexFindLocked(PLIST_ENTRY Head, ULONG Pid) {
    for (PLIST_ENTRY e = Head->Flink; e != Head; e = e->Flink) {
        EG_PROCESS_INDEX_ENTRY *entry = CONTAINING_RECORD(e, EG_PROCESS_INDEX_ENTRY, Link);
        if (entry->Pid == Pid) return entry;
    }
    return NULL;
}

static VOID EgProcessIndexUpdate(LONG Generation, ULONG Pid, ULONG Ppid, ULONG Threads,
                                 const WCHAR *Name, ULONGLONG CreateTime) {
    if (!(Generation & 1) || !Pid) return;
    // No string scan, pageable input access or pool operation under the lock.
    WCHAR shortName[EG_PROCESS_INDEX_NAME_CHARS] = {};
    RtlStringCchCopyW(shortName, EG_PROCESS_INDEX_NAME_CHARS, Name ? Name : L"");
    PLIST_ENTRY head = &g_ProcessHashBuckets[EgProcessHashBucket(Pid)];
    EG_PROCESS_INDEX_ENTRY *spare = NULL;
    for (;;) {
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_ProcessHashLock, &oldIrql);
        if (Generation != ReadAcquire(&g_ProcessHashGeneration)) {
            KeReleaseSpinLock(&g_ProcessHashLock, oldIrql);
            break;
        }
        EG_PROCESS_INDEX_ENTRY *cur = EgProcessIndexFindLocked(head, Pid);
        if (!cur && !spare) {
            KeReleaseSpinLock(&g_ProcessHashLock, oldIrql);
            spare = (EG_PROCESS_INDEX_ENTRY *)EgAlloc(sizeof(*spare), EG_TAG_PROCLIST);
            if (!spare) return;
            spare->Pid = Pid;
            continue;
        }
        if (!cur) {
            cur = spare;
            spare = NULL;
            InsertTailList(head, &cur->Link);
            ++g_ProcessHashCount;
        }
        cur->Ppid = Ppid;
        if (Threads) cur->Threads = Threads;
        if (CreateTime) cur->CreateTime = CreateTime;
        RtlCopyMemory(cur->Name, shortName, sizeof(shortName));
        KeReleaseSpinLock(&g_ProcessHashLock, oldIrql);
        break;
    }
    if (spare) EgFree(spare);
}

static VOID EgProcessIndexUpsert(ULONG Pid, ULONG Ppid, ULONG Threads,
                                 const WCHAR *Name, ULONGLONG CreateTime) {
    EgProcessIndexUpdate(ReadAcquire(&g_ProcessHashGeneration), Pid, Ppid, Threads, Name, CreateTime);
}

static VOID EgProcessIndexRemove(ULONG Pid) {
    LONG generation = ReadAcquire(&g_ProcessHashGeneration);
    if (!(generation & 1) || !Pid) return;
    PLIST_ENTRY head = &g_ProcessHashBuckets[EgProcessHashBucket(Pid)];
    EG_PROCESS_INDEX_ENTRY *release = NULL;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_ProcessHashLock, &oldIrql);
    if (generation == ReadAcquire(&g_ProcessHashGeneration)) {
        release = EgProcessIndexFindLocked(head, Pid);
        if (release) {
            RemoveEntryList(&release->Link);
            --g_ProcessHashCount;
        }
    }
    KeReleaseSpinLock(&g_ProcessHashLock, oldIrql);
    if (release) EgFree(release);
}

static VOID EgProcessIndexRefreshFromList(const EG_PROCESS_ENTRY *Procs, ULONG Count) {
    LONG generation = ReadAcquire(&g_ProcessHashGeneration);
    if (!(generation & 1) || !Procs) return;
    for (ULONG i = 0; i < Count; ++i) {
        if (ReadAcquire(&g_ProcessHashGeneration) != generation) break;
        EgProcessIndexUpdate(generation, Procs[i].Pid, Procs[i].Ppid, Procs[i].Threads,
                             Procs[i].Name, Procs[i].CreateTime);
    }
}

static VOID EgProcessIndexPopulate(VOID) {
    EG_PROCESS_ENTRY *procs = NULL;
    ULONG count = 0;
    if (NT_SUCCESS(EgGetProcessList(&procs, &count)) && procs) {
        EgProcessIndexRefreshFromList(procs, count);
        EgFree(procs);
    }
}

/* Thread red-black tree. Keys are system-wide TIDs; the NIL node is static. */
typedef struct _EG_THREAD_TREE_NODE {
    ULONG Tid;
    ULONG Pid;
    ULONG Color;
    BOOLEAN Retired;
    ULONG64 StartAddress;
    ULONGLONG CreateTime;
    ULONGLONG Generation;
    struct _EG_THREAD_TREE_NODE *Parent;
    struct _EG_THREAD_TREE_NODE *Left;
    struct _EG_THREAD_TREE_NODE *Right;
    struct _EG_THREAD_TREE_NODE *PendingNext;
} EG_THREAD_TREE_NODE;

#define EG_RB_RED   1u
#define EG_RB_BLACK 0u

static EG_THREAD_TREE_NODE g_ThreadNil;
static EG_THREAD_TREE_NODE *g_ThreadRoot = NULL;
static KSPIN_LOCK g_ThreadTreeLock;
static LONG g_ThreadTreeCount = 0;
static EX_RUNDOWN_REF g_ThreadTreeRundown;
enum EG_TREE_PHASE { EgTreeCold, EgTreeStarting, EgTreeReady, EgTreeClosing, EgTreeClosed };
static volatile LONG g_ThreadTreePhase = EgTreeCold;

// All fields below are protected by the queued tree lock. A refresh owns the
// pending list until it is empty. Membership is indicated by PendingNext !=
// NULL, with the static NIL as the last link, even if the TID is reused.
static EG_THREAD_TREE_NODE *g_ThreadPendingHead;
// Bound temporary retention if a system query stalls during a thread storm.
// Live tree entries and the CID sampling limit are independent of this cap.
#define EG_TREE_PENDING_LIMIT 4096u
static ULONG g_ThreadPendingCount;
static ULONGLONG g_ThreadSerial;
static ULONGLONG g_ThreadRefreshEpoch;
static BOOLEAN g_ThreadRefreshIncomplete;

static LONG EgThreadTreePhase(VOID) {
    // Pair with the interlocked state transitions without writing to the
    // shared cache line on every lookup.
    return ReadAcquire(&g_ThreadTreePhase);
}

static BOOLEAN EgThreadTreePending(VOID) {
    LONG phase = EgThreadTreePhase();
    return phase != EgTreeCold && phase != EgTreeClosed;
}

static BOOLEAN EgThreadTreeEnter(VOID) {
    if (KeGetCurrentIrql() > APC_LEVEL || EgThreadTreePhase() != EgTreeReady) return FALSE;
    KeEnterCriticalRegion();
    if (ExAcquireRundownProtection(&g_ThreadTreeRundown)) {
        if (EgThreadTreePhase() == EgTreeReady) return TRUE;
        ExReleaseRundownProtection(&g_ThreadTreeRundown);
    }
    KeLeaveCriticalRegion();
    return FALSE;
}

static VOID EgThreadTreeLeave(VOID) {
    ExReleaseRundownProtection(&g_ThreadTreeRundown);
    KeLeaveCriticalRegion();
}

// Initialization precedes registration. Reinitialization is allowed only
// after the previous registration and its rundown have both finished.
static BOOLEAN EgThreadTreeInit(VOID) {
    LONG phase = EgThreadTreePhase();
    if (phase == EgTreeReady) return TRUE;
    if ((phase != EgTreeCold && phase != EgTreeClosed) ||
        InterlockedCompareExchange(&g_ThreadTreePhase, EgTreeStarting, phase) != phase)
        return FALSE;
    if (phase == EgTreeCold) {
        KeInitializeSpinLock(&g_ThreadTreeLock);
        ExInitializeRundownProtection(&g_ThreadTreeRundown);
    } else {
        ExReInitializeRundownProtection(&g_ThreadTreeRundown);
    }
    RtlZeroMemory(&g_ThreadNil, sizeof(g_ThreadNil));
    g_ThreadNil.Color = EG_RB_BLACK;
    g_ThreadNil.Parent = &g_ThreadNil;
    g_ThreadNil.Left = &g_ThreadNil;
    g_ThreadNil.Right = &g_ThreadNil;
    g_ThreadRoot = &g_ThreadNil;
    g_ThreadTreeCount = 0;
    g_ThreadPendingHead = &g_ThreadNil;
    g_ThreadPendingCount = 0;
    g_ThreadRefreshEpoch = 0;
    g_ThreadRefreshIncomplete = FALSE;
    InterlockedExchange(&g_ThreadTreePhase, EgTreeReady);
    return TRUE;
}

static VOID EgRbLeftRotate(EG_THREAD_TREE_NODE *x) {
    EG_THREAD_TREE_NODE *y = x->Right;
    x->Right = y->Left;
    if (y->Left != &g_ThreadNil) y->Left->Parent = x;
    y->Parent = x->Parent;
    if (x->Parent == &g_ThreadNil) g_ThreadRoot = y;
    else if (x == x->Parent->Left) x->Parent->Left = y;
    else x->Parent->Right = y;
    y->Left = x;
    x->Parent = y;
}

static VOID EgRbRightRotate(EG_THREAD_TREE_NODE *y) {
    EG_THREAD_TREE_NODE *x = y->Left;
    y->Left = x->Right;
    if (x->Right != &g_ThreadNil) x->Right->Parent = y;
    x->Parent = y->Parent;
    if (y->Parent == &g_ThreadNil) g_ThreadRoot = x;
    else if (y == y->Parent->Right) y->Parent->Right = x;
    else y->Parent->Left = x;
    x->Right = y;
    y->Parent = x;
}

static VOID EgRbInsertFixup(EG_THREAD_TREE_NODE *z) {
    while (z->Parent->Color == EG_RB_RED) {
        EG_THREAD_TREE_NODE *p = z->Parent;
        EG_THREAD_TREE_NODE *g = p->Parent;
        if (p == g->Left) {
            EG_THREAD_TREE_NODE *u = g->Right;
            if (u->Color == EG_RB_RED) {
                p->Color = EG_RB_BLACK;
                u->Color = EG_RB_BLACK;
                g->Color = EG_RB_RED;
                z = g;
            } else {
                if (z == p->Right) {
                    z = p;
                    EgRbLeftRotate(z);
                    p = z->Parent;
                    g = p->Parent;
                }
                p->Color = EG_RB_BLACK;
                g->Color = EG_RB_RED;
                EgRbRightRotate(g);
            }
        } else {
            EG_THREAD_TREE_NODE *u = g->Left;
            if (u->Color == EG_RB_RED) {
                p->Color = EG_RB_BLACK;
                u->Color = EG_RB_BLACK;
                g->Color = EG_RB_RED;
                z = g;
            } else {
                if (z == p->Left) {
                    z = p;
                    EgRbRightRotate(z);
                    p = z->Parent;
                    g = p->Parent;
                }
                p->Color = EG_RB_BLACK;
                g->Color = EG_RB_RED;
                EgRbLeftRotate(g);
            }
        }
    }
    g_ThreadRoot->Color = EG_RB_BLACK;
}

// A miss returns the insertion parent without another descent. No pointer
// obtained here may survive unlocking, except a node unlinked by its owner.
static EG_THREAD_TREE_NODE *EgThreadTreeFindLocked(ULONG Tid, EG_THREAD_TREE_NODE **Parent = NULL) {
    EG_THREAD_TREE_NODE *n = g_ThreadRoot;
    EG_THREAD_TREE_NODE *parent = &g_ThreadNil;
    while (n != &g_ThreadNil) {
        if (Tid == n->Tid) break;
        parent = n;
        n = Tid < n->Tid ? n->Left : n->Right;
    }
    if (Parent) *Parent = parent;
    return n;
}

static ULONGLONG EgThreadNextGenerationLocked(VOID) {
    if (!++g_ThreadSerial) ++g_ThreadSerial;
    return g_ThreadSerial;
}

static VOID EgThreadTreeLinkLocked(EG_THREAD_TREE_NODE *node, EG_THREAD_TREE_NODE *parent) {
    node->Parent = parent;
    node->Left = node->Right = &g_ThreadNil;
    node->Color = EG_RB_RED;
    if (parent == &g_ThreadNil) g_ThreadRoot = node;
    else if (node->Tid < parent->Tid) parent->Left = node;
    else parent->Right = node;
    ++g_ThreadTreeCount;
    EgRbInsertFixup(node);
}

// Epoch zero is a create notification, never a delayed address update.
// A snapshot is older than every notification after its query began.
static ULONGLONG EgThreadTreeUpsert(ULONG Pid, ULONG Tid, ULONG64 StartAddress,
                                    ULONGLONG CreateTime, ULONGLONG Epoch = 0) {
    if (!Tid || EgThreadTreePhase() != EgTreeReady) return 0;
    // A create usually inserts. Refreshes usually hit. Allocate on the likely
    // path only, always outside the lock. EgAlloc returns zeroed nonpaged data.
    EG_THREAD_TREE_NODE *spare = NULL;
    BOOLEAN tried = FALSE;
    for (;;) {
        if (!tried && !Epoch) {
            spare = (EG_THREAD_TREE_NODE *)EgAlloc(sizeof(*spare), EG_TAG_TEMP);
            tried = TRUE;
        }
        ULONGLONG result = 0;
        KLOCK_QUEUE_HANDLE lock;
        KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
        if (EgThreadTreePhase() != EgTreeReady || (Epoch && Epoch != g_ThreadRefreshEpoch)) {
            KeReleaseInStackQueuedSpinLock(&lock);
            EgFree(spare);
            return 0;
        }
        EG_THREAD_TREE_NODE *parent;
        EG_THREAD_TREE_NODE *n = EgThreadTreeFindLocked(Tid, &parent);
        if (n == &g_ThreadNil) {
            if (Epoch && !tried && !g_ThreadRefreshIncomplete) {
                KeReleaseInStackQueuedSpinLock(&lock);
                spare = (EG_THREAD_TREE_NODE *)EgAlloc(sizeof(*spare), EG_TAG_TEMP);
                tried = TRUE;
                continue;
            }
            if (spare && (!Epoch || !g_ThreadRefreshIncomplete) && g_ThreadTreeCount < MAXLONG) {
                n = spare;
                spare = NULL;
                n->Tid = Tid;
                EgThreadTreeLinkLocked(n, parent);
            } else if (!Epoch && g_ThreadRefreshEpoch) {
                // A missed create must not let an older snapshot insert this TID.
                g_ThreadRefreshIncomplete = TRUE;
            }
        }
        if (n != &g_ThreadNil) {
            if (!Epoch) {
                // Reuse of a TID starts a distinct lifetime, even in the same PID.
                n->Retired = FALSE;
                n->Generation = EgThreadNextGenerationLocked();
                n->Pid = Pid;
                n->CreateTime = CreateTime;
                n->StartAddress = StartAddress;
                result = n->Generation;
            } else if (!n->Retired && n->Generation <= Epoch) {
                if (!n->Generation || (Pid && n->Pid != Pid)) {
                    n->Generation = Epoch;
                    n->StartAddress = 0;
                    n->CreateTime = 0;
                }
                if (Pid) n->Pid = Pid;
                if (StartAddress) n->StartAddress = StartAddress;
                if (CreateTime) n->CreateTime = CreateTime;
                result = n->Generation;
            }
        }
        KeReleaseInStackQueuedSpinLock(&lock);
        EgFree(spare);
        return result;
    }
}

static VOID EgThreadTreeSetStart(ULONG Pid, ULONG Tid, ULONGLONG Generation, ULONG64 Start) {
    if (!Generation || !Start) return;
    KLOCK_QUEUE_HANDLE lock;
    KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    EG_THREAD_TREE_NODE *n = EgThreadTreeFindLocked(Tid);
    if (n != &g_ThreadNil && !n->Retired && n->Pid == Pid && n->Generation == Generation)
        n->StartAddress = Start;
    KeReleaseInStackQueuedSpinLock(&lock);
}

static VOID EgRbTransplant(EG_THREAD_TREE_NODE *u, EG_THREAD_TREE_NODE *v) {
    if (u->Parent == &g_ThreadNil) g_ThreadRoot = v;
    else if (u == u->Parent->Left) u->Parent->Left = v;
    else u->Parent->Right = v;
    v->Parent = u->Parent;
}

static VOID EgRbDeleteFixup(EG_THREAD_TREE_NODE *x) {
    while (x != g_ThreadRoot && x->Color == EG_RB_BLACK) {
        EG_THREAD_TREE_NODE *p = x->Parent;
        if (x == p->Left) {
            EG_THREAD_TREE_NODE *w = p->Right;
            if (w->Color == EG_RB_RED) {
                w->Color = EG_RB_BLACK;
                p->Color = EG_RB_RED;
                EgRbLeftRotate(p);
                w = p->Right;
            }
            if (w->Left->Color == EG_RB_BLACK && w->Right->Color == EG_RB_BLACK) {
                if (w != &g_ThreadNil) w->Color = EG_RB_RED;
                x = p;
            } else {
                if (w->Right->Color == EG_RB_BLACK) {
                    if (w->Left != &g_ThreadNil) w->Left->Color = EG_RB_BLACK;
                    if (w != &g_ThreadNil) w->Color = EG_RB_RED;
                    EgRbRightRotate(w);
                    w = p->Right;
                }
                if (w != &g_ThreadNil) w->Color = p->Color;
                p->Color = EG_RB_BLACK;
                if (w->Right != &g_ThreadNil) w->Right->Color = EG_RB_BLACK;
                EgRbLeftRotate(p);
                x = g_ThreadRoot;
            }
        } else {
            EG_THREAD_TREE_NODE *w = p->Left;
            if (w->Color == EG_RB_RED) {
                w->Color = EG_RB_BLACK;
                p->Color = EG_RB_RED;
                EgRbRightRotate(p);
                w = p->Left;
            }
            if (w->Left->Color == EG_RB_BLACK && w->Right->Color == EG_RB_BLACK) {
                if (w != &g_ThreadNil) w->Color = EG_RB_RED;
                x = p;
            } else {
                if (w->Left->Color == EG_RB_BLACK) {
                    if (w->Right != &g_ThreadNil) w->Right->Color = EG_RB_BLACK;
                    if (w != &g_ThreadNil) w->Color = EG_RB_RED;
                    EgRbLeftRotate(w);
                    w = p->Left;
                }
                if (w != &g_ThreadNil) w->Color = p->Color;
                p->Color = EG_RB_BLACK;
                if (w->Left != &g_ThreadNil) w->Left->Color = EG_RB_BLACK;
                EgRbRightRotate(p);
                x = g_ThreadRoot;
            }
        }
    }
    x->Color = EG_RB_BLACK;
}

static VOID EgThreadTreeUnlinkLocked(EG_THREAD_TREE_NODE *z) {
    EG_THREAD_TREE_NODE *y;
    EG_THREAD_TREE_NODE *x;
    ULONG yColor;
    y = z;
    yColor = y->Color;
    if (z->Left == &g_ThreadNil) {
        x = z->Right;
        EgRbTransplant(z, z->Right);
    } else if (z->Right == &g_ThreadNil) {
        x = z->Left;
        EgRbTransplant(z, z->Left);
    } else {
        y = z->Right;
        while (y->Left != &g_ThreadNil) y = y->Left;
        yColor = y->Color;
        x = y->Right;
        if (y->Parent == z) {
            x->Parent = y;
        } else {
            EgRbTransplant(y, y->Right);
            y->Right = z->Right;
            y->Right->Parent = y;
        }
        EgRbTransplant(z, y);
        y->Left = z->Left;
        y->Left->Parent = y;
        y->Color = z->Color;
    }
    g_ThreadRoot->Parent = &g_ThreadNil;
    if (yColor == EG_RB_BLACK) EgRbDeleteFixup(x);
    g_ThreadNil.Parent = &g_ThreadNil;
    if (g_ThreadTreeCount > 0) g_ThreadTreeCount--;
}

// While an enumeration is in flight, an exit must win over a stale snapshot.
// An existing node is its own deletion marker. A new create can reuse it and
// keeps the pending link until the refresh owner has consumed the link.
static VOID EgThreadTreeRemove(ULONG Tid, ULONG Pid) {
    if (!Tid || EgThreadTreePhase() != EgTreeReady) return;
    EG_THREAD_TREE_NODE *spare = NULL;
    EG_THREAD_TREE_NODE *release = NULL;
    EG_THREAD_TREE_NODE *parent;
    KLOCK_QUEUE_HANDLE lock;
    KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    EG_THREAD_TREE_NODE *n = EgThreadTreeFindLocked(Tid, &parent);
    ULONGLONG epoch = g_ThreadRefreshEpoch;
    if (n == &g_ThreadNil && epoch && g_ThreadPendingCount >= EG_TREE_PENDING_LIMIT)
        g_ThreadRefreshIncomplete = TRUE;
    if (n == &g_ThreadNil && epoch && !g_ThreadRefreshIncomplete) {
        // Rare during initial enumeration: an exit arrives before its row.
        KeReleaseInStackQueuedSpinLock(&lock);
        spare = (EG_THREAD_TREE_NODE *)EgAlloc(sizeof(*spare), EG_TAG_TEMP);
        KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
        n = EgThreadTreeFindLocked(Tid, &parent);
        if (n == &g_ThreadNil && epoch == g_ThreadRefreshEpoch) {
            if (spare && !g_ThreadRefreshIncomplete && g_ThreadPendingCount < EG_TREE_PENDING_LIMIT &&
                g_ThreadTreeCount < MAXLONG) {
                n = spare;
                spare = NULL;
                n->Tid = Tid;
                n->Pid = Pid;
                n->Generation = epoch;
                EgThreadTreeLinkLocked(n, parent);
            } else {
                // Do not repopulate missing rows from an unprotected snapshot.
                g_ThreadRefreshIncomplete = TRUE;
            }
        } else if (n != &g_ThreadNil && n->Generation != epoch) {
            // The lock gap allowed a new incarnation of the same TID.
            n = &g_ThreadNil;
        }
    }
    if (n != &g_ThreadNil && (!Pid || !n->Pid || n->Pid == Pid)) {
        if (g_ThreadRefreshEpoch && !n->PendingNext && g_ThreadPendingCount >= EG_TREE_PENDING_LIMIT)
            g_ThreadRefreshIncomplete = TRUE;
        if (n->PendingNext || (g_ThreadRefreshEpoch && !g_ThreadRefreshIncomplete)) {
            n->Retired = TRUE;
            if (!n->PendingNext) {
                n->PendingNext = g_ThreadPendingHead;
                g_ThreadPendingHead = n;
                ++g_ThreadPendingCount;
            }
        } else {
            EgThreadTreeUnlinkLocked(n);
            release = n;
        }
    }
    KeReleaseInStackQueuedSpinLock(&lock);
    EgFree(spare);
    EgFree(release);
}

static ULONGLONG EgThreadTreeBeginRefresh(VOID) {
    KLOCK_QUEUE_HANDLE lock;
    ULONGLONG epoch = 0;
    KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    if (!g_ThreadRefreshEpoch && g_ThreadPendingHead == &g_ThreadNil) {
        epoch = EgThreadNextGenerationLocked();
        g_ThreadRefreshEpoch = epoch;
        g_ThreadRefreshIncomplete = FALSE;
    }
    KeReleaseInStackQueuedSpinLock(&lock);
    return epoch;
}

static VOID EgThreadTreeFinishRefresh(VOID) {
    KLOCK_QUEUE_HANDLE lock;
    KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    g_ThreadRefreshEpoch = 0;
    g_ThreadRefreshIncomplete = FALSE;
    // With admission closed to new markers, each iteration consumes one link.
    // No waiting, freeing, or unbounded list walk under the spin lock.
    while (g_ThreadPendingHead != &g_ThreadNil) {
        EG_THREAD_TREE_NODE *n = g_ThreadPendingHead;
        g_ThreadPendingHead = n->PendingNext;
        --g_ThreadPendingCount;
        n->PendingNext = NULL;
        BOOLEAN release = n->Retired;
        BOOLEAN last = g_ThreadPendingHead == &g_ThreadNil;
        if (release) EgThreadTreeUnlinkLocked(n);
        KeReleaseInStackQueuedSpinLock(&lock);
        if (release) EgFree(n);
        if (last) return;
        KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    }
    KeReleaseInStackQueuedSpinLock(&lock);
}

static VOID EgThreadTreeFreeSubtree(EG_THREAD_TREE_NODE *node) {
    // The tree is detached. Rotate left children to the front so reclamation
    // needs neither recursion nor a second allocation during shutdown.
    while (node && node != &g_ThreadNil) {
        EG_THREAD_TREE_NODE *left = node->Left;
        if (left && left != &g_ThreadNil) {
            node->Left = left->Right;
            left->Right = node;
            node = left;
        } else {
            EG_THREAD_TREE_NODE *next = node->Right;
            EgFree(node);
            node = next;
        }
    }
}

static VOID EgThreadTreeCleanup(VOID) {
    // Called after unregistering the notify routine, never by a tree user.
    // Only one owner drains. EgThreadTreePending keeps the unload barrier
    // closed through the final free, including concurrent cleanup retries.
    if (InterlockedCompareExchange(&g_ThreadTreePhase, EgTreeClosing, EgTreeReady) != EgTreeReady)
        return;
    ExWaitForRundownProtectionRelease(&g_ThreadTreeRundown);
    KLOCK_QUEUE_HANDLE lock;
    KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    EG_THREAD_TREE_NODE *root = g_ThreadRoot;
    g_ThreadRoot = &g_ThreadNil;
    g_ThreadNil.Parent = &g_ThreadNil;
    // Pending markers are nodes in this same tree, never a second owner.
    g_ThreadPendingHead = &g_ThreadNil;
    g_ThreadPendingCount = 0;
    g_ThreadRefreshEpoch = 0;
    g_ThreadRefreshIncomplete = FALSE;
    g_ThreadTreeCount = 0;
    KeReleaseInStackQueuedSpinLock(&lock);
    if (root != &g_ThreadNil) EgThreadTreeFreeSubtree(root);
    InterlockedExchange(&g_ThreadTreePhase, EgTreeClosed);
}

static VOID EgThreadTreeApplySnapshot(PVOID Buffer, ULONG Size, ULONGLONG Epoch) {
    PUCHAR p = (PUCHAR)Buffer;
    PUCHAR end = p + Size;
    while (p < end) {
        if (EgThreadTreePhase() != EgTreeReady) break;
        EG_SYSTEM_PROCESS_INFORMATION *spi = (EG_SYSTEM_PROCESS_INFORMATION *)p;
        ULONG recordBytes = EgProcessRecordBytes(spi, (SIZE_T)(end - p));
        if (!recordBytes) break;
        ULONG pid = (ULONG)(ULONG_PTR)spi->UniqueProcessId;
        ULONG i;
        PUCHAR t = p + sizeof(EG_SYSTEM_PROCESS_INFORMATION);
        for (i = 0; i < spi->NumberOfThreads; i++) {
            EG_SYSTEM_THREAD_INFORMATION *ti;
            if ((SIZE_T)((p + recordBytes) - t) < sizeof(*ti)) break;
            ti = (EG_SYSTEM_THREAD_INFORMATION *)t;
            EgThreadTreeUpsert(pid, (ULONG)(ULONG_PTR)ti->ClientId.UniqueThread,
                               (ULONG64)(ULONG_PTR)ti->StartAddress,
                               (ULONGLONG)ti->CreateTime.QuadPart, Epoch);
            t += sizeof(EG_SYSTEM_THREAD_INFORMATION);
        }
        if (spi->NextEntryOffset == 0) break;
        p += recordBytes;
    }
}

static VOID EgThreadTreeRefresh(VOID) {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !EgThreadTreeEnter()) return;
    ULONGLONG epoch = EgThreadTreeBeginRefresh();
    if (epoch) {
        PVOID buf = NULL;
        ULONG size = 0;
        if (NT_SUCCESS(EgQuerySystemInformation(5, &buf, &size)) && buf)
            EgThreadTreeApplySnapshot(buf, size, epoch);
        EgThreadTreeFinishRefresh();
        EgFree(buf);
    }
    EgThreadTreeLeave();
}

/* ================= NMI processor execution / stack validation ================= */
/*
 * NMI sampling mirrors the publicly documented BattlEye/EAC-style technique:
 * send an NMI to every CPU, capture the interrupted context's thread/process
 * and stack backtrace in the NMI callback, then validate the captured data at
 * PASSIVE_LEVEL. The NMI callback writes only into per-CPU nonpaged slots and
 * never takes a spinlock; analysis and any object lookups happen after the
 * sampling window.
 */

#define EG_NMI_MAX_CPUS        64u
#define EG_NMI_MAX_FRAMES      32u
#define EG_NMI_KERNEL_MIN      0xFFFF800000000000ULL

// PKAFFINITY_EX is opaque in the WDK. The serialized worker alone uses
// this nonpaged scratch space. One page is headroom, not an ABI guarantee.
static DECLSPEC_ALIGN(64) UCHAR g_NmiAffinityStorage[PAGE_SIZE];

EXTERN_C VOID KeInitializeAffinityEx(PKAFFINITY_EX Affinity);
EXTERN_C VOID KeAddProcessorAffinityEx(PKAFFINITY_EX Affinity, INT ProcIndex);
EXTERN_C VOID HalSendNMI(PKAFFINITY_EX Affinity);

typedef struct _EG_NMI_CPU_CAPTURE {
    volatile LONG Fired;
    ULONG Processor;
    ULONG ThreadId;
    ULONG ProcessId;
    ULONG FrameCount;
    ULONGLONG StackPointer;
    ULONG64 Dr7;
    ULONG64 Dr0;
    ULONG64 Dr1;
    ULONG64 Dr2;
    ULONG64 Dr3;
    PVOID ThreadObject;
    PVOID OwnerProcess;
    ULONG OwnerProcessId;
    ULONG Reserved;
    PVOID AttachedProcess;
    ULONG_PTR Frames[EG_NMI_MAX_FRAMES];
} EG_NMI_CPU_CAPTURE;

static EG_NMI_CPU_CAPTURE g_NmiCaptures[EG_NMI_MAX_CPUS];
static ULONG g_NmiCpuCount = 0;

// One publisher per CPU. Never wait for the interrupted writer to resume.
// Repeated, non-overlapping interrupts still replace the previous sample.
static BOOLEAN EgBeginCapture(volatile LONG *State) {
    return InterlockedExchange(State, -1) != -1;
}

static BOOLEAN EgCaptureReady(volatile LONG *State) {
    return InterlockedCompareExchange(State, 0, 0) == 1;
}

static ULONG EgBoundFrameCount(ULONG Count, ULONG Capacity) {
    return Count <= Capacity ? Count : Capacity;
}

static BOOLEAN EgNmiCallback(PVOID Context, BOOLEAN Handled) {
    LONG cpu;
    UNREFERENCED_PARAMETER(Context);
    UNREFERENCED_PARAMETER(Handled);
    InterlockedIncrement(&g_NmiActive);
    if (InterlockedCompareExchange(&g_NmiSampling, 0, 0) != 0) {
        cpu = (LONG)KeGetCurrentProcessorNumberEx(NULL);
        if (cpu >= 0 && (ULONG)cpu < g_NmiCpuCount && (ULONG)cpu < EG_NMI_MAX_CPUS &&
            EgBeginCapture(&g_NmiCaptures[cpu].Fired)) {
            EG_NMI_CPU_CAPTURE *cap = &g_NmiCaptures[cpu];
            cap->Processor = (ULONG)cpu;
            {
                PETHREAD current = PsGetCurrentThread();
                cap->ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
                cap->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
                cap->ThreadObject = (PVOID)current;
                cap->OwnerProcess = (PVOID)PsGetThreadProcess(current);
                cap->OwnerProcessId = (ULONG)(ULONG_PTR)PsGetThreadProcessId(current);
                cap->AttachedProcess = (PVOID)PsGetCurrentProcess();
            }
            cap->StackPointer = (ULONGLONG)(ULONG_PTR)_AddressOfReturnAddress();
            cap->FrameCount = EgBoundFrameCount(RtlCaptureStackBackTrace(
                0, EG_NMI_MAX_FRAMES, (PVOID *)cap->Frames, NULL), RTL_NUMBER_OF(cap->Frames));
            InterlockedExchange(&cap->Fired, 1);
        }
    }
    InterlockedDecrement(&g_NmiActive);
    return TRUE;
}

NTSTATUS EgInitNmiMonitor(VOID) {
    ULONG count;
    if (g_NmiCallbackHandle) return STATUS_SUCCESS;
    count = KeQueryActiveProcessorCountEx(0);
    if (count == 0) count = 1;
    if (count > EG_NMI_MAX_CPUS) count = EG_NMI_MAX_CPUS;
    g_NmiCpuCount = count;
    g_NmiCallbackHandle = KeRegisterNmiCallback(EgNmiCallback, NULL);
    if (!g_NmiCallbackHandle) return STATUS_UNSUCCESSFUL;
    g_CleanupState.NmiCallback = EgResourceActive;
    return STATUS_SUCCESS;
}

NTSTATUS EgUnregisterNmiMonitor(VOID) {
    NTSTATUS st;
    InterlockedExchange(&g_NmiSampling, 0);
    if (!g_NmiCallbackHandle) {
        if (g_CleanupState.NmiCallback == EgResourceActive ||
            g_CleanupState.NmiCallback == EgResourcePending) {
            g_CleanupState.NmiCallback = EgResourceReleased;
        }
        return STATUS_SUCCESS;
    }
    if (g_CleanupState.NmiCallback != EgResourceActive &&
        g_CleanupState.NmiCallback != EgResourcePending) {
        return STATUS_SUCCESS;
    }
    st = KeDeregisterNmiCallback(g_NmiCallbackHandle);
    if (NT_SUCCESS(st) || st == STATUS_NOT_FOUND) {
        g_NmiCallbackHandle = NULL;
        g_CleanupState.NmiCallback = EgResourceReleased;
        return STATUS_SUCCESS;
    }
    g_CleanupState.NmiCallback = EgResourcePending;
    EgLogCleanupFailure("KeDeregisterNmiCallback", st);
    return st;
}

static BOOLEAN EgRangeInModule(const EG_KERNEL_MODULE_INFO *M, ULONG_PTR Addr, ULONG_PTR Len) {
    if (!M || !M->Base || !Len || Len > M->Size || Addr < M->Base ||
        M->Size - 1 > MAXULONG_PTR - M->Base) return FALSE;
    return Addr - M->Base <= (ULONG_PTR)M->Size - Len;
}

static BOOLEAN EgNmiAddressInModules(const EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount,
                                     ULONG_PTR Address) {
    ULONG i;
    if (!Mods || ModCount > EG_MAX_MODULES) return FALSE;
    for (i = 0; i < ModCount; i++) {
        if (EgRangeInModule(&Mods[i], Address, 1)) return TRUE;
    }
    return FALSE;
}

static VOID EgNmiAnalyze(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    ULONG cpu;
    if (!Report) return;
    for (cpu = 0; cpu < g_NmiCpuCount && cpu < EG_NMI_MAX_CPUS; cpu++) {
        EG_NMI_CPU_CAPTURE *cap = &g_NmiCaptures[cpu];
        PETHREAD thread = NULL;
        ULONG unbacked = 0;
        ULONG_PTR firstUnbacked = 0;
        ULONG i;
        if (!EgCaptureReady(&cap->Fired)) continue;

        /*
         * Thread-object consistency: the TID/ETHREAD captured in the NMI
         * callback must resolve to the same thread object, and the captured
         * TID must match the object's TID. The PID captured from the current
         * process may legitimately differ while a thread is attached; that is
         * checked separately below.
         */
        if (cap->ThreadId != 0 &&
            NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)cap->ThreadId, &thread))) {
            ULONG tid = (ULONG)(ULONG_PTR)PsGetThreadId(thread);
            ULONG pid = (ULONG)(ULONG_PTR)PsGetThreadProcessId(thread);
            PEPROCESS owner = PsGetThreadProcess(thread);
            BOOLEAN terminating = PsIsThreadTerminating(thread);
            if (!terminating) {
                if (tid != cap->ThreadId || (PVOID)thread != cap->ThreadObject ||
                    (PVOID)owner != cap->OwnerProcess || pid != cap->OwnerProcessId) {
                    WCHAR detail[EAC_DETAIL_CHARS];
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"NMI CPU %u captured thread object 0x%I64x TID %u (current PID %u), but lookup returned TID %u PID %u object 0x%I64x",
                        cpu, (unsigned long long)(ULONG_PTR)cap->ThreadObject,
                        cap->ThreadId, cap->ProcessId, tid, pid,
                        (unsigned long long)(ULONG_PTR)thread);
                    EgAddFinding(Report, EacFindingNmiThreadInconsistent, EacSeverityMedium,
                                 pid, tid, cpu, (ULONG_PTR)cap->ThreadObject,
                                 L"NMI thread object inconsistency", detail);
                }
                /*
                 * The thread is attached while the captured current process
                 * (ApcState.Process) differs from its owning process.
                 */
                /*
                 * Attach state is based on the objects/IDs captured at NMI time,
                 * not on state that may have changed before analysis.
                 */
                if ((PVOID)cap->AttachedProcess != cap->OwnerProcess ||
                    cap->ProcessId != cap->OwnerProcessId) {
                    ULONG attachedPid = cap->ProcessId;
                    ULONG ownerPid = cap->OwnerProcessId;
                    ULONG protectedPid = (ULONG)InterlockedCompareExchange(
                        (volatile LONG *)&g_ProtectedPid, 0, 0);
                    WCHAR detail[EAC_DETAIL_CHARS];
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"NMI CPU %u thread TID %u is attached: owner PID %u, current attached PID %u",
                        cpu, tid, ownerPid, attachedPid);
                    EgAddFinding(Report, EacFindingNmiThreadAttached,
                                 (attachedPid == protectedPid && protectedPid != 0)
                                     ? EacSeverityMedium : EacSeverityLow,
                                 ownerPid, tid, cpu, attachedPid,
                                 L"NMI thread attached state", detail);
                }
            }
            ObDereferenceObject(thread);
        }

        if (cap->Dr7 & 0xFF) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"NMI CPU %u TID %u PID %u DR7=0x%I64x enables hardware breakpoints: DR0=0x%I64x DR1=0x%I64x DR2=0x%I64x DR3=0x%I64x",
                cpu, cap->ThreadId, cap->ProcessId, cap->Dr7,
                cap->Dr0, cap->Dr1, cap->Dr2, cap->Dr3);
            EgAddFinding(Report, EacFindingHardwareBreakpoint, EacSeverityHigh,
                         cap->ProcessId, cap->ThreadId, cpu, (ULONG_PTR)cap->Dr7,
                         L"NMI hardware breakpoint", detail);
        }
        if (cap->StackPointer && cap->StackPointer < (ULONGLONG)EG_NMI_KERNEL_MIN) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"NMI CPU %u TID %u PID %u captured stack pointer 0x%I64x outside the kernel range",
                cpu, cap->ThreadId, cap->ProcessId,
                (unsigned long long)cap->StackPointer);
            EgAddFinding(Report, EacFindingNmiStackUnbacked, EacSeverityMedium,
                         cap->ProcessId, cap->ThreadId, cpu, (ULONG_PTR)cap->StackPointer,
                         L"NMI invalid stack pointer", detail);
        }

        /* Kernel call-stack validation: every kernel return address must be module-backed. */
        if (Mods && ModCount) {
            for (i = 0; i < cap->FrameCount && i < EG_NMI_MAX_FRAMES; i++) {
                ULONG_PTR address = cap->Frames[i];
                if (address >= (ULONG_PTR)EG_NMI_KERNEL_MIN &&
                    !EgNmiAddressInModules(Mods, ModCount, address)) {
                    unbacked++;
                    if (firstUnbacked == 0) firstUnbacked = address;
                }
            }
        }
        if (unbacked) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"NMI CPU %u TID %u PID %u kernel stack has %u module-unbacked frame(s); first=0x%I64x frames=%u",
                cpu, cap->ThreadId, cap->ProcessId, unbacked,
                (unsigned long long)firstUnbacked, cap->FrameCount);
            EgAddFinding(Report, EacFindingNmiStackUnbacked, EacSeverityMedium,
                         cap->ProcessId, cap->ThreadId, cpu, firstUnbacked,
                         L"NMI unbacked kernel stack frame", detail);
        }
    }
}

// Only the PASSIVE_LEVEL scan worker waits. Keep the two original 100 ms
// budgets. Clock granularity and rescheduling can extend wall-clock time.
static BOOLEAN EgWaitNmiWindow(BOOLEAN RequireAll) {
    const ULONGLONG start = KeQueryInterruptTime();
    LARGE_INTEGER delay;
    delay.QuadPart = -10000LL;
    for (;;) {
        BOOLEAN done = InterlockedCompareExchange(&g_NmiActive, 0, 0) == 0;
        if (done && RequireAll) {
            for (ULONG cpu = 0; cpu < g_NmiCpuCount && cpu < EG_NMI_MAX_CPUS; ++cpu) {
                if (!EgCaptureReady(&g_NmiCaptures[cpu].Fired)) {
                    done = FALSE;
                    break;
                }
            }
        }
        if (done) return TRUE;
        if (KeQueryInterruptTime() - start >= 1000000ULL) return FALSE;
        if (KeDelayExecutionThread(KernelMode, FALSE, &delay) != STATUS_SUCCESS) return FALSE;
    }
}

static VOID EgCheckNmiSampling(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    ULONG cpu;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !g_NmiCallbackHandle ||
        g_NmiCpuCount == 0 || g_NmiCpuCount > EG_NMI_MAX_CPUS) return;
    // A callback left over from a timed-out window may still own a capture.
    if (InterlockedCompareExchange(&g_NmiActive, 0, 0) != 0) {
        EgIncompleteSnapshot(Report, L"NMI", 0);
        return;
    }
    RtlZeroMemory(g_NmiCaptures, sizeof(g_NmiCaptures));
    InterlockedExchange(&g_NmiSampling, 1);
    KeMemoryBarrier();
    for (cpu = 0; cpu < g_NmiCpuCount && cpu < EG_NMI_MAX_CPUS; cpu++) {
        PKAFFINITY_EX affinity = (PKAFFINITY_EX)g_NmiAffinityStorage;
        RtlZeroMemory(g_NmiAffinityStorage, sizeof(g_NmiAffinityStorage));
        KeInitializeAffinityEx(affinity);
        KeAddProcessorAffinityEx(affinity, (INT)cpu);
        HalSendNMI(affinity);
    }
    BOOLEAN complete = EgWaitNmiWindow(TRUE);
    InterlockedExchange(&g_NmiSampling, 0);
    BOOLEAN drained = EgWaitNmiWindow(FALSE);
    if (drained) EgNmiAnalyze(Report, Mods, ModCount);
    if (!complete || !drained) EgIncompleteSnapshot(Report, L"NMI", 0);
}

/* ================= DPC broadcast stack validation ================= */
/*
 * Killbokx-style DPC stackwalking as a second cross-processor sample source.
 * KeGenericCallDpc runs this routine at DISPATCH_LEVEL on every processor;
 * the routine captures the current thread and stack frames, synchronizes and
 * completes the broadcast. No per-target-thread APC context is allocated and
 * there is no asynchronous lifetime to clean up.
 */

typedef struct _EG_DPC_CPU_CAPTURE {
    volatile LONG Fired;
    ULONG Processor;
    ULONG ThreadId;
    ULONG ProcessId;
    ULONG FrameCount;
    ULONGLONG StackPointer;
    ULONG_PTR Frames[EG_NMI_MAX_FRAMES];
} EG_DPC_CPU_CAPTURE;

static EG_DPC_CPU_CAPTURE g_DpcCaptures[EG_NMI_MAX_CPUS];
static ULONG g_DpcCpuCount = 0;

EXTERN_C VOID KeGenericCallDpc(PKDEFERRED_ROUTINE Routine, PVOID Context);
EXTERN_C BOOLEAN KeSignalCallDpcSynchronize(PVOID SystemArgument2);
EXTERN_C VOID KeSignalCallDpcDone(PVOID SystemArgument1);

static VOID EgDpcCaptureRoutine(PKDPC Dpc, PVOID DeferredContext,
                                PVOID SystemArgument1, PVOID SystemArgument2) {
    LONG cpu;
    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(DeferredContext);
    cpu = (LONG)KeGetCurrentProcessorNumberEx(NULL);
    if (cpu >= 0 && (ULONG)cpu < g_DpcCpuCount && (ULONG)cpu < EG_NMI_MAX_CPUS &&
        EgBeginCapture(&g_DpcCaptures[cpu].Fired)) {
        EG_DPC_CPU_CAPTURE *cap = &g_DpcCaptures[cpu];
        cap->Processor = (ULONG)cpu;
        cap->ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
        cap->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
        cap->StackPointer = (ULONGLONG)(ULONG_PTR)_AddressOfReturnAddress();
        cap->FrameCount = EgBoundFrameCount(RtlCaptureStackBackTrace(
            0, EG_NMI_MAX_FRAMES, (PVOID *)cap->Frames, NULL), RTL_NUMBER_OF(cap->Frames));
        InterlockedExchange(&cap->Fired, 1);
    }
    KeSignalCallDpcSynchronize(SystemArgument2);
    KeSignalCallDpcDone(SystemArgument1);
}

static VOID EgDpcAnalyze(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    ULONG cpu;
    if (!Report || !Mods) return;
    for (cpu = 0; cpu < g_DpcCpuCount && cpu < EG_NMI_MAX_CPUS; cpu++) {
        EG_DPC_CPU_CAPTURE *cap = &g_DpcCaptures[cpu];
        ULONG unbacked = 0;
        ULONG_PTR firstUnbacked = 0;
        ULONG i;
        if (!EgCaptureReady(&cap->Fired)) continue;
        for (i = 0; i < cap->FrameCount && i < EG_NMI_MAX_FRAMES; i++) {
            ULONG_PTR address = cap->Frames[i];
            if (address >= (ULONG_PTR)EG_NMI_KERNEL_MIN &&
                !EgNmiAddressInModules(Mods, ModCount, address)) {
                unbacked++;
                if (firstUnbacked == 0) firstUnbacked = address;
            }
        }
        if (unbacked) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"DPC CPU %u TID %u PID %u kernel stack has %u module-unbacked frame(s); first=0x%I64x frames=%u",
                cpu, cap->ThreadId, cap->ProcessId, unbacked,
                (unsigned long long)firstUnbacked, cap->FrameCount);
            EgAddFinding(Report, EacFindingDpcStackUnbacked, EacSeverityMedium,
                         cap->ProcessId, cap->ThreadId, cpu, firstUnbacked,
                         L"DPC unbacked kernel stack frame", detail);
        }
    }
}

static VOID EgCheckDpcStackSampling(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods,
                                    ULONG ModCount) {
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !Mods) return;
    g_DpcCpuCount = KeQueryActiveProcessorCountEx(0);
    if (g_DpcCpuCount > EG_NMI_MAX_CPUS) g_DpcCpuCount = EG_NMI_MAX_CPUS;
    if (g_DpcCpuCount == 0) return;
    RtlZeroMemory(g_DpcCaptures, sizeof(g_DpcCaptures));
    KeGenericCallDpc(EgDpcCaptureRoutine, NULL);
    EgDpcAnalyze(Report, Mods, ModCount);
}

/* ================= thread tree vs PspCidTable consistency ================= */
typedef struct _EG_CID_THREAD_SAMPLE {
    ULONG Tid;
    ULONGLONG Generation;
    ULONGLONG CreateTime;
} EG_CID_THREAD_SAMPLE;

#define EG_TREE_SAMPLE_BATCH 64u
#define EG_TREE_SAMPLE_LIMIT 4096u

// The cursor is a value, never a retained node address. Re-seek the first
// strictly greater TID after each unlock. Rotations do not change that order.
static BOOLEAN EgThreadTreeCollectLocked(ULONG *Cursor, EG_CID_THREAD_SAMPLE *Samples,
                                         ULONG Limit, ULONG *Count) {
    EG_THREAD_TREE_NODE *node = g_ThreadRoot;
    EG_THREAD_TREE_NODE *first = &g_ThreadNil;
    if (!Count) return FALSE;
    *Count = 0;
    if (!Cursor || !Samples || !Limit || g_ThreadTreeCount <= 0) return FALSE;
    if (Limit > EG_TREE_SAMPLE_BATCH) Limit = EG_TREE_SAMPLE_BATCH;
    ULONGLONG budget = 4ULL * (ULONG)g_ThreadTreeCount + 1;
    while (node != &g_ThreadNil) {
        if (!node || !budget) return FALSE;
        --budget;
        if (node->Tid > *Cursor) {
            first = node;
            node = node->Left;
        } else {
            node = node->Right;
        }
    }
    node = first;
    // Bound visited nodes as well as published samples when deletes overlap.
    for (ULONG visited = 0; node != &g_ThreadNil && visited < Limit; ++visited) {
        if (!node || !budget || node->Tid <= *Cursor) return FALSE;
        --budget;
        *Cursor = node->Tid;
        if (!node->Retired) {
            EG_CID_THREAD_SAMPLE *out = &Samples[(*Count)++];
            out->Tid = node->Tid;
            out->Generation = node->Generation;
            out->CreateTime = node->CreateTime;
        }
        if (visited + 1 == Limit) return *Cursor != MAXULONG;
        if (node->Right != &g_ThreadNil) {
            node = node->Right;
            while (node && node->Left != &g_ThreadNil) {
                if (!budget) return FALSE;
                --budget;
                node = node->Left;
            }
        } else {
            EG_THREAD_TREE_NODE *parent = node->Parent;
            while (parent && parent != &g_ThreadNil && node == parent->Right) {
                if (!budget) return FALSE;
                --budget;
                node = parent;
                parent = parent->Parent;
            }
            node = parent;
        }
    }
    return FALSE;
}

static BOOLEAN EgThreadTreeNextBatch(ULONG *Cursor, EG_CID_THREAD_SAMPLE *Samples,
                                     ULONG Limit, ULONG *Count) {
    if (!Count) return FALSE;
    *Count = 0;
    if (!Cursor || !Samples || !Limit || EgThreadTreePhase() != EgTreeReady) return FALSE;
    KLOCK_QUEUE_HANDLE lock;
    KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    BOOLEAN more = EgThreadTreeCollectLocked(Cursor, Samples, Limit, Count);
    KeReleaseInStackQueuedSpinLock(&lock);
    return more;
}

static BOOLEAN EgThreadTreeSampleCurrent(const EG_CID_THREAD_SAMPLE *Sample) {
    KLOCK_QUEUE_HANDLE lock;
    KeAcquireInStackQueuedSpinLock(&g_ThreadTreeLock, &lock);
    EG_THREAD_TREE_NODE *node = EgThreadTreeFindLocked(Sample->Tid);
    BOOLEAN current = node != &g_ThreadNil && !node->Retired &&
        node->Generation == Sample->Generation && node->CreateTime == Sample->CreateTime;
    KeReleaseInStackQueuedSpinLock(&lock);
    return current;
}

/*
 * Killbokx-style PspCidTable validation: every live TID in our thread RB tree
 * must still resolve through PsLookupThreadByThreadId. A tree entry that is
 * several seconds old but absent from the CID table is a hidden/removed-thread
 * indicator. TIDs below the active CPU count (idle threads) and the 0 TID are
 * intentionally ignored.
 */
static VOID EgCheckThreadCidBatch(EG_REPORT *Report, const EG_CID_THREAD_SAMPLE *samples,
                                   ULONG count, ULONG activeCpus, LARGE_INTEGER now) {
    for (ULONG i = 0; i < count; i++) {
        PETHREAD thread = NULL;
        ULONGLONG age;
        if (samples[i].Tid == 0 || samples[i].Tid < activeCpus) continue;
        if (NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)samples[i].Tid, &thread))) {
            ObDereferenceObject(thread);
            continue;
        }
        if (samples[i].CreateTime == 0) continue;
        if ((ULONGLONG)now.QuadPart <= samples[i].CreateTime) continue;
        age = (ULONGLONG)now.QuadPart - samples[i].CreateTime;
        if (age < 100000000ULL) continue; /* 10 seconds in FILETIME ticks */
        // An exit or a reused TID between collection and lookup is not a finding.
        if (!EgThreadTreeSampleCurrent(&samples[i])) continue;
        {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"thread TID %u has been present in the thread RB tree for %I64u seconds but PsLookupThreadByThreadId failed (possible removed PspCidTable entry / hidden thread)",
                samples[i].Tid, age / 10000000ULL);
            EgAddFinding(Report, EacFindingCidTableMissingThread, EacSeverityMedium,
                         0, samples[i].Tid, 0, samples[i].Tid,
                         L"CID table missing thread", detail);
        }
    }
}

static VOID EgCheckThreadCidTable(EG_REPORT *Report) {
    if (!Report || KeGetCurrentIrql() != PASSIVE_LEVEL || !EgThreadTreeEnter()) return;
    EG_CID_THREAD_SAMPLE *samples = (EG_CID_THREAD_SAMPLE *)EgAlloc(
        sizeof(EG_CID_THREAD_SAMPLE) * EG_TREE_SAMPLE_BATCH, EG_TAG_TEMP);
    if (samples) {
        LARGE_INTEGER now;
        KeQuerySystemTime(&now);
        ULONG activeCpus = KeQueryActiveProcessorCountEx(0);
        if (activeCpus < 4) activeCpus = 4;
        ULONG cursor = 0, remaining = EG_TREE_SAMPLE_LIMIT;
        while (remaining) {
            ULONG count;
            BOOLEAN more = EgThreadTreeNextBatch(&cursor, samples, remaining, &count);
            EgCheckThreadCidBatch(Report, samples, count, activeCpus, now);
            remaining -= count;
            if (!more) break;
        }
        EgFree(samples);
    }
    EgThreadTreeLeave();
}

/* ================= APC target-thread stack validation ================= */
/*
 * BEDaisy/ACE/Killbokx-style target-thread APC sampling. Only threads of the
 * protected game process are targeted. Static slots avoid any dynamic-lifetime
 * hazard; the APC object is embedded in the slot and is never freed while the
 * driver is loaded. KernelRoutine captures in the target thread's context at
 * APC_LEVEL; the caller waits for the completion event at PASSIVE_LEVEL.
 * g_ApcPending participates in the unload barrier, and EgCancelApcSamples tries
 * to remove still-queued APCs before the barrier starts.
 */

#define EG_APC_SLOT_COUNT 64u
#define EG_APC_FRAME_COUNT 32u

typedef VOID (NTAPI *EG_PKNORMAL_ROUTINE)(PVOID NormalContext, PVOID SystemArgument1, PVOID SystemArgument2);
typedef VOID (NTAPI *EG_PKKERNEL_ROUTINE)(PKAPC Apc, EG_PKNORMAL_ROUTINE *NormalRoutine,
                                          PVOID *NormalContext, PVOID *SystemArgument1,
                                          PVOID *SystemArgument2);
typedef VOID (NTAPI *EG_PKRUNDOWN_ROUTINE)(PKAPC Apc);

EXTERN_C VOID KeInitializeApc(PKAPC Apc, PKTHREAD Thread, CCHAR Environment,
                              EG_PKKERNEL_ROUTINE KernelRoutine,
                              EG_PKRUNDOWN_ROUTINE RundownRoutine,
                              EG_PKNORMAL_ROUTINE NormalRoutine,
                              KPROCESSOR_MODE ProcessorMode, PVOID NormalContext);
EXTERN_C BOOLEAN KeInsertQueueApc(PKAPC Apc, PVOID SystemArgument1,
                                  PVOID SystemArgument2, KPRIORITY Increment);
EXTERN_C BOOLEAN KeRemoveQueueApc(PKAPC Apc);

typedef struct _EG_APC_SLOT {
    KAPC Apc;
    KEVENT Done;
    volatile LONG State; /* 0 free, 1 queued/running, 2 completed */
    PETHREAD ThreadRef;  /* owned until cancellation or synchronized completion */
    ULONG ThreadId;
    ULONG ProcessId;
    ULONG FrameCount;
    ULONG Reserved;
    ULONG_PTR StackLow;
    ULONG_PTR StackHigh;
    ULONG_PTR StackPointer;
    ULONG_PTR Frames[EG_APC_FRAME_COUNT];
} EG_APC_SLOT;

static EG_APC_SLOT g_ApcSlots[EG_APC_SLOT_COUNT];
static BOOLEAN g_ApcSlotsInitialized = FALSE;

// Pair notification and state publication so a timed-out worker cannot recycle
// the event while the preceding callback is still signaling it.
static VOID EgPublishApcCompletion(EG_APC_SLOT *Slot) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    InterlockedExchange(&Slot->State, 2);
    KeSetEvent(&Slot->Done, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
}

static BOOLEAN EgApcCompleted(EG_APC_SLOT *Slot) {
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    BOOLEAN done = (Slot->State == 2);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
    return done;
}

// Only the single scan worker or cleanup after worker drain can retire a slot.
static VOID EgRetireApcSlot(EG_APC_SLOT *Slot) {
    PETHREAD thread = Slot->ThreadRef;
    Slot->ThreadRef = NULL;
    ObDereferenceObject(thread);
    InterlockedExchange(&Slot->State, 0);
    InterlockedDecrement(&g_ApcPending);
}

static VOID EgReapCompletedApcSlots(VOID) {
    if (!g_ApcSlotsInitialized) return;
    for (ULONG i = 0; i < EG_APC_SLOT_COUNT; ++i) {
        if (EgApcCompleted(&g_ApcSlots[i])) EgRetireApcSlot(&g_ApcSlots[i]);
    }
}

static VOID NTAPI EgApcKernelRoutine(PKAPC Apc, EG_PKNORMAL_ROUTINE *NormalRoutine,
                                     PVOID *NormalContext, PVOID *SystemArgument1,
                                     PVOID *SystemArgument2) {
    EG_APC_SLOT *slot = CONTAINING_RECORD(Apc, EG_APC_SLOT, Apc);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(NormalRoutine);
    UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument2);
    slot->ThreadId = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
    slot->ProcessId = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    IoGetStackLimits(&slot->StackLow, &slot->StackHigh);
    slot->StackPointer = (ULONG_PTR)_AddressOfReturnAddress();
    slot->FrameCount = EgBoundFrameCount(RtlWalkFrameChain(
        (PVOID *)slot->Frames, EG_APC_FRAME_COUNT, 0), RTL_NUMBER_OF(slot->Frames));
    EgPublishApcCompletion(slot);
}

static VOID NTAPI EgApcRundownRoutine(PKAPC Apc) {
    EgPublishApcCompletion(CONTAINING_RECORD(Apc, EG_APC_SLOT, Apc));
}

static VOID EgCancelApcSamples(VOID) {
    ULONG i;
    if (!g_ApcSlotsInitialized) return;
    for (i = 0; i < EG_APC_SLOT_COUNT; i++) {
        if (InterlockedCompareExchange(&g_ApcSlots[i].State, 1, 1) == 1) {
            if (KeRemoveQueueApc(&g_ApcSlots[i].Apc)) {
                EgRetireApcSlot(&g_ApcSlots[i]);
            }
        }
    }
    EgReapCompletedApcSlots();
}

static VOID EgApcAnalyzeSlot(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount,
                             EG_APC_SLOT *Slot, ULONG SlotIndex) {
    ULONG unbacked = 0;
    ULONG_PTR firstUnbacked = 0;
    ULONG i;
    if (!Report || !Slot) return;
    if (Slot->StackLow && Slot->StackHigh &&
        (Slot->StackPointer < Slot->StackLow || Slot->StackPointer >= Slot->StackHigh)) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"APC slot %u TID %u PID %u stack pointer 0x%I64x outside thread stack [0x%I64x, 0x%I64x)",
            SlotIndex, Slot->ThreadId, Slot->ProcessId,
            (unsigned long long)Slot->StackPointer,
            (unsigned long long)Slot->StackLow, (unsigned long long)Slot->StackHigh);
        EgAddFinding(Report, EacFindingStackBoundsAnomaly, EacSeverityMedium,
                     0, Slot->ThreadId, SlotIndex, Slot->StackPointer,
                     L"APC stack bounds", detail);
    }
    if (!Mods || !ModCount) return;
    for (i = 0; i < Slot->FrameCount && i < EG_APC_FRAME_COUNT; i++) {
        ULONG_PTR address = Slot->Frames[i];
        if (address >= (ULONG_PTR)EG_NMI_KERNEL_MIN &&
            !EgNmiAddressInModules(Mods, ModCount, address)) {
            unbacked++;
            if (firstUnbacked == 0) firstUnbacked = address;
        }
    }
    if (unbacked) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"APC target-thread TID %u PID %u kernel stack has %u module-unbacked frame(s); first=0x%I64x frames=%u",
            Slot->ThreadId, Slot->ProcessId, unbacked,
            (unsigned long long)firstUnbacked, Slot->FrameCount);
        EgAddFinding(Report, EacFindingApcStackUnbacked, EacSeverityMedium,
                     Slot->ProcessId, Slot->ThreadId, SlotIndex, firstUnbacked,
                     L"APC unbacked kernel stack frame", detail);
    }
}

static VOID EgCheckApcStackSampling(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods,
                                    ULONG ModCount) {
    ULONG pid, tids[256], count = 0, i, j;
    PEPROCESS owner = NULL;
    ULONG currentTid;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    EgReapCompletedApcSlots();
    if (!Report || !Mods) return;
    pid = (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ProtectedPid, 0, 0);
    if (pid == 0) return;
    if (!g_ApcSlotsInitialized) {
        for (i = 0; i < EG_APC_SLOT_COUNT; i++) {
            KeInitializeEvent(&g_ApcSlots[i].Done, NotificationEvent, FALSE);
            g_ApcSlots[i].State = 0;
        }
        g_ApcSlotsInitialized = TRUE;
    }
    // A numeric identifier from the snapshot is not an object reference.
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &owner))) return;
    if (!NT_SUCCESS(EgGetProcessThreadIds(pid, tids, RTL_NUMBER_OF(tids), &count)) ||
        count > RTL_NUMBER_OF(tids)) {
        ObDereferenceObject(owner);
        return;
    }
    currentTid = (ULONG)(ULONG_PTR)PsGetCurrentThreadId();
    for (i = 0; i < count; i++) {
        PETHREAD thread = NULL;
        EG_APC_SLOT *slot = NULL;
        ULONG slotIndex = 0;
        LARGE_INTEGER timeout;
        NTSTATUS waitStatus;
        if (InterlockedCompareExchange(&g_Unloading, 0, 0) ||
            (ULONG)EgAuthGetProtectedPid() != pid || PsGetProcessExitStatus(owner) != STATUS_PENDING) break;
        if (tids[i] == 0 || tids[i] == currentTid) continue;
        if (!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)tids[i], &thread))) continue;
        if (PsIsThreadTerminating(thread) || PsGetThreadProcess(thread) != owner ||
            (ULONG)(ULONG_PTR)PsGetThreadId(thread) != tids[i]) {
            ObDereferenceObject(thread);
            continue;
        }
        for (j = 0; j < EG_APC_SLOT_COUNT; j++) {
            if (InterlockedCompareExchange(&g_ApcSlots[j].State, 1, 0) == 0) {
                slot = &g_ApcSlots[j];
                slotIndex = j;
                break;
            }
        }
        if (!slot) {
            ObDereferenceObject(thread);
            break;
        }
        KeClearEvent(&slot->Done);
        slot->ThreadId = tids[i];
        slot->ProcessId = pid;
        slot->FrameCount = 0;
        slot->StackLow = 0;
        slot->StackHigh = 0;
        slot->StackPointer = 0;
        KeInitializeApc(&slot->Apc, (PKTHREAD)thread, 0, EgApcKernelRoutine,
                        EgApcRundownRoutine, NULL, KernelMode, NULL);
        slot->ThreadRef = thread;
        InterlockedIncrement(&g_ApcPending);
        if (InterlockedCompareExchange(&g_Unloading, 0, 0) ||
            (ULONG)EgAuthGetProtectedPid() != pid || PsIsThreadTerminating(thread) ||
            !KeInsertQueueApc(&slot->Apc, slot, NULL, 0)) {
            EgRetireApcSlot(slot);
            continue;
        }
        timeout.QuadPart = -1000000LL; /* 100 ms */
        waitStatus = KeWaitForSingleObject(&slot->Done, Executive, KernelMode, FALSE, &timeout);
        if (waitStatus == STATUS_TIMEOUT) {
            if (KeRemoveQueueApc(&slot->Apc)) {
                EgRetireApcSlot(slot);
                continue;
            } else {
                timeout.QuadPart = -5000000LL; /* 500 ms; APC already dequeued/running */
                waitStatus = KeWaitForSingleObject(&slot->Done, Executive, KernelMode,
                                                   FALSE, &timeout);
            }
        }
        if (EgApcCompleted(slot)) {
            EgApcAnalyzeSlot(Report, Mods, ModCount, slot, slotIndex);
            // Preserve the original one-completed-sample-per-slot scan budget.
        } else {
            /* Leave the slot + thread reference pending; the unload barrier waits. */
            DbgPrint("[EacGuard] APC sample pending: TID=%u slot=%u\n", tids[i], slotIndex);
        }
    }
    ObDereferenceObject(owner);
    EgReapCompletedApcSlots();
}

NTSTATUS EgGetKernelModules(EG_KERNEL_MODULE_INFO **Modules, PULONG Count) {
    PVOID buf = NULL;
    ULONG size = 0, cnt, i;
    NTSTATUS st;
    EG_RTL_PROCESS_MODULES *mods;
    EG_KERNEL_MODULE_INFO *arr;
    if (!Modules || !Count) return STATUS_INVALID_PARAMETER;
    *Modules = NULL;
    *Count = 0;
    st = EgQuerySystemInformation(11, &buf, &size);
    if (!NT_SUCCESS(st)) return st;
    mods = (EG_RTL_PROCESS_MODULES *)buf;
    cnt = mods->NumberOfModules;
    {
        ULONG maxBySize = (size - FIELD_OFFSET(EG_RTL_PROCESS_MODULES, Modules)) /
                          sizeof(EG_RTL_PROCESS_MODULE_INFORMATION);
        if (cnt > maxBySize) cnt = maxBySize;
    }
    if (cnt > EG_MAX_MODULES) cnt = EG_MAX_MODULES;
    arr = (EG_KERNEL_MODULE_INFO *)EgAlloc(sizeof(EG_KERNEL_MODULE_INFO) * (cnt ? cnt : 1), EG_TAG_MODLIST);
    if (!arr) {
        EgFree(buf);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(arr, sizeof(EG_KERNEL_MODULE_INFO) * (cnt ? cnt : 1));
    for (i = 0; i < cnt; i++) {
        EG_RTL_PROCESS_MODULE_INFORMATION *m = &mods->Modules[i];
        WCHAR tmp[260];
        arr[i].Base = (ULONG_PTR)m->ImageBase;
        arr[i].Size = m->ImageSize;
        EgWidenAscii(m->FullPathName, tmp, RTL_NUMBER_OF(m->FullPathName) + 1);
        RtlStringCchCopyW(arr[i].Path, 260, tmp);
        EgBaseNameW(tmp, arr[i].Name, 260);
    }
    EgFree(buf);
    *Modules = arr;
    *Count = cnt;
    return STATUS_SUCCESS;
}

NTSTATUS EgReadProcessMemory(PEPROCESS Process, PVOID Address, PVOID Buffer, SIZE_T Size) {
    SIZE_T done = 0;
    NTSTATUS st;
    if (!Process || !Address || !Buffer || Size == 0) return STATUS_INVALID_PARAMETER;
    const ULONG_PTR limit = (ULONG_PTR)MmHighestUserAddress;
    if ((ULONG_PTR)Address > limit || Size - 1 > limit - (ULONG_PTR)Address)
        return STATUS_ACCESS_VIOLATION;
    st = MmCopyVirtualMemory(Process, Address, PsGetCurrentProcess(), Buffer, Size, KernelMode, &done);
    if (NT_SUCCESS(st) && done != Size) return STATUS_PARTIAL_COPY;
    return st;
}

NTSTATUS EgReadProcessUnicode(PEPROCESS Process, UNICODE_STRING *RemoteUs, WCHAR *Out, ULONG OutChars) {
    NTSTATUS st;
    ULONG chars;
    if (!Out || OutChars == 0) return STATUS_INVALID_PARAMETER;
    Out[0] = 0;
    if (!RemoteUs || !RemoteUs->Buffer || !RemoteUs->Length ||
        RemoteUs->Length > RemoteUs->MaximumLength ||
        RemoteUs->Length % sizeof(WCHAR)) return STATUS_INVALID_PARAMETER;
    chars = RemoteUs->Length / sizeof(WCHAR);
    if (chars >= OutChars) chars = OutChars - 1;
    if (chars == 0) return STATUS_INVALID_PARAMETER;
    st = EgReadProcessMemory(Process, RemoteUs->Buffer, Out, chars * sizeof(WCHAR));
    if (!NT_SUCCESS(st)) {
        Out[0] = 0; // A partial copy may have overwritten the initial terminator.
        return st;
    }
    Out[chars] = 0;
    return STATUS_SUCCESS;
}

BOOLEAN EgGetProcessName(PEPROCESS Process, WCHAR *Name, ULONG Chars) {
    UCHAR *ansi;
    if (!Name || Chars == 0) return FALSE;
    Name[0] = 0;
    if (!Process) return FALSE;
    ansi = PsGetProcessImageFileName(Process);
    if (!ansi) return FALSE;
    EgWidenAscii(ansi, Name, Chars);
    return Name[0] != 0;
}

NTSTATUS EgReadFileAtOffset(const WCHAR *Path, ULONGLONG Offset, PVOID Buffer, ULONG Length, PULONG BytesRead) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    LARGE_INTEGER off;
    NTSTATUS st;
    if (BytesRead) *BytesRead = 0;
    if (!Path || !Buffer || Length == 0 || Offset > (ULONGLONG)MAXLONGLONG ||
        Length - 1 > (ULONGLONG)MAXLONGLONG - Offset) return STATUS_INVALID_PARAMETER;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    RtlInitUnicodeString(&name, Path);
    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = ZwCreateFile(&h, FILE_READ_DATA | SYNCHRONIZE, &oa, &iosb, NULL,
        FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_OPEN,
        FILE_SYNCHRONOUS_IO_NONALERT | FILE_NON_DIRECTORY_FILE, NULL, 0);
    if (!NT_SUCCESS(st)) return st;
    off.QuadPart = Offset;
    RtlZeroMemory(&iosb, sizeof(iosb));
    st = ZwReadFile(h, NULL, NULL, NULL, &iosb, Buffer, Length, &off, NULL);
    if (NT_SUCCESS(st)) {
        if (iosb.Information > Length) st = STATUS_DATA_ERROR;
        else if (BytesRead) *BytesRead = (ULONG)iosb.Information;
    }
    ZwClose(h);
    return st;
}

NTSTATUS EgReadFileAll(const WCHAR *Path, PVOID Buffer, ULONG Length, PULONG BytesRead) {
    return EgReadFileAtOffset(Path, 0, Buffer, Length, BytesRead);
}

VOID EgMakeNtPath(const WCHAR *Path, WCHAR *Out, ULONG OutChars) {
    if (!Out || OutChars == 0) return;
    Out[0] = 0;
    if (!Path) return;
    if (Path[0] == L'\\' && Path[1] == L'?' && Path[2] == L'?' && Path[3] == L'\\') {
        RtlStringCchCopyW(Out, OutChars, Path);
    } else if (Path[0] == L'\\' && Path[1] == L'\\' && Path[2] == L'?' && Path[3] == L'\\') {
        RtlStringCchPrintfW(Out, OutChars, L"\\??\\%s", Path + 4);
    } else if (Path[0] == L'\\') {
        RtlStringCchCopyW(Out, OutChars, Path);
    } else {
        RtlStringCchPrintfW(Out, OutChars, L"\\??\\%s", Path);
    }
}

VOID EgExpandSystemPath(const WCHAR *Path, WCHAR *Out, ULONG OutChars) {
    if (!Out || OutChars == 0) return;
    Out[0] = 0;
    if (!Path) return;
    if (Path[0] == L'\\' && Path[1] == L'?' && Path[2] == L'?' && Path[3] == L'\\') {
        RtlStringCchCopyW(Out, OutChars, Path);
    } else if (EgContainsIW(Path, L"\\SystemRoot\\")) {
        const WCHAR *rest = Path;
        while (*rest && !(rest[0] == L'\\' && (rest[1] == L'S' || rest[1] == L's') && rest[2] == L'y' && rest[3] == L's' && rest[4] == L't' && rest[5] == L'e' && rest[6] == L'm' && rest[7] == L'R' && rest[8] == L'o' && rest[9] == L'o' && rest[10] == L't' && rest[11] == L'\\')) rest++;
        if (*rest) rest += 12;
        RtlStringCchPrintfW(Out, OutChars, L"\\SystemRoot\\%s", rest);
    } else {
        RtlStringCchCopyW(Out, OutChars, Path);
    }
}

// Return ownership only after validating the *returned* record, including its
// flexible array. Never parse the prefix from STATUS_BUFFER_OVERFLOW.
static NTSTATUS EgQueryRegistryValue(const WCHAR *KeyPath, const WCHAR *ValueName,
                                     ULONG MaxData, KEY_VALUE_PARTIAL_INFORMATION **Result) {
    if (!Result) return STATUS_INVALID_PARAMETER;
    *Result = NULL;
    const ULONG header = FIELD_OFFSET(KEY_VALUE_PARTIAL_INFORMATION, Data);
    if (!KeyPath || !ValueName || !MaxData || MaxData > MAXULONG - header)
        return STATUS_INVALID_PARAMETER;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_DEVICE_STATE;
    UNICODE_STRING key, value;
    OBJECT_ATTRIBUTES oa;
    HANDLE handle = NULL;
    RtlInitUnicodeString(&key, KeyPath);
    RtlInitUnicodeString(&value, ValueName);
    InitializeObjectAttributes(&oa, &key, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = ZwOpenKey(&handle, KEY_READ, &oa);
    if (!NT_SUCCESS(st)) return st;
    const ULONG maxBytes = header + MaxData;
    ULONG capacity = maxBytes < 4096 ? maxBytes : 4096;
    for (ULONG attempt = 0; attempt < 3; ++attempt) {
        ULONG returned = 0;
        KEY_VALUE_PARTIAL_INFORMATION *info =
            (KEY_VALUE_PARTIAL_INFORMATION *)EgAlloc(capacity, EG_TAG_TEMP);
        if (!info) {
            st = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }
        st = ZwQueryValueKey(handle, &value, KeyValuePartialInformation, info, capacity, &returned);
        if (st == STATUS_SUCCESS) {
            if (returned < header || returned > capacity || info->DataLength > returned - header) {
                st = STATUS_INFO_LENGTH_MISMATCH;
                EgFree(info);
            } else {
                *Result = info;
            }
            break;
        }
        EgFree(info);
        if (st != STATUS_BUFFER_OVERFLOW && st != STATUS_BUFFER_TOO_SMALL &&
            st != STATUS_INFO_LENGTH_MISMATCH) break;
        if (returned <= capacity || returned > maxBytes) {
            st = STATUS_INFO_LENGTH_MISMATCH;
            break;
        }
        capacity = returned;
    }
    ZwClose(handle);
    if (NT_SUCCESS(st) && !*Result) return STATUS_DATA_ERROR;
    return st;
}

NTSTATUS EgRegReadString(const WCHAR *KeyPath, const WCHAR *ValueName, WCHAR *Out, ULONG OutChars) {
    if (!Out || !OutChars) return STATUS_INVALID_PARAMETER;
    Out[0] = 0;
    KEY_VALUE_PARTIAL_INFORMATION *info;
    NTSTATUS st = EgQueryRegistryValue(KeyPath, ValueName, 16u * 1024u * 1024u, &info);
    if (!NT_SUCCESS(st)) return st;
    if (info->Type != REG_SZ && info->Type != REG_EXPAND_SZ && info->Type != REG_MULTI_SZ) {
        st = STATUS_OBJECT_TYPE_MISMATCH;
    } else if (info->DataLength % sizeof(WCHAR)) {
        st = STATUS_DATA_ERROR;
    } else {
        ULONG chars = info->DataLength / sizeof(WCHAR);
        if (chars >= OutChars) chars = OutChars - 1;
        if (chars) RtlCopyMemory(Out, info->Data, chars * sizeof(WCHAR));
        Out[chars] = 0;
        if (info->Type == REG_MULTI_SZ && OutChars > 1) {
            if (chars + 1 < OutChars) Out[chars + 1] = 0;
            else Out[chars - 1] = 0;
        }
    }
    EgFree(info);
    return st;
}

// Resolve \SystemRoot\... and normal paths into an NT path suitable for ZwCreateFile.
static BOOLEAN g_SysRootTried = FALSE;
static WCHAR g_SysRoot[160];

static BOOLEAN EgGetSystemRootCached(WCHAR *Out, ULONG OutChars) {
    if (!g_SysRootTried) {
        g_SysRoot[0] = 0;
        EgRegReadString(L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                        L"SystemRoot", g_SysRoot, RTL_NUMBER_OF(g_SysRoot));
        g_SysRootTried = TRUE;
    }
    if (!g_SysRoot[0]) return FALSE;
    RtlStringCchCopyW(Out, OutChars, g_SysRoot);
    return TRUE;
}

VOID EgResolveDriverPath(const WCHAR *Path, WCHAR *Out, ULONG OutChars) {
    if (!Out || OutChars == 0) return;
    Out[0] = 0;
    if (!Path) return;
    if (EgContainsIW(Path, L"\\SystemRoot\\")) {
        const WCHAR *rest = Path;
        while (*rest && !(rest[0] == L'\\' && rest[1] == L'S' && rest[2] == L'y' &&
                          rest[3] == L's' && rest[4] == L't' && rest[5] == L'e' &&
                          rest[6] == L'm' && rest[7] == L'R' && rest[8] == L'o' &&
                          rest[9] == L'o' && rest[10] == L't' && rest[11] == L'\\')) rest++;
        if (*rest) {
            WCHAR root[160];
            if (EgGetSystemRootCached(root, RTL_NUMBER_OF(root))) {
                size_t rootLen = 0;
                while (root[rootLen]) rootLen++;
                if (rootLen > 0 && root[rootLen - 1] == L'\\')
                    RtlStringCchPrintfW(Out, OutChars, L"\\??\\%s%s", root, rest + 12);
                else
                    RtlStringCchPrintfW(Out, OutChars, L"\\??\\%s\\%s", root, rest + 12);
                return;
            }
        }
    }
    EgMakeNtPath(Path, Out, OutChars);
}

NTSTATUS EgRegReadBinary(const WCHAR *KeyPath, const WCHAR *ValueName, PVOID *OutBuf, PULONG OutSize) {
    if (!OutBuf || !OutSize) return STATUS_INVALID_PARAMETER;
    *OutBuf = NULL;
    *OutSize = 0;
    KEY_VALUE_PARTIAL_INFORMATION *info;
    NTSTATUS st = EgQueryRegistryValue(KeyPath, ValueName, 16u * 1024u * 1024u, &info);
    if (!NT_SUCCESS(st)) return st;
    if (info->Type != REG_BINARY || !info->DataLength) {
        EgFree(info);
        return STATUS_OBJECT_TYPE_MISMATCH;
    }
    // Keep the allocation base so the caller can still release it with EgFree.
    ULONG length = info->DataLength;
    RtlMoveMemory(info, info->Data, length);
    *OutBuf = info;
    *OutSize = length;
    return STATUS_SUCCESS;
}

// ===================== eg_process.c =====================

// WDK declarations that are missing in some kits.

#define EG_MEM_BASIC     ((MEMORY_INFORMATION_CLASS)0)
#define EG_MEM_WORKINGSET ((MEMORY_INFORMATION_CLASS)1)
#define EG_MEM_MAPPEDFILE ((MEMORY_INFORMATION_CLASS)2)
#define EG_THREAD_WIN32_START 9

typedef struct _EG_MEMORY_WORKING_SET_INFORMATION {
    ULONG_PTR NumberOfEntries;
    ULONG_PTR WorkingSetInfo[1];
} EG_MEMORY_WORKING_SET_INFORMATION;

static BOOLEAN EgAsciiEquals(const CHAR *a, const CHAR *b) {
    while (*a && *b) { if (*a != *b) return FALSE; a++; b++; }
    return *a == *b;
}

static BOOLEAN EgInModules(const EG_MODULE_RANGE *Mods, ULONG Count, ULONG_PTR Address) {
    ULONG i;
    for (i = 0; i < Count; i++) {
        if (Address >= Mods[i].Base && Address < Mods[i].Base + Mods[i].Size) return TRUE;
    }
    return FALSE;
}

static BOOLEAN EgBaseAlreadySeen(ULONG_PTR *Seen, ULONG *SeenCount, ULONG MaxSeen, ULONG_PTR Base) {
    ULONG i;
    for (i = 0; i < *SeenCount; i++) {
        if (Seen[i] == Base) return TRUE;
    }
    if (*SeenCount < MaxSeen) Seen[(*SeenCount)++] = Base;
    return FALSE;
}

static BOOLEAN EgGetMappedName(HANDLE hProc, PVOID Base, WCHAR *Out, ULONG OutChars) {
    UCHAR stackBuf[0x600];
    UNICODE_STRING *us = (UNICODE_STRING *)stackBuf;
    SIZE_T ret = 0;
    NTSTATUS st;
    PUCHAR str;
    ULONG chars, maxChars;
    if (!Out || OutChars == 0) return FALSE;
    Out[0] = 0;
    RtlZeroMemory(stackBuf, sizeof(stackBuf));
    st = ZwQueryVirtualMemory(hProc, Base, EG_MEM_MAPPEDFILE, stackBuf,
                              sizeof(stackBuf) - sizeof(WCHAR), &ret);
    if (!NT_SUCCESS(st)) return FALSE;
    if (us->Length == 0) return FALSE;
    if (us->Buffer && (ULONG_PTR)us->Buffer >= (ULONG_PTR)stackBuf &&
        (ULONG_PTR)us->Buffer + us->Length <= (ULONG_PTR)stackBuf + sizeof(stackBuf)) {
        str = (PUCHAR)us->Buffer;
    } else {
        str = stackBuf + sizeof(UNICODE_STRING);
    }
    chars = us->Length / sizeof(WCHAR);
    maxChars = OutChars - 1;
    if (chars > maxChars) chars = maxChars;
    RtlCopyMemory(Out, str, chars * sizeof(WCHAR));
    Out[chars] = 0;
    return Out[0] != 0;
}

BOOLEAN EgReadModulesFromPeb(PEPROCESS Process, EG_MODULE_RANGE *Modules, ULONG MaxModules, PULONG OutCount) {
    PPEB remotePeb;
    EG_PEB peb;
    EG_PEB_LDR_DATA ldr;
    ULONG_PTR headAddr;
    LIST_ENTRY cur;
    ULONG count = 0;
    NTSTATUS st;
    if (!Process || !Modules || !OutCount) return FALSE;
    *OutCount = 0;
    remotePeb = PsGetProcessPeb(Process);
    if (!remotePeb) return FALSE;
    st = EgReadProcessMemory(Process, remotePeb, &peb, sizeof(peb));
    if (!NT_SUCCESS(st) || !peb.Ldr) return FALSE;
    st = EgReadProcessMemory(Process, peb.Ldr, &ldr, sizeof(ldr));
    if (!NT_SUCCESS(st)) return FALSE;
    headAddr = (ULONG_PTR)peb.Ldr + FIELD_OFFSET(EG_PEB_LDR_DATA, InLoadOrderModuleList);
    cur = ldr.InLoadOrderModuleList;
    if ((ULONG_PTR)cur.Flink < 0x10000 || (ULONG_PTR)cur.Flink >= 0x7FFFFFFF0000ULL) return FALSE;
    while ((ULONG_PTR)cur.Flink != headAddr && count < MaxModules && count < EG_MAX_MODULES) {
        EG_LDR_DATA_TABLE_ENTRY entry;
        EG_MODULE_RANGE *m;
        st = EgReadProcessMemory(Process, (PVOID)cur.Flink, &entry, sizeof(entry));
        if (!NT_SUCCESS(st)) break;
        m = &Modules[count];
        RtlZeroMemory(m, sizeof(*m));
        m->Base = (ULONG_PTR)entry.DllBase;
        m->Size = entry.SizeOfImage;
        EgReadProcessUnicode(Process, &entry.BaseDllName, m->Name, 260);
        EgReadProcessUnicode(Process, &entry.FullDllName, m->Path, 260);
        count++;
        if (!entry.InLoadOrderLinks.Flink) break;
        if ((ULONG_PTR)entry.InLoadOrderLinks.Flink == (ULONG_PTR)cur.Flink) break;
        cur = entry.InLoadOrderLinks;
    }
    *OutCount = count;
    return count > 0;
}

BOOLEAN EgGetProcessImagePath(PEPROCESS Process, WCHAR *Path, ULONG Chars) {
    PPEB remotePeb;
    EG_PEB peb;
    UNICODE_STRING reImagePath;
    NTSTATUS st;
    if (!Process || !Path || Chars == 0) return FALSE;
    Path[0] = 0;
    remotePeb = PsGetProcessPeb(Process);
    if (!remotePeb) return FALSE;
    st = EgReadProcessMemory(Process, remotePeb, &peb, sizeof(peb));
    if (!NT_SUCCESS(st) || !peb.ProcessParameters) return FALSE;
    /* RTL_USER_PROCESS_PARAMETERS x64: ImagePathName at +0x60. */
    st = EgReadProcessMemory(Process, (PUCHAR)peb.ProcessParameters + 0x60, &reImagePath, sizeof(reImagePath));
    if (!NT_SUCCESS(st)) return FALSE;
    st = EgReadProcessUnicode(Process, &reImagePath, Path, Chars);
    if (!NT_SUCCESS(st)) return FALSE;
    return TRUE;
}

static VOID EgCheckModuleBlacklist(EG_REPORT *Report, const EG_MODULE_RANGE *Mods, ULONG Count,
                                   ULONG Pid, const WCHAR *ProcessName) {
    BOOLEAN hasDumper = FALSE, hasGlob = FALSE, hasMswsock = FALSE, hasPerl = FALSE;
    static const WCHAR *singleNames[] = {
        L"vmclientcore.dll", L"vmwarewui.dll", L"virtualbox.dll",
        L"qtcorevbox4.dll", L"vboxvmm.dll", L"netredirect.dll"
    };
    ULONG i, j;
    WCHAR detail[EAC_DETAIL_CHARS];
    WCHAR label[EAC_NAME_CHARS];
    for (i = 0; i < Count; i++) {
        const WCHAR *n = Mods[i].Name;
        if (EgEqualsIW(n, L"Dumper.dll")) hasDumper = TRUE;
        else if (EgEqualsIW(n, L"Glob.dll")) hasGlob = TRUE;
        else if (EgEqualsIW(n, L"mswsock.dll")) hasMswsock = TRUE;
        else if (EgEqualsIW(n, L"perl512.dll")) hasPerl = TRUE;
        for (j = 0; j < RTL_NUMBER_OF(singleNames); j++) {
            if (EgEqualsIW(n, singleNames[j])) {
                RtlStringCchPrintfW(label, RTL_NUMBER_OF(label), L"%s", n);
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"process %s loaded suspicious module %s (offset %I64x)",
                    ProcessName ? ProcessName : L"?", n, (unsigned long long)(Mods[i].Base));
                EgAddFinding(Report, EacFindingSuspiciousModule, EacSeverityHigh, Pid, 0, 0,
                             Mods[i].Base, label, detail);
            }
        }
    }
    if (hasDumper && hasGlob && hasMswsock && hasPerl) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s has Dumper.dll + Glob.dll + mswsock.dll + perl512.dll combo",
            ProcessName ? ProcessName : L"?");
        EgAddFinding(Report, EacFindingSuspiciousModule, EacSeverityHigh, Pid, 0, 0, 0,
                     L"Dumper/Glob/perl combo", detail);
    }
}

BOOLEAN EgCheckModulesLoaded(PEPROCESS Process, EG_REPORT *Report, ULONG Pid, const WCHAR *ProcessName) {
    EG_MODULE_RANGE *mods;
    ULONG count = 0, i;
    BOOLEAN found = FALSE;
    mods = (EG_MODULE_RANGE *)EgAlloc(sizeof(EG_MODULE_RANGE) * 512, EG_TAG_TEMP);
    if (!mods) return FALSE;
    if (EgReadModulesFromPeb(Process, mods, 512, &count)) {
        EgCheckModuleBlacklist(Report, mods, count, Pid, ProcessName);
        for (i = 0; i < count; i++) {
            if (EgEqualsIW(mods[i].Name, L"vmclientcore.dll") ||
                EgEqualsIW(mods[i].Name, L"vmwarewui.dll") ||
                EgEqualsIW(mods[i].Name, L"virtualbox.dll") ||
                EgEqualsIW(mods[i].Name, L"qtcorevbox4.dll") ||
                EgEqualsIW(mods[i].Name, L"vboxvmm.dll") ||
                EgEqualsIW(mods[i].Name, L"netredirect.dll")) found = TRUE;
        }
    }
    EgFree(mods);
    return found;
}

VOID EgCheckSuspiciousProcessNames(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount) {
    ULONG i;
    for (i = 0; i < ProcCount; i++) {
        const WCHAR *n = Procs[i].Name;
        if (EgContainsIW(n, L"dbgview") || EgContainsIW(n, L"devenv") || EgContainsIW(n, L"tv_")) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"process name matched EAC developer/tool blacklist: %s", n);
            EgAddFinding(Report, EacFindingSuspiciousProcess, EacSeverityMedium,
                         Procs[i].Pid, 0, 0, 0, n, detail);
        }
    }
}

VOID EgScanProcessModulesAll(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount) {
    ULONG i;
    for (i = 0; i < ProcCount; i++) {
        PEPROCESS proc = NULL;
        if (Procs[i].Pid <= 4) continue;
        if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Procs[i].Pid, &proc))) continue;
        if (PsGetProcessExitStatus(proc) == STATUS_PENDING)
            EgCheckModulesLoaded(proc, Report, Procs[i].Pid, Procs[i].Name);
        ObDereferenceObject(proc);
    }
}

VOID EgCheckHiddenProcesses(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount) {
    ULONG *pids;
    ULONG pidCount = 0;
    ULONG tid;
    ULONG i, j;
    pids = (ULONG *)EgAlloc(sizeof(ULONG) * 4096, EG_TAG_TEMP);
    if (!pids) return;
    for (tid = 4; tid < 0x10000; tid += 4) {
        PETHREAD thread = NULL;
        PEPROCESS proc;
        HANDLE pid;
        const HANDLE threadId = ULongToHandle(tid);
        if (!threadId || !NT_SUCCESS(PsLookupThreadByThreadId(threadId, &thread))) continue;
        proc = PsGetThreadProcess(thread);
        if (proc) {
            pid = PsGetProcessId(proc);
            if ((ULONG_PTR)pid > 4 && (ULONG_PTR)pid < 0x10000000) {
                BOOLEAN dup = FALSE;
                for (j = 0; j < pidCount; j++) {
                    if (pids[j] == (ULONG)(ULONG_PTR)pid) { dup = TRUE; break; }
                }
                if (!dup && pidCount < 4096) pids[pidCount++] = (ULONG)(ULONG_PTR)pid;
            }
        }
        ObDereferenceObject(thread);
    }
    /*
     * PIDDB-cache proxy: also probe the PID space directly, so a hidden
     * process with no exposed thread objects is still found. This is not a
     * read of the private PIDDBCacheTable, but it exercises the same
     * PsLookupProcessByProcessId lookup path used by the cache.
     */
    {
        ULONG pid;
        for (pid = 8; pid < 0x10000; pid += 4) {
            PEPROCESS proc = NULL;
            BOOLEAN dup = FALSE;
            const HANDLE processId = ULongToHandle(pid);
            if (!processId || !NT_SUCCESS(PsLookupProcessByProcessId(processId, &proc))) continue;
            if (PsGetProcessExitStatus(proc) == STATUS_PENDING) {
                for (j = 0; j < pidCount; j++) {
                    if (pids[j] == pid) { dup = TRUE; break; }
                }
                if (!dup && pidCount < 4096) pids[pidCount++] = pid;
            }
            ObDereferenceObject(proc);
        }
    }
    for (i = 0; i < pidCount; i++) {
        BOOLEAN inList = FALSE;
        PEPROCESS proc = NULL;
        WCHAR name[260];
        for (j = 0; j < ProcCount; j++) {
            if (Procs[j].Pid == pids[i]) { inList = TRUE; break; }
        }
        const HANDLE processId = ULongToHandle(pids[i]);
        if (inList || !processId) continue;
        if (!NT_SUCCESS(PsLookupProcessByProcessId(processId, &proc))) continue;
        if (PsGetProcessExitStatus(proc) == STATUS_PENDING) {
            LARGE_INTEGER now;
            LONGLONG createTime = PsGetProcessCreateTimeQuadPart(proc);
            KeQuerySystemTime(&now);
            if (createTime && (now.QuadPart - createTime) < 100000000LL) {
                ObDereferenceObject(proc);
                continue;
            }
            if (EgGetProcessName(proc, name, 260)) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"thread-derived PID %u missing from SystemProcessInformation", pids[i]);
                EgAddFinding(Report, EacFindingHiddenProcess, EacSeverityHigh,
                             pids[i], 0, 0, 0, name, detail);
            }
        }
        ObDereferenceObject(proc);
    }
    EgFree(pids);
}

// ---- target process PE checks ----

// Guard the initial ULONG addition against wraparound before widening.
static BOOLEAN EgPeHeaderFits(ULONG Offset, ULONG Available) {
    const ULONG required = sizeof(ULONG) + sizeof(IMAGE_FILE_HEADER) + 0x50;
    return Offset >= sizeof(IMAGE_DOS_HEADER) && Offset <= Available &&
           required <= Available - Offset;
}

static VOID EgCheckPeSections(EG_REPORT *Report, ULONG Pid, const WCHAR *ProcessName,
                              PUCHAR Hdr, ULONG HdrSize) {
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)Hdr;
    IMAGE_FILE_HEADER *fh;
    ULONG ntOff;
    ULONG optOff;
    ULONG numSec, i;
    ULONG sizeOfOpt, sizeOfHeaders;
    PUCHAR opt;
    PIMAGE_SECTION_HEADER sec;
    if (HdrSize < sizeof(IMAGE_DOS_HEADER) || dos->e_magic != IMAGE_DOS_SIGNATURE) return;
    ntOff = (ULONG)dos->e_lfanew;
    if (!EgPeHeaderFits(ntOff, HdrSize)) return;
    if (*(ULONG *)(Hdr + ntOff) != IMAGE_NT_SIGNATURE) return;
    fh = (IMAGE_FILE_HEADER *)(Hdr + ntOff + 4);
    numSec = fh->NumberOfSections;
    sizeOfOpt = fh->SizeOfOptionalHeader;
    optOff = ntOff + 4 + (ULONG)sizeof(IMAGE_FILE_HEADER);
    opt = Hdr + optOff;
    if (sizeOfOpt < 0x40 || sizeOfOpt > HdrSize - optOff) return;
    sizeOfHeaders = *(ULONG *)(opt + 0x3C);
    if (numSec == 0 || numSec > 96) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s unusual NumberOfSections=%u SizeOfHeaders=0x%x",
            ProcessName ? ProcessName : L"?", numSec, sizeOfHeaders);
        EgAddFinding(Report, EacFindingProcessPeAnomaly, EacSeverityMedium, Pid, 0, 0, 0,
                     ProcessName ? ProcessName : L"?", detail);
        return;
    }
    sec = (PIMAGE_SECTION_HEADER)(opt + sizeOfOpt);
    ULONG availableSections = (HdrSize - optOff - sizeOfOpt) / sizeof(*sec);
    for (i = 0; i < numSec && i < availableSections; i++) {
        {
            CHAR nm[9];
            WCHAR nameW[16];
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlZeroMemory(nm, sizeof(nm));
            RtlCopyMemory(nm, sec[i].Name, 8);
            {
                ULONG k;
                for (k = 0; k < 8 && nm[k]; k++) nameW[k] = (WCHAR)(UCHAR)nm[k];
                nameW[k] = 0;
            }
            if (sec[i].Name[0] == 0) {
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"process %s section[%u] has a blank name (anti-dump/hook indicator)",
                    ProcessName ? ProcessName : L"?", i);
                EgAddFinding(Report, EacFindingProcessPeAnomaly, EacSeverityMedium, Pid, 0, 0,
                             (ULONG_PTR)Hdr, nameW, detail);
            }
            if (sec[i].Name[0] == '.' && (sec[i].Name[1] == 'v' || sec[i].Name[1] == 'V') &&
                (sec[i].Name[2] == 'm' || sec[i].Name[2] == 'M') &&
                (sec[i].Name[3] == 'p' || sec[i].Name[3] == 'P')) {
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"process %s has VMProtect section %s", ProcessName ? ProcessName : L"?", nameW);
                EgAddFinding(Report, EacFindingProcessPeAnomaly, EacSeverityHigh, Pid, 0, 0,
                             (ULONG_PTR)Hdr, nameW, detail);
            }
            if ((sec[i].Characteristics & (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)) ==
                (IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_WRITE)) {
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"process %s section %s is W+X (characteristics=0x%x)",
                    ProcessName ? ProcessName : L"?", nameW, sec[i].Characteristics);
                EgAddFinding(Report, EacFindingProcessPeAnomaly, EacSeverityMedium, Pid, 0, 0,
                             (ULONG_PTR)Hdr, nameW, detail);
            }
        }
    }
}

static VOID EgCheckTargetPe(EG_REPORT *Report, PEPROCESS Process, ULONG Pid,
                            const WCHAR *ProcessName, const WCHAR *MainImagePath) {
    PVOID imageBase = PsGetProcessSectionBaseAddress(Process);
    PUCHAR hdr;
    ULONG hdrSize = 0x4000;
    ULONG ntOff, optOff, sizeOfHeaders;
    IMAGE_DOS_HEADER *dos;
    IMAGE_FILE_HEADER *fh;
    PUCHAR opt;
    NTSTATUS st;
    if (!imageBase) return;
    hdr = (PUCHAR)EgAlloc(hdrSize, EG_TAG_TEMP);
    if (!hdr) return;
    RtlZeroMemory(hdr, hdrSize);
    st = EgReadProcessMemory(Process, imageBase, hdr, 0x1000);
    if (!NT_SUCCESS(st)) { EgFree(hdr); return; }
    dos = (IMAGE_DOS_HEADER *)hdr;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) { EgFree(hdr); return; }
    ntOff = (ULONG)dos->e_lfanew;
    if (!EgPeHeaderFits(ntOff, 0x1000)) { EgFree(hdr); return; }
    if (*(ULONG *)(hdr + ntOff) != IMAGE_NT_SIGNATURE) { EgFree(hdr); return; }
    fh = (IMAGE_FILE_HEADER *)(hdr + ntOff + 4);
    if (fh->SizeOfOptionalHeader < 0x44) { EgFree(hdr); return; }
    optOff = ntOff + 4 + (ULONG)sizeof(IMAGE_FILE_HEADER);
    opt = hdr + optOff;
    sizeOfHeaders = *(ULONG *)(opt + 0x3C);
    ULONG validBytes = 0x1000;
    if (sizeOfHeaders > validBytes && sizeOfHeaders <= hdrSize) {
        // Preserve the first snapshot if a later page disappears.
        ULONG extra = sizeOfHeaders - validBytes;
        st = EgReadProcessMemory(Process, (PUCHAR)imageBase + validBytes, hdr + validBytes, extra);
        if (NT_SUCCESS(st)) validBytes = sizeOfHeaders;
    }
    EgCheckPeSections(Report, Pid, ProcessName, hdr, validBytes);
    // Compare on-disk PE header fields (mirrors EAC driver.c header snapshot work).
    if (MainImagePath && MainImagePath[0]) {
        WCHAR ntPath[300];
        PUCHAR disk = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
        if (disk) {
            ULONG read = 0;
            EgMakeNtPath(MainImagePath, ntPath, RTL_NUMBER_OF(ntPath));
            st = EgReadFileAll(ntPath, disk, 0x1000, &read);
            if (NT_SUCCESS(st) && read >= 0x100) {
                IMAGE_DOS_HEADER *ddos = (IMAGE_DOS_HEADER *)disk;
                if (ddos->e_magic == IMAGE_DOS_SIGNATURE) {
                    ULONG dnt = (ULONG)ddos->e_lfanew;
                    if (EgPeHeaderFits(dnt, read) &&
                        *(ULONG *)(disk + dnt) == IMAGE_NT_SIGNATURE) {
                        IMAGE_FILE_HEADER *dfh = (IMAGE_FILE_HEADER *)(disk + dnt + 4);
                        PUCHAR dopt = disk + dnt + 4 + sizeof(IMAGE_FILE_HEADER);
                        BOOLEAN mismatch = FALSE;
                        if (dfh->TimeDateStamp != fh->TimeDateStamp) mismatch = TRUE;
                        if (dfh->NumberOfSections != fh->NumberOfSections) mismatch = TRUE;
                        if (*(ULONG *)(dopt + 0x10) != *(ULONG *)(opt + 0x10)) mismatch = TRUE;
                        if (*(ULONG *)(dopt + 0x38) != *(ULONG *)(opt + 0x38)) mismatch = TRUE;
                        if (*(ULONG *)(dopt + 0x40) != *(ULONG *)(opt + 0x40)) mismatch = TRUE;
                        if (mismatch) {
                            WCHAR detail[EAC_DETAIL_CHARS];
                            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                                L"process %s in-memory PE header differs from disk image (stamp/checksum/sections/size)",
                                ProcessName ? ProcessName : L"?");
                            EgAddFinding(Report, EacFindingProcessPeAnomaly, EacSeverityHigh,
                                         Pid, 0, 0, (ULONG_PTR)imageBase,
                                         ProcessName ? ProcessName : L"?", detail);
                        }
                    }
                }
            }
            EgFree(disk);
        }
    }
    EgFree(hdr);
}

// Remote PE export lookup (for DbgUiRemoteBreakin hook check).
static BOOLEAN EgRemoteExportRva(PEPROCESS Process, PVOID ModuleBase, const CHAR *ExportName, PULONG OutRva) {
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nt;
    IMAGE_EXPORT_DIRECTORY expdir;
    ULONG expRva;
    ULONG i, numNames;
    PUCHAR names = NULL, ords = NULL, funcs = NULL;
    NTSTATUS st;
    if (!OutRva) return FALSE;
    *OutRva = 0;
    if (!Process || !ModuleBase || !ExportName || !ExportName[0]) return FALSE;
    st = EgReadProcessMemory(Process, ModuleBase, &dos, sizeof(dos));
    if (!NT_SUCCESS(st) || dos.e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    st = EgReadProcessMemory(Process, (PUCHAR)ModuleBase + dos.e_lfanew, &nt, sizeof(nt));
    if (!NT_SUCCESS(st) || nt.Signature != IMAGE_NT_SIGNATURE) return FALSE;
    if (nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) return FALSE;
    expRva = nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    if (!expRva) return FALSE;
    st = EgReadProcessMemory(Process, (PUCHAR)ModuleBase + expRva, &expdir, sizeof(expdir));
    if (!NT_SUCCESS(st)) return FALSE;
    numNames = expdir.NumberOfNames;
    if (numNames == 0 || numNames > 65536) return FALSE;
    if (expdir.NumberOfFunctions == 0 || expdir.NumberOfFunctions > 65536) return FALSE;
    names = (PUCHAR)EgAlloc(numNames * sizeof(ULONG), EG_TAG_TEMP);
    ords = (PUCHAR)EgAlloc(numNames * sizeof(USHORT), EG_TAG_TEMP);
    funcs = (PUCHAR)EgAlloc(expdir.NumberOfFunctions * sizeof(ULONG), EG_TAG_TEMP);
    if (!names || !ords || !funcs) { EgFree(names); EgFree(ords); EgFree(funcs); return FALSE; }
    st = EgReadProcessMemory(Process, (PUCHAR)ModuleBase + expdir.AddressOfNames, names, numNames * sizeof(ULONG));
    if (NT_SUCCESS(st)) st = EgReadProcessMemory(Process, (PUCHAR)ModuleBase + expdir.AddressOfNameOrdinals, ords, numNames * sizeof(USHORT));
    if (NT_SUCCESS(st)) st = EgReadProcessMemory(Process, (PUCHAR)ModuleBase + expdir.AddressOfFunctions, funcs, expdir.NumberOfFunctions * sizeof(ULONG));
    if (NT_SUCCESS(st)) {
        for (i = 0; i < numNames; i++) {
            ULONG nameRva = ((ULONG *)names)[i];
            USHORT ord = ((USHORT *)ords)[i];
            CHAR buf[96];
            RtlZeroMemory(buf, sizeof(buf));
            st = EgReadProcessMemory(Process, (PUCHAR)ModuleBase + nameRva, buf, sizeof(buf) - 1);
            // A failed or partial copy may already have populated the buffer.
            if (!NT_SUCCESS(st) || !EgAsciiEquals(buf, ExportName)) continue;
            if (ord >= expdir.NumberOfFunctions) continue;
            ULONG funcRva = ((ULONG *)funcs)[ord];
            if (funcRva) { *OutRva = funcRva; break; }
        }
    }
    EgFree(names); EgFree(ords); EgFree(funcs);
    return *OutRva != 0;
}

static VOID EgCheckDbgUiPatch(EG_REPORT *Report, PEPROCESS Process, EG_MODULE_RANGE *Mods,
                              ULONG ModCount, ULONG Pid, const WCHAR *ProcessName) {
    ULONG i;
    for (i = 0; i < ModCount; i++) {
        if (EgEqualsIW(Mods[i].Name, L"ntdll.dll")) {
            ULONG rva = 0;
            if (EgRemoteExportRva(Process, (PVOID)Mods[i].Base, "DbgUiRemoteBreakin", &rva)) {
                UCHAR code[16];
                NTSTATUS st = EgReadProcessMemory(Process, (PUCHAR)Mods[i].Base + rva, code, sizeof(code));
                if (NT_SUCCESS(st)) {
                    if (code[0] == 0xE9 || (code[0] == 0xFF && code[1] == 0x25) ||
                        (code[0] == 0x48 && code[1] == 0xB8 && code[10] == 0xFF && code[11] == 0xE0)) {
                        WCHAR detail[EAC_DETAIL_CHARS];
                        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                            L"process %s ntdll!DbgUiRemoteBreakin patched (first bytes %02x %02x %02x %02x)",
                            ProcessName ? ProcessName : L"?", code[0], code[1], code[2], code[3]);
                        EgAddFinding(Report, EacFindingProcessPeAnomaly, EacSeverityHigh,
                                     Pid, 0, 0, (ULONG_PTR)Mods[i].Base + rva,
                                     L"DbgUiRemoteBreakin", detail);
                    }
                }
            }
            break;
        }
    }
}

static VOID EgScanMemoryMap(EG_REPORT *Report, HANDLE hProc, PEPROCESS Process,
                            EG_MODULE_RANGE *Mods, ULONG ModCount, ULONG Pid) {
    ULONG_PTR addr = 0x10000;
    ULONG regions = 0;
    ULONG_PTR *seenBases;
    ULONG_PTR *seenRwx;
    ULONG seenCount = 0;
    ULONG seenRwxCount = 0;
    WCHAR fname[260];
    WCHAR baseName[260];
    WCHAR detail[EAC_DETAIL_CHARS];
    UNREFERENCED_PARAMETER(Process);
    seenBases = (ULONG_PTR *)EgAlloc(sizeof(ULONG_PTR) * 1024, EG_TAG_TEMP);
    seenRwx = (ULONG_PTR *)EgAlloc(sizeof(ULONG_PTR) * 256, EG_TAG_TEMP);
    if (!seenBases || !seenRwx) {
        if (seenBases) EgFree(seenBases);
        if (seenRwx) EgFree(seenRwx);
        return;
    }
    while (addr < 0x7FFFFFFF0000ULL && regions < 200000) {
        MEMORY_BASIC_INFORMATION mbi;
        NTSTATUS st = ZwQueryVirtualMemory(hProc, (PVOID)addr, EG_MEM_BASIC, &mbi, sizeof(mbi), NULL);
        ULONG_PTR next;
        if (!NT_SUCCESS(st)) break;
        if (mbi.RegionSize == 0) break;
        next = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
        if (mbi.State == MEM_COMMIT) {
            if (mbi.Type == MEM_IMAGE && mbi.AllocationBase) {
                ULONG_PTR base = (ULONG_PTR)mbi.AllocationBase;
                if (!EgBaseAlreadySeen(seenBases, &seenCount, 1024, base)) {
                    if (ModCount > 0 && !EgInModules(Mods, ModCount, base)) {
                        if (EgGetMappedName(hProc, (PVOID)base, fname, 260)) {
                            if (EgEndsWithIW(fname, L".dll") || EgEndsWithIW(fname, L".exe")) {
                                EgBaseNameW(fname, baseName, 260);
                                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                                    L"image mapped in process but absent from PEB LDR: %s", fname);
                                EgAddFinding(Report, EacFindingUnlinkedModule, EacSeverityMedium,
                                             Pid, 0, 0, base, baseName, detail);
                                if (EgEqualsIW(baseName, L"vmclientcore.dll") ||
                                    EgEqualsIW(baseName, L"vmwarewui.dll") ||
                                    EgEqualsIW(baseName, L"virtualbox.dll") ||
                                    EgEqualsIW(baseName, L"qtcorevbox4.dll") ||
                                    EgEqualsIW(baseName, L"vboxvmm.dll") ||
                                    EgEqualsIW(baseName, L"netredirect.dll")) {
                                    WCHAR sdetail[EAC_DETAIL_CHARS];
                                    RtlStringCchPrintfW(sdetail, RTL_NUMBER_OF(sdetail),
                                        L"unlinked image %s matches EAC suspicious module name", baseName);
                                    EgAddFinding(Report, EacFindingSuspiciousModule, EacSeverityHigh,
                                                 Pid, 0, 0, base, baseName, sdetail);
                                }
                            }
                        }
                    }
                }
            }
            if (mbi.Type == MEM_PRIVATE &&
                (((mbi.Protect & 0xFF) == PAGE_EXECUTE_READWRITE) ||
                 ((mbi.Protect & 0xFF) == PAGE_EXECUTE_WRITECOPY))) {
                if (!EgBaseAlreadySeen(seenRwx, &seenRwxCount, 256, (ULONG_PTR)mbi.BaseAddress)) {
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"private W+X memory: base=0x%I64x size=0x%I64x protect=0x%x",
                        (unsigned long long)(ULONG_PTR)mbi.BaseAddress,
                        (unsigned long long)mbi.RegionSize, mbi.Protect);
                    EgAddFinding(Report, EacFindingWorkingSetRwx, EacSeverityHigh, Pid, 0,
                                 mbi.Protect, (ULONG_PTR)mbi.BaseAddress,
                                 L"private W+X region", detail);
                }
            }
        }
        addr = next;
        regions++;
    }
    EgFree(seenBases);
    EgFree(seenRwx);
}

static VOID EgScanWorkingSet(EG_REPORT *Report, HANDLE hProc, ULONG Pid) {
    SIZE_T size = 1u << 20;
    PUCHAR buf = NULL;
    NTSTATUS st = STATUS_UNSUCCESSFUL;
    int tries;
    EG_MEMORY_WORKING_SET_INFORMATION *wsi;
    ULONGLONG count, i;
    WCHAR fname[260];
    WCHAR detail[EAC_DETAIL_CHARS];
    for (tries = 0; tries < 5; tries++) {
        SIZE_T ret = 0;
        buf = (PUCHAR)EgAlloc(size, EG_TAG_TEMP);
        if (!buf) return;
        RtlZeroMemory(buf, size);
        st = ZwQueryVirtualMemory(hProc, NULL, EG_MEM_WORKINGSET, buf, size, &ret);
        if (NT_SUCCESS(st)) break;
        EgFree(buf);
        buf = NULL;
        if ((st == STATUS_INFO_LENGTH_MISMATCH || st == STATUS_BUFFER_TOO_SMALL) && ret > size) {
            if (ret > 64u * 1024u * 1024u) return;
            size = (SIZE_T)ret + 0x1000;
        } else if (size < 32u * 1024u * 1024u) {
            size *= 4;
        } else {
            break;
        }
    }
    if (!NT_SUCCESS(st) || !buf) { EgFree(buf); return; }
    wsi = (EG_MEMORY_WORKING_SET_INFORMATION *)buf;
    count = (ULONGLONG)wsi->NumberOfEntries;
    for (i = 0; i < count; i++) {
        ULONG_PTR entry;
        ULONG prot;
        ULONGLONG pageAddr;
        if ((PUCHAR)&wsi->WorkingSetInfo[i] + sizeof(ULONG_PTR) > buf + size) break;
        entry = wsi->WorkingSetInfo[i];
        prot = (ULONG)(entry & 0x1F);
        pageAddr = (entry & ~(ULONG_PTR)0xFFF);
        if ((prot == 6 || prot == 14 || prot == 22 || prot == 30) && pageAddr != 0) {
            WCHAR module[260];
            module[0] = 0;
            if (EgGetMappedName(hProc, (PVOID)(ULONG_PTR)pageAddr, fname, 260)) {
                EgBaseNameW(fname, module, 260);
            }
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"working-set executable+rw page at 0x%I64x protection=0x%x%s%s",
                pageAddr, prot, module[0] ? L" file=" : L"", module);
            EgAddFinding(Report, EacFindingWorkingSetRwx, EacSeverityHigh, Pid, 0, prot,
                         pageAddr, module[0] ? module : L"working-set RWX page", detail);
        }
    }
    EgFree(buf);
}

static VOID EgScanTargetThreads(EG_REPORT *Report, PEPROCESS Process,
                                EG_MODULE_RANGE *Mods, ULONG ModCount, ULONG Pid) {
    PULONG tids;
    ULONG tidCount = 0, i;
    WCHAR detail[EAC_DETAIL_CHARS];
    if (!Process || !Mods || ModCount == 0) return;
    tids = (PULONG)EgAlloc(sizeof(ULONG) * 2048, EG_TAG_TEMP);
    if (!tids) return;
    if (NT_SUCCESS(EgGetProcessThreadIds(Pid, tids, 2048, &tidCount))) {
        for (i = 0; i < tidCount; i++) {
            PETHREAD thread = NULL;
            HANDLE hThread = NULL;
            if (!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)tids[i], &thread))) continue;
            if (PsGetThreadProcess(thread) != Process || PsIsThreadTerminating(thread)) {
                ObDereferenceObject(thread);
                continue;
            }
            if (NT_SUCCESS(ObOpenObjectByPointer(thread, OBJ_KERNEL_HANDLE, NULL,
                    THREAD_QUERY_LIMITED_INFORMATION, *PsThreadType, KernelMode, &hThread))) {
                PVOID start = NULL;
                ULONG retLen = 0;
                if (NT_SUCCESS(ZwQueryInformationThread(hThread, (THREADINFOCLASS)EG_THREAD_WIN32_START,
                                                        &start, sizeof(PVOID), &retLen)) &&
                    retLen == sizeof(PVOID)) {
                    if ((ULONG_PTR)start >= 0x10000 && (ULONG_PTR)start < 0x7FFFFFFF0000ULL) {
                        if (!EgInModules(Mods, ModCount, (ULONG_PTR)start)) {
                            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                                L"thread %u Win32 start address 0x%I64x lies outside every loaded module",
                                tids[i], (unsigned long long)(ULONG_PTR)start);
                            EgAddFinding(Report, EacFindingThreadStartOutsideModule, EacSeverityHigh,
                                         Pid, tids[i], 0, (ULONG_PTR)start, L"unbacked thread", detail);
                        }
                    }
                }
                ZwClose(hThread);
            }
            ObDereferenceObject(thread);
        }
    }
    EgFree(tids);
}

static VOID EgCheckProcessDebugInfo(EG_REPORT *Report, HANDLE hProc, PEPROCESS Process,
                                   ULONG Pid, const WCHAR *ProcessName) {
    ULONG_PTR debugPort = 0;
    HANDLE debugObject = NULL;
    ULONG debugFlags = 1;
    ULONG globalFlag = 0;
    NTSTATUS st;
    const WCHAR *name = ProcessName && ProcessName[0] ? ProcessName : L"target";
    WCHAR detail[EAC_DETAIL_CHARS];

    st = ZwQueryInformationProcess(hProc, (PROCESSINFOCLASS)7, &debugPort, sizeof(debugPort), NULL);
    if (NT_SUCCESS(st) && debugPort != 0) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s ProcessDebugPort=0x%I64x (debugger present)", name,
            (unsigned long long)debugPort);
        EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, Pid, 0, 0,
                     debugPort, name, detail);
    }
    st = ZwQueryInformationProcess(hProc, (PROCESSINFOCLASS)0x1E, &debugObject, sizeof(HANDLE), NULL);
    if (NT_SUCCESS(st) && debugObject != NULL) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s ProcessDebugObjectHandle=0x%I64x (debugger object open)", name,
            (unsigned long long)(ULONG_PTR)debugObject);
        EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, Pid, 0, 0,
                     0, name, detail);
        ZwClose(debugObject);
    }
    st = ZwQueryInformationProcess(hProc, (PROCESSINFOCLASS)0x1F, &debugFlags, sizeof(debugFlags), NULL);
    if (NT_SUCCESS(st) && debugFlags == 0) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s ProcessDebugFlags=0 (NoDebugInherit cleared)", name);
        EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, Pid, 0, 0,
                     0, name, detail);
    }
    if (PsGetProcessPeb(Process) &&
        NT_SUCCESS(EgReadProcessMemory(Process,
            (PUCHAR)PsGetProcessPeb(Process) + 0xBC, &globalFlag, sizeof(globalFlag))) &&
        (globalFlag & 0x70) != 0) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s PEB.NtGlobalFlag=0x%x (debug heap flags)", name, globalFlag);
        EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, Pid, 0, 0,
                     0, name, detail);
    }
    {
        typedef struct _EG_PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION {
            ULONG Version;
            ULONG Reserved;
            PVOID Callback;
        } EG_PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION;
        EG_PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION ici;
        RtlZeroMemory(&ici, sizeof(ici));
        st = ZwQueryInformationProcess(hProc, (PROCESSINFOCLASS)40, &ici, sizeof(ici), NULL);
        if (NT_SUCCESS(st) && ici.Callback) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"process %s ProcessInstrumentationCallback=0x%I64x (user-mode syscall instrumentation hook present)",
                name, (unsigned long long)(ULONG_PTR)ici.Callback);
            EgAddFinding(Report, EacFindingInstrumentationCallback, EacSeverityMedium,
                         Pid, 0, 0, (ULONG_PTR)ici.Callback, name, detail);
        }
    }
}

VOID EgScanTargetProcess(EG_REPORT *Report, ULONG TargetPid, PEPROCESS proc) {
    EG_MODULE_RANGE *mods = NULL;
    ULONG modCount = 0;
    WCHAR processName[260];
    BOOLEAN isWow64 = FALSE;
    EG_PEB peb;
    HANDLE hProc = NULL;
    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    NTSTATUS st;
    ULONG i;
    // The scan worker owns the reference and the caller holds exit synchronization.
    processName[0] = 0;
    EgGetProcessName(proc, processName, 260);
    isWow64 = (PsGetProcessWow64Process(proc) != NULL);

    mods = (EG_MODULE_RANGE *)EgAlloc(sizeof(EG_MODULE_RANGE) * 1024, EG_TAG_TEMP);
    if (mods && !isWow64) {
        if (EgReadModulesFromPeb(proc, mods, 1024, &modCount)) {
            EgCheckModuleBlacklist(Report, mods, modCount, TargetPid, processName);
            EgCheckDbgUiPatch(Report, proc, mods, modCount, TargetPid, processName);
        }
    }
    if (mods && modCount > 0) {
        ULONG mi;
        for (mi = 0; mi < modCount; mi++) {
            if (!EgIsDwmDxgiModuleName(mods[mi].Name)) continue;
            if (mods[mi].Path[0] &&
                !EgContainsIW(mods[mi].Path, L"\\Windows\\System32\\") &&
                !EgContainsIW(mods[mi].Path, L"\\Windows\\WinSxS\\") &&
                !EgContainsIW(mods[mi].Path, L"\\SystemRoot\\System32\\")) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"DWM/DXGI module %s in target PID %u loaded from non-system path %s",
                    mods[mi].Name, TargetPid, mods[mi].Path);
                EgAddFinding(Report, EacFindingDwmDxgiModule, EacSeverityMedium,
                             TargetPid, 0, 0, mods[mi].Base, mods[mi].Name, detail);
            }
        }
    }
    if (isWow64) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"target PID %u is WOW64; module-list/thread-start checks are limited to PE/working-set scans",
            TargetPid);
        EgAddFinding(Report, EacFindingInfo, EacSeverityLow, TargetPid, 0, 0, 0,
                     processName[0] ? processName : L"target", detail);
    }

    {
        const WCHAR *mainPath = (mods && modCount > 0 && mods[0].Path[0]) ? mods[0].Path : NULL;
        EgCheckTargetPe(Report, proc, TargetPid, processName, mainPath);
    }

    if (PsIsProcessBeingDebugged(proc)) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s has PEB.BeingDebugged set", processName[0] ? processName : L"?");
        EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, TargetPid, 0, 0, 0,
                     processName[0] ? processName : L"?", detail);
    }
    if (PsGetProcessPeb(proc) &&
        NT_SUCCESS(EgReadProcessMemory(proc, PsGetProcessPeb(proc), &peb, sizeof(peb))) &&
        peb.BeingDebugged) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process %s PEB.BeingDebugged=%u", processName[0] ? processName : L"?", peb.BeingDebugged);
        EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, TargetPid, 0, 0, 0,
                     processName[0] ? processName : L"?", detail);
    }

    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)TargetPid;
    cid.UniqueThread = NULL;
    st = ZwOpenProcess(&hProc, PROCESS_QUERY_INFORMATION, &oa, &cid);
    if (NT_SUCCESS(st)) {
        EgScanMemoryMap(Report, hProc, proc, mods, modCount, TargetPid);
        EgScanWorkingSet(Report, hProc, TargetPid);
        EgCheckProcessDebugInfo(Report, hProc, proc, TargetPid, processName);
        ZwClose(hProc);
    } else {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"ZwOpenProcess(PROCESS_QUERY_INFORMATION) failed: 0x%08x", st);
        EgAddFinding(Report, EacFindingInfo, EacSeverityLow, TargetPid, 0, 0, 0,
                     processName[0] ? processName : L"target", detail);
    }

    EgScanTargetThreads(Report, proc, mods ? mods : NULL, modCount, TargetPid);

    (VOID)i;
    if (mods) EgFree(mods);
}


// ===================== eg_handles.c =====================


#ifndef SECTION_QUERY
#define SECTION_QUERY 0x0001
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

static NTSTATUS EgOpenProcessByPid(ULONG Pid, ACCESS_MASK Access, HANDLE *Out) {
    OBJECT_ATTRIBUTES oa;
    CLIENT_ID cid;
    if (!Out) return STATUS_INVALID_PARAMETER;
    *Out = NULL;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    cid.UniqueProcess = (HANDLE)(ULONG_PTR)Pid;
    cid.UniqueThread = NULL;
    return ZwOpenProcess(Out, Access, &oa, &cid);
}

static BOOLEAN EgObjectNameFromQueryBuffer(PVOID Buffer, ULONG BufferSize, WCHAR *Out, ULONG OutChars) {
    UNICODE_STRING *us = (UNICODE_STRING *)Buffer;
    PWCHAR str;
    ULONG chars, maxChars;
    if (!Out || OutChars == 0) return FALSE;
    Out[0] = 0;
    if (!Buffer || BufferSize <= sizeof(UNICODE_STRING)) return FALSE;
    if (us->Length == 0) return FALSE;
    chars = us->Length / sizeof(WCHAR);
    if (us->Buffer && (ULONG_PTR)us->Buffer >= (ULONG_PTR)Buffer &&
        us->Length <= BufferSize &&
        (ULONG_PTR)us->Buffer - (ULONG_PTR)Buffer <= BufferSize - us->Length) {
        str = us->Buffer;
    } else {
        maxChars = (BufferSize - (ULONG)sizeof(UNICODE_STRING)) / sizeof(WCHAR);
        if (chars > maxChars) chars = maxChars;
        str = (PWCHAR)((PUCHAR)Buffer + sizeof(UNICODE_STRING));
    }
    if (chars >= OutChars) chars = OutChars - 1;
    RtlCopyMemory(Out, str, chars * sizeof(WCHAR));
    Out[chars] = 0;
    return Out[0] != 0;
}

static BOOLEAN EgQueryObjectNameString(HANDLE Handle, ULONG InfoClass, WCHAR *Out, ULONG OutChars) {
    UCHAR buf[0x400];
    ULONG ret = 0;
    NTSTATUS st;
    if (!Out || OutChars == 0) return FALSE;
    Out[0] = 0;
    RtlZeroMemory(buf, sizeof(buf));
    st = ZwQueryObject(Handle, (OBJECT_INFORMATION_CLASS)InfoClass, buf, sizeof(buf), &ret);
    if (!NT_SUCCESS(st)) {
        if (st == STATUS_INFO_LENGTH_MISMATCH && ret > sizeof(buf) && ret <= 0x4000) {
            const ULONG capacity = ret + 0x100;
            PUCHAR dyn = (PUCHAR)EgAlloc(capacity, EG_TAG_TEMP);
            if (!dyn) return FALSE;
            st = ZwQueryObject(Handle, (OBJECT_INFORMATION_CLASS)InfoClass, dyn, capacity, &ret);
            if (NT_SUCCESS(st) && ret <= capacity) {
                BOOLEAN ok = EgObjectNameFromQueryBuffer(dyn, ret, Out, OutChars);
                EgFree(dyn);
                return ok;
            }
            EgFree(dyn);
        }
        return FALSE;
    }
    return ret <= sizeof(buf) && EgObjectNameFromQueryBuffer(buf, ret, Out, OutChars);
}

// Query the count through a referenced process handle. A private ObjectTable
// offset is version-dependent and cannot keep the table alive across exit.
static BOOLEAN EgDirectHandleCount(ULONG Pid, PULONG CountOut) {
    HANDLE process = NULL;
    ULONG count = 0, returned = 0;
    NTSTATUS st;
    if (!CountOut) return FALSE;
    *CountOut = 0;
    st = EgOpenProcessByPid(Pid, PROCESS_QUERY_LIMITED_INFORMATION, &process);
    if (!NT_SUCCESS(st)) return FALSE;
    st = ZwQueryInformationProcess(process, ProcessHandleCount, &count, sizeof(count), &returned);
    ZwClose(process);
    if (!NT_SUCCESS(st) || returned != sizeof(count)) return FALSE;
    *CountOut = count;
    return TRUE;
}

VOID EgCheckHandlesToProcess(EG_REPORT *Report, ULONG ProtectedPid) {
    PVOID buf = NULL;
    ULONG size = 0;
    NTSTATUS st;
    EG_SYSTEM_HANDLE_INFORMATION_EX *info;
    ULONG_PTR i, count;
    ULONG targetSystemHandles = 0;
    if (!Report || ProtectedPid == 0) return;
    st = EgQuerySystemInformation(64, &buf, &size);
    if (!NT_SUCCESS(st) || !buf) return;
    info = (EG_SYSTEM_HANDLE_INFORMATION_EX *)buf;
    count = info->NumberOfHandles;
    {
        ULONG_PTR maxBySize = (size - 2 * sizeof(ULONG_PTR)) / sizeof(EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
        if (count > maxBySize) count = maxBySize;
    }
    if (count > 500000) count = 500000;
    for (i = 0; i < count; i++) {
        EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX *e = &info->Handles[i];
        HANDLE hOwner = NULL, hDup = NULL;
        ULONG_PTR ownerPid = e->UniqueProcessId;
        ULONG targetPid = 0;
        BOOLEAN matched = FALSE;
        if (ownerPid == ProtectedPid) {
            targetSystemHandles++;
            continue;
        }
        if (ownerPid <= 4) continue;
        if ((e->GrantedAccess & EG_SUSPICIOUS_ACCESS_MASK) == 0) continue;
        if (e->HandleValue == 0 || e->HandleValue == 4) continue;
        if (!NT_SUCCESS(EgOpenProcessByPid((ULONG)ownerPid, PROCESS_DUP_HANDLE, &hOwner))) continue;
        st = ZwDuplicateObject(hOwner, (HANDLE)e->HandleValue, NtCurrentProcess(), &hDup,
                               PROCESS_QUERY_INFORMATION, 0, 0);
        if (!NT_SUCCESS(st)) {
            st = ZwDuplicateObject(hOwner, (HANDLE)e->HandleValue, NtCurrentProcess(), &hDup,
                                   PROCESS_QUERY_LIMITED_INFORMATION, 0, 0);
        }
        if (NT_SUCCESS(st) && hDup) {
            EG_PROCESS_BASIC_INFORMATION pbi;
            RtlZeroMemory(&pbi, sizeof(pbi));
            st = ZwQueryInformationProcess(hDup, (PROCESSINFOCLASS)0, &pbi, sizeof(pbi), NULL);
            if (NT_SUCCESS(st)) {
                targetPid = (ULONG)pbi.UniqueProcessId;
                if (targetPid == ProtectedPid) matched = TRUE;
            }
            ZwClose(hDup);
        }
        if (matched) {
            PEPROCESS ownerProc = NULL;
            WCHAR ownerName[260];
            WCHAR detail[EAC_DETAIL_CHARS];
            WCHAR label[EAC_NAME_CHARS];
            ownerName[0] = 0;
            if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)ownerPid, &ownerProc))) {
                EgGetProcessName(ownerProc, ownerName, 260);
                ObDereferenceObject(ownerProc);
            }
            if (!ownerName[0]) RtlStringCchPrintfW(ownerName, 260, L"PID %u", (ULONG)ownerPid);
            RtlStringCchPrintfW(label, RTL_NUMBER_OF(label), L"%s -> PID %u", ownerName, ProtectedPid);
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"process %s (PID %u) owns handle 0x%I64x to protected PID %u, access=0x%x",
                ownerName, (ULONG)ownerPid, (unsigned long long)e->HandleValue,
                ProtectedPid, e->GrantedAccess);
            {
                BOOLEAN writeLike = (e->GrantedAccess &
                    (PROCESS_VM_WRITE | PROCESS_VM_OPERATION | PROCESS_CREATE_THREAD |
                     PROCESS_SUSPEND_RESUME)) != 0;
                EgAddFinding(Report, EacFindingOpenedHandle,
                             writeLike ? EacSeverityHigh : EacSeverityMedium,
                             (ULONG)ownerPid, 0, e->GrantedAccess, 0, label, detail);
            }
        }
        ZwClose(hOwner);
    }
    if (targetSystemHandles > 0) {
        ULONG directHandles = 0;
        if (EgDirectHandleCount(ProtectedPid, &directHandles)) {
            if (((ULONG64)directHandles + 16 < targetSystemHandles &&
                 targetSystemHandles > (ULONG64)directHandles * 2) ||
                ((ULONG64)targetSystemHandles + 16 < directHandles &&
                 directHandles > (ULONG64)targetSystemHandles * 2)) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"protected PID %u handle table inconsistency: SystemExtendedHandleInformation=%u ProcessHandleCount=%u",
                    ProtectedPid, targetSystemHandles, directHandles);
                EgAddFinding(Report, EacFindingHandleTableInconsistency, EacSeverityMedium,
                             ProtectedPid, 0, 0, 0, L"handle table direct",
                             detail);
            }
        }
    }
    EgFree(buf);
}

VOID EgCheckPhysicalMemoryHandlesLimited(EG_REPORT *Report, ULONG MaxHandles) {
    PVOID buf = NULL;
    ULONG size = 0;
    NTSTATUS st;
    EG_SYSTEM_HANDLE_INFORMATION_EX *info;
    ULONG_PTR i, count;
    ULONG scanned = 0, found = 0;
    if (!Report) return;
    if (MaxHandles == 0 || MaxHandles > 50000) MaxHandles = 50000;
    st = EgQuerySystemInformation(64, &buf, &size);
    if (!NT_SUCCESS(st) || !buf) return;
    info = (EG_SYSTEM_HANDLE_INFORMATION_EX *)buf;
    count = info->NumberOfHandles;
    {
        ULONG_PTR maxBySize = (size - 2 * sizeof(ULONG_PTR)) / sizeof(EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
        if (count > maxBySize) count = maxBySize;
    }
    if (count > 300000) count = 300000;
    for (i = 0; i < count && scanned < MaxHandles; i++) {
        EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX *e = &info->Handles[i];
        HANDLE hOwner = NULL, hDup = NULL;
        ULONG_PTR ownerPid = e->UniqueProcessId;
        if (ownerPid <= 4) continue;
        if (e->HandleValue == 0 || e->HandleValue == 4) continue;
        scanned++;
        if (!NT_SUCCESS(EgOpenProcessByPid((ULONG)ownerPid, PROCESS_DUP_HANDLE, &hOwner))) continue;
        st = ZwDuplicateObject(hOwner, (HANDLE)e->HandleValue, NtCurrentProcess(), &hDup,
                               SECTION_QUERY, 0, 0);
        if (NT_SUCCESS(st) && hDup) {
            WCHAR typeName[64];
            if (EgQueryObjectNameString(hDup, 2, typeName, 64) && EgEqualsIW(typeName, L"Section")) {
                WCHAR objName[260];
                if (EgQueryObjectNameString(hDup, 1, objName, 260) &&
                    EgContainsIW(objName, L"PhysicalMemory")) {
                    PEPROCESS ownerProc = NULL;
                    WCHAR ownerName[260];
                    WCHAR detail[EAC_DETAIL_CHARS];
                    WCHAR label[EAC_NAME_CHARS];
                    ownerName[0] = 0;
                    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)ownerPid, &ownerProc))) {
                        EgGetProcessName(ownerProc, ownerName, 260);
                        ObDereferenceObject(ownerProc);
                    }
                    if (!ownerName[0]) RtlStringCchPrintfW(ownerName, 260, L"PID %u", (ULONG)ownerPid);
                    RtlStringCchPrintfW(label, RTL_NUMBER_OF(label), L"%s physical memory section", ownerName);
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"process %s (PID %u) owns handle 0x%I64x to %s",
                        ownerName, (ULONG)ownerPid, (unsigned long long)e->HandleValue, objName);
                    EgAddFinding(Report, EacFindingPhysicalMemoryHandle, EacSeverityHigh,
                                 (ULONG)ownerPid, 0, e->GrantedAccess, 0, label, detail);
                    found++;
                }
            }
            ZwClose(hDup);
        }
        ZwClose(hOwner);
    }
    EgFree(buf);
    EgDmaPhysicalMemoryUpdate(found);
}

VOID EgCheckPhysicalMemoryHandles(EG_REPORT *Report) {
    EgCheckPhysicalMemoryHandlesLimited(Report, 50000);
}


// ===================== eg_kernel.c =====================


#ifndef DIRECTORY_QUERY
#define DIRECTORY_QUERY 0x0001
#endif

static BOOLEAN EgKernelAddrInModules(const EG_KERNEL_MODULE_INFO *Mods, ULONG Count, ULONG_PTR Address) {
    return EgNmiAddressInModules(Mods, Count, Address);
}

static const EG_KERNEL_MODULE_INFO *EgFindKernelModule(const EG_KERNEL_MODULE_INFO *Mods, ULONG Count,
                                                       const WCHAR *Name) {
    ULONG i;
    if (!Mods || !Name || Count > EG_MAX_MODULES) return NULL;
    for (i = 0; i < Count; i++) {
        if (EgEqualsIW(Mods[i].Name, Name)) return &Mods[i];
    }
    return NULL;
}

typedef struct _EG_KLDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    PVOID ExceptionTable;
    ULONG ExceptionTableSize;
    ULONG Reserved0;
    PVOID GpValue;
    PVOID NonPagedDebugInfo;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    ULONG Reserved1;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} EG_KLDR_DATA_TABLE_ENTRY;

// Loaded images and list nodes can disappear between validation and use.
// Consume only complete copies, never a pointer into a previous list node.
static BOOLEAN EgCopyModuleBytes(PVOID Destination, const VOID *Source, SIZE_T Bytes) {
    MM_COPY_ADDRESS source;
    SIZE_T copied = 0;
    if (!Destination || !Bytes || (ULONG_PTR)Source < (ULONG_PTR)MmSystemRangeStart ||
        Bytes - 1 > MAXULONG_PTR - (ULONG_PTR)Source || KeGetCurrentIrql() > APC_LEVEL)
        return FALSE;
    source.VirtualAddress = (PVOID)Source;
    return NT_SUCCESS(MmCopyMemory(Destination, source, Bytes, MM_COPY_MEMORY_VIRTUAL, &copied))
           && copied == Bytes;
}

/*
 * Driver mapping-chain validation: walk nt!PsLoadedModuleList and compare each
 * KLDR_DATA_TABLE_ENTRY against SystemModuleInformation. A module that appears
 * in one chain but not the other (or with a different parser-visible base/size)
 * is reported as an unlinked/mismatched module. This is a true loaded-module
 * chain walk, in addition to the driver-object DriverStart/dispatch checks.
 */
static VOID EgCheckLoadedModuleChain(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    PLIST_ENTRY head = &PsLoadedModuleList;
    LIST_ENTRY first;
    PLIST_ENTRY cur;
    ULONG count = 0, i;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !Mods || !ModCount ||
        ModCount > EG_MAX_MODULES) return;
    if (!EgCopyModuleBytes(&first, head, sizeof(first)) || !first.Flink) {
        EgIncompleteSnapshot(Report, L"module chain", 0);
        return;
    }
    cur = first.Flink;
    // EgAlloc zero-initializes the match bitmap. Traverse the live list only once.
    BOOLEAN *seen = (BOOLEAN *)EgAlloc(ModCount * sizeof(*seen), EG_TAG_TEMP);
    if (!seen) return;
    while (cur && cur != head && count < 4096) {
        EG_KLDR_DATA_TABLE_ENTRY snapshot;
        const EG_KLDR_DATA_TABLE_ENTRY *entry = &snapshot;
        if (!EgCopyModuleBytes(&snapshot,
            CONTAINING_RECORD(cur, EG_KLDR_DATA_TABLE_ENTRY, InLoadOrderLinks), sizeof(snapshot))) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"PsLoadedModuleList entry 0x%I64x could not be read completely",
                (unsigned long long)(ULONG_PTR)cur);
            EgAddFinding(Report, EacFindingInfo, EacSeverityLow,
                         0, 0, 0, (ULONG_PTR)cur, L"module chain", detail);
            break;
        }
        for (i = 0; i < ModCount; ++i) {
            if (Mods[i].Base == (ULONG_PTR)entry->DllBase) {
                seen[i] = TRUE;
                break;
            }
        }
        if (entry->DllBase && entry->SizeOfImage &&
            (i == ModCount || Mods[i].Size != entry->SizeOfImage)) {
            WCHAR name[128];
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlZeroMemory(name, sizeof(name));
            if (entry->BaseDllName.Buffer && entry->BaseDllName.Length &&
                entry->BaseDllName.Length <= entry->BaseDllName.MaximumLength &&
                entry->BaseDllName.Length % sizeof(WCHAR) == 0) {
                ULONG chars = entry->BaseDllName.Length / sizeof(WCHAR);
                if (chars >= 127) chars = 127;
                if (!EgCopyModuleBytes(name, entry->BaseDllName.Buffer, chars * sizeof(WCHAR)))
                    name[0] = 0;
            }
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"PsLoadedModuleList module 0x%I64x size=0x%x (%s) is absent or size-mismatched in SystemModuleInformation",
                (unsigned long long)(ULONG_PTR)entry->DllBase, entry->SizeOfImage,
                name[0] ? name : L"?");
            EgAddFinding(Report, EacFindingUnlinkedModule, EacSeverityHigh,
                         0, 0, 0, (ULONG_PTR)entry->DllBase,
                         name[0] ? name : L"loaded module", detail);
        }
        if (!entry->InLoadOrderLinks.Flink ||
            entry->InLoadOrderLinks.Flink == cur) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"PsLoadedModuleList self-loop/invalid Flink at entry 0x%I64x", (unsigned long long)(ULONG_PTR)cur);
            EgAddFinding(Report, EacFindingUnlinkedModule, EacSeverityHigh,
                         0, 0, 0, (ULONG_PTR)cur, L"module chain", detail);
            break;
        }
        cur = entry->InLoadOrderLinks.Flink;
        count++;
    }
    // An interrupted traversal cannot establish that a module is absent.
    LIST_ENTRY last;
    BOOLEAN stable = cur == head && EgCopyModuleBytes(&last, head, sizeof(last)) &&
        last.Flink == first.Flink && last.Blink == first.Blink;
    if (!stable && (cur == head || count == 4096))
        EgIncompleteSnapshot(Report, L"module chain", 0);
    for (i = 0; stable && i < ModCount; i++) {
        if (!Mods[i].Base || !Mods[i].Size) continue;
        if (!seen[i]) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"module %s base=0x%I64x size=0x%x from SystemModuleInformation is absent from PsLoadedModuleList",
                Mods[i].Name, (unsigned long long)Mods[i].Base, Mods[i].Size);
            EgAddFinding(Report, EacFindingUnlinkedModule, EacSeverityHigh,
                         0, 0, 0, Mods[i].Base, Mods[i].Name, detail);
        }
    }
    EgFree(seen);
}

VOID EgCheckKernelModules(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    static const WCHAR *badNames[] = { L"dbgv.sys", L"procmon23.sys", L"dbk64.sys", L"Procdrv.sys" };
    ULONG i, j;
    for (i = 0; i < ModCount; i++) {
        for (j = 0; j < RTL_NUMBER_OF(badNames); j++) {
            if (EgEqualsIW(Mods[i].Name, badNames[j])) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"loaded kernel module %s matches EAC driver blacklist", Mods[i].Name);
                EgAddFinding(Report, EacFindingSuspiciousDriver, EacSeverityHigh, 0, 0, 0,
                             Mods[i].Base, Mods[i].Name, detail);
            }
        }
    }
}

VOID EgCheckDmaHelperDrivers(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    static const WCHAR *dmaNames[] = {
        L"pcileech", L"leechcore", L"memprocfs"
    };
    ULONG i, j, count = 0, reported = 0;
    if (!Report || !Mods) {
        EgDmaHelperUpdate(0);
        return;
    }
    for (i = 0; i < ModCount; i++) {
        for (j = 0; j < RTL_NUMBER_OF(dmaNames); j++) {
            if (!EgContainsIW(Mods[i].Name, dmaNames[j])) continue;
            count++;
            if (reported < 8) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"loaded DMA helper driver module %s at 0x%I64x",
                    Mods[i].Name, (unsigned long long)Mods[i].Base);
                EgAddFinding(Report, EacFindingDmaHelperDriver, EacSeverityMedium,
                             0, 0, 0, Mods[i].Base, Mods[i].Name, detail);
                reported++;
            }
            break;
        }
    }
    EgDmaHelperUpdate(count);
}

#include "returned_name.inl"

static BOOLEAN EgIsDriverNameType(UNICODE_STRING *TypeName) {
    UNICODE_STRING driverType;
    RtlInitUnicodeString(&driverType, L"Driver");
    return RtlCompareUnicodeString(TypeName, &driverType, TRUE) == 0;
}

VOID EgCheckDriverObjects(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    UNICODE_STRING dirName;
    OBJECT_ATTRIBUTES oa;
    HANDLE hDir = NULL;
    NTSTATUS st;
    PUCHAR buf;
    ULONG bufSize = 0x1000;
    ULONG context = 0;
    BOOLEAN first = TRUE;
    ULONG count = 0;
    if (!Report) return;
    RtlInitUnicodeString(&dirName, L"\\Driver");
    InitializeObjectAttributes(&oa, &dirName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    st = ZwOpenDirectoryObject(&hDir, DIRECTORY_QUERY, &oa);
    if (!NT_SUCCESS(st)) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"ZwOpenDirectoryObject(\\Driver) failed: 0x%08x", st);
        EgAddFinding(Report, EacFindingInfo, EacSeverityLow, 0, 0, 0, 0, L"driver scan", detail);
        return;
    }
    buf = (PUCHAR)EgAlloc(bufSize, EG_TAG_TEMP);
    if (!buf) { ZwClose(hDir); return; }
    for (ULONG attempts = 0; attempts < 65536; ++attempts) {
        ULONG ret = 0;
        EG_OBJECT_DIRECTORY_INFORMATION *info;
        st = ZwQueryDirectoryObject(hDir, buf, bufSize, TRUE, first, &context, &ret);
        if (st == STATUS_BUFFER_TOO_SMALL || st == STATUS_INFO_LENGTH_MISMATCH) {
            PUCHAR nb;
            if (ret <= bufSize || ret > 0x4000) {
                EgIncompleteSnapshot(Report, L"Driver directory size", 0);
                break;
            }
            nb = (PUCHAR)EgAlloc(ret + 0x100, EG_TAG_TEMP);
            if (!nb) break;
            EgFree(buf);
            buf = nb;
            bufSize = (ULONG)(ret + 0x100);
            continue;
        }
        if (!NT_SUCCESS(st)) break;   // STATUS_NO_MORE_ENTRIES ends the loop
        first = FALSE;
        info = (EG_OBJECT_DIRECTORY_INFORMATION *)buf;
        if (ret < sizeof(*info) || ret > bufSize ||
            !EgValidReturnedName(buf, ret, &info->TypeName) ||
            !EgValidReturnedName(buf, ret, &info->Name)) {
            EgIncompleteSnapshot(Report, L"Driver directory entry", 0);
            break;
        }
        if (EgIsDriverNameType(&info->TypeName)) {
            WCHAR fullName[360];
            UNICODE_STRING drvName;
            PDRIVER_OBJECT drv = NULL;
            ULONG copyChars = info->Name.Length / sizeof(WCHAR);
            ULONG i;
            if (copyChars >= RTL_NUMBER_OF(fullName) - 8) {
                EgIncompleteSnapshot(Report, L"Driver name length", 0);
                continue;
            }
            RtlStringCchCopyW(fullName, RTL_NUMBER_OF(fullName), L"\\Driver\\");
            for (i = 0; i < copyChars; i++) fullName[8 + i] = info->Name.Buffer[i];
            fullName[8 + copyChars] = 0;
            RtlInitUnicodeString(&drvName, fullName);
            st = ObReferenceObjectByName(&drvName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
                                         NULL, 0, *IoDriverObjectType, KernelMode, NULL, (PVOID *)&drv);
            if (NT_SUCCESS(st) && drv) {
                PDRIVER_DISPATCH dispatch = drv->MajorFunction[IRP_MJ_DEVICE_CONTROL];
                const ULONG_PTR driverStart = (ULONG_PTR)drv->DriverStart;
                if (dispatch && !EgKernelAddrInModules(Mods, ModCount, (ULONG_PTR)dispatch)) {
                    WCHAR detail[EAC_DETAIL_CHARS];
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"driver %s MajorFunction[IRP_MJ_DEVICE_CONTROL]=0x%I64x is outside every loaded module",
                        fullName, (unsigned long long)(ULONG_PTR)dispatch);
                    EgAddFinding(Report, EacFindingDriverDispatchHook, EacSeverityHigh, 0, 0, 0,
                                 (ULONG_PTR)dispatch, drvName.Buffer, detail);
                }
                if (driverStart && !EgKernelAddrInModules(Mods, ModCount, driverStart)) {
                    WCHAR detail[EAC_DETAIL_CHARS];
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"driver %s has DriverStart=0x%I64x not backed by a SystemModuleInformation module",
                        fullName, (unsigned long long)driverStart);
                    EgAddFinding(Report, EacFindingDriverUnbacked, EacSeverityHigh, 0, 0, 0,
                                 driverStart, drvName.Buffer, detail);
                }
                ObDereferenceObject(drv);
            }
            count++;
            if (count >= 2048) break;
        }
    }
    EgFree(buf);
    ZwClose(hDir);
}

static BOOLEAN EgReadMsrSafe(ULONG Msr, ULONG64 *Value);

static VOID EgIncompleteSnapshot(EG_REPORT *Report, const WCHAR *Name, ULONG_PTR Address) {
    EgAddFinding(Report, EacFindingInfo, EacSeverityLow, 0, 0, 0, Address, Name,
                 L"Snapshot incomplete or changed during the check; result inconclusive");
}

static BOOLEAN EgAddDisplacement(ULONG_PTR Base, LONG Delta, ULONG_PTR *Result) {
    if (Delta < 0) {
        ULONG_PTR distance = (ULONG_PTR)(-(LONG64)Delta);
        if (Base < distance) return FALSE;
        *Result = Base - distance;
    } else {
        if ((ULONG_PTR)Delta > MAXULONG_PTR - Base) return FALSE;
        *Result = Base + (ULONG_PTR)Delta;
    }
    return TRUE;
}

// Keep the original search window and signature. Never decode live bytes.
static ULONG_PTR EgSnapshotSsdt(const EG_KERNEL_MODULE_INFO *nt, ULONG_PTR Start,
                                EG_SERVICE_TABLE_DESCRIPTOR *Desc, BOOLEAN *Incomplete) {
    ULONG_PTR result = 0;
    *Incomplete = TRUE;
    if (!EgRangeInModule(nt, Start, 16)) return 0;
    ULONG length = nt->Size - (ULONG)(Start - nt->Base);
    if (length > 0xFF1) length = 0xFF1;
    PUCHAR bytes = (PUCHAR)EgAlloc(length, EG_TAG_TEMP);
    if (!bytes) return 0;
    *Incomplete = length < 0xFF1;
    // At most two pages. A missing second page must not hide a valid first one.
    ULONG first = PAGE_SIZE - BYTE_OFFSET(Start);
    if (first > length) first = length;
    ULONG begin = 0;
    if (!EgCopyModuleBytes(bytes, (PVOID)Start, first)) {
        begin = first;
        *Incomplete = TRUE;
    }
    if (first < length &&
        !EgCopyModuleBytes(bytes + first, (PVOID)(Start + first), length - first)) {
        length = first;
        *Incomplete = TRUE;
    }
    for (ULONG off = begin; off + 16 <= length; ++off) {
        const UCHAR *p = bytes + off;
        if (p[0] != 0x4C || p[1] != 0x8D || p[2] != 0x15 ||
            p[7] != 0x4C || p[8] != 0x8D || p[9] != 0x1D || p[14] != 0xF7) continue;
        LONG disp;
        ULONG_PTR candidate;
        RtlCopyMemory(&disp, p + 3, sizeof(disp));
        if (!EgAddDisplacement(Start + off + 7, disp, &candidate) ||
            !EgRangeInModule(nt, candidate, sizeof(*Desc))) continue;
        if (EgCopyModuleBytes(Desc, (PVOID)candidate, sizeof(*Desc))) {
            result = candidate;
            break;
        }
        *Incomplete = TRUE;
    }
    EgFree(bytes);
    return result;
}

VOID EgCheckSsdt(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    const EG_KERNEL_MODULE_INFO *nt = NULL;
    ULONG i;
    ULONG64 lstar;
    EG_SERVICE_TABLE_DESCRIPTOR descriptor;
    BOOLEAN incomplete;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !Mods || ModCount > EG_MAX_MODULES) return;
    nt = EgFindKernelModule(Mods, ModCount, L"ntoskrnl.exe");
    if (!nt) {
        for (i = 0; i < ModCount; i++) {
            if (EgContainsIW(Mods[i].Name, L"ntoskrnl")) { nt = &Mods[i]; break; }
        }
    }
    if (!nt || !EgRangeInModule(nt, nt->Base, 1)) return;
    if (!EgReadMsrSafe(0xC0000082, &lstar)) {
        EgIncompleteSnapshot(Report, L"LSTAR", 0);
        return;
    }
    if (!EgRangeInModule(nt, lstar, 1)) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"IA32_LSTAR=0x%I64x lies outside ntoskrnl [0x%I64x,0x%I64x)",
            (unsigned long long)lstar, (unsigned long long)nt->Base,
            (unsigned long long)(nt->Base + nt->Size));
        EgAddFinding(Report, EacFindingSsdtAnomaly, EacSeverityHigh, 0, 0, 0, lstar,
                     L"LSTAR", detail);
        return;
    }
    ULONG_PTR ssdt = EgSnapshotSsdt(nt, lstar, &descriptor, &incomplete);
    if (!ssdt) {
        if (incomplete) {
            EgIncompleteSnapshot(Report, L"SSDT", lstar);
            return;
        }
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"SSDT descriptor pattern not found in the first 0xFF1 bytes after LSTAR");
        EgAddFinding(Report, EacFindingInfo, EacSeverityLow, 0, 0, 0, lstar, L"SSDT", detail);
        return;
    }
    {
        ULONG num = descriptor.NumberOfServices;
        ULONG_PTR tableBase = descriptor.ServiceTableBase;
        ULONG bad = 0;
        ULONG unreadable = 0;
        ULONG reported = 0;
        if (num == 0 || num > 0x1000 || tableBase < (ULONG_PTR)MmSystemRangeStart) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"invalid SSDT descriptor at 0x%I64x: NumberOfServices=%u table=0x%I64x",
                (unsigned long long)(ULONG_PTR)ssdt, num, (unsigned long long)tableBase);
            EgAddFinding(Report, EacFindingSsdtAnomaly, EacSeverityHigh, 0, 0, 0,
                         (ULONG_PTR)ssdt, L"SSDT", detail);
            return;
        }
        {
            BOOLEAN tableInModule = FALSE;
            ULONG mi;
            for (mi = 0; mi < ModCount; mi++) {
                if (EgRangeInModule(&Mods[mi], tableBase, (ULONG_PTR)num * sizeof(ULONG))) {
                    tableInModule = TRUE;
                    break;
                }
            }
            if (!tableInModule) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"SSDT service table 0x%I64x (%u entries) is outside declared kernel modules",
                    (unsigned long long)tableBase, num);
                EgAddFinding(Report, EacFindingSsdtAnomaly, EacSeverityHigh, 0, 0, num,
                             tableBase, L"SSDT table", detail);
                return;
            }
        }
        const SIZE_T bytes = (SIZE_T)num * sizeof(ULONG);
        PULONG entries = (PULONG)EgAlloc(bytes, EG_TAG_TEMP);
        BOOLEAN full = entries && EgCopyModuleBytes(entries, (PVOID)tableBase, bytes);
        EG_SERVICE_TABLE_DESCRIPTOR check;
        if (!EgCopyModuleBytes(&check, (PVOID)ssdt, sizeof(check)) ||
            check.ServiceTableBase != tableBase || check.NumberOfServices != num) {
            EgFree(entries);
            EgIncompleteSnapshot(Report, L"SSDT", ssdt);
            return;
        }
        for (i = 0; i < num; i++) {
            ULONG_PTR entryPtr = tableBase + (ULONG_PTR)i * sizeof(ULONG);
            ULONG entry;
            ULONG_PTR function;
            if (full) entry = entries[i];
            else if (!EgCopyModuleBytes(&entry, (PVOID)entryPtr, sizeof(entry))) {
                ++unreadable;
                continue;
            }
            function = tableBase + (entry >> 4);
            if (function < tableBase || !EgKernelAddrInModules(Mods, ModCount, function)) {
                bad++;
                if (reported < 8) {
                    WCHAR detail[EAC_DETAIL_CHARS];
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"SSDT[%u] entry 0x%x resolves to 0x%I64x outside all loaded modules",
                        i, entry, (unsigned long long)function);
                    EgAddFinding(Report, EacFindingSsdtAnomaly, EacSeverityHigh, 0, 0, i,
                                 function, L"SSDT entry", detail);
                    reported++;
                }
            }
        }
        EgFree(entries);
        {
            WCHAR detail[EAC_DETAIL_CHARS];
            if (unreadable) {
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"SSDT at 0x%I64x: %u services, %u entries outside loaded modules, %u unreadable",
                    (unsigned long long)ssdt, num, bad, unreadable);
            } else {
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"SSDT at 0x%I64x: %u services, %u entries outside loaded modules",
                    (unsigned long long)ssdt, num, bad);
            }
            EgAddFinding(Report, EacFindingInfo, bad ? EacSeverityMedium :
                         (unreadable ? EacSeverityLow : EacSeverityInfo),
                         0, 0, num, (ULONG_PTR)ssdt, L"SSDT summary", detail);
        }
    }
}

static BOOLEAN EgReadKernelImageHeader(const EG_KERNEL_MODULE_INFO *nt, PUCHAR Out) {
    if (!nt || !Out) return FALSE;
    RtlZeroMemory(Out, 0x1000);
    return nt->Size >= 0x1000 && EgCopyModuleBytes(Out, (PVOID)nt->Base, 0x1000);
}

VOID EgCheckKernelPatches(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    const EG_KERNEL_MODULE_INFO *nt;
    PUCHAR memHdr, diskHdr;
    ULONG read = 0;
    NTSTATUS st;
    WCHAR path[300], altPath[300];
    IMAGE_DOS_HEADER *mDos, *dDos;
    if (!Report) return;
    nt = EgFindKernelModule(Mods, ModCount, L"ntoskrnl.exe");
    if (!nt) return;
    memHdr = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
    diskHdr = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
    if (!memHdr || !diskHdr) { EgFree(memHdr); EgFree(diskHdr); return; }
    if (!EgReadKernelImageHeader(nt, memHdr)) { EgFree(memHdr); EgFree(diskHdr); return; }
    if (nt->Path[0])
        EgResolveDriverPath(nt->Path, path, RTL_NUMBER_OF(path));
    else
        RtlStringCchCopyW(path, RTL_NUMBER_OF(path), L"\\??\\C:\\Windows\\System32\\ntoskrnl.exe");
    RtlStringCchCopyW(altPath, RTL_NUMBER_OF(altPath), L"\\??\\C:\\Windows\\System32\\ntoskrnl.exe");
    st = EgReadFileAll(path, diskHdr, 0x1000, &read);
    if (!NT_SUCCESS(st) || read < 0x100) {
        st = EgReadFileAll(altPath, diskHdr, 0x1000, &read);
    }
    if (NT_SUCCESS(st) && read >= 0x100) {
        mDos = (IMAGE_DOS_HEADER *)memHdr;
        dDos = (IMAGE_DOS_HEADER *)diskHdr;
        if (mDos->e_magic == IMAGE_DOS_SIGNATURE && dDos->e_magic == IMAGE_DOS_SIGNATURE) {
            ULONG mOff = (ULONG)mDos->e_lfanew;
            ULONG dOff = (ULONG)dDos->e_lfanew;
            if (EgPeHeaderFits(mOff, 0x1000) && EgPeHeaderFits(dOff, read) &&
                *(ULONG *)(memHdr + mOff) == IMAGE_NT_SIGNATURE &&
                *(ULONG *)(diskHdr + dOff) == IMAGE_NT_SIGNATURE) {
                IMAGE_FILE_HEADER *mfh = (IMAGE_FILE_HEADER *)(memHdr + mOff + 4);
                IMAGE_FILE_HEADER *dfh = (IMAGE_FILE_HEADER *)(diskHdr + dOff + 4);
                PUCHAR mopt = memHdr + mOff + 4 + sizeof(IMAGE_FILE_HEADER);
                PUCHAR dopt = diskHdr + dOff + 4 + sizeof(IMAGE_FILE_HEADER);
                BOOLEAN mismatch = FALSE;
                if (mfh->NumberOfSections != dfh->NumberOfSections) mismatch = TRUE;
                if (mfh->TimeDateStamp != dfh->TimeDateStamp) mismatch = TRUE;
                if (*(ULONG *)(mopt + 0x10) != *(ULONG *)(dopt + 0x10)) mismatch = TRUE;
                if (*(ULONG *)(mopt + 0x38) != *(ULONG *)(dopt + 0x38)) mismatch = TRUE;
                if (*(ULONG *)(mopt + 0x40) != *(ULONG *)(dopt + 0x40)) mismatch = TRUE;
                if (mismatch) {
                    WCHAR detail[EAC_DETAIL_CHARS];
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"ntoskrnl in-memory PE header differs from %s (sections/stamp/entrypoint/image size/checksum)",
                        path);
                    EgAddFinding(Report, EacFindingKernelPatch, EacSeverityHigh, 0, 0, 0,
                                 nt->Base, L"ntoskrnl.exe", detail);
                }
            }
        }
    }
    EgFree(memHdr);
    EgFree(diskHdr);
    // BCD checks (leaked kernelpatch.c) are intentionally left to the loader's
    // boot configuration parser; the PE-header integrity check above is the
    // portable in-kernel equivalent.
}

VOID EgCheckPoolTags(EG_REPORT *Report) {
    PVOID buf = NULL;
    ULONG size = 0;
    NTSTATUS st;
    EG_SYSTEM_POOLTAG_INFORMATION *pti;
    ULONG i, count;
    ULONG bits = 0;
    if (!Report) return;
    st = EgQuerySystemInformation(0x16, &buf, &size);
    if (!NT_SUCCESS(st) || !buf) return;
    pti = (EG_SYSTEM_POOLTAG_INFORMATION *)buf;
    count = pti->Count;
    {
        ULONG maxBySize = (size - FIELD_OFFSET(EG_SYSTEM_POOLTAG_INFORMATION, TagInfo)) / sizeof(EG_SYSTEM_POOLTAG_ENTRY);
        if (count > maxBySize) count = maxBySize;
    }
    if (count > 100000) count = 100000;
    for (i = 0; i < count; i++) {
        EG_SYSTEM_POOLTAG_ENTRY *e = &pti->TagInfo[i];
        if (e->TagUlong == 'rcIC' && e->PagedAllocs > e->PagedFrees) bits |= 1;
        if (e->TagUlong == 'csIC' && e->PagedAllocs > e->PagedFrees) bits |= 2;
    }
    if (bits == 3) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"banned pool tags 'rcIC' and 'csIC' both show leaked (PagedAllocs > PagedFrees) allocations");
        EgAddFinding(Report, EacFindingBannedPoolTag, EacSeverityHigh, 0, 0, bits, 0,
                     L"TDL pool tags", detail);
    }
    EgFree(buf);
}

VOID EgCheckBigPoolTdl(EG_REPORT *Report) {
    PVOID buf = NULL;
    ULONG size = 0;
    NTSTATUS st;
    EG_SYSTEM_BIGPOOL_INFORMATION *info;
    ULONG i, count;
    if (!Report) return;
    st = EgQuerySystemInformation(0x42, &buf, &size);
    if (!NT_SUCCESS(st) || !buf) return;
    info = (EG_SYSTEM_BIGPOOL_INFORMATION *)buf;
    count = info->Count;
    {
        ULONG maxBySize = (size - FIELD_OFFSET(EG_SYSTEM_BIGPOOL_INFORMATION, AllocatedInfo)) / sizeof(EG_SYSTEM_BIGPOOL_ENTRY);
        if (count > maxBySize) count = maxBySize;
    }
    if (count > 200000) count = 200000;
    for (i = 0; i < count; i++) {
        EG_SYSTEM_BIGPOOL_ENTRY *e = &info->AllocatedInfo[i];
        if ((((ULONG_PTR)e->VirtualAddress) & 1) && e->SizeInBytes >= 0x2000 && e->TagUlong == 'SldT') {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"big pool entry tag 'TdlS' nonpaged size=0x%I64x VA=0x%I64x",
                (unsigned long long)e->SizeInBytes,
                (unsigned long long)((ULONG_PTR)e->VirtualAddress & ~(ULONG_PTR)1));
            EgAddFinding(Report, EacFindingTdlBigPool, EacSeverityHigh, 0, 0, 0,
                         (ULONG_PTR)e->VirtualAddress, L"TDL big pool", detail);
        }
    }
    EgFree(buf);
}

#define EG_CPUID_TIMING_SAMPLES 64
static const char *g_EgHypervisorVendors[] = {
    "KVMKVMKVM", "VMwareVMware", "Microsoft Hv", "VBoxVBoxVBox",
    "XenVMMXenVMM", "prl hyperv  ", "TCGTCGTCGTCG", "bhyve bhyve "
};

static BOOLEAN EgKnownHypervisorVendor(const char *Vendor) {
    ULONG i;
    if (!Vendor) return FALSE;
    for (i = 0; i < RTL_NUMBER_OF(g_EgHypervisorVendors); i++) {
        if (RtlCompareMemory(Vendor, g_EgHypervisorVendors[i], 12) == 12) return TRUE;
    }
    return FALSE;
}

static VOID EgCpuidVendorString(int Regs[4], CHAR Vendor[16], WCHAR VendorW[32]) {
    ULONG k;
    RtlZeroMemory(Vendor, 16);
    *(int *)(Vendor + 0) = Regs[1];
    *(int *)(Vendor + 4) = Regs[2];
    *(int *)(Vendor + 8) = Regs[3];
    Vendor[12] = 0;
    RtlZeroMemory(VendorW, 32 * sizeof(WCHAR));
    for (k = 0; k < 12 && Vendor[k]; k++) VendorW[k] = (WCHAR)(UCHAR)Vendor[k];
    VendorW[k] = 0;
}

static VOID EgSortU64(ULONG64 *Values, ULONG Count) {
    ULONG i;
    for (i = 1; i < Count; i++) {
        ULONG64 key = Values[i];
        ULONG j = i;
        while (j > 0 && Values[j - 1] > key) {
            Values[j] = Values[j - 1];
            j--;
        }
        Values[j] = key;
    }
}

/*
 * EPT/hypervisor timing-frequency analysis.
 *
 * BattlEye and EAC use the RDTSC -> CPUID -> RDTSC pattern: CPUID exits to the
 * VMM and returns with a much larger latency. Rather than trusting single
 * samples, this collects a series, estimates the median/outlier frequency and
 * a histogram mode, and reports the timing profile together with the CPUID
 * hypervisor/vendor state. This is heuristic evidence, not a proof.
 */
static VOID EgEptTimingFrequency(EG_REPORT *Report, BOOLEAN HypervisorBit,
                                 const CHAR *Vendor, const WCHAR *VendorW) {
    ULONG64 samples[EG_CPUID_TIMING_SAMPLES];
    ULONG64 sorted[EG_CPUID_TIMING_SAMPLES];
    ULONG histogram[16];
    ULONG i;
    ULONG outliers = 0;
    ULONG dominant = 0;
    ULONG64 sum = 0;
    ULONG64 median;
    ULONG64 mean;
    ULONG64 maxValue = 0;
    ULONG64 threshold;
    int regs[4];
    WCHAR detail[EAC_DETAIL_CHARS];
    WCHAR label[64];
    BOOLEAN timingAnomaly;
    if (!Report) return;
    RtlZeroMemory(histogram, sizeof(histogram));
    __cpuid(regs, 0);
    for (i = 0; i < EG_CPUID_TIMING_SAMPLES; i++) {
        ULONG64 t0, t1;
        t0 = __rdtsc();
        __cpuid(regs, 0x40000000);
        t1 = __rdtsc();
        samples[i] = (t1 > t0) ? (t1 - t0) : 0;
        sorted[i] = samples[i];
        sum += samples[i];
        if (samples[i] > maxValue) maxValue = samples[i];
    }
    EgSortU64(sorted, EG_CPUID_TIMING_SAMPLES);
    median = sorted[EG_CPUID_TIMING_SAMPLES / 2];
    mean = sum / EG_CPUID_TIMING_SAMPLES;
    threshold = (median > 0x3FFFFFFFFFFFFFFFULL) ? 0xFFFFFFFFFFFFFFFFULL : median * 4;
    if (threshold < 800) threshold = 800;
    for (i = 0; i < EG_CPUID_TIMING_SAMPLES; i++) {
        ULONG bucket = 0;
        ULONG64 v = samples[i];
        while (v > 1 && bucket < 15) { v >>= 1; bucket++; }
        histogram[bucket]++;
        if (samples[i] > threshold) outliers++;
    }
    for (i = 1; i < RTL_NUMBER_OF(histogram); i++) {
        if (histogram[i] > histogram[dominant]) dominant = i;
    }
    timingAnomaly = HypervisorBit
        ? (median >= 1200 || (outliers * 4 >= EG_CPUID_TIMING_SAMPLES))
        : (median >= 3000 || (median >= 1000 && outliers * 4 >= EG_CPUID_TIMING_SAMPLES));
    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
        L"CPUID timing-frequency profile: samples=%u median=%I64u mean=%I64u max=%I64u outlier=%u/%u threshold=%I64u dominant_bin=%u dominant_freq=%u/%u hypervisor_bit=%u vendor=%s",
        EG_CPUID_TIMING_SAMPLES, median, mean, maxValue, outliers, EG_CPUID_TIMING_SAMPLES,
        threshold, dominant, histogram[dominant], EG_CPUID_TIMING_SAMPLES,
        HypervisorBit ? 1u : 0u, VendorW ? VendorW : L"");
    if (timingAnomaly) {
        RtlStringCchPrintfW(label, RTL_NUMBER_OF(label), L"EPT/timing anomaly");
        EgAddFinding(Report, EacFindingEptTimingAnomaly,
                     HypervisorBit ? EacSeverityLow : EacSeverityMedium,
                     0, 0, 0, median, label, detail);
    }
    UNREFERENCED_PARAMETER(Vendor);
}

enum EG_FAULT_SITE {
    EgInstructionProbe,
    EgMappedRead,
    EgUserBuffer
};

// Keep the SEH scope small. A fault is recoverable only at a site where the
// caller knows how to abandon that operation without committing its result.
static LONG EgFaultFilter(NTSTATUS Code, EG_FAULT_SITE Site) {
    switch (Code) {
    case STATUS_ILLEGAL_INSTRUCTION:
    case STATUS_PRIVILEGED_INSTRUCTION:
        if (Site == EgInstructionProbe) return EXCEPTION_EXECUTE_HANDLER;
        break;
    case STATUS_ACCESS_VIOLATION:
        // Some instruction faults also surface as access violations.
        if (Site == EgInstructionProbe || Site == EgMappedRead || Site == EgUserBuffer)
            return EXCEPTION_EXECUTE_HANDLER;
        break;
    case STATUS_IN_PAGE_ERROR:
    case STATUS_GUARD_PAGE_VIOLATION:
    case STATUS_DATATYPE_MISALIGNMENT:
    case STATUS_DATATYPE_MISALIGNMENT_ERROR:
        if (Site == EgMappedRead || Site == EgUserBuffer) return EXCEPTION_EXECUTE_HANDLER;
        break;
    case STATUS_INVALID_USER_BUFFER:
    case STATUS_WORKING_SET_QUOTA:
    case STATUS_INSUFFICIENT_RESOURCES:
    case STATUS_NO_MEMORY:
    case STATUS_COMMITMENT_LIMIT:
        if (Site == EgUserBuffer) return EXCEPTION_EXECUTE_HANDLER;
        break;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BOOLEAN EgReadMsrSafe(ULONG Msr, ULONG64 *Value) {
    if (!Value) return FALSE;
    *Value = 0;
    __try {
        *Value = __readmsr(Msr);
        return TRUE;
    } __except (EgFaultFilter(GetExceptionCode(), EgInstructionProbe)) {
        return FALSE;
    }
}

static VOID EgCheckVmxCapabilities(EG_REPORT *Report) {
    int regs[4];
    int ext[4];
    BOOLEAN vmx, svm;
    ULONG64 feature = 0, basic = 0, ept = 0, vmcr = 0;
    BOOLEAN haveFeature = FALSE, haveBasic = FALSE, haveEpt = FALSE, haveVmcr = FALSE;
    WCHAR detail[EAC_DETAIL_CHARS];
    if (!Report) return;
    __cpuid(regs, 1);
    vmx = (regs[2] & (1u << 5)) != 0;
    __cpuid(ext, 0x80000001);
    svm = (ext[2] & (1u << 2)) != 0;
    if (vmx) {
        haveFeature = EgReadMsrSafe(0x3A, &feature);   /* IA32_FEATURE_CONTROL */
        haveBasic = EgReadMsrSafe(0x480, &basic);      /* IA32_VMX_BASIC */
        haveEpt = EgReadMsrSafe(0x48C, &ept);          /* IA32_VMX_EPT_VPID_CAP */
        if (!haveFeature || !haveBasic) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"VMX advertised by CPUID but IA32_FEATURE_CONTROL read=%u IA32_VMX_BASIC read=%u (possible MSR hiding/emulation)",
                haveFeature ? 1u : 0u, haveBasic ? 1u : 0u);
            EgAddFinding(Report, EacFindingVmxCapability, EacSeverityMedium,
                         0, 0, 0, basic, L"VMX capability", detail);
        } else {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"VMX capabilities: FEATURE_CONTROL=0x%I64x (lock=%u vmx_in_smx=%u vmx_outside_smx=%u) VMX_BASIC=0x%I64x revision=0x%x EPT_CAP_read=%u EPT_CAP=0x%I64x",
                feature, (unsigned)(feature & 1u), (unsigned)((feature >> 1) & 1u),
                (unsigned)((feature >> 2) & 1u), basic, (unsigned)(basic & 0x7FFFFFFFu),
                haveEpt ? 1u : 0u, ept);
            EgAddFinding(Report, EacFindingVmxCapability, EacSeverityInfo,
                         0, 0, 0, basic, L"VMX capability", detail);
        }
    } else {
        if (EgReadMsrSafe(0x480, &basic) && (basic & 0x7FFFFFFFu) != 0) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"IA32_VMX_BASIC=0x%I64x is readable while CPUID VMX is clear (possible VMX feature hiding)",
                basic);
            EgAddFinding(Report, EacFindingVmxCapability, EacSeverityMedium,
                         0, 0, 0, basic, L"VMX capability", detail);
        }
    }
    if (svm) {
        haveVmcr = EgReadMsrSafe(0xC0010114, &vmcr); /* VM_CR */
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"SVM advertised (CPUID 0x80000001:ECX[2]=1); VM_CR_read=%u VM_CR=0x%I64x",
            haveVmcr ? 1u : 0u, vmcr);
        EgAddFinding(Report, EacFindingVmxCapability, EacSeverityInfo,
                     0, 0, 0, vmcr, L"SVM capability", detail);
    }
}

typedef HANDLE (NTAPI *EG_GET_CURRENT_PROCESS_ID)(VOID);

static VOID EgCheckExecutionLatencyFrequency(EG_REPORT *Report, BOOLEAN HypervisorBit) {
    UNICODE_STRING name;
    PVOID routine;
    ULONG64 samples[64];
    ULONG64 sorted[64];
    ULONG i, j, outliers = 0;
    ULONG64 median, threshold;
    if (!Report) return;
    RtlInitUnicodeString(&name, L"PsGetCurrentProcessId");
    routine = MmGetSystemRoutineAddress(&name);
    if (!routine) return;
    for (i = 0; i < 64; i++) {
        ULONG64 t0, t1;
        __try {
            t0 = __rdtsc();
            (void)((EG_GET_CURRENT_PROCESS_ID)routine)();
            t1 = __rdtsc();
        } __except (EgFaultFilter(GetExceptionCode(), EgInstructionProbe)) {
            return;
        }
        samples[i] = t1 - t0;
    }
    RtlCopyMemory(sorted, samples, sizeof(samples));
    for (i = 1; i < 64; i++) {
        ULONG64 key = sorted[i];
        j = i;
        while (j > 0 && sorted[j - 1] > key) {
            sorted[j] = sorted[j - 1];
            j--;
        }
        sorted[j] = key;
    }
    median = (sorted[31] + sorted[32]) / 2;
    threshold = median * 4 + 100;
    for (i = 0; i < 64; i++) {
        if (samples[i] > threshold) outliers++;
    }
    if (median >= 1000 || outliers >= 24) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"PsGetCurrentProcessId execution latency: median=%I64u cycles p95=%I64u max=%I64u outliers=%u/64 threshold=%I64u hypervisor=%u",
            median, sorted[60], sorted[63], outliers, threshold,
            HypervisorBit ? 1u : 0u);
        EgAddFinding(Report, EacFindingExecutionLatency, EacSeverityLow,
                     0, 0, outliers, median, L"execution latency",
                     detail);
    }
}

VOID EgCheckVmAndDebugger(EG_REPORT *Report) {
    int regs[4];
    int r2[4];
    CHAR vendor[16];
    WCHAR vendorW[32];
    BOOLEAN hypervisorBit;
    if (!Report) return;
    __cpuid(regs, 1);
    hypervisorBit = (regs[2] & (1 << 31)) != 0;
    __cpuid(r2, 0x40000000);
    EgCpuidVendorString(r2, vendor, vendorW);
    if (hypervisorBit) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"IA32 cpuid.1:ECX[31]=1 hypervisor vendor=%s", vendorW);
        EgAddFinding(Report, EacFindingVmDetected, EacSeverityLow, 0, 0, 0, 0,
                     L"hypervisor", detail);
    } else if (EgKnownHypervisorVendor(vendor)) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"known hypervisor vendor signature present while cpuid.1:ECX[31]=0 vendor=%s", vendorW);
        EgAddFinding(Report, EacFindingVmDetected, EacSeverityMedium, 0, 0, 0, 0,
                     L"hidden hypervisor vendor", detail);
    }
    EgEptTimingFrequency(Report, hypervisorBit, vendor, vendorW);
    EgCheckVmxCapabilities(Report);
    EgCheckExecutionLatencyFrequency(Report, hypervisorBit);
    {
        UCHAR idt[10];
        ULONG64 idtBase = 0;
        RtlZeroMemory(idt, sizeof(idt));
        __sidt(idt);
        RtlCopyMemory(&idtBase, idt + 2, sizeof(idtBase));
        if (idtBase && ((idtBase & 0xFFFF000000000000ULL) != 0xFFFF000000000000ULL)) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"SIDT returned IDT base=0x%I64x outside the kernel canonical range (possible VMM descriptor remap)",
                idtBase);
            EgAddFinding(Report, EacFindingVmDetected, EacSeverityLow, 0, 0, 0, idtBase,
                         L"IDT base", detail);
        }
    }
    {
        BOOLEAN vmreadReturned = FALSE;
        __try {
            volatile ULONG64 value = EgVmReadProbe();
            (void)value;
            vmreadReturned = TRUE;
        } __except (EgFaultFilter(GetExceptionCode(), EgInstructionProbe)) {
            vmreadReturned = FALSE;
        }
        if (vmreadReturned) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"VMREAD executed at CPL0 without faulting through exception handling; a VMM may be emulating VMX instructions");
            EgAddFinding(Report, EacFindingVmReadProbe, EacSeverityMedium, 0, 0, 0, 0,
                         L"VMREAD probe", detail);
        }
    }
    if (PsIsProcessBeingDebugged(PsGetCurrentProcess())) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"current scan thread's process has PEB.BeingDebugged set");
        EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityMedium, 0, 0, 0, 0,
                     L"current process", detail);
    }
    {
        ULONG64 eflags = __readeflags();
        if ((eflags & 0x100) != 0) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"RFLAGS.TF=1 (hardware single-step/trap flag active) RFLAGS=0x%I64x", eflags);
            EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, 0, 0, 0,
                         eflags, L"trap flag", detail);
        }
    }
    {
        ULONG64 dr7 = __readdr(7);
        if ((dr7 & 0xFF) != 0) {
            ULONG64 dr0 = __readdr(0);
            ULONG64 dr1 = __readdr(1);
            ULONG64 dr2 = __readdr(2);
            ULONG64 dr3 = __readdr(3);
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"DR7=0x%I64x enables hardware breakpoints: DR0=0x%I64x DR1=0x%I64x DR2=0x%I64x DR3=0x%I64x",
                dr7, dr0, dr1, dr2, dr3);
            EgAddFinding(Report, EacFindingHardwareBreakpoint, EacSeverityHigh, 0, 0,
                         (ULONG)(dr7 & 0xFF), dr7, L"hardware breakpoint", detail);
        }
    }
    {
        BOOLEAN refreshedNotPresent = KdRefreshDebuggerNotPresent();
        if (!refreshedNotPresent || (KD_DEBUGGER_ENABLED && !KD_DEBUGGER_NOT_PRESENT)) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"KdRefreshDebuggerNotPresent=%u KdDebuggerEnabled=%u KdDebuggerNotPresent=%u (kernel debugger attached)",
                refreshedNotPresent ? 1u : 0u,
                (unsigned)KD_DEBUGGER_ENABLED,
                (unsigned)KD_DEBUGGER_NOT_PRESENT);
            EgAddFinding(Report, EacFindingDebuggerDetected, EacSeverityHigh, 0, 0, 0, 0,
                         L"kernel debugger", detail);
        }
    }
}


// ---------------- loaded kernel module header vs disk ----------------
static BOOLEAN EgAsciiEqBounded(const CHAR *s, ULONG maxLen, const CHAR *t) {
    ULONG i;
    for (i = 0; i < maxLen; i++) {
        if (!t[i]) return s[i] == 0;
        if (s[i] != t[i]) return FALSE;
    }
    return FALSE;
}

static BOOLEAN EgImageRvaFits(const EG_KERNEL_MODULE_INFO *Image, ULONG Rva, SIZE_T Bytes) {
    return Image && Rva <= Image->Size && Bytes && Bytes <= Image->Size - Rva &&
           EgRangeInModule(Image, Image->Base, Image->Size);
}

static BOOLEAN EgCopyImageRva(const EG_KERNEL_MODULE_INFO *Image, ULONG Rva,
                              PVOID Out, SIZE_T Bytes) {
    return EgImageRvaFits(Image, Rva, Bytes) &&
           EgCopyModuleBytes(Out, (PVOID)(Image->Base + Rva), Bytes);
}

// Resolve only in-image exports. Every offset below comes from a complete
// local snapshot, including the arrays and individual bounded name strings.
static BOOLEAN EgKernelExportAddress(const EG_KERNEL_MODULE_INFO *nt, const CHAR *ExportName, PVOID *Out) {
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS64 nth;
    IMAGE_EXPORT_DIRECTORY exp;
    if (!Out) return FALSE;
    *Out = NULL;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !ExportName ||
        !EgCopyImageRva(nt, 0, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew < (LONG)sizeof(dos) ||
        !EgCopyImageRva(nt, (ULONG)dos.e_lfanew, &nth, sizeof(nth)) ||
        nth.Signature != IMAGE_NT_SIGNATURE ||
        nth.FileHeader.SizeOfOptionalHeader < FIELD_OFFSET(IMAGE_OPTIONAL_HEADER64, DataDirectory) +
                                             sizeof(IMAGE_DATA_DIRECTORY) ||
        nth.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        !nth.OptionalHeader.NumberOfRvaAndSizes) return FALSE;
    const IMAGE_DATA_DIRECTORY dir = nth.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dir.VirtualAddress || dir.Size < sizeof(exp) ||
        !EgImageRvaFits(nt, dir.VirtualAddress, dir.Size) ||
        !EgCopyImageRva(nt, dir.VirtualAddress, &exp, sizeof(exp))) return FALSE;
    ULONG names = exp.NumberOfNames, funcs = exp.NumberOfFunctions;
    if (!names || names > 65536 || !funcs || funcs > 65536 ||
        !exp.AddressOfNames || !exp.AddressOfNameOrdinals || !exp.AddressOfFunctions ||
        !EgImageRvaFits(nt, exp.AddressOfNames, names * sizeof(ULONG)) ||
        !EgImageRvaFits(nt, exp.AddressOfNameOrdinals, names * sizeof(USHORT)) ||
        !EgImageRvaFits(nt, exp.AddressOfFunctions, funcs * sizeof(ULONG))) return FALSE;

    CHAR name[64];
    ULONG length = 0;
    while (length < sizeof(name) && ExportName[length]) ++length;
    if (length == sizeof(name)) return FALSE;
    ++length; // Include the terminator, even at the very end of the image.
    ULONG batch[64];
    for (ULONG first = 0; first < names; first += RTL_NUMBER_OF(batch)) {
        ULONG count = names - first;
        if (count > RTL_NUMBER_OF(batch)) count = RTL_NUMBER_OF(batch);
        BOOLEAN full = EgCopyImageRva(nt, exp.AddressOfNames + first * sizeof(ULONG),
                                      batch, count * sizeof(ULONG));
        for (ULONG j = 0; j < count; ++j) {
            ULONG index = first + j;
            ULONG nameRva, funcRva;
            USHORT ord;
            if (full) nameRva = batch[j];
            else if (!EgCopyImageRva(nt, exp.AddressOfNames + index * sizeof(ULONG),
                                     &nameRva, sizeof(nameRva))) continue;
            if (!nameRva || !EgCopyImageRva(nt, nameRva, name, length) ||
                !EgAsciiEqBounded(name, length, ExportName)) continue;
            if (!EgCopyImageRva(nt, exp.AddressOfNameOrdinals + index * sizeof(USHORT),
                                &ord, sizeof(ord)) || ord >= funcs ||
                !EgCopyImageRva(nt, exp.AddressOfFunctions + ord * sizeof(ULONG),
                                &funcRva, sizeof(funcRva)) ||
                !funcRva || funcRva >= nt->Size) continue;
            // A forwarded export points to text, never a table or a code sample.
            if (funcRva >= dir.VirtualAddress && funcRva - dir.VirtualAddress < dir.Size) continue;
            *Out = (PVOID)(nt->Base + funcRva);
            return TRUE;
        }
    }
    return FALSE;
}

static PEPROCESS EgFindWinlogonProcess(const EG_PROCESS_ENTRY *Procs, ULONG ProcCount) {
    ULONG i;
    if (!Procs) return NULL;
    for (i = 0; i < ProcCount; i++) {
        if (Procs[i].Pid == 0) continue;
        if (!EgEqualsIW(Procs[i].Name, L"winlogon.exe")) continue;
        {
            PEPROCESS proc = NULL;
            if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Procs[i].Pid, &proc))) {
                WCHAR live[16] = {};
                if (PsGetProcessExitStatus(proc) == STATUS_PENDING &&
                    EgGetProcessName(proc, live, RTL_NUMBER_OF(live)) &&
                    EgEqualsIW(live, L"winlogon.exe")) return proc;
                ObDereferenceObject(proc);
            }
        }
    }
    return NULL;
}

static PVOID EgFollowPointerChain(PVOID Start) {
    PVOID current = Start;
    ULONG i;
    for (i = 0; i < 8; i++) {
        PVOID next;
        if (!current || (ULONG_PTR)current < 0xFFFF800000000000ULL) break;
        __try {
            if (!EgCopyModuleBytes(&next, current, sizeof(PVOID))) break;
        } __except (EgFaultFilter(GetExceptionCode(), EgMappedRead)) {
            break;
        }
        if (!next || (ULONG_PTR)next < 0xFFFF800000000000ULL || next == current) break;
        current = next;
    }
    return current;
}

/*
 * Win32kBase gDxgkInterface table validation (reference pattern from the
 * open-source BulgarianDynamite/ac driver). The table is exported by
 * win32kbase.sys in session space, so read it while attached to winlogon.
 * First three entries are housekeeping; entries 3..100 must resolve into
 * dxgkrnl.sys.
 */
static VOID EgCheckWin32kDxgInterface(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods,
                                      ULONG ModCount, EG_PROCESS_ENTRY *Procs, ULONG ProcCount) {
    const EG_KERNEL_MODULE_INFO *win32kbase;
    const EG_KERNEL_MODULE_INFO *dxgkrnl;
    PEPROCESS winlogon;
    KAPC_STATE apc;
    PVOID exportPtr = NULL;
    ULONG index;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !Mods) return;
    win32kbase = EgFindKernelModule(Mods, ModCount, L"win32kbase.sys");
    dxgkrnl = EgFindKernelModule(Mods, ModCount, L"dxgkrnl.sys");
    if (!win32kbase || !dxgkrnl) return;
    winlogon = EgFindWinlogonProcess(Procs, ProcCount);
    if (!winlogon) return;
    const ULONG slots = 101;
    struct SessionSnapshot { PVOID Entries[slots]; PVOID Candidates[slots]; };
    SessionSnapshot *copy = (SessionSnapshot *)EgAlloc(sizeof(*copy), EG_TAG_TEMP);
    if (!copy) {
        ObDereferenceObject(winlogon);
        return;
    }
    BOOLEAN complete = FALSE;
    // Session mappings can be torn down. Detach before formatting or reporting.
    if (!NT_SUCCESS(PsAcquireProcessExitSynchronization(winlogon))) {
        EgFree(copy);
        ObDereferenceObject(winlogon);
        EgIncompleteSnapshot(Report, L"Session exit", 0);
        return;
    }
    KeStackAttachProcess(winlogon, &apc);
    __try {
        __try {
            if (EgKernelExportAddress(win32kbase, "gDxgkInterface", &exportPtr) &&
                EgRangeInModule(win32kbase, (ULONG_PTR)exportPtr, sizeof(copy->Entries)) &&
                EgCopyModuleBytes(copy->Entries, exportPtr, sizeof(copy->Entries))) {
                for (index = 3; index < slots; ++index) {
                    PVOID entry = copy->Entries[index];
                    if (!entry) continue;
                    copy->Candidates[index] = EgRangeInModule(dxgkrnl, (ULONG_PTR)entry, 1)
                        ? entry : EgFollowPointerChain(entry);
                }
                complete = TRUE;
            }
        } __except (EgFaultFilter(GetExceptionCode(), EgMappedRead)) {
            complete = FALSE;
        }
    } __finally {
        KeUnstackDetachProcess(&apc);
        PsReleaseProcessExitSynchronization(winlogon);
        ObDereferenceObject(winlogon);
        if (AbnormalTermination()) EgFree(copy);
    }
    if (complete) {
        for (index = 3; index < slots; ++index) {
            PVOID entry = copy->Entries[index];
            if (!entry) continue;
            PVOID candidate = copy->Candidates[index];
            if (!candidate || !EgRangeInModule(dxgkrnl, (ULONG_PTR)candidate, 1)) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"Win32kBase gDxgkInterface[%u]=0x%I64x resolves to 0x%I64x outside dxgkrnl.sys",
                    index, (unsigned long long)(ULONG_PTR)entry,
                    (unsigned long long)(ULONG_PTR)candidate);
                EgAddFinding(Report, EacFindingWin32kDxgInterface, EacSeverityHigh,
                             0, 0, index, (ULONG_PTR)candidate,
                             L"gDxgkInterface entry", detail);
            }
        }
    } else {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"win32kbase gDxgkInterface export unavailable in winlogon session");
        EgAddFinding(Report, EacFindingInfo, EacSeverityLow, 0, 0, 0, 0,
                     L"Win32k DxgInterface", detail);
    }
    EgFree(copy);
}

static BOOLEAN EgReadPhysicalPage(PHYSICAL_ADDRESS Pa, PVOID Buffer, ULONG Length);

// The three existing nonpageable nt exports are the only callers. Compare
// the same byte offsets. Never assume adjacent virtual pages are contiguous.
static BOOLEAN EgComparePageBytes(ULONG_PTR Address, ULONG64 PageBase,
                                   const UCHAR *VirtualBytes, BOOLEAN *Equal) {
    UCHAR physical[16];
    ULONG offset = BYTE_OFFSET(Address);
    ULONG first = PAGE_SIZE - offset;
    PHYSICAL_ADDRESS pa;
    if (first > sizeof(physical)) first = sizeof(physical);
    pa.QuadPart = (LONG64)(PageBase + offset);
    if (!EgReadPhysicalPage(pa, physical, first)) return FALSE;
    if (first < sizeof(physical)) {
        pa = MmGetPhysicalAddress((PVOID)(Address + first));
        if (!pa.QuadPart || BYTE_OFFSET(pa.QuadPart) ||
            !EgReadPhysicalPage(pa, physical + first, (ULONG)sizeof(physical) - first)) return FALSE;
    }
    *Equal = RtlCompareMemory(VirtualBytes, physical, sizeof(physical)) == sizeof(physical);
    return TRUE;
}

static BOOLEAN EgCheckOnePage(EG_REPORT *Report, const EG_KERNEL_MODULE_INFO *Mods,
                                 ULONG ModCount, ULONG_PTR Address, const WCHAR *Label) {
    ULONG64 cr3, cr4;
    BOOLEAN la57;
    ULONG64 idx[5];
    ULONG64 entry = 0;
    ULONG64 leaf = 0;
    ULONG level, start;
    ULONG pageShift = 12;
    ULONG64 physBase = 0;
    PHYSICAL_ADDRESS slots[5];
    ULONG64 saved[5];
    UCHAR code[16];
    PHYSICAL_ADDRESS pa;
    PHYSICAL_ADDRESS mapped;
    BOOLEAN found = FALSE;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !Label ||
        Address < (ULONG_PTR)MmSystemRangeStart) return FALSE;
    const EG_KERNEL_MODULE_INFO *nt = EgFindKernelModule(Mods, ModCount, L"ntoskrnl.exe");
    if (!EgRangeInModule(nt, Address, 1)) return FALSE;
    cr4 = __readcr4();
    la57 = (cr4 & (1ULL << 12)) != 0;
    cr3 = __readcr3();
    idx[0] = (Address >> 48) & 0x1FF;
    idx[1] = (Address >> 39) & 0x1FF;
    idx[2] = (Address >> 30) & 0x1FF;
    idx[3] = (Address >> 21) & 0x1FF;
    idx[4] = (Address >> 12) & 0x1FF;
    start = la57 ? 0u : 1u;
    pa.QuadPart = (LONG64)(cr3 & 0x000FFFFFFFFFF000ULL);
    for (level = start; level <= 4; level++) {
        // Never dereference a borrowed mapping of a private table. The mask
        // and nine-bit index bound each copy to the selected page.
        slots[level].QuadPart = pa.QuadPart + (LONG64)(idx[level] * sizeof(entry));
        if (!pa.QuadPart || !EgReadPhysicalPage(slots[level], &entry, sizeof(entry))) {
            EgIncompleteSnapshot(Report, Label, Address);
            return FALSE;
        }
        saved[level] = entry;
        if (!(entry & 1ULL)) {
            found = FALSE;
            break;
        }
        if (level == 4) {
            leaf = entry;
            pageShift = 12;
            found = TRUE;
            break;
        }
        if ((level == 2 || level == 3) && (entry & (1ULL << 7))) {
            leaf = entry;
            pageShift = (level == 3) ? 21 : 30;
            found = TRUE;
            break;
        }
        pa.QuadPart = (LONG64)(entry & 0x000FFFFFFFFFF000ULL);
    }
    ULONG64 mask = (pageShift == 12) ? 0x000FFFFFFFFFF000ULL :
                   (pageShift == 21) ? 0x000FFFFFFFE00000ULL :
                                       0x000FFFFFC0000000ULL;
    BOOLEAN compared = FALSE, equal = FALSE;
    mapped.QuadPart = 0;
    if (found) {
        physBase = leaf & mask;
        SIZE_T bytes = pageShift == 12 ? sizeof(code) : 1;
        if (EgRangeInModule(nt, Address, bytes) &&
            EgCopyModuleBytes(code, (PVOID)Address, bytes)) {
            mapped = MmGetPhysicalAddress((PVOID)Address);
            if (pageShift == 12)
                compared = EgComparePageBytes(Address, physBase, code, &equal);
        }
    }
    // The kernel can replace a page-table page at any time. Recheck all
    // sampled slots and the root. Accessed/dirty bits may change normally.
    if (level >= RTL_NUMBER_OF(slots)) {
        EgIncompleteSnapshot(Report, Label, Address);
        return FALSE;
    }
    for (ULONG k = start; k <= level; ++k) {
        ULONG64 check;
        if (!EgReadPhysicalPage(slots[k], &check, sizeof(check)) ||
            ((check ^ saved[k]) & ~0x60ULL) != 0) {
            EgIncompleteSnapshot(Report, Label, Address);
            return FALSE;
        }
    }
    if (((__readcr3() ^ cr3) & 0x000FFFFFFFFFF000ULL) != 0) {
        EgIncompleteSnapshot(Report, Label, Address);
        return FALSE;
    }
    if (!found) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"page-table walk for %s 0x%I64x found a non-present level (cr3=0x%I64x la57=%u)",
            Label, (unsigned long long)Address, (unsigned long long)cr3, la57 ? 1u : 0u);
        EgAddFinding(Report, EacFindingPageTableAnomaly, EacSeverityHigh,
                     0, 0, (ULONG)level, Address, Label, detail);
        return FALSE;
    }
    {
        if (mapped.QuadPart && (mapped.QuadPart & mask) != physBase) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"page-table walk for %s 0x%I64x: PTE phys=0x%I64x but MmGetPhysicalAddress=0x%I64x",
                Label, (unsigned long long)Address, (unsigned long long)physBase,
                (unsigned long long)(mapped.QuadPart & mask));
            EgAddFinding(Report, EacFindingPageTableAnomaly, EacSeverityHigh,
                         0, 0, (ULONG)level, Address, Label, detail);
        }
        if ((leaf & (1ULL << 2)) != 0 || ((leaf & (1ULL << 1)) != 0 && pageShift == 12)) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"kernel code page %s 0x%I64x has suspicious PTE flags 0x%I64x (user=%u writable=%u)",
                Label, (unsigned long long)Address, (unsigned long long)leaf,
                (unsigned)((leaf >> 2) & 1u), (unsigned)((leaf >> 1) & 1u));
            EgAddFinding(Report, EacFindingPageTableAnomaly, EacSeverityHigh,
                         0, 0, (ULONG)level, Address, Label, detail);
        }
        if (compared && !equal) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"virtual/physical view mismatch for %s 0x%I64x (PTE phys=0x%I64x): possible shadow/EPT page view",
                Label, (unsigned long long)Address, (unsigned long long)physBase);
            EgAddFinding(Report, EacFindingPageTableAnomaly, EacSeverityMedium,
                         0, 0, (ULONG)level, Address, Label, detail);
        }
        if (!mapped.QuadPart || (pageShift == 12 && !compared)) {
            EgIncompleteSnapshot(Report, Label, Address);
            return FALSE;
        }
    }
    return TRUE;
}

static VOID EgCheckPageTableConsistency(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    const EG_KERNEL_MODULE_INFO *nt;
    PVOID sample = NULL;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !Mods) return;
    nt = EgFindKernelModule(Mods, ModCount, L"ntoskrnl.exe");
    if (!nt) return;
    if (EgKernelExportAddress(nt, "PsGetCurrentProcessId", &sample) && sample)
        EgCheckOnePage(Report, Mods, ModCount, (ULONG_PTR)sample, L"PsGetCurrentProcessId");
    else EgIncompleteSnapshot(Report, L"PsGetCurrentProcessId", 0);
    sample = NULL;
    if (EgKernelExportAddress(nt, "KeQueryPerformanceCounter", &sample) && sample)
        EgCheckOnePage(Report, Mods, ModCount, (ULONG_PTR)sample, L"KeQueryPerformanceCounter");
    else EgIncompleteSnapshot(Report, L"KeQueryPerformanceCounter", 0);
    sample = NULL;
    if (EgKernelExportAddress(nt, "KeBugCheckEx", &sample) && sample)
        EgCheckOnePage(Report, Mods, ModCount, (ULONG_PTR)sample, L"KeBugCheckEx");
    else EgIncompleteSnapshot(Report, L"KeBugCheckEx", 0);
}

static VOID EgCheckDwmModuleSnapshot(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount) {
    ULONG i, pid = 0, modCount = 0;
    PEPROCESS proc = NULL;
    EG_MODULE_RANGE *mods;
    if (!Report || !Procs) return;
    for (i = 0; i < ProcCount; i++) {
        if (Procs[i].Pid && EgContainsIW(Procs[i].Name, L"dwm.exe")) {
            pid = Procs[i].Pid;
            break;
        }
    }
    if (!pid) return;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc))) return;
    mods = (EG_MODULE_RANGE *)EgAlloc(sizeof(EG_MODULE_RANGE) * 512, EG_TAG_TEMP);
    if (mods && EgReadModulesFromPeb(proc, mods, 512, &modCount)) {
        for (i = 0; i < modCount; i++) {
            if (!EgIsDwmDxgiModuleName(mods[i].Name)) continue;
            if (mods[i].Path[0] &&
                !EgContainsIW(mods[i].Path, L"\\Windows\\System32\\") &&
                !EgContainsIW(mods[i].Path, L"\\Windows\\WinSxS\\") &&
                !EgContainsIW(mods[i].Path, L"\\SystemRoot\\System32\\")) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"DWM process PID %u loads %s from non-system path %s",
                    pid, mods[i].Name, mods[i].Path);
                EgAddFinding(Report, EacFindingDwmDxgiModule, EacSeverityMedium,
                             pid, 0, 0, mods[i].Base, mods[i].Name, detail);
            }
        }
    }
    if (mods) EgFree(mods);
    ObDereferenceObject(proc);
}

VOID EgCheckLoadedModuleHeaders(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    ULONG i, reported = 0;
    PUCHAR memHdr, diskHdr;
    WCHAR path[300];
    if (!Report || !Mods) return;
    memHdr = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
    diskHdr = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
    if (!memHdr || !diskHdr) { EgFree(memHdr); EgFree(diskHdr); return; }
    for (i = 0; i < ModCount && i < 256; i++) {
        IMAGE_DOS_HEADER *md, *dd;
        IMAGE_NT_HEADERS64 *mn, *dn;
        ULONG read = 0, mOff, dOff;
        if (!Mods[i].Base || !Mods[i].Path[0] || !Mods[i].Size) continue;
        if (EgEqualsIW(Mods[i].Name, L"ntoskrnl.exe")) continue;
        if (!EgReadKernelImageHeader(&Mods[i], memHdr)) continue;
        md = (IMAGE_DOS_HEADER *)memHdr;
        if (md->e_magic != IMAGE_DOS_SIGNATURE) continue;
        mOff = (ULONG)md->e_lfanew;
        if (mOff + sizeof(IMAGE_NT_HEADERS64) > 0x1000) continue;
        mn = (IMAGE_NT_HEADERS64 *)(memHdr + mOff);
        if (mn->Signature != IMAGE_NT_SIGNATURE) continue;
        EgResolveDriverPath(Mods[i].Path, path, RTL_NUMBER_OF(path));
        if (!NT_SUCCESS(EgReadFileAll(path, diskHdr, 0x1000, &read)) || read < 0x200) continue;
        dd = (IMAGE_DOS_HEADER *)diskHdr;
        if (dd->e_magic != IMAGE_DOS_SIGNATURE) continue;
        dOff = (ULONG)dd->e_lfanew;
        if (dOff + sizeof(IMAGE_NT_HEADERS64) > read) continue;
        dn = (IMAGE_NT_HEADERS64 *)(diskHdr + dOff);
        if (dn->Signature != IMAGE_NT_SIGNATURE) continue;
        if (mn->FileHeader.NumberOfSections != dn->FileHeader.NumberOfSections ||
            mn->FileHeader.TimeDateStamp != dn->FileHeader.TimeDateStamp ||
            mn->OptionalHeader.AddressOfEntryPoint != dn->OptionalHeader.AddressOfEntryPoint ||
            mn->OptionalHeader.SizeOfImage != dn->OptionalHeader.SizeOfImage ||
            mn->OptionalHeader.CheckSum != dn->OptionalHeader.CheckSum) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"loaded kernel module %s in-memory PE header differs from %s (sections/stamp/entrypoint/size/checksum)",
                Mods[i].Name, path);
            EgAddFinding(Report, EacFindingKernelModuleTamper, EacSeverityHigh,
                         0, 0, 0, Mods[i].Base, Mods[i].Name, detail);
            reported++;
            if (reported >= 16) break;
        }
    }
    EgFree(memHdr);
    EgFree(diskHdr);
}

VOID EgCheckHalDispatchTable(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    const EG_KERNEL_MODULE_INFO *nt;
    PVOID table = NULL;
    ULONG_PTR entries[8];
    ULONG i;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !Mods) return;
    nt = EgFindKernelModule(Mods, ModCount, L"ntoskrnl.exe");
    if (!nt) return;
    if (!EgKernelExportAddress(nt, "HalDispatchTable", &table) || !table ||
        !EgRangeInModule(nt, (ULONG_PTR)table, sizeof(entries)) ||
        !EgCopyModuleBytes(entries, table, sizeof(entries))) {
        EgIncompleteSnapshot(Report, L"HalDispatchTable", (ULONG_PTR)table);
        return;
    }
    for (i = 0; i < RTL_NUMBER_OF(entries); i++) {
        ULONG_PTR value = entries[i];
        if (value >= 0xFFFF800000000000ULL &&
            !EgKernelAddrInModules(Mods, ModCount, value)) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"HalDispatchTable[%u]=0x%I64x points outside every loaded kernel module",
                i, (unsigned long long)value);
            EgAddFinding(Report, EacFindingHalDispatchHook, EacSeverityHigh,
                         0, 0, i, value, L"HalDispatchTable", detail);
        }
    }
}


// ===================== eg_hwid.c =====================


typedef struct _EG_FILE_FS_VOLUME_INFORMATION {
    LARGE_INTEGER VolumeCreationTime;
    ULONG VolumeSerialNumber;
    ULONG VolumeLabelLength;
    BOOLEAN SupportsObjects;
    WCHAR VolumeLabel[1];
} EG_FILE_FS_VOLUME_INFORMATION;

static ULONG64 EgFnv1a64(ULONG64 Hash, const void *Data, SIZE_T Bytes) {
    const UCHAR *p = (const UCHAR *)Data;
    SIZE_T i;
    for (i = 0; i < Bytes; i++) {
        Hash ^= (ULONG64)p[i];
        Hash *= 1099511628211ULL;
    }
    return Hash;
}

static size_t EgStrLenW(const WCHAR *s) {
    size_t n = 0;
    while (s && s[n]) n++;
    return n;
}

static VOID EgFnvStringReal(ULONG64 *Hash, const WCHAR *Str) {
    size_t len = EgStrLenW(Str);
    if (len == 0) return;
    *Hash = EgFnv1a64(*Hash, Str, len * sizeof(WCHAR));
}

static VOID EgCpuidVendor(WCHAR *Out, ULONG Chars) {
    int regs[4];
    CHAR buf[13];
    ULONG k;
    if (!Out || Chars == 0) return;
    Out[0] = 0;
    __cpuid(regs, 0);
    RtlZeroMemory(buf, sizeof(buf));
    *(int *)(buf + 0) = regs[1];   // EBX
    *(int *)(buf + 4) = regs[3];   // EDX
    *(int *)(buf + 8) = regs[2];   // ECX
    buf[12] = 0;
    for (k = 0; k < 12 && buf[k] && k + 1 < Chars; k++) Out[k] = (WCHAR)(UCHAR)buf[k];
    Out[k] = 0;
}

static VOID EgCpuidBrand(WCHAR *Out, ULONG Chars) {
    int regs[4];
    int maxLeaf[4];
    CHAR buf[49];
    ULONG k;
    if (!Out || Chars == 0) return;
    Out[0] = 0;
    __cpuid(maxLeaf, 0x80000000);
    if ((ULONG)maxLeaf[0] < 0x80000004) return;
    RtlZeroMemory(buf, sizeof(buf));
    __cpuid(regs, 0x80000002);
    RtlCopyMemory(buf + 0, regs, 16);
    __cpuid(regs, 0x80000003);
    RtlCopyMemory(buf + 16, regs, 16);
    __cpuid(regs, 0x80000004);
    RtlCopyMemory(buf + 32, regs, 16);
    buf[48] = 0;
    for (k = 0; k < 48 && buf[k] && k + 1 < Chars; k++) {
        if (buf[k] >= 0x20) Out[k] = (WCHAR)(UCHAR)buf[k];
        else Out[k] = L' ';
    }
    Out[k] = 0;
}



static BOOLEAN EgUuidFromSmbiosTable(const UCHAR *Table, ULONG TableSize, UCHAR Uuid[16]) {
    const UCHAR *p = Table;
    const UCHAR *end = Table + TableSize;
    ULONG guard = 0;
    while (p + 4 <= end && guard < 4096) {
        UCHAR type = p[0];
        UCHAR len = p[1];
        const UCHAR *s;
        if (len < 4 || p + len > end) break;
        if (type == 1 && len >= 0x19) {
            RtlCopyMemory(Uuid, p + 8, 16);
            return TRUE;
        }
        if (type == 127) break;
        s = p + len;
        while (s + 1 < end && !(s[0] == 0 && s[1] == 0)) s++;
        if (s + 1 >= end) break;
        p = s + 2;
        guard++;
    }
    return FALSE;
}

static BOOLEAN EgReadSmbiosUuid(WCHAR *Out, ULONG OutChars) {
    PVOID data = NULL;
    ULONG size = 0;
    UCHAR uuid[16];
    BOOLEAN ok = FALSE;
    ULONG i;
    if (!Out || OutChars < 40) return FALSE;
    Out[0] = 0;
    if (!NT_SUCCESS(EgRegReadBinary(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Services\\mssmbios\\Data",
                                    L"SMBiosData", &data, &size)) || !data) {
        return FALSE;
    }
    if (size >= 0x20) {
        if (EgUuidFromSmbiosTable((const UCHAR *)data, size, uuid)) ok = TRUE;
        else if (size > 0x28 && EgUuidFromSmbiosTable((const UCHAR *)data + 8, size - 8, uuid)) ok = TRUE;
    }
    if (ok) {
        BOOLEAN zero = TRUE, ff = TRUE;
        for (i = 0; i < 16; i++) {
            if (uuid[i] != 0) zero = FALSE;
            if (uuid[i] != 0xFF) ff = FALSE;
        }
        if (!zero && !ff) {
            RtlStringCchPrintfW(Out, OutChars,
                L"%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                uuid[3], uuid[2], uuid[1], uuid[0], uuid[5], uuid[4], uuid[7], uuid[6],
                uuid[8], uuid[9], uuid[10], uuid[11], uuid[12], uuid[13], uuid[14], uuid[15]);
            ok = TRUE;
        } else {
            ok = FALSE;
        }
    }
    EgFree(data);
    return ok;
}



// Minimal storage property structures (avoid requiring ntddstor.h in km headers).
#ifndef IOCTL_STORAGE_QUERY_PROPERTY
#define IOCTL_STORAGE_QUERY_PROPERTY CTL_CODE(0x2d, 0x0500, 0, 0)
#endif

typedef struct _EG_STORAGE_PROPERTY_QUERY {
    ULONG PropertyId;
    ULONG QueryType;
    UCHAR AdditionalParameters[1];
} EG_STORAGE_PROPERTY_QUERY;

typedef struct _EG_STORAGE_DEVICE_DESCRIPTOR {
    ULONG Version;
    ULONG Size;
    UCHAR DeviceType;
    UCHAR DeviceTypeModifier;
    BOOLEAN RemovableMedia;
    BOOLEAN CommandQueueing;
    ULONG VendorIdOffset;
    ULONG ProductIdOffset;
    ULONG ProductRevisionOffset;
    ULONG SerialNumberOffset;
    ULONG BusType;
    ULONG RawPropertiesLength;
    UCHAR RawDeviceProperties[1];
} EG_STORAGE_DEVICE_DESCRIPTOR;

static BOOLEAN EgDecodeDiskSerial(const UCHAR *Buffer, ULONG Capacity, ULONG_PTR Returned,
                                  WCHAR *Out, ULONG OutChars) {
    if (!Out || !OutChars) return FALSE;
    Out[0] = 0;
    const ULONG header = FIELD_OFFSET(EG_STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties);
    if (!Buffer || Returned < header || Returned > Capacity) return FALSE;
    EG_STORAGE_DEVICE_DESCRIPTOR desc = {};
    RtlCopyMemory(&desc, Buffer, header);
    ULONG limit = desc.Size < Returned ? desc.Size : (ULONG)Returned;
    ULONG offset = desc.SerialNumberOffset;
    if (offset < header || offset >= limit) return FALSE;
    const UCHAR *text = Buffer + offset;
    ULONG len = 0;
    while (len < limit - offset && text[len] != 0) ++len;
    if (len == limit - offset) return FALSE;
    if (len > 128) len = 128;
    while (len && (text[0] == ' ' || text[0] == '\t')) { ++text; --len; }
    while (len && (text[len - 1] == ' ' || text[len - 1] == '\t')) --len;
    if (len >= OutChars) len = OutChars - 1;
    for (ULONG i = 0; i < len; ++i) Out[i] = (WCHAR)text[i];
    Out[len] = 0;
    return len != 0;
}

static BOOLEAN EgGetDiskSerial(WCHAR *Out, ULONG OutChars) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    PUCHAR buf;
    EG_STORAGE_PROPERTY_QUERY query;
    NTSTATUS st;
    if (!Out || OutChars == 0) return FALSE;
    Out[0] = 0;
    RtlInitUnicodeString(&name, L"\\??\\PhysicalDrive0");
    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    st = ZwCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL,
                      FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                      FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    if (!NT_SUCCESS(st)) {
        st = ZwCreateFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL,
                          FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                          FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0);
    }
    if (!NT_SUCCESS(st)) return FALSE;
    buf = (PUCHAR)EgAlloc(0x400, EG_TAG_TEMP);
    if (!buf) { ZwClose(h); return FALSE; }
    RtlZeroMemory(buf, 0x400);
    RtlZeroMemory(&query, sizeof(query));
    query.PropertyId = 0;   // StorageDeviceProperty
    query.QueryType = 0;    // PropertyStandardQuery
    RtlZeroMemory(&iosb, sizeof(iosb));
    st = ZwDeviceIoControlFile(h, NULL, NULL, NULL, &iosb, IOCTL_STORAGE_QUERY_PROPERTY,
                               &query, sizeof(query), buf, 0x400);
    if (NT_SUCCESS(st)) EgDecodeDiskSerial(buf, 0x400, iosb.Information, Out, OutChars);
    EgFree(buf);
    ZwClose(h);
    return Out[0] != 0;
}

static ULONG EgGetSystemVolumeSerial(void) {
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    EG_FILE_FS_VOLUME_INFORMATION vol;
    ULONG serial = 0;
    RtlInitUnicodeString(&name, L"\\??\\C:");
    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    if (NT_SUCCESS(ZwCreateFile(&h, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &iosb, NULL,
            FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
            FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
        RtlZeroMemory(&vol, sizeof(vol));
        RtlZeroMemory(&iosb, sizeof(iosb));
        if (NT_SUCCESS(ZwQueryVolumeInformationFile(h, &iosb, &vol, sizeof(vol), FileFsVolumeInformation)) &&
            iosb.Information >= FIELD_OFFSET(EG_FILE_FS_VOLUME_INFORMATION, VolumeLabelLength) &&
            iosb.Information <= sizeof(vol)) {
            serial = vol.VolumeSerialNumber;
        }
        ZwClose(h);
    }
    return serial;
}

// Report current link addresses only. Hardware rows precede logical rows.
// Sorting each group before truncation makes the result independent of MIB order.
static VOID EgSelectMacAddresses(const MIB_IF_TABLE2 *Table, EAC_HWID_OUTPUT *Out) {
    ULONG64 selected[EAC_MAX_TRACKED_MACS] = {};
    ULONG count = 0;
    for (ULONG pass = 0; pass < 2; ++pass) {
        const ULONG first = count;
        if (first == RTL_NUMBER_OF(selected)) break;
        for (ULONG i = 0; i < Table->NumEntries; ++i) {
            const MIB_IF_ROW2 *row = &Table->Table[i];
            if (row->PhysicalAddressLength != 6 ||
                row->Type == IF_TYPE_SOFTWARE_LOOPBACK || row->Type == IF_TYPE_TUNNEL ||
                row->InterfaceAndOperStatusFlags.FilterInterface ||
                (row->InterfaceAndOperStatusFlags.HardwareInterface ? 0u : 1u) != pass)
                continue;
            const UCHAR *addr = row->PhysicalAddress;
            if (addr[0] & 1u) continue; // Group and broadcast addresses.
            ULONG64 value = 0;
            for (ULONG j = 0; j < 6; ++j) value = (value << 8) | addr[j];
            if (!value) continue;
            ULONG pos = 0;
            while (pos < count && selected[pos] != value) ++pos;
            if (pos < count) continue;
            pos = first;
            while (pos < count && selected[pos] < value) ++pos;
            if (pos == RTL_NUMBER_OF(selected)) continue;
            if (count < RTL_NUMBER_OF(selected)) ++count;
            for (ULONG j = count - 1; j > pos; --j) selected[j] = selected[j - 1];
            selected[pos] = value;
        }
    }
    static const WCHAR hex[] = L"0123456789ABCDEF";
    static_assert(RTL_NUMBER_OF(Out->MacAddresses[0]) >= 18, "MAC text must fit");
    for (ULONG i = 0; i < count; ++i) {
        WCHAR *dst = Out->MacAddresses[i];
        for (ULONG j = 0; j < 6; ++j) {
            const UCHAR octet = (UCHAR)(selected[i] >> ((5 - j) * 8));
            *dst++ = hex[octet >> 4];
            *dst++ = hex[octet & 15];
            if (j != 5) *dst++ = L'-';
        }
        *dst = 0;
    }
    Out->MacCount = count;
}

static VOID EgCollectMacAddresses(EAC_HWID_OUTPUT *Out) {
    PMIB_IF_TABLE2 table = NULL;
    Out->MacCount = 0;
    RtlZeroMemory(Out->MacAddresses, sizeof(Out->MacAddresses));
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    if (!NETIO_SUCCESS(GetIfTable2Ex(MibIfTableNormal, &table)) || !table) return;
    EgSelectMacAddresses(table, Out);
    FreeMibTable(table);
}

VOID EgCollectHwid(EAC_HWID_OUTPUT *Out) {
    ULONG64 hash = 1469598103934665603ULL;
    if (!Out) return;
    RtlZeroMemory(Out, sizeof(*Out));
    Out->Size = sizeof(*Out);
    Out->Version = EAC_GUARD_VERSION;

    {
        BOOLEAN sbEnabled = FALSE, sbCapable = FALSE;
        EG_TPM_INFO tpmInfo;
        if (EgQuerySecureBootState(&sbEnabled, &sbCapable)) {
            Out->SecureBootEnabled = sbEnabled ? 1 : 0;
            Out->SecureBootCapable = sbCapable ? 1 : 0;
        }
        EgQueryTpmInfo(&tpmInfo);
        Out->TpmPresent = tpmInfo.Present ? 1 : 0;
        Out->TpmVersion = tpmInfo.Version;
        Out->TpmStartMethod = tpmInfo.StartMethod;
        Out->TpmFlags = tpmInfo.Flags;
        Out->TpmControlArea = tpmInfo.ControlArea;
    }
    EgRegReadString(L"\\Registry\\Machine\\SOFTWARE\\Microsoft\\Cryptography",
                    L"MachineGuid", Out->MachineGuid, RTL_NUMBER_OF(Out->MachineGuid));
    EgRegReadString(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\ComputerName\\ActiveComputerName",
                    L"ComputerName", Out->ComputerName, RTL_NUMBER_OF(Out->ComputerName));
    EgRegReadString(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",
                    L"BIOSVendor", Out->BiosVendor, RTL_NUMBER_OF(Out->BiosVendor));
    EgRegReadString(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",
                    L"BIOSVersion", Out->BiosVersion, RTL_NUMBER_OF(Out->BiosVersion));
    EgRegReadString(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",
                    L"BIOSReleaseDate", Out->BiosDate, RTL_NUMBER_OF(Out->BiosDate));
    EgRegReadString(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",
                    L"SystemManufacturer", Out->SystemManufacturer, RTL_NUMBER_OF(Out->SystemManufacturer));
    EgRegReadString(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",
                    L"SystemProductName", Out->SystemProduct, RTL_NUMBER_OF(Out->SystemProduct));
    EgRegReadString(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",
                    L"BaseBoardManufacturer", Out->BoardManufacturer, RTL_NUMBER_OF(Out->BoardManufacturer));
    EgRegReadString(L"\\Registry\\Machine\\HARDWARE\\DESCRIPTION\\System\\BIOS",
                    L"BaseBoardProduct", Out->BoardProduct, RTL_NUMBER_OF(Out->BoardProduct));

    EgCpuidVendor(Out->CpuVendor, RTL_NUMBER_OF(Out->CpuVendor));
    EgCpuidBrand(Out->CpuBrand, RTL_NUMBER_OF(Out->CpuBrand));
    Out->VolumeSerial = EgGetSystemVolumeSerial();
    (VOID)EgGetDiskSerial(Out->DiskSerial, RTL_NUMBER_OF(Out->DiskSerial));

    (VOID)EgReadSmbiosUuid(Out->SmbiosUuid, RTL_NUMBER_OF(Out->SmbiosUuid));
    // Do not fold mutable interface addresses into the established fingerprint.
    EgCollectMacAddresses(Out);

    EgFnvStringReal(&hash, Out->MachineGuid);
    EgFnvStringReal(&hash, Out->ComputerName);
    EgFnvStringReal(&hash, Out->CpuVendor);
    EgFnvStringReal(&hash, Out->CpuBrand);
    EgFnvStringReal(&hash, Out->BiosVendor);
    EgFnvStringReal(&hash, Out->BiosVersion);
    EgFnvStringReal(&hash, Out->BiosDate);
    EgFnvStringReal(&hash, Out->SystemManufacturer);
    EgFnvStringReal(&hash, Out->SystemProduct);
    EgFnvStringReal(&hash, Out->BoardManufacturer);
    EgFnvStringReal(&hash, Out->BoardProduct);
    EgFnvStringReal(&hash, Out->SmbiosUuid);
    EgFnvStringReal(&hash, Out->DiskSerial);
    hash = EgFnv1a64(hash, &Out->VolumeSerial, sizeof(Out->VolumeSerial));
    hash = EgFnv1a64(hash, &Out->SecureBootEnabled, sizeof(Out->SecureBootEnabled));
    hash = EgFnv1a64(hash, &Out->SecureBootCapable, sizeof(Out->SecureBootCapable));
    hash = EgFnv1a64(hash, &Out->TpmPresent, sizeof(Out->TpmPresent));
    hash = EgFnv1a64(hash, &Out->TpmVersion, sizeof(Out->TpmVersion));
    hash = EgFnv1a64(hash, &Out->TpmStartMethod, sizeof(Out->TpmStartMethod));
    hash = EgFnv1a64(hash, &Out->TpmFlags, sizeof(Out->TpmFlags));
    hash = EgFnv1a64(hash, &Out->TpmControlArea, sizeof(Out->TpmControlArea));
    Out->Fingerprint = hash;
}


// ===================== eg_monitor.c =====================

typedef struct _EG_PROCESS_EVENT {
    ULONG Pid;
    ULONG Ppid;
    ULONGLONG Time;
    WCHAR Name[64];
} EG_PROCESS_EVENT;

static EG_EVENT_RING<EG_PROCESS_EVENT, 64> g_Events;
static KSPIN_LOCK g_EventLock;
static BOOLEAN g_MonitorRegistered = FALSE;
static BOOLEAN g_MonitorLockInit = FALSE;

static BOOLEAN EgSuspiciousName(const WCHAR *Name) {
    static const WCHAR *names[] = {
        L"dbgview", L"devenv", L"tv_", L"x64dbg", L"x32dbg", L"cheatengine",
        L"ida64", L"ida32", L"ghidra", L"windbg", L"ollydbg", L"scylla",
        L"processhacker", L"systeminformer", L"reclass", L"hxd"
    };
    ULONG i;
    if (!Name) return FALSE;
    for (i = 0; i < RTL_NUMBER_OF(names); i++) {
        if (EgContainsIW(Name, names[i])) return TRUE;
    }
    return FALSE;
}

static VOID EgProcessNotify(PEPROCESS Process, HANDLE ProcessId, PPS_CREATE_NOTIFY_INFO CreateInfo) {
    WCHAR name[64];
    ULONG chars;
    KIRQL oldIrql;
    ULONG idx;
    ULONG pid;
    UNREFERENCED_PARAMETER(Process);
    pid = (ULONG)(ULONG_PTR)ProcessId;

    if (!CreateInfo) {
        EgProcessIndexRemove(pid);
        EgAuthTargetExited(pid);
        return;
    }
    {
        ULONG creator = (ULONG)(ULONG_PTR)CreateInfo->CreatingThreadId.UniqueProcess;
        ULONG client = (ULONG)(ULONG_PTR)InterlockedCompareExchange(&g_ClientPid, 0, 0);
        EgAuthTryAutoFollow(pid, creator, client);
    }
    RtlZeroMemory(name, sizeof(name));
    chars = 0;
    if (CreateInfo->ImageFileName && CreateInfo->ImageFileName->Buffer) {
        chars = CreateInfo->ImageFileName->Length / sizeof(WCHAR);
        if (chars >= 63) chars = 63;
        if (chars) RtlCopyMemory(name, CreateInfo->ImageFileName->Buffer, chars * sizeof(WCHAR));
        name[chars] = 0;
    }
    const ULONG parentPid = (ULONG)(ULONG_PTR)CreateInfo->ParentProcessId;
    {
        LARGE_INTEGER createTime;
        KeQuerySystemTime(&createTime);
        EgProcessIndexUpsert(pid, parentPid, 0,
                             name, (ULONGLONG)createTime.QuadPart);
    }
    if (chars == 0) return;
    if (EgIsScreenCaptureProcessName(name)) {
        EgCaptureRecordEvent(pid, EAC_CAPTURE_KIND_PROCESS, name);
    }
    if (!EgSuspiciousName(name)) return;

    KeAcquireSpinLock(&g_EventLock, &oldIrql);
    idx = g_Events.Append();
    RtlZeroMemory(&g_Events[idx], sizeof(EG_PROCESS_EVENT));
    g_Events[idx].Pid = (ULONG)(ULONG_PTR)ProcessId;
    g_Events[idx].Ppid = parentPid;
    KeQuerySystemTime((PLARGE_INTEGER)&g_Events[idx].Time);
    RtlCopyMemory(g_Events[idx].Name, name, sizeof(name));
    KeReleaseSpinLock(&g_EventLock, oldIrql);
}

NTSTATUS EgInitProcessMonitor(VOID) {
    NTSTATUS st;
    if (g_MonitorRegistered) return STATUS_SUCCESS;
    if (!g_MonitorLockInit) {
        KeInitializeSpinLock(&g_EventLock);
        g_MonitorLockInit = TRUE;
    }
    EgProcessIndexInit();
    st = PsSetCreateProcessNotifyRoutineEx(EgProcessNotify, FALSE);
    if (NT_SUCCESS(st)) {
        g_MonitorRegistered = TRUE;
        g_CleanupState.ProcessNotify = EgResourceActive;
        EgProcessIndexPopulate();
    } else {
        EgProcessIndexCleanup();
    }
    return st;
}

NTSTATUS EgUnregisterProcessMonitor(VOID) {
    NTSTATUS st;
    if (!g_MonitorRegistered) {
        EgProcessIndexCleanup();
        return STATUS_SUCCESS;
    }
    st = PsSetCreateProcessNotifyRoutineEx(EgProcessNotify, TRUE);
    if (NT_SUCCESS(st) || st == STATUS_NOT_FOUND) {
        g_MonitorRegistered = FALSE;
        g_CleanupState.ProcessNotify = EgResourceReleased;
        EgProcessIndexCleanup();
        return STATUS_SUCCESS;
    }
    g_MonitorRegistered = TRUE;
    g_CleanupState.ProcessNotify = EgResourcePending;
    EgLogCleanupFailure("PsSetCreateProcessNotifyRoutineEx(remove)", st);
    return st;
}

VOID EgFlushProcessEvents(EG_REPORT *Report) {
    EG_PROCESS_EVENT *copy;
    LONG count = 0;
    LONG i;
    if (!Report || !g_MonitorLockInit) return;
    copy = EgTakeEventBatch(Report, g_Events, &g_EventLock, &count);
    if (!copy) return;
    for (i = 0; i < count; i++) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"process-create notify captured suspicious process PID %u PPID %u name %s",
            copy[i].Pid, copy[i].Ppid, copy[i].Name);
        EgAddFinding(Report, EacFindingSuspiciousProcess, EacSeverityHigh,
                     copy[i].Pid, 0, 0, 0, copy[i].Name, detail);
    }
    EgFree(copy);
}


// ---------------- thread / image notify (BE-inspired) ----------------
typedef struct _EG_THREAD_EVENT {
    ULONG Pid;
    ULONG Tid;
    ULONG CreatorPid;
    ULONG Reserved;
    ULONG64 Start;
} EG_THREAD_EVENT;

typedef struct _EG_IMAGE_EVENT {
    ULONG Pid;
    ULONG Kernel;
    ULONG64 Base;
    ULONG Size;
    ULONG Reserved;
    WCHAR Name[128];
} EG_IMAGE_EVENT;

typedef NTSTATUS (NTAPI *PFN_PsSetCreateThreadNotifyRoutine)(PCREATE_THREAD_NOTIFY_ROUTINE);
typedef NTSTATUS (NTAPI *PFN_PsRemoveCreateThreadNotifyRoutine)(PCREATE_THREAD_NOTIFY_ROUTINE);
typedef NTSTATUS (NTAPI *PFN_PsSetLoadImageNotifyRoutine)(PLOAD_IMAGE_NOTIFY_ROUTINE);
typedef NTSTATUS (NTAPI *PFN_PsRemoveLoadImageNotifyRoutine)(PLOAD_IMAGE_NOTIFY_ROUTINE);

static EG_EVENT_RING<EG_THREAD_EVENT, 64> g_ThreadEvents;
static KSPIN_LOCK g_ThreadLock;
static BOOLEAN g_ThreadLockInit = FALSE;
static EG_EVENT_RING<EG_IMAGE_EVENT, 64> g_ImageEvents;
static KSPIN_LOCK g_ImageLock;
static BOOLEAN g_ImageLockInit = FALSE;
static BOOLEAN g_ThreadRegistered = FALSE;
static BOOLEAN g_ImageRegistered = FALSE;
typedef struct _EG_DWM_DXGI_EVENT {
    ULONG Pid;
    ULONG Kernel;
    ULONG64 Base;
    ULONG Size;
    WCHAR Name[128];
    WCHAR Path[260];
} EG_DWM_DXGI_EVENT;
static EG_EVENT_RING<EG_DWM_DXGI_EVENT, 64> g_DwmDxgiEvents;
static KSPIN_LOCK g_DwmDxgiLock;
static BOOLEAN g_DwmDxgiLockInit = FALSE;
static PFN_PsSetCreateThreadNotifyRoutine g_pSetThreadNotify = NULL;
static PFN_PsRemoveCreateThreadNotifyRoutine g_pRemoveThreadNotify = NULL;
static PFN_PsSetLoadImageNotifyRoutine g_pSetImageNotify = NULL;
static PFN_PsRemoveLoadImageNotifyRoutine g_pRemoveImageNotify = NULL;

static PVOID EgResolveRoutine(const WCHAR *Name) {
    UNICODE_STRING s;
    RtlInitUnicodeString(&s, Name);
    return MmGetSystemRoutineAddress(&s);
}

static VOID EgRecordThreadEvent(ULONG Pid, ULONG Tid, ULONG CreatorPid, ULONG64 Start) {
    KIRQL oldIrql;
    ULONG idx;
    if (!g_ThreadLockInit) return;
    KeAcquireSpinLock(&g_ThreadLock, &oldIrql);
    idx = g_ThreadEvents.Append();
    RtlZeroMemory(&g_ThreadEvents[idx], sizeof(EG_THREAD_EVENT));
    g_ThreadEvents[idx].Pid = Pid;
    g_ThreadEvents[idx].Tid = Tid;
    g_ThreadEvents[idx].CreatorPid = CreatorPid;
    g_ThreadEvents[idx].Start = Start;
    KeReleaseSpinLock(&g_ThreadLock, oldIrql);
}

static BOOLEAN EgThreadStartInModules(ULONG Pid, PVOID Start) {
    PEPROCESS proc = NULL;
    EG_MODULE_RANGE *mods;
    BOOLEAN inside = FALSE;
    ULONG count = 0, i;
    if (!Start) return FALSE;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)Pid, &proc))) return FALSE;
    mods = (EG_MODULE_RANGE *)EgAlloc(sizeof(EG_MODULE_RANGE) * 256, EG_TAG_TEMP);
    if (mods) {
        if (EgReadModulesFromPeb(proc, mods, 256, &count)) {
            for (i = 0; i < count; i++) {
                if ((ULONG_PTR)Start >= mods[i].Base &&
                    (ULONG_PTR)Start < mods[i].Base + mods[i].Size) {
                    inside = TRUE;
                    break;
                }
            }
        }
        EgFree(mods);
    }
    ObDereferenceObject(proc);
    return inside;
}

// The thread notify routine can run at APC_LEVEL. The handle query and
// ZwClose must run at PASSIVE_LEVEL. Carry the original object reference
// across this boundary because a numeric TID can be reused.
struct EG_THREAD_DETAIL {
    PIO_WORKITEM WorkItem;
    PETHREAD Thread;
    ULONGLONG Generation;
    ULONG Pid;
    ULONG Tid;
    ULONG Creator;
};

static volatile LONG g_ThreadDetailsPending;
#define EG_THREAD_DETAIL_LIMIT 64L

static VOID EgCompleteThreadDetail(const EG_THREAD_DETAIL *Detail) {
    PVOID start = NULL;
    HANDLE hThread = NULL;
    if (InterlockedCompareExchange(&g_Unloading, 0, 0) ||
        (ULONG)EgAuthGetProtectedPid() != Detail->Pid ||
        (ULONG)(ULONG_PTR)PsGetThreadProcessId(Detail->Thread) != Detail->Pid ||
        (ULONG)(ULONG_PTR)PsGetThreadId(Detail->Thread) != Detail->Tid ||
        PsIsThreadTerminating(Detail->Thread)) {
        ObDereferenceObject(Detail->Thread);
        EgRecordThreadEvent(Detail->Pid, Detail->Tid, Detail->Creator, 0);
        return;
    }
    if (NT_SUCCESS(ObOpenObjectByPointer(Detail->Thread, OBJ_KERNEL_HANDLE, NULL,
            THREAD_QUERY_LIMITED_INFORMATION, *PsThreadType, KernelMode, &hThread))) {
        ULONG retLen = 0;
        if (!NT_SUCCESS(ZwQueryInformationThread(hThread, (THREADINFOCLASS)9,
                                                &start, sizeof(PVOID), &retLen)) ||
            retLen != sizeof(PVOID)) start = NULL;
        ZwClose(hThread);
    }
    if (start && Detail->Generation && EgThreadTreeEnter()) {
        EgThreadTreeSetStart(Detail->Pid, Detail->Tid, Detail->Generation,
                             (ULONG64)(ULONG_PTR)start);
        EgThreadTreeLeave();
    }
    if (!EgThreadStartInModules(Detail->Pid, start))
        EgRecordThreadEvent(Detail->Pid, Detail->Tid, Detail->Creator, (ULONG64)(ULONG_PTR)start);
    ObDereferenceObject(Detail->Thread);
}

static IO_WORKITEM_ROUTINE EgThreadDetailWorker;
_Use_decl_annotations_
static VOID EgThreadDetailWorker(PDEVICE_OBJECT DeviceObject, PVOID Context) {
    UNREFERENCED_PARAMETER(DeviceObject);
    EG_THREAD_DETAIL *detail = (EG_THREAD_DETAIL *)Context;
    if (!detail) return;
    EgCompleteThreadDetail(detail);
    IoFreeWorkItem(detail->WorkItem);
    EgFree(detail);
    InterlockedDecrement(&g_ThreadDetailsPending);
    EgReleasePendingWork(FALSE);
}

// Admission uses the existing shutdown gate. Never allocate while holding
// either spin lock. Only a successfully queued item owns the thread reference.
static BOOLEAN EgQueueThreadDetail(const EG_THREAD_DETAIL *Detail) {
    if (!g_WorkLockInit) return FALSE;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    if (InterlockedCompareExchange(&g_Unloading, 0, 0) || !g_DeviceObject ||
        InterlockedCompareExchange(&g_ThreadDetailsPending, 0, 0) >= EG_THREAD_DETAIL_LIMIT) {
        KeReleaseSpinLock(&g_WorkLock, oldIrql);
        return FALSE;
    }
    InterlockedIncrement(&g_ThreadDetailsPending);
    InterlockedIncrement(&g_PendingWork);
    KeClearEvent(&g_WorkDrained);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);

    EG_THREAD_DETAIL *copy = (EG_THREAD_DETAIL *)EgAlloc(sizeof(*copy), EG_TAG_TEMP);
    if (copy) {
        *copy = *Detail;
        copy->WorkItem = IoAllocateWorkItem(g_DeviceObject);
        if (copy->WorkItem) {
            IoQueueWorkItem(copy->WorkItem, EgThreadDetailWorker, DelayedWorkQueue, copy);
            return TRUE;
        }
        EgFree(copy);
    }
    InterlockedDecrement(&g_ThreadDetailsPending);
    EgReleasePendingWork(FALSE);
    return FALSE;
}

static VOID EgThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create) {
    ULONG pid = (ULONG)(ULONG_PTR)ProcessId;
    ULONG tid = (ULONG)(ULONG_PTR)ThreadId;
    if (!EgThreadTreeEnter()) return;
    if (!Create) {
        EgThreadTreeRemove(tid, pid);
        EgThreadTreeLeave();
        return;
    }
    LARGE_INTEGER now;
    KeQuerySystemTime(&now);
    ULONGLONG generation = EgThreadTreeUpsert(pid, tid, 0, (ULONGLONG)now.QuadPart);
    EgThreadTreeLeave();

    if (!pid || pid != (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ProtectedPid, 0, 0)) return;
    ULONG creator = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (creator == pid || creator == 4 ||
        creator == (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ClientPid, 0, 0)) return;
    EG_THREAD_DETAIL detail = { NULL, NULL, generation, pid, tid, creator };
    if (NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &detail.Thread))) {
        // Notifications can run in a critical region even at PASSIVE_LEVEL.
        // Module and handle queries belong on the bounded worker queue.
        if (EgQueueThreadDetail(&detail)) return;
        ObDereferenceObject(detail.Thread);
    }
    // Preserve the existing unknown-address event on a failed lookup or queue.
    EgRecordThreadEvent(pid, tid, creator, 0);
}

static VOID EgRecordImageEvent(ULONG Pid, ULONG Kernel, ULONG64 Base, ULONG Size, const WCHAR *Name) {
    KIRQL oldIrql;
    ULONG idx;
    if (!g_ImageLockInit) return;
    KeAcquireSpinLock(&g_ImageLock, &oldIrql);
    idx = g_ImageEvents.Append();
    RtlZeroMemory(&g_ImageEvents[idx], sizeof(EG_IMAGE_EVENT));
    g_ImageEvents[idx].Pid = Pid;
    g_ImageEvents[idx].Kernel = Kernel;
    g_ImageEvents[idx].Base = Base;
    g_ImageEvents[idx].Size = Size;
    if (Name) RtlStringCchCopyW(g_ImageEvents[idx].Name, 128, Name);
    KeReleaseSpinLock(&g_ImageLock, oldIrql);
}

static BOOLEAN EgIsDwmDxgiModuleName(const WCHAR *Name) {
    static const WCHAR *names[] = {
        L"dxgi.dll", L"d3d11.dll", L"d3d12.dll", L"d3d9.dll",
        L"dwmcore.dll", L"dcomp.dll", L"win32u.dll", L"gdi32full.dll"
    };
    ULONG i;
    if (!Name) return FALSE;
    for (i = 0; i < RTL_NUMBER_OF(names); i++) {
        if (EgEqualsIW(Name, names[i])) return TRUE;
    }
    return FALSE;
}

static VOID EgRecordDwmDxgiEvent(ULONG Pid, ULONG Kernel, ULONG64 Base, ULONG Size,
                                 const WCHAR *Name, const WCHAR *Path) {
    KIRQL oldIrql;
    ULONG idx;
    if (!g_DwmDxgiLockInit) return;
    KeAcquireSpinLock(&g_DwmDxgiLock, &oldIrql);
    idx = g_DwmDxgiEvents.Append();
    RtlZeroMemory(&g_DwmDxgiEvents[idx], sizeof(EG_DWM_DXGI_EVENT));
    g_DwmDxgiEvents[idx].Pid = Pid;
    g_DwmDxgiEvents[idx].Kernel = Kernel;
    g_DwmDxgiEvents[idx].Base = Base;
    g_DwmDxgiEvents[idx].Size = Size;
    if (Name) RtlStringCchCopyW(g_DwmDxgiEvents[idx].Name, 128, Name);
    if (Path) RtlStringCchCopyW(g_DwmDxgiEvents[idx].Path, 260, Path);
    KeReleaseSpinLock(&g_DwmDxgiLock, oldIrql);
}

static BOOLEAN EgSuspiciousImageName(const WCHAR *Name) {
    static const WCHAR *names[] = {
        L"dumper.dll", L"glob.dll", L"perl512.dll",
        L"vmclientcore.dll", L"vmwarewui.dll", L"virtualbox.dll",
        L"qtcorevbox4.dll", L"vboxvmm.dll", L"netredirect.dll",
        L"dbgview", L"devenv", L"x64dbg", L"x32dbg", L"cheatengine",
        L"ida64", L"ida32", L"ghidra", L"windbg", L"ollydbg",
        L"scylla", L"processhacker", L"systeminformer", L"reclass",
        L"hxd", L"dbk64", L"dbgv.sys", L"procmon23.sys"
    };
    ULONG i;
    if (!Name) return FALSE;
    for (i = 0; i < RTL_NUMBER_OF(names); i++) {
        if (EgContainsIW(Name, names[i])) return TRUE;
    }
    return FALSE;
}

static VOID EgImageNotify(PUNICODE_STRING FullImageName, HANDLE ProcessId, PIMAGE_INFO ImageInfo) {
    WCHAR full[260];
    WCHAR baseName[128];
    ULONG chars;
    if (!FullImageName || !FullImageName->Buffer || FullImageName->Length == 0) return;
    chars = FullImageName->Length / sizeof(WCHAR);
    if (chars >= 259) chars = 259;
    RtlZeroMemory(full, sizeof(full));
    RtlCopyMemory(full, FullImageName->Buffer, chars * sizeof(WCHAR));
    full[chars] = 0;
    EgBaseNameW(full, baseName, RTL_NUMBER_OF(baseName));
    if (EgIsScreenCaptureModuleName(baseName)) {
        EgCaptureRecordEvent((ULONG)(ULONG_PTR)ProcessId, EAC_CAPTURE_KIND_MODULE, baseName);
    }
    if (EgIsDwmDxgiModuleName(baseName)) {
        EgRecordDwmDxgiEvent((ULONG)(ULONG_PTR)ProcessId,
                             (ImageInfo && (ImageInfo->ImageSize == 0)) ? 1u : 0u,
                             (ULONG64)(ULONG_PTR)(ImageInfo ? ImageInfo->ImageBase : NULL),
                             (ULONG)(ImageInfo ? ImageInfo->ImageSize : 0),
                             baseName, full);
    }
    if (!ImageInfo) return;
    if ((ULONG)(ULONG_PTR)ProcessId == 0) {
        if (EgSuspiciousImageName(baseName)) {
            EgRecordImageEvent(0, 1, (ULONG64)(ULONG_PTR)ImageInfo->ImageBase,
                               (ULONG)ImageInfo->ImageSize, baseName);
        }
    } else {
        if (EgSuspiciousImageName(baseName)) {
            EgRecordImageEvent((ULONG)(ULONG_PTR)ProcessId, 0,
                               (ULONG64)(ULONG_PTR)ImageInfo->ImageBase,
                               (ULONG)ImageInfo->ImageSize, baseName);
        }
    }
}

VOID EgFlushDwmDxgiEvents(EG_REPORT *Report) {
    EG_DWM_DXGI_EVENT *copy;
    LONG count = 0;
    LONG i;
    if (!Report || !g_DwmDxgiLockInit) return;
    copy = EgTakeEventBatch(Report, g_DwmDxgiEvents, &g_DwmDxgiLock, &count);
    if (!copy) return;
    for (i = 0; i < count; i++) {
        BOOLEAN systemPath;
        WCHAR procName[260];
        procName[0] = 0;
        if (copy[i].Pid == 0) continue;
        systemPath = EgContainsIW(copy[i].Path, L"\\Windows\\System32\\") ||
                     EgContainsIW(copy[i].Path, L"\\Windows\\WinSxS\\") ||
                     EgContainsIW(copy[i].Path, L"\\SystemRoot\\System32\\");
        if (!systemPath) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"DWM/DXGI module %s loaded from non-system path %s (PID %u base=0x%I64x)",
                copy[i].Name, copy[i].Path, copy[i].Pid,
                (unsigned long long)copy[i].Base);
            EgAddFinding(Report, EacFindingDwmDxgiModule, EacSeverityMedium,
                         copy[i].Pid, 0, 0, (ULONG_PTR)copy[i].Base,
                         copy[i].Name, detail);
            continue;
        }
        if (EgContainsIW(copy[i].Name, L"dwmcore") || EgContainsIW(copy[i].Name, L"dcomp")) {
            PEPROCESS proc = NULL;
            if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)copy[i].Pid, &proc))) {
                EgGetProcessName(proc, procName, RTL_NUMBER_OF(procName));
                ObDereferenceObject(proc);
            }
            if (procName[0] &&
                !EgContainsIW(procName, L"dwm") && !EgContainsIW(procName, L"winlogon")) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"DWM component %s loaded into unexpected process %s (PID %u)",
                    copy[i].Name, procName, copy[i].Pid);
                EgAddFinding(Report, EacFindingDwmDxgiModule, EacSeverityMedium,
                             copy[i].Pid, 0, 0, (ULONG_PTR)copy[i].Base,
                             copy[i].Name, detail);
            }
        }
    }
    EgFree(copy);
}

// Only a status returned by the actual remove routine can confirm absence.
// A missing function pointer leaves the registration and its dependencies live.
static BOOLEAN EgNotifyRemoved(NTSTATUS Status) {
    return Status == STATUS_SUCCESS || Status == STATUS_PROCEDURE_NOT_FOUND ||
           Status == STATUS_NOT_FOUND;
}

NTSTATUS EgInitThreadImageMonitor(VOID) {
    NTSTATUS st;
    BOOLEAN threadAdded = FALSE;
    if (!g_ThreadLockInit) {
        KeInitializeSpinLock(&g_ThreadLock);
        g_ThreadLockInit = TRUE;
    }
    if (!g_ImageLockInit) {
        KeInitializeSpinLock(&g_ImageLock);
        g_ImageLockInit = TRUE;
    }
    if (!g_DwmDxgiLockInit) {
        KeInitializeSpinLock(&g_DwmDxgiLock);
        g_DwmDxgiLockInit = TRUE;
    }
    if (!EgThreadTreeInit()) return STATUS_DEVICE_BUSY;
    // A retry cannot overwrite a working unregister routine with NULL.
    if (!g_pSetThreadNotify)
        g_pSetThreadNotify = (PFN_PsSetCreateThreadNotifyRoutine)
            EgResolveRoutine(L"PsSetCreateThreadNotifyRoutine");
    if (!g_pRemoveThreadNotify)
        g_pRemoveThreadNotify = (PFN_PsRemoveCreateThreadNotifyRoutine)
            EgResolveRoutine(L"PsRemoveCreateThreadNotifyRoutine");
    if (!g_pSetImageNotify)
        g_pSetImageNotify = (PFN_PsSetLoadImageNotifyRoutine)
            EgResolveRoutine(L"PsSetLoadImageNotifyRoutine");
    if (!g_pRemoveImageNotify)
        g_pRemoveImageNotify = (PFN_PsRemoveLoadImageNotifyRoutine)
            EgResolveRoutine(L"PsRemoveLoadImageNotifyRoutine");
    if (!g_pSetThreadNotify || !g_pRemoveThreadNotify ||
        !g_pSetImageNotify || !g_pRemoveImageNotify) {
        if (!g_ThreadRegistered) EgThreadTreeCleanup();
        return STATUS_PROCEDURE_NOT_FOUND;
    }
    if (!g_ThreadRegistered) {
        st = g_pSetThreadNotify(EgThreadNotify);
        if (!NT_SUCCESS(st)) {
            EgThreadTreeCleanup();
            return st;
        }
        g_ThreadRegistered = TRUE;
        g_CleanupState.ThreadNotify = EgResourceActive;
        threadAdded = TRUE;
    }
    if (!g_ImageRegistered) {
        st = g_pSetImageNotify(EgImageNotify);
        if (!NT_SUCCESS(st)) {
            if (threadAdded) {
                NTSTATUS removeStatus = g_pRemoveThreadNotify(EgThreadNotify);
                if (EgNotifyRemoved(removeStatus)) {
                    g_ThreadRegistered = FALSE;
                    g_CleanupState.ThreadNotify = EgResourceReleased;
                } else {
                    g_CleanupState.ThreadNotify = EgResourcePending;
                    EgLogCleanupFailure("PsRemoveCreateThreadNotifyRoutine(rollback)", removeStatus);
                }
            }
            if (!g_ThreadRegistered) EgThreadTreeCleanup();
            return st;
        }
        g_ImageRegistered = TRUE;
        g_CleanupState.ImageNotify = EgResourceActive;
    }
    EgThreadTreeRefresh();
    return STATUS_SUCCESS;
}

NTSTATUS EgUnregisterThreadImageMonitor(VOID) {
    NTSTATUS st;
    NTSTATUS firstFailure = STATUS_SUCCESS;
    if (g_ThreadRegistered) {
        if (!g_pRemoveThreadNotify) {
            g_CleanupState.ThreadNotify = EgResourcePending;
            EgLogCleanupFailure("PsRemoveCreateThreadNotifyRoutine: no routine", STATUS_PROCEDURE_NOT_FOUND);
            if (NT_SUCCESS(firstFailure)) firstFailure = STATUS_PROCEDURE_NOT_FOUND;
        } else {
            st = g_pRemoveThreadNotify(EgThreadNotify);
            if (EgNotifyRemoved(st)) {
                g_ThreadRegistered = FALSE;
                g_CleanupState.ThreadNotify = EgResourceReleased;
            } else {
                g_CleanupState.ThreadNotify = EgResourcePending;
                EgLogCleanupFailure("PsRemoveCreateThreadNotifyRoutine", st);
                if (NT_SUCCESS(firstFailure)) firstFailure = NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
            }
        }
    }
    if (g_ImageRegistered) {
        if (!g_pRemoveImageNotify) {
            g_CleanupState.ImageNotify = EgResourcePending;
            EgLogCleanupFailure("PsRemoveLoadImageNotifyRoutine: no routine", STATUS_PROCEDURE_NOT_FOUND);
            if (NT_SUCCESS(firstFailure)) firstFailure = STATUS_PROCEDURE_NOT_FOUND;
        } else {
            st = g_pRemoveImageNotify(EgImageNotify);
            if (EgNotifyRemoved(st)) {
                g_ImageRegistered = FALSE;
                g_CleanupState.ImageNotify = EgResourceReleased;
            } else {
                g_CleanupState.ImageNotify = EgResourcePending;
                EgLogCleanupFailure("PsRemoveLoadImageNotifyRoutine", st);
                if (NT_SUCCESS(firstFailure)) firstFailure = NT_SUCCESS(st) ? STATUS_UNSUCCESSFUL : st;
            }
        }
    }
    if (!g_ThreadRegistered) EgThreadTreeCleanup();
    return firstFailure;
}

VOID EgFlushThreadEvents(EG_REPORT *Report) {
    EG_THREAD_EVENT *copy;
    LONG count = 0;
    LONG i;
    if (!Report || !g_ThreadLockInit) return;
    copy = EgTakeEventBatch(Report, g_ThreadEvents, &g_ThreadLock, &count);
    if (!copy) return;
    for (i = 0; i < count; i++) {
        WCHAR detail[EAC_DETAIL_CHARS];
        WCHAR label[64];
        RtlStringCchPrintfW(label, RTL_NUMBER_OF(label), L"Remote thread %u", copy[i].Tid);
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"external process %u created thread %u in protected PID %u; Win32StartAddress=0x%I64x",
            copy[i].CreatorPid, copy[i].Tid, copy[i].Pid, copy[i].Start);
        EgAddFinding(Report, EacFindingRemoteThread, EacSeverityHigh,
                     copy[i].Pid, copy[i].Tid, copy[i].CreatorPid, copy[i].Start, label, detail);
    }
    EgFree(copy);
}

VOID EgFlushImageEvents(EG_REPORT *Report) {
    EG_IMAGE_EVENT *copy;
    LONG count = 0;
    LONG i;
    if (!Report || !g_ImageLockInit) return;
    copy = EgTakeEventBatch(Report, g_ImageEvents, &g_ImageLock, &count);
    if (!copy) return;
    for (i = 0; i < count; i++) {
        WCHAR detail[EAC_DETAIL_CHARS];
        if (copy[i].Kernel) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"kernel image load notify: suspicious driver %s base=0x%I64x size=0x%x",
                copy[i].Name, copy[i].Base, copy[i].Size);
            EgAddFinding(Report, EacFindingSuspiciousDriver, EacSeverityHigh, 0, 0, 0,
                         copy[i].Base, copy[i].Name, detail);
        } else {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"image load notify: suspicious image %s loaded in PID %u base=0x%I64x size=0x%x",
                copy[i].Name, copy[i].Pid, copy[i].Base, copy[i].Size);
            EgAddFinding(Report, EacFindingSuspiciousImage, EacSeverityHigh,
                         copy[i].Pid, 0, 0, copy[i].Base, copy[i].Name, detail);
        }
    }
    EgFree(copy);
}

// ---------------- ObRegisterCallbacks handle stripping (BE-inspired) ----------------
static PVOID g_ObRegistration = NULL;
static UNICODE_STRING g_ObAltitude;

static OB_PREOP_CALLBACK_STATUS EgObPreOperation(PVOID RegistrationContext,
                                                 POB_PRE_OPERATION_INFORMATION Info) {
    ACCESS_MASK *mask = NULL;
    ACCESS_MASK strip = 0;
    ULONG caller;
    UNREFERENCED_PARAMETER(RegistrationContext);
    if (!Info) return OB_PREOP_SUCCESS;
    if ((ULONG)InterlockedCompareExchange((volatile LONG *)&g_ProtectedPid, 0, 0) == 0)
        return OB_PREOP_SUCCESS;
    if (Info->KernelHandle) return OB_PREOP_SUCCESS;
    if (Info->ObjectType == *PsProcessType) {
        PEPROCESS p = (PEPROCESS)Info->Object;
        if ((ULONG)(ULONG_PTR)PsGetProcessId(p) !=
            (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ProtectedPid, 0, 0))
            return OB_PREOP_SUCCESS;
        strip = PROCESS_VM_READ | PROCESS_VM_WRITE | PROCESS_VM_OPERATION |
                PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME |
                PROCESS_TERMINATE | PROCESS_SET_INFORMATION;
    } else if (Info->ObjectType == *PsThreadType) {
        PETHREAD t = (PETHREAD)Info->Object;
        PEPROCESS p = PsGetThreadProcess(t);
        if (!p || (ULONG)(ULONG_PTR)PsGetProcessId(p) !=
            (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ProtectedPid, 0, 0))
            return OB_PREOP_SUCCESS;
        strip = THREAD_SET_CONTEXT | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME |
                THREAD_TERMINATE | THREAD_SET_INFORMATION;
    } else {
        return OB_PREOP_SUCCESS;
    }
    caller = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    if (caller == 4 ||
        caller == (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ProtectedPid, 0, 0) ||
        caller == (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ClientPid, 0, 0))
        return OB_PREOP_SUCCESS;
    if (Info->Operation == OB_OPERATION_HANDLE_CREATE)
        mask = &Info->Parameters->CreateHandleInformation.DesiredAccess;
    else if (Info->Operation == OB_OPERATION_HANDLE_DUPLICATE)
        mask = &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
    if (mask && strip) *mask &= ~strip;
    return OB_PREOP_SUCCESS;
}

NTSTATUS EgInitObCallbacks(VOID) {
    OB_CALLBACK_REGISTRATION reg;
    static OB_OPERATION_REGISTRATION ops[2];
    PVOID registration = NULL;
    NTSTATUS st;
    if (g_ObRegistration) return STATUS_SUCCESS;
    RtlInitUnicodeString(&g_ObAltitude, L"389000");
    RtlZeroMemory(ops, sizeof(ops));
    ops[0].ObjectType = PsProcessType;
    ops[0].Operations = (OB_OPERATION)(OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE);
    ops[0].PreOperation = EgObPreOperation;
    ops[0].PostOperation = NULL;
    ops[1].ObjectType = PsThreadType;
    ops[1].Operations = (OB_OPERATION)(OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE);
    ops[1].PreOperation = EgObPreOperation;
    ops[1].PostOperation = NULL;
    RtlZeroMemory(&reg, sizeof(reg));
    reg.Version = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 2;
    reg.Altitude = g_ObAltitude;
    reg.RegistrationContext = NULL;
    reg.OperationRegistration = ops;
    st = ObRegisterCallbacks(&reg, &registration);
    if (NT_SUCCESS(st)) {
        g_ObRegistration = registration;
        g_CleanupState.ObCallbacks = EgResourceActive;
    }
    return st;
}

NTSTATUS EgUnregisterObCallbacks(VOID) {
    PVOID registration = g_ObRegistration;
    if (registration) {
        g_ObRegistration = NULL;
        ObUnRegisterCallbacks(registration);
        g_CleanupState.ObCallbacks = EgResourceReleased;
    }
    return STATUS_SUCCESS;
}


// ===================== eg_registry.c =====================

typedef struct _EG_REG_EVENT {
    ULONG Op;
    ULONG Pid;
    ULONG Blocked;
    ULONG Reserved;
    WCHAR Key[160];
    WCHAR Value[64];
} EG_REG_EVENT;

static EG_EVENT_RING<EG_REG_EVENT, 64> g_RegEvents;
static KSPIN_LOCK g_RegLock;
static BOOLEAN g_RegLockInit = FALSE;
static LARGE_INTEGER g_RegCookie;
static BOOLEAN g_RegRegistered = FALSE;

// The only per-object state needed is "observed on a service operation".
// The marker has driver lifetime. Concurrent first notifications can install
// the same address, with no per-key allocation or retired pointer to free.
struct EG_REG_OBSERVATIONS {
    volatile LONG64 Attached;
    volatile LONG64 Reused;
    volatile LONG64 Failed;
    volatile LONG64 Cleaned;
};
static EG_REG_OBSERVATIONS g_RegObservations;

static VOID EgObserveRegistryObject(PVOID Object, PVOID ObjectContext) {
    if (ObjectContext == &g_RegObservations) {
        InterlockedIncrement64(&g_RegObservations.Reused);
        return;
    }
    // Never dereference or overwrite an unrecognized context.
    if (ObjectContext) return;
    PVOID old = NULL;
    NTSTATUS st = CmSetCallbackObjectContext(Object, &g_RegCookie, &g_RegObservations, &old);
    if (!NT_SUCCESS(st)) InterlockedIncrement64(&g_RegObservations.Failed);
    else if (!old) InterlockedIncrement64(&g_RegObservations.Attached);
    else if (old == &g_RegObservations) InterlockedIncrement64(&g_RegObservations.Reused);
}

// Consume one ASCII registry path component, requiring an exact boundary.
static BOOLEAN EgTakeRegComponent(const WCHAR **Cursor, const WCHAR *Name) {
    const WCHAR *p = *Cursor;
    while (*Name) {
        if (!*p || EgLowW(*p) != EgLowW(*Name)) return FALSE;
        ++p;
        ++Name;
    }
    if (*p && *p != L'\\') return FALSE;
    *Cursor = *p ? p + 1 : p;
    return TRUE;
}

static BOOLEAN EgRegistryServicePath(const WCHAR *Path, BOOLEAN *OwnService) {
    *OwnService = FALSE;
    if (!Path || *Path != L'\\') return FALSE;
    const WCHAR *p = Path + 1;
    if (!EgTakeRegComponent(&p, L"Registry") || !EgTakeRegComponent(&p, L"Machine") ||
        !EgTakeRegComponent(&p, L"System")) return FALSE;
    if (!EgTakeRegComponent(&p, L"CurrentControlSet")) {
        const WCHAR *prefix = L"ControlSet";
        while (*prefix) {
            if (EgLowW(*p) != EgLowW(*prefix)) return FALSE;
            ++p;
            ++prefix;
        }
        for (ULONG i = 0; i < 3; ++i, ++p) {
            if (*p < L'0' || *p > L'9') return FALSE;
        }
        if (*p != L'\\') return FALSE;
        ++p;
    }
    if (!EgTakeRegComponent(&p, L"Services")) return FALSE;
    *OwnService = EgTakeRegComponent(&p, L"EacGuard");
    return TRUE;
}

static VOID EgRecordRegEvent(ULONG Op, ULONG Pid, ULONG Blocked,
                             const WCHAR *Key, const WCHAR *Value) {
    KIRQL oldIrql;
    ULONG idx;
    if (!g_RegLockInit) return;
    KeAcquireSpinLock(&g_RegLock, &oldIrql);
    idx = g_RegEvents.Append();
    RtlZeroMemory(&g_RegEvents[idx], sizeof(EG_REG_EVENT));
    g_RegEvents[idx].Op = Op;
    g_RegEvents[idx].Pid = Pid;
    g_RegEvents[idx].Blocked = Blocked;
    if (Key) RtlStringCchCopyW(g_RegEvents[idx].Key, 160, Key);
    if (Value) RtlStringCchCopyW(g_RegEvents[idx].Value, 64, Value);
    KeReleaseSpinLock(&g_RegLock, oldIrql);
}

static VOID EgCopyUnicodeLocal(const UNICODE_STRING *Us, WCHAR *Out, ULONG OutChars) {
    ULONG chars;
    if (!Out || OutChars == 0) return;
    Out[0] = 0;
    if (!Us || !Us->Buffer || Us->Length == 0) return;
    chars = Us->Length / sizeof(WCHAR);
    if (chars >= OutChars) chars = OutChars - 1;
    RtlCopyMemory(Out, Us->Buffer, chars * sizeof(WCHAR));
    Out[chars] = 0;
}

static NTSTATUS EgRegistryCallback(PVOID CallbackContext, PVOID Argument1, PVOID Argument2) {
    REG_NOTIFY_CLASS op = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PVOID object = NULL;
    PVOID objectContext = NULL;
    PCUNICODE_STRING valueName = NULL;
    WCHAR keyBuf[160];
    WCHAR valBuf[64];
    PCUNICODE_STRING keyName = NULL;
    NTSTATUS st;
    ULONG callerPid;
    BOOLEAN isOurService = FALSE;
    BOOLEAN allowed;
    BOOLEAN blocked = FALSE;
    ULONG opCode = 0;
    UNREFERENCED_PARAMETER(CallbackContext);

    if (!Argument2) return STATUS_SUCCESS;
    if (op == RegNtCallbackObjectContextCleanup) {
        // This notification can arrive during CmUnRegisterCallback. Object
        // is no longer a valid key to query. Only inspect the marker identity.
        const REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION *cleanup =
            (const REG_CALLBACK_CONTEXT_CLEANUP_INFORMATION *)Argument2;
        if (cleanup->ObjectContext == &g_RegObservations)
            InterlockedIncrement64(&g_RegObservations.Cleaned);
        return STATUS_SUCCESS;
    }
    if (!EgGateOpen()) return STATUS_SUCCESS;

    switch (op) {
    case RegNtPreSetValueKey: {
        PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        object = info->Object;
        objectContext = info->ObjectContext;
        valueName = info->ValueName;
        opCode = 1;
        break;
    }
    case RegNtPreDeleteValueKey: {
        PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        object = info->Object;
        objectContext = info->ObjectContext;
        valueName = info->ValueName;
        opCode = 2;
        break;
    }
    case RegNtPreDeleteKey: {
        PREG_DELETE_KEY_INFORMATION info = (PREG_DELETE_KEY_INFORMATION)Argument2;
        object = info->Object;
        objectContext = info->ObjectContext;
        opCode = 3;
        break;
    }
    case RegNtPreRenameKey: {
        PREG_RENAME_KEY_INFORMATION info = (PREG_RENAME_KEY_INFORMATION)Argument2;
        object = info->Object;
        objectContext = info->ObjectContext;
        opCode = 4;
        break;
    }
    default:
        return STATUS_SUCCESS;
    }
    if (!object) return STATUS_SUCCESS;

    // The context is never a key pointer or an authorization decision. A key
    // or its parent may have been renamed since the previous notification.
    st = CmCallbackGetKeyObjectIDEx(&g_RegCookie, object, NULL, &keyName, 0);
    if (!NT_SUCCESS(st) || !keyName) return STATUS_SUCCESS;
    EgCopyUnicodeLocal(keyName, keyBuf, RTL_NUMBER_OF(keyBuf));
    CmCallbackReleaseKeyObjectIDEx(keyName);
    if (!EgRegistryServicePath(keyBuf, &isOurService)) return STATUS_SUCCESS;
    EgObserveRegistryObject(object, objectContext);
    EgCopyUnicodeLocal(valueName, valBuf, RTL_NUMBER_OF(valBuf));
    callerPid = (ULONG)(ULONG_PTR)PsGetCurrentProcessId();
    {
        WCHAR imageName[64];
        EgGetProcessName(PsGetCurrentProcess(), imageName, RTL_NUMBER_OF(imageName));
        allowed = (callerPid == 4) ||
                  (callerPid == (ULONG)InterlockedCompareExchange((volatile LONG *)&g_ClientPid, 0, 0)) ||
                  EgEqualsIW(imageName, L"services.exe");
    }
    if (isOurService && !allowed) blocked = TRUE;

    EgRecordRegEvent(opCode, callerPid, blocked ? 1u : 0u, keyBuf, valBuf);
    if (blocked) return STATUS_ACCESS_DENIED;
    return STATUS_SUCCESS;
}

NTSTATUS EgInitRegistryMonitor(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING altitude;
    NTSTATUS st;
    if (g_RegRegistered) return STATUS_SUCCESS;
    if (!g_RegLockInit) {
        KeInitializeSpinLock(&g_RegLock);
        g_RegLockInit = TRUE;
    }
    RtlInitUnicodeString(&altitude, L"389100");
    st = CmRegisterCallbackEx(EgRegistryCallback, &altitude, DriverObject, NULL,
                              &g_RegCookie, NULL);
    if (NT_SUCCESS(st)) {
        g_RegRegistered = TRUE;
        g_CleanupState.RegistryCallback = EgResourceActive;
    } else {
        g_RegCookie.QuadPart = 0;
    }
    return st;
}

NTSTATUS EgUnregisterRegistryMonitor(VOID) {
    NTSTATUS st;
    if (!g_RegRegistered) return STATUS_SUCCESS;
    st = CmUnRegisterCallback(g_RegCookie);
    if (NT_SUCCESS(st) || st == STATUS_NOT_FOUND) {
        g_RegRegistered = FALSE;
        g_RegCookie.QuadPart = 0;
        g_CleanupState.RegistryCallback = EgResourceReleased;
        return STATUS_SUCCESS;
    }
    g_CleanupState.RegistryCallback = EgResourcePending;
    EgLogCleanupFailure("CmUnRegisterCallback", st);
    return st;
}

VOID EgFlushRegistryEvents(EG_REPORT *Report) {
    EG_REG_EVENT *copy;
    LONG count = 0;
    LONG i;
    if (!Report || !g_RegLockInit) return;
    copy = EgTakeEventBatch(Report, g_RegEvents, &g_RegLock, &count);
    if (!copy) return;
    for (i = 0; i < count; i++) {
        WCHAR detail[EAC_DETAIL_CHARS];
        const WCHAR *opName = L"modify";
        if (copy[i].Op == 2) opName = L"delete-value";
        else if (copy[i].Op == 3) opName = L"delete-key";
        else if (copy[i].Op == 4) opName = L"rename";
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"registry %s on %s value=%s callerPID=%u%s",
            opName, copy[i].Key, copy[i].Value[0] ? copy[i].Value : L"(none)",
            copy[i].Pid, copy[i].Blocked ? L" [BLOCKED]" : L"");
        EgAddFinding(Report, EacFindingRegistryTamper,
                     copy[i].Blocked ? EacSeverityHigh : EacSeverityMedium,
                     copy[i].Pid, 0, copy[i].Op, 0,
                     copy[i].Key, detail);
    }
    EgFree(copy);
}


// ===================== eg_integrity.c =====================

// ---------------- SHA-256 ----------------
typedef struct _EG_SHA256_CTX {
    ULONG State[8];
    ULONG64 Total;
    UCHAR Buf[64];
    ULONG BufLen;
} EG_SHA256_CTX;

#define EG_ROTR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
#define EG_CH(x, y, z) (((x) & (y)) ^ (~(x) & (z)))
#define EG_MAJ(x, y, z) (((x) & (y)) ^ ((x) & (z)) ^ ((y) & (z)))
#define EG_BSIG0(x) (EG_ROTR32(x, 2) ^ EG_ROTR32(x, 13) ^ EG_ROTR32(x, 22))
#define EG_BSIG1(x) (EG_ROTR32(x, 6) ^ EG_ROTR32(x, 11) ^ EG_ROTR32(x, 25))
#define EG_SSIG0(x) (EG_ROTR32(x, 7) ^ EG_ROTR32(x, 18) ^ ((x) >> 3))
#define EG_SSIG1(x) (EG_ROTR32(x, 17) ^ EG_ROTR32(x, 19) ^ ((x) >> 10))

static const ULONG g_Sha256K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

static VOID EgSha256Transform(EG_SHA256_CTX *Ctx, const UCHAR *Block) {
    ULONG W[64];
    ULONG a, b, c, d, e, f, g, h;
    ULONG t1, t2;
    int i;
    for (i = 0; i < 16; i++) {
        W[i] = ((ULONG)Block[i * 4] << 24) | ((ULONG)Block[i * 4 + 1] << 16) |
               ((ULONG)Block[i * 4 + 2] << 8) | (ULONG)Block[i * 4 + 3];
    }
    for (i = 16; i < 64; i++)
        W[i] = EG_SSIG1(W[i - 2]) + W[i - 7] + EG_SSIG0(W[i - 15]) + W[i - 16];
    a = Ctx->State[0]; b = Ctx->State[1]; c = Ctx->State[2]; d = Ctx->State[3];
    e = Ctx->State[4]; f = Ctx->State[5]; g = Ctx->State[6]; h = Ctx->State[7];
    for (i = 0; i < 64; i++) {
        t1 = h + EG_BSIG1(e) + EG_CH(e, f, g) + g_Sha256K[i] + W[i];
        t2 = EG_BSIG0(a) + EG_MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    Ctx->State[0] += a; Ctx->State[1] += b; Ctx->State[2] += c; Ctx->State[3] += d;
    Ctx->State[4] += e; Ctx->State[5] += f; Ctx->State[6] += g; Ctx->State[7] += h;
}

static VOID EgSha256Init(EG_SHA256_CTX *Ctx) {
    Ctx->State[0] = 0x6a09e667; Ctx->State[1] = 0xbb67ae85;
    Ctx->State[2] = 0x3c6ef372; Ctx->State[3] = 0xa54ff53a;
    Ctx->State[4] = 0x510e527f; Ctx->State[5] = 0x9b05688c;
    Ctx->State[6] = 0x1f83d9ab; Ctx->State[7] = 0x5be0cd19;
    Ctx->Total = 0;
    Ctx->BufLen = 0;
}

static VOID EgSha256Update(EG_SHA256_CTX *Ctx, const VOID *Data, SIZE_T Len) {
    const UCHAR *p = (const UCHAR *)Data;
    Ctx->Total += Len;
    while (Len > 0) {
        ULONG space = 64 - Ctx->BufLen;
        ULONG take = (Len < space) ? (ULONG)Len : space;
        RtlCopyMemory(Ctx->Buf + Ctx->BufLen, p, take);
        Ctx->BufLen += take;
        p += take;
        Len -= take;
        if (Ctx->BufLen == 64) {
            EgSha256Transform(Ctx, Ctx->Buf);
            Ctx->BufLen = 0;
        }
    }
}

static VOID EgSha256Final(EG_SHA256_CTX *Ctx, UCHAR Out[32]) {
    ULONG64 bits = Ctx->Total * 8;
    UCHAR pad[72];
    ULONG padLen;
    int i;
    RtlZeroMemory(pad, sizeof(pad));
    pad[0] = 0x80;
    padLen = (Ctx->BufLen < 56) ? (56 - Ctx->BufLen) : (120 - Ctx->BufLen);
    for (i = 0; i < 8; i++) pad[padLen + i] = (UCHAR)(bits >> (56 - 8 * i));
    EgSha256Update(Ctx, pad, padLen + 8);
    for (i = 0; i < 8; i++) {
        Out[i * 4] = (UCHAR)(Ctx->State[i] >> 24);
        Out[i * 4 + 1] = (UCHAR)(Ctx->State[i] >> 16);
        Out[i * 4 + 2] = (UCHAR)(Ctx->State[i] >> 8);
        Out[i * 4 + 3] = (UCHAR)(Ctx->State[i]);
    }
}

static VOID EgSha256Buffer(const VOID *Data, SIZE_T Len, UCHAR Out[32]) {
    EG_SHA256_CTX ctx;
    EgSha256Init(&ctx);
    EgSha256Update(&ctx, Data, Len);
    EgSha256Final(&ctx, Out);
}

static BOOLEAN EgHashLoadedText(const UCHAR *Source, ULONG Length, UCHAR Out[32]) {
    EG_SHA256_CTX ctx;
    PUCHAR block = (PUCHAR)EgAlloc(PAGE_SIZE, EG_TAG_TEMP);
    if (!block) return FALSE;
    EgSha256Init(&ctx);
    while (Length) {
        ULONG chunk = Length < PAGE_SIZE ? Length : PAGE_SIZE;
        if (!EgCopyModuleBytes(block, Source, chunk)) {
            EgFree(block);
            return FALSE;
        }
        EgSha256Update(&ctx, block, chunk);
        Source += chunk;
        Length -= chunk;
    }
    EgSha256Final(&ctx, Out);
    EgFree(block);
    return TRUE;
}

static VOID EgHexPrint(const UCHAR *Hash, WCHAR *Out, ULONG OutChars) {
    static const WCHAR hex[] = L"0123456789abcdef";
    ULONG i;
    if (!Out || OutChars < 65) return;
    for (i = 0; i < 32; i++) {
        Out[i * 2] = hex[Hash[i] >> 4];
        Out[i * 2 + 1] = hex[Hash[i] & 0xF];
    }
    Out[64] = 0;
}

// ---------------- self image ----------------
typedef enum _EG_SELF_DISK_READ_RESULT {
    EgSelfDiskReadOk = 0,
    EgSelfDiskReadHeaderFailed,
    EgSelfDiskReadNoTextSection,
    EgSelfDiskReadSectionFailed
} EG_SELF_DISK_READ_RESULT;

typedef enum _EG_SELF_BASELINE_STATE {
    EgSelfBaselineUnchecked = 0,
    EgSelfBaselineOk,
    EgSelfBaselineNoPath,
    EgSelfBaselineHeaderFailed,
    EgSelfBaselineNoTextSection,
    EgSelfBaselineVersionUnknown
} EG_SELF_BASELINE_STATE;

typedef enum _EG_SELF_CHECK_STATE {
    EgSelfCheckUnchecked = 0,
    EgSelfCheckConsistent,
    EgSelfCheckMismatch,
    EgSelfCheckReadFailed,
    EgSelfCheckVersionChanged,
    EgSelfCheckNoBaseline,
    EgSelfCheckVersionUnknown
} EG_SELF_CHECK_STATE;

static PVOID g_SelfBase = NULL;
static ULONG g_SelfSize = 0;
static WCHAR g_SelfPath[260];
static WCHAR g_SelfNtPath[300];
static BOOLEAN g_SelfInit = FALSE;
static PVOID g_SelfTextVa = NULL;
static ULONG g_SelfTextLen = 0;
static ULONG g_SelfTextRva = 0;
static UCHAR g_SelfMemHash[32];
static UCHAR g_SelfDiskHash[32];
static ULONG g_SelfDiskTimeDateStamp = 0;
static ULONG g_SelfDiskSizeOfImage = 0;
static volatile LONG g_SelfBaselineState = EgSelfBaselineUnchecked;
static volatile LONG g_SelfCheckState = EgSelfCheckUnchecked;
static volatile LONG g_SelfCheckCompleted = 0;
static volatile LONG g_SelfResultValid = 0;
static volatile LONG g_SelfEnvironmentSkipped = 0;
static volatile LONG g_SelfOverallResult = EAC_SELF_RESULT_NOT_CHECKED;
static volatile LONG g_SelfMemoryState = EAC_SELF_MEM_UNCHECKED;
static volatile LONG g_SelfPhysicalState = EAC_SELF_PHYS_UNCHECKED;
static ULONGLONG g_SelfLastCheckTime = 0;

VOID EgResetSelfIntegrityState(VOID) {
    g_SelfBase = NULL;
    g_SelfSize = 0;
    g_SelfPath[0] = 0;
    g_SelfNtPath[0] = 0;
    g_SelfInit = FALSE;
    g_SelfTextVa = NULL;
    g_SelfTextLen = 0;
    g_SelfTextRva = 0;
    g_SelfDiskTimeDateStamp = 0;
    g_SelfDiskSizeOfImage = 0;
    {
        KIRQL oldIrql;
        KeAcquireSpinLock(&g_SelfStatusLock, &oldIrql);
        InterlockedExchange(&g_SelfBaselineState, EgSelfBaselineUnchecked);
        InterlockedExchange(&g_SelfCheckState, EgSelfCheckUnchecked);
        InterlockedExchange(&g_SelfCheckCompleted, 0);
        InterlockedExchange(&g_SelfResultValid, 0);
        InterlockedExchange(&g_SelfEnvironmentSkipped, 0);
        InterlockedExchange(&g_SelfOverallResult, EAC_SELF_RESULT_NOT_CHECKED);
        InterlockedExchange(&g_SelfMemoryState, EAC_SELF_MEM_UNCHECKED);
        InterlockedExchange(&g_SelfPhysicalState, EAC_SELF_PHYS_UNCHECKED);
        g_SelfLastCheckTime = 0;
        KeReleaseSpinLock(&g_SelfStatusLock, oldIrql);
    }
    RtlZeroMemory(g_SelfMemHash, sizeof(g_SelfMemHash));
    RtlZeroMemory(g_SelfDiskHash, sizeof(g_SelfDiskHash));
}

static VOID EgGetSelfIntegrityStatus(EG_SELF_STATUS_SNAPSHOT *Out) {
    KIRQL oldIrql;
    if (!Out) return;
    KeAcquireSpinLock(&g_SelfStatusLock, &oldIrql);
    Out->CheckCompleted = (ULONG)InterlockedCompareExchange(&g_SelfCheckCompleted, 0, 0);
    Out->ResultValid = (ULONG)InterlockedCompareExchange(&g_SelfResultValid, 0, 0);
    Out->EnvironmentSkipped = (ULONG)InterlockedCompareExchange(&g_SelfEnvironmentSkipped, 0, 0);
    Out->OverallResult = (ULONG)InterlockedCompareExchange(&g_SelfOverallResult, 0, 0);
    Out->MemoryState = (ULONG)InterlockedCompareExchange(&g_SelfMemoryState, 0, 0);
    Out->PhysicalState = (ULONG)InterlockedCompareExchange(&g_SelfPhysicalState, 0, 0);
    Out->DiskState = (ULONG)InterlockedCompareExchange(&g_SelfCheckState, 0, 0);
    Out->BaselineState = (ULONG)InterlockedCompareExchange(&g_SelfBaselineState, 0, 0);
    Out->LastCheckTime = g_SelfLastCheckTime;
    KeReleaseSpinLock(&g_SelfStatusLock, oldIrql);
}

static BOOLEAN EgFindTextSectionMemory(PVOID Base, ULONG ImageSize,
                                       PVOID *OutVa, ULONG *OutLen, ULONG *OutRva) {
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_SECTION_HEADER *sec;
    ULONG i;
    if (!Base || ImageSize < sizeof(*dos) || !OutVa || !OutLen) return FALSE;
    dos = (IMAGE_DOS_HEADER *)Base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return FALSE;
    if (dos->e_lfanew < (LONG)sizeof(*dos) ||
        (SIZE_T)dos->e_lfanew + sizeof(*nt) > ImageSize) return FALSE;
    nt = (IMAGE_NT_HEADERS64 *)((PUCHAR)Base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return FALSE;
    SIZE_T first = (SIZE_T)dos->e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS64, OptionalHeader)
                   + nt->FileHeader.SizeOfOptionalHeader;
    if (first > ImageSize || nt->FileHeader.NumberOfSections >
        (ImageSize - first) / sizeof(*sec)) return FALSE;
    sec = (IMAGE_SECTION_HEADER *)((PUCHAR)Base + first);
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        if (RtlCompareMemory(sec->Name, ".text", 5) == 5) {
            ULONG len = sec->Misc.VirtualSize;
            if (sec->SizeOfRawData && sec->SizeOfRawData < len) len = sec->SizeOfRawData;
            if (len == 0) return FALSE;
            if (len > 16u * 1024u * 1024u) len = 16u * 1024u * 1024u;
            if (sec->VirtualAddress >= ImageSize || len > ImageSize - sec->VirtualAddress)
                return FALSE;
            *OutVa = (PVOID)((PUCHAR)Base + sec->VirtualAddress);
            *OutLen = len;
            if (OutRva) *OutRva = sec->VirtualAddress;
            return TRUE;
        }
    }
    return FALSE;
}

static EG_SELF_DISK_READ_RESULT EgHashSelfDiskSection(const WCHAR *NtPath, UCHAR Out[32],
    ULONG *OutTimeDateStamp, ULONG *OutSizeOfImage) {
    PUCHAR hdr;
    ULONG read = 0;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_SECTION_HEADER *sec;
    ULONG i;
    EG_SELF_DISK_READ_RESULT result = EgSelfDiskReadHeaderFailed;

    if (OutTimeDateStamp) *OutTimeDateStamp = 0;
    if (OutSizeOfImage) *OutSizeOfImage = 0;
    hdr = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
    if (!hdr) return EgSelfDiskReadHeaderFailed;
    if (!NT_SUCCESS(EgReadFileAll(NtPath, hdr, 0x1000, &read)) || read < 0x200) {
        result = EgSelfDiskReadHeaderFailed;
        goto cleanup;
    }
    dos = (IMAGE_DOS_HEADER *)hdr;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) goto cleanup;
    if ((ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > read) goto cleanup;
    nt = (IMAGE_NT_HEADERS64 *)(hdr + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) goto cleanup;
    if (OutTimeDateStamp) *OutTimeDateStamp = nt->FileHeader.TimeDateStamp;
    if (OutSizeOfImage) *OutSizeOfImage = nt->OptionalHeader.SizeOfImage;
    sec = IMAGE_FIRST_SECTION(nt);
    if ((ULONG64)((PUCHAR)sec - hdr) +
            (ULONG64)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > read) {
        result = EgSelfDiskReadHeaderFailed;
        goto cleanup;
    }
    result = EgSelfDiskReadNoTextSection;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        if (RtlCompareMemory(sec->Name, ".text", 5) == 5) {
            ULONG len = sec->Misc.VirtualSize;
            PVOID buf;
            if (sec->SizeOfRawData && sec->SizeOfRawData < len) len = sec->SizeOfRawData;
            if (len == 0) {
                result = EgSelfDiskReadNoTextSection;
                break;
            }
            if (len > 16u * 1024u * 1024u) len = 16u * 1024u * 1024u;
            buf = EgAlloc(len, EG_TAG_TEMP);
            if (!buf) {
                result = EgSelfDiskReadSectionFailed;
                break;
            }
            if (NT_SUCCESS(EgReadFileAtOffset(NtPath, sec->PointerToRawData, buf, len, &read)) &&
                read >= len) {
                EgSha256Buffer(buf, len, Out);
                result = EgSelfDiskReadOk;
            } else {
                result = EgSelfDiskReadSectionFailed;
            }
            EgFree(buf);
            break;
        }
    }
cleanup:
    EgFree(hdr);
    return result;
}

// Use the linker's own image base. The optional fallback only inspects the
// first page of this x64 image and does not depend on reserved driver fields.
extern "C" IMAGE_DOS_HEADER __ImageBase;
static ULONG EgSelfImageSize(VOID) {
    IMAGE_DOS_HEADER dos = {};
    IMAGE_NT_HEADERS64 nt = {};
    if (!EgCopyModuleBytes(&dos, &__ImageBase, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew < (LONG)sizeof(dos) ||
        (ULONG)dos.e_lfanew > PAGE_SIZE - sizeof(nt) ||
        !EgCopyModuleBytes(&nt, (const UCHAR *)&__ImageBase + dos.e_lfanew, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.FileHeader.SizeOfOptionalHeader < sizeof(nt.OptionalHeader) ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.SizeOfImage < PAGE_SIZE ||
        nt.OptionalHeader.SizeOfImage > 64u * 1024u * 1024u ||
        nt.OptionalHeader.SizeOfHeaders > nt.OptionalHeader.SizeOfImage) return 0;
    return nt.OptionalHeader.SizeOfImage;
}

NTSTATUS EgInitSelfIntegrity(PDRIVER_OBJECT DriverObject) {
    EG_KERNEL_MODULE_INFO *mods = NULL;
    ULONG count = 0, i;
    NTSTATUS st = STATUS_NOT_FOUND;
    if (!DriverObject) return STATUS_INVALID_PARAMETER;
    if (g_SelfInit) return STATUS_SUCCESS;
    EgResetSelfIntegrityState();
    if (NT_SUCCESS(EgGetKernelModules(&mods, &count))) {
        const ULONG_PTR start = (ULONG_PTR)&__ImageBase;
        for (i = 0; i < count; i++) {
            if (mods[i].Base == start && mods[i].Size >= PAGE_SIZE) {
                g_SelfBase = (PVOID)mods[i].Base;
                g_SelfSize = mods[i].Size;
                RtlStringCchCopyW(g_SelfPath, RTL_NUMBER_OF(g_SelfPath), mods[i].Path);
                st = STATUS_SUCCESS;
                break;
            }
        }
        EgFree(mods);
    }
    if (!g_SelfBase) {
        g_SelfSize = EgSelfImageSize();
        if (g_SelfSize) {
            g_SelfBase = &__ImageBase;
            st = STATUS_SUCCESS;
        }
    }
    if (!g_SelfBase) {
        EgResetSelfIntegrityState();
        return st;
    }
    if (!EgFindTextSectionMemory(g_SelfBase, g_SelfSize, &g_SelfTextVa, &g_SelfTextLen, &g_SelfTextRva)) {
        EgResetSelfIntegrityState();
        return STATUS_NOT_FOUND;
    }
    EgSha256Buffer(g_SelfTextVa, g_SelfTextLen, g_SelfMemHash);
    if (g_SelfPath[0]) {
        EgResolveDriverPath(g_SelfPath, g_SelfNtPath, RTL_NUMBER_OF(g_SelfNtPath));
    }
    if (g_SelfNtPath[0]) {
        ULONG stamp = 0, size = 0;
        EG_SELF_DISK_READ_RESULT dr = EgHashSelfDiskSection(g_SelfNtPath, g_SelfDiskHash,
                                                            &stamp, &size);
        if (dr == EgSelfDiskReadOk) {
            g_SelfDiskTimeDateStamp = stamp;
            g_SelfDiskSizeOfImage = size;
            InterlockedExchange(&g_SelfBaselineState,
                stamp != 0 ? EgSelfBaselineOk : EgSelfBaselineVersionUnknown);
        } else if (dr == EgSelfDiskReadNoTextSection) {
            InterlockedExchange(&g_SelfBaselineState, EgSelfBaselineNoTextSection);
        } else {
            InterlockedExchange(&g_SelfBaselineState, EgSelfBaselineHeaderFailed);
        }
    } else {
        InterlockedExchange(&g_SelfBaselineState, EgSelfBaselineNoPath);
    }
    g_SelfInit = TRUE;
    return STATUS_SUCCESS;
}

static BOOLEAN EgReadPhysicalPage(PHYSICAL_ADDRESS Pa, PVOID Buffer, ULONG Length) {
    MM_COPY_ADDRESS src;
    SIZE_T done = 0;
    if (KeGetCurrentIrql() > APC_LEVEL || !Buffer || Pa.QuadPart < 0 ||
        !Length || Length > PAGE_SIZE - BYTE_OFFSET(Pa.QuadPart)) return FALSE;
    src.PhysicalAddress = Pa;
    // Failure is inconclusive. Unlocked RAM is not an I/O mapping resource.
    return NT_SUCCESS(MmCopyMemory(Buffer, src, Length, MM_COPY_MEMORY_PHYSICAL, &done)) &&
           done == Length;
}

VOID EgCheckSelfIntegrity(EG_REPORT *Report) {
    UCHAR curHash[32];
    UCHAR curDiskHash[32];
    WCHAR detail[EAC_DETAIL_CHARS];
    WCHAR hx[72];
    ULONG pages, totalPages, i;
    BOOLEAN physDiff = FALSE;
    BOOLEAN critical = FALSE;
    BOOLEAN environmentSkip = FALSE;
    LONG memoryState = EAC_SELF_MEM_UNCHECKED;
    LONG physicalState = EAC_SELF_PHYS_UNCHECKED;
    LONG diskCheckState = EAC_SELF_DISK_UNCHECKED;
    LONG overall;
    LONG resultValid;
    PUCHAR pageBuf;
    LARGE_INTEGER now;
    KIRQL oldIrql;

    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report || !g_SelfInit) return;

    EgSha256Buffer(g_SelfTextVa, g_SelfTextLen, curHash);
    if (RtlCompareMemory(curHash, g_SelfMemHash, 32) != 32) {
        memoryState = EAC_SELF_MEM_MISMATCH;
        EgHexPrint(curHash, hx, RTL_NUMBER_OF(hx));
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"EacGuard.sys .text SHA-256 changed in memory: %s", hx);
        EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityHigh, 0, 0, 0,
                     (ULONG_PTR)g_SelfTextVa, L"EacGuard.sys", detail);
        critical = TRUE;
    } else {
        memoryState = EAC_SELF_MEM_CONSISTENT;
    }

    pageBuf = (PUCHAR)EgAlloc(PAGE_SIZE, EG_TAG_TEMP);
    if (pageBuf) {
        ULONG skippedPages = 0;
        ULONG leading = BYTE_OFFSET(g_SelfTextVa);
        totalPages = g_SelfTextLen ? (ULONG)(((SIZE_T)g_SelfTextLen + leading +
                                             PAGE_SIZE - 1) / PAGE_SIZE) : 0;
        pages = totalPages;
        if (pages > 1024) pages = 1024;
        if (totalPages > pages) skippedPages += (ULONG)(totalPages - pages);
        if (pages == 0) skippedPages++;
        for (i = 0; i < pages; i++) {
            ULONG offset = i ? i * PAGE_SIZE - leading : 0;
            ULONG bytes = g_SelfTextLen - offset;
            PUCHAR pageVa = (PUCHAR)g_SelfTextVa + offset;
            ULONG available = PAGE_SIZE - BYTE_OFFSET(pageVa);
            if (bytes > available) bytes = available;
            PHYSICAL_ADDRESS pa = MmGetPhysicalAddress(pageVa);
            if (pa.QuadPart == 0) {
                skippedPages++;
                continue;
            }
            if (!EgReadPhysicalPage(pa, pageBuf, bytes)) {
                skippedPages++;
                continue;
            }
            if (RtlCompareMemory(pageBuf, pageVa, bytes) != bytes) {
                physDiff = TRUE;
                break;
            }
        }
        EgFree(pageBuf);
        if (physDiff) {
            physicalState = EAC_SELF_PHYS_MISMATCH;
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"physical page backing EacGuard.sys .text differs from virtual memory (DMA/rootkit patch?)");
            EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityHigh, 0, 0, 0,
                         (ULONG_PTR)g_SelfTextVa, L"EacGuard.sys physical", detail);
            critical = TRUE;
        } else if (skippedPages != 0) {
            physicalState = EAC_SELF_PHYS_INCOMPLETE;
            environmentSkip = TRUE;
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"physical self-check incomplete: %u page(s) could not be read or were capped; not counted as passed",
                skippedPages);
            EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityLow, 0, 0, 0,
                         (ULONG_PTR)g_SelfTextVa, L"EacGuard.sys physical", detail);
        } else {
            physicalState = EAC_SELF_PHYS_CONSISTENT;
        }
    } else {
        physicalState = EAC_SELF_PHYS_INCOMPLETE;
        environmentSkip = TRUE;
        RtlStringCchCopyW(detail, RTL_NUMBER_OF(detail),
            L"physical self-check unavailable: page buffer allocation failed; not counted as passed");
        EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityLow, 0, 0, 0,
                     (ULONG_PTR)g_SelfTextVa, L"EacGuard.sys physical", detail);
    }

    {
        LONG baseline = InterlockedCompareExchange(&g_SelfBaselineState, 0, 0);
        LONG checkState = EgSelfCheckNoBaseline;
        if (baseline == EgSelfBaselineOk && g_SelfNtPath[0]) {
            ULONG stamp = 0, size = 0;
            EG_SELF_DISK_READ_RESULT dr = EgHashSelfDiskSection(g_SelfNtPath, curDiskHash,
                                                                &stamp, &size);
            if (dr != EgSelfDiskReadOk) {
                checkState = EgSelfCheckReadFailed;
                environmentSkip = TRUE;
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"EacGuard.sys on-disk self-check read failed (result %u); disk integrity not counted as passed",
                    (unsigned)dr);
                EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityLow, 0, 0, 0, 0,
                             L"EacGuard.sys disk", detail);
            } else if (stamp != g_SelfDiskTimeDateStamp || size != g_SelfDiskSizeOfImage) {
                checkState = EgSelfCheckVersionChanged;
                environmentSkip = TRUE;
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"on-disk EacGuard.sys version differs from loaded baseline (timestamp %08X vs %08X, image size %u vs %u); disk .text comparison skipped, not treated as tampering",
                    stamp, g_SelfDiskTimeDateStamp, size, g_SelfDiskSizeOfImage);
                EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityInfo, 0, 0, 0, 0,
                             L"EacGuard.sys disk", detail);
            } else if (RtlCompareMemory(curDiskHash, g_SelfDiskHash, 32) != 32) {
                checkState = EgSelfCheckMismatch;
                EgHexPrint(curDiskHash, hx, RTL_NUMBER_OF(hx));
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"EacGuard.sys on-disk .text SHA-256 differs from load-time baseline: %s", hx);
                EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityHigh, 0, 0, 0, 0,
                             L"EacGuard.sys disk", detail);
                critical = TRUE;
            } else {
                checkState = EgSelfCheckConsistent;
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"on-disk EacGuard.sys .text matches load-time baseline (version unchanged)");
                EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityInfo, 0, 0, 0, 0,
                             L"EacGuard.sys disk", detail);
            }
        } else {
            environmentSkip = TRUE;
            if (baseline == EgSelfBaselineVersionUnknown) {
                checkState = EgSelfCheckVersionUnknown;
                RtlStringCchCopyW(detail, RTL_NUMBER_OF(detail),
                    L"disk self-check unavailable: load-time version metadata was absent; not counted as passed");
            } else {
                checkState = EgSelfCheckNoBaseline;
                if (baseline == EgSelfBaselineNoPath)
                    RtlStringCchCopyW(detail, RTL_NUMBER_OF(detail),
                        L"disk self-check unavailable: driver path not identified; not counted as passed");
                else if (baseline == EgSelfBaselineHeaderFailed)
                    RtlStringCchCopyW(detail, RTL_NUMBER_OF(detail),
                        L"disk self-check unavailable: header/file read failed at load; not counted as passed");
                else if (baseline == EgSelfBaselineNoTextSection)
                    RtlStringCchCopyW(detail, RTL_NUMBER_OF(detail),
                        L"disk self-check unavailable: .text section not found at load; not counted as passed");
                else
                    RtlStringCchCopyW(detail, RTL_NUMBER_OF(detail),
                        L"disk self-check unavailable: no baseline; not counted as passed");
            }
            EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityInfo, 0, 0, 0, 0,
                         L"EacGuard.sys disk", detail);
        }
        diskCheckState = checkState;
    }

    if (critical) {
        LONG protectedPid = EgAuthRevoke();
        if (protectedPid != 0) {
            WCHAR revokeDetail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(revokeDetail, RTL_NUMBER_OF(revokeDetail),
                L"self-integrity failure revoked game protection for PID %u; normal resource cleanup remains active",
                (ULONG)protectedPid);
            EgAddFinding(Report, EacFindingSelfIntegrity, EacSeverityHigh,
                         (ULONG)protectedPid, 0, 0, 0, L"GameAuthorizationRevoked", revokeDetail);
        }
    }

    if (critical) {
        overall = EAC_SELF_RESULT_MISMATCH;
        resultValid = 1;
    } else if (environmentSkip) {
        overall = EAC_SELF_RESULT_INCONCLUSIVE;
        resultValid = 0;
    } else {
        overall = EAC_SELF_RESULT_CONSISTENT;
        resultValid = 1;
    }

    KeQuerySystemTime(&now);
    KeAcquireSpinLock(&g_SelfStatusLock, &oldIrql);
    InterlockedExchange(&g_SelfCheckCompleted, 1);
    InterlockedExchange(&g_SelfResultValid, resultValid);
    InterlockedExchange(&g_SelfEnvironmentSkipped, environmentSkip ? 1 : 0);
    InterlockedExchange(&g_SelfOverallResult, overall);
    InterlockedExchange(&g_SelfMemoryState, memoryState);
    InterlockedExchange(&g_SelfPhysicalState, physicalState);
    InterlockedExchange(&g_SelfCheckState, diskCheckState);
    g_SelfLastCheckTime = (ULONGLONG)now.QuadPart;
    KeReleaseSpinLock(&g_SelfStatusLock, oldIrql);
}

// ---------------- physical memory / big pool PE scan ----------------
static BOOLEAN EgKernelAddrInMods(const EG_KERNEL_MODULE_INFO *Mods, ULONG Count, ULONG_PTR Address) {
    return EgNmiAddressInModules(Mods, Count, Address);
}

VOID EgCheckPhysicalMemoryImages(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    PVOID buf = NULL;
    ULONG size = 0;
    NTSTATUS st;
    EG_SYSTEM_BIGPOOL_INFORMATION *info;
    ULONG i, count, scanned = 0;
    PUCHAR page;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL || !Report) return;
    st = EgQuerySystemInformation(0x42, &buf, &size);
    if (!NT_SUCCESS(st) || !buf) return;
    page = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
    if (!page) { EgFree(buf); return; }
    info = (EG_SYSTEM_BIGPOOL_INFORMATION *)buf;
    count = info->Count;
    {
        ULONG maxBySize = (size - FIELD_OFFSET(EG_SYSTEM_BIGPOOL_INFORMATION, AllocatedInfo)) /
                          sizeof(EG_SYSTEM_BIGPOOL_ENTRY);
        if (count > maxBySize) count = maxBySize;
    }
    if (count > 200000) count = 200000;
    for (i = 0; i < count && scanned < 512; i++) {
        EG_SYSTEM_BIGPOOL_ENTRY *e = &info->AllocatedInfo[i];
        ULONG_PTR va = ((ULONG_PTR)e->VirtualAddress) & ~(ULONG_PTR)1;
        PHYSICAL_ADDRESS pa;
        IMAGE_DOS_HEADER *dos;
        if ((((ULONG_PTR)e->VirtualAddress) & 1) == 0) continue; // nonpaged only
        if (e->SizeInBytes < 0x2000 || e->SizeInBytes > 16u * 1024u * 1024u) continue;
        if (va < (ULONG_PTR)MmSystemRangeStart || BYTE_OFFSET(va) != 0) continue;
        if (Mods && EgKernelAddrInMods(Mods, ModCount, va)) continue;
        // This list is a borrowed snapshot. A successful probe cannot pin it.
        UCHAR probe;
        if (!EgCopyModuleBytes(&probe, (PVOID)va, sizeof(probe))) continue;
        pa = MmGetPhysicalAddress((PVOID)va);
        if (pa.QuadPart == 0) continue;
        scanned++;
        if (!EgReadPhysicalPage(pa, page, 0x1000)) continue;
        dos = (IMAGE_DOS_HEADER *)page;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE ||
            dos->e_lfanew < 0x40 || dos->e_lfanew >= 0x1000 - 0x100) continue;
        ULONG signature;
        RtlCopyMemory(&signature, page + dos->e_lfanew, sizeof(signature));
        if (signature == IMAGE_NT_SIGNATURE &&
            EgCopyModuleBytes(&probe, (PVOID)va, sizeof(probe)) &&
            MmGetPhysicalAddress((PVOID)va).QuadPart == pa.QuadPart) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"executable PE image in nonpaged big pool VA=0x%I64x size=0x%I64x tag=0x%x",
                (unsigned long long)va, (unsigned long long)e->SizeInBytes, e->TagUlong);
            EgAddFinding(Report, EacFindingPhysicalMemoryImage, EacSeverityHigh, 0, 0,
                         e->TagUlong, va, L"big pool PE image", detail);
        }
    }
    EgFree(page);
    EgFree(buf);
}

// ---------------- unbacked kernel threads ----------------
VOID EgCheckUnbackedKernelThreads(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    ULONG tid;
    if (!Report || !Mods) return;
    for (tid = 4; tid < 0x10000; tid += 4) {
        PETHREAD thread = NULL;
        HANDLE hThread = NULL;
        PVOID start = NULL;
        ULONG retLen = 0;
        const HANDLE threadId = ULongToHandle(tid);
        if (!threadId || !NT_SUCCESS(PsLookupThreadByThreadId(threadId, &thread))) continue;
        if (NT_SUCCESS(ObOpenObjectByPointer(thread, OBJ_KERNEL_HANDLE, NULL,
                THREAD_QUERY_LIMITED_INFORMATION, *PsThreadType, KernelMode, &hThread))) {
            if (NT_SUCCESS(ZwQueryInformationThread(hThread, (THREADINFOCLASS)9, &start, sizeof(PVOID), &retLen)) &&
                retLen == sizeof(PVOID) && start && (ULONG_PTR)start >= 0xFFFF800000000000ULL) {
                if (!EgKernelAddrInMods(Mods, ModCount, (ULONG_PTR)start)) {
                    WCHAR detail[EAC_DETAIL_CHARS];
                    WCHAR label[64];
                    RtlStringCchPrintfW(label, RTL_NUMBER_OF(label), L"Kernel thread %u", tid);
                    RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                        L"thread %u has kernel start address 0x%I64x outside every loaded kernel module",
                        tid, (unsigned long long)(ULONG_PTR)start);
                    EgAddFinding(Report, EacFindingUnbackedKernelThread, EacSeverityHigh,
                                 0, tid, 0, (ULONG_PTR)start, label, detail);
                }
            }
            ZwClose(hThread);
        }
        ObDereferenceObject(thread);
    }
}


// RtlWalkFrameChain-based stack check for the scanner worker (ACE/BE-style stack integrity).
VOID EgCheckCurrentStack(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    PVOID frames[32];
    ULONG count, i, reported = 0;
    ULONG_PTR stackLow = 0, stackHigh = 0, currentRsp;
    if (!Report || !Mods) return;
    /*
     * ACE-BASE-class stack validation: check the current RSP against the
     * thread stack limits, then verify every kernel frame is module-backed.
     * RtlPcToFileHeader is used as a second module-table resolution source.
     */
    IoGetStackLimits(&stackLow, &stackHigh);
    currentRsp = (ULONG_PTR)_AddressOfReturnAddress();
    if (stackLow && stackHigh && (currentRsp < stackLow || currentRsp >= stackHigh)) {
        WCHAR detail[EAC_DETAIL_CHARS];
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"current RSP 0x%I64x is outside the current thread stack [0x%I64x, 0x%I64x)",
            (unsigned long long)currentRsp, (unsigned long long)stackLow,
            (unsigned long long)stackHigh);
        EgAddFinding(Report, EacFindingStackBoundsAnomaly, EacSeverityMedium,
                     0, 0, 0, currentRsp, L"stack bounds", detail);
    }
    RtlZeroMemory(frames, sizeof(frames));
    count = RtlWalkFrameChain(frames, 32, 0);
    if (count > 32) count = 32;
    for (i = 0; i < count; i++) {
        ULONG_PTR addr = (ULONG_PTR)frames[i];
        if (addr >= 0xFFFF800000000000ULL &&
            !EgKernelAddrInMods(Mods, ModCount, addr)) {
            PVOID imageBase = NULL;
            {
                typedef PVOID (NTAPI *PFN_RtlPcToFileHeader)(PVOID, PVOID *);
                static PFN_RtlPcToFileHeader pfnPcToFileHeader = NULL;
                if (!pfnPcToFileHeader) {
                    UNICODE_STRING pcName;
                    RtlInitUnicodeString(&pcName, L"RtlPcToFileHeader");
                    pfnPcToFileHeader = (PFN_RtlPcToFileHeader)MmGetSystemRoutineAddress(&pcName);
                }
                if (pfnPcToFileHeader && pfnPcToFileHeader((PVOID)addr, &imageBase) && imageBase) continue;
            }
            {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"RtlWalkFrameChain frame[%u]=0x%I64x lies outside every loaded kernel module",
                i, (unsigned long long)addr);
            EgAddFinding(Report, EacFindingUnbackedKernelThread, EacSeverityHigh,
                         0, 0, i, addr, L"unbacked stack frame", detail);
            if (++reported >= 8) break;
            }
        }
    }
}


// ===================== eg_wfp.c =====================

#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10
#endif

static HANDLE g_WfpEngine = NULL;
static UINT32 g_WfpCalloutId = 0;
static UINT64 g_WfpFilterId = 0;
static BOOLEAN g_WfpCalloutRegistered = FALSE;
static BOOLEAN g_WfpCalloutAdded = FALSE;
static BOOLEAN g_WfpFilterAdded = FALSE;
static EX_RUNDOWN_REF g_WfpRundown;
static BOOLEAN g_WfpRundownInit = FALSE;
static BOOLEAN g_WfpRundownDrained = FALSE;

static const GUID g_WfpCalloutGuid =
    { 0x7a6f6c5e, 0x1b2d, 0x4f3a, { 0x9c, 0x41, 0x2e, 0x77, 0x10, 0x3b, 0x5d, 0x6a } };

static const GUID g_WfpLayerAleAuthConnectV4 =
    { 0xc38d57d1, 0x05a7, 0x4c33, { 0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82 } };

static BOOLEAN EgWfpSuspiciousName(const WCHAR *Name) {
    static const WCHAR *names[] = {
        L"dbgview", L"devenv", L"x64dbg", L"x32dbg", L"cheatengine",
        L"ida64", L"ida32", L"ghidra", L"windbg", L"ollydbg",
        L"scylla", L"processhacker", L"systeminformer", L"reclass", L"hxd"
    };
    ULONG i;
    if (!Name) return FALSE;
    for (i = 0; i < RTL_NUMBER_OF(names); i++) {
        if (EgContainsIW(Name, names[i])) return TRUE;
    }
    return FALSE;
}

static VOID NTAPI EgWfpClassifyInner(const FWPS_INCOMING_VALUES0 *inFixedValues,
                                      const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
                                      void *layerData,
                                      const FWPS_FILTER0 *filter,
                                      UINT64 flowContext,
                                      FWPS_CLASSIFY_OUT0 *classifyOut) {
    PEPROCESS proc = NULL;
    WCHAR name[64];
    UNREFERENCED_PARAMETER(inFixedValues);
    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);
    if (!classifyOut) return;
    if (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)
        classifyOut->actionType = FWP_ACTION_PERMIT;
    else if (classifyOut->actionType != FWP_ACTION_PERMIT)
        return; // A prior decision can only be vetoed when it permits traffic.
    if (!inMetaValues) return;
    if ((inMetaValues->currentMetadataValues & FWPS_METADATA_FIELD_PROCESS_ID) == 0) return;
    if (inMetaValues->processId <= 4) return;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) return;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)inMetaValues->processId, &proc)))
        return;
    name[0] = 0;
    EgGetProcessName(proc, name, RTL_NUMBER_OF(name));
    if (EgWfpSuspiciousName(name)) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
    ObDereferenceObject(proc);
}

static VOID NTAPI EgWfpClassify(const FWPS_INCOMING_VALUES0 *inFixedValues,
                                const FWPS_INCOMING_METADATA_VALUES0 *inMetaValues,
                                void *layerData,
                                const FWPS_FILTER0 *filter,
                                UINT64 flowContext,
                                FWPS_CLASSIFY_OUT0 *classifyOut) {
    BOOLEAN acquired = FALSE;
    if (KeGetCurrentIrql() <= APC_LEVEL && g_WfpRundownInit)
        acquired = ExAcquireRundownProtection(&g_WfpRundown);
    if (acquired) {
        EgWfpClassifyInner(inFixedValues, inMetaValues, layerData, filter, flowContext, classifyOut);
        ExReleaseRundownProtection(&g_WfpRundown);
    } else if (classifyOut && (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE)) {
        classifyOut->actionType = FWP_ACTION_PERMIT;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
    }
}

static NTSTATUS NTAPI EgWfpNotifyInner(FWPS_CALLOUT_NOTIFY_TYPE notifyType,
                                       const GUID *filterKey,
                                       FWPS_FILTER0 *filter) {
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS NTAPI EgWfpNotify(FWPS_CALLOUT_NOTIFY_TYPE notifyType,
                                  const GUID *filterKey,
                                  FWPS_FILTER0 *filter) {
    if (KeGetCurrentIrql() <= APC_LEVEL && g_WfpRundownInit &&
        ExAcquireRundownProtection(&g_WfpRundown)) {
        EgWfpNotifyInner(notifyType, filterKey, filter);
        ExReleaseRundownProtection(&g_WfpRundown);
    }
    return STATUS_SUCCESS;
}

static BOOLEAN EgWfpAlreadyGone(NTSTATUS Status) {
    return Status == STATUS_NOT_FOUND ||
           Status == STATUS_FWP_NOT_FOUND ||
           Status == STATUS_FWP_FILTER_NOT_FOUND ||
           Status == STATUS_FWP_CALLOUT_NOT_FOUND;
}

static NTSTATUS EgWfpTeardown(VOID) {
    NTSTATUS firstFailure = STATUS_SUCCESS;
    NTSTATUS st;
    if (g_WfpFilterAdded && !g_WfpEngine) {
        g_WfpFilterAdded = FALSE;
        g_WfpFilterId = 0;
        if (g_CleanupState.WfpFilter == EgResourceActive)
            g_CleanupState.WfpFilter = EgResourceReleased;
    }
    if (g_WfpCalloutAdded && !g_WfpEngine) {
        g_WfpCalloutAdded = FALSE;
        if (g_CleanupState.WfpCalloutObject == EgResourceActive)
            g_CleanupState.WfpCalloutObject = EgResourceReleased;
    }
    if (g_WfpFilterAdded && g_WfpEngine) {
        st = FwpmFilterDeleteById0(g_WfpEngine, g_WfpFilterId);
        if (NT_SUCCESS(st) || EgWfpAlreadyGone(st)) {
            g_WfpFilterAdded = FALSE;
            g_WfpFilterId = 0;
            g_CleanupState.WfpFilter = EgResourceReleased;
        } else {
            g_CleanupState.WfpFilter = EgResourcePending;
            EgLogCleanupFailure("FwpmFilterDeleteById0", st);
            if (NT_SUCCESS(firstFailure)) firstFailure = st;
        }
    }
    if (g_WfpCalloutAdded && g_WfpEngine) {
        st = FwpmCalloutDeleteByKey0(g_WfpEngine, &g_WfpCalloutGuid);
        if (NT_SUCCESS(st) || EgWfpAlreadyGone(st)) {
            g_WfpCalloutAdded = FALSE;
            g_CleanupState.WfpCalloutObject = EgResourceReleased;
        } else {
            g_CleanupState.WfpCalloutObject = EgResourcePending;
            EgLogCleanupFailure("FwpmCalloutDeleteByKey0", st);
            if (NT_SUCCESS(firstFailure)) firstFailure = st;
        }
    }
    if (g_WfpCalloutRegistered) {
        st = FwpsCalloutUnregisterById0(g_WfpCalloutId);
        if (NT_SUCCESS(st) || EgWfpAlreadyGone(st)) {
            g_WfpCalloutRegistered = FALSE;
            g_WfpCalloutId = 0;
            g_CleanupState.WfpCallout = EgResourceReleased;
        } else {
            g_CleanupState.WfpCallout = EgResourcePending;
            EgLogCleanupFailure("FwpsCalloutUnregisterById0", st);
            if (NT_SUCCESS(firstFailure)) firstFailure = st;
        }
    }
    if (g_WfpEngine) {
        HANDLE engine = g_WfpEngine;
        st = FwpmEngineClose0(engine);
        if (NT_SUCCESS(st)) {
            g_WfpEngine = NULL;
            g_WfpFilterAdded = FALSE;
            g_WfpCalloutAdded = FALSE;
            g_WfpFilterId = 0;
            g_CleanupState.WfpEngine = EgResourceReleased;
            if (g_CleanupState.WfpFilter == EgResourceActive ||
                g_CleanupState.WfpFilter == EgResourcePending)
                g_CleanupState.WfpFilter = EgResourceReleased;
            if (g_CleanupState.WfpCalloutObject == EgResourceActive ||
                g_CleanupState.WfpCalloutObject == EgResourcePending)
                g_CleanupState.WfpCalloutObject = EgResourceReleased;
        } else {
            g_CleanupState.WfpEngine = EgResourcePending;
            EgLogCleanupFailure("FwpmEngineClose0", st);
            if (NT_SUCCESS(firstFailure)) firstFailure = st;
        }
    }
    if (g_WfpCalloutRegistered) {
        st = FwpsCalloutUnregisterById0(g_WfpCalloutId);
        if (NT_SUCCESS(st) || EgWfpAlreadyGone(st)) {
            g_WfpCalloutRegistered = FALSE;
            g_WfpCalloutId = 0;
            g_CleanupState.WfpCallout = EgResourceReleased;
        } else {
            g_CleanupState.WfpCallout = EgResourcePending;
            EgLogCleanupFailure("FwpsCalloutUnregisterById0(retry)", st);
            if (NT_SUCCESS(firstFailure)) firstFailure = st;
        }
    }
    if (g_WfpRundownInit && !g_WfpRundownDrained) {
        ExWaitForRundownProtectionRelease(&g_WfpRundown);
        g_WfpRundownDrained = TRUE;
    }
    if (EgStateActiveOrPending(g_CleanupState.WfpEngine) ||
        EgStateActiveOrPending(g_CleanupState.WfpCallout) ||
        EgStateActiveOrPending(g_CleanupState.WfpCalloutObject) ||
        EgStateActiveOrPending(g_CleanupState.WfpFilter)) {
        if (!NT_SUCCESS(firstFailure)) return firstFailure;
        if (!NT_SUCCESS(g_CleanupState.LastError)) return g_CleanupState.LastError;
        return STATUS_UNSUCCESSFUL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS EgInitWfp(PDEVICE_OBJECT DeviceObject) {
    FWPS_CALLOUT0 callout;
    FWPM_CALLOUT0 wfpmCallout;
    FWPM_FILTER0 wfpmFilter;
    FWPM_SESSION0 session;
    NTSTATUS st;

    if (!g_WfpRundownInit) {
        ExInitializeRundownProtection(&g_WfpRundown);
        g_WfpRundownDrained = FALSE;
        g_WfpRundownInit = TRUE;
    }
    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_WfpEngine);
    if (!NT_SUCCESS(st)) return st;
    g_CleanupState.WfpEngine = EgResourceActive;

    RtlZeroMemory(&callout, sizeof(callout));
    callout.calloutKey = g_WfpCalloutGuid;
    callout.flags = 0;
    callout.classifyFn = EgWfpClassify;
    callout.notifyFn = EgWfpNotify;
    callout.flowDeleteFn = NULL;
    st = FwpsCalloutRegister0(DeviceObject, &callout, &g_WfpCalloutId);
    if (!NT_SUCCESS(st)) goto cleanup;
    g_WfpCalloutRegistered = TRUE;
    g_CleanupState.WfpCallout = EgResourceActive;

    RtlZeroMemory(&wfpmCallout, sizeof(wfpmCallout));
    wfpmCallout.calloutKey = g_WfpCalloutGuid;
    wfpmCallout.displayData.name = (wchar_t *)L"EacGuard WFP Callout";
    wfpmCallout.displayData.description = (wchar_t *)L"Blocks network connections from known cheat/debug tools";
    wfpmCallout.flags = 0;
    wfpmCallout.applicableLayer = g_WfpLayerAleAuthConnectV4;
    wfpmCallout.calloutId = g_WfpCalloutId;
    st = FwpmCalloutAdd0(g_WfpEngine, &wfpmCallout, NULL, NULL);
    if (!NT_SUCCESS(st)) goto cleanup;
    g_WfpCalloutAdded = TRUE;
    g_CleanupState.WfpCalloutObject = EgResourceActive;

    RtlZeroMemory(&wfpmFilter, sizeof(wfpmFilter));
    wfpmFilter.layerKey = g_WfpLayerAleAuthConnectV4;
    wfpmFilter.displayData.name = (wchar_t *)L"EacGuard WFP Filter";
    wfpmFilter.displayData.description = (wchar_t *)L"Callout filter on ALE_AUTH_CONNECT_V4";
    wfpmFilter.weight.type = FWP_EMPTY;
    wfpmFilter.action.type = FWP_ACTION_CALLOUT_TERMINATING;
    wfpmFilter.action.calloutKey = g_WfpCalloutGuid;
    st = FwpmFilterAdd0(g_WfpEngine, &wfpmFilter, NULL, &g_WfpFilterId);
    if (!NT_SUCCESS(st)) goto cleanup;
    g_WfpFilterAdded = TRUE;
    g_CleanupState.WfpFilter = EgResourceActive;
    return STATUS_SUCCESS;

cleanup:
    (VOID)EgWfpTeardown();
    return st;
}

NTSTATUS EgUnregisterWfp(VOID) {
    return EgWfpTeardown();
}


// ===================== eg_hardware.c =====================



#define EG_ACPI_PROVIDER_ID 'ACPI'
#define EG_TPM20_TABLE_ID   0x324D5054UL  // 'TPM2' as stored in ACPI table signature
#define EG_TCPA_TABLE_ID    0x41504354UL  // 'TCPA'

typedef struct _EG_ACPI_DESCRIPTION_HEADER {
    ULONG Signature;
    ULONG Length;
    UCHAR Revision;
    UCHAR Checksum;
    UCHAR OemId[6];
    UCHAR OemTableId[8];
    ULONG OemRevision;
    ULONG CreatorId;
    ULONG CreatorRevision;
} EG_ACPI_DESCRIPTION_HEADER;

typedef struct _EG_TPM2_BASIC {
    EG_ACPI_DESCRIPTION_HEADER Header;
    ULONG Flags;
    ULONGLONG ControlAreaPA;
    ULONG StartMethod;
} EG_TPM2_BASIC;

C_ASSERT(FIELD_OFFSET(EG_TPM2_BASIC, ControlAreaPA) == 40);
C_ASSERT(FIELD_OFFSET(EG_TPM2_BASIC, StartMethod) == 48);

static NTSTATUS EgRegReadDword(const WCHAR *KeyPath, const WCHAR *ValueName, ULONG *Out) {
    if (!Out) return STATUS_INVALID_PARAMETER;
    *Out = 0;
    KEY_VALUE_PARTIAL_INFORMATION *info;
    NTSTATUS st = EgQueryRegistryValue(KeyPath, ValueName, sizeof(ULONG), &info);
    if (!NT_SUCCESS(st)) return st;
    if (info->Type == REG_DWORD && info->DataLength == sizeof(ULONG)) {
        RtlCopyMemory(Out, info->Data, sizeof(ULONG));
    } else {
        st = STATUS_OBJECT_TYPE_MISMATCH;
    }
    EgFree(info);
    return st;
}

static NTSTATUS EgQueryAcpiTable(ULONG TableId, PUCHAR *OutTable, PULONG OutLength) {
    SYSTEM_FIRMWARE_TABLE_INFORMATION *info;
    NTSTATUS st;
    ULONG total, length;
    PUCHAR copy;
    const ULONG maxTable = 4096;
    if (!OutTable || !OutLength) return STATUS_INVALID_PARAMETER;
    *OutTable = NULL;
    *OutLength = 0;
    total = sizeof(SYSTEM_FIRMWARE_TABLE_INFORMATION) + maxTable;
    info = (SYSTEM_FIRMWARE_TABLE_INFORMATION *)EgAlloc(total, EG_TAG_TEMP);
    if (!info) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(info, total);
    info->ProviderSignature = EG_ACPI_PROVIDER_ID;
    info->Action = SystemFirmwareTable_Get;
    info->TableID = TableId;
    info->TableBufferLength = maxTable;
    st = ZwQuerySystemInformation(76, info, total, NULL);
    if (!NT_SUCCESS(st)) {
        EgFree(info);
        return st;
    }
    length = info->TableBufferLength;
    if (length == 0 || length > maxTable) {
        EgFree(info);
        return STATUS_NOT_FOUND;
    }
    copy = (PUCHAR)EgAlloc(length, EG_TAG_TEMP);
    if (!copy) {
        EgFree(info);
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(copy, info->TableBuffer, length);
    EgFree(info);
    *OutTable = copy;
    *OutLength = length;
    return STATUS_SUCCESS;
}

BOOLEAN EgQuerySecureBootState(BOOLEAN *Enabled, BOOLEAN *Capable) {
    struct {
        BOOLEAN SecureBootEnabled;
        BOOLEAN SecureBootCapable;
    } sb;
    ULONG ret = 0;
    NTSTATUS st;
    if (Enabled) *Enabled = FALSE;
    if (Capable) *Capable = FALSE;
    RtlZeroMemory(&sb, sizeof(sb));
    st = ZwQuerySystemInformation(0x91, &sb, sizeof(sb), &ret);
    if (NT_SUCCESS(st)) {
        if (Enabled) *Enabled = sb.SecureBootEnabled ? TRUE : FALSE;
        if (Capable) *Capable = sb.SecureBootCapable ? TRUE : FALSE;
        return TRUE;
    }
    {
        ULONG val = 0;
        st = EgRegReadDword(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                            L"UEFISecureBootEnabled", &val);
        if (NT_SUCCESS(st)) {
            if (Enabled) *Enabled = val ? TRUE : FALSE;
            if (Capable) *Capable = TRUE;
            return TRUE;
        }
    }
    return FALSE;
}

VOID EgQueryTpmInfo(EG_TPM_INFO *Info) {
    PUCHAR table = NULL;
    ULONG length = 0;
    if (!Info) return;
    RtlZeroMemory(Info, sizeof(*Info));
    if (NT_SUCCESS(EgQueryAcpiTable(EG_TPM20_TABLE_ID, &table, &length))) {
        if (length >= 52) {
            EG_TPM2_BASIC *tpm2 = (EG_TPM2_BASIC *)table;
            Info->Present = TRUE;
            Info->Version = 20;
            Info->Flags = tpm2->Flags;
            Info->ControlArea = tpm2->ControlAreaPA;
            Info->StartMethod = tpm2->StartMethod;
            Info->TableLength = length;
        }
        if (table) EgFree(table);
        if (Info->Present) return;
    }
    if (NT_SUCCESS(EgQueryAcpiTable(EG_TCPA_TABLE_ID, &table, &length))) {
        if (length >= 36) {
            Info->Present = TRUE;
            Info->Version = 12;
            Info->TableLength = length;
        }
        if (table) EgFree(table);
    }
}

VOID EgCheckHardwareTrust(EG_REPORT *Report) {
    BOOLEAN sbEnabled = FALSE, sbCapable = FALSE;
    EG_TPM_INFO tpmInfo;
    WCHAR detail[EAC_DETAIL_CHARS];
    if (!Report) return;
    if (!EgQuerySecureBootState(&sbEnabled, &sbCapable)) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"Secure Boot state could not be determined (class 0x91 and registry both failed)");
        EgAddFinding(Report, EacFindingSecureBoot, EacSeverityLow, 0, 0, 0, 0,
                     L"SecureBoot", detail);
    } else if (!sbEnabled) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"Secure Boot is disabled (capable=%u); protect requires Secure Boot unless --allow-unsecure is passed",
            sbCapable ? 1u : 0u);
        EgAddFinding(Report, EacFindingSecureBoot, EacSeverityHigh, 0, 0, 0, 0,
                     L"SecureBoot", detail);
    }
    EgQueryTpmInfo(&tpmInfo);
    if (!tpmInfo.Present) {
        EgAddFinding(Report, EacFindingTpm, EacSeverityMedium, 0, 0, 0, 0,
                     L"TPM", L"no TPM2 or TCPA ACPI table found; TPM-bound ban anchor unavailable");
    }
}

typedef struct _EG_VSM_PROTECTION_INFO {
    BOOLEAN DmaProtectionsAvailable;
    BOOLEAN DmaProtectionsInUse;
    BOOLEAN HardwareMbecAvailable;
    BOOLEAN ApicVirtualizationAvailable;
} EG_VSM_PROTECTION_INFO;

static BOOLEAN EgHashModuleTextFromDisk(const WCHAR *NtPath, UCHAR Out[32],
                                           ULONG *OutVirtualAddress, ULONG *OutLength) {
    PUCHAR hdr = NULL;
    ULONG read = 0, i;
    IMAGE_DOS_HEADER *dos;
    IMAGE_NT_HEADERS64 *nt;
    IMAGE_SECTION_HEADER *sec;
    BOOLEAN ok = FALSE;

    if (OutVirtualAddress) *OutVirtualAddress = 0;
    if (OutLength) *OutLength = 0;
    if (!NtPath || !Out) return FALSE;
    hdr = (PUCHAR)EgAlloc(0x1000, EG_TAG_TEMP);
    if (!hdr) return FALSE;
    if (!NT_SUCCESS(EgReadFileAll(NtPath, hdr, 0x1000, &read)) || read < 0x200) goto cleanup;
    dos = (IMAGE_DOS_HEADER *)hdr;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) goto cleanup;
    if ((ULONG)dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > read) goto cleanup;
    nt = (IMAGE_NT_HEADERS64 *)(hdr + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) goto cleanup;
    sec = IMAGE_FIRST_SECTION(nt);
    if ((ULONG64)((PUCHAR)sec - hdr) +
            (ULONG64)nt->FileHeader.NumberOfSections * sizeof(IMAGE_SECTION_HEADER) > read) goto cleanup;
    for (i = 0; i < nt->FileHeader.NumberOfSections; i++, sec++) {
        ULONG len;
        PUCHAR buf;
        if (RtlCompareMemory(sec->Name, ".text", 5) != 5) continue;
        len = sec->Misc.VirtualSize;
        if (sec->SizeOfRawData && sec->SizeOfRawData < len) len = sec->SizeOfRawData;
        if (len == 0) goto cleanup;
        if (len > 16u * 1024u * 1024u) len = 16u * 1024u * 1024u;
        buf = (PUCHAR)EgAlloc(len, EG_TAG_TEMP);
        if (!buf) goto cleanup;
        if (NT_SUCCESS(EgReadFileAtOffset(NtPath, sec->PointerToRawData, buf, len, &read)) &&
            read >= len) {
            EgSha256Buffer(buf, len, Out);
            if (OutVirtualAddress) *OutVirtualAddress = sec->VirtualAddress;
            if (OutLength) *OutLength = len;
            ok = TRUE;
        }
        EgFree(buf);
        break;
    }
cleanup:
    if (hdr) EgFree(hdr);
    return ok;
}

#define EG_MODULE_HASH_SLOTS 16
typedef struct _EG_MODULE_HASH_BASELINE {
    BOOLEAN Valid;
    ULONG _pad;
    WCHAR Name[64];
    ULONG_PTR Base;
    ULONG Size;
    ULONG _pad2;
    UCHAR Hash[32];
} EG_MODULE_HASH_BASELINE;

static EG_MODULE_HASH_BASELINE g_ModuleHashBaseline[EG_MODULE_HASH_SLOTS];
static KSPIN_LOCK g_ModuleBaselineLock;
static BOOLEAN g_ModuleBaselineLockInit = FALSE;

VOID EgCheckHardwareModuleIntegrity(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount) {
    static const WCHAR *targets[] = {
        L"ntoskrnl.exe", L"ci.dll", L"pci.sys", L"ACPI.sys", L"hal.dll",
        L"win32kbase.sys", L"win32kfull.sys", L"dxgkrnl.sys"
    };
    ULONG t;
    if (!g_ModuleBaselineLockInit) {
        KeInitializeSpinLock(&g_ModuleBaselineLock);
        g_ModuleBaselineLockInit = TRUE;
    }
    if (!Report || !Mods) return;
    for (t = 0; t < RTL_NUMBER_OF(targets); t++) {
        const EG_KERNEL_MODULE_INFO *mod = EgFindKernelModule(Mods, ModCount, targets[t]);
        WCHAR path[300];
        WCHAR detail[EAC_DETAIL_CHARS];
        UCHAR diskHash[32], memHash[32];
        ULONG va = 0, len = 0;
        if (!mod) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"hardware interaction module %s not found; integrity result unavailable", targets[t]);
            EgAddFinding(Report, EacFindingHardwareModuleIntegrity, EacSeverityLow,
                         0, 0, 0, 0, targets[t], detail);
            continue;
        }
        if (!mod->Path[0] || !mod->Base || !mod->Size) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"hardware interaction module %s has no path/base/size; integrity result unavailable", targets[t]);
            EgAddFinding(Report, EacFindingHardwareModuleIntegrity, EacSeverityLow,
                         0, 0, 0, mod->Base, targets[t], detail);
            continue;
        }
        EgResolveDriverPath(mod->Path, path, RTL_NUMBER_OF(path));
        if (!EgHashModuleTextFromDisk(path, diskHash, &va, &len)) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"hardware interaction module %s: disk .text baseline unavailable at %s",
                targets[t], path);
            EgAddFinding(Report, EacFindingHardwareModuleIntegrity, EacSeverityLow,
                         0, 0, 0, mod->Base, targets[t], detail);
            continue;
        }
        if (va == 0 || len == 0 || (ULONGLONG)va + len > mod->Size ||
            va > MAXULONG_PTR - mod->Base ||
            !EgHashLoadedText((PUCHAR)mod->Base + va, len, memHash)) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"hardware interaction module %s: in-memory .text range invalid (va=0x%x len=0x%x size=0x%x)",
                targets[t], va, len, mod->Size);
            EgAddFinding(Report, EacFindingHardwareModuleIntegrity, EacSeverityLow,
                         0, 0, 0, mod->Base, targets[t], detail);
            continue;
        }
        if (RtlCompareMemory(memHash, diskHash, 32) != 32) {
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"hardware interaction module %s .text differs from disk (va=0x%x len=0x%x base=0x%I64x)",
                targets[t], va, len, (unsigned long long)mod->Base);
            EgAddFinding(Report, EacFindingHardwareModuleIntegrity, EacSeverityHigh,
                         0, 0, 0, mod->Base, targets[t], detail);
        }
        {
            BOOLEAN changed = FALSE;
            KIRQL oldIrql;
            ULONG idx;
            ULONG found = EG_MODULE_HASH_SLOTS;
            KeAcquireSpinLock(&g_ModuleBaselineLock, &oldIrql);
            for (idx = 0; idx < EG_MODULE_HASH_SLOTS; idx++) {
                if (!g_ModuleHashBaseline[idx].Valid) {
                    if (found == EG_MODULE_HASH_SLOTS) found = idx;
                    continue;
                }
                if (EgEqualsIW(g_ModuleHashBaseline[idx].Name, targets[t])) {
                    found = idx;
                    break;
                }
            }
            if (found < EG_MODULE_HASH_SLOTS) {
                EG_MODULE_HASH_BASELINE *b = &g_ModuleHashBaseline[found];
                if (b->Valid && b->Base == mod->Base && b->Size == mod->Size &&
                    RtlCompareMemory(b->Hash, memHash, 32) != 32) {
                    changed = TRUE;
                } else if (!b->Valid || b->Base != mod->Base || b->Size != mod->Size) {
                    b->Valid = TRUE;
                    b->Base = mod->Base;
                    b->Size = mod->Size;
                    RtlStringCchCopyW(b->Name, RTL_NUMBER_OF(b->Name), targets[t]);
                    RtlCopyMemory(b->Hash, memHash, 32);
                }
            }
            KeReleaseSpinLock(&g_ModuleBaselineLock, oldIrql);
            if (changed) {
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"system module %s .text hash changed from the first baseline (base=0x%I64x len=0x%x)",
                    targets[t], (unsigned long long)mod->Base, len);
                EgAddFinding(Report, EacFindingHardwareModuleIntegrity, EacSeverityHigh,
                             0, 0, 0, mod->Base, targets[t], detail);
            }
        }
    }
}

VOID EgCheckDmaPlatform(EG_REPORT *Report) {
    EG_VSM_PROTECTION_INFO vsm;
    ULONG ret = 0, vbsVal = 0, hvciVal = 0;
    NTSTATUS vst, vbsSt, hvciSt;
    BOOLEAN sbEnabled = FALSE, sbCapable = FALSE, vbs = FALSE, hvci = FALSE;
    EG_TPM_INFO tpmInfo;
    WCHAR detail[EAC_DETAIL_CHARS];
    if (!Report) return;

    RtlZeroMemory(&vsm, sizeof(vsm));
    vst = ZwQuerySystemInformation(0xA9, &vsm, sizeof(vsm), &ret);
    vbsSt = EgRegReadDword(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
        L"EnableVirtualizationBasedSecurity", &vbsVal);
    hvciSt = EgRegReadDword(
        L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
        L"Enabled", &hvciVal);
    vbs = NT_SUCCESS(vbsSt) && vbsVal != 0;
    hvci = NT_SUCCESS(hvciSt) && hvciVal != 0;
    EgQuerySecureBootState(&sbEnabled, &sbCapable);
    EgQueryTpmInfo(&tpmInfo);

    EgDmaPlatformUpdate(
        (NT_SUCCESS(vst) && vsm.DmaProtectionsAvailable) ? 1u : 0u,
        (NT_SUCCESS(vst) && vsm.DmaProtectionsInUse) ? 1u : 0u,
        vbs ? 1u : 0u, hvci ? 1u : 0u,
        sbEnabled ? 1u : 0u, tpmInfo.Present ? 1u : 0u);

    if (!NT_SUCCESS(vst)) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"DMA protection state query failed (status 0x%08x); DmaProtectionsAvailable/InUse unavailable, not treated as enabled",
            vst);
        EgAddFinding(Report, EacFindingDmaProtection, EacSeverityLow,
                     0, 0, 0, 0, L"DmaPlatform", detail);
    } else if (!vsm.DmaProtectionsAvailable) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"DMA protections unavailable (VBS=%u HVCI=%u SecureBoot=%u TPM=%u); IOMMU remapping is not reported as available",
            vbs ? 1u : 0u, hvci ? 1u : 0u, sbEnabled ? 1u : 0u, tpmInfo.Present ? 1u : 0u);
        EgAddFinding(Report, EacFindingDmaProtection, EacSeverityLow,
                     0, 0, 0, 0, L"DmaPlatform", detail);
    } else if (!vsm.DmaProtectionsInUse) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"DMA protections available but NOT in use (VBS=%u HVCI=%u SecureBoot=%u TPM=%u); firmware/IOMMU pre-boot state may be degraded",
            vbs ? 1u : 0u, hvci ? 1u : 0u, sbEnabled ? 1u : 0u, tpmInfo.Present ? 1u : 0u);
        EgAddFinding(Report, EacFindingDmaProtection, EacSeverityMedium,
                     0, 0, 0, 0, L"DmaPlatform", detail);
    } else if ((!vbs || !hvci) && (NT_SUCCESS(vbsSt) || NT_SUCCESS(hvciSt))) {
        RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
            L"DMA protections in use but VBS/HVCI is incomplete (VBS=%u HVCI=%u, status VBS=0x%08x HVCI=0x%08x)",
            vbs ? 1u : 0u, hvci ? 1u : 0u, vbsSt, hvciSt);
        EgAddFinding(Report, EacFindingDmaProtection, EacSeverityLow,
                     0, 0, 0, 0, L"DmaPlatform", detail);
    }
}

#include <cfg.h>
#include <initguid.h>
#include <wdmguid.h>
#ifndef DEVPKEY_H_INCLUDED
#include <devpkey.h>
#endif
#include "pci_scan.inl"

VOID EgCheckBootConfiguration(EG_REPORT *Report) {
    WCHAR opts[512];
    UNICODE_STRING name;
    OBJECT_ATTRIBUTES oa;
    IO_STATUS_BLOCK iosb;
    HANDLE h = NULL;
    UCHAR mbr[512];
    LARGE_INTEGER off;
    if (!Report) return;
    opts[0] = 0;
    if (NT_SUCCESS(EgRegReadString(L"\\Registry\\Machine\\SYSTEM\\CurrentControlSet\\Control",
                                    L"SystemStartOptions", opts, RTL_NUMBER_OF(opts)))) {
        if (EgContainsIW(opts, L"TESTSIGNING") ||
            EgContainsIW(opts, L"NOINTEGRITYCHECKS") ||
            EgContainsIW(opts, L"DISABLE_INTEGRITY_CHECKS")) {
            WCHAR detail[EAC_DETAIL_CHARS];
            RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                L"boot options expose test/integrity bypass: %s", opts);
            EgAddFinding(Report, EacFindingBootConfig, EacSeverityMedium,
                         0, 0, 0, 0, L"SystemStartOptions", detail);
        }
    }
    RtlInitUnicodeString(&name, L"\\??\\PhysicalDrive0");
    InitializeObjectAttributes(&oa, &name, OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE, NULL, NULL);
    RtlZeroMemory(&iosb, sizeof(iosb));
    if (NT_SUCCESS(ZwCreateFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb, NULL,
                                FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NULL, 0))) {
        RtlZeroMemory(mbr, sizeof(mbr));
        RtlZeroMemory(&iosb, sizeof(iosb));
        off.QuadPart = 0;
        if (NT_SUCCESS(ZwReadFile(h, NULL, NULL, NULL, &iosb, mbr, sizeof(mbr), &off, NULL)) &&
            iosb.Information >= 512) {
            if (mbr[510] != 0x55 || mbr[511] != 0xAA) {
                WCHAR detail[EAC_DETAIL_CHARS];
                RtlStringCchPrintfW(detail, RTL_NUMBER_OF(detail),
                    L"PhysicalDrive0 sector 0 lacks MBR signature 55AA (first bytes %02x %02x %02x %02x)",
                    mbr[0], mbr[1], mbr[2], mbr[3]);
                EgAddFinding(Report, EacFindingBootConfig, EacSeverityHigh,
                             0, 0, 0, 0, L"MBR", detail);
            }
        }
        ZwClose(h);
    }
}


// ===================== src_filter/EacGuardFilter.c =====================

typedef struct _EGF_EVENT {
    ULONG Pid;
    ULONG Operation;
    ULONG Blocked;
    ULONG Reserved;
    ULONGLONG Sequence;
    WCHAR Name[EAC_FILTER_EVENT_NAME_CHARS];
} EGF_EVENT;

static PFLT_FILTER g_FltFilter = NULL;
static PFLT_PORT g_FltPort = NULL;
static PFLT_PORT g_FltClientPort = NULL;
static KEVENT g_FltClientDrained;
static KSPIN_LOCK g_FltEventLock;
static BOOLEAN g_FltLockInit = FALSE;
static volatile LONG g_FltUnloading = 0;
static EG_EVENT_RING<EGF_EVENT, EAC_FILTER_MAX_EVENTS> g_FltEvents;
static ULONGLONG g_FltEventSeq = 0;
#include "file_summary.inl"

static WCHAR EgfUp(WCHAR c) {
    return EgUpW(c);
}

static BOOLEAN EgfEqualsIW(const WCHAR *A, const WCHAR *B) {
    if (!A || !B) return FALSE;
    while (*A && *B) {
        if (EgfUp(*A) != EgfUp(*B)) return FALSE;
        A++; B++;
    }
    return (*A == 0 && *B == 0);
}

static BOOLEAN EgfStartsWithIW(const WCHAR *Str, const WCHAR *Prefix) {
    if (!Str || !Prefix) return FALSE;
    while (*Prefix) {
        if (!*Str || EgfUp(*Str) != EgfUp(*Prefix)) return FALSE;
        Str++;
        Prefix++;
    }
    return TRUE;
}

static BOOLEAN EgfEndsWithIW(const WCHAR *Str, const WCHAR *Suffix) {
    size_t slen = 0, tlen = 0;
    if (!Str || !Suffix) return FALSE;
    while (Suffix[slen]) slen++;
    while (Str[tlen]) tlen++;
    if (tlen < slen) return FALSE;
    return EgfEqualsIW(Str + tlen - slen, Suffix);
}

static VOID EgfBaseName(const WCHAR *Path, WCHAR *Out, ULONG OutChars) {
    const WCHAR *p, *last = NULL;
    if (!Out || OutChars == 0) return;
    Out[0] = 0;
    if (!Path) return;
    for (p = Path; *p; p++) {
        if (*p == L'\\' || *p == L'/') last = p;
    }
    RtlStringCchCopyW(Out, OutChars, last ? last + 1 : Path);
}

static VOID EgfRecordEvent(ULONG Pid, ULONG Operation, ULONG Blocked, const WCHAR *Name) {
    KIRQL oldIrql;
    ULONG idx;
    if (!g_FltLockInit) return;
    KeAcquireSpinLock(&g_FltEventLock, &oldIrql);
    idx = g_FltEvents.Append();
    EgCountBlockedFile(Operation, Blocked);
    RtlZeroMemory(&g_FltEvents[idx], sizeof(EGF_EVENT));
    g_FltEventSeq++;
    if (g_FltEventSeq == 0) g_FltEventSeq = 1;
    g_FltEvents[idx].Sequence = g_FltEventSeq;
    g_FltEvents[idx].Pid = Pid;
    g_FltEvents[idx].Operation = Operation;
    g_FltEvents[idx].Blocked = Blocked;
    if (Name) RtlStringCchCopyW(g_FltEvents[idx].Name, EAC_FILTER_EVENT_NAME_CHARS, Name);
    KeReleaseSpinLock(&g_FltEventLock, oldIrql);
}

static BOOLEAN EgfGetName(PFLT_CALLBACK_DATA Data, WCHAR *Out, ULONG OutChars) {
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS st;
    ULONG chars;
    if (!Out || OutChars == 0) return FALSE;
    Out[0] = 0;
    st = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(st) || !nameInfo) return FALSE;
    FltParseFileNameInformation(nameInfo);
    chars = nameInfo->Name.Length / sizeof(WCHAR);
    if (chars >= OutChars) chars = OutChars - 1;
    if (chars > 0) RtlCopyMemory(Out, nameInfo->Name.Buffer, chars * sizeof(WCHAR));
    Out[chars] = 0;
    FltReleaseFileNameInformation(nameInfo);
    return Out[0] != 0;
}

static BOOLEAN EgfIsProtectedPath(const WCHAR *FullPath, const WCHAR *BaseName) {
    const WCHAR *suffix = NULL;
    WCHAR suffixWithSlash[300];
    if (!FullPath || !BaseName) return FALSE;
    // Only the installed/loaded driver image is protected. Backups, packaging
    // directories, and test copies with the same base name remain writable.
    if (!EgfEqualsIW(BaseName, L"EacGuard.sys")) return FALSE;
    if (g_SelfPath[0]) {
        if (EgfEqualsIW(FullPath, g_SelfPath)) return TRUE;
        if (EgfStartsWithIW(g_SelfPath, L"\\SystemRoot\\")) {
            suffix = g_SelfPath + 12;
        } else if (EgfStartsWithIW(g_SelfPath, L"\\??\\")) {
            const WCHAR *p = g_SelfPath + 4;
            if (p[0] && p[1] == L':' && p[2] == L'\\') suffix = p + 3;
            else suffix = p;
        }
        if (suffix && *suffix) {
            RtlStringCchPrintfW(suffixWithSlash, RTL_NUMBER_OF(suffixWithSlash), L"\\%s", suffix);
            if (EgfEndsWithIW(FullPath, suffixWithSlash)) return TRUE;
        }
    }
    return FALSE;
}

static ULONG EgfRequesterPid(PFLT_CALLBACK_DATA Data) {
    return FltGetRequestorProcessId(Data);
}

static FLT_PREOP_CALLBACK_STATUS EgfPreCreate(PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    WCHAR full[320];
    WCHAR baseName[128];
    ACCESS_MASK access = 0;
    ULONG pid;
    BOOLEAN dangerous;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (!EgGateOpen()) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (Data->Iopb->Parameters.Create.SecurityContext)
        access = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;
    if (!EgfGetName(Data, full, RTL_NUMBER_OF(full))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    EgfBaseName(full, baseName, RTL_NUMBER_OF(baseName));
    dangerous = (access & (FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC |
                           WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_ATTRIBUTES)) != 0;
    if (!dangerous) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    pid = EgfRequesterPid(Data);
    if (EgfIsProtectedPath(full, baseName)) {
        if (pid == 4) return FLT_PREOP_SUCCESS_NO_CALLBACK;
        EgfRecordEvent(pid, 1, 1, baseName);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    if (EgfEndsWithIW(baseName, L".sys")) {
        EgfRecordEvent(pid, 4, 0, baseName);
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS EgfPreWrite(PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    WCHAR full[320];
    WCHAR baseName[128];
    ULONG pid;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (!EgGateOpen()) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!EgfGetName(Data, full, RTL_NUMBER_OF(full))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    EgfBaseName(full, baseName, RTL_NUMBER_OF(baseName));
    if (!EgfIsProtectedPath(full, baseName)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    pid = EgfRequesterPid(Data);
    if (pid == 4) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    EgfRecordEvent(pid, 2, 1, baseName);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static FLT_PREOP_CALLBACK_STATUS EgfPreSetInfo(PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects, PVOID *CompletionContext) {
    WCHAR full[320];
    WCHAR baseName[128];
    ULONG pid;
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (!EgGateOpen()) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (!EgfGetName(Data, full, RTL_NUMBER_OF(full))) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    EgfBaseName(full, baseName, RTL_NUMBER_OF(baseName));
    if (!EgfIsProtectedPath(full, baseName)) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    pid = EgfRequesterPid(Data);
    if (pid == 4) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    EgfRecordEvent(pid, 3, 1, baseName);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return FLT_PREOP_COMPLETE;
}

static const FLT_OPERATION_REGISTRATION g_FltOperations[] = {
    { IRP_MJ_CREATE, 0, EgfPreCreate, NULL, 0 },
    { IRP_MJ_WRITE, 0, EgfPreWrite, NULL, 0 },
    { IRP_MJ_SET_INFORMATION, 0, EgfPreSetInfo, NULL, 0 },
    { IRP_MJ_OPERATION_END }
};

static NTSTATUS FLTAPI EgfConnect(PFLT_PORT ClientPort, PVOID ServerPortCookie,
    PVOID ConnectionContext, ULONG SizeOfContext, PVOID *ConnectionPortCookie) {
    KIRQL oldIrql;
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    if (ConnectionPortCookie) *ConnectionPortCookie = NULL;
    if (!ConnectionPortCookie || !ClientPort) return STATUS_INVALID_PARAMETER;
    if (!g_WorkLockInit) return STATUS_PORT_DISCONNECTED;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    if (InterlockedCompareExchange(&g_Unloading, 0, 0) != 0 ||
        InterlockedCompareExchange(&g_FltUnloading, 0, 0) != 0 ||
        !g_FltPort || !EgGateOpen() ||
        InterlockedCompareExchange(&g_FltActiveConnections, 0, 0) != 0) {
        KeReleaseSpinLock(&g_WorkLock, oldIrql);
        return STATUS_PORT_DISCONNECTED;
    }
    KeClearEvent(&g_FltClientDrained);
    InterlockedIncrement(&g_FltActiveConnections);
    g_FltClientPort = ClientPort;
    *ConnectionPortCookie = (PVOID)(ULONG_PTR)1;
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
    return STATUS_SUCCESS;
}

// Disconnect and unregister race for one client. Only the owner closes the
// port. Keep the filter and the admission count live until that close returns.
static VOID EgfCloseClient(VOID) {
    KIRQL oldIrql;
    PFLT_PORT client;
    PFLT_FILTER filter;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    client = g_FltClientPort;
    filter = g_FltFilter;
    g_FltClientPort = NULL;
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
    if (!client) return;

    FltCloseClientPort(filter, &client);
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    InterlockedExchange(&g_FltActiveConnections, 0);
    KeSetEvent(&g_FltClientDrained, IO_NO_INCREMENT, FALSE);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
}

static VOID FLTAPI EgfDisconnect(PVOID ConnectionCookie) {
    if (ConnectionCookie) EgfCloseClient();
}

static VOID EgfAcknowledgeSnapshot(NTSTATUS Status, ULONGLONG Tail) {
    if (!NT_SUCCESS(Status) || !Tail) return;
    KIRQL oldIrql;
    KeAcquireSpinLock(&g_FltEventLock, &oldIrql);
    // If the tail was already overwritten or acknowledged, everything left
    // arrived later. Equality also handles sequence wrap without ordering it.
    for (ULONG i = 0; i < g_FltEvents.Count; ++i) {
        if (g_FltEvents[i].Sequence == Tail) {
            g_FltEvents.Discard(i + 1);
            break;
        }
    }
    KeReleaseSpinLock(&g_FltEventLock, oldIrql);
}

static NTSTATUS FLTAPI EgfMessage(PVOID PortCookie, PVOID InputBuffer,
    ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength,
    PULONG ReturnOutputBufferLength) {
    EAC_FILTER_OUTPUT *snapshot = NULL;
    KIRQL oldIrql;
    ULONG count, i;
    ULONGLONG lastSequence = 0;
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(PortCookie);
    UNREFERENCED_PARAMETER(InputBuffer);
    UNREFERENCED_PARAMETER(InputBufferLength);
    if (ReturnOutputBufferLength) *ReturnOutputBufferLength = 0;
    if (!EgGateOpen()) return STATUS_PORT_DISCONNECTED;
    if (!OutputBuffer || OutputBufferLength < sizeof(EAC_FILTER_OUTPUT))
        return STATUS_BUFFER_TOO_SMALL;
    if (((ULONG_PTR)OutputBuffer & (sizeof(ULONG) - 1)) != 0)
        return STATUS_DATATYPE_MISALIGNMENT;
    if (!g_FltLockInit) return STATUS_UNSUCCESSFUL;

    snapshot = (EAC_FILTER_OUTPUT *)EgAlloc(sizeof(*snapshot), EG_TAG_TEMP);
    if (!snapshot) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(snapshot, sizeof(*snapshot));
    snapshot->Size = sizeof(*snapshot);
    snapshot->Version = EAC_FILTER_VERSION;
    snapshot->Magic = EAC_FILTER_OUTPUT_MAGIC;

    // Take a stable driver-owned snapshot under the lock. The event queue is only
    // settled after the user-mode output buffer has been written successfully.
    KeAcquireSpinLock(&g_FltEventLock, &oldIrql);
    count = g_FltEvents.Count;
    if (count > 0) {
        for (i = 0; i < count; i++) {
            snapshot->Events[i].Pid = g_FltEvents[i].Pid;
            snapshot->Events[i].Operation = g_FltEvents[i].Operation;
            snapshot->Events[i].Blocked = g_FltEvents[i].Blocked;
            RtlStringCchCopyW(snapshot->Events[i].Name,
                              EAC_FILTER_EVENT_NAME_CHARS, g_FltEvents[i].Name);
        }
        lastSequence = g_FltEvents[count - 1].Sequence;
    }
    KeReleaseSpinLock(&g_FltEventLock, oldIrql);
    snapshot->Count = count;

    // WDK contract: OutputBuffer is an unlocked user-mode buffer and must only be
    // accessed inside try/except. FltMgr probes it, but alignment is ours to check.
    __try {
        __try {
            ProbeForWrite(OutputBuffer, sizeof(*snapshot), sizeof(ULONG));
            RtlCopyMemory(OutputBuffer, snapshot, sizeof(*snapshot));
        } __except (EgFaultFilter(GetExceptionCode(), EgUserBuffer)) {
            status = GetExceptionCode();
        }
    } __finally {
        // Also release the snapshot on unwind to an outer exception handler.
        EgFree(snapshot);
    }
    if (NT_SUCCESS(status) && ReturnOutputBufferLength)
        *ReturnOutputBufferLength = (ULONG)sizeof(EAC_FILTER_OUTPUT);
    EgfAcknowledgeSnapshot(status, lastSequence);
    return status;
}

static NTSTATUS EgTryBeginOptionalUnload(VOID) {
    // A refusal leaves all gates open. On success close them before releasing
    // the lock shared by CREATE, port connect and work admission.
    KIRQL oldIrql;
    LONG conns, opens, busy, pending;
    if (!g_WorkLockInit) return STATUS_FLT_DO_NOT_DETACH;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    conns = InterlockedCompareExchange(&g_FltActiveConnections, 0, 0);
    opens = InterlockedCompareExchange(&g_OpenCount, 0, 0);
    busy = InterlockedCompareExchange(&g_ScanBusy, 0, 0);
    pending = InterlockedCompareExchange(&g_PendingWork, 0, 0);
    if (conns != 0 || opens != 0 || busy != 0 || pending != 0 ||
        !EgGateOpen() || InterlockedCompareExchange(&g_Unloading, 0, 0) != 0) {
        KeReleaseSpinLock(&g_WorkLock, oldIrql);
        return STATUS_FLT_DO_NOT_DETACH;
    }
    EgCommitShutdownLocked(EgStateUnloading);
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
    return STATUS_SUCCESS;
}

static NTSTATUS FLTAPI EgfUnload(FLT_FILTER_UNLOAD_FLAGS Flags) {
    BOOLEAN mandatory = (Flags & FLTFL_FILTER_UNLOAD_MANDATORY) != 0;
    if (mandatory) {
        EgMarkShutdown(EgStateUnloading);
    } else if (!NT_SUCCESS(EgTryBeginOptionalUnload())) {
        DbgPrint("[EacGuard] optional unload refused before commit\n");
        return STATUS_FLT_DO_NOT_DETACH;
    }
    // Both paths have committed shutdown. No refusal past this point.
    ExWaitForRundownProtectionRelease(&g_ControlRundown);
    (VOID)EgRunCleanup(TRUE);
    // Final lifecycle barrier: never return from the unload callback while a
    // runtime callback registration, port connection or device dispatch path
    // can still reach this driver image. Named-object/WFP management residue is
    // recorded separately and is allowed to survive this barrier.
    EgEnsureRuntimeCallbacksStopped();
    (VOID)EgRunCleanup(TRUE);
    if (!NT_SUCCESS(g_FinalCleanupStatus)) {
        DbgPrint("[EacGuard] committed unload completed with recorded residue: status=0x%08X pending=%u\n",
                 g_FinalCleanupStatus, g_FinalCleanupPending);
    }
    return STATUS_SUCCESS;
}

static const FLT_REGISTRATION g_FltRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_FltOperations,
    EgfUnload,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS EgInitMinifilter(PDRIVER_OBJECT DriverObject) {
    NTSTATUS status;
    PSECURITY_DESCRIPTOR portSecurity = NULL;
    UNICODE_STRING portName;
    OBJECT_ATTRIBUTES oa;
    if (!g_FltLockInit) {
        KeInitializeSpinLock(&g_FltEventLock);
        g_FltLockInit = TRUE;
    }
    if (g_FltFilter) return STATUS_SUCCESS;
    RtlZeroMemory(&g_FltEvents, sizeof(g_FltEvents));
    g_FltEventSeq = 0;
    RtlZeroMemory(g_BlockCounts, sizeof(g_BlockCounts));
    KeInitializeEvent(&g_FltClientDrained, NotificationEvent, TRUE);
    InterlockedExchange(&g_FltActiveConnections, 0);
    InterlockedExchange(&g_FltUnloading, 1);
    g_FltPort = NULL;
    g_FltClientPort = NULL;
    status = FltRegisterFilter(DriverObject, &g_FltRegistration, &g_FltFilter);
    if (!NT_SUCCESS(status)) {
        g_FltFilter = NULL;
        return status;
    }
    g_CleanupState.Filter = EgResourceActive;
    RtlInitUnicodeString(&portName, EAC_FILTER_PORT_NAME);
    status = FltBuildDefaultSecurityDescriptor(&portSecurity, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        EgUnregisterMinifilter();
        return status;
    }
    InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, portSecurity);
    status = FltCreateCommunicationPort(g_FltFilter, &g_FltPort, &oa, NULL,
                                        EgfConnect, EgfDisconnect, EgfMessage, 1);
    FltFreeSecurityDescriptor(portSecurity);
    if (!NT_SUCCESS(status)) {
        EgUnregisterMinifilter();
        return status;
    }
    status = FltStartFiltering(g_FltFilter);
    if (!NT_SUCCESS(status)) {
        EgUnregisterMinifilter();
        return status;
    }
    InterlockedExchange(&g_FltUnloading, 0);
    return STATUS_SUCCESS;
}


NTSTATUS EgUnregisterMinifilter(VOID) {
    PFLT_PORT port;
    PFLT_FILTER filter;
    KIRQL oldIrql;
    if (!g_WorkLockInit) return STATUS_INVALID_DEVICE_STATE;
    KeAcquireSpinLock(&g_WorkLock, &oldIrql);
    InterlockedExchange(&g_FltUnloading, 1);
    port = g_FltPort;
    g_FltPort = NULL;
    filter = g_FltFilter;
    KeReleaseSpinLock(&g_WorkLock, oldIrql);
    if (port) FltCloseCommunicationPort(port);
    if (filter) {
        EgfCloseClient();
        KeWaitForSingleObject(&g_FltClientDrained, Executive, KernelMode, FALSE, NULL);
        KeAcquireSpinLock(&g_WorkLock, &oldIrql);
        g_FltFilter = NULL;
        KeReleaseSpinLock(&g_WorkLock, oldIrql);
        FltUnregisterFilter(filter);
        g_CleanupState.Filter = EgResourceReleased;
        return STATUS_SUCCESS;
    }
    if (g_CleanupState.Filter == EgResourceActive) {
        g_CleanupState.Filter = EgResourcePending;
        EgLogCleanupFailure("FltUnregisterFilter: missing filter handle", STATUS_INVALID_HANDLE);
        return STATUS_INVALID_HANDLE;
    }
    return STATUS_SUCCESS;
}


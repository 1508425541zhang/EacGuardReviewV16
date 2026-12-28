#pragma once
#ifndef _EAC_GUARD_IOCTL_H_
#define _EAC_GUARD_IOCTL_H_
#define _EAC_GUARD_IOCTL_BODY_
#ifndef CTL_CODE
#define CTL_CODE(DeviceType, Function, Method, Access) (((DeviceType) << 16) | ((Access) << 14) | ((Function) << 2) | (Method))
#endif
// Shared ABI between EacGuard.sys (kernel) and eac_guard_client.exe (user mode).

#ifdef __cplusplus
extern "C" {
#endif

#define EAC_GUARD_DEVICE_NAME   L"\\Device\\EacGuard"
#define EAC_GUARD_SYMLINK_NAME  L"\\DosDevices\\EacGuard"
#define EAC_GUARD_WIN32_NAME    L"\\\\.\\EacGuard"

#define EAC_GUARD_VERSION       0x00010000u
#define EAC_MAX_FINDINGS        128
#define EAC_NAME_CHARS          64
#define EAC_DETAIL_CHARS        192
#define EAC_PHYS_MAX_DATA        4096
#define EAC_PROC_READ_MAX        4096
#define EAC_MAX_TRACKED_MACS    8
#define EAC_MAX_PROCESS_ENTRIES 64
#define EAC_PROCESS_NAME_CHARS 260
#define EAC_MAX_KERNEL_MODULE_ENTRIES 32
#define EAC_MAX_PROCESS_MODULE_ENTRIES 64
#define EAC_MAX_THREAD_ENTRIES  256
#define EAC_MODULE_NAME_CHARS   260
#define EAC_CAPTURE_MAX_RUNNING 8
#define EAC_CAPTURE_MAX_EVENTS  16
#define EAC_CAPTURE_NAME_CHARS  128

#define EAC_SCAN_FLAG_DEEP      0x00000001u
#define EAC_SCAN_FLAG_SCAN_ALL  0x00000002u

typedef enum _EAC_FINDING_ID {
    EacFindingInfo = 0,
    EacFindingHiddenProcess = 1,
    EacFindingThreadStartOutsideModule = 2,
    EacFindingSuspiciousModule = 3,
    EacFindingSuspiciousProcess = 4,
    EacFindingOpenedHandle = 5,
    EacFindingWorkingSetRwx = 6,
    EacFindingProcessPeAnomaly = 7,
    EacFindingDriverUnbacked = 8,
    EacFindingSuspiciousDriver = 9,
    EacFindingDriverDispatchHook = 10,
    EacFindingSsdtAnomaly = 11,
    EacFindingKernelPatch = 12,
    EacFindingPhysicalMemoryHandle = 13,
    EacFindingTdlBigPool = 14,
    EacFindingBannedPoolTag = 15,
    EacFindingHardwareBreakpoint = 16,
    EacFindingVmDetected = 17,
    EacFindingDebuggerDetected = 18,
    EacFindingUnlinkedModule = 19,
    EacFindingRegistryTamper = 20,
    EacFindingSelfIntegrity = 21,
    EacFindingPhysicalMemoryImage = 22,
    EacFindingUnbackedKernelThread = 23,
    EacFindingRemoteThread = 24,
    EacFindingSuspiciousImage = 25,
    EacFindingFileTamper = 26,
    EacFindingHalDispatchHook = 27,
    EacFindingKernelModuleTamper = 28,
    EacFindingPciDevice = 29,
    EacFindingBootConfig = 30,
    EacFindingSecureBoot = 31,
    EacFindingTpm = 32,
    EacFindingScreenCaptureTool = 33,
    EacFindingScreenCaptureModule = 34,
    EacFindingDmaProtection = 35,
    EacFindingPcieAnomaly = 36,
    EacFindingDmaHelperDriver = 37,
    EacFindingHardwareModuleIntegrity = 38,
    EacFindingEptTimingAnomaly = 39,
    EacFindingNmiThreadInconsistent = 40,
    EacFindingNmiThreadAttached = 41,
    EacFindingNmiStackUnbacked = 42,
    EacFindingStackBoundsAnomaly = 43,
    EacFindingCidTableMissingThread = 44,
    EacFindingDpcStackUnbacked = 45,
    EacFindingInstrumentationCallback = 46,
    EacFindingVmReadProbe = 47,
    EacFindingApcStackUnbacked = 48,
    EacFindingVmxCapability = 49,
    EacFindingHandleTableInconsistency = 50,
    EacFindingWin32kDxgInterface = 51,
    EacFindingDwmDxgiModule = 52,
    EacFindingPageTableAnomaly = 53,
    EacFindingExecutionLatency = 54
} EAC_FINDING_ID;

typedef enum _EAC_SEVERITY {
    EacSeverityInfo = 0,
    EacSeverityLow = 1,
    EacSeverityMedium = 2,
    EacSeverityHigh = 3
} EAC_SEVERITY;

typedef struct _EAC_FINDING {
    unsigned int Id;
    unsigned int Severity;
    unsigned int Pid;
    unsigned int ThreadId;
    unsigned int Aux;
    unsigned int Reserved;
    unsigned long long Address;
    wchar_t Name[EAC_NAME_CHARS];
    wchar_t Detail[EAC_DETAIL_CHARS];
} EAC_FINDING;

typedef struct _EAC_SCAN_INPUT {
    unsigned int Size;
    unsigned int TargetPid;
    unsigned int Flags;
    unsigned int Magic;
} EAC_SCAN_INPUT;

typedef struct _EAC_SCAN_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int FindingCount;
    unsigned int Flags;
    unsigned int TargetPid;
    unsigned int Reserved;
    unsigned long long Timestamp;
    EAC_FINDING Findings[EAC_MAX_FINDINGS];
} EAC_SCAN_OUTPUT;

typedef struct _EAC_PROTECT_INPUT {
    unsigned int Size;
    unsigned int Pid;
    unsigned int Magic;
    unsigned int Flags;
} EAC_PROTECT_INPUT;

typedef struct _EAC_PROC_READ_INPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Pid;
    unsigned int Length;
    unsigned long long Address;
} EAC_PROC_READ_INPUT;

typedef struct _EAC_PROC_READ_OUTPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Status;
    unsigned int Length;
    unsigned char Data[EAC_PROC_READ_MAX];
} EAC_PROC_READ_OUTPUT;

typedef struct _EAC_PHYS_INPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Write;
    unsigned int Length;
    unsigned long long PhysicalAddress;
    unsigned char Data[EAC_PHYS_MAX_DATA];
} EAC_PHYS_INPUT;

typedef struct _EAC_PHYS_OUTPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Status;
    unsigned int Length;
    unsigned char Data[EAC_PHYS_MAX_DATA];
} EAC_PHYS_OUTPUT;

typedef struct _EAC_ENFORCE_INPUT {
    unsigned int Size;
    unsigned int Pid;
    unsigned int Magic;
    unsigned int Command;
} EAC_ENFORCE_INPUT;

typedef struct _EAC_ENFORCE_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Command;
    unsigned int Status;
    unsigned int Reserved;
} EAC_ENFORCE_OUTPUT;

typedef struct _EAC_PROTECT_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int ProtectedPid;
} EAC_PROTECT_OUTPUT;

typedef struct _EAC_PING_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Capabilities;
    unsigned int Reserved;
} EAC_PING_OUTPUT;


// ---- authorization/status query ----
#define EAC_AUTH_REASON_NONE          0u
#define EAC_AUTH_REASON_AUTHORIZED    1u
#define EAC_AUTH_REASON_SELF_INTEGRITY 2u
#define EAC_AUTH_REASON_TARGET_EXITED 3u
#define EAC_AUTH_REASON_CLEARED       4u

#define EAC_AUTH_FLAG_REVOKED       0x00000001u
#define EAC_AUTH_FLAG_PROTECTED     0x00000002u
#define EAC_AUTH_FLAG_AUTO_FOLLOW   0x00000004u

#define EAC_STATUS_REASON_CHARS       128


// ---- self-integrity status values ----
#define EAC_SELF_RESULT_NOT_CHECKED       0u
#define EAC_SELF_RESULT_CONSISTENT        1u
#define EAC_SELF_RESULT_MISMATCH          2u
#define EAC_SELF_RESULT_INCONCLUSIVE      3u

#define EAC_SELF_MEM_UNCHECKED            0u
#define EAC_SELF_MEM_CONSISTENT           1u
#define EAC_SELF_MEM_MISMATCH             2u

#define EAC_SELF_PHYS_UNCHECKED           0u
#define EAC_SELF_PHYS_CONSISTENT          1u
#define EAC_SELF_PHYS_MISMATCH            2u
#define EAC_SELF_PHYS_INCOMPLETE          3u

#define EAC_SELF_BASELINE_UNCHECKED       0u
#define EAC_SELF_BASELINE_OK              1u
#define EAC_SELF_BASELINE_NO_PATH         2u
#define EAC_SELF_BASELINE_HEADER_FAILED   3u
#define EAC_SELF_BASELINE_NO_TEXT         4u
#define EAC_SELF_BASELINE_VERSION_UNKNOWN 5u

#define EAC_SELF_DISK_UNCHECKED           0u
#define EAC_SELF_DISK_CONSISTENT          1u
#define EAC_SELF_DISK_MISMATCH            2u
#define EAC_SELF_DISK_READ_FAILED         3u
#define EAC_SELF_DISK_VERSION_CHANGED     4u
#define EAC_SELF_DISK_NO_BASELINE         5u
#define EAC_SELF_DISK_VERSION_UNKNOWN     6u

typedef struct _EAC_STATUS_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int DriverState;
    unsigned int AuthFlags;
    unsigned int ProtectedPid;
    unsigned int ClientPid;
    unsigned int PendingWork;
    unsigned int OpenCount;
    unsigned int Capabilities;
    unsigned int LastReasonCode;
    unsigned int Reserved;
    wchar_t LastReason[EAC_STATUS_REASON_CHARS];
    unsigned int SelfCheckCompleted;
    unsigned int SelfResultValid;
    unsigned int SelfEnvironmentSkipped;
    unsigned int SelfOverallResult;
    unsigned int SelfMemoryState;
    unsigned int SelfPhysicalState;
    unsigned int SelfDiskState;
    unsigned int SelfBaselineState;
    unsigned long long SelfLastCheckTime;
} EAC_STATUS_OUTPUT;

typedef struct _EAC_HWID_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Reserved;
    unsigned int Reserved2;
    unsigned long long Fingerprint;
    wchar_t MachineGuid[64];
    wchar_t ComputerName[64];
    wchar_t CpuVendor[32];
    wchar_t CpuBrand[80];
    wchar_t BiosVendor[64];
    wchar_t BiosVersion[64];
    wchar_t BiosDate[32];
    wchar_t SystemManufacturer[64];
    wchar_t SystemProduct[64];
    wchar_t BoardManufacturer[64];
    wchar_t BoardProduct[64];
    wchar_t SmbiosUuid[64];
    wchar_t DiskSerial[64];
    unsigned int VolumeSerial;
    unsigned int MacCount;
    wchar_t MacAddresses[EAC_MAX_TRACKED_MACS][32];
    unsigned int SecureBootEnabled;
    unsigned int SecureBootCapable;
    unsigned int TpmPresent;
    unsigned int TpmVersion;
    unsigned int TpmStartMethod;
    unsigned int TpmFlags;
    unsigned long long TpmControlArea;
} EAC_HWID_OUTPUT;

#define EAC_CAP_DEEP          0x00000001u
#define EAC_CAP_KERNEL_CHECKS 0x00000002u
#define EAC_CAP_HWID          0x00000004u
#define EAC_CAP_SECUREBOOT    0x00000008u
#define EAC_CAP_TPM           0x00000010u
#define EAC_CAP_SCREEN_CAPTURE 0x00000020u
#define EAC_CAP_DMA_GUARD     0x00000040u
#define EAC_CAP_TARGET_PID    0x00000080u
// V16 retains the wire numbers. ENFORCE, PHYS_RW and READ_PROCESS reject requests.
#define EAC_CAP_RESTRICTED_IO 0x00000100u
#define EAC_PROTECT_FLAG_AUTO_FOLLOW 0x00000001u
#define EAC_PROTECT_FLAG_RESERVED_0x2 0x00000002u  // reserved legacy bit; unsupported, rejected
#define EAC_PROTECT_FLAG_ALLOW_UNSECURE_BOOT 0x00000004u
#define EAC_PROTECT_FLAG_REQUIRE_TPM 0x00000008u
#define EAC_PROTECT_FLAGS_SUPPORTED (EAC_PROTECT_FLAG_AUTO_FOLLOW | EAC_PROTECT_FLAG_ALLOW_UNSECURE_BOOT | EAC_PROTECT_FLAG_REQUIRE_TPM)
#define EAC_IOCTL_MAGIC       0x0000024Cu
#define EAC_RESPONSE_MAGIC    0x01343BEBu


// ---- enumeration and screen-capture APIs ----
typedef struct _EAC_PROCESS_INFO {
    unsigned int Pid;
    unsigned int Ppid;
    unsigned int Threads;
    unsigned int Handles;
    unsigned long long CreateTime;
    wchar_t Name[EAC_PROCESS_NAME_CHARS];
} EAC_PROCESS_INFO;

typedef struct _EAC_MODULE_INFO {
    unsigned long long Base;
    unsigned int Size;
    unsigned int Reserved;
    wchar_t Name[EAC_MODULE_NAME_CHARS];
    wchar_t Path[EAC_MODULE_NAME_CHARS];
} EAC_MODULE_INFO;

typedef struct _EAC_THREAD_INFO {
    unsigned int Tid;
    unsigned int Reserved;
} EAC_THREAD_INFO;

typedef struct _EAC_PROCESS_LIST_INPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Version;
    unsigned int StartIndex;
    unsigned int MaxCount;
    unsigned int Reserved;
} EAC_PROCESS_LIST_INPUT;

typedef struct _EAC_PROCESS_LIST_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Status;
    unsigned int TotalCount;
    unsigned int StartIndex;
    unsigned int Count;
    unsigned int Reserved;
    EAC_PROCESS_INFO Entries[EAC_MAX_PROCESS_ENTRIES];
} EAC_PROCESS_LIST_OUTPUT;

typedef struct _EAC_MODULE_LIST_INPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Version;
    unsigned int StartIndex;
    unsigned int MaxCount;
    unsigned int Reserved;
} EAC_MODULE_LIST_INPUT;

typedef struct _EAC_MODULE_LIST_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Status;
    unsigned int TotalCount;
    unsigned int StartIndex;
    unsigned int Count;
    unsigned int Reserved;
    EAC_MODULE_INFO Entries[EAC_MAX_KERNEL_MODULE_ENTRIES];
} EAC_MODULE_LIST_OUTPUT;

typedef struct _EAC_PROCESS_MODULES_INPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Version;
    unsigned int Pid;
    unsigned int MaxCount;
    unsigned int Reserved;
} EAC_PROCESS_MODULES_INPUT;

typedef struct _EAC_PROCESS_MODULES_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Status;
    unsigned int Pid;
    unsigned int Count;
    unsigned int Reserved;
    unsigned int Reserved2;
    EAC_MODULE_INFO Entries[EAC_MAX_PROCESS_MODULE_ENTRIES];
} EAC_PROCESS_MODULES_OUTPUT;

typedef struct _EAC_THREAD_LIST_INPUT {
    unsigned int Size;
    unsigned int Magic;
    unsigned int Version;
    unsigned int Pid;
    unsigned int MaxCount;
    unsigned int Reserved;
} EAC_THREAD_LIST_INPUT;

typedef struct _EAC_THREAD_LIST_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Status;
    unsigned int Pid;
    unsigned int Count;
    unsigned int Reserved;
    unsigned int Reserved2;
    EAC_THREAD_INFO Entries[EAC_MAX_THREAD_ENTRIES];
} EAC_THREAD_LIST_OUTPUT;

#define EAC_CAPTURE_KIND_PROCESS        1u
#define EAC_CAPTURE_KIND_MODULE         2u
#define EAC_CAPTURE_FLAG_RUNNING        0x00000001u
#define EAC_CAPTURE_FLAG_RECENT         0x00000002u
#define EAC_CAPTURE_FLAG_PROTECTED_TARGET 0x00000004u
#define EAC_CAPTURE_FLAG_RUNNING_TRUNCATED 0x00000008u

typedef struct _EAC_CAPTURE_INFO {
    unsigned int Pid;
    unsigned int Kind;
    unsigned int Reserved;
    unsigned int Reserved2;
    unsigned long long Timestamp;
    wchar_t Name[EAC_CAPTURE_NAME_CHARS];
} EAC_CAPTURE_INFO;

typedef struct _EAC_CAPTURE_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Status;
    unsigned int Flags;
    unsigned int RunningCount;
    unsigned int EventCount;
    unsigned int DroppedEvents;
    unsigned int ProtectedPid;
    unsigned int Reserved;
    EAC_CAPTURE_INFO Running[EAC_CAPTURE_MAX_RUNNING];
    EAC_CAPTURE_INFO Events[EAC_CAPTURE_MAX_EVENTS];
} EAC_CAPTURE_OUTPUT;


#define EAC_DMA_FLAG_IOMMU_AVAILABLE      0x00000001u
#define EAC_DMA_FLAG_IOMMU_ACTIVE         0x00000002u
#define EAC_DMA_FLAG_VBS                  0x00000004u
#define EAC_DMA_FLAG_HVCI                 0x00000008u
#define EAC_DMA_FLAG_SECURE_BOOT          0x00000010u
#define EAC_DMA_FLAG_TPM                  0x00000020u
#define EAC_DMA_FLAG_PCIE_ANOMALY         0x00000040u
#define EAC_DMA_FLAG_PCIE_FPGA_CANDIDATE  0x00000080u
#define EAC_DMA_FLAG_PCIE_UNCLASSIFIED    0x00000100u
#define EAC_DMA_FLAG_PCIE_NO_DSN          0x00000200u
#define EAC_DMA_FLAG_DMA_HELPER_DRIVER    0x00000400u
#define EAC_DMA_FLAG_PHYSICAL_MEMORY_HANDLE 0x00000800u

typedef struct _EAC_DMA_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Status;
    unsigned int Flags;
    unsigned int DmaProtectionsAvailable;
    unsigned int DmaProtectionsInUse;
    unsigned int VbsEnabled;
    unsigned int HvciEnabled;
    unsigned int SecureBootEnabled;
    unsigned int TpmPresent;
    unsigned int PcieDeviceCount;
    unsigned int SuspiciousPcieCount;
    unsigned int DmaHelperCount;
    unsigned int PhysicalMemoryHandleCount;
    unsigned int DmaRiskScore;
    unsigned int Reserved;
    unsigned long long LastCheckTime;
} EAC_DMA_OUTPUT;

#define IOCTL_EAC_SCAN  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_PING  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_HWID  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_PROTECT CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_ENFORCE CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_PHYS_RW CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_READ_PROCESS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_PROCESS_LIST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_MODULE_LIST CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_PROCESS_MODULES CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80A, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_PROCESS_THREADS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80B, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_CAPTURE_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80C, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define IOCTL_EAC_DMA_STATUS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x80D, METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)
#define EAC_PHYS_MAX_DATA 4096

#define EAC_ENFORCE_CMD_SUSPEND   1u
#define EAC_ENFORCE_CMD_RESUME    2u
#define EAC_ENFORCE_CMD_TERMINATE 3u


// ---- merged minifilter communication port ABI ----
#define EAC_FILTER_PORT_NAME          L"\\EacGuardFilterPort"
#define EAC_FILTER_VERSION            0x00010000u
#define EAC_FILTER_OUTPUT_MAGIC       0x01343BECu
#define EAC_FILTER_MAX_EVENTS         64
#define EAC_FILTER_EVENT_NAME_CHARS   128

typedef struct _EAC_FILTER_EVENT {
    unsigned int Pid;
    unsigned int Operation;
    unsigned int Blocked;
    unsigned int Reserved;
    wchar_t Name[EAC_FILTER_EVENT_NAME_CHARS];
} EAC_FILTER_EVENT;

typedef struct _EAC_FILTER_OUTPUT {
    unsigned int Size;
    unsigned int Version;
    unsigned int Magic;
    unsigned int Count;
    EAC_FILTER_EVENT Events[EAC_FILTER_MAX_EVENTS];
} EAC_FILTER_OUTPUT;

#ifdef __cplusplus
}
#endif

#endif

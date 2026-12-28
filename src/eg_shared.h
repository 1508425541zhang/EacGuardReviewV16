#pragma once
// Internal kernel types and helper prototypes for EacGuard.sys.
#include <ntifs.h>
#include <ntstrsafe.h>
#include <ntimage.h>
#include <intrin.h>
#include "eac_guard_ioctl.h"

// ---- fallback constants/types not exposed by some WDK headers ----
#ifndef STATUS_BUSY
#define STATUS_BUSY ((NTSTATUS)0x000000C0L)
#endif
#ifndef PROCESS_VM_OPERATION
#define PROCESS_VM_OPERATION 0x0008
#endif
#ifndef PROCESS_VM_READ
#define PROCESS_VM_READ 0x0010
#endif
#ifndef PROCESS_VM_WRITE
#define PROCESS_VM_WRITE 0x0020
#endif
#ifndef PROCESS_CREATE_THREAD
#define PROCESS_CREATE_THREAD 0x0002
#endif
#ifndef PROCESS_DUP_HANDLE
#define PROCESS_DUP_HANDLE 0x0040
#endif
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE 0x0001
#endif
#ifndef PROCESS_SET_INFORMATION
#define PROCESS_SET_INFORMATION 0x0200
#endif
#ifndef PROCESS_SUSPEND_RESUME
#define PROCESS_SUSPEND_RESUME 0x0800
#endif
#ifndef PROCESS_QUERY_INFORMATION
#define PROCESS_QUERY_INFORMATION 0x0400
#endif
#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif
#ifndef THREAD_QUERY_LIMITED_INFORMATION
#define THREAD_QUERY_LIMITED_INFORMATION 0x0800
#endif
#ifndef MEM_IMAGE
#define MEM_IMAGE 0x1000000
#endif
#ifndef MEM_PRIVATE
#define MEM_PRIVATE 0x20000
#endif
#ifndef MEM_MAPPED
#define MEM_MAPPED 0x40000
#endif
#ifndef PAGE_EXECUTE_READWRITE
#define PAGE_EXECUTE_READWRITE 0x40
#endif
#ifndef PAGE_EXECUTE_WRITECOPY
#define PAGE_EXECUTE_WRITECOPY 0x80
#endif
#ifndef SECTION_QUERY
#define SECTION_QUERY 0x0001
#endif
#ifndef FILE_READ_ATTRIBUTES
#define FILE_READ_ATTRIBUTES 0x0080
#endif
#ifndef FILE_SHARE_READ
#define FILE_SHARE_READ 0x00000001
#endif
#ifndef FILE_SHARE_WRITE
#define FILE_SHARE_WRITE 0x00000002
#endif
#ifndef FILE_ATTRIBUTE_NORMAL
#define FILE_ATTRIBUTE_NORMAL 0x00000080
#endif
#ifndef FILE_OPEN
#define FILE_OPEN 0x00000001
#endif
#ifndef FILE_SYNCHRONOUS_IO_NONALERT
#define FILE_SYNCHRONOUS_IO_NONALERT 0x00000020
#endif
#ifndef FILE_NON_DIRECTORY_FILE
#define FILE_NON_DIRECTORY_FILE 0x00000040
#endif
#ifndef OBJ_KERNEL_HANDLE
#define OBJ_KERNEL_HANDLE 0x00000200
#endif
#ifndef OBJ_CASE_INSENSITIVE
#define OBJ_CASE_INSENSITIVE 0x00000040
#endif
#ifndef KEY_READ
#define KEY_READ 0x20019
#endif
#ifndef DIRECTORY_QUERY
#define DIRECTORY_QUERY 0x0001
#endif

// Missing public declarations (verified against ntoskrnl.lib exports).
extern "C" {
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG SystemInformationClass,
    PVOID SystemInformation, ULONG SystemInformationLength, PULONG ReturnLength);
NTKERNELAPI PPEB PsGetProcessPeb(PEPROCESS Process);
NTKERNELAPI PVOID PsGetProcessSectionBaseAddress(PEPROCESS Process);
NTKERNELAPI BOOLEAN PsIsProcessBeingDebugged(PEPROCESS Process);
NTKERNELAPI PVOID PsGetProcessWow64Process(PEPROCESS Process);
NTKERNELAPI PUCHAR PsGetProcessImageFileName(PEPROCESS Process);

NTKERNELAPI NTSTATUS MmCopyVirtualMemory(PEPROCESS SourceProcess, PVOID SourceAddress,
    PEPROCESS TargetProcess, PVOID TargetAddress, SIZE_T BufferSize,
    KPROCESSOR_MODE PreviousMode, PSIZE_T ReturnSize);
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationProcess(HANDLE ProcessHandle,
    PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation,
    ULONG ProcessInformationLength, PULONG ReturnLength);
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(HANDLE ThreadHandle,
    THREADINFOCLASS ThreadInformationClass, PVOID ThreadInformation,
    ULONG ThreadInformationLength, PULONG ReturnLength);
NTSYSAPI NTSTATUS NTAPI ZwQueryDirectoryObject(HANDLE DirectoryHandle, PVOID Buffer,
    ULONG Length, BOOLEAN ReturnSingleEntry, BOOLEAN RestartScan,
    PULONG Context, PULONG ReturnLength);
NTKERNELAPI NTSTATUS ObReferenceObjectByName(PUNICODE_STRING ObjectName, ULONG Attributes,
    PACCESS_STATE PassedAccessState, ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType,
    KPROCESSOR_MODE AccessMode, PVOID ParseContext, PVOID *Object);
extern POBJECT_TYPE *IoDriverObjectType;
}

#define EG_TAG_PROCLIST  'tsoP'
#define EG_TAG_MODLIST  'tsdM'
#define EG_TAG_REPORT   'tpoR'
#define EG_TAG_TEMP     'pmeT'
#define EG_TAG_HANDLE   'dlaH'

#define EG_MAX_PROCESSES 1024
#define EG_MAX_MODULES   2048
#define EG_MAX_FINDINGS  EAC_MAX_FINDINGS
#define EG_SUSPICIOUS_ACCESS_MASK (PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE | \
    PROCESS_CREATE_THREAD | PROCESS_DUP_HANDLE | PROCESS_SUSPEND_RESUME)

// ---- private NT structures (x64 layout) ----
typedef struct _EG_SYSTEM_THREAD_INFORMATION {
    LARGE_INTEGER KernelTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER CreateTime;
    ULONG WaitTime;
    PVOID StartAddress;
    CLIENT_ID ClientId;
    LONG Priority;
    LONG BasePriority;
    ULONG ContextSwitches;
    ULONG ThreadState;
    ULONG WaitReason;
} EG_SYSTEM_THREAD_INFORMATION;

typedef struct _EG_SYSTEM_PROCESS_INFORMATION {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    LARGE_INTEGER WorkingSetPrivateSize;
    ULONG HardFaultCount;
    ULONG NumberOfThreadsHighWatermark;
    ULONGLONG CycleTime;
    LARGE_INTEGER CreateTime;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
    UNICODE_STRING ImageName;
    LONG BasePriority;
    HANDLE UniqueProcessId;
    HANDLE InheritedFromUniqueProcessId;
    ULONG HandleCount;
    ULONG SessionId;
    ULONG_PTR UniqueProcessKey;
    SIZE_T PeakVirtualSize;
    SIZE_T VirtualSize;
    ULONG PageFaultCount;
    SIZE_T PeakWorkingSetSize;
    SIZE_T WorkingSetSize;
    SIZE_T QuotaPeakPagedPoolUsage;
    SIZE_T QuotaPagedPoolUsage;
    SIZE_T QuotaPeakNonPagedPoolUsage;
    SIZE_T QuotaNonPagedPoolUsage;
    SIZE_T PagefileUsage;
    SIZE_T PeakPagefileUsage;
    SIZE_T PrivatePageCount;
    LARGE_INTEGER ReadOperationCount;
    LARGE_INTEGER WriteOperationCount;
    LARGE_INTEGER OtherOperationCount;
    LARGE_INTEGER ReadTransferCount;
    LARGE_INTEGER WriteTransferCount;
    LARGE_INTEGER OtherTransferCount;
} EG_SYSTEM_PROCESS_INFORMATION;

typedef struct _EG_RTL_PROCESS_MODULE_INFORMATION {
    HANDLE Section;
    PVOID MappedBase;
    PVOID ImageBase;
    ULONG ImageSize;
    ULONG Flags;
    USHORT LoadOrderIndex;
    USHORT InitOrderIndex;
    USHORT LoadCount;
    USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} EG_RTL_PROCESS_MODULE_INFORMATION;

typedef struct _EG_RTL_PROCESS_MODULES {
    ULONG NumberOfModules;
    EG_RTL_PROCESS_MODULE_INFORMATION Modules[1];
} EG_RTL_PROCESS_MODULES;

typedef struct _EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
} EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX;

typedef struct _EG_SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
} EG_SYSTEM_HANDLE_INFORMATION_EX;

typedef struct _EG_PROCESS_BASIC_INFORMATION {
    NTSTATUS ExitStatus;
    PPEB PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} EG_PROCESS_BASIC_INFORMATION;

typedef struct _EG_PEB {
    UCHAR InheritedAddressSpace;
    UCHAR ReadImageFileExecOptions;
    UCHAR BeingDebugged;
    UCHAR BitField;
    ULONG Padding0;
    HANDLE Mutant;
    PVOID ImageBaseAddress;
    PVOID Ldr;
    PVOID ProcessParameters;
    ULONG Padding1[4];
} EG_PEB;

typedef struct _EG_PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    UCHAR Pad[3];
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
    LIST_ENTRY InMemoryOrderModuleList;
    LIST_ENTRY InInitializationOrderModuleList;
} EG_PEB_LDR_DATA;

typedef struct _EG_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    ULONG Pad0;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
} EG_LDR_DATA_TABLE_ENTRY;

typedef struct _EG_SERVICE_TABLE_DESCRIPTOR {
    ULONG_PTR ServiceTableBase;
    ULONG_PTR ServiceCounterTableBase;
    ULONG NumberOfServices;
    ULONG Padding0;
    PUCHAR ParamTableBase;
} EG_SERVICE_TABLE_DESCRIPTOR;

typedef struct _EG_SYSTEM_POOLTAG_ENTRY {
    union {
        UCHAR Tag[4];
        ULONG TagUlong;
    };
    ULONG PagedAllocs;
    ULONG PagedFrees;
    SIZE_T PagedBytes;
    ULONG NonPagedAllocs;
    ULONG NonPagedFrees;
    SIZE_T NonPagedBytes;
} EG_SYSTEM_POOLTAG_ENTRY;

typedef struct _EG_SYSTEM_POOLTAG_INFORMATION {
    ULONG Count;
    EG_SYSTEM_POOLTAG_ENTRY TagInfo[1];
} EG_SYSTEM_POOLTAG_INFORMATION;

typedef struct _EG_SYSTEM_BIGPOOL_ENTRY {
    union {
        PVOID VirtualAddress;
        ULONG_PTR NonPaged : 1;
    };
    ULONG_PTR SizeInBytes;
    ULONG TagUlong;
    ULONG Padding;
} EG_SYSTEM_BIGPOOL_ENTRY;

typedef struct _EG_SYSTEM_BIGPOOL_INFORMATION {
    ULONG Count;
    ULONG Padding;
    EG_SYSTEM_BIGPOOL_ENTRY AllocatedInfo[1];
} EG_SYSTEM_BIGPOOL_INFORMATION;

typedef struct _EG_OBJECT_DIRECTORY_INFORMATION {
    UNICODE_STRING Name;
    UNICODE_STRING TypeName;
} EG_OBJECT_DIRECTORY_INFORMATION;

typedef struct _EG_OBJECT_TYPE_INFORMATION {
    UNICODE_STRING TypeName;
    ULONG TotalNumberOfObjects;
    ULONG TotalNumberOfHandles;
    ULONG TotalPagedPoolUsage;
    ULONG TotalNonPagedPoolUsage;
    ULONG TotalNamePoolUsage;
    ULONG TotalHandleTableUsage;
    ULONG HighWaterNumberOfObjects;
    ULONG HighWaterNumberOfHandles;
    ULONG HighWaterPagedPoolUsage;
    ULONG HighWaterNonPagedPoolUsage;
    ULONG HighWaterNamePoolUsage;
    ULONG HighWaterHandleTableUsage;
    ULONG InvalidAttributes;
    GENERIC_MAPPING GenericMapping;
    ULONG ValidAccessMask;
    BOOLEAN SecurityRequired;
    BOOLEAN MaintainHandleCount;
    UCHAR TypeIndex;
    CHAR ReservedByte;
    ULONG PoolType;
    ULONG DefaultPagedPoolCharge;
    ULONG DefaultNonPagedPoolCharge;
} EG_OBJECT_TYPE_INFORMATION;

// ---- serializable context ----
typedef struct _EG_PROCESS_ENTRY {
    ULONG Pid;
    ULONG Ppid;
    ULONG Threads;
    ULONG Handles;
    ULONGLONG CreateTime;
    WCHAR Name[260];
} EG_PROCESS_ENTRY;

typedef struct _EG_KERNEL_MODULE_INFO {
    ULONG_PTR Base;
    ULONG Size;
    WCHAR Name[260];
    WCHAR Path[260];
} EG_KERNEL_MODULE_INFO;

typedef struct _EG_MODULE_RANGE {
    ULONG_PTR Base;
    ULONG Size;
    WCHAR Name[260];
    WCHAR Path[260];
} EG_MODULE_RANGE;

C_ASSERT(sizeof(EG_SYSTEM_PROCESS_INFORMATION) == 0x100);
C_ASSERT(sizeof(EG_SYSTEM_THREAD_INFORMATION) == 0x50);
C_ASSERT(sizeof(EG_SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX) == 0x28);
C_ASSERT(sizeof(EG_RTL_PROCESS_MODULE_INFORMATION) == 296);

typedef struct _EG_REPORT {
    EAC_SCAN_OUTPUT *Out;
    ULONG TargetPid;
    ULONG Flags;
} EG_REPORT;

typedef struct _EG_TPM_INFO {
    BOOLEAN Present;
    ULONG Version;          // 0 = none, 12 = TCPA/TPM 1.2, 20 = TPM2
    ULONG StartMethod;
    ULONG Flags;
    ULONGLONG ControlArea;
    ULONG TableLength;
} EG_TPM_INFO;

// ---- shared globals (EacGuard.c) ----
extern volatile LONG g_ClientPid;
extern volatile LONG g_ProtectedPid;
extern volatile LONG g_AutoProtect;

// ---- util.c ----
PVOID EgAlloc(SIZE_T Size, ULONG Tag);
VOID  EgFree(PVOID P);
VOID  EgZero(PVOID P, SIZE_T Size);
VOID  EgWidenAscii(const UCHAR *Src, WCHAR *Dst, ULONG DstChars);
VOID  EgCopyUnicode(UNICODE_STRING *Dst, const WCHAR *Src, const WCHAR *Fallback);
VOID  EgBaseNameW(const WCHAR *Path, WCHAR *Out, ULONG OutChars);
BOOLEAN EgContainsIW(const WCHAR *Haystack, const WCHAR *Needle);
BOOLEAN EgEndsWithIW(const WCHAR *Str, const WCHAR *Suffix);
BOOLEAN EgEqualsIW(const WCHAR *A, const WCHAR *B);
VOID  EgAddFinding(EG_REPORT *Report, ULONG Id, ULONG Severity, ULONG Pid, ULONG Tid,
                   ULONG Aux, ULONGLONG Address, const WCHAR *Name, const WCHAR *Detail);
NTSTATUS EgQuerySystemInformation(ULONG Class, PVOID *Buffer, ULONG *SizeOut);
NTSTATUS EgGetProcessList(EG_PROCESS_ENTRY **List, PULONG Count);
NTSTATUS EgGetKernelModules(EG_KERNEL_MODULE_INFO **Modules, PULONG Count);
NTSTATUS EgGetProcessThreadIds(ULONG Pid, PULONG Tids, ULONG MaxTids, PULONG Count);
NTSTATUS EgReadProcessMemory(PEPROCESS Process, PVOID Address, PVOID Buffer, SIZE_T Size);
NTSTATUS EgReadProcessUnicode(PEPROCESS Process, UNICODE_STRING *RemoteUs, WCHAR *Out, ULONG OutChars);

// ---- file / registry helpers ----
NTSTATUS EgReadFileAtOffset(const WCHAR *Path, ULONGLONG Offset, PVOID Buffer, ULONG Length, PULONG BytesRead);
NTSTATUS EgReadFileAll(const WCHAR *Path, PVOID Buffer, ULONG Length, PULONG BytesRead);
NTSTATUS EgRegReadString(const WCHAR *KeyPath, const WCHAR *ValueName, WCHAR *Out, ULONG OutChars);
VOID EgExpandSystemPath(const WCHAR *Path, WCHAR *Out, ULONG OutChars);
VOID EgMakeNtPath(const WCHAR *Path, WCHAR *Out, ULONG OutChars);
VOID EgResolveDriverPath(const WCHAR *Path, WCHAR *Out, ULONG OutChars);
VOID EgCheckDmaPlatform(EG_REPORT *Report);
VOID EgCheckDmaHelperDrivers(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckHardwareModuleIntegrity(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckPciDevices(EG_REPORT *Report);
VOID EgCheckBootConfiguration(EG_REPORT *Report);
BOOLEAN EgQuerySecureBootState(BOOLEAN *Enabled, BOOLEAN *Capable);
VOID EgQueryTpmInfo(EG_TPM_INFO *Info);
VOID EgCheckHardwareTrust(EG_REPORT *Report);
NTSTATUS EgRegReadBinary(const WCHAR *KeyPath, const WCHAR *ValueName, PVOID *OutBuf, PULONG OutSize);

// ---- process.c ----
BOOLEAN EgReadModulesFromPeb(PEPROCESS Process, EG_MODULE_RANGE *Modules, ULONG MaxModules, PULONG OutCount);
BOOLEAN EgGetProcessImagePath(PEPROCESS Process, WCHAR *Path, ULONG Chars);
BOOLEAN EgGetProcessName(PEPROCESS Process, WCHAR *Name, ULONG Chars);
VOID EgCheckHiddenProcesses(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount);
VOID EgCheckSuspiciousProcessNames(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount);
VOID EgScanProcessModulesAll(EG_REPORT *Report, EG_PROCESS_ENTRY *Procs, ULONG ProcCount);
VOID EgScanTargetProcess(EG_REPORT *Report, ULONG TargetPid, PEPROCESS Target);

// ---- handles.c ----
VOID EgCheckHandlesToProcess(EG_REPORT *Report, ULONG ProtectedPid);
VOID EgCheckPhysicalMemoryHandles(EG_REPORT *Report);
VOID EgCheckPhysicalMemoryHandlesLimited(EG_REPORT *Report, ULONG MaxHandles);

// ---- kernel.c ----
VOID EgCheckKernelModules(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckDriverObjects(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckSsdt(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckKernelPatches(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckLoadedModuleHeaders(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckHalDispatchTable(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckPoolTags(EG_REPORT *Report);
VOID EgCheckBigPoolTdl(EG_REPORT *Report);
VOID EgCheckVmAndDebugger(EG_REPORT *Report);

// ---- hwid.c ----
VOID EgCollectHwid(EAC_HWID_OUTPUT *Out);

// ---- monitor.c ----
NTSTATUS EgInitWfp(PDEVICE_OBJECT DeviceObject);
NTSTATUS EgUnregisterWfp(VOID);
NTSTATUS EgInitMinifilter(PDRIVER_OBJECT DriverObject);
NTSTATUS EgUnregisterMinifilter(VOID);
NTSTATUS EgInitProcessMonitor(VOID);
NTSTATUS EgUnregisterProcessMonitor(VOID);
VOID EgFlushProcessEvents(EG_REPORT *Report);


// ---- monitor extra (thread/image/ob) ----
NTSTATUS EgInitThreadImageMonitor(VOID);
NTSTATUS EgUnregisterThreadImageMonitor(VOID);
NTSTATUS EgInitNmiMonitor(VOID);
NTSTATUS EgUnregisterNmiMonitor(VOID);
VOID EgFlushThreadEvents(EG_REPORT *Report);
VOID EgFlushImageEvents(EG_REPORT *Report);
NTSTATUS EgInitObCallbacks(VOID);
NTSTATUS EgUnregisterObCallbacks(VOID);

// ---- registry.c ----
NTSTATUS EgInitRegistryMonitor(PDRIVER_OBJECT DriverObject);
NTSTATUS EgUnregisterRegistryMonitor(VOID);
VOID EgFlushRegistryEvents(EG_REPORT *Report);

// ---- integrity.c ----
NTSTATUS EgInitSelfIntegrity(PDRIVER_OBJECT DriverObject);
VOID EgResetSelfIntegrityState(VOID);
VOID EgCheckSelfIntegrity(EG_REPORT *Report);
VOID EgCheckPhysicalMemoryImages(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckUnbackedKernelThreads(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);
VOID EgCheckCurrentStack(EG_REPORT *Report, EG_KERNEL_MODULE_INFO *Mods, ULONG ModCount);

// ---- entry ----
VOID EgRunScan(EAC_SCAN_OUTPUT *Out, EAC_SCAN_INPUT *Input, PEPROCESS Target);

// Deterministic user-mode checks for V16. No OS process, device or thread access.
// The script includes the original C++ bodies and both relevant IOCTL branches.
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <cstdint>
#include "eac_guard_ioctl.h"

static unsigned assertions;
#define CHECK(c) do { ++assertions; if (!(c)) { \
    std::fprintf(stderr,"FAIL line %d: %s\n", __LINE__, #c); std::exit(1); } } while (false)
using VOID=void; using PVOID=void*; using WCHAR=wchar_t; using ULONG=unsigned long;
using LONG=long; using ULONGLONG=unsigned long long; using ULONG_PTR=uintptr_t;
using NTSTATUS=LONG; using ACCESS_MASK=ULONG; using BOOLEAN=bool; using KIRQL=int;
using HANDLE=void*; using PDEVICE_OBJECT=void*; using PIO_WORKITEM=void*;
#define NT_SUCCESS(s) ((s)>=0)
#define RTL_NUMBER_OF(a) (sizeof(a)/sizeof((a)[0]))
#define UNREFERENCED_PARAMETER(a) (void)(a)
#define RtlCopyMemory std::memcpy
#define RtlZeroMemory(p,n) std::memset((p),0,(n))
#define RtlStringCchPrintfW std::swprintf
constexpr bool TRUE=true, FALSE=false;
// Mock-only status labels use the NT_SUCCESS sign convention.
enum : LONG { STATUS_SUCCESS=0, STATUS_PENDING=259, STATUS_INVALID_CID=-1,
    STATUS_PROCESS_IS_TERMINATING=-2, STATUS_ACCESS_DENIED=-3, STATUS_DEVICE_BUSY=-4,
    STATUS_INSUFFICIENT_RESOURCES=-5, STATUS_DELETE_PENDING=-6, STATUS_INVALID_PARAMETER=-7,
    STATUS_INVALID_DEVICE_STATE=-8, STATUS_BUFFER_TOO_SMALL=-9, STATUS_INVALID_DEVICE_REQUEST=-10,
    STATUS_NOT_SUPPORTED=-11, STATUS_QUERY_FAILURE=-12 };
enum : ULONG { PROCESS_QUERY_INFORMATION=0x400, PROCESS_SET_INFORMATION=0x200,
    PROCESS_VM_READ=0x10, PROCESS_VM_WRITE=0x20, PROCESS_VM_OPERATION=8, PROCESS_CREATE_THREAD=2,
    PROCESS_DUP_HANDLE=0x40, PROCESS_SUSPEND_RESUME=0x800, PROCESS_TERMINATE=1,
    THREAD_GET_CONTEXT=8, THREAD_SET_CONTEXT=0x10, THREAD_SUSPEND_RESUME=2,
    THREAD_TERMINATE=1, THREAD_SET_INFORMATION=0x20,
    OBJ_KERNEL_HANDLE=0x200, OBJ_FORCE_ACCESS_CHECK=0x400, FILE_DEVICE_UNKNOWN=0x22,
    METHOD_BUFFERED=0, FILE_READ_DATA=1, FILE_WRITE_DATA=2,
    IRP_MJ_CREATE=0, IRP_MJ_CLOSE=2, IRP_MJ_CLEANUP=18, FILE_OPENED=1,
    OB_OPERATION_HANDLE_CREATE=1, OB_OPERATION_HANDLE_DUPLICATE=2 };
enum { KernelMode, UserMode, ObjectBasicInformation, DelayedWorkQueue, EG_TAG_TEMP };
constexpr int IO_NO_INCREMENT=0, PASSIVE_LEVEL=0, EgStateRunning=2, OB_PREOP_SUCCESS=0;
struct LARGE_INTEGER { long long QuadPart; };
struct Process { ULONG id; NTSTATUS state=STATUS_PENDING; int refs=0, holds=0; };
using PEPROCESS=Process*; struct Thread { PEPROCESS owner; }; using PETHREAD=Thread*;
static Process launcher{1000}, game{3000}, other{4000}, reused{4000}, worker{4};
static Process *current=&launcher, *lookupOther=&other;
static int processType=1, threadType=2;
static int *PsProcessType=&processType, *PsThreadType=&threadType;
struct PUBLIC_OBJECT_BASIC_INFORMATION { ACCESS_MASK GrantedAccess; };
struct EG_TPM_INFO { bool Present; };
struct Control { ULONG IoControlCode, InputBufferLength, OutputBufferLength; };
struct Stack { ULONG MajorFunction; struct { Control DeviceIoControl; } Parameters; };
using PIO_STACK_LOCATION=Stack*;
struct IrpData {
    Stack stack{}; int RequestorMode=UserMode;
    struct { NTSTATUS Status; ULONG_PTR Information; } IoStatus{};
    struct { void* SystemBuffer; } AssociatedIrp{};
    bool pending=false, completed=false;
};
using PIRP=IrpData*;
struct ObArgs { struct Rights {ACCESS_MASK DesiredAccess;} CreateHandleInformation, DuplicateHandleInformation; };
struct ObInfo { bool KernelHandle; int ObjectType; void *Object; ULONG Operation; ObArgs* Parameters; };
using POB_PRE_OPERATION_INFORMATION=ObInfo*; using OB_PREOP_CALLBACK_STATUS=int;

static volatile LONG g_ClientPid, g_ProtectedPid, g_AutoProtect, g_IntegrityRevoked, g_AuthReasonCode;
static volatile LONG g_OpenCount, g_Unloading, g_PendingWork, g_ScanBusy, g_KillSwitch;
static volatile LONG g_Armed=1, g_LifecycleState=EgStateRunning;
static WCHAR g_AuthReason[EAC_STATUS_REASON_CHARS];
static bool g_WorkLockInit=true, g_WorkDrained, g_ControlRundown;
static int g_WorkLock, g_AuthLock, depth, g_ScanDiagnostics, device;
static PDEVICE_OBJECT g_DeviceObject=&device;
static struct {
    bool denyOpen, shortReply, denySync, exitInSync, exitAfterSync, revokeInSync;
    bool noFirmware, noBoot, noTpm, noContext, noItem, noApc, noRundown;
    NTSTATUS queryResult; ACCESS_MASK strip;
} fault;
static unsigned allocs, frees, opens, closes, lookups, releases, locks, unlocks;
static ACCESS_MASK requested;
static int firmwareCalls;
static LONG InterlockedExchange(volatile LONG* a,LONG b){LONG old=*a; *a=b; return old;}
static LONG InterlockedCompareExchange(volatile LONG* a,LONG b,LONG c){return *a==c?InterlockedExchange(a,b):*a;}
static LONG InterlockedIncrement(volatile LONG* a){return ++*a;}
static LONG InterlockedDecrement(volatile LONG* a){return --*a;}
static void KeAcquireSpinLock(int* lock,int* old){CHECK(!*lock); *old=depth; *lock=++depth;}
static void KeReleaseSpinLock(int* lock,int old){CHECK(*lock==depth && old==depth-1); *lock=0; --depth;}
static void KeAcquireSpinLockAtDpcLevel(int* lock){CHECK(depth==1); int old; KeAcquireSpinLock(lock,&old);}
static void KeReleaseSpinLockFromDpcLevel(int* lock){KeReleaseSpinLock(lock,1);}
static void KeClearEvent(bool* flag){*flag=false;}
static void KeSetEvent(bool* flag,int,bool){*flag=true;}
static int KeGetCurrentIrql(){return depth;}
static bool KeAreAllApcsDisabled(){return fault.noApc;}
static bool ExAcquireRundownProtection(bool* p){CHECK(!*p);return *p=!fault.noRundown;}
static void ExReleaseRundownProtection(bool* p){CHECK(*p); *p=false;}
static void KeQuerySystemTime(LARGE_INTEGER* t){t->QuadPart=1;}
static void RtlStringCchCopyW(wchar_t* a,size_t n,const wchar_t* b){CHECK(wcscpy_s(a,n,b)==0);}
static HANDLE PsGetProcessId(Process* p){return reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(p->id));}
static Process* PsGetCurrentProcess(){return current;}
static HANDLE PsGetCurrentProcessId(){return PsGetProcessId(current);}
static Process* PsGetThreadProcess(Thread* t){return t->owner;}
static NTSTATUS PsLookupProcessByProcessId(HANDLE id, Process** result){
    CHECK(!depth && current!=&worker);
    Process* list[]={&launcher,&game,lookupOther};
    for(auto p:list) if(PsGetProcessId(p)==id){++p->refs;++lookups; *result=p;return STATUS_SUCCESS;}
    return STATUS_INVALID_CID;
}
static NTSTATUS PsGetProcessExitStatus(Process* p){CHECK(p->refs>0);return p->state;}
static void ObDereferenceObject(Process* p){CHECK(p->refs>0&&!p->holds);--p->refs;++releases;}
static NTSTATUS ObOpenObjectByPointer(Process* p,ULONG flags,void*,ULONG mask,int type,int mode,HANDLE* h){
    CHECK(!depth && p!=current && p->refs && type==processType && mode==KernelMode);
    CHECK(flags==(OBJ_KERNEL_HANDLE|OBJ_FORCE_ACCESS_CHECK));
    requested=mask;
    if(fault.denyOpen)return STATUS_ACCESS_DENIED;
    *h=p; ++opens; return STATUS_SUCCESS;
}
static NTSTATUS ZwQueryObject(HANDLE h,int cls,PUBLIC_OBJECT_BASIC_INFORMATION* info,ULONG size,ULONG* n){
    CHECK(h && cls==ObjectBasicInformation && size==sizeof(*info));
    info->GrantedAccess=requested & ~fault.strip; *n=fault.shortReply?size-1:size;
    return fault.queryResult;
}
static void ZwClose(HANDLE h){CHECK(h && opens>closes); ++closes;}
static LONG EgAuthRevoke();
static NTSTATUS PsAcquireProcessExitSynchronization(Process* p){
    CHECK(!depth && p->refs && !p->holds);
    if(fault.denySync)return STATUS_PROCESS_IS_TERMINATING;
    ++locks; ++p->holds;
    if(fault.exitInSync)p->state=STATUS_SUCCESS;
    if(fault.revokeInSync)EgAuthRevoke();
    return STATUS_SUCCESS;
}
static void PsReleaseProcessExitSynchronization(Process* p){
    CHECK(!depth && p->holds==1);--p->holds;++unlocks;
    if(fault.exitAfterSync)p->state=STATUS_SUCCESS;
}
static bool EgQuerySecureBootState(bool* enabled,bool* capable){
    CHECK(!depth && locks==unlocks);++firmwareCalls;*enabled=!fault.noBoot;*capable=true;return !fault.noFirmware;
}
static void EgQueryTpmInfo(EG_TPM_INFO* t){CHECK(!depth && locks==unlocks);t->Present=!fault.noTpm;}
static Stack* IoGetCurrentIrpStackLocation(PIRP irp){return &irp->stack;}
static void IoCompleteRequest(PIRP irp,int){CHECK(!depth && !irp->completed);irp->completed=true;}
static NTSTATUS IoValidateDeviceIoControlAccess(PIRP,ULONG){return STATUS_SUCCESS;}
static void IoMarkIrpPending(PIRP irp){CHECK(!irp->pending);irp->pending=true;}
using Work=void(*)(PDEVICE_OBJECT,void*);
static Work work;
static void* context;
static void IoQueueWorkItem(void* item,Work fn,int queue,void* arg){
    CHECK(!depth && !work && item && queue==DelayedWorkQueue);work=fn;context=arg;
}
static void* EgAlloc(size_t n,int){
    CHECK(!depth);if(fault.noContext)return nullptr;
    ++allocs;return std::calloc(1,n);
}
static void* IoAllocateWorkItem(PDEVICE_OBJECT d){CHECK(d==g_DeviceObject);return fault.noItem?nullptr:EgAlloc(1,0);}
static void EgFree(void* p){CHECK(!depth && p);++frees;std::free(p);}
static void IoFreeWorkItem(void* p){EgFree(p);}

struct EG_REPORT { EAC_SCAN_OUTPUT* Out; ULONG TargetPid, Flags; };
struct EG_PROCESS_ENTRY {};
struct EG_KERNEL_MODULE_INFO {};
static struct Trace { Process* target; ULONG handles, flags, budget; int incomplete, all, scans; } trace;
static NTSTATUS EgGetProcessList(EG_PROCESS_ENTRY** p,ULONG* count){
    *p=static_cast<EG_PROCESS_ENTRY*>(EgAlloc(sizeof(**p),0));*count=1;return STATUS_SUCCESS;
}
static NTSTATUS EgGetKernelModules(EG_KERNEL_MODULE_INFO**,ULONG*){return STATUS_QUERY_FAILURE;}
static void EgScanTargetProcess(EG_REPORT* r,ULONG pid,Process* p){
    CHECK(p && p->id==pid && pid==r->TargetPid && p->refs==1 && p->holds==1 && current==&worker);
    ++trace.scans;trace.flags=r->Flags;trace.target=p;
}
static void EgCheckHandlesToProcess(EG_REPORT* r,ULONG pid){CHECK(r->TargetPid==pid);trace.handles=pid;}
static void EgCheckPhysicalMemoryHandlesLimited(EG_REPORT*,ULONG budget){trace.budget=budget;}
static void EgIncompleteSnapshot(EG_REPORT*,const wchar_t*,int){++trace.incomplete;}
static void EgScanProcessModulesAll(EG_REPORT*,EG_PROCESS_ENTRY*,ULONG){++trace.all;}
#define STUB(name) static void name(...) {}
STUB(EgDmaBeginScan) STUB(EgFlushProcessEvents) STUB(EgFlushThreadEvents) STUB(EgFlushImageEvents)
STUB(EgFlushDwmDxgiEvents) STUB(EgFlushRegistryEvents) STUB(EgCheckSelfIntegrity)
STUB(EgCheckHiddenProcesses) STUB(EgCheckSuspiciousProcessNames) STUB(EgCheckScreenCaptureTools)
STUB(EgProcessIndexRefreshFromList) STUB(EgThreadTreeRefresh) STUB(EgCheckThreadCidTable)
STUB(EgCheckKernelModules) STUB(EgCheckLoadedModuleChain) STUB(EgCheckWin32kDxgInterface)
STUB(EgCheckDwmModuleSnapshot) STUB(EgCheckPageTableConsistency) STUB(EgCheckDriverObjects)
STUB(EgCheckSsdt) STUB(EgCheckKernelPatches) STUB(EgCheckLoadedModuleHeaders)
STUB(EgCheckHardwareModuleIntegrity) STUB(EgCheckDmaHelperDrivers) STUB(EgCheckHalDispatchTable)
STUB(EgCheckPhysicalMemoryImages) STUB(EgCheckUnbackedKernelThreads) STUB(EgCheckCurrentStack)
STUB(EgCheckNmiSampling) STUB(EgCheckDpcStackSampling) STUB(EgCheckApcStackSampling)
STUB(EgCheckPoolTags) STUB(EgCheckBigPoolTdl) STUB(EgCheckVmAndDebugger) STUB(EgCheckDmaPlatform)
STUB(EgCheckPciDevices) STUB(EgCheckBootConfiguration) STUB(EgCheckHardwareTrust)
STUB(EgDmaFinalizeScan) STUB(EgAddFinding) STUB(EgFinishScanDiagnostics)
STUB(EgAppendBlockedFileFinding) STUB(EgCollectHwid)
#include "production.inl"

static void balanced(){
    CHECK(allocs==frees && opens==closes && lookups==releases && locks==unlocks);
    CHECK(!depth && !work && !g_ControlRundown && !g_ScanBusy && !g_PendingWork);
}
static void deviceEvent(ULONG op,NTSTATUS status=STATUS_SUCCESS){
    IrpData irp{};irp.stack.MajorFunction=op;
    CHECK(EgDispatchCreateClose(g_DeviceObject,&irp)==status);
    CHECK(irp.completed && irp.IoStatus.Status==status);
}
static void checkAuth(ULONG pid,ULONG expected){
    ULONG flags=0, bound=0, follow=0, revoked=0, reason=0; WCHAR text[128]{};
    EgAuthGetStatus(&flags,&bound,&follow,&revoked,&reason,text,128);
    CHECK(bound==pid && flags==expected && bound==static_cast<ULONG>(EgAuthGetProtectedPid()));
    CHECK((follow!=0)==((flags&EAC_AUTH_FLAG_AUTO_FOLLOW)!=0));
    CHECK((revoked!=0)==((flags&EAC_AUTH_FLAG_REVOKED)!=0));
}
static NTSTATUS protect(ULONG pid,ULONG flags=0){
    EAC_PROTECT_INPUT in{sizeof(in),pid,EAC_IOCTL_MAGIC,flags};
    EAC_PROTECT_OUTPUT out{};
    static_assert(sizeof(out)>=sizeof(in));
    std::memcpy(&out,&in,sizeof(in));
    IrpData irp{};irp.AssociatedIrp.SystemBuffer=&out;
    irp.stack.Parameters.DeviceIoControl={IOCTL_EAC_PROTECT,sizeof(in),sizeof(out)};
    auto st=EgDispatchDeviceControl(g_DeviceObject,&irp);
    CHECK(irp.completed && irp.IoStatus.Status==st);
    if(st==STATUS_SUCCESS)CHECK(out.Magic==EAC_RESPONSE_MAGIC && out.ProtectedPid==pid);
    else CHECK(!irp.IoStatus.Information);
    balanced(); return st;
}
struct Scan {
    IrpData irp{};
    EAC_SCAN_OUTPUT out{};
    ULONG pid=0, flags=0;
    NTSTATUS begin(ULONG id,ULONG options=0){
        EAC_SCAN_INPUT in{sizeof(in),id,options,EAC_IOCTL_MAGIC};
        pid=id;flags=options;irp={};std::memcpy(&out,&in,sizeof(in));
        irp.stack.Parameters.DeviceIoControl={IOCTL_EAC_SCAN,sizeof(in),sizeof(out)};
        irp.AssociatedIrp.SystemBuffer=&out;
        auto st=EgDispatchDeviceControl(g_DeviceObject,&irp);
        CHECK(!g_ControlRundown);
        if(st==STATUS_PENDING)CHECK(irp.pending && !irp.completed && g_PendingWork==1 && g_ScanBusy && work);
        else CHECK(irp.completed && !irp.pending && irp.IoStatus.Status==st && !irp.IoStatus.Information);
        return st;
    }
    void finish(){
        CHECK(work && context && irp.pending && !irp.completed);
        auto fn=work; work=nullptr; trace={}; auto prev=current; current=&worker;
        fn(g_DeviceObject,context); context=nullptr; current=prev;
        CHECK(irp.completed && irp.IoStatus.Status==STATUS_SUCCESS && irp.IoStatus.Information==sizeof(out));
        CHECK(out.Flags==flags && out.TargetPid==pid && out.Reserved==EAC_RESPONSE_MAGIC);
        balanced();
    }
};
static void checkMasks(){
    constexpr ULONG query=PROCESS_QUERY_INFORMATION;
    constexpr ULONG access=query|PROCESS_VM_READ|PROCESS_VM_WRITE|PROCESS_TERMINATE;
    ObArgs args{{access},{access}};
    ObInfo info{false,processType,&game,OB_OPERATION_HANDLE_CREATE,&args};
    current=&other;
    CHECK(EgObPreOperation(nullptr,&info)==OB_PREOP_SUCCESS);
    CHECK(args.CreateHandleInformation.DesiredAccess==query);
    info.Operation=OB_OPERATION_HANDLE_DUPLICATE;
    EgObPreOperation(nullptr,&info);
    CHECK(args.DuplicateHandleInformation.DesiredAccess==query);
    args={{access},{access}};info.Object=&launcher;EgObPreOperation(nullptr,&info);
    CHECK(args.DuplicateHandleInformation.DesiredAccess==access);
    Thread thread{&game};info.ObjectType=threadType;info.Object=&thread;
    args.DuplicateHandleInformation.DesiredAccess=THREAD_GET_CONTEXT|THREAD_SET_CONTEXT|query;
    EgObPreOperation(nullptr,&info);
    CHECK(args.DuplicateHandleInformation.DesiredAccess==query);
    current=&launcher;
}

int main(){
    constexpr auto bound=EAC_AUTH_FLAG_PROTECTED, follow=EAC_AUTH_FLAG_AUTO_FOLLOW;
    constexpr auto autoFlag=EAC_PROTECT_FLAG_AUTO_FOLLOW;
    deviceEvent(IRP_MJ_CREATE);deviceEvent(IRP_MJ_CREATE);
    current=&other;deviceEvent(IRP_MJ_CREATE,STATUS_ACCESS_DENIED);
    CHECK(protect(game.id)==STATUS_ACCESS_DENIED);current=&launcher;
    CHECK(protect(game.id)==STATUS_SUCCESS);
    CHECK(requested==(PROCESS_QUERY_INFORMATION|PROCESS_SET_INFORMATION));checkAuth(game.id,bound);
    checkMasks();
    static Scan scan, overlap;
    CHECK(scan.begin(other.id,EAC_SCAN_FLAG_DEEP)==STATUS_PENDING);
    CHECK(requested==(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ));
    CHECK(other.refs==1 && !game.refs);
    CHECK(overlap.begin(game.id)==STATUS_DEVICE_BUSY);
    scan.finish();checkAuth(game.id,bound);
    CHECK(trace.scans==1 && trace.target==&other && trace.handles==other.id && trace.flags==EAC_SCAN_FLAG_DEEP);
    CHECK(!trace.all && !trace.incomplete && trace.budget==50000);
    CHECK(scan.begin(game.id,EAC_SCAN_FLAG_SCAN_ALL)==STATUS_PENDING);scan.finish();
    CHECK(trace.target==&game && trace.all==1 && trace.budget==5000);
    CHECK(scan.begin(0)==STATUS_PENDING);scan.finish();
    CHECK(!trace.target && !trace.handles && trace.all==1);
    std::puts("PASS controller=1000 game=3000 scan=4000, process and thread masks, deep and global routing");

    CHECK(protect(4)==STATUS_INVALID_CID && protect(999)==STATUS_INVALID_CID);
    CHECK(protect(other.id,EAC_PROTECT_FLAG_RESERVED_0x2)==STATUS_INVALID_PARAMETER);
    fault.denyOpen=true;CHECK(protect(other.id)==STATUS_ACCESS_DENIED);
    CHECK(scan.begin(other.id)==STATUS_ACCESS_DENIED);balanced();
    fault={};fault.strip=PROCESS_VM_READ;CHECK(scan.begin(other.id)==STATUS_ACCESS_DENIED);balanced();
    fault.strip=PROCESS_SET_INFORMATION;CHECK(protect(other.id)==STATUS_ACCESS_DENIED);
    fault={};fault.shortReply=true;CHECK(protect(other.id)==STATUS_ACCESS_DENIED);
    fault={};fault.queryResult=STATUS_QUERY_FAILURE;CHECK(protect(other.id)==STATUS_QUERY_FAILURE);
    fault={};fault.noFirmware=true;CHECK(protect(other.id)==STATUS_ACCESS_DENIED);
    fault={};fault.noBoot=true;CHECK(protect(0,autoFlag)==STATUS_ACCESS_DENIED);
    fault={};fault.noTpm=true;CHECK(protect(other.id,EAC_PROTECT_FLAG_REQUIRE_TPM)==STATUS_ACCESS_DENIED);
    fault={};fault.denySync=true;CHECK(protect(other.id)==STATUS_PROCESS_IS_TERMINATING);
    CHECK(scan.begin(other.id)==STATUS_PENDING);scan.finish();
    CHECK(!trace.scans && !trace.handles && trace.incomplete==1);
    fault={};fault.exitInSync=true;CHECK(protect(other.id)==STATUS_PROCESS_IS_TERMINATING);
    fault={};CHECK(protect(other.id)==STATUS_PROCESS_IS_TERMINATING);other.state=STATUS_PENDING;
    checkAuth(game.id,bound);
    std::puts("PASS missing PID, insufficient and filtered rights, short and failed queries, boot, TPM, exit synchronization");

    CHECK(scan.begin(other.id)==STATUS_PENDING);
    lookupOther=&reused;other.state=STATUS_SUCCESS;
    scan.finish();CHECK(!trace.scans && !trace.handles && trace.incomplete==1 && !reused.refs);
    lookupOther=&other;other.state=STATUS_PENDING;
    fault.exitAfterSync=true;CHECK(scan.begin(other.id)==STATUS_PENDING);scan.finish();
    CHECK(trace.target==&other && !trace.handles && trace.incomplete==1);
    fault={};other.state=STATUS_PENDING;
    fault.noContext=true;CHECK(scan.begin(other.id)==STATUS_INSUFFICIENT_RESOURCES);balanced();
    fault={};fault.noItem=true;CHECK(scan.begin(other.id)==STATUS_INSUFFICIENT_RESOURCES);balanced();
    fault={};fault.noApc=true;CHECK(scan.begin(other.id)==STATUS_INVALID_DEVICE_STATE);
    fault={};fault.noRundown=true;CHECK(scan.begin(other.id)==STATUS_DELETE_PENDING);balanced();
    fault={};CHECK(scan.begin(other.id)==STATUS_PENDING);g_Unloading=1;scan.finish();
    CHECK(g_WorkDrained && scan.begin(other.id)==STATUS_DELETE_PENDING);g_Unloading=0;balanced();
    std::puts("PASS queued PID replacement, exit between probes, allocation failures, shutdown, APC and rundown gates");

    deviceEvent(IRP_MJ_CLEANUP);CHECK(g_OpenCount==2);
    deviceEvent(IRP_MJ_CLOSE);CHECK(g_ClientPid==1000 && g_OpenCount==1);
    deviceEvent(IRP_MJ_CLOSE);CHECK(!g_ClientPid && !g_OpenCount);checkAuth(game.id,bound);
    EgAuthTargetExited(other.id);checkAuth(game.id,bound);
    EgAuthTargetExited(game.id);checkAuth(0,0);
    deviceEvent(IRP_MJ_CREATE);CHECK(protect(0,autoFlag)==STATUS_SUCCESS);checkAuth(0,follow);
    deviceEvent(IRP_MJ_CLOSE);checkAuth(0,0);
    deviceEvent(IRP_MJ_CREATE);CHECK(protect(0,autoFlag)==STATUS_SUCCESS);
    EgAuthTryAutoFollow(game.id,other.id,other.id);
    EgAuthTryAutoFollow(game.id,other.id,launcher.id);
    EgAuthTryAutoFollow(launcher.id,launcher.id,launcher.id);checkAuth(0,follow);
    EgAuthTryAutoFollow(game.id,launcher.id,launcher.id);
    EgAuthTryAutoFollow(other.id,launcher.id,launcher.id);checkAuth(game.id,bound|follow);
    deviceEvent(IRP_MJ_CLOSE);checkAuth(game.id,bound|follow);
    EgAuthTargetExited(game.id);checkAuth(0,0);deviceEvent(IRP_MJ_CREATE);
    CHECK(protect(launcher.id)==STATUS_SUCCESS);
    const auto before=firmwareCalls;fault.noFirmware=true;
    CHECK(protect(0)==STATUS_SUCCESS && firmwareCalls==before);checkAuth(0,0);fault={};
    CHECK(protect(game.id)==STATUS_SUCCESS);
    fault.revokeInSync=true;CHECK(protect(other.id)==STATUS_ACCESS_DENIED);
    checkAuth(0,EAC_AUTH_FLAG_REVOKED);fault={};
    CHECK(protect(game.id)==STATUS_ACCESS_DENIED && protect(0,autoFlag)==STATUS_ACCESS_DENIED);
    EgAuthTryAutoFollow(game.id,launcher.id,launcher.id);checkAuth(0,EAC_AUTH_FLAG_REVOKED);
    deviceEvent(IRP_MJ_CLOSE);EgAuthClearTarget();balanced();
    std::puts("PASS close retains bound game, unbound follow cleared, stale creator ignored, first child, self, clear and revoke");
    std::printf("PASS %u assertions. Balanced simulation counts: allocations=%u handles=%u references=%u exit_locks=%u\n",
        assertions,allocs,opens,lookups,locks);
}

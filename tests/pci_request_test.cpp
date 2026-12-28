// This translation unit includes the real request and parser implementation.
// The only I/O providers are in-memory stubs below. No Windows/WDK imports.
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

using BOOLEAN = bool;
using UCHAR = std::uint8_t;
using USHORT = std::uint16_t;
using ULONG = std::uint32_t;
using NTSTATUS = std::int32_t;
using DEVPROPTYPE = ULONG;
using PUCHAR = UCHAR*;
constexpr bool FALSE = false;
constexpr int PASSIVE_LEVEL = 0, NotificationEvent = 0, Executive = 0, KernelMode = 0;
constexpr ULONG IRP_MJ_PNP = 0x1b, IRP_MN_READ_CONFIG = 0x0f, PCI_WHICHSPACE_CONFIG = 0;
constexpr ULONG DO_BUS_ENUMERATED_DEVICE = 0x1000, DO_DEVICE_INITIALIZING = 0x80;
constexpr ULONG DN_STARTED = 8, DN_HAS_PROBLEM = 0x400, DN_WILL_BE_REMOVED = 0x40000;
constexpr ULONG DevicePropertyBusTypeGuid = 7, DEVPROP_TYPE_UINT32 = 7;
constexpr NTSTATUS STATUS_SUCCESS = 0, STATUS_PENDING = 0x103;
constexpr NTSTATUS STATUS_INVALID_PARAMETER = -1, STATUS_INVALID_DEVICE_STATE = -2,
                   STATUS_NOT_SUPPORTED = -3, STATUS_INSUFFICIENT_RESOURCES = -4,
                   STATUS_DATA_ERROR = -5, IO_ERROR = -6;
struct GUID { ULONG a,b,c,d; };
constexpr GUID GUID_BUS_TYPE_PCI{1,2,3,4}, DEVPKEY_Device_DevNodeStatus{4,3,2,1};
static bool IsEqualGUID(const GUID& a,const GUID& b) { return std::memcmp(&a,&b,sizeof(GUID))==0; }
struct Driver {};
using PDRIVER_OBJECT = Driver*;
struct Device { Driver* DriverObject; ULONG Flags; int extraRefs; };
using PDEVICE_OBJECT = Device*;
struct KEVENT { bool initialized; };
struct IO_STATUS_BLOCK { NTSTATUS Status; std::uintptr_t Information; };
struct Stack {
    ULONG MinorFunction;
    struct {
        struct { ULONG WhichSpace; PUCHAR Buffer; ULONG Offset,Length; } ReadWriteConfig;
    } Parameters;
};
using PIO_STACK_LOCATION = Stack*;
struct Irp { IO_STATUS_BLOCK IoStatus; Stack stack; };
using PIRP = Irp*;

static unsigned checks, cases;
static const char* scenario = "setup";
#define CHECK(expression) do { ++checks; if (!(expression)) { \
    std::fprintf(stderr,"FAIL %s, line %d, %s\n",scenario,__LINE__,#expression); std::exit(1); \
} } while(0)

// Each referenced object has its own counter, including when top == PDO.
static Driver owner, other;
static Device pdo, filter, replacement;
static int g_Unloading;
struct Mock {
    Device* top = &filter;
    Device* nextTop = &filter;
    Device* base = &pdo;
    int irql = PASSIVE_LEVEL;
    bool noApc = false, systemThread = true;
    GUID bus = GUID_BUS_TYPE_PCI;
    ULONG busBytes = sizeof(GUID), state = DN_STARTED, stateBytes = sizeof(ULONG);
    DEVPROPTYPE type = DEVPROP_TYPE_UINT32;
    NTSTATUS busStatus = STATUS_SUCCESS, stateStatus = STATUS_SUCCESS;
    bool unloadDuringQuery = false, detachDuringQuery = false, allocationFails = false;
    unsigned topQueries = 0, baseQueries = 0, busQueries = 0, stateQueries = 0;
    unsigned builds = 0, calls = 0, waits = 0, references = 0, releases = 0;
    NTSTATUS dispatch = STATUS_SUCCESS, completion = STATUS_SUCCESS;
    std::uintptr_t transferred = 256;
    USHORT vendor = 0x1234;
    ULONG expectedLength = 256;
    void (*payload)(PUCHAR,ULONG)=nullptr;
    KEVENT* event = nullptr;
    IO_STATUS_BLOCK* iosb = nullptr;
    bool pending = false;
    Irp request{};
    std::array<UCHAR,4098> guarded{};
};
static Mock m;
static void balanced() {
    CHECK(pdo.extraRefs == 0 && filter.extraRefs == 0 && replacement.extraRefs == 0);
    CHECK(m.references == m.releases && !m.pending);
}
static void reset(const char* name) {
    balanced();
    scenario=name;
    m=Mock{};
    g_Unloading=0;
    pdo={&owner,DO_BUS_ENUMERATED_DEVICE,0};
    filter={&other,0,0};
    replacement={&other,0,0};
}
static Device* reference(Device* dev) {
    if(dev){ ++dev->extraRefs; ++m.references; }
    return dev;
}
static void ObDereferenceObject(Device* dev) {
    CHECK(dev && dev->extraRefs>0 && !m.pending);
    --dev->extraRefs; ++m.releases;
}
static int InterlockedCompareExchange(int* word,int desired,int expected) {
    int old=*word; if(old==expected) *word=desired;
    return old;
}
static int KeGetCurrentIrql(){ return m.irql; }
static bool KeAreAllApcsDisabled(){ return m.noApc; }
static int PsGetCurrentThread(){ return 1; }
static bool PsIsSystemThread(int thread){ CHECK(thread==1); return m.systemThread; }
static void RtlZeroMemory(void* buf,ULONG size){ std::memset(buf,0,size); }
static Device* IoGetAttachedDeviceReference(Device* dev) {
    CHECK(dev==&pdo);
    ++m.topQueries;
    // Failed property checks can end a request after a single top query.
    // Only simulate detach while the previous top reference is still held.
    return reference(m.top && m.top->extraRefs ? m.nextTop : m.top);
}
static Device* IoGetDeviceAttachmentBaseRef(Device* top) {
    CHECK(top==m.top && top->extraRefs>0);
    ++m.baseQueries;
    return reference(m.base);
}
static NTSTATUS IoGetDeviceProperty(Device* dev,ULONG prop,ULONG size,GUID* bus,ULONG* bytes) {
    CHECK(dev==&pdo && dev==m.base && (dev->Flags & DO_BUS_ENUMERATED_DEVICE));
    CHECK(prop==DevicePropertyBusTypeGuid && size==sizeof(*bus) && m.top->extraRefs>0);
    ++m.busQueries;
    *bus=m.bus; *bytes=m.busBytes;
    return m.busStatus;
}
static NTSTATUS IoGetDevicePropertyData(Device* dev,const GUID* key,ULONG locale,ULONG flags,
                                        ULONG size,ULONG* state,ULONG* bytes,DEVPROPTYPE* type) {
    CHECK(dev==&pdo && key==&DEVPKEY_Device_DevNodeStatus && flags==0 && locale==0);
    CHECK(size==sizeof(*state) && m.top->extraRefs>0);
    ++m.stateQueries;
    *state=m.state; *bytes=m.stateBytes; *type=m.type;
    if(m.unloadDuringQuery) g_Unloading=1;
    if(m.detachDuringQuery) pdo.Flags=0;
    return m.stateStatus;
}
static void KeInitializeEvent(KEVENT* event,int kind,bool signalled) {
    CHECK(kind==NotificationEvent && !signalled);
    event->initialized=true;
}
static Irp* IoBuildSynchronousFsdRequest(ULONG major,Device* target,void* buf,ULONG size,
                                         void* offset,KEVENT* event,IO_STATUS_BLOCK* iosb) {
    CHECK(target==m.top && target->extraRefs==1 && m.top==m.nextTop);
    CHECK(major==IRP_MJ_PNP && !buf && !size && !offset);
    CHECK(event->initialized && iosb->Status==STATUS_NOT_SUPPORTED && !iosb->Information);
    ++m.builds;
    if(m.allocationFails) return nullptr;
    m.iosb=iosb; m.event=event;
    m.request.IoStatus={IO_ERROR,1};
    m.request.stack.MinorFunction=0;
    m.request.stack.Parameters.ReadWriteConfig={99,nullptr,1,0};
    return &m.request;
}
static Stack* IoGetNextIrpStackLocation(Irp* request) { CHECK(request==&m.request); return &request->stack; }
static void complete() {
    CHECK(m.top->extraRefs==1);
    m.iosb->Status=m.completion;
    m.iosb->Information=m.transferred;
    auto& cfg=m.request.stack.Parameters.ReadWriteConfig;
    if(m.transferred>=2){
        cfg.Buffer[0]=static_cast<UCHAR>(m.vendor);
        cfg.Buffer[1]=static_cast<UCHAR>(m.vendor>>8);
    }
    m.pending=false;
}
static NTSTATUS IoCallDriver(Device* target,Irp* request) {
    CHECK(request==&m.request && target==m.top && target->extraRefs==1);
    CHECK(request->IoStatus.Status==STATUS_NOT_SUPPORTED && !request->IoStatus.Information);
    CHECK(request->stack.MinorFunction==IRP_MN_READ_CONFIG);
    auto& cfg=request->stack.Parameters.ReadWriteConfig;
    CHECK(cfg.WhichSpace==PCI_WHICHSPACE_CONFIG && cfg.Offset==0);
    CHECK(cfg.Length==256 || cfg.Length==4096);
    if(!m.payload) CHECK(cfg.Buffer==m.guarded.data()+1 && cfg.Length==m.expectedLength);
    CHECK(std::all_of(cfg.Buffer,cfg.Buffer+cfg.Length,[](UCHAR v){return v==0;}));
    ++m.calls;
    if(m.payload) m.payload(cfg.Buffer,cfg.Length);
    if(m.dispatch==STATUS_PENDING) m.pending=true;
    else complete();
    return m.dispatch;
}
static NTSTATUS KeWaitForSingleObject(KEVENT* event,int reason,int mode,bool alertable,void* timeout) {
    CHECK(event==m.event && event->initialized && m.pending);
    CHECK(reason==Executive && mode==KernelMode && !alertable && !timeout);
    ++m.waits;
    complete();
    return STATUS_SUCCESS;
}
static bool NT_SUCCESS(NTSTATUS result) { return result>=0; }

#include "pci_scan_mock.inl"

static void readCase(NTSTATUS expected,ULONG length=256,Driver* driver=&owner,
                     Device* dev=&pdo,bool nullBuffer=false) {
    ++cases;
    m.guarded.fill(0xAB);
    m.expectedLength=length;
    const auto status=EgPciReadConfigIrp(driver,dev,nullBuffer?nullptr:m.guarded.data()+1,length);
    CHECK(status==expected);
    CHECK(m.guarded.front()==0xAB && m.guarded.back()==0xAB);
    if(length==256) CHECK(m.guarded[257]==0xAB);
    balanced();
}
static void reject(unsigned buses,unsigned states) {
    readCase(STATUS_INVALID_DEVICE_STATE);
    CHECK(m.builds==0 && m.calls==0 && m.busQueries==buses && m.stateQueries==states);
}
static void testAdmission() {
    reset("PciControl from crash");
    pdo.Flags=0x40;
    m.top=m.nextTop=&pdo; // A real stack base is insufficient evidence.
    CHECK(!EgPciBusChild(&owner,&pdo));
    reject(0,0);
    CHECK(!m.topQueries && !m.baseQueries);
    std::puts("PASS PciControl Flags=0x40 rejected before topology, properties, IRP allocation and submission");
    reset("null owner"); readCase(STATUS_INVALID_DEVICE_STATE,256,nullptr);
    reset("null PDO"); readCase(STATUS_INVALID_DEVICE_STATE,256,&owner,nullptr);
    reset("null buffer"); readCase(STATUS_INVALID_PARAMETER,256,&owner,&pdo,true);
    for(ULONG len : {0u,16u,255u,257u,4095u,4097u}){
        reset("invalid length"); readCase(STATUS_INVALID_PARAMETER,len); CHECK(m.topQueries==0);
    }
    reset("wrong owner"); pdo.DriverObject=&other; reject(0,0);
    reset("initializing"); pdo.Flags|=DO_DEVICE_INITIALIZING; reject(0,0);
    reset("unloading"); g_Unloading=1; reject(0,0);
    reset("wrong IRQL"); m.irql=2; reject(0,0);
    reset("APCs disabled"); m.noApc=true; reject(0,0);
    reset("not system worker"); m.systemThread=false; reject(0,0);
    reset("no top"); m.top=nullptr; reject(0,0);
    reset("no base"); m.base=nullptr; reject(0,0);
    reset("foreign base"); m.base=&replacement; reject(0,0);
    reset("bus query error"); m.busStatus=IO_ERROR; reject(1,0);
    reset("bus query pending"); m.busStatus=STATUS_PENDING; reject(1,0);
    reset("bus size short"); --m.busBytes; reject(1,0);
    reset("bus size oversized"); ++m.busBytes; reject(1,0);
    reset("non PCI"); m.bus.d=5; reject(1,0);
    reset("state error"); m.stateStatus=IO_ERROR; reject(1,1);
    reset("state pending"); m.stateStatus=STATUS_PENDING; reject(1,1);
    reset("state type"); ++m.type; reject(1,1);
    reset("state size short"); --m.stateBytes; reject(1,1);
    reset("state size oversized"); ++m.stateBytes; reject(1,1);
    reset("not started"); m.state=0; reject(1,1);
    reset("problem"); m.state|=DN_HAS_PROBLEM; reject(1,1);
    reset("removing"); m.state|=DN_WILL_BE_REMOVED; reject(1,1);
    reset("unload race"); m.unloadDuringQuery=true; reject(1,1);
    reset("PDO changed"); m.detachDuringQuery=true; reject(1,1);
    reset("top detached"); m.nextTop=nullptr; reject(1,1);
    reset("top replaced"); m.nextTop=&replacement; reject(1,1);
    std::printf("PASS %u admission and argument checks, including transient topology changes\n",cases);
}
static void testRequests() {
    const unsigned before=cases;
    reset("allocation fails"); m.allocationFails=true;
    readCase(STATUS_INSUFFICIENT_RESOURCES); CHECK(m.builds==1 && !m.calls);
    reset("bare PDO"); m.top=m.nextTop=&pdo; m.state|=0x80;
    readCase(STATUS_SUCCESS); CHECK(m.calls==1 && m.references==3);
    for(ULONG len : {256u,4096u}){
        for(NTSTATUS dispatch : {STATUS_SUCCESS,STATUS_PENDING}){
            for(int diff : {-1,0,1}){
                reset("transfer count");
                m.dispatch=dispatch;
                m.transferred=static_cast<std::uintptr_t>(static_cast<int>(len)+diff);
                readCase(diff==0?STATUS_SUCCESS:STATUS_DATA_ERROR,len);
                CHECK(m.calls==1 && m.builds==1 && m.waits==(dispatch==STATUS_PENDING?1u:0u));
            }
        }
        reset("bad vendor"); m.transferred=len; m.vendor=0xffff; readCase(STATUS_DATA_ERROR,len);
        reset("zero vendor"); m.transferred=len; m.vendor=0; readCase(STATUS_DATA_ERROR,len);
    }
    reset("driver failure"); m.dispatch=IO_ERROR; readCase(IO_ERROR);
    reset("iosb failed"); m.completion=IO_ERROR; readCase(STATUS_DATA_ERROR);
    reset("pending failure"); m.dispatch=STATUS_PENDING; m.completion=IO_ERROR; readCase(IO_ERROR);
    CHECK(m.waits==1);
    reset("pending inconsistent"); m.dispatch=STATUS_PENDING; m.completion=STATUS_PENDING;
    readCase(STATUS_DATA_ERROR);
    reset("removed after first read"); readCase(STATUS_SUCCESS);
    m.state|=DN_WILL_BE_REMOVED; m.transferred=4096;
    readCase(STATUS_INVALID_DEVICE_STATE,4096);
    CHECK(m.calls==1 && m.builds==1 && m.stateQueries==2 && m.busQueries==2);
    std::printf("PASS %u request checks, 256/4096, sync/pending, removal, completion and reference balance\n",cases-before);
}
static void testDsn() {
    const unsigned before=cases;
    scenario="DSN parser";
    std::array<UCHAR,4096> ext{};
    auto put=[&](ULONG at,ULONG id,ULONG next,ULONG version=1){
        CHECK(at<=4092 && id<=0xffff && next<=0xfff && version<=15);
        ULONG value=id | (version<<16) | (next<<20);
        for(ULONG b=0;b<4;++b) ext[at+b]=static_cast<UCHAR>(value>>(8*b));
    };
    auto expect=[&](EG_DSN_STATE state,ULONG size=4096){
        ++cases; CHECK(EgPciDsnState(ext.data(),size)==state);
    };
    ++cases; CHECK(EgPciDsnState(nullptr,4096)==EgDsnUnknown);
    expect(EgDsnUnknown);
    ext.fill(0xff); expect(EgDsnUnknown); ext.fill(0);
    put(0x100,3,0); expect(EgDsnPresent); expect(EgDsnUnknown,256); expect(EgDsnUnknown,4095);
    put(0x100,1,0); expect(EgDsnAbsent);
    put(0x100,1,0x140); put(0x140,2,0x1a0); put(0x1a0,3,0); expect(EgDsnPresent);
    put(0x1a0,4,0); expect(EgDsnAbsent);
    put(0x1a0,4,0x140); expect(EgDsnUnknown);
    for(ULONG next : {0x100u,0xffu,0x80u,0x142u,0xfffu}){
        put(0x100,1,next); expect(EgDsnUnknown);
    }
    put(0x100,1,0,0); expect(EgDsnUnknown);
    put(0x100,1,0xff4); put(0xff4,3,0); expect(EgDsnPresent);
    put(0x100,1,0xff8); put(0xff8,3,0); expect(EgDsnUnknown);
    // Exercise the final bitmap bit and ensure that a long cycle terminates.
    for(ULONG at=0x100;at<0xffc;at+=4) put(at,1,at+4);
    put(0xffc,1,0); expect(EgDsnAbsent);
    put(0xffc,1,0x100); expect(EgDsnUnknown);
    std::printf("PASS %u DSN cases, absolute offsets, valid absence, truncation, cycles and bounds\n",cases-before);
}
int main() {
    testAdmission();
    testRequests();
    testDsn();
    testScan();
    balanced();
    std::printf("PASS all %u cases (%u assertions including fixture checks)\n",cases,checks);
    stressScan();
    balanced();
    return 0;
}

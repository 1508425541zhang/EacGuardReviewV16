// Complete scan loop, using only memory-backed objects and synthetic data.
#include <cwchar>
#include <vector>
using VOID=void;
using PVOID=void*;
using ULONG_PTR=std::uintptr_t;
using SIZE_T=std::size_t;
using WCHAR=wchar_t;
constexpr bool TRUE=true;
struct UNICODE_STRING { USHORT Length,MaximumLength; WCHAR* Buffer; };
struct NameInfo { UNICODE_STRING Name; };
using POBJECT_NAME_INFORMATION=NameInfo*;
constexpr int OBJ_CASE_INSENSITIVE=1,OBJ_KERNEL_HANDLE=2,EG_TAG_TEMP=0;
constexpr int EacFindingInfo=0,EacFindingPciDevice=1,EacFindingPcieAnomaly=2;
constexpr int EacSeverityLow=1,EacSeverityMedium=2,EAC_DETAIL_CHARS=192;
constexpr int EAC_DMA_FLAG_PCIE_ANOMALY=64,EAC_DMA_FLAG_PCIE_FPGA_CANDIDATE=128;
constexpr int EAC_DMA_FLAG_PCIE_UNCLASSIFIED=256,EAC_DMA_FLAG_PCIE_NO_DSN=512;
constexpr NTSTATUS STATUS_BUFFER_TOO_SMALL=-7;
#define DECLSPEC_ALIGN(n) alignas(n)
#define RTL_NUMBER_OF(a) (sizeof(a)/sizeof(a[0]))
struct EG_REPORT { unsigned info=0,virt=0,susp=0; };
struct TestScan {
    std::vector<Device*> rows;
    ULONG initial=0, rounds=0, devices=0,suspicious=0,flags=0,shortReads=0,longReads=0;
    unsigned refs=0, allocations=0, frees=0, failAt=0;
    bool growing=false,removeAfterSmall=false,changeId=false,shortRead=false;
    UCHAR header=0, id=3, command=4, baseClass=1;
};
static TestScan sc;
static int driverType, *IoDriverObjectType=&driverType;
static void RtlInitUnicodeString(UNICODE_STRING*,const WCHAR*) {}
static NTSTATUS ObReferenceObjectByName(UNICODE_STRING*,int,void*,int,int,int,void*,PVOID* p){
    *p=&owner; ++sc.refs; return STATUS_SUCCESS;
}
static void ObDereferenceObject(Driver* driver){ CHECK(driver==&owner && sc.refs==1); --sc.refs; }
static NTSTATUS IoEnumerateDeviceObjectList(Driver* d,Device** a,ULONG size,ULONG* actual){
    CHECK(d==&owner && sc.refs==1);
    const ULONG cap=size/static_cast<ULONG>(sizeof(Device*));
    if(!a){ *actual=sc.initial?sc.initial:static_cast<ULONG>(sc.rows.size());return STATUS_BUFFER_TOO_SMALL; }
    ++sc.rounds;
    *actual=sc.growing?cap+1:static_cast<ULONG>(sc.rows.size());
    for(ULONG i=0;i<std::min(cap,*actual);++i) a[i]=reference(sc.rows.at(i));
    return cap<*actual?STATUS_BUFFER_TOO_SMALL:STATUS_SUCCESS;
}
static void* EgAlloc(SIZE_T size,int){
    if(sc.failAt && sc.allocations+1==sc.failAt) return nullptr;
    ++sc.allocations;
    auto result=std::calloc(1,size);CHECK(result);return result;
}
static void EgFree(void* data){ if(data){++sc.frees;std::free(data);} }
static NTSTATUS ObQueryNameString(Device*,NameInfo*,ULONG,ULONG*){return IO_ERROR;}
static void RtlStringCchCopyNW(WCHAR* dst,SIZE_T n,const WCHAR* s,SIZE_T len){
    CHECK(len<n);std::wmemcpy(dst,s,len);dst[len]=0;
}
static void RtlStringCchCopyW(WCHAR* dst,SIZE_T n,const WCHAR* s){
    RtlStringCchCopyNW(dst,n,s,std::wcslen(s));
}
static SIZE_T RtlCompareMemory(const void* a,const void* b,SIZE_T n){
    return std::memcmp(a,b,n)==0?n:0;
}
static void RtlStringCchPrintfW(WCHAR* dst,SIZE_T,const WCHAR*,...){*dst=0;}
static void EgDmaPcieUpdate(ULONG devices,ULONG suspicious,ULONG flags){
    sc.devices=devices;sc.suspicious=suspicious;sc.flags=flags;
}
static void EgIncompleteSnapshot(EG_REPORT* report,const WCHAR*,ULONG_PTR){++report->info;}
static void EgAddFinding(EG_REPORT* report,int id,int,int,int,int,int,const WCHAR*,const WCHAR*){
    if(id==EacFindingInfo) ++report->info;
    else if(id==EacFindingPciDevice) ++report->virt;
    else {CHECK(id==EacFindingPcieAnomaly);++report->susp;}
}
#include "../src/returned_name.inl"
#include "../src/pci_scan.inl"
static void payload(PUCHAR data,ULONG length){
    m.transferred=length;
    data[4]=sc.command;data[0x0b]=sc.baseClass;data[0x0e]=sc.header;
    if(length==256) {
        ++sc.shortReads;
        if(sc.removeAfterSmall) m.state=DN_WILL_BE_REMOVED;
        if(sc.shortRead) m.transferred=32;
    } else {
        ++sc.longReads;
        if(sc.changeId) data[2]=1;
        data[0x100]=sc.id;data[0x102]=1;
    }
}
static Device control{&owner,0x40,0};
static void prepare(const char* name){
    reset(name); sc=TestScan{};sc.rows={&pdo};m.vendor=0x10ee;m.payload=payload;
}
static EG_REPORT runScan(){
    ++cases;
    EG_REPORT report;
    EgCheckPciDevices(&report);
    balanced();
    CHECK(!sc.refs && !control.extraRefs && sc.allocations==sc.frees);
    return report;
}
static void testScan(){
    const unsigned before=cases;
    prepare("dump-shaped list: index 43 of 45 is PciControl");
    sc.rows.assign(45,&pdo);sc.rows[43]=&control;
    CHECK(runScan().susp==16);
    CHECK(sc.devices==44 && sc.suspicious==44 && sc.shortReads==44 && sc.longReads==44);
    CHECK(!(sc.flags&EAC_DMA_FLAG_PCIE_NO_DSN));
    prepare("only control");sc.rows={&control};
    CHECK(!runScan().info && !m.calls && !m.busQueries && !m.topQueries);
    prepare("list grows");sc.initial=1;sc.rows={&control,&pdo};
    CHECK(runScan().susp==1 && sc.rounds==2 && sc.devices==1);
    prepare("unbounded list growth");sc.initial=1;sc.growing=true;sc.rows.assign(4,&pdo);
    CHECK(runScan().info && sc.rounds==3 && !m.calls);
    prepare("oversized demand");sc.initial=65537;
    CHECK(runScan().info && !sc.allocations && !m.calls);
    for(unsigned fail:{1u,2u,3u}){
        prepare("allocation failure");sc.failAt=fail;
        CHECK(runScan().info && !(sc.flags&EAC_DMA_FLAG_PCIE_NO_DSN));
    }
    prepare("device removed");sc.removeAfterSmall=true;
    CHECK(runScan().info && sc.suspicious==1 && !sc.longReads && !(sc.flags&EAC_DMA_FLAG_PCIE_NO_DSN));
    prepare("different device");sc.changeId=true;sc.id=1;
    CHECK(runScan().info && !(sc.flags&EAC_DMA_FLAG_PCIE_NO_DSN));
    prepare("confirmed DSN absent");sc.id=1;
    CHECK(runScan().susp==1 && (sc.flags&EAC_DMA_FLAG_PCIE_NO_DSN));
    prepare("virtual device limit");m.vendor=0x1af4;sc.rows.assign(6,&pdo);
    CHECK(runScan().virt==4 && !sc.longReads && !sc.suspicious);
    prepare("bridge");sc.header=1;CHECK(!runScan().susp && !sc.devices);
    prepare("short config");sc.shortRead=true;CHECK(runScan().info && !sc.devices && !sc.flags);
    prepare("bus master off");sc.command=0;CHECK(!runScan().susp && sc.devices==1 && !sc.longReads);
    prepare("ordinary device");m.vendor=0x8086;CHECK(!runScan().susp && !sc.longReads);
    prepare("unclassified BME");m.vendor=0x8086;sc.baseClass=0xff;
    CHECK(runScan().susp && (sc.flags&EAC_DMA_FLAG_PCIE_UNCLASSIFIED));
    prepare("shutting down");g_Unloading=1;CHECK(runScan().info && !m.calls);
    prepare("pending completions");m.dispatch=STATUS_PENDING;
    CHECK(runScan().susp && m.waits==2 && m.builds==2);
    prepare("invalid context");m.noApc=true;CHECK(runScan().info && !m.calls);
    std::printf("PASS %u scan scenarios, bounded retries, object and allocation balance, coverage and flags\n",cases-before);
    scenario="PCI link width";
    for(unsigned w:{1u,4u,8u,16u,32u}){
        UCHAR cfg[256]={};cfg[6]=0x10;cfg[0x34]=0x40;cfg[0x40]=0x10;
        cfg[0x4c]=cfg[0x52]=static_cast<UCHAR>((w<<4)|4);
        cfg[0x4d]=cfg[0x53]=static_cast<UCHAR>(w>>4);
        UCHAR a,b,c,d;BOOLEAN present;
        EgPciParsePcieCap(cfg,256,&present,&a,&b,&c,&d);
        CHECK(present && a==4 && c==4 && b==w && d==w);++cases;
    }
    scenario="directory and device name spans";
    WCHAR text[4]=L"PCI";auto bytes=reinterpret_cast<UCHAR*>(text);
    UNICODE_STRING name{6,8,text};
    CHECK(EgValidReturnedName(bytes,8,&name));++cases;
    CHECK(!EgValidReturnedName(bytes,5,&name));++cases;
    name.Length=5;CHECK(!EgValidReturnedName(bytes,8,&name));++cases;
    name.Length=6;name.MaximumLength=4;CHECK(!EgValidReturnedName(bytes,8,&name));++cases;
    name.MaximumLength=8;name.Buffer=reinterpret_cast<WCHAR*>(bytes+1);
    CHECK(!EgValidReturnedName(bytes,8,&name));++cases;
    name.Buffer=text;text[1]=0;CHECK(!EgValidReturnedName(bytes,8,&name));++cases;
    std::puts("PASS 5 link-width and 6 returned-name cases");
}

// Deterministic hotplug and allocation-failure simulation. Neither the real
// driver nor a PCI bus is opened. Each iteration starts with fresh state.
static void stressScan(){
    unsigned seed=0x1540beefu;
    auto next=[&](){
        seed^=seed<<13; seed^=seed>>17; seed^=seed<<5; return seed;
    };
    unsigned submits=0,allocs=0;
    for(unsigned round=0;round<10000;++round){
        prepare("mixed removal and allocation stress");
        const auto n=1+next()%32;
        sc.rows.assign(n,&pdo);
        for(auto& row:sc.rows) if(next()%4==0) row=&control;
        sc.initial=1+next()%32;
        sc.failAt=next()%9;
        sc.removeAfterSmall=(next()%7)==0;
        sc.changeId=(next()%11)==0;
        sc.shortRead=(next()%9)==0;
        sc.id=static_cast<UCHAR>(next()%5);
        if(next()%3==0) m.dispatch=STATUS_PENDING;
        if(next()%9==0) m.state=DN_HAS_PROBLEM;
        if(next()%13==0) m.allocationFails=true;
        if(next()%29==0) m.unloadDuringQuery=true;
        if(next()%31==0) m.nextTop=&replacement;
        const auto report=runScan();
        CHECK(sc.devices<=n && sc.suspicious<=sc.devices && report.susp<=16 && report.virt<=4);
        CHECK(sc.longReads<=sc.shortReads && m.calls==sc.longReads+sc.shortReads);
        if(sc.removeAfterSmall || sc.changeId || sc.shortRead || !sc.longReads)
            CHECK(!(sc.flags&EAC_DMA_FLAG_PCIE_NO_DSN));
        submits+=m.calls;allocs+=sc.allocations;
    }
    std::printf("PASS 10000 deterministic scan iterations, %u mock requests, %u balanced allocations\n",submits,allocs);
}

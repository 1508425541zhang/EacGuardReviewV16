#include <windows.h>
#include <climits>
#define MAXULONG ULONG_MAX
#include <cassert>
#include <cstdio>
#include <mutex>
#include <thread>
#include <vector>
#include "eac_guard_ioctl.h"
using KIRQL = unsigned;
struct EG_REPORT { EAC_SCAN_OUTPUT* Out; };
static bool g_FltLockInit=true;
static std::mutex g_FltEventLock;
static void KeAcquireSpinLock(std::mutex* m,KIRQL* level){ *level=0; m->lock(); }
static void KeReleaseSpinLock(std::mutex* m,KIRQL){ m->unlock(); }
#define RtlStringCchPrintfW swprintf_s
static unsigned long long total=0;
static void EgAddFinding(EG_REPORT* r,ULONG id,ULONG severity,ULONG,ULONG,ULONG,ULONG,
                         const WCHAR*,const WCHAR* detail) {
    unsigned open=0,write=0,metadata=0;
    assert(id==26 && severity==EacSeverityLow && !r->Out->FindingCount);
    assert(swscanf_s(detail,L"Denied file operations: open=%u write=%u metadata=%u",
                     &open,&write,&metadata)==3);
    total+=static_cast<unsigned long long>(open)+write+metadata;
    r->Out->FindingCount++;
}
#include "../src/file_summary.inl"
static EAC_SCAN_OUTPUT result{};
int main() {
    EgCountBlockedFile(4,0); EgCountBlockedFile(1,0);
    EgAppendBlockedFileFinding(&result);
    assert(!result.FindingCount);
    EgCountBlockedFile(2,1); result.FindingCount=EAC_MAX_FINDINGS;
    EgAppendBlockedFileFinding(&result);
    assert(!total);
    result.FindingCount=0;
    EgAppendBlockedFileFinding(&result);
    assert(total==1 && result.FindingCount==1);
    g_BlockCounts[0]=MAXULONG;
    EgCountBlockedFile(1,1); assert(g_BlockCounts[0]==MAXULONG);
    g_BlockCounts[0]=0;
    std::vector<std::thread> writers;
    for (unsigned j=0;j<4;++j) writers.emplace_back([]{
        for (unsigned i=0;i<20000;++i) {
            std::lock_guard<std::mutex> lock(g_FltEventLock);
            EgCountBlockedFile(1+i%3,1);
        }
    });
    for (unsigned i=0;i<2000;++i) {result.FindingCount=0; EgAppendBlockedFileFinding(&result);}
    for (auto& t:writers) t.join();
    result.FindingCount=0; EgAppendBlockedFileFinding(&result);
    result.FindingCount=0; EgAppendBlockedFileFinding(&result);
    assert(total==80001 && !result.FindingCount);
    std::puts("PASS V13 ID 26: denied-only, saturation, deferred full report, 80000 concurrent events once");
}

// Compiled in the disposable loopback directory. No driver, TPM or desktop access.
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winhttp.h>
#include <cstdio>
#include "game_session.hpp"
#define EG14_RANGE_FIXTURE_ONLY
#include "range_relations.cpp"
#undef WINHTTP_ACCESS_TYPE_DEFAULT_PROXY
#define WINHTTP_ACCESS_TYPE_DEFAULT_PROXY WINHTTP_ACCESS_TYPE_NO_PROXY
#define EgCloudReadPageMetrics UnusedReadCounters
#include "eac_guard_cloud_sdk.cpp"
#undef EgCloudReadPageMetrics
int EgCloudReadPageMetrics(EG_CLOUD_PAGE_METRICS* m) {
    *m={sizeof(*m),4096,1000000,200000,900000,2000000};
    return EG_CLOUD_OK;
}
#define EG_FIXTURES_ONLY
#define EgLocalStatus FixtureStatus
#define EgLocalPing FixturePing
#define EgLocalScan FixtureScan
#include "cloud_json_smoke.cpp"
#undef EgLocalPing
#undef EgLocalScan
#undef EgLocalStatus
static unsigned owner,opens,closes;
static unsigned scans=0;
static bool high=false;
BOOL EgLocalPing(EG_LOCAL_CTX* ctx,EAC_PING_OUTPUT* out) {
    if (!FixturePing(ctx,out)) return FALSE;
    if (high) out->Capabilities=EAC_CAP_SECUREBOOT | EAC_CAP_DMA_GUARD;
    return TRUE;
}
BOOL EgLocalScan(EG_LOCAL_CTX* ctx,unsigned pid,unsigned flags,EAC_SCAN_OUTPUT** out) {
    if (!FixtureScan(ctx,pid,flags,out)) return FALSE;
    if (high) {
        auto& scan=**out;
        scan.Timestamp=++scans;
        scan.FindingCount=3;
        scan.Findings[1]=scan.Findings[2]=scan.Findings[0];
        scan.Findings[0].Id=8;
        scan.Findings[1].Id=5;
        scan.Findings[2].Id=13;
    }
    return TRUE;
}
BOOL EgLocalOpen(EG_LOCAL_CTX*,const wchar_t*) { ++opens; return TRUE; }
VOID EgLocalClose(EG_LOCAL_CTX*) { ++closes; }
BOOL EgLocalStatus(EG_LOCAL_CTX* ctx,EAC_STATUS_OUTPUT* out) {
    if (!FixtureStatus(ctx,out)) return FALSE;
    out->ProtectedPid=owner;
    out->ClientPid=GetCurrentProcessId();
    out->OpenCount=1;
    out->Capabilities|=EAC_CAP_SECUREBOOT;
    out->DriverState=2;
    out->AuthFlags=owner?EAC_AUTH_FLAG_PROTECTED:0;
    return TRUE;
}
BOOL EgLocalProtect(EG_LOCAL_CTX*,unsigned pid,unsigned flags) {
    if (flags || (pid && pid!=GetCurrentProcessId()) || (owner && owner!=GetCurrentProcessId())) return FALSE;
    owner=pid;
    return TRUE;
}
namespace eg13 {
// The test's post-login callback queues two synthetic tasks before the first heartbeat.
// It never contacts hardware and does not test the real attestation verifier.
bool attest(const std::wstring& base,const std::string&,const std::string& sid) {
    for (auto kind:{"ignored","memory_scan"}) {
        char* reply=nullptr; unsigned length=0;
        int rc=EgCloudAdminScanTask(base.c_str(),"dev-admin-token",sid.c_str(),kind,
                                   "{\"ignored\":1}",0,&reply,&length);
        if (reply) EgCloudFree(reply);
        if (rc) return false;
    }
    return true;
}
}
static bool fixture(EG_CLOUD_RELATIONS& r, EG_CLOUD_RELATION_LAYER* layers,unsigned capacity) {
    if (capacity<1) return false;
    r.LayerCount=1;
    auto& layer=layers[0];
    layer.Dt=1; layer.NodeCount=layer.TxCount=3;
    for (unsigned i=0;i<3;++i) {
        auto& n=layer.Nodes[i]; n.PortCount=1;
        n.Ports[0].Window={{0,1,3,9},{0,1,2,3},i,-1,1000+i,42};
    }
    return true;
}
template<class F> static bool until(F ready) {
    for (int i=0;i<2000;++i) { if (ready()) return true; Sleep(10); }
    return false;
}
int main() {
    eg13::GameSession game(fixture);
    auto base=std::string(std::getenv("EG_GAME_URL"));
    if (base.find("http://127.0.0.1:")!=0 || !game.configured()) return 1;
    SetEnvironmentVariableW(L"EG_GAME_URL",L"http://127.0.0.1.evil");
    if (game.configured() || game.start()) return 2;
    SetEnvironmentVariableA("EG_GAME_URL",base.c_str());
    if (!game.start() || game.start()) return 3;
    EG_CLOUD_PLAY_BATCH sample{sizeof(sample),11,25,1,{}};
    if (game.enqueue(sample)) return 4;
    sample.ActionCount=10;
    const eg13::RangeCounts outcome{3,2,1,0};
    if (!game.enqueue(sample,&outcome)) return 5;
    if (!until([&]{return game.stats().sent==1 || !game.active();})) return 6;
    game.stop();
    if (!until([&]{return !game.active();})) return 7;
    static_assert(sizeof(eg13::SessionStats)==13*sizeof(unsigned));
    auto t=game.rangeStats();
    std::printf("V13 worker receipts=%u heartbeat=%u tasks=%u sent=%u diagnostics=%u pages=%u relations=%u verdicts=%u ended=%u errors=%u\n",
      t.receipts,t.heartbeats,t.tasks,t.sent,t.diagnostics,t.pages,t.relations,t.verdicts,t.ended,t.failures);
    if (t.rangeBatches!=1 || t.receipts!=1 || !t.heartbeats || t.tasks!=1 || t.sent!=1 || t.diagnostics!=1 || t.pages!=1 ||
        t.relations!=1 || t.verdicts!=1 || t.ended!=1 || t.failures || owner || opens!=1 || closes!=1 || allocations!=releases) return 8;
    owner=GetCurrentProcessId()+1;
    SetEnvironmentVariableW(L"EG_GAME_REQUIRE_DRIVER",L"1");
    if (!game.start() || !until([&]{return !game.active();}) || game.stats().receipts || !game.stats().failures ||
        owner!=GetCurrentProcessId()+1 || opens!=2 || closes!=2) return 9;
    SetEnvironmentVariableW(L"EG_GAME_DRIVER",L"0");
    SetEnvironmentVariableW(L"EG_GAME_REQUIRE_DRIVER",nullptr);
    SetEnvironmentVariableW(L"EG_GAME_TPM",L"0");
    SetEnvironmentVariableW(L"EG_GAME_METRICS",L"0");
    if (!game.start() || !game.enqueue(sample)) return 10;
    game.finish();
    if (game.enqueue(sample)) return 12;
    if (!until([&]{return !game.active();}) || game.stats().sent!=1 || game.stats().ended!=1 || opens!=2 ||
        game.stats().receipts || game.stats().diagnostics || game.stats().pages || game.stats().relations ||
        game.stats().proofs || game.stats().tasks || game.enqueue(sample)) return 11;
    std::puts("PASS V13 game session: live WinHTTP, verified ack, bounded tasks, mock device cleanup, busy PID and optional groups");
    SetEnvironmentVariableW(L"EG_GAME_DRIVER",L"1");
    if (!game.startRange()) return 13;
    eg14::RangeRelations sensor;
    for (unsigned i=0;i<6;++i) {
        eg14_test::sample(sensor,i);
        eg14::RangeGraph graph{};
        const bool complete=sensor.take(graph);
        if (complete!=(i>=3)) return 14;
        sample.Sequence=1+i;
        if (!game.enqueueRange(sample,outcome,complete?&graph:nullptr)) return 15;
        SecureZeroMemory(&graph,sizeof(graph));
        if (!until([&]{return game.stats().sent==i+1 || !game.active();})) return 16;
        Sleep(940);
    }
    game.finish();
    if (!until([&]{return !game.active();})) return 17;
    t=game.rangeStats();
    std::printf("V14 batches=%u graphs=%u fallbacks=%u failures=%u\n",
        t.rangeBatches,t.rangeGraphs,t.driverFallbacks,t.failures);
    if (t.rangeBatches!=6 || t.rangeGraphs!=3 || t.receipts || t.failures || t.ended!=1 ||
        t.driverFallbacks!=1 || owner!=GetCurrentProcessId()+1 || opens!=3 || closes!=3) return 18;
    std::puts("PASS V14 native game sends three consecutive render/fire graphs without driver receipts");
    // Separate fixture account. The client must obtain a new challenge and
    // schedule its own second scan, without a queued task or test callback.
    owner=0;
    high=true;
    SetEnvironmentVariableW(L"EG_GAME_USER",L"v9other");
    SetEnvironmentVariableW(L"EG_GAME_PASSWORD",L"other-pass");
    eg13::GameSession verify;
    if (!verify.startRange() || !until([&]{return !verify.active();})) return 19;
    t=verify.rangeStats();
    std::printf("V14 high receipts=%u heartbeats=%u verdicts=%u failures=%u scans=%u ended=%u\n",
        t.receipts,t.heartbeats,t.verdicts,t.failures,scans,t.ended);
    if (scans!=2 || t.receipts!=2 || t.heartbeats<2 || t.verdicts!=2 || t.failures || !t.ended ||
        verify.status().find(L"在线暂停")==std::wstring::npos || owner || opens!=4 || closes!=4 ||
        allocations!=releases) return 20;
    std::puts("PASS V14 native recheck, automatic second scan, suspension verdict and device cleanup");
}

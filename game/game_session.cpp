#define NOMINMAX
#include "game_session.hpp"
#include "driver_status.hpp"
#include "range_relations.hpp"
#include "receipt.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>

namespace eg13 {
namespace {
using namespace std::chrono;
using Clock = steady_clock;
using std::string;
using std::wstring;
using collect::Buffer;
using collect::Field;
using collect::Document;
using DriverStatus=eg14::driver::Status;

void wipe(string& s) {
    if (!s.empty()) SecureZeroMemory(s.data(),s.size());
    s.clear();
}
string setting(const wchar_t* name) {
    wchar_t buf[4096]{};
    DWORD n=GetEnvironmentVariableW(name,buf,_countof(buf));
    string result;
    if (n && n<_countof(buf)) {
        int len=WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,buf,n,nullptr,0,nullptr,nullptr);
        if (len>0) {
            result.resize(len);
            WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,buf,n,result.data(),len,nullptr,nullptr);
        }
    }
    SecureZeroMemory(buf,sizeof(buf));
    return result;
}
struct Config {
    string url=setting(L"EG_GAME_URL"), user=setting(L"EG_GAME_USER");
    string password=setting(L"EG_GAME_PASSWORD"), pin=setting(L"EG_GAME_CERT_SHA256");
    bool driver=setting(L"EG_GAME_DRIVER")=="1", metrics=setting(L"EG_GAME_METRICS")=="1";
    bool requireDriver=setting(L"EG_GAME_REQUIRE_DRIVER")=="1";
    bool tpm=setting(L"EG_GAME_TPM")=="1";
    ~Config() { wipe(password); }
    bool valid() const {
        if (user.empty() || password.empty() || url.size()>300) return false;
        const bool tls=url.compare(0,8,"https://")==0;
        if (!tls && url.compare(0,7,"http://")!=0) return false;
        string host=url.substr(tls?8:7);
        const auto pos=host.find(':');
        if (pos!=string::npos) {
            string port=host.substr(pos+1);
            if (port.empty() || port.size()>5 || port.find_first_not_of("0123456789")!=string::npos ||
                std::stoul(port)==0 || std::stoul(port)>65535) return false;
            host.resize(pos);
        }
        if (host.empty() || host.find_first_not_of("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-")!=string::npos)
            return false;
        return tls || (host=="127.0.0.1" && pin.empty());
    }
};
string value(cJSON* doc,const char* key) {
    const auto p=collect::Text(doc,key);
    return p ? p : "";
}
long long number(cJSON* obj,const char* key) {
    const auto v=Field(obj,key);
    return cJSON_IsNumber(v) && v->valuedouble>=0 && v->valuedouble<=9007199254740991.0
        ? static_cast<long long>(v->valuedouble) : -1;
}
Document response(const Buffer<>& b,int rc) {
    Document doc(nullptr,&cJSON_Delete);
    if (rc==EG_CLOUD_OK) doc=collect::Parse(b);
    if (!cJSON_IsTrue(Field(doc.get(),"ok"))) doc.reset();
    return doc;
}
struct Device {
    EG_LOCAL_CTX ctx{};
    bool opened=false, owned=false, borrowed=false;
    DriverStatus status=DriverStatus::disabled;
    DriverStatus inspect(bool acquiring=false) {
        EAC_STATUS_OUTPUT snapshot{};
        if (!EgLocalStatus(&ctx,&snapshot)) return eg14::driver::onQueryFailure(GetLastError());
        // A validated revocation also wins during a concurrent driver shutdown.
        if (snapshot.AuthFlags & EAC_AUTH_FLAG_REVOKED) return DriverStatus::revoked;
        const auto self=GetCurrentProcessId();
        if (acquiring && snapshot.ProtectedPid==self && (snapshot.Capabilities & EAC_CAP_TARGET_PID) &&
            (snapshot.AuthFlags & EAC_AUTH_FLAG_PROTECTED)) {
            const auto handoff=eg14::driver::assess(snapshot,self,false,true);
            borrowed=handoff==DriverStatus::ready;
            return handoff;
        }
        return eg14::driver::assess(snapshot,self,owned,borrowed);
    }
    bool current() {
        if (!opened || (!owned && !borrowed)) return false;
        status=inspect();
        return status==DriverStatus::ready;
    }
    DriverStatus acquire() {
        opened=EgLocalOpen(&ctx,nullptr)!=FALSE;
        if (!opened) return status=eg14::driver::onOpenFailure(GetLastError());
        status=inspect(true);
        if (status!=DriverStatus::ready || borrowed) return status;
        owned=EgLocalProtect(&ctx,GetCurrentProcessId(),0)!=FALSE;
        status=inspect();
        if (!owned && status==DriverStatus::ready) status=DriverStatus::protectionDenied;
        return status;
    }
    void close() {
        if (!opened) return;
        if (owned) {
            const auto check=inspect();
            if (check==DriverStatus::ready) EgLocalProtect(&ctx,0,0);
            if (check==DriverStatus::revoked) status=check;
        }
        EgLocalClose(&ctx);
        opened=owned=borrowed=false;
    }
    ~Device() { close(); }
};
struct Login {
    string access,refresh,player,sid,challenge,nonce;
    bool immediate=false,recheck=false,suspended=false;
    long long expires=0;
    unsigned long long sequence=0;
    ~Login() { wipe(access); wipe(refresh); }
    bool tokens(cJSON* data) {
        if (!data || (!player.empty() && player!=value(data,"player_id"))) return false;
        player=value(data,"player_id");
        wipe(access); wipe(refresh);
        access=value(data,"access_token");
        refresh=value(data,"refresh_token");
        expires=number(data,"expires_at_ms");
        return !access.empty() && !refresh.empty() && !player.empty() && expires>0;
    }
    bool next(cJSON* data) {
        if (cJSON_IsTrue(Field(Field(data,"ban"),"banned"))) suspended=true;
        auto ch=Field(data,"challenge");
        challenge=value(ch,"challenge_id");
        nonce=value(ch,"nonce");
        return !challenge.empty() && !nonce.empty() && sid==value(data,"session_id") &&
            cJSON_IsFalse(Field(Field(data,"ban"),"banned"));
    }
};
struct Pending {
    EG_CLOUD_PLAY_BATCH batch{};
    RangeCounts stats{};
    eg14::RangeGraph graph{};
    bool range=false;
    unsigned long long epoch{};
    ~Pending() {
        SecureZeroMemory(&batch,sizeof(batch));
        SecureZeroMemory(&stats,sizeof(stats));
        SecureZeroMemory(&graph,sizeof(graph));
    }
};
}

struct GameSession::Impl {
    std::mutex lock;
    std::condition_variable signal;
    bool running=false, stopping=true, finishing=false, paused=false;
    unsigned long long epoch=0;
    struct Entry { EG_CLOUD_PLAY_BATCH batch; RangeCounts stats; eg14::RangeGraph graph; bool range; };
    std::array<Entry,4> queue{};
    size_t head=0, count=0;
    RangeStats totals{};
    DriverStatus driverStatus=DriverStatus::disabled;
    const wchar_t* labStatus=L"";
    unsigned retries=0,lastError=0;
    wstring state=L"离线";
    RelationSource source;
    std::thread worker;

    explicit Impl(RelationSource fn):source(fn) {}
    void resetQueue() {
        ++epoch;
        totals.dropped+=static_cast<unsigned>(count);
        head=count=0;
        SecureZeroMemory(queue.data(),sizeof(queue));
    }
    void add(unsigned RangeStats::*key) {
        std::lock_guard guard(lock);
        ++(totals.*key);
    }
    bool cancelled() {
        std::lock_guard guard(lock);
        return stopping;
    }
    void failed(unsigned error) {
        lastError=error;
        add(&SessionStats::failures);
    }
    bool outcomes(const wstring& base,Login& a,const Pending& p,const char* id) {
        // Fixed format. The checked session and request identifiers contain only hex and a prefix.
        if (!collect::ValidSession(a.sid.c_str()) || !collect::Hex(id,32)) return false;
        char json[512]{};
        const int n=std::snprintf(json,sizeof(json),
            "{\"schema\":\"eacguard.range.v1\",\"session_id\":\"%s\",\"request_id\":\"%s\","
            "\"sequence\":%llu,\"shots\":%u,\"hits\":%u,\"centers\":%u,\"rapid_centers\":%u}",
            a.sid.c_str(),id,p.batch.Sequence,p.stats.shots,p.stats.hits,p.stats.centers,p.stats.rapidCenters);
        if (n<=0 || static_cast<size_t>(n)>=sizeof(json)) return false;
        Buffer<void> sealed;
        const int rc=EgCloudSealEnvelope(json,static_cast<unsigned>(n),&sealed.data,&sealed.size);
        SecureZeroMemory(json,sizeof(json));
        if (rc) return false;
        {
            std::lock_guard guard(lock);
            if (stopping || p.epoch!=epoch) return true;
        }
        Buffer<> b;
        auto doc=response(b,EgCloudPostEnvelope((base+L"/v1/session/range").c_str(),sealed.data,sealed.size,
                          a.access.c_str(),&b.data,&b.size));
        if (!doc || value(doc.get(),"request_id")!=id ||
            number(doc.get(),"sequence")!=static_cast<long long>(p.batch.Sequence)) return false;
        if (value(Field(doc.get(),"response_action"),"kind")=="require_feature") a.immediate=true;
        auto progress=Field(doc.get(),"range_progress");
        const auto completed=number(progress,"completed");
        const auto resultState=value(progress,"status");
        {
            std::lock_guard guard(lock);
            ++totals.rangeBatches;
            if (completed>=0 && completed<=64) {
                totals.predictions=static_cast<unsigned>(completed);
                labStatus=resultState=="collecting"?L"等待开火":resultState=="ready"?L"已推理":
                    resultState=="disabled"?L"未启用":resultState=="pending"?L"推理中":
                    resultState=="busy"?L"繁忙":L"不可用";
            }
            if (!p.graph.layer.TxCount || stopping || p.epoch!=epoch) return true;
        }
        const auto graph=p.graph.view();
        Buffer<> result;
        auto ack=response(result,EgCloudSubmitRelations(base.c_str(),a.access.c_str(),a.sid.c_str(),
                                      id,&graph,&result.data,&result.size));
        if (!ack || value(ack.get(),"request_id")!=id ||
            value(ack.get(),"domain")!=eg14::RangeGraph::domain) return false;
        add(&RangeStats::rangeGraphs);
        return true;
    }
    bool transmit(const wstring& base,Login& a,const Pending& p) {
        char id[33]{};
        if (EgCloudCreateActionRequestId(id,sizeof(id))) return false;
        for (int tries=0; tries<2; ++tries) {
            {
                std::lock_guard guard(lock);
                if (stopping || p.epoch!=epoch) { ++totals.dropped; return true; }
            }
            Buffer<> b;
            int rc=EgCloudSubmitPlayInput(base.c_str(),a.access.c_str(),a.sid.c_str(),id,&p.batch,&b.data,&b.size);
            if (rc==EG_CLOUD_ERR_NETWORK && !tries) { ++retries; continue; }
            auto doc=response(b,rc);
            if (!doc || value(doc.get(),"request_id")!=id ||
                number(doc.get(),"sequence")!=static_cast<long long>(p.batch.Sequence)) {
                failed(rc?rc:EG_CLOUD_ERR_VERIFY);
                add(&SessionStats::dropped);
                return rc==EG_CLOUD_ERR_NETWORK;
            }
            if (p.range && !outcomes(base,a,p,id)) failed(EG_CLOUD_ERR_VERIFY);
            add(&SessionStats::sent);
            return true;
        }
        return false;
    }
    bool heartbeat(const wstring& base,Login& a,Clock::time_point& deadline,bool& scan) {
        char proof[65]{};
        if (EgCloudSessionChallengeResponse(a.nonce.c_str(),a.sid.c_str(),++a.sequence,proof,sizeof(proof))) return false;
        Buffer<> b;
        auto doc=response(b,EgCloudSessionHeartbeat(base.c_str(),a.access.c_str(),a.sid.c_str(),
                          a.sequence,a.challenge.c_str(),proof,&b.data,&b.size));
        if (!doc || !a.next(doc.get()) || number(doc.get(),"sequence")!=static_cast<long long>(a.sequence)) return false;
        deadline=Clock::now()+milliseconds(std::clamp(number(doc.get(),"next_heartbeat_interval_ms"),1000LL,60000LL));
        auto tasks=Field(doc.get(),"tasks");
        if (!cJSON_IsArray(tasks)) return false;
        for (auto it=tasks->child; it; it=it->next) {
            const auto kind=value(it,"kind");
            if (kind=="memory_scan" || kind=="scan") scan=true;
        }
        add(&SessionStats::heartbeats);
        return true;
    }
    bool evidence(const wstring& base,Login& a,Device& device,unsigned& capture,unsigned& upload) {
        if (!device.current()) return false;
        const EG_CLOUD_OPTIONS opt{base.c_str(),a.access.c_str(),"game-v13",a.sid.c_str(),0,0};
        Buffer<> data,reply;
        Buffer<void> sealed;
        collect::Binding binding;
        auto t=GetTickCount64();
        const int collected=EgCloudCollectEvidenceJson(&device.ctx,&opt,&data.data,&data.size);
        if (!device.current() || collected || !binding.prepare(data,a.sid.c_str()) ||
            EgCloudSealEnvelope(data.data,data.size,&sealed.data,&sealed.size) || cancelled()) return false;
        const auto report=collect::Parse(data);
        const auto scan=value(Field(Field(report.get(),"collection"),"sources"),"scan");
        if (scan!="ok" && scan!="empty") return false;
        capture=static_cast<unsigned>(std::min<ULONGLONG>(3600000,GetTickCount64()-t));
        t=GetTickCount64();
        if (EgCloudPostEnvelope((base+L"/v1/telemetry").c_str(),sealed.data,sealed.size,a.access.c_str(),
            &reply.data,&reply.size) || !collect::Verify(reply,binding,true,a.player.c_str())) return false;
        upload=static_cast<unsigned>(std::min<ULONGLONG>(3600000,GetTickCount64()-t));
        add(&SessionStats::receipts);
        const auto receipt=collect::Parse(reply);
        if (value(Field(receipt.get(),"response_action"),"kind")=="recheck") {
            a.immediate=true;
            a.recheck=true;
        }
        if (source && !cancelled() && value(receipt.get(),"effective_action")!="suspend") {
            std::array<EG_CLOUD_RELATION_LAYER,16> layers{};
            EG_CLOUD_RELATIONS rel{sizeof(rel),0,0,layers.data(),0};
            if (source(rel,layers.data(),16) && !cancelled()) {
                Buffer<> r;
                if (rel.Layers!=layers.data() || rel.LayerCount>16 ||
                    !response(r,EgCloudSubmitRelations(base.c_str(),a.access.c_str(),a.sid.c_str(),
                                     binding.request.c_str(),&rel,&r.data,&r.size))) failed(EG_CLOUD_ERR_FORMAT);
                else add(&SessionStats::relations);
            }
            SecureZeroMemory(layers.data(),sizeof(layers));
        }
        if (cancelled()) return true;
        Buffer<> result;
        auto doc=response(result,EgCloudGetVerdict(base.c_str(),a.access.c_str(),a.sid.c_str(),&result.data,&result.size));
        if (!doc || value(doc.get(),"player_id")!=a.player || value(doc.get(),"session_id")!=a.sid) return false;
        add(&SessionStats::verdicts);
        auto action=value(Field(doc.get(),"verdict"),"effective_action");
        a.suspended=action=="ban" || action=="suspend";
        return !action.empty() && !a.suspended;
    }

    void metrics(const wstring& base,const Login& a,unsigned capture,unsigned upload) {
        EG_CLOUD_DIAGNOSTICS d{};
        d.Size=sizeof(d);
        d.Groups=EG_DIAG_PERFORMANCE|EG_DIAG_RELIABILITY;
        d.CollectionMs=capture; d.UploadMs=upload;
        {
            std::lock_guard guard(lock);
            d.QueueDepth=static_cast<unsigned>(count);
            d.Successful=std::min(1000000u,totals.sent+totals.receipts+totals.heartbeats);
            d.Failed=std::min(1000000u,totals.failures);
        }
        d.Retries=std::min(1000000u,retries); d.LastErrorCode=lastError;
        Buffer<> b;
        int rc=EgCloudSendDiagnostics(base.c_str(),a.access.c_str(),&d,&b.data,&b.size);
        if (!rc && cJSON_IsTrue(Field(collect::Parse(b).get(),"accepted"))) add(&SessionStats::diagnostics);
        else failed(rc?rc:EG_CLOUD_ERR_FORMAT);
        if (cancelled()) return;
        char id[33]{};
        EG_CLOUD_PAGE_METRICS pages{};
        Buffer<> result;
        if (EgCloudCreateActionRequestId(id,sizeof(id)) || EgCloudReadPageMetrics(&pages) ||
            !response(result,EgCloudSendPageMetrics(base.c_str(),a.access.c_str(),a.sid.c_str(),id,&pages,&result.data,&result.size)))
            failed(EG_CLOUD_ERR_LOCAL_METRICS);
        else add(&SessionStats::pages);
    }
    bool selectDevice(Device& device,bool required) {
        if (device.status!=DriverStatus::ready) device.close();
        std::lock_guard guard(lock);
        driverStatus=device.status;
        if (driverStatus==DriverStatus::ready) return true;
        if (required || driverStatus==DriverStatus::revoked) return false;
        ++totals.driverFallbacks;
        return true;
    }
    bool online(Config& cfg,const wstring& base,Login& a,const char* deviceId) {
        if (cancelled() || (!cfg.pin.empty() && EgCloudSetServerCertSha256(cfg.pin.c_str()))) return false;
        {
            Buffer<> b;
            auto doc=response(b,EgCloudAuthLogin(base.c_str(),cfg.user.c_str(),cfg.password.c_str(),
                                                deviceId,"1.0.0",&b.data,&b.size));
            wipe(cfg.password);
            if (!a.tokens(doc.get()) || cancelled()) return false;
        }
        Buffer<> b;
        auto doc=response(b,EgCloudSessionCreate(base.c_str(),a.access.c_str(),deviceId,nullptr,"1.0.0",&b.data,&b.size));
        if (!doc || value(doc.get(),"player_id")!=a.player) return false;
        a.sid=value(doc.get(),"session_id");
        if (!collect::ValidSession(a.sid.c_str())) { a.sid.clear(); return false; }
        if (!a.next(doc.get()) || cancelled()) return false;
        Device device;
        if (cfg.driver || cfg.requireDriver) {
            device.acquire();
            if (!selectDevice(device,cfg.requireDriver)) return false;
        }
        if (cfg.tpm) {
            if (cancelled() || !attest(base,a.access,a.sid)) return false;
            add(&SessionStats::proofs);
        }
        auto beat=Clock::now(), nextScan=beat, nextStats=beat, eligible=beat;
        bool requested=false;
        unsigned capture=0,upload=0;
        while (!cancelled()) {
            bool background=false;
            {
                std::lock_guard guard(lock);
                if (finishing && !count && !a.immediate) break;
                background=paused;
            }
            auto now=Clock::now();
            const auto unixMs=duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
            if (a.expires<=unixMs+15000) {
                Buffer<> r;
                if (!a.tokens(response(r,EgCloudAuthRefresh(base.c_str(),a.refresh.c_str(),&r.data,&r.size)).get())) return false;
            }
            if ((a.immediate || now>=beat) && !cancelled()) {
                a.immediate=false;
                if (device.opened && !device.current() && !selectDevice(device,cfg.requireDriver)) return false;
                if (!heartbeat(base,a,beat,requested)) return false;
            }
            if (!background && device.opened && (now>=nextScan || (requested && now>=eligible)) && !cancelled()) {
                if (!evidence(base,a,device,capture,upload)) {
                    // Only local device loss permits fallback. Never mask an invalid
                    // receipt, a server suspension or a protocol failure.
                    if (device.status==DriverStatus::ready || !selectDevice(device,cfg.requireDriver)) return false;
                    continue;
                }
                if (requested) add(&SessionStats::tasks);
                requested=a.recheck;
                a.recheck=false;
                eligible=Clock::now()+seconds(10);
                nextScan=Clock::now()+seconds(60);
                if (a.immediate) continue;
            }
            if (!background && cfg.metrics && now>=nextStats && !cancelled()) {
                metrics(base,a,capture,upload);
                nextStats=Clock::now()+seconds(30);
            }
            Pending p;
            {
                std::unique_lock guard(lock);
                if (stopping) break;
                state=L"在线";
                auto until=std::min(beat,Clock::now()+seconds(5));
                if (device.opened && !paused) until=std::min(until,requested?eligible:nextScan);
                if (cfg.metrics && !paused) until=std::min(until,nextStats);
                signal.wait_until(guard,until,[this]{return stopping || finishing || count;});
                if (stopping) break;
                if (!count) continue;
                p.batch=queue[head].batch; p.epoch=epoch;
                p.stats=queue[head].stats; p.range=queue[head].range;
                p.graph=queue[head].graph;
                SecureZeroMemory(&queue[head],sizeof(Entry));
                head=(head+1)%queue.size();
                --count;
            }
            if (!transmit(base,a,p)) return false;
        }
        return true;
    }
    void run(const char* deviceId) noexcept {
        Login a;
        wstring base;
        bool ok=false;
        try {
            Config cfg;
            if (cfg.valid()) {
                base.assign(cfg.url.begin(),cfg.url.end());
                ok=online(cfg,base,a,deviceId);
            }
        } catch (...) { ok=false; }
        {
            std::lock_guard guard(lock);
            if (!ok && !stopping && !a.suspended) ++totals.failures;
            if (driverStatus==DriverStatus::ready) driverStatus=DriverStatus::disabled;
            if (a.suspended) state=L"在线暂停 · 已停止上报";
            else state=(ok || stopping)?L"离线":L"连接或验证失败 · 已停止上报";
            stopping=true;
            resetQueue();
        }
        try {
            if (!a.sid.empty()) {
                Buffer<> b;
                auto doc=response(b,EgCloudSessionEnd(base.c_str(),a.access.c_str(),a.sid.c_str(),&b.data,&b.size));
                if (doc && value(doc.get(),"session_id")==a.sid) add(&SessionStats::ended);
                else failed(EG_CLOUD_ERR_NETWORK);
            }
        } catch (...) { failed(EG_CLOUD_ERR_NETWORK); }
        std::lock_guard guard(lock);
        running=false;
    }
};
GameSession::GameSession(RelationSource source):impl(std::make_unique<Impl>(source)) {}
GameSession::~GameSession() {
    stop();
    if (impl->worker.joinable()) impl->worker.join();
}
bool GameSession::configured() const { return Config{}.valid(); }
bool GameSession::start() { return startInternal("range-v13"); }
bool GameSession::startRange(bool evaluation) {
    return startInternal(evaluation?"range-v14-eval":"range-v14");
}
bool GameSession::startInternal(const char* deviceId) {
    std::lock_guard guard(impl->lock);
    if (impl->running || !configured()) return false;
    if (impl->worker.joinable()) impl->worker.join();
    impl->resetQueue();
    impl->totals={};
    impl->driverStatus=DriverStatus::disabled;
    impl->labStatus=L"";
    impl->retries=impl->lastError=0;
    impl->state=L"正在验证会话";
    impl->stopping=false; impl->running=true; impl->finishing=false;
    impl->paused=false;
    try { impl->worker=std::thread(&Impl::run,impl.get(),deviceId); }
    catch (...) { impl->stopping=true; impl->running=false; impl->state=L"离线"; return false; }
    return true;
}
void GameSession::stop() {
    std::lock_guard guard(impl->lock);
    impl->stopping=true;
    impl->resetQueue();
    impl->signal.notify_one();
}
void GameSession::finish() {
    std::lock_guard guard(impl->lock);
    impl->finishing=true;
    impl->signal.notify_one();
}
void GameSession::discard() {
    std::lock_guard guard(impl->lock);
    impl->paused=true;
    impl->resetQueue();
}
bool GameSession::enqueue(const EG_CLOUD_PLAY_BATCH& batch,const RangeCounts* counts) {
    return enqueueInternal(batch,counts,nullptr);
}
bool GameSession::enqueueRange(const EG_CLOUD_PLAY_BATCH& batch,const RangeCounts& counts,const eg14::RangeGraph* graph) {
    return enqueueInternal(batch,&counts,graph);
}
bool GameSession::enqueueInternal(const EG_CLOUD_PLAY_BATCH& batch,const RangeCounts* counts,const eg14::RangeGraph* graph) {
    std::lock_guard guard(impl->lock);
    if (impl->stopping || impl->finishing || batch.Size!=sizeof(batch) || batch.ActionCount>10 || batch.FrameCount!=25 ||
        !batch.Sequence || impl->count==impl->queue.size()) {
        ++impl->totals.dropped;
        return false;
    }
    auto& entry=impl->queue[(impl->head+impl->count)%impl->queue.size()];
    entry.batch=batch;
    entry.stats=counts?*counts:RangeCounts{};
    entry.range=counts!=nullptr;
    if (graph) entry.graph=*graph; // Slots are zeroed on removal and on every epoch change.
    impl->paused=false;
    ++impl->count;
    impl->signal.notify_one();
    return true;
}
wstring GameSession::status() const {
    std::lock_guard guard(impl->lock);
    const auto& t=impl->totals;
    if (impl->stopping || impl->state!=L"在线") return impl->state+
        (impl->driverStatus==DriverStatus::disabled ? L"" : wstring(L" · ")+eg14::driver::text(impl->driverStatus));
    const auto prefix=t.driverFallbacks?L"用户态 · ":L"在线 · ";
    return wstring(prefix)+eg14::driver::text(impl->driverStatus)+
        (*impl->labStatus?wstring(L" · Lab ")+impl->labStatus:L"");
}
SessionStats GameSession::stats() const { std::lock_guard guard(impl->lock); return impl->totals; }
RangeStats GameSession::rangeStats() const { std::lock_guard guard(impl->lock); return impl->totals; }
bool GameSession::active() const { std::lock_guard guard(impl->lock); return impl->running; }
bool GameSession::stopped() const { std::lock_guard guard(impl->lock); return impl->stopping; }
}

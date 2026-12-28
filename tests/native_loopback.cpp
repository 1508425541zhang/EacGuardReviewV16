// Built only in cloud_loopback.mjs's scratch directory with disposable keys.
// Keep the real WinHTTP requests on loopback regardless of system proxy settings.
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <winhttp.h>
#include <cstdlib>
#include <memory>
#include <string>

static int requestCount;
static HINTERNET DisableRedirects(HINTERNET request) {
    ++requestCount;
    DWORD disabled = WINHTTP_DISABLE_REDIRECTS;
    if (request && !WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled))) {
        WinHttpCloseHandle(request);
        return nullptr;
    }
    return request;
}

// The unmodified copy of the SDK resolves eg_cloud_public_keys.h next to it.
// The mock below supplies all device queries with synthetic records.
#undef WINHTTP_ACCESS_TYPE_DEFAULT_PROXY
#define WINHTTP_ACCESS_TYPE_DEFAULT_PROXY WINHTTP_ACCESS_TYPE_NO_PROXY
#define WinHttpOpenRequest(...) DisableRedirects(WinHttpOpenRequest(__VA_ARGS__))
#include "eac_guard_cloud_sdk.cpp"
#undef WinHttpOpenRequest
#include "play_input.hpp"
#define EG_FIXTURES_ONLY
#include "cloud_json_smoke.cpp"

namespace {
template<typename T>
struct SdkBuffer {
    T *data = nullptr;
    unsigned int size = 0;
    SdkBuffer() = default;
    SdkBuffer(const SdkBuffer &) = delete;
    SdkBuffer &operator=(const SdkBuffer &) = delete;
    ~SdkBuffer() { if (data) EgCloudFree(data); }
};

using Json = std::unique_ptr<cJSON, decltype(&cJSON_Delete)>;

bool CheckView(const SdkBuffer<char> &reply, const char *id, bool lookup) {
    Json root(cJSON_Parse(reply.data), cJSON_Delete);
    if (!cJSON_IsObject(root.get())) return false;
    const auto *ack = cJSON_GetObjectItemCaseSensitive(root.get(), "ack");
    const auto *summary = cJSON_GetObjectItemCaseSensitive(root.get(), "feature_summary");
    const auto *catalog = cJSON_GetObjectItemCaseSensitive(root.get(), "feature_catalog");
    const auto *ackId = cJSON_GetObjectItemCaseSensitive(ack, "ack_id");
    const auto *rows = cJSON_GetObjectItemCaseSensitive(summary, "restored_rows");
    if (!cJSON_IsString(ackId) || std::strcmp(ackId->valuestring, id) != 0 ||
        !cJSON_IsNumber(rows) || rows->valuedouble != 2.0) return false;
    if (!lookup) return !catalog && !cJSON_GetObjectItemCaseSensitive(summary, "lists") &&
        cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root.get(), "accepted"));
    if (!cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(summary, "lists"))) return false;
    const auto *features = cJSON_GetObjectItemCaseSensitive(catalog, "features");
    return cJSON_IsArray(features) && cJSON_GetArraySize(features) == 14;
}
std::string ReadString(const SdkBuffer<char>& buf,const char* key) {
    Json doc(cJSON_Parse(buf.data),cJSON_Delete);
    auto field=cJSON_GetObjectItemCaseSensitive(doc.get(),key);
    return cJSON_IsString(field) ? field->valuestring : "";
}
Json ParseReply(const SdkBuffer<char>& reply) {
    return Json(reply.data ? cJSON_Parse(reply.data) : nullptr,cJSON_Delete);
}
const cJSON* Field(const cJSON* node,const char* key) {
    return node ? cJSON_GetObjectItemCaseSensitive(node,key) : nullptr;
}
std::string TextField(const cJSON* node,const char* key) {
    const auto* value=Field(node,key);
    return cJSON_IsString(value) ? value->valuestring : "";
}
bool HasObservation(const SdkBuffer<char>& reply,bool active) {
    auto doc=ParseReply(reply);
    const auto* state=Field(doc.get(),"state");
    const auto* watching=Field(state,"observing");
    return TextField(state,"primary")==(active ? "observe" : "none") &&
        (active ? cJSON_IsTrue(watching) : cJSON_IsFalse(watching));
}
bool HasAuditTrail(const SdkBuffer<char>& reply,const std::string& id,int expectedRevocations) {
    auto doc=ParseReply(reply);
    const auto* events=Field(doc.get(),"events");
    if (!cJSON_IsArray(events)) return false;
    int applied=0,revoked=0;
    for (const auto* event=events->child;event;event=event->next) {
        if (TextField(event,"action_id")!=id) continue;
        const auto name=TextField(event,"event");
        if (name=="applied") ++applied;
        if (name=="revoked") ++revoked;
    }
    return applied==1 && revoked==expectedRevocations;
}
int TestModeration(const wchar_t* base,const char* access,const char* sid,const char* player) {
    const char* moderator=std::getenv("EG_CLOUD_MODERATOR_TOKEN");
    const char* auditor=std::getenv("EG_CLOUD_AUDITOR_TOKEN");
    if (!moderator || !*moderator || !auditor || !*auditor || !player || !*player) return 40;
    char createId[33]{},revokeId[33]{},shortId[32]{};
    const int before=requestCount;
    if (EgCloudCreateActionRequestId(createId,sizeof(createId)) ||
        EgCloudCreateActionRequestId(revokeId,sizeof(revokeId)) ||
        createId[32] || revokeId[32] || !std::strcmp(createId,revokeId) ||
        std::strspn(createId,"0123456789abcdef")!=32 || std::strspn(revokeId,"0123456789abcdef")!=32 ||
        EgCloudCreateActionRequestId(shortId,sizeof(shortId))!=EG_CLOUD_ERR_PARAM) return 41;
    EG_CLOUD_MODERATION_ACTION action{sizeof(EG_CLOUD_MODERATION_ACTION),player,createId,
                                       "observe",nullptr,"SDK_TEST",120000};
    SdkBuffer<char> invalid;
    const auto badAction=[&](const EG_CLOUD_MODERATION_ACTION& candidate) {
        return EgCloudAdminPreviewAction(base,moderator,&candidate,&invalid.data,&invalid.size)
            ==EG_CLOUD_ERR_PARAM && !invalid.data && !invalid.size;
    };
    auto bad=action;
    bad.Size=0; if (!badAction(bad)) return 42;
    bad=action; bad.DurationMs=999; if (!badAction(bad)) return 42;
    bad.DurationMs=2592000001u; if (!badAction(bad)) return 42;
    bad=action; bad.Scope="new_sessions"; if (!badAction(bad)) return 42;
    bad=action; bad.Kind="require_feature"; if (!badAction(bad)) return 42;
    bad=action; bad.Kind="restrict"; bad.Scope="bound_session"; if (!badAction(bad)) return 42;
    bad=action; bad.RequestId="invalid"; if (!badAction(bad)) return 42;
    bad=action; bad.ReasonCode="bad"; if (!badAction(bad)) return 42;
    if (EgCloudAdminModerationCatalog(base,"",&invalid.data,&invalid.size)!=EG_CLOUD_ERR_AUTH ||
        EgCloudAdminGetModerationState(base,auditor,"a\nb",&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudRequestHeartbeatChallenge(base,access,"",&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudAdminRevokeAction(base,moderator,player,"bad","SDK_TEST",revokeId,
                                 &invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        invalid.data || invalid.size || requestCount!=before) return 43;

    SdkBuffer<char> catalog,preview,preState,applied;
    if (EgCloudAdminModerationCatalog(base,auditor,&catalog.data,&catalog.size)) return 44;
    auto catalogDoc=ParseReply(catalog);
    const auto* kinds=Field(Field(catalogDoc.get(),"catalog"),"kinds");
    if (!cJSON_IsArray(kinds) || cJSON_GetArraySize(kinds)!=5) return 44;
    if (EgCloudAdminPreviewAction(base,moderator,&action,&preview.data,&preview.size)) return 45;
    auto projection=ParseReply(preview);
    const auto* proposed=Field(projection.get(),"action");
    if (!cJSON_IsTrue(Field(projection.get(),"preview")) || !cJSON_IsNull(Field(proposed,"action_id")) ||
        TextField(proposed,"kind")!="observe" ||
        EgCloudGetMyModeration(base,access,&preState.data,&preState.size) || !HasObservation(preState,false)) return 45;

    const int writes=requestCount;
    if (EgCloudAdminApplyAction(base,moderator,&action,&applied.data,&applied.size)) return 46;
    auto result=ParseReply(applied);
    const auto id=TextField(Field(result.get(),"action"),"action_id");
    if (id.size()!=28 || id.compare(0,4,"act_") || std::strspn(id.c_str()+4,"0123456789abcdef")!=24) return 46;

    // Once an action ID exists, attempt cleanup even if a later assertion fails.
    const int observed=[&]() -> int {
        if (requestCount!=writes+1 || !cJSON_IsFalse(Field(result.get(),"duplicate"))) return 47;
        SdkBuffer<char> replay,conflict,state,observation,history,me,heartbeat;
        if (EgCloudAdminApplyAction(base,moderator,&action,&replay.data,&replay.size)) return 48;
        auto reused=ParseReply(replay);
        if (requestCount!=writes+2 || !cJSON_IsTrue(Field(reused.get(),"duplicate")) ||
            TextField(Field(reused.get(),"action"),"action_id")!=id) return 48;
        auto changed=action;
        ++changed.DurationMs;
        if (EgCloudAdminApplyAction(base,moderator,&changed,&conflict.data,&conflict.size)!=EG_CLOUD_ERR_CONFLICT ||
            requestCount!=writes+3 || conflict.data || conflict.size) return 49;
        if (EgCloudAdminGetModerationState(base,auditor,player,&state.data,&state.size) ||
            !HasObservation(state,true) || EgCloudGetMyModeration(base,access,&me.data,&me.size) ||
            !HasObservation(me,true)) return 50;
        if (EgCloudAdminGetObservation(base,auditor,player,&observation.data,&observation.size) ||
            !cJSON_IsTrue(Field(ParseReply(observation).get(),"active"))) return 51;
        if (EgCloudAdminGetModerationHistory(base,auditor,player,&history.data,&history.size) ||
            !HasAuditTrail(history,id,0)) return 52;
        if (EgCloudRequestHeartbeatChallenge(base,access,sid,&heartbeat.data,&heartbeat.size)) return 53;
        auto challenge=ParseReply(heartbeat);
        const auto* item=Field(challenge.get(),"challenge");
        if (TextField(item,"challenge_id").empty() || TextField(item,"nonce").empty()) return 53;
        return 0;
    }();

    SdkBuffer<char> removed,after,audit;
    const int undo=requestCount;
    if (EgCloudAdminRevokeAction(base,moderator,player,id.c_str(),"SDK_TEST",revokeId,
                                 &removed.data,&removed.size)) return 54;
    auto revocation=ParseReply(removed);
    if (requestCount!=undo+1 || !cJSON_IsFalse(Field(revocation.get(),"duplicate")) ||
        TextField(Field(revocation.get(),"action"),"action_id")!=id) return 54;
    if (observed) return observed;
    if (EgCloudGetMyModeration(base,access,&after.data,&after.size) || !HasObservation(after,false) ||
        EgCloudAdminGetModerationHistory(base,auditor,player,&audit.data,&audit.size) ||
        !HasAuditTrail(audit,id,1)) return 55;
    return 0;
}
int TestAuditPages(const wchar_t* base,const char* supervisor,const char* player) {
    const int before=requestCount;
    const auto rejected=[&](const EG_CLOUD_AUDIT_QUERY* query) {
        SdkBuffer<char> reply;
        return EgCloudAdminQueryAudit(base,supervisor,query,&reply.data,&reply.size)==EG_CLOUD_ERR_PARAM &&
               !reply.data && !reply.size && requestCount==before;
    };
    EG_CLOUD_AUDIT_QUERY q{sizeof(q),"staff-supervisor",player,"approve",0,1};
    auto bad=q;
    bad.Size=0;
    if (!rejected(nullptr) || !rejected(&bad)) return 79;
    bad=q; bad.Before=9007199254740992ULL; if (!rejected(&bad)) return 79;
    bad=q; bad.Limit=101; if (!rejected(&bad)) return 79;
    bad=q; bad.ActorId="invalid\nactor"; if (!rejected(&bad)) return 79;
    const std::string longName(129,'x');
    bad=q; bad.Operation=longName.c_str(); if (!rejected(&bad)) return 79;

    const auto singlePage=[&]() -> unsigned long long {
        SdkBuffer<char> reply;
        if (EgCloudAdminQueryAudit(base,supervisor,&q,&reply.data,&reply.size)) return 0;
        auto doc=ParseReply(reply);
        const auto* events=Field(doc.get(),"events");
        if (!cJSON_IsArray(events) || cJSON_GetArraySize(events)!=1) return 0;
        const auto* row=events->child;
        const auto* seq=Field(row,"seq");
        const auto* next=Field(doc.get(),"next_before");
        if (TextField(row,"actor_id")!=q.ActorId || TextField(row,"player_id")!=player ||
            (q.Operation && *q.Operation && TextField(row,"operation")!=q.Operation) ||
            !cJSON_IsNumber(seq) || !cJSON_IsNumber(next) || next->valuedouble!=seq->valuedouble ||
            !(seq->valuedouble>=1.0 && seq->valuedouble<=9007199254740991.0)) return 0;
        return static_cast<unsigned long long>(seq->valuedouble);
    };
    if (!singlePage()) return 80;
    // Empty operation omits that filter. Both the reject and the approval
    // belong to this supervisor and player, so a second page must exist.
    q.Operation="";
    q.Before=singlePage();
    if (!q.Before) return 81;
    const auto previous=singlePage();
    if (!previous || previous>=q.Before) return 82;
    EG_CLOUD_AUDIT_QUERY defaults{};
    defaults.Size=sizeof(defaults);
    SdkBuffer<char> all;
    if (EgCloudAdminQueryAudit(base,supervisor,&defaults,&all.data,&all.size) ||
        !cJSON_IsArray(Field(ParseReply(all).get(),"events"))) return 83;
    return 0;
}

int TestOperations(const wchar_t* base,const char* player) {
    const char* requester=std::getenv("EG_TEST_OPERATOR");
    const char* supervisor=std::getenv("EG_TEST_SUPERVISOR");
    const char* moderator=std::getenv("EG_CLOUD_MODERATOR_TOKEN");
    if (!requester || !*requester || !supervisor || !*supervisor || !moderator || !*moderator) return 60;
    const int before=requestCount;
    SdkBuffer<char> invalid;
    if (EgCloudAdminApproveProposal(base,supervisor,"bad","SDK_TEST","bad",&invalid.data,&invalid.size)
        !=EG_CLOUD_ERR_PARAM || requestCount!=before || invalid.data || invalid.size) return 61;
    SdkBuffer<char> me,roles,account,context;
    if (EgCloudAdminWhoAmI(base,requester,&me.data,&me.size) ||
        EgCloudAdminListRoles(base,supervisor,&roles.data,&roles.size) ||
        EgCloudAdminGetAccount(base,supervisor,player,&account.data,&account.size) ||
        EgCloudAdminGetHeuristicContext(base,supervisor,player,&context.data,&context.size) ||
        !cJSON_IsTrue(Field(ParseReply(context).get(),"ok"))) return 62;

    // Each branch gets its own proposal and decision ID. Approve only a
    // temporary observation for the synthetic account and revoke it immediately.
    using Decision=decltype(&EgCloudAdminApproveProposal);
    const auto run=[&](Decision decide,const char* reviewer) -> int {
        char proposalRequest[33]{},reviewRequest[33]{},undo[33]{};
        if (EgCloudCreateActionRequestId(proposalRequest,sizeof(proposalRequest)) ||
            EgCloudCreateActionRequestId(reviewRequest,sizeof(reviewRequest)) ||
            EgCloudCreateActionRequestId(undo,sizeof(undo))) return 63;
        EG_CLOUD_MODERATION_ACTION input{sizeof(input),player,proposalRequest,"observe",nullptr,"SDK_TEST",120000};
        SdkBuffer<char> proposed,queue,decision;
        const int submitted=requestCount;
        if (EgCloudAdminProposeAction(base,requester,&input,&proposed.data,&proposed.size) ||
            requestCount!=submitted+1) return 64;
        const auto id=TextField(Field(ParseReply(proposed).get(),"proposal"),"proposal_id");
        if (id.size()!=27 || id.compare(0,3,"pr_") || std::strspn(id.c_str()+3,"0123456789abcdef")!=24)
            return 65;
        if (EgCloudAdminListProposals(base,supervisor,&queue.data,&queue.size) ||
            !queue.data || !std::strstr(queue.data,id.c_str())) return 66;
        const int prior=requestCount;
        if (decide(base,reviewer,id.c_str(),"SDK_TEST",reviewRequest,&decision.data,&decision.size)) return 67;
        const bool once=requestCount==prior+1;
        auto doc=ParseReply(decision);
        if (decide==EgCloudAdminApproveProposal) {
            const auto action=TextField(Field(doc.get(),"action"),"action_id");
            SdkBuffer<char> removed;
            if (action.empty() || EgCloudAdminRevokeAction(base,moderator,player,action.c_str(),
                "SDK_TEST",undo,&removed.data,&removed.size)) return 68;
        }
        return once && cJSON_IsTrue(Field(doc.get(),"ok")) ? 0 : 69;
    };
    int rc=run(EgCloudAdminRejectProposal,supervisor);
    if (!rc) rc=run(EgCloudAdminCancelProposal,requester);
    if (!rc) rc=run(EgCloudAdminApproveProposal,supervisor);
    if (rc) return rc;
    SdkBuffer<char> audit;
    if (EgCloudAdminListAudit(base,supervisor,&audit.data,&audit.size) || !audit.data || !audit.size) return 70;
    return TestAuditPages(base,supervisor,player);
}

int TestPageMetrics(const wchar_t* base,const char* access,const char* sid) {
    const int before=requestCount;
    {
        // A local smoke check only. No output, comparison against a server,
        // or reuse of these values as request input.
        EG_CLOUD_PAGE_METRICS local{};
        if (EgCloudReadPageMetrics(nullptr)!=EG_CLOUD_ERR_PARAM ||
            EgCloudReadPageMetrics(&local) || local.Size!=sizeof(local) || !local.TotalPages ||
            local.AvailablePages>local.TotalPages || local.CommitPages>local.CommitLimitPages) return 71;
        SecureZeroMemory(&local,sizeof(local));
    }
    char id[33]{};
    if (EgCloudCreateActionRequestId(id,sizeof(id))) return 72;
    constexpr EG_CLOUD_PAGE_METRICS synthetic{sizeof(EG_CLOUD_PAGE_METRICS),4096,524288,131072,0,786432};
    const auto rejected=[&](EG_CLOUD_PAGE_METRICS bad) {
        SdkBuffer<char> result;
        return EgCloudSendPageMetrics(base,access,sid,id,&bad,&result.data,&result.size)==EG_CLOUD_ERR_PARAM &&
               !result.data && !result.size && requestCount==before;
    };
    auto bad=synthetic;
    bad.Size=0; if (!rejected(bad)) return 73;
    bad=synthetic; bad.PageSize=4097; if (!rejected(bad)) return 73;
    bad=synthetic; bad.AvailablePages=bad.TotalPages+1; if (!rejected(bad)) return 73;
    bad=synthetic; bad.CommitPages=bad.CommitLimitPages+1; if (!rejected(bad)) return 73;
    bad=synthetic; bad.TotalPages=(1ULL<<40)+1; if (!rejected(bad)) return 73;
    bad=synthetic; bad.CommitLimitPages=0; if (!rejected(bad)) return 73;

    SdkBuffer<char> posted,found,removed,missing;
    if (EgCloudSendPageMetrics(base,access,sid,id,&synthetic,&posted.data,&posted.size)) return 74;
    const bool once=requestCount==before+1;
    const int read=EgCloudGetPageMetrics(base,access,sid,&found.data,&found.size);
    const int prior=requestCount;
    if (EgCloudDeletePageMetrics(base,access,sid,&removed.data,&removed.size) || requestCount!=prior+1)
        return 75;
    if (read || !once) return 76;
    const auto doc=ParseReply(found);
    const auto* metrics=Field(doc.get(),"metrics");
    const auto matches=[&](const char* key,unsigned long long value) {
        const auto* node=Field(metrics,key);
        return cJSON_IsNumber(node) && node->valuedouble==static_cast<double>(value);
    };
    if (!matches("page_size",synthetic.PageSize) || !matches("total_pages",synthetic.TotalPages) ||
        !matches("available_pages",synthetic.AvailablePages) || !matches("commit_pages",synthetic.CommitPages) ||
        !matches("commit_limit_pages",synthetic.CommitLimitPages)) return 77;
    if (EgCloudGetPageMetrics(base,access,sid,&missing.data,&missing.size)!=EG_CLOUD_ERR_NOT_FOUND ||
        missing.data || missing.size) return 78;
    return 0;
}

int TestRelations(const wchar_t* base,const char* access,const char* sid) {
    const char* supervisor=std::getenv("EG_TEST_SUPERVISOR");
    if (!supervisor || !*supervisor) return 84;
    char requestId[33]{};
    if (EgCloudCreateActionRequestId(requestId,sizeof(requestId))) return 85;

    // Synthetic graph with 3 roots, 4 intermediate nodes, then 3 final nodes.
    // Every thread slot is a fixture alias. No OS or player IDs enter a layer.
    std::vector<EG_CLOUD_RELATION_LAYER> layers(2);
    EG_CLOUD_RELATIONS input{sizeof(input),2,2,layers.data(),15000000};
    for (unsigned i=0;i<input.LayerCount;++i) {
        auto& layer=layers[i];
        layer.Dt=i ? 604800u : 1u;
        layer.TxCount=i ? 4u : 3u;
        layer.NodeCount=i ? 3u : 4u;
        layer.Tx[0][0]=-120;
        layer.Tx[layer.TxCount-1][31]=120;
        for (unsigned n=0;n<layer.NodeCount;++n) {
            auto& node=layer.Nodes[n];
            node.PortCount=n%2+1;
            for (unsigned j=0;j<node.PortCount;++j) {
                auto& port=node.Ports[j];
                port.Mode=(n+j)%3;
                port.Rx[0]=-95;
                port.Rx[31]=95;
                port.Window={{0,1,10,39},{0,1,2,3},layer.TxCount-1,
                    j ? static_cast<int>(layer.TxCount)-1 : -1,1000u+100u*i+2u*n+j,42u+3u*(n%3)};
            }
        }
    }
    auto& edge=layers[1].Nodes[1].Ports[1];
    edge.Window.Thread=7999;
    const int before=requestCount;
    const auto rejects=[&](auto& field,auto invalid) {
        const auto saved=field;
        field=invalid;
        SdkBuffer<char> error;
        const auto rc=EgCloudSubmitRelations(base,access,sid,requestId,&input,&error.data,&error.size);
        field=saved;
        return rc==EG_CLOUD_ERR_PARAM && !error.data && !error.size && requestCount==before;
    };
    if (!rejects(input.Size,0u) || !rejects(input.Query,3u) || !rejects(input.Layers,nullptr) ||
        !rejects(input.LayerCount,0u) || !rejects(input.LayerCount,17u) ||
        !rejects(input.EpochSeconds,9999999u) || !rejects(input.EpochSeconds,30000000u)) return 86;
    if (!rejects(layers[0].Dt,0u) || !rejects(layers[1].Dt,604801u) ||
        !rejects(layers[0].TxCount,2u) || !rejects(layers[0].TxCount,7u) ||
        !rejects(layers[1].TxCount,3u) || !rejects(layers[0].NodeCount,10u) ||
        !rejects(layers[1].NodeCount,4u) || !rejects(layers[1].Tx[3][31],121) ||
        !rejects(layers[0].Tx[0][0],-121)) return 87;
    if (!rejects(layers[1].Nodes[1].PortCount,0u) || !rejects(layers[1].Nodes[1].PortCount,3u) ||
        !rejects(edge.Mode,3u) || !rejects(edge.Rx[31],96) || !rejects(edge.Rx[0],-96)) return 88;
    auto& w=edge.Window;
    if (!rejects(w.Times[1],0u) || !rejects(w.Times[3],40u) || !rejects(w.Severity[0],4u) ||
        !rejects(w.Candidate,4u) || !rejects(w.Owner,-2) || !rejects(w.Owner,4) ||
        !rejects(w.Thread,999u) || !rejects(w.Thread,8000u) || !rejects(w.Tail,43u)) return 89;
    SdkBuffer<char> invalid,engine,sent,found,deleted,missing;
    if (EgCloudSubmitRelations(base,access,sid,"bad",&input,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudGetRelations(base,access,"",&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudDeleteRelations(base,access,nullptr,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudAdminGetEngineStatus(base,nullptr,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_AUTH ||
        invalid.data || invalid.size || requestCount!=before) return 90;
    if (EgCloudAdminGetEngineStatus(base,supervisor,&engine.data,&engine.size) ||
        !cJSON_IsObject(ParseReply(engine).get())) return 91;
    const int prior=requestCount;
    if (EgCloudSubmitRelations(base,access,sid,requestId,&input,&sent.data,&sent.size)) return 92;
    const bool single=requestCount==prior+1;
    const int read=EgCloudGetRelations(base,access,sid,&found.data,&found.size);
    const int undo=requestCount;
    const int removed=EgCloudDeleteRelations(base,access,sid,&deleted.data,&deleted.size);
    const auto expected=GetEnvironmentVariableA("EG_LABV9_ROOT",nullptr,0) ? "\"ready\"" : "\"disabled\"";
    if (!single || requestCount!=undo+1 || !sent.data || !std::strstr(sent.data,expected) ||
        std::strstr(sent.data,"\"layers\"")) return 93;
    if (read==EG_CLOUD_OK) {
        if (!found.data || !cJSON_IsObject(ParseReply(found).get()) ||
            std::strstr(found.data,"\"layers\"") || removed!=EG_CLOUD_OK) return 94;
    } else if (read!=EG_CLOUD_ERR_NOT_FOUND || found.data || found.size ||
               (removed!=EG_CLOUD_OK && removed!=EG_CLOUD_ERR_NOT_FOUND)) return 95;
    if (EgCloudGetRelations(base,access,sid,&missing.data,&missing.size)!=EG_CLOUD_ERR_NOT_FOUND ||
        missing.data || missing.size) return 96;
    return 0;
}

int TestPlayInput(const wchar_t* base,const char* access,const char* sid) {
    char requestId[33]{};
    if (EgCloudCreateActionRequestId(requestId,sizeof(requestId))) return 97;
    // Synthetic game actions only. Exercise held, released and both-edge frames.
    EG_CLOUD_PLAY_BATCH batch{};
    eg::play::Sampler sampler(10);
    constexpr eg::play::Gate gate{true,true,true,false};
    constexpr auto ok=eg::play::Status::Ok;
    if (sampler.start(0,gate)!=ok ||
        sampler.feed(1,gate,{-32768,32767,-32768,1,512})!=ok ||
        sampler.feed(40,gate,{32767,-32768,32767,1,512})!=ok ||
        sampler.feed(81,gate,{})!=ok ||
        sampler.feed(120,gate,{0,0,0,16,2})!=ok ||
        sampler.feed(127,gate,{})!=ok ||
        sampler.feed(134,gate,{0,0,0,16,0})!=ok ||
        sampler.feed(160,gate,{})!=ok ||
        sampler.tick(1000,gate)!=ok || !sampler.take(gate,batch)) return 107;
    auto& f=batch.Frames;
    const int before=requestCount;
    const auto rejects=[&](auto& field,auto invalid) {
        const auto saved=field;
        field=invalid;
        SdkBuffer<char> error;
        const int rc=EgCloudSubmitPlayInput(base,access,sid,requestId,&batch,&error.data,&error.size);
        field=saved;
        return rc==EG_CLOUD_ERR_PARAM && !error.data && !error.size && requestCount==before;
    };
    if (!rejects(batch.Size,0u) || !rejects(batch.Sequence,0ULL) ||
        !rejects(batch.Sequence,9007199254740992ULL) || !rejects(batch.ActionCount,11u) ||
        !rejects(batch.ActionCount,9u) || !rejects(batch.FrameCount,0u) ||
        !rejects(batch.FrameCount,26u)) return 98;
    if (!rejects(f[0].Dx,-32769) || !rejects(f[1].Dx,32768) || !rejects(f[1].Dy,-32769) ||
        !rejects(f[0].Dy,32768) || !rejects(f[0].Wheel,-32769) || !rejects(f[24].Wheel,32768) ||
        !rejects(f[0].Mouse,33u) || !rejects(f[4].MouseReleased,0x80000010u) ||
        !rejects(f[0].Actions,0x80000200u) || !rejects(f[2].ActionsReleased,1536u)) return 99;
    if (!rejects(f[0].MousePressed,2u) || !rejects(f[0].ActionsPressed,1u) ||
        !rejects(f[1].MousePressed,1u) || !rejects(f[1].ActionsPressed,512u) ||
        !rejects(f[2].MouseReleased,0u) || !rejects(f[2].ActionsReleased,0u) ||
        !rejects(f[5].MouseReleased,16u) || !rejects(f[5].ActionsReleased,2u) ||
        !rejects(f[24].Actions,1u)) return 100;
    SdkBuffer<char> invalid,sent,again,found,deleted,missing;
    if (EgCloudSubmitPlayInput(base,access,sid,"bad",&batch,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudSubmitPlayInput(base,access,sid,requestId,nullptr,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudGetPlayInput(base,access,"",&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudDeletePlayInput(base,access,nullptr,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        invalid.data || invalid.size || requestCount!=before) return 101;

    // Seal the other boundary locally. A second action map cannot share a session.
    EG_CLOUD_PLAY_BATCH minimal{};
    minimal.Size=sizeof(minimal);
    minimal.FrameCount=1;
    minimal.Sequence=9007199254740991ULL;
    minimal.Frames[1].Mouse=32; // unused capacity must not be inspected
    SdkBuffer<void> packet;
    if (SealPlayInput(sid,requestId,minimal,&packet.data,&packet.size) ||
        !packet.data || packet.size<4 || std::memcmp(packet.data,"EGC1",4)) return 102;
    minimal.Frames[0].Actions=1; // ActionCount is zero
    if (!rejects(batch,minimal)) return 103;

    if (EgCloudSubmitPlayInput(base,access,sid,requestId,&batch,&sent.data,&sent.size)) return 104;
    const int retry=EgCloudSubmitPlayInput(base,access,sid,requestId,&batch,&again.data,&again.size);
    const int read=EgCloudGetPlayInput(base,access,sid,&found.data,&found.size);
    const int removed=EgCloudDeletePlayInput(base,access,sid,&deleted.data,&deleted.size);
    const auto matches=[&](const SdkBuffer<char>& reply,bool duplicate) {
        const auto doc=ParseReply(reply);
        const auto* root=doc.get();
        const auto* summary=Field(root,"summary");
        const auto* flag=Field(root,"duplicate");
        const auto* seq=Field(root,"sequence");
        const auto number=[&](const char* key,int value) {
            const auto* n=Field(summary,key);
            return cJSON_IsNumber(n) && n->valuedouble==value;
        };
        return cJSON_IsTrue(Field(root,"ok")) && TextField(root,"request_id")==requestId &&
            (duplicate ? cJSON_IsTrue(flag) : cJSON_IsFalse(flag)) &&
            cJSON_IsNumber(seq) && seq->valuedouble==1 && !std::strstr(reply.data,"\"frames\"") &&
            number("frame_count",25) && number("action_count",10) && number("hz",25) &&
            number("duration_ms",1000) && number("moving_frames",2) && number("wheel_units",65535) &&
            number("mouse_press_edges",2) && number("mouse_release_edges",3) &&
            number("action_press_edges",2) && number("action_release_edges",2);
    };
    if (retry || read || removed || requestCount!=before+4 || !matches(sent,false) ||
        !matches(again,true) || !matches(found,false)) return 105;
    if (EgCloudGetPlayInput(base,access,sid,&missing.data,&missing.size)!=EG_CLOUD_ERR_NOT_FOUND ||
        missing.data || missing.size) return 106;
    return 0;
}

int TestDiagnostics(const wchar_t* base,const char* token) {
    SdkBuffer<char> features, catalog;
    if (EgCloudGetFeatureCatalog(base,token,&features.data,&features.size) ||
        !strstr(features.data,"EgCloudSealDiagnostics")) return 20;
    if (EgCloudGetDiagnosticCatalog(base,token,&catalog.data,&catalog.size) ||
        !strstr(catalog.data,"eacguard.diagnostics.v1")) return 21;
    const int before=requestCount;
    SdkBuffer<char> invalid;
    if (EgCloudGetDiagnosticReceipt(base,token,"invalid&other",&invalid.data,&invalid.size)!=EG_CLOUD_ERR_PARAM ||
        EgCloudGetDiagnosticSummary(base,nullptr,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_AUTH ||
        EgCloudPostDiagnostics(base,token,features.data,features.size,&invalid.data,&invalid.size)!=EG_CLOUD_ERR_FORMAT ||
        requestCount!=before) return 22;
    for (unsigned mask=1;mask<16;mask++) {
        EG_CLOUD_DIAGNOSTICS sample{sizeof(EG_CLOUD_DIAGNOSTICS),mask,EG_DIAG_ARCH_X64,8,16,50,4,
                                    23,41,3,12,1,2,14};
        SdkBuffer<char> posted;
        SdkBuffer<void> packet;
        if (mask==15) {
            if (EgCloudSealDiagnostics(&sample,&packet.data,&packet.size)) return 23;
            if (EgCloudPostDiagnostics(base,token,packet.data,packet.size,&posted.data,&posted.size)) return 24;
            SdkBuffer<char> duplicate;
            if (EgCloudPostDiagnostics(base,token,packet.data,packet.size,&duplicate.data,&duplicate.size) ||
                !strstr(duplicate.data,"\"duplicate\":true") ||
                ReadString(posted,"report_id")!=ReadString(duplicate,"report_id")) return 25;
        } else if (EgCloudSendDiagnostics(base,token,&sample,&posted.data,&posted.size)) return 26;
        auto id=ReadString(posted,"report_id");
        if (id.size()!=32 || strstr(posted.data,"cpu_bucket") || strstr(posted.data,"collection_ms")) return 27;
        const char* names[]={"platform","memory","performance","reliability"};
        for (unsigned i=0;i<4;++i) {
            if (!!strstr(posted.data,names[i])!=((mask & (1u<<i))!=0)) return 28;
        }
        SdkBuffer<char> get,list,status,removed,missing;
        if (EgCloudGetDiagnosticReceipt(base,token,id.c_str(),&get.data,&get.size) ||
            !strstr(get.data,id.c_str()) || EgCloudListDiagnosticReceipts(base,token,&list.data,&list.size) ||
            !strstr(list.data,id.c_str())) return 29;
        if (EgCloudGetDiagnosticSummary(base,token,&status.data,&status.size) ||
            !strstr(status.data,"\"reports\":1")) return 30;
        if (EgCloudDeleteDiagnostics(base,token,id.c_str(),&removed.data,&removed.size) ||
            !strstr(removed.data,"\"deleted\":true")) return 31;
        if (EgCloudGetDiagnosticReceipt(base,token,id.c_str(),&missing.data,&missing.size)!=EG_CLOUD_ERR_NOT_FOUND ||
            missing.data || missing.size) return 32;
        if (packet.data) {
            const int attempts=requestCount;
            if (EgCloudPostDiagnostics(base,token,packet.data,packet.size,&missing.data,&missing.size)
                !=EG_CLOUD_ERR_EXPIRED || requestCount!=attempts+1 || missing.data || missing.size) return 38;
        }
    }
    SdkBuffer<char> login,session,empty,missing,end;
    if (EgCloudAuthLogin(base,"dev","dev-pass","v8-test","1.0.0",&login.data,&login.size)) return 33;
    const auto access=ReadString(login,"access_token");
    if (access.empty() || EgCloudSessionCreate(base,access.c_str(),"v8-test",nullptr,"1.0.0",
                                               &session.data,&session.size)) return 34;
    const auto sid=ReadString(session,"session_id");
    if (sid.empty() || EgCloudGetTaskSummary(base,access.c_str(),sid.c_str(),&empty.data,&empty.size) ||
        !strstr(empty.data,"\"pending\":0")) return 35;
    if (EgCloudGetTaskStatus(base,access.c_str(),sid.c_str(),"absent&test=1",
                             &missing.data,&missing.size)!=EG_CLOUD_ERR_NOT_FOUND) return 36;
    const auto player=ReadString(login,"player_id");
    int rc=TestModeration(base,access.c_str(),sid.c_str(),player.c_str());
    if (!rc) rc=TestOperations(base,player.c_str());
    if (!rc) rc=TestPageMetrics(base,access.c_str(),sid.c_str());
    if (!rc) rc=TestRelations(base,access.c_str(),sid.c_str());
    if (!rc) rc=TestPlayInput(base,access.c_str(),sid.c_str());
    if (EgCloudSessionEnd(base,access.c_str(),sid.c_str(),&end.data,&end.size)) return 37;
    return rc;
}
} // namespace

int main(int argc, char **argv) {
    if (argc != 2) return 1;
    unsigned int port = 0;
    for (const char *p = argv[1]; *p; ++p) {
        if (*p < '0' || *p > '9') return 1;
        port = port * 10u + static_cast<unsigned int>(*p - '0');
        if (port > 65535u) return 1;
    }
    if (!port) return 1;
    const std::wstring base = L"http://127.0.0.1:" + std::to_wstring(port);
    const std::wstring endpoint = base + L"/v1/telemetry?summary=counts";
    constexpr char token[] = "dev-token";
    EG_LOCAL_CTX ctx{};
    EG_CLOUD_OPTIONS opt{};
    opt.IncludeTargetDetails = 1;
    opt.IncludeDeepScan = 1;
    opt.SessionId = "loopback-test";
    mode = "dups";
    SdkBuffer<char> plain;
    if (EgCloudCollectCompactEvidenceJson(&ctx, &opt, &plain.data, &plain.size) != EG_CLOUD_OK ||
        !plain.data || !plain.size || allocations != releases || targetCalls != 2) return 2;
    char digest[65] = {};
    if (EgCloudSha256Hex(plain.data, plain.size, digest, sizeof(digest)) != EG_CLOUD_OK) return 3;
    SdkBuffer<void> sealed;
    if (EgCloudSealEnvelope(plain.data, plain.size, &sealed.data, &sealed.size) != EG_CLOUD_OK) return 4;
    SdkBuffer<char> posted, receipt;
    if (EgCloudPostEnvelope(endpoint.c_str(), sealed.data, sealed.size, token,
                            &posted.data, &posted.size) != EG_CLOUD_OK) return 5;
    if (EgCloudVerifyEvidenceAck(posted.data, digest, &receipt.data, &receipt.size) != EG_CLOUD_OK) return 6;
    Json fields(cJSON_Parse(receipt.data), cJSON_Delete);
    const auto *id = cJSON_GetObjectItemCaseSensitive(fields.get(), "ack_id");
    if (!cJSON_IsString(id) || !id->valuestring[0] || !CheckView(posted, id->valuestring, false)) return 7;
    SdkBuffer<char> saved, checked;
    if (EgCloudGetFeatureCoverage(base.c_str(), token, id->valuestring,
                                  &saved.data, &saved.size) != EG_CLOUD_OK) return 8;
    if (EgCloudVerifyEvidenceAck(saved.data, digest, &checked.data, &checked.size) != EG_CLOUD_OK) return 9;
    if (checked.size != receipt.size || std::memcmp(checked.data, receipt.data, receipt.size) != 0 ||
        !CheckView(saved, id->valuestring, true)) return 10;
    // Valid JSON with different transmitted bytes, but identical request ID.
    // Check the actual number of HTTP attempts made by the SDK after rejection.
    const auto rejected = [&](const std::string &body, int code) {
        SdkBuffer<void> packet;
        if (EgCloudSealEnvelope(body.data(), static_cast<unsigned>(body.size()),
                                &packet.data, &packet.size) != EG_CLOUD_OK) return false;
        SdkBuffer<char> result;
        const int before = requestCount;
        const int rc = EgCloudPostEnvelope(endpoint.c_str(), packet.data, packet.size, token,
                                           &result.data, &result.size);
        return requestCount == before+1 && rc == code && !result.data && !result.size;
    };
    if (!rejected(std::string(plain.data,plain.size)+" ", EG_CLOUD_ERR_CONFLICT)) return 11;
    if (!rejected("{}",EG_CLOUD_ERR_FORMAT)) return 12;
    return TestDiagnostics(base.c_str(),token);
}

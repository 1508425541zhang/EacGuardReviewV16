// Exercise the production collect path entirely in memory. Link with cJSON
// and discard the unused tool commands (/Gy /link /OPT:REF).
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <vector>
#include "../sdk/cloud/eac_guard_cloud_sdk.h"
#include "../sdk/cloud/cjson/cJSON.h"

enum class Fault {
    None, Open, Collect, Seal, Post, Policy, JsonFile, EnvelopeFile, Absent,
    Hash, BadEvidence, WrongLocalSession, Signature, MissingSignature, EmptyVerified,
    WrongHash, WrongSession, WrongRequest, NoPlayer, MirrorSession, MirrorAck, MirrorTime,
    DuplicateSigned, DuplicateAccepted, DuplicateEnvelope, Trailing, EscapedNull, RealNull,
    SessionDenied, SessionEnded, SessionMalformed, BadPin
};
struct Case {
    const char *name;
    bool success;
    Fault fault = Fault::None;
    const char *response = nullptr;
    bool compact = false;
    bool save = false;
    bool bound = false;
};
static const Case *test;
#define CHECK(x) do { if (!(x)) { std::fprintf(stderr, "%s line %d: %s\n", \
    test->name, __LINE__, #x); std::exit(1); } } while (0)

struct Counters {
    int opens, closes, collects, seals, posts, policies;
    int hashes, verifies, sessionChecks, pinSets, pinClears, tokenReads;
    int fileOpens, writes, fileCloses, parserBlocks;
    char *json, *packet, *response, *policy, *signedJson, *sessionReply;
    unsigned jsonLen;
};
static Counters state;
static constexpr char testHash[] = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
static constexpr char playerSession[] = "sess_0123456789abcdef0123456789abcdef";
static constexpr char staticSession[] = "11111111111111111111111111111111";
static constexpr char requestId[] = "22222222222222222222222222222222";
static constexpr char otherId[] = "33333333333333333333333333333333";
static const wchar_t* environmentToken;
static const char* expectedToken;
static bool expectPin;

static void CheckToken(const char* value) {
    if (!expectedToken) CHECK(!value);
    else CHECK(value && !std::strcmp(value,expectedToken));
    if (expectPin) CHECK(state.pinSets==1 && state.pinClears==0);
}
static DWORD WINAPI MockEnvironment(LPCWSTR name,LPWSTR output,DWORD capacity) {
    CHECK(!std::wcscmp(name,L"EG_CLOUD_TOKEN") && ++state.tokenReads==1);
    if (!environmentToken) {
        SetLastError(ERROR_ENVVAR_NOT_FOUND);
        return 0;
    }
    const DWORD size=static_cast<DWORD>(std::wcslen(environmentToken));
    if (capacity<=size) return size+1;
    std::memcpy(output,environmentToken,(size+1)*sizeof(wchar_t));
    return size;
}
static int MockPin(const char* pin) {
    if (!pin) {
        CHECK(++state.pinClears==1 && state.pinSets==1);
        return EG_CLOUD_OK;
    }
    CHECK(++state.pinSets==1 && !std::strcmp(pin,testHash));
    return test->fault==Fault::BadPin ? EG_CLOUD_ERR_PARAM : EG_CLOUD_OK;
}

static void *CJSON_CDECL ParserAlloc(size_t size) {
    void *p = std::malloc(size);
    if (p) ++state.parserBlocks;
    return p;
}

static void CJSON_CDECL ParserFree(void *p) {
    if (p) CHECK(--state.parserBlocks >= 0);
    std::free(p);
}

static char *Copy(char *&slot, const char *text, unsigned *len) {
    CHECK(!slot && text);
    *len = static_cast<unsigned>(std::strlen(text));
    slot = static_cast<char *>(std::malloc(*len + 1));
    CHECK(slot);
    std::memcpy(slot, text, *len + 1);
    return slot;
}

static void MockFree(void *p) {
    if (!p) return;
    if (p == state.json) {
        for (unsigned i = 0; i < state.jsonLen; ++i) CHECK(state.json[i] == 0);
        state.json = nullptr;
    } else if (p == state.packet) state.packet = nullptr;
    else if (p == state.response) state.response = nullptr;
    else if (p == state.policy) state.policy = nullptr;
    else if (p == state.signedJson) state.signedJson = nullptr;
    else if (p == state.sessionReply) state.sessionReply = nullptr;
    else CHECK(false);
    std::free(p);
}

static int MockTaskSummary(const wchar_t*,const char* token,const char* session,char** out,unsigned* len) {
    CHECK(test->bound && ++state.sessionChecks==1 && !state.opens);
    CHECK(session && !std::strcmp(session,playerSession));
    CheckToken(token);
    if (test->fault==Fault::SessionDenied) return EG_CLOUD_ERR_AUTH;
    const char* json=test->fault==Fault::SessionEnded ? R"({"ok":true,"ended":true})" :
        test->fault==Fault::SessionMalformed ? R"({"ok":true,"ended":0})" : R"({"ok":true,"ended":false})";
    *out=Copy(state.sessionReply,json,len);
    return EG_CLOUD_OK;
}

static BOOL MockOpen(EG_LOCAL_CTX *ctx, const wchar_t *) {
    CHECK(++state.opens == 1);
    if (test->bound) CHECK(state.sessionChecks==1 && !state.sessionReply);
    if (test->fault == Fault::Open) return FALSE;
    ctx->Device = &state;
    return TRUE;
}

static void MockClose(EG_LOCAL_CTX *ctx) {
    CHECK(ctx->Device == &state && ++state.closes == 1);
    ctx->Device = nullptr;
}

template<bool Compact>
static int MockCollect(EG_LOCAL_CTX *ctx, const EG_CLOUD_OPTIONS *options,
                       char **json, unsigned *length) {
    CHECK(ctx->Device == &state && ++state.collects == 1);
    CHECK(Compact == test->compact && options->IncludeDeepScan && !options->IncludeTargetDetails);
    CheckToken(options->AuthToken);
    CHECK(test->bound ? options->SessionId && !std::strcmp(options->SessionId,playerSession) :
        !options->SessionId);
    if (test->fault == Fault::Collect) return EG_CLOUD_ERR_LOCAL_STATUS;
    const char* sid=test->fault==Fault::WrongLocalSession ? otherId : (test->bound ? playerSession : staticSession);
    std::string data=std::string("{\"session_id\":\"")+sid+"\",\"request_id\":\""+requestId+"\"";
    data+=Compact ? ",\"compact\":true}" : "}";
    if (test->fault==Fault::BadEvidence) data="{}";
    *json = Copy(state.json,data.c_str(),length);
    state.jsonLen = *length;
    return EG_CLOUD_OK;
}

static int MockHash(const void* data,unsigned len,char* hex,unsigned size) {
    CHECK(++state.hashes==1 && data==state.json && len==state.jsonLen && size>=sizeof(testHash));
    CHECK(!state.seals && state.json[0]=='{');
    if (test->fault==Fault::Hash) return EG_CLOUD_ERR_CRYPTO;
    std::memcpy(hex,testHash,sizeof(testHash));
    return EG_CLOUD_OK;
}

// Mock the SDK verification boundary. Deliberately produce a well-formed but
// unrelated signed payload independently of the plaintext envelope mirrors.
static std::string Fields(bool mirror) {
    const Fault fault=test->fault;
    std::string sid=test->bound ? playerSession : staticSession;
    if (fault==Fault::WrongSession || (mirror && fault==Fault::MirrorSession)) sid=otherId;
    if (fault==Fault::EscapedNull && !mirror) sid+="\\u0000suffix";
    std::string data=R"({"ack_id":")";
    data+=mirror && fault==Fault::MirrorAck ? "ack_other" : "ack_fixture";
    data+="\",\"session_id\":\""+sid+"\",\"request_id\":\"";
    data+=fault==Fault::WrongRequest ? otherId : requestId;
    data+="\",\"evidence_sha256\":\"";
    data+=fault==Fault::WrongHash ? std::string(64,'f') : testHash;
    data+="\",\"received_at_ms\":";
    data+=mirror && fault==Fault::MirrorTime ? "1800000000001" : "1800000000000";
    data+=",\"player_id\":";
    data+=test->bound && fault!=Fault::NoPlayer ? "\"fixture-player\"" : "null";
    if (!mirror && fault==Fault::DuplicateSigned) data+=",\"request_id\":\"another\"";
    if (mirror) {
        data+=",\"signed_payload\":\"fixture\"";
        if (fault!=Fault::MissingSignature) data+=",\"signature\":\"synthetic\"";
    }
    return data+"}";
}

static int MockVerify(const char* response,const char* hash,char** out,unsigned* size) {
    CHECK(state.posts==1 && ++state.verifies==1 && response==state.response);
    CHECK(hash && !std::strcmp(hash,testHash));
    if (test->fault==Fault::Signature) return EG_CLOUD_ERR_VERIFY;
    if (test->fault==Fault::EmptyVerified) return EG_CLOUD_OK;
    *out=Copy(state.signedJson,Fields(false).c_str(),size);
    return EG_CLOUD_OK;
}

static int MockSeal(const void *plain, unsigned len, void **out, unsigned *size) {
    CHECK(++state.seals == 1 && plain == state.json && len == state.jsonLen);
    CHECK(state.json && state.json[0] == '{');
    if (test->fault == Fault::Seal) return EG_CLOUD_ERR_CRYPTO;
    *out = Copy(state.packet, "packet", size);
    return EG_CLOUD_OK;
}

static int MockPost(const wchar_t *url, const void *data, unsigned len, const char *token,
                    char **out, unsigned *size) {
    CheckToken(token);
    CHECK(state.hashes==1 && !state.json);
    CHECK(++state.posts == 1 && state.packet && data == state.packet && len == 6);
    CHECK(std::wcscmp(url, test->compact ? L"https://offline.invalid/v1/telemetry?summary=counts"
                                       : L"https://offline.invalid/v1/telemetry") == 0);
    // Even a response resembling success must not override a transport error.
    if (test->fault==Fault::Absent) return EG_CLOUD_OK;
    std::string json=R"({"accepted":true,"ack":)"+Fields(true);
    if (test->fault==Fault::DuplicateAccepted) json+=",\"accepted\":false";
    if (test->fault==Fault::DuplicateEnvelope) json+=",\"ack\":{}";
    if (test->compact) json+=R"(,"feature_summary":{"ok":4,"empty":2,"skipped":2,"failed":2,"duplicate_rows":53})";
    json+="}";
    if (test->fault==Fault::Trailing) json+="{}";
    if (test->fault==Fault::RealNull) json+="!ignored";
    *out=Copy(state.response,test->response ? test->response : json.c_str(),size);
    if (test->fault==Fault::RealNull) (*out)[*size-8]=0;
    return test->fault == Fault::Post ? EG_CLOUD_ERR_NETWORK : EG_CLOUD_OK;
}

static int MockPolicy(const wchar_t *, const char *, const char *token, char **out,
                      unsigned *len, unsigned *version) {
    CheckToken(token);
    CHECK(!state.signedJson && !state.response);
    CHECK(state.posts == 1 && ++state.policies == 1);
    if (test->fault == Fault::Policy) return EG_CLOUD_ERR_VERIFY;
    *version = 1;
    *out = Copy(state.policy, "{}", len);
    return EG_CLOUD_OK;
}

static HANDLE MockCreate(const wchar_t *name, DWORD, DWORD, LPSECURITY_ATTRIBUTES,
                         DWORD, DWORD, HANDLE) {
    CHECK(test->save);
    ++state.fileOpens;
    if (std::wcscmp(name, L":json") == 0) {
        CHECK(state.fileOpens==1);
        if (test->fault == Fault::JsonFile) return INVALID_HANDLE_VALUE;
        return &state.json;
    }
    CHECK(state.fileOpens <= 2 && std::wcscmp(name, L":packet") == 0);
    return &state.packet;
}

static BOOL MockWrite(HANDLE file, const void *data, DWORD len, DWORD *written, OVERLAPPED *) {
    CHECK(data && len);
    CHECK((file == &state.json && data == state.json && len == state.jsonLen) ||
          (file == &state.packet && data == state.packet && len == 6));
    ++state.writes;
    // A successful WriteFile with fewer bytes written is still a failed save.
    *written = file == &state.packet && test->fault == Fault::EnvelopeFile ? len - 1 : len;
    return TRUE;
}

static BOOL MockFileClose(HANDLE file) {
    CHECK(file == &state.json || file == &state.packet);
    ++state.fileCloses;
    return TRUE;
}

// Suppress expected command diagnostics, including deliberate error cases.
static int QuietPrint(const wchar_t *, ...) { return 0; }
static int QuietError(FILE *, const wchar_t *, ...) { return 0; }
static unsigned selectedGroups, diagnosticCalls;
static const char* mockReceipt;
static int SampleDiagnostics(unsigned groups,EG_CLOUD_DIAGNOSTICS* d) {
    CHECK(!selectedGroups && groups);
    selectedGroups=groups;
    d->Groups=groups;
    return EG_CLOUD_OK;
}
static int MockSubmit(const wchar_t*,const char* token,const EG_CLOUD_DIAGNOSTICS* d,char** out,unsigned* len) {
    CHECK(d->Groups==selectedGroups && !strcmp(token,"mock"));
    ++diagnosticCalls;
    *out=Copy(state.response,mockReceipt,len);
    return EG_CLOUD_OK;
}
static int MockView(const wchar_t*,const char*,char** out,unsigned* len) {
    ++diagnosticCalls;
    *out=Copy(state.response,R"({"ok":true})",len);
    return EG_CLOUD_OK;
}
static int MockDelete(const wchar_t*,const char*,const char* id,char** out,unsigned* len) {
    CHECK(strlen(id)==32);
    ++diagnosticCalls;
    *out=Copy(state.response,R"({"ok":true,"deleted":true})",len);
    return EG_CLOUD_OK;
}
#define EgCloudReadRuntimeDiagnostics SampleDiagnostics
#define EgCloudSendDiagnostics MockSubmit
#define EgCloudListDiagnosticReceipts MockView
#define EgCloudGetDiagnosticSummary MockView
#define EgCloudDeleteDiagnostics MockDelete
#define wprintf QuietPrint
#define fwprintf QuietError
#define wmain inline UnusedAgentMain
#define EgLocalOpen MockOpen
#define EgLocalClose MockClose
#define EgCloudCollectEvidenceJson MockCollect<false>
#define EgCloudCollectCompactEvidenceJson MockCollect<true>
#define EgCloudSealEnvelope MockSeal
#define EgCloudPostEnvelope MockPost
#define EgCloudFetchPolicy MockPolicy
#define EgCloudGetTaskSummary MockTaskSummary
#define EgCloudSha256Hex MockHash
#define EgCloudVerifyEvidenceAck MockVerify
#define EgCloudSetServerCertSha256 MockPin
#define GetEnvironmentVariableW MockEnvironment
#define EgCloudFree MockFree
#define CreateFileW MockCreate
#define WriteFile MockWrite
#define CloseHandle MockFileClose
#include "../tools/eac_guard_cloud_agent.cpp"
#undef GetEnvironmentVariableW
#undef EgCloudSetServerCertSha256
#undef EgCloudVerifyEvidenceAck
#undef EgCloudSha256Hex
#undef EgCloudGetTaskSummary
#undef CloseHandle
#undef WriteFile
#undef CreateFileW
#undef EgCloudFree
#undef EgCloudFetchPolicy
#undef EgCloudPostEnvelope
#undef EgCloudSealEnvelope
#undef EgCloudCollectCompactEvidenceJson
#undef EgCloudCollectEvidenceJson
#undef EgLocalClose
#undef EgLocalOpen
#undef wmain
#undef fwprintf
#undef wprintf

static void CheckReleased() {
    CHECK(!state.json && !state.packet && !state.response && !state.policy &&
          !state.parserBlocks && !state.signedJson && !state.sessionReply);
}

static void CollectCliCases() {
    const Case bound{"bound CLI",true,Fault::None,nullptr,false,false,true};
    const Case offline{"offline CLI",true,Fault::None,nullptr,false,true};
    const Case staticMode{"static CLI",true};
    const Case badPin{"pin rejected",false,Fault::BadPin};
    const auto run=[](const Case& item,std::initializer_list<const wchar_t*> args,int expected) {
        test=&item;
        state={};
        std::vector<wchar_t*> argv;
        for (const auto arg:args) argv.push_back(const_cast<wchar_t*>(arg));
        CHECK(CollectCommand(static_cast<int>(argv.size()),argv.data())==expected);
        CheckReleased();
    };
    #define CLI_BASE L"agent",L"collect",L"--url",L"https://offline.invalid/",L"--deep",L"--no-target"
    #define CLI_SESSION L"--session",L"sess_0123456789abcdef0123456789abcdef"
    #define CLI_PIN L"--cert-sha256",L"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    expectedToken="synthetic";
    environmentToken=L"synthetic";
    expectPin=true;
    run(bound,{CLI_BASE,CLI_SESSION,CLI_PIN},0);
    CHECK(state.tokenReads==1 && state.pinSets==1 && state.pinClears==1 &&
          state.sessionChecks==1 && state.verifies==1 && state.posts==1);
    expectPin=false;
    run(badPin,{CLI_BASE,CLI_PIN},1);
    CHECK(state.pinSets==1 && !state.opens && !state.posts);
    run(staticMode,{CLI_BASE,L"--cert-sha256",L"invalid"},1);
    CHECK(!state.pinSets && !state.opens);
    run(staticMode,{L"agent",L"collect",CLI_PIN},1);
    CHECK(!state.pinSets && !state.opens);
    run(bound,{CLI_BASE,L"--session",L"not-a-session"},1);
    CHECK(!state.sessionChecks && !state.opens);
    expectedToken="override";
    run(staticMode,{CLI_BASE,L"--token",L"override"},0);
    CHECK(!state.tokenReads && !state.sessionChecks && state.verifies==1);
    environmentToken=L"invalid\r\nheader";
    run(staticMode,{CLI_BASE},1);
    CHECK(!state.opens && state.tokenReads==1);
    environmentToken=nullptr;
    expectedToken=nullptr;
    run(bound,{CLI_BASE,CLI_SESSION},1);
    CHECK(!state.sessionChecks && !state.opens);
    run(offline,{CLI_BASE,L"--offline",L"--out",L":packet"},0);
    CHECK(!state.tokenReads && !state.posts && !state.policies && !state.hashes && state.seals==1 && state.writes==1);
    run(offline,{CLI_BASE,L"--offline",L"--json",L":json"},0);
    CHECK(!state.tokenReads && !state.posts && !state.policies && !state.seals && state.writes==1);
    run(offline,{CLI_BASE,L"--offline"},1);
    CHECK(!state.opens);
    run(offline,{CLI_BASE,L"--offline",L"--out",L":packet",CLI_SESSION},1);
    CHECK(!state.opens && !state.sessionChecks);
    #undef CLI_PIN
    #undef CLI_SESSION
    #undef CLI_BASE
    test=nullptr;
}

int main() {
    const Case cases[] = {
        {"accepted", true},
        {"compact and files", true, Fault::None,nullptr,true,true},
        {"player binding", true,Fault::None,nullptr,true,false,true},
        {"open", false, Fault::Open},
        {"status", false, Fault::Collect},
        {"seal", false, Fault::Seal},
        {"upload", false, Fault::Post},
        {"policy", false, Fault::Policy},
        {"json create", false, Fault::JsonFile, nullptr, false, true},
        {"packet short write", false, Fault::EnvelopeFile, nullptr, false, true},
        {"rejected", false, Fault::None, R"({"accepted":false})"},
        {"number", false, Fault::None, R"({"accepted":1})"},
        {"string", false, Fault::None, R"({"accepted":"true"})"},
        {"missing", false, Fault::None, "{}"},
        {"malformed", false, Fault::None, R"({"accepted":true)"},
        {"empty", false, Fault::None, ""},
        {"absent", false, Fault::Absent},
        {"no receipt",false,Fault::None,R"({"accepted":true})"},
        {"missing binding metadata",false,Fault::BadEvidence},
        {"local session mismatch",false,Fault::WrongLocalSession,nullptr,false,false,true},
        {"hash failure",false,Fault::Hash},
        {"invalid receipt signature",false,Fault::Signature},
        {"missing signature",false,Fault::MissingSignature},
        {"no signed fields",false,Fault::EmptyVerified},
        {"unrelated hash",false,Fault::WrongHash},
        {"unrelated session",false,Fault::WrongSession},
        {"unrelated request",false,Fault::WrongRequest},
        {"no signed player for bound upload",false,Fault::NoPlayer,nullptr,false,false,true},
        {"tampered unsigned session",false,Fault::MirrorSession},
        {"tampered unsigned ack",false,Fault::MirrorAck},
        {"tampered unsigned time",false,Fault::MirrorTime},
        {"duplicate signed field",false,Fault::DuplicateSigned},
        {"duplicate accepted",false,Fault::DuplicateAccepted},
        {"duplicate envelope",false,Fault::DuplicateEnvelope},
        {"trailing response",false,Fault::Trailing},
        {"embedded escaped NUL",false,Fault::EscapedNull},
        {"embedded raw NUL",false,Fault::RealNull},
        {"denied session",false,Fault::SessionDenied,nullptr,false,false,true},
        {"ended session",false,Fault::SessionEnded,nullptr,false,false,true},
        {"non-boolean ended",false,Fault::SessionMalformed,nullptr,false,false,true}
    };
    cJSON_Hooks hooks{ParserAlloc, ParserFree};
    cJSON_InitHooks(&hooks);
    for (const Case &item : cases) {
        state = {};
        test = &item;
        expectedToken=item.bound ? "synthetic" : nullptr;
        const int rc = DoCollect(L"https://offline.invalid/", true, false, expectedToken, "test",
                                 item.save ? L":packet" : nullptr, item.save ? L":json" : nullptr,
                                 item.compact,item.bound ? playerSession : nullptr);
        CHECK((rc == 0) == item.success);
        const bool allowed=item.fault!=Fault::SessionDenied && item.fault!=Fault::SessionEnded &&
            item.fault!=Fault::SessionMalformed;
        const bool opened = allowed && item.fault != Fault::Open;
        const bool hash = opened && item.fault != Fault::Collect && item.fault != Fault::JsonFile &&
            item.fault!=Fault::BadEvidence && item.fault!=Fault::WrongLocalSession;
        const bool sealing = hash && item.fault!=Fault::Hash;
        const bool upload = sealing && item.fault != Fault::Seal;
        CHECK(state.sessionChecks==int(item.bound) && state.hashes==int(hash));
        CHECK(state.opens == int(allowed) && state.closes == int(opened) && state.collects == int(opened));
        CHECK(state.seals == int(sealing) && state.posts == int(upload) && state.policies == int(upload));
        if (item.success || item.fault==Fault::Signature || item.fault==Fault::WrongHash ||
            item.fault==Fault::WrongRequest || item.fault==Fault::WrongSession) CHECK(state.verifies==1);
        if (item.fault==Fault::Post || !upload) CHECK(!state.verifies);
        CHECK(state.fileOpens == (item.save ? 1 + int(upload) : 0));
        CHECK(state.writes == (item.save && upload ? 2 : 0) && state.fileCloses == state.writes);
        CheckReleased();
    }
    CollectCliCases();
    test=&cases[0];
    const auto run = [](std::initializer_list<const wchar_t*> args,int expected,unsigned groups,unsigned calls) {
        selectedGroups=diagnosticCalls=0;
        std::vector<wchar_t*> argv;
        for (auto a:args) argv.push_back(const_cast<wchar_t*>(a));
        CHECK(DiagnosticCommand(static_cast<int>(argv.size()),argv.data())==expected);
        CHECK(selectedGroups==groups && diagnosticCalls==calls);
        CHECK(!state.response && !state.parserBlocks);
    };
    mockReceipt=R"({"accepted":true,"report_id":"abcdef0123456789abcdef0123456789"})";
    #define BASE_ARGS L"--url",L"https://offline.invalid/",L"--token",L"mock"
    run({L"agent",L"collect",BASE_ARGS},-1,0,0);
    run({L"agent",L"diagnostics",BASE_ARGS},1,0,0);
    run({L"agent",L"diagnostics",L"--token",L"mock",L"--memory"},1,0,0);
    run({L"agent",L"diagnostics",BASE_ARGS,L"--json",L"no",L"--memory"},1,0,0);
    run({L"agent",L"diagnostics",BASE_ARGS,L"--memory"},0,2,1);
    run({L"agent",L"diagnostics",BASE_ARGS,L"--platform"},0,1,1);
    run({L"agent",L"diagnostics",BASE_ARGS,L"--platform",L"--memory"},0,3,1);
    mockReceipt=R"({"accepted":1})";
    run({L"agent",L"diagnostics",BASE_ARGS,L"--platform"},1,1,1);
    run({L"agent",L"diagnostic-list",BASE_ARGS},0,0,1);
    run({L"agent",L"diagnostic-summary",BASE_ARGS},0,0,1);
    run({L"agent",L"diagnostic-delete",BASE_ARGS},1,0,0);
    run({L"agent",L"diagnostic-delete",BASE_ARGS,L"--report-id",L"abcdef0123456789abcdef0123456789"},0,0,1);
    #undef BASE_ARGS
    cJSON_InitHooks(nullptr);
    std::printf("PASS V8 agent diagnostics: 12 offline consent, receipt and action cases\n");
    std::printf("PASS V13 collect CLI: 12 session, pin, environment and offline cases\n");
    std::printf("PASS agent collect: %zu offline cases, buffers and handles released\n", _countof(cases));
}

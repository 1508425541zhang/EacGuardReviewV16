// Offline contract checks. No environment credentials, certificates, TPM
// handles or network endpoints are needed. The hardware entry is never called.
#define NOMINMAX
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <tbs.h>
#include <cstdlib>
#include <cstdio>
#include <string>
#include "../game/game_session.hpp"

// Fail loudly if a test ever starts requesting a real challenge or TPM.
static DWORD WINAPI NoEnvironment(LPCWSTR,LPWSTR,DWORD) { return 0; }
[[noreturn]] static void UnexpectedIO() { std::abort(); }
#define GetEnvironmentVariableW NoEnvironment
#define Tbsi_Context_Create(...) (UnexpectedIO(), TBS_SUCCESS)
#define EgCloudAttestChallenge(...) (UnexpectedIO(), EG_CLOUD_ERR_PARAM)
#define EgCloudRequestJson(...) (UnexpectedIO(), EG_CLOUD_ERR_PARAM)
#define EgCloudFree std::free
#include "../game/attestation.cpp"
#undef EgCloudFree
#undef EgCloudRequestJson
#undef EgCloudAttestChallenge
#undef Tbsi_Context_Create
#undef GetEnvironmentVariableW

#define TEST(x) do { if (!(x)) { std::fprintf(stderr,"attestation contract failed at %d\n",__LINE__); \
    std::exit(1); } ++cases; } while (0)

int main() {
    using namespace eg13;
    unsigned cases=0;
    uint32_t handle=0;
    TEST(persistentHandle(L"0x81000001",handle) && handle==0x81000001u);
    TEST(persistentHandle(L"81abcdef",handle) && handle==0x81abcdefu);
    TEST(persistentHandle(L"2164260865",handle) && handle==0x81000001u);
    for (const wchar_t* s : {L"",L"0",L"-1",L"0x80000001",L"0x82000001",L"0x81000001!",L" 81000001"})
        TEST(!persistentHandle(s,handle));
    Ak ak;
    TEST(!certificates("",ak));
    TEST(!certificates("-----BEGIN PRIVATE KEY-----\nINVALID\n-----END PRIVATE KEY-----",ak));
    TEST(!certificates("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",ak));
    const std::string sid="sess_"+std::string(32,'1');
    const std::string cid="att_"+std::string(24,'2');
    const std::string nonce(64,'a');
    TEST(!attest(L"https://unused.invalid","synthetic",sid));
    const std::string challengeJson=std::string("{\"ok\":true,\"session_id\":\"")+sid+
        "\",\"challenge\":{\"purpose\":\"attestation\",\"challenge_id\":\""+cid+
        "\",\"nonce\":\""+nonce+"\",\"expires_at_ms\":10001},"+
        R"("formats":{"tpm2_quote":{"request_format":"tpm2_quote","extra_data_format":"raw_nonce_bytes",)"
        R"("pcr_digest_hash":"sha256","pcr_policy":{"required_banks":[{"algorithm":"sha256","indices":[0,4,7]}]}}}})";
    const auto replace=[](std::string input,const std::string& from,const std::string& to) {
        input.replace(input.find(from),from.size(),to);
        return input;
    };
    const auto parse=[](const std::string& text) {
        return collect::Document(cJSON_ParseWithLength(text.data(),text.size()),&cJSON_Delete);
    };
    Options opts;
    uint64_t expires=0;
    const auto issue=[&](const std::string& json,uint64_t now=10000) {
        return challenge(parse(json).get(),sid,now,opts,expires);
    };
    TEST(!issue(challengeJson,10001));
    TEST(!issue(replace(challengeJson,sid,"unrelated")));
    TEST(!issue(replace(challengeJson,cid,"chg_000000000000000000000000")));
    TEST(!issue(replace(challengeJson,nonce,"deadbeef")));
    TEST(!issue(replace(challengeJson,"attestation","session")));
    TEST(!issue(replace(challengeJson,"raw_nonce_bytes","unsupported")));
    TEST(!issue(replace(challengeJson,"0,4,7","0,4,4")));
    TEST(!issue(replace(challengeJson,"0,4,7","0,24")));
    TEST(!issue(replace(challengeJson,"0,4,7","0,4.5")));
    TEST(!issue(replace(challengeJson,"0,4,7","")));
    TEST(!issue(replace(challengeJson,"\"ok\":true","\"ok\":true,\"ok\":false")));
    TEST(issue(challengeJson) && opts.sessionId==sid && opts.challengeId==cid &&
         opts.nonceHex==nonce && expires==10001 && opts.pcrs==std::vector<int>({0,4,7}));

    // Test response binding only. These placeholders cannot produce a valid
    // quote or pass the local public-key verification gate.
    QuoteResult q;
    q.quotedDigest.assign(32,0x44);
    q.pcrValues.assign(3,std::vector<uint8_t>(32,0));
    ak.fingerprint=std::string(64,'b');
    ak.certFingerprint=std::string(64,'c');
    TEST(!matchesAk(ak,q));
    auto wire=parse(submission(opts,q,ak));
    TEST(wire && collect::Field(wire.get(),"attest") && collect::Field(wire.get(),"signature") &&
         !collect::Field(wire.get(),"quote") && !collect::Field(wire.get(),"ak_handle") &&
         equals(wire.get(),"challenge_id",cid) && equals(wire.get(),"session_id",sid));
    const std::string verifiedFields=R"("verified":true,"hardware_verified":true,"format":"tpm2_quote","session_id":")"+sid+"\"";
    const std::string ack="{\"ok\":true,"+verifiedFields+",\"attestation\":{"+verifiedFields+
        ",\"challenge_id\":\""+cid+"\",\"extra_data\":\""+nonce+
        "\",\"ak_cert_trust\":\"trusted_root\",\"ak_fingerprint\":\""+ak.fingerprint+
        "\",\"ak_cert_fingerprint\":\""+ak.certFingerprint+"\",\"pcr_digest\":\""+HexEncode(q.quotedDigest)+
        R"(","pcr_values_verified":true,"pcr_policy":{"verified":true}}})";
    const auto accepted=[&](const std::string& data) {
        return verified(parse(data).get(),opts,q,ak);
    };
    TEST(accepted(ack));
    TEST(!accepted(replace(ack,"\"hardware_verified\":true","\"hardware_verified\":false")));
    TEST(!accepted(replace(ack,"\"hardware_verified\":true","\"hardware_verified\":1")));
    TEST(!accepted(replace(ack,"\"pcr_values_verified\":true","\"pcr_values_verified\":false")));
    TEST(!accepted(replace(ack,"\"pcr_policy\":{\"verified\":true","\"pcr_policy\":{\"verified\":false")));
    for (const auto& field : {sid,cid,nonce,ak.fingerprint,ak.certFingerprint,HexEncode(q.quotedDigest),
                               std::string("trusted_root"),std::string("tpm2_quote")})
        TEST(!accepted(replace(ack,field,"wrong")));
    std::printf("PASS V13 attestation: %u offline binding and configuration cases\n",cases);
}

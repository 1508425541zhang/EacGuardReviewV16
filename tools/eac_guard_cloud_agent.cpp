// EacGuard cloud agent / SDK demonstration tool.
// selftest: synthetic encrypted evidence -> local reference cloud service -> verified policy.
// collect : local driver evidence -> encrypted evidence -> optional upload -> verified policy.

#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <memory>
#include <string>
#include <vector>
#include "eac_guard_local_sdk.h"
#include "eac_guard_cloud_sdk.h"
#include "../sdk/cloud/cjson/cJSON.h"
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")

using std::string;
using std::wstring;

static string Utf8(const wchar_t *w) {
    if (!w) return string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 1) return string();
    string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, NULL, NULL);
    s.resize((size_t)n - 1);
    return s;
}

static wstring JoinUrl(const wchar_t *Base, const wchar_t *Suffix) {
    wstring b = Base ? Base : L"";
    while (!b.empty() && (b.back() == L'/' || b.back() == L'\\')) b.pop_back();
    wstring s = Suffix ? Suffix : L"";
    if (!s.empty() && s[0] != L'/' && s[0] != L'\\') s.insert(s.begin(), L'/');
    return b + s;
}

static bool SaveFile(const wchar_t *path, const void *data, unsigned int len) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD written = 0;
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = WriteFile(h, data, len, &written, NULL) != 0 && written == len;
    CloseHandle(h);
    return ok;
}

static void Usage(void) {
    wprintf(L"usage:\n");
    wprintf(L"  eac_guard_cloud_agent selftest [--url <base>] --token <token> [--strong] [--cohort <name>] [--out <envelope>]\n");
    wprintf(L"  eac_guard_cloud_agent flow     [--url <base>] [--user <name>] [--password <pass>] [--admin-token <token>] [--cohort <name>]\n");
    wprintf(L"      full reference flow: login, refresh, version, session create, heartbeat+challenge, admin scan task,\n");
    wprintf(L"      heartbeat task delivery, scan-task fetch, attestation challenge+submit, evidence upload+ack verify,\n");
    wprintf(L"      verdict, admin ban/hwid-ban/unban, session end, policy fetch. Dev defaults: user=dev password=dev-pass admin=dev-admin-token\n");
    wprintf(L"  eac_guard_cloud_agent collect  [--url <base>] [--session <id>] [--cert-sha256 <hex>]\n");
    wprintf(L"                                [--deep] [--no-target] [--cohort <name>] [--compact]\n");
    wprintf(L"                                [--out <envelope.bin>] [--json <evidence.json>] [--offline]\n");
    wprintf(L"      Use EG_CLOUD_TOKEN for a player or static token. Explicit --token overrides it.\n");
    wprintf(L"      --offline requires --out or --json, without session or certificate options.\n");
    wprintf(L"  eac_guard_cloud_agent diagnostics --url <base> --token <token> [--platform] [--memory]\n");
    wprintf(L"      Select at least one group. Sends one encrypted diagnostic report only.\n");
    wprintf(L"  eac_guard_cloud_agent diagnostic-summary|diagnostic-list --url <base> --token <token>\n");
    wprintf(L"  eac_guard_cloud_agent diagnostic-delete --url <base> --token <token> --report-id <id>\n");
}

static unsigned long long NowUnixMs(VOID) {
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return (u.QuadPart - 116444736000000000ULL) / 10000ULL;
}

static string RandomHex(unsigned int bytes) {
    std::vector<unsigned char> buf(bytes);
    if (BCryptGenRandom(NULL, buf.data(), (ULONG)buf.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        return string();
    static const char *hex = "0123456789abcdef";
    string out;
    for (unsigned char c : buf) {
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0xF]);
    }
    return out;
}

static string JsonStringOf(cJSON *obj, const char *name) {
    cJSON *it = obj ? cJSON_GetObjectItemCaseSensitive(obj, name) : NULL;
    return (it && cJSON_IsString(it) && it->valuestring) ? string(it->valuestring) : string();
}

static unsigned long long JsonUIntOf(cJSON *obj, const char *name) {
    cJSON *it = obj ? cJSON_GetObjectItemCaseSensitive(obj, name) : NULL;
    return (it && cJSON_IsNumber(it)) ? (unsigned long long)it->valuedouble : 0ULL;
}

static cJSON *JsonObjectOf(cJSON *obj, const char *name) {
    cJSON *it = obj ? cJSON_GetObjectItemCaseSensitive(obj, name) : NULL;
    return (it && cJSON_IsObject(it)) ? it : NULL;
}

static cJSON *TakeJsonResponse(char **response) {
    cJSON *parsed = NULL;
    if (*response) parsed = cJSON_Parse(*response);
    EgCloudFree(*response);
    *response = NULL;
    return parsed;
}

static bool Base64EncodeBytes(const unsigned char *data, unsigned int len, string &out) {
    DWORD chars = 0;
    DWORD flags = CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF;
    if (!CryptBinaryToStringA(data, len, flags, NULL, &chars)) return false;
    string buf(chars, '\0');
    if (!CryptBinaryToStringA(data, len, flags, &buf[0], &chars)) return false;
    while (!buf.empty() && buf.back() == '\0') buf.pop_back();
    out = buf;
    return true;
}

static void DerPushLength(std::vector<unsigned char> &v, size_t len) {
    if (len < 0x80) {
        v.push_back((unsigned char)len);
    } else if (len < 0x100) {
        v.push_back(0x81);
        v.push_back((unsigned char)len);
    } else if (len < 0x10000) {
        v.push_back(0x82);
        v.push_back((unsigned char)((len >> 8) & 0xFF));
        v.push_back((unsigned char)(len & 0xFF));
    } else {
        v.push_back(0x83);
        v.push_back((unsigned char)((len >> 16) & 0xFF));
        v.push_back((unsigned char)((len >> 8) & 0xFF));
        v.push_back((unsigned char)(len & 0xFF));
    }
}

static std::vector<unsigned char> DerInteger(const unsigned char *b, size_t len) {
    std::vector<unsigned char> v;
    while (len > 1 && b[0] == 0) { b++; len--; }
    v.push_back(0x02);
    DerPushLength(v, len + ((len > 0 && (b[0] & 0x80)) ? 1 : 0));
    if (len > 0 && (b[0] & 0x80)) v.push_back(0);
    v.insert(v.end(), b, b + len);
    return v;
}

static std::vector<unsigned char> DerSequence(const std::vector<unsigned char> &content) {
    std::vector<unsigned char> v;
    v.push_back(0x30);
    DerPushLength(v, content.size());
    v.insert(v.end(), content.begin(), content.end());
    return v;
}

// Reference attestation-key helper: generates an ephemeral RSA-2048 key, exports
// its SubjectPublicKeyInfo PEM, and signs signedData with RSA-PSS/SHA-256
// (salt 32). This models a client-held attestation key for the reference
// attestation envelope only; it is not a TPM-backed key or AK certificate.
static bool GenerateAkKeyAndSign(const string &signedData, string &pemOut, string &sigBase64Out) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE key = NULL;
    bool ok = false;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_RSA_ALGORITHM, NULL, 0) < 0) return false;
    if (BCryptGenerateKeyPair(alg, &key, 2048, 0) < 0) goto cleanup;
    if (BCryptFinalizeKeyPair(key, 0) < 0) goto cleanup;
    {
        DWORD pubLen = 0;
        std::vector<unsigned char> pub;
        std::vector<unsigned char> spki;
        if (BCryptExportKey(key, NULL, BCRYPT_RSAPUBLIC_BLOB, NULL, 0, &pubLen, 0) < 0) goto cleanup;
        pub.resize(pubLen);
        if (BCryptExportKey(key, NULL, BCRYPT_RSAPUBLIC_BLOB, pub.data(), pubLen, &pubLen, 0) < 0) goto cleanup;
        if (pubLen < sizeof(BCRYPT_RSAKEY_BLOB)) goto cleanup;
        {
            BCRYPT_RSAKEY_BLOB *rsa = (BCRYPT_RSAKEY_BLOB *)pub.data();
            const unsigned char *expPtr = pub.data() + sizeof(BCRYPT_RSAKEY_BLOB);
            const unsigned char *modPtr = expPtr + rsa->cbPublicExp;
            std::vector<unsigned char> rsaPub;
            std::vector<unsigned char> nInt, eInt, bitString, spkiContent;
            if (rsa->cbPublicExp == 0 || rsa->cbModulus == 0 ||
                sizeof(BCRYPT_RSAKEY_BLOB) + (size_t)rsa->cbPublicExp + (size_t)rsa->cbModulus > pubLen) goto cleanup;
            nInt = DerInteger(modPtr, rsa->cbModulus);
            eInt = DerInteger(expPtr, rsa->cbPublicExp);
            rsaPub.insert(rsaPub.end(), nInt.begin(), nInt.end());
            rsaPub.insert(rsaPub.end(), eInt.begin(), eInt.end());
            rsaPub = DerSequence(rsaPub);
            bitString.push_back(0x03);
            DerPushLength(bitString, rsaPub.size() + 1);
            bitString.push_back(0x00);
            bitString.insert(bitString.end(), rsaPub.begin(), rsaPub.end());
            static const unsigned char algId[] = {
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86,
                0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00
            };
            spkiContent.insert(spkiContent.end(), algId, algId + sizeof(algId));
            spkiContent.insert(spkiContent.end(), bitString.begin(), bitString.end());
            spki = DerSequence(spkiContent);
        }
        {
            string b64;
            if (!Base64EncodeBytes(spki.data(), (unsigned int)spki.size(), b64)) goto cleanup;
            string pem = "-----BEGIN PUBLIC KEY-----\n";
            for (size_t i = 0; i < b64.size(); i += 64) {
                pem += b64.substr(i, 64);
                pem += "\n";
            }
            pem += "-----END PUBLIC KEY-----\n";
            pemOut = pem;
        }
    }
    {
        BCRYPT_ALG_HANDLE shaAlg = NULL;
        BCRYPT_HASH_HANDLE hash = NULL;
        unsigned char digest[32];
        BCRYPT_PSS_PADDING_INFO pss;
        DWORD sigLen = 0;
        std::vector<unsigned char> sig;
        if (BCryptOpenAlgorithmProvider(&shaAlg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0) goto cleanup;
        if (BCryptCreateHash(shaAlg, &hash, NULL, 0, NULL, 0, 0) < 0) {
            BCryptCloseAlgorithmProvider(shaAlg, 0);
            goto cleanup;
        }
        if (BCryptHashData(hash, (PUCHAR)signedData.data(), (ULONG)signedData.size(), 0) < 0 ||
            BCryptFinishHash(hash, digest, sizeof(digest), 0) < 0) {
            BCryptDestroyHash(hash);
            BCryptCloseAlgorithmProvider(shaAlg, 0);
            goto cleanup;
        }
        BCryptDestroyHash(hash);
        BCryptCloseAlgorithmProvider(shaAlg, 0);
        memset(&pss, 0, sizeof(pss));
        pss.pszAlgId = BCRYPT_SHA256_ALGORITHM;
        pss.cbSalt = 32;
        if (BCryptSignHash(key, &pss, digest, sizeof(digest), NULL, 0, &sigLen, BCRYPT_PAD_PSS) < 0) goto cleanup;
        sig.resize(sigLen);
        if (BCryptSignHash(key, &pss, digest, sizeof(digest), sig.data(), sigLen, &sigLen, BCRYPT_PAD_PSS) < 0) goto cleanup;
        sig.resize(sigLen);
        if (!Base64EncodeBytes(sig.data(), (unsigned int)sig.size(), sigBase64Out)) goto cleanup;
    }
    ok = true;
cleanup:
    if (key) BCryptDestroyKey(key);
    if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    return ok;
}

static string BuildSyntheticEvidence(bool strong, const string &sessionId, bool includeHwid) {
    string s = "{\"schema\":\"eacguard.cloud.evidence.v1\",\"product\":\"EacGuard\",\"session_id\":\"";
    s += sessionId;
    s += "\",\"request_id\":\"";
    s += RandomHex(16);
    s += "\",\"sent_at_ms\":";
    {
        char ts[32];
        snprintf(ts, sizeof(ts), "%llu", NowUnixMs());
        s += ts;
    }
    s += ",\"collected_utc\":\"2026-12-19T05:00:00.000Z\",\"options\":{\"deep_scan\":true,\"target_details\":false,\"cohort\":\"dev\"},";
    s += "\"status\":{\"driver_state\":3,\"auth_flags\":1,\"protected_pid\":1234,\"self_check_completed\":1,\"self_result_valid\":1,\"self_overall_result\":1},";
    s += "\"dma\":{\"flags\":0,\"dma_protections_available\":1,\"dma_protections_in_use\":1,\"vbs_enabled\":1,\"hvci_enabled\":1,\"secure_boot_enabled\":1,\"tpm_present\":1,\"pcie_device_count\":12,\"suspicious_pcie_count\":0,\"dma_helper_count\":0,\"physical_memory_handle_count\":0,\"dma_risk_score\":0},";
    if (includeHwid) {
        s += "\"hwid\":{\"fingerprint\":\"0x1122334455667788\",\"machine_guid_sha256\":\"";
        s += string(64, 'a');
        s += "\",\"smbios_uuid_sha256\":\"";
        s += string(64, 'b');
        s += "\",\"disk_serial_sha256\":\"";
        s += string(64, 'c');
        s += "\",\"mac_count\":1,\"mac_sha256\":[\"";
        s += string(64, 'd');
        s += "\"]},";
    }
    s += "\"scan\":{\"flags\":3,\"target_pid\":1234,\"finding_count\":";
    if (strong) {
        s += "2,\"findings\":[";
        s += "{\"id\":38,\"severity\":3,\"pid\":0,\"tid\":0,\"aux\":0,\"address\":\"0x0\",\"name\":\"pci.sys\",\"detail\":\"selftest hardware module .text mismatch\"},";
        s += "{\"id\":13,\"severity\":3,\"pid\":4321,\"tid\":0,\"aux\":0,\"address\":\"0x0\",\"name\":\"physical\",\"detail\":\"selftest PhysicalMemory section handle\"}";
        s += "]}";
    } else {
        s += "1,\"findings\":[";
        s += "{\"id\":35,\"severity\":1,\"pid\":0,\"tid\":0,\"aux\":0,\"address\":\"0x0\",\"name\":\"DmaPlatform\",\"detail\":\"selftest IOMMU posture only\"}";
        s += "]}";
    }
    s += ",\"processes\":[],\"modules\":[],\"target\":null}";
    return s;
}

static int DoSelfTest(const wchar_t *base, bool strong, const char *token, const char *cohort, const wchar_t *outFile) {
    string evidence = BuildSyntheticEvidence(strong, string(strong ? "selftest-strong" : "selftest-weak"), true);
    char evidenceSha[65] = { 0 };
    void *env = NULL;
    unsigned int envLen = 0;
    char *response = NULL;
    unsigned int responseLen = 0;
    wstring url = JoinUrl(base, L"/v1/telemetry");
    int rc = EgCloudSha256Hex(evidence.data(), (unsigned int)evidence.size(), evidenceSha, sizeof(evidenceSha));
    if (rc != EG_CLOUD_OK) {
        fwprintf(stderr, L"selftest: evidence digest failed rc=%d\n", rc);
        return 1;
    }
    rc = EgCloudSealEnvelope(evidence.data(), (unsigned int)evidence.size(), &env, &envLen);
    wprintf(L"selftest: plaintext=%u sealed=%u rc=%d\n", (unsigned int)evidence.size(), envLen, rc);
    if (rc != EG_CLOUD_OK) return 1;
    if (outFile && outFile[0]) {
        if (SaveFile(outFile, env, envLen)) wprintf(L"selftest: envelope saved=%ls\n", outFile);
        else fwprintf(stderr, L"failed to write envelope file\n");
    }
    rc = EgCloudPostEnvelope(url.c_str(), env, envLen, token, &response, &responseLen);
    EgCloudFree(env);
    wprintf(L"selftest: upload rc=%d response=%u\n", rc, responseLen);
    if (rc != EG_CLOUD_OK) { EgCloudFree(response); return 1; }
    if (response) wprintf(L"cloud_response: %hs\n", response);
    {
        char *ackJson = NULL;
        unsigned int ackLen = 0;
        int ackRc = EgCloudVerifyEvidenceAck(response, evidenceSha, &ackJson, &ackLen);
        wprintf(L"selftest: ack_verify rc=%d\n", ackRc);
        if (ackRc == EG_CLOUD_OK && ackJson) wprintf(L"selftest: verified_ack=%hs\n", ackJson);
        EgCloudFree(ackJson);
        EgCloudFree(response);
        if (ackRc != EG_CLOUD_OK) return 1;
    }

    char *policy = NULL;
    unsigned int policyLen = 0, policyVersion = 0;
    rc = EgCloudFetchPolicy(base, cohort, token, &policy, &policyLen, &policyVersion);
    wprintf(L"selftest: policy fetch/verify rc=%d version=%u length=%u\n", rc, policyVersion, policyLen);
    if (rc != EG_CLOUD_OK) return 1;
    wprintf(L"policy_head: %.240hs\n", policy ? policy : "");
    EgCloudFree(policy);
    return 0;
}

#include "collect_session.inl"

#define FLOW_STEP(step, expr) do { \
    rc = (expr); \
    wprintf(L"flow: " step L" rc=%d\n", rc); \
    if (rc != EG_CLOUD_OK) { \
        fwprintf(stderr, L"flow: " step L" failed rc=%d\n", rc); \
        return 1; \
    } \
} while (0)

// End-to-end reference flow against cloud/server.mjs. Uses dev credentials by
// default: user=dev password=dev-pass admin token=dev-admin-token.
static int DoFlow(const wchar_t *base, const char *user, const char *password,
                  const char *adminToken, const char *cohort) {
    const char *HWID = "0x1122334455667788";
    int rc;
    char *resp = NULL;
    unsigned int respLen = 0;
    string access, refresh, playerId, sessionId, challengeId, nonce, taskId, ackId;

    FLOW_STEP(L"login", EgCloudAuthLogin(base, user, password, "eacguard-agent-flow", "1.0.0", &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        if (!j) { fwprintf(stderr, L"flow: login response was not JSON\n"); return 1; }
        access = JsonStringOf(j, "access_token");
        refresh = JsonStringOf(j, "refresh_token");
        playerId = JsonStringOf(j, "player_id");
        unsigned long long expiresAt = JsonUIntOf(j, "expires_at_ms");
        cJSON_Delete(j);
        if (access.empty() || refresh.empty() || playerId.empty() || expiresAt == 0) {
            fwprintf(stderr, L"flow: login JSON missing access_token/refresh_token/player_id/expires_at_ms\n");
            return 1;
        }
        wprintf(L"flow: login ok user=%hs player=%hs access_len=%u refresh_len=%u expires_at_ms=%llu\n",
                user, playerId.c_str(), (unsigned)access.size(), (unsigned)refresh.size(), expiresAt);
    }

    FLOW_STEP(L"refresh", EgCloudAuthRefresh(base, refresh.c_str(), &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        if (!j) { fwprintf(stderr, L"flow: refresh response was not JSON\n"); return 1; }
        string newAccess = JsonStringOf(j, "access_token");
        string newRefresh = JsonStringOf(j, "refresh_token");
        cJSON_Delete(j);
        if (newAccess.empty() || newRefresh.empty() || newAccess == access || newRefresh == refresh) {
            fwprintf(stderr, L"flow: refresh did not rotate both tokens\n");
            return 1;
        }
        access = newAccess;
        refresh = newRefresh;
        wprintf(L"flow: refresh rotated access and refresh tokens\n");
    }

    {
        char *versionJson = NULL;
        unsigned int versionLen = 0;
        FLOW_STEP(L"client_version", EgCloudFetchClientVersion(base, "1.0.0", &versionJson, &versionLen));
        wprintf(L"flow: client_version verified json=%hs\n", versionJson ? versionJson : "");
        EgCloudFree(versionJson);
    }

    FLOW_STEP(L"session_create", EgCloudSessionCreate(base, access.c_str(), "eacguard-agent-flow", HWID, "1.0.0", &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        if (!j) { fwprintf(stderr, L"flow: session create response was not JSON\n"); return 1; }
        sessionId = JsonStringOf(j, "session_id");
        cJSON *ch = JsonObjectOf(j, "challenge");
        challengeId = ch ? JsonStringOf(ch, "challenge_id") : string();
        nonce = ch ? JsonStringOf(ch, "nonce") : string();
        unsigned long long interval = JsonUIntOf(j, "heartbeat_interval_ms");
        unsigned long long policyVersion = JsonUIntOf(j, "policy_version");
        cJSON_Delete(j);
        if (sessionId.empty() || challengeId.empty() || nonce.empty()) {
            fwprintf(stderr, L"flow: session create missing session_id/challenge\n");
            return 1;
        }
        wprintf(L"flow: session created session=%hs heartbeat_interval_ms=%llu policy_version=%llu\n",
                sessionId.c_str(), interval, policyVersion);
    }

    {
        char challengeResponse[EG_CLOUD_CHALLENGE_RESPONSE_HEX_LEN];
        FLOW_STEP(L"challenge_response_1", EgCloudSessionChallengeResponse(nonce.c_str(), sessionId.c_str(), 1,
                                                                          challengeResponse, sizeof(challengeResponse)));
        FLOW_STEP(L"heartbeat_1", EgCloudSessionHeartbeat(base, access.c_str(), sessionId.c_str(), 1,
                                                          challengeId.c_str(), challengeResponse, &resp, &respLen));
        cJSON *j = TakeJsonResponse(&resp);
        if (!j) { fwprintf(stderr, L"flow: heartbeat response was not JSON\n"); return 1; }
        cJSON *next = JsonObjectOf(j, "challenge");
        string nextId = next ? JsonStringOf(next, "challenge_id") : string();
        string nextNonce = next ? JsonStringOf(next, "nonce") : string();
        unsigned long long interval = JsonUIntOf(j, "next_heartbeat_interval_ms");
        unsigned long long pending = JsonUIntOf(j, "pending_task_count");
        cJSON_Delete(j);
        if (nextId.empty() || nextNonce.empty()) {
            fwprintf(stderr, L"flow: heartbeat did not return the next challenge\n");
            return 1;
        }
        challengeId = nextId;
        nonce = nextNonce;
        wprintf(L"flow: heartbeat_1 ok next_heartbeat_interval_ms=%llu pending_tasks=%llu next_challenge=yes\n",
                interval, pending);
    }

    FLOW_STEP(L"admin_scan_task", EgCloudAdminScanTask(base, adminToken, sessionId.c_str(), "memory_scan",
                                                      "{\"target\":\"process_list\",\"deep\":true}", 60000,
                                                      &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        cJSON *task = j ? JsonObjectOf(j, "task") : NULL;
        taskId = task ? JsonStringOf(task, "task_id") : string();
        if (j) cJSON_Delete(j);
        if (taskId.empty()) { fwprintf(stderr, L"flow: admin scan task missing task_id\n"); return 1; }
        wprintf(L"flow: admin enqueued scan task=%hs kind=memory_scan\n", taskId.c_str());
    }

    {
        char challengeResponse2[EG_CLOUD_CHALLENGE_RESPONSE_HEX_LEN];
        FLOW_STEP(L"challenge_response_2", EgCloudSessionChallengeResponse(nonce.c_str(), sessionId.c_str(), 2,
                                                                          challengeResponse2, sizeof(challengeResponse2)));
        FLOW_STEP(L"heartbeat_2", EgCloudSessionHeartbeat(base, access.c_str(), sessionId.c_str(), 2,
                                                          challengeId.c_str(), challengeResponse2, &resp, &respLen));
        cJSON *j = TakeJsonResponse(&resp);
        if (!j) { fwprintf(stderr, L"flow: heartbeat 2 response was not JSON\n"); return 1; }
        unsigned long long pending = JsonUIntOf(j, "pending_task_count");
        cJSON *tasks = cJSON_GetObjectItemCaseSensitive(j, "tasks");
        int taskCount = (tasks && cJSON_IsArray(tasks)) ? cJSON_GetArraySize(tasks) : 0;
        string firstTask;
        if (taskCount > 0) {
            cJSON *t0 = cJSON_GetArrayItem(tasks, 0);
            firstTask = t0 ? JsonStringOf(t0, "task_id") : string();
        }
        cJSON *next = JsonObjectOf(j, "challenge");
        string nextId = next ? JsonStringOf(next, "challenge_id") : string();
        string nextNonce = next ? JsonStringOf(next, "nonce") : string();
        cJSON_Delete(j);
        if (!nextId.empty() && !nextNonce.empty()) { challengeId = nextId; nonce = nextNonce; }
        wprintf(L"flow: heartbeat_2 pending_tasks=%llu tasks=%d first_task=%hs\n",
                pending, taskCount, firstTask.c_str());
        if (taskCount != 1 || firstTask != taskId) {
            fwprintf(stderr, L"flow: heartbeat did not deliver the enqueued task\n");
            return 1;
        }
    }

    FLOW_STEP(L"scan_tasks", EgCloudSessionScanTasks(base, access.c_str(), sessionId.c_str(), &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        cJSON *tasks = j ? cJSON_GetObjectItemCaseSensitive(j, "tasks") : NULL;
        int taskCount = (tasks && cJSON_IsArray(tasks)) ? cJSON_GetArraySize(tasks) : -1;
        if (j) cJSON_Delete(j);
        wprintf(L"flow: scan_tasks fetch after heartbeat delivery count=%d\n", taskCount);
        if (taskCount != 0) {
            fwprintf(stderr, L"flow: expected the task queue to be empty after heartbeat delivery\n");
            return 1;
        }
    }

    // Reference attestation envelope: RSA-PSS with an ephemeral client-held AK.
    string attChallengeId, attNonce;
    FLOW_STEP(L"attest_challenge", EgCloudAttestChallenge(base, access.c_str(), sessionId.c_str(), &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        cJSON *ch = j ? JsonObjectOf(j, "challenge") : NULL;
        attChallengeId = ch ? JsonStringOf(ch, "challenge_id") : string();
        attNonce = ch ? JsonStringOf(ch, "nonce") : string();
        if (j) cJSON_Delete(j);
        if (attChallengeId.empty() || attNonce.empty()) { fwprintf(stderr, L"flow: attestation challenge missing\n"); return 1; }
        wprintf(L"flow: attest challenge=%hs\n", attChallengeId.c_str());
    }
    {
        char pcrHex[65] = { 0 };
        const char *pcrSeed = "eacguard-reference-pcr";
        string signedMessage = attChallengeId + ":" + attNonce;
        string akPem, sigB64;
        FLOW_STEP(L"pcr_digest", EgCloudSha256Hex(pcrSeed, (unsigned int)strlen(pcrSeed), pcrHex, sizeof(pcrHex)));
        for (int i = 0; i < 32; i++) {
            unsigned int byte = 0;
            if (sscanf(pcrHex + i * 2, "%2x", &byte) != 1) return 1;
            signedMessage.push_back((char)(unsigned char)byte);
        }
        if (!GenerateAkKeyAndSign(signedMessage, akPem, sigB64)) {
            fwprintf(stderr, L"flow: reference AK key generation/signing failed\n");
            return 1;
        }
        FLOW_STEP(L"attest_submit", EgCloudAttestSubmit(base, access.c_str(), sessionId.c_str(),
                                                        attChallengeId.c_str(), akPem.c_str(), sigB64.c_str(),
                                                        "rsa-pss-sha256", pcrHex, &resp, &respLen));
        wprintf(L"flow: attest_submit response=%hs\n", resp ? resp : "");
        EgCloudFree(resp);
        resp = NULL;
    }

    // Synthetic evidence upload + signed ack verification + ack lookup.
    string evidence = BuildSyntheticEvidence(true, sessionId, true);
    char evidenceSha[65] = { 0 };
    FLOW_STEP(L"evidence_sha256", EgCloudSha256Hex(evidence.data(), (unsigned int)evidence.size(), evidenceSha, sizeof(evidenceSha)));
    {
        void *env = NULL;
        unsigned int envLen = 0;
        FLOW_STEP(L"seal", EgCloudSealEnvelope(evidence.data(), (unsigned int)evidence.size(), &env, &envLen));
        rc = EgCloudPostEnvelope(JoinUrl(base, L"/v1/telemetry").c_str(), env, envLen, access.c_str(), &resp, &respLen);
        EgCloudFree(env);
        wprintf(L"flow: telemetry_upload rc=%d response_bytes=%u\n", rc, respLen);
        if (rc != EG_CLOUD_OK) { EgCloudFree(resp); return 1; }
        wprintf(L"flow: telemetry_response=%hs\n", resp ? resp : "");
        {
            char *ackJson = NULL;
            unsigned int ackLen = 0;
            rc = EgCloudVerifyEvidenceAck(resp, evidenceSha, &ackJson, &ackLen);
            wprintf(L"flow: ack_verify rc=%d\n", rc);
            if (rc == EG_CLOUD_OK && ackJson) wprintf(L"flow: verified_ack=%hs\n", ackJson);
            EgCloudFree(resp);
            resp = NULL;
            if (rc != EG_CLOUD_OK) { EgCloudFree(ackJson); return 1; }
            {
                cJSON *aj = cJSON_Parse(ackJson);
                ackId = JsonStringOf(aj, "ack_id");
                if (aj) cJSON_Delete(aj);
            }
            EgCloudFree(ackJson);
        }
        if (ackId.empty()) { fwprintf(stderr, L"flow: verified ack missing ack_id\n"); return 1; }

        char *ackLookup = NULL;
        unsigned int ackLookupLen = 0;
        FLOW_STEP(L"ack_lookup", EgCloudGetEvidenceAck(base, access.c_str(), ackId.c_str(), &ackLookup, &ackLookupLen));
        {
            char *ackJson2 = NULL;
            unsigned int ackLen2 = 0;
            rc = EgCloudVerifyEvidenceAck(ackLookup, evidenceSha, &ackJson2, &ackLen2);
            wprintf(L"flow: ack_lookup_verify rc=%d ack_id=%hs\n", rc, ackId.c_str());
            EgCloudFree(ackJson2);
            EgCloudFree(ackLookup);
            if (rc != EG_CLOUD_OK) return 1;
        }
    }

    FLOW_STEP(L"verdict", EgCloudGetVerdict(base, access.c_str(), sessionId.c_str(), &resp, &respLen));
    wprintf(L"flow: verdict=%hs\n", resp ? resp : "");
    EgCloudFree(resp);
    resp = NULL;

    {
        const char *evidenceIds[1] = { ackId.c_str() };
        FLOW_STEP(L"admin_ban", EgCloudAdminBan(base, adminToken, playerId.c_str(), "agent-flow reference ban",
                                                evidenceIds, 1, 60000, HWID, &resp, &respLen));
        wprintf(L"flow: admin_ban response=%hs\n", resp ? resp : "");
        EgCloudFree(resp);
        resp = NULL;
    }
    FLOW_STEP(L"admin_hwid_ban_query", EgCloudAdminHwidBanQuery(base, adminToken, HWID, &resp, &respLen));
    wprintf(L"flow: hwid_ban_query response=%hs\n", resp ? resp : "");
    EgCloudFree(resp);
    resp = NULL;

    FLOW_STEP(L"verdict_after_ban", EgCloudGetVerdict(base, access.c_str(), sessionId.c_str(), &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        if (!j) { fwprintf(stderr, L"flow: verdict after ban was not JSON\n"); return 1; }
        cJSON *ban = JsonObjectOf(j, "ban");
        cJSON *verdict = JsonObjectOf(j, "verdict");
        cJSON *bannedItem = ban ? cJSON_GetObjectItemCaseSensitive(ban, "banned") : NULL;
        bool banned = bannedItem && cJSON_IsTrue(bannedItem);
        string effective = verdict ? JsonStringOf(verdict, "effective_action") : string();
        cJSON_Delete(j);
        wprintf(L"flow: verdict_after_ban banned=%hs effective_action=%hs\n", banned ? "true" : "false", effective.c_str());
        if (!banned || effective != "ban") {
            fwprintf(stderr, L"flow: expected ban to influence the verdict\n");
            return 1;
        }
    }

    FLOW_STEP(L"heartbeat_after_ban", EgCloudSessionHeartbeat(base, access.c_str(), sessionId.c_str(), 3,
                                                              NULL, NULL, &resp, &respLen));
    {
        cJSON *j = TakeJsonResponse(&resp);
        if (!j) { fwprintf(stderr, L"flow: heartbeat after ban was not JSON\n"); return 1; }
        cJSON *ban = JsonObjectOf(j, "ban");
        cJSON *bannedItem = ban ? cJSON_GetObjectItemCaseSensitive(ban, "banned") : NULL;
        bool banned = bannedItem && cJSON_IsTrue(bannedItem);
        unsigned long long pending = JsonUIntOf(j, "pending_task_count");
        cJSON_Delete(j);
        wprintf(L"flow: heartbeat_after_ban banned=%hs pending_tasks=%llu\n", banned ? "true" : "false", pending);
        if (!banned) { fwprintf(stderr, L"flow: expected ban to influence heartbeat\n"); return 1; }
    }

    {
        string evidence2 = BuildSyntheticEvidence(true, sessionId, true);
        char evidenceSha2[65] = { 0 };
        FLOW_STEP(L"evidence_sha256_2", EgCloudSha256Hex(evidence2.data(), (unsigned int)evidence2.size(), evidenceSha2, sizeof(evidenceSha2)));
        void *env2 = NULL;
        unsigned int env2Len = 0;
        FLOW_STEP(L"seal_2", EgCloudSealEnvelope(evidence2.data(), (unsigned int)evidence2.size(), &env2, &env2Len));
        rc = EgCloudPostEnvelope(JoinUrl(base, L"/v1/telemetry").c_str(), env2, env2Len, access.c_str(), &resp, &respLen);
        EgCloudFree(env2);
        wprintf(L"flow: telemetry_upload_after_ban rc=%d response_bytes=%u\n", rc, respLen);
        if (rc != EG_CLOUD_OK) { EgCloudFree(resp); return 1; }
        wprintf(L"flow: telemetry_response_after_ban=%hs\n", resp ? resp : "");
        EgCloudFree(resp);
        resp = NULL;
    }

    FLOW_STEP(L"admin_unban", EgCloudAdminUnban(base, adminToken, playerId.c_str(), HWID, &resp, &respLen));
    wprintf(L"flow: admin_unban response=%hs\n", resp ? resp : "");
    EgCloudFree(resp);
    resp = NULL;
    FLOW_STEP(L"admin_hwid_ban_query_after_unban", EgCloudAdminHwidBanQuery(base, adminToken, HWID, &resp, &respLen));
    wprintf(L"flow: hwid_ban_query_after_unban response=%hs\n", resp ? resp : "");
    EgCloudFree(resp);
    resp = NULL;

    FLOW_STEP(L"session_end", EgCloudSessionEnd(base, access.c_str(), sessionId.c_str(), &resp, &respLen));
    wprintf(L"flow: session_end response=%hs\n", resp ? resp : "");
    EgCloudFree(resp);
    resp = NULL;

    {
        char *policy = NULL;
        unsigned int policyLen = 0, policyVersion = 0;
        rc = EgCloudFetchPolicy(base, cohort, access.c_str(), &policy, &policyLen, &policyVersion);
        wprintf(L"flow: policy fetch/verify rc=%d version=%u length=%u\n", rc, policyVersion, policyLen);
        if (rc != EG_CLOUD_OK) { EgCloudFree(policy); return 1; }
        EgCloudFree(policy);
    }

    wprintf(L"flow: FLOW OK\n");
    return 0;
}

// Dedicated argument parser. No evidence, dump, path, free-text or device
// options are accepted by this command family. There is no default recipient.
static inline int DiagnosticCommand(int argc, wchar_t** argv) {
    const bool upload = _wcsicmp(argv[1],L"diagnostics")==0;
    const bool deleting = _wcsicmp(argv[1],L"diagnostic-delete")==0;
    const bool summary = _wcsicmp(argv[1],L"diagnostic-summary")==0;
    const bool listing = _wcsicmp(argv[1],L"diagnostic-list")==0;
    if (!upload && !deleting && !summary && !listing) return -1;
    const wchar_t* url=nullptr;
    unsigned groups=0;
    string token,id;
    for (int i=2;i<argc;++i) {
        if (_wcsicmp(argv[i],L"--url")==0 && !url && i+1<argc) url=argv[++i];
        else if (_wcsicmp(argv[i],L"--token")==0 && token.empty() && i+1<argc) token=Utf8(argv[++i]);
        else if (deleting && _wcsicmp(argv[i],L"--report-id")==0 && id.empty() && i+1<argc)
            id=Utf8(argv[++i]);
        else if (upload && _wcsicmp(argv[i],L"--platform")==0) groups|=EG_DIAG_PLATFORM;
        else if (upload && _wcsicmp(argv[i],L"--memory")==0) groups|=EG_DIAG_MEMORY;
        else { Usage(); return 1; }
    }
    if (!url || !*url || token.empty() || (deleting && id.empty()) || (upload && !groups)) {
        Usage();
        return 1;
    }
    char* response=nullptr;
    unsigned size=0;
    int rc=EG_CLOUD_ERR_PARAM;
    if (upload) {
        EG_CLOUD_DIAGNOSTICS d{};
        rc=EgCloudReadRuntimeDiagnostics(groups,&d);
        if (rc==EG_CLOUD_OK) rc=EgCloudSendDiagnostics(url,token.c_str(),&d,&response,&size);
        SecureZeroMemory(&d,sizeof(d));
    } else if (deleting) {
        rc=EgCloudDeleteDiagnostics(url,token.c_str(),id.c_str(),&response,&size);
    } else if (listing) rc=EgCloudListDiagnosticReceipts(url,token.c_str(),&response,&size);
    else rc=EgCloudGetDiagnosticSummary(url,token.c_str(),&response,&size);
    SecureZeroMemory(&token[0],token.size());
    cJSON* doc=rc==EG_CLOUD_OK && response && size ? cJSON_ParseWithLength(response,size) : nullptr;
    bool ok=doc && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(doc,upload?"accepted":"ok"));
    if (ok && deleting) ok=cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(doc,"deleted"))!=0;
    if (ok && upload) {
        const auto* rid=cJSON_GetObjectItemCaseSensitive(doc,"report_id");
        ok=cJSON_IsString(rid) && strlen(rid->valuestring)==32 &&
            strspn(rid->valuestring,"0123456789abcdef")==32;
        if (ok) wprintf(L"diagnostic report accepted %hs\n",rid->valuestring);
    } else if (ok && deleting) wprintf(L"diagnostic report deleted\n");
    else if (ok) wprintf(L"%hs\n",response);
    if (!ok) fwprintf(stderr,L"diagnostic request failed (SDK code %d)\n",rc);
    if (doc) cJSON_Delete(doc);
    EgCloudFree(response);
    return ok ? 0 : 1;
}

int wmain(int argc, wchar_t **argv) {
    const wchar_t *url = L"http://127.0.0.1:8765";
    const char *token = NULL;
    const char *cohort = "dev";
    const char *user = "dev";
    const char *password = "dev-pass";
    const char *adminToken = "dev-admin-token";
    const wchar_t *outFile = NULL;
    bool strong = false;
    string tokenStore, cohortStore, userStore, passwordStore, adminStore;
    if (argc < 2) { Usage(); return 1; }
    if (_wcsicmp(argv[1], L"collect") == 0) return CollectCommand(argc,argv);
    const int diagnosticResult=DiagnosticCommand(argc,argv);
    if (diagnosticResult>=0) return diagnosticResult;
    for (int i = 2; i < argc; i++) {
        if (_wcsicmp(argv[i], L"--url") == 0 && i + 1 < argc) url = argv[++i];
        else if (_wcsicmp(argv[i], L"--strong") == 0) strong = true;
        else if (_wcsicmp(argv[i], L"--out") == 0 && i + 1 < argc) outFile = argv[++i];
        else if (_wcsicmp(argv[i], L"--token") == 0 && i + 1 < argc) { tokenStore = Utf8(argv[++i]); token = tokenStore.c_str(); }
        else if (_wcsicmp(argv[i], L"--cohort") == 0 && i + 1 < argc) { cohortStore = Utf8(argv[++i]); cohort = cohortStore.c_str(); }
        else if (_wcsicmp(argv[i], L"--user") == 0 && i + 1 < argc) { userStore = Utf8(argv[++i]); user = userStore.c_str(); }
        else if (_wcsicmp(argv[i], L"--password") == 0 && i + 1 < argc) { passwordStore = Utf8(argv[++i]); password = passwordStore.c_str(); }
        else if (_wcsicmp(argv[i], L"--admin-token") == 0 && i + 1 < argc) { adminStore = Utf8(argv[++i]); adminToken = adminStore.c_str(); }
        else { Usage(); return 1; }
    }
    if (_wcsicmp(argv[1], L"flow") == 0)
        return DoFlow(url, user, password, adminToken, cohort);
    if (_wcsicmp(argv[1], L"selftest") == 0)
        return DoSelfTest(url, strong, token, cohort, outFile);
    Usage();
    return 1;
}

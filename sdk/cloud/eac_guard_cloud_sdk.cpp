#define _CRT_SECURE_NO_WARNINGS
#include "eac_guard_cloud_sdk.h"
#include "eg_cloud_public_keys.h"
#include <bcrypt.h>
#include <winhttp.h>
#include <wincrypt.h>
#include "cJSON.h"
#include <string>
#include <vector>
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <unordered_map>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "crypt32.lib")

using std::string;
using std::vector;
using std::wstring;

static bool Base64Decode(const char *s, vector<unsigned char> &out) {
    DWORD len = 0;
    if (!s) return false;
    if (!CryptStringToBinaryA(s, 0, CRYPT_STRING_BASE64, NULL, &len, NULL, NULL))
        return false;
    out.resize(len);
    if (!CryptStringToBinaryA(s, 0, CRYPT_STRING_BASE64,
                             out.empty() ? NULL : out.data(), &len, NULL, NULL))
        return false;
    out.resize(len);
    return true;
}

static string Utf8FromWide(const wchar_t *w) {
    if (!w) return string();
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (n <= 1) return string();
    string s((size_t)n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, NULL, NULL);
    s.resize((size_t)n - 1);
    return s;
}

static wstring WideFromUtf8(const string &s) {
    if (s.empty()) return wstring();
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), NULL, 0);
    if (n <= 0) return wstring();
    wstring w((size_t)n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), (int)s.size(), &w[0], n);
    return w;
}

static string RandomHex(unsigned int bytes) {
    vector<unsigned char> buf(bytes);
    if (bytes == 0) return string();
    if (BCryptGenRandom(NULL, buf.data(), (ULONG)buf.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        return string();
    static const char *hex = "0123456789abcdef";
    string out;
    out.reserve(bytes * 2);
    for (unsigned char c : buf) {
        out.push_back(hex[c >> 4]);
        out.push_back(hex[c & 0xF]);
    }
    return out;
}

struct EgRsaKey {
    BCRYPT_ALG_HANDLE Alg = nullptr;
    BCRYPT_KEY_HANDLE Key = nullptr;
    EgRsaKey() = default;
    EgRsaKey(const EgRsaKey&) = delete;
    EgRsaKey& operator=(const EgRsaKey&) = delete;
    ~EgRsaKey();
};

static void CloseRsaKey(EgRsaKey &k) {
    if (k.Key) { BCryptDestroyKey(k.Key); k.Key = NULL; }
    if (k.Alg) { BCryptCloseAlgorithmProvider(k.Alg, 0); k.Alg = NULL; }
}

EgRsaKey::~EgRsaKey() { CloseRsaKey(*this); }

static int OpenRsaPublic(const char *modB64, const char *expB64, EgRsaKey &out) {
    vector<unsigned char> mod, exp;
    out.Alg = NULL;
    out.Key = NULL;
    if (!Base64Decode(modB64, mod) || !Base64Decode(expB64, exp) || mod.empty() || exp.empty())
        return EG_CLOUD_ERR_CRYPTO;
    if (BCryptOpenAlgorithmProvider(&out.Alg, BCRYPT_RSA_ALGORITHM, NULL, 0) < 0)
        return EG_CLOUD_ERR_CRYPTO;
    vector<unsigned char> blob(sizeof(BCRYPT_RSAKEY_BLOB) + exp.size() + mod.size());
    BCRYPT_RSAKEY_BLOB *hdr = (BCRYPT_RSAKEY_BLOB *)blob.data();
    hdr->Magic = BCRYPT_RSAPUBLIC_MAGIC;
    hdr->BitLength = (ULONG)(mod.size() * 8);
    hdr->cbPublicExp = (ULONG)exp.size();
    hdr->cbModulus = (ULONG)mod.size();
    hdr->cbPrime1 = 0;
    hdr->cbPrime2 = 0;
    memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB), exp.data(), exp.size());
    memcpy(blob.data() + sizeof(BCRYPT_RSAKEY_BLOB) + exp.size(), mod.data(), mod.size());
    if (BCryptImportKeyPair(out.Alg, NULL, BCRYPT_RSAPUBLIC_BLOB, &out.Key,
                            blob.data(), (ULONG)blob.size(), 0) < 0) {
        CloseRsaKey(out);
        return EG_CLOUD_ERR_CRYPTO;
    }
    return EG_CLOUD_OK;
}

static int RsaOaepEncrypt(const unsigned char *in, ULONG inLen, vector<unsigned char> &out) {
    EgRsaKey key;
    int rc = OpenRsaPublic(EG_CLOUD_UPLOAD_MODULUS_B64, EG_CLOUD_UPLOAD_EXPONENT_B64, key);
    if (rc != EG_CLOUD_OK) return rc;
    BCRYPT_OAEP_PADDING_INFO pad;
    memset(&pad, 0, sizeof(pad));
    pad.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    ULONG outLen = 0;
    NTSTATUS st = BCryptEncrypt(key.Key, (PUCHAR)in, inLen, &pad, NULL, 0, NULL, 0,
                                &outLen, BCRYPT_PAD_OAEP);
    if (st < 0 || outLen == 0) {
        CloseRsaKey(key);
        return EG_CLOUD_ERR_CRYPTO;
    }
    out.resize(outLen);
    st = BCryptEncrypt(key.Key, (PUCHAR)in, inLen, &pad, NULL, 0, out.data(), outLen,
                       &outLen, BCRYPT_PAD_OAEP);
    CloseRsaKey(key);
    if (st < 0) return EG_CLOUD_ERR_CRYPTO;
    out.resize(outLen);
    return EG_CLOUD_OK;
}

static int AesGcmEncrypt(const unsigned char key[32], const unsigned char nonce[12],
                         const unsigned char *aad, ULONG aadLen,
                         const unsigned char *in, ULONG inLen,
                         vector<unsigned char> &out, unsigned char tag[16]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_KEY_HANDLE kh = NULL;
    NTSTATUS st;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, NULL, 0) < 0)
        return EG_CLOUD_ERR_CRYPTO;
    if (BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                          sizeof(BCRYPT_CHAIN_MODE_GCM), 0) < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return EG_CLOUD_ERR_CRYPTO;
    }
    if (BCryptGenerateSymmetricKey(alg, &kh, NULL, 0, (PUCHAR)key, 32, 0) < 0) {
        BCryptCloseAlgorithmProvider(alg, 0);
        return EG_CLOUD_ERR_CRYPTO;
    }
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    memset(tag, 0, 16);
    auth.pbNonce = (PUCHAR)nonce;
    auth.cbNonce = 12;
    auth.pbAuthData = (PUCHAR)aad;
    auth.cbAuthData = aadLen;
    auth.pbTag = tag;
    auth.cbTag = 16;
    auth.pbMacContext = NULL;
    auth.cbMacContext = 0;
    auth.cbAAD = aadLen;
    auth.cbData = inLen;
    out.resize(inLen);
    ULONG outLen = 0;
    st = BCryptEncrypt(kh, (PUCHAR)in, inLen, &auth, NULL, 0,
                       out.empty() ? NULL : out.data(), inLen, &outLen, 0);
    BCryptDestroyKey(kh);
    BCryptCloseAlgorithmProvider(alg, 0);
    if (st < 0) return EG_CLOUD_ERR_CRYPTO;
    out.resize(outLen);
    return EG_CLOUD_OK;
}

static int Sha256(const void *data, ULONG len, unsigned char out[32]) {
    BCRYPT_ALG_HANDLE alg = NULL;
    BCRYPT_HASH_HANDLE hash = NULL;
    NTSTATUS st;
    if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, NULL, 0) < 0)
        return EG_CLOUD_ERR_CRYPTO;
    st = BCryptCreateHash(alg, &hash, NULL, 0, NULL, 0, 0);
    if (st >= 0) st = BCryptHashData(hash, (PUCHAR)data, len, 0);
    if (st >= 0) st = BCryptFinishHash(hash, out, 32, 0);
    if (hash) BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    return st >= 0 ? EG_CLOUD_OK : EG_CLOUD_ERR_CRYPTO;
}

static unsigned long long NowUnixMs(VOID) {
    FILETIME ft;
    ULARGE_INTEGER u;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    if (u.QuadPart < 116444736000000000ULL) return 0;
    return (u.QuadPart - 116444736000000000ULL) / 10000ULL;
}

static void AppendU32LE(vector<unsigned char> &v, unsigned int x) {
    v.push_back((unsigned char)(x & 0xFF));
    v.push_back((unsigned char)((x >> 8) & 0xFF));
    v.push_back((unsigned char)((x >> 16) & 0xFF));
    v.push_back((unsigned char)((x >> 24) & 0xFF));
}

static void AppendU64LE(vector<unsigned char> &v, unsigned long long x) {
    for (int i = 0; i < 8; i++) v.push_back((unsigned char)((x >> (i * 8)) & 0xFF));
}

static string BytesToHexLower(const unsigned char *data, size_t len) {
    static const char *hex = "0123456789abcdef";
    string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; i++) {
        out.push_back(hex[data[i] >> 4]);
        out.push_back(hex[data[i] & 0xF]);
    }
    return out;
}

static string Sha256HexString(const string &s) {
    unsigned char hash[32];
    if (Sha256(s.data(), (ULONG)s.size(), hash) != EG_CLOUD_OK) return string();
    return BytesToHexLower(hash, sizeof(hash));
}

static string Sha256HexWide(const wchar_t *s) {
    return Sha256HexString(Utf8FromWide(s));
}

int EgCloudSealEnvelope(const void *Plain, unsigned int PlainLength,
                        void **EnvelopeOut, unsigned int *EnvelopeLength) try {
    if (!Plain || PlainLength == 0 || !EnvelopeOut || !EnvelopeLength)
        return EG_CLOUD_ERR_PARAM;
    *EnvelopeOut = NULL;
    *EnvelopeLength = 0;
    unsigned char aesKey[32] = { 0 };
    struct WipeKey {
        unsigned char *p;
        ~WipeKey() { SecureZeroMemory(p, 32); }
    } wipe{aesKey};
    unsigned char nonce[12];
    unsigned char tag[16];
    if (BCryptGenRandom(NULL, aesKey, sizeof(aesKey), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0 ||
        BCryptGenRandom(NULL, nonce, sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
        SecureZeroMemory(aesKey, sizeof(aesKey));
        return EG_CLOUD_ERR_CRYPTO;
    }
    vector<unsigned char> wrapped;
    int rc = RsaOaepEncrypt(aesKey, sizeof(aesKey), wrapped);
    if (rc != EG_CLOUD_OK) {
        SecureZeroMemory(aesKey, sizeof(aesKey));
        return rc;
    }
    EG_CLOUD_ENVELOPE_HEADER hdr;
    hdr.Magic = EG_CLOUD_ENVELOPE_MAGIC;
    hdr.Version = EG_CLOUD_PROTOCOL_VERSION;
    hdr.KeyId = EG_CLOUD_UPLOAD_KEY_ID;
    hdr.Algorithm = EG_CLOUD_ALGORITHM_RSA_OAEP_AES_256_GCM;
    hdr.WrappedKeyLength = (unsigned int)wrapped.size();
    hdr.NonceLength = sizeof(nonce);
    hdr.CiphertextLength = PlainLength;
    hdr.TagLength = sizeof(tag);
    vector<unsigned char> cipher;
    rc = AesGcmEncrypt(aesKey, nonce, (const unsigned char *)&hdr, sizeof(hdr),
                       (const unsigned char *)Plain, PlainLength, cipher, tag);
    SecureZeroMemory(aesKey, sizeof(aesKey));
    if (rc != EG_CLOUD_OK) return rc;
    vector<unsigned char> env;
    env.reserve(sizeof(hdr) + sizeof(nonce) + wrapped.size() + cipher.size() + sizeof(tag));
    env.insert(env.end(), (unsigned char *)&hdr, (unsigned char *)&hdr + sizeof(hdr));
    env.insert(env.end(), nonce, nonce + sizeof(nonce));
    env.insert(env.end(), wrapped.begin(), wrapped.end());
    env.insert(env.end(), cipher.begin(), cipher.end());
    env.insert(env.end(), tag, tag + sizeof(tag));
    void *mem = malloc(env.size());
    if (!mem) return EG_CLOUD_ERR_MEMORY;
    memcpy(mem, env.data(), env.size());
    *EnvelopeOut = mem;
    *EnvelopeLength = (unsigned int)env.size();
    return EG_CLOUD_OK;
} catch (const std::bad_alloc&) {
    return EG_CLOUD_ERR_MEMORY;
} catch (const std::length_error&) {
    return EG_CLOUD_ERR_FORMAT;
}

static vector<unsigned char> BuildPolicySignedData(const EG_CLOUD_POLICY_HEADER *hdr,
                                                   const unsigned char *policy) {
    static const char domain[] = "EACGUARD-POLICY-EGP1";
    vector<unsigned char> data;
    data.insert(data.end(), (const unsigned char *)domain,
                (const unsigned char *)domain + strlen(domain));
    AppendU32LE(data, hdr->Magic);
    AppendU32LE(data, hdr->Version);
    AppendU32LE(data, hdr->PolicyLength);
    AppendU64LE(data, hdr->IssuedAtMs);
    AppendU64LE(data, hdr->ExpiresAtMs);
    data.insert(data.end(), policy, policy + hdr->PolicyLength);
    return data;
}

static int VerifyPolicySignature(const unsigned char *data, ULONG dataLen,
                                 const unsigned char *sig, ULONG sigLen) {
    EgRsaKey key;
    unsigned char hash[32];
    int rc = OpenRsaPublic(EG_CLOUD_POLICY_MODULUS_B64, EG_CLOUD_POLICY_EXPONENT_B64, key);
    if (rc != EG_CLOUD_OK) return rc;
    rc = Sha256(data, dataLen, hash);
    if (rc != EG_CLOUD_OK) { CloseRsaKey(key); return rc; }
    BCRYPT_PSS_PADDING_INFO pss;
    memset(&pss, 0, sizeof(pss));
    pss.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    pss.cbSalt = 32;
    NTSTATUS st = BCryptVerifySignature(key.Key, &pss, hash, 32,
                                        (PUCHAR)sig, sigLen, BCRYPT_PAD_PSS);
    CloseRsaKey(key);
    return st >= 0 ? EG_CLOUD_OK : EG_CLOUD_ERR_VERIFY;
}

int EgCloudVerifyPolicyBlob(const void *Blob, unsigned int Length,
                            char **PolicyOut, unsigned int *PolicyLength,
                            unsigned int *PolicyVersion) {
    if (!Blob || Length < sizeof(EG_CLOUD_POLICY_HEADER) || !PolicyOut || !PolicyLength)
        return EG_CLOUD_ERR_PARAM;
    *PolicyOut = NULL;
    *PolicyLength = 0;
    if (PolicyVersion) *PolicyVersion = 0;
    const unsigned char *p = (const unsigned char *)Blob;
    const EG_CLOUD_POLICY_HEADER *hdr = (const EG_CLOUD_POLICY_HEADER *)p;
    if (hdr->Magic != EG_CLOUD_POLICY_MAGIC) return EG_CLOUD_ERR_FORMAT;
    if (hdr->PolicyLength == 0 || hdr->SignatureLength == 0) return EG_CLOUD_ERR_FORMAT;
    uint64_t total = (uint64_t)sizeof(*hdr) + hdr->PolicyLength + hdr->SignatureLength;
    if (total > Length) return EG_CLOUD_ERR_FORMAT;
    if (hdr->ExpiresAtMs <= hdr->IssuedAtMs) return EG_CLOUD_ERR_VERIFY;
    {
        unsigned long long now = NowUnixMs();
        const unsigned long long skew = 300000ULL;
        if (hdr->IssuedAtMs > now + skew || hdr->ExpiresAtMs + skew < now)
            return EG_CLOUD_ERR_VERIFY;
    }
    const unsigned char *policy = p + sizeof(*hdr);
    const unsigned char *sig = policy + hdr->PolicyLength;
    vector<unsigned char> signedData = BuildPolicySignedData(hdr, policy);
    int rc = VerifyPolicySignature(signedData.data(), (ULONG)signedData.size(),
                                   sig, hdr->SignatureLength);
    if (rc != EG_CLOUD_OK) return rc;
    char *copy = (char *)malloc(hdr->PolicyLength + 1);
    if (!copy) return EG_CLOUD_ERR_MEMORY;
    memcpy(copy, policy, hdr->PolicyLength);
    copy[hdr->PolicyLength] = 0;
    *PolicyOut = copy;
    *PolicyLength = hdr->PolicyLength;
    if (PolicyVersion) *PolicyVersion = hdr->Version;
    return EG_CLOUD_OK;
}

static string UrlEncode(const char *s) {
    static const char *hex = "0123456789ABCDEF";
    string out;
    if (!s) return out;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if ((*p >= 'A' && *p <= 'Z') || (*p >= 'a' && *p <= 'z') ||
            (*p >= '0' && *p <= '9') || *p == '-' || *p == '_' || *p == '.' || *p == '~') {
            out.push_back((char)*p);
        } else {
            out.push_back('%');
            out.push_back(hex[(*p >> 4) & 0xF]);
            out.push_back(hex[*p & 0xF]);
        }
    }
    return out;
}

static wstring JoinUrl(const wchar_t *base, const wchar_t *suffix) {
    wstring b = base ? base : L"";
    while (!b.empty() && (b.back() == L'/' || b.back() == L'\\')) b.pop_back();
    wstring s = suffix ? suffix : L"";
    if (!s.empty() && s[0] != L'/' && s[0] != L'\\') s.insert(s.begin(), L'/');
    return b + s;
}

static SRWLOCK g_CloudPinLock = SRWLOCK_INIT;
static char g_CloudCertPin[65] = { 0 };

int EgCloudSetServerCertSha256(const char *Sha256Hex) {
    char normalized[65];
    size_t len;
    if (!Sha256Hex || !Sha256Hex[0]) {
        AcquireSRWLockExclusive(&g_CloudPinLock);
        g_CloudCertPin[0] = 0;
        ReleaseSRWLockExclusive(&g_CloudPinLock);
        return EG_CLOUD_OK;
    }
    len = strlen(Sha256Hex);
    if (len != 64) return EG_CLOUD_ERR_PARAM;
    for (size_t i = 0; i < len; i++) {
        char c = Sha256Hex[i];
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return EG_CLOUD_ERR_PARAM;
        normalized[i] = c;
    }
    normalized[64] = 0;
    AcquireSRWLockExclusive(&g_CloudPinLock);
    memcpy(g_CloudCertPin, normalized, 65);
    ReleaseSRWLockExclusive(&g_CloudPinLock);
    return EG_CLOUD_OK;
}

static void SnapshotCertPin(char out[65]) {
    out[0] = 0;
    AcquireSRWLockShared(&g_CloudPinLock);
    memcpy(out, g_CloudCertPin, 65);
    ReleaseSRWLockShared(&g_CloudPinLock);
}

static int CheckServerCertPin(HINTERNET request) {
    char pin[65];
    PCCERT_CONTEXT cert = NULL;
    DWORD certSize = sizeof(cert);
    unsigned char hash[32];
    int rc;
    SnapshotCertPin(pin);
    if (!pin[0]) return EG_CLOUD_OK;
    if (!WinHttpQueryOption(request, WINHTTP_OPTION_SERVER_CERT_CONTEXT, &cert, &certSize) || !cert)
        return EG_CLOUD_ERR_VERIFY;
    rc = Sha256(cert->pbCertEncoded, cert->cbCertEncoded, hash);
    CertFreeCertificateContext(cert);
    if (rc != EG_CLOUD_OK) return rc;
    {
        string actual = BytesToHexLower(hash, sizeof(hash));
        if (_stricmp(actual.c_str(), pin) != 0) return EG_CLOUD_ERR_VERIFY;
    }
    return EG_CLOUD_OK;
}

static SRWLOCK g_HttpLock = SRWLOCK_INIT;
static HINTERNET g_HttpSession = NULL;
static HINTERNET g_HttpConnect = NULL;
static wstring g_HttpHost;
static INTERNET_PORT g_HttpPort = 0;

// Own the request and the existing transport lock even when allocating a
// header or growing the response buffer throws. Retain connection reuse.
struct HttpLease {
    HINTERNET request = nullptr;
    HttpLease() { AcquireSRWLockExclusive(&g_HttpLock); }
    HttpLease(const HttpLease&) = delete;
    HttpLease& operator=(const HttpLease&) = delete;
    ~HttpLease() {
        if (request) WinHttpCloseHandle(request);
        ReleaseSRWLockExclusive(&g_HttpLock);
    }
};

static int HttpRequest(const wchar_t *method, const wchar_t *url,
                       const void *body, ULONG bodyLen, const char *authToken,
                        const wchar_t *contentType, string &response, bool scoped = false) try {
    URL_COMPONENTS uc;
    int rc = EG_CLOUD_ERR_NETWORK;
    if (!method || !url) return EG_CLOUD_ERR_PARAM;
    memset(&uc, 0, sizeof(uc));
    uc.dwStructSize = sizeof(uc);
    uc.dwHostNameLength = (DWORD)-1;
    uc.dwUrlPathLength = (DWORD)-1;
    uc.dwExtraInfoLength = (DWORD)-1;
    if (!WinHttpCrackUrl(url, 0, 0, &uc)) return EG_CLOUD_ERR_NETWORK;
    wstring host(uc.lpszHostName ? uc.lpszHostName : L"", uc.dwHostNameLength);
    {
        bool loopback = _wcsicmp(host.c_str(), L"localhost") == 0 ||
                        wcscmp(host.c_str(), L"127.0.0.1") == 0 ||
                        wcscmp(host.c_str(), L"::1") == 0 ||
                        wcscmp(host.c_str(), L"[::1]") == 0;
        if (uc.nScheme != INTERNET_SCHEME_HTTPS && !loopback)
            return EG_CLOUD_ERR_INSECURE;
    }
    wstring path;
    if (uc.lpszUrlPath) path.assign(uc.lpszUrlPath, uc.dwUrlPathLength);
    if (uc.lpszExtraInfo) path.append(uc.lpszExtraInfo, uc.dwExtraInfoLength);
    if (host.empty()) return EG_CLOUD_ERR_PARAM;
    if (authToken && (strchr(authToken, '\r') || strchr(authToken, '\n')))
        return EG_CLOUD_ERR_PARAM;
    HttpLease lease;
    HINTERNET& request = lease.request;
    if (!g_HttpSession) {
        g_HttpSession = WinHttpOpen(L"EacGuardCloudSDK/1.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                    WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
        if (!g_HttpSession) goto cleanup;
        WinHttpSetTimeouts(g_HttpSession, 5000, 5000, 15000, 15000);
    }
    if (g_HttpConnect && (g_HttpHost != host || g_HttpPort != uc.nPort)) {
        WinHttpCloseHandle(g_HttpConnect);
        g_HttpConnect = NULL;
    }
    if (!g_HttpConnect) {
        g_HttpConnect = WinHttpConnect(g_HttpSession, host.c_str(), uc.nPort, 0);
        if (!g_HttpConnect) goto cleanup;
        g_HttpHost.swap(host);
        g_HttpPort = uc.nPort;
    }
    request = WinHttpOpenRequest(g_HttpConnect, method, path.c_str(), NULL,
                                 WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
                                 uc.nScheme == INTERNET_SCHEME_HTTPS ? WINHTTP_FLAG_SECURE : 0);
    if (!request) goto cleanup;
    if (scoped || (authToken && *authToken) || bodyLen) {
        DWORD disabled = WINHTTP_DISABLE_REDIRECTS;
        if (!WinHttpSetOption(request, WINHTTP_OPTION_DISABLE_FEATURE, &disabled, sizeof(disabled)))
            return EG_CLOUD_ERR_INSECURE;
    }
    {
        string headers = "Accept: application/json\r\nCache-Control: no-store\r\n";
        if (contentType && contentType[0]) {
            headers += "Content-Type: ";
            headers += Utf8FromWide(contentType);
            headers += "\r\n";
        }
        if (authToken && authToken[0]) {
            headers += "Authorization: Bearer ";
            headers += authToken;
            headers += "\r\n";
        }
        wstring wheaders = WideFromUtf8(headers);
        if (!WinHttpSendRequest(request, wheaders.c_str(), (DWORD)wheaders.size(),
                                body ? (LPVOID)body : NULL, bodyLen, bodyLen, 0))
            goto cleanup;
    }
    {
        int pinRc = CheckServerCertPin(request);
        if (pinRc != EG_CLOUD_OK) { rc = pinRc; goto cleanup; }
    }
    if (!WinHttpReceiveResponse(request, NULL)) goto cleanup;
    {
        DWORD status = 0, statusSize = sizeof(status);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                                 WINHTTP_NO_HEADER_INDEX))
            goto cleanup;
        if (status == 401 || status == 403) { rc = EG_CLOUD_ERR_AUTH; goto cleanup; }
        if (scoped) {
            if (status == 404) return EG_CLOUD_ERR_NOT_FOUND;
            if (status == 409) return EG_CLOUD_ERR_CONFLICT;
            if (status == 410) return EG_CLOUD_ERR_EXPIRED;
            if (status >= 300 && status < 400) return EG_CLOUD_ERR_INSECURE;
            if (status >= 400 && status < 500) return EG_CLOUD_ERR_FORMAT;
        }
        if (path.compare(0, path.find(L'?'), L"/v1/telemetry") == 0 && wcscmp(method, L"POST") == 0) {
            if (status == 409) { rc = EG_CLOUD_ERR_CONFLICT; goto cleanup; }
            if (status == 400) { rc = EG_CLOUD_ERR_FORMAT; goto cleanup; }
        }
        if (status != 200) { rc = EG_CLOUD_ERR_NETWORK; goto cleanup; }
    }
    response.clear();
    for (;;) {
        DWORD avail = 0;
        if (!WinHttpQueryDataAvailable(request, &avail)) goto cleanup;
        if (avail == 0) break;
        const size_t maxResponse = scoped ? 256u * 1024u : 64u * 1024u * 1024u;
        if (avail > maxResponse - response.size()) goto cleanup;
        size_t old = response.size();
        response.resize(old + avail);
        DWORD got = 0;
        if (!WinHttpReadData(request, &response[old], avail, &got)) goto cleanup;
        response.resize(old + got);
        if (got == 0) break;
    }
    rc = EG_CLOUD_OK;
cleanup:
    return rc;
} catch (const std::bad_alloc&) {
    return EG_CLOUD_ERR_MEMORY;
} catch (const std::length_error&) {
    return EG_CLOUD_ERR_FORMAT;
}

static int HttpRequestRetry(const wchar_t *method, const wchar_t *url,
                            const void *body, ULONG bodyLen, const char *authToken,
                            const wchar_t *contentType, string &response, bool scoped = false) {
    int rc = EG_CLOUD_ERR_NETWORK;
    for (int attempt = 0; attempt < 3; attempt++) {
        response.clear();
        rc = HttpRequest(method, url, body, bodyLen, authToken, contentType, response, scoped);
        if (rc != EG_CLOUD_ERR_NETWORK) return rc;
        if (attempt < 2) Sleep(250u << attempt);
    }
    return rc;
}

int EgCloudPostEnvelope(const wchar_t *Url, const void *Envelope, unsigned int EnvelopeLength,
                        const char *AuthToken, char **ResponseOut, unsigned int *ResponseLength) {
    string response;
    if (ResponseOut) *ResponseOut = NULL;
    if (ResponseLength) *ResponseLength = 0;
    if (!Url || !Envelope || EnvelopeLength == 0) return EG_CLOUD_ERR_PARAM;
    int rc = HttpRequestRetry(L"POST", Url, Envelope, EnvelopeLength, AuthToken,
                               L"application/octet-stream", response);
    if (rc != EG_CLOUD_OK) return rc;
    if (ResponseOut && ResponseLength) {
        char *copy = (char *)malloc(response.size() + 1);
        if (!copy) return EG_CLOUD_ERR_MEMORY;
        memcpy(copy, response.data(), response.size());
        copy[response.size()] = 0;
        *ResponseOut = copy;
        *ResponseLength = (unsigned int)response.size();
    }
    return EG_CLOUD_OK;
}

int EgCloudFetchPolicy(const wchar_t *BaseUrl, const char *Cohort, const char *AuthToken,
                       char **PolicyOut, unsigned int *PolicyLength,
                       unsigned int *PolicyVersion) {
    wstring url;
    string response;
    if (!BaseUrl || !PolicyOut || !PolicyLength) return EG_CLOUD_ERR_PARAM;
    url = JoinUrl(BaseUrl, L"/v1/policy");
    if (Cohort && Cohort[0]) {
        string enc = UrlEncode(Cohort);
        wstring wenc = WideFromUtf8(enc);
        url += L"?cohort=";
        url += wenc;
    }
    int rc = HttpRequestRetry(L"GET", url.c_str(), NULL, 0, AuthToken, NULL, response);
    if (rc != EG_CLOUD_OK) return rc;
    rc = EgCloudVerifyPolicyBlob(response.data(), (unsigned int)response.size(),
                                 PolicyOut, PolicyLength, PolicyVersion);
    return rc;
}

/* ---------- evidence JSON ---------- */

static string UtcNowString() {
    SYSTEMTIME st;
    char buf[40];
    GetSystemTime(&st);
    snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
             (unsigned)st.wYear, (unsigned)st.wMonth, (unsigned)st.wDay,
             (unsigned)st.wHour, (unsigned)st.wMinute, (unsigned)st.wSecond,
             (unsigned)st.wMilliseconds);
    return string(buf);
}

static string JsonQuoteUtf8(const string &s) {
    string out = "\"";
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20) {
                char b[8];
                snprintf(b, sizeof(b), "\\u%04x", (unsigned)c);
                out += b;
            } else {
                out.push_back((char)c);
            }
        }
    }
    out.push_back('"');
    return out;
}

static string JsonQuoteWide(const wchar_t *s) {
    return JsonQuoteUtf8(Utf8FromWide(s));
}

static void Key(string &s, const char *k) {
    s.push_back('"');
    s += k;
    s += "\":";
}

static void KUInt(string &s, const char *k, unsigned long long v) {
    char b[32];
    Key(s, k);
    snprintf(b, sizeof(b), "%llu", v);
    s += b;
}

static void KHex(string &s, const char *k, unsigned long long v) {
    char b[32];
    Key(s, k);
    snprintf(b, sizeof(b), "0x%llx", v);
    s.push_back('"');
    s += b;
    s.push_back('"');
}

static void KBool(string &s, const char *k, bool v) {
    Key(s, k);
    s += v ? "true" : "false";
}

static void KStr(string &s, const char *k, const wchar_t *v) {
    Key(s, k);
    s += JsonQuoteWide(v);
}

static void KStrUtf8(string &s, const char *k, const string &v) {
    Key(s, k);
    s += JsonQuoteUtf8(v);
}

// The collector borrows no driver memory. Release every array even if string
// growth or JSON formatting throws after a partial collection.
struct LocalEvidenceRows {
    EAC_SCAN_OUTPUT *scan = nullptr;
    EAC_PROCESS_INFO *procs = nullptr;
    EAC_MODULE_INFO *mods = nullptr;
    EAC_MODULE_INFO *tmods = nullptr;
    EAC_THREAD_INFO *threads = nullptr;
    LocalEvidenceRows() = default;
    LocalEvidenceRows(const LocalEvidenceRows&) = delete;
    LocalEvidenceRows& operator=(const LocalEvidenceRows&) = delete;
    ~LocalEvidenceRows() {
        if (scan) EgLocalFree(scan);
        if (procs) EgLocalFree(procs);
        if (mods) EgLocalFree(mods);
        if (tmods) EgLocalFree(tmods);
        if (threads) EgLocalFree(threads);
    }
};

static const char *CollectionState(bool attempted, bool ok, unsigned int count = 1) {
    if (!attempted) return "skipped";
    if (!ok) return "failed";
    return count ? "ok" : "empty";
}

// Index only rows actually emitted by this builder. A repeat always refers
// directly to the first full row, never to a reference or another list.
class WireRows {
    std::unordered_map<string, unsigned int> first;
    bool enabled;
public:
    bool used = false;
    explicit WireRows(bool compact) : enabled(compact) {}
    void Finish(string& json, size_t start, unsigned int i) {
        if (!enabled) return;
        if (i == 0) first.clear();
        auto result = first.emplace(json.substr(start), i);
        if (!result.second) {
            json.resize(start);
            json += std::to_string(result.first->second);
            used = true;
        }
    }
};

static string BuildEvidenceJson(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options, bool compact) {
    WireRows wire(compact);
    EAC_PING_OUTPUT ping;
    EAC_STATUS_OUTPUT status;
    EAC_DMA_OUTPUT dma;
    EAC_CAPTURE_OUTPUT cap;
    EAC_HWID_OUTPUT hwid;
    LocalEvidenceRows data;
    auto& scan = data.scan;
    auto& procs = data.procs;
    auto& mods = data.mods;
    auto& tmods = data.tmods;
    auto& threads = data.threads;
    unsigned int procCount = 0, modCount = 0, tmodCount = 0, threadCount = 0;
    bool hasPing = EgLocalPing(Local, &ping) != FALSE;
    bool hasDma = EgLocalDmaStatus(Local, &dma) != FALSE;
    bool hasCap = EgLocalCaptureStatus(Local, &cap) != FALSE;
    bool hasHwid = EgLocalHwid(Local, &hwid) != FALSE;
    unsigned int scanFlags = EAC_SCAN_FLAG_SCAN_ALL |
        ((Options && Options->IncludeDeepScan) ? EAC_SCAN_FLAG_DEEP : 0u);
    bool hasStatus = EgLocalStatus(Local, &status) != FALSE;
    bool hasScan = false;
    bool hasProcs = false, hasMods = false;
    string session;
    string json;

    if (!hasStatus) return string();
    session = (Options && Options->SessionId && Options->SessionId[0])
        ? string(Options->SessionId) : RandomHex(16);
    hasScan = EgLocalScan(Local, status.ProtectedPid, scanFlags, &scan) != FALSE;
    hasProcs = EgLocalGetProcesses(Local, &procs, &procCount) != FALSE;
    hasMods = EgLocalGetKernelModules(Local, &mods, &modCount) != FALSE;
    const bool attemptedTarget = Options && Options->IncludeTargetDetails && status.ProtectedPid != 0;
    const bool hasTargetModules = attemptedTarget &&
        EgLocalGetProcessModules(Local, status.ProtectedPid, &tmods, &tmodCount) != FALSE;
    const bool hasTargetThreads = attemptedTarget &&
        EgLocalGetProcessThreads(Local, status.ProtectedPid, &threads, &threadCount) != FALSE;
    hasScan = hasScan && scan && scan->FindingCount <= EAC_MAX_FINDINGS;
    hasProcs = hasProcs && procCount <= 1024 && (!procCount || procs);
    hasMods = hasMods && modCount <= 2048 && (!modCount || mods);
    const bool validTargetMods = hasTargetModules && tmodCount <= EAC_MAX_PROCESS_MODULE_ENTRIES &&
        (!tmodCount || tmods);
    const bool validTargetThreads = hasTargetThreads && threadCount <= EAC_MAX_THREAD_ENTRIES &&
        (!threadCount || threads);
    if (!validTargetMods) tmodCount = 0;
    if (!validTargetThreads) threadCount = 0;

    json.reserve(131072);
    json += "{\"schema\":\"eacguard.cloud.evidence.v1";
    const size_t schemaEnd = json.size();
    json += "\",\"product\":\"EacGuard\"";
    json += ",";
    KStrUtf8(json, "session_id", session);
    json += ",";
    KStrUtf8(json, "collected_utc", UtcNowString());
    json += ",";
    KStrUtf8(json, "request_id", RandomHex(16));
    json += ",";
    KUInt(json, "sent_at_ms", NowUnixMs());
    json += ",\"options\":{";
    KBool(json, "deep_scan", Options && Options->IncludeDeepScan);
    json += ",";
    KBool(json, "target_details", Options && Options->IncludeTargetDetails);
    json += ",";
    KStrUtf8(json, "cohort", (Options && Options->Cohort) ? string(Options->Cohort) : string());
    json += "}";

    // Only source states are new on the wire. Counts and histograms can be
    // derived by the service from the existing report without another query.
    json += ",\"collection\":{\"version\":1,\"sources\":{";
    KStrUtf8(json, "ping", CollectionState(true, hasPing)); json += ",";
    KStrUtf8(json, "status", "ok"); json += ",";
    KStrUtf8(json, "dma", CollectionState(true, hasDma)); json += ",";
    KStrUtf8(json, "capture", CollectionState(true, hasCap)); json += ",";
    KStrUtf8(json, "hwid", CollectionState(true, hasHwid)); json += ",";
    KStrUtf8(json, "scan", CollectionState(true, hasScan, hasScan ? scan->FindingCount : 0)); json += ",";
    KStrUtf8(json, "processes", CollectionState(true, hasProcs, procCount)); json += ",";
    KStrUtf8(json, "modules", CollectionState(true, hasMods, modCount)); json += ",";
    KStrUtf8(json, "target_modules", CollectionState(attemptedTarget, validTargetMods, tmodCount)); json += ",";
    KStrUtf8(json, "target_threads", CollectionState(attemptedTarget, validTargetThreads, threadCount));
    json += "}}";

    json += ",\"ping\":";
    if (hasPing) {
        json += "{";
        KUInt(json, "size", ping.Size); json += ",";
        KUInt(json, "version", ping.Version); json += ",";
        KUInt(json, "capabilities", ping.Capabilities); json += "}";
    } else {
        json += "null";
    }

    json += ",\"status\":{";
    KUInt(json, "size", status.Size); json += ",";
    KUInt(json, "version", status.Version); json += ",";
    KUInt(json, "driver_state", status.DriverState); json += ",";
    KUInt(json, "auth_flags", status.AuthFlags); json += ",";
    KUInt(json, "protected_pid", status.ProtectedPid); json += ",";
    KUInt(json, "client_pid", status.ClientPid); json += ",";
    KUInt(json, "pending_work", status.PendingWork); json += ",";
    KUInt(json, "open_count", status.OpenCount); json += ",";
    KUInt(json, "capabilities", status.Capabilities); json += ",";
    KUInt(json, "last_reason_code", status.LastReasonCode); json += ",";
    KStr(json, "last_reason", status.LastReason); json += ",";
    KUInt(json, "self_check_completed", status.SelfCheckCompleted); json += ",";
    KUInt(json, "self_result_valid", status.SelfResultValid); json += ",";
    KUInt(json, "self_environment_skipped", status.SelfEnvironmentSkipped); json += ",";
    KUInt(json, "self_overall_result", status.SelfOverallResult); json += ",";
    KUInt(json, "self_memory_state", status.SelfMemoryState); json += ",";
    KUInt(json, "self_physical_state", status.SelfPhysicalState); json += ",";
    KUInt(json, "self_disk_state", status.SelfDiskState); json += ",";
    KUInt(json, "self_baseline_state", status.SelfBaselineState); json += ",";
    KHex(json, "self_last_check_time", status.SelfLastCheckTime);
    json += "}";

    json += ",\"dma\":";
    if (hasDma) {
        json += "{";
        KUInt(json, "flags", dma.Flags); json += ",";
        KUInt(json, "dma_protections_available", dma.DmaProtectionsAvailable); json += ",";
        KUInt(json, "dma_protections_in_use", dma.DmaProtectionsInUse); json += ",";
        KUInt(json, "vbs_enabled", dma.VbsEnabled); json += ",";
        KUInt(json, "hvci_enabled", dma.HvciEnabled); json += ",";
        KUInt(json, "secure_boot_enabled", dma.SecureBootEnabled); json += ",";
        KUInt(json, "tpm_present", dma.TpmPresent); json += ",";
        KUInt(json, "pcie_device_count", dma.PcieDeviceCount); json += ",";
        KUInt(json, "suspicious_pcie_count", dma.SuspiciousPcieCount); json += ",";
        KUInt(json, "dma_helper_count", dma.DmaHelperCount); json += ",";
        KUInt(json, "physical_memory_handle_count", dma.PhysicalMemoryHandleCount); json += ",";
        KUInt(json, "dma_risk_score", dma.DmaRiskScore); json += ",";
        KHex(json, "last_check_time", dma.LastCheckTime);
        json += "}";
    } else {
        json += "null";
    }

    json += ",\"capture\":";
    if (hasCap) {
        json += "{";
        KUInt(json, "flags", cap.Flags); json += ",";
        KUInt(json, "running_count", cap.RunningCount); json += ",";
        KUInt(json, "event_count", cap.EventCount); json += ",";
        KUInt(json, "dropped_events", cap.DroppedEvents); json += ",";
        KUInt(json, "protected_pid", cap.ProtectedPid); json += ",\"running\":[";
        for (unsigned int i = 0; i < cap.RunningCount && i < EAC_CAPTURE_MAX_RUNNING; i++) {
            if (i) json += ",";
            const size_t start = json.size();
            json += "{";
            KUInt(json, "pid", cap.Running[i].Pid); json += ",";
            KUInt(json, "kind", cap.Running[i].Kind); json += ",";
            KHex(json, "timestamp", cap.Running[i].Timestamp); json += ",";
            KStr(json, "name", cap.Running[i].Name);
            json += "}";
            wire.Finish(json, start, i);
        }
        json += "],\"events\":[";
        for (unsigned int i = 0; i < cap.EventCount && i < EAC_CAPTURE_MAX_EVENTS; i++) {
            if (i) json += ",";
            const size_t start = json.size();
            json += "{";
            KUInt(json, "pid", cap.Events[i].Pid); json += ",";
            KUInt(json, "kind", cap.Events[i].Kind); json += ",";
            KHex(json, "timestamp", cap.Events[i].Timestamp); json += ",";
            KStr(json, "name", cap.Events[i].Name);
            json += "}";
            wire.Finish(json, start, i);
        }
        json += "]}";
    } else {
        json += "null";
    }

    json += ",\"hwid\":";
    if (hasHwid) {
        json += "{";
        KHex(json, "fingerprint", hwid.Fingerprint); json += ",";
        KStrUtf8(json, "machine_guid_sha256", Sha256HexWide(hwid.MachineGuid)); json += ",";
        KStrUtf8(json, "smbios_uuid_sha256", Sha256HexWide(hwid.SmbiosUuid)); json += ",";
        KStrUtf8(json, "disk_serial_sha256", Sha256HexWide(hwid.DiskSerial)); json += ",";
        KUInt(json, "mac_count", hwid.MacCount); json += ",\"mac_sha256\":[";
        for (unsigned int i = 0; i < hwid.MacCount && i < EAC_MAX_TRACKED_MACS; i++) {
            if (i) json += ",";
            const size_t start = json.size();
            json += JsonQuoteUtf8(Sha256HexWide(hwid.MacAddresses[i]));
            wire.Finish(json, start, i);
        }
        json += "],";
        KUInt(json, "secure_boot_enabled", hwid.SecureBootEnabled); json += ",";
        KUInt(json, "secure_boot_capable", hwid.SecureBootCapable); json += ",";
        KUInt(json, "tpm_present", hwid.TpmPresent); json += ",";
        KUInt(json, "tpm_version", hwid.TpmVersion); json += ",";
        KUInt(json, "tpm_start_method", hwid.TpmStartMethod); json += ",";
        KUInt(json, "tpm_flags", hwid.TpmFlags);
        json += "}";
    } else {
        json += "null";
    }

    json += ",\"scan\":";
    if (hasScan && scan) {
        json += "{";
        KUInt(json, "flags", scan->Flags); json += ",";
        KUInt(json, "target_pid", scan->TargetPid); json += ",";
        KHex(json, "timestamp", scan->Timestamp); json += ",";
        KUInt(json, "finding_count", scan->FindingCount); json += ",\"findings\":[";
        for (unsigned int i = 0; i < scan->FindingCount && i < EAC_MAX_FINDINGS; i++) {
            const EAC_FINDING *f = &scan->Findings[i];
            if (i) json += ",";
            const size_t start = json.size();
            json += "{";
            KUInt(json, "id", f->Id); json += ",";
            KUInt(json, "severity", f->Severity); json += ",";
            KUInt(json, "pid", f->Pid); json += ",";
            KUInt(json, "tid", f->ThreadId); json += ",";
            KUInt(json, "aux", f->Aux); json += ",";
            KHex(json, "address", f->Address); json += ",";
            KStr(json, "name", f->Name); json += ",";
            KStr(json, "detail", f->Detail);
            json += "}";
            wire.Finish(json, start, i);
        }
        json += "]}";
    } else {
        json += "null";
    }

    json += ",\"processes\":[";
    if (hasProcs) {
        for (unsigned int i = 0; i < procCount; i++) {
            if (i) json += ",";
            const size_t start = json.size();
            json += "{";
            KUInt(json, "pid", procs[i].Pid); json += ",";
            KUInt(json, "ppid", procs[i].Ppid); json += ",";
            KUInt(json, "threads", procs[i].Threads); json += ",";
            KUInt(json, "handles", procs[i].Handles); json += ",";
            KHex(json, "create_time", procs[i].CreateTime); json += ",";
            KStr(json, "name", procs[i].Name);
            json += "}";
            wire.Finish(json, start, i);
        }
    }
    json += "]";

    json += ",\"modules\":[";
    if (hasMods) {
        for (unsigned int i = 0; i < modCount; i++) {
            if (i) json += ",";
            const size_t start = json.size();
            json += "{";
            KHex(json, "base", mods[i].Base); json += ",";
            KUInt(json, "size", mods[i].Size); json += ",";
            KStr(json, "name", mods[i].Name); json += ",";
            KStr(json, "path", mods[i].Path);
            json += "}";
            wire.Finish(json, start, i);
        }
    }
    json += "]";

    json += ",\"target\":";
    if (attemptedTarget) {
        json += "{";
        KUInt(json, "pid", status.ProtectedPid); json += ",\"modules\":[";
        for (unsigned int i = 0; i < tmodCount; i++) {
            if (i) json += ",";
            const size_t start = json.size();
            json += "{";
            KHex(json, "base", tmods[i].Base); json += ",";
            KUInt(json, "size", tmods[i].Size); json += ",";
            KStr(json, "name", tmods[i].Name); json += ",";
            KStr(json, "path", tmods[i].Path);
            json += "}";
            wire.Finish(json, start, i);
        }
        json += "],\"threads\":[";
        for (unsigned int i = 0; i < threadCount; i++) {
            if (i) json += ",";
            const size_t start = json.size();
            json += "{";
            KUInt(json, "tid", threads[i].Tid);
            json += "}";
            wire.Finish(json, start, i);
        }
        json += "]}";
    } else {
        json += "null";
    }
    json += "}";

    if (wire.used) json.insert(schemaEnd, ".r1");
    return json;
}

static int CollectJson(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options,
                       char **JsonOut, unsigned int *JsonLength, bool compact) {
    if (!Local || !JsonOut || !JsonLength) return EG_CLOUD_ERR_PARAM;
    *JsonOut = NULL;
    *JsonLength = 0;
    try {
        string json = BuildEvidenceJson(Local, Options, compact);
        if (json.empty()) return EG_CLOUD_ERR_LOCAL_STATUS;
        std::unique_ptr<cJSON, decltype(&cJSON_Delete)> parsed(
            cJSON_ParseWithLength(json.c_str(), json.size()), cJSON_Delete);
        if (!parsed) return EG_CLOUD_ERR_FORMAT;
        std::unique_ptr<char, decltype(&cJSON_free)> printed(cJSON_PrintUnformatted(parsed.get()), cJSON_free);
        if (!printed) return EG_CLOUD_ERR_FORMAT;
        const size_t len = strlen(printed.get());
        if (len >= UINT_MAX) return EG_CLOUD_ERR_FORMAT;
        char *mem = (char *)malloc(len + 1);
        if (!mem) return EG_CLOUD_ERR_MEMORY;
        memcpy(mem, printed.get(), len + 1);
        *JsonOut = mem;
        *JsonLength = (unsigned int)len;
        return EG_CLOUD_OK;
    } catch (const std::bad_alloc&) {
        return EG_CLOUD_ERR_MEMORY;
    } catch (const std::length_error&) {
        return EG_CLOUD_ERR_FORMAT;
    }
}

int EgCloudCollectEvidenceJson(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options,
                               char **JsonOut, unsigned int *JsonLength) {
    return CollectJson(Local, Options, JsonOut, JsonLength, false);
}

int EgCloudCollectCompactEvidenceJson(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options,
                                      char **JsonOut, unsigned int *JsonLength) {
    return CollectJson(Local, Options, JsonOut, JsonLength, true);
}

int EgCloudSendEvidence(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options,
                        char **ResponseOut, unsigned int *ResponseLength) {
    char *json = NULL;
    unsigned int jsonLen = 0;
    void *env = NULL;
    unsigned int envLen = 0;
    wstring url;
    int rc;
    if (!Local || !Options || !Options->BaseUrl) return EG_CLOUD_ERR_PARAM;
    if (!Options->AuthToken || !Options->AuthToken[0]) return EG_CLOUD_ERR_AUTH;
    rc = EgCloudCollectEvidenceJson(Local, Options, &json, &jsonLen);
    if (rc != EG_CLOUD_OK) return rc;
    rc = EgCloudSealEnvelope(json, jsonLen, &env, &envLen);
    if (jsonLen) SecureZeroMemory(json, jsonLen);
    free(json);
    if (rc != EG_CLOUD_OK) return rc;
    url = JoinUrl(Options->BaseUrl, L"/v1/telemetry");
    rc = EgCloudPostEnvelope(url.c_str(), env, envLen, Options->AuthToken,
                             ResponseOut, ResponseLength);
    free(env);
    return rc;
}

VOID EgCloudFree(void *Ptr) {
    if (Ptr) free(Ptr);
}

/* ---------- account / session / admin / attestation / ack API ---------- */

static int CopyResponseBytes(const string &response, char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    char *copy = (char *)malloc(response.size() + 1);
    if (!copy) return EG_CLOUD_ERR_MEMORY;
    if (!response.empty()) memcpy(copy, response.data(), response.size());
    copy[response.size()] = 0;
    *ResponseOut = copy;
    *ResponseLength = (unsigned int)response.size();
    return EG_CLOUD_OK;
}

static int JsonRequest(const wchar_t *Method, const wchar_t *Url, const char *AuthToken,
                       const string &Body, bool Retry,
                       char **ResponseOut, unsigned int *ResponseLength) {
    string response;
    int rc;
    if (!Method || !Url || !ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    const void *bodyPtr = Body.empty() ? NULL : (const void *)Body.data();
    const wchar_t *contentType = Body.empty() ? NULL : L"application/json";
    if (Retry)
        rc = HttpRequestRetry(Method, Url, bodyPtr, (ULONG)Body.size(), AuthToken, contentType, response);
    else
        rc = HttpRequest(Method, Url, bodyPtr, (ULONG)Body.size(), AuthToken, contentType, response);
    if (rc != EG_CLOUD_OK) return rc;
    return CopyResponseBytes(response, ResponseOut, ResponseLength);
}

static string JsonStringField(const char *key, const char *value) {
    string out = "\"";
    out += key;
    out += "\":";
    out += JsonQuoteUtf8(string(value ? value : ""));
    return out;
}

static string JsonUIntField(const char *key, unsigned long long value) {
    char num[32];
    string out = "\"";
    out += key;
    out += "\":";
    snprintf(num, sizeof(num), "%llu", value);
    out += num;
    return out;
}

static void AppendJsonField(string &body, const string &field) {
    if (!body.empty()) body += ",";
    body += field;
}

int EgCloudRequestJson(const wchar_t *Method, const wchar_t *Url, const char *AuthToken,
                       const char *JsonBody, char **ResponseOut, unsigned int *ResponseLength) {
    if (!Method || !Url) return EG_CLOUD_ERR_PARAM;
    string body = JsonBody ? string(JsonBody) : string();
    return JsonRequest(Method, Url, AuthToken, body, false, ResponseOut, ResponseLength);
}

int EgCloudAuthLogin(const wchar_t *BaseUrl, const char *Username, const char *Password,
                     const char *DeviceId, const char *ClientVersion,
                     char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !Username || !Password) return EG_CLOUD_ERR_PARAM;
    string body;
    AppendJsonField(body, JsonStringField("username", Username));
    AppendJsonField(body, JsonStringField("password", Password));
    if (DeviceId && DeviceId[0]) AppendJsonField(body, JsonStringField("device_id", DeviceId));
    if (ClientVersion && ClientVersion[0]) AppendJsonField(body, JsonStringField("client_version", ClientVersion));
    body = "{" + body + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/auth/login");
    return JsonRequest(L"POST", url.c_str(), NULL, body, true, ResponseOut, ResponseLength);
}

int EgCloudAuthRefresh(const wchar_t *BaseUrl, const char *RefreshToken,
                       char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !RefreshToken || !RefreshToken[0]) return EG_CLOUD_ERR_PARAM;
    string body = "{" + JsonStringField("refresh_token", RefreshToken) + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/auth/refresh");
    /* Single attempt: a lost response must not rotate the token a second time. */
    return JsonRequest(L"POST", url.c_str(), NULL, body, false, ResponseOut, ResponseLength);
}

int EgCloudSessionCreate(const wchar_t *BaseUrl, const char *AccessToken,
                         const char *DeviceId, const char *HwidFingerprint,
                         const char *ClientVersion,
                         char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AccessToken || !AccessToken[0]) return EG_CLOUD_ERR_AUTH;
    string body;
    if (DeviceId && DeviceId[0]) AppendJsonField(body, JsonStringField("device_id", DeviceId));
    if (HwidFingerprint && HwidFingerprint[0]) AppendJsonField(body, JsonStringField("hwid_fingerprint", HwidFingerprint));
    if (ClientVersion && ClientVersion[0]) AppendJsonField(body, JsonStringField("client_version", ClientVersion));
    body = "{" + body + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/session/create");
    return JsonRequest(L"POST", url.c_str(), AccessToken, body, false, ResponseOut, ResponseLength);
}

int EgCloudSessionEnd(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                      char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AccessToken || !AccessToken[0] || !SessionId || !SessionId[0]) return EG_CLOUD_ERR_PARAM;
    string body = "{" + JsonStringField("session_id", SessionId) + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/session/end");
    return JsonRequest(L"POST", url.c_str(), AccessToken, body, false, ResponseOut, ResponseLength);
}

int EgCloudSessionHeartbeat(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                            unsigned long long Sequence,
                            const char *ChallengeId, const char *ChallengeResponse,
                            char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AccessToken || !AccessToken[0] || !SessionId || !SessionId[0]) return EG_CLOUD_ERR_PARAM;
    if (!Sequence) return EG_CLOUD_ERR_PARAM;
    if ((ChallengeId && ChallengeId[0] && (!ChallengeResponse || !ChallengeResponse[0])) ||
        (!ChallengeId || !ChallengeId[0]) && (ChallengeResponse && ChallengeResponse[0]))
        return EG_CLOUD_ERR_PARAM;
    string body;
    AppendJsonField(body, JsonStringField("session_id", SessionId));
    AppendJsonField(body, JsonUIntField("sequence", Sequence));
    if (ChallengeId && ChallengeId[0]) {
        AppendJsonField(body, JsonStringField("challenge_id", ChallengeId));
        AppendJsonField(body, JsonStringField("challenge_response", ChallengeResponse));
    }
    body = "{" + body + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/session/heartbeat");
    return JsonRequest(L"POST", url.c_str(), AccessToken, body, false, ResponseOut, ResponseLength);
}

int EgCloudSessionScanTasks(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                            char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AccessToken || !AccessToken[0] || !SessionId || !SessionId[0]) return EG_CLOUD_ERR_PARAM;
    wstring url = JoinUrl(BaseUrl, L"/v1/session/scan-tasks?session_id=");
    url += WideFromUtf8(UrlEncode(SessionId));
    return JsonRequest(L"GET", url.c_str(), AccessToken, string(), true, ResponseOut, ResponseLength);
}

int EgCloudSessionChallengeResponse(const char *Nonce, const char *SessionId,
                                    unsigned long long Sequence,
                                    char *OutHex, unsigned int OutHexSize) {
    char num[32];
    if (!Nonce || !SessionId || !OutHex || OutHexSize < EG_CLOUD_CHALLENGE_RESPONSE_HEX_LEN)
        return EG_CLOUD_ERR_PARAM;
    snprintf(num, sizeof(num), "%llu", Sequence);
    string input = string(Nonce) + "|" + SessionId + "|" + num;
    string hex = Sha256HexString(input);
    if (hex.size() != 64) return EG_CLOUD_ERR_CRYPTO;
    memcpy(OutHex, hex.c_str(), 65);
    return EG_CLOUD_OK;
}

#include "diagnostics.inl"

int EgCloudGetVerdict(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                      char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AccessToken || !AccessToken[0]) return EG_CLOUD_ERR_PARAM;
    wstring url = JoinUrl(BaseUrl, L"/v1/verdict");
    if (SessionId && SessionId[0]) {
        url += L"?session_id=";
        url += WideFromUtf8(UrlEncode(SessionId));
    }
    return JsonRequest(L"GET", url.c_str(), AccessToken, string(), true, ResponseOut, ResponseLength);
}

int EgCloudAdminBan(const wchar_t *BaseUrl, const char *AdminToken,
                    const char *PlayerId, const char *Reason,
                    const char *const *EvidenceIds, unsigned int EvidenceIdCount,
                    unsigned long long DurationMs, const char *HwidHash,
                    char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AdminToken || !AdminToken[0]) return EG_CLOUD_ERR_AUTH;
    if ((!PlayerId || !PlayerId[0]) && (!HwidHash || !HwidHash[0])) return EG_CLOUD_ERR_PARAM;
    string body;
    if (PlayerId && PlayerId[0]) AppendJsonField(body, JsonStringField("player_id", PlayerId));
    if (HwidHash && HwidHash[0]) AppendJsonField(body, JsonStringField("hwid_hash", HwidHash));
    if (Reason && Reason[0]) AppendJsonField(body, JsonStringField("reason", Reason));
    if (EvidenceIds && EvidenceIdCount > 0) {
        string list = "\"evidence_ids\":[";
        for (unsigned int i = 0; i < EvidenceIdCount; i++) {
            if (i) list += ",";
            list += JsonQuoteUtf8(string(EvidenceIds[i] ? EvidenceIds[i] : ""));
        }
        list += "]";
        AppendJsonField(body, list);
    }
    if (DurationMs > 0) AppendJsonField(body, JsonUIntField("duration_ms", DurationMs));
    body = "{" + body + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/admin/ban");
    return JsonRequest(L"POST", url.c_str(), AdminToken, body, true, ResponseOut, ResponseLength);
}

int EgCloudAdminUnban(const wchar_t *BaseUrl, const char *AdminToken,
                      const char *PlayerId, const char *HwidHash,
                      char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AdminToken || !AdminToken[0]) return EG_CLOUD_ERR_AUTH;
    if ((!PlayerId || !PlayerId[0]) && (!HwidHash || !HwidHash[0])) return EG_CLOUD_ERR_PARAM;
    string body;
    if (PlayerId && PlayerId[0]) AppendJsonField(body, JsonStringField("player_id", PlayerId));
    if (HwidHash && HwidHash[0]) AppendJsonField(body, JsonStringField("hwid_hash", HwidHash));
    body = "{" + body + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/admin/unban");
    return JsonRequest(L"POST", url.c_str(), AdminToken, body, true, ResponseOut, ResponseLength);
}

int EgCloudAdminHwidBanQuery(const wchar_t *BaseUrl, const char *AdminToken, const char *HwidHash,
                             char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AdminToken || !AdminToken[0] || !HwidHash || !HwidHash[0]) return EG_CLOUD_ERR_PARAM;
    wstring url = JoinUrl(BaseUrl, L"/v1/admin/hwid-ban?hash=");
    url += WideFromUtf8(UrlEncode(HwidHash));
    return JsonRequest(L"GET", url.c_str(), AdminToken, string(), true, ResponseOut, ResponseLength);
}

int EgCloudAdminScanTask(const wchar_t *BaseUrl, const char *AdminToken, const char *SessionId,
                         const char *Kind, const char *ParametersJson,
                         unsigned long long TtlMs,
                         char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AdminToken || !AdminToken[0]) return EG_CLOUD_ERR_AUTH;
    if (!SessionId || !SessionId[0] || !Kind || !Kind[0]) return EG_CLOUD_ERR_PARAM;
    string params = "{}";
    if (ParametersJson && ParametersJson[0]) {
        cJSON *parsed = cJSON_Parse(ParametersJson);
        if (!parsed || !cJSON_IsObject(parsed)) {
            if (parsed) cJSON_Delete(parsed);
            return EG_CLOUD_ERR_FORMAT;
        }
        cJSON_Delete(parsed);
        params = ParametersJson;
    }
    string body;
    AppendJsonField(body, JsonStringField("session_id", SessionId));
    AppendJsonField(body, JsonStringField("kind", Kind));
    {
        string field = "\"parameters\":";
        field += params;
        AppendJsonField(body, field);
    }
    if (TtlMs > 0) AppendJsonField(body, JsonUIntField("ttl_ms", TtlMs));
    body = "{" + body + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/admin/scan-task");
    /* Single attempt: enqueue is not idempotent. */
    return JsonRequest(L"POST", url.c_str(), AdminToken, body, false, ResponseOut, ResponseLength);
}

static bool EqualsIgnoreCaseAscii(const string &a, const string &b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

int EgCloudVerifyClientVersion(const char *ResponseJson, char **VersionJsonOut,
                               unsigned int *VersionLength) {
    cJSON *root = NULL;
    cJSON *version = NULL;
    int rc = EG_CLOUD_ERR_FORMAT;
    if (VersionJsonOut) *VersionJsonOut = NULL;
    if (VersionLength) *VersionLength = 0;
    if (!ResponseJson || !VersionJsonOut || !VersionLength) return EG_CLOUD_ERR_PARAM;
    root = cJSON_Parse(ResponseJson);
    if (!root) return EG_CLOUD_ERR_FORMAT;
    {
        cJSON *signedItem = cJSON_GetObjectItemCaseSensitive(root, "signed_payload");
        cJSON *sigItem = cJSON_GetObjectItemCaseSensitive(root, "signature");
        vector<unsigned char> payload, sig;
        if (!cJSON_IsString(signedItem) || !cJSON_IsString(sigItem)) goto cleanup;
        if (!Base64Decode(signedItem->valuestring, payload) || !Base64Decode(sigItem->valuestring, sig) ||
            payload.empty() || sig.empty()) goto cleanup;
        rc = VerifyPolicySignature(payload.data(), (ULONG)payload.size(), sig.data(), (ULONG)sig.size());
        if (rc != EG_CLOUD_OK) goto cleanup;
        {
            static const char prefix[] = "EACGUARD-CLIENT-VERSION-V1\n";
            const size_t prefixLen = strlen(prefix);
            if (payload.size() <= prefixLen || memcmp(payload.data(), prefix, prefixLen) != 0) {
                rc = EG_CLOUD_ERR_VERIFY;
                goto cleanup;
            }
            string versionJson((const char *)payload.data() + prefixLen, payload.size() - prefixLen);
            version = cJSON_ParseWithLength(versionJson.c_str(), versionJson.size());
            if (!version) { rc = EG_CLOUD_ERR_FORMAT; goto cleanup; }
            {
                cJSON *latest = cJSON_GetObjectItemCaseSensitive(version, "latest");
                cJSON *minimum = cJSON_GetObjectItemCaseSensitive(version, "minimum");
                cJSON *sha = cJSON_GetObjectItemCaseSensitive(version, "sha256");
                cJSON *issued = cJSON_GetObjectItemCaseSensitive(version, "issued_at_ms");
                cJSON *expires = cJSON_GetObjectItemCaseSensitive(version, "expires_at_ms");
                unsigned long long now = NowUnixMs();
                unsigned long long issuedAt, expiresAt;
                if (!cJSON_IsString(latest) || !cJSON_IsString(minimum) || !cJSON_IsString(sha) ||
                    !cJSON_IsNumber(issued) || !cJSON_IsNumber(expires)) { rc = EG_CLOUD_ERR_FORMAT; goto cleanup; }
                issuedAt = (unsigned long long)issued->valuedouble;
                expiresAt = (unsigned long long)expires->valuedouble;
                if (expiresAt <= issuedAt || expiresAt + 300000ULL < now || issuedAt > now + 300000ULL) {
                    rc = EG_CLOUD_ERR_VERIFY;
                    goto cleanup;
                }
            }
            {
                char *copy = (char *)malloc(versionJson.size() + 1);
                if (!copy) { rc = EG_CLOUD_ERR_MEMORY; goto cleanup; }
                memcpy(copy, versionJson.data(), versionJson.size());
                copy[versionJson.size()] = 0;
                *VersionJsonOut = copy;
                *VersionLength = (unsigned int)versionJson.size();
                rc = EG_CLOUD_OK;
            }
        }
    }
cleanup:
    if (version) cJSON_Delete(version);
    if (root) cJSON_Delete(root);
    return rc;
}

int EgCloudFetchClientVersion(const wchar_t *BaseUrl, const char *ClientVersion,
                              char **VersionJsonOut, unsigned int *VersionLength) {
    string response;
    if (!VersionJsonOut || !VersionLength) return EG_CLOUD_ERR_PARAM;
    *VersionJsonOut = NULL;
    *VersionLength = 0;
    if (!BaseUrl) return EG_CLOUD_ERR_PARAM;
    wstring url = JoinUrl(BaseUrl, L"/v1/client/version");
    if (ClientVersion && ClientVersion[0]) {
        url += L"?client_version=";
        url += WideFromUtf8(UrlEncode(ClientVersion));
    }
    int rc = HttpRequestRetry(L"GET", url.c_str(), NULL, 0, NULL, NULL, response);
    if (rc != EG_CLOUD_OK) return rc;
    return EgCloudVerifyClientVersion(response.c_str(), VersionJsonOut, VersionLength);
}

int EgCloudAttestChallenge(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                           char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AccessToken || !AccessToken[0] || !SessionId || !SessionId[0]) return EG_CLOUD_ERR_PARAM;
    string body = "{" + JsonStringField("session_id", SessionId) + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/attest/challenge");
    return JsonRequest(L"POST", url.c_str(), AccessToken, body, false, ResponseOut, ResponseLength);
}

int EgCloudAttestSubmit(const wchar_t *BaseUrl, const char *AccessToken,
                        const char *SessionId, const char *ChallengeId,
                        const char *AkPublicKeyPem, const char *SignatureBase64,
                        const char *SignatureAlgorithm, const char *PcrDigestHex,
                        char **ResponseOut, unsigned int *ResponseLength) {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AccessToken || !AccessToken[0]) return EG_CLOUD_ERR_AUTH;
    if (!SessionId || !ChallengeId || !AkPublicKeyPem || !SignatureBase64 ||
        !SignatureAlgorithm || !PcrDigestHex) return EG_CLOUD_ERR_PARAM;
    string body;
    AppendJsonField(body, JsonStringField("session_id", SessionId));
    AppendJsonField(body, JsonStringField("challenge_id", ChallengeId));
    AppendJsonField(body, JsonStringField("ak_public_key_pem", AkPublicKeyPem));
    AppendJsonField(body, JsonStringField("signature", SignatureBase64));
    AppendJsonField(body, JsonStringField("signature_algorithm", SignatureAlgorithm));
    AppendJsonField(body, JsonStringField("pcr_digest", PcrDigestHex));
    body = "{" + body + "}";
    wstring url = JoinUrl(BaseUrl, L"/v1/attest/tpm");
    return JsonRequest(L"POST", url.c_str(), AccessToken, body, false, ResponseOut, ResponseLength);
}

int EgCloudVerifyEvidenceAck(const char *ResponseJson, const char *ExpectedEvidenceSha256,
                             char **AckJsonOut, unsigned int *AckLength) {
    cJSON *root = NULL;
    cJSON *fields = NULL;
    string ackJson;
    int rc = EG_CLOUD_ERR_FORMAT;
    if (AckJsonOut) *AckJsonOut = NULL;
    if (AckLength) *AckLength = 0;
    if (!ResponseJson || !AckJsonOut || !AckLength) return EG_CLOUD_ERR_PARAM;
    root = cJSON_Parse(ResponseJson);
    if (!root) return EG_CLOUD_ERR_FORMAT;
    {
        cJSON *ack = cJSON_GetObjectItemCaseSensitive(root, "ack");
        if (!ack || !cJSON_IsObject(ack)) {
            cJSON *fp = cJSON_GetObjectItemCaseSensitive(root, "signed_payload");
            cJSON *sg = cJSON_GetObjectItemCaseSensitive(root, "signature");
            if (fp && sg) ack = root;
            else ack = NULL;
        }
        if (!ack) goto cleanup;
        {
            cJSON *signedItem = cJSON_GetObjectItemCaseSensitive(ack, "signed_payload");
            cJSON *sigItem = cJSON_GetObjectItemCaseSensitive(ack, "signature");
            vector<unsigned char> payload, sig;
            static const char prefix[] = "EACGUARD-EVIDENCE-ACK-V1\n";
            const size_t prefixLen = strlen(prefix);
            if (!cJSON_IsString(signedItem) || !cJSON_IsString(sigItem)) goto cleanup;
            if (!Base64Decode(signedItem->valuestring, payload) || !Base64Decode(sigItem->valuestring, sig) ||
                payload.empty() || sig.empty()) goto cleanup;
            rc = VerifyPolicySignature(payload.data(), (ULONG)payload.size(), sig.data(), (ULONG)sig.size());
            if (rc != EG_CLOUD_OK) goto cleanup;
            if (payload.size() <= prefixLen || memcmp(payload.data(), prefix, prefixLen) != 0) {
                rc = EG_CLOUD_ERR_VERIFY;
                goto cleanup;
            }
            ackJson.assign((const char *)payload.data() + prefixLen, payload.size() - prefixLen);
            fields = cJSON_ParseWithLength(ackJson.c_str(), ackJson.size());
            if (!fields) { rc = EG_CLOUD_ERR_FORMAT; goto cleanup; }
            {
                cJSON *evidenceSha = cJSON_GetObjectItemCaseSensitive(fields, "evidence_sha256");
                cJSON *ackId = cJSON_GetObjectItemCaseSensitive(fields, "ack_id");
                cJSON *receivedAt = cJSON_GetObjectItemCaseSensitive(fields, "received_at_ms");
                if (!cJSON_IsString(evidenceSha) || !cJSON_IsString(ackId) || !cJSON_IsNumber(receivedAt)) {
                    rc = EG_CLOUD_ERR_FORMAT;
                    goto cleanup;
                }
                if (ExpectedEvidenceSha256 && ExpectedEvidenceSha256[0] &&
                    !EqualsIgnoreCaseAscii(string(evidenceSha->valuestring), string(ExpectedEvidenceSha256))) {
                    rc = EG_CLOUD_ERR_VERIFY;
                    goto cleanup;
                }
            }
            {
                char *copy = (char *)malloc(ackJson.size() + 1);
                if (!copy) { rc = EG_CLOUD_ERR_MEMORY; goto cleanup; }
                memcpy(copy, ackJson.data(), ackJson.size());
                copy[ackJson.size()] = 0;
                *AckJsonOut = copy;
                *AckLength = (unsigned int)ackJson.size();
                rc = EG_CLOUD_OK;
            }
        }
    }
cleanup:
    if (fields) cJSON_Delete(fields);
    if (root) cJSON_Delete(root);
    return rc;
}

static int GetAckView(const wchar_t *BaseUrl, const char *AuthToken, const char *AckId,
                      bool includeCatalog, char **ResponseOut, unsigned int *ResponseLength) try {
    if (!ResponseOut || !ResponseLength) return EG_CLOUD_ERR_PARAM;
    *ResponseOut = NULL;
    *ResponseLength = 0;
    if (!BaseUrl || !AuthToken || !AuthToken[0] || !AckId || !AckId[0]) return EG_CLOUD_ERR_PARAM;
    wstring url = JoinUrl(BaseUrl, L"/v1/evidence/ack?id=");
    url += WideFromUtf8(UrlEncode(AckId));
    if (includeCatalog) url += L"&catalog=1";
    return JsonRequest(L"GET", url.c_str(), AuthToken, string(), true, ResponseOut, ResponseLength);
} catch (const std::bad_alloc&) {
    return EG_CLOUD_ERR_MEMORY;
} catch (const std::length_error&) {
    return EG_CLOUD_ERR_FORMAT;
}

int EgCloudGetEvidenceAck(const wchar_t *BaseUrl, const char *AuthToken, const char *AckId,
                          char **ResponseOut, unsigned int *ResponseLength) {
    return GetAckView(BaseUrl, AuthToken, AckId, false, ResponseOut, ResponseLength);
}

int EgCloudGetFeatureCoverage(const wchar_t *BaseUrl, const char *AuthToken, const char *AckId,
                              char **ResponseOut, unsigned int *ResponseLength) {
    return GetAckView(BaseUrl, AuthToken, AckId, true, ResponseOut, ResponseLength);
}

int EgCloudSha256Hex(const void *Data, unsigned int Length, char *OutHex, unsigned int OutHexSize) {
    unsigned char hash[32];
    string hex;
    int rc;
    if (!Data || !OutHex || OutHexSize < 65 || Length == 0) return EG_CLOUD_ERR_PARAM;
    rc = Sha256(Data, Length, hash);
    if (rc != EG_CLOUD_OK) return rc;
    hex = BytesToHexLower(hash, sizeof(hash));
    if (hex.size() != 64) return EG_CLOUD_ERR_CRYPTO;
    memcpy(OutHex, hex.c_str(), 65);
    return EG_CLOUD_OK;
}

#include "moderation.inl"
#include "operations.inl"
#include "relations.inl"
#include "gameplay.inl"

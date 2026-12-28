// Optional in-process TPM 2.0 quote. Only a provisioned persistent RSA AK
// and its public certificate chain are accepted. The CLI entry and key
// creation path in tpm_quote.cpp are excluded from this translation unit.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#define EG13_TPM_LIBRARY
#include "../tools/tpm_quote.cpp"
#undef EG13_TPM_LIBRARY
#include <wincrypt.h>
#include "game_session.hpp"
#include "../tools/receipt.hpp"
#pragma comment(lib,"crypt32.lib")

namespace eg13 {
namespace {
using std::string;
using std::wstring;
using collect::Field;
using collect::Text;
using Cert = std::unique_ptr<const CERT_CONTEXT,decltype(&CertFreeCertificateContext)>;

struct Ak {
    Cert leaf{nullptr,&CertFreeCertificateContext};
    string pem, publicPem, fingerprint, certFingerprint;
};

bool persistentHandle(const wstring& text,uint32_t& handle) {
    const bool prefix=text.compare(0,2,L"0x")==0 || text.compare(0,2,L"0X")==0;
    const wstring digits=text.substr(prefix ? 2 : 0);
    const bool hex=digits.size()==8;
    if ((!hex && (prefix || digits.size()!=10)) ||
        digits.find_first_not_of(hex ? L"0123456789abcdefABCDEF" : L"0123456789")!=wstring::npos)
        return false;
    const auto value=std::wcstoull(digits.c_str(),nullptr,hex ? 16 : 10);
    if ((value>>24)!=0x81) return false;
    handle=static_cast<uint32_t>(value);
    return true;
}

// Parse only a leaf-first PEM certificate chain. Reject unrelated data, key
// blocks, invalid dates and unrelated issuers before constructing a request.
// The server independently checks its own configured trust roots.
bool certificates(const string& input,Ak& ak) {
    static constexpr char begin[]="-----BEGIN CERTIFICATE-----";
    static constexpr char end[]="-----END CERTIFICATE-----";
    if (input.empty() || input.size()>65536 || input.find('\0')!=string::npos) return false;
    std::vector<Cert> chain;
    size_t pos=0;
    while ((pos=input.find_first_not_of(" \t\r\n",pos))!=string::npos) {
        if (chain.size()>=32 || input.compare(pos,sizeof(begin)-1,begin)!=0) return false;
        pos+=sizeof(begin)-1;
        const size_t finish=input.find(end,pos);
        if (finish==string::npos) return false;
        string payload=input.substr(pos,finish-pos);
        payload.erase(std::remove_if(payload.begin(),payload.end(),[](char c) {
            return c==' ' || c=='\n' || c=='\r' || c=='\t';
        }),payload.end());
        if (payload.empty() || payload.size()%4) return false;
        DWORD size=32768;
        std::vector<uint8_t> der(size);
        if (!CryptStringToBinaryA(payload.data(),static_cast<DWORD>(payload.size()),
            CRYPT_STRING_BASE64|CRYPT_STRING_STRICT,der.data(),&size,nullptr,nullptr) || size<100) return false;
        der.resize(size);
        if (Base64Encode(der)!=payload) return false;
        Cert cert(CertCreateCertificateContext(X509_ASN_ENCODING,der.data(),size),&CertFreeCertificateContext);
        if (!cert || !cert->pCertInfo || cert->cbCertEncoded!=size ||
            CertVerifyTimeValidity(nullptr,cert->pCertInfo)!=0) return false;
        if (!chain.empty()) {
            DWORD flags=CERT_STORE_SIGNATURE_FLAG;
            if (!CertVerifySubjectCertificateContext(chain.back().get(),cert.get(),&flags) || flags) return false;
        } else {
            std::vector<uint8_t> spki(8192), digest;
            DWORD n=static_cast<DWORD>(spki.size());
            if (!CryptEncodeObjectEx(X509_ASN_ENCODING,X509_PUBLIC_KEY_INFO,
                &cert->pCertInfo->SubjectPublicKeyInfo,0,nullptr,spki.data(),&n)) return false;
            spki.resize(n);
            ak.publicPem=WrapPem("PUBLIC KEY",spki);
            if (!Sha256(spki,digest)) return false;
            ak.fingerprint=HexEncode(digest);
            if (!Sha256(der,digest)) return false;
            ak.certFingerprint=HexEncode(digest);
        }
        chain.push_back(std::move(cert));
        ak.pem+=WrapPem("CERTIFICATE",der);
        pos=finish+sizeof(end)-1;
    }
    if (chain.empty() || ak.pem.size()>65536) return false;
    ak.leaf=std::move(chain.front());
    return true;
}

bool readConfig(Options& opts,Ak& ak) {
    wchar_t handle[32]{};
    DWORD n=GetEnvironmentVariableW(L"EG_GAME_AK_HANDLE",handle,_countof(handle));
    if (!n || n>=_countof(handle) || !persistentHandle(handle,opts.persistentAk)) return false;
    opts.hasPersistentAk=true;
    std::vector<wchar_t> path(32768);
    n=GetEnvironmentVariableW(L"EG_GAME_AK_CERT",path.data(),static_cast<DWORD>(path.size()));
    if (!n || n>=path.size() || wcsncmp(path.data(),L"\\\\",2)==0 || wcsncmp(path.data(),L"//",2)==0)
        return false;
    HANDLE raw=CreateFileW(path.data(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL|FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
    if (raw==INVALID_HANDLE_VALUE) return false;
    std::unique_ptr<void,decltype(&CloseHandle)> file(raw,&CloseHandle);
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileType(raw)!=FILE_TYPE_DISK || !GetFileInformationByHandle(raw,&info) ||
        (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) ||
        info.nFileSizeHigh || !info.nFileSizeLow || info.nFileSizeLow>65536) return false;
    string input(info.nFileSizeLow,'\0');
    DWORD bytes=0;
    const bool ok=ReadFile(raw,input.data(),info.nFileSizeLow,&bytes,nullptr) &&
        bytes==info.nFileSizeLow && certificates(input,ak);
    SecureZeroMemory(input.data(),input.size());
    return ok;
}

bool equals(cJSON* doc,const char* key,const string& expected) {
    const char* value=Text(doc,key);
    return value && value==expected;
}
uint64_t utcMs() {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    return (((static_cast<uint64_t>(ft.dwHighDateTime)<<32)|ft.dwLowDateTime)-116444736000000000ULL)/10000;
}
bool challenge(cJSON* doc,const string& sid,uint64_t now,Options& opts,uint64_t& expires) {
    auto* issued=Field(doc,"challenge");
    auto* format=Field(Field(doc,"formats"),"tpm2_quote");
    auto* banks=Field(Field(format,"pcr_policy"),"required_banks");
    auto* bank=cJSON_GetArrayItem(banks,0);
    auto* selection=Field(bank,"indices");
    auto* expiry=Field(issued,"expires_at_ms");
    const char* cid=Text(issued,"challenge_id");
    const char* nonce=Text(issued,"nonce");
    if (!cJSON_IsTrue(Field(doc,"ok")) || !equals(doc,"session_id",sid) ||
        !equals(issued,"purpose","attestation") || !cid || strncmp(cid,"att_",4)!=0 ||
        !collect::Hex(cid+4,24) || !collect::Hex(nonce,64) ||
        !cJSON_IsNumber(expiry) || !(expiry->valuedouble>static_cast<double>(now) &&
        expiry->valuedouble<=9007199254740991.0) ||
        !equals(format,"request_format","tpm2_quote") || !equals(format,"extra_data_format","raw_nonce_bytes") ||
        !equals(format,"pcr_digest_hash","sha256") || !cJSON_IsArray(banks) || cJSON_GetArraySize(banks)!=1 ||
        !equals(bank,"algorithm","sha256") || !cJSON_IsArray(selection) ||
        cJSON_GetArraySize(selection)<1 || cJSON_GetArraySize(selection)>24) return false;
    expires=static_cast<uint64_t>(expiry->valuedouble);
    if (static_cast<double>(expires)!=expiry->valuedouble) return false;
    opts.pcrs.clear();
    for (auto* i=selection->child; i; i=i->next) {
        if (!cJSON_IsNumber(i) || i->valueint<0 || i->valueint>23 || i->valuedouble!=i->valueint ||
            (!opts.pcrs.empty() && i->valueint<=opts.pcrs.back())) return false;
        opts.pcrs.push_back(i->valueint);
    }
    opts.sessionId=sid;
    opts.challengeId=cid;
    opts.nonceHex=nonce;
    return true;
}

// ReadQuote checks the TPM nonce, selection and PCR digest. Confirm that the
// returned attestation was actually signed by the certificate's public key.
bool matchesAk(const Ak& ak,const QuoteResult& quote) {
    if (!ak.leaf || quote.akPem!=ak.publicPem || quote.attest.empty()) return false;
    Reader sig(quote.signature);
    const uint16_t alg=sig.U16("scheme");
    if ((alg!=kAlgRsapss && alg!=kAlgRsassa) || sig.U16("hash")!=kAlgSha256) return false;
    std::vector<uint8_t> signature,hash;
    if (!sig.Tpm2b(512,signature,"signature") || signature.size()<256 ||
        sig.Remaining()!=0 || !Sha256(quote.attest,hash)) return false;
    BCRYPT_KEY_HANDLE key=nullptr;
    if (!CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING,&ak.leaf->pCertInfo->SubjectPublicKeyInfo,
        0,nullptr,&key)) return false;
    BCRYPT_PSS_PADDING_INFO pss{BCRYPT_SHA256_ALGORITHM,32};
    BCRYPT_PKCS1_PADDING_INFO pkcs{BCRYPT_SHA256_ALGORITHM};
    const NTSTATUS status=BCryptVerifySignature(key,alg==kAlgRsapss ? static_cast<void*>(&pss) : &pkcs,
        hash.data(),static_cast<ULONG>(hash.size()),signature.data(),static_cast<ULONG>(signature.size()),
        alg==kAlgRsapss ? BCRYPT_PAD_PSS : BCRYPT_PAD_PKCS1);
    BCryptDestroyKey(key);
    return status>=0;
}

string submission(const Options& opts,const QuoteResult& q,const Ak& ak) {
    // Send only separate quote components (the server rejects an additional
    // combined quote), the selected PCR bank and its matching public chain.
    string json="{\"format\":\"tpm2_quote\",\"session_id\":\""+opts.sessionId+
        "\",\"challenge_id\":\""+opts.challengeId+"\",\"attest\":\""+Base64Encode(q.attest)+
        "\",\"signature\":\""+Base64Encode(q.signature)+"\",\"ak_public_key_pem\":\""+
        JsonEscape(q.akPem)+"\",\"ak_cert_pem\":\""+JsonEscape(ak.pem)+
        "\",\"pcr_values\":[{\"algorithm\":\"sha256\",\"values\":[";
    for (size_t i=0;i<opts.pcrs.size();++i) {
        if (i) json+=",";
        json+="{\"index\":"+std::to_string(opts.pcrs[i])+",\"value\":\""+HexEncode(q.pcrValues[i])+"\"}";
    }
    return json+"]}]}";
}

bool verified(cJSON* doc,const Options& opts,const QuoteResult& q,const Ak& ak) {
    auto* a=Field(doc,"attestation");
    return cJSON_IsTrue(Field(doc,"ok")) && cJSON_IsTrue(Field(doc,"verified")) &&
        cJSON_IsTrue(Field(doc,"hardware_verified")) && equals(doc,"format","tpm2_quote") &&
        equals(doc,"session_id",opts.sessionId) && cJSON_IsTrue(Field(a,"verified")) &&
        cJSON_IsTrue(Field(a,"hardware_verified")) && equals(a,"format","tpm2_quote") &&
        equals(a,"session_id",opts.sessionId) && equals(a,"challenge_id",opts.challengeId) &&
        equals(a,"extra_data",opts.nonceHex) && equals(a,"ak_cert_trust","trusted_root") &&
        equals(a,"ak_fingerprint",ak.fingerprint) && equals(a,"ak_cert_fingerprint",ak.certFingerprint) &&
        equals(a,"pcr_digest",HexEncode(q.quotedDigest)) && cJSON_IsTrue(Field(a,"pcr_values_verified")) &&
        cJSON_IsTrue(Field(Field(a,"pcr_policy"),"verified"));
}
} // namespace

bool attest(const wstring& base,const string& access,const string& sid) try {
    if (base.empty() || access.empty() || sid.size()!=37 || !collect::ValidSession(sid.c_str()) ||
        base.find(L'\0')!=wstring::npos || access.find('\0')!=string::npos) return false;
    Options opts;
    Ak ak;
    if (!readConfig(opts,ak)) return false;
    collect::Buffer<> reply;
    if (EgCloudAttestChallenge(base.c_str(),access.c_str(),sid.c_str(),&reply.data,&reply.size)!=EG_CLOUD_OK)
        return false;
    uint64_t expires=0;
    if (!challenge(collect::Parse(reply).get(),sid,utcMs(),opts,expires)) return false;
    reply.clear();
    QuoteResult q;
    if (ReadQuote(opts,q)!=0 || q.pcrValues.size()!=opts.pcrs.size() || !matchesAk(ak,q) ||
        utcMs()>=expires) return false;
    wstring url=base;
    while (!url.empty() && url.back()==L'/') url.pop_back();
    url+=L"/v1/attest/tpm";
    string body=submission(opts,q,ak);
    // Challenges are single use. The generic SDK JSON method does not retry.
    const int result=EgCloudRequestJson(L"POST",url.c_str(),access.c_str(),body.c_str(),
        &reply.data,&reply.size);
    SecureZeroMemory(body.data(),body.size());
    return result==EG_CLOUD_OK && verified(collect::Parse(reply).get(),opts,q,ak);
} catch (...) {
    return false;
}
} // namespace eg13

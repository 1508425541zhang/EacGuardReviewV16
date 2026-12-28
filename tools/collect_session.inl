// Production collect path and its standalone CLI parser. Keep the demo flow's
// login, challenge, task and policy handling independent of one-shot uploads.
#include "receipt.hpp"
namespace collect {

struct Credential {
    wchar_t wide[4097]{};
    char value[4097]{};
    ~Credential() {
        SecureZeroMemory(wide,sizeof(wide));
        SecureZeroMemory(value,sizeof(value));
    }
    bool load(const wchar_t* argument) {
        if (!argument) {
            SetLastError(ERROR_SUCCESS);
            DWORD n=GetEnvironmentVariableW(L"EG_CLOUD_TOKEN",wide,static_cast<DWORD>(_countof(wide)));
            if (!n) return GetLastError()==ERROR_ENVVAR_NOT_FOUND || GetLastError()==ERROR_SUCCESS;
            if (n>=_countof(wide)) return false;
            argument=wide;
        }
        if (!*argument) return false;
        for (size_t i=0; argument[i]; ++i) {
            if (i>=_countof(value)-1 || argument[i]<33 || argument[i]>126) return false;
            value[i]=static_cast<char>(argument[i]);
        }
        return true;
    }
};
} // namespace collect

static int DoCollect(const wchar_t* base,bool deep,bool targetDetails,const char* token,
                     const char* cohort,const wchar_t* outFile,const wchar_t* jsonFile,
                     bool compact,const char* session=nullptr,bool offline=false) try {
    using namespace collect;
    const bool saveJson=jsonFile && *jsonFile;
    const bool savePacket=outFile && *outFile;
    if (offline && (session || (!saveJson && !savePacket))) return 1;
    if (session && !Active(base,token,session)) {
        fwprintf(stderr,L"collect: player session unavailable\n");
        return 1;
    }
    EG_CLOUD_OPTIONS options{};
    options.BaseUrl=base;
    options.AuthToken=token;
    options.Cohort=cohort;
    options.SessionId=session;
    options.IncludeDeepScan=deep ? 1 : 0;
    options.IncludeTargetDetails=targetDetails ? 1 : 0;
    EG_LOCAL_CTX ctx{};
    if (!EgLocalOpen(&ctx,nullptr)) {
        fwprintf(stderr,L"cannot open %ls (error %lu). Is EacGuard.sys loaded?\n",EG_LOCAL_DEVICE_PATH,GetLastError());
        return 1;
    }
    std::unique_ptr<EG_LOCAL_CTX,decltype(&EgLocalClose)> device(&ctx,&EgLocalClose);
    Buffer<> json;
    int rc=(compact ? EgCloudCollectCompactEvidenceJson : EgCloudCollectEvidenceJson)(
        &ctx,&options,&json.data,&json.size);
    device.reset();
    wprintf(L"collect: evidence rc=%d bytes=%u\n",rc,json.size);
    if (rc==EG_CLOUD_ERR_LOCAL_STATUS) fwprintf(stderr,L"Local driver status unavailable\n");
    if (rc!=EG_CLOUD_OK || !json.data || !json.size) return 1;
    if (saveJson && !SaveFile(jsonFile,json.data,json.size)) {
        fwprintf(stderr,L"failed to write evidence file\n");
        return 1;
    }
    if (saveJson) wprintf(L"collect: evidence saved\n");
    if (offline && !savePacket) {
        wprintf(L"collect: offline, no upload\n");
        return 0;
    }
    Binding expected;
    if (!offline && !expected.prepare(json,session)) {
        fwprintf(stderr,L"collect: cannot bind local report\n");
        return 1;
    }
    Buffer<void> packet;
    rc=EgCloudSealEnvelope(json.data,json.size,&packet.data,&packet.size);
    json.clear();
    if (rc!=EG_CLOUD_OK || !packet.data || !packet.size) return 1;
    wprintf(L"collect: sealed=%u\n",packet.size);
    const bool saved=!savePacket || SaveFile(outFile,packet.data,packet.size);
    if (!saved) fwprintf(stderr,L"failed to write envelope file\n");
    else if (savePacket) wprintf(L"collect: envelope saved\n");
    if (offline) {
        wprintf(L"collect: offline, no upload\n");
        return saved ? 0 : 1;
    }
    const wchar_t* endpoint=compact ? L"/v1/telemetry?summary=counts" : L"/v1/telemetry";
    Buffer<> response;
    rc=EgCloudPostEnvelope(JoinUrl(base,endpoint).c_str(),packet.data,packet.size,
                          token,&response.data,&response.size);
    packet.clear();
    wprintf(L"collect: upload rc=%d response=%u\n",rc,response.size);
    const bool accepted=rc==EG_CLOUD_OK && Verify(response,expected,session!=nullptr);
    response.clear();
    if (!accepted) fwprintf(stderr,L"collect: upload not acknowledged by a matching signed receipt\n");
    Buffer<> policy;
    unsigned version=0;
    rc=EgCloudFetchPolicy(base,cohort,token,&policy.data,&policy.size,&version);
    const bool policyOk=rc==EG_CLOUD_OK && policy.data && policy.size;
    wprintf(L"collect: policy rc=%d version=%u length=%u\n",rc,version,policy.size);
    wprintf(L"collect: accepted=%d policy_ok=%d saved=%d\n",accepted,policyOk,saved);
    return accepted && policyOk && saved ? 0 : 1;
} catch (...) {
    fwprintf(stderr,L"collect: local processing failed\n");
    return 1;
}

static int CollectCommand(int argc,wchar_t** argv) try {
    const wchar_t* url=nullptr;
    const wchar_t* session=nullptr;
    const wchar_t* pin=nullptr;
    const wchar_t* cohort=nullptr;
    const wchar_t* token=nullptr;
    const wchar_t* out=nullptr;
    const wchar_t* json=nullptr;
    bool deep=false,target=true,compact=false,offline=false;
    for (int i=2; i<argc; ++i) {
        const wchar_t* arg=argv[i];
        if (_wcsicmp(arg,L"--deep")==0) deep=true;
        else if (_wcsicmp(arg,L"--no-target")==0) target=false;
        else if (_wcsicmp(arg,L"--compact")==0) compact=true;
        else if (_wcsicmp(arg,L"--offline")==0) offline=true;
        else {
            const wchar_t** dest=nullptr;
            if (_wcsicmp(arg,L"--url")==0) dest=&url;
            else if (_wcsicmp(arg,L"--token")==0) dest=&token;
            else if (_wcsicmp(arg,L"--session")==0) dest=&session;
            else if (_wcsicmp(arg,L"--cert-sha256")==0) dest=&pin;
            else if (_wcsicmp(arg,L"--cohort")==0) dest=&cohort;
            else if (_wcsicmp(arg,L"--out")==0) dest=&out;
            else if (_wcsicmp(arg,L"--json")==0) dest=&json;
            if (!dest || *dest || i+1>=argc || !*argv[i+1] || wcsncmp(argv[i+1],L"--",2)==0) {
                Usage();
                return 1;
            }
            *dest=argv[++i];
        }
    }
    if (!url) url=L"http://127.0.0.1:8765";
    if (offline && (session || pin || (!out && !json))) { Usage(); return 1; }
    if (!offline && (wcspbrk(url,L"@?#\\\r\n\t ") ||
        (_wcsnicmp(url,L"https://",8)!=0 && _wcsnicmp(url,L"http://",7)!=0))) return 1;
    collect::Credential credential;
    if (!offline && !credential.load(token)) return 1;
    const string sid=Utf8(session);
    const string group=cohort ? Utf8(cohort) : "dev";
    if (pin && (_wcsnicmp(url,L"https://",8)!=0 || wcslen(pin)!=64 ||
        wcsspn(pin,L"0123456789abcdefABCDEF")!=64 ||
        EgCloudSetServerCertSha256(Utf8(pin).c_str())!=EG_CLOUD_OK)) return 1;
    const int result=DoCollect(url,deep,target,credential.value[0] ? credential.value : nullptr,
                               group.c_str(),out,json,compact,session ? sid.c_str() : nullptr,offline);
    if (pin) EgCloudSetServerCertSha256(nullptr);
    return result;
} catch (...) {
    fwprintf(stderr,L"collect: invalid configuration\n");
    return 1;
}

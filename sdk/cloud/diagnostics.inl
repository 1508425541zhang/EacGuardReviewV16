// Shared implementation for the V8 C entry points. Only selected numeric
// groups and closed enums can enter the diagnostic plaintext.
namespace {
constexpr unsigned RuntimeGroups = EG_DIAG_PLATFORM | EG_DIAG_MEMORY;
constexpr unsigned AllGroups = RuntimeGroups | EG_DIAG_PERFORMANCE | EG_DIAG_RELIABILITY;
constexpr unsigned MaxDiagBytes = 16u * 1024u;

unsigned FloorBucket(unsigned long long n, unsigned limit) {
    unsigned result = 1;
    while (result < limit && result * 2u <= n) result *= 2u;
    return result;
}

bool BucketValid(unsigned n, unsigned limit) {
    return n && n <= limit && !(n & (n - 1u));
}

bool DiagnosticValid(const EG_CLOUD_DIAGNOSTICS& d) {
    if (d.Size != sizeof(d) || !d.Groups || (d.Groups & ~AllGroups)) return false;
    if ((d.Groups & EG_DIAG_PLATFORM) && (d.Architecture > EG_DIAG_ARCH_ARM64 ||
        !BucketValid(d.CpuBucket,256) || !BucketValid(d.RamGiBBucket,1024))) return false;
    if ((d.Groups & EG_DIAG_MEMORY) && (d.LoadPercent > 100 || d.LoadPercent % 10 ||
        (d.AvailableGiBBucket && !BucketValid(d.AvailableGiBBucket,1024)))) return false;
    if ((d.Groups & EG_DIAG_PERFORMANCE) &&
        (d.CollectionMs > 3600000 || d.UploadMs > 3600000 || d.QueueDepth > 1000000)) return false;
    if ((d.Groups & EG_DIAG_RELIABILITY) && (d.Successful > 1000000 || d.Failed > 1000000 ||
        d.Retries > 1000000 || d.LastErrorCode > 65535)) return false;
    return true;
}

struct DiagnosticPlain {
    char bytes[1024]{};
    unsigned length = 0;
    bool first = true;
    ~DiagnosticPlain() { SecureZeroMemory(bytes, sizeof(bytes)); }

    template<typename... Args> bool Append(const char* format, Args... args) {
        const int written = _snprintf_s(bytes + length, sizeof(bytes) - length, _TRUNCATE, format, args...);
        if (written < 0) return false;
        length += static_cast<unsigned>(written);
        return true;
    }
    const char* Separator() {
        if (!first) return ",";
        first = false;
        return "";
    }
    bool Encode(const EG_CLOUD_DIAGNOSTICS& d, const char* id) {
        static const char* const arch[] = {"other","x86","x64","arm","arm64"};
        if (!Append("{\"schema\":\"eacguard.diagnostics.v1\",\"request_id\":\"%s\","
                    "\"sent_at_ms\":%llu,\"groups\":{",id,NowUnixMs())) return false;
        if ((d.Groups & EG_DIAG_PLATFORM) &&
            !Append("%s\"platform\":{\"architecture\":\"%s\",\"cpu_bucket\":%u,\"ram_gib_bucket\":%u}",
                    Separator(),arch[d.Architecture],d.CpuBucket,d.RamGiBBucket)) return false;
        if ((d.Groups & EG_DIAG_MEMORY) &&
            !Append("%s\"memory\":{\"load_percent\":%u,\"available_gib_bucket\":%u}",
                    Separator(),d.LoadPercent,d.AvailableGiBBucket)) return false;
        if ((d.Groups & EG_DIAG_PERFORMANCE) &&
            !Append("%s\"performance\":{\"collection_ms\":%u,\"upload_ms\":%u,\"queue_depth\":%u}",
                    Separator(),d.CollectionMs,d.UploadMs,d.QueueDepth)) return false;
        if ((d.Groups & EG_DIAG_RELIABILITY) &&
            !Append("%s\"reliability\":{\"successful\":%u,\"failed\":%u,\"retries\":%u,\"last_error\":%u}",
                    Separator(),d.Successful,d.Failed,d.Retries,d.LastErrorCode)) return false;
        return Append("}}");
    }
};

bool ClearReply(char** out, unsigned* len) {
    if (out) *out = nullptr;
    if (len) *len = 0;
    return out && len;
}

bool ReportIdValid(const char* id) {
    return id && strnlen_s(id,33)==32 && strspn(id,"0123456789abcdef")==32;
}

// Fixed paths, no redirects, and one attempt for deletion. A retry of the
// upload reuses the exact same sealed report. No arbitrary JSON upload API.
int ScopedRequest(const wchar_t* base, const char* token, const wchar_t* endpoint,
                  char** out, unsigned* len, const void* body = nullptr, unsigned bytes = 0,
                  bool deleting = false) try {
    if (!ClearReply(out,len) || !base || !*base || wcspbrk(base,L"?#@\\\r\n") ||
        (!body && bytes)) return EG_CLOUD_ERR_PARAM;
    if (!token || !*token) return EG_CLOUD_ERR_AUTH;
    const wstring url = JoinUrl(base,endpoint);
    string response;
    const int rc = deleting ?
        HttpRequest(L"POST",url.c_str(),body,bytes,token,L"application/json",response,true) :
        HttpRequestRetry(body ? L"POST" : L"GET",url.c_str(),body,bytes,token,
                         body ? L"application/octet-stream" : nullptr,response,true);
    if (rc != EG_CLOUD_OK) return rc;
    return CopyResponseBytes(response,out,len);
} catch (const std::bad_alloc&) {
    return EG_CLOUD_ERR_MEMORY;
} catch (const std::length_error&) {
    return EG_CLOUD_ERR_FORMAT;
}

int ReadTaskView(const wchar_t* base, const char* token, const char* session, const char* task,
                 bool detail, char** out, unsigned* len) try {
    if (!ClearReply(out,len) || !session || !*session || strnlen_s(session,257)>256 ||
        (detail && (!task || !*task || strnlen_s(task,257)>256))) return EG_CLOUD_ERR_PARAM;
    wstring path = detail ? L"/v1/session/task-status?session_id=" : L"/v1/session/task-summary?session_id=";
    path += WideFromUtf8(UrlEncode(session));
    if (detail) path += L"&task_id=" + WideFromUtf8(UrlEncode(task));
    return ScopedRequest(base,token,path.c_str(),out,len);
} catch (const std::bad_alloc&) {
    return EG_CLOUD_ERR_MEMORY;
} catch (const std::length_error&) {
    return EG_CLOUD_ERR_FORMAT;
}
}

int EgCloudReadRuntimeDiagnostics(unsigned int groups, EG_CLOUD_DIAGNOSTICS* out) {
    if (!out) return EG_CLOUD_ERR_PARAM;
    *out = {};
    if (!groups || (groups & ~RuntimeGroups)) return EG_CLOUD_ERR_PARAM;
    EG_CLOUD_DIAGNOSTICS d{};
    d.Size = sizeof(d);
    d.Groups = groups;
    MEMORYSTATUSEX mem{};
    mem.dwLength=sizeof(mem);
    if (!GlobalMemoryStatusEx(&mem) || !mem.ullTotalPhys || mem.ullAvailPhys>mem.ullTotalPhys ||
        mem.dwMemoryLoad>100) return EG_CLOUD_ERR_LOCAL_METRICS;
    if (groups & EG_DIAG_PLATFORM) {
        SYSTEM_INFO info{};
        GetNativeSystemInfo(&info);
        if (!info.dwNumberOfProcessors) return EG_CLOUD_ERR_LOCAL_METRICS;
        switch (info.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_INTEL: d.Architecture=EG_DIAG_ARCH_X86; break;
        case PROCESSOR_ARCHITECTURE_AMD64: d.Architecture=EG_DIAG_ARCH_X64; break;
        case PROCESSOR_ARCHITECTURE_ARM: d.Architecture=EG_DIAG_ARCH_ARM; break;
        case PROCESSOR_ARCHITECTURE_ARM64: d.Architecture=EG_DIAG_ARCH_ARM64; break;
        default: d.Architecture=EG_DIAG_ARCH_OTHER; break;
        }
        d.CpuBucket = FloorBucket(info.dwNumberOfProcessors,256);
        d.RamGiBBucket = FloorBucket(mem.ullTotalPhys>>30,1024);
    }
    if (groups & EG_DIAG_MEMORY) {
        d.LoadPercent = (mem.dwMemoryLoad/10)*10;
        const auto available = mem.ullAvailPhys>>30;
        d.AvailableGiBBucket = available ? FloorBucket(available,1024) : 0;
    }
    *out=d;
    return EG_CLOUD_OK;
}

int EgCloudSealDiagnostics(const EG_CLOUD_DIAGNOSTICS* data, void** packet, unsigned* size) try {
    if (packet) *packet=nullptr;
    if (size) *size=0;
    if (!packet || !size || !data || data->Size!=sizeof(*data)) return EG_CLOUD_ERR_PARAM;
    const EG_CLOUD_DIAGNOSTICS d=*data;
    if (!DiagnosticValid(d)) return EG_CLOUD_ERR_PARAM;
    const auto id=RandomHex(16);
    if (id.size()!=32) return EG_CLOUD_ERR_CRYPTO;
    DiagnosticPlain plain;
    if (!plain.Encode(d,id.c_str())) return EG_CLOUD_ERR_FORMAT;
    return EgCloudSealEnvelope(plain.bytes,plain.length,packet,size);
} catch (const std::bad_alloc&) {
    return EG_CLOUD_ERR_MEMORY;
} catch (const std::length_error&) {
    return EG_CLOUD_ERR_FORMAT;
}

int EgCloudPostDiagnostics(const wchar_t* base, const char* token, const void* packet,
                           unsigned size, char** out, unsigned* len) {
    if (!ClearReply(out,len) || !packet || size<sizeof(EG_CLOUD_ENVELOPE_HEADER) || size>MaxDiagBytes)
        return EG_CLOUD_ERR_PARAM;
    EG_CLOUD_ENVELOPE_HEADER h{};
    memcpy(&h,packet,sizeof(h));
    if (h.Magic!=EG_CLOUD_ENVELOPE_MAGIC || h.Version!=EG_CLOUD_PROTOCOL_VERSION ||
        h.KeyId!=EG_CLOUD_UPLOAD_KEY_ID || h.Algorithm!=EG_CLOUD_ALGORITHM_RSA_OAEP_AES_256_GCM ||
        h.NonceLength!=12 || h.TagLength!=16 || !h.WrappedKeyLength || !h.CiphertextLength ||
        size!=sizeof(h)+28ull+h.WrappedKeyLength+h.CiphertextLength) return EG_CLOUD_ERR_FORMAT;
    return ScopedRequest(base,token,L"/v1/diagnostics",out,len,packet,size);
}

int EgCloudSendDiagnostics(const wchar_t* base, const char* token, const EG_CLOUD_DIAGNOSTICS* data,
                           char** out, unsigned* len) {
    if (!ClearReply(out,len) || !base || !*base) return EG_CLOUD_ERR_PARAM;
    if (!token || !*token) return EG_CLOUD_ERR_AUTH;
    void* packet=nullptr;
    unsigned size=0;
    const int rc=EgCloudSealDiagnostics(data,&packet,&size);
    if (rc!=EG_CLOUD_OK) return rc;
    std::unique_ptr<void,decltype(&EgCloudFree)> owner(packet,EgCloudFree);
    return EgCloudPostDiagnostics(base,token,packet,size,out,len);
}

int EgCloudGetFeatureCatalog(const wchar_t* base,const char* token,char** out,unsigned* len) {
    return ScopedRequest(base,token,L"/v1/features/catalog",out,len);
}
int EgCloudGetDiagnosticCatalog(const wchar_t* base,const char* token,char** out,unsigned* len) {
    return ScopedRequest(base,token,L"/v1/diagnostics/catalog",out,len);
}
int EgCloudGetDiagnosticReceipt(const wchar_t* base,const char* token,const char* id,char** out,unsigned* len) {
    if (!ClearReply(out,len) || !ReportIdValid(id)) return EG_CLOUD_ERR_PARAM;
    wchar_t path[96]{};
    if (swprintf_s(path,L"/v1/diagnostics/receipt?id=%hs",id)<0) return EG_CLOUD_ERR_PARAM;
    return ScopedRequest(base,token,path,out,len);
}
int EgCloudListDiagnosticReceipts(const wchar_t* base,const char* token,char** out,unsigned* len) {
    return ScopedRequest(base,token,L"/v1/diagnostics/receipts",out,len);
}
int EgCloudGetDiagnosticSummary(const wchar_t* base,const char* token,char** out,unsigned* len) {
    return ScopedRequest(base,token,L"/v1/diagnostics/summary",out,len);
}
int EgCloudDeleteDiagnostics(const wchar_t* base,const char* token,const char* id,char** out,unsigned* len) {
    if (!ClearReply(out,len) || !ReportIdValid(id)) return EG_CLOUD_ERR_PARAM;
    char body[64]{};
    const int n=sprintf_s(body,"{\"report_id\":\"%s\"}",id);
    if (n<=0) return EG_CLOUD_ERR_PARAM;
    return ScopedRequest(base,token,L"/v1/diagnostics/delete",out,len,body,static_cast<unsigned>(n),true);
}
int EgCloudGetTaskSummary(const wchar_t* base,const char* token,const char* session,char** out,unsigned* len) {
    return ReadTaskView(base,token,session,nullptr,false,out,len);
}
int EgCloudGetTaskStatus(const wchar_t* base,const char* token,const char* session,const char* task,
                         char** out,unsigned* len) {
    return ReadTaskView(base,token,session,task,true,out,len);
}

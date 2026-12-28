#pragma once
#include <cstdio>
#include <memory>
#include <string>
#include "eac_guard_cloud_sdk.h"
#include "cJSON.h"

namespace collect {
using std::string;
template<class T = char> struct Buffer {
    T* data = nullptr;
    unsigned size = 0;
    Buffer() = default;
    Buffer(const Buffer&) = delete;
    Buffer& operator=(const Buffer&) = delete;
    void clear() {
        if (data) {
            if (size) SecureZeroMemory(data,size);
            EgCloudFree(data);
            data = nullptr;
            size = 0;
        }
    }
    ~Buffer() { clear(); }
};

using Document = std::unique_ptr<cJSON,decltype(&cJSON_Delete)>;
inline Document Parse(const Buffer<>& buffer) {
    Document doc(nullptr,&cJSON_Delete);
    if (!buffer.data || !buffer.size) return doc;
    const char* end = buffer.data + buffer.size;
    // cJSON represents strings as C strings. Reject embedded terminators even
    // when escaped, but allow an ordinary escaped backslash before "u0000".
    for (const char* p=buffer.data; p<end; ++p) {
        if (!*p) return doc;
        if (*p=='\\' && p+1<end) {
            if (end-p>=6 && memcmp(p,"\\u0000",6)==0) return doc;
            if (!*++p) return doc;
        }
    }
    const char* tail = nullptr;
    doc.reset(cJSON_ParseWithLengthOpts(buffer.data,buffer.size,&tail,0));
    if (!doc || !tail) return doc;
    while (tail<end && (*tail==' ' || *tail=='\r' || *tail=='\n' || *tail=='\t')) ++tail;
    if (tail!=end || !cJSON_IsObject(doc.get())) doc.reset();
    return doc;
}

// Ambiguous duplicate security fields are invalid even when values agree.
inline cJSON* Field(cJSON* obj,const char* key) {
    cJSON* found = nullptr;
    if (!cJSON_IsObject(obj)) return nullptr;
    for (cJSON* item=obj->child; item; item=item->next) {
        if (item->string && strcmp(item->string,key)==0) {
            if (found) return nullptr;
            found = item;
        }
    }
    return found;
}
inline const char* Text(cJSON* obj,const char* key) {
    const cJSON* v = Field(obj,key);
    return cJSON_IsString(v) && v->valuestring && *v->valuestring ? v->valuestring : nullptr;
}
inline bool Hex(const char* s,size_t n) {
    return s && strlen(s)==n && strspn(s,"0123456789abcdef")==n;
}
inline bool ValidSession(const char* s) {
    return s && strncmp(s,"sess_",5)==0 && Hex(s+5,32);
}
inline bool Active(const wchar_t* base,const char* token,const char* session) {
    if (!ValidSession(session) || !token || !*token) return false;
    Buffer<> summary;
    // Unlike polling, this authenticated view never consumes a queued task.
    if (EgCloudGetTaskSummary(base,token,session,&summary.data,&summary.size)!=EG_CLOUD_OK) return false;
    auto doc=Parse(summary);
    return cJSON_IsTrue(Field(doc.get(),"ok")) && cJSON_IsFalse(Field(doc.get(),"ended"));
}

struct Binding {
    string session, request;
    char hash[65]{};
    bool prepare(const Buffer<>& json,const char* expected) {
        auto doc=Parse(json);
        const char* sid=Text(doc.get(),"session_id");
        const char* rid=Text(doc.get(),"request_id");
        if (!Hex(rid,32) || !sid || (expected ? strcmp(sid,expected)!=0 : !Hex(sid,32))) return false;
        session=sid;
        request=rid;
        // Hash precisely the bytes that will be sealed, including compact data.
        return EgCloudSha256Hex(json.data,json.size,hash,sizeof(hash))==EG_CLOUD_OK && Hex(hash,64);
    }
};

inline unsigned Count(cJSON* summary,const char* name) {
    const cJSON* item=Field(summary,name);
    if (!cJSON_IsNumber(item) || !(item->valuedouble>=0 && item->valuedouble<=UINT_MAX)) return 0;
    return static_cast<unsigned>(item->valuedouble);
}

inline bool Verify(const Buffer<>& reply,const Binding& expected,bool bound,const char* expectedPlayer=nullptr) {
    auto doc=Parse(reply);
    cJSON* envelope=Field(doc.get(),"ack");
    if (!cJSON_IsTrue(Field(doc.get(),"accepted")) || !Text(envelope,"signed_payload") ||
        !Text(envelope,"signature")) return false;
    Buffer<> checked;
    const int rc=EgCloudVerifyEvidenceAck(reply.data,expected.hash,&checked.data,&checked.size);
    if (rc!=EG_CLOUD_OK) return false;
    auto signedDoc=Parse(checked);
    auto* fields=signedDoc.get();
    const char* sid=Text(fields,"session_id");
    const char* rid=Text(fields,"request_id");
    const char* hash=Text(fields,"evidence_sha256");
    if (!sid || expected.session!=sid || !rid || expected.request!=rid ||
        !hash || _stricmp(expected.hash,hash)!=0 || !Text(fields,"ack_id")) return false;
    const cJSON* timestamp=Field(fields,"received_at_ms");
    if (!cJSON_IsNumber(timestamp) || !(timestamp->valuedouble>0 && timestamp->valuedouble<=9007199254740991.0) ||
        timestamp->valuedouble!=static_cast<unsigned long long>(timestamp->valuedouble)) return false;
    const cJSON* player=Field(fields,"player_id");
    if (!Text(fields,"player_id") && (bound || !cJSON_IsNull(player))) return false;
    if (expectedPlayer && (!Text(fields,"player_id") || strcmp(expectedPlayer,Text(fields,"player_id")))) return false;
    // Only the signed payload supplies the actual binding. Reject inconsistent
    // plaintext mirrors to keep downstream views of the receipt unambiguous.
    for (const char* name : {"ack_id","session_id","request_id","evidence_sha256","player_id","received_at_ms"}) {
        const cJSON* outer=Field(envelope,name);
        const cJSON* inner=Field(fields,name);
        if (!outer || !inner || outer->type!=inner->type) return false;
        if (cJSON_IsString(inner) && strcmp(inner->valuestring,outer->valuestring)!=0) return false;
        if (cJSON_IsNumber(inner) && inner->valuedouble!=outer->valuedouble) return false;
    }
    cJSON* summary=Field(doc.get(),"feature_summary");
    if (!expectedPlayer && cJSON_IsObject(summary)) {
        wprintf(L"collect: sources ok=%u empty=%u failed=%u skipped=%u duplicate_rows=%u\n",
            Count(summary,"ok"),Count(summary,"empty"),Count(summary,"failed"),Count(summary,"skipped"),
            Count(summary,"duplicate_rows"));
    }
    return true;
}
}

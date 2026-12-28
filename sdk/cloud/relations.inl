// V11 session relations. Included after operations.inl in the SDK.
#include <charconv>

namespace {
struct RelationPlaintext {
    string json;
    ~RelationPlaintext() {
        if (!json.empty()) SecureZeroMemory(&json[0], json.size());
    }
};

template<typename T, size_t N>
bool AppendRelationArray(string& json, const T (&items)[N], T low, T high, bool increasing = false) {
    json += '[';
    T previous{};
    for (size_t i = 0; i < N; ++i) {
        const T value = items[i];
        if (value < low || value > high || (increasing && i && value <= previous)) return false;
        previous = value;
        if (i) json += ',';
        char digits[16];
        const auto result = std::to_chars(digits, digits + sizeof(digits), value);
        if (result.ec != std::errc{}) return false;
        json.append(digits, static_cast<size_t>(result.ptr - digits));
    }
    json += ']';
    return true;
}

bool AppendRelationPort(string& json, const EG_CLOUD_RELATION_PORT& port, unsigned senders) {
    const auto& w = port.Window;
    if (port.Mode > 2 || w.Candidate >= senders || w.Owner < -1 ||
        w.Owner >= static_cast<int>(senders) || w.Thread < 1000 || w.Thread > 7999 ||
        (w.Tail != 42 && w.Tail != 45 && w.Tail != 48)) return false;
    json += '{';
    KUInt(json, "mode", port.Mode);
    json += ",\"rx\":";
    if (!AppendRelationArray(json, port.Rx, -95, 95)) return false;
    json += ",\"window\":{\"times\":";
    if (!AppendRelationArray(json, w.Times, 0u, 39u, true)) return false;
    json += ",\"severity\":";
    if (!AppendRelationArray(json, w.Severity, 0u, 3u)) return false;
    json += ',';
    KUInt(json, "candidate", w.Candidate);
    json += ",\"owner\":";
    json += std::to_string(w.Owner);
    json += ',';
    KUInt(json, "thread", w.Thread);
    json += ',';
    KUInt(json, "tail", w.Tail);
    json += "}}";
    return true;
}

bool AppendRelationLayers(string& json, const EG_CLOUD_RELATIONS& input) {
    const unsigned roots = input.Layers[0].TxCount;
    if (roots < 3 || roots > 6 || input.Query >= roots) return false;
    unsigned senders = roots;
    json += '[';
    for (unsigned i = 0; i < input.LayerCount; ++i) {
        const auto& layer = input.Layers[i];
        const unsigned nodes = layer.NodeCount;
        if (layer.Dt < 1 || layer.Dt > 604800 || layer.TxCount != senders ||
            nodes < roots || nodes > 9 || (i + 1 == input.LayerCount && nodes != roots)) return false;
        if (i) json += ',';
        json += '{';
        KUInt(json, "dt", layer.Dt);
        json += ",\"tx\":[";
        for (unsigned t = 0; t < senders; ++t) {
            if (t) json += ',';
            if (!AppendRelationArray(json, layer.Tx[t], -120, 120)) return false;
        }
        json += "],\"nodes\":[";
        for (unsigned n = 0; n < nodes; ++n) {
            const auto& node = layer.Nodes[n];
            const unsigned ports = node.PortCount;
            if (!ports || ports > 2) return false;
            if (n) json += ',';
            json += '[';
            for (unsigned p = 0; p < ports; ++p) {
                if (p) json += ',';
                if (!AppendRelationPort(json, node.Ports[p], senders)) return false;
            }
            json += ']';
        }
        json += "]}";
        senders = nodes;
    }
    json += ']';
    return true;
}

int SealRelationSample(const char *session, const char *requestId, const EG_CLOUD_RELATIONS& input,
                       void **packet, unsigned *size) {
    if (!input.Layers || !input.LayerCount || input.LayerCount > 16) return EG_CLOUD_ERR_PARAM;
    RelationPlaintext plain;
    string& json = plain.json;
    // Bounds allow 9 rows, 18 ports and all windows per layer. Reserve once
    // so the plaintext can be cleared on every exit, including a bad row.
    json.reserve(2048u + 8192u * input.LayerCount);
    json = "{\"schema\":\"eacguard.labv9.v1\",";
    KStrUtf8(json, "session_id", session);
    json += ',';
    KStrUtf8(json, "request_id", requestId);
    json += ',';
    KUInt(json, "sent_at_ms", NowUnixMs());
    json += ',';
    KUInt(json, "query", input.Query);
    if (input.EpochSeconds) {
        if (input.EpochSeconds < 10000000u || input.EpochSeconds > 29999999u) return EG_CLOUD_ERR_PARAM;
        json += ',';
        KUInt(json, "epoch_sec", input.EpochSeconds);
    }
    json += ",\"layers\":";
    if (!AppendRelationLayers(json, input)) return EG_CLOUD_ERR_PARAM;
    json += '}';
    return EgCloudSealEnvelope(json.data(), static_cast<unsigned>(json.size()), packet, size);
}
}

int EgCloudSubmitRelations(const wchar_t *base, const char *token, const char *session, const char *requestId, const EG_CLOUD_RELATIONS *relations, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256) || !ReportIdValid(requestId) ||
            !relations || relations->Size != sizeof(*relations)) return EG_CLOUD_ERR_PARAM;
        const auto input = *relations;
        void *packet = nullptr;
        unsigned size = 0;
        const int sealed = SealRelationSample(session, requestId, input, &packet, &size);
        std::unique_ptr<void, decltype(&EgCloudFree)> owned(packet, EgCloudFree);
        if (sealed != EG_CLOUD_OK) return sealed;
        const wstring url = JoinUrl(base, L"/v1/session/relations");
        string reply;
        const int rc = HttpRequest(L"POST", url.c_str(), owned.get(), size, token,
                                   L"application/octet-stream", reply, true);
        return rc == EG_CLOUD_OK ? CopyResponseBytes(reply, out, len) : rc;
    });
}

int EgCloudGetRelations(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256)) return EG_CLOUD_ERR_PARAM;
        const wstring encoded = WideFromUtf8(UrlEncode(session));
        if (encoded.empty()) return EG_CLOUD_ERR_FORMAT;
        const wstring path = L"/v1/session/relations?session_id=" + encoded;
        return ScopedRequest(base, token, path.c_str(), out, len);
    });
}

int EgCloudDeleteRelations(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256)) return EG_CLOUD_ERR_PARAM;
        return PostModeration(base, token, L"/v1/session/relations/delete",
                              JsonStringField("session_id", session), out, len);
    });
}

int EgCloudAdminGetEngineStatus(const wchar_t *base, const char *token, char **out, unsigned int *len) {
    return ReadOpsView(base, token, L"/v1/admin/ops/engine", out, len);
}

// Explicit, caller-supplied game actions only. No input acquisition or timers.
namespace {
bool PlayTransitionValid(unsigned state, unsigned pressed, unsigned released,
                         unsigned previous, unsigned allowed, bool hasPrevious) {
    if ((state | pressed | released) & ~allowed) return false;
    const unsigned downOnly = pressed & ~released;
    const unsigned upOnly = released & ~pressed;
    if ((downOnly & ~state) || (upOnly & state)) return false;
    if (!hasPrevious) return true;
    if ((downOnly & previous) || (upOnly & ~previous)) return false;
    // Both edges occurred, but their order within a frame is unspecified.
    const unsigned both = pressed & released;
    const unsigned expected = (previous | pressed) & ~released;
    return ((state ^ expected) & ~both) == 0;
}

bool PlayDeltaValid(int value) {
    return value >= -32768 && value <= 32767;
}

int SealPlayInput(const char *session, const char *requestId, const EG_CLOUD_PLAY_BATCH& batch,
                  void **packet, unsigned *size) {
    const unsigned count = batch.FrameCount;
    const unsigned actions = batch.ActionCount;
    const auto sequence = batch.Sequence;
    if (!count || count > 25 || actions > 10 || !sequence || sequence > 9007199254740991ULL)
        return EG_CLOUD_ERR_PARAM;
    const unsigned allowed = (1u << actions) - 1u;
    struct Plaintext {
        string json;
        char row[256];
        ~Plaintext() {
            SecureZeroMemory(row, sizeof(row));
            if (!json.empty()) SecureZeroMemory(&json[0], json.size());
        }
    } plain{};
    string& json = plain.json;
    json.reserve(2048u + count * sizeof(plain.row));
    json = "{\"schema\":\"eacguard.play.v1\",";
    KStrUtf8(json, "session_id", session);
    json += ',';
    KStrUtf8(json, "request_id", requestId);
    json += ',';
    KUInt(json, "sent_at_ms", NowUnixMs());
    json += ',';
    KUInt(json, "sequence", sequence);
    json += ',';
    KUInt(json, "action_count", actions);
    json += ",\"hz\":25,\"frames\":[";
    unsigned previousMouse = 0, previousActions = 0;
    for (unsigned i = 0; i < count; ++i) {
        const auto f = batch.Frames[i];
        if (!PlayDeltaValid(f.Dx) || !PlayDeltaValid(f.Dy) || !PlayDeltaValid(f.Wheel) ||
            !PlayTransitionValid(f.Mouse, f.MousePressed, f.MouseReleased, previousMouse, 31u, i != 0) ||
            !PlayTransitionValid(f.Actions, f.ActionsPressed, f.ActionsReleased, previousActions, allowed, i != 0))
            return EG_CLOUD_ERR_PARAM;
        previousMouse = f.Mouse;
        previousActions = f.Actions;
        const int n = snprintf(plain.row, sizeof(plain.row),
            "{\"t\":%u,\"dx\":%d,\"dy\":%d,\"wheel\":%d,"
            "\"mouse\":%u,\"mouse_pressed\":%u,\"mouse_released\":%u,"
            "\"actions\":%u,\"actions_pressed\":%u,\"actions_released\":%u}",
            (i + 1u) * 40u, f.Dx, f.Dy, f.Wheel, f.Mouse, f.MousePressed, f.MouseReleased,
            f.Actions, f.ActionsPressed, f.ActionsReleased);
        if (n < 0 || static_cast<size_t>(n) >= sizeof(plain.row)) return EG_CLOUD_ERR_FORMAT;
        if (i) json += ',';
        json.append(plain.row, static_cast<size_t>(n));
    }
    json += "]}";
    return EgCloudSealEnvelope(json.data(), static_cast<unsigned>(json.size()), packet, size);
}
} // namespace

int EgCloudSubmitPlayInput(const wchar_t *base, const char *token, const char *session, const char *requestId, const EG_CLOUD_PLAY_BATCH *batch, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256) || !ReportIdValid(requestId) ||
            !batch || batch->Size != sizeof(*batch)) return EG_CLOUD_ERR_PARAM;
        void *packet = nullptr;
        unsigned size = 0;
        const int sealed = SealPlayInput(session, requestId, *batch, &packet, &size);
        std::unique_ptr<void, decltype(&EgCloudFree)> owned(packet, EgCloudFree);
        if (sealed != EG_CLOUD_OK) return sealed;
        const wstring url = JoinUrl(base, L"/v1/session/play-input");
        string reply;
        const int rc = HttpRequest(L"POST", url.c_str(), owned.get(), size, token,
                                   L"application/octet-stream", reply, true);
        return rc == EG_CLOUD_OK ? CopyResponseBytes(reply, out, len) : rc;
    });
}

int EgCloudGetPlayInput(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256)) return EG_CLOUD_ERR_PARAM;
        const wstring encoded = WideFromUtf8(UrlEncode(session));
        if (encoded.empty()) return EG_CLOUD_ERR_FORMAT;
        const wstring path = L"/v1/session/play-input?session_id=" + encoded;
        return ScopedRequest(base, token, path.c_str(), out, len);
    });
}

int EgCloudDeletePlayInput(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256)) return EG_CLOUD_ERR_PARAM;
        return PostModeration(base, token, L"/v1/session/play-input/delete",
                              JsonStringField("session_id", session), out, len);
    });
}

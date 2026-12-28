// Included once at the end of eac_guard_cloud_sdk.cpp.
namespace {
bool ModerationBaseValid(const wchar_t *base) {
    if (!base || !*base) return false;
    const size_t chars = wcsnlen_s(base, 2049);
    if (chars > 2048 || wcspbrk(base, L"?#@\\") ||
        (_wcsnicmp(base, L"https://", 8) && _wcsnicmp(base, L"http://", 7))) return false;
    for (size_t i = 0; i < chars; ++i) {
        if (base[i] <= 0x20 || (base[i] >= 0x7f && base[i] <= 0x9f)) return false;
    }
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwHostNameLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(base, static_cast<DWORD>(chars), 0, &parts) ||
        !parts.dwHostNameLength || !parts.lpszHostName || !parts.nPort) return false;
    // HttpRequest also enforces HTTPS outside its loopback test endpoints.
    return parts.nScheme == INTERNET_SCHEME_HTTP || parts.nScheme == INTERNET_SCHEME_HTTPS;
}

template<class Operation>
int ModerationRequest(const wchar_t *base, const char *token, char **out, unsigned *len,
                      Operation operation) noexcept {
    if (!ClearReply(out, len)) return EG_CLOUD_ERR_PARAM;
    try {
        if (!ModerationBaseValid(base)) return EG_CLOUD_ERR_PARAM;
        if (!token || !*token) return EG_CLOUD_ERR_AUTH;
        const size_t n = strnlen_s(token, 8193);
        if (n > 8192) return EG_CLOUD_ERR_PARAM;
        for (size_t i = 0; i < n; ++i) {
            const unsigned char c = static_cast<unsigned char>(token[i]);
            if (c < 0x21 || c > 0x7e) return EG_CLOUD_ERR_PARAM;
        }
        return operation();
    } catch (const std::bad_alloc&) {
        ClearReply(out, len);
        return EG_CLOUD_ERR_MEMORY;
    } catch (...) {
        ClearReply(out, len);
        return EG_CLOUD_ERR_FORMAT;
    }
}

// Match the service's UTF-16 length limits after strict UTF-8 validation.
// Each UTF-16 code unit requires at most three UTF-8 bytes.
bool ModerationIdValid(const char *text, unsigned limit) {
    if (!text || !*text || limit > 256) return false;
    const size_t maxBytes = 3u * limit;
    const size_t n = strnlen_s(text, maxBytes + 1);
    if (n > maxBytes) return false;
    wchar_t chars[256];
    const int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text,
        static_cast<int>(n), chars, static_cast<int>(limit));
    if (written <= 0) return false;
    for (int i = 0; i < written; ++i) {
        if (chars[i] < 0x20 || (chars[i] >= 0x7f && chars[i] <= 0x9f)) return false;
    }
    return true;
}

bool ActionIdValid(const char *id) {
    return id && strnlen_s(id, 29) == 28 && !memcmp(id, "act_", 4) &&
           strspn(id + 4, "0123456789abcdef") == 24;
}

bool ReasonCodeValid(const char *reason) {
    if (!reason) return false;
    const size_t n = strnlen_s(reason, 49);
    return n >= 2 && n <= 48 && strspn(reason, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == n;
}

bool ModerationScopeValid(const char *kind, const char *scope) {
    if (!kind || strnlen_s(kind, 16) == 16 || (scope && strnlen_s(scope, 20) == 20)) return false;
    if (!strcmp(kind, "restrict")) {
        return scope && (!strcmp(scope, "new_sessions") || !strcmp(scope, "task_delivery") ||
                         !strcmp(scope, "evidence_upload"));
    }
    if (!strcmp(kind, "require_feature")) {
        return scope && (!strcmp(scope, "heartbeat_challenge") || !strcmp(scope, "bound_session") ||
                         !strcmp(scope, "versioned_reports"));
    }
    return !scope && (!strcmp(kind, "observe") || !strcmp(kind, "suspend") || !strcmp(kind, "ban"));
}

int ReadPlayerModeration(const wchar_t *base, const char *token, const wchar_t *path,
                         const char *player, char **out, unsigned *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(player, 128)) return EG_CLOUD_ERR_PARAM;
        const wstring encoded = WideFromUtf8(UrlEncode(player));
        if (encoded.empty()) return EG_CLOUD_ERR_FORMAT;
        const wstring query = wstring(path) + L"?player_id=" + encoded;
        return ScopedRequest(base, token, query.c_str(), out, len);
    });
}

// The final true selects ScopedRequest's single-attempt JSON POST branch.
// Both this branch and its read-only GET branch disable redirects.
int PostModeration(const wchar_t *base, const char *token, const wchar_t *path,
                   const string &fields, char **out, unsigned *len) {
    const string body = "{" + fields + "}";
    return ScopedRequest(base, token, path, out, len, body.data(),
                         static_cast<unsigned>(body.size()), true);
}

int SubmitModerationAction(const wchar_t *base, const char *token, const wchar_t *path,
                           const EG_CLOUD_MODERATION_ACTION *action, char **out, unsigned *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!action || action->Size != sizeof(*action)) return EG_CLOUD_ERR_PARAM;
        const EG_CLOUD_MODERATION_ACTION a = *action;
        if (!ModerationIdValid(a.PlayerId, 128) || !ReportIdValid(a.RequestId) ||
            !ModerationScopeValid(a.Kind, a.Scope) || !ReasonCodeValid(a.ReasonCode) ||
            a.DurationMs < 1000 || a.DurationMs > 2592000000u) return EG_CLOUD_ERR_PARAM;
        string fields = JsonStringField("player_id", a.PlayerId);
        AppendJsonField(fields, JsonStringField("request_id", a.RequestId));
        AppendJsonField(fields, JsonStringField("kind", a.Kind));
        AppendJsonField(fields, JsonUIntField("duration_ms", a.DurationMs));
        AppendJsonField(fields, JsonStringField("reason_code", a.ReasonCode));
        if (a.Scope) AppendJsonField(fields, JsonStringField("scope", a.Scope));
        return PostModeration(base, token, path, fields, out, len);
    });
}
}

int EgCloudCreateActionRequestId(char *out, unsigned int size) try {
    if (!out || !size) return EG_CLOUD_ERR_PARAM;
    out[0] = '\0';
    if (size < 33) return EG_CLOUD_ERR_PARAM;
    const string id = RandomHex(16);
    if (!ReportIdValid(id.c_str())) return EG_CLOUD_ERR_CRYPTO;
    memcpy(out, id.c_str(), 33);
    return EG_CLOUD_OK;
} catch (const std::bad_alloc&) {
    return EG_CLOUD_ERR_MEMORY;
} catch (...) {
    return EG_CLOUD_ERR_FORMAT;
}

int EgCloudAdminModerationCatalog(const wchar_t *base, const char *token, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        return ScopedRequest(base, token, L"/v1/admin/moderation/catalog", out, len);
    });
}

int EgCloudAdminGetModerationState(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len) {
    return ReadPlayerModeration(base, token, L"/v1/admin/moderation/state", player, out, len);
}

int EgCloudAdminGetModerationHistory(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len) {
    return ReadPlayerModeration(base, token, L"/v1/admin/moderation/history", player, out, len);
}

int EgCloudAdminGetObservation(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len) {
    return ReadPlayerModeration(base, token, L"/v1/admin/moderation/observation", player, out, len);
}

int EgCloudGetMyModeration(const wchar_t *base, const char *token, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        return ScopedRequest(base, token, L"/v1/moderation/me", out, len);
    });
}

int EgCloudRequestHeartbeatChallenge(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256)) return EG_CLOUD_ERR_PARAM;
        return PostModeration(base, token, L"/v1/session/heartbeat-challenge",
                              JsonStringField("session_id", session), out, len);
    });
}

int EgCloudAdminPreviewAction(const wchar_t *base, const char *token, const EG_CLOUD_MODERATION_ACTION *action, char **out, unsigned int *len) {
    return SubmitModerationAction(base, token, L"/v1/admin/moderation/preview", action, out, len);
}

int EgCloudAdminApplyAction(const wchar_t *base, const char *token, const EG_CLOUD_MODERATION_ACTION *action, char **out, unsigned int *len) {
    return SubmitModerationAction(base, token, L"/v1/admin/moderation/apply", action, out, len);
}

int EgCloudAdminRevokeAction(const wchar_t *base, const char *token, const char *player, const char *actionId, const char *reason, const char *requestId, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(player, 128) || !ActionIdValid(actionId) ||
            !ReasonCodeValid(reason) || !ReportIdValid(requestId)) return EG_CLOUD_ERR_PARAM;
        string fields = JsonStringField("player_id", player);
        AppendJsonField(fields, JsonStringField("action_id", actionId));
        AppendJsonField(fields, JsonStringField("reason_code", reason));
        AppendJsonField(fields, JsonStringField("request_id", requestId));
        return PostModeration(base, token, L"/v1/admin/moderation/revoke", fields, out, len);
    });
}

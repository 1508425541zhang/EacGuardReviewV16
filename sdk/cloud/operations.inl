// Included at the end of the cloud SDK translation unit.
#include <psapi.h>
#pragma comment(lib, "psapi.lib")

namespace {
int ReadOpsView(const wchar_t *base, const char *token, const wchar_t *path, char **out, unsigned *len) {
    return ModerationRequest(base, token, out, len, [&] {
        return ScopedRequest(base, token, path, out, len);
    });
}

int ReviewProposal(const wchar_t *base, const char *token, const wchar_t *path, const char *proposal,
                   const char *reason, const char *request, char **out, unsigned *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!proposal || strnlen_s(proposal, 28) != 27 || memcmp(proposal, "pr_", 3) ||
            strspn(proposal + 3, "0123456789abcdef") != 24 || !ReasonCodeValid(reason) ||
            !ReportIdValid(request)) return EG_CLOUD_ERR_PARAM;
        string fields = JsonStringField("proposal_id", proposal);
        AppendJsonField(fields, JsonStringField("reason_code", reason));
        AppendJsonField(fields, JsonStringField("request_id", request));
        return PostModeration(base, token, path, fields, out, len);
    });
}

bool PageMetricsValid(const EG_CLOUD_PAGE_METRICS& m) {
    constexpr unsigned long long limit = 1ULL << 40;
    return m.Size == sizeof(m) && m.PageSize >= 4096 && m.PageSize <= 65536 &&
           (m.PageSize & (m.PageSize - 1)) == 0 &&
           m.TotalPages && m.TotalPages <= limit && m.AvailablePages <= m.TotalPages &&
           m.CommitLimitPages && m.CommitLimitPages <= limit && m.CommitPages <= m.CommitLimitPages;
}

// Only the five specified numbers cross this boundary. Never serialize the
// native performance structure or any parts of the caller's binary layout.
int SealPageSample(const char *session, const char *request, const EG_CLOUD_PAGE_METRICS& m,
                   void **packet, unsigned *bytes) {
    string body = "{" + JsonStringField("session_id", session);
    AppendJsonField(body, JsonStringField("request_id", request));
    AppendJsonField(body, JsonUIntField("sent_at_ms", NowUnixMs()));
    AppendJsonField(body, JsonUIntField("page_size", m.PageSize));
    AppendJsonField(body, JsonUIntField("total_pages", m.TotalPages));
    AppendJsonField(body, JsonUIntField("available_pages", m.AvailablePages));
    AppendJsonField(body, JsonUIntField("commit_pages", m.CommitPages));
    AppendJsonField(body, JsonUIntField("commit_limit_pages", m.CommitLimitPages));
    body += '}';
    const int rc = EgCloudSealEnvelope(body.data(), static_cast<unsigned>(body.size()), packet, bytes);
    SecureZeroMemory(&body[0], body.size());
    return rc;
}
}

int EgCloudAdminWhoAmI(const wchar_t *base, const char *token, char **out, unsigned int *len) {
    return ReadOpsView(base, token, L"/v1/admin/ops/me", out, len);
}

int EgCloudAdminListRoles(const wchar_t *base, const char *token, char **out, unsigned int *len) {
    return ReadOpsView(base, token, L"/v1/admin/ops/roles", out, len);
}

int EgCloudAdminListAudit(const wchar_t *base, const char *token, char **out, unsigned int *len) {
    return ReadOpsView(base, token, L"/v1/admin/ops/audit", out, len);
}

int EgCloudAdminQueryAudit(const wchar_t *base, const char *token, const EG_CLOUD_AUDIT_QUERY *query, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!query || query->Size != sizeof(*query)) return EG_CLOUD_ERR_PARAM;
        const auto q = *query;
        if (q.Before > 9007199254740991ULL || q.Limit > 100) return EG_CLOUD_ERR_PARAM;
        wstring path = L"/v1/admin/ops/audit";
        wchar_t separator = L'?';
        const auto append = [&](const wchar_t *key, const wstring& value) {
            path += separator;
            separator = L'&';
            path += key;
            path += value;
        };
        const auto filter = [&](const wchar_t *key, const char *value) {
            if (!value || !*value) return true;
            if (!ModerationIdValid(value, 128)) return false;
            const wstring encoded = WideFromUtf8(UrlEncode(value));
            if (encoded.empty()) return false;
            append(key, encoded);
            return true;
        };
        if (!filter(L"actor_id=", q.ActorId) || !filter(L"player_id=", q.PlayerId) ||
            !filter(L"operation=", q.Operation)) return EG_CLOUD_ERR_PARAM;
        if (q.Before) append(L"before=", std::to_wstring(q.Before));
        if (q.Limit) append(L"limit=", std::to_wstring(q.Limit));
        return ScopedRequest(base, token, path.c_str(), out, len);
    });
}

int EgCloudAdminListProposals(const wchar_t *base, const char *token, char **out, unsigned int *len) {
    return ReadOpsView(base, token, L"/v1/admin/ops/queue", out, len);
}

int EgCloudAdminGetAccount(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len) {
    return ReadPlayerModeration(base, token, L"/v1/admin/ops/account", player, out, len);
}

int EgCloudAdminGetHeuristicContext(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len) {
    return ReadPlayerModeration(base, token, L"/v1/admin/ops/context", player, out, len);
}

int EgCloudAdminProposeAction(const wchar_t *base, const char *token, const EG_CLOUD_MODERATION_ACTION *action, char **out, unsigned int *len) {
    return SubmitModerationAction(base, token, L"/v1/admin/ops/propose", action, out, len);
}

int EgCloudAdminApproveProposal(const wchar_t *base, const char *token, const char *proposalId, const char *reason, const char *requestId, char **out, unsigned int *len) {
    return ReviewProposal(base, token, L"/v1/admin/ops/approve", proposalId, reason, requestId, out, len);
}

int EgCloudAdminRejectProposal(const wchar_t *base, const char *token, const char *proposalId, const char *reason, const char *requestId, char **out, unsigned int *len) {
    return ReviewProposal(base, token, L"/v1/admin/ops/reject", proposalId, reason, requestId, out, len);
}

int EgCloudAdminCancelProposal(const wchar_t *base, const char *token, const char *proposalId, const char *reason, const char *requestId, char **out, unsigned int *len) {
    return ReviewProposal(base, token, L"/v1/admin/ops/cancel", proposalId, reason, requestId, out, len);
}

int EgCloudReadPageMetrics(EG_CLOUD_PAGE_METRICS *out) {
    if (!out) return EG_CLOUD_ERR_PARAM;
    *out = {};
    PERFORMANCE_INFORMATION info{};
    info.cb = sizeof(info);
    if (!GetPerformanceInfo(&info, sizeof(info)) || info.PageSize > 65536)
        return EG_CLOUD_ERR_LOCAL_METRICS;
    const EG_CLOUD_PAGE_METRICS sample{sizeof(*out), static_cast<unsigned>(info.PageSize),
        info.PhysicalTotal, info.PhysicalAvailable, info.CommitTotal, info.CommitLimit};
    if (!PageMetricsValid(sample)) return EG_CLOUD_ERR_LOCAL_METRICS;
    *out = sample;
    return EG_CLOUD_OK;
}

int EgCloudSendPageMetrics(const wchar_t *base, const char *token, const char *session, const char *requestId, const EG_CLOUD_PAGE_METRICS *metrics, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256) || !ReportIdValid(requestId) ||
            !metrics || metrics->Size != sizeof(*metrics)) return EG_CLOUD_ERR_PARAM;
        const auto sample = *metrics;
        if (!PageMetricsValid(sample)) return EG_CLOUD_ERR_PARAM;
        void *packet = nullptr;
        unsigned bytes = 0;
        const int sealed = SealPageSample(session, requestId, sample, &packet, &bytes);
        std::unique_ptr<void, decltype(&EgCloudFree)> owned(packet, EgCloudFree);
        if (sealed != EG_CLOUD_OK) return sealed;
        // ScopedRequest retries binary uploads. Use the single-attempt path
        // directly with the same no-redirect flag and status mapping.
        const wstring url = JoinUrl(base, L"/v1/session/page-metrics");
        string reply;
        const int rc = HttpRequest(L"POST", url.c_str(), owned.get(), bytes, token,
                                   L"application/octet-stream", reply, true);
        return rc == EG_CLOUD_OK ? CopyResponseBytes(reply, out, len) : rc;
    });
}

int EgCloudGetPageMetrics(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256)) return EG_CLOUD_ERR_PARAM;
        const wstring encoded = WideFromUtf8(UrlEncode(session));
        if (encoded.empty()) return EG_CLOUD_ERR_FORMAT;
        const wstring path = L"/v1/session/page-metrics?session_id=" + encoded;
        return ScopedRequest(base, token, path.c_str(), out, len);
    });
}

int EgCloudDeletePageMetrics(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len) {
    return ModerationRequest(base, token, out, len, [&] {
        if (!ModerationIdValid(session, 256)) return EG_CLOUD_ERR_PARAM;
        return PostModeration(base, token, L"/v1/session/page-metrics/delete",
                              JsonStringField("session_id", session), out, len);
    });
}

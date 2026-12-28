// Call these functions independently. This example does nothing at startup.
#include <eac_guard_cloud_sdk.h>
#include <memory>
#include <utility>

struct LocalPageSummary {
    EG_CLOUD_PAGE_METRICS counts{};
    double committedPercent = 0.0;
};

// Explicit local read. The page counters stay with the caller.
int ReadLocalPageCounts(LocalPageSummary* result) {
    if (!result) return EG_CLOUD_ERR_PARAM;
    *result = {};
    const int rc = EgCloudReadPageMetrics(&result->counts);
    if (rc != EG_CLOUD_OK) return rc;
    const auto& pages = result->counts;
    result->committedPercent = 100.0 * static_cast<double>(pages.CommitPages) /
                                static_cast<double>(pages.CommitLimitPages);
    return EG_CLOUD_OK;
}

struct AccountContext {
    std::unique_ptr<char, decltype(&EgCloudFree)> account{nullptr, &EgCloudFree};
    std::unique_ptr<char, decltype(&EgCloudFree)> context{nullptr, &EgCloudFree};
    unsigned accountBytes = 0;
    unsigned contextBytes = 0;
};

// Supply an authorized read token to a trusted administrative tool at runtime.
// Both JSON responses remain valid until result is reused or destroyed.
// The context response can contain a JSON null when no report is available.
int QueryAccountContext(const wchar_t* service, const char* token, const char* playerId,
                        AccountContext& result) {
    result = AccountContext{};
    if (!service || !*service || !token || !*token || !playerId || !*playerId)
        return EG_CLOUD_ERR_PARAM;
    AccountContext reply;
    char* raw = nullptr;
    int rc = EgCloudAdminGetAccount(service, token, playerId, &raw, &reply.accountBytes);
    reply.account.reset(raw);
    if (rc != EG_CLOUD_OK) return rc;
    if (!reply.account || !reply.accountBytes) return EG_CLOUD_ERR_FORMAT;

    raw = nullptr;
    rc = EgCloudAdminGetHeuristicContext(service, token, playerId, &raw, &reply.contextBytes);
    reply.context.reset(raw);
    if (rc != EG_CLOUD_OK) return rc;
    if (!reply.context || !reply.contextBytes) return EG_CLOUD_ERR_FORMAT;
    result = std::move(reply);
    return EG_CLOUD_OK;
}

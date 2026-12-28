// Call from a trusted administrative tool. Supply the service URL, moderator
// token and account ID at runtime. This example only asks for a preview.
#include <eac_guard_cloud_sdk.h>
#include <memory>
#include <utility>

struct HeartbeatPreview {
    char requestId[33]{};
    std::unique_ptr<char, decltype(&EgCloudFree)> json{nullptr, &EgCloudFree};
    unsigned bytes = 0;
};

int PreviewHeartbeatChallenge(const wchar_t* service, const char* moderatorToken,
                              const char* playerId, HeartbeatPreview& result) {
    result = HeartbeatPreview{};
    if (!service || !*service || !moderatorToken || !*moderatorToken || !playerId || !*playerId)
        return EG_CLOUD_ERR_PARAM;

    HeartbeatPreview preview;
    int rc = EgCloudCreateActionRequestId(preview.requestId, sizeof(preview.requestId));
    if (rc != EG_CLOUD_OK) return rc;
    EG_CLOUD_MODERATION_ACTION action{};
    action.Size = sizeof(action);
    action.PlayerId = playerId;
    action.RequestId = preview.requestId;
    action.Kind = "require_feature";
    action.Scope = "heartbeat_challenge";
    action.ReasonCode = "SESSION_REVIEW";
    action.DurationMs = 15u * 60u * 1000u;

    char* raw = nullptr;
    rc = EgCloudAdminPreviewAction(service, moderatorToken, &action, &raw, &preview.bytes);
    preview.json.reset(raw);
    if (rc != EG_CLOUD_OK) return rc;
    if (!preview.json || !preview.bytes) return EG_CLOUD_ERR_FORMAT;
    // The caller can inspect result.json.get() until result is destroyed or reused.
    result = std::move(preview);
    return EG_CLOUD_OK;
}

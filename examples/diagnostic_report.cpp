// Example consumer of the public C interface. It performs no work on startup.
// Callers provide their own endpoint, token, explicit selection and counters.
#include <eac_guard_cloud_sdk.h>

int SubmitTimingReport(const wchar_t* service, const char* token,
                       unsigned collectionMs, unsigned uploadMs, unsigned queueDepth,
                       bool includeMemory, char** receiptJson, unsigned* receiptBytes) {
    if (receiptJson) *receiptJson=nullptr;
    if (receiptBytes) *receiptBytes=0;
    if (!service || !*service || !token || !*token || !receiptJson || !receiptBytes)
        return EG_CLOUD_ERR_PARAM;
    EG_CLOUD_DIAGNOSTICS d{};
    d.Size=sizeof(d);
    if (includeMemory) {
        int rc=EgCloudReadRuntimeDiagnostics(EG_DIAG_MEMORY,&d);
        if (rc!=EG_CLOUD_OK) return rc;
    }
    d.Groups |= EG_DIAG_PERFORMANCE;
    d.CollectionMs=collectionMs;
    d.UploadMs=uploadMs;
    d.QueueDepth=queueDepth;
    const int rc=EgCloudSendDiagnostics(service,token,&d,receiptJson,receiptBytes);
    SecureZeroMemory(&d,sizeof(d));
    // The caller owns a successful reply and must release it with EgCloudFree.
    return rc;
}

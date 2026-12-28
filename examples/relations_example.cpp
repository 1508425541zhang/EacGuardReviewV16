// No automatic sampling. The caller supplies a graph from the same session,
// and the request_id from the signed ACK checked by EgCloudVerifyEvidenceAck.
#include <eac_guard_cloud_sdk.h>
#include <memory>

int SendRelationSample(const wchar_t* base, const char* token, const char* session,
                       const char* verifiedRequestId, const EG_CLOUD_RELATIONS* graph,
                       char** receipt, unsigned* bytes) {
    if (receipt) *receipt = nullptr;
    if (bytes) *bytes = 0;
    if (!graph || !receipt || !bytes) return EG_CLOUD_ERR_PARAM;
    return EgCloudSubmitRelations(base, token, session, verifiedRequestId, graph, receipt, bytes);
}

// Synthetic example. Populate your own observations before calling the SDK.
// The layer must stay alive until SendRelationSample returns.
int ExampleRelation(const wchar_t* base, const char* token, const char* session,
                    const char* verifiedRequestId) {
    EG_CLOUD_RELATION_LAYER layer{};
    layer.Dt = 60;
    layer.TxCount = layer.NodeCount = 3;
    for (unsigned i = 0; i < 3; ++i) {
        layer.Tx[i][i] = 40;
        layer.Tx[i][16+i] = -20;
        auto& node = layer.Nodes[i];
        node.PortCount = 1;
        auto& port = node.Ports[0];
        port.Mode = i;
        port.Rx[i] = 32;
        port.Rx[16+i] = -18;
        port.Window = {{0, 8, 17, 31}, {0, 1, 2, 1}, i, static_cast<int>(i), 1100+i, 42};
    }
    EG_CLOUD_RELATIONS graph{sizeof(graph), 1, 1, &layer, 0};
    char* raw = nullptr;
    unsigned size = 0;
    const int rc = SendRelationSample(base, token, session, verifiedRequestId, &graph, &raw, &size);
    std::unique_ptr<void, decltype(&EgCloudFree)> receipt(raw, EgCloudFree);
    // A successful HTTP reply is a receipt. Inspect its status before assuming
    // the model was available. No score or enforcement action is returned.
    return rc;
}

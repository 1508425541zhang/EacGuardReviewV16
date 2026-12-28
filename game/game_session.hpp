#pragma once
#include "eac_guard_cloud_sdk.h"
#include <memory>
#include <string>

namespace eg14 { struct RangeGraph; }
namespace eg13 {
struct RangeCounts {
    unsigned shots{}, hits{}, centers{}, rapidCenters{};
};
struct SessionStats {
    unsigned rangeBatches{};
    unsigned heartbeats{}, receipts{}, diagnostics{}, pages{}, sent{}, dropped{}, failures{};
    unsigned tasks{}, relations{}, proofs{}, ended{}, verdicts{};
};
// Keep the V13 stats() return layout intact for existing static SDK users.
struct RangeStats : SessionStats {
    unsigned rangeGraphs{}, driverFallbacks{}, predictions{};
};

class GameSession {
public:
    // Optional adapter called on the network worker after a verified receipt.
    // The caller supplies only real observations in the LabV9 representation.
    using RelationSource = bool (*)(EG_CLOUD_RELATIONS&, EG_CLOUD_RELATION_LAYER*, unsigned);
    explicit GameSession(RelationSource source = nullptr);
    ~GameSession();
    bool configured() const;
    bool start();
    bool startRange(bool evaluation=false);
    void stop();
    void finish(); // End of a completed round. Flush whole batches only.
    void discard();
    bool enqueue(const EG_CLOUD_PLAY_BATCH& batch, const RangeCounts* counts=nullptr);
    bool enqueueRange(const EG_CLOUD_PLAY_BATCH&,const RangeCounts&,const eg14::RangeGraph*);
    std::wstring status() const;
    SessionStats stats() const;
    RangeStats rangeStats() const;
    bool active() const;
    bool stopped() const;
private:
    bool startInternal(const char*);
    bool enqueueInternal(const EG_CLOUD_PLAY_BATCH&,const RangeCounts*,const eg14::RangeGraph*);
    struct Impl;
    std::unique_ptr<Impl> impl;
};
bool attest(const std::wstring& base, const std::string& access, const std::string& sid);
}

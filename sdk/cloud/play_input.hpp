// Header-only C++17 sampler for a game's own input stream. Call on one game
// thread. No device polling, keyboard hook, character data, file or network IO.
#pragma once
#include "eac_guard_cloud_sdk.h"
#include <cstdint>

namespace eg::play {
inline constexpr unsigned Frequency = 25;
inline constexpr unsigned IntervalMs = 1000 / Frequency;
inline constexpr unsigned MaxActions = 10;
inline constexpr unsigned MaxMouseMask = 31;
inline constexpr std::uint64_t MaxSequence = 9007199254740991ULL;

enum Action : unsigned {
    Forward = 1u, Backward = 2u, Left = 4u, Right = 8u, Jump = 16u,
    Crouch = 32u, Sprint = 64u, Interact = 128u, Reload = 256u, Ability = 512u
};
enum MouseButton : unsigned { Primary=1u, Secondary=2u, Middle=4u, Side1=8u, Side2=16u };

struct Gate {
    bool optedIn{};
    bool foreground{};
    bool playing{};
    bool textEntry{};
    bool allowed() const noexcept { return optedIn && foreground && playing && !textEntry; }
};

struct Update {
    int dx{}, dy{}, wheel{};  // Relative game motion since the preceding update.
    unsigned mouse{}, actions{}; // All currently held buttons and gameplay actions.
};

enum class Status { Ok, Paused, Invalid, Gap, Overflow, Backpressure, Exhausted };

class Sampler final {
    static constexpr unsigned Capacity = 4;
    static_assert(Frequency * IntervalMs == 1000);
    static_assert(sizeof(EG_CLOUD_PLAY_BATCH::Frames) / sizeof(EG_CLOUD_PLAY_FRAME) == Frequency);
    std::uint64_t sequence_{};
    unsigned count_{};
    bool active_{};
    std::uint64_t last_{};
    unsigned elapsed_{};
    EG_CLOUD_PLAY_FRAME pending_{};
    EG_CLOUD_PLAY_BATCH building_{};
    EG_CLOUD_PLAY_BATCH ready_[Capacity]{};
    unsigned head_{}, queued_{};

    void wipePartial() noexcept {
        SecureZeroMemory(&building_, sizeof building_);
        SecureZeroMemory(&pending_, sizeof pending_);
        active_ = false;
        last_ = 0;
        elapsed_ = 0;
    }

    bool permitted(Gate gate) noexcept {
        if (gate.allowed()) return true;
        stop();
        return false;
    }

    static bool fits(int sum, int inc) noexcept {
        const auto combined = static_cast<std::int64_t>(sum) + inc;
        return inc >= -32768 && inc <= 32767 && combined >= -32768 && combined <= 32767;
    }

    Status commit() noexcept {
        if (queued_ == Capacity) return Status::Backpressure;
        if (sequence_ > MaxSequence) return Status::Exhausted;
        building_.Size = sizeof building_;
        building_.ActionCount = count_;
        building_.Sequence = sequence_++;
        ready_[(head_ + queued_) % Capacity] = building_;
        ++queued_;
        SecureZeroMemory(&building_, sizeof building_);
        return Status::Ok;
    }

    Status advance(std::uint64_t ms, Gate gate) noexcept {
        if (!permitted(gate) || !active_) return Status::Paused;
        if (ms < last_ || ms - last_ > 1000) {
            // A stalled host cannot supply evidence for an unobserved interval.
            wipePartial();
            return Status::Gap;
        }
        elapsed_ += static_cast<unsigned>(ms - last_);
        last_ = ms;
        while (elapsed_ >= IntervalMs) {
            elapsed_ -= IntervalMs;
            building_.Frames[building_.FrameCount++] = pending_;
            const auto heldMouse = pending_.Mouse;
            const auto heldActions = pending_.Actions;
            pending_ = {};
            pending_.Mouse = heldMouse;
            pending_.Actions = heldActions;
            if (building_.FrameCount == Frequency) {
                const Status result = commit();
                if (result != Status::Ok) {
                    wipePartial();
                    return result;
                }
            }
        }
        return Status::Ok;
    }

public:
    // Create once per game session. The mapping and count cannot rotate.
    explicit Sampler(unsigned actionCount, std::uint64_t firstSequence = 1) noexcept
        : sequence_(firstSequence), count_(actionCount) {}
    Sampler(const Sampler&) = delete;
    Sampler& operator=(const Sampler&) = delete;
    ~Sampler() noexcept { stop(); }

    // A snapshot at activation establishes held state without inventing presses.
    Status start(std::uint64_t ms, Gate gate, unsigned mouse=0, unsigned actions=0) noexcept {
        if (!permitted(gate)) return Status::Paused;
        if (active_ || count_ > MaxActions || !sequence_ || sequence_ > MaxSequence ||
            mouse > MaxMouseMask || actions >= (1u << count_)) return Status::Invalid;
        last_ = ms;
        pending_.Mouse = mouse;
        pending_.Actions = actions;
        active_ = true;
        return Status::Ok;
    }

    // Each 40 ms window is half-open. An update at exactly 40 belongs to
    // the second window. Deliver every state transition, including short taps.
    Status feed(std::uint64_t ms, Gate gate, Update u) noexcept {
        if (!permitted(gate) || !active_) return Status::Paused;
        if (u.mouse > MaxMouseMask || u.actions >= (1u << count_)) {
            wipePartial();
            return Status::Invalid;
        }
        const Status result = advance(ms, gate);
        if (result != Status::Ok) return result;
        if (!fits(pending_.Dx,u.dx) || !fits(pending_.Dy,u.dy) || !fits(pending_.Wheel,u.wheel)) {
            wipePartial();
            return Status::Overflow;
        }
        pending_.Dx += u.dx;
        pending_.Dy += u.dy;
        pending_.Wheel += u.wheel;
        pending_.MousePressed |= u.mouse & ~pending_.Mouse;
        pending_.MouseReleased |= pending_.Mouse & ~u.mouse;
        pending_.ActionsPressed |= u.actions & ~pending_.Actions;
        pending_.ActionsReleased |= pending_.Actions & ~u.actions;
        pending_.Mouse = u.mouse;
        pending_.Actions = u.actions;
        return Status::Ok;
    }

    // Call every game tick, including idle ticks. No drift from late callbacks.
    Status tick(std::uint64_t ms, Gate gate) noexcept { return advance(ms,gate); }

    // Optional final short batch. Only completed intervals are emitted.
    Status finish(std::uint64_t ms, Gate gate) noexcept {
        const Status result = advance(ms,gate);
        if (result != Status::Ok) return result;
        const Status tail = building_.FrameCount ? commit() : Status::Ok;
        wipePartial();
        return tail;
    }

    bool take(Gate gate, EG_CLOUD_PLAY_BATCH& out) noexcept {
        SecureZeroMemory(&out, sizeof out);
        if (!permitted(gate) || !queued_) return false;
        out = ready_[head_];
        SecureZeroMemory(&ready_[head_], sizeof ready_[head_]);
        head_ = (head_+1) % Capacity;
        --queued_;
        return true;
    }

    // Call immediately on blur, entry into chat/UI, opt-out or session end.
    // Reactivation requires a new start(). Sequence numbers are never reused.
    void stop() noexcept {
        wipePartial();
        SecureZeroMemory(ready_, sizeof ready_);
        head_ = queued_ = 0;
    }
};
} // namespace eg::play

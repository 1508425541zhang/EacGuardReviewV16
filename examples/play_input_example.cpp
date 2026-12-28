// Host integration example. Link User32.lib for the foreground checks.
// Only the game supplies already mapped actions, never keyboard messages.
#include <play_input.hpp>
#pragma comment(lib, "user32.lib")

class GameTelemetry {
    HWND window_;
    eg::play::Sampler sampler_;
    bool started_{};

    eg::play::Gate gate(bool optedIn, bool playing, bool typing) const noexcept {
        DWORD owner = 0;
        const bool foreground = window_ && GetForegroundWindow() == window_ &&
            GetWindowThreadProcessId(window_, &owner) && owner == GetCurrentProcessId();
        return {optedIn,foreground,playing,typing};
    }

public:
    GameTelemetry(HWND gameWindow, unsigned enabledActionCount) noexcept
        : window_(gameWindow), sampler_(enabledActionCount) {}

    // Call on entry or re-entry to active gameplay, with the current state.
    eg::play::Status begin(bool optedIn, bool playing, bool typing,
                           unsigned mouse, unsigned actions) noexcept {
        const auto g = gate(optedIn,playing,typing);
        const auto s = sampler_.start(GetTickCount64(),g,mouse,actions);
        if (!g.allowed()) started_=false;
        if (s == eg::play::Status::Ok) started_=true;
        return s;
    }

    // Deliver every mapped transition and game-relative delta on the game thread.
    eg::play::Status onGameInput(bool optedIn, bool playing, bool typing,
                                eg::play::Update input) noexcept {
        const auto result=sampler_.feed(GetTickCount64(),gate(optedIn,playing,typing),input);
        if (result != eg::play::Status::Ok) started_=false;
        return result;
    }

    // Call each tick, also when idle. Hand a completed copy to a separate
    // consent-aware sender. Do not block the game thread on network requests.
    bool onTick(bool optedIn, bool playing, bool typing, EG_CLOUD_PLAY_BATCH& out) noexcept {
        const auto g=gate(optedIn,playing,typing);
        if (started_ && sampler_.tick(GetTickCount64(),g)!=eg::play::Status::Ok)
            started_=false;
        return sampler_.take(g,out);
    }

    // Call from the game's focus, chat, menu, consent and logout callbacks.
    // Also cancel and clear any copies already held by the application's sender.
    void pause() noexcept { sampler_.stop(); started_=false; }
};

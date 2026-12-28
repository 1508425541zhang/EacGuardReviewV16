// TIDELINE. Win32 game host. Only this window's mapped gameplay events
// enter the sampler. No background input, character messages or device reads.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <windowsx.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cwchar>
#include <chrono>
#include <future>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include "../sdk/cloud/play_input.hpp"
#include "game_session.hpp"
#include "range_relations.hpp"
#include "integrity16.hpp"

#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")

namespace {
namespace play = eg::play;
using Millis = std::uint64_t;
constexpr int Width = 1080, Height = 700;
constexpr int Top = 102, Bottom = 631;
constexpr unsigned RoundMs = 30000;
constexpr UINT_PTR GameTimer = 1;
constexpr UINT_PTR IntegrityTimer = 2;
constexpr wchar_t WindowClass[] = L"Eg13.Tideline.Range";
constexpr RECT StartButton{695, 524, 1000, 585};
constexpr RECT OptionButton{695, 359, 1000, 405};
constexpr RECT EndButton{695, 595, 1000, 639};
constexpr RECT PauseButton{939, 26, 1044, 76};
constexpr RECT RevokeButton{871, 642, 1044, 687};

struct Point { int x{}, y{}; };
bool inside(RECT r, Point p) {
    return p.x >= r.left && p.x < r.right && p.y >= r.top && p.y < r.bottom;
}
bool arena(Point p) { return inside({0, Top, Width, Bottom}, p); }
int rounded(double n) { return static_cast<int>(std::lround(n)); }

// Stable action bits for this game. Navigation and consent are never actions.
enum Command : unsigned { Up=1, Down=2, West=4, East=8, Fire=16 };
constexpr unsigned ActionCount = 5;
unsigned commandFor(WPARAM key) {
    switch (key) {
    case VK_UP: return Up;
    case VK_DOWN: return Down;
    case VK_LEFT: return West;
    case VK_RIGHT: return East;
    case VK_SPACE: return Fire;
    default: return 0;
    }
}

struct Target {
    double phase{};
    unsigned respawn{};
    Point center{};
    int radius{};
};

struct Round {
    eg13::RangeCounts counts{};
    unsigned lastJump{};
    bool jumped{};
    void point(Point p) {
        const auto before=aim();
        const int dx=p.x-before.x,dy=p.y-before.y;
        if (dx*dx+dy*dy>=120*120) { lastJump=elapsed; jumped=true; }
        aimX=p.x; aimY=p.y;
    }
    unsigned elapsed{}, score{}, hits{}, shots{}, streak{}, longest{};
    unsigned mouse{}, actions{}, effectUntil{}, award{};
    int gap=6, tint=0;
    void reticle(unsigned button,int wheel) {
        if (button==play::Side1) tint=(tint+2)%3;
        if (button==play::Side2) tint=(tint+1)%3;
        if (button==play::Middle) { gap=6; tint=0; }
        gap=std::clamp(gap+(wheel>0)-(wheel<0),3,14);
    }
    Point impact{};
    double aimX{Width / 2.0}, aimY{Height / 2.0};
    Target targets[3]{{-0.45, 0, {}, 39}, {1.95, 0, {}, 46}, {-2.45, 0, {}, 52}};

    Round() { move(0); }
    Point aim() const { return {rounded(aimX), rounded(aimY)}; }
    unsigned accuracy() const { return shots ? (100u * hits + shots / 2u) / shots : 0; }
    void move(unsigned delta) {
        elapsed += (std::min)(delta, RoundMs - elapsed);
        const double dt = delta * 0.001;
        const double t = elapsed * 0.001;
        const int horizontal = int((actions & East) != 0) - int((actions & West) != 0);
        const int vertical = int((actions & Down) != 0) - int((actions & Up) != 0);
        const double speed = horizontal && vertical ? 260.0 : 368.0;
        aimX = std::clamp(aimX + dt * speed * horizontal, 0.0, Width - 1.0);
        aimY = std::clamp(aimY + dt * speed * vertical, Top * 1.0, Bottom - 1.0);
        int lane = 0;
        for (auto& target : targets) {
            const double angle = target.phase + t * (0.81 - lane * 0.13 + t * 0.006);
            target.center = {540 + rounded(435.0 * std::sin(angle)),
                228 + lane * 144 + rounded(17.0 * std::sin(2.7 * angle))};
            ++lane;
        }
    }
    void shoot() {
        if (elapsed >= RoundMs) return;
        ++shots;
        ++counts.shots;
        const bool rapid=jumped && elapsed-lastJump<=80;
        jumped=false;
        award = 0;
        impact = aim();
        effectUntil = elapsed + 360;
        for (auto& target : targets) {
            if (target.respawn > elapsed) continue;
            const int x = impact.x - target.center.x, y = impact.y - target.center.y;
            const int d2 = x*x + y*y, r2 = target.radius * target.radius;
            if (d2 > r2) continue;
            ++hits;
            ++counts.hits;
            if (d2<=9) {
                ++counts.centers;
                if (rapid) ++counts.rapidCenters;
            }
            ++streak;
            longest = (std::max)(longest, streak);
            award = 100u + (d2 * 9 <= r2 ? 50u : 0u) + (std::min)(streak - 1, 10u) * 5u;
            score += award;
            target.respawn = elapsed + 390;
            target.phase += 1.87;
            return;
        }
        streak = 0;
    }
};

// No window, credentials, networking, or game-session construction.
int selfTest() {
    Round r;
    r.aimX = r.targets[0].center.x;
    r.aimY = r.targets[0].center.y;
    r.shoot();
    if (r.score != 150 || r.hits != 1 || r.streak != 1) return 1;
    r.shoot();
    if (r.streak || r.shots != 2 || r.accuracy() != 50) return 2;
    r.actions = East | Down;
    r.move(4000);
    if (r.aim().x != Width - 1 || r.aim().y != Bottom - 1) return 3;
    r.move(RoundMs);
    r.shoot();
    if (r.shots != 2 || r.elapsed != RoundMs) return 4;
    Round tracked;
    tracked.reticle(play::Side1,120);
    if (tracked.tint!=2 || tracked.gap!=7) return 10;
    tracked.reticle(play::Middle,0);
    if (tracked.tint || tracked.gap!=6) return 11;
    tracked.point(tracked.targets[0].center);
    tracked.shoot();
    tracked.shoot();
    if (tracked.counts.rapidCenters!=1 || tracked.counts.hits!=1 ||
        tracked.counts.centers!=1 || tracked.counts.shots!=2) return 9;
    play::Sampler s(ActionCount);
    play::Gate gate{true, true, true, false};
    EG_CLOUD_PLAY_BATCH b{};
    if (s.start(0, gate) != play::Status::Ok ||
        s.feed(1, gate, {3, -2, 0, play::Primary, Fire}) != play::Status::Ok ||
        s.feed(2, gate, {}) != play::Status::Ok || s.tick(1000, gate) != play::Status::Ok ||
        !s.take(gate, b) || b.Sequence != 1 || b.FrameCount != 25 ||
        b.Frames[0].ActionsPressed != Fire || b.Frames[0].ActionsReleased != Fire ||
        b.Frames[0].MouseReleased != play::Primary) return 5;
    s.tick(2000, gate);
    gate.foreground = false;
    if (s.take(gate, b) || b.Size) return 6;
    gate.foreground = true;
    if (s.start(2400, gate) != play::Status::Ok || s.tick(3400, gate) != play::Status::Ok ||
        !s.take(gate, b) || b.Sequence != 3 || b.Frames[0].Dx || b.Frames[0].Actions) return 7;
    gate.optedIn = false;
    return s.tick(3500, gate) == play::Status::Paused ? 0 : 8;
}

enum class Screen { Home, Playing, Paused, Result };

class Game {
    eg13::GameSession session;
    eg14::RangeRelations relations;
    std::wstring failure;
    const bool serviceAvailable{session.configured()};
    std::optional<play::Sampler> sampler;
    Millis last{};
    std::optional<Point> lastPointer;
    bool started{};
    bool busy{};

    play::Gate gate() const {
        return {consent && started, focused, screen == Screen::Playing, false};
    }
    void clearInput() {
        relations.reset();
        round.counts={};
        round.jumped=false;
        lastPointer.reset();
        round.actions = round.mouse = 0;
        if (sampler) sampler->stop();
        if (started) session.discard();
    }
    void revoke() {
        consent = false;
        evaluation = false;
        clearInput();
        sampler.reset();
        if (started) session.stop();
        started = false;
    }
    void sample(Millis now, bool changed = false, int dx = 0, int dy = 0, int wheel=0) {
        if (!sampler) return;
        const auto permission = gate();
        if (!permission.allowed()) { clearInput(); return; }
        const auto code = changed
            ? sampler->feed(now, permission, {dx, dy, wheel, round.mouse, round.actions})
            : sampler->tick(now, permission);
        if (code != play::Status::Ok) {
            // Local play remains available when a sample cannot be represented.
            revoke();
            offlineFallback = true;
            return;
        }
        EG_CLOUD_PLAY_BATCH batch{};
        while (sampler->take(permission, batch)) {
            eg14::RangeGraph graph{};
            const bool queued = session.enqueueRange(batch,round.counts,relations.take(graph)?&graph:nullptr);
            SecureZeroMemory(&graph,sizeof(graph));
            round.counts={};
            SecureZeroMemory(&batch, sizeof batch);
            if (!queued) {
                if (session.stopped()) failure=session.status();
                revoke();
                offlineFallback = true;
                return;
            }
        }
    }

public:
    Screen screen{Screen::Home};
    eg13::RangeStats stats() const { return session.rangeStats(); }
    Round round;
    Point hover{-1,-1};
    bool focused{}, consent{}, offlineFallback{}, evaluation{};
    void present() { if (gate().allowed()) relations.present(round); }
    void shoot() {
        if (gate().allowed()) relations.shot(round);
        round.shoot();
    }
    unsigned best{};

    bool configured() const { return serviceAvailable; }
    std::wstring status() const {
        if (started) return session.status();
        if (offlineFallback && !failure.empty()) return failure;
        if (busy) return L"服务忙或上局清理中，本局仅本地";
        return offlineFallback ? L"发送暂停，本局已切换为本地模式" : L"本地模式 · 不采样，不上传";
    }
    void toggle() {
        if (!focused) return;
        if (consent) { revoke(); return; }
        if ((screen == Screen::Home || screen == Screen::Result) && configured()) {
            offlineFallback = false;
            consent = true;
        }
    }
    void begin(Millis now) {
        if (!focused || screen == Screen::Playing) return;
        if (screen != Screen::Paused) {
            round = Round{};
            failure.clear();
            offlineFallback = false;
            busy = false;
            if (consent) {
                started = session.startRange(evaluation);
                if (started) sampler.emplace(ActionCount);
                else { consent = evaluation = false; busy = true; }
            }
        }
        last = now;
        screen = Screen::Playing;
        if (sampler && sampler->start(now, gate()) != play::Status::Ok) {
            revoke();
            offlineFallback = true;
        }
    }
    void pause() {
        if (screen != Screen::Playing) return;
        screen = Screen::Paused;
        clearInput();
    }
    void end(bool completed=false) {
        if (completed && started) {
            session.finish();
            started=false;
        }
        screen = Screen::Result;
        revoke();
        best = (std::max)(round.score, best);
    }
    void tick(Millis now) {
        if (screen != Screen::Playing) return;
        if (!focused || now < last || now - last > 1000) { pause(); return; }
        round.move(static_cast<unsigned>(now - last));
        last = now;
        sample(now);
        if (round.elapsed == RoundMs) end(true);
    }
    void key(WPARAM keyCode, bool down, bool repeat, Millis now) {
        if (!focused || repeat) return;
        if (down) {
            if (keyCode == VK_F2) { toggle(); return; }
            if (keyCode == VK_F3) {
                if (consent && (screen==Screen::Home || screen==Screen::Result)) evaluation=!evaluation;
                return;
            }
            if (keyCode == VK_RETURN) { begin(now); return; }
            if (keyCode == VK_ESCAPE) {
                if (screen == Screen::Playing) pause();
                else if (screen == Screen::Paused) begin(now);
                return;
            }
            if (keyCode == VK_END && screen == Screen::Paused) { end(); return; }
        }
        if (screen != Screen::Playing) return;
        const unsigned command = commandFor(keyCode);
        if (!command || ((round.actions & command) != 0) == down) return;
        tick(now);
        if (screen != Screen::Playing) return;
        if (down) round.actions |= command;
        else round.actions &= ~command;
        if (down && command == Fire) shoot();
        sample(now, true);
    }
    void pointer(Point p, UINT message, Millis now, WPARAM wp) {
        hover = p;
        if (!focused) return;
        const bool down = message == WM_LBUTTONDOWN;
        if (screen != Screen::Playing) {
            if (!down) return;
            if (inside(StartButton,p)) begin(now);
            else if (inside(OptionButton,p)) toggle();
            else if (screen == Screen::Paused && inside(EndButton,p)) end();
            return;
        }
        if (down && inside(PauseButton,p)) { pause(); return; }
        if (down && consent && inside(RevokeButton,p)) { revoke(); return; }
        tick(now);
        if (screen != Screen::Playing) return;
        unsigned bit=0;
        if (down || message==WM_LBUTTONUP) bit=play::Primary;
        if (message==WM_RBUTTONDOWN || message==WM_RBUTTONUP) bit=play::Secondary;
        if (message==WM_MBUTTONDOWN || message==WM_MBUTTONUP) bit=play::Middle;
        if (message==WM_XBUTTONDOWN || message==WM_XBUTTONUP)
            bit=GET_XBUTTON_WPARAM(wp)==XBUTTON1 ? play::Side1 : play::Side2;
        const bool press=down || message==WM_RBUTTONDOWN || message==WM_MBUTTONDOWN || message==WM_XBUTTONDOWN;
        const int wheel=message==WM_MOUSEWHEEL ? GET_WHEEL_DELTA_WPARAM(wp) : 0;
        if (!arena(p)) {
            lastPointer.reset();
            if (!press && (round.mouse & bit)) {
                round.mouse &= ~bit;
                sample(now, true);
            }
            return;
        }
        if (bit && ((round.mouse & bit)!=0)==press) return;
        const int dx = lastPointer ? p.x - lastPointer->x : 0;
        const int dy = lastPointer ? p.y - lastPointer->y : 0;
        lastPointer = p;
        round.point(p);
        if (press) round.mouse |= bit;
        else round.mouse &= ~bit;
        if (down) shoot();
        if (press || wheel) round.reticle(bit,wheel);
        sample(now, true, dx, dy,wheel);
    }
};

// The entire scene is drawn into an offscreen bitmap. All coordinates,
// including hit tests, use the same aspect-preserving logical viewport.
struct View {
    int x{}, y{}, w{}, h{};
    View(int width, int height) {
        w = (std::min)(width, MulDiv(height, Width, Height));
        h = MulDiv(w, Height, Width);
        x = (width - w) / 2;
        y = (height - h) / 2;
    }
    Point logical(LPARAM raw) const {
        if (!w || !h) return {-1, -1};
        return {MulDiv(GET_X_LPARAM(raw)-x, Width, w), MulDiv(GET_Y_LPARAM(raw)-y, Height, h)};
    }
};

constexpr COLORREF Ink = RGB(14, 39, 57), Panel = RGB(17, 47, 65), Light = RGB(255, 245, 220);
constexpr COLORREF Dim = RGB(172, 201, 200), Mint = RGB(107, 224, 196), Sun = RGB(255, 175, 82);
constexpr COLORREF Coral = RGB(237, 81, 55), White = RGB(255, 255, 249);
enum Face { Tiny, Small, Body, Label, Head, Metric, Title, FaceCount };
struct Fonts {
    HFONT data[FaceCount]{};
    Fonts() {
        constexpr int heights[FaceCount] = {15, 16, 18, 20, 26, 34, 62};
        for (int i = 0; i < FaceCount; ++i) {
            data[i] = CreateFontW(-heights[i], 0, 0, 0, i >= Label || i == Tiny ? FW_BOLD : FW_NORMAL,
                FALSE, FALSE, FALSE, DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH, i == Tiny || i == Metric ? L"Consolas" : L"Microsoft YaHei UI");
        }
    }
    ~Fonts() { for (auto font : data) if (font) DeleteObject(font); }
    Fonts(const Fonts&) = delete;
    Fonts& operator=(const Fonts&) = delete;
};

struct Canvas {
    HDC dc;
    const Fonts& fonts;
    void fill(COLORREF color) const {
        SelectObject(dc, GetStockObject(NULL_PEN));
        SelectObject(dc, GetStockObject(DC_BRUSH));
        SetDCBrushColor(dc, color);
    }
    void rect(int l, int t, int r, int b, COLORREF c) const {
        RECT box{l,t,r,b};
        SetDCBrushColor(dc, c);
        FillRect(dc, &box, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
    }
    void box(RECT r, COLORREF c, int radius = 14) const {
        fill(c);
        RoundRect(dc, r.left, r.top, r.right, r.bottom, radius, radius);
    }
    void disk(int x, int y, int rx, int ry, COLORREF c) const {
        fill(c);
        Ellipse(dc, x-rx, y-ry, x+rx+1, y+ry+1);
    }
    void poly(COLORREF c, std::initializer_list<POINT> pts) const {
        fill(c);
        Polygon(dc, pts.begin(), static_cast<int>(pts.size()));
    }
    void line(int x, int y, int x2, int y2, COLORREF c) const {
        SelectObject(dc, GetStockObject(DC_PEN));
        SetDCPenColor(dc, c);
        MoveToEx(dc, x, y, nullptr);
        LineTo(dc, x2, y2);
    }
    void text(int x, int y, int w, int h, Face face, COLORREF c, const wchar_t* value, UINT align=DT_LEFT) const {
        RECT bounds{x, y, x+w, y+h};
        SelectObject(dc, fonts.data[face]);
        SetTextColor(dc, c);
        DrawTextW(dc, value, -1, &bounds, DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX | align);
    }
};

COLORREF blend(COLORREF a, COLORREF b, int i, int n) {
    return RGB((GetRValue(a)*(n-i) + GetRValue(b)*i)/n,
               (GetGValue(a)*(n-i) + GetGValue(b)*i)/n,
               (GetBValue(a)*(n-i) + GetBValue(b)*i)/n);
}
void gradient(const Canvas& c, int y, int end, COLORREF a, COLORREF b) {
    for (int k = 0; k < 80; ++k)
        c.rect(0, y+(end-y)*k/80, Width, y+(end-y)*(k+1)/80, blend(a,b,k,79));
}

void coast(const Canvas& c, bool playing, unsigned elapsed) {
    const int sea = playing ? 190 : 332;
    const int sunX = playing ? 869 : 540;
    gradient(c, 0, sea, RGB(127,199,202), RGB(255,217,161));
    const int radius = playing ? 54 : 75;
    c.disk(sunX, sea-73, radius+5, radius+5, RGB(255,211,145));
    c.disk(sunX, sea-73, radius, radius, Light);
    for (int i = 0; i < 3; ++i) {
        const int x = sunX - 145 - i * 39, y = sea - 102 + i*i*7;
        c.poly(Panel, {{x-11,y-5},{x,y-1},{x+11,y-5},{x,y+2}});
    }
    c.poly(RGB(118,163,164), {{0,sea-97},{84,sea-56},{165,sea-74},{285,sea-14},
        {390,sea-44},{498,sea-9},{625,sea-54},{750,sea-84},{830,sea-45},{953,sea-17},
        {1080,sea-80},{1080,sea},{0,sea}});
    c.poly(RGB(68,118,132), {{0,sea-43},{121,sea-26},{230,sea-40},{330,sea},
        {580,sea},{729,sea-48},{823,sea-47},{863,sea-13},{1080,sea-31},{1080,sea},{0,sea}});
    // Signal tower and the breakwater.
    const int tower = playing ? 162 : 112;
    c.poly(Light, {{tower-7,sea-80},{tower+7,sea-80},{tower+14,sea-12},{tower-14,sea-12}});
    c.poly(Coral, {{tower-10,sea-58},{tower+10,sea-66},{tower+12,sea-46},{tower-12,sea-38}});
    c.rect(tower-8,sea-96,tower+9,sea-82,Ink);
    c.rect(tower-5,sea-93,tower+5,sea-85,Sun);
    c.poly(Coral, {{tower-13,sea-96},{tower,sea-107},{tower+13,sea-96}});
    c.rect(tower-15,sea-82,tower+15,sea-78,Ink);
    c.poly(Panel, {{0,sea-26},{tower-41,sea-15},{tower,sea-21},{tower+30,sea-13},
        {tower+75,sea-7},{tower+85,sea},{0,sea}});
    gradient(c,sea,Height,RGB(52,157,160),RGB(13,63,89));
    for (int i = 0; i < 97; ++i) {
        const int y = sea + 4 + (i*71) % (Height-sea);
        const int x = (i*397)%Width + rounded(9 * std::sin(elapsed*0.0018 + i));
        c.rect(x, y, x+9+(i*27)%49, y+1+(i%3), blend(RGB(111,193,185), RGB(29,95,121), y-sea, Height-sea));
    }
    for (int k = 0; k < 20; ++k) {
        const int w = 8 + (k*41)%59;
        const int x = sunX + rounded(20 * std::sin(elapsed*0.002 + k*1.6));
        const int y = sea + 4 + k*5 + k*k/5;
        c.rect(x-w,y,x+w,y+2,blend(RGB(255,227,153), RGB(53,143,151), k,19));
    }
}

void buoy(const Canvas& c, Point p, int r) {
    const int x = p.x, y = p.y;
    c.disk(x,y+r+r/4,r+12,7,RGB(14,74,95));
    c.rect(x-r/4,y+r/2,x+r/4,y+r+r/4,Panel);
    c.box({x-r/2-4,y+r+2,x+r/2+4,y+r+r/4+2},Sun,8);
    c.disk(x,y+4,r+4,r+4,Ink);
    c.disk(x,y,r+2,r+2,Panel);
    c.disk(x,y,r,r,Light);
    c.disk(x,y,r*83/100,r*83/100,Coral);
    c.disk(x,y,r*58/100,r*58/100,Light);
    c.disk(x,y,r/3,r/3,Coral);
    c.disk(x,y,r/9,r/9,Sun);
}

void crosshair(const Canvas& c, Point p,int gap=6,COLORREF color=White) {
    const int x=p.x, y=p.y;
    for (int j : {-1,1}) {
        const int a = j < 0 ? -11-gap : gap;
        c.rect(x+a-1,y-2,x+a+12,y+3,Ink);
        c.rect(x-2,y+a-1,x+3,y+a+12,Ink);
        c.rect(x+a,y-1,x+a+11,y+2,color);
        c.rect(x-1,y+a,x+2,y+a+11,color);
    }
    c.disk(x,y,3,3,Ink);
    c.disk(x,y,1,1,color);
}

void effects(const Canvas& c, const Round& r) {
    if (r.elapsed >= r.effectUntil) return;
    const int t = 360 - static_cast<int>(r.effectUntil-r.elapsed);
    const Point p = r.impact;
    wchar_t caption[32]{};
    if (r.award) {
        swprintf_s(caption, L"+%u", r.award);
        for (int i = 0; i < 11; ++i) {
            const int distance = 20 + t/(4+i%4);
            c.disk(p.x+rounded(distance*std::sin(i*0.572)),
                p.y+rounded(distance*std::cos(i*0.572))+t*t/3300,3,3,i%2 ? Light : Sun);
        }
    } else {
        wcscpy_s(caption,L"脱靶");
    }
    const int x = std::clamp(p.x, 50, Width-50);
    const int y = (std::max)(p.y-52-t/11, Top+2);
    c.box({x-43,y,x+43,y+32},Ink,10);
    c.text(x-43,y,86,32,Label,r.award ? Sun : White,caption,DT_CENTER);
}

bool enabled(const wchar_t* name) {
    wchar_t v[2]{};
    return GetEnvironmentVariableW(name, v, 2) == 1 && v[0] == L'1';
}

void menu(const Canvas& c, const Game& g) {
    const bool paused = g.screen == Screen::Paused;
    const bool home = g.screen == Screen::Home;
    const bool available = g.configured();
    c.rect(60,52,103,58,Coral);
    c.text(118,41,400,30,Tiny,Ink,L"T I D E L I N E   /   HARBOR  01");
    c.text(56,80,560,86,Title,Ink,home ? L"潮汐靶场" : paused ? L"已暂停" : L"练习完成");
    wchar_t buf[112]{};
    if (home) {
        c.text(61,168,560,33,Label,Ink,L"30 秒移动靶练习   ·   靶心加分，连中有奖");
    } else {
        const auto& r = g.round;
        swprintf_s(buf,L"%u 分    ·    命中 %u / %u    ·    准确率 %u%%",r.score,r.hits,r.shots,r.accuracy());
        c.text(61,163,560,34,Label,Ink,buf);
        if (paused) swprintf_s(buf,L"还剩 %u 秒   /   采样已停止，待发队列已清空",(RoundMs-r.elapsed+999u)/1000u);
        else swprintf_s(buf,L"最长连中 %u 次   /   本次运行最高 %u 分",r.longest,g.best);
        c.text(61,200,560,28,Body,Ink,buf);
    }
    buoy(c,{498,408},48);
    buoy(c,{146,439},41);
    buoy(c,{315,496},89);
    crosshair(c,{339,481});
    c.text(61,633,560,29,Small,Light,L"移动鼠标或用方向键瞄准    /    左键或空格射击");

    c.box({653,36,1041,663},Panel,38);
    c.text(695,68,303,28,Tiny,Mint,L"01    /    TARGET PRACTICE");
    c.text(695,107,305,43,Head,White,paused ? L"对局暂停" : L"练习规则");
    c.text(695,166,305,30,Body,Light,L"命中 100 分，靶心额外 50 分");
    c.text(695,203,305,30,Body,Light,L"连中每次加 5 分，最高加 50 分");
    c.text(695,240,305,30,Body,Light,L"Esc 暂停或恢复，F2 勾选或撤回");
    c.rect(695,291,1000,292,RGB(63,96,106));
    c.text(695,306,305,30,Label,Mint,paused ? L"本局设置" : L"可选在线服务");
    c.text(695,334,305,24,Small,Dim,paused ? L"暂停输入采样，保留会话心跳" : L"仅勾选并开局后登录、上传");
    const bool canToggle = g.consent || (available && !paused);
    if (canToggle && inside(OptionButton,g.hover))
        c.box(OptionButton,RGB(33,69,85),10);
    c.box({698,369,722,393},g.consent ? Mint : Dim,6);
    if (g.consent) {
        c.poly(Ink,{{702,381},{706,379},{710,384},{717,375},{720,378},{710,389}});
    } else c.box({700,371,720,391},Panel,4);
    const wchar_t* label = g.consent ? L"已同意本局上传，点击撤回" :
        paused ? L"本局仅本地游玩" : available ? L"同意本局加密上传游戏动作" : L"未配置服务，仅本地游玩";
    c.text(733,359,267,45,Body,canToggle ? White : Dim,label);
    c.text(695,405,305,24,Small,Dim,L"25 Hz 移动与动作、靶位和命中关系");
    c.text(695,433,305,24,Small,Dim,L"驱动开启时含硬件、进程与模块信息");
    swprintf_s(buf,L"驱动 %ls   /   页计数 %ls   /   TPM %ls",
        enabled(L"EG_GAME_REQUIRE_DRIVER") ? L"必需" : enabled(L"EG_GAME_DRIVER") ? L"开" : L"关",
        enabled(L"EG_GAME_METRICS") ? L"开" : L"关",
        enabled(L"EG_GAME_TPM") ? L"开" : L"关");
    c.text(695,463,305,27,Small,Mint,buf);
    c.text(695,490,305,23,Small,g.evaluation ? Sun : Dim,
        g.evaluation ? L"F3 自愿留存化名行为特征评估 · 开" : L"F3 自愿留存化名行为特征评估 · 关");
    c.box(StartButton,inside(StartButton,g.hover) ? RGB(255,202,124) : Sun,19);
    c.text(715,524,180,61,Label,Ink,paused ? L"继续练习" : home ? L"开始练习" : L"再来一局");
    c.text(897,524,82,61,Tiny,Ink,L"ENTER  >",DT_RIGHT);
    c.text(695,595,305,44,Small,paused && inside(EndButton,g.hover) ? Sun : Dim,
        paused ? L"结束本局   ·   End" : g.consent ? L"本局授权有效，下一局重新选择" : L"默认本地运行，不采样、不上传",DT_CENTER);
}

void gameplay(const Canvas& c, const Game& g) {
    const Round& r = g.round;
    for (const auto& target : r.targets)
        if (target.respawn <= r.elapsed) buoy(c, target.center, target.radius);
    effects(c,r);
    crosshair(c,r.aim(),(r.mouse&play::Secondary)?3:r.gap,r.tint==1?Mint:r.tint==2?Sun:White);
    c.rect(0,0,Width,Top,Ink);
    c.rect(0,Bottom,Width,Height,Ink);
    c.text(36,20,174,29,Tiny,Mint,L"T I D E L I N E");
    c.text(36,46,165,31,Label,White,L"潮汐靶场");
    wchar_t buf[64]{};
    const auto metric = [&](int x, const wchar_t* name, const wchar_t* value, COLORREF color) {
        c.text(x,13,156,26,Small,Dim,name);
        c.text(x,39,156,47,Metric,color,value);
    };
    swprintf_s(buf,L"%06u",r.score);
    metric(224,L"得分",buf,White);
    swprintf_s(buf,L"%u%%",r.accuracy());
    metric(416,L"准确率",buf,White);
    swprintf_s(buf,L"x%u",r.streak);
    metric(580,L"连续命中",buf,Mint);
    const unsigned tenths = (RoundMs - r.elapsed + 99) / 100;
    swprintf_s(buf,L"%02u.%u",tenths/10, tenths%10);
    metric(744,L"剩余秒数",buf,tenths > 50 ? Sun : RGB(255,118,89));
    c.rect(0,Top-4,static_cast<int>((RoundMs-r.elapsed)*Width/RoundMs),Top,Sun);
    c.box(PauseButton,inside(PauseButton,g.hover) ? RGB(60,96,106) : RGB(37,72,88),13);
    c.text(939,26,105,50,Body,White,L"暂停 Esc",DT_CENTER);
    c.text(36,Bottom,451,Height-Bottom,Small,Light,L"鼠标 / 方向键瞄准      左键 / 空格射击      Esc 暂停");
    c.disk(510,666,5,5,g.consent ? Mint : Dim);
    c.text(526,Bottom,g.consent ? 335 : 518,g.consent ? 38 : Height-Bottom,Small,g.consent ? Mint : Dim,g.status().c_str());
    if (g.consent) {
        const auto stats=g.stats();
        swprintf_s(buf,L"批 %u    图 %u    推理 %u    丢弃 %u    异常 %u",stats.sent,stats.rangeGraphs,
            stats.predictions,stats.dropped,stats.failures);
        c.text(526,Bottom+32,335,32,Tiny,Dim,buf);
        c.box(RevokeButton,inside(RevokeButton,g.hover) ? RGB(82,81,72) : RGB(37,72,88),12);
        c.text(871,642,173,45,Body,Sun,L"撤回授权   F2",DT_CENTER);
    }
}

class BackBuffer {
    HDC dc{};
    HBITMAP bitmap{};
    HGDIOBJ old{};
    int width{}, height{};
    Fonts fonts;
    void release() {
        if (dc && old) SelectObject(dc, old);
        if (bitmap) DeleteObject(bitmap);
        if (dc) DeleteDC(dc);
        dc = nullptr;
        bitmap = nullptr;
        old = nullptr;
    }
public:
    ~BackBuffer() { release(); }
    void draw(HDC window, int w, int h, Game& game) {
        const View v(w,h);
        if (!v.w || !v.h) return;
        if (!dc || w != width || h != height) {
            release();
            width = w;
            height = h;
            dc = CreateCompatibleDC(window);
            bitmap = CreateCompatibleBitmap(window,w,h);
            if (dc && bitmap) old = SelectObject(dc,bitmap);
            if (!old) { release(); return; }
        }
        const int state = SaveDC(dc);
        if (!state) return;
        const Canvas c{dc,fonts};
        c.rect(0,0,w,h,Ink);
        SetMapMode(dc,MM_ANISOTROPIC);
        SetWindowExtEx(dc,Width,Height,nullptr);
        SetViewportExtEx(dc,v.w,v.h,nullptr);
        SetViewportOrgEx(dc,v.x,v.y,nullptr);
        IntersectClipRect(dc,0,0,Width,Height);
        SetBkMode(dc,TRANSPARENT);
        const bool running = game.screen == Screen::Playing;
        coast(c,running,running ? game.round.elapsed : 0u);
        if (running) gameplay(c,game);
        else menu(c,game);
        RestoreDC(dc,state);
        if (BitBlt(window,0,0,w,h,dc,0,0,SRCCOPY)) game.present();
    }
};

#ifdef EG14_DEMO_CHECK
// Only in the disposable headless test build. No window, OS input or screen
// capture. Render into a private bitmap and drive the normal game handlers.
int checkGameHost(bool flagged) {
    if (selfTest()!=0 || enabled(L"EG_GAME_DRIVER") || enabled(L"EG_GAME_REQUIRE_DRIVER") ||
        enabled(L"EG_GAME_TPM") || enabled(L"EG_GAME_METRICS")) return 40;
    wchar_t url[128]{};
    const DWORD len=GetEnvironmentVariableW(L"EG_GAME_URL",url,_countof(url));
    if (!len || len>=_countof(url) || std::wstring_view(url).find(L"http://127.0.0.1:")!=0) return 41;
    struct Surface {
        HDC dc=CreateCompatibleDC(nullptr);
        HBITMAP pixels=CreateBitmap(Width,Height,1,32,nullptr);
        HGDIOBJ old=dc && pixels ? SelectObject(dc,pixels) : nullptr;
        ~Surface() {
            if (old) SelectObject(dc,old);
            if (pixels) DeleteObject(pixels);
            if (dc) DeleteDC(dc);
        }
    } surface;
    if (!surface.old) return 42;
    Game game;
    BackBuffer buffer;
    game.focused=true;
    game.key(VK_F2,true,false,0);
    game.key(VK_RETURN,true,false,0);
    if (!game.consent || game.evaluation || game.screen!=Screen::Playing) return 43;
    const auto start=GetTickCount64();
    for (unsigned ms=40;ms<=9000;ms+=40) {
        const auto now=GetTickCount64();
        if (now<start+ms) Sleep(static_cast<DWORD>(start+ms-now));
        game.tick(ms);
        if (flagged && ms%1000%80==40) {
            const auto here=game.round.aim();
            game.pointer(here,WM_RBUTTONDOWN,ms,MK_RBUTTON);
            game.pointer(here,WM_RBUTTONUP,ms,0);
        }
        if (ms%1000==400 || (flagged && ms%1000==880)) {
            const auto point=game.round.targets[(ms/1000+(ms%1000==880?2:0))%3].center;
            game.pointer(point,WM_MOUSEMOVE,ms,0);
            buffer.draw(surface.dc,Width,Height,game);
            // The precision control must actually land within 3 pixels.
            // At the fastest target speed 12 ms of travel exceeds that band.
            game.pointer(point,WM_LBUTTONDOWN,ms+(flagged?1:12),MK_LBUTTON);
            game.pointer(point,WM_LBUTTONUP,ms+24,0);
            if (flagged && game.round.counts.rapidCenters!=game.round.counts.shots) return 49;
        }
        if (!game.consent || game.offlineFallback) return 44;
    }
    for (int n=0;n<200 && game.stats().sent<9;++n) Sleep(25);
    const auto stats=game.stats();
    if (stats.sent!=9 || stats.rangeBatches!=9 || stats.failures || stats.dropped || !stats.heartbeats) return 45;
    const unsigned expected=flagged?18u:9u;
    if (stats.rangeGraphs!=6 || game.round.shots!=expected || game.round.hits!=expected) return 46;
    if (enabled(L"EG14_EXPECT_INFERENCE") && stats.predictions!=5) return 47;
    Sleep(1200); // The service independently checks completed inferences.
    if (flagged && game.stats().heartbeats<2) return 48;
    game.end(true);
    return 0;
}
#endif

RECT client(HWND window) {
    RECT rect{};
    GetClientRect(window,&rect);
    return rect;
}

struct Host {
    Game game;
    BackBuffer buffer;
    std::future<eg16::Result> integrity;
    ULONGLONG nextCheck{};
    // No file I/O, hashing or locks on the input/render path. One job at a time.
    void pollIntegrity(HWND window) {
        const auto now=GetTickCount64();
        if (integrity.valid()) {
            if (integrity.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return;
            const auto r=integrity.get();
            const auto label=r.verdict==eg16::Verdict::verified ? L"校验一致" :
                             r.verdict==eg16::Verdict::mismatch ? L"校验不符" : L"校验不完整";
            const std::wstring title=std::wstring(L"潮汐靶场   ·   TIDELINE   |   ")+label+L"   "+
                std::to_wstring(r.files)+L" 个文件 / "+std::to_wstring(r.sections)+L" 个代码节   "+r.detail;
            SetWindowTextW(window,title.c_str());
            nextCheck=now+60000;
        } else if (now>=nextCheck) {
            try { integrity=std::async(std::launch::async,eg16::VerifyGameIntegrity); }
            catch (...) {
                SetWindowTextW(window,L"潮汐靶场   ·   TIDELINE   |   校验线程不可用");
                nextCheck=now+60000;
            }
        }
    }
    bool tracking{}, ticking{};
    HCURSOR arrow{LoadCursorW(nullptr,MAKEINTRESOURCEW(32512))};

    void cursor() const {
        SetCursor(game.screen == Screen::Playing && arena(game.hover) ? nullptr : arrow);
    }
    void sync(HWND window) {
        const bool run = game.screen == Screen::Playing;
        if (run == ticking) return;
        if (run) {
            if (!SetTimer(window,GameTimer,16,nullptr)) game.pause();
            else ticking = true;
        } else {
            KillTimer(window, GameTimer);
            ticking = false;
        }
        if (tracking) cursor();
    }
    LRESULT message(HWND window, UINT msg, WPARAM wp, LPARAM lp) {
        bool redraw = true;
        switch (msg) {
        case WM_ERASEBKGND: return 1;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(window,&ps);
            const RECT r = client(window);
            if (dc) buffer.draw(dc,r.right,r.bottom,game);
            EndPaint(window,&ps);
            return 0;
        }
        case WM_SETCURSOR:
            if (LOWORD(lp) != HTCLIENT) return DefWindowProcW(window,msg,wp,lp);
            cursor();
            return TRUE;
        case WM_SETFOCUS:
            game.focused = GetForegroundWindow() == window;
            break;
        case WM_KILLFOCUS:
            game.focused = false;
            game.pause();
            break;
        case WM_ACTIVATE:
        case WM_ACTIVATEAPP:
            if ((msg == WM_ACTIVATE && LOWORD(wp) == WA_INACTIVE) ||
                (msg == WM_ACTIVATEAPP && !wp)) {
                game.focused = false;
                game.pause();
                sync(window);
                InvalidateRect(window,nullptr,FALSE);
            }
            return DefWindowProcW(window,msg,wp,lp);
        case WM_CANCELMODE:
        case WM_ENTERMENULOOP:
        case WM_ENTERSIZEMOVE:
        case WM_SIZE:
            game.pause();
            sync(window);
            InvalidateRect(window,nullptr,FALSE);
            return DefWindowProcW(window,msg,wp,lp);
        case WM_TIMER:
            if (wp==IntegrityTimer) { pollIntegrity(window); return 0; }
            if (wp != GameTimer || !ticking) return 0;
            game.tick(GetTickCount64());
            break;
        case WM_KEYDOWN:
        case WM_KEYUP:
            if (!commandFor(wp) && wp != VK_F2 && wp != VK_F3 && wp != VK_RETURN && wp != VK_ESCAPE && wp != VK_END)
                return 0;
            game.key(wp,msg == WM_KEYDOWN,msg == WM_KEYDOWN && (lp & (1L<<30)) != 0,GetTickCount64());
            break;
        case WM_MOUSEMOVE:
        case WM_MOUSEWHEEL:
        case WM_XBUTTONDOWN:
        case WM_XBUTTONUP:
        case WM_MBUTTONDOWN:
        case WM_MBUTTONUP:
        case WM_RBUTTONDOWN:
        case WM_RBUTTONUP:
        case WM_LBUTTONDOWN:
        case WM_LBUTTONUP: {
            if (!tracking) {
                TRACKMOUSEEVENT leave{sizeof(leave),TME_LEAVE,window,0};
                tracking = TrackMouseEvent(&leave) != FALSE;
            }
            const RECT bounds = client(window);
            if (msg==WM_MOUSEWHEEL) {
                POINT point{GET_X_LPARAM(lp),GET_Y_LPARAM(lp)};
                if (!ScreenToClient(window,&point)) return 0;
                lp=MAKELPARAM(point.x,point.y);
            }
            const Point p = View(bounds.right,bounds.bottom).logical(lp);
            const auto before = game.screen;
            const auto previous = game.hover;
            game.pointer(p,msg,GetTickCount64(),wp);
            redraw = msg != WM_MOUSEMOVE || before != game.screen ||
                (before != Screen::Playing && (inside(StartButton,p) != inside(StartButton,previous) ||
                    inside(OptionButton,p) != inside(OptionButton,previous) ||
                    inside(EndButton,p) != inside(EndButton,previous)));
            cursor();
            break;
        }
        case WM_MOUSELEAVE:
            tracking = false;
            game.hover = {-1,-1};
            game.pause();
            break;
        case WM_CLOSE:
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            KillTimer(window,IntegrityTimer);
            game.end();
            sync(window);
            PostQuitMessage(0);
            return 0;
        default: return DefWindowProcW(window,msg,wp,lp);
        }
        sync(window);
        if (redraw) InvalidateRect(window,nullptr,FALSE);
        return 0;
    }
};

LRESULT CALLBACK rangeProc(HWND window, UINT msg, WPARAM wp, LPARAM lp) noexcept {
    try {
        auto* host = reinterpret_cast<Host*>(GetWindowLongPtrW(window,GWLP_USERDATA));
        if (msg == WM_NCCREATE) {
            host = static_cast<Host*>(reinterpret_cast<const CREATESTRUCTW*>(lp)->lpCreateParams);
            SetWindowLongPtrW(window,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(host));
        }
        if (host) return host->message(window,msg,wp,lp);
        return DefWindowProcW(window,msg,wp,lp);
    } catch (...) {
        PostQuitMessage(11);
        return 0;
    }
}
} // namespace

int WINAPI wWinMain(_In_ HINSTANCE instance, _In_opt_ HINSTANCE, _In_ PWSTR args, _In_ int show) try {
    if (args && *args) {
        std::wstring_view command(args);
        const auto trailing=command.find_last_not_of(L" \t\r\n");
        command=command.substr(0,trailing+1);
        if (command==L"--self-test") return selfTest();
        if (command==L"--verify-integrity") {
            const auto r=eg16::VerifyGameIntegrity();
            const int code=r.verdict==eg16::Verdict::verified ? 0 :
                           r.verdict==eg16::Verdict::mismatch ? 3 : 2;
            const auto line=std::wstring(code==0 ? L"verified" : code==3 ? L"mismatch" : L"incomplete")+
                L" files="+std::to_wstring(r.files)+L" modules="+std::to_wstring(r.modules)+
                L" sections="+std::to_wstring(r.sections)+L" "+r.detail+L"\r\n";
            char bytes[8192];
            int n=WideCharToMultiByte(CP_UTF8,0,line.data(),static_cast<int>(line.size()),
                                      bytes,sizeof(bytes),nullptr,nullptr);
            DWORD written{};
            if (n>0) WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),bytes,static_cast<DWORD>(n),&written,nullptr);
            return code;
        }
#ifdef EG14_DEMO_CHECK
        if (command==L"--loopback-test") return checkGameHost(false);
        if (command==L"--loopback-flagged") return checkGameHost(true);
#endif
        if (!command.empty()) return 14;
    }
    SetProcessDPIAware();
    auto host = std::make_unique<Host>();
    WNDCLASSW wc{};
    wc.lpfnWndProc = rangeProc;
    wc.hInstance = instance;
    wc.hCursor = host->arrow;
    wc.lpszClassName = WindowClass;
    if (!RegisterClassW(&wc)) return 9;
    RECT work{0,0,Width+100,Height+100};
    SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0);
    const View v((std::min)(Width, static_cast<int>(work.right-work.left)-56),
                 (std::min)(Height, static_cast<int>(work.bottom-work.top)-92));
    RECT outer{0,0,v.w,v.h};
    AdjustWindowRect(&outer,WS_OVERLAPPEDWINDOW,FALSE);
    const int w = outer.right-outer.left, h = outer.bottom-outer.top;
    HWND window = CreateWindowExW(0,WindowClass,L"潮汐靶场   ·   TIDELINE",WS_OVERLAPPEDWINDOW,
        (work.left+work.right-w)/2,(work.top+work.bottom-h)/2,w,h,nullptr,nullptr,instance,host.get());
    if (!window) return 10;
    if (SetTimer(window,IntegrityTimer,1000,nullptr)) host->pollIntegrity(window);
    else SetWindowTextW(window,L"潮汐靶场   ·   TIDELINE   |   校验计时器不可用");
    ShowWindow(window,show);
    UpdateWindow(window);
    MSG msg{};
    BOOL result;
    // Game controls use only window action messages. No character translation.
    while ((result = GetMessageW(&msg,nullptr,0,0)) > 0) DispatchMessageW(&msg);
    return result < 0 ? 12 : static_cast<int>(msg.wParam);
} catch (...) { return 13; }

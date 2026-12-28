#include <play_input.hpp>
#include <cassert>
#include <cstdio>
#include <limits>
#include <type_traits>

using namespace eg::play;
constexpr Gate enabled{true,true,true,false};

static void boundaries() {
    EG_CLOUD_PLAY_BATCH b{};
    Sampler s(10);
    assert(s.start(100,enabled,Secondary,Forward)==Status::Ok);
    assert(s.feed(101,enabled,{3,-5,120,Primary,Ability})==Status::Ok);
    assert(s.feed(118,enabled,{7,8,0,0,0})==Status::Ok);
    assert(s.feed(139,enabled,{0,0,-10,Middle,Jump})==Status::Ok);
    assert(s.feed(140,enabled,{-11,24,-120,Middle,Jump})==Status::Ok);
    assert(s.tick(1099,enabled)==Status::Ok && !s.take(enabled,b));
    assert(s.tick(1100,enabled)==Status::Ok && s.take(enabled,b));
    assert(b.Sequence==1 && b.FrameCount==25 && b.ActionCount==10 && b.Size==sizeof b);
    auto& f=b.Frames[0];
    assert(f.Dx==10 && f.Dy==3 && f.Wheel==110);
    assert(f.Mouse==Middle && f.MousePressed==(Primary|Middle) && f.MouseReleased==(Primary|Secondary));
    assert(f.Actions==Jump && f.ActionsPressed==(Jump|Ability) && f.ActionsReleased==(Forward|Ability));
    assert(b.Frames[1].Dx==-11 && b.Frames[1].Dy==24 && b.Frames[1].Wheel==-120);
    for (unsigned i=1; i<25; ++i) {
        const auto& r=b.Frames[i];
        assert(r.Actions==Jump && r.Mouse==Middle);
        assert(!r.ActionsPressed && !r.ActionsReleased && !r.MousePressed && !r.MouseReleased);
        if (i>1) assert(!r.Dx && !r.Dy && !r.Wheel);
    }
    assert(s.finish(1219,enabled)==Status::Ok && s.take(enabled,b));
    assert(b.Sequence==2 && b.FrameCount==2 && b.Frames[1].Actions==Jump);
    assert(!s.take(enabled,b) && !b.Size);
}

static void cadence() {
    EG_CLOUD_PLAY_BATCH b{};
    Sampler s(10);
    constexpr std::uint64_t start=8'000'000'000ULL;
    assert(s.start(start,enabled)==Status::Ok);
    unsigned batches=0;
    // One hour of irregular host ticks, from 1 to 69 ms apart.
    constexpr unsigned end=3'600'000;
    for (unsigned ms=0; ms<end;) {
        ms+=1+ms%69;
        if (ms>end) ms=end;
        assert(s.tick(start+ms,enabled)==Status::Ok);
        if (s.take(enabled,b)) {
            assert(b.FrameCount==25 && b.Sequence==++batches);
            for (const auto& f:b.Frames) assert(!f.Actions && !f.Mouse && !f.Dx && !f.Dy);
        }
        assert(batches==ms/1000);
    }
    assert(batches==3600);
    s.stop();
    assert(s.start(start+end,enabled)==Status::Ok);
    for (unsigned i=0;i<1000;++i)
        assert(s.feed(start+end+i,enabled,{1,-2,0,i%2?31u:0u,i%2?1023u:0u})==Status::Ok);
    assert(s.tick(start+end+1000,enabled)==Status::Ok && s.take(enabled,b));
    for (const auto& f:b.Frames) {
        assert(f.Dx==40 && f.Dy==-80 && f.Mouse==31 && f.Actions==1023);
        assert(f.ActionsPressed==1023 && f.ActionsReleased==1023 && f.MousePressed==31 && f.MouseReleased==31);
    }
}

static void restrictions() {
    Sampler s(10);
    EG_CLOUD_PLAY_BATCH b{};
    const Gate denied[]={{false,true,true,false},{true,false,true,false},
                         {true,true,false,false},{true,true,true,true},{}};
    for (const Gate g:denied) {
        assert(s.start(0,g)==Status::Paused);
        assert(s.start(1,enabled)==Status::Ok);
        assert(s.feed(2,enabled,{3,4,5,1,1})==Status::Ok);
        assert(s.tick(1001,enabled)==Status::Ok);
        assert(s.feed(1002,g,{})==Status::Paused);
        assert(!s.take(enabled,b) && !b.Size && !b.Frames[0].Dx);
        assert(s.tick(1003,enabled)==Status::Paused);
    }
    for (unsigned n=0;n<=10;++n) {
        Sampler limited(n);
        const unsigned high=1u<<n;
        assert(limited.start(0,enabled,0,high)==Status::Invalid);
        assert(limited.start(0,enabled,31,high-1)==Status::Ok);
        assert(limited.feed(1,enabled,{0,0,0,0,high})==Status::Invalid);
        assert(limited.tick(1000,enabled)==Status::Paused);
    }
    for (unsigned n=11;n<512;++n) assert(Sampler(n).start(0,enabled)==Status::Invalid);
    assert(Sampler(0xffffffffu).start(0,enabled)==Status::Invalid);
    assert(Sampler(1,0).start(0,enabled)==Status::Invalid);
    assert(s.start(0,enabled,32)==Status::Invalid);
    assert(s.start(0,enabled)==Status::Ok);
    assert(s.feed(1,enabled,{32767,-32768,32767,0,0})==Status::Ok);
    assert(s.feed(2,enabled,{1,0,0,0,0})==Status::Overflow);
    assert(s.start(0,enabled)==Status::Ok);
    assert(s.feed(0,enabled,{0,0,(std::numeric_limits<int>::min)(),0,0})==Status::Overflow);
    assert(s.start(50,enabled)==Status::Ok && s.tick(49,enabled)==Status::Gap);
    assert(s.start(0,enabled)==Status::Ok && s.tick(1001,enabled)==Status::Gap);
    assert(s.start(0,enabled)==Status::Ok);
    for (unsigned i=1;i<=4;++i) assert(s.tick(i*1000,enabled)==Status::Ok);
    assert(s.tick(5000,enabled)==Status::Backpressure);
    for (unsigned i=0;i<4;++i) assert(s.take(enabled,b) && b.FrameCount==25);
    assert(!s.take(enabled,b));
    Sampler last(1,MaxSequence);
    assert(last.start(0,enabled)==Status::Ok && last.tick(1000,enabled)==Status::Ok);
    assert(last.tick(2000,enabled)==Status::Exhausted && last.take(enabled,b) && b.Sequence==MaxSequence);
}

int main() {
    static_assert(!std::is_copy_constructible_v<Sampler>);
    boundaries();
    cadence();
    restrictions();
    std::puts("PASS V12 gameplay sampler: 90000 frames in a simulated hour, 1000 Hz source, short taps, ten actions, focus, opt-out, overflow and backpressure");
}

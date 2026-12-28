// V14 Tideline sensor. This is an experimental game-domain graph, never a
// player credential, OS thread, trusted handoff or basis for account action.
#pragma once
#include "eac_guard_cloud_sdk.h"
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <type_traits>

namespace eg14 {
struct RangeGraph {
    static constexpr const char* domain="range.render_hit.v1";
    EG_CLOUD_RELATION_LAYER layer{};
    unsigned query{};

    // The queue owns a full value copy. Borrow its layer only during submission.
    EG_CLOUD_RELATIONS view() const & noexcept {
        return {sizeof(EG_CLOUD_RELATIONS),query,1,&layer,0};
    }
    EG_CLOUD_RELATIONS view() const && = delete;
};
static_assert(std::is_trivially_copyable_v<RangeGraph>);

// Game-thread only. 'present' follows a successful display, 'shot' precedes
// the collision test and its respawn mutations. The worker sees RangeGraph
// copies, never this history. Clear it on pause, consent loss or round exit.
class RangeRelations {
    struct Reading {
        unsigned ms{};
        int x{},y{},dx{},dy{},radius{};
        int squared() const noexcept { return dx*dx+dy*dy; }
        unsigned proximity() const noexcept {
            const int d=squared(), r2=radius*radius;
            if (d>r2) return 0;
            return d<=9 ? 3u : d*9<=r2 ? 2u : 1u;
        }
    };
    using History=std::array<Reading,4>;
    struct Track {
        History tx{},rx{};
        unsigned count{};
        bool advanced{};
        void append(Reading a,Reading b) noexcept {
            if (count) {
                const auto& prev=rx[count-1];
                if (prev.ms/1000==b.ms/1000 || b.ms<=prev.ms || a.ms<=tx[count-1].ms) return;
            }
            if (count==4) {
                for (unsigned i=0;i<3;++i) {
                    tx[i]=tx[i+1]; rx[i]=rx[i+1];
                }
                --count;
            }
            tx[count]=a; rx[count]=b; ++count;
            advanced=true;
        }
    };
    using Frame=std::array<Reading,3>;
    using Order=std::array<unsigned,3>;
    std::array<Track,3> tracks{};
    Frame shown{};
    unsigned lastMs{};
    bool available{};

    template<class Round>
    static Frame read(const Round& r) noexcept {
        Frame f{};
        const auto aim=r.aim();
        if (aim.x<0 || aim.x>=1080 || aim.y<102 || aim.y>=631) return f;
        for (unsigned i=0;i<3;++i) {
            const auto& t=r.targets[i];
            if (t.respawn>r.elapsed || t.radius<1 || t.radius>100 ||
                t.center.x<0 || t.center.x>=1080 || t.center.y<102 || t.center.y>=631) continue;
            f[i]={r.elapsed,t.center.x,t.center.y,aim.x-t.center.x,aim.y-t.center.y,t.radius};
        }
        return f;
    }

    static int quantize(double value,int limit) noexcept {
        return static_cast<int>(std::lround(std::clamp(40.0*value,-double(limit),double(limit))));
    }
    // One projection of four measurements on ONE side. View A contains
    // reticle-relative geometry and overlap, view B finite differences of
    // target motion and reticle error. No absolute positions are serialized.
    static void encode(const History& h,int (&out)[32],int limit) noexcept {
        for (unsigned k=0;k<4;++k) {
            const auto& a=h[k];
            const double dist=std::sqrt(double(a.squared()));
            const unsigned j=4*k;
            out[j]=quantize(a.dx/450.0,limit);
            out[j+1]=quantize(a.dy/220.0,limit);
            out[j+2]=quantize((dist-a.radius)/(dist+a.radius),limit);
            out[j+3]=quantize(double(a.proximity())-1.0,limit);
            // Use centred differences internally and one-sided at each end.
            const auto& lo=h[k ? k-1 : 0];
            const auto& hi=h[k<3 ? k+1 : 3];
            const double perSec=1000.0/double(hi.ms-lo.ms);
            out[16+j]=quantize((hi.x-lo.x)*perSec/360.0,limit);
            out[17+j]=quantize((hi.y-lo.y)*perSec/36.0,limit);
            out[18+j]=quantize((hi.dx-lo.dx)*perSec/480.0,limit);
            out[19+j]=quantize((hi.dy-lo.dy)*perSec/240.0,limit);
        }
    }
    // A candidate is only a nearest observed vector, not the game object
    // index. An exact tie has no defensible candidate in the V11 wire format.
    static bool candidate(const EG_CLOUD_RELATION_LAYER& layer,EG_CLOUD_RELATION_PORT& port) noexcept {
        unsigned best=~0u;
        bool unique=false;
        for (unsigned i=0;i<3;++i) {
            unsigned score=0;
            for (unsigned j=0;j<32;++j) {
                const int d=layer.Tx[i][j]-port.Rx[j];
                score+=static_cast<unsigned>(d*d);
            }
            if (score<best) { best=score; port.Window.Candidate=i; unique=true; }
            else if (score==best) unique=false;
        }
        return unique;
    }
public:
    void reset() noexcept { *this=RangeRelations{}; }

    template<class Round>
    void present(const Round& r) noexcept {
        if (r.elapsed<lastMs) reset();
        if (r.elapsed>=30000) { reset(); return; }
        lastMs=r.elapsed;
        shown=read(r);
        available=true;
    }
    template<class Round>
    void shot(const Round& r) noexcept {
        if (r.elapsed<lastMs || r.elapsed>=30000) { reset(); return; }
        const unsigned age=r.elapsed-lastMs;
        lastMs=r.elapsed;
        // Message order still establishes a handoff when a coarse monotonic
        // timer assigns the same millisecond to two separately observed events.
        const bool fresh=available && age<=250;
        available=false; // A second fire event cannot reuse the old presentation.
        if (!fresh) return;
        const auto collision=read(r);
        for (unsigned i=0;i<3;++i) {
            if (shown[i].radius && collision[i].radius)
                tracks[i].append(shown[i],collision[i]);
        }
    }

    bool take(RangeGraph& out) noexcept {
        out={};
        // Slide by accepted observations, never by upload attempts. A lane
        // hidden during respawn must advance too before the next emission.
        for (const auto& t:tracks) if (t.count!=4 || !t.advanced) return false;
        Order tx{0,1,2},rx{0,1,2};
        // Order emitters by first horizontal position and receivers by last
        // proximity. Never put the lane identifier or a known owner on wire.
        std::sort(tx.begin(),tx.end(),[this](unsigned i,unsigned j){
            return tracks[i].tx[0].x<tracks[j].tx[0].x;
        });
        std::sort(rx.begin(),rx.end(),[this](unsigned i,unsigned j){
            return tracks[i].rx[3].squared()<tracks[j].rx[3].squared();
        });
        auto& layer=out.layer;
        layer.TxCount=layer.NodeCount=3;
        unsigned first=30000,last=0;
        for (unsigned n=0;n<3;++n) {
            const auto& h=tracks[tx[n]].tx;
            first=(std::min)(first,h[0].ms);
            encode(h,layer.Tx[n],120);
        }
        for (unsigned n=0;n<3;++n) {
            const auto& h=tracks[rx[n]].rx;
            auto& node=layer.Nodes[n];
            node.PortCount=1;
            auto& port=node.Ports[0];
            port.Mode=0;
            encode(h,port.Rx,95);
            if (!candidate(layer,port)) { out={}; return false; }
            auto& w=port.Window;
            w.Owner=-1; // No equivalent of the Lab's direct handoff in this game.
            w.Thread=1000+n; // Graph-local alias, not an OS identifier.
            for (unsigned k=0;k<4;++k) {
                w.Times[k]=h[k].ms/1000;
                w.Severity[k]=h[k].proximity(); // Game proximity, never risk.
            }
            w.Tail=w.Severity[3]==0 ? 42u : w.Severity[3]==1 ? 45u : 48u;
            if (h[3].ms>last) { last=h[3].ms; out.query=n; }
        }
        // This domain's layer spans the first display to the last fire event.
        // Four distinct fire seconds guarantee a duration of at least 2 s.
        layer.Dt=(last-first)/1000;
        for (auto& track:tracks) track.advanced=false;
        return true;
    }
};
} // namespace eg14

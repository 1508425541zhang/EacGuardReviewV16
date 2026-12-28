// Standalone deterministic event tests. The same graph builder is usable by
// the disposable loopback executable; no windows, drivers or player input.
#include "range_relations.hpp"
#include <cassert>
#include <cstdio>
#include <cstring>

namespace eg14_test {
struct Point { int x{},y{}; };
struct Target { unsigned respawn{}; Point center{}; int radius{}; };
struct Round {
    unsigned elapsed{};
    Point reticle{};
    Target targets[3]{};
    Point aim() const noexcept { return reticle; }
};
inline Round frame(unsigned ms) {
    Round r{};
    r.elapsed=ms;
    const double t=ms*.001;
    constexpr double phase[3]{-.45,1.95,-2.45};
    for (int i=0;i<3;++i) {
        const double angle=phase[i]+t*(.81-i*.13+t*.006);
        r.targets[i].center={540+static_cast<int>(std::lround(435*std::sin(angle))),
             228+i*144+static_cast<int>(std::lround(17*std::sin(2.7*angle)))};
        r.targets[i].radius=39+i*7;
    }
    r.reticle={480+int(ms/100%9)*15,300+int(ms/100%10)*8};
    return r;
}
inline unsigned fireMs(unsigned index) { return 450+1100*index; }
inline void sample(eg14::RangeRelations& adapter,unsigned index) {
    const auto ms=fireMs(index);
    adapter.present(frame(ms-20));
    auto contact=frame(ms);
    contact.reticle=contact.targets[index%3].center;
    adapter.shot(contact);
}
inline bool buildGraph(eg14::RangeGraph& graph) {
    eg14::RangeRelations adapter;
    for (unsigned i=0;i<4;++i) sample(adapter,i);
    return adapter.take(graph);
}
} // namespace eg14_test

#ifndef EG14_RANGE_FIXTURE_ONLY
int main() {
    using namespace eg14_test;
    eg14::RangeGraph graph{};
    assert(buildGraph(graph));
    const auto copy=graph;
    const auto v=copy.view();
    assert(v.Layers==&copy.layer && v.Layers!=&graph.layer);
    assert(v.Size==sizeof(v) && v.Query<3 && v.LayerCount==1 && !v.EpochSeconds);
    assert(std::strcmp(eg14::RangeGraph::domain,"range.render_hit.v1")==0);
    const auto& g=copy.layer;
    assert(g.Dt==3 && g.TxCount==3 && g.NodeCount==3);
    assert(g.Nodes[v.Query].Ports[0].Window.Severity[3]==3);
    // Keep the offline JS fixture's query and candidate ordering in sync.
    assert(v.Query==0);
    assert(g.Nodes[0].Ports[0].Window.Candidate==1);
    assert(g.Nodes[1].Ports[0].Window.Candidate==0);
    assert(g.Nodes[2].Ports[0].Window.Candidate==2);
    bool candidateDiffers=false;
    for (unsigned n=0;n<3;++n) {
        const auto& p=g.Nodes[n].Ports[0];
        const auto& w=p.Window;
        assert(g.Nodes[n].PortCount==1 && p.Mode==0 && w.Owner==-1);
        assert(w.Candidate<3 && w.Thread>=1000 && w.Thread<=7999);
        candidateDiffers|=w.Candidate!=n;
        assert(w.Tail==42 || w.Tail==45 || w.Tail==48);
        for (unsigned k=0;k<4;++k) assert(w.Times[k]==fireMs(k)/1000 && w.Severity[k]<=3);
        for (unsigned k=0;k<32;++k) {
            assert(g.Tx[n][k]>=-120 && g.Tx[n][k]<=120);
            assert(p.Rx[k]>=-95 && p.Rx[k]<=95);
        }
        for (unsigned k=0;k<3;++k)
            assert(std::memcmp(g.Tx[k],p.Rx,sizeof(p.Rx))!=0);
    }
    assert(candidateDiffers);

    // Change only the hit test reticle. Tx must remain identical and Rx
    // must move, even though the game still uses the same three targets.
    eg14::RangeRelations stream;
    for (unsigned i=0;i<4;++i) {
        const unsigned ms=fireMs(i);
        stream.present(frame(ms-20));
        auto contact=frame(ms);
        contact.reticle={200,260};
        stream.shot(contact);
    }
    assert(stream.take(graph));
    assert(std::memcmp(g.Tx,graph.layer.Tx,sizeof(g.Tx))==0);
    assert(std::memcmp(g.Nodes[0].Ports[0].Rx,graph.layer.Nodes[0].Ports[0].Rx,
                       sizeof(g.Nodes[0].Ports[0].Rx))!=0);
    assert(!stream.take(graph) && !graph.layer.TxCount);

    // Change only display-side aim, preserving the collision poses.
    for (unsigned i=0;i<4;++i) {
        const unsigned ms=fireMs(i);
        auto shown=frame(ms-20);
        shown.reticle={950,220};
        stream.present(shown);
        auto contact=frame(ms);
        contact.reticle=contact.targets[i%3].center;
        stream.shot(contact);
    }
    assert(stream.take(graph));
    assert(std::memcmp(g.Tx,graph.layer.Tx,sizeof(g.Tx))!=0);
    for (unsigned k=0;k<3;++k)
        assert(std::memcmp(g.Nodes[k].Ports[0].Rx,graph.layer.Nodes[k].Ports[0].Rx,
                           sizeof(g.Nodes[k].Ports[0].Rx))==0);

    for (int scenario=0;scenario<9;++scenario) {
        stream.reset();
        for (unsigned i=0;i<4;++i) {
            const unsigned ms=scenario==0 ? 100+100*i : fireMs(i);
            auto shown=frame(ms-20);
            auto contact=frame(ms);
            if (scenario==1) shown.targets[1].respawn=ms;
            if (scenario==2) contact.targets[1].respawn=ms+1;
            if (scenario==3) shown.elapsed=ms-251;
            if (scenario==4) contact.reticle.x=-1;
            if (scenario==5) shown.targets[1].radius=0;
            if (scenario==6 && i==2) stream.reset();
            if (scenario==7) for (unsigned j=1;j<3;++j) shown.targets[j]=shown.targets[0];
            if (scenario!=8) stream.present(shown);
            stream.shot(contact);
        }
        assert(!stream.take(graph) && !graph.layer.TxCount);
    }

    // Round rewind must never merge two sessions, even when a caller omits reset.
    stream.reset();
    for (unsigned i=0;i<3;++i) sample(stream,i);
    sample(stream,0);
    assert(!stream.take(graph));
    for (unsigned i=1;i<4;++i) sample(stream,i);
    assert(stream.take(graph));
    // Two shots sharing a display may not produce two entries.
    stream.reset();
    for (unsigned i=0;i<2;++i) sample(stream,i);
    stream.present(frame(2940));
    stream.shot(frame(2950)); stream.shot(frame(3010));
    assert(!stream.take(graph));
    // Distinct presentation and fire callbacks can have the same timer tick.
    for (const unsigned age : {0u,250u}) {
        stream.reset();
        for (unsigned i=0;i<4;++i) {
            const unsigned ms=fireMs(i);
            stream.present(frame(ms-age));
            auto contact=frame(ms);
            contact.reticle=contact.targets[i%3].center;
            stream.shot(contact);
        }
        assert(stream.take(graph));
    }
    // Presence and shot order can differ per target over a respawn.
    stream.reset();
    auto shown=frame(430);
    shown.targets[1].respawn=700;
    stream.present(shown); stream.shot(frame(450));
    for (unsigned i=1;i<4;++i) sample(stream,i);
    assert(!stream.take(graph));
    sample(stream,4);
    assert(stream.take(graph));

    // Continuous play yields one new four-shot window per distinct second.
    stream.reset();
    for (unsigned i=0;i<27;++i) {
        sample(stream,i);
        const bool ready=stream.take(graph);
        assert(ready==(i>=3));
        if (ready) {
            for (unsigned n=0;n<3;++n) {
                const auto& w=graph.layer.Nodes[n].Ports[0].Window;
                for (unsigned k=0;k<4;++k) assert(w.Times[k]==fireMs(i-3+k)/1000);
            }
        }
        assert(!stream.take(graph) && !graph.layer.TxCount);
        const unsigned ms=fireMs(i);
        stream.present(frame(ms+5));
        stream.shot(frame(ms+10));
        assert(!stream.take(graph)); // second shot in an already sampled second
    }
    stream.present(frame(30000));
    assert(!stream.take(graph));

    // One target misses a display during respawn. The other two have new
    // readings but cannot cause an emission until all three have advanced.
    stream.reset();
    for (unsigned i=0;i<4;++i) sample(stream,i);
    assert(stream.take(graph));
    shown=frame(fireMs(4)-20);
    shown.targets[1].respawn=fireMs(4);
    stream.present(shown);
    stream.shot(frame(fireMs(4)));
    assert(!stream.take(graph));
    stream.shot(frame(fireMs(4)+25)); // no second presentation
    assert(!stream.take(graph));
    stream.present(frame(fireMs(5)-251)); // stale presentation
    stream.shot(frame(fireMs(5)));
    assert(!stream.take(graph));
    sample(stream,6);
    assert(stream.take(graph));
    unsigned skipped=0;
    for (unsigned n=0;n<3;++n) {
        const auto& w=graph.layer.Nodes[n].Ports[0].Window;
        if (w.Times[2]==fireMs(3)/1000) ++skipped;
        else assert(w.Times[2]==fireMs(4)/1000);
        assert(w.Times[3]==fireMs(6)/1000);
    }
    assert(skipped==1 && !stream.take(graph));

    // Pause clears both partial progress and the last presented frame.
    sample(stream,7);
    stream.present(frame(fireMs(8)-20));
    stream.reset();
    stream.shot(frame(fireMs(8)));
    for (unsigned i=9;i<12;++i) sample(stream,i);
    assert(!stream.take(graph));
    sample(stream,12);
    assert(stream.take(graph));
    std::puts("PASS V14 range graph: independent projections, unknown owner, sliding windows, gaps, respawn, pause, rewind and value semantics");
    return 0;
}
#endif

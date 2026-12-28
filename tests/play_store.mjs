import assert from 'node:assert/strict';
import {PlayInput} from '../cloud/play_input.mjs';
import {makePlay} from './play_cases.mjs';

const store=new PlayInput();
const start=1800000000000;
const session={session_id:'demo',expires_at_ms:start+7200000};
const ctx={scoring:{action:'observe'}};
const decorated={...ctx,cooperation:{status:'ready'}};
store.bind(session,ctx);
assert.equal(store.view(ctx,decorated,start),decorated);
const packet=(n,at=start)=>makePlay('demo',n.toString(16).padStart(32,'0'),at,n);
const one=packet(1);
const result=store.submit(session,one,start);
assert.equal(result.summary.frame_count,25);
assert.equal(result.summary.duration_ms,1000);
assert.equal(result.summary.moving_frames,24);
assert.equal(result.summary.action_press_edges,24);
assert.equal(result.summary.mouse_press_edges,8);
assert.equal(result.summary.action_release_edges,23);
const view=store.view(ctx,decorated,start);
assert.equal(view.play_input,result.summary);
assert.equal(view.cooperation,decorated.cooperation);
assert.ok(!JSON.stringify(view).includes('"frames"'));
assert.equal(store.view({},decorated,start),decorated);
assert.equal(store.submit(session,one,start+100).duplicate,true);
assert.throws(()=>store.submit(session,{...one,sequence:2},start),{status:409});
assert.throws(()=>store.submit({...session,session_id:'different'},one,start),{status:403});
store.remove(session,start+500);
assert.equal(store.view(ctx,decorated,start+500),decorated);
assert.throws(()=>store.submit(session,one,start+500),{status:410});
assert.throws(()=>store.get(session,start+500),{status:404});

// Sustain one complete packet per second for an hour. Old receipt eviction
// must not reset the sequence or action width on this live session.
for (let n=2;n<=3600;++n) {
  const at=start+n*1000;
  const report=packet(n,at);
  const record=store.submit(session,report,at);
  assert.equal(record.sequence,n);
  if (!(n%10)) store.prune(at);
}
const last=start+3600000;
store.prune(last+300000);
assert.throws(()=>store.get(session,last+300000),{status:404});
assert.throws(()=>store.submit(session,packet(3600,last+300000),last+300000),{status:410});
store.prune(last+601000);
assert.throws(()=>store.submit(session,packet(3600,last+601000),last+601000),{status:409});
const other=packet(3601,last+601000);
other.action_count=0;
other.frames.length=1;
assert.throws(()=>store.submit(session,other,last+601000),{status:409});
other.action_count=10;
store.submit(session,other,last+601000);
session.ended=true;
assert.equal(store.view(ctx,decorated,last+601010),decorated);
assert.throws(()=>store.submit(session,other,last+601010),{status:410});
const full=new PlayInput();
const active={session_id:'demo',expires_at_ms:start+7200000};
for (let n=1;n<=640;++n) full.submit(active,packet(n),start);
assert.throws(()=>full.submit(active,packet(641),start),{status:429});
assert.equal(full.get(active,start).sequence,640);
assert.equal(full.submit(active,packet(640),start).duplicate,true);
console.log('PASS V12 play store: isolated summaries, 3600 batches, expiry, deletion, capacity, sequence and immutable action count');

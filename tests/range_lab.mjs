import assert from 'node:assert/strict';
import {setImmediate as flush} from 'node:timers/promises';
import {RangeLab} from '../cloud/range_lab.mjs';
import {LabBridge} from '../cloud/lab_bridge.mjs';

// Projected from the deterministic events in range_relations.cpp (four shots,
// each 20 ms after a presentation). No player data or model weights needed.
export function makeRangeLab(session_id,request_id,sent_at_ms) {
  const tx=[
    [31,-34,31,-40,41,-35,32,-40,37,-29,32,-40,8,-27,21,-40,-9,11,9,0,0,-7,3,2,15,-15,-14,3,22,-4,-25,2],
    [4,20,20,-40,-25,18,31,-40,-33,25,33,-40,-22,21,30,-40,36,19,-25,-2,24,-6,-16,2,-6,-1,1,1,-23,30,9,-3],
    [-30,-7,31,-40,-3,-9,4,-40,28,-2,30,-40,34,-2,31,-40,-28,20,24,-2,-30,-4,25,2,-25,-10,16,3,-17,8,5,0]
  ];
  const nodes=[
    [{mode:0,rx:[0,0,-40,80,-24,27,31,-40,-70,54,36,-40,0,0,-40,80,36,18,-20,22,24,-7,-30,22,-6,0,10,-11,-23,31,59,-45],
      window:{times:[0,1,2,3],severity:[3,0,0,3],candidate:1,owner:-1,thread:1000,tail:48}}],
    [{mode:0,rx:[28,-54,31,-40,43,-26,32,-40,0,0,-40,80,29,-48,31,-40,-8,9,13,23,0,-8,-12,23,15,-14,-6,-9,23,-3,25,-40],
      window:{times:[0,1,2,3],severity:[0,0,3,0],candidate:0,owner:-1,thread:1001,tail:42}}],
    [{mode:0,rx:[-33,-26,32,-40,0,0,-40,80,-8,27,23,-40,56,-23,35,-40,-29,19,28,22,-30,-5,11,22,-24,-10,24,-10,-17,9,54,-42],
      window:{times:[0,1,2,3],severity:[0,3,0,0],candidate:2,owner:-1,thread:1002,tail:42}}]
  ];
  return {schema:'eacguard.labv9.v1',session_id,request_id,sent_at_ms,
    query:0,layers:[{dt:3,tx,nodes}]};
}

const t0=1800000000000;
const session=()=>({session_id:'range-test',expires_at_ms:t0+3600000,ended:false});
const report=(n=1,now=t0)=>makeRangeLab('range-test',n.toString(16).padStart(32,'0'),now);
const ready=(override={})=>({status:'ready',prediction:{direct:-1,verified:-1,
  roots:[1,1,1],scores:[.99,.98,1],...override}});
const missing={status:404,code:'range_relations_missing'};

function validateShape() {
  const player=session();
  const store=new RangeLab({predict:()=>assert.fail('invalid graph reached model')},()=>t0);
  for (const change of [
    b=>b.epoch_sec=20000000,
    b=>b.layers.push(structuredClone(b.layers[0])),
    (b,l)=>l.dt=1,
    (b,l)=>l.dt=5,
    (b,l)=>l.dt=30,
    (b,l)=>l.nodes[1].push(structuredClone(l.nodes[1][0])),
    (b,l)=>l.tx[0][3]=2,
    (b,l)=>l.tx[0][2]=-41,
    (b,l)=>l.tx[0]=l.tx[1].slice(), // two nearest senders tie
    (b,l)=>l.nodes[2][0].window.times[3]=4, // query points to an older shot
    (b,l,p)=>p.mode=1,
    (b,l,p)=>p.rx[3]=0,
    (b,l,p)=>p.rx[2]=41,
    (b,l,p,w)=>w.candidate=0,
    (b,l,p,w)=>w.owner=1,
    (b,l,p,w)=>w.tail=45,
    (b,l,p,w)=>w.thread=1001,
    (b,l,p,w)=>w.times[3]=30
  ]) {
    const b=report(),l=b.layers[0],p=l.nodes[0][0];
    change(b,l,p,p.window);
    assert.throws(()=>store.submit(player,b,t0),{status:400,code:'invalid_range_relations'});
  }
  assert.throws(()=>store.submit(player,{...report(),raw:[]},t0),{status:400,code:'invalid_relations'});
  assert.throws(()=>store.submit(player,{...report(),session_id:'other'},t0),{status:403,code:'session_forbidden'});
  assert.throws(()=>store.submit(player,report(1,t0-300001),t0),{status:400,code:'stale_or_invalid_timestamp'});
  assert.equal(store.status().submitted,0);
}

async function lifecycle() {
  const player=session(), job=Promise.withResolvers(), events=[];
  let now=t0,calls=0,packet;
  const store=new RangeLab({predict(input){++calls; packet=input; return job.promise;}},
    ()=>now,(...args)=>events.push(args));
  const b=report();
  const receipt=store.submit(player,b,now);
  assert.deepEqual(receipt,{ok:true,domain:'range.render_hit.v1',request_id:b.request_id,
    status:'pending',duplicate:false,expires_at_ms:t0+300000,enforce:false});
  assert.deepEqual(Object.keys(packet).sort(),['domain','layers','query']);
  assert.equal(packet.domain,'range.render_hit.v1');
  assert.deepEqual(store.get(player,now),receipt);
  assert.throws(()=>store.get({...player},now),missing);
  const retry=report(1,++now);
  const p=retry.layers[0].nodes[0][0];
  p.window=Object.fromEntries(Object.entries(p.window).reverse());
  assert.deepEqual(store.submit(player,retry,now),{...receipt,duplicate:true});
  assert.throws(()=>store.submit(player,{...retry,query:1},now),{status:409,code:'request_content_conflict'});
  assert.throws(()=>store.submit(player,report(2,t0-1),now),{status:409,code:'out_of_order_sample'});
  const busy=store.submit(player,report(2,now),now);
  assert.equal(busy.status,'busy');
  assert.equal(calls,1);
  assert.equal(events.length,0);
  assert.equal(store.get(player,now).request_id,b.request_id);
  job.resolve(ready({enforce:true,raw:'unused'}));
  await flush();
  assert.deepEqual(store.get(player,now),{...receipt,status:'ready'});
  const admin={domain:receipt.domain,model:'LabV9-m01',request_id:b.request_id,status:'ready',
    sampled_at_ms:t0,expires_at_ms:receipt.expires_at_ms,enforce:false,
    consensus:true,confidence:.98,reason:'inferred_relation',origin:1,candidate_conflict:false};
  assert.deepEqual(events,[[player,admin,now]]);
  events[0][1].origin=0;
  assert.deepEqual(store.view(player,now),admin);
  assert.deepEqual(store.submit(player,retry,now),{...receipt,status:'ready',duplicate:true});
  assert.deepEqual(store.submit(player,report(2),now),{...busy,duplicate:true});
  assert.equal(events.length,1);
  assert.equal(calls,1);
  assert.equal(store.status().duplicates,3);
  assert.equal(store.status().predictions,1);
  assert.equal(store.status().busy,1);
  assert.equal(store.status().enforce,false);
  assert.equal(store.remove(player,now).deleted,true);
  assert.equal(store.remove(player,now).deleted,true);
  assert.equal(store.view(player,now),null);
  assert.throws(()=>store.get(player,now),missing);
  assert.throws(()=>store.submit(player,retry,now),{status:410,code:'sample_deleted'});
}

async function race() {
  for (const action of ['delete','replace','end','ended','expire','session-expired']) {
    const player=session(),old=Promise.withResolvers(),events=[];
    let now=t0,first=true;
    if (action==='session-expired') player.expires_at_ms=t0+30;
    const store=new RangeLab({predict:()=>first ? old.promise : ready()},()=>now,
      (_,s)=>events.push(s.request_id));
    const receipt=store.submit(player,report(),now);
    first=false;
    switch (action) {
      case 'delete': store.remove(player,now); break;
      case 'replace': store.remove(player,now); store.submit(player,report(2),now); break;
      case 'end': store.end(player); break;
      case 'ended': player.ended=true; break;
      case 'expire': now=t0+300000; break;
      case 'session-expired': now=t0+30; assert.equal(receipt.expires_at_ms,now); break;
    }
    old.resolve(ready({roots:[2,2,2]}));
    await flush();
    assert.equal(store.status().discarded,1,action);
    if (action==='replace') {
      assert.deepEqual(events,[report(2).request_id]);
      assert.equal(store.view(player,now).origin,1);
    } else {
      assert.equal(events.length,0);
      assert.throws(()=>store.get(player,now),missing);
      assert.equal(store.view(player,now),null);
    }
    if (action==='expire')
      assert.throws(()=>store.submit(player,report(1,now),now),{status:410,code:'sample_expired'});
    if (action==='session-expired' || action==='ended')
      assert.throws(()=>store.submit(player,report(2,now),now),{status:410,code:'session_expired'});
  }
}

async function workerResults() {
  const player=session();
  for (const [lab,status] of [
    [new LabBridge({}),'disabled'],
    ...['invalid_config','busy','cooldown','timeout','closed'].map(s=>[{predict:()=>({status:s})},s]),
    [{predict:()=>{throw new Error('private');}},'unavailable'],
    [{predict:async()=>{throw new Error('private');}},'unavailable'],
    [{predict:()=>({status:'unexpected'})},'unavailable'],
    [{predict:()=>ready({direct:1})},'unavailable'],
    [{predict:()=>ready({roots:[1,1,3]})},'unavailable'],
    [{predict:()=>ready({scores:[NaN,1,1]})},'unavailable']
  ]) {
    let calls=0;
    const store=new RangeLab(lab,()=>t0,()=>++calls);
    store.submit(player,report(),t0);
    await flush();
    assert.equal(calls,0);
    assert.equal(store.get(player,t0).status,status);
    const view=store.view(player,t0);
    assert.equal('origin' in view,false);
    assert.equal(JSON.stringify(view).includes('private'),false);
  }
  for (const [over,reason] of [
    [{roots:[0,0,0]},'inferred_relation'],
    [{roots:[6,6,6]},'unknown_origin'],
    [{roots:[1,0,1]},'view_disagreement'],
    [{scores:[1,.979,1]},'low_confidence']
  ]) {
    const conflict=reason==='inferred_relation';
    const store=new RangeLab({predict:()=>ready(over)},()=>t0,()=>{
      if (conflict) throw new Error('synchronous consumer failure');
      return Promise.reject(new Error('asynchronous consumer failure'));
    });
    store.submit(player,report(),t0);
    await flush();
    const view=store.view(player,t0);
    assert.equal(view.reason,reason);
    assert.equal(view.origin,conflict ? 0 : null);
    assert.equal(view.candidate_conflict,conflict ? true : null);
    assert.equal(view.enforce,false);
    assert.equal(store.status().callback_errors,1);
    assert.equal(store.status().failures,0);
  }
}

async function capacity() {
  let now=t0;
  const player=session(),store=new RangeLab(new LabBridge({}),()=>now);
  for (let i=1;i<=64;++i) store.submit(player,report(i),now);
  assert.throws(()=>store.submit(player,report(65),now),{status:429,code:'relations_capacity'});
  await flush();
  assert.equal(store.get(player,now).status,'disabled');
  now+=300000;
  assert.equal(store.view(player,now),null);
  now+=300001;
  assert.equal(store.submit(player,report(65,now),now).status,'pending');
  await flush();
  assert.equal(store.status().disabled,2);
}

if (import.meta.main) {
  validateShape();
  await lifecycle();
  await race();
  await workerResults();
  await capacity();
  console.log('RangeLab profile, replay, lifecycle, callback, TTL and worker isolation passed');
}

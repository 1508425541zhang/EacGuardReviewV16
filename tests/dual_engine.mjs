import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {randomUUID} from 'node:crypto';
import {makeRelations} from './relations_schema.mjs';
import {parseRelations} from '../cloud/lab_schema.mjs';
import {LabBridge,parsePrediction} from '../cloud/lab_bridge.mjs';
import {Relations,cooperate} from '../cloud/dual_engine.mjs';
import {evaluateWithContext} from '../cloud/engine_context.mjs';
import {evaluate} from '../cloud/heuristic_engine.mjs';

const policy=JSON.parse(readFileSync(new URL('../cloud/policy.json',import.meta.url)));
const verified={direct:1,verified:1,roots:[1,1,1],scores:[.98,.99,1]};
const signal=(fields={})=>({status:'ready',prediction:{...verified,...fields}});
const regular={action:'review',weak_signal_only:true,complete:true};
const sample={quality:{status:'complete'},scoring:regular,hardware:{}};
const route=overrides=>cooperate(sample,signal(overrides));
for (const invalid of [{roots:[0,1]}, {roots:[3,3,3]}, {scores:[NaN,1,1]},
  {verified:2},{direct:3},{scores:[1.01,1,1]}, {scores:[-1,1,1]}, {roots:['0',1,2]}])
  assert.throws(()=>parsePrediction({...verified,...invalid},3));
assert.deepEqual(parsePrediction({...verified,labels:[],extra:'not exposed'},3),verified);
for (const bytes of [Buffer.from('{"outer":{"id":1,"id":2}}'),
  Buffer.from('{"x":0,"\\u0078":1}'),Buffer.from([255]),Buffer.from('')])
  assert.throws(()=>parseRelations(bytes),{code:'invalid_relations'});
assert.deepEqual(parseRelations(Buffer.from('{"x":"a:b","y":[1,2]}')),{x:'a:b',y:[1,2]});
assert.equal(route({}).reason,'confirmed_relation');
assert.equal(route({direct:-1,verified:-1}).reason,'inferred_relation');
for (const [overrides,reason] of [
  [{scores:[.979999,1,1]},'low_confidence'], [{verified:-1},'direct_conflict'],
  [{direct:0,verified:0},'direct_conflict'], [{roots:[1,2,1]},'view_disagreement'],
  [{roots:[6,6,6],direct:-1,verified:-1},'unknown_origin']]) {
  const r=route(overrides);
  assert.equal(r.reason,reason);
  assert.equal(r.route,'independent_review');
  assert.ok(r.review_required && r.new_review && !r.enforce);
}
for (const quality of ['inconsistent','partial','unavailable'])
  assert.equal(cooperate({...sample,quality:{status:quality}},signal()).reason,'check_evidence');
assert.equal(cooperate({...sample,hardware:{changed:true}},signal()).reason,'check_evidence');
for (const action of ['review','observe','ban_candidate','enforcement_review','restrict']) {
  const context={...sample,scoring:{...regular,action}};
  for (const result of [signal(),signal({direct:-1,verified:-1}),{status:'timeout'},
    {status:'unavailable'},{status:'disabled'},{status:'invalid_config'}]) {
    const r=cooperate(context,result);
    assert.equal(r.rule_action,action);
    assert.equal(r.enforce,false);
    assert.equal(r.new_review,action!=='observe');
  }
}
console.log('PASS V11 three-view threshold, direct conflicts, malformed outputs, missing evidence and rule fallback');

// Exercise the unchanged V10 scoring code with real policy and synthetic inputs.
const clock=()=>now;
let now=1_800_000_000_000;
const session={session_id:'s',player_id:'p',expires_at_ms:now+2_000_000};
const fake={predict:async()=>signal(),status:()=>({enabled:true})};
const store=new Relations(fake);
const body=i=>makeRelations('s',i.toString(16).padStart(32,'0'),now);
const summary={reported:true,sources:Object.fromEntries(['ping','status','scan','dma','hwid',
  'capture','processes','modules','target_modules','target_threads'].map(k=>[k,'ok']))};
function report(i,ids=[1,33]) {
  const evidence={scan:{findings:ids.map(id=>({id,severity:3}))}};
  const before=evaluate(evidence,policy,true);
  const {decision,context}=evaluateWithContext(evidence,policy,true,summary,{now});
  assert.deepEqual(before,decision);
  assert.equal(context.quality.status,'complete');
  store.record(session,context,decision,body(i).request_id,now);
  assert.deepEqual(before,decision);
  return context;
}
const send=(v,c,service=store)=>service.submit(session,v,now,()=>{},()=>c,clock);
const first=report(1);
assert.equal(first.scoring.action,'review');
assert.equal(store.view(first,now).cooperation,undefined);
await send(body(1),first);
const one=store.view(first,now).cooperation;
assert.ok(one.new_review && one.review_id);
assert.ok((await send(body(1),first)).duplicate);
assert.equal(store.status().matched,1);
await assert.rejects(send({...body(1),query:1},first),{status:409});
now+=2000;
await send(body(2),first);
assert.equal(store.view(first,now).cooperation,undefined);
const second=report(2);
const two=store.view(second,now).cooperation;
assert.equal(two.review_id,one.review_id);
assert.ok(!two.new_review && two.review_required);
assert.equal(store.status().grouped,1);
now+=298000; // The first case expires before the second report.
assert.equal(store.view(second,now).cooperation.new_review,true);
now+=2000;
assert.equal(store.view(second,now).cooperation,undefined);
assert.throws(()=>store.get(session,now),{status:404});
for (const i of [3,4]) {
  const c=report(i,[38,13]);
  await send(body(i),c);
  const r=store.view(c,now).cooperation;
  assert.ok(r.new_review && r.review_required && !r.review_id);
}
const unrelated=report(5);
assert.equal(store.view(unrelated,now).cooperation,undefined);
store.remove(session,now);
await assert.rejects(send(body(4),unrelated),{status:410});
store.end(session);
console.log('PASS V11 paired V10 decisions, one retained review for two duplicates, strong signals independent, expiry and erasure');

for (const action of ['remove','end','expire','reauth']) {
  const current={...session};
  let finish;
  const deferred=new Relations({predict:()=>new Promise(resolve=>{finish=resolve;})});
  const data=body(9);
  const submit=()=>deferred.submit(current,data,now,()=>{
    if (action==='reauth') throw Object.assign(new Error(),{status:401});
  },()=>null,clock);
  const request=submit();
  await assert.rejects(submit(),{status:409});
  if (action==='remove') deferred.remove(current,now);
  if (action==='end') deferred.end(current);
  if (action==='expire') current.expires_at_ms=now;
  finish(signal());
  await assert.rejects(request,{status:action==='reauth' ? 401 : 410});
  assert.throws(()=>deferred.get(current,now),{status:404});
  if (action==='remove') await assert.rejects(submit(),{status:410});
}
const disabled=new LabBridge({});
assert.equal((await disabled.predict(body(1))).status,'disabled');
const bad=new LabBridge({EG_LABV9_PYTHON:'relative',EG_LABV9_ROOT:tmpdir()});
assert.equal((await bad.predict(body(1))).status,'invalid_config');
const absent=new LabBridge({EG_LABV9_PYTHON:join(tmpdir(),randomUUID(),'python'),EG_LABV9_ROOT:tmpdir()});
const p=absent.predict(body(1));
assert.equal((await absent.predict(body(2))).status,'busy');
assert.equal((await p).status,'unavailable');
assert.equal((await absent.predict(body(3))).status,'cooldown');
absent.close();
console.log('PASS V11 pending deletion, session end, expiration, reauthorization failure, bounded busy queue and cooldown');

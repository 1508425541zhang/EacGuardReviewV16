import assert from 'node:assert/strict';
import {AutomaticResponse} from '../cloud/automatic_response.mjs';
import {ModerationStore} from '../cloud/moderation.mjs';
import {RangeJudgment} from '../cloud/range_judgment.mjs';

const t=Date.now(), player='unit-player', players=new Set([player]);
const session=()=>({player_id:player,session_id:'s1',expires_at_ms:t+1000000});
const evidence=(i,ids=[5,8,13])=>({status:{protected_pid:42,client_pid:42,driver_state:2,auth_flags:2,open_count:1},
  scan:{target_pid:42,findings:ids.map(id=>({id,severity:3})),finding_count:ids.length,timestamp:'0x'+i},
  sent_at_ms:t+i*1000,request_id:String(i).padStart(32,'0')});
const decision={policy_version:1,in_rollout:true,action:'enforcement_review',weak_signal_only:false};
const summary={reported:true,sources:{status:'ok',scan:'ok'},inconsistent:[]};
const setup=(mode,store=new ModerationStore())=>{
  const engine=new AutomaticResponse(store,players,mode),s=session();
  const send=(i,data=evidence(i),now=t+i*1000)=>engine.rules(s,decision,summary,data,now);
  return {engine,store,s,send};
};
assert.throws(()=>setup('silent'));
for (const mode of ['active','shadow','off']) {
  const {engine,store,s,send}=setup(mode);
  assert.equal(send(1)?.kind,mode==='active'?'recheck':undefined);
  send(4); // no heartbeat
  assert.equal(store.state(player,t+4000).primary,'none');
  engine.proved(s);
  send(5,evidence(1)); // old tick
  assert.equal(store.state(player,t+5000).primary,'none');
  send(6);
  assert.equal(store.state(player,t+6000).primary,mode==='active'?'suspend':'none');
  assert.equal(engine.status().simulations,Number(mode==='shadow'));
  assert.equal(store.state(player,t+126000).primary,'none');
}
for (const change of [
  d=>d.status.auth_flags=1,d=>d.status.client_pid=41,d=>d.status.driver_state=3,
  d=>d.scan.target_pid=100,d=>d.scan.finding_count=0,d=>d.scan.timestamp='0x0',
  d=>d.scan.findings.forEach(f=>f.severity=1),d=>d.scan.findings.forEach(f=>f.id=5)
]) {
  const {engine,store,s,send}=setup();
  send(1); engine.proved(s);
  const data=evidence(4); change(data); send(4,data);
  assert.equal(store.state(player,t+4000).primary,'none');
}
{
  const {engine,store,s,send}=setup();
  send(1); engine.proved(s); send(100);
  assert.equal(store.state(player,t+100000).primary,'none');
  engine.proved(s);send(103);
  const action=store.state(player,t+103000).actions[0];
  store.revoke({player_id:player,action_id:action.action_id,request_id:'a'.repeat(32),reason_code:'TEST'},t+104000);
  send(105);engine.proved(s);send(108);
  assert.equal(store.state(player,t+108000).primary,'none');
  assert.equal(store.staffEvents({operation:'auto_suspend'}).length,1);
}
{
  const {s,send,engine}=setup('active',{state(){throw new Error('disk unavailable');}});
  send(1);engine.proved(s);
  assert.equal(send(4).kind,'unavailable');
  assert.equal(engine.status().failures,1);
}
console.log('PASS V14 repeated signals, proof, freshness, ownership, shadow, rollback, expiry and failed audit');
const analysis={review:true,window_count:6};
{
  const {engine,s,store}=setup();
  for (let i=6;i<=12;++i) {
    assert.equal(engine.play(s,analysis,true,String(i),i,t+1000*i)?.kind,i===12?'require_feature':undefined);
  }
  assert.deepEqual(store.state(player,t+12000).required_features,['heartbeat_challenge']);
  assert.equal(store.state(player,t+72000).primary,'none');
}
for (const scenario of ['valid','stale','conflict','weak','late','different','deleted','no_hits','no_pattern']) {
  const {engine,s,store}=setup();
  const judge=new RangeJudgment(engine);
  engine.play(s,analysis,true,'first',6,t);
  const sample={request_id:'first',status:'pending',expires_at_ms:t+30000};
  judge.track(s,sample,scenario==='no_pattern'?null:analysis,scenario!=='no_hits',t);
  if (scenario==='deleted') judge.clear(s);
  if (scenario==='late') s.ended=true;
  const result={...sample,domain:'range.render_hit.v1',status:'ready',consensus:true,origin:1,
    request_id:scenario==='different'?'other':'first',reason:'inferred_relation',
    confidence:scenario==='weak'?.4:.99,candidate_conflict:scenario==='conflict'};
  const now=scenario==='stale'?t+12000:t+100;
  judge.accept(s,result,now);
  judge.accept(s,result,now);
  const state=store.state(player,now);
  assert.equal(state.primary,'none');
  assert.equal(state.required_features.length,Number(scenario==='valid'));
  assert.equal(judge.notice(s,now)?.kind,scenario==='valid'?'require_feature':undefined);
  assert.equal(judge.notice(s,now),undefined);
}
console.log('PASS V14 asynchronous same-batch model join, fallback proof and stale/conflict isolation');

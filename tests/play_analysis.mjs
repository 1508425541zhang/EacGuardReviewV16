// CPU only. All inputs below are generated game masks and relative deltas.
// Rebuild with node tests/play_analysis.mjs --train, verify without --train.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {assess,batchStatistics,patternStatistics,featureOrder,patternNames,windowCount}
  from '../cloud/play_analysis.mjs';
import {PlayInput} from '../cloud/play_input.mjs';
import {validatePlay} from '../cloud/play_schema.mjs';

const path=new URL('../cloud/play_model.json',import.meta.url);
const start=1800000000000;
const session=()=>({session_id:'synthetic',expires_at_ms:start+10000000});
const [clicks,actions,motion,lock]=patternNames;
const params={seed:137011,steps:320,rate:0.7,l2:0.003,minimum_margin:0.4,negative_padding:0.02};
const round=x=>Math.round(x*1e8)/1e8;
function generator(seed) {
  let state=seed>>>0;
  return n=>{
    state=(Math.imul(1664525,state)+1013904223)>>>0;
    return Math.floor(state*n/4294967296);
  };
}

// Hold out complete families of timings, buttons and motion geometries.
// Synthetic positive labels describe which generator ran, not user intent.
function scenario(kind,seed,held=false) {
  const rand=generator(seed);
  const period=held ? 7+rand(2) : 4+rand(3);
  const movement=held ? 4+2*rand(3) : 3+2*rand(3);
  const cadence=held ? 1+rand(3) : 2+rand(2);
  const button=1<<(held ? 3+rand(2) : rand(3));
  const burst=kind.startsWith('burst_');
  const pattern=burst ? kind.slice(6) : kind;
  const direction=5+rand(30);
  const background=held ? 3 : 1;
  return Array.from({length:windowCount},(_,batch)=>{
    const variant=burst && batch===5 ? 'idle' : pattern;
    const picks=new Set();
    while (picks.size<(held ? 6 : 4)) picks.add(rand(25));
    const frames=Array.from({length:25},(_,i)=>{
      const k=batch*25+i;
      let dx=0,dy=0,mouse=0,action=0;
      if (variant===clicks) mouse=k%cadence===0 ? button : 0;
      if (variant===actions) {
        const t=k%period;
        action=t===0 ? 1<<(held ? 8 : 0) : t===2 ? 1<<(held ? 9 : 2) : 0;
        if (held && t===5) action=16;
      }
      if (variant===motion) {
        const t=k%movement;
        dx=held ? direction-t : direction+t;
        dy=held ? 2*t-3 : t%3-1;
      }
      if (variant===lock) {
        if (picks.has(i)) { mouse=1; dx=direction; dy=held ? -7 : 0; }
        else { dx=rand(2*background+1)-background; dy=rand(2*background+1)-background; }
      }
      if (variant==='irregular' || variant==='jitter') {
        const span=held ? 27 : 15;
        dx=rand(span)-7; dy=rand(span)-7;
        if (variant==='jitter' ? i%3===0 && rand(4)!==0 : rand(5)===0) mouse=button;
        if (rand(3)===0) action=1<<rand(10);
      }
      if (variant==='rhythm') { mouse=k%(held ? 4 : 5)===0 ? button : 0; action=k%3===0 ? 1 : 0; }
      if (variant==='pan') { dx=direction; dy=held ? 3 : 0; }
      if (variant==='switch') mouse=i%2===0 ? 1<<(batch%5) : 0;
      if (variant==='turn') {
        if (picks.has(i)) { mouse=1; dx=1+rand(40); dy=rand(25); }
      }
      if (variant==='oscillate') dx=k%2 ? direction : -direction;
      // Press and release in one interval is a legal short game action.
      return {t:(i+1)*40,dx,dy,wheel:0,mouse:0,mouse_pressed:mouse,mouse_released:mouse,
        actions:0,actions_pressed:action,actions_released:action};
    });
    const body={schema:'eacguard.play.v1',session_id:'synthetic',sequence:batch+1,
      request_id:(batch+1).toString(16).padStart(32,'0'),sent_at_ms:start+batch*1000,action_count:10,hz:25,frames};
    return validatePlay(body,body.sent_at_ms);
  });
}

function dataset(held) {
  const examples=[];
  const controls=held ? ['rhythm','turn','jitter','oscillate','switch','pan','irregular','idle'] :
    ['rhythm','turn','jitter','switch','pan','irregular','idle',...patternNames.map(name=>'burst_'+name)];
  let seed=params.seed+(held ? 100000 : 0);
  for (const kind of [...patternNames,...controls]) {
    for (let i=0; i<(held ? 20 : 32); ++i) {
      const batches=scenario(kind,seed++,held).map(row=>batchStatistics(row.frames));
      examples.push({kind,label:patternNames.includes(kind) ? kind : null,stats:patternStatistics(batches),batches});
    }
  }
  return examples;
}

// Four independent linear classifiers. Full-batch class-balanced logistic
// loss with L2 regularization. Select thresholds on training controls only.
function fit(data,name) {
  const samples=data.map(row=>({x:row.stats[name].features,y:Number(row.label===name),
    supported:row.stats[name].windows>=5}));
  const positives=samples.filter(s=>s.y).length;
  const weights=featureOrder.map(()=>0);
  let bias=0;
  const score=x=>x.reduce((total,v,i)=>total+weights[i]*v,bias);
  for (let step=0;step<params.steps;++step) {
    let intercept=0;
    const grad=weights.map(w=>params.l2*w);
    for (const {x,y} of samples) {
      const error=(1/(1+Math.exp(-score(x)))-y)/(2*(y ? positives : samples.length-positives));
      intercept+=error;
      for (let j=0;j<weights.length;++j) grad[j]+=error*x[j];
    }
    for (let j=0;j<weights.length;++j) weights[j]-=params.rate*grad[j];
    bias-=params.rate*intercept;
  }
  let threshold=params.minimum_margin;
  for (const {x,y,supported} of samples)
    if (!y && supported) threshold=Math.max(threshold,score(x)+params.negative_padding);
  return {bias:round(bias),weights:weights.map(round),threshold:round(threshold)};
}

function evaluate(model,examples) {
  const positive=Object.fromEntries(patternNames.map(name=>[name,{cases:0,matched:0}]));
  const controls={cases:0,flagged:0,flagged_scenarios:{}};
  let gateOnlyControls=0;
  for (const {kind,label,batches,stats} of examples) {
    const view=assess(batches,model);
    if (label) {
      ++positive[label].cases;
      if (view.reasons.includes(label)) ++positive[label].matched;
    } else {
      ++controls.cases;
      if (Object.values(stats).some(r=>r.windows>=5)) ++gateOnlyControls;
      if (view.review) {
        ++controls.flagged;
        const reason=kind+'/'+view.reasons.join('+');
        controls.flagged_scenarios[reason]=(controls.flagged_scenarios[reason] ?? 0)+1;
      }
    }
  }
  return {positive,controls,gate_only_controls_flagged:gateOnlyControls};
}

const train=dataset(false);
const model={version:1,kind:'synthetic_game_patterns',window_count:windowCount,features:featureOrder,
  training:{...params,cases:train.length},heads:Object.fromEntries(patternNames.map(n=>[n,fit(train,n)]))};
// Only now construct the separate evaluation set. No fitting on held-out data.
model.holdout=evaluate(model,dataset(true));
// The exact same signals could be produced by legitimate accessibility or
// rhythm features. Include this deliberate counterexample separately.
const indistinguishable=scenario(clicks,7319,true).map(v=>batchStatistics(v.frames));
model.indistinguishable_control={cases:1,flagged:Number(assess(indistinguishable,model).review)};
if (process.argv.includes('--train'))
  writeFileSync(path,JSON.stringify(model,null,2)+'\n',{encoding:'utf8'});
assert.deepEqual(JSON.parse(readFileSync(path,'utf8')),model);
assert.equal(model.indistinguishable_control.flagged,1);
// The locked model originally flagged one negative example. Retain it as a
// regression case instead of tuning on holdout or claiming zero false alarms.
assert.equal(model.holdout.controls.flagged,1);
assert.ok(model.holdout.controls.flagged<model.holdout.gate_only_controls_flagged);
for (const head of Object.values(model.holdout.positive)) assert.ok(head.matched>=head.cases*0.8);
console.log('PASS V13 reproducible synthetic model and held-out variants',JSON.stringify(model.holdout));

const store=new PlayInput();
const submit=(s,b)=>store.submit(s,b,b.sent_at_ms);
const inspect=(s,b)=>store.analysis(s,b.sent_at_ms);
for (const name of patternNames) {
  const s=session(), context={}, decorated={scoring:{action:'observe'}};
  store.bind(s,context);
  const packets=scenario(name,8296,true);
  for (const [i,body] of packets.entries()) {
    const receipt=submit(s,body);
    const result=inspect(s,body);
    assert.equal(result.window_count,i+1);
    assert.equal(result.enforce,false);
    assert.equal(result.review,i===5);
    assert.equal(result.status,i===5 ? 'ready' : 'collecting');
    assert.ok(!JSON.stringify(receipt).includes('analysis'));
    assert.deepEqual(store.get(s,body.sent_at_ms),receipt);
    assert.equal(submit(s,body).duplicate,true);
    assert.equal(inspect(s,body),result);
  }
  const last=packets.at(-1), view=store.view(context,decorated,last.sent_at_ms);
  assert.deepEqual(view.play_analysis.reasons,[name]);
  assert.equal(view.play_analysis,inspect(s,last));
  assert.equal(view.scoring,decorated.scoring);
  assert.equal(store.view({},decorated,last.sent_at_ms),decorated);
  assert.equal(store.analysis(session(),last.sent_at_ms),null);
  for (const key of ['frames','dx','dy','actions','mouse_pressed','session_id','request_id','sequence'])
    assert.ok(!JSON.stringify(view.play_analysis).includes('"'+key+'"'));
  assert.throws(()=>view.play_analysis.reasons.push('extra'),TypeError);
  assert.throws(()=>submit(s,{...last,sequence:7}),{status:409});
  assert.equal(inspect(s,last),view.play_analysis);
  store.remove(s,last.sent_at_ms);
  assert.equal(inspect(s,last),null);
  assert.equal(store.view(context,decorated,last.sent_at_ms),decorated);
  assert.throws(()=>submit(s,last),{status:410});
  const next={...last,sequence:7,request_id:'a'.repeat(32),sent_at_ms:last.sent_at_ms+1000};
  submit(s,next);
  assert.equal(inspect(s,next).window_count,1);
  store.end(s);
  assert.equal(inspect(s,next),null);
}
console.log('PASS V13 four independent signals, six-window gate, staff-only views, retries and deletion');

for (const kind of ['skip','partial','clock','arrival','expire','ended','roll']) {
  const s=session(), packets=scenario(clicks,7319,true);
  for (const row of packets) submit(s,row);
  const last=packets.at(-1);
  assert.equal(inspect(s,last).review,true);
  const next={...last,sequence:7,request_id:'f'.repeat(32),sent_at_ms:last.sent_at_ms+1000};
  if (kind==='expire' || kind==='ended') {
    const at=kind==='ended' ? next.sent_at_ms : start+300000;
    s.ended=kind==='ended';
    store.prune(at);
    assert.equal(store.analysis(s,at),null);
    continue;
  }
  if (kind==='roll') {
    for (let i=0;i<6;++i) {
      const idle=scenario('idle',16)[i];
      const blank={...idle,sequence:i+7,request_id:(i+7).toString(16).padStart(32,'0'),
        sent_at_ms:next.sent_at_ms+i*1000};
      submit(s,blank);
      assert.equal(inspect(s,blank).window_count,6);
    }
    assert.equal(store.analysis(s,next.sent_at_ms+5000).review,false);
    continue;
  }
  if (kind==='skip') ++next.sequence;
  if (kind==='partial') next.frames=next.frames.slice(0,24);
  if (kind==='clock') next.sent_at_ms+=1000;
  const at=kind==='arrival' ? next.sent_at_ms+3000 : next.sent_at_ms;
  store.submit(s,next,at);
  assert.equal(store.analysis(s,at).window_count,kind==='partial' ? 0 : 1);
  assert.equal(store.analysis(s,at).review,false);
}
const absent=assess(indistinguishable,null);
assert.equal(absent.status,'unavailable');
assert.equal(absent.review,false);
console.log('PASS V13 gaps, partial batches, clock discontinuity, expiry, session teardown and bounded rolling history');

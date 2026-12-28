// All rows in this test are generated fixtures, including labels and consent
// fields. The results are protocol checks only, never estimates about players.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {makeEvaluationRow} from '../cloud/eval_features.mjs';
import {batchStatistics,assess,patternNames} from '../cloud/play_analysis.mjs';
import {evaluateBehavior} from '../tools/evaluate_behavior.mjs';

const id=i=>i.toString(16).padStart(32,'0');
function batches(kind) {
  return Array.from({length:6},(_,j)=>batchStatistics(Array.from({length:25},(_,i)=>{
    const fire=kind==='click' && i%2===0;
    const repeat=kind==='keys' && i%2===0;
    const motion=kind==='move' ? i%5 : 0;
    const lock=kind==='lock' && (i===3 || i===6 || i===10 || i===15 || i===22);
    return {dx:lock ? j+20 : motion,dy:motion,wheel:0,mouse_pressed:fire || lock ? 1 : 0,
      actions_pressed:repeat ? (i%4===0 ? 1 : 2) : 0,actions_released:0};
  })));
}
const idle=batches('idle'),auto=batches('click');
const row=(n,p=n,hit=false)=>makeEvaluationRow(id(10000+p),id(n),hit ? auto : idle);
const label=({subject,sample},value='normal',split='holdout')=>
  ({schema:'eacguard.label.v1',source:'manual_blind',subject,sample,split,label:value});

const empty=evaluateBehavior();
assert.equal(empty.status,'unverified');
assert.equal(empty.counts.windows,0);
assert.equal(empty.false_review.rate,null);
assert.equal(empty.detection.wilson95,null);
assert.equal(empty.enforce,false);
assert.equal(makeEvaluationRow(id(1),id(2),idle.slice(0,5)),null);
assert.equal(makeEvaluationRow('name',id(2),idle),null);
assert.equal(makeEvaluationRow(id(2),id(2),idle),null);
const patterns=new Set();
for (const kind of ['idle','click','move','keys','lock']) {
  const values=batches(kind);
  const sample=makeEvaluationRow(id(1),id(2),values);
  assert.deepEqual(Object.keys(sample).sort(),['consent','features','sample','schema','source','subject']);
  const live=assess(values);
  for (const name of live.reasons) patterns.add(name);
  const one=evaluateBehavior([sample],[label(sample)]);
  assert.equal(one.false_review.count,Number(live.review));
  assert.deepEqual(patternNames.filter(k=>one.per_pattern[k].normal_flags.count===1),live.reasons);
  assert.equal(one.status,'provisional');
  assert.equal(one.enforce,false);
  assert.equal(JSON.stringify(one).includes(sample.subject),false);
}
assert.deepEqual(patterns,new Set(patternNames));
console.log('PASS V14 behavior evaluation: six-batch aggregates reproduce all four live heads on synthetic controls');

const a=row(1),b=row(2,1,true),c=row(3,3,true),d=row(4,4,true);
const base=evaluateBehavior([a,b,c,d],[label(a),label(b),label(c,'automation'),label(d,'normal','development')]);
assert.equal(base.counts.development,1);
assert.equal(base.counts.holdout_windows,3);
assert.equal(base.counts.holdout,2);
assert.equal(base.false_review.total,1);
assert.equal(base.false_review.count,1);
assert.equal(base.detection.total,1);
assert.equal(base.detection.count,1);
assert.equal(base.per_pattern.regular_clicks.normal_flags.count,1);
assert.equal(base.per_pattern.regular_clicks.automation_flags.count,1);
assert.ok(Math.abs(base.false_review.wilson95[0]-0.20654931437723745)<1e-12);
assert.equal(base.false_review.wilson95[1],1);
const missing=evaluateBehavior([a,b,c,d],[label(a),label(c,'uncertain'),label(d,'normal','development')]);
assert.equal(missing.counts.unlabelled,1);
assert.equal(missing.counts.incomplete,2);
assert.equal(missing.counts.uncertain,1);
assert.equal(missing.status,'unverified');
assert.equal(missing.false_review.total,0);
const mixed=evaluateBehavior([a,b],[label(a),label(b,'automation')]);
assert.equal(mixed.counts.mixed,1);
assert.equal(mixed.status,'unverified');
for (const patch of [{consent:false},{consent:1},{source:'synthetic'},{subject:'player-1'},{frames:[]},
  {features:[1,2,3,4]},{features:[[1,0,0,0.9],...a.features.slice(1)]},
  {features:[[0,NaN,0,1],...a.features.slice(1)]},{features:[[2,0,0,1],...a.features.slice(1)]}])
  assert.throws(()=>evaluateBehavior([{...a,...patch}]),/invalid_sample/);
for (const patch of [{source:'classifier'},{label:'cheat'},{split:'unknown'},{notes:'private'}])
  assert.throws(()=>evaluateBehavior([a],[{...label(a),...patch}]),/invalid_label/);
assert.throws(()=>evaluateBehavior([a],[label(c)]),/label_mismatch/);
assert.throws(()=>evaluateBehavior([a],[{...label(a),subject:c.subject}]),/label_mismatch/);
assert.throws(()=>evaluateBehavior([a,b],[label(a),label(b,'normal','development')]),/subject_split_overlap/);
assert.throws(()=>evaluateBehavior([a,a]),/duplicate_sample/);
assert.throws(()=>evaluateBehavior([a],[label(a),label(a)]),/duplicate_label/);
console.log('PASS V14 behavior evaluation: provenance, consent, unique participants, incomplete labels and split isolation');

const fixtures=Array.from({length:450},(_,n)=>row(n,n,n>=400));
const labels=fixtures.map((r,n)=>label(r,n>=400 ? 'automation' : 'normal'));
const enough=evaluateBehavior(fixtures,labels);
assert.equal(enough.status,'within_study_limits');
assert.equal(enough.enforce,false);
assert.equal(enough.false_review.wilson95[0],0);
assert.ok(enough.false_review.wilson95[1]<0.01);
assert.ok(enough.detection.wilson95[0]>0.80);
assert.equal(evaluateBehavior(fixtures.slice(1),labels.slice(1)).status,'provisional');
assert.equal(evaluateBehavior(fixtures.slice(0,-1),labels.slice(0,-1)).status,'provisional');
const erroneous=[row(0,0,true),...fixtures.slice(1)];
assert.ok(evaluateBehavior(erroneous,labels).reasons.includes('false_review_bound_high'));
const low=fixtures.map((r,n)=>n>435 ? row(n) : r);
assert.ok(evaluateBehavior(low,labels).reasons.includes('detection_bound_low'));
assert.ok(evaluateBehavior(fixtures,labels.slice(1)).reasons.includes('incomplete_labels'));

const root=fileURLToPath(new URL('../',import.meta.url));
const baseDir=path.join(root,'.verify');
fs.mkdirSync(baseDir,{recursive:true});
assert.ok(fs.lstatSync(baseDir).isDirectory() && fs.realpathSync(baseDir)===baseDir);
const dir=fs.mkdtempSync(path.join(baseDir,'eval-'));
const input=path.join(dir,'samples.jsonl'),truth=path.join(dir,'labels.jsonl');
try {
  const run=(...args)=>spawnSync(process.execPath,[path.join(root,'tools/evaluate_behavior.mjs'),...args],
    {cwd:dir,env:{SystemRoot:process.env.SystemRoot,TEMP:dir,TMP:dir},encoding:'utf8',windowsHide:true,timeout:10000});
  assert.equal(JSON.parse(run().stdout).status,'unverified');
  fs.writeFileSync(input,JSON.stringify(a)+'\r\n',{flag:'wx'});
  fs.writeFileSync(truth,JSON.stringify(label(a))+'\n',{flag:'wx'});
  assert.equal(JSON.parse(run(input).stdout).counts.unlabelled,1);
  assert.equal(JSON.parse(run(input,truth).stdout).false_review.total,1);
  for (const str of [JSON.stringify(a).replace('{','{"consent":false,'),'{"sensitive_marker"',JSON.stringify({...a,frames:'sensitive_marker'})]) {
    fs.writeFileSync(input,str);
    const result=run(input,truth);
    assert.equal(result.status,1);
    assert.ok(!result.stdout && !result.stderr.includes('sensitive_marker') && !result.stderr.includes(a.subject));
    assert.equal(JSON.parse(result.stderr).status,'unverified');
  }
} finally {
  for (const file of [input,truth]) if (fs.existsSync(file)) fs.unlinkSync(file);
  fs.rmdirSync(dir);
}
console.log('PASS V14 behavior evaluation: Wilson bounds, research limits, CLI privacy and absent-data handling');

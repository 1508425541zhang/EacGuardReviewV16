// Synthetic fixtures only. No game, credentials, operating system input or service.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {randomBytes} from 'node:crypto';
import {EvaluationExport} from '../cloud/evaluation_export.mjs';
import {advancePlay} from '../cloud/play_analysis.mjs';
import {evaluateBehavior} from '../tools/evaluate_behavior.mjs';
import {makePlay} from './play_cases.mjs';

const root=fileURLToPath(new URL('../',import.meta.url));
const parent=path.join(root,'.verify');
fs.mkdirSync(parent,{recursive:true});
assert.ok(fs.lstatSync(parent).isDirectory() && fs.realpathSync(parent)===parent);
const dir=fs.mkdtempSync(path.join(parent,'eval-export-'));
const file=path.join(dir,'measure.jsonl');
const key=randomBytes(32).toString('hex');
const config=(name=file,secret=key)=>({EG_CLOUD_EVAL_FILE:name,EG_CLOUD_EVAL_KEY:secret});
const now=Date.now(),deadline=now+300000;
const session={device_id:'range-v14-eval',player_id:'private-fixture-subject',
  session_id:'private-session-id',expires_at_ms:deadline};
function advance(previous,sequence,len=25) {
  const at=now+1000*sequence;
  const body=makePlay(session.session_id,sequence.toString(16).padStart(32,'0'),at,sequence);
  body.frames.length=len;
  return advancePlay(previous,body,at,deadline);
}
function fresh() {
  let state;
  for (let i=1;i<=6;++i) state=advance(state,i);
  return state.batches;
}
const writers=[];
function make(env) {
  const writer=new EvaluationExport(env);
  writers.push(writer);
  return writer;
}
const read=name=>fs.readFileSync(name,'utf8').trim().split('\n').filter(Boolean).map(row=>JSON.parse(row));
try {
  const off=make({});
  assert.equal(off.status().state,'disabled');
  assert.equal(off.observe(session,fresh()),false);
  off.close();
  for (const bad of [{EG_CLOUD_EVAL_KEY:key},{EG_CLOUD_EVAL_FILE:file},config(file,'g'.repeat(64)),
    config(file,'a'.repeat(63)),config('relative.jsonl'),config(file+'.txt'),
    config(path.join(dir,'missing','data.jsonl')),config('//example.invalid/remote/data.jsonl')]) {
    assert.throws(()=>make(bad),e=>!e.message.includes(key) && !e.message.includes(dir) &&
      e.message.includes('Evaluation export'));
  }
  assert.ok(!fs.existsSync(file));
  const output=make(config());
  assert.throws(()=>make(config()),/Evaluation export/);
  const batches=fresh();
  for (const changed of [{device_id:'range-v14'},{device_id:null},{device_id:'range-v14-eval '},
    {ended:true},{player_id:''},{player_id:null},{expires_at_ms:now}])
    assert.equal(output.observe({...session,...changed},batches),false);
  for (const invalid of [null,[],batches.slice(1),Array(6).fill(batches[0]),
    batches.map(b=>({...b,expires:now})),batches.map(()=>({}))])
    assert.equal(output.observe(session,invalid),false);
  assert.equal(fs.statSync(file).size,0);

  let state;
  const windows=[];
  // The 13th update is partial. Six fresh, full batches must follow it.
  for (let i=1;i<=19;++i) {
    state=advance(state,i,i===13?24:25);
    if (output.observe(session,state.batches)) windows.push(i);
    assert.equal(output.observe(session,state.batches.slice()),false);
  }
  assert.deepEqual(windows,[6,12,19]);
  for (let i=0;i<4;i++)
    assert.equal(output.observe({...session,session_id:'other-'+i},fresh()),i<2);
  assert.equal(output.observe({...session,player_id:'second-fixture'},fresh()),true);
  assert.equal(output.status().written,6);
  assert.equal(output.status().bytes,fs.statSync(file).size);
  output.close(); output.close();
  assert.equal(output.status().state,'closed');
  assert.equal(output.observe(session,fresh()),false);
  const rows=read(file);
  assert.equal(rows.length,6);
  assert.equal(new Set(rows.map(r=>r.subject)).size,2);
  assert.equal(new Set(rows.map(r=>r.sample)).size,6);
  assert.equal(new Set(rows.slice(0,5).map(r=>r.subject)).size,1);
  for (const marker of [session.player_id,session.session_id,key,dir,'frames','mouse','label','action','timestamp','expires']) {
    assert.ok(!JSON.stringify([output.status(),rows]).includes(marker));
  }
  const report=evaluateBehavior(rows);
  assert.equal(report.status,'unverified');
  assert.equal(report.counts.unlabelled,6);
  assert.equal(report.counts.participants,2);
  assert.throws(()=>make(config()),/Evaluation export/);
  assert.equal(read(file).length,6);
  console.log('PASS V14 evaluation export: explicit consent, no overlap, gaps, subject cap, redaction and unlabelled CLI schema');

  const rotated=path.join(dir,'rotated.jsonl');
  const next=make(config(rotated,randomBytes(32).toString('hex')));
  assert.equal(next.observe(session,fresh()),true);
  next.close();
  assert.notEqual(read(rotated)[0].subject,rows[0].subject);

  const broken=path.join(dir,'partial.jsonl');
  const failing=make(config(broken));
  assert.ok(failing.observe(session,fresh()));
  const original=fs.writeSync;
  let writes=0;
  try {
    fs.writeSync=(fd,buf,offset,length)=>{
      if (writes++) throw new Error('synthetic I/O failure');
      return original(fd,buf,offset,Math.min(length,11));
    };
    assert.equal(failing.observe(session,fresh()),false);
  } finally { fs.writeSync=original; }
  assert.equal(writes,2);
  assert.equal(failing.status().state,'failed');
  assert.equal(failing.status().failures,1);
  assert.equal(failing.status().enabled,false);
  assert.equal(failing.observe(session,fresh()),false);
  assert.equal(failing.status().bytes,fs.statSync(broken).size);
  assert.equal(read(broken).length,1);
  assert.equal(read(broken)[0].subject,rows[0].subject);
  console.log('PASS V14 evaluation export: study key rotation, exclusive creation, partial write rollback and sink shutdown');
} finally {
  for (const writer of writers) writer.close();
  for (const name of ['measure.jsonl','rotated.jsonl','partial.jsonl']) {
    const pathname=path.join(dir,name);
    if (fs.existsSync(pathname)) fs.unlinkSync(pathname);
  }
  fs.rmdirSync(dir);
}

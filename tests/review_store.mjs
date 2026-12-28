// Node 24. Synthetic sessions and an isolated SQLite file, with no HTTP layer.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {ReviewStore} from '../cloud/review_store.mjs';
import {ModerationStore,ModerationError} from '../cloud/moderation.mjs';
import {Operations,staffRegistry} from '../cloud/operations.mjs';

const start=1_800_000_000_000;
const first='review-first', second='review-second';
const ban={player_id:first,hwid_hash:'a'.repeat(64),reason:'synthetic',evidence_ids:[],
  banned_at_ms:start,duration_ms:null,expires_at_ms:null};
const tempBan={...ban,player_id:second,hwid_hash:null,duration_ms:500,expires_at_ms:start+500};
const banAudit={actor_id:'legacy.admin',role:'legacy',operation:'legacy_ban',at_ms:start,outcome:'success'};
const players=new Set([first,second]);
const session=(n,player_id=first)=>({session_id:'synthetic-session-'+n,player_id,
  expires_at_ms:start+3600000,frames:'private-marker'});
const token=id=>('offline-review-'+id).padEnd(48,'_');
const staff=['operator','analyst','auditor','supervisor'].map(role=>({
  role,id:role,token:token(role),...(role==='supervisor' ? {} : {players:[first]})
}));
const error=(status,code)=>e=>e instanceof ModerationError && e.status===status && e.code===code;
let serial=0;
function decision(item,disposition='dismissed') {
  return {case_id:item.case_id,player_id:item.player_id,version:item.version,disposition,
    request_id:(++serial).toString(16).padStart(32,'0'),
    reason_code:disposition==='dismissed' ? 'false_positive' : 'needs_review'};
}
function harness(limit=4096,database) {
  const moderation=new ModerationStore({database});
  const reviews=new ReviewStore(moderation,limit);
  const roster=staffRegistry(JSON.stringify(staff),[],players);
  const ops=new Operations({roster,moderation,players,reviews});
  const call=(id,body,now=start)=>ops.handle({
    token:id && token(id),operation:body ? 'resolve' : 'reviews',params:new URLSearchParams(),
    clock:()=>now,read:body ? async()=>Buffer.from(JSON.stringify(body)) : undefined
  });
  return {moderation,reviews,call,list:()=>reviews.list(null,players),
    open:(n,at=start,p=first)=>reviews.observe(session(n,p),'play','regular_clicks',at)};
}
function privateData(rows) {
  const json=JSON.stringify(rows);
  for (const term of ['synthetic-session-','offline-review-','private-marker','"session_id"','"frames"','"token"'])
    assert.ok(!json.includes(term));
}

async function lifecycle() {
  const {moderation,reviews,open,list,call}=harness();
  for (const limit of [0,1.5,4097]) assert.throws(()=>new ReviewStore(moderation,limit),RangeError);
  for (const invalid of [null,{}, {...session(1),ended:true}, {...session(1),expires_at_ms:start}])
    assert.equal(reviews.observe(invalid,'play','regular_clicks',start),undefined);
  for (const [source,reason] of [['other','review'],['play','ban_candidate'],['rules','regular_clicks']])
    assert.equal(reviews.observe(session(1),source,reason,start),undefined);
  assert.deepEqual(list(),[]);
  const initial=open(1);
  assert.match(initial.case_id,/^rv_[a-f0-9]{24}$/);
  assert.deepEqual(initial,{case_id:initial.case_id,player_id:first,source:'play',reason_code:'regular_clicks',
    created_at_ms:start,updated_at_ms:start,status:'open',version:1,count:1});
  assert.deepEqual(open(1,start+29999),initial);
  const updated=open(1,start+30000);
  assert.deepEqual(updated,{...initial,version:2,count:2,updated_at_ms:start+30000});
  assert.equal(moderation.staffEvents({operation:'review_open'}).length,1);
  const other=open(1,start+30001,second);
  const separate=open(2,start+30002);
  const signal=reviews.observe(session(1),'play','repeated_motion',start+30003);
  const rules=reviews.observe(session(1),'rules','review',start+30004);
  assert.equal(new Set(list().map(r=>r.case_id)).size,5);
  assert.deepEqual(list(),[rules,signal,separate,other,updated]);
  const exposed=list()[0];
  exposed.status='changed';
  assert.deepEqual(list()[0],rules);
  const now=start+30005;
  const get=id=>call(id,null,now);
  const resolve=(id,body)=>call(id,body,now);
  await assert.rejects(get(null),error(401,'staff_unauthorized'));
  await assert.rejects(get('operator'),error(403,'role_forbidden'));
  assert.deepEqual((await get('auditor')).reviews,[rules,signal,separate,updated]);
  assert.deepEqual((await get('analyst')).reviews,[rules,signal,separate,updated]);
  assert.deepEqual((await get('supervisor')).reviews,list());
  for (const role of ['operator','auditor'])
    await assert.rejects(resolve(role,decision(updated)),error(403,'role_forbidden'));
  await assert.rejects(resolve('analyst',decision(other)),error(403,'outside_player_scope'));
  await assert.rejects(resolve('analyst',{...decision(other),player_id:first}),error(404,'review_not_found'));
  await assert.rejects(resolve('analyst',decision(initial)),error(409,'review_changed'));
  await assert.rejects(resolve('analyst',{...decision(updated),reason_code:'needs_review'}),error(400,'invalid_review'));
  await assert.rejects(resolve('analyst',{...decision(updated),text:'forbidden'}),error(400,'invalid_operation'));
  const body=decision(updated);
  const result=await resolve('analyst',body);
  assert.deepEqual(result,{ok:true,duplicate:false,review:{...updated,status:'dismissed',version:3,updated_at_ms:now}});
  assert.deepEqual(await resolve('analyst',body),{...result,duplicate:true});
  await assert.rejects(resolve('analyst',{...body,reason_code:'needs_review',disposition:'escalated'}),
    error(409,'request_content_conflict'));
  const race=await Promise.allSettled([resolve('analyst',decision(rules)),resolve('supervisor',decision(rules,'escalated'))]);
  assert.equal(race.filter(r=>r.status==='fulfilled').length,1);
  assert.ok(error(409,'review_changed')(race.find(r=>r.status==='rejected').reason));
  const done=moderation.staffEvents({operation:'resolve'}).filter(r=>r.outcome==='success');
  assert.equal(done.length,2);
  assert.equal(done.find(r=>r.case_id===updated.case_id).actor_id,'analyst');
  assert.deepEqual(open(1,now+299999),result.review);
  assert.notEqual(open(1,now+300000).case_id,updated.case_id);
  assert.deepEqual(moderation.state(first,now+300000).actions,[]);
  privateData([list(),moderation.staffEvents()]);
  console.log('PASS V13 review grouping, revision boundaries, scoped roles, racing decisions and idempotency');
}

async function limits() {
  const small=harness(3);
  const [keep,old,newer]=[1,2,3].map(n=>small.open(n,start+n));
  const before=small.list();
  assert.throws(()=>small.open(4,start+4),error(503,'review_capacity'));
  assert.deepEqual(small.list(),before);
  assert.equal(small.moderation.staffEvents({operation:'review_open'}).length,3);
  await small.call('analyst',decision(old),start+5);
  const closed=await small.call('supervisor',decision(newer,'escalated'),start+6);
  const replacement=small.open(4,start+7);
  assert.deepEqual(small.list(),[replacement,closed.review,keep]);
  const large=harness();
  const scoped=large.open(0);
  for (let n=1;n<=105;++n) large.open(n,start+n,second);
  assert.equal(large.list().length,100);
  assert.equal(large.list().at(-1).updated_at_ms,start+6);
  assert.deepEqual((await large.call('auditor',null,start+106)).reviews,[scoped]);
  assert.deepEqual(large.reviews.list(null,new Set([first])),[scoped]);
  console.log('PASS V13 review open-case protection, oldest closed eviction and scoped 100-row listing');
}

const script=fileURLToPath(import.meta.url);
const verify=path.join(fs.realpathSync(path.resolve(path.dirname(script),'..')),'.verify');
function verifyScratch(dir) {
  assert.equal(path.dirname(dir),verify);
  assert.match(path.basename(dir),/^review-store-[a-zA-Z0-9]{6}$/);
  for (const folder of [verify,dir]) {
    assert.ok(fs.lstatSync(folder).isDirectory());
    assert.equal(fs.realpathSync(folder),folder);
  }
}
// Fault injection only on the new synthetic database. Failing the last insert
// must roll back both a case update and any preceding capacity eviction.
function auditFault(database,enabled) {
  const {DatabaseSync}=process.getBuiltinModule('node:sqlite');
  const db=new DatabaseSync(database);
  try {
    db.exec(enabled ?
      "CREATE TRIGGER test_audit_failure BEFORE INSERT ON staff_audit BEGIN SELECT RAISE(ABORT,'test'); END" :
      'DROP TRIGGER test_audit_failure');
  } finally { db.close(); }
}

async function resume() {
  const dir=fs.realpathSync(process.cwd());
  verifyScratch(dir);
  const {rows,audit}=JSON.parse(fs.readFileSync(0,'utf8'));
  const h=harness(2,path.join(dir,'review.sqlite'));
  try {
    assert.deepEqual(h.list(),rows);
    assert.deepEqual(h.moderation.staffEvents(),audit);
    const restored=h.moderation.loadLegacy(start+1);
    assert.deepEqual(restored.map(r=>r.target).sort(),[first,second,ban.hwid_hash].sort());
    assert.equal(h.moderation.loadLegacy(start+500).length,2);
    h.moderation.saveLegacy({removeHardware:ban.hwid_hash},start+1000,null);
    assert.deepEqual(h.moderation.loadLegacy(start+1001).map(r=>r.target),[first]);
    h.moderation.saveLegacy({playerBan:ban,hwidBan:ban},start+1002,banAudit);
    h.moderation.saveLegacy({removePlayer:first},start+1003,{...banAudit,operation:'legacy_unban'});
    assert.deepEqual(h.moderation.loadLegacy(start+1004),[]);
    assert.deepEqual(h.open(1,start+40000),rows[0]);
    const updated=h.open(2,start+40000);
    assert.equal(updated.case_id,rows[1].case_id);
    assert.equal(updated.version,2);
    const result=await h.call('supervisor',decision(updated,'escalated'),start+40001);
    assert.equal(result.review.version,3);
    assert.equal(result.review.status,'escalated');
  } finally { h.moderation.close(); }
}

async function databaseChecks() {
  const created=fs.mkdirSync(verify,{recursive:true});
  assert.ok(fs.lstatSync(verify).isDirectory() && fs.realpathSync(verify)===verify);
  const dir=fs.mkdtempSync(path.join(verify,'review-store-'));
  const database=path.join(dir,'review.sqlite');
  try {
    verifyScratch(dir);
    let h=harness(2,database);
    let rows,audit;
    try {
      const a=h.open(1);
      h.open(2,start+1);
      await h.call('analyst',decision(a),start+2);
      h.moderation.saveLegacy({playerBan:ban,hwidBan:ban},start,banAudit);
      h.moderation.saveLegacy({playerBan:tempBan},start,banAudit);
      rows=h.list();
      audit=h.moderation.staffEvents();
      privateData([rows,audit,h.moderation.loadReviews()]);
    } finally { h.moderation.close(); }

    auditFault(database,true);
    h=harness(2,database);
    try {
      const original=h.moderation.loadReviews();
      const failure=error(503,'review_storage_unavailable');
      assert.throws(()=>h.open(3,start+3),failure);
      assert.throws(()=>h.moderation.saveLegacy({removePlayer:first},start+4,banAudit),
        error(503,'legacy_storage_unavailable'));
      assert.equal(h.moderation.loadLegacy(start+4).length,3);
      assert.throws(()=>h.reviews.resolve(decision(rows[1]),{actor_id:'analyst',operation:'resolve'},start+4),failure);
      assert.deepEqual(h.list(),rows);
      assert.deepEqual(h.moderation.loadReviews(),original);
      assert.deepEqual(h.moderation.staffEvents(),audit);
    } finally { h.moderation.close(); }
    auditFault(database,false);
    const env={TEMP:dir,TMP:dir,TMPDIR:dir};
    if (process.env.SystemRoot) env.SystemRoot=process.env.SystemRoot;
    const child=spawnSync(process.execPath,[script,'--resume'],{cwd:dir,env,encoding:'utf8',
      windowsHide:true,timeout:30000,input:JSON.stringify({rows,audit})});
    if (child.status!==0) {
      const line=child.stderr?.match(/review_store\.mjs:(\d+):/)?.[1] ?? 'unknown';
      throw new Error('Offline review restore failed at line '+line);
    }
    h=harness(2,database);
    let committed;
    try {
      const updated=h.list()[0];
      assert.equal(updated.case_id,rows[1].case_id);
      assert.deepEqual([updated.status,updated.version,updated.count],['escalated',3,2]);
      const resolutions=h.moderation.staffEvents({operation:'resolve'});
      assert.deepEqual(resolutions.map(r=>r.actor_id),['supervisor','analyst']);
      assert.equal(resolutions[0].case_id,updated.case_id);
      assert.equal(resolutions[0].disposition,'escalated');
      const fresh=h.open(3,start+40002);
      committed=[fresh,updated];
      assert.deepEqual(h.list(),committed);
      assert.equal(h.moderation.state(first,start+40002).primary,'none');
    } finally { h.moderation.close(); }
    h=harness(2,database);
    try {
      assert.deepEqual(h.list(),committed);
      assert.equal(h.moderation.staffEvents()[0].case_id,committed[0].case_id);
      assert.deepEqual(h.moderation.loadLegacy(start+50000),[]);
      assert.equal(h.moderation.staffEvents({operation:'legacy_unban'}).length,1);
      privateData([h.moderation.loadReviews(),h.moderation.staffEvents()]);
    } finally { h.moderation.close(); }
  } finally {
    verifyScratch(dir);
    for (const name of fs.readdirSync(dir)) {
      assert.match(name,/^review\.sqlite(-journal|-wal|-shm)?$/);
      const file=path.join(dir,name);
      assert.ok(fs.lstatSync(file).isFile());
      fs.unlinkSync(file);
    }
    fs.rmdirSync(dir);
    if (created) {
      try { fs.rmdirSync(verify); }
      catch (error) { if (!['ENOTEMPTY','EEXIST'].includes(error.code)) throw error; }
    }
  }
  console.log('PASS V13 review SQLite rollback, independent process restore, durable audit and capacity eviction');
  console.log('PASS V13 legacy moderation restart, expiry, individual hardware removal, player removal and audit rollback');
}

if (process.argv[2]==='--resume') await resume();
else {
  await lifecycle();
  await limits();
  await databaseChecks();
}

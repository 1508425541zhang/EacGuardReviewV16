// Node 24 offline contracts. No service, real staff configuration or device.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Operations, parseFlat, staffRegistry } from '../cloud/operations.mjs';
import { ModerationStore, ModerationError } from '../cloud/moderation.mjs';
import { LiveMetrics } from '../cloud/live_metrics.mjs';
import { buildEngineContext } from '../cloud/engine_context.mjs';

const first = 'synthetic-first', second = 'synthetic-second';
const players = new Set([first,second]);
const start = 1_700_000_000_000;
const credential = id => ('offline-only-' + id).padEnd(48,'_');
const staff = [
  ['writer','operator',first], ['peer','operator',first], ['other','operator',second],
  ['lead','supervisor',first], ['manager','supervisor',second], ['director','supervisor'],
  ['viewer','analyst',first], ['reader','auditor',first]
].map(([id,role,p]) => ({id, role, token:credential(id), ...(p ? {players:[p]} : {})}));
const registry = list => staffRegistry(JSON.stringify(list), [credential('reserved')], players);
const failure = (status, code) => error =>
  error instanceof ModerationError && error.status === status && error.code === code;
const denied = (promise, code = 'outside_player_scope') => assert.rejects(promise, failure(403,code));
let sequence = 0;
const request = () => (++sequence).toString(16).padStart(32,'0');
const command = (player_id = first, kind = 'observe') => ({
  player_id, kind, duration_ms:900000, request_id:request(), reason_code:'TEST_CASE'
});
const review = proposal => ({proposal_id:proposal.proposal_id, request_id:request(), reason_code:'TEST_REVIEW'});
function noTokens(data) {
  const serialized = JSON.stringify(data);
  assert.ok(!serialized.includes('offline-only-') && !serialized.includes('"token"'));
}

function harness(moderation = new ModerationStore(), metrics = new LiveMetrics()) {
  let now = start;
  const service = new Operations({roster:registry(staff), moderation, players,
    context:(id,at) => metrics.context(id,at), counts:() => ({})});
  function call(id, operation, body, query = {}) {
    return service.handle({operation, token:id ? credential(id) : null,
      params:new URLSearchParams(query), clock:() => now,
      read:body === undefined ? undefined : async () => Buffer.from(JSON.stringify(body))});
  }
  return {service, moderation, call, at:time => { now = time; },
    get:(id,op,query) => call(id,op,undefined,query),
    propose:async (id, cmd) => (await call(id,'propose',cmd)).proposal};
}

function registryChecks() {
  const sample = staff[0];
  assert.equal(staffRegistry(undefined, [], players).enabled, false);
  assert.equal(registry([sample]).supervisor, false);
  assert.equal(registry(staff).supervisor, true);
  for (const input of ['{','{}','null','[null]']) assert.throws(() => staffRegistry(input,[],players));
  for (const patch of [{id:'x'}, {id:'legacy.operator'}, {role:'unknown'}, {role:'constructor'},
    {token:'x'.repeat(31)}, {token:'x'.repeat(257)}, {token:' '.repeat(48)}, {token:credential('reserved')},
    {players:[]}, {players:[first,first]}, {players:['unregistered']}, {players:first}, {extra:true}])
    assert.throws(() => registry([{...sample,...patch}]));
  assert.throws(() => registry([sample, {...staff[1], id:sample.id.toUpperCase()}]));
  assert.throws(() => registry([sample, {...staff[1], token:sample.token}]));
  const roster = registry(staff);
  assert.equal(roster.identify(credential('missing')), null);
  assert.equal(roster.identify(credential('writer')).id, 'writer');
  noTokens(roster.identify(credential('writer')));
  for (const text of ['{"k":1,"k":2}', '{"k":{}}','{"k":null}','[]'])
    assert.throws(() => parseFlat(Buffer.from(text)), failure(400,'invalid_fields'));
  assert.deepEqual(parseFlat(Buffer.from('{"k":"a:b","n":1}')), {k:'a:b',n:1});
  console.log('PASS V10 staff registry unique credentials, roles, player scopes and flat fields');
}

async function scopeChecks() {
  const {call,get,propose,moderation} = harness();
  await assert.rejects(get(null,'me'),failure(401,'staff_unauthorized'));
  await denied(get('missing','me'),'staff_unauthorized');
  assert.equal(moderation.staffEvents({actor_id:'unknown'}).length, 1);
  const roles = await get('viewer','roles');
  assert.equal(roles.requires_second_reviewer, true);
  assert.equal(roles.proposal_ttl_ms, 600000);
  for (const {id,role,players:scope} of staff) {
    const {actor} = await get(id,'me');
    assert.deepEqual(actor, {id,role,players:scope ?? null,permissions:roles.roles[role]});
    noTokens(actor);
  }
  for (const [id,op] of [['writer','context'],['writer','audit'],['viewer','queue'],['reader','context']])
    await denied(get(id,op), 'role_forbidden');
  await denied(call('viewer','propose',command()),'role_forbidden');
  await denied(call('writer','propose',command(second)));
  await denied(get('viewer','context',{player_id:second}));
  await denied(get('reader','account',{player_id:second}));
  await denied(get('reader','audit',{player_id:second}));
  await assert.rejects(get('director','account',{player_id:'unknown'}),failure(404,'player_not_found'));
  const original = command();
  const a = await propose('writer', original);
  const b = await propose('other', command(second));
  const c = await propose('peer', command(first,'ban'));
  const queue = async id => (await get(id,'queue')).proposals;
  assert.deepEqual(await queue('writer'), [a]);
  assert.deepEqual(await queue('reader'), [a,c]);
  assert.deepEqual(await queue('lead'), [a,c]);
  assert.deepEqual(await queue('manager'), [b]);
  assert.deepEqual(await queue('director'), [a,b,c]);
  await denied(call('lead','approve',review(b)));
  await denied(call('manager','reject',review(a)));
  await denied(call('peer','cancel',review(a)),'reviewer_conflict');
  await denied(call('writer','approve',review(a)),'role_forbidden');
  assert.equal((await get('lead','account',{player_id:first})).state.primary, 'none');
  assert.equal((await call('writer','propose',original)).duplicate, true);
  await assert.rejects(call('writer','propose',{...original,kind:'ban'}),failure(409,'request_content_conflict'));
  const approval = review(a);
  const approved = await call('lead','approve',approval);
  assert.deepEqual(await call('lead','approve',approval), {...approved,duplicate:true});
  await assert.rejects(call('lead','reject',approval),failure(409,'request_content_conflict'));
  await assert.rejects(call('director','approve',review(a)),failure(404,'proposal_not_found'));
  const account = await get('reader','account',{player_id:first});
  assert.equal(account.state.observing, true);
  assert.equal(account.history.length, 1);
  assert.equal(account.history[0].actor_id, 'lead');
  assert.equal(account.history[0].proposer_id, 'writer');
  assert.equal(account.history[0].proposal_id, a.proposal_id);
  const cancel = {player_id:first,action_id:approved.action.action_id,request_id:request(),reason_code:'REVIEWED'};
  await denied(call('manager','revoke',cancel));
  await denied(call('reader','revoke',cancel),'role_forbidden');
  assert.equal((await call('lead','revoke',cancel)).duplicate, false);
  assert.equal((await call('lead','revoke',cancel)).duplicate, true);
  await call('lead','reject',review(c));
  await call('other','cancel',review(b));
  assert.deepEqual(await queue('director'), []);
  const own = await propose('lead',command(first,'suspend'));
  await denied(call('lead','approve',review(own)),'reviewer_conflict');
  await denied(call('lead','reject',review(own)),'reviewer_conflict');
  await call('director','approve',review(own));
  assert.equal(moderation.state(first,start).primary,'suspend');
  assert.equal(moderation.state(second,start).primary,'none');
  noTokens(moderation.staffEvents());
  console.log('PASS V10 scoped proposals, queue, review, account, role checks, retries and distinct approvers');

  const events = (await get('reader','audit')).events;
  assert.ok(events.length > 5 && events.every(event => event.player_id === first));
  const pages = [];
  let before;
  for (let i=0; i<=events.length; ++i) {
    const page = await get('reader','audit',{limit:2, ...(before ? {before} : {})});
    assert.ok(page.events.length <= 2);
    if (!page.events.length) { assert.equal(page.next_before,null); break; }
    assert.equal(page.next_before,page.events.at(-1).seq);
    if (before) assert.ok(page.next_before < before);
    pages.push(...page.events);
    before = page.next_before;
  }
  assert.deepEqual(pages, events);
  assert.equal(new Set(pages.map(e => e.seq)).size,pages.length);
  const filtered = await get('reader','audit',{actor_id:'lead',operation:'approve',player_id:first});
  assert.ok(filtered.events.length && filtered.events.every(e => e.actor_id === 'lead' &&
    e.operation === 'approve' && e.player_id === first));
  for (const params of [{before:'0'}, {limit:101}, {limit:'1.5'}, {extra:'x'}, [['limit','2'],['limit','1']]])
    await assert.rejects(get('reader','audit',params),failure(400,'invalid_operation'));
  const ring = new ModerationStore();
  for (let i=0; i<4100; ++i) ring.logStaff({operation:'queue',actor_id:'writer',at_ms:start+i});
  assert.equal(ring.staffEvents({before:6}).length,1);
  assert.equal(ring.staffEvents({before:6})[0].seq,5);
  console.log('PASS V10 scoped audit pagination, filters, stable cursors and bounded event history');
}

async function timingChecks() {
  const {call,propose,get,at,service,moderation} = harness();
  const a = await propose('writer',command());
  const b = await propose('peer',command());
  const results = await Promise.allSettled([call('lead','approve',review(a)),call('director','approve',review(a))]);
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
  assert.ok(failure(404,'proposal_not_found')(results.find(r => r.status === 'rejected').reason));
  await assert.rejects(call('lead','approve',review(b)),failure(409,'action_already_active'));
  assert.equal(moderation.history(first,start).length,1);
  at(b.expires_at_ms-1);
  assert.deepEqual((await get('reader','queue')).proposals,[b]);
  await assert.rejects(service.handle({operation:'approve',token:credential('lead'), params:new URLSearchParams(),
    clock:(() => { let time=b.expires_at_ms-1; return () => time++; })(),
    read:async () => Buffer.from(JSON.stringify(review(b)))}),failure(404,'proposal_not_found'));
  at(b.expires_at_ms);
  assert.deepEqual((await get('reader','queue')).proposals,[]);
  const expirations = (await get('reader','audit',{operation:'expire'})).events;
  assert.equal(expirations.length, 1);
  assert.equal(expirations[0].actor_id,'system');
  assert.equal(expirations[0].at_ms,b.expires_at_ms);
  assert.equal(expirations[0].proposal_id,b.proposal_id);
  console.log('PASS V10 concurrent review, active-rule conflict, deadline during body read and single expiry event');
}

async function metricsChecks() {
  const live = new LiveMetrics();
  const makeSession = id => ({session_id:id,player_id:first,expires_at_ms:start+1800000});
  const current = makeSession('sample-a'), other = makeSession('sample-b');
  const sample = {session_id:current.session_id,request_id:request(),sent_at_ms:start,
    page_size:4096,total_pages:2048,available_pages:512,commit_pages:1000,commit_limit_pages:4096};
  const save = (session,at) => {
    const context = buildEngineContext({evidence:{hwid:{fingerprint:'0x1234'}},...live.inputs(session,at)});
    live.save(session,context,at);
    return context;
  };
  for (const patch of [{page_size:1024},{page_size:4097},{commit_pages:4097},{total_pages:0},
    {available_pages:2049},{sent_at_ms:start-300001},{raw_memory:'disallowed'}])
    assert.throws(() => live.submit(current,{...sample,...patch},start),failure(400,'invalid_page_metrics'));
  const receipt = live.submit(current,sample,start);
  assert.equal(receipt.expires_at_ms,start+300000);
  assert.deepEqual(live.submit(current,sample,start+1),{...receipt,duplicate:true});
  assert.throws(() => live.submit(current,{...sample,commit_pages:999},start+1),failure(409,'request_content_conflict'));
  assert.throws(() => live.submit(current,{...sample,request_id:request(),sent_at_ms:start-1},start+1),
    failure(409,'out_of_order_sample'));
  const view = save(current,start+10);
  assert.equal(view.memory.available_pages,512);
  assert.equal(view.quality.memory_age_ms,10);
  assert.equal(live.inputs(other,start+10).previous,null);
  assert.equal(live.get(other,start+10),null);
  live.remove(other,start+10);
  assert.equal(live.context(first,start+10).memory.total_pages,2048);
  const {get,at} = harness(new ModerationStore(),live);
  at(start+11);
  const inspect = async () => (await get('viewer','context',{player_id:first})).context;
  assert.deepEqual((await inspect()).memory,view.memory);
  live.remove(current,start+11);
  assert.equal(live.get(current,start+11),null);
  assert.equal(view.memory,null);
  const cleared = await inspect();
  assert.equal(cleared.memory,null);
  assert.equal(cleared.quality.memory_status,'missing');
  assert.equal(cleared.quality.memory_age_ms,null);
  assert.equal(live.inputs(current,start+11).previous.memory,null);
  assert.throws(() => live.submit(current,sample,start+12),failure(410,'sample_deleted'));
  const fresh = {...sample,request_id:request(),sent_at_ms:start+20};
  const saved = live.submit(current,fresh,start+20);
  assert.equal(saved.duplicate,false);
  assert.equal(live.context(first,start+20).memory,null);
  const newer = save(current,start+30);
  assert.equal(newer.hardware.changed,false);
  assert.ok(live.context(first,saved.expires_at_ms-1).memory);
  // A report can arrive before the maintenance timer. Its comparison view
  // must already be stripped of stale numerical samples.
  assert.equal(live.inputs(current,saved.expires_at_ms).previous.memory,null);
  live.prune(saved.expires_at_ms);
  assert.equal(live.get(current,saved.expires_at_ms),null);
  assert.equal(live.context(first,saved.expires_at_ms).memory,null);
  assert.equal(live.context(first,start+300030),null);
  const key = current.contextKey;
  live.end(current);
  assert.ok(key.every(x => x === 0));
  assert.equal(current.contextKey,undefined);
  save(other,start+300040);
  other.ended = true;
  assert.equal(live.context(first,start+300041),null);
  live.end(other);
  console.log('PASS V10 page counters, scope isolation, deletion, replay protection, clock expiry and session cleanup');
}

const script = fileURLToPath(import.meta.url);
const verify = path.join(fs.realpathSync(path.dirname(path.dirname(script))),'.verify');
const scratch = /^operations-[A-Za-z0-9]{6}$/;
async function restore() {
  const dir = fs.realpathSync(process.cwd());
  assert.ok(path.dirname(dir) === verify && scratch.test(path.basename(dir)));
  const expected = JSON.parse(fs.readFileSync(0,'utf8'));
  const store = new ModerationStore({database:path.join(dir,'staff.sqlite')});
  try {
    const {get,call} = harness(store);
    assert.deepEqual(store.staffEvents(),expected.events);
    const account = await get('reader','account',{player_id:first});
    assert.deepEqual(account.state.actions,[expected.action]);
    const event = account.history[0];
    assert.equal(event.proposer_id,'writer');
    assert.equal(event.actor_id,'lead');
    assert.equal(event.proposal_id,expected.proposal);
    const approvals = (await get('reader','audit',{operation:'approve'})).events;
    assert.equal(approvals.length,1);
    assert.equal(approvals[0].actor_id,'lead');
    assert.equal(approvals[0].role,'supervisor');
    assert.equal(approvals[0].proposer_id,'writer');
    assert.equal(approvals[0].action_id,expected.action.action_id);
    const last = store.staffEvents()[0];
    assert.ok(last.seq > expected.events[0].seq);
    await call('lead','revoke',{player_id:first,action_id:expected.action.action_id,
      request_id:'f'.repeat(32),reason_code:'RESTORE_CHECK'});
  } finally { store.close(); }
}

async function persistenceChecks() {
  const created = fs.mkdirSync(verify,{recursive:true});
  assert.ok(fs.lstatSync(verify).isDirectory() && fs.realpathSync(verify) === verify);
  const dir = fs.mkdtempSync(path.join(verify,'operations-'));
  try {
    const database = path.join(dir,'staff.sqlite');
    const store = new ModerationStore({database});
    let expected;
    try {
      const {propose,call} = harness(store);
      const proposal = await propose('writer',command(first,'suspend'));
      const {action} = await call('lead','approve',review(proposal));
      expected = {action,proposal:proposal.proposal_id,events:store.staffEvents()};
      noTokens(expected);
      assert.deepEqual(expected.events.map(e => e.operation),['approve','propose']);
    } finally { store.close(); }
    const env = {TEMP:dir,TMP:dir,TMPDIR:dir};
    if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
    const child = spawnSync(process.execPath,[script,'--restore'],{env,cwd:dir,
      windowsHide:true,timeout:30000,input:JSON.stringify(expected),encoding:'utf8'});
    if (child.status !== 0) {
      const line = child.stderr?.match(/operations_store\.mjs:(\d+):/)?.[1] ?? 'unknown';
      throw new Error('Staff database restore check failed at test line ' + line);
    }
    const restored = new ModerationStore({database});
    try {
      const events = restored.staffEvents();
      noTokens(events);
      assert.equal(events[0].operation,'revoke');
      assert.equal(events[0].actor_id,'lead');
      assert.deepEqual(events.slice(-2),expected.events);
      assert.equal(restored.state(first,start).primary,'none');
      assert.deepEqual(restored.history(first,start).map(r => r.event),['revoked','applied']);
    } finally { restored.close(); }
  } finally {
    assert.ok(path.dirname(dir) === verify && scratch.test(path.basename(dir)) &&
      fs.lstatSync(dir).isDirectory() && fs.realpathSync(dir) === dir);
    for (const name of fs.readdirSync(dir)) {
      assert.match(name,/^staff\.sqlite(-journal|-shm|-wal)?$/);
      const file = path.join(dir,name);
      assert.ok(fs.lstatSync(file).isFile());
      fs.unlinkSync(file);
    }
    fs.rmdirSync(dir);
    if (created) {
      try { fs.rmdirSync(verify); }
      catch (error) { if (!['EEXIST','ENOTEMPTY'].includes(error.code)) throw error; }
    }
  }
  console.log('PASS V10 SQLite cross-process staff identity, approval audit, cursor continuity and durable revoke');
}

if (process.argv[2] === '--restore') await restore();
else {
  registryChecks();
  await scopeChecks();
  await timingChecks();
  await metricsChecks();
  await persistenceChecks();
}

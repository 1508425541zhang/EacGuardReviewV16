import {randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {makeRelations} from './relations_schema.mjs';

// The loopback harness owns the transport and envelope keys. Use a fresh
// session so neither ordering test depends on an earlier telemetry fixture.
export async function testRelations({call,sealEvidence,buildEvidence,check,
  operator,supervisor,analyst,auditor}) {
  const id = () => randomUUID().replaceAll('-','');
  const expect = (name,value) => check('V11 '+name,Boolean(value));
  const success = r => r.status===200 && r.json?.ok===true;
  const denied = r => r.status===401 || r.status===403;
  const client = {device_id:'relations-test-'+id(),client_version:'1.0.0'};
  const login = (username,password) => call('POST','/v1/auth/login',{body:{...client,username,password}});
  const primary = await login('dev','dev-pass');
  const other = await login('v9other','other-pass');
  const {player_id:player,access_token:access} = primary.json ?? {};
  const foreign = other.json?.access_token;
  const separate = success(other) && foreign && other.json.player_id!==player;
  expect('fresh player identity',success(primary) && player && access);
  expect('distinct second player',separate);
  if (!access || !player) return;
  const opened = await call('POST','/v1/session/create',{token:access,body:client});
  const sid = opened.json?.session_id;
  expect('dedicated relation session',success(opened) && sid && opened.json.player_id===player);
  if (!sid) return;

  const path = '/v1/session/relations';
  const seal = obj => sealEvidence(obj).envelope;
  const submit = (token,raw) => call('POST',path,{token,raw});
  const lookup = token => call('GET',path+'?session_id='+encodeURIComponent(sid),{token});
  const remove = token => call('POST',path+'/delete',{token,body:{session_id:sid}});
  const engine = token => call('GET','/v1/admin/ops/engine',{token});
  const context = () => call('GET','/v1/admin/ops/context?player_id='+encodeURIComponent(player),
    {token:analyst});
  const canary = 'V11_SYNTHETIC_VALUE_MUST_NOT_BE_ECHOED';
  const privateKeys = new Set(['cooperation','rule_action','engine','model','model_id','model_path',
    'weights','features','logits','labels','probabilities','prediction','confidence','threshold',
    'score','layers','nodes','tx','rx','window','candidate','owner','thread','tail']);
  const privateField = item => item && typeof item==='object' &&
    Object.entries(item).some(([key,value])=>privateKeys.has(key) || privateField(value));
  const safeReceipt = r => !privateField(r.json) && !r.buf.includes(canary);
  async function telemetry(request,label) {
    const evidence = buildEvidence(sid,request);
    const r = await call('POST','/v1/telemetry',{token:access,raw:seal(evidence)});
    // The original rule decision remains player-visible. The advisory result
    // belongs only in the staff context, including when relations arrive first.
    expect(label+' telemetry acknowledged',r.status===200 && r.json?.accepted===true &&
      r.json.ack?.request_id===request && typeof r.json.decision?.action==='string');
    expect(label+' telemetry omits model details',
      !['cooperation','logits','model_id','model_path'].some(k=>r.buf.includes('"'+k+'"')));
    return r.json;
  }
  async function matched(label,status,report) {
    const r = await context();
    const c = r.json?.context?.cooperation;
    expect(label+' advisory result preserves original rule action',success(r) &&
      c?.status===status && c.enforce===false && typeof report?.decision?.action==='string' &&
      c.rule_action===report.decision.action);
  }
  async function unmatched(label) {
    const r = await context();
    const ctx = r.json?.context;
    expect(label+' has no cooperation field',success(r) && ctx && !Object.hasOwn(ctx,'cooperation'));
  }

  let cleanup = false;
  try {
    const a = await engine(analyst);
    const s = await engine(supervisor);
    expect('analyst and supervisor agree on engine availability',success(a) && success(s) &&
      typeof a.json.engine?.enabled==='boolean' && a.json.engine.enabled===s.json.engine?.enabled);
    const status = a.json?.engine?.enabled ? 'ready' : 'disabled';
    for (const [role,token] of [['anonymous',undefined],['player',access],['static','dev-token'],
      ['operator',operator],['auditor',auditor]]) {
      const forbidden = await engine(token);
      expect(role+' cannot inspect engine',denied(forbidden) && !forbidden.json?.engine);
    }

    const first = await telemetry(id(),'initial');
    if (!first?.ack?.request_id) return;
    expect('no relations initially',(await lookup(access)).status===404);
    const data = makeRelations(sid,first.ack.request_id,Date.now());
    const packet = seal(data);
    for (const [name,token] of [['anonymous',undefined],['static','dev-token']]) {
      expect(name+' cannot upload relations',denied(await submit(token,packet)));
      expect(name+' cannot read relations',denied(await lookup(token)));
      expect(name+' cannot delete relations',denied(await remove(token)));
    }
    const plain = await submit(access,Buffer.from(JSON.stringify(data)));
    expect('plaintext refused',plain.status===400 && safeReceipt(plain));
    for (const [name,edit] of [
      ['extra label',body=>{body.labels=[canary];}],
      ['extra window field',body=>{body.layers[0].nodes[0][0].window.pid=canary;}],
      ['out-of-range query',body=>{body.query=3;}],
      ['invalid input row',body=>{body.layers[0].tx[0].pop();}],
      ['stale clock',body=>{body.sent_at_ms-=600000;}]
    ]) {
      const bad = structuredClone(data);
      edit(bad);
      const r = await submit(access,seal(bad));
      expect('reject '+name+' without echo',r.status===400 && safeReceipt(r));
    }
    expect('rejected reports leave the session empty',(await lookup(access)).status===404);
    const posted = await submit(access,packet);
    cleanup = success(posted);
    const receipt = posted.json;
    expect('telemetry-first report returns a private receipt',success(posted) && safeReceipt(posted) &&
      receipt.status===status && receipt.duplicate===false && receipt.request_id===data.request_id &&
      Number.isSafeInteger(receipt.expires_at_ms) && receipt.expires_at_ms>data.sent_at_ms);
    const current = await lookup(access);
    expect('owner sees receipt only',success(current) && safeReceipt(current));
    if (separate) {
      for (const [op,r] of [['read',await lookup(foreign)],['replay',await submit(foreign,packet)],
        ['delete',await remove(foreign)]]) {
        expect('other player cannot '+op+' relations',r.status===403 && safeReceipt(r));
      }
    }
    const retry = await submit(access,packet);
    expect('exact retry is idempotent',success(retry) && safeReceipt(retry) && retry.json.duplicate===true &&
      retry.json.request_id===data.request_id && retry.json.expires_at_ms===receipt?.expires_at_ms);
    const changed = await submit(access,seal({...data,query:1}));
    expect('different relation content conflicts',changed.status===409 && safeReceipt(changed));
    await matched('telemetry-first',status,first);

    await telemetry(id(),'unrelated');
    await unmatched('unrelated report');
    const next = makeRelations(sid,id(),Date.now());
    const early = seal(next);
    const pending = await submit(access,early);
    if (success(pending)) cleanup=true;
    expect('relations may arrive first',success(pending) && safeReceipt(pending) &&
      pending.json.request_id===next.request_id && pending.json.duplicate===false);
    await unmatched('pending relations with a different request ID');
    const second = await telemetry(next.request_id,'relations-first');
    await matched('relations-first',status,second);
    const deleted = await remove(access);
    if (success(deleted)) cleanup=false;
    expect('owner deletes relations',success(deleted) && safeReceipt(deleted));
    expect('deleted receipt unavailable',(await lookup(access)).status===404);
    await unmatched('deleted report');
    const replay = await submit(access,early);
    expect('deleted report cannot be restored by replay',replay.status===410 && safeReceipt(replay));
    expect('replay leaves no receipt',(await lookup(access)).status===404);
    await unmatched('deleted replay');

    // Same V10 rule evidence, new request IDs. A confirmed duplicate can
    // share a case, but a changed finding or strong rule must stand alone.
    const sample=JSON.parse(readFileSync(join(process.env.EG_V7_FIXTURES,'ok.json'),'utf8'));
    sample.session_id=sid;
    sample.hwid.fingerprint=buildEvidence(sid,id()).hwid.fingerprint;
    sample.ping.capabilities=sample.status.capabilities;
    sample.dma.suspicious_pcie_count=0;
    const finding=sample.scan.findings[0];
    async function pair(detail,strong=false) {
      sample.request_id=id();
      sample.sent_at_ms=Date.now();
      sample.scan.findings=[{...finding,id:strong ? 38 : 1,detail},{...finding,id:strong ? 13 : 33}];
      sample.scan.finding_count=sample.scan.findings.length;
      const e=await call('POST','/v1/telemetry',{token:access,raw:seal(sample)});
      const graph=makeRelations(sid,sample.request_id,Date.now());
      graph.query=1;
      const r=await submit(access,seal(graph));
      cleanup=true;
      const c=(await context()).json?.context;
      expect('paired evidence is complete and preserves policy '+detail,success(r) &&
        e.json?.decision?.action===(strong ? 'enforcement_review' : 'review') &&
        c?.quality?.status==='complete' && c.cooperation?.rule_action===e.json.decision.action &&
        c.cooperation.review_required===true && c.cooperation.enforce===false);
      return c?.cooperation;
    }
    const initial=await pair('weak');
    const repeat=await pair('weak');
    const changedSignal=await pair('other');
    const strong=await pair('strong',true);
    expect('first weak review retained',initial?.new_review===true);
    expect('repeat handling matches engine mode',status==='ready'
      ? repeat?.route==='attach_to_review' && repeat.new_review===false &&
        !!initial?.review_id && initial.review_id===repeat.review_id && repeat.confidence>=.98
      : repeat?.new_review===true && repeat.reason==='rules_only');
    expect('changed evidence starts a separate review',changedSignal?.new_review===true &&
      (status!=='ready' || changedSignal.review_id!==initial?.review_id));
    expect('strong rule remains independent',strong?.new_review===true && !strong.review_id);
    if (status==='ready') {
      const stats=(await engine(supervisor)).json?.engine;
      expect('real worker confirmed by private counters',stats?.state==='ready' &&
        stats.predictions>=6 && stats.matched>=6 && stats.grouped>=1 && stats.failures===0);
    }
  } finally {
    if (cleanup) await remove(access);
    const ended = await call('POST','/v1/session/end',{token:access,body:{session_id:sid}});
    expect('close isolated relation session',success(ended));
  }
}

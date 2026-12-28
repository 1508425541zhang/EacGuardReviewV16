// The caller supplies an isolated loopback server, its temporary envelope
// helper and role credentials. No global session, device or fixture is used.
import {createHash,randomUUID} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';

export async function testModeration({call,sealEvidence,buildEvidence,check,moderator,auditor}) {
  const id = () => randomUUID().replaceAll('-', '');
  const verify = (label, condition) => check('V9 ' + label, Boolean(condition));
  const denied = r => [401,403].includes(r.status);
  const ok = r => r.status === 200 && r.json?.ok === true;
  const root = '/v1/admin/moderation/';
  const client = {device_id:'moderation-http-' + id(), client_version:'1.0.0'};
  const login = () => call('POST','/v1/auth/login',{
    body:{...client,username:'dev',password:'dev-pass'}
  });
  const start = await login();
  const {access_token:access,refresh_token:refresh,player_id:player} = start.json ?? {};
  verify('fresh synthetic login', start.status===200 && access && refresh && player);
  if (!access || !refresh || !player) return;
  const create = () => call('POST','/v1/session/create',{token:access,body:client});
  const end = session_id => call('POST','/v1/session/end',{token:access,body:{session_id}});
  const session = await create();
  const sid = session.json?.session_id;
  verify('fresh session', ok(session) && sid && session.json.player_id===player);
  if (!sid) return;
  let sequence = 0;
  const challenge = () => call('POST','/v1/session/heartbeat-challenge',{
    token:access,body:{session_id:sid}
  });
  async function beat(proof) {
    const body = {session_id:sid,sequence:sequence+1};
    if (proof) {
      body.challenge_id = proof.challenge_id;
      body.challenge_response = createHash('sha256')
        .update([proof.nonce,sid,body.sequence].join('|')).digest('hex');
    }
    const r = await call('POST','/v1/session/heartbeat',{token:access,body});
    if (ok(r)) sequence = body.sequence;
    return r;
  }
  const query = '?session_id=' + encodeURIComponent(sid);
  const tasks = () => call('GET','/v1/session/scan-tasks'+query,{token:access});
  const upload = raw => call('POST','/v1/telemetry',{token:access,raw});
  const evidence = (sessionId = sid, versioned = false) => {
    const data = buildEvidence(sessionId,id());
    if (versioned) {
      // Fully valid collection metadata so a rejected legacy report can be
      // distinguished from a malformed v1 report.
      Object.assign(data.status, {
        version:65536,pending_work:0,open_count:1,capabilities:0,last_reason_code:0,
        self_environment_skipped:0,self_memory_state:0,self_physical_state:0,
        self_disk_state:0,self_baseline_state:0
      });
      data.ping = data.capture = data.hwid = null;
      data.collection = {version:1,sources:{
        ping:'failed',status:'ok',dma:'ok',capture:'failed',hwid:'failed',scan:'ok',
        processes:'empty',modules:'empty',target_modules:'skipped',target_threads:'skipped'
      }};
    } else delete data.collection;
    return sealEvidence(data).envelope;
  };
  const read = (route,token) => call('GET',root+route,{token});
  const target = '?player_id=' + encodeURIComponent(player);
  const state = (token = moderator) => read('state'+target,token);
  const me = () => call('GET','/v1/moderation/me',{token:access});
  const history = () => read('history'+target,auditor);
  const write = (route,body,token) => call('POST',root+route,{token,body});
  const command = (kind,extra = {}) => ({
    player_id:player,request_id:id(),kind,duration_ms:120000,reason_code:'TEST',...extra
  });
  const undo = action_id => ({player_id:player,action_id,request_id:id(),reason_code:'TEST'});
  const active = new Map();
  async function apply(body) {
    const r = await write('apply',body,moderator);
    const key = r.json?.action?.action_id;
    if (key) active.set(key,body.scope || body.kind);
    verify('apply '+(body.scope || body.kind), ok(r) && key && r.json.duplicate===false);
    return key;
  }
  async function revoke(key, body = undo(key)) {
    const label = active.get(key);
    const r = await write('revoke',body,moderator);
    if (ok(r)) active.delete(key);
    verify('revoke '+label, ok(r) &&
      r.json.action?.action_id===key && r.json.duplicate===false);
  }
  async function blocked(kind, cached) {
    verify(kind+' denies session creation', (await create()).status===403);
    verify(kind+' denies heartbeat', (await beat()).status===403);
    verify(kind+' denies task polling', (await tasks()).status===403);
    verify(kind+' denies fresh evidence', (await upload(evidence())).status===403);
    verify(kind+' rechecks cached evidence', (await upload(cached)).status===403);
  }
  // The original credential is used only for pre-existing fixture endpoints
  // and as a negative authorization case for the new moderation API.
  const legacy = op => call('POST','/v1/admin/'+op,{
    token:'dev-admin-token',body:op==='ban' ?
      {player_id:player,reason:'TEST',duration_ms:120000} : {player_id:player}
  });
  let legacyActive = false;
  try {
    for (const [role,token] of [['anonymous',undefined],['telemetry','dev-token'],
      ['legacy admin','dev-admin-token'],['player',access]]) {
      verify(role+' denied privileged state',denied(await read('state'+target,token)));
      verify(role+' denied privileged history',denied(await read('history'+target,token)));
      verify(role+' denied moderation catalog',denied(await read('catalog',token)));
      verify(role+' denied observation counts',denied(await read('observation'+target,token)));
      verify(role+' cannot apply',denied(await write('apply',command('observe'),token)));
    }
    for (const [role,token] of [['moderator',moderator],['auditor',auditor]]) {
      verify(role+' can read catalog',ok(await read('catalog',token)));
      verify(role+' can read state',ok(await state(token)));
      verify(role+' can read history',ok(await read('history'+target,token)));
    }
    verify('auditor cannot apply',denied(await write('apply',command('observe'),auditor)));
    verify('auditor cannot preview',denied(await write('preview',command('observe'),auditor)));
    verify('reject ambiguous account query',
      (await read('state'+target+'&player_id=v9%2Bother',auditor)).status===400);
    const duplicateKey=JSON.stringify(command('observe')).replace('{','{"\\u006bind":"suspend",');
    verify('reject duplicate action field including escaped keys',
      (await call('POST',root+'preview',{token:moderator,raw:duplicateKey})).status===400);
    verify('oversize action is rejected before parsing',
      (await write('apply',command('observe',{extra:'x'.repeat(4100)}),moderator)).status===413);
    verify('anonymous cannot use player view',denied(await call('GET','/v1/moderation/me',{})));
    verify('unknown player cannot receive actions',
      (await write('apply',command('observe',{player_id:'missing-'+id()}),moderator)).status===404);
    const invalid = [
      ['unknown command',{kind:'unsupported'}],['extra field',{args:'unused'}],
      ['below minimum',{duration_ms:999}],['above maximum',{duration_ms:2592000001}],
      ['fractional duration',{duration_ms:1000.5}],['string duration',{duration_ms:'2000'}],
      ['bad request id',{request_id:'A'.repeat(32)}],['invalid reason',{reason_code:'free text'}],
      ['missing restriction',{kind:'restrict'}],['missing requirement',{kind:'require_feature'}],
      ['unsupported restriction',{kind:'restrict',scope:'unknown'}],
      ['scope on observe',{scope:'new_sessions'}]
    ];
    for (const [name,changes] of invalid) {
      const r = await write('apply',command('observe',changes),moderator);
      verify('reject '+name,r.status===400);
    }

    const preview = command('ban',{duration_ms:2592000000});
    const before = await history();
    const projected = await write('preview',preview,moderator);
    verify('preview valid maximum',ok(projected) && projected.json.preview===true &&
      projected.json.action?.kind==='ban' && projected.json.action.action_id===null);
    const after = await history();
    verify('preview does not mutate state or history', ok(before) && ok(after) &&
      before.json.events?.length===after.json.events?.length && (await state()).json?.state?.primary==='none');

    const other=await call('POST','/v1/auth/login',{body:{...client,username:'v9other',password:'other-pass'}});
    const otherToken=other.json?.access_token;
    verify('second account is isolated',ok(other) && !!otherToken && other.json.player_id==='v9+other' &&
      (await call('POST','/v1/session/heartbeat-challenge',{token:otherToken,body:{session_id:sid}})).status===403);
    const concurrent=command('restrict',{scope:'new_sessions'});
    const pile=await Promise.all(Array.from({length:32},()=>write('apply',concurrent,moderator)));
    const restriction=pile[0].json?.action?.action_id;
    if (restriction) active.set(restriction,'new_sessions');
    verify('32 simultaneous apply retries create only one action',restriction &&
      pile.every(r=>ok(r) && r.json.action?.action_id===restriction) &&
      pile.filter(r=>r.json.duplicate===false).length===1);
    verify('wrong target cannot revoke an active restriction',
      (await write('revoke',{...undo(restriction),player_id:'v9+other'},moderator)).status===404);
    const otherSession=await call('POST','/v1/session/create',{token:otherToken,body:client});
    verify('restriction leaves other account unaffected',ok(otherSession) &&
      !Object.hasOwn(otherSession.json,'moderation') && (await create()).status===403);
    if (ok(otherSession)) await call('POST','/v1/session/end',{token:otherToken,
      body:{session_id:otherSession.json.session_id}});
    const release=undo(restriction);
    const releases=await Promise.all(Array.from({length:32},()=>write('revoke',release,moderator)));
    verify('32 simultaneous revoke retries remove only one action',
      releases.every(r=>ok(r) && r.json.action?.action_id===restriction) &&
      releases.filter(r=>r.json.duplicate===false).length===1);
    if (releases.some(ok)) active.delete(restriction);
    const events=(await history()).json?.events?.filter(e=>e.action_id===restriction);
    verify('concurrent changes have two matching audit entries',
      events?.length===2 && events[0].request_id===release.request_id &&
      events[1].request_id===concurrent.request_id && events.every(e=>e.actor==='moderator'));

    const watch = command('observe');
    const observer = await apply(watch);
    const replay = await write('apply',watch,moderator);
    verify('apply retries reuse the same action',ok(replay) && replay.json.duplicate===true &&
      replay.json.action?.action_id===observer);
    verify('changed request content conflicts',
      (await write('apply',{...watch,kind:'suspend'},moderator)).status===409);
    verify('second active command in the same scope conflicts',
      (await write('apply',command('observe'),moderator)).status===409);
    for (const [role,token] of [['auditor',auditor],['player',access],['legacy admin','dev-admin-token']]) {
      verify(role+' cannot revoke',denied(await write('revoke',undo(observer),token)));
    }
    const playerState = await me();
    verify('observe visible to player',ok(playerState) && playerState.json.state?.primary==='observe' &&
      playerState.json.state.observing===true);
    verify('player view hides administrative metadata',
      !/request_id|action_id|reason_code|actor/.test(JSON.stringify(playerState.json)));
    const cached = evidence();
    const first = await upload(cached);
    verify('observe permits evidence',first.status===200 && first.json?.accepted===true);
    const newSessions = await apply(command('restrict',{scope:'new_sessions'}));
    verify('new_sessions limits new sessions',(await create()).status===403);
    verify('new_sessions permits heartbeat',ok(await beat()));
    verify('new_sessions permits task polling',(await tasks()).status===200);
    verify('new_sessions permits uploads',(await upload(evidence())).json?.accepted===true);
    const uploads = await apply(command('restrict',{scope:'evidence_upload'}));
    const stacked = (await state(auditor)).json?.state;
    verify('restrictions stack with observation',stacked?.primary==='restrict' && stacked.observing &&
      ['new_sessions','evidence_upload'].every(k=>stacked.restrictions?.includes(k)));
    verify('evidence_upload denies new reports',(await upload(evidence())).status===403);
    verify('evidence_upload denies previously accepted reports',(await upload(cached)).status===403);
    await revoke(newSessions);
    const extra = await create();
    const ended = extra.json?.session_id;
    verify('revocation restores only session creation',ok(extra) && ended &&
      (await upload(evidence())).status===403);
    if (ended) verify('close extra session',ok(await end(ended)));
    await revoke(uploads);
    const resumed = await upload(cached);
    verify('cached report usable after revocation',resumed.status===200 && resumed.json?.duplicate===true);
    const observed = await read('observation'+target,auditor);
    const counts = observed.json?.counts;
    verify('observe records accepted and denied operations',ok(observed) && observed.json.active &&
      counts?.sessions_created>0 && counts.heartbeats>0 && counts.reports>0 && counts.blocked>0);

    // A synthetic queue item is only ever consumed by this HTTP test.
    const queued = await call('POST','/v1/admin/scan-task',{token:'dev-admin-token',
      body:{session_id:sid,kind:'selftest_noop',ttl_ms:60000}});
    const taskId = queued.json?.task?.task_id;
    verify('enqueue synthetic task',ok(queued) && taskId);
    const requiredProof = await apply(command('require_feature',{scope:'heartbeat_challenge'}));
    const paused = await apply(command('restrict',{scope:'task_delivery'}));
    const prior = sequence;
    verify('unproved heartbeat denied',(await beat()).status===403);
    const firstProof=(await challenge()).json?.challenge;
    const invalidProof=await call('POST','/v1/session/heartbeat',{token:access,body:{
      session_id:sid,sequence:prior+1,challenge_id:firstProof?.challenge_id,challenge_response:'invalid'}});
    verify('incorrect proof denied',invalidProof.status===400 && invalidProof.json?.error==='invalid_challenge_response');
    const issued = await challenge();
    const repeat = await challenge();
    const proof = issued.json?.challenge;
    verify('failed proof consumes its challenge',firstProof?.challenge_id &&
      proof?.challenge_id && firstProof.challenge_id!==proof.challenge_id);
    verify('denial preserves the next heartbeat sequence',ok(issued) && issued.json.last_sequence===prior);
    verify('repeated challenge request retains live challenge',ok(repeat) && proof?.challenge_id &&
      proof.nonce && repeat.json.last_sequence===prior &&
      repeat.json.challenge?.challenge_id===proof.challenge_id && repeat.json.challenge.nonce===proof.nonce);
    verify('task polling denied during pause',(await tasks()).status===403);
    const held = await beat(proof);
    verify('proof accepted on original sequence without task delivery',ok(held) &&
      held.json.sequence===prior+1 && held.json.tasks?.length===0);
    const next = held.json?.challenge;
    verify('accepted proof rotates challenge',next?.challenge_id && next.challenge_id!==proof?.challenge_id);
    const waiting = (await read('observation'+target,auditor)).json?.counts;
    verify('pause counts only accepted beats and zero deliveries',waiting && counts &&
      waiting.heartbeats===counts.heartbeats+1 && waiting.tasks_delivered===counts.tasks_delivered &&
      waiting.blocked>=counts.blocked+2);
    await revoke(paused);
    const delivered = await beat(next);
    verify('resume delivers the queued task once',ok(delivered) && taskId &&
      delivered.json.tasks?.length===1 && delivered.json.tasks[0].task_id===taskId);
    const empty = await tasks();
    verify('poll does not redeliver',ok(empty) && empty.json.tasks?.length===0);
    await revoke(requiredProof);
    const normal = await beat();
    verify('ordinary heartbeat restored without redelivery',ok(normal) && normal.json.tasks?.length===0);
    const actual = (await read('observation'+target,auditor)).json?.counts;
    verify('observation counts one delivery across both channels',actual && counts &&
      actual.heartbeats===counts.heartbeats+3 && actual.tasks_delivered===counts.tasks_delivered+1 &&
      actual.blocked>=counts.blocked+2);

    const bound = await apply(command('require_feature',{scope:'bound_session'}));
    verify('missing session rejected',(await upload(evidence('sess_'+id()))).status===403);
    if (ended) verify('ended session rejected',(await upload(evidence(ended))).status===403);
    verify('active player session allowed',(await upload(evidence())).json?.accepted===true);
    const version = await apply(command('require_feature',{scope:'versioned_reports'}));
    const required = (await me()).json?.state?.required_features;
    verify('requirements accumulate',['bound_session','versioned_reports'].every(k=>required?.includes(k)));
    verify('legacy evidence denied',(await upload(evidence())).status===403);
    verify('legacy cached report denied',(await upload(cached)).status===403);
    verify('bound collection v1 accepted',(await upload(evidence(sid,true))).json?.accepted===true);
    await revoke(version);
    await revoke(bound);

    const suspension = await apply(command('suspend'));
    verify('suspend allows login',(await login()).status===200);
    await blocked('suspend',cached);
    const ban = await apply(command('ban'));
    verify('ban outranks suspension',(await state()).json?.state?.primary==='ban');
    verify('ban blocks login',(await login()).status===403);
    verify('ban visible on current session', (await call('GET','/v1/verdict'+query,{token:access}))
      .json?.verdict?.effective_action==='ban');
    verify('ban denies fresh attestation',(await call('POST','/v1/attest/challenge',{
      token:access,body:{session_id:sid}})).status===403);
    verify('ban allows viewing own status',(await me()).json?.state?.primary==='ban');
    verify('ban blocks refresh',(await call('POST','/v1/auth/refresh',{
      body:{refresh_token:refresh}
    })).status===403);
    await blocked('ban',cached);
    legacyActive = ok(await legacy('ban'));
    verify('legacy ban can coexist',legacyActive);
    const unban = await legacy('unban');
    if (ok(unban)) legacyActive = false;
    verify('legacy unban leaves moderation ban in force',ok(unban) && unban.json.player_unbanned===true &&
      (await login()).status===403);
    legacyActive = ok(await legacy('ban'));
    await revoke(ban);
    verify('suspension survives removal of ban',(await state()).json?.state?.primary==='suspend');
    await revoke(suspension);
    verify('denied refresh was not consumed',ok(await call('POST','/v1/auth/refresh',{
      body:{refresh_token:refresh}})));
    const verdict = await call('GET','/v1/verdict'+query,{token:access});
    verify('moderation revoke preserves original ban',legacyActive && verdict.json?.ban?.banned===true);
    const cleared = await legacy('unban');
    if (ok(cleared)) legacyActive = false;
    verify('legacy fixture cleaned up',ok(cleared) && cleared.json.player_unbanned===true);

    const request = undo(observer);
    await revoke(observer,request);
    const stopped = await read('observation'+target,auditor);
    verify('observation counts cleared',ok(stopped) && stopped.json.active===false && stopped.json.counts===null);
    const again = await write('revoke',request,moderator);
    verify('revoke retry is idempotent',ok(again) && again.json.duplicate===true &&
      again.json.action?.action_id===observer);
    const audit = await history();
    for (const event of ['applied','revoked']) {
      verify('history records '+event+' only once',ok(audit) &&
        audit.json.events?.filter(e=>e.action_id===observer && e.event===event).length===1);
    }
    const temporary = await apply(command('observe',{duration_ms:1000}));
    await delay(1150);
    const final = await state();
    verify('automatic expiry restores unmoderated state',ok(final) && final.json.state?.primary==='none' &&
      final.json.state.observing===false && final.json.state.restrictions?.length===0 &&
      final.json.state.required_features?.length===0);
    const expired = await history();
    if (expired.json?.events?.some(e=>e.event==='expired' && e.action_id===temporary)) active.delete(temporary);
    verify('expiry appears in audit history',ok(expired) && temporary && !active.has(temporary));
    verify('heartbeat available after cleanup',ok(await beat()));
  } finally {
    if (legacyActive) await legacy('unban');
    for (const key of active.keys()) await write('revoke',undo(key),moderator);
    verify('close synthetic session',ok(await end(sid)));
  }
}

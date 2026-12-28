// Synthetic fixtures only. The isolated loopback harness supplies the HTTP
// transport, envelope helper and per-role credentials.
import {randomUUID} from 'node:crypto';

export async function testOps({call,sealEvidence,buildEvidence,check,
  operator,supervisor,analyst,auditor,moderator,peer}) {
  const id = () => randomUUID().replaceAll('-', '');
  const expect = (name,condition) => check('V10 '+name,Boolean(condition));
  const success = r => r.status===200 && r.json?.ok===true;
  const denied = r => r.status===401 || r.status===403;
  const client = {device_id:'ops-http-'+id(),client_version:'1.0.0'};
  const login = (username,password) => call('POST','/v1/auth/login',{body:{...client,username,password}});
  const main = await login('dev','dev-pass');
  const other = await login('v9other','other-pass');
  const {access_token:access,player_id:player} = main.json ?? {};
  const foreign = other.json?.access_token;
  const separate = success(other) && foreign && other.json.player_id!==player;
  expect('fresh player credentials',success(main) && access && player);
  expect('second synthetic player is distinct',separate);
  if (!access || !player) return;
  const created = await call('POST','/v1/session/create',{token:access,body:client});
  const sid = created.json?.session_id;
  expect('fresh player session',success(created) && sid && created.json.player_id===player);
  if (!sid) return;

  const root = '/v1/admin/ops/';
  const who = '?player_id='+encodeURIComponent(player);
  const read = (token,route) => call('GET',root+route,{token});
  const account = () => read(supervisor,'account'+who);
  const context = token => read(token,'context'+who);
  const roles = [['operator',operator],['supervisor',supervisor],['analyst',analyst],
    ['auditor',auditor],['supervisor',peer]];
  const actorIds = new Map();
  const secrets = [operator,supervisor,peer,analyst,auditor,moderator,access,foreign,
    main.json?.refresh_token,other.json?.refresh_token,'dev-token','dev-admin-token'].filter(Boolean);
  // Keep failures label-only. Never pass credentials or raw API replies to check().
  const excludes = (r,values) => values.every(value => !r.buf.includes(value));
  const proposal = (kind,scope) => ({player_id:player,kind,duration_ms:120000,
    reason_code:'TEST',request_id:id(),...(scope ? {scope} : {})});
  const decision = proposal_id => ({proposal_id,reason_code:'TEST',request_id:id()});
  const pending = new Map();
  const active = new Set();
  async function write(token,route,body) {
    const r = await call('POST',root+route,{token,body});
    if (success(r)) {
      if (route==='propose') {
        const key = r.json.proposal?.proposal_id;
        if (key) pending.set(key,token);
      } else pending.delete(body.proposal_id);
      if (r.json.action?.action_id) active.add(r.json.action.action_id);
    }
    return r;
  }
  async function propose(token,body) {
    const first = await write(token,'propose',body);
    const key = first.json?.proposal?.proposal_id;
    expect('propose '+body.kind,success(first) && key);
    return key;
  }
  async function resolve(token,route,key,label) {
    const body = decision(key);
    const first = await write(token,route,body);
    const action = first.json?.action?.action_id;
    expect(route+' '+label,success(first) && (route!=='approve' || action));
    const repeat = await write(token,route,body);
    expect(route+' '+label+' retry is idempotent',success(repeat) && repeat.json.duplicate===true &&
      (route!=='approve' || repeat.json.action?.action_id===action));
    return action;
  }
  async function revoke(action_id) {
    if (!action_id) return;
    const r = await call('POST','/v1/admin/moderation/revoke',{token:moderator,
      body:{player_id:player,action_id,reason_code:'TEST',request_id:id()}});
    expect('approved action can be revoked via V9',success(r));
    if (success(r)) active.delete(action_id);
  }

  const pages = '/v1/session/page-metrics';
  const readPages = token => call('GET',pages+'?session_id='+encodeURIComponent(sid),{token});
  const clearPages = token => call('POST',pages+'/delete',{token,body:{session_id:sid}});
  const postPages = (token,raw) => call('POST',pages,{token,raw});
  const seal = data => sealEvidence(data).envelope;
  const sample = {session_id:sid,request_id:id(),sent_at_ms:Date.now()-1000,
    page_size:4096,total_pages:4194304,available_pages:1917381,
    commit_pages:3124981,commit_limit_pages:8388608};
  const fields = ['page_size','total_pages','available_pages','commit_pages','commit_limit_pages'];
  const samePages = (actual,expected) => fields.every(key=>actual?.[key]===expected[key]);
  const hardware = ['a135c8be4129dd07','b860fe1d9a365c24'];
  const rawMarkers = [...hardware,'a'.repeat(64),'b'.repeat(64),'c'.repeat(64),'d'.repeat(64),
    client.device_id,'selftest hardware module .text mismatch','selftest PhysicalMemory section handle'];
  async function report(fingerprint) {
    const data = buildEvidence(sid,id());
    data.hwid.fingerprint = fingerprint;
    const r = await call('POST','/v1/telemetry',{token:access,raw:seal(data)});
    expect('synthetic hardware report accepted',r.status===200 && r.json?.accepted===true);
  }
  let removeSample = false;
  try {
    for (const [role,token] of roles) {
      const r = await read(token,'me');
      const actor = r.json?.actor;
      expect((token===peer ? 'peer' : role)+' identity and role',
        success(r) && actor?.id && actor.role===role && excludes(r,secrets));
      actorIds.set(token,actor?.id);
    }
    expect('two different supervisors',actorIds.get(supervisor) && actorIds.get(peer) &&
      actorIds.get(supervisor)!==actorIds.get(peer));
    for (const [name,token] of [['anonymous',undefined],['V9 moderator',moderator],
      ['legacy admin','dev-admin-token'],['static telemetry','dev-token'],['player',access]]) {
      expect(name+' has no ops identity',denied(await read(token,'me')));
      expect(name+' cannot propose',denied(await write(token,'propose',proposal('observe'))));
    }
    const catalog = await read(supervisor,'roles');
    expect('roles are available',catalog.status===200 && catalog.json?.roles && excludes(catalog,secrets));
    for (const [role,token] of [['analyst',analyst],['auditor',auditor]]) {
      expect(role+' cannot propose',denied(await write(token,'propose',proposal('observe'))));
    }
    const watch = proposal('observe');
    const key = await propose(operator,watch);
    const repeat = await write(operator,'propose',watch);
    expect('proposal retry keeps its ID',success(repeat) && repeat.json.duplicate===true &&
      repeat.json.proposal?.proposal_id===key);
    const queue = await read(supervisor,'queue');
    expect('pending proposal appears exactly once',queue.status===200 && Array.isArray(queue.json?.proposals) &&
      queue.json.proposals.filter(p=>p.proposal_id===key).length===1);
    const initial = await account();
    expect('proposal alone has no effect',success(initial) && initial.json.state?.observing===false);
    for (const [name,token] of [['operator',operator],['analyst',analyst],['auditor',auditor]]) {
      for (const op of ['approve','reject']) {
        expect(name+' cannot '+op,denied(await write(token,op,decision(key))));
      }
    }
    expect('non-author cannot cancel',denied(await write(supervisor,'cancel',decision(key))));
    const approved = await resolve(supervisor,'approve',key,'observation');
    expect('approved observation takes effect',(await account()).json?.state?.observing===true);
    const limited=await read(operator,'account'+who);
    expect('operator cannot read action IDs, internal reasons or review history',success(limited) &&
      excludes(limited,['"action_id"','"reason_code"','"history"','"proposer_id"']));
    await revoke(approved);
    expect('V9 revocation reflected in account',(await account()).json?.state?.observing===false);

    const restriction = await propose(supervisor,proposal('restrict','new_sessions'));
    for (const op of ['approve','reject']) {
      expect('supervisor cannot '+op+' own proposal',denied(await write(supervisor,op,decision(restriction))));
    }
    const restricted = await resolve(peer,'approve',restriction,'peer restriction');
    expect('peer approval takes effect',(await account()).json?.state?.restrictions?.includes('new_sessions'));
    await revoke(restricted);
    const rejected = await propose(operator,proposal('ban'));
    await resolve(supervisor,'reject',rejected,'ban');
    const cancelled = await propose(supervisor,proposal('suspend'));
    expect('peer cannot cancel another proposal',denied(await write(peer,'cancel',decision(cancelled))));
    await resolve(supervisor,'cancel',cancelled,'suspension');
    const required = await propose(operator,proposal('require_feature','bound_session'));
    const feature = await resolve(supervisor,'approve',required,'feature requirement');
    expect('approved requirement visible',(await account()).json?.state?.required_features?.includes('bound_session'));
    await revoke(feature);
    expect('rejected and cancelled proposals have no effect',(await account()).json?.state?.primary==='none');

    const original = seal(sample);
    for (const [label,token] of [['anonymous',undefined],['static','dev-token']]) {
      expect(label+' cannot submit page metrics',denied(await postPages(token,original)));
    }
    expect('page metrics reject plaintext',(await postPages(access,Buffer.from(JSON.stringify(sample)))).status===400);
    for (const [name,change] of [
      ['unknown field',{note:'fixture'}],['available above total',{available_pages:sample.total_pages+1}],
      ['commit above limit',{commit_pages:sample.commit_limit_pages+1}],
      ['expired timestamp',{sent_at_ms:Date.now()-600000}]
    ]) {
      const invalid = seal({...sample,request_id:id(),...change});
      expect('page metrics reject '+name,(await postPages(access,invalid)).status===400);
    }
    const posted = await postPages(access,original);
    removeSample = posted.status===200;
    expect('sealed page metrics accepted',removeSample);
    if (separate) {
      expect('other player cannot write page metrics',denied(await postPages(foreign,
        seal({...sample,request_id:id()}))));
      expect('other player cannot read page metrics',denied(await readPages(foreign)));
      expect('other player cannot delete page metrics',denied(await clearPages(foreign)));
    }
    const outOfOrder = seal({...sample,request_id:id(),sent_at_ms:sample.sent_at_ms-1,available_pages:80808});
    expect('older page sample conflicts',(await postPages(access,outOfOrder)).status===409);
    const current = await readPages(access);
    expect('owner sees original page sample',current.status===200 && samePages(current.json?.metrics,sample));
    await report(hardware[0]);
    let priorCode;
    for (const [role,token] of [['supervisor',supervisor],['analyst',analyst]]) {
      const r = await context(token);
      const ctx = r.json?.context;
      const code = ctx?.hardware?.hwid_code;
      expect(role+' sees matching page and pseudonymous hardware context',success(r) &&
        samePages(ctx?.memory,sample) && typeof code==='string' && /^[a-f0-9]{24}$/i.test(code) &&
        (ctx.hardware.changed===null || typeof ctx.hardware.changed==='boolean') &&
        excludes(r,[...rawMarkers,...secrets]));
      if (role==='supervisor') priorCode=code;
      else expect('roles see the same hardware code',priorCode && code===priorCode);
    }
    for (const [role,token] of [['operator',operator],['auditor',auditor]]) {
      expect(role+' cannot access context',denied(await context(token)));
    }
    const latest = {...sample,request_id:id(),available_pages:1822454,commit_pages:3217315};
    const latestEnvelope = seal(latest);
    const newer = await postPages(access,latestEnvelope);
    if (newer.status===200) removeSample=true;
    expect('same timestamp with fresh request ID accepted',newer.status===200);
    await report(hardware[1]);
    const updated = await context(analyst);
    const next = updated.json?.context;
    expect('numeric evidence retains original flags, counts and list totals without process IDs',
      next?.raw?.status?.driver_state===3 && next.raw.dma?.pcie_device_count===12 &&
      next.raw.scan?.finding_count===2 && next.raw.lists?.scan?.count===2 &&
      excludes(updated,['"pid"','"address"','"detail"','"protected_pid"','"target_pid"']));
    expect('decision explanation shows corroboration, strongest signals and thresholds',
      next?.scoring?.families?.length===2 && next.scoring.before_caps===115 &&
      next.scoring.score===100 && next.scoring.thresholds?.ban===95);
    expect('context tracks new hardware and updated page values',success(updated) &&
      samePages(next?.memory,latest) && next.hardware?.changed===true &&
      /^[a-f0-9]{24}$/i.test(next.hardware.hwid_code) && next.hardware.hwid_code!==priorCode &&
      excludes(updated,[...rawMarkers,...secrets]));
    const removed = await clearPages(access);
    if (removed.status===200) removeSample=false;
    expect('owner deletes page metrics',removed.status===200);
    const clearedView=await context(supervisor);
    expect('sample deletion also clears cached reviewer memory',
      clearedView.json?.context?.memory===null && clearedView.json.context.quality.memory_age_ms===null);
    expect('deleted sample cannot be restored by replay',(await postPages(access,latestEnvelope)).status===410);
    const cleared = await readPages(access);
    expect('page metrics remain cleared',cleared.status===404 ||
      (cleared.status===200 && cleared.json?.metrics===null));

    const audit = await read(auditor,'audit');
    const old=await read(supervisor,'audit?operation=legacy_ban&limit=1');
    expect('legacy ban is auditable and no HWID value is logged',success(old) &&
      old.json.events?.length===1 && old.json.events[0].actor_id==='legacy.admin' &&
      excludes(old,['"hwid_hash"','"reason"','"fingerprint"']));
    const history=await read(supervisor,'audit?operation=v9_revoke&limit=1');
    expect('V9 revocations retain distinct attribution',history.json?.events?.[0]?.actor_id==='legacy.moderator');
    const entries = audit.json?.events;
    expect('audit records actor, role, operation and outcome',audit.status===200 && Array.isArray(entries) &&
      [operator,supervisor,peer].every(token=>entries.some(e=>e.actor_id===actorIds.get(token) &&
        e.role===(token===operator?'operator':'supervisor') && e.operation && e.outcome)));
    // The supervisor approved the operator's proposal and was denied when
    // attempting self-review. Both outcomes must be represented in the audit.
    const reviews = Array.isArray(entries) ? entries.filter(e=>
      e.actor_id===actorIds.get(supervisor) && /approve/i.test(e.operation)) : [];
    expect('audit distinguishes granted and denied approvals',
      new Set(reviews.map(e=>e.outcome).filter(Boolean)).size>=2);
    expect('audit excludes credentials, raw device and page data',excludes(audit,
      [...secrets,...rawMarkers,...fields.map(k=>'"'+k+'"'),String(sample.available_pages),String(latest.commit_pages)]));
  } finally {
    for (const [key,author] of pending) await write(author,'cancel',decision(key));
    for (const key of active) await revoke(key);
    if (removeSample) await clearPages(access);
    const end = await call('POST','/v1/session/end',{token:access,body:{session_id:sid}});
    expect('close isolated ops session',success(end));
  }
}

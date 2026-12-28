// The loopback harness supplies the transport and one-use envelope keys.
// makePlay generates game action masks only. No system input source is used.
import {randomUUID} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {makePlay} from './play_cases.mjs';

export async function testPlay({call,sealEvidence,buildEvidence,check,analyst,operator}) {
  const id = () => randomUUID().replaceAll('-','');
  const expect = (name,condition) => check('V12 play '+name,Boolean(condition));
  const success = r => r.status===200 && r.json?.ok===true;
  const client = {device_id:'play-test-'+id(),client_version:'1.0.0'};
  const login = (username,password) => call('POST','/v1/auth/login',{body:{...client,username,password}});
  const main = await login('dev','dev-pass');
  const other = await login('v9other','other-pass');
  const {access_token:access,player_id:player} = main.json ?? {};
  const foreign = other.json?.access_token;
  const distinct = success(other) && foreign && other.json.player_id!==player;
  expect('owner signed in',success(main) && player && access);
  expect('second synthetic account is distinct',distinct);
  if (!player || !access) return;

  const path = '/v1/session/play-input';
  const seal = body => sealEvidence(body).envelope;
  const submit = (token,raw) => call('POST',path,{token,raw});
  const lookup = (token,sid) => call('GET',path+'?session_id='+encodeURIComponent(sid),{token});
  const remove = (token,sid) => call('POST',path+'/delete',{token,body:{session_id:sid}});
  const context = token => call('GET','/v1/admin/ops/context?player_id='+encodeURIComponent(player),{token});
  const canary = 'V12_SYNTHETIC_FIELD_NEVER_ECHO';
  const forbidden = new Set(['frames','keycode','key_code','scan_code','bindings','text']);
  const rawData = value => value && typeof value==='object' &&
    ((Object.hasOwn(value,'t') && Object.hasOwn(value,'dx') && Object.hasOwn(value,'dy')) ||
      Object.entries(value).some(([key,item])=>forbidden.has(key) || rawData(item)));
  const safe = r => !rawData(r.json) && !r.buf.includes(canary);
  const summaryOf = (r,body) => success(r) && safe(r) && r.json.request_id===body.request_id &&
    r.json.sequence===body.sequence && r.json.summary?.hz===25 &&
    r.json.summary.frame_count===body.frames.length && r.json.summary.action_count===body.action_count;
  const sameSummary = (actual,expected) => !!actual && !!expected &&
    Object.entries(expected).every(([key,value])=>isDeepStrictEqual(actual[key],value));
  const sessions = [];
  async function open(label) {
    const r = await call('POST','/v1/session/create',{token:access,body:client});
    const sid = r.json?.session_id;
    expect(label+' session opened',success(r) && sid && r.json.player_id===player && !sessions.includes(sid));
    if (sid && !sessions.includes(sid)) sessions.push(sid);
    return sid;
  }
  async function telemetry(sid,label) {
    const request = id();
    const report = buildEvidence(sid,request);
    const r = await call('POST','/v1/telemetry',{token:access,raw:seal(report)});
    expect(label+' telemetry retains its original response',r.status===200 && r.json?.accepted===true &&
      r.json.ack?.request_id===request && typeof r.json.decision?.action==='string' &&
      !r.buf.includes('"play_input"') && safe(r));
    return r.json?.decision;
  }
  async function analystView(label,summary,decision) {
    const r = await context(analyst);
    const view = r.json?.context;
    expect(label+' analyst context',success(r) && view && safe(r) &&
      (summary ? sameSummary(view.play_input,summary) : view.play_input==null));
    expect(label+' rule score and action preserved',decision && view?.scoring?.score===decision.score &&
      view.scoring.action===decision.action);
  }
  async function invalid(label,body) {
    const r = await submit(access,seal(body));
    expect('reject '+label+' without echo',r.status===400 && safe(r));
  }

  try {
    const sid = await open('primary');
    if (!sid) return;
    const original = await telemetry(sid,'before play');
    await analystView('before play',null,original);
    const body = makePlay(sid,id(),Date.now());
    const packet = seal(body);
    expect('fixture uses EGC1',packet.subarray(0,4).toString('ascii')==='EGC1');
    for (const [name,token] of [['anonymous',undefined],['static','dev-token']]) {
      for (const [op,r] of [['post',await submit(token,packet)],['get',await lookup(token,sid)],
        ['delete',await remove(token,sid)]])
        expect(name+' cannot '+op,[401,403].includes(r.status) && safe(r) && !r.json?.summary);
    }
    const plain = await submit(access,Buffer.from(JSON.stringify(body)));
    expect('plaintext upload refused',plain.status===400 && safe(plain));
    for (const [label,edit] of [
      ['extra report text',b=>{b.text=canary;}],
      ['extra frame key code',b=>{b.frames[0].key_code=65;}],
      ['extra frame text',b=>{b.frames[0].text=canary;}],
      ['missing frame field',b=>{delete b.frames[0].wheel;}],
      ['wrong schema',b=>{b.schema='eacguard.play.v2';}],
      ['wrong frequency',b=>{b.hz=24;}],
      ['stale timestamp',b=>{b.sent_at_ms-=600000;}],
      ['future timestamp',b=>{b.sent_at_ms+=600000;}],
      ['zero sequence',b=>{b.sequence=0;}],
      ['eleven actions',b=>{b.action_count=11;}],
      ['negative action count',b=>{b.action_count=-1;}],
      ['empty frame array',b=>{b.frames=[];}],
      ['twenty-six frames',b=>{b.frames.push({...b.frames[0],t:1040});}],
      ['first tick not 40 ms',b=>{b.frames[0].t=0;}],
      ['repeated tick',b=>{b.frames[1].t=40;}],
      ['last tick not 1000 ms',b=>{b.frames[24].t=999;}],
      ['out-of-range delta',b=>{b.frames[0].dx=32768;}],
      ['contradictory transition',b=>{b.frames[1].actions_pressed=0;}]
    ]) {
      const bad = structuredClone(body);
      edit(bad);
      await invalid(label,bad);
    }
    for (const [field,bit] of [['mouse',32],['actions',1024]]) {
      for (const suffix of ['','_pressed','_released']) {
        const bad = structuredClone(body);
        bad.frames.length=1;
        bad.frames[0][field+suffix]=bit;
        await invalid('excess '+field+suffix+' bit',bad);
      }
    }
    expect('invalid uploads reserve no sample',(await lookup(access,sid)).status===404);
    const posted = await submit(access,packet);
    const summary = posted.json?.summary;
    expect('25-frame ten-action receipt is summary only',summaryOf(posted,body) &&
      posted.json.duplicate===false && summary.frame_count===25 && summary.action_count===10);
    expect('known game action totals match synthetic frames',summary?.duration_ms===1000 &&
      summary.moving_frames===24 && summary.wheel_units===1 &&
      summary.mouse_press_edges===8 && summary.mouse_release_edges===8 &&
      summary.action_press_edges===24 && summary.action_release_edges===23);
    const read = await lookup(access,sid);
    expect('owner reads the same summary',summaryOf(read,body) && sameSummary(read.json.summary,summary));
    await analystView('telemetry first',summary,original);
    const forbiddenView = await context(operator);
    expect('operator cannot inspect context',forbiddenView.status===403 && !forbiddenView.json?.context);
    if (distinct) {
      for (const [op,r] of [['get',await lookup(foreign,sid)],['post',await submit(foreign,packet)],
        ['delete',await remove(foreign,sid)]])
        expect('other account cannot '+op,r.status===403 && safe(r) && !r.json?.summary);
    }
    for (const [label,envelope] of [['exact packet',packet],['fresh envelope',seal(body)],
      ['refreshed timestamp',seal({...body,sent_at_ms:body.sent_at_ms+1})]]) {
      const retry = await submit(access,envelope);
      expect(label+' retry is idempotent',summaryOf(retry,body) && retry.json.duplicate===true &&
        sameSummary(retry.json.summary,summary) && retry.json.expires_at_ms===posted.json?.expires_at_ms);
    }
    const changed = structuredClone(body);
    ++changed.frames[0].dx;
    expect('same request ID different content conflicts',(await submit(access,seal(changed))).status===409);
    const rebind = makePlay(sid,id(),Date.now(),2);
    rebind.frames.length=1;
    rebind.action_count=9;
    expect('session cannot change action count',(await submit(access,seal(rebind))).status===409);
    const follow = makePlay(sid,id(),Date.now(),2);
    follow.frames.length=1;
    const latest = await submit(access,seal(follow));
    expect('newer single-frame sequence accepted',summaryOf(latest,follow) && latest.json.duplicate===false);
    const old = makePlay(sid,id(),Date.now(),1);
    expect('older sequence rejected',(await submit(access,seal(old))).status===409);
    const previous = await submit(access,packet);
    expect('previous request still has its own receipt',summaryOf(previous,body) && previous.json.duplicate===true);
    expect('conflicts and retries preserve newest sample',summaryOf(await lookup(access,sid),follow));
    const next = await telemetry(sid,'after play');
    expect('play leaves entire rule decision unchanged',original && isDeepStrictEqual(next,original));
    await analystView('play first',latest.json?.summary,next);

    const sid2 = await open('independent');
    if (sid2 && sid2!==sid) {
      const zero = makePlay(sid2,id(),Date.now());
      zero.frames.length=1;
      zero.action_count=0;
      Object.assign(zero.frames[0],{mouse:31,mouse_pressed:31,dx:-32768,dy:32767});
      const extra = structuredClone(zero);
      extra.frames[0].actions=extra.frames[0].actions_pressed=1;
      await invalid('action in a zero-action session',extra);
      const independent = await submit(access,seal(zero));
      expect('independent zero-action session accepts five mouse bits',summaryOf(independent,zero) &&
        independent.json.summary.mouse_press_edges===5 && independent.json.summary.action_press_edges===0);
      await analystView('other session cannot replace telemetry summary',latest.json?.summary,next);
      expect('owner removes primary sample',success(await remove(access,sid)));
      expect('other session survives deletion',summaryOf(await lookup(access,sid2),zero));
      expect('owner removes independent sample',success(await remove(access,sid2)));
    } else {
      await remove(access,sid);
    }
    expect('deleted summary unavailable',(await lookup(access,sid)).status===404);
    await analystView('after deletion',null,next);
    for (const [label,raw] of [['first packet',packet],['latest packet',seal(follow)]]) {
      const replay = await submit(access,raw);
      expect('deleted '+label+' cannot restore sample',replay.status===410 && safe(replay) && !replay.json?.summary);
    }
    expect('replays leave no sample',(await lookup(access,sid)).status===404);
    const remap = {...rebind,request_id:id(),sequence:3};
    expect('deletion preserves session action count',(await submit(access,seal(remap))).status===409);
    expect('deletion preserves sequence order',(await submit(access,seal(old))).status===409);
    await analystView('after deleted replay',null,next);
  } finally {
    for (const sid of sessions.reverse()) {
      const ended = await call('POST','/v1/session/end',{token:access,body:{session_id:sid}});
      expect('close isolated session',success(ended));
    }
  }
}

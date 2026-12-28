// Only invoked by the disposable SDK loopback with its own fixture directory.
import {createHash,randomBytes} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {setTimeout as sleep} from 'node:timers/promises';
import {makePlay} from './play_cases.mjs';

export async function testAuto({call,check,supervisor,sealEvidence}) {
  const id=()=>randomBytes(16).toString('hex');
  const ok=(name,value)=>check('V14 '+name,!!value);
  const client={device_id:'range-v14',client_version:'1.0.0'};
  const auth=await call('POST','/v1/auth/login',{body:{...client,username:'dev',password:'dev-pass'}});
  const {access_token:token,player_id}=auth.json;
  const post=(name,body)=>call('POST','/v1/session/'+name,{token,body});
  const {session_id,challenge}=(await post('create',client)).json;
  const account=async()=> (await call('GET','/v1/admin/ops/account?player_id='+encodeURIComponent(player_id),
    {token:supervisor})).json;
  const scan=async stamp=>{
    const e=JSON.parse(readFileSync(join(process.env.EG_V7_FIXTURES,'ok.json'),'utf8'));
    Object.assign(e,{request_id:id(),session_id,sent_at_ms:Date.now()});
    e.ping.capabilities=e.status.capabilities;
    Object.assign(e.status,{driver_state:2,auth_flags:2,open_count:1,client_pid:e.status.protected_pid});
    e.scan.timestamp='0x'+stamp;
    e.scan.findings=[8,5,13].map(n=>({...e.scan.findings[0],id:n,severity:3}));
    e.scan.finding_count=e.scan.findings.length;
    return call('POST','/v1/telemetry',{token,raw:sealEvidence(e).envelope});
  };
  try {
    const a=await scan(1);
    ok('first signal requests verification without suspension',a.json?.response_action?.kind==='recheck' &&
      (await account()).state.primary==='none');
    const proof=createHash('sha256').update(challenge.nonce+'|'+session_id+'|1').digest('hex');
    const heartbeat=await post('heartbeat',{session_id,sequence:1,challenge_id:challenge.challenge_id,challenge_response:proof});
    ok('independent heartbeat accepted',heartbeat.status===200);
    await sleep(2050);
    const second=await scan(2);
    ok('repeat high-risk evidence applies only a 120-second suspension',second.json?.response_action?.kind==='suspend' &&
      second.json.effective_action==='suspend' && second.json.response_action.expires_at_ms-second.json.ack.received_at_ms===120000);
    const verdict=await call('GET','/v1/verdict?session_id='+encodeURIComponent(session_id),{token});
    ok('live verdict and service both enforce suspension',verdict.json?.verdict?.effective_action==='suspend' &&
      (await post('create',client)).json.error==='account_suspended' &&
      (await post('heartbeat',{session_id,sequence:2})).json.error==='account_suspended');
    const history=(await account()).history;
    ok('system actor and reason recorded',history.some(h=>h.actor_id==='system' && h.reason_code==='AUTO_REPEAT_CRITICAL'));
  } finally {
    const action=(await account()).state.actions.find(x=>x.kind==='suspend' && x.reason_code==='AUTO_REPEAT_CRITICAL');
    if (action) {
      const result=await call('POST','/v1/admin/moderation/revoke',{token:supervisor,
        body:{action_id:action.action_id,player_id,reason_code:'TEST_RESET',request_id:id()}});
      ok('supervisor revoke restores play immediately',result.status===200 &&
        (await post('heartbeat',{session_id,sequence:2})).status===200);
    }
    await post('end',{session_id});
  }
  const study=(await post('create',{...client,device_id:'range-v14-eval'})).json;
  const start=Date.now()-6000;
  let action;
  // Model inputs are synthetic. Discard the entire test database and study
  // output with this loopback instance. Never include it in a validation set.
  for (let i=0;i<12;++i) {
    if (i===6 || i===8 || i===10) await sleep(1750);
    const input=makePlay(study.session_id,id(),start+1000*i,i+1);
    input.frames.forEach((f,j)=>{
      f.actions=f.actions_pressed=f.actions_released=f.mouse=0;
      f.mouse_pressed=f.mouse_released=j%2===0 ? 1 : 0;
    });
    const send=(route,body)=>call('POST','/v1/session/'+route,{token,raw:sealEvidence(body).envelope});
    const result=await send('play-input',input);
    const hit=await send('range',{schema:'eacguard.range.v1',session_id:study.session_id,
      request_id:input.request_id,sequence:i+1,shots:2,hits:2,centers:2,rapid_centers:2});
    if (!result.json?.ok || !hit.json?.ok || (i<11 && hit.json.response_action))
      ok('valid study window '+i,false);
    action=hit.json?.response_action;
  }
  ok('two non-overlapping flagged windows require proof only',action?.kind==='require_feature' &&
    (await account()).state.primary==='none');
  const key=study.challenge;
  const body={session_id:study.session_id,sequence:1};
  ok('missing proof rejected for flagged stream',(await post('heartbeat',body)).json.error==='heartbeat_challenge_required');
  const response=createHash('sha256').update(key.nonce+'|'+study.session_id+'|1').digest('hex');
  ok('valid proof restores gameplay',(await post('heartbeat',{...body,challenge_id:key.challenge_id,
    challenge_response:response})).status===200);
  const request=(await account()).state.actions.find(x=>x.reason_code==='AUTO_PLAY_PROOF');
  if (request) await call('POST','/v1/admin/moderation/revoke',{token:supervisor,
    body:{action_id:request.action_id,player_id,reason_code:'TEST_RESET',request_id:id()}});
  await post('end',{session_id:study.session_id});
}

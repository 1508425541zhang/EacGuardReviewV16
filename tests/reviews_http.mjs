import {randomBytes} from 'node:crypto';
import {makePlay} from './play_cases.mjs';

export async function testReviews({call,sealEvidence,buildEvidence,check,analyst,operator,supervisor,auditor}) {
  const id=()=>randomBytes(16).toString('hex');
  const expect=(name,ok)=>check('V13 '+name,Boolean(ok));
  const client={device_id:'review-test-'+id(),client_version:'1.0.0'};
  const login=await call('POST','/v1/auth/login',{body:{...client,username:'dev',password:'dev-pass'}});
  const {access_token:token,player_id}=login.json;
  const session=await call('POST','/v1/session/create',{token,body:client});
  const sid=session.json?.session_id;
  expect('review login and session',token && sid);
  if (!sid) return;
  const api='/v1/admin/ops/';
  const list=key=>call('GET',api+'reviews',{token:key});
  const resolve=(key,body)=>call('POST',api+'resolve',{token:key,body});
  const post=body=>call('POST','/v1/telemetry',{token,raw:sealEvidence(body).envelope});
  try {
    const report=buildEvidence(sid,id());
    const unbound=await call('POST','/v1/telemetry',{token:'dev-token',raw:sealEvidence(report).envelope});
    expect('a static upload token cannot update a player session',unbound.status===403);
    const record=await post(report);
    expect('bound telemetry accepted',record.json?.accepted && record.json.ack.player_id===player_id);
    const score=record.json?.decision?.score;
    let packet;
    const upload=()=>call('POST','/v1/session/play-input',{token,raw:packet});
    const start=Date.now()-5000;
    const range=body=>call('POST','/v1/session/range',{token,raw:sealEvidence(body).envelope});
    for (let i=0;i<6;++i) {
      const body=makePlay(sid,id(),start+1000*i,i+1);
      body.frames.forEach((f,j)=>{
        f.actions=f.actions_pressed=f.actions_released=f.mouse=0;
        f.mouse_pressed=f.mouse_released=j%2===0 ? 1 : 0;
      });
      packet=sealEvidence(body).envelope;
      const r=await upload();
      expect('play batch '+(i+1)+' contains no staff data',r.json?.ok && !r.json.review && !r.json.play_analysis);
      const stat={schema:'eacguard.range.v1',request_id:body.request_id,session_id:sid,sequence:i+1,
        shots:2,hits:2,centers:2,rapid_centers:2};
      if (!i) {
        expect('reject mismatched range receipt',(await range({...stat,request_id:id()})).status===409);
        expect('reject impossible range counts',(await range({...stat,hits:3})).status===400);
        expect('reject raw game coordinates',(await range({...stat,x:120})).status===400);
      }
      const accepted=await range(stat);
      expect('accepted bounded range batch '+(i+1),accepted.json?.ok && !accepted.json.duplicate && !accepted.json.review);
      if (i===5) {
        expect('range retry harmless',(await range(stat)).json?.duplicate);
        expect('changed range retry blocked',(await range({...stat,shots:3})).status===409);
      }
    }
    const view=await call('GET',api+'context?player_id='+encodeURIComponent(player_id),{token:analyst});
    const context=view.json?.context;
    expect('six range summaries, no double count',context?.range?.windows===6 && context.range.rapid_centers===12 &&
      context.range.review && context.range.enforce===false);
    expect('sustained click flag, unchanged rule score and no enforcement',context?.play_analysis?.review &&
      context.play_analysis.reasons.includes('regular_clicks') && context.play_analysis.enforce===false &&
      context.scoring.score===score && !view.buf.includes('"frames"'));
    const result=await list(analyst);
    expect('range observation opens a separate case',result.json?.reviews?.some(r=>r.source==='range' &&
      r.player_id===player_id && r.reason_code==='rapid_centers' && r.status==='open'));
    const entry=result.json?.reviews?.find(r=>r.source==='play' && r.player_id===player_id &&
      r.reason_code==='regular_clicks' && r.status==='open');
    expect('review list omits raw input and session ID',entry && !result.buf.includes(sid) && !result.buf.includes('"frames"'));
    expect('operator has no review access',(await list(operator)).status===403);
    if (!entry) return;
    const replay=await upload();
    const same=(await list(auditor)).json?.reviews?.find(r=>r.case_id===entry.case_id);
    expect('duplicate does not increment ticket',replay.json?.duplicate && same?.version===entry.version && same.count===1);
    const body={request_id:id(),case_id:entry.case_id,player_id,version:entry.version,
      disposition:'dismissed',reason_code:'false_positive'};
    expect('read-only role cannot resolve',(await resolve(auditor,body)).status===403);
    expect('stale resolution blocked',(await resolve(analyst,{...body,version:entry.version+1})).status===409);
    const closed=await resolve(analyst,body);
    const again=await resolve(analyst,body);
    expect('dismissal is idempotent',closed.json?.review?.status==='dismissed' && again.json?.duplicate);
    expect('conflicting resolution rejected',(await resolve(supervisor,{...body,request_id:id(),
      disposition:'escalated',reason_code:'needs_review'})).status===409);
    const events=(await call('GET',api+'audit?operation=resolve',{token:auditor})).json?.events;
    expect('resolution audited',events?.some(e=>e.case_id===entry.case_id && e.outcome==='success'));
    const verdict=await call('GET','/v1/verdict?session_id='+sid,{token});
    expect('no automatic sanction',verdict.json?.verdict?.score===score && verdict.json?.ban?.banned===false);
  } finally {
    await call('POST','/v1/session/end',{token,body:{session_id:sid}});
  }
  expect('new evidence for an ended session is refused',(await post(buildEvidence(sid,id()))).status===410);
}

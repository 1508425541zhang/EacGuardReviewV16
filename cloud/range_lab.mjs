// An isolated experimental domain: the matcher receives game features only.
// Nothing in this module writes verdicts, opens cases or executes sanctions.
import {createHash} from 'node:crypto';
import {parsePrediction} from './lab_bridge.mjs';
import {validateRelations} from './lab_schema.mjs';
import {ModerationError} from './moderation.mjs';

const domain='range.render_hit.v1';
const ttl=300000;
const limit=64;
const fail=(status,code)=>{throw new ModerationError(status,code);};
const check=ok=>{if (!ok) fail(400,'invalid_range_relations');};
const publicResult=(r,duplicate=false)=>({
  ok:true,domain,request_id:r.id,status:r.status,duplicate,expires_at_ms:r.expires,enforce:false
});

// Require the shape emitted by RangeRelations, not arbitrary user graphs.
// This only checks consistency. All gameplay observations are client supplied.
function fingerprint(body,now) {
  validateRelations(body,now);
  check(body.layers.length===1 && !Object.hasOwn(body,'epoch_sec'));
  const [{dt,tx,nodes}]=body.layers;
  check(tx.length===3 && nodes.length===3 && dt>=2 && dt<=29);
  const ports=[];
  let first=30,last=0;
  for (let n=0;n<3;++n) {
    check(nodes[n].length===1);
    const [{mode,rx,window:w}]=nodes[n];
    check(mode===0 && w.owner===-1 && w.thread===1000+n && w.times[3]<30);
    check(w.tail===(w.severity[3]===0 ? 42 : w.severity[3]===1 ? 45 : 48));
    for (let j=0;j<4;++j) {
      const edge=4*j+3;
      check(rx[edge]===40*(w.severity[j]-1) && [-40,0,40,80].includes(tx[n][edge]));
      check(Math.abs(rx[edge-1])<=40 && Math.abs(tx[n][edge-1])<=40);
    }
    const distances=tx.map(t=>t.reduce((sum,value,k)=>sum+(value-rx[k])**2,0));
    check(distances.every((value,k)=>k===w.candidate || value>distances[w.candidate]));
    first=Math.min(first,w.times[0]);
    last=Math.max(last,w.times[3]);
    ports.push([mode,rx,w.times,w.severity,w.candidate,w.owner,w.thread,w.tail]);
  }
  // Shot times have one-second resolution. The first presentation can lead
  // the shot by up to 250 ms, so either neighbouring whole-second span fits.
  check(nodes[body.query][0].window.times[3]===last && Math.abs(last-first-dt)<=1);
  return createHash('sha256').update(JSON.stringify([body.query,dt,tx,ports])).digest('hex');
}

function summary(prediction,candidate) {
  const {roots,scores,direct,verified}=parsePrediction(prediction,3);
  if (direct!==-1 || verified!==-1 || ![0,1,2].every(k=>Object.hasOwn(roots,k) && Object.hasOwn(scores,k)))
    throw new Error('invalid_range_prediction');
  const consensus=roots.every(v=>v===roots[0]);
  const confidence=Math.min(...scores);
  const reason=!consensus ? 'view_disagreement' : roots[0]===6 ? 'unknown_origin' :
    confidence<.98 ? 'low_confidence' : 'inferred_relation';
  // Neither the distance match nor the model prediction is a known owner.
  const origin=reason==='inferred_relation' ? roots[0] : null;
  return {consensus,confidence,reason,origin,candidate_conflict:origin===null ? null : origin!==candidate};
}

export class RangeLab {
  #rows=new WeakMap();
  #lab;
  #clock;
  #onResult;
  #stats={submitted:0,predictions:0,duplicates:0,busy:0,disabled:0,failures:0,discarded:0,callback_errors:0};

  constructor(lab,clock=Date.now,onResult) {
    this.#lab=lab;
    this.#clock=clock;
    this.#onResult=onResult;
  }
  status() { return {domain,model:'LabV9-m01',enforce:false,...this.#stats}; }
  end(session) { this.#rows.delete(session); }
  progress(session,now) {
    const row=this.#row(session,now);
    let completed=0;
    if (row) for (const r of row.receipts.values())
      if (!r.deleted && r.expires>now && r.status==='ready') ++completed;
    return {completed,status:row?.current?.status??'collecting'};
  }

  #row(session,now) {
    const row=this.#rows.get(session);
    if (!row) return;
    if (session.ended || session.expires_at_ms<=now) return this.end(session);
    if (row.current?.expires<=now) row.current=row.summary=null;
    for (const [key,r] of row.receipts) if (r.until<=now) row.receipts.delete(key);
    if (row.receipts.size) return row;
    this.end(session);
  }

  // Observe only the returned promise. The async continuation never captures
  // the submitted body, the layers or the two raw sensor vectors.
  async #complete(session,row,ticket,job,candidate) {
    let status='unavailable',details=null;
    try {
      const response=await job;
      if (response?.status==='ready') {
        details=summary(response.prediction,candidate);
        status='ready';
      } else if (['disabled','invalid_config','busy','cooldown','timeout','closed','unavailable']
                   .includes(response?.status)) status=response.status;
    } catch { /* Do not expose worker exceptions, input or paths. */ }
    const now=this.#clock();
    if (this.#row(session,now)!==row || row.current!==ticket || ticket.deleted ||
        now>=ticket.expires || session.ended || session.expires_at_ms<=now) {
      ++this.#stats.discarded;
      return;
    }
    ticket.status=status;
    row.summary=details;
    if (status==='ready') {
      ++this.#stats.predictions;
      if (this.#onResult) {
        try { await this.#onResult(session,this.view(session,now),now); }
        catch { ++this.#stats.callback_errors; }
      }
    } else if (status==='busy') ++this.#stats.busy;
    else if (status==='disabled') ++this.#stats.disabled;
    else ++this.#stats.failures;
  }

  // Caller authenticates the session and binds the request to the accepted
  // gameplay batch. Return immediately, including while the GPU is warming.
  submit(session,body,now) {
    if (session.ended || session.expires_at_ms<=now) fail(410,'session_expired');
    const digest=fingerprint(body,now);
    if (session.session_id!==body.session_id) fail(403,'session_forbidden');
    const row=this.#row(session,now) ?? {receipts:new Map(),watermark:0};
    const {request_id:id,sent_at_ms,layers,query}=body;
    const old=row.receipts.get(id);
    if (old) {
      if (old.deleted) fail(410,'sample_deleted');
      if (old.digest!==digest) fail(409,'request_content_conflict');
      if (old.expires<=now) fail(410,'sample_expired');
      ++this.#stats.duplicates;
      return publicResult(old,true);
    }
    if (sent_at_ms<row.watermark) fail(409,'out_of_order_sample');
    if (row.receipts.size>=limit) fail(429,'relations_capacity');
    const ticket={id,digest,at:now,expires:Math.min(now+ttl,session.expires_at_ms),
      until:now+2*ttl+1,status:'pending'};
    row.watermark=sent_at_ms;
    row.receipts.set(id,ticket);
    this.#rows.set(session,row);
    ++this.#stats.submitted;
    if (row.current?.status==='pending') {
      // No waiting queue of raw graphs. Preserve the outstanding job.
      ticket.status='busy';
      ++this.#stats.busy;
      return publicResult(ticket);
    }
    row.current=ticket;
    row.summary=null;
    const candidate=layers[0].nodes[query][0].window.candidate;
    let job;
    try { job=this.#lab.predict({layers,query,domain}); }
    catch { job={status:'unavailable'}; }
    void this.#complete(session,row,ticket,job,candidate);
    return publicResult(ticket);
  }

  get(session,now) {
    const r=this.#row(session,now)?.current;
    if (!r) fail(404,'range_relations_missing');
    return publicResult(r);
  }
  view(session,now) {
    const row=this.#row(session,now);
    const r=row?.current;
    return r ? {domain,model:'LabV9-m01',request_id:r.id,status:r.status,sampled_at_ms:r.at,
      expires_at_ms:r.expires,...row.summary,enforce:false} : null;
  }
  remove(session,now) {
    const row=this.#row(session,now);
    if (row) {
      row.current=row.summary=null;
      for (const r of row.receipts.values()) {
        r.deleted=true;
        delete r.digest;
      }
    }
    return {ok:true,domain,deleted:true};
  }
}

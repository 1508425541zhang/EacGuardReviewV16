import {createHash,randomUUID} from 'node:crypto';
import {ModerationError} from './moderation.mjs';
import {validateRelations} from './lab_schema.mjs';

const ttl=300000;
const digest=data=>createHash('sha256').update(JSON.stringify(data)).digest('hex');
const fail=(status,code)=>{throw new ModerationError(status,code);};

// LabV9 estimates origin, never guilt. All V10 actions are authoritative.
// The second engine only helps decide whether a reviewer needs another case.
export function cooperate(context,result) {
  const {scoring,quality}=context;
  const rule=scoring.action;
  const manual=rule!=='observe';
  const model=result.prediction;
  const out={model:'LabV9-m01',status:result.status,rule_action:rule,enforce:false,
    review_required:manual,new_review:manual,route:manual ? 'review' : 'observe',
    reason:'rules_only',confidence:null};
  if (!model || result.status!=='ready') return out;
  const {roots,scores,direct,verified}=model;
  const source=roots[0];
  out.confidence=Math.min(...scores);
  out.consensus=roots.every(v=>v===source);
  out.direct_supported=direct!==-1 && verified===direct;
  const conflict=direct!==-1 && (direct!==source || !out.direct_supported);
  if (conflict || !out.consensus || source===6 || out.confidence<.98) {
    out.reason=conflict ? 'direct_conflict' : !out.consensus ? 'view_disagreement' :
      source===6 ? 'unknown_origin' : 'low_confidence';
    if (manual) out.route='independent_review';
  } else if (quality.status!=='complete' || !scoring.complete || context.hardware.changed===true) {
    out.reason='check_evidence';
  } else if (manual && (rule!=='review' || !scoring.weak_signal_only)) {
    out.reason='retain_strong_review';
  } else {
    out.reason=out.direct_supported ? 'confirmed_relation' : 'inferred_relation';
    out.route=manual ? 'review' : 'observe';
  }
  return out;
}

// One current report and one current relation sample per session. A result
// joins ONLY an identical telemetry request_id, in either arrival order.
export class Relations {
  #bridge;
  #rows=new Map();
  #reports=new WeakMap();
  #totals={matched:0,independent:0,grouped:0};
  constructor(bridge) { this.#bridge=bridge; }
  status() { return {...this.#bridge.status(),...this.#totals}; }

  #scrub(session,now) {
    const row=this.#rows.get(session);
    if (!row) return;
    if (session.ended || session.expires_at_ms<=now) return this.end(session);
    if (row.sample?.expires_at_ms<=now) row.sample=null;
    if (row.group?.until<=now) row.group=null;
    for (const [key,item] of row.retries) if (item.until<=now) row.retries.delete(key);
    if (!row.retries.size && !row.pending && !row.sample) this.#rows.delete(session);
    else return row;
  }

  #join(row,report) {
    const sample=row?.sample;
    if (!sample || !report || report.id!==sample.request_id || sample.advisory) return;
    const {context,signature}=report;
    const advisory=cooperate(context,sample);
    ++this.#totals.matched;
    if (advisory.route==='independent_review') ++this.#totals.independent;
    // Identical weak-review reports share the original open review. No
    // suppression of a first review, no extension of the original deadline.
    if (advisory.reason==='confirmed_relation' && advisory.rule_action==='review') {
      const key=digest([signature,sample.digest,sample.prediction.direct]);
      if (row.group?.key===key) {
        advisory.route='attach_to_review';
        advisory.new_review=false;
        ++this.#totals.grouped;
      } else row.group={key,id:randomUUID(),until:sample.expires_at_ms};
      advisory.review_id=row.group.id;
    } else row.group=null;
    sample.joined=report.token;
    sample.advisory=advisory;
  }

  record(session,context,decision,id,now) {
    const row=this.#scrub(session,now);
    const canGroup=decision.action==='review' && decision.weak_signal_only &&
      context.quality.status==='complete';
    const report={session,context,id,token:Symbol(),signature:canGroup ? digest([decision,context.signals,
      {...context.hardware,changed:context.hardware.changed===true},context.sources,
      context.quality.status,context.scoring.thresholds]) : null};
    // Keep only the latest five-minute context. WeakMap avoids keeping a
    // displaced context alive through the receipt index.
    this.#reports.set(context,report);
    this.#join(row,report);
  }

  view(context,now) {
    const report=this.#reports.get(context);
    if (!report) return context;
    const row=this.#scrub(report.session,now);
    if (!row?.sample || row.sample.joined!==report.token) return context;
    const {advisory}=row.sample;
    if (advisory.route==='attach_to_review' && row.group?.id!==advisory.review_id)
      return {...context,cooperation:cooperate(context,row.sample)};
    return {...context,cooperation:advisory};
  }

  async submit(session,body,now,reauthorize,latest,clock=Date.now) {
    validateRelations(body,now);
    if (body.session_id!==session.session_id) fail(403,'session_forbidden');
    const row=this.#scrub(session,now) ?? {retries:new Map(),watermark:0};
    const {request_id,sent_at_ms,layers,query,epoch_sec=20000000}=body;
    const key=digest([query,layers,epoch_sec]);
    const old=row.retries.get(request_id);
    if (old) {
      if (old.deleted) fail(410,'sample_deleted');
      if (old.digest!==key) fail(409,'request_content_conflict');
      return {...old.public,duplicate:true};
    }
    if (row.pending) fail(409,'inference_pending');
    if (sent_at_ms<row.watermark) fail(409,'out_of_order_sample');
    if (row.retries.size>=64 || (!this.#rows.has(session) && this.#rows.size>=1024))
      fail(429,'relations_capacity');
    const ticket={digest:key,until:now+2*ttl+1,id:request_id};
    row.pending=ticket;
    this.#rows.set(session,row);
    try {
      const result=await this.#bridge.predict({layers,query,epoch_sec});
      const done=clock();
      reauthorize(done);
      if (row.pending!==ticket || this.#rows.get(session)!==row || ticket.deleted)
        fail(410,'sample_deleted');
      if (done>=now+ttl || session.ended || session.expires_at_ms<=done) fail(410,'session_expired');
      if (result.status==='busy' || result.status==='cooldown') fail(503,'model_busy');
      const receipt={ok:true,request_id,status:result.status,duplicate:false,
        expires_at_ms:Math.min(now+ttl,session.expires_at_ms)};
      row.watermark=sent_at_ms;
      row.sample={...receipt,digest:key,prediction:result.prediction};
      row.retries.set(request_id,{...ticket,public:receipt});
      this.#scrub(session,done);
      const report=this.#reports.get(latest(done));
      if (report?.session===session) this.#join(row,report);
      return receipt;
    } finally {
      if (row.pending===ticket) row.pending=null;
      this.#scrub(session,clock());
    }
  }

  get(session,now) {
    const sample=this.#scrub(session,now)?.sample;
    if (!sample) fail(404,'relations_missing');
    const {request_id,status,expires_at_ms}=sample;
    return {ok:true,request_id,status,expires_at_ms};
  }

  remove(session,now) {
    const row=this.#scrub(session,now);
    if (!row) return;
    if (row.pending) {
      row.pending.deleted=true;
      row.retries.set(row.pending.id,row.pending);
    }
    row.group=row.sample=null;
    for (const item of row.retries.values()) item.deleted=true;
  }

  end(session) { this.#rows.delete(session); }
  prune(now) { for (const s of this.#rows.keys()) this.#scrub(s,now); }
}

import {createHash,randomBytes} from 'node:crypto';
import {ModerationError} from './moderation.mjs';

const reasons={
  range:new Set(['rapid_centers']),
  play:new Set(['regular_clicks','repeated_actions','repeated_motion','primary_motion_lock']),
  rules:new Set(['review','restrict','ban_candidate','enforcement_review'])
};
const closed=new Set(['dismissed','escalated']);
const id=/^rv_[a-f0-9]{24}$/;
const valid=n=>Number.isSafeInteger(n) && n>0;
const key=(player,sid,source,reason)=>createHash('sha256')
  .update(JSON.stringify([player,sid,source,reason])).digest('hex');
const view=({case_id,player_id,source,reason_code,created_at_ms,updated_at_ms,status,version,count})=>
  ({case_id,player_id,source,reason_code,created_at_ms,updated_at_ms,status,version,count});

// Durable records contain no movement frames, raw session IDs, model inputs or access tokens.
// In the absence of a database the same lifecycle runs in bounded memory.
export class ReviewStore {
  #rows=new Map();
  #recent=new Map();
  #journal;
  #limit;
  constructor(journal,limit=4096) {
    this.#journal=journal;
    if (!valid(limit) || limit>4096) throw new RangeError('Invalid review limit');
    this.#limit=limit;
    for (const {id:stored,data:r} of journal.loadReviews()) {
      if (this.#rows.size>=limit || !r || !id.test(stored) || stored!==r.case_id ||
          typeof r.player_id!=='string' || !r.player_id.length || r.player_id.length>128 ||
          !/^[a-f0-9]{64}$/.test(r.key) || !Object.hasOwn(reasons,r.source) || !reasons[r.source].has(r.reason_code) ||
          !valid(r.created_at_ms) || !valid(r.updated_at_ms) || r.created_at_ms>r.updated_at_ms ||
          !valid(r.version) || !valid(r.count) || (r.status!=='open' && !closed.has(r.status)))
        throw new Error('Invalid stored review');
      this.#rows.set(stored,r);
      const last=this.#recent.get(r.key);
      if (!last || last.updated_at_ms<=r.updated_at_ms) this.#recent.set(r.key,r);
    }
  }
  #commit(row,drop,audit) {
    this.#journal.saveReview(row,drop?.case_id,audit);
    if (drop) {
      this.#rows.delete(drop.case_id);
      if (this.#recent.get(drop.key)===drop) this.#recent.delete(drop.key);
    }
    this.#rows.set(row.case_id,row);
    this.#recent.set(row.key,row);
    return view(row);
  }
  observe(session,source,reason_code,now) {
    if (!session?.session_id || !session.player_id || session.ended || session.expires_at_ms<=now ||
        !Object.hasOwn(reasons,source) || !reasons[source].has(reason_code)) return;
    const player_id=session.player_id;
    const digest=key(player_id,session.session_id,source,reason_code);
    const old=this.#recent.get(digest);
    if (old && now-old.updated_at_ms<300000) {
      // Rate-limit writes and keep the revision usable by a human reviewer.
      if (old.status!=='open' || now-old.updated_at_ms<30000) return view(old);
      return this.#commit({...old,count:old.count+1,version:old.version+1,updated_at_ms:now});
    }
    let drop;
    if (this.#rows.size>=this.#limit) {
      for (const r of this.#rows.values()) {
        if (closed.has(r.status) && (!drop || r.updated_at_ms<drop.updated_at_ms)) drop=r;
      }
      if (!drop) throw new ModerationError(503,'review_capacity');
    }
    const case_id='rv_'+randomBytes(12).toString('hex');
    return this.#commit({case_id,player_id,source,reason_code,status:'open',key:digest,
      created_at_ms:now,updated_at_ms:now,version:1,count:1},drop,
      {actor_id:'system',role:'system',at_ms:now,operation:'review_open',outcome:'success',player_id,case_id,reason_code});
  }
  list(scope,players) {
    return [...this.#rows.values()].filter(row=>players.has(row.player_id) && (!scope || scope.has(row.player_id)))
      .sort((a,b)=>b.updated_at_ms-a.updated_at_ms).slice(0,100).map(view);
  }
  resolve(body,record,now) {
    const {case_id,player_id,version,disposition,reason_code}=body;
    if (!id.test(case_id) || !valid(version) || !closed.has(disposition) ||
        reason_code!==(disposition==='dismissed' ? 'false_positive' : 'needs_review'))
      throw new ModerationError(400,'invalid_review');
    const old=this.#rows.get(case_id);
    if (!old || old.player_id!==player_id) throw new ModerationError(404,'review_not_found');
    if (old.version!==version || old.status!=='open') throw new ModerationError(409,'review_changed');
    Object.assign(record,{case_id,reason_code,disposition});
    return this.#commit({...old,version:version+1,status:disposition,updated_at_ms:Math.max(old.updated_at_ms,now)},null,record);
  }
}

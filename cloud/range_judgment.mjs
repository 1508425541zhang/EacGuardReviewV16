// Bind a prediction to the two observations at submission, never a later batch.
export class RangeJudgment {
  #pending=new WeakMap();
  #latest=new WeakMap();
  #notices=new WeakMap();
  #counts={evaluated:0,aligned:0,uncertain:0,behavior_flags:0,rapid_flags:0,priority_checks:0};
  #response;
  constructor(response) { this.#response=response; }
  track(session,receipt,analysis,rapid,now) {
    if (receipt.duplicate || receipt.status!=='pending') return;
    this.#pending.set(session,{id:receipt.request_id,until:Math.min(now+10000,receipt.expires_at_ms),
      behavior:analysis?.window_count===6 && analysis.review===true,rapid:rapid===true});
  }
  accept(session,model,now) {
    const row=this.#pending.get(session);
    if (!row || row.id!==model.request_id || model.status!=='ready' ||
        model.domain!=='range.render_hit.v1' || session.ended || session.expires_at_ms<=now ||
        model.expires_at_ms<=now) return;
    this.#pending.delete(session);
    const aligned=model.reason==='inferred_relation' && model.consensus===true &&
      Number.isInteger(model.origin) && model.origin>=0 && model.origin<3 &&
      model.confidence>=.98 && model.candidate_conflict===false;
    ++this.#counts.evaluated;
    if (row.behavior) ++this.#counts.behavior_flags;
    if (row.rapid) ++this.#counts.rapid_flags;
    ++this.#counts[aligned?'aligned':'uncertain'];
    let route='observe';
    if (row.behavior || row.rapid) route='retain_review';
    // Agreement can expedite a challenge, never increase a disciplinary score.
    if (row.behavior && row.rapid && aligned && row.until>now) {
      const action=this.#response.expedite(session,row.id,now);
      if (action?.kind==='require_feature') {
        ++this.#counts.priority_checks;
        route='priority_check';
        this.#notices.set(session,action);
      }
    }
    this.#latest.set(session,{request:row.id,summary:Object.freeze({
      route,aligned,behavior:row.behavior,rapid:row.rapid,enforce:false})});
  }
  notice(session,now) {
    const notice=this.#notices.get(session);
    this.#notices.delete(session);
    if (notice?.expires_at_ms>now) return notice;
  }
  view(session,model) {
    const row=this.#latest.get(session);
    if (model && row?.request===model.request_id) return row.summary;
    return null;
  }
  clear(session) {
    this.#pending.delete(session);
    this.#notices.delete(session);
    this.#latest.delete(session);
  }
  status() { return {...this.#counts}; }
}

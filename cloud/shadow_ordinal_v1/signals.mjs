// Input is the trusted engine's evaluate() return value. Never take context from the client.
export const actions = ['observe','limit_1m','limit_7m','ban_1d','ban_7d','ban_permanent'];
export const label = y => y===-1 ? 'manual_review' : actions[y];
export const durations = {observe:null,limit_1m:60,limit_7m:420,ban_1d:86400,ban_7d:604800,ban_permanent:null,manual_review:null};
export const fields = ['one_strong','two_strong','three_strong','two_high','critical_single',
  'uncorroborated','contradiction','verified_proof','repeat','repeat_twice','approved_permanent'];
export const decisiveReview = [8,11,12,21,22,27,28,38];
export const eligibleProof = [3,9,12,21,25,28,38];
export function encode(result, context={}, schema) {
  const best = new Map();
  let critical=false, invalid=false, bound=false;
  for (const m of result.matched) {
    if (!schema.families.includes(m.family) || !Number.isInteger(m.id) || m.id<0 || m.id>schema.maxId ||
      !Number.isInteger(m.severity) || m.severity<0 || m.severity>3) invalid=true;
    best.set(m.family,Math.max(best.get(m.family)??-1,m.severity));
    if(m.severity===3 && decisiveReview.includes(m.id)) critical=true;
    if(m.severity===3 && eligibleProof.includes(m.id) && context.matchedId===m.id) bound=true;
  }
  const strong=[...best].filter(([f,s])=>f!=='other' && !schema.weak.includes(f) && s>=2);
  const n=strong.length, high=strong.filter(([,s])=>s===3).length;
  const prior=context.priorConfirmed??0;
  const conflict=invalid || context.conflict===true || !Number.isSafeInteger(prior) || prior<0 ||
    (context.proofVerified===true && (!bound || !Number.isSafeInteger(context.priorConfirmed)));
  const proof=!conflict && bound && context.proofVerified===true;
  const permanent=proof && prior>=2 && context.permanentApproved===true;
  const x=schema.families.map(f=>best.has(f)?[.1,.4,.7,1][best.get(f)]:0);
  return {x:x.concat([n>=1,n>=2,n>=3,high>=2,critical,n===1,conflict,proof,
    proof && prior>=1,proof && prior>=2,permanent].map(Number)),n,high,critical,conflict,proof,prior,permanent,
    checked:context.conflict===false};
}
export function decide(s,p,cut) {
  if(s.conflict) return [-1,'evidence_conflict'];
  if(!s.checked && (s.proof || s.n>=2)) return [-1,'conflict_check_missing'];
  if(s.proof) {
    if(s.prior>=2 && !s.permanent) return [-1,'approval_required'];
    const tier=s.permanent?5:s.prior>=1?4:3;
    return p.levels[tier-1]>=cut.ban ? [tier,'verified_match'] : [-1,'uncertain_match'];
  }
  if(!s.n) return [0,'no_corroboration'];
  if(s.n===1 && s.critical) return [-1,'critical_single'];
  if(p.review>=cut.review) return [-1,'ambiguous'];
  if(s.n<2) return [0,'isolated_signal'];
  if(s.high>=2 && p.levels[1]>=cut.long) return [2,'corroborated_high'];
  if(p.levels[0]>=cut.short) return [1,'corroborated'];
  return [-1,'uncertain_combination'];
}

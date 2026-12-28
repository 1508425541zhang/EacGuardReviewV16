import {shadowWindow} from './window.mjs';
// Public, advisory-only API. Both records must be supplied by independent server systems.
// This adapter checks consistency, not the truth or authentication of either record.
export function review(rows,sequenceFlag) {
  const proposed=shadowWindow(rows,sequenceFlag);
  const {candidate,seconds,reason,relation}=proposed;
  const advisory=(label,why)=>({label,seconds:label===candidate?seconds:null,reason:why,relation,enforce:false});
  if(candidate==='observe'||candidate==='manual_review')return advisory(candidate,reason);
  const row=rows.at(-1);
  const r=row.trusted?.record,c=row.trusted?.confirmation;
  const wait=()=>advisory('manual_review','independent_confirmation_required');
  const text=v=>typeof v==='string'&&v.trim().length>0;
  if(!text(r?.source)||!text(c?.source)||r.source.trim().toLowerCase()===c.source.trim().toLowerCase()||
     !text(r.caseId)||r.caseId!==c.caseId||c.approved!==true||c.label!==candidate||
     ['player','session','request','sha256'].some(k=>c[k]!==r[k]))return wait();
  if(candidate.startsWith('ban_')){
    if(!Array.isArray(c.history)||c.history.length!==r.priorConfirmed||c.matchedId!==r.matchedId||
       !Number.isSafeInteger(row.receivedAtMs))return wait();
    const seen=new Set([r.caseId]);
    for(const h of c.history){
      if(!text(h?.caseId)||seen.has(h.caseId)||h.player!==r.player||h.confirmed!==true||
        h.revoked!==false||!Number.isSafeInteger(h.atMs)||h.atMs<=0||h.atMs>=row.receivedAtMs)return wait();
      seen.add(h.caseId);
    }
  }
  return advisory(candidate,'independently_confirmed');
}

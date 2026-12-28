import {createHash} from 'node:crypto';
import {eligible,extract} from './features.mjs';
export const labels=['observe','limit_1m','limit_7m','ban_1d','ban_7d','ban_permanent'];
export const name=y=>y===-1?'manual_review':labels[y];
// Caller must supply an independently adjudicated, server-only record, never fields from parsed telemetry.
// The hash is over the original plaintext bytes just as in server.mjs. A digest does not establish guilt.
export function prepare(bytes,trusted) {
  if(!(typeof bytes==='string'||Buffer.isBuffer(bytes)))return null;
  let e;
  try{e=JSON.parse(bytes.toString('utf8'));}catch{return null;}
  const s=extract(e);
  if(!s||typeof e.session_id!=='string'||!e.session_id||typeof e.request_id!=='string'||e.request_id.length<16)return null;
  const r=trusted?.record;
  if(r==null)return {...s,checked:false};
  if(!trusted.player||typeof trusted.player!=='string'||r.player!==trusted.player||
    r.session!==e.session_id||r.request!==e.request_id||r.conflict!==false||
    r.sha256!==createHash('sha256').update(bytes).digest('hex'))return null;
  if(r.proofVerified===true) {
    if(!eligible.includes(r.matchedId)||!s.highIds.has(r.matchedId)||!Number.isSafeInteger(r.priorConfirmed)||r.priorConfirmed<0)return null;
    return {...s,checked:true,verified:true,prior:r.priorConfirmed,approved:r.permanentApproved===true};
  }
  if((r.proofVerified!=null&&r.proofVerified!==false)||r.matchedId!=null||r.permanentApproved===true)return null;
  return {...s,checked:true};
}
export function decide(s,p,t) {
  if(!s||![p?.attention,p?.verify,p?.long].every(Number.isFinite)) return [-1,'incomplete_or_disputed'];
  if(s.verified) {
    if(s.prior>=2&&!s.approved)return [-1,'approval_required'];
    if(p.verify<t.verify)return [-1,'unusual_verified_pattern'];
    return [s.prior===0?3:s.prior===1?4:5,'server_confirmed'];
  }
  if(s.mismatch||s.key&&s.n===1)return [-1,'integrity_review'];
  if(!s.n)return [0,'weak_only'];
  if(s.n===1)return p.attention>=t.review?[-1,'single_review']:[0,'isolated'];
  if(!s.checked||p.attention<t.limit)return [-1,'needs_corroboration'];
  return s.high>=2&&p.long>=t.long?[2,'high']:[1,'moderate'];
}

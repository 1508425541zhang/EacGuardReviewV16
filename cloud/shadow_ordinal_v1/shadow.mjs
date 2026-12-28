import {readFileSync} from 'node:fs';
import {encode,decide,label,durations} from './signals.mjs';
import {probabilities} from './ordinal.mjs';
const bundle=JSON.parse(readFileSync(new URL('./out/shadow.json',import.meta.url),'utf8'));
if(bundle.format!==1 || bundle.mode!=='shadow' || bundle.enforcement!==false || bundle.rollout_percentage!==0)
  throw Error('Expected offline shadow model');
const abstain=reason=>({candidate:'manual_review',seconds:null,reason,enforce:false});
// evaluate comes from the project's heuristic_engine.mjs. Caller supplies trusted server context separately.
export function shadow(evidence,policy,evaluate,serverContext={}) {
  const {schema,model,cut}=bundle;
  const scan=evidence?.scan;
  if(!scan || !Array.isArray(scan.findings) || scan.findings.length!==scan.finding_count || scan.finding_count>schema.max ||
    scan.findings.some(f=>!Number.isInteger(f?.id)||f.id<0||f.id>schema.maxId||
      !Number.isInteger(f.severity)||f.severity<0||f.severity>3)) return abstain('invalid_scan');
  const d=evidence.dma;
  if(d!=null && (!['dma_protections_available','dma_protections_in_use','vbs_enabled','hvci_enabled'].every(k=>[0,1].includes(d[k])) ||
    !['suspicious_pcie_count','dma_helper_count','physical_memory_handle_count'].every(k=>Number.isSafeInteger(d[k])&&d[k]>=0))) return abstain('invalid_dma');
  const s=encode(evaluate(evidence,policy),serverContext??{},schema);
  const scores=probabilities(model,s.x);
  if(![...scores.levels,scores.review].every(Number.isFinite)) return abstain('invalid_scores');
  const [h,reason]=decide(s,scores,cut);
  const candidate=label(h);
  return {candidate,seconds:durations[candidate],reason,enforce:false};
}

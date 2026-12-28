// Direct offline worker controls. Deliberately inconsistent and missing
// channels here never enter the player API or the moderation store.
import assert from 'node:assert/strict';
import {LabBridge} from '../cloud/lab_bridge.mjs';
import {makeRangeLab} from './range_lab.mjs';

const lab=new LabBridge();
const base=makeRangeLab('offline','0'.repeat(32),Date.now()).layers;
const domain='range.render_hit.v1';
// Source positions from frame(430) are in lane order [2,0,1] after sorting.
// At 3750 ms, the final click is on lane 0 and lanes 2 and 1 follow by distance.
// Labels are used solely here, after inference.
const labels=[1,0,2];
const evaluate=async(layers,domain)=>{
  const outputs=[];
  for (let query=0;query<3;++query) {
    const result=await lab.predict({layers,query,domain});
    assert.equal(result.status,'ready');
    const p=result.prediction;
    const consensus=p.roots.every(r=>r===p.roots[0]);
    outputs.push({root:p.roots[0],consensus,min:Math.min(...p.scores),
      accepted:consensus && p.roots[0]!==6 && Math.min(...p.scores)>=.98});
  }
  return outputs;
};
try {
  const unadapted=await evaluate(base,undefined);
  const adapted=await evaluate(base,domain);
  const shuffled=structuredClone(base);
  // Change the transmitter ordering while leaving all the old candidate
  // fields in place. A matcher that simply follows the hint fails this check.
  shuffled[0].tx.push(shuffled[0].tx.shift());
  const moved=await evaluate(shuffled,domain);
  const blank=structuredClone(base);
  for (const [p] of blank[0].nodes) p.rx.fill(0);
  const missing=await evaluate(blank,domain);
  const report=(output,offset)=>({
    correct_fused:output.filter((v,i)=>v.root===(labels[i]+offset)%3).length,
    accepted:output.filter(v=>v.accepted).length,
    wrong_accepted:output.filter((v,i)=>v.accepted && v.root!==(labels[i]+offset)%3).length
  });
  const stats={synthetic:true,queries_per_case:3,unaligned_axes:report(unadapted,0),
    calibrated:report(adapted,0),permuted:report(moved,2),missing_unknown:missing.filter(x=>x.root===6).length};
  console.log(JSON.stringify(stats));
  assert.equal(stats.missing_unknown,3);
  assert.equal(stats.calibrated.wrong_accepted+stats.permuted.wrong_accepted,0);
  assert.equal(stats.calibrated.correct_fused,3);
  assert.equal(stats.permuted.correct_fused,3);
  assert.ok(stats.calibrated.accepted>0 && stats.permuted.accepted>0);
  console.log('PASS V14 receiver calibration, transmitter permutation and missing measurements');
} finally {
  lab.close();
}

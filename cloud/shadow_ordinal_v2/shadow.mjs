import {read,features} from './features.mjs';
import {prepare,decide,name} from './decision.mjs';
import {predict} from './learner.mjs';
const bundle=read('shadow');
if(bundle.mode!=='shadow'||bundle.enforce!==false||bundle.rollout!==0||
   JSON.stringify(bundle.features)!==JSON.stringify(features))throw Error('Invalid shadow bundle');
export function shadow(bytes,trusted) {
  const s=prepare(bytes,trusted);
  const [tier,reason]=decide(s,s&&predict(bundle.model,s.x),bundle.thresholds);
  return {candidate:name(tier),seconds:[null,60,420,86400,604800,null][tier]??null,reason,enforce:false};
}

import {shadow} from './shadow.mjs';
import {read} from './features.mjs';
import {graph,sequenceFeatures} from './graph.mjs';
import {attend} from './attention.mjs';
const seq=read('sequence-training');
if(JSON.stringify(seq.features)!==JSON.stringify(sequenceFeatures))throw Error('Sequence schema mismatch');
export function related(g,model='full') {
  if(!g||!g.used)return false;
  if(model==='full'&&!g.edges.length)return false;
  const {weights,bias}=seq.models[model];
  const z=weights.reduce((v,w,i)=>v+w*g.x[i],bias);
  return 1/(1+Math.exp(-z))>=seq.thresholds[model];
}
// A history is supplied by the server, in receipt order. Never accept client-supplied history.
export function shadowWindow(rows,sequenceFlag) {
  const item=Array.isArray(rows)?rows.at(-1):null;
  const base=shadow(item?.bytes,item?.trusted);
  const g=graph(rows);
  const neural=g?.used&&sequenceFlag===undefined?attend(rows):null;
  const flag=!!(g?.edges.length&&(sequenceFlag??neural?.flag));
  const relation={review:flag,edges:g?.edges??[],previousScans:g?.used??0,
    attentionScore:neural?.score??null,graphBaseline:related(g)};
  if(flag&&base.candidate==='observe')return {candidate:'manual_review',reason:'related_events',seconds:null,enforce:false,relation};
  return {...base,relation};
}

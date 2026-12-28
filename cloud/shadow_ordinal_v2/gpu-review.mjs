import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {review} from './review.mjs';
import {tokenize} from './tokens.mjs';
import {graph} from './graph.mjs';
// Offline batch runner. Pass a local Python with CUDA PyTorch and NumPy. No network or SDK calls.
export function reviewGpuBatch(windows,python) {
  if(!Array.isArray(windows)||windows.length>192)throw Error('Batch size exceeds 192');
  const input=[],index=[];
  for(const [i,rows] of windows.entries()){
    const seq=tokenize(rows);
    if(seq?.length>=2){input.push(seq);index.push(i);}
  }
  const predictions=new Map();
  if(input.length){
    const proc=spawnSync(python,[fileURLToPath(new URL('./predict_final.py',import.meta.url))],
      {input:JSON.stringify(input),encoding:'utf8',windowsHide:true,timeout:180000});
    if(proc.status!==0)throw Error(proc.stderr||proc.error?.message||'GPU prediction failed');
    const out=JSON.parse(proc.stdout);
    if(out.length!==index.length)throw Error('Incomplete predictions');
    index.forEach((id,i)=>predictions.set(id,out[i]));
  }
  return windows.map((rows,i)=>{
    const p=predictions.get(i);
    if(!p)return review(rows);
    const edge=graph(rows).edges.length>0;
    return {...review(rows,edge&&p.tags.includes('review')),transformer:p};
  });
}

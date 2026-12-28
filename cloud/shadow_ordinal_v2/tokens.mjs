import {extract,schema} from './features.mjs';
import {graph,groups,sequenceFeatures} from './graph.mjs';
import {pathToFileURL} from 'node:url';
const width=schema.family.length;
const spatial=groups.flatMap((g,i)=>g==='space'?[i]:[]);
const counts=['events','processes','modules','threads','hasTarget','self_memory_state','self_physical_state','physical_count','helper_count','region_protection','age','gap_decay','current'];
export const tokenKeys=[...Object.values(schema.ids),...counts,...spatial.map(i=>sequenceFeatures[i])];
const scale=(n,den)=>Number.isInteger(n)&&n>0?Math.min(1,n/den):0;
// End-aligned tokens. Each finding receives a trainable embedding through the input projection.
// The adjacency fields are unweighted spatial edges; no labels, scores or server decisions are input.
export function tokenize(rows){
  const last=rows.at(-1),g=graph(rows);
  if(!g)return null;
  const items=[];
  const selected=rows.slice(-8);
  for(let j=selected.length-1;j>=0;j--){
    const row=selected[j],cur=row===last;
    const prefix=graph(selected.slice(j));
    if(prefix?.used!==selected.length-j-1)break;
    const e=JSON.parse(row.bytes.toString('utf8'));
    if(!extract(e))break;
    const x=Array(width).fill(0);
    let region=0;
    for(const f of e.scan.findings){
      x[f.id]=Math.max(x[f.id],(1+f.severity)/4);
      if(f.id===6)region=Math.max(region,scale(f.aux,255));
    }
    const age=(last.receivedAtMs-row.receivedAtMs)/1000;
    const pair=cur?null:graph([row,last]);
    x.push(scale(new Set(e.scan.findings.map(f=>f.id)).size,10),scale(e.processes?.length,256),
      scale(e.target?.modules?.length,64),scale(e.target?.threads?.length,256),+!!e.target,
      scale(e.status.self_memory_state,2),scale(e.status.self_physical_state,3),
      scale(e.dma?.physical_memory_handle_count,8),scale(e.dma?.dma_helper_count,8),region,
      Math.min(1,age/120),2**(-age/30),+cur,...spatial.map(i=>pair?.x[i]??0));
    items.unshift(x);
  }
  return items;
}
export function* variants(split,sequences){
  let seed={train:521,validation:611,test:791}[split];
  const int=n=>Math.floor(((seed=(Math.imul(seed,1664525)+1013904223)>>>0)/4294967296)*n);
  for(const {rows,y} of sequences(split)){
    yield {rows,y,source:0};
    const first=rows[0],prefix=[];
    for(let j=1+int(8-rows.length);j>=1;j--){
      const e=JSON.parse(first.bytes);
      e.request_id='aux'+j+e.request_id;
      e.scan.timestamp='0x'+(BigInt(e.scan.timestamp)-BigInt(j)*27000000n).toString(16);
      const id=int(width);
      e.scan.findings=[{id,severity:int(4),pid:0,tid:0,address:'0x0',aux:id===6?64:0}];
      e.scan.finding_count=1;
      e.sent_at_ms-=2700*j;
      prefix.push({...first,receivedAtMs:first.receivedAtMs-2700*j,bytes:JSON.stringify(e)});
    }
    const noisy=[...prefix,...rows].map(r=>{
      const e=JSON.parse(r.bytes);
      e.status.self_memory_state=int(3);e.status.self_physical_state=int(4);
      e.dma={last_check_time:e.scan.timestamp,physical_memory_handle_count:int(4),dma_helper_count:int(3)};
      e.processes.push(...Array.from({length:int(28)},(_,i)=>({pid:60000+i,create_time:'0x1234'})));
      e.target.threads.push(...Array.from({length:int(24)},(_,i)=>({tid:30000+i})));
      e.target.modules.push(...Array.from({length:int(10)},(_,i)=>({name:'sim'+i,base:'0x'+(0x70000000+i*65536).toString(16),size:4096})));
      for(const f of e.scan.findings)if(f.id===6)f.aux=[64,128][int(2)];
      return {...r,bytes:JSON.stringify(e)};
    });
    yield {rows:noisy,y,source:prefix.length};
  }
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
  const {save}=await import('./simulate.mjs');
  const {sequences}=await import('./sequences.mjs');
  const {openSync,closeSync,writeSync}=await import('node:fs');
  save('token-keys',tokenKeys);
  for(const split of ['train','validation','test']){
    const fd=openSync(new URL('./out/'+split+'.bin',import.meta.url),'w');
    let n=0;
    try {
      for(const {rows,y,source} of variants(split,sequences)){
        const tokens=tokenize(rows);
        const flat=new Float32Array(2+8*tokenKeys.length);
        flat[0]=y;flat[1]=tokens.length+source*16;
        tokens.forEach((v,j)=>flat.set(v,2+(8-tokens.length+j)*tokenKeys.length));
        writeSync(fd,flat);n++;
      }
    }finally{closeSync(fd)}
    console.log(split,n,tokenKeys.length);
  }
}

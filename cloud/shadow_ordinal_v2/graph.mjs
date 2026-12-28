import {extract} from './features.mjs';
const max64=1n<<64n;
const addr=v=>typeof v==='string'&&/^0x[0-9a-f]{1,16}$/i.test(v)?BigInt(v):0n;
const id=v=>Number.isSafeInteger(v)&&v>0&&v<=0xffffffff;
const userAddress=new Set([2,3,6,19,24,25]);
const stack=new Set([42,45,48]);
const byGroup={
  last:['strong','high','single_high','thread_event','module_event'],
  time:['short_gap','recency','ordered_memory_then_thread','ordered_handle_then_thread','repeated_kind','span'],
  space:['same_process','same_thread','same_page','same_module','creator_owner','attached_target','same_image'],
  joint:['recent_page_execution','recent_module_execution','recent_creator','recent_attached_stack','recent_image','ordered_thread_stack']
};
export const sequenceFeatures=Object.values(byGroup).flat();
export const groups=Object.entries(byGroup).flatMap(([g,arr])=>arr.map(()=>g));
function moduleAt(target,a){
  if(!a||!Array.isArray(target?.modules)||target.modules.length>64)return null;
  let result=null;
  for(const m of target.modules){
    const base=addr(m?.base);
    if(!base||!id(m.size)||base+BigInt(m.size)>max64||a<base||a>=base+BigInt(m.size))continue;
    if(result!==null)return null; // ambiguous ownership
    if(typeof m.name!=='string'||!m.name)return null;
    result=JSON.stringify([String(base),m.size,m.name.toLowerCase()]);
  }
  return result;
}
function frame(row){
  if(!row||!Number.isSafeInteger(row.receivedAtMs)||typeof row.trusted?.player!=='string'||!row.trusted.player)return null;
  let e;
  try{e=JSON.parse(row.bytes.toString('utf8'));}catch{return null;}
  const s=extract(e);
  if(!s||typeof e.session_id!=='string'||!e.session_id||typeof e.request_id!=='string'||e.request_id.length<16)return null;
  const stamp=addr(e.scan.timestamp);
  if(!stamp)return null;
  const epochs=new Map();
  for(const p of Array.isArray(e.processes)?e.processes:[]){
    const ct=addr(p?.create_time);
    if(id(p?.pid))epochs.set(p.pid,!epochs.has(p.pid)&&ct&&ct<=stamp?[p.pid,ct].join('/'):null);
  }
  const target=e.scan.target_pid;
  const nodes=new Map();
  for(const f of e.scan.findings){
    if(f.severity<2||!epochs.get(f.pid))continue;
    const a=userAddress.has(f.id)?addr(f.address):0n;
    const mod=e.target?.pid===target&&target===f.pid?moduleAt(e.target,a):null;
    const tid=id(f.tid)?f.tid:null;
    const node={kind:f.id,proc:epochs.get(f.pid),tid,page:a>=4096n?a>>12n:null,mod,
      creator:f.id===24?epochs.get(f.aux):null,
      attached:f.id===41&&id(target)&&addr(f.address)===BigInt(target)};
    nodes.set(JSON.stringify(node,(_,v)=>typeof v==='bigint'?String(v):v),node);
  }
  return {s,nodes:[...nodes.values()],stamp,received:row.receivedAtMs,player:row.trusted.player,
    session:e.session_id,request:e.request_id,target:epochs.get(target)};
}
// Causal window. Row order must be server receipt order, never sort by client-supplied time.
export function graph(rows) {
  if(!Array.isArray(rows)||!rows.length)return null;
  const cur=frame(rows.at(-1));
  if(!cur)return null;
  const bits=Object.fromEntries(sequenceFeatures.map(f=>[f,0]));
  const mark=(k,v=1)=>{bits[k]=Math.max(bits[k],v)};
  const has=(f,...k)=>f.nodes.some(n=>k.includes(n.kind));
  mark('strong',Math.min(1,cur.s.n/3));mark('high',Math.min(1,cur.s.high/3));
  if(cur.s.n===1&&cur.s.high)mark('single_high');
  if(has(cur,2,24,42,45,48))mark('thread_event');
  if(has(cur,3,19,25))mark('module_event');
  const requests=new Set([cur.request]), edges=new Set();
  let used=0,last=cur;
  for(let i=rows.length-2;i>=Math.max(0,rows.length-16);i--){
    const prev=frame(rows[i]);
    if(!prev||prev.player!==cur.player||prev.session!==cur.session||!cur.target||cur.target!==prev.target)break;
    if(requests.has(prev.request))continue;
    requests.add(prev.request);
    if(prev.stamp>=last.stamp||prev.received>=last.received)break;
    const serverGap=cur.received-prev.received, scanGap=Number(cur.stamp-prev.stamp)/10000;
    if(Math.abs(serverGap-scanGap)>5000||Math.max(serverGap,scanGap)>120000)break;
    const gap=Math.max(serverGap,scanGap);
    last=prev;used++;
    const decay=Math.pow(2,-gap/30000);
    mark('recency',decay);mark('span',gap/120000);
    if(gap<=15000)mark('short_gap');
    const edge=(kind,weight)=>{mark(kind,weight);edges.add(kind)};
    for(const a of prev.nodes)for(const b of cur.nodes){
      const same=a.proc===b.proc,thread=same&&a.tid&&a.tid===b.tid;
      const exec=[2,24].includes(b.kind);
      if(a.kind===b.kind)mark('repeated_kind');
      if(same)mark('same_process');
      if(thread)mark('same_thread');
      if(a.kind===6&&exec)mark('ordered_memory_then_thread');
      if(a.kind===5&&b.kind===24)mark('ordered_handle_then_thread');
      const page=same&&a.page!==null&&a.page===b.page;
      const mod=same&&a.mod&&a.mod===b.mod;
      if(page)mark('same_page');
      if(mod)mark('same_module');
      if([3,6,19,25].includes(a.kind)&&exec&&same&&b.proc===cur.target){
        if(page)edge('recent_page_execution',decay);
        if(mod)edge('recent_module_execution',decay);
      }
      if(a.kind===5&&b.kind===24&&a.proc===b.creator&&b.proc===cur.target){
        mark('creator_owner');edge('recent_creator',decay);
      }
      if(thread&&a.attached&&stack.has(b.kind)){
        mark('attached_target');edge('recent_attached_stack',decay);
      }
      if(thread&&[2,24].includes(a.kind)&&stack.has(b.kind))edge('ordered_thread_stack',decay);
      if(same&&a.kind===1&&b.kind===7){mark('same_image');edge('recent_image',decay);}
    }
  }
  return {x:sequenceFeatures.map(k=>bits[k]),edges:[...edges],used};
}

import {read} from './features.mjs';
import {tokenize,tokenKeys} from './tokens.mjs';
const model=read('transformer');
if(JSON.stringify(tokenKeys)!==JSON.stringify(read('token-keys'))) throw Error('Transformer schema mismatch');
const sum=a=>a.reduce((s,x)=>s+x,0);
const dot=(a,b)=>a.reduce((s,x,i)=>s+x*b[i],0);
const add=(a,b)=>a.map((v,i)=>v+b[i]);
function project(x,w){
  const y=Array(w[0].length).fill(0);
  for(let i=0;i<x.length;i++)if(x[i])for(let j=0;j<y.length;j++)y[j]+=x[i]*w[i][j];
  return y;
}
function softmax(x){
  const m=Math.max(...x),e=x.map(t=>Math.exp(t-m)),d=sum(e);
  return e.map(v=>v/d);
}
function norm(x){
  const a=x.map(v=>v-sum(x)/x.length),d=Math.sqrt(dot(a,a)/a.length+1e-5);
  return a.map(v=>v/d);
}
export function infer(tokens,bundle=model){
  const p=bundle.params,h=p.gate.length,d=p.cls.length/h;
  if(!tokens?.length||tokens.length>8||tokens.some(t=>t.length!==p.embed.length||!t.every(Number.isFinite)))throw Error('Invalid token input');
  const z=tokens.map((x,i)=>add(project(x,p.embed),p.pos[8-tokens.length+i]));
  const a=z.map(norm),q=project(a.at(-1),p.q);
  const keys=a.map(x=>project(x,p.k)),values=a.map(x=>project(x,p.v));
  const coeff=softmax(p.gate).map(v=>v*h),mixed=[],attention=[];
  for(let i=0;i<h;i++){
    const split=x=>x.slice(i*d,(i+1)*d);
    const weights=softmax(keys.map(k=>dot(split(q),split(k))/Math.sqrt(d)));
    attention.push(weights);
    for(let j=i*d;j<(i+1)*d;j++)mixed.push(coeff[i]*dot(weights,values.map(v=>v[j])));
  }
  const r=add(z.at(-1),project(mixed,p.out));
  const hidden=add(project(norm(r),p.ff1),p.b1).map(v=>Math.max(v,0));
  const logit=dot(add(add(r,project(hidden,p.ff2)),p.b2),p.cls)+p.bias[0];
  const score=1/(1+Math.exp(-logit));
  return {score,threshold:bundle.threshold,flag:score>=bundle.threshold,coeff,attention};
}
export function attend(rows){
  const tokens=tokenize(rows);
  return tokens?.length>=2?infer(tokens):null;
}

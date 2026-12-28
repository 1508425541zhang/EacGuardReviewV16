import {spawn} from 'node:child_process';
import {isAbsolute,dirname} from 'node:path';
import {fileURLToPath} from 'node:url';

const script=fileURLToPath(new URL('./labv9_worker.py',import.meta.url));
const index=(v,n)=>Number.isInteger(v) && v>=0 && v<n;
const triple=(a,p)=>Array.isArray(a) && a.length===3 && a.every(p);
export function parsePrediction(row,n) {
  const valid=v=>v===-1 || index(v,n);
  if (!row || !valid(row.direct) || !valid(row.verified) ||
      (row.verified!==-1 && row.verified!==row.direct) ||
      !triple(row.roots,v=>v===6 || index(v,n)) ||
      !triple(row.scores,v=>Number.isFinite(v) && v>=0 && v<=1.0001))
    throw new Error('invalid_model_result');
  return {direct:row.direct,verified:row.verified,roots:row.roots,scores:row.scores.map(x=>Math.min(1,x))};
}

// One warm worker, one active inference, no queue of retained player graphs.
// A slow model must never stall the legacy telemetry handler.
export class LabBridge {
  #worker=null;
  #pending=null;
  #warmTimer=null;
  #seq=0;
  #state='disabled';
  #retryAt=0;
  #config;
  #stats={predictions:0,failures:0,busy:0};
  constructor(env=process.env) {
    const {EG_LABV9_PYTHON:python,EG_LABV9_ROOT:root,EG_LABV9_DEPS:deps}=env;
    if (!python && !root && !deps) return;
    if (!python || !root || ![python,root,...(deps ? [deps] : [])].every(p=>isAbsolute(p))) {
      this.#state='invalid_config';
      return;
    }
    this.#config={python,root,deps};
    this.#state='idle';
  }

  status() {
    return {enabled:!!this.#config,state:this.#state,model:'LabV9-m01',depth:16,threshold:0.98,
      enforce:false,...this.#stats};
  }

  #finish(value) {
    const job=this.#pending;
    if (!job) return;
    this.#pending=null;
    clearTimeout(job.timer);
    job.resolve(value);
  }

  #stop(reason) {
    clearTimeout(this.#warmTimer);
    this.#warmTimer=null;
    const p=this.#worker;
    this.#worker=null;
    if (p) p.kill();
    if (reason!=='closed') {
      this.#stats.failures++;
      this.#retryAt=Date.now()+30000;
    }
    this.#state=reason;
    this.#finish({status:reason});
  }

  close() { this.#stop('closed'); }

  // Preload real weights without submitting a fake observation. If a graph
  // arrives during startup it occupies the existing single inference slot.
  warm() {
    if (!this.#config || this.#worker || this.#state==='closed' || Date.now()<this.#retryAt) return;
    try {
      this.#warmTimer=setTimeout(()=>this.#stop('timeout'),60000);
      this.#start();
    } catch { this.#stop('unavailable'); }
  }

  #start() {
    const {python,root,deps}=this.#config;
    const env={};
    for (const name of ['SystemRoot','WINDIR','TMP','TEMP','LOCALAPPDATA','USERPROFILE'])
      if (process.env[name]) env[name]=process.env[name];
    const child=spawn(python,['-I','-B','-u',script,'--root',root,...(deps ? ['--deps',deps] : [])],
      {cwd:dirname(script),env,windowsHide:true,shell:false,stdio:['pipe','pipe','ignore']});
    this.#worker=child;
    this.#state='loading';
    const fail=()=>{ if (child===this.#worker) this.#stop('unavailable'); };
    child.on('error',fail);
    child.on('exit',fail);
    child.stdin.on('error',fail);
    child.stdout.on('error',fail);
    let buffer='';
    child.stdout.setEncoding('utf8');
    child.stdout.on('data',chunk=>{
      if (child!==this.#worker) return;
      buffer+=chunk;
      if (buffer.length>2048) return fail();
      if (!buffer.includes('\n')) return;
      try {
        const row=JSON.parse(buffer);
        buffer='';
        const job=this.#pending;
        if (this.#state==='loading' && row?.ready===true) {
          clearTimeout(this.#warmTimer);
          this.#warmTimer=null;
          this.#state='ready';
          if (job) this.#send();
          return;
        }
        if (!job || this.#state!=='ready' || row?.id!==job.id) return fail();
        const prediction=parsePrediction(row,job.count);
        ++this.#stats.predictions;
        this.#finish({status:'ready',prediction});
      } catch { fail(); }
    });
  }

  #send() {
    const job=this.#pending;
    clearTimeout(job.timer);
    job.timer=setTimeout(()=>this.#stop('timeout'),15000);
    this.#worker.stdin.write(job.packet);
    job.packet=null;
  }

  async predict({layers,query,epoch_sec,domain}) {
    if (!this.#config || this.#state==='closed') return {status:this.#state};
    if (this.#pending) { ++this.#stats.busy; return {status:'busy'}; }
    if (Date.now()<this.#retryAt) return {status:'cooldown'};
    const id=++this.#seq;
    const packet=JSON.stringify({id,layers,query,epoch_sec,
      domain:domain==='range.render_hit.v1'?domain:undefined})+'\n';
    if (Buffer.byteLength(packet)>196608) return {status:'oversize'};
    return new Promise(resolve=>{
      this.#pending={id,count:layers[0].tx.length,resolve,packet,
        timer:setTimeout(()=>this.#stop('timeout'),60000)};
      try {
        if (!this.#worker) this.#start();
        else if (this.#state==='ready') this.#send();
      } catch { this.#stop('unavailable'); }
    });
  }
}

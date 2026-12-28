import {createHash,randomBytes} from 'node:crypto';
import {ModerationError} from './moderation.mjs';

const ttl=300000;
const keys=['page_size','total_pages','available_pages','commit_pages','commit_limit_pages'];
const allowed=new Set(['session_id','request_id','sent_at_ms',...keys]);
const reject=(status,code)=>{throw new ModerationError(status,code);};
const uint=n=>Number.isSafeInteger(n) && n>=0 && n<=2**40;

function validate(data,now) {
  const size=data.page_size;
  if (Object.keys(data).length!==allowed.size || Object.keys(data).some(k=>!allowed.has(k)) ||
      typeof data.request_id!=='string' || !/^[a-f0-9]{32}$/.test(data.request_id) ||
      !Number.isSafeInteger(data.sent_at_ms) || Math.abs(now-data.sent_at_ms)>ttl ||
      !keys.every(k=>uint(data[k])) || size<4096 || size>65536 || (size & (size-1))!==0 ||
      !data.total_pages || data.available_pages>data.total_pages || !data.commit_limit_pages ||
      data.commit_pages>data.commit_limit_pages) reject(400,'invalid_page_metrics');
}

// One current sample per live session. Retain only the typed counters and
// bounded replay metadata. No sample is restored after session teardown.
export class LiveMetrics {
  #samples=new Map();
  #latest=new Map();

  #scrub(session,now,force=false) {
    const entry=this.#samples.get(session);
    if (!entry) return;
    if (force || entry.until<=now) entry.metrics=null;
    for (const [id,item] of entry.retries) {
      if (force) item.deleted=true;
      if (item.until<=now) entry.retries.delete(id);
    }
    if (!entry.metrics && !entry.retries.size) this.#samples.delete(session);
  }

  submit(session,data,now) {
    if (session.session_id!==data.session_id) reject(403,'session_forbidden');
    validate(data,now);
    this.#scrub(session,now);
    const row=this.#samples.get(session) ?? {metrics:null,retries:new Map(),until:0,watermark:0};
    const digest=createHash('sha256').update(JSON.stringify(keys.map(k=>data[k]))).digest('hex');
    const receipt=row.retries.get(data.request_id);
    if (receipt) {
      if (receipt.deleted) reject(410,'sample_deleted');
      if (receipt.digest!==digest) reject(409,'request_content_conflict');
      return {ok:true,duplicate:true,request_id:data.request_id,expires_at_ms:receipt.expires};
    }
    if (data.sent_at_ms<row.watermark) reject(409,'out_of_order_sample');
    if (row.retries.size>=128 || (!this.#samples.has(session) && this.#samples.size>=1024))
      reject(429,'metrics_capacity');
    row.watermark=data.sent_at_ms;
    row.until=now+ttl;
    row.metrics={sampled_at_ms:data.sent_at_ms};
    for (const key of keys) row.metrics[key]=data[key];
    row.retries.set(data.request_id,{until:now+2*ttl+1,expires:row.until,digest,deleted:false});
    this.#samples.set(session,row);
    return {ok:true,duplicate:false,request_id:data.request_id,expires_at_ms:row.until};
  }

  get(session,now) {
    this.#scrub(session,now);
    return this.#samples.get(session)?.metrics??null;
  }

  remove(session,now) {
    this.#scrub(session,now,true);
    const last=this.#latest.get(session.player_id);
    if (last?.session===session) this.#forgetMemory(last);
  }

  #forgetMemory(row) {
    row.context.memory=null;
    row.context.quality.memory_status='missing';
    row.context.quality.memory_age_ms=null;
  }

  end(session) {
    this.#samples.delete(session);
    if (this.#latest.get(session.player_id)?.session===session) this.#latest.delete(session.player_id);
    if (session.contextKey) session.contextKey.fill(0);
    delete session.contextKey;
  }

  inputs(session,now) {
    const last=this.context(session.player_id,now);
    session.contextKey ??= randomBytes(32);
    return {metrics:this.get(session,now),sessionKey:session.contextKey,now,
      previous:this.#latest.get(session.player_id)?.session===session ? last : null};
  }

  save(session,context,now) {
    this.#latest.delete(session.player_id);
    if (this.#latest.size>=1024) this.#latest.delete(this.#latest.keys().next().value);
    this.#latest.set(session.player_id,{session,context,until:now+ttl,
      memoryUntil:this.#samples.get(session)?.until??0});
  }

  context(player,now) {
    const row=this.#latest.get(player);
    if (!row) return null;
    if (row.until<=now || row.session.ended || row.session.expires_at_ms<=now) {
      this.#latest.delete(player);
      return null;
    }
    if (row.context.memory && row.memoryUntil<=now) this.#forgetMemory(row);
    return row.context;
  }

  prune(now) {
    for (const session of this.#samples.keys()) {
      if (session.ended || session.expires_at_ms<=now) this.end(session);
      else this.#scrub(session,now);
    }
    for (const id of this.#latest.keys()) this.context(id,now);
  }
}

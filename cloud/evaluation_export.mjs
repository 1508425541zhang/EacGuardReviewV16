// Optional local research export. Session ownership and accepted input batches
// are checked by the service before this point. Never receive request bodies.
import fs from 'node:fs';
import path from 'node:path';
import {createHmac,randomBytes} from 'node:crypto';
import {windowCount} from './play_analysis.mjs';
import {makeEvaluationRow} from './eval_features.mjs';

const maxRows=100000, maxBytes=64*1024*1024, perSubject=5;
const domain='eacguard.eval.v1\0subject\0';

function localDestination(file) {
  if (typeof file!=='string' || !path.isAbsolute(file) || !/\.jsonl$/i.test(file) ||
      /^[\\/]{2}/.test(file) || /[\x00-\x1f]/.test(file) ||
      file.split(/[\\/]/).some(s=>s==='..' || s==='.')) return false;
  if (process.platform==='win32' &&
      (!/^[a-z]:[\\/]/i.test(file) || file.slice(2).includes(':') ||
       file.slice(3).split(/[\\/]/).some(s=>/[. ]$/.test(s) ||
         /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])(?:\.|$)/i.test(s)))) return false;
  let parent=path.dirname(file);
  for (;;) {
    // Refuse directory links, including Windows junctions. The containing
    // directory must already exist and be controlled by the service account.
    if (!fs.lstatSync(parent).isDirectory()) return false;
    const next=path.dirname(parent);
    if (next===parent) return true;
    parent=next;
  }
}

export class EvaluationExport {
  #fd=null;
  #key;
  #state='disabled';
  #written=0;
  #bytes=0;
  #failures=0;
  #used=new WeakMap();
  #counts=new Map();

  constructor(env=process.env) {
    const file=env.EG_CLOUD_EVAL_FILE;
    const hex=env.EG_CLOUD_EVAL_KEY;
    if (file===undefined && hex===undefined) return;
    try {
      if (typeof hex!=='string' || !/^[a-f0-9]{64}$/i.test(hex) || !localDestination(file))
        throw new Error();
      this.#fd=fs.openSync(file,'wx',0o600);
      const info=fs.fstatSync(this.#fd);
      if (!info.isFile() || info.nlink!==1 || info.size!==0) throw new Error();
      this.#key=Buffer.from(hex,'hex');
      this.#state='active';
    } catch {
      this.close();
      throw new Error('Evaluation export requires a fresh absolute local JSONL path and a 64-hex study key');
    }
  }

  status() {
    return {enabled:this.#state==='active',state:this.#state,written:this.#written,
      bytes:this.#bytes,failures:this.#failures,max_rows:maxRows,max_per_subject:perSubject};
  }

  #halt(state) {
    const fd=this.#fd;
    this.#fd=null;
    this.#state=state;
    this.#key?.fill(0);
    this.#key=undefined;
    this.#counts.clear();
    this.#used=new WeakMap();
    if (fd!==null) {
      try { fs.closeSync(fd); }
      catch { this.#failures++; this.#state='failed'; }
    }
  }

  close() {
    if (this.#fd!==null) this.#halt('closed');
  }

  observe(session,batches) {
    if (this.#fd===null || session?.device_id!=='range-v14-eval' || session.ended ||
        typeof session.player_id!=='string' || !session.player_id.trim() || session.player_id.length>128 ||
        !Array.isArray(batches) || batches.length!==windowCount) return false;
    const now=Date.now();
    if (session.expires_at_ms!==undefined && !(session.expires_at_ms>now)) return false;
    // advancePlay reuses batch objects when advancing a rolling window. Use
    // object identity to track overlap without retaining any time or features.
    const used=this.#used.get(session)??new WeakSet();
    if (new Set(batches).size!==windowCount) return false;
    for (const b of batches) {
      if (!b || typeof b!=='object' || used.has(b) ||
          (b.expires!==undefined && !(b.expires>now))) return false;
    }
    let subject,count,record;
    try {
      subject=createHmac('sha256',this.#key).update(domain).update(session.player_id)
        .digest('hex').slice(0,32);
      count=this.#counts.get(subject)??0;
      if (count>=perSubject) return false;
      record=makeEvaluationRow(subject,randomBytes(16).toString('hex'),batches);
      if (!record) return false;
    } catch { return false; }
    const line=Buffer.from(JSON.stringify(record)+'\n','utf8');
    if (this.#bytes+line.length>maxBytes) { this.#halt('full'); return false; }
    let offset=0;
    try {
      const info=fs.fstatSync(this.#fd);
      if (info.nlink!==1 || info.size!==this.#bytes) throw new Error();
      while (offset<line.length) {
        const n=fs.writeSync(this.#fd,line,offset,line.length-offset);
        if (n<=0) throw new Error();
        offset+=n;
      }
    } catch {
      // Discard only the bytes of this incomplete row. On external changes
      // or disk failures stop exporting, leaving the gameplay path intact.
      try {
        if (offset && fs.fstatSync(this.#fd).size===this.#bytes+offset)
          fs.ftruncateSync(this.#fd,this.#bytes);
      } catch { /* the offline reader rejects a torn final line */ }
      this.#failures++;
      this.#halt('failed');
      return false;
    } finally { line.fill(0); }
    for (const b of batches) used.add(b);
    this.#used.set(session,used);
    this.#counts.set(subject,count+1);
    this.#bytes+=line.length;
    this.#written++;
    if (this.#written>=maxRows || this.#bytes>=maxBytes) this.#halt('full');
    return true;
  }
}

import {createHash} from 'node:crypto';
import {ModerationError} from './moderation.mjs';
import {validatePlay} from './play_schema.mjs';
import {advancePlay} from './play_analysis.mjs';

const ttl=300000, maxSessions=512, maxReceipts=640;
const reject=(status,code)=>{throw new ModerationError(status,code);};
function bits(mask) {
  let n=0;
  for (;mask;mask&=mask-1) ++n;
  return n;
}

// Aggregate one batch, without storing the path or a sequence of button states.
// More than one edge of a given type in the same interval counts once.
function summaryFor(body) {
  const s={hz:25,action_count:body.action_count,frame_count:body.frames.length,
    duration_ms:body.frames.length*40,travel_units:0,moving_frames:0,wheel_units:0,
    mouse_press_edges:0,mouse_release_edges:0,mouse_active_frames:0,
    action_press_edges:0,action_release_edges:0,action_active_frames:0};
  for (const f of body.frames) {
    s.travel_units+=Math.hypot(f.dx,f.dy);
    if (f.dx || f.dy) ++s.moving_frames;
    s.wheel_units+=Math.abs(f.wheel);
    s.mouse_press_edges+=bits(f.mouse_pressed);
    s.mouse_release_edges+=bits(f.mouse_released);
    s.action_press_edges+=bits(f.actions_pressed);
    s.action_release_edges+=bits(f.actions_released);
    if (f.mouse || f.mouse_pressed || f.mouse_released) ++s.mouse_active_frames;
    if (f.actions || f.actions_pressed || f.actions_released) ++s.action_active_frames;
  }
  s.travel_units=Math.round(s.travel_units*1000)/1000;
  return Object.freeze(s);
}

function contentDigest({sequence,action_count,frames}) {
  // Ignore serialization order and refreshed transport timestamps on retry.
  const rows=frames.map(f=>[f.t,f.dx,f.dy,f.wheel,f.mouse,f.mouse_pressed,f.mouse_released,
    f.actions,f.actions_pressed,f.actions_released]);
  return createHash('sha256').update(JSON.stringify([sequence,action_count,rows])).digest('hex');
}

export class PlayInput {
  #live=new Map();
  #streams=new WeakMap();
  #owners=new WeakMap();
  #graph;
  constructor(graph) { this.#graph=graph; }

  bind(session,context) { this.#owners.set(context,session); }
  view(context,decorated,now) {
    const session=this.#owners.get(context);
    if (!session) return decorated;
    const row=this.#current(session,now);
    if (!row?.sample) return decorated;
    const graph=this.#graph?.(session,now);
    return {...decorated,play_input:row.sample.summary,...(graph?{range_lab:graph}:{}),
      ...(row.range?.sequence===row.sample.sequence && row.range.until>now ? {range:row.range.summary} : {}),
      ...(row.analysis ? {play_analysis:row.analysis.view} : {})};
  }

  standalone(player,now) {
    // Without a driver report, present only the newest gameplay stream.
    // Never attach data from another session to a driver report.
    let latest;
    for (const [session,row] of this.#live) {
      if (session.player_id===player && this.#current(session,now)?.sample &&
          (!latest || latest.row.at<row.at)) latest={session,row};
    }
    if (!latest) return null;
    const context={sampled_at_ms:latest.row.at,quality:{status:'game_only'}};
    this.bind(latest.session,context);
    return this.view(context,context,now);
  }

  range(session,body,now) {
    const {request_id,sequence,shots,hits,centers,rapid_centers}=body;
    const fields=['schema','session_id','request_id','sequence','shots','hits','centers','rapid_centers'];
    if (Object.keys(body).length!==fields.length || !fields.every(k=>Object.hasOwn(body,k)) ||
        body.schema!=='eacguard.range.v1' || body.session_id!==session.session_id ||
        ![shots,hits,centers,rapid_centers].every(n=>Number.isSafeInteger(n) && n>=0) ||
        shots>1024 || hits>shots || centers>hits || rapid_centers>centers || hits>9)
      reject(400,'invalid_range');
    const row=this.#current(session,now);
    if (!row?.sample || row.sample.request_id!==request_id || row.sample.sequence!==sequence ||
        row.sample.summary.frame_count!==25) reject(409,'range_batch_mismatch');
    const prev=row.range;
    const packet={shots,hits,centers,rapid_centers,expires:row.sample.expires_at_ms};
    if (prev?.sequence===sequence) {
      if (Object.keys(packet).some(k=>prev.windows.at(-1)[k]!==packet[k])) reject(409,'range_conflict');
      return {ok:true,request_id,sequence,duplicate:true};
    }
    const windows=prev && prev.sequence+1===sequence && row.analysis?.view?.window_count>1 &&
      prev.until>now ? prev.windows.slice(-5) : [];
    windows.push(packet);
    const total={shots:0,hits:0,centers:0,rapid_centers:0};
    for (const value of windows) for (const k of Object.keys(total)) total[k]+=value[k];
    const review=windows.length===6 && total.rapid_centers>=8 && total.rapid_centers*10>=total.shots*9;
    const summary=Object.freeze({...total,windows:windows.length,review,enforce:false});
    row.range={sequence,windows,summary,until:windows[0].expires};
    return {ok:true,request_id,sequence,duplicate:false};
  }

  rangeReview(session,now) {
    const row=this.#current(session,now);
    return row?.range?.until>now && row.range.sequence===row.sample?.sequence && row.range.summary.review;
  }

  analysis(session,now) {
    return this.#current(session,now)?.analysis?.view ?? null;
  }

  linkedRange(session,id,now) {
    const row=this.#current(session,now);
    return !!row?.range && row.sample?.request_id===id && row.range.sequence===row.sample.sequence;
  }
  evaluationBatches(session,now) {
    return this.#current(session,now)?.analysis?.batches ?? [];
  }

  #current(session,now) {
    if (session.ended || session.expires_at_ms<=now) {
      this.end(session);
      return;
    }
    const row=this.#live.get(session);
    if (!row) return;
    if (row.sample?.expires_at_ms<=now) row.sample=null;
    if (!row.sample || row.analysis?.until<=now) row.analysis=null;
    if (!row.sample || row.range?.until<=now) row.range=null;
    // Receipts are inserted in expiry order, with no retry extending their TTL.
    for (const [id,entry] of row.retries) {
      if (entry.until>now) break;
      row.retries.delete(id);
    }
    if (!row.retries.size && !row.sample) this.#live.delete(session);
    else return row;
  }

  submit(session,body,now) {
    validatePlay(body,now);
    if (session.session_id!==body.session_id) reject(403,'session_forbidden');
    if (session.ended || session.expires_at_ms<=now) reject(410,'session_expired');
    const row=this.#current(session,now) ?? {retries:new Map()};
    const {request_id,sequence,action_count}=body;
    const stream=this.#streams.get(session);
    const old=row.retries.get(request_id);
    const digest=contentDigest(body);
    if (old) {
      if (old.deleted) reject(410,'sample_deleted');
      if (old.digest!==digest) reject(409,'request_content_conflict');
      if (old.expires_at_ms<=now) reject(410,'sample_expired');
      return {ok:true,request_id,sequence,duplicate:true,expires_at_ms:old.expires_at_ms,
        summary:summaryFor(body)};
    }
    if (stream && stream.count!==action_count) reject(409,'action_map_changed');
    if (stream && sequence<=stream.sequence) reject(409,'out_of_order_sample');
    if (row.retries.size>=maxReceipts || (!this.#live.has(session) && this.#live.size>=maxSessions))
      reject(429,'play_input_capacity');
    const expires_at_ms=Math.min(now+ttl,session.expires_at_ms);
    const sample=Object.freeze({ok:true,request_id,sequence,duplicate:false,expires_at_ms,
      summary:summaryFor(body)});
    row.analysis=advancePlay(row.analysis,body,now,expires_at_ms);
    row.sample=sample;
    row.at=now;
    row.retries.set(request_id,{digest,expires_at_ms,until:now+ttl*2+1});
    this.#streams.set(session,{sequence,count:action_count});
    this.#live.set(session,row);
    return sample;
  }

  get(session,now) {
    const sample=this.#current(session,now)?.sample;
    if (!sample) reject(404,'play_input_missing');
    return sample;
  }

  remove(session,now) {
    const row=this.#current(session,now);
    if (!row) return;
    row.sample=null;
    row.analysis=null;
    row.range=null;
    for (const entry of row.retries.values()) {
      entry.deleted=true;
      delete entry.digest;
    }
  }

  end(session) {
    this.#live.delete(session);
    this.#streams.delete(session);
  }
  prune(now) { for (const session of this.#live.keys()) this.#current(session,now); }
}

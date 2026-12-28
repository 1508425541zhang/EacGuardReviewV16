import {createHash} from 'node:crypto';
import {familyForFinding} from './heuristic_engine.mjs';

const families=new Set(['kernel_integrity','process_memory','self_integrity',
  'kernel_execution','physical_memory','firmware_integrity']);
const requestFor=(sid,request,kind)=>createHash('sha256')
  .update(JSON.stringify(['eg14',sid,request,kind])).digest('hex').slice(0,32);
const eligible=(session,now)=>session && !session.ended && session.expires_at_ms>now;
const interval=90000, cooldown=600000;

// Automated actions live in the existing moderation store. A successful
// challenge establishes a live session, not authenticity of the sensor.
export class AutomaticResponse {
  #sessions=new WeakMap();
  #store;
  #mode;
  #players;
  #stats={rechecks:0,suspensions:0,challenges:0,failures:0,simulations:0};
  constructor(store,players,mode='active') {
    if (!['active','shadow','off'].includes(mode)) throw new Error('Invalid EG_CLOUD_RESPONSE_MODE');
    this.#store=store;
    this.#mode=mode;
    this.#players=players;
  }
  status() { return {mode:this.#mode,...this.#stats}; }
  #begin(s,now) {
    if (this.#mode==='off' || !eligible(s,now) || !this.#players.has(s.player_id)) return null;
    let row=this.#sessions.get(s);
    if (!row) { row={proof:0}; this.#sessions.set(s,row); }
    return row;
  }
  proved(s) {
    const row=this.#sessions.get(s);
    if (row) ++row.proof;
  }
  #apply(s,kind,reason,request,now) {
    const player=s.player_id;
    const staff={actor_id:'system',role:'system',operation:'auto_'+kind,player_id:player,
      outcome:'success',at_ms:now,kind,reason_code:reason};
    const body={player_id:player,reason_code:reason,kind,duration_ms:kind==='suspend'?120000:60000,
      request_id:requestFor(s.session_id,request,kind)};
    if (kind==='require_feature') body.scope='heartbeat_challenge';
    try {
      const state=this.#store.state(player,now);
      if (['suspend','ban'].includes(state.primary) || (body.scope && state.required_features.includes(body.scope))) return;
      // Human revocation or expiration cannot be undone by the next scan.
      const recent=this.#store.history(player,now);
      if (recent.some(x=>x.kind===kind && x.actor_id==='system' && x.event==='applied' &&
          now-x.at_ms<cooldown)) return;
      if (this.#mode==='shadow') {
        this.#store.logStaff({...staff,outcome:'shadow'});
        ++this.#stats.simulations;
        return;
      }
      const applied=this.#store.apply(body,now,{...staff,request_id:body.request_id,
        duration_ms:body.duration_ms,scope:body.scope??null});
      if (applied.duplicate) return;
      if (kind==='suspend') ++this.#stats.suspensions;
      else ++this.#stats.challenges;
      return {kind,expires_at_ms:applied.action.expires_at_ms};
    } catch {
      // A failed transaction never authorizes blocking an online player.
      ++this.#stats.failures;
      return {kind:'unavailable'};
    }
  }
  rules(s,decision,summary,evidence,now) {
    const row=this.#begin(s,now);
    if (!row) return;
    const old=row.check;
    const strong=new Set();
    for (const f of Array.isArray(evidence.scan?.findings) ? evidence.scan.findings : []) {
      if (!Number.isInteger(f?.id) || f.severity!==3) continue;
      const family=familyForFinding(f.id);
      if (families.has(family)) strong.add(family);
    }
    const timestamp=evidence.scan?.timestamp;
    const tick=typeof timestamp==='string' && /^0x[0-9a-f]{1,16}$/i.test(timestamp) ? BigInt(timestamp) : 0n;
    const pid=evidence.status?.protected_pid;
    if (!decision.in_rollout || decision.weak_signal_only || !tick || !Number.isSafeInteger(pid) || pid<=0 ||
        evidence.status?.driver_state!==2 || pid!==evidence.scan?.target_pid ||
        !Number.isSafeInteger(evidence.status.auth_flags) || (evidence.status.auth_flags&3)!==2 ||
        evidence.status.open_count!==1 || !Number.isSafeInteger(evidence.status.client_pid) ||
        evidence.status.client_pid<=0 || evidence.status.client_pid!==pid ||
        evidence.scan.finding_count!==evidence.scan.findings?.length ||
        !['restrict','enforcement_review','ban_candidate'].includes(decision.action) ||
        summary?.reported!==true || summary.sources?.scan!=='ok' || summary.sources?.status!=='ok' ||
        summary.inconsistent?.length || !strong.size || !Number.isSafeInteger(evidence.sent_at_ms)) {
      delete row.check;
      return;
    }
    const severe=strong.size>=2 && ['ban_candidate','enforcement_review'].includes(decision.action);
    if (old && now-old.at<=interval && old.version===decision.policy_version) {
      if (now-old.at<2000 || tick<=old.tick || evidence.sent_at_ms<=old.sent ||
          row.proof===old.proof || old.id===evidence.request_id)
        return this.#mode==='active' ? {kind:'recheck'} : undefined;
      if (severe && old.severe && pid===old.pid && [...strong].filter(f=>old.strong.has(f)).length>=2) {
        delete row.check;
        return this.#apply(s,'suspend','AUTO_REPEAT_CRITICAL',evidence.request_id,now);
      }
    }
    row.check={id:evidence.request_id,at:now,proof:row.proof,strong,severe,tick,pid,
      version:decision.policy_version,sent:evidence.sent_at_ms};
    ++this.#stats.rechecks;
    return this.#mode==='active' ? {kind:'recheck'} : undefined;
  }
  // Behaviour alone can change proof requirements, never suspend an account.
  play(s,analysis,range,request,sequence,now) {
    const row=this.#begin(s,now);
    if (!row) return;
    if (!range || !analysis?.review || analysis.window_count!==6) { delete row.play; return; }
    if (!row.play || now-row.play.at>15000) {
      row.play={at:now,sequence,request};
      return;
    }
    if (sequence-row.play.sequence<6 || now-row.play.at<5000 || request===row.play.request) return;
    delete row.play;
    return this.#apply(s,'require_feature','AUTO_PLAY_PROOF',request,now);
  }
  expedite(s,request,now) {
    const row=this.#begin(s,now);
    if (!row?.play || now<row.play.at || now-row.play.at>15000) return;
    delete row.play;
    return this.#apply(s,'require_feature','AUTO_RELATION_PROOF',request,now);
  }
  clearPlay(session) { const row=this.#sessions.get(session); if (row) delete row.play; }
}

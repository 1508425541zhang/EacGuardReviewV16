import { randomBytes } from 'node:crypto';
import { ModerationDatabase } from './moderation_db.mjs';

export class ModerationError extends Error {
  constructor(status, code) {
    super(code);
    this.name = 'ModerationError';
    this.status = status;
    this.code = code;
  }
}

const playerPattern = /^[\p{L}\p{M}\p{N}\p{P}\p{S} ]{1,128}$/u;
const requestPattern = /^[a-f0-9]{32}$/;
const actionPattern = /^act_[a-f0-9]{24}$/;
const reasonPattern = /^[A-Z0-9_]{2,48}$/;
const priority = Object.freeze(['none','observe','restrict','suspend','ban']);
export const moderationCatalog = Object.freeze({
  kinds:Object.freeze(['observe','restrict','suspend','ban','require_feature']),
  restrictions:Object.freeze(['new_sessions','task_delivery','evidence_upload']),
  required_features:Object.freeze(['heartbeat_challenge','bound_session','versioned_reports']),
  duration_ms:Object.freeze({minimum:1000, maximum:2592000000}),
  player_id:playerPattern.source, request_id:requestPattern.source,
  action_id:actionPattern.source, reason_code:reasonPattern.source,
  history_per_player:100
});

function validate(condition) {
  if (!condition) throw new ModerationError(400, 'invalid_moderation');
}
function validPlayer(value) {
  validate(typeof value === 'string' && value.length<=128 && playerPattern.test(value) && value.trim().length > 0);
}
function validClock(now) {
  if (!Number.isSafeInteger(now) || now < 0) throw new RangeError('Invalid moderation clock');
}

function validateBody(body, op) {
  validate(body !== null && typeof body === 'object' &&
    (Object.getPrototypeOf(body) === Object.prototype || Object.getPrototypeOf(body) === null));
  const fields = ['player_id','request_id','reason_code'];
  if (op === 'revoke') fields.push('action_id');
  else fields.push('kind','duration_ms');
  const scoped = op === 'apply' && Object.hasOwn(body, 'scope');
  if (scoped) fields.push('scope');
  validate(Reflect.ownKeys(body).length === fields.length);
  for (const name of fields) {
    const field = Object.getOwnPropertyDescriptor(body, name);
    validate(field?.enumerable && Object.hasOwn(field, 'value'));
  }
  validPlayer(body.player_id);
  validate(typeof body.request_id === 'string' && requestPattern.test(body.request_id));
  validate(typeof body.reason_code === 'string' && reasonPattern.test(body.reason_code));
  if (op === 'revoke') {
    validate(typeof body.action_id === 'string' && actionPattern.test(body.action_id));
    return;
  }
  const {kinds, duration_ms, restrictions, required_features} = moderationCatalog;
  validate(kinds.includes(body.kind) && Number.isSafeInteger(body.duration_ms) &&
    body.duration_ms >= duration_ms.minimum && body.duration_ms <= duration_ms.maximum);
  if (body.kind === 'restrict') validate(scoped && restrictions.includes(body.scope));
  else if (body.kind === 'require_feature') validate(scoped && required_features.includes(body.scope));
  else validate(!scoped);
}

// Indexed min-heap. Removal on revoke and early replay eviction leaves no
// tombstones. Equal expiry times preserve insertion order.
class Deadlines {
  #heap = [];
  #byId = new Map();
  #sequence = 0;
  get size() { return this.#heap.length; }
  get first() { return this.#heap[0]; }
  get(id) { return this.#byId.get(id); }
  #earlier(a, b) {
    return a.until < b.until || (a.until === b.until && a.order < b.order);
  }
  #place(index, item) {
    item.index = index;
    this.#heap[index] = item;
  }
  #repair(index, item) {
    while (index > 0) {
      const parent = Math.floor((index - 1) / 2);
      if (!this.#earlier(item, this.#heap[parent])) break;
      this.#place(index, this.#heap[parent]);
      index = parent;
    }
    for (;;) {
      let child = index * 2 + 1;
      if (child >= this.size) break;
      if (child + 1 < this.size && this.#earlier(this.#heap[child + 1], this.#heap[child])) ++child;
      if (!this.#earlier(this.#heap[child], item)) break;
      this.#place(index, this.#heap[child]);
      index = child;
    }
    this.#place(index, item);
  }
  add(id, until, value) {
    const item = {id, until, value, order:this.#sequence++, index:this.size};
    this.#byId.set(id, item);
    this.#repair(item.index, item);
  }
  remove(id) {
    const item = this.#byId.get(id);
    this.#byId.delete(id);
    const last = this.#heap.pop();
    if (item !== last) this.#repair(item.index, last);
  }
}

const slot = (kind, scope) => kind + '/' + (scope ?? '');
const response = (action, duplicate) => ({ok:true, duplicate, action:{...action}});
const expiredEvent = a => ({...a,event:'expired',at_ms:a.expires_at_ms,request_id:null,actor:'system'});

function validateStoredAction(a) {
  validate(typeof a.action_id==='string' && actionPattern.test(a.action_id));
  validClock(a.created_at_ms);
  validClock(a.expires_at_ms);
  validateBody({player_id:a.player_id,kind:a.kind,reason_code:a.reason_code,request_id:'0'.repeat(32),
    duration_ms:a.expires_at_ms-a.created_at_ms,...(a.scope===null ? {} : {scope:a.scope})},'apply');
}

export class ModerationStore {
  #limit;
  #historyLimit;
  #replayLimit;
  #replayMs;
  #active = new Deadlines();
  #replays = new Deadlines();
  #players = new Map();
  #history = [];
  #cursor = 0;
  #recent = new Map();
  #database;
  #staff=new Map();
  #lastSeq=0;

  constructor({limit = 4096, historyLimit = 8192, replayLimit = 8192, replayMs = 600000, database} = {}) {
    for (const value of [limit, historyLimit, replayLimit, replayMs])
      if (!Number.isSafeInteger(value) || value < 1) throw new RangeError('Invalid moderation limits');
    this.#limit = limit;
    this.#historyLimit = historyLimit;
    this.#replayLimit = replayLimit;
    this.#replayMs = replayMs;
    if (database!==undefined) {
      this.#database = new ModerationDatabase(database,{limit,historyLimit,replayLimit,replayMs});
      try {
        const {active,history,replays}=this.#database.load();
        for (const row of this.#database.readStaff()) {
          validate(Number.isSafeInteger(row.seq) && row.seq>this.#lastSeq);
          this.#cacheStaff(row);
        }
        for (const {id,ends,data} of active) {
          validateStoredAction(data);
          validate(id===data.action_id && ends===data.expires_at_ms &&
            !this.#players.get(data.player_id)?.has(slot(data.kind,data.scope)));
          this.#activate(data);
        }
        for (const {data} of history) {
          validateStoredAction(data);
          validClock(data.at_ms);
          validate(['applied','revoked','expired'].includes(data.event) &&
            (data.event==='expired' ? data.request_id===null : requestPattern.test(data.request_id)));
          this.#index(data);
        }
        for (const {id,ends,data} of replays) {
          validateStoredAction(data.action);
          validClock(ends);
          validate(requestPattern.test(id) && ['apply','revoke'].includes(data.operation) &&
            typeof data.reason==='string' && reasonPattern.test(data.reason));
          this.#replays.add(id,ends,data);
        }
      } catch (error) {
        this.#database.close();
        throw error;
      }
    }
  }

  close() { this.#database?.close(); }

  loadReviews() { return this.#database?.loadReviews() ?? []; }

  loadLegacy(now) {
    if (!this.#database) throw new Error('Legacy ban persistence requires a moderation database');
    return this.#database.loadLegacy(now);
  }

  saveLegacy(change,now,fields) {
    const record=fields && {...fields,seq:this.#lastSeq+1};
    try { this.#database.changeLegacy(change,now,record); }
    catch { throw new ModerationError(503,'legacy_storage_unavailable'); }
    if (record) this.#cacheStaff(record);
  }

  saveReview(row,drop,fields) {
    const record=fields && {...fields,seq:this.#lastSeq+1};
    try { this.#database?.saveReview(row,drop,record); }
    catch { throw new ModerationError(503,'review_storage_unavailable'); }
    if (record) this.#cacheStaff(record);
  }

  #activate(action) {
    this.#active.add(action.action_id, action.expires_at_ms, action);
    if (!this.#players.has(action.player_id)) this.#players.set(action.player_id, new Map());
    this.#players.get(action.player_id).set(slot(action.kind,action.scope), action);
  }

  #cacheStaff(record) {
    this.#staff.set(record.seq,record);
    this.#lastSeq=record.seq;
    if (this.#staff.size>4096) this.#staff.delete(this.#staff.keys().next().value);
  }

  logStaff(fields) {
    const record={...fields,seq:this.#lastSeq+1};
    try { this.#database?.appendStaff(record); }
    catch { throw new ModerationError(503,'audit_unavailable'); }
    this.#cacheStaff(record);
  }

  staffEvents({before=Infinity,limit=100,actor_id,player_id,operation,scope}={}) {
    const rows=[];
    for (let seq=Math.min(before-1,this.#lastSeq); seq>0 && rows.length<limit; --seq) {
      const row=this.#staff.get(seq);
      if (!row) break;
      if (scope && !scope.has(row.player_id)) continue;
      if ((!actor_id || actor_id===row.actor_id) && (!operation || operation===row.operation) &&
          (!player_id || player_id===row.player_id)) rows.push({...row});
    }
    return rows;
  }

  #audit(event, action, at_ms, reason_code, request_id, staff) {
    const record = event==='expired' ? expiredEvent(action) :
      {...action,event,at_ms,reason_code,request_id,actor:'moderator'};
    const audit=staff && {...staff,seq:this.#lastSeq+1,action_id:action.action_id};
    if (audit) {
      record.actor_id=audit.actor_id;
      if (audit.proposal_id) record.proposal_id=audit.proposal_id;
      if (audit.proposer_id) record.proposer_id=audit.proposer_id;
    }
    if (this.#database && event!=='expired') {
      try { this.#database.write(record,action,this.#replays.size >= this.#replayLimit,audit); }
      catch { throw new ModerationError(503,'moderation_storage_unavailable'); }
    }
    if (audit) this.#cacheStaff(audit);
    this.#index(record);
  }

  #index(record) {
    // Retain a bounded global ring and index at most 100 recent events per player.
    const previous = this.#history[this.#cursor];
    if (previous) {
      const list = this.#recent.get(previous.player_id);
      if (list?.[0] === previous) {
        list.shift();
        if (!list.length) this.#recent.delete(previous.player_id);
      }
    }
    this.#history[this.#cursor] = record;
    this.#cursor = (this.#cursor + 1) % this.#historyLimit;
    if (!this.#recent.has(record.player_id)) this.#recent.set(record.player_id, []);
    const list = this.#recent.get(record.player_id);
    if (list.length === moderationCatalog.history_per_player) list.shift();
    list.push(record);
  }

  #end(action, event, at, reason, requestId, staff) {
    this.#audit(event, action, at, reason, requestId, staff);
    this.#active.remove(action.action_id);
    const player = this.#players.get(action.player_id);
    player.delete(slot(action.kind, action.scope));
    if (!player.size) this.#players.delete(action.player_id);
  }

  prune(now = Date.now()) {
    validClock(now);
    const before = this.#active.size;
    if (this.#database && (this.#active.first?.until<=now || this.#replays.first?.until<=now)) {
      try { this.#database.expire(now,expiredEvent); }
      catch { throw new ModerationError(503,'moderation_storage_unavailable'); }
    }
    while (this.#active.first?.until <= now) {
      const {value, until} = this.#active.first;
      this.#end(value, 'expired', until);
    }
    while (this.#replays.first?.until <= now) this.#replays.remove(this.#replays.first.id);
    return before - this.#active.size;
  }

  #replay(body, op, now) {
    const cached = this.#replays.get(body.request_id);
    if (!cached || cached.until <= now) return null;
    const {action, operation, reason} = cached.value;
    const same = operation === op && action.player_id === body.player_id && reason === body.reason_code &&
      (op === 'revoke' ? action.action_id === body.action_id :
        action.kind === body.kind && action.scope === (body.scope ?? null) &&
        action.expires_at_ms - action.created_at_ms === body.duration_ms);
    if (!same) throw new ModerationError(409, 'request_content_conflict');
    return response(action, true);
  }

  #remember(body, operation, action, now) {
    // Only the bounded idempotency index may evict early, never an active rule.
    if (this.#replays.size >= this.#replayLimit) this.#replays.remove(this.#replays.first.id);
    this.#replays.add(body.request_id, now + this.#replayMs, {operation, action, reason:body.reason_code});
    return response(action, false);
  }

  #apply(body, now, preview, staff) {
    validateBody(body, 'apply');
    validClock(now);
    validate(Number.isSafeInteger(now + body.duration_ms) && Number.isSafeInteger(now + this.#replayMs));
    // A preview must not write even expiry events or reserve a request ID.
    if (!preview) this.prune(now);
    const replay = this.#replay(body, 'apply', now);
    if (replay) return replay;
    const {player_id, kind, reason_code} = body;
    const scope = body.scope ?? null;
    const key = slot(kind, scope);
    const existing = this.#players.get(player_id)?.get(key);
    if (existing && existing.expires_at_ms > now) throw new ModerationError(409, 'action_already_active');
    if (this.#active.size >= this.#limit && this.#active.first.until > now)
      throw new ModerationError(503, 'moderation_capacity');
    const action = {action_id:null, player_id, kind, scope, reason_code,
      created_at_ms:now, expires_at_ms:now + body.duration_ms};
    if (preview) return response(action, false);
    do { action.action_id = 'act_' + randomBytes(12).toString('hex'); }
    while (this.#active.get(action.action_id));
    this.#audit('applied', action, now, reason_code, body.request_id, staff);
    this.#activate(action);
    return this.#remember(body, 'apply', action, now);
  }

  preview(body, now = Date.now()) {
    return {...this.#apply(body, now, true), preview:true};
  }

  apply(body, now = Date.now(), staff) {
    return this.#apply(body, now, false, staff);
  }

  revoke(body, now = Date.now(), staff) {
    validateBody(body, 'revoke');
    this.prune(now);
    validate(Number.isSafeInteger(now + this.#replayMs));
    const replay = this.#replay(body, 'revoke', now);
    if (replay) return replay;
    const action = this.#active.get(body.action_id)?.value;
    if (!action || action.player_id !== body.player_id) throw new ModerationError(404, 'action_not_found');
    this.#end(action, 'revoked', now, body.reason_code, body.request_id, staff);
    return this.#remember(body, 'revoke', action, now);
  }

  state(playerId, now = Date.now()) {
    validPlayer(playerId);
    this.prune(now);
    const player = this.#players.get(playerId);
    const result = {player_id:playerId, actions:[], primary:'none', restrictions:[],
      required_features:[], observing:false};
    if (!player) return result;
    for (const action of player.values()) {
      result.actions.push({...action});
      if (priority.indexOf(action.kind) > priority.indexOf(result.primary)) result.primary = action.kind;
      if (action.kind === 'observe') result.observing = true;
      if (action.kind === 'restrict') result.restrictions.push(action.scope);
      if (action.kind === 'require_feature') result.required_features.push(action.scope);
    }
    return result;
  }

  history(playerId, now = Date.now()) {
    validPlayer(playerId);
    this.prune(now);
    return (this.#recent.get(playerId) ?? []).map(record => ({...record})).reverse();
  }
}

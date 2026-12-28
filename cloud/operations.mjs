import {randomBytes,timingSafeEqual,createHash} from 'node:crypto';
import {ModerationError} from './moderation.mjs';

const roles={
  operator:['me','roles','account','queue','propose','cancel'],
  analyst:['me','roles','account','context','engine','reviews','resolve'],
  auditor:['me','roles','account','audit','queue','reviews'],
  supervisor:['me','roles','account','context','audit','queue','propose','cancel','approve','reject','revoke','engine','reviews','resolve']
};
const member=/^[a-zA-Z][a-zA-Z0-9_.-]{1,47}$/;
const id32=/^[0-9a-f]{32}$/;
const reason=/^[A-Z0-9_]{2,48}$/;
const proposalId=/^pr_[a-f0-9]{24}$/;
const requireValue=(condition,status=400,code='invalid_operation')=>{
  if (!condition) throw new ModerationError(status,code);
};
const matches=(v,re)=>typeof v==='string' && re.test(v);
const checkKeys=(obj,keys)=>Object.keys(obj).length===keys.length && keys.every(k=>Object.hasOwn(obj,k));

export function parseFlat(bytes) {
  try {
    const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    const data=JSON.parse(text);
    const count=text.replace(/"(?:[^"\\]|\\.)*"/g,'').split(':').length-1;
    if (!data || typeof data!=='object' || Array.isArray(data) || count!==Object.keys(data).length ||
        Object.values(data).some(v=>!['string','number'].includes(typeof v))) throw new Error();
    return data;
  } catch { throw new ModerationError(400,'invalid_fields'); }
}

// A staff credential has one identity and one role. Optional player scopes
// restrict both reads and writes, including queued actions and audit filters.
export function staffRegistry(raw,reserved,players) {
  let config=[];
  if (raw!==undefined) {
    try { config=JSON.parse(raw); }
    catch { throw new Error('Invalid EG_CLOUD_STAFF JSON'); }
  }
  const seen=new Set(reserved);
  const ids=new Set();
  const invalid=()=>{throw new Error('Invalid or duplicate staff identity, role, token or player scope');};
  if (!Array.isArray(config) || config.length>128) invalid();
  const actors=config.map(entry=>{
    if (!entry || typeof entry!=='object' || Array.isArray(entry) ||
        !Object.keys(entry).every(k=>['id','role','token','players'].includes(k))) invalid();
    const {id,role,token,players:scope}=entry;
    if (!matches(id,member) || /^(?:legacy\.|system$|unknown$)/i.test(id) || ids.has(id.toLowerCase()) ||
        typeof role!=='string' || !Object.hasOwn(roles,role) ||
        !matches(token,/^[\x21-\x7e]{32,256}$/) || seen.has(token)) invalid();
    if (scope!==undefined && (!Array.isArray(scope) || !scope.length || scope.length>512 ||
        !scope.every(p=>players.has(p)) || new Set(scope).size!==scope.length)) invalid();
    ids.add(id.toLowerCase());
    seen.add(token);
    return {secret:Buffer.from(token),actor:{id,role,scope:scope ? new Set(scope) : null}};
  });
  return {
    enabled:actors.length>0,
    supervisor:actors.some(a=>a.actor.role==='supervisor'),
    identify(token) {
      if (!token || token.length>256) return null;
      const probe=Buffer.from(token);
      try {
        return actors.find(({secret})=>secret.length===probe.length && timingSafeEqual(secret,probe))?.actor ?? null;
      } finally { probe.fill(0); }
    }
  };
}
const permitted=(actor,player)=>!actor.scope || actor.scope.has(player);
const brief=p=>({proposal_id:p.id,proposer_id:p.owner,created_at_ms:p.start,expires_at_ms:p.end,
  player_id:p.command.player_id,kind:p.command.kind,scope:p.command.scope??null,
  duration_ms:p.command.duration_ms,reason_code:p.command.reason_code});

function auditFilter(params) {
  const filter={};
  for (const [key,value] of params) {
    requireValue(['actor_id','operation','player_id','before','limit'].includes(key) &&
      !Object.hasOwn(filter,key) && value.length && value.length<=128);
    if (key==='before' || key==='limit') {
      requireValue(/^[1-9][0-9]{0,15}$/.test(value) && Number.isSafeInteger(+value) &&
        (key!=='limit' || +value<=100));
      filter[key]=+value;
    } else filter[key]=value;
  }
  return filter;
}

export class Operations {
  #roster; #store; #players; #context; #counts; #engine;
  #pending=new Map();
  #receipts=new Map();
  #nextUnknown=0;
  #reviews;
  constructor({roster,moderation,players,context,counts,engine,reviews}) {
    this.#reviews=reviews;
    this.#engine=engine;
    this.#roster=roster;
    this.#store=moderation;
    this.#players=players;
    this.#context=context;
    this.#counts=counts;
  }

  prune(now) {
    for (const [key,p] of this.#pending) {
      if (p.end>now) break;
      this.#store.logStaff({actor_id:'system',role:'system',operation:'expire',outcome:'expired',
        at_ms:p.end,proposal_id:key,proposer_id:p.owner,player_id:p.command.player_id});
      this.#pending.delete(key);
    }
    for (const [key,r] of this.#receipts) {
      if (r.end>now) break;
      this.#receipts.delete(key);
    }
  }

  #target(actor,player,record) {
    requireValue(typeof player==='string' && player.length && player.length<=128);
    requireValue(permitted(actor,player),403,'outside_player_scope');
    requireValue(this.#players.has(player),404,'player_not_found');
    record.player_id=player;
    return player;
  }

  async handle({operation,token,params,read,clock=Date.now}) {
    const actor=this.#roster.identify(token);
    const started=clock();
    if (!actor) {
      // Coalesce unauthenticated noise. Never put a credential or its hash in the log.
      if (this.#roster.enabled && started>=this.#nextUnknown) {
        this.#nextUnknown=started+10000;
        this.#store.logStaff({actor_id:'unknown',role:'unknown',at_ms:started,operation,outcome:'denied'});
      }
      throw new ModerationError(token ? 403 : 401,'staff_unauthorized');
    }
    const record={actor_id:actor.id,role:actor.role,operation,at_ms:started,outcome:'success'};
    try {
      requireValue(roles[actor.role].includes(operation),403,'role_forbidden');
      if (!read) {
        this.prune(started);
        const result=this.#read(actor,operation,params,record,started);
        this.#store.logStaff(record);
        return {ok:true,...result};
      }
      requireValue(!params.size);
      const body=parseFlat(await read());
      const now=clock();
      record.at_ms=now;
      this.prune(now);
      requireValue(matches(body.request_id,id32) && (operation==='resolve'
        ? ['false_positive','needs_review'].includes(body.reason_code) : matches(body.reason_code,reason)));
      record.request_id=body.request_id;
      const key=actor.id+'/'+body.request_id;
      const signature=createHash('sha256').update(JSON.stringify([operation,
        Object.keys(body).sort().map(k=>[k,body[k]])])).digest('hex');
      const old=this.#receipts.get(key);
      if (old) {
        requireValue(old.signature===signature,409,'request_content_conflict');
        this.#store.logStaff({...old.record,at_ms:now,outcome:'duplicate'});
        return {...old.result,duplicate:true};
      }
      const result=this.#write(actor,operation,body,record,now);
      if (this.#receipts.size>=4096) this.#receipts.delete(this.#receipts.keys().next().value);
      this.#receipts.set(key,{record,signature,result,end:now+600000});
      return result;
    } catch (error) {
      const status=error instanceof ModerationError || Number.isInteger(error.status) ? error.status : 500;
      this.#store.logStaff({...record,outcome:status===403 ? 'denied' : 'failed',status});
      throw error;
    }
  }

  #read(actor,op,params,record,now) {
    if (op==='reviews') {
      requireValue(!params.size);
      return {reviews:this.#reviews.list(actor.scope,this.#players)};
    }
    if (op==='audit') {
      const filter=auditFilter(params);
      if (filter.player_id) this.#target(actor,filter.player_id,record);
      // Filter before limiting so restricted reviewers can still page through
      // their own targets without receiving global events.
      const events=this.#store.staffEvents({...filter,scope:actor.scope});
      return {events,next_before:events.at(-1)?.seq??null};
    }
    if (op==='account' || op==='context') {
      requireValue(params.size===1);
      const id=this.#target(actor,params.get('player_id'),record);
      if (op==='context') return {context:this.#context(id,now)};
      const state=this.#store.state(id,now);
      if (actor.role==='operator' || actor.role==='analyst') {
        state.actions=state.actions.map(({kind,scope,created_at_ms,expires_at_ms})=>
          ({kind,scope,created_at_ms,expires_at_ms}));
        return {state,observation:this.#counts(state)};
      }
      return {state,observation:this.#counts(state),history:this.#store.history(id,now).slice(0,20)};
    }
    requireValue(!params.size);
    if (op==='me') return {actor:{id:actor.id,role:actor.role,
      players:actor.scope ? [...actor.scope] : null,permissions:roles[actor.role]}};
    if (op==='roles') return {roles,proposal_ttl_ms:600000,requires_second_reviewer:true};
    if (op==='engine') return {engine:this.#engine()};
    if (op==='queue') return {proposals:[...this.#pending.values()].filter(p=>
      permitted(actor,p.command.player_id) && (actor.role!=='operator' || actor.id===p.owner)).map(brief)};
    throw new ModerationError(404,'not_found');
  }

  #write(actor,op,body,record,now) {
    if (op==='resolve') {
      requireValue(checkKeys(body,['case_id','player_id','version','request_id','disposition','reason_code']));
      this.#target(actor,body.player_id,record);
      return {ok:true,duplicate:false,review:this.#reviews.resolve(body,record,now)};
    }
    if (op==='propose') {
      this.#target(actor,body.player_id,record);
      requireValue(this.#pending.size<256,503,'proposal_capacity');
      const command={...body,request_id:randomBytes(16).toString('hex')};
      this.#store.preview(command,now);
      const id='pr_'+randomBytes(12).toString('hex');
      const proposal={id,owner:actor.id,command,start:now,end:now+600000};
      Object.assign(record,{proposal_id:id,reason_code:body.reason_code,kind:body.kind,
        scope:body.scope??null,duration_ms:body.duration_ms});
      this.#store.logStaff(record);
      this.#pending.set(id,proposal);
      return {ok:true,duplicate:false,proposal:brief(proposal)};
    }
    if (op==='revoke') {
      this.#target(actor,body.player_id,record);
      requireValue(matches(body.action_id,/^act_[a-f0-9]{24}$/));
      Object.assign(record,{action_id:body.action_id,reason_code:body.reason_code});
      const result=this.#store.revoke(body,now,record);
      if (result.duplicate) this.#store.logStaff({...record,outcome:'duplicate'});
      return result;
    }
    requireValue(checkKeys(body,['proposal_id','request_id','reason_code']) && matches(body.proposal_id,proposalId));
    const p=this.#pending.get(body.proposal_id);
    requireValue(p,404,'proposal_not_found');
    this.#target(actor,p.command.player_id,record);
    Object.assign(record,{proposal_id:p.id,proposer_id:p.owner,reason_code:body.reason_code,kind:p.command.kind,
      scope:p.command.scope??null,duration_ms:p.command.duration_ms});
    requireValue(op==='cancel' ? actor.id===p.owner : actor.id!==p.owner,403,'reviewer_conflict');
    let result={ok:true,duplicate:false,proposal:brief(p)};
    if (op==='approve') {
      const applied=this.#store.apply(p.command,now,record);
      result={...result,action:applied.action};
      record.action_id=applied.action.action_id;
    } else {
      requireValue(op==='reject' || op==='cancel');
      this.#store.logStaff(record);
    }
    this.#pending.delete(p.id);
    return result;
  }
}

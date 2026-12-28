// Deterministic in-memory contracts with synthetic accounts and an injected clock.
import assert from 'node:assert/strict';
import { ModerationError, ModerationStore, moderationCatalog } from '../cloud/moderation.mjs';

const start = 2_000_000_000_000;
const player = 'sample-player';
let sequence = 0;
const request = () => (++sequence).toString(16).padStart(32, '0');
const rule = (kind = 'observe', fields = {}) => ({
  player_id:player, request_id:request(), kind, duration_ms:10000, reason_code:'TEST_1', ...fields
});
const cancellation = (action, fields = {}) => ({
  player_id:action.player_id, action_id:action.action_id, request_id:request(), reason_code:'REVIEWED', ...fields
});
function rejects(fn, status = 400, code = 'invalid_moderation') {
  assert.throws(fn, err => err instanceof ModerationError && err.status === status && err.code === code);
}
const conflict = fn => rejects(fn, 409, 'request_content_conflict');
const occupied = fn => rejects(fn, 409, 'action_already_active');
const missing = fn => rejects(fn, 404, 'action_not_found');
const full = fn => rejects(fn, 503, 'moderation_capacity');

{
  const store = new ModerationStore();
  for (const key of ['limit','historyLimit','replayLimit','replayMs']) {
    for (const value of [0, -1, 1.1, NaN, Infinity, '1'])
      assert.throws(() => new ModerationStore({[key]:value}), RangeError);
  }
  assert.throws(() => moderationCatalog.restrictions.push('unsupported'), TypeError);
  const invalid = body => {
    rejects(() => store.apply(body, start));
    rejects(() => store.preview(body, start));
  };
  for (const body of [null, [], {}, 'free text', true, Object.create(rule())]) invalid(body);
  for (const key of Object.keys(rule())) {
    const body = rule();
    delete body[key];
    invalid(body);
  }
  const bad = {
    player_id:['','   ','a'.repeat(129),'\n','P\0','id\u202e',[],null,42],
    request_id:['a'.repeat(31),'a'.repeat(33),'A'.repeat(32),'g'.repeat(32),['a'.repeat(32)]],
    kind:['shutdown','BAN','',true,{},null],
    duration_ms:[0,999,2592000001,1000.5,NaN,Infinity,'1000',true],
    reason_code:['A','A'.repeat(49),'lower','A-1','A B','A\n',123,[],null]
  };
  for (const [key, values] of Object.entries(bad))
    for (const value of values) invalid(rule('observe', {[key]:value}));
  for (const kind of ['observe','suspend','ban'])
    for (const scope of ['new_sessions',null,undefined]) invalid(rule(kind, {scope}));
  for (const kind of ['restrict','require_feature']) {
    invalid(rule(kind));
    for (const scope of [null,'other',true,undefined]) invalid(rule(kind, {scope}));
  }
  invalid(rule('restrict', {scope:'bound_session'}));
  invalid(rule('require_feature', {scope:'task_delivery'}));
  invalid(rule('ban', {comment:'no free text'}));
  invalid(rule('ban', {[Symbol('extra')]:1}));
  invalid(Object.defineProperty(rule(), 'kind', {get:() => 'ban'}));
  const revoke = cancellation({player_id:player, action_id:'act_' + 'a'.repeat(24)});
  for (const key of Object.keys(revoke)) {
    const body = {...revoke};
    delete body[key];
    rejects(() => store.revoke(body, start));
  }
  for (const action_id of ['act_' + 'a'.repeat(23), 'act_' + 'A'.repeat(24), 'a'.repeat(24), 1])
    rejects(() => store.revoke({...revoke, action_id}, start));
  rejects(() => store.revoke({...revoke, scope:null}, start));
  rejects(() => store.revoke({...revoke, reason_code:'free text'}, start));
  rejects(() => store.state('', start));
  rejects(() => store.history('\t', start));
  for (const [player_id, duration_ms] of [['x',1000],['x'.repeat(128),2592000000],['测试玩家',1000]]) {
    const result = store.preview(rule('observe', {player_id, duration_ms, reason_code:'A'.repeat(48)}), start);
    assert.equal(result.action.expires_at_ms, start + duration_ms);
  }
  assert.deepEqual(store.history(player, start), []);
}
console.log('PASS V9 moderation exact fields, printable account IDs, scopes and boundary values');

{
  const store = new ModerationStore({limit:1});
  const body = rule('restrict', {scope:'new_sessions'});
  const preview = store.preview(body, start);
  assert.deepEqual(preview, {ok:true, preview:true, duplicate:false, action:{
    action_id:null, player_id:player, kind:'restrict', scope:'new_sessions',
    reason_code:body.reason_code, created_at_ms:start, expires_at_ms:start + body.duration_ms
  }});
  assert.deepEqual(store.history(player, start), []);
  assert.equal(store.state(player, start).primary, 'none');
  const applied = store.apply(body, start);
  assert.match(applied.action.action_id, /^act_[a-f0-9]{24}$/);
  assert.deepEqual(applied, {ok:true, duplicate:false,
    action:{...preview.action, action_id:applied.action.action_id}});
  const action = {...applied.action};
  applied.action.reason_code = 'CHANGED';
  const reversed = Object.fromEntries(Object.entries(body).reverse());
  assert.deepEqual(store.apply(reversed, start + 1), {ok:true, duplicate:true, action});
  assert.deepEqual(store.preview(body, start + 2), {ok:true, preview:true, duplicate:true, action});
  for (const change of [{reason_code:'DIFFERENT'},{player_id:'another'},{duration_ms:1000},{scope:'task_delivery'}]) {
    conflict(() => store.apply({...body, ...change}, start + 2));
    conflict(() => store.preview({...body, ...change}, start + 2));
  }
  const otherId = {...body, request_id:request()};
  occupied(() => store.apply(otherId, start + 2));
  occupied(() => store.preview(otherId, start + 2));
  full(() => store.apply(rule('ban'), start + 2));
  full(() => store.preview(rule('ban'), start + 2));
  assert.equal(store.preview(otherId, action.expires_at_ms).duplicate, false);
  assert.deepEqual(store.state(player, start + 3).actions, [action]);
  const revoke = cancellation(action);
  conflict(() => store.revoke({...revoke, request_id:body.request_id}, start + 3));
  missing(() => store.revoke({...revoke, player_id:'unrelated'}, start + 3));
  const revoked = store.revoke(revoke, start + 4);
  assert.deepEqual(revoked, {ok:true, duplicate:false, action});
  assert.deepEqual(store.revoke(revoke, start + 5), {...revoked, duplicate:true});
  conflict(() => store.revoke({...revoke, reason_code:'DIFFERENT'}, start + 5));
  conflict(() => store.apply({...body, request_id:revoke.request_id}, start + 5));
  missing(() => store.revoke(cancellation(action), start + 5));
  assert.equal(store.apply(body, start + 5).duplicate, true);
  assert.equal(store.state(player, start + 5).primary, 'none');
  assert.deepEqual(store.history(player, start + 5), [
    {...action, event:'revoked', at_ms:start + 4, reason_code:revoke.reason_code,
      request_id:revoke.request_id, actor:'moderator'},
    {...action, event:'applied', at_ms:start, request_id:body.request_id, actor:'moderator'}
  ]);
  store.history(player, start + 5)[0].event = 'changed';
  assert.equal(store.history(player, start + 5)[0].event, 'revoked');
  assert.equal(store.apply(otherId, start + 5).duplicate, false);
  store.state(player, start + 6).actions[0].kind = 'changed';
  assert.equal(store.state(player, start + 6).actions[0].kind, 'restrict');
}
console.log('PASS V9 moderation read-only preview, retry, conflict, capacity and revocation audit');

{
  const store = new ModerationStore();
  const apply = (kind, fields) => store.apply(rule(kind, fields), start).action;
  const state = () => store.state(player, start);
  const restrictions = ['new_sessions','task_delivery','evidence_upload'];
  const features = ['heartbeat_challenge','bound_session','versioned_reports'];
  for (const scope of features) apply('require_feature', {scope});
  assert.equal(state().primary, 'none');
  assert.deepEqual(state().required_features, features);
  assert.equal(state().observing, false);
  apply('observe');
  assert.equal(state().primary, 'observe');
  for (const scope of restrictions) apply('restrict', {scope});
  assert.equal(state().primary, 'restrict');
  assert.deepEqual(state().restrictions, restrictions);
  const suspend = apply('suspend');
  assert.equal(state().primary, 'suspend');
  const ban = apply('ban');
  assert.equal(state().primary, 'ban');
  assert.equal(state().observing, true);
  assert.equal(state().actions.length, 9);
  assert.equal(store.state('unrelated', start).primary, 'none');
  store.revoke(cancellation(ban), start);
  assert.equal(state().primary, 'suspend');
  store.revoke(cancellation(suspend), start);
  assert.equal(state().primary, 'restrict');
  assert.equal(store.prune(start + 9999), 0);
  assert.equal(store.prune(start + 10000), 7);
  assert.equal(store.prune(start + 10000), 0);
  assert.deepEqual(store.state(player, start + 10000), {
    player_id:player, actions:[], primary:'none', restrictions:[], required_features:[], observing:false
  });
  assert.equal(store.history(player, start + 10000).filter(e => e.event === 'expired').length, 7);
}
console.log('PASS V9 moderation precedence, nine coexisting rules, scoped features and expiry');

{
  const store = new ModerationStore({limit:2, replayLimit:2, historyLimit:3, replayMs:2000});
  const one = rule('ban', {duration_ms:1000});
  const two = rule('suspend');
  const three = rule('observe');
  store.apply(one, start);
  store.apply(two, start);
  assert.equal(store.apply(one, start + 1000).duplicate, true);
  assert.equal(store.state(player, start + 1000).primary, 'suspend');
  store.apply(three, start + 1000);
  assert.equal(store.apply(two, start + 1999).duplicate, true);
  occupied(() => store.apply(two, start + 2000));
  full(() => store.apply(one, start + 2000));
  assert.equal(store.state(player, start + 2000).actions.length, 2);
  assert.deepEqual(store.history(player, start + 2000).map(e => e.event), ['applied','expired','applied']);
  const limited = new ModerationStore({historyLimit:3});
  for (const player_id of [player, 'second', 'third', 'fourth'])
    limited.apply(rule('observe', {player_id}), start);
  assert.deepEqual(limited.history(player, start), []);
  assert.equal(limited.state(player, start).observing, true);
  const recent = new ModerationStore();
  for (let i = 0; i < 55; ++i) {
    const action = recent.apply(rule(), start + i).action;
    recent.revoke(cancellation(action), start + i);
  }
  const events = recent.history(player, start + 55);
  assert.equal(events.length, 100);
  assert.equal(events[0].at_ms, start + 54);
  assert.equal(events[99].at_ms, start + 5);
}
console.log('PASS V9 moderation bounded replay, history ring and latest 100 events');

{
  const count = 512;
  const store = new ModerationStore({limit:count});
  const actions = [];
  for (let i = 0; i < count; ++i) {
    const account = 'synthetic-' + i;
    const duration = 1000 + (i * 137) % 503;
    actions.push(store.apply(rule('ban', {player_id:account, duration_ms:duration}), start).action);
  }
  const revoked = new Set();
  for (let i = 0; i < count; i += 3) {
    const action = actions[(i * 111) % count];
    revoked.add(action.action_id);
    store.revoke(cancellation(action), start + 1);
  }
  const deadlines = new Map();
  for (const item of actions) if (!revoked.has(item.action_id))
    deadlines.set(item.expires_at_ms, (deadlines.get(item.expires_at_ms) ?? 0) + 1);
  for (let time = start + 999; time <= start + 1503; ++time)
    assert.equal(store.prune(time), deadlines.get(time) ?? 0);
  for (const item of actions) {
    const log = store.history(item.player_id, start + 2000);
    assert.equal(log.length, 2);
    assert.equal(log[0].event, revoked.has(item.action_id) ? 'revoked' : 'expired');
    assert.equal(log[0].at_ms, revoked.has(item.action_id) ? start + 1 : item.expires_at_ms);
    assert.equal(store.state(item.player_id, start + 2000).primary, 'none');
  }
}
console.log('PASS V9 moderation 512 accounts with out-of-order deadlines and interleaved revokes');

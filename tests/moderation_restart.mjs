// Node 24. All accounts, times and requests are synthetic. The parent never
// opens SQLite. Each phase must reconstruct its own store from the same file.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const script = fileURLToPath(import.meta.url);
const player = 'restart-test-player';
const start = 1_700_000_000_000;
const request = n => n.toString(16).padStart(32, '0');
const rule = (n, kind, duration_ms) => ({
  player_id:player, request_id:request(n), kind, duration_ms, reason_code:'TEST_RULE'
});
const ban = rule(1, 'ban', 90000);
const restriction = {...rule(2, 'restrict', 60000), scope:'task_delivery'};
const observe = rule(4, 'observe', 1000);
const undo = (n, action) => ({
  player_id:player, request_id:request(n), action_id:action.action_id, reason_code:'TEST_REVIEW'
});
const expected = (body, action_id, at) => ({
  action_id, player_id:player, kind:body.kind, scope:body.scope ?? null,
  reason_code:body.reason_code, created_at_ms:at, expires_at_ms:at + body.duration_ms
});
const event = (action, operation, at_ms, body) => ({
  ...action, event:operation, at_ms, actor:body ? 'moderator' : 'system',
  request_id:body?.request_id ?? null, reason_code:body?.reason_code ?? action.reason_code
});
const receipt = (action, duplicate = false) => ({ok:true, duplicate, action});
const scratchName = /^eg-moderation-restart-[A-Za-z0-9]{6}$/;

async function child(phase) {
  const dir = fs.realpathSync(process.cwd());
  assert.ok(scratchName.test(path.basename(dir)) && fs.realpathSync(os.tmpdir()) === dir);
  const { ModerationStore, ModerationError } = await import('../cloud/moderation.mjs');
  const options = {database:path.join(dir, 'test.sqlite'), historyLimit:4, replayLimit:5};
  const open = () => new ModerationStore(options);
  const store = open();
  const idsFile = path.join(dir, 'ids.json');
  if (phase === 'seed') {
    const apply = (body, at) => {
      const reply = store.apply(body, at);
      assert.match(reply.action.action_id, /^act_[0-9a-f]{24}$/);
      assert.deepEqual(reply, receipt(expected(body, reply.action.action_id, at)));
      return reply.action;
    };
    const b = apply(ban, start);
    const r = apply(restriction, start + 10);
    assert.deepEqual(store.revoke(undo(3, r), start + 20), receipt(r));
    const o = apply(observe, start + 30);
    // Save only the three random identifiers as an independent test oracle.
    fs.writeFileSync(idsFile, JSON.stringify([b.action_id, r.action_id, o.action_id]),
      {flag:'wx', mode:0o600});
    process.exit(0); // Deliberately skip store.close() and any further reads.
  }

  try {
    const ids = JSON.parse(fs.readFileSync(idsFile, 'utf8'));
    const b = expected(ban, ids[0], start);
    const r = expected(restriction, ids[1], start + 10);
    const o = expected(observe, ids[2], start + 30);
    const initial = [
      event(o, 'applied', start + 30, observe), event(r, 'revoked', start + 20, undo(3,r)),
      event(r, 'applied', start + 10, restriction), event(b, 'applied', start, ban)
    ];
    const expired = event(o, 'expired', o.expires_at_ms);
    const revoked = event(b, 'revoked', o.expires_at_ms + 50, undo(5,b));
    const finalHistory = [revoked, expired, ...initial.slice(0,2)];
    const retry = now => {
      assert.deepEqual(store.apply(ban, now), receipt(b, true));
      assert.deepEqual(store.apply(restriction, now), receipt(r, true));
      assert.deepEqual(store.revoke(undo(3,r), now), receipt(r, true));
      assert.deepEqual(store.apply(observe, now), receipt(o, true));
      assert.throws(() => store.apply({...ban, duration_ms:10000}, now),
        e => e instanceof ModerationError && e.status === 409 && e.code === 'request_content_conflict');
    };
    if (phase === 'recover') {
      let second;
      try { assert.throws(() => { second = open(); }); }
      finally { second?.close(); }
      const now = o.expires_at_ms - 1;
      const active = store.state(player, now);
      assert.equal(active.primary, 'ban');
      assert.equal(active.observing, true);
      assert.deepEqual(active.restrictions, []);
      assert.deepEqual(active.actions.find(a => a.kind === 'ban'), b);
      assert.deepEqual(active.actions.find(a => a.kind === 'observe'), o);
      assert.equal(active.actions.length, 2);
      retry(now);
      assert.deepEqual(store.history(player, now), initial);
      assert.equal(store.prune(o.expires_at_ms + 10), 1);
      assert.equal(store.prune(o.expires_at_ms + 20), 0);
      assert.deepEqual(store.history(player, o.expires_at_ms + 20), [expired, ...initial.slice(0,3)]);
      assert.deepEqual(store.state(player, o.expires_at_ms + 20).actions, [b]);
      assert.deepEqual(store.revoke(undo(5,b), revoked.at_ms), receipt(b));
      assert.deepEqual(store.history(player, revoked.at_ms), finalHistory);
    } else {
      assert.equal(phase, 'verify');
      const now = revoked.at_ms + 1;
      assert.deepEqual(store.history(player, now), finalHistory);
      retry(now);
      assert.deepEqual(store.revoke(undo(5,b), now), receipt(b, true));
      assert.deepEqual(store.state(player, now), {player_id:player, primary:'none',
        actions:[], restrictions:[], required_features:[], observing:false});
      assert.equal(store.prune(b.expires_at_ms + 1), 0);
      assert.deepEqual(store.history(player, b.expires_at_ms + 1), finalHistory);
      const invalid = path.join(dir, 'invalid.sqlite');
      const marker = Buffer.alloc(256, 0x5a);
      fs.writeFileSync(invalid, marker, {flag:'wx', mode:0o600});
      let unexpected;
      try { assert.throws(() => { unexpected = new ModerationStore({...options, database:invalid}); }); }
      finally { unexpected?.close(); }
      assert.deepEqual(fs.readFileSync(invalid), marker);
    }
  } finally { store.close(); }
}

function run() {
  const parent = fs.realpathSync(os.tmpdir());
  const dir = fs.mkdtempSync(path.join(parent, 'eg-moderation-restart-'));
  try {
    const env = {TEMP:dir, TMP:dir, TMPDIR:dir};
    if (process.env.SystemRoot) env.SystemRoot = process.env.SystemRoot;
    for (const phase of ['seed','recover','verify']) {
      const result = spawnSync(process.execPath, [script, phase], {
        cwd:dir, env, encoding:'utf8', windowsHide:true, timeout:30000, stdio:['ignore','ignore','pipe']
      });
      if (result.status !== 0) {
        const line = result.stderr?.match(/moderation_restart\.mjs:(\d+):/)?.[1] ?? 'unknown';
        throw new Error('Moderation restart check failed in ' + phase + ' at test line ' + line);
      }
    }
  } finally {
    assert.ok(path.dirname(dir) === parent && scratchName.test(path.basename(dir)) &&
      fs.lstatSync(dir).isDirectory() && fs.realpathSync(dir) === dir);
    for (const name of fs.readdirSync(dir)) {
      assert.ok(name === 'ids.json' || /^(test|invalid)\.sqlite(-wal|-shm|-journal|\.lock)?$/.test(name));
      const file = path.join(dir, name);
      assert.ok(fs.lstatSync(file).isFile());
      fs.unlinkSync(file);
    }
    fs.rmdirSync(dir);
  }
  console.log('PASS V9 moderation three-process recovery, durable retries, revocations and one expiry audit');
  console.log('PASS V9 moderation bounded history, exclusive ownership, invalid database rejection and cleanup');
}

if (process.argv.length === 2) run();
else await child(process.argv[2]);

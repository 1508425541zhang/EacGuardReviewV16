// Offline contract tests. No service, key files, device calls or real reports.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mock } from 'node:test';
import { DiagnosticError, diagnosticCatalog, DiagnosticStore } from '../cloud/diagnostics.mjs';

const now = 2_000_000_000_000;
const scope = 'test/one';
const other = 'test/two';
const sample = {
  schema:'eacguard.diagnostics.v1', request_id:'a'.repeat(32), sent_at_ms:now,
  groups:{
    platform:{architecture:'x64', cpu_bucket:8, ram_gib_bucket:16},
    memory:{load_percent:40, available_gib_bucket:8},
    performance:{collection_ms:12, upload_ms:5, queue_depth:0},
    reliability:{successful:2, failed:1, retries:1, last_error:0}
  }
};
const names = ['platform','memory','performance','reliability'];
const bytes = Buffer.from([1,2,3,4]);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const sha = digest(sample);
const checkError = (fn, status, code) => assert.throws(fn,
  err => err instanceof DiagnosticError && err.status === status && err.code === code);
const missing = (store, who, id, time) =>
  checkError(() => store.get(who, id, time), 404, 'diagnostic_not_found');
const store = new DiagnosticStore();
function reject(change, code = 'invalid_diagnostics') {
  const body = structuredClone(sample);
  change(body);
  checkError(() => store.put(scope, body, bytes, sha, now), 400, code);
}

assert.equal(diagnosticCatalog.schema, sample.schema);
assert.deepEqual(Object.keys(diagnosticCatalog.groups), names);
assert.throws(() => diagnosticCatalog.groups.platform.architecture.enum.push('extra'), TypeError);
for (const options of [{limit:0},{limit:1.5},{ttlMs:0},{skewMs:-1},{skewMs:Infinity}])
  assert.throws(() => new DiagnosticStore(options), RangeError);
for (const field of Object.keys(sample)) reject(r => { delete r[field]; });
for (const id of ['A'.repeat(32),'a'.repeat(31),'a'.repeat(33),'g'.repeat(32),null,123])
  reject(r => { r.request_id = id; });
for (const time of [now - 300001, now + 300001, -1, NaN, Infinity, now + 0.5, String(now)])
  reject(r => { r.sent_at_ms = time; }, 'stale_or_invalid_timestamp');
reject(r => { r.schema = 'unsupported'; });
reject(r => { r.name = 'extra'; });
reject(r => { r.groups.extra = {}; });
reject(r => { r.groups = JSON.parse('{"__proto__":{}}'); });
reject(r => { Object.setPrototypeOf(r.groups.platform, {extra:1}); });
reject(r => { Object.defineProperty(r.groups.memory, 'load_percent', {get:() => 10}); });
for (const bad of [{}, [], null, 'free text', 1]) {
  reject(r => { r.groups = bad; });
  reject(r => { r.groups.memory = bad; });
}

// Independent boundary cases also exercise partial reports with exactly one group.
function acceptField(name, field, value) {
  const group = {...sample.groups[name], [field]:value};
  const report = {...sample, groups:{[name]:group}};
  const test = new DiagnosticStore({skewMs:0});
  const saved = test.put(scope, report, bytes, digest(report), now);
  assert.deepEqual(saved.groups, [name]);
  assert.equal(test.remove(scope, saved.report_id, now), true);
}
const bounds = {
  collection_ms:3600000, upload_ms:3600000, queue_depth:1000000,
  successful:1000000, failed:1000000, retries:1000000, last_error:65535
};
const cpu = [1,2,4,8,16,32,64,128,256];
const ram = [...cpu,512,1024];
const enums = {
  architecture:['x86','x64','arm','arm64','other'], cpu_bucket:cpu, ram_gib_bucket:ram,
  available_gib_bucket:[0,...ram], load_percent:[0,10,20,30,40,50,60,70,80,90,100]
};
for (const [name, group] of Object.entries(sample.groups)) {
  reject(r => { r.groups[name].extra = 0; });
  for (const field of Object.keys(group)) {
    reject(r => { delete r.groups[name][field]; });
    const allowed = enums[field] ?? [0,bounds[field]];
    for (const value of allowed) acceptField(name, field, value);
    const invalid = [-1,0.5,true,false,null,{},[],'1','other text',Number.MAX_SAFE_INTEGER + 1];
    if (field in bounds) invalid.push(bounds[field] + 1);
    else if (field !== 'architecture') invalid.push(3, allowed.at(-1) + 1);
    if (field === 'cpu_bucket' || field === 'ram_gib_bucket') invalid.push(0);
    for (const value of invalid) reject(r => { r.groups[name][field] = value; });
  }
}
for (const invalid of [Buffer.alloc(0),new Uint8Array(4),null])
  checkError(() => store.put(scope, sample, invalid, sha, now), 400, 'invalid_diagnostics');
checkError(() => store.put(scope, sample, Buffer.alloc(16385), sha, now), 413, 'body_too_large');
checkError(() => store.put('', sample, bytes, sha, now), 400, 'invalid_diagnostics');
checkError(() => store.put(scope, sample, bytes, 'bad', now), 400, 'invalid_diagnostics');
assert.deepEqual(store.list(scope, now), []);
for (const offset of [-300000,300000]) {
  const report = {...sample, request_id:(offset<0?'e':'f').repeat(32), sent_at_ms:now + offset};
  const saved = store.put(scope, report, Buffer.alloc(16384), digest(report), now);
  assert.ok(store.remove(scope, saved.report_id, now));
}
console.log('PASS V8 diagnostics strict groups, field boundaries, clock skew and 16 KiB limit');

const input = Buffer.from(bytes);
const report = structuredClone(sample);
const first = store.put(scope, report, input, sha, now);
const id = first.report_id;
assert.match(id, /^[0-9a-f]{32}$/);
const expected = {accepted:true, duplicate:false, report_id:id, groups:names,
  received_at_ms:now, expires_at_ms:now + 900000};
assert.deepEqual(first, expected);
input.fill(0);
report.groups = {};
first.groups.length = 0;
const copy = store.get(scope, id, now);
assert.deepEqual(copy, {receipt:expected, encrypted:bytes});
assert.equal(copy.encrypted.buffer.byteLength, bytes.length);
copy.encrypted.fill(0);
copy.receipt.groups.pop();
store.list(scope, now)[0].groups.pop();
assert.deepEqual(store.get(scope, id, now), {receipt:expected, encrypted:bytes});
assert.deepEqual(store.list(scope, now), [expected]);
assert.deepEqual(store.list(other, now), []);
missing(store, other, id, now);
assert.equal(store.remove(other, id, now), false);
const retry = store.put(scope, sample, Buffer.alloc(8), sha, now + 1);
assert.deepEqual(retry, {...expected, duplicate:true});
assert.deepEqual(store.get(scope, id, now + 1).encrypted, bytes);
const changed = {...sample, sent_at_ms:now + 2};
checkError(() => store.put(scope, changed, bytes, digest(changed), now + 2), 409, 'request_content_conflict');
const isolated = store.put(other, changed, bytes, digest(changed), now + 2);
assert.notEqual(isolated.report_id, id);
checkError(() => store.put(scope, sample, bytes, sha, now + 300001), 400, 'stale_or_invalid_timestamp');
assert.deepEqual(store.list(scope, now + 899999), [expected]);
missing(store, scope, id, now + 900000);
assert.equal(store.prune(now + 900002), 1);
missing(store, other, isolated.report_id, now + 900002);
console.log('PASS V8 diagnostics isolated copies, scoped retries, conflicts and fixed expiry');

// Observe zeroing on private buffers without exposing a production debug API.
const small = new DiagnosticStore({limit:2, ttlMs:5, skewMs:10});
const wiped = [];
const originalFill = Buffer.prototype.fill;
const spy = mock.method(Buffer.prototype, 'fill', function (...args) {
  const result = originalFill.apply(this, args);
  if (this.length === bytes.length && args[0] === 0) wiped.push(this);
  return result;
});
try {
  const a = small.put(scope, sample, bytes, sha, now);
  const b = small.put(other, sample, bytes, sha, now + 1);
  assert.ok(small.put(scope, sample, bytes, sha, now + 1).duplicate);
  const next = {...sample, request_id:'b'.repeat(32)};
  const c = small.put(scope, next, bytes, digest(next), now + 2);
  missing(small, scope, a.report_id, now + 2);
  assert.equal(small.remove(other, b.report_id, now + 2), true);
  assert.equal(small.remove(other, b.report_id, now + 2), false);
  missing(small, other, b.report_id, now + 2);
  assert.equal(small.prune(now + 7), 1);
  missing(small, scope, c.report_id, now + 7);
} finally {
  spy.mock.restore();
}
assert.equal(new Set(wiped).size, 3);
assert.ok(wiped.every(buffer => buffer !== bytes && buffer.every(value => value === 0)));
assert.equal(small.put(scope, sample, bytes, sha, now + 8).duplicate, false);
checkError(()=>small.put(other,sample,bytes,sha,now+8),410,'diagnostic_removed');
const fresh={...sample,request_id:'d'.repeat(32)};
assert.equal(small.put(other, fresh, bytes, digest(fresh), now + 8).duplicate, false);
assert.equal(small.prune(now + 13), 2);
const afterWindow={...sample,sent_at_ms:now+13};
assert.equal(small.put(other,afterWindow,bytes,digest(afterWindow),now+13).duplicate,false);
console.log('PASS V8 deletion rejects old request until timestamp window ends');
const recent = new DiagnosticStore();
const receipts = [];
for (let i = 0; i < 53; ++i) {
  const body = {...sample, request_id:i.toString(16).padStart(32, '0')};
  receipts.unshift(recent.put(scope, body, bytes, digest(body), now));
}
assert.deepEqual(recent.list(scope, now), receipts.slice(0,50));
assert.equal(recent.prune(now + 900000), 53);
console.log('PASS V8 diagnostics newest 50, eviction, removal, expiry and cached buffer wiping');

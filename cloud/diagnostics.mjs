import { randomBytes, createHash } from 'node:crypto';

export class DiagnosticError extends Error {
  constructor(status, code) {
    super(code);
    this.name = 'DiagnosticError';
    this.status = status;
    this.code = code;
  }
}

function freeze(value) {
  if (value && typeof value === 'object' && !Object.isFrozen(value)) {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

const integer = (maximum, multipleOf = 1) => ({type:'integer', minimum:0, maximum, multipleOf});
const buckets = values => ({type:'integer', enum:values});
const cpu = [1,2,4,8,16,32,64,128,256];
const ram = [...cpu,512,1024];

// The catalog and validator share one set of constraints. Every field in an
// included group is mandatory. No caller-supplied text or extra fields.
export const diagnosticCatalog = freeze({
  schema:'eacguard.diagnostics.v1',
  request_id:{type:'string', pattern:'^[0-9a-f]{32}$'},
  sent_at_ms:integer(Number.MAX_SAFE_INTEGER),
  min_groups:1, max_groups:4, max_encrypted_bytes:16 * 1024,
  additional_fields:false, all_group_fields_required:true,
  groups:{
    platform:{
      architecture:{type:'string', enum:['x86','x64','arm','arm64','other']},
      cpu_bucket:buckets(cpu), ram_gib_bucket:buckets(ram)
    },
    memory:{load_percent:integer(100,10), available_gib_bucket:buckets([0,...ram])},
    performance:{collection_ms:integer(3600000), upload_ms:integer(3600000), queue_depth:integer(1000000)},
    reliability:{
      successful:integer(1000000), failed:integer(1000000), retries:integer(1000000), last_error:integer(65535)
    }
  }
});

const requestId = new RegExp(diagnosticCatalog.request_id.pattern);
const groupNames = Object.keys(diagnosticCatalog.groups);
const rootFields = ['schema','request_id','sent_at_ms','groups'];

function requireValid(condition) {
  if (!condition) throw new DiagnosticError(400, 'invalid_diagnostics');
}

function checkFields(object, keys, minimum = keys.length) {
  requireValid(object !== null && typeof object === 'object' &&
    (Object.getPrototypeOf(object) === Object.prototype || Object.getPrototypeOf(object) === null));
  const names = Reflect.ownKeys(object);
  requireValid(names.length >= minimum && names.length <= keys.length);
  for (const name of names) {
    const field = Object.getOwnPropertyDescriptor(object, name);
    requireValid(keys.includes(name) && field.enumerable && Object.hasOwn(field, 'value'));
  }
}

function conforms(value, rule) {
  if (rule.enum) return rule.enum.includes(value);
  return Number.isSafeInteger(value) && value >= rule.minimum &&
    value <= rule.maximum && value % rule.multipleOf === 0;
}

function validate(report, now, skewMs) {
  checkFields(report, rootFields);
  requireValid(report.schema === diagnosticCatalog.schema &&
    typeof report.request_id === 'string' && requestId.test(report.request_id));
  if (!conforms(report.sent_at_ms, diagnosticCatalog.sent_at_ms) ||
      Math.abs(now - report.sent_at_ms) > skewMs)
    throw new DiagnosticError(400, 'stale_or_invalid_timestamp');
  checkFields(report.groups, groupNames, diagnosticCatalog.min_groups);
  const groups = groupNames.filter(name => Object.hasOwn(report.groups, name));
  for (const name of groups) {
    const rules = diagnosticCatalog.groups[name];
    const values = report.groups[name];
    checkFields(values, Object.keys(rules));
    for (const [key, rule] of Object.entries(rules)) requireValid(conforms(values[key], rule));
  }
  return groups;
}

// Dedicated buffers prevent a returned ArrayBuffer from exposing other entries
// in Node's small-buffer pool. The caller owns the input and all returned copies.
function copyBytes(source) {
  const target = Buffer.alloc(source.length);
  target.set(source);
  return target;
}

function receipt(entry, duplicate = false) {
  return {
    accepted:true, duplicate, report_id:entry.id, groups:[...entry.groups],
    received_at_ms:entry.received, expires_at_ms:entry.expires
  };
}

// Temporarily suppress an old, already deleted request. Keep no report,
// token, report_id or individual metric values in this index.
function removalKey(scope,request) {
  return createHash('sha256').update(JSON.stringify([scope,request])).digest('hex');
}

export class DiagnosticStore {
  #limit;
  #ttl;
  #skew;
  #entries = new Map();
  #requests = new Map();
  #removed = new Map();
  #nextExpiry = Infinity;

  constructor({limit = 2048, ttlMs = 900000, skewMs = 300000} = {}) {
    if (!Number.isSafeInteger(limit) || limit < 1 || !Number.isSafeInteger(ttlMs) || ttlMs < 1 ||
        !Number.isSafeInteger(skewMs) || skewMs < 0)
      throw new RangeError('Invalid diagnostic store limits');
    this.#limit = limit;
    this.#ttl = ttlMs;
    this.#skew = skewMs;
  }

  #erase(entry) {
    entry.encrypted.fill(0);
    this.#entries.delete(entry.id);
    const index = this.#requests.get(entry.scope);
    index.delete(entry.request);
    if (!index.size) this.#requests.delete(entry.scope);
  }

  prune(now = Date.now()) {
    if (!Number.isSafeInteger(now) || now < 0) throw new RangeError('Invalid diagnostic clock');
    if (now < this.#nextExpiry) return 0;
    const before = this.#entries.size;
    this.#nextExpiry = Infinity;
    for (const [key,expires] of this.#removed) {
      if (expires<=now) this.#removed.delete(key);
      else this.#nextExpiry = Math.min(this.#nextExpiry,expires);
    }
    for (const entry of this.#entries.values()) {
      if (entry.expires <= now) this.#erase(entry);
      else this.#nextExpiry = Math.min(this.#nextExpiry, entry.expires);
    }
    return before - this.#entries.size;
  }

  put(scope, report, encryptedBuffer, plaintextSha256, now = Date.now()) {
    this.prune(now);
    requireValid(typeof scope === 'string' && scope.length > 0 &&
      Buffer.isBuffer(encryptedBuffer) && encryptedBuffer.length > 0);
    if (encryptedBuffer.length > diagnosticCatalog.max_encrypted_bytes)
      throw new DiagnosticError(413, 'body_too_large');
    requireValid(typeof plaintextSha256 === 'string' && /^[a-f0-9]{64}$/.test(plaintextSha256));
    const groups = validate(report, now, this.#skew);
    const request = report.request_id;
    if (this.#removed.has(removalKey(scope,request))) throw new DiagnosticError(410,'diagnostic_removed');
    const existing = this.#entries.get(this.#requests.get(scope)?.get(request));
    if (existing) {
      if (existing.digest !== plaintextSha256) throw new DiagnosticError(409, 'request_content_conflict');
      return receipt(existing, true);
    }
    const expires = now + this.#ttl;
    if (!Number.isSafeInteger(expires)) throw new RangeError('Invalid diagnostic expiry');
    let id;
    do { id = randomBytes(16).toString('hex'); } while (this.#entries.has(id));
    // Keep only aggregate indicators needed by the recent activity view.
    const entry = {id, scope, request, digest:plaintextSha256, encrypted:copyBytes(encryptedBuffer),
      failed:report.groups.reliability?.failed>0, retried:report.groups.reliability?.retries>0,
      queued:report.groups.performance?.queue_depth>0, groups, received:now, expires,
      retryUntil:report.sent_at_ms+this.#skew+1};
    // Retrying cannot extend the lifetime or advance the eviction order.
    if (this.#entries.size >= this.#limit) this.#erase(this.#entries.values().next().value);
    this.#entries.set(id, entry);
    if (!this.#requests.has(scope)) this.#requests.set(scope, new Map());
    this.#requests.get(scope).set(request, id);
    this.#nextExpiry = Math.min(this.#nextExpiry, expires);
    return receipt(entry);
  }

  get(scope, id, now = Date.now()) {
    this.prune(now);
    const entry = this.#entries.get(id);
    if (!entry || entry.scope !== scope) throw new DiagnosticError(404, 'diagnostic_not_found');
    return {receipt:receipt(entry), encrypted:copyBytes(entry.encrypted)};
  }

  list(scope, now = Date.now()) {
    this.prune(now);
    const index = this.#requests.get(scope);
    if (!index) return [];
    return [...index.values()].slice(-50).reverse().map(id => receipt(this.#entries.get(id)));
  }

  summary(scope, now = Date.now()) {
    const rows = this.list(scope,now);
    const counts = Object.fromEntries(groupNames.map(k => [k,0]));
    const data = {reports:rows.length, groups:counts, reports_with_failures:0,
      reports_with_retries:0, reports_with_queued_work:0};
    for (const item of rows) {
      for (const k of item.groups) ++counts[k];
      const entry=this.#entries.get(item.report_id);
      if (entry.failed) ++data.reports_with_failures;
      if (entry.retried) ++data.reports_with_retries;
      if (entry.queued) ++data.reports_with_queued_work;
    }
    return data;
  }

  lookup(scope,id,now=Date.now()) {
    this.prune(now);
    const entry=this.#entries.get(id);
    if (!entry || entry.scope!==scope) throw new DiagnosticError(404,'diagnostic_not_found');
    return receipt(entry);
  }

  remove(scope, id, now = Date.now()) {
    this.prune(now);
    const entry = this.#entries.get(id);
    if (!entry || entry.scope !== scope) return false;
    if (now<entry.retryUntil) {
      if (this.#removed.size>=this.#limit) this.#removed.delete(this.#removed.keys().next().value);
      this.#removed.set(removalKey(scope,entry.request),entry.retryUntil);
      this.#nextExpiry=Math.min(this.#nextExpiry,entry.retryUntil);
    }
    this.#erase(entry);
    return true;
  }
}

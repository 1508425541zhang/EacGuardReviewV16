import { createHmac } from 'node:crypto';
import { evaluate, familyForFinding } from './heuristic_engine.mjs';

// Preserve the scoring contract. The additional analysis is never returned
// as part of the legacy player verdict or signed receipt.
export function evaluateWithContext(evidence,policy,inRollout,summary,inputs) {
  const decision=evaluate(evidence,policy,inRollout);
  const context=inputs ? buildEngineContext({...inputs,evidence,summary,decision,policy}) : null;
  return {decision,context};
}

// Only project bounded fields. In particular, never spread an untrusted object
// into the result or use untrusted values as output property names.
const sourceNames = ['ping','status','scan','dma','hwid','capture','processes','modules',
  'target_modules','target_threads'];
const states = ['ok','empty','failed','skipped','unknown'];
const actions = ['observe','review','restrict','ban_candidate','enforcement_review'];
const conflicts = ['capabilities','secure_boot_enabled','tpm_present'];
const maxFindingId = 54;
const families = new Set(Array.from({length:maxFindingId + 1}, (_, id) => familyForFinding(id)));
const comparisons = new WeakMap();
const read = (object, key) => object && typeof object === 'object' ?
  Object.getOwnPropertyDescriptor(object, key)?.value : undefined;
const uint = (value, max = 0xffffffff) =>
  Number.isSafeInteger(value) && value >= 0 && value <= max ? value : null;
const timestamp = value => uint(value, Number.MAX_SAFE_INTEGER);
const bool = value => typeof value === 'boolean' ? value : null;
const choice = (value, choices) => choices.includes(value) ? value : null;
const rows = (list, limit) => Array.isArray(list) ?
  Array.from({length:Math.min(list.length, limit)}, (_, i) => read(list, i)) : [];

function hardwareView(evidence, measurements, sessionKey, previous) {
  const hwid = read(measurements, 'hwid');
  const dma = read(measurements, 'dma');
  const hardware = {hwid_code:null, changed:null};
  for (const key of ['secure_boot_enabled','tpm_present'])
    hardware[key] = uint(read(hwid, key), 1) ?? uint(read(dma, key), 1);
  for (const key of ['dma_protections_available','dma_protections_in_use','vbs_enabled','hvci_enabled'])
    hardware[key] = uint(read(dma, key), 1);
  for (const key of ['pcie_device_count','suspicious_pcie_count','dma_helper_count','physical_memory_handle_count'])
    hardware[key] = uint(read(dma, key));
  const value = read(read(evidence, 'hwid'), 'fingerprint');
  const keyed = (typeof sessionKey === 'string' || sessionKey instanceof Uint8Array) &&
    sessionKey.length > 0 && sessionKey.length <= 4096;
  if (!keyed || typeof value !== 'string' || !/^(?:0x)?[0-9a-f]{1,16}$/i.test(value)) return {hardware};
  // The SDK writes a 64-bit hex value. Normalize case, prefix and padding.
  const normalized = value.toLowerCase().replace(/^0x/, '').replace(/^0+/, '');
  if (!normalized) return {hardware};
  const mac = text => createHmac('sha256', sessionKey).update(text).digest('hex');
  const code = hardware.hwid_code = mac(normalized).slice(0, 24);
  // No secret or session identifier enters JSON. An unrelated or deserialized
  // context has no comparison proof and therefore cannot report a change.
  const prior = comparisons.get(previous);
  if (prior && prior.proof === mac('context/' + prior.code)) hardware.changed = prior.code !== code;
  return {hardware, comparison:{code, proof:mac('context/' + code)}};
}

function memoryView(metrics) {
  const page_size = uint(read(metrics, 'page_size'), 65536);
  if (!page_size || page_size < 4096 || (page_size & (page_size - 1))) return null;
  const memory = {page_size};
  for (const key of ['total_pages','available_pages','commit_pages','commit_limit_pages']) {
    const count = uint(read(metrics, key), 2**40);
    if (count === null) return null;
    memory[key] = count;
  }
  if (!memory.total_pages || !memory.commit_limit_pages ||
      memory.available_pages > memory.total_pages || memory.commit_pages > memory.commit_limit_pages ||
      timestamp(read(metrics, 'sampled_at_ms')) === null) return null;
  return memory;
}

function findingView(evidence) {
  const list = read(read(evidence, 'scan'), 'findings');
  const groups = new Map();
  let omitted = Array.isArray(list) ? Math.max(0, list.length - 128) : 0;
  for (const row of rows(list, 128)) {
    const id = uint(read(row, 'id'), maxFindingId);
    const severity = uint(read(row, 'severity'), 3);
    if (id === null || severity === null) { ++omitted; continue; }
    const key = id * 4 + severity;
    if (!groups.has(key)) groups.set(key, {id, severity, count:0});
    ++groups.get(key).count;
  }
  const entries = [...groups.values()].sort((a,b) => b.severity - a.severity || a.id - b.id);
  for (const row of entries.slice(64)) omitted += row.count;
  return {signals:entries.slice(0,64), omitted};
}

// Explain the actual decision. Projection limits and data quality never change
// the engine's score, threshold comparison, rollout selection or action.
function scoringView(decision, policy) {
  const matched = read(decision, 'matched');
  const strong = rows(read(decision, 'strong_families'), families.size);
  const best = new Map();
  let complete = Array.isArray(matched) && matched.length <= 132; // 128 findings + 4 DMA signals
  for (const item of rows(matched, 132)) {
    const family = read(item, 'family');
    const score = uint(read(item, 'score'));
    if (!families.has(family) || score === null) { complete = false; continue; }
    if (best.has(family) && best.get(family).score >= score) continue;
    best.set(family, {family, score, strong:strong.includes(family),
      id:uint(read(item, 'id'), maxFindingId), severity:uint(read(item, 'severity'), 3)});
  }
  const thresholds = read(policy, 'thresholds');
  const threshold = (key, fallback) => thresholds ? uint(read(thresholds, key)) : fallback;
  const cap = uint(read(policy, 'weak_signal_cap') ?? 30);
  const single = bool(read(decision, 'weak_single_signal'));
  const bonus = uint(read(decision, 'corroboration_bonus'));
  const before = complete && bonus !== null ?
    [...best.values()].reduce((sum, row) => sum + row.score, bonus) : null;
  return {
    score:uint(read(decision, 'score'), 100), action:choice(read(decision, 'action'), actions),
    policy_version:uint(read(decision, 'policy_version')), in_rollout:bool(read(decision, 'in_rollout')),
    families:[...best.values()].sort((a,b) => b.score - a.score || a.family.localeCompare(b.family)),
    thresholds:{review:threshold('review',30), restrict:threshold('restrict',55), ban:threshold('ban',95)},
    corroboration_bonus:bonus, before_caps:before,
    weak_signal_only:bool(read(decision, 'weak_signal_only')), weak_single_signal:single,
    weak_signal_cap:cap, weak_cap_applied:before === null || cap === null || single === null ?
      null : single && before > cap,
    auto_ban:read(read(policy, 'feature_flags'), 'auto_ban') === true,
    complete
  };
}

// Original integer values from the existing report. Keep this projection
// explicit even when the public summary grows. Unknown keys and strings
// cannot silently become part of the privileged context.
const numericGroups={
  ping:['version','capabilities'],
  status:['version','driver_state','auth_flags','pending_work','open_count','capabilities',
    'last_reason_code','self_check_completed','self_result_valid','self_environment_skipped',
    'self_overall_result','self_memory_state','self_physical_state','self_disk_state','self_baseline_state'],
  dma:['flags','dma_protections_available','dma_protections_in_use','vbs_enabled','hvci_enabled',
    'secure_boot_enabled','tpm_present','pcie_device_count','suspicious_pcie_count','dma_helper_count',
    'physical_memory_handle_count','dma_risk_score'],
  capture:['flags','running_count','event_count','dropped_events'],
  hwid:['mac_count','secure_boot_enabled','secure_boot_capable','tpm_present','tpm_version',
    'tpm_start_method','tpm_flags'],
  scan:['flags','finding_count']
};
const numbers=(data,keys)=>Object.fromEntries(keys.map(k=>[k,uint(read(data,k))]));
function numericView(summary) {
  const values=read(summary,'metrics');
  const raw={};
  for (const [group,keys] of Object.entries(numericGroups))
    raw[group]=numbers(read(values,group),keys);
  raw.lists={};
  for (const name of ['scan','macs','capture_running','capture_events','processes','modules',
      'target_modules','target_threads']) {
    const list=read(read(summary,'lists'),name);
    raw.lists[name]=list ? numbers(list,['count','unique','duplicates','invalid','omitted']) : null;
  }
  raw.scan_stats=numbers(read(summary,'scan_context'),['scanned_processes','scanned_modules','dma_age_ms']);
  raw.scan_stats.completion_seen=bool(read(read(summary,'scan_context'),'completion_seen'));
  raw.diagnostics=numbers(read(summary,'diagnostics'),['peak_deferred','allocation_failures',
    'omitted_findings','full_reports']);
  const n=read(read(summary,'diagnostics'),'overwritten');
  raw.diagnostics.overwritten=typeof n==='string' && /^\d{1,20}$/.test(n) &&
    BigInt(n)<=0xffffffffffffffffn ? n : null;
  return raw;
}

export function buildEngineContext({evidence, summary, decision, policy, metrics, previous, now, sessionKey} = {}) {
  const sources = {};
  const labels = read(summary, 'sources');
  for (const name of sourceNames) sources[name] = choice(read(labels, name), states) ?? 'unknown';
  const missing = sourceNames.filter(name => ['failed','unknown'].includes(sources[name]));
  const reported = read(summary, 'reported') === true;
  const values = read(summary, 'metrics');
  const reportedConflicts = rows(read(summary, 'inconsistent'), conflicts.length);
  const inconsistent = conflicts.filter(key => {
    const [a,b] = key === 'capabilities' ? ['ping','status'] : ['dma','hwid'];
    const left = uint(read(read(values, a), key));
    const right = uint(read(read(values, b), key));
    return reportedConflicts.includes(key) || (left !== null && right !== null && left !== right);
  });
  const {hardware, comparison} = hardwareView(evidence, values, sessionKey, previous);
  const memory = memoryView(metrics);
  const {signals, omitted} = findingView(evidence);
  const scoring = scoringView(decision, policy);
  const sampled_at_ms = timestamp(now);
  const memoryAt = memory && timestamp(read(metrics, 'sampled_at_ms'));
  // Confidence describes collection completeness, never attestation or guilt.
  const status = inconsistent.length ? 'inconsistent' :
    missing.length === sourceNames.length ? 'unavailable' :
    missing.length || !reported || omitted || !scoring.complete ? 'partial' : 'complete';
  const quality = {
    status, reported, missing, inconsistent, omitted_findings:omitted,
    confidence:status === 'complete' ? 'reported' : status === 'unavailable' ? 'unknown' : 'limited',
    memory_status:memory ? 'ok' : metrics == null ? 'missing' : 'invalid',
    memory_age_ms:memoryAt !== null && sampled_at_ms !== null && sampled_at_ms >= memoryAt ?
      sampled_at_ms - memoryAt : null
  };
  const context = {sampled_at_ms, hardware, memory, sources, quality, scoring, signals,raw:numericView(summary)};
  if (comparison) comparisons.set(context, comparison);
  return context;
}

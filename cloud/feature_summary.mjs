// Pure, bounded projections. Never retain names, paths, PIDs, TIDs, addresses,
// fingerprints or the text of findings in a feature summary.
import fs from 'node:fs';
export const catalog = JSON.parse(fs.readFileSync(new URL('./feature_catalog.json', import.meta.url), 'utf8'));
export const standardSchema = 'eacguard.cloud.evidence.v1';
export const compactSchema = standardSchema + '.r1';
const sourceKeys = catalog.features.flatMap(f => f.source ? [f.source] : []);
const limits = {scan:128, processes:1024, modules:2048, target_modules:64, target_threads:256,
                capture_running:8, capture_events:16, macs:8};
const fields = {
  scan:['id','severity','pid','tid','aux','address','name','detail'],
  processes:['pid','ppid','threads','handles','create_time','name'],
  modules:['base','size','name','path'], target_modules:['base','size','name','path'],
  target_threads:['tid'], capture_running:['pid','kind','timestamp','name'],
  capture_events:['pid','kind','timestamp','name']
};
const isObject = o => !!o && typeof o === 'object' && !Array.isArray(o);
const uint = n => Number.isInteger(n) && n >= 0 && n <= 0xffffffff;
const fits = (o, keys) => isObject(o) && Object.keys(o).length === keys.length &&
                          keys.every(k => Object.hasOwn(o,k));
export class CollectionError extends Error {
  constructor() { super('invalid_collection'); }
}
function requireValue(v) { if (!v) throw new CollectionError(); }

function listsOf(e) {
  return {scan:e.scan?.findings, processes:e.processes, modules:e.modules,
    target_modules:e.target?.modules, target_threads:e.target?.threads,
    capture_running:e.capture?.running, capture_events:e.capture?.events, macs:e.hwid?.mac_sha256};
}

// Called on the parsed upload only, after hashing the original bytes. Reference
// slots are counted against the same limits as full rows. Never expand chains.
export function restoreRows(e) {
  if (e.schema !== compactSchema) return 0;
  requireValue(Object.hasOwn(e,'collection'));
  let restored = 0;
  for (const [kind, rows] of Object.entries(listsOf(e))) {
    if (!Array.isArray(rows)) continue;
    requireValue(rows.length <= limits[kind]);
    const original = rows.slice();
    for (let i = 0; i < rows.length; ++i) {
      const n = original[i];
      if (typeof n !== 'number') continue;
      requireValue(uint(n) && n < i &&
        (kind === 'macs' ? typeof original[n] === 'string' : isObject(original[n])));
      rows[i] = original[n];
      ++restored;
    }
  }
  requireValue(restored > 0);
  e.schema = standardSchema;
  return restored;
}

// Expose a fixed set of useful numeric measurements, never arbitrary fields.
const metrics = {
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
const textFields = new Set(['address','name','detail','base','path','create_time','timestamp']);
function measurements(summary, e, strict) {
  for (const [source, keys] of Object.entries(metrics)) {
    const data = e[source];
    if (!isObject(data)) continue;
    const values = summary.metrics[source] = {};
    for (const key of keys) {
      if (strict) requireValue(uint(data[key]));
      if (uint(data[key])) values[key] = data[key];
    }
    const bits = source === 'status' ? values.auth_flags : values.flags;
    if (uint(bits) && catalog.flags[source]) summary.flags[source] = Object.entries(catalog.flags[source])
      .filter(([,mask]) => (bits & mask) !== 0).map(([name]) => name);
  }
}

function countRows(kind, rows, strict, histogram) {
  const max = limits[kind];
  if (!Array.isArray(rows)) return null;
  if (strict) requireValue(rows.length <= max);
  const count = Math.min(rows.length,max);
  const seen = new Set();
  let invalid = 0;
  for (let i=0; i<count; ++i) {
    const row = rows[i];
    // Fixed projection makes field order irrelevant. Do not fold updates to
    // an object by name alone, or findings by class alone.
    const values = kind === 'macs' ? [row] :
      isObject(row) ? fields[kind].map(k => row[k]) : null;
    const valid = values && values.every((v,j) =>
      kind === 'macs' || textFields.has(fields[kind][j]) ?
        typeof v === 'string' && v.length <= 1024 : uint(v)) &&
      (kind !== 'scan' || row.severity <= 3);
    if (!valid) {
      if (strict) throw new CollectionError();
      ++invalid;
      continue;
    }
    const key = JSON.stringify(values);
    const repeated = seen.has(key);
    if (!repeated) seen.add(key);
    if (kind === 'scan') {
      const id = Object.hasOwn(catalog.findings, row.id) ? row.id : 'unknown';
      const cell = histogram[id] ??= {count:0, unique:0, max_severity:0};
      ++cell.count;
      if (!repeated) ++cell.unique;
      cell.max_severity = Math.max(cell.max_severity, row.severity);
    }
  }
  return {count, unique:seen.size, duplicates:count-invalid-seen.size, invalid,
          at_limit:rows.length>=max, omitted:rows.length-count};
}

function diagnostics(rows) {
  // Parse only the driver's exact diagnostic format. Keep 64-bit values as
  // decimal strings to avoid loss of precision in JavaScript.
  for (const r of rows.slice(0,128)) {
    if (r?.id !== 0 || r.name !== 'scan diagnostics' || typeof r.detail !== 'string' ||
        r.detail.length > 192) continue;
    const m = /^overwritten=(\d{1,20}) peakDeferred=(\d{1,10}) allocationFailures=(\d{1,10}) omittedFindings=(\d{1,10}) fullReports=(\d{1,10})$/.exec(r.detail);
    if (m && BigInt(m[1]) <= 0xffffffffffffffffn && m.slice(2).every(x => uint(Number(x))))
      return {overwritten:m[1],peak_deferred:+m[2],allocation_failures:+m[3],
              omitted_findings:+m[4],full_reports:+m[5]};
  }
  return null;
}

function scanContext(e) {
  if (!Array.isArray(e.scan?.findings)) return null;
  const result = {completion_seen:false, scanned_processes:null, scanned_modules:null,
    conditions:{scan_body:null,process_snapshot:null,module_snapshot:null,
      selected_target:null,process_module_scan:null}, dma_age_ms:null};
  const time = x => typeof x==='string' && /^0x[0-9a-f]{1,16}$/i.test(x) ? BigInt(x) : 0n;
  const start = time(e.scan.timestamp), dma = time(e.dma?.last_check_time);
  if (dma>0n && start>=dma) result.dma_age_ms = Number((start-dma)/10000n);
  // The ABI contains a textual end marker, but no per-check completion bits.
  // Only infer top-level conditions for an exact, self-consistent end marker.
  for (const r of e.scan.findings.slice(0,128)) {
    if (r?.id!==0 || r.severity!==0 || r.name!=='eac_guard' ||
        typeof r.detail!=='string' || r.detail.length>192) continue;
    const m=/^scan complete: (\d{1,10}) processes, (\d{1,10}) kernel modules, target PID (\d{1,10}), flags=0x([a-fA-F0-9]{1,8})$/.exec(r.detail);
    if (!m || +m[1]>limits.processes || +m[2]>limits.modules || !uint(+m[3]) ||
        +m[3]!==e.scan.target_pid || parseInt(m[4],16)!==e.scan.flags) continue;
    result.completion_seen=true;
    result.scanned_processes=+m[1];
    result.scanned_modules=+m[2];
    const cond=result.conditions;
    cond.scan_body=true;
    cond.selected_target=e.scan.target_pid!==0;
    // Zero entries alone cannot distinguish an empty snapshot from an error.
    cond.process_snapshot=+m[1]>0 ? true : null;
    cond.module_snapshot=+m[2]>0 ? true : null;
    cond.process_module_scan=(!cond.selected_target || (e.scan.flags & catalog.flags.scan.SCAN_ALL)) ?
      cond.process_snapshot : false;
    break;
  }
  return result;
}

export function summarize(e) {
  const strict = Object.hasOwn(e,'collection');
  const labels = e.collection?.sources;
  if (strict) {
    requireValue(fits(e.collection,['version','sources']) && e.collection.version===1 &&
                 fits(labels,sourceKeys) && labels.status==='ok');
    requireValue(typeof e.options?.target_details === 'boolean' && uint(e.status?.protected_pid));
    requireValue(e.options.target_details && e.status.protected_pid !== 0 ?
      isObject(e.target) && e.target.pid === e.status.protected_pid : e.target===null);
  }
  const arrays = listsOf(e);
  const summary = {
    version:catalog.version, reported:strict, ok:0, empty:0, failed:0, skipped:0, unknown:0,
    sources:{}, lists:{}, duplicate_rows:0, finding_types:{}, capabilities:[],
    inconsistent:[], diagnostics:null, metrics:{}, flags:{}
  };
  measurements(summary, e, strict);
  for (const [kind,rows] of Object.entries(arrays)) {
    const counts = countRows(kind, rows, strict, summary.finding_types);
    if (!counts) continue;
    summary.lists[kind]=counts;
    summary.duplicate_rows+=counts.duplicates;
  }
  for (const key of sourceKeys) {
    const isTarget = key.startsWith('target_');
    const listed = Object.hasOwn(arrays,key);
    const value = listed ? arrays[key] : e[key];
    const rowCount = summary.lists[key]?.count;
    let state = 'unknown';
    if (strict) {
      if (isTarget && e.target===null) state='skipped';
      else if (key==='scan' && e.scan===null) state='failed';
      else if (listed) {
        requireValue(Array.isArray(value));
        state = rowCount ? 'ok' : (labels[key]==='failed' && key!=='scan' ? 'failed' : 'empty');
      } else {
        requireValue(value===null || isObject(value));
        state = value===null ? 'failed' : 'ok';
      }
      requireValue(labels[key]===state);
    } else {
      // A legacy empty list does not distinguish a failed query from success.
      if (listed ? rowCount > summary.lists[key]?.invalid : isObject(value)) state='ok';
      else if (isTarget && e.options?.target_details===false && e.target==null) state='skipped';
    }
    summary.sources[key] = state;
    ++summary[state];
  }
  if (strict) {
    if (e.scan) requireValue(e.scan.finding_count === arrays.scan.length);
    if (e.capture) requireValue(Array.isArray(arrays.capture_running) && Array.isArray(arrays.capture_events) &&
      e.capture.running_count===arrays.capture_running.length && e.capture.event_count===arrays.capture_events.length);
    if (e.hwid) requireValue(Array.isArray(arrays.macs) && e.hwid.mac_count===arrays.macs.length);
  }
  if (Array.isArray(arrays.scan)) summary.diagnostics = diagnostics(arrays.scan);
  summary.scan_context = scanContext(e);
  const bits = uint(e.status?.capabilities) ? e.status.capabilities : e.ping?.capabilities;
  if (uint(bits)) summary.capabilities = Object.entries(catalog.capabilities)
    .filter(([,mask]) => (bits & mask)!==0).map(([name])=>name);
  for (const [field,a,b] of [['capabilities',e.ping,e.status],
                             ['secure_boot_enabled',e.dma,e.hwid],['tpm_present',e.dma,e.hwid]]) {
    if (uint(a?.[field]) && uint(b?.[field]) && a[field]!==b[field]) summary.inconsistent.push(field);
  }
  if (uint(e.capture?.dropped_events)) summary.dropped_capture_events=e.capture.dropped_events;
  return summary;
}

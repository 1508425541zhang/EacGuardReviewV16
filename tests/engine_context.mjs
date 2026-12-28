// Offline synthetic inputs. Run the existing correlator before and after the
// projection and compare both the decision and its original inputs.
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { summarize } from '../cloud/feature_summary.mjs';
import { evaluate } from '../cloud/heuristic_engine.mjs';
import { buildEngineContext } from '../cloud/engine_context.mjs';

const now = 1_800_000_000_000;
const sessionKey = Buffer.alloc(32, 0x4b);
const secret = 'PRIVATE_TEST_MARKER';
const fingerprint = '0x11223344556677AA';
const metrics = {page_size:4096, total_pages:4096, available_pages:1024,
  commit_pages:2048, commit_limit_pages:8192, sampled_at_ms:now - 30};
const policy = {version:3, weak_signal_cap:30, corroboration_bonus:5,
  weights:{firmware_integrity:60, environment:20, physical_memory:50},
  thresholds:{review:30, restrict:55, ban:95}, feature_flags:{auto_ban:false}};
const row = (id, severity) => ({id, severity, name:secret, detail:secret + '/sample.exe',
  pid:987654321, tid:876543210, aux:765432109, address:'0xFEEDBEEF'});
function sample(findings = [row(38,1), row(38,3), row(38,3), row(17,3)]) {
  return {
    session_id:secret, request_id:secret, options:{target_details:false}, target:null,
    collection:{version:1, sources:{ping:'ok', status:'ok', scan:findings.length ? 'ok' : 'empty',
      dma:'ok', hwid:'ok', processes:'empty', modules:'empty', capture:'ok',
      target_threads:'skipped', target_modules:'skipped'}},
    ping:{version:1, capabilities:0},
    status:{version:1, driver_state:0, auth_flags:0, pending_work:0, open_count:0, capabilities:0,
      protected_pid:0, last_reason_code:0, self_check_completed:0, self_result_valid:0,
      self_environment_skipped:0, self_overall_result:0, self_memory_state:0, self_physical_state:0,
      self_disk_state:0, self_baseline_state:0},
    scan:{finding_count:findings.length, flags:0, findings},
    dma:{flags:0, dma_protections_available:1, dma_protections_in_use:1, vbs_enabled:1,
      hvci_enabled:1, secure_boot_enabled:1, tpm_present:1, pcie_device_count:2,
      suspicious_pcie_count:0, dma_helper_count:0, physical_memory_handle_count:0, dma_risk_score:0},
    hwid:{fingerprint, mac_count:1, mac_sha256:[secret], machine_guid_sha256:secret,
      secure_boot_enabled:1, secure_boot_capable:1, tpm_present:1,
      tpm_version:2, tpm_start_method:0, tpm_flags:0},
    capture:{flags:0, running_count:0, event_count:0, dropped_events:0, running:[], events:[]},
    processes:[], modules:[]
  };
}

function privateOutput(view) {
  const text = JSON.stringify(view);
  assert.deepEqual(JSON.parse(text), view);
  for (const forbidden of [secret, fingerprint, fingerprint.slice(2).toLowerCase(), '0xFEEDBEEF',
    '987654321','876543210','765432109','sample.exe',sessionKey.toString('hex'),
    '"pid"', '"tid"', '"aux"', '"address"', '"name"', '"detail"', '"fingerprint"',
    '"matched"', '"session_id"', '"request_id"', '"mac_sha256"', '"machine_guid_sha256"'])
    assert.ok(!text.includes(forbidden));
}

function project(evidence = sample(), chosen = policy, extra = {}) {
  const summary = summarize(evidence);
  const decision = evaluate(evidence, chosen, false);
  const args = {evidence, summary, decision, policy:chosen, metrics, now, sessionKey, ...extra};
  const before = structuredClone({evidence, summary, decision, chosen, metrics});
  const result = buildEngineContext(args);
  assert.deepEqual({evidence, summary, decision, chosen, metrics}, before);
  assert.deepEqual(evaluate(evidence, chosen, false), decision);
  assert.equal(result.scoring.score, decision.score);
  assert.equal(result.scoring.action, decision.action);
  assert.equal(result.scoring.in_rollout, false);
  privateOutput(result);
  return result;
}

const first = project();
assert.equal(first.sampled_at_ms, now);
assert.equal(first.quality.status, 'complete');
assert.equal(first.raw.hwid.tpm_version,2);
assert.equal(first.raw.hwid.mac_count,1);
assert.equal(first.raw.status.pending_work,0);
assert.equal(first.raw.lists.scan.count,4);
assert.equal(first.raw.scan.finding_count,4);
assert.equal(first.raw.dma.pcie_device_count,2);
assert.equal(first.quality.memory_age_ms, 30);
assert.deepEqual(first.memory, {page_size:4096, total_pages:4096, available_pages:1024,
  commit_pages:2048, commit_limit_pages:8192});
assert.equal(first.sources.target_modules, 'skipped');
assert.deepEqual(first.quality.missing, []);
assert.deepEqual(first.signals, [{id:17,severity:3,count:1},{id:38,severity:3,count:2},{id:38,severity:1,count:1}]);
assert.deepEqual(first.scoring.families, [
  {family:'firmware_integrity', score:60, strong:true, id:38, severity:3},
  {family:'environment', score:20, strong:false, id:17, severity:3}
]);
assert.equal(first.scoring.before_caps, 85);
assert.equal(first.scoring.score, 85);
assert.equal(first.scoring.action, 'restrict');
assert.deepEqual(first.scoring.thresholds, policy.thresholds);
assert.equal(first.scoring.weak_cap_applied, false);
const weak = project(sample([row(17,3)]), {...policy, weights:{environment:80}});
assert.equal(weak.scoring.weak_signal_only, true);
assert.equal(weak.scoring.weak_single_signal, true);
assert.equal(weak.scoring.before_caps, 80);
assert.equal(weak.scoring.weak_signal_cap, 30);
assert.equal(weak.scoring.weak_cap_applied, true);
assert.equal(weak.scoring.action, 'observe');
const combined = sample();
combined.dma.physical_memory_handle_count = 1;
const strong = project(combined);
assert.equal(strong.scoring.before_caps, 135);
assert.equal(strong.scoring.score, 100);
assert.equal(strong.scoring.action, 'enforcement_review');
assert.equal(strong.hardware.physical_memory_handle_count, 1);
assert.equal(project(sample([])).scoring.weak_cap_applied, false);
console.log('PASS V10 engine unchanged decisions, strongest family, weak cap, corroboration and thresholds');

const expectedCode = createHmac('sha256',sessionKey).update('11223344556677aa').digest('hex').slice(0,24);
assert.equal(first.hardware.hwid_code, expectedCode);
assert.equal(first.hardware.changed, null);
const variant = sample();
variant.hwid.fingerprint = '11223344556677aa';
const same = project(variant, policy, {previous:first, sessionKey:Buffer.from(sessionKey)});
assert.equal(same.hardware.changed, false);
variant.hwid.fingerprint = '0xABC';
const changed = project(variant, policy, {previous:same});
assert.equal(changed.hardware.changed, true);
variant.hwid.fingerprint = '000abc';
assert.equal(project(variant, policy, {previous:changed}).hardware.changed, false);
const isolated = project(sample(), policy, {previous:first, sessionKey:Buffer.alloc(32, 17)});
assert.notEqual(isolated.hardware.hwid_code, first.hardware.hwid_code);
assert.equal(isolated.hardware.changed, null);
assert.equal(project(sample(), policy, {previous:structuredClone(first)}).hardware.changed, null);
for (const bad of [null, 0, {}, '', '0x0', 'a'.repeat(17), '0xzz', secret]) {
  variant.hwid.fingerprint = bad;
  const view = project(variant, policy, {previous:first});
  assert.equal(view.hardware.hwid_code, null);
  assert.equal(view.hardware.changed, null);
}
assert.equal(project(sample(), policy, {sessionKey:null}).hardware.hwid_code, null);
console.log('PASS V10 engine session-scoped hardware code, change detection and absent comparison data');

const mismatch = sample();
mismatch.dma.tpm_present = 0;
mismatch.ping.capabilities = 1;
const inconsistent = project(mismatch);
assert.deepEqual(inconsistent.quality.inconsistent, ['capabilities','tpm_present']);
assert.equal(inconsistent.quality.status, 'inconsistent');
const sparse = project({}, policy, {metrics:null});
assert.equal(sparse.quality.status, 'unavailable');
assert.equal(sparse.quality.missing.length, 10);
assert.equal(sparse.memory, null);
for (const change of [{page_size:0},{page_size:4095},{commit_pages:8193},{available_pages:4097},
  {total_pages:-1},{sampled_at_ms:Infinity},{commit_limit_pages:secret}]) {
  const invalid = project(sample(), policy, {metrics:{...metrics,...change}});
  assert.equal(invalid.memory, null);
  assert.equal(invalid.quality.memory_status, 'invalid');
}
const many = Array.from({length:148}, (_, i) => row(i % 55, Math.floor(i / 55)));
const oversize = sample(many);
delete oversize.collection;
const bounded = project(oversize);
assert.equal(bounded.signals.length, 64);
assert.equal(bounded.quality.omitted_findings, 84);
assert.ok(bounded.signals.every(item => item.severity >= 1));
console.log('PASS V10 engine missing sources, contradictory metrics, five memory counters and 64-row bound');

const hostile = sample();
const badSummary = summarize(hostile);
badSummary.sources.scan = secret;
badSummary.inconsistent.push(secret);
badSummary.metrics.dma.dma_helper_count = {secret};
badSummary.metrics.hwid.secure_boot_enabled = secret;
badSummary.metrics.status.protected_pid = 987654321;
badSummary.lists.processes.name = secret;
hostile.scan.findings.push(row(987654321, 3), row(38, secret));
const injected = {family:secret, id:987654321, detail:secret, score:100};
const badDecision = {...evaluate(sample(), policy), action:secret, matched:[injected],
  active_families:[secret], strong_families:[secret], policy_version:secret};
const metricCopy = {...metrics, page_number:secret, raw_memory:secret};
const filtered = buildEngineContext({evidence:hostile, summary:badSummary, decision:badDecision,
  policy:{thresholds:{ban:secret}}, metrics:metricCopy, sessionKey, now});
assert.equal(filtered.sources.scan, 'unknown');
assert.equal(filtered.hardware.dma_helper_count, null);
assert.equal(filtered.raw.dma.dma_helper_count,null);
assert.equal(filtered.raw.hwid.secure_boot_enabled,null);
assert.equal(filtered.scoring.action, null);
assert.equal(filtered.scoring.complete, false);
assert.deepEqual(filtered.scoring.families, []);
assert.deepEqual(filtered.memory, first.memory);
assert.equal(filtered.quality.omitted_findings, 2);
privateOutput(filtered);
Object.defineProperty(hostile.hwid, 'fingerprint', {get:() => { throw new Error('Unexpected getter'); }});
privateOutput(buildEngineContext({evidence:hostile, now, sessionKey}));
privateOutput(buildEngineContext());
console.log('PASS V10 engine privacy allowlists, unexpected values and no raw match or process data');

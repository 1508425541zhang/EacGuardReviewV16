// Cloud-side evidence correlator for EacGuard.
import crypto from 'node:crypto';
// This is a reference implementation of the evidence-family / weak-signal /
// corroboration pattern used by modern anti-cheat engines: the client emits
// signals, the backend owns scoring and enforcement policy.

const FINDING_FAMILY = {
  1: 'process_anomaly',
  2: 'kernel_execution',
  3: 'module_provenance',
  4: 'process_anomaly',
  5: 'process_memory',
  6: 'process_memory',
  7: 'process_memory',
  8: 'kernel_integrity',
  9: 'kernel_integrity',
  10: 'kernel_integrity',
  11: 'kernel_integrity',
  12: 'kernel_integrity',
  13: 'physical_memory',
  14: 'kernel_integrity',
  15: 'kernel_integrity',
  16: 'debugger',
  17: 'environment',
  18: 'debugger',
  19: 'module_provenance',
  20: 'environment',
  21: 'self_integrity',
  22: 'physical_memory',
  23: 'kernel_execution',
  24: 'process_memory',
  25: 'module_provenance',
  26: 'module_provenance',
  27: 'kernel_integrity',
  28: 'module_provenance',
  29: 'environment',
  30: 'environment',
  31: 'platform_posture',
  32: 'platform_posture',
  33: 'capture_tool',
  34: 'capture_tool',
  35: 'platform_posture',
  36: 'pcie_hardware',
  37: 'dma_helper',
  38: 'firmware_integrity',
  39: 'environment',
  40: 'kernel_execution',
  41: 'process_anomaly',
  42: 'kernel_execution',
  43: 'kernel_execution',
  44: 'kernel_execution',
  45: 'kernel_execution',
  46: 'process_anomaly',
  47: 'environment',
  48: 'kernel_execution',
  49: 'environment',
  50: 'kernel_execution',
  51: 'kernel_execution',
  52: 'module_provenance',
  53: 'kernel_execution',
  54: 'environment'
};

const WEAK_FAMILIES = new Set([
  'platform_posture', 'pcie_hardware', 'capture_tool', 'debugger',
  'environment', 'process_anomaly'
]);

const SEVERITY_MULT = [0.1, 0.4, 0.7, 1.0];

export function familyForFinding(id) {
  return FINDING_FAMILY[id] || 'other';
}

function addEvidence(items, family, severity, id, name, detail, pid = 0) {
  if (!family) return;
  const sev = Math.max(0, Math.min(3, Number(severity) || 0));
  const multiplier = SEVERITY_MULT[sev] ?? 0.4;
  items.push({ family, severity: sev, multiplier, id: Number(id) || 0,
               name: String(name || ''), detail: String(detail || ''), pid: Number(pid) || 0 });
}

// Compute a cloud risk decision. The engine never bans on a single weak signal.
export function evaluate(evidence, policy, inRollout = true) {
  const items = [];
  const scan = evidence && evidence.scan;
  if (scan && Array.isArray(scan.findings)) {
    for (const f of scan.findings) {
      addEvidence(items, familyForFinding(f.id), f.severity, f.id,
                  f.name || '', f.detail || '', f.pid || 0);
    }
  }

  const dma = evidence && evidence.dma;
  if (dma) {
    if (!dma.dma_protections_available || !dma.dma_protections_in_use ||
        !dma.vbs_enabled || !dma.hvci_enabled) {
      const sev = (!dma.dma_protections_available || !dma.dma_protections_in_use) ? 1 : 0;
      addEvidence(items, 'platform_posture', sev, 0, 'DMA platform posture',
                  'IOMMU/VBS/HVCI posture is degraded', 0);
    }
    if (dma.suspicious_pcie_count > 0) {
      addEvidence(items, 'pcie_hardware', 2, 0, 'Suspicious PCIe endpoints',
                  'PCIe configuration-space candidate count ' + dma.suspicious_pcie_count, 0);
    }
    if (dma.dma_helper_count > 0) {
      addEvidence(items, 'dma_helper', 2, 0, 'DMA helper modules',
                  'DMA helper module count ' + dma.dma_helper_count, 0);
    }
    if (dma.physical_memory_handle_count > 0) {
      addEvidence(items, 'physical_memory', 3, 0, 'PhysicalMemory handles',
                  'PhysicalMemory handle count ' + dma.physical_memory_handle_count, 0);
    }
  }

  // Deduplicate by family + root-ish key, keeping the strongest severity.
  const dedup = new Map();
  for (const it of items) {
    const key = it.family + '|' + it.id + '|' + it.name + '|' + it.pid;
    const prev = dedup.get(key);
    if (!prev || it.severity > prev.severity) dedup.set(key, it);
  }
  const deduped = [...dedup.values()];

  // Per-family score is the strongest signal in that family, not a sum.
  const familyBest = new Map();
  for (const it of deduped) {
    const base = Number(policy.weights?.[it.family] ?? 10);
    const score = Math.round(base * it.multiplier);
    const prev = familyBest.get(it.family);
    if (!prev || score > prev.score) familyBest.set(it.family, { ...it, base, score });
  }

  const activeFamilies = [...familyBest.keys()].sort();
  const strongFamilies = activeFamilies.filter(f => !WEAK_FAMILIES.has(f));
  const matched = deduped.map(it => ({
    family: it.family, severity: it.severity, id: it.id, name: it.name,
    detail: it.detail, pid: it.pid,
    score: Math.round(Number(policy.weights?.[it.family] ?? 10) * it.multiplier)
  }));

  let score = 0;
  for (const v of familyBest.values()) score += v.score;
  const bonus = activeFamilies.length >= 2 ? Number(policy.corroboration_bonus ?? 5) : 0;
  score += bonus;
  const weakOnly = strongFamilies.length === 0;
  const weakSingle = activeFamilies.length <= 1 && weakOnly;
  if (weakSingle) score = Math.min(score, Number(policy.weak_signal_cap ?? 30));
  score = Math.min(100, Math.max(0, score));

  const thresholds = policy.thresholds || { review: 30, restrict: 55, ban: 95 };
  let action = 'observe';
  if (score >= thresholds.ban) action = 'ban_candidate';
  else if (score >= thresholds.restrict) action = 'restrict';
  else if (score >= thresholds.review) action = 'review';
  if (!policy.feature_flags?.auto_ban && action === 'ban_candidate')
    action = 'enforcement_review';
  if (weakSingle) action = 'observe';

  return {
    score,
    action,
    weak_signal_only: weakOnly,
    weak_single_signal: weakSingle,
    corroboration_bonus: bonus,
    active_families: activeFamilies,
    strong_families: strongFamilies,
    matched,
    policy_version: policy.version,
    in_rollout: !!inRollout
  };
}

export function choosePolicy(active, baseline, key) {
  const current = active || baseline;
  const base = baseline || active;
  const percent = Number(current?.rollout_percentage ?? 0);
  const owner = String(key || 'anonymous');
  const digest = crypto.createHash('sha256')
    .update(owner + ':' + String(current?.version ?? 0)).digest();
  const bucket = digest.readUInt32BE(0) % 100;
  return bucket < percent ? { policy: current, inRollout: true } : { policy: base, inRollout: false };
}

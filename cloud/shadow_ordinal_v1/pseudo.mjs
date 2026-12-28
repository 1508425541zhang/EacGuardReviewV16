// Deterministic, bounded self-training. Validation-based model selection is
// deliberately left to the caller, which owns the held-out data.
export function selfTrain(train, pool, fit, predict, initialModel) {
  const models = [];
  const rounds = [];
  const rows = train.slice();
  const seen = new Set(train.map(row => JSON.stringify(row.x)));
  let model = initialModel ?? fit(rows);
  const perClassLimit = Math.max(1, Math.floor(train.length * 0.05));
  for (let round = 1; round <= 3; round++) {
    const candidates = [[], []];
    const considered = new Set(seen);
    for (const item of pool) {
      const key = JSON.stringify(item.x);
      if (considered.has(key)) continue;
      considered.add(key);
      const p = predict(model, item.x);
      if (!Number.isFinite(p) || p < 0 || p > 1) continue;
      if (p <= 0.02) candidates[0].push({ x: item.x, y: 0, p, key });
      else if (p >= 0.98) candidates[1].push({ x: item.x, y: 1, p, key });
    }
    candidates[0].sort ( (a, b) => a.p - b.p || a.key.localeCompare(b.key, 'en'));
    candidates[1].sort ( (a, b) => b.p - a.p || a.key.localeCompare(b.key, 'en'));
    const selected = candidates.flatMap(group => group.slice(0, perClassLimit));
    for (const item of selected) {
      seen.add(item.key);
      rows.push({ x: item.x, y: item.y, w: 0.2 });
    }
    model = fit(rows);
    models.push(model);
    rounds.push({ round, candidates: candidates.map(group => group.length), added: [0, 1].map(y => selected.filter(item => item.y === y).length), perClassLimit, pseudoWeight: 0.2 });
  }
  return { models, rounds };
}

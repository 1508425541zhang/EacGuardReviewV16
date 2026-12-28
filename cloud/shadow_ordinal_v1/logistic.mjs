export function predict(model, x) {
  let z = model.bias;
  let active = 0;
  for (let i = 0; i < model.weights.length; i++) {
    z += model.weights[i] * x[i];
    if (x[i] > 0) active++;
  }
  if (active >= 2) z += model.bonus;
  return z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z));
}

export function fit(rows) {
  if (!rows.length) throw new Error('Training rows are empty');
  const n = rows[0].x.length;
  const grouped = new Map();
  for (const row of rows) {
    if (row.x.length !== n || (row.y !== 0 && row.y !== 1)) throw new Error('Invalid training row');
    const weight = row.w ?? 1;
    if (!Number.isFinite(weight) || weight < 0 || row.x.some(v => !Number.isFinite(v))) throw new Error('Invalid training weight or feature');
    const key = JSON.stringify(row.x);
    let g = grouped.get(key);
    if (!g) { g = { x: row.x, sum: 0, positive: 0, multi: row.x.filter(v => v > 0).length >= 2 ? 1 : 0 }; grouped.set(key, g); }
    g.sum += weight;
    g.positive += weight * row.y;
  }
  const data = [...grouped.values()];
  const total = data.reduce((s, g) => s + g.sum, 0);
  if (!(total > 0)) throw new Error('Total training weight must be positive');
  const positive = data.reduce((s, g) => s + g.positive, 0);
  let bias = Math.log((positive + 0.5) / (total - positive + 0.5));
  const weights = Array(n).fill(0);
  let bonus = 0;
  const lambda = 0.002;
  // Full-batch projected gradient descent on mean log loss plus L2 penalty.
  for (let iteration = 0; iteration < 1200; iteration++) {
    const grad = Array(n).fill(0);
    let gb = 0, gc = 0;
    for (const g of data) {
      let z = bias + bonus * g.multi;
      for (let i = 0; i < n; i++) z += weights[i] * g.x[i];
      const p = z >= 0 ? 1 / (1 + Math.exp(-z)) : Math.exp(z) / (1 + Math.exp(z));
      const error = (g.sum * p - g.positive) / total;
      gb += error; gc += error * g.multi;
      for (let i = 0; i < n; i++) grad[i] += error * g.x[i];
    }
    const rate = 0.8 / Math.sqrt(1 + iteration / 150);
    bias -= rate * gb;
    bonus = Math.max(0, bonus - rate * (gc + lambda * bonus));
    for (let i = 0; i < n; i++) weights[i] = Math.max(0, weights[i] - rate * (grad[i] + lambda * weights[i]));
  }
  return { weights, bias, bonus };
}

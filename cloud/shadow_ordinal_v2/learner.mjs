export function predict(model, x) {
  const out = {};
  for (const name of ['verify', 'attention', 'long']) {
    const task = model[name];
    let z = task.bias;
    for (let i = 0; i < task.weights.length; i++) z += task.weights[i] * x[i];
    out[name] = 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));
  }
  return out;
}

// Full-batch Adam minimizes weighted mean log loss and L2 regularization.
export function fit(rows, n) {
  if (!rows.length) throw Error('Empty task');
  let positive = 0, total = 0;
  for (const row of rows) { total += row.w; positive += row.w * row.y; }
  let bias = Math.log((positive + 0.5) / (total - positive + 0.5));
  const weights = Array(n).fill(0), mean = Array(n).fill(0), variance = Array(n).fill(0);
  let biasMean = 0, biasVariance = 0;
  for (let t = 1; t <= 100; t++) {
    let biasGradient = 0;
    const gradient = Array(n).fill(0);
    for (const row of rows) {
      let z = bias;
      for (let i = 0; i < n; i++) z += weights[i] * row.x[i];
      const p = 1 / (1 + Math.exp(-Math.max(-35, Math.min(35, z))));
      const error = row.w * (p - row.y) / total;
      biasGradient += error;
      for (let i = 0; i < n; i++) gradient[i] += error * row.x[i];
    }
    biasMean = 0.9 * biasMean + 0.1 * biasGradient;
    biasVariance = 0.999 * biasVariance + 0.001 * biasGradient ** 2;
    bias -= 0.06 * (biasMean / (1 - 0.9 ** t)) / (Math.sqrt(biasVariance / (1 - 0.999 ** t)) + 1e-8);
    for (let i = 0; i < n; i++) {
      gradient[i] += 0.002 * weights[i];
      mean[i] = 0.9 * mean[i] + 0.1 * gradient[i];
      variance[i] = 0.999 * variance[i] + 0.001 * gradient[i] ** 2;
      weights[i] -= 0.06 * (mean[i] / (1 - 0.9 ** t)) / (Math.sqrt(variance[i] / (1 - 0.999 ** t)) + 1e-8);
    }
  }
  return { bias, weights };
}

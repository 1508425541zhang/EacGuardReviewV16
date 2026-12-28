import { fit, predict } from './logistic.mjs';
import { selfTrain } from './pseudo.mjs';

export function trainOrdinal(train, pool) {
  if (!train.length || train.some(r => !Number.isInteger(r.y) || r.y < -1 || r.y > 5)) throw new Error('Invalid ordinal training labels');
  const tasks = Array.from({ length: 5 }, (_, i) => train.filter(r => r.y >= 0).map(r => ({ ...r, y: Number(r.y >= i + 1) })));
  tasks.push(train.map(r => ({ ...r, y: Number(r.y === -1) })));
  const results = tasks.map(rows => {
    if (!rows.length) throw new Error('Ordinal task has no training rows');
    const supervised = fit(rows);
    const trained = selfTrain(rows, pool, fit, predict, supervised);
    return { models: [supervised, ...trained.models], rounds: trained.rounds };
  });
  return {
    models: Array.from({ length: 4 }, (_, phase) => ({ levels: results.slice(0, 5).map(r => r.models[phase]), review: results[5].models[phase] })),
    stats: { levels: results.slice(0, 5).map(r => r.rounds), review: results[5].rounds }
  };
}

export function probabilities(stage, x) {
  // Pool adjacent violators projects cumulative probabilities onto the
  // non-increasing sequence, retaining information from all five models.
  const blocks = stage.levels.map(model => ({ sum: predict(model, x), count: 1 }));
  for (let i = 0; i < blocks.length - 1;) {
    if (blocks[i].sum / blocks[i].count < blocks[i + 1].sum / blocks[i + 1].count) {
      blocks[i].sum += blocks[i + 1].sum;
      blocks[i].count += blocks[i + 1].count;
      blocks.splice(i + 1, 1);
      i = Math.max(0, i - 1);
    } else i++;
  }
  return { levels: blocks.flatMap(b => Array(b.count).fill(b.sum / b.count)), review: predict(stage.review, x) };
}

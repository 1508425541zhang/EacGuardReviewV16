// The caller checks separate evaluation consent before constructing a row.
// Only model inputs survive. No button identities, event times or movement vectors.
import {featureOrder,patternNames,patternStatistics,windowCount} from './play_analysis.mjs';

export const isStudyId=value=>typeof value==='string' && /^[0-9a-f]{32}$/.test(value);
export function validFeatures(features) {
  if (!Array.isArray(features) || features.length!==patternNames.length) return false;
  for (const row of features) {
    if (!Array.isArray(row) || row.length!==featureOrder.length) return false;
    for (const value of row)
      if (!Number.isFinite(value) || value<0 || value>1) return false;
    const windows=Math.round(row[3]*windowCount);
    if (row[3]!==windows/windowCount) return false;
  }
  return true;
}

export function makeEvaluationRow(subject,sample,batches) {
  if (!Array.isArray(batches) || batches.length!==windowCount ||
      !isStudyId(subject) || !isStudyId(sample) || subject===sample) return null;
  const stats=patternStatistics(batches);
  const features=patternNames.map(key=>stats[key].features);
  if (!validFeatures(features)) return null;
  return {schema:'eacguard.eval.v1',source:'consented_game',consent:true,subject,sample,features};
}

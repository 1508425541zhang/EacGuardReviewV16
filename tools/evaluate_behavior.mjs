// Node 24, offline only. Labels are independently supplied after blind review.
// Repeated or overlapping windows never increase the independent-player count.
import fs from 'node:fs';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {featureOrder,patternNames,windowCount} from '../cloud/play_analysis.mjs';
import {isStudyId,validFeatures} from '../cloud/eval_features.mjs';

const limits=Object.freeze({normal_players:400,automation_players:50,
  max_false_review_upper95:0.01,min_detection_lower95:0.80});
const sampleFields=['schema','source','consent','subject','sample','features'];
const labelFields=['schema','source','subject','sample','split','label'];
const exact=(row,fields)=>row && typeof row==='object' && !Array.isArray(row) &&
  Object.keys(row).length===fields.length && fields.every(field=>Object.hasOwn(row,field));
const bad=code=>{throw new InputError(code);};
class InputError extends Error {}

function classifier() {
  const bytes=fs.readFileSync(new URL('../cloud/play_model.json',import.meta.url));
  const model=JSON.parse(bytes);
  if (model.version!==1 || model.window_count!==windowCount ||
      JSON.stringify(model.features)!==JSON.stringify(featureOrder)) bad('invalid_model');
  for (const key of patternNames) {
    const {weights,bias,threshold}=model.heads?.[key]??{};
    if (!Array.isArray(weights) || weights.length!==featureOrder.length ||
        ![...weights,bias,threshold].every(n=>Number.isFinite(n) && Math.abs(n)<=100))
      bad('invalid_model');
  }
  return {heads:model.heads,sha256:createHash('sha256').update(bytes).digest('hex')};
}

// Match the live decision, including the five supporting windows requirement.
// The display field margin_milli is rounded and cannot reproduce this decision.
function flagged(features,heads) {
  let flags=0;
  patternNames.forEach((name,index)=>{
    const {weights,bias,threshold}=heads[name];
    const row=features[index];
    if (Math.round(row[3]*windowCount)>=5 &&
        row.reduce((sum,x,i)=>sum+x*weights[i],bias)-threshold>=0) flags |= 1<<index;
  });
  return flags;
}

// Two-sided 95% Wilson score interval. No observations means no estimate.
function estimate(count,total) {
  if (!total) return {count,total,rate:null,wilson95:null};
  const z=1.959963984540054;
  const rate=count/total;
  const center=rate+z*z/(2*total);
  const half=z*Math.sqrt((rate*(1-rate)+z*z/(4*total))/total);
  const divisor=1+z*z/total;
  return {count,total,rate,wilson95:[
    count===0 ? 0 : Math.max(0,(center-half)/divisor),
    count===total ? 1 : Math.min(1,(center+half)/divisor)
  ]};
}

export function evaluateBehavior(samples=[],labels=[]) {
  const model=classifier();
  const windows=new Map();
  const people=new Map();
  for (const row of samples) {
    if (!exact(row,sampleFields) || row.schema!=='eacguard.eval.v1' ||
        row.source!=='consented_game' || row.consent!==true ||
        !isStudyId(row.subject) || !isStudyId(row.sample) || row.sample===row.subject ||
        !validFeatures(row.features)) bad('invalid_sample');
    if (windows.has(row.sample)) bad('duplicate_sample');
    windows.set(row.sample,{subject:row.subject,flag:flagged(row.features,model.heads)});
    if (!people.has(row.subject)) people.set(row.subject,{windows:0,reviewed:0,flags:0});
    people.get(row.subject).windows++;
  }
  let uncertain=0,unlabelled=windows.size;
  for (const row of labels) {
    if (!exact(row,labelFields) || row.schema!=='eacguard.label.v1' || row.source!=='manual_blind' ||
        !isStudyId(row.subject) || !isStudyId(row.sample) ||
        !['development','holdout'].includes(row.split) ||
        !['normal','automation','uncertain'].includes(row.label)) bad('invalid_label');
    const sample=windows.get(row.sample);
    if (!sample || sample.subject!==row.subject) bad('label_mismatch');
    if (sample.labelled) bad('duplicate_label');
    sample.labelled=true;
    --unlabelled;
    const person=people.get(row.subject);
    if (person.split && person.split!==row.split) bad('subject_split_overlap');
    person.split=row.split;
    if (row.label==='uncertain') { ++uncertain; continue; }
    if (person.label && person.label!==row.label) person.mixed=true;
    person.label=row.label;
    person.reviewed++;
    person.flags|=sample.flag;
  }

  const groupCounts=()=>({n:0,flagged:0,heads:patternNames.map(()=>0)});
  const groups={normal:groupCounts(),automation:groupCounts()};
  const counts={windows:windows.size,unlabelled,uncertain,participants:people.size,
    development:0,incomplete:0,mixed:0,holdout:0,holdout_windows:0};
  for (const p of people.values()) {
    if (p.split==='development') { counts.development++; continue; }
    if (p.mixed) { counts.mixed++; continue; }
    if (p.windows!==p.reviewed) { counts.incomplete++; continue; }
    ++counts.holdout;
    counts.holdout_windows+=p.windows;
    const group=groups[p.label];
    group.n++;
    if (p.flags>0) group.flagged++;
    for (let i=0;i<patternNames.length;i++)
      if (p.flags & (1<<i)) group.heads[i]++;
  }
  const falseReview=estimate(groups.normal.flagged,groups.normal.n);
  const detection=estimate(groups.automation.flagged,groups.automation.n);
  const perPattern=Object.fromEntries(patternNames.map((key,index)=>[key,{
    normal_flags:estimate(groups.normal.heads[index],groups.normal.n),
    automation_flags:estimate(groups.automation.heads[index],groups.automation.n)
  }]));
  const reasons=[];
  if (!counts.windows) reasons.push('no_samples');
  if (counts.incomplete) reasons.push('incomplete_labels');
  if (counts.mixed) reasons.push('mixed_labels');
  if (falseReview.total<limits.normal_players) reasons.push('too_few_normal_players');
  if (detection.total<limits.automation_players) reasons.push('too_few_automation_players');
  if (falseReview.wilson95 && falseReview.wilson95[1]>limits.max_false_review_upper95)
    reasons.push('false_review_bound_high');
  if (detection.wilson95 && detection.wilson95[0]<limits.min_detection_lower95)
    reasons.push('detection_bound_low');
  return {
    schema:'eacguard.eval.report.v1',model_sha256:model.sha256,
    status:!counts.holdout ? 'unverified' : reasons.length ? 'provisional' : 'within_study_limits',
    enforce:false,source_verification:'metadata_only',unit:'unique_subject_any_flag',
    counts,false_review:falseReview,detection,per_pattern:perPattern,limits,reasons
  };
}

// Restrict CLI inputs to small local JSONL records. Error output never echoes a
// supplied path, field, ID, or row. Each schema is flat except numeric arrays.
function* records(name) {
  if (!name) return;
  const file=path.resolve(name);
  if (/^[\\/]{2}/.test(file)) bad('local_files_only');
  const stat=fs.lstatSync(file);
  if (!stat.isFile() || stat.size>64*1024*1024) bad('file_limit');
  const text=new TextDecoder('utf-8',{fatal:true}).decode(fs.readFileSync(file));
  let n=0;
  for (const line of text.split('\n')) {
    if (!line.trim()) continue;
    if (++n>100000 || line.length>2048) bad('record_limit');
    let row;
    try { row=JSON.parse(line); } catch { bad('invalid_jsonl'); }
    // Count structural colons independently so duplicate fields cannot override
    // consent, provenance, labels or player identity in JSON.parse.
    const keys=line.replace(/"(?:[^"\\]|\\.)*"/g,'').split(':').length-1;
    if (!row || keys!==Object.keys(row).length) bad('ambiguous_fields');
    yield row;
  }
}

if (import.meta.main) {
  try {
    const args=process.argv.slice(2);
    if (args.length>2 || args.some(arg=>!arg || arg.startsWith('-'))) bad('invalid_arguments');
    console.log(JSON.stringify(evaluateBehavior(records(args[0]),records(args[1])),null,2));
  } catch (error) {
    console.error(JSON.stringify({status:'unverified',enforce:false,
      error:error instanceof InputError ? error.message : 'unreadable_input_or_model'}));
    process.exitCode=1;
  }
}

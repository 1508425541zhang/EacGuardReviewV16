// V13. Review suggestions on validated game samples, independent of rule scores
// and enforcement. Only per-batch statistics survive this request.
import {readFileSync} from 'node:fs';

export const windowCount = 6;
export const patternNames = Object.freeze([
  'regular_clicks','repeated_actions','repeated_motion','primary_motion_lock'
]);
export const featureOrder = Object.freeze(['regularity','structure','activity','persistence']);
const unit = value => Math.min(1,value);
const percent = value => Math.round(1000*value)/10;
const average = (rows,key) => rows.reduce((n,row)=>n+row[key],0)/rows.length;

function mode(values) {
  const counts = new Map();
  let item = 0, count = 0;
  for (const value of values) {
    const n = (counts.get(value) ?? 0)+1;
    counts.set(value,n);
    if (n>count) { item=value; count=n; }
  }
  return {item,count};
}

function cadence(frames,mask) {
  const intervals = [];
  let previous = -1;
  for (let i=0;i<frames.length;++i) if (frames[i].mouse_pressed & mask) {
    if (previous>=0) intervals.push(i-previous);
    previous=i;
  }
  const events = previous<0 ? 0 : intervals.length+1;
  const {item:period,count} = mode(intervals);
  const regularity = intervals.length ? count/intervals.length : 0;
  const structure = period>0 && period<=3 ? 1 : 0;
  return {events,period,regularity,structure,activity:unit(events/8),
    supported:events>=7 && regularity>=0.75 && structure===1};
}

// Measure non-empty overlap at each possible lag with at least two cycles
// in one second. Equal empty frames or a continuously held action add no hits.
function recurrence(symbols,variety,motion) {
  let period=0, regularity=0, hits=0;
  for (let lag=2;lag<=12;++lag) {
    let compared=0, same=0;
    for (let i=lag;i<symbols.length;++i) {
      const a=symbols[i-lag], b=symbols[i];
      if (a || b) { ++compared; if (a===b) ++same; }
    }
    if (compared && same/compared>regularity) {
      regularity=same/compared;
      hits=same;
      period=lag;
    }
  }
  const events=symbols.filter(Boolean).length;
  const structure=unit(variety/(motion ? 3 : 2));
  return {events,period,regularity,structure,activity:unit(events/(motion ? 10 : 6)),
    supported:structure===1 && events>=(motion ? 8 : 5) && hits>=(motion ? 6 : 4) && regularity>=0.75};
}

function coupling(frames,vectors) {
  // Compare all primary-press frames with all control frames from this batch.
  // Same-frame co-occurrence gives no information about ordering or targets.
  const pressed=[], other=[], moves=[];
  for (let i=0;i<frames.length;++i) {
    const {dx,dy,mouse_pressed:buttons}=frames[i];
    const distance=dx*dx+dy*dy;
    if (buttons & 1) {
      pressed.push(distance);
      if (distance>0) moves.push(vectors[i]);
    } else other.push(distance);
  }
  let wins=0;
  for (const distance of pressed) for (const base of other) if (distance>base) ++wins;
  const events=pressed.length;
  const regularity=wins/(events*other.length || 1);
  const structure=mode(moves).count/(events || 1);
  return {events,period:0,regularity,structure,activity:unit(events/4),
    supported:events>=4 && other.length>=8 && regularity>=0.8 && structure>=0.75};
}

export function batchStatistics(frames) {
  if (frames.length!==25) throw new RangeError('Expected one complete play batch');
  const vectors = frames.map(f=>f.dx || f.dy ? 1+(f.dx+32768)*65536+(f.dy+32768) : 0);
  const edges = frames.map(f=>f.actions_pressed+1024*f.actions_released);
  let active=0, slots=0;
  for (const frame of frames) active |= frame.actions_pressed;
  for (;active;active&=active-1) ++slots;
  return {
    clicks:Array.from({length:5},(_,slot)=>cadence(frames,1<<slot)),
    repeated_actions:recurrence(edges,slots,false),
    repeated_motion:recurrence(vectors,new Set(vectors.filter(Boolean)).size,true),
    primary_motion_lock:coupling(frames,vectors)
  };
}

function combine(rows) {
  const {count:windows,item:period}=mode(rows.filter(r=>r.supported).map(r=>r.period));
  const features=[average(rows,'regularity'),average(rows,'structure'),average(rows,'activity'),
    windows/windowCount];
  const events=rows.reduce((sum,r)=>sum+r.events,0);
  return {windows,period,events,features};
}

export function patternStatistics(batches) {
  // A different rapidly pressed button on each batch cannot establish a
  // continuous rhythm on one button. No button identity enters the result.
  const clicks=Array.from({length:5},(_,i)=>combine(batches.map(b=>b.clicks[i])));
  clicks.sort((a,b)=>b.windows-a.windows || b.features[0]-a.features[0] || b.events-a.events);
  const values={regular_clicks:clicks[0]};
  for (const name of patternNames.slice(1)) values[name]=combine(batches.map(b=>b[name]));
  return values;
}

let model;
function load() {
  if (model!==undefined) return model;
  try {
    const data=JSON.parse(readFileSync(new URL('./play_model.json',import.meta.url),'utf8'));
    if (data.version!==1 || data.window_count!==windowCount ||
        JSON.stringify(data.features)!==JSON.stringify(featureOrder)) throw new Error();
    for (const key of patternNames) {
      const {weights,bias,threshold}=data.heads[key];
      if (!Array.isArray(weights) || weights.length!==featureOrder.length ||
          ![...weights,bias,threshold].every(n=>Number.isFinite(n) && Math.abs(n)<=100)) throw new Error();
    }
    model=data;
  } catch {
    // Leave the existing upload and summary service usable without a model.
    model=null;
  }
  return model;
}

export function assess(batches, classifier=load()) {
  const ready=batches.length===windowCount;
  const status=!ready ? 'collecting' : classifier ? 'ready' : 'unavailable';
  const reasons=[], patterns={};
  if (ready && classifier) {
    const stats=patternStatistics(batches);
    for (const name of patternNames) {
      const {windows,period,events,features}=stats[name];
      const {weights,bias,threshold}=classifier.heads[name];
      const margin=features.reduce((sum,x,i)=>sum+x*weights[i],bias)-threshold;
      // The linear score separates synthetic patterns. It is not calibrated
      // against people and must never stand in for proof of automation.
      if (windows>=5 && margin>=0) reasons.push(name);
      patterns[name]=Object.freeze({support_windows:windows,observations:events,
        period_frames:period || null,regularity_pct:percent(features[0]),
        structure_pct:percent(features[1]),margin_milli:Math.round(margin*1000)});
    }
  }
  return Object.freeze({version:1,status,review:reasons.length>0,reasons:Object.freeze(reasons),
    window_count:batches.length,required_windows:windowCount,patterns:Object.freeze(patterns),enforce:false});
}

export function advancePlay(previous,body,now,expires) {
  const {sequence,sent_at_ms:sent,frames}=body;
  const gap=previous ? sent-previous.sent : 0;
  const continuous=previous && previous.sequence+1===sequence && gap>=500 && gap<=1500 &&
    now>=previous.received && now-previous.received<=3000;
  const batches=continuous ? previous.batches.slice(1-windowCount) : [];
  if (frames.length===25) batches.push({...batchStatistics(frames),expires});
  else batches.length=0;
  return {sequence,sent,received:now,batches,until:batches[0]?.expires ?? expires,view:assess(batches)};
}

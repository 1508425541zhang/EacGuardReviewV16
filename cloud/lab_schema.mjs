import {ModerationError} from './moderation.mjs';

const reportFields = ['schema','session_id','request_id','sent_at_ms','query','layers'];
const layerFields = ['dt','tx','nodes'];
const portFields = ['mode','rx','window'];
const windowFields = ['times','severity','candidate','owner','thread','tail'];
const maxSkewMs = 300000;

// Count members before and after JSON parsing so duplicate keys (including
// escaped spellings) cannot silently overwrite a value at any depth.
export function parseRelations(bytes) {
  try {
    const text=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
    let count=0;
    const data=JSON.parse(text,(_key,value)=>{
      if (value && typeof value==='object' && !Array.isArray(value)) count+=Object.keys(value).length;
      return value;
    });
    if (count===text.replace(/"(?:[^"\\]|\\.)*"/g,'').split(':').length-1) return data;
  } catch { /* return a uniform error without including any field */ }
  throw new ModerationError(400,'invalid_relations');
}

function requireValid(condition, code = 'invalid_relations') {
  if (!condition) throw new ModerationError(400, code);
}

// Validate plain JSON values without reading inherited fields or invoking
// getters. Frozen inputs are allowed. Extra keys, including hidden ones, fail.
function dataField(value, key) {
  const field = Object.getOwnPropertyDescriptor(value, key);
  return field?.enumerable && Object.hasOwn(field, 'value');
}
function record(value, fields) {
  requireValid(value !== null && typeof value === 'object' && !Array.isArray(value));
  const proto = Object.getPrototypeOf(value);
  requireValid((proto === Object.prototype || proto === null) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(key => dataField(value,key)));
}
function integer(value, low, high) {
  requireValid(Number.isSafeInteger(value) && value >= low && value <= high);
}
function array(value, min, max = min) {
  requireValid(Array.isArray(value) && Object.getPrototypeOf(value) === Array.prototype);
  integer(value.length, min, max);
  // The sole extra property of a dense JSON array is its length.
  requireValid(Reflect.ownKeys(value).length === value.length + 1);
  for (let i=0; i<value.length; ++i) requireValid(dataField(value,i));
}
function vector(row, size, low, high) {
  array(row,size);
  for (const n of row) integer(n,low,high);
}
function validatePort(port, senders) {
  record(port,portFields);
  integer(port.mode,0,2);
  vector(port.rx,32,-95,95);
  const w = port.window;
  record(w,windowFields);
  vector(w.times,4,0,39);
  for (let i=1; i<4; ++i) requireValid(w.times[i] > w.times[i-1]);
  vector(w.severity,4,0,3);
  integer(w.candidate,0,senders-1);
  integer(w.owner,-1,senders-1);
  integer(w.thread,1000,7999);
  requireValid(w.tail === 42 || w.tail === 45 || w.tail === 48);
}

// The HTTP handler authenticates the session and owns replay/order state.
// This check is stateless and returns the same validated object without
// coercing, copying or retaining sender/receiver samples.
export function validateRelations(body, now) {
  const epoch=body!=null && Object.hasOwn(body,'epoch_sec');
  record(body,epoch ? [...reportFields,'epoch_sec'] : reportFields);
  if (epoch) integer(body.epoch_sec,10000000,29999999);
  requireValid(body.schema === 'eacguard.labv9.v1');
  requireValid(typeof body.session_id === 'string' && body.session_id.length > 0, 'missing_session_id');
  requireValid(typeof body.request_id === 'string' && /^[a-f0-9]{32}$/.test(body.request_id));
  requireValid(Number.isSafeInteger(now) && Number.isSafeInteger(body.sent_at_ms) &&
    Math.abs(now-body.sent_at_ms) <= maxSkewMs, 'stale_or_invalid_timestamp');
  array(body.layers,1,16);
  let roots, previous;
  for (let i=0; i<body.layers.length; ++i) {
    const layer = body.layers[i];
    record(layer,layerFields);
    integer(layer.dt,1,604800);
    if (i === 0) {
      array(layer.tx,3,6);
      roots = layer.tx.length;
    } else {
      array(layer.tx,previous);
    }
    for (const row of layer.tx) vector(row,32,-120,120);
    array(layer.nodes,roots,i === body.layers.length-1 ? roots : 9);
    for (const node of layer.nodes) {
      array(node,1,2);
      for (const port of node) validatePort(port,layer.tx.length);
    }
    previous = layer.nodes.length;
  }
  integer(body.query,0,previous-1);
  return body;
}

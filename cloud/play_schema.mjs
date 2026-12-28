import {ModerationError} from './moderation.mjs';

// Game-defined action slots and five in-game mouse buttons only. The wire
// format has no field for bindings, system events, key codes or text.
const reportFields = ['schema','session_id','request_id','sent_at_ms','sequence','action_count','hz','frames'];
const frameFields = ['t','dx','dy','wheel','mouse','mouse_pressed','mouse_released',
  'actions','actions_pressed','actions_released'];
const maxActions = 10;
const hz = 25;

function requireValid(condition, code = 'invalid_play') {
  if (!condition) throw new ModerationError(400,code);
}

function dataField(value,key) {
  const field = Object.getOwnPropertyDescriptor(value,key);
  return field?.enumerable && Object.hasOwn(field,'value');
}

function record(value,fields) {
  requireValid(value !== null && typeof value === 'object' && !Array.isArray(value));
  const proto = Object.getPrototypeOf(value);
  requireValid((proto === Object.prototype || proto === null) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(key=>dataField(value,key)));
}

function integer(value,low,high) {
  requireValid(Number.isSafeInteger(value) && value >= low && value <= high);
}

function transitions(previous,current,pressed,released,allowed) {
  // Check the original values before any bitwise operator can truncate them.
  integer(current,0,allowed);
  integer(pressed,0,allowed);
  integer(released,0,allowed);
  const single = pressed ^ released;
  // A press alone must end held, a release alone must end up. When both
  // edges occurred in the same interval their order is unknown.
  requireValid((current & single) === (pressed & single));
  if (previous === undefined) return;
  const changed = previous ^ current;
  requireValid((changed & ~(pressed | released)) === 0);
  requireValid((single & ~changed) === 0);
}

// Session ownership, sequence replay and duplicate JSON keys are checked by
// the caller. The first frame has no assumed state from the previous packet.
export function validatePlay(body,now) {
  record(body,reportFields);
  requireValid(body.schema === 'eacguard.play.v1' && body.hz === hz);
  requireValid(typeof body.session_id === 'string' && body.session_id.length > 0,'missing_session_id');
  requireValid(typeof body.request_id === 'string' && /^[a-f0-9]{32}$/.test(body.request_id));
  requireValid(Number.isSafeInteger(now) && Number.isSafeInteger(body.sent_at_ms) &&
    Math.abs(now-body.sent_at_ms) <= 300000,'stale_or_invalid_timestamp');
  integer(body.sequence,1,Number.MAX_SAFE_INTEGER);
  integer(body.action_count,0,maxActions);
  const actions = 2**body.action_count-1;
  const frames = body.frames;
  requireValid(Array.isArray(frames) && Object.getPrototypeOf(frames) === Array.prototype);
  integer(frames.length,1,hz);
  requireValid(Reflect.ownKeys(frames).length === frames.length+1);
  let previous;
  for (let i=0; i<frames.length; ++i) {
    requireValid(dataField(frames,i));
    const frame = frames[i];
    record(frame,frameFields);
    requireValid(frame.t === (i+1)*(1000/hz));
    integer(frame.dx,-32768,32767);
    integer(frame.dy,-32768,32767);
    integer(frame.wheel,-32768,32767);
    transitions(previous?.mouse,frame.mouse,frame.mouse_pressed,frame.mouse_released,31);
    transitions(previous?.actions,frame.actions,frame.actions_pressed,frame.actions_released,actions);
    previous = frame;
  }
  return body;
}

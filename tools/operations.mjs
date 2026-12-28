// Node 24 staff CLI. Credentials are read from the environment, never argv.
// A write is attempted once. To retry the same change, keep its request ID.
import {randomBytes} from 'node:crypto';
import {request as httpRequest} from 'node:http';
import {request as httpsRequest} from 'node:https';
import {moderationCatalog as catalog} from '../cloud/moderation.mjs';

const usage = [
  'request-id',
  'me|roles|queue|audit',
  'account|context <player>',
  'propose <player> <kind> <duration_ms> <reason_code> <request_id> [scope]',
  'approve|reject|cancel <proposal_id> <reason_code> <request_id>',
  'revoke <player> <action_id> <reason_code> <request_id>'
];
class CliError extends Error {
  constructor(code, status) {
    super(code);
    this.status = status;
  }
}
function requireArg(condition, code = 'invalid_arguments') {
  if (!condition) throw new CliError(code);
}
function player(value) {
  requireArg(value?.trim() && value.length <= 128 && new RegExp(catalog.player_id,'u').test(value),
    'invalid_player_id');
  return value;
}
function change(reason_code, request_id) {
  requireArg(new RegExp(catalog.reason_code).test(reason_code),'invalid_reason_code');
  requireArg(new RegExp(catalog.request_id).test(request_id),'invalid_request_id');
  return {reason_code,request_id};
}

function parse([command,...args]) {
  if (['request-id','me','roles','queue','audit'].includes(command)) {
    requireArg(args.length === 0);
    return {command};
  }
  if (command === 'account' || command === 'context') {
    requireArg(args.length === 1);
    return {command,player_id:player(args[0])};
  }
  if (['approve','reject','cancel'].includes(command)) {
    requireArg(args.length === 3);
    const [proposal_id,reason,request] = args;
    requireArg(/^pr_[a-f0-9]{24}$/.test(proposal_id),'invalid_proposal_id');
    return {command,body:{proposal_id,...change(reason,request)}};
  }
  if (command === 'revoke') {
    requireArg(args.length === 4);
    const [target,action_id,reason,request] = args;
    requireArg(new RegExp(catalog.action_id).test(action_id),'invalid_action_id');
    return {command,body:{player_id:player(target),action_id,...change(reason,request)}};
  }
  requireArg(command === 'propose' && (args.length === 5 || args.length === 6));
  const [target,kind,rawDuration,reason,request,scope] = args;
  requireArg(catalog.kinds.includes(kind),'invalid_kind');
  const duration_ms = Number(rawDuration);
  requireArg(/^[1-9][0-9]*$/.test(rawDuration) && Number.isSafeInteger(duration_ms) &&
    duration_ms >= catalog.duration_ms.minimum && duration_ms <= catalog.duration_ms.maximum,
    'invalid_duration_ms');
  const choices = kind === 'restrict' ? catalog.restrictions :
    kind === 'require_feature' ? catalog.required_features : null;
  requireArg(choices ? choices.includes(scope) : scope === undefined,'invalid_scope');
  const body = {player_id:player(target),kind,duration_ms,...change(reason,request)};
  if (choices) body.scope = scope;
  return {command,body};
}

function endpoint(raw, {command, player_id}) {
  // Check the supplied authority before URL normalization can erase a path,
  // empty userinfo, query delimiter or non-canonical IPv4 notation.
  const root = /^(https?):\/\/([^/?#@%\\\s\x00-\x1f\x7f]+)\/?$/i.exec(raw ?? '');
  requireArg(root && !root[2].endsWith(':') && URL.canParse(raw), 'invalid_moderation_url');
  const url = new URL(raw);
  requireArg(url.port !== '0' && (url.protocol === 'https:' ||
    /^(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$/i.test(root[2])),
    'invalid_moderation_url');
  url.pathname = command === 'revoke' ? '/v1/admin/moderation/revoke' : '/v1/admin/ops/' + command;
  if (player_id) url.searchParams.set('player_id',player_id);
  return url;
}

function send(url, body, token) {
  const bytes = body ? Buffer.from(JSON.stringify(body)) : undefined;
  const headers = {Accept:'application/json', Authorization:'Bearer ' + token};
  if (bytes) {
    headers['Content-Type'] = 'application/json';
    headers['Content-Length'] = bytes.length;
  }
  // One non-pooled request. The native clients do not follow redirects.
  const request = url.protocol === 'https:' ? httpsRequest : httpRequest;
  return new Promise((resolve,reject) => {
    const req = request(url, {
      method:bytes ? 'POST' : 'GET', headers, agent:false, rejectUnauthorized:true,
      signal:AbortSignal.timeout(15000)
    }, res => {
      const status = res.statusCode;
      if (status >= 300 && status < 400) {
        reject(new CliError('redirect_refused',status));
        res.destroy();
        return;
      }
      const chunks = [];
      let size = 0;
      res.on('error',reject);
      res.on('data',chunk => {
        size += chunk.length;
        if (size > 256 * 1024) {
          reject(new CliError('response_too_large',status));
          res.destroy();
          return;
        }
        chunks.push(chunk);
      });
      res.on('end',() => resolve({status, bytes:Buffer.concat(chunks)}));
    });
    req.on('error',reject);
    req.end(bytes);
  });
}

async function run() {
  const plan = parse(process.argv.slice(2));
  if (plan.command === 'request-id') return randomBytes(16).toString('hex');
  const url = endpoint(process.env.EG_MODERATION_URL,plan);
  const token = process.env.EG_CLOUD_STAFF_TOKEN;
  requireArg(token && /^[\x21-\x7e]{32,256}$/.test(token),'invalid_staff_credentials');
  const {status,bytes} = await send(url,plan.body,token);
  let result;
  try {
    result = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  } catch {
    throw new CliError('invalid_response',status);
  }
  // Re-encode parsed JSON before checking reflected credentials, including
  // replies with alternate JSON escape sequences. Keep raw errors private.
  const json = JSON.stringify(result);
  if (json.includes(JSON.stringify(token).slice(1,-1))) throw new CliError('unsafe_response',status);
  if (status !== 200 || result?.ok !== true) {
    const code = typeof result?.error === 'string' && /^[a-z][a-z0-9_]{1,63}$/.test(result.error)
      ? result.error : 'request_failed';
    throw new CliError(code,status);
  }
  return json;
}

try {
  console.log(await run());
} catch (error) {
  const failure = error instanceof CliError ? error : new CliError('transport_failure');
  console.error(JSON.stringify({ok:false,error:failure.message,status:failure.status,
    usage:failure.message === 'invalid_arguments' ? usage : undefined}));
  process.exitCode = 1;
}

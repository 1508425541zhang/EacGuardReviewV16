// Node 24 CLI. Only the seven named API routes below can receive credentials.
// Generate one request ID per intended change. Explicit retries of the same
// change must reuse its ID and all other arguments.
import {randomBytes} from 'node:crypto';
import {request as httpRequest} from 'node:http';
import {request as httpsRequest} from 'node:https';
import {moderationCatalog as catalog} from '../cloud/moderation.mjs';

const usage = [
  'request-id',
  'catalog',
  'state|history|observation <player>',
  'preview|apply <player> <kind> <duration_ms> <reason_code> <request_id> [scope]',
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

function parse([command, ...args]) {
  if (command === 'request-id' || command === 'catalog') {
    requireArg(args.length === 0);
    return {command};
  }
  const read = ['state','history','observation'].includes(command);
  requireArg(read || ['preview','apply','revoke'].includes(command));
  const [player_id] = args;
  requireArg(player_id?.trim() && player_id.length <= 128 &&
    new RegExp(catalog.player_id,'u').test(player_id), 'invalid_player_id');
  if (read) {
    requireArg(args.length === 1);
    return {command, player_id};
  }
  const revoke = command === 'revoke';
  requireArg(revoke ? args.length === 4 : args.length === 5 || args.length === 6);
  const reason_code = args[revoke ? 2 : 3];
  const request_id = args[revoke ? 3 : 4];
  requireArg(new RegExp(catalog.reason_code).test(reason_code), 'invalid_reason_code');
  requireArg(new RegExp(catalog.request_id).test(request_id), 'invalid_request_id');
  const body = {player_id, reason_code, request_id};
  if (revoke) {
    requireArg(new RegExp(catalog.action_id).test(args[1]), 'invalid_action_id');
    body.action_id = args[1];
  } else {
    const [,kind,rawDuration,,,scope] = args;
    requireArg(catalog.kinds.includes(kind), 'invalid_kind');
    const duration_ms = Number(rawDuration);
    requireArg(/^[1-9][0-9]*$/.test(rawDuration) && Number.isSafeInteger(duration_ms) &&
      duration_ms >= catalog.duration_ms.minimum && duration_ms <= catalog.duration_ms.maximum,
      'invalid_duration_ms');
    const choices = kind === 'restrict' ? catalog.restrictions :
      kind === 'require_feature' ? catalog.required_features : null;
    requireArg(choices ? choices.includes(scope) : scope === undefined, 'invalid_scope');
    body.kind = kind;
    body.duration_ms = duration_ms;
    if (choices) body.scope = scope;
  }
  return {command, body};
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
  url.pathname = '/v1/admin/moderation/' + command;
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
  const moderator = process.env.EG_CLOUD_MODERATOR_TOKEN;
  const auditor = process.env.EG_CLOUD_AUDITOR_TOKEN;
  const token = plan.body ? moderator : auditor || moderator;
  requireArg(token && /^[\x21-\x7e]{32,256}$/.test(token) && auditor !== moderator,
    'invalid_role_credentials');
  const {status, bytes} = await send(url,plan.body,token);
  let result;
  try {
    result = JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  } catch {
    throw new CliError('invalid_response',status);
  }
  // Never print raw HTTP bodies, reflected credentials or transport exceptions.
  const json = JSON.stringify(result);
  for (const key of [moderator,auditor]) {
    if (key && json.includes(JSON.stringify(key).slice(1,-1)))
      throw new CliError('unsafe_response',status);
  }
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

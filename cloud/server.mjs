// EacGuard reference cloud service (development reference).
//
// Round-8 hardening (preserved):
// - POST /v1/telemetry: RSA-OAEP decrypt AES key, AES-256-GCM decrypt evidence with
//   the EGC1 header as AAD, evaluate cloud heuristics, return a policy-aware decision.
// - GET  /v1/policy: signed EGP1 policy bundle selected by grey rollout bucket.
// - GET  /health.
// - Non-loopback HTTP is refused; telemetry Bearer tokens come from EG_CLOUD_TOKENS;
//   replay/idempotency cache; private keys stay server-side.
//
// Account/session/support APIs added on top (all in-memory Maps, reference only):
// - POST /v1/auth/login, POST /v1/auth/refresh
// - POST /v1/session/create, /v1/session/end, /v1/session/heartbeat
// - GET  /v1/verdict?session_id=...
// - GET  /v1/session/scan-tasks?session_id=...
// - POST /v1/admin/ban, /v1/admin/unban, /v1/admin/scan-task
// - GET  /v1/admin/hwid-ban?hash=...
// - GET  /v1/client/version
// - POST /v1/attest/challenge, /v1/attest/tpm
//   format "reference" (default) = legacy reference envelope (not TPM2_Quote);
//   format "tpm2_quote" = real TPMS_ATTEST/TPMT_SIGNATURE verification with
//   AK certificate-chain and PCR-policy checks (see cloud/README.md).
// - GET  /v1/evidence/ack?id=...
//
// V9 adds account rules under /v1/admin/moderation, /v1/moderation/me
// and /v1/session/heartbeat-challenge. EG_CLOUD_MODERATION_DB optionally
// retains the new actions, audit history and retry receipts across restarts.
// Legacy state remains process-local. EG_CLOUD_USERS supplies plaintext
// passwords for the reference service. Use a production identity service
// and rate limiting when integrating with a live backend.

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { choosePolicy } from './heuristic_engine.mjs';
import { evaluateWithContext } from './engine_context.mjs';
import { staffRegistry,Operations,parseFlat } from './operations.mjs';
import { LabBridge } from './lab_bridge.mjs';
import { parseRelations,validateRelations } from './lab_schema.mjs';
import {RangeLab} from './range_lab.mjs';
import {RangeJudgment} from './range_judgment.mjs';
import {EvaluationExport} from './evaluation_export.mjs';
import { Relations } from './dual_engine.mjs';
import { PlayInput } from './play_input.mjs';
import { ReviewStore } from './review_store.mjs';
import {AutomaticResponse} from './automatic_response.mjs';
import { LiveMetrics } from './live_metrics.mjs';
import { diagnosticCatalog, DiagnosticStore, DiagnosticError } from './diagnostics.mjs';
import { ModerationStore, ModerationError, moderationCatalog } from './moderation.mjs';
import { catalog, summarize, CollectionError, restoreRows, standardSchema, compactSchema } from './feature_summary.mjs';
import {
  TPM_ALG,
  TpmQuoteError,
  parsePcrPolicy,
  parseExpectedPcrDigest,
  parseCertificatesPem,
  parseQuoteBundle,
  parseQuoteParts,
  canonicalizePcrSelectionInput,
  selectionKey,
  selectionToJson,
  policyCoveredBySelection,
  parsePcrValuesInput,
  verifyPcrValues,
  verifyQuoteSignature,
  spkiDer,
  verifyCertificateChain,
  isSelfSignedCertificate,
  tpmSanFromCertificate,
  compareTpmSans
} from './tpm2_quote.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const KEYS = path.join(__dirname, 'keys');
const uploadPrivateKey = crypto.createPrivateKey(fs.readFileSync(path.join(KEYS, 'upload_private.pem')));
const policyPrivateKey = crypto.createPrivateKey(fs.readFileSync(path.join(KEYS, 'policy_private.pem')));

const HOST = process.env.EG_HOST || '127.0.0.1';
const PORT = Number(process.env.EG_PORT || 8765);
const MAX_BODY = 64 * 1024 * 1024;
const MAX_JSON_BODY = 256 * 1024;
const AUTH_TOKENS = new Set((process.env.EG_CLOUD_TOKENS || 'dev-token').split(',').filter(Boolean));
const staticScopes = new Map([...AUTH_TOKENS].map((token, index) => [token, 'static/' + index]));
const IS_LOOPBACK = HOST === '127.0.0.1' || HOST === 'localhost' || HOST === '::1';
const TLS_ENABLED = !!(process.env.EG_TLS_CERT && process.env.EG_TLS_KEY);
if (!IS_LOOPBACK && !TLS_ENABLED) {
  console.error('[eacguard-cloud] refusing non-loopback HTTP; set EG_TLS_CERT and EG_TLS_KEY');
  process.exit(1);
}
if (!IS_LOOPBACK && !process.env.EG_CLOUD_TOKENS) {
  console.error('[eacguard-cloud] refusing non-loopback service without EG_CLOUD_TOKENS');
  process.exit(1);
}
if (!IS_LOOPBACK && (!process.env.EG_CLOUD_ADMIN_TOKEN || !process.env.EG_CLOUD_USERS)) {
  console.error('[eacguard-cloud] refusing non-loopback service with development admin token or dev users; set EG_CLOUD_ADMIN_TOKEN and EG_CLOUD_USERS');
  process.exit(1);
}
const MAX_CLOCK_SKEW_MS = Number(process.env.EG_CLOUD_MAX_SKEW_MS || 300000);
const REPLAY_TTL_MS = Number(process.env.EG_CLOUD_REPLAY_TTL_MS || 600000);
const replayCache = new Map();

/* ---------- account/session configuration ---------- */

const ADMIN_TOKEN = process.env.EG_CLOUD_ADMIN_TOKEN || 'dev-admin-token';
const DEV_USER = 'dev';
const DEV_PASSWORD = 'dev-pass';
const ACCESS_TTL_MS = Number(process.env.EG_CLOUD_ACCESS_TTL_MS || 900000);
const REFRESH_TTL_MS = Number(process.env.EG_CLOUD_REFRESH_TTL_MS || 7 * 24 * 3600 * 1000);
const SESSION_TTL_MS = Number(process.env.EG_CLOUD_SESSION_TTL_MS || 3600000);
const HEARTBEAT_INTERVAL_MS = Number(process.env.EG_CLOUD_HEARTBEAT_INTERVAL_MS || 30000);
const CHALLENGE_TTL_MS = Number(process.env.EG_CLOUD_CHALLENGE_TTL_MS || 120000);
const ATTEST_CHALLENGE_TTL_MS = Number(process.env.EG_CLOUD_ATTEST_CHALLENGE_TTL_MS || 120000);
const ACK_TTL_MS = Number(process.env.EG_CLOUD_ACK_TTL_MS || 3600000);
const SCAN_TASK_TTL_MS = Number(process.env.EG_CLOUD_SCAN_TASK_TTL_MS || 60000);
const SCAN_TASK_TTL_MAX_MS = 3600000;
const VERSION_TTL_MS = Number(process.env.EG_CLOUD_VERSION_TTL_MS || 600000);
const TOKEN_MAX = 50000;
const SESSION_MAX = 50000;

/* ---------- TPM2_Quote attestation configuration ---------- */

/*
 * Trust roots for AK/EK certificates. EG_CLOUD_TPM_AK_ROOTS and
 * EG_CLOUD_TPM_EK_ROOTS accept either inline PEM (literal newlines or "\n"
 * escapes) or one or more PEM file paths separated by ";" / newlines.
 * Missing/invalid trust configuration is fatal at startup when set.
 */
function loadTpmTrustRoots(envName, label) {
  const raw = process.env[envName];
  if (!raw || !raw.trim()) return [];
  const value = raw.trim();
  let pemText;
  if (value.includes('-----BEGIN CERTIFICATE-----')) {
    pemText = value.replace(/\\n/g, '\n');
  } else {
    const parts = value.split(/[;\r\n]+/).map((s) => s.trim()).filter(Boolean);
    let combined = '';
    for (const part of parts) {
      let resolved = part;
      if (!fs.existsSync(resolved) && fs.existsSync(path.join(__dirname, resolved))) {
        resolved = path.join(__dirname, resolved);
      }
      let content;
      try {
        content = fs.readFileSync(resolved, 'utf8');
      } catch {
        console.error('[eacguard-cloud] ' + label + ' trust roots (' + envName + ') cannot be read: ' + part);
        process.exit(1);
      }
      combined += content + '\n';
    }
    pemText = combined;
  }
  try {
    return parseCertificatesPem(pemText);
  } catch {
    console.error('[eacguard-cloud] ' + label + ' trust roots (' + envName + ') are not valid PEM certificates');
    process.exit(1);
  }
}

const TPM_AK_ROOTS = loadTpmTrustRoots('EG_CLOUD_TPM_AK_ROOTS', 'TPM AK');
const TPM_EK_ROOTS = loadTpmTrustRoots('EG_CLOUD_TPM_EK_ROOTS', 'TPM EK');
const TPM_DEV_SELF_SIGNED = process.env.EG_CLOUD_TPM_DEV_SELF_SIGNED === '1';
let TPM_PCR_POLICY;
try {
  TPM_PCR_POLICY = parsePcrPolicy(process.env.EG_CLOUD_TPM_PCR_POLICY || '');
} catch {
  console.error('[eacguard-cloud] invalid EG_CLOUD_TPM_PCR_POLICY (expected "sha256:0,4,7" or JSON policy)');
  process.exit(1);
}
if (process.env.EG_CLOUD_TPM_EXPECTED_PCR_DIGEST && process.env.EG_CLOUD_TPM_EXPECTED_PCR_DIGEST.trim()) {
  let envDigest;
  try {
    envDigest = parseExpectedPcrDigest(process.env.EG_CLOUD_TPM_EXPECTED_PCR_DIGEST);
  } catch {
    console.error('[eacguard-cloud] invalid EG_CLOUD_TPM_EXPECTED_PCR_DIGEST (expected 64 hex chars)');
    process.exit(1);
  }
  if (TPM_PCR_POLICY.expectedDigestHex && TPM_PCR_POLICY.expectedDigestHex !== envDigest) {
    console.error('[eacguard-cloud] EG_CLOUD_TPM_EXPECTED_PCR_DIGEST conflicts with expected_digest in EG_CLOUD_TPM_PCR_POLICY');
    process.exit(1);
  }
  TPM_PCR_POLICY.expectedDigestHex = envDigest;
}
if (!TPM_DEV_SELF_SIGNED && TPM_AK_ROOTS.length === 0) {
  console.warn('[eacguard-cloud] no EG_CLOUD_TPM_AK_ROOTS configured; tpm2_quote attestations will fail AK trust validation until roots or EG_CLOUD_TPM_DEV_SELF_SIGNED=1 are set');
}

/* ---------- in-memory state (reference only, not persisted) ---------- */

const accessTokens = new Map();   // token -> { player_id, username, family_id, expires_at_ms }
const refreshTokens = new Map();  // token -> { player_id, username, family_id, expires_at_ms, used, used_at_ms }
const tokenFamilies = new Map();  // family_id -> { player_id, username, created_at_ms, revoked, revoked_at_ms }
const sessions = new Map();       // session_id -> session record
const challenges = new Map();     // challenge_id -> { kind: 'session'|'attest', nonce, session_id, expires_at_ms, used, ... }
const playerBans = new Map();     // player_id -> ban record
const hwidBans = new Map();       // normalized hwid hash -> ban record
const playerVerdicts = new Map(); // player_id -> latest verdict record
const acks = new Map();           // ack_id -> { ack, player_id, expires_at_ms }
// One bounded view per receipt. Replay entries keep only the original
// response, never another copy of a projection or the raw evidence.
const summaries = new Map();
const MAX_SUMMARIES = 8192;
const diagnostics = new DiagnosticStore();
setInterval(() => diagnostics.prune(), 15000).unref();
function projectReport(evidence) {
  try {
    const refs = restoreRows(evidence);
    return { ...summarize(evidence), restored_rows: refs };
  } catch (error) {
    if (error instanceof CollectionError) throw new HttpError(400, 'invalid_collection');
    throw error;
  }
}

// The agent prints only totals. Keep the full view on the server for lookup.
function uploadSummary(summary,url) {
  if (url.searchParams.get('summary') !== 'counts') return summary;
  const {version,reported,ok,empty,failed,skipped,unknown,duplicate_rows,restored_rows}=summary;
  return {version,reported,ok,empty,failed,skipped,unknown,duplicate_rows,restored_rows};
}

function sha256Hex(data) {
  return crypto.createHash('sha256').update(data).digest('hex');
}

function derivePlayerId(username) {
  return 'pl_' + sha256Hex('eacguard-player:' + username).slice(0, 24);
}

// EG_CLOUD_USERS: either a JSON object {"user":"pass"} / {"user":{"password":"..","player_id":".."}}
// or a simple "user:pass,user2:pass2" list. Development default: dev / dev-pass.
function loadUsers() {
  const users = new Map();
  const raw = process.env.EG_CLOUD_USERS;
  if (raw && raw.trim()) {
    const text = raw.trim();
    try {
      if (text.startsWith('{')) {
        const obj = JSON.parse(text);
        if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('not a JSON object');
        for (const [username, value] of Object.entries(obj)) {
          if (!username) throw new Error('empty username');
          if (typeof value === 'string' && value.length > 0) {
            users.set(username, { password: value, player_id: derivePlayerId(username) });
          } else if (value && typeof value === 'object' && typeof value.password === 'string' && value.password.length > 0) {
            users.set(username, {
              password: value.password,
              player_id: (typeof value.player_id === 'string' && value.player_id) ? value.player_id : derivePlayerId(username)
            });
          } else {
            throw new Error('invalid user entry for ' + username);
          }
        }
      } else {
        for (const part of text.split(/[\s,]+/)) {
          if (!part) continue;
          const idx = part.indexOf(':');
          if (idx <= 0 || idx === part.length - 1) throw new Error('invalid user:pass entry');
          const username = part.slice(0, idx);
          users.set(username, { password: part.slice(idx + 1), player_id: derivePlayerId(username) });
        }
      }
    } catch (err) {
      console.error('[eacguard-cloud] invalid EG_CLOUD_USERS: ' + (err?.message || err));
      process.exit(1);
    }
  }
  if (users.size === 0) users.set(DEV_USER, { password: DEV_PASSWORD, player_id: derivePlayerId(DEV_USER) });
  return users;
}
const USERS = loadUsers();
const moderationId = new RegExp(moderationCatalog.player_id,'u');
const moderationPlayers = new Set([...USERS.values()].map(u => u.player_id)
  .filter(id=>id.length<=128 && id.trim() && moderationId.test(id)));
const observations = new Map();
const observationStart = Date.now();
const moderatorKey = process.env.EG_CLOUD_MODERATOR_TOKEN || '';
const auditorKey = process.env.EG_CLOUD_AUDITOR_TOKEN || '';
for (const key of [moderatorKey,auditorKey]) {
  if (!key) continue;
  if (!/^[\x21-\x7e]{32,256}$/.test(key) || key===ADMIN_TOKEN || AUTH_TOKENS.has(key) ||
      moderatorKey===auditorKey) throw new Error('Moderation keys must be distinct, printable and 32 to 256 bytes');
}
const moderationPath = process.env.EG_CLOUD_MODERATION_DB;
const roster=staffRegistry(process.env.EG_CLOUD_STAFF,
  [moderatorKey,auditorKey,ADMIN_TOKEN,...AUTH_TOKENS,...[...USERS.values()].map(u=>u.password)],moderationPlayers);
if (moderationPath!==undefined && !moderatorKey && !roster.supervisor)
  throw new Error('Stored moderation requires a moderator or supervisor');
const moderation = new ModerationStore({database:moderationPath});
const persistBans=process.env.EG_CLOUD_PERSIST_LEGACY_BANS==='1';
if (persistBans) {
  for (const {kind,target,ban} of moderation.loadLegacy(Date.now()))
    (kind==='player' ? playerBans : hwidBans).set(target,ban);
}
const automatic=new AutomaticResponse(moderation,moderationPlayers,process.env.EG_CLOUD_RESPONSE_MODE);
const enforceRules=!!moderatorKey || roster.enabled || automatic.status().mode==='active';
const live=new LiveMetrics();
const lab=new LabBridge();
if (process.env.EG_LABV9_PRELOAD==='1') lab.warm();
const relations=new Relations(lab);
const judgment=new RangeJudgment(automatic);
const rangeLab=new RangeLab(lab,Date.now,(session,model,at)=>judgment.accept(session,model,at));
const play=new PlayInput((session,at)=>{
  const model=rangeLab.view(session,at);
  if (model) return {...model,judgment:judgment.view(session,model)};
});
const evaluation=new EvaluationExport();
const reviews=new ReviewStore(moderation);
let reviewWarningAt=0;
function suggestReview(session,source,reason,now) {
  if (!roster.enabled || !moderationPlayers.has(session.player_id)) return;
  try { reviews.observe(session,source,reason,now); }
  catch (error) {
    // A full queue or a disk failure must not invent a failed evidence upload.
    if (now>=reviewWarningAt) {
      console.error('[review] enqueue failed',error instanceof ModerationError ? error.code : 'unavailable');
      reviewWarningAt=now+30000;
    }
  }
}
process.once('exit',()=>{ evaluation.close(); lab.close(); });
const ops=new Operations({roster,moderation,players:moderationPlayers,reviews,
  context:(player,now)=>{
    const context=live.context(player,now);
    if (!context) return play.standalone(player,now);
    return play.view(context,relations.view(context,now),now);
  },
  counts:observationFor,engine:()=>({...relations.status(),automatic:automatic.status(),
    range:rangeLab.status(),judgment:judgment.status(),evaluation:evaluation.status()})});
moderation.prune(Date.now());
setInterval(()=>{
  const at=Date.now();
  live.prune(at);
  relations.prune(at);
  play.prune(at);
  try { moderation.prune(at); ops.prune(at); }
  catch (error) {
    if (!(error instanceof ModerationError)) throw error;
    console.error('[moderation] expiry failed',error.code);
  }
  for (const [id,row] of observations) if (row.expires_at_ms<=at) observations.delete(id);
},15000).unref();

class HttpError extends Error {
  constructor(status, code) {
    super(code);
    this.status = status;
    this.code = code;
  }
}

function safeEqual(a, b) {
  const ab = Buffer.from(String(a), 'utf8');
  const bb = Buffer.from(String(b), 'utf8');
  if (ab.length !== bb.length) {
    if (ab.length > 0) crypto.timingSafeEqual(ab, ab);
    return false;
  }
  return crypto.timingSafeEqual(ab, bb);
}

function bearerToken(req) {
  const h = String(req.headers.authorization || '');
  if (!h.startsWith('Bearer ')) return null;
  const token = h.slice(7).trim();
  return token.length > 0 ? token : null;
}

function requirePlayer(req, now) {
  const token = bearerToken(req);
  if (!token) throw new HttpError(401, 'unauthorized');
  const entry = accessTokens.get(token);
  if (!entry) throw new HttpError(401, 'unauthorized');
  const fam = tokenFamilies.get(entry.family_id);
  if (!fam || fam.revoked) { accessTokens.delete(token); throw new HttpError(401, 'unauthorized'); }
  if (entry.expires_at_ms <= now) { accessTokens.delete(token); throw new HttpError(401, 'token_expired'); }
  return { kind: 'player', player_id: entry.player_id, username: entry.username, family_id: entry.family_id };
}

// Telemetry and ack lookup accept either the static EG_CLOUD_TOKENS entries
// (Round-8 contract) or a login access token issued by /v1/auth/login.
function authenticateTelemetry(req, now) {
  const token = bearerToken(req);
  if (!token) return null;
  if (AUTH_TOKENS.has(token)) return { kind: 'static', player_id: null, username: null, scope: staticScopes.get(token) };
  const entry = accessTokens.get(token);
  if (!entry) return null;
  const fam = tokenFamilies.get(entry.family_id);
  if (!fam || fam.revoked) { accessTokens.delete(token); return null; }
  if (entry.expires_at_ms <= now) { accessTokens.delete(token); return null; }
  return { kind: 'player', player_id: entry.player_id, username: entry.username, family_id: entry.family_id };
}

function requireAdmin(req) {
  const bearer = bearerToken(req);
  const header = req.headers['x-admin-token'];
  const candidate = bearer || (typeof header === 'string' ? header.trim() : '');
  if (!candidate || !safeEqual(candidate, ADMIN_TOKEN)) throw new HttpError(401, 'admin_unauthorized');
}

// V9 privileges are separate from the legacy admin, telemetry and player
// credentials. With no new configuration, no new management writes are possible.
function moderationRole(req,write) {
  const token=bearerToken(req);
  if (!token) throw new HttpError(401,'moderation_unauthorized');
  if (moderatorKey && safeEqual(token,moderatorKey)) return 'moderator';
  if (auditorKey && safeEqual(token,auditorKey)) {
    if (write) throw new HttpError(403,'read_only_role');
    return 'auditor';
  }
  throw new HttpError(403,'moderation_forbidden');
}

function observationFor(state,create=true) {
  if (!state?.observing) return null;
  const action=state.actions.find(a=>a.kind==='observe');
  let row=observations.get(action.action_id);
  if (!row && create) {
    row={since_ms:Math.max(action.created_at_ms,observationStart),expires_at_ms:action.expires_at_ms,
      sessions_created:0,heartbeats:0,tasks_delivered:0,reports:0,blocked:0};
    observations.set(action.action_id,row);
  }
  return row;
}

function countObserved(state,field,n=1) {
  const row=observationFor(state);
  if (row) row[field]=Math.min(Number.MAX_SAFE_INTEGER,row[field]+n);
}

function denied(state,code) {
  countObserved(state,'blocked');
  throw new HttpError(403,code);
}

function checkAccount(playerId,operation,at=Date.now()) {
  if (!enforceRules || !moderationPlayers.has(playerId)) return null;
  const state=moderation.state(playerId,at);
  if (state.primary==='ban') denied(state,'account_banned');
  if (operation==='auth') return state;
  if (state.primary==='suspend') denied(state,'account_suspended');
  if (state.restrictions.includes(operation)) denied(state,'restricted_'+operation);
  return state;
}

function visibleState(state) {
  const {primary,restrictions,required_features,observing}=state;
  return {primary,restrictions,required_features,observing,
    actions:state.actions.map(({kind,scope,expires_at_ms})=>({kind,scope,expires_at_ms}))};
}

function clientRules(state) {
  return state?.actions.length ? {moderation:visibleState(state)} : {};
}

function legacyAdminEvent(operation,player,hwid=false,mutation=null) {
  const at_ms=Date.now();
  const record=roster.enabled ? {actor_id:'legacy.admin',role:'legacy',operation,
    at_ms,outcome:'success',hardware_target:!!hwid,
    player_id:moderationPlayers.has(player) ? player : null} : null;
  if (mutation && persistBans) moderation.saveLegacy(mutation,at_ms,record);
  else if (record) moderation.logStaff(record);
}

async function staffRequest(req,res,url,op) {
  const get=['me','roles','account','queue','context','audit','engine','reviews'].includes(op);
  if (get ? req.method!=='GET' : req.method!=='POST' ||
      !['propose','approve','reject','cancel','revoke','resolve'].includes(op)) throw new HttpError(404,'not_found');
  const result=await ops.handle({operation:op,token:bearerToken(req),params:url.searchParams,
    read:get ? null : ()=>readBody(req,4096,true)});
  if (op==='revoke' && !result.duplicate) observations.delete(result.action.action_id);
  sendJson(res,200,result);
}

async function sessionSampleRequest(req,res,url,playing=false) {
  requirePlayer(req,Date.now());
  const range=url.pathname==='/v1/session/range';
  if (range && req.method!=='POST') throw new HttpError(405,'method_not_allowed');
  const store=playing ? play : relations;
  const deleting=url.pathname.endsWith('/delete');
  const reading=req.method==='GET' && !deleting;
  let body;
  if (reading) {
    if (url.searchParams.size!==1) throw new HttpError(400,'invalid_fields');
    body={session_id:url.searchParams.get('session_id')};
  } else {
    if (req.method!=='POST' || url.searchParams.size) throw new HttpError(400,'invalid_fields');
    const bytes=await readBody(req,deleting ? 512 : playing ? 16384 : 196608,true);
    if (deleting) {
      body=parseFlat(bytes);
      if (Object.keys(body).length!==1) throw new HttpError(400,'invalid_fields');
    } else {
      let plain;
      try {
        plain=decryptEnvelope(bytes);
        body=range ? parseFlat(plain) : parseRelations(plain);
      } catch { throw new HttpError(400,playing ? 'invalid_play_input' : 'invalid_relations'); }
      finally { plain?.fill(0); }
    }
  }
  const authenticate=now=>{
    const auth=requirePlayer(req,now);
    const current=getSessionForPlayer(body?.session_id,auth.player_id);
    if (current.expires_at_ms<=now) throw new HttpError(410,'session_expired');
    if (!reading && !deleting) checkAccount(current.player_id,'evidence_upload',now);
    return current;
  };
  const now=Date.now();
  const session=authenticate(now);
  const game=session.device_id==='range-v14' || session.device_id==='range-v14-eval';
  if (game && !playing) {
    if (reading) return sendJson(res,200,rangeLab.get(session,now));
    if (deleting) {
      judgment.clear(session);
      rangeLab.remove(session,now);
      return sendJson(res,200,{ok:true,deleted:true});
    }
    validateRelations(body,now);
    if (!play.linkedRange(session,body.request_id,now)) throw new HttpError(409,'range_batch_mismatch');
    const receipt=rangeLab.submit(session,body,now);
    judgment.track(session,receipt,play.analysis(session,now),play.rangeReview(session,now),now);
    return sendJson(res,200,receipt);
  }
  if (reading) return sendJson(res,200,store.get(session,now));
  if (deleting) {
    if (playing) automatic.clearPlay(session);
    if (game) { judgment.clear(session); rangeLab.remove(session,now); }
    store.remove(session,now);
    return sendJson(res,200,{ok:true,deleted:true});
  }
  if (playing) {
    if (range) {
      const result=play.range(session,body,now);
      const rapid=play.rangeReview(session,now);
      if (!result.duplicate && rapid)
        suggestReview(session,'range','rapid_centers',now);
      const action=result.duplicate ? undefined :
        automatic.play(session,play.analysis(session,now),rapid,body.request_id,body.sequence,now)
          ?? judgment.notice(session,now);
      return sendJson(res,200,{...result,...(action?{response_action:action}:{}),
        ...(game?{range_progress:rangeLab.progress(session,now)}:{})});
    }
    const result=play.submit(session,body,now);
    if (game && !result.duplicate) evaluation.observe(session,play.evaluationBatches(session,now));
    const analysis=play.analysis(session,now);
    if (!result.duplicate && analysis?.review)
      for (const reason of analysis.reasons) suggestReview(session,'play',reason,now);
    return sendJson(res,200,result);
  }
  const receipt=await relations.submit(session,body,now,at=>{
    if (authenticate(at)!==session) throw new HttpError(409,'session_changed');
  },at=>live.context(session.player_id,at));
  sendJson(res,200,receipt);
}

async function pageRequest(req,res,url) {
  requirePlayer(req,Date.now());
  const deleting=url.pathname==='/v1/session/page-metrics/delete';
  const reading=req.method==='GET' && !deleting;
  let body;
  if (reading) {
    if (url.searchParams.size!==1) throw new HttpError(400,'invalid_fields');
    body={session_id:url.searchParams.get('session_id')};
  } else {
    if (req.method!=='POST' || url.searchParams.size) throw new HttpError(400,'invalid_fields');
    const bytes=await readBody(req,deleting ? 512 : 4096,true);
    if (deleting) {
      body=parseFlat(bytes);
      if (Object.keys(body).length!==1) throw new HttpError(400,'invalid_fields');
    } else {
      let plain;
      try { plain=decryptEnvelope(bytes); body=parseFlat(plain); }
      catch { throw new HttpError(400,'invalid_page_metrics'); }
      finally { plain?.fill(0); }
    }
  }
  const now=Date.now();
  const auth=requirePlayer(req,now);
  const session=getSessionForPlayer(body.session_id,auth.player_id);
  if (session.expires_at_ms<=now) throw new HttpError(410,'session_expired');
  if (deleting) {
    live.remove(session,now);
    return sendJson(res,200,{ok:true,deleted:true});
  }
  if (reading) {
    const metrics=live.get(session,now);
    if (!metrics) throw new HttpError(404,'metrics_missing');
    return sendJson(res,200,{ok:true,metrics});
  }
  checkAccount(session.player_id,'evidence_upload',now);
  sendJson(res,200,live.submit(session,body,now));
}

async function moderationRequest(req,res,url) {
  const reply=data=>sendJson(res,200,data);
  const path=url.pathname;
  if (req.method==='GET' && path==='/v1/moderation/me') {
    const auth=requirePlayer(req,Date.now());
    if (!moderationPlayers.has(auth.player_id)) throw new HttpError(400,'invalid_player_id');
    return reply({ok:true,state:visibleState(moderation.state(auth.player_id,Date.now()))});
  }
  if (req.method==='POST' && path==='/v1/session/heartbeat-challenge') {
    requirePlayer(req,Date.now());
    const body=await readJson(req);
    const at=Date.now();
    const auth=requirePlayer(req,at);
    const session=getSessionForPlayer(body.session_id,auth.player_id);
    if (session.expires_at_ms<=at) throw new HttpError(410,'session_expired');
    checkAccount(session.player_id,'heartbeat',at);
    const current=session.challenge;
    const valid=current && !current.used && current.expires_at_ms>at &&
      challenges.get(current.challenge_id)===current;
    const challenge=valid ? current : issueChallenge(session,'session',CHALLENGE_TTL_MS,at);
    return reply({ok:true,challenge:publicChallenge(challenge),last_sequence:session.last_sequence});
  }
  if (!path.startsWith('/v1/admin/moderation/')) throw new HttpError(404,'not_found');
  const route=path.slice('/v1/admin/moderation/'.length);
  const validatePlayer=id=>{
    if (typeof id!=='string' || !id.length || id.length>128) throw new HttpError(400,'invalid_player_id');
    if (!moderationPlayers.has(id)) throw new HttpError(404,'player_not_found');
    return id;
  };
  if (req.method==='GET') {
    moderationRole(req,false);
    if (route==='catalog') return reply({ok:true,catalog:moderationCatalog});
    if (url.searchParams.getAll('player_id').length!==1) throw new HttpError(400,'invalid_player_id');
    const id=validatePlayer(url.searchParams.get('player_id'));
    const at=Date.now();
    if (route==='state') return reply({ok:true,state:moderation.state(id,at)});
    if (route==='history') return reply({ok:true,events:moderation.history(id,at)});
    if (route==='observation') {
      const state=moderation.state(id,at);
      return reply({ok:true,active:state.observing,counts:observationFor(state)});
    }
  }
  if (req.method==='POST' && ['preview','apply','revoke'].includes(route)) {
    moderationRole(req,true);
    const bytes=await readBody(req,4096,true);
    let body;
    try {
      const raw=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
      body=JSON.parse(raw);
      // The command schema is flat. Count separators outside JSON strings so
      // duplicate member names (including escaped aliases) cannot be overwritten.
      const fields=raw.replace(/"(?:[^"\\]|\\.)*"/g,'').split(':').length-1;
      if (!body || Array.isArray(body) || typeof body!=='object' || fields!==Object.keys(body).length)
        throw new TypeError();
    }
    catch { throw new HttpError(400,'invalid_moderation'); }
    validatePlayer(body?.player_id);
    const at=Date.now();
    if (route==='preview') return reply(moderation.preview(body,at));
    const audit=roster.enabled ? {actor_id:'legacy.moderator',role:'legacy',operation:'v9_'+route,
      request_id:body.request_id,reason_code:body.reason_code,player_id:body.player_id,
      at_ms:at,outcome:'success'} : undefined;
    const result=route==='apply' ? moderation.apply(body,at,audit) : moderation.revoke(body,at,audit);
    if (route==='revoke' && !result.duplicate) observations.delete(result.action.action_id);
    return reply(result);
  }
  throw new HttpError(404,'not_found');
}

/* ---------- tokens ---------- */

function issueTokenPair(username, playerId, familyId, now) {
  const accessToken = 'eg_at_' + crypto.randomBytes(32).toString('hex');
  const refreshToken = 'eg_rt_' + crypto.randomBytes(32).toString('hex');
  const accessExpires = now + ACCESS_TTL_MS;
  const refreshExpires = now + REFRESH_TTL_MS;
  accessTokens.set(accessToken, {
    player_id: playerId, username, family_id: familyId, expires_at_ms: accessExpires
  });
  refreshTokens.set(refreshToken, {
    player_id: playerId, username, family_id: familyId,
    expires_at_ms: refreshExpires, used: false, used_at_ms: null
  });
  if (!tokenFamilies.has(familyId)) {
    tokenFamilies.set(familyId, {
      player_id: playerId, username, created_at_ms: now, revoked: false, revoked_at_ms: null
    });
  }
  return {
    access_token: accessToken,
    refresh_token: refreshToken,
    expires_at_ms: accessExpires,
    refresh_expires_at_ms: refreshExpires
  };
}

function revokeFamily(familyId, now) {
  const fam = tokenFamilies.get(familyId);
  if (fam) { fam.revoked = true; fam.revoked_at_ms = now; }
  for (const [token, entry] of accessTokens) {
    if (entry.family_id === familyId) accessTokens.delete(token);
  }
  for (const [token, entry] of refreshTokens) {
    if (entry.family_id === familyId) refreshTokens.delete(token);
  }
}

/* ---------- request helpers ---------- */

function pruneReplayCache(now) {
  for (const [key, entry] of replayCache) {
    // Insertion and expiry order agree for a fixed TTL. Access paths also
    // check individual expiration, including after a clock adjustment.
    if (entry.expiresAt > now) break;
    replayCache.delete(key);
  }
  while (replayCache.size > 100000) {
    const first = replayCache.keys().next().value;
    replayCache.delete(first);
  }
}

function pruneState(now) {
  // Keep recently expired credentials briefly so handlers can distinguish
  // "expired" from "unknown" in their JSON errors; caps below bound memory.
  for (const [token, entry] of accessTokens) {
    if (entry.expires_at_ms + 60000 <= now) accessTokens.delete(token);
  }
  for (const [token, entry] of refreshTokens) {
    if (entry.expires_at_ms + 600000 <= now) refreshTokens.delete(token);
  }
  while (accessTokens.size > TOKEN_MAX) {
    const first = accessTokens.keys().next().value;
    accessTokens.delete(first);
  }
  while (refreshTokens.size > TOKEN_MAX) {
    const first = refreshTokens.keys().next().value;
    refreshTokens.delete(first);
  }
  for (const [id, fam] of tokenFamilies) {
    if (fam.revoked && now - (fam.revoked_at_ms || 0) > 3600000) tokenFamilies.delete(id);
  }
  for (const [id, ch] of challenges) {
    if (ch.expires_at_ms + 60000 <= now || (ch.used && ch.used_at_ms && now - ch.used_at_ms > 60000)) challenges.delete(id);
  }
  for (const [id, session] of sessions) {
    const endedLongAgo = session.ended && session.ended_at_ms && now - session.ended_at_ms > 300000;
    const expiredLongAgo = session.expires_at_ms <= now && now - session.expires_at_ms > 300000;
    if (endedLongAgo || expiredLongAgo) {
      live.end(session); relations.end(session); rangeLab.end(session); judgment.clear(session);
      play.end(session); sessions.delete(id);
    }
  }
  while (sessions.size > SESSION_MAX) {
    const first = sessions.keys().next().value;
    live.end(sessions.get(first));
    relations.end(sessions.get(first));
    rangeLab.end(sessions.get(first));
    judgment.clear(sessions.get(first));
    play.end(sessions.get(first));
    sessions.delete(first);
  }
  for (const [id, record] of acks) {
    if (record.expires_at_ms > now) break;
    acks.delete(id);
    summaries.delete(id);
  }
  for (const [pid, ban] of playerBans) {
    if (ban.expires_at_ms !== null && ban.expires_at_ms !== undefined && ban.expires_at_ms <= now) playerBans.delete(pid);
  }
  for (const [hash, ban] of hwidBans) {
    if (ban.expires_at_ms !== null && ban.expires_at_ms !== undefined && ban.expires_at_ms <= now) hwidBans.delete(hash);
  }
  pruneReplayCache(now);
}

function readPolicies() {
  const active = JSON.parse(fs.readFileSync(path.join(__dirname, 'policy.json'), 'utf8'));
  let baseline;
  try {
    baseline = JSON.parse(fs.readFileSync(path.join(__dirname, 'policy_baseline.json'), 'utf8'));
  } catch {
    baseline = active;
  }
  return { active, baseline };
}

function decryptEnvelope(buf) {
  if (buf.length < 32) throw new Error('envelope too short');
  const magic = buf.readUInt32LE(0);
  const version = buf.readUInt32LE(4);
  const keyId = buf.readUInt32LE(8);
  const algorithm = buf.readUInt32LE(12);
  const wrappedLen = buf.readUInt32LE(16);
  const nonceLen = buf.readUInt32LE(20);
  const cipherLen = buf.readUInt32LE(24);
  const tagLen = buf.readUInt32LE(28);
  if (magic !== 0x31434745) throw new Error('bad envelope magic');
  if (version !== 1 || keyId !== 1 || algorithm !== 1) throw new Error('unsupported envelope version/key/algorithm');
  if (nonceLen !== 12 || tagLen !== 16 || wrappedLen === 0) throw new Error('invalid envelope lengths');
  const total = 32 + nonceLen + wrappedLen + cipherLen + tagLen;
  if (total !== buf.length) throw new Error('envelope length mismatch');
  const aad = buf.subarray(0, 32);
  const nonce = buf.subarray(32, 32 + nonceLen);
  const wrapped = buf.subarray(32 + nonceLen, 32 + nonceLen + wrappedLen);
  const ciphertext = buf.subarray(32 + nonceLen + wrappedLen, 32 + nonceLen + wrappedLen + cipherLen);
  const tag = buf.subarray(32 + nonceLen + wrappedLen + cipherLen, total);
  const aesKey = crypto.privateDecrypt(
    { key: uploadPrivateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    wrapped
  );
  let part, tail;
  try {
    if (aesKey.length !== 32) throw new Error('wrapped key length is not 32');
    const decipher = crypto.createDecipheriv('aes-256-gcm', aesKey, nonce);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    part = decipher.update(ciphertext);
    tail = decipher.final();
    return Buffer.concat([part,tail]);
  } finally {
    aesKey.fill(0);
    part?.fill(0);
    tail?.fill(0);
  }
}

function signPolicy(policy) {
  const issuedAt = Date.now();
  const expiresAt = issuedAt + Number(process.env.EG_CLOUD_POLICY_TTL_MS || 600000);
  const policyBytes = Buffer.from(JSON.stringify(policy), 'utf8');
  const header = Buffer.alloc(32);
  header.writeUInt32LE(0x31504745, 0); // EGP1
  header.writeUInt32LE(Number(policy.version) >>> 0, 4);
  header.writeUInt32LE(policyBytes.length, 8);
  header.writeUInt32LE(0, 12); // signatureLength filled after signing
  header.writeBigUInt64LE(BigInt(issuedAt), 16);
  header.writeBigUInt64LE(BigInt(expiresAt), 24);
  const domain = Buffer.from('EACGUARD-POLICY-EGP1', 'ascii');
  const signedPrefix = Buffer.alloc(4 + 4 + 4 + 8 + 8);
  signedPrefix.writeUInt32LE(0x31504745, 0);
  signedPrefix.writeUInt32LE(Number(policy.version) >>> 0, 4);
  signedPrefix.writeUInt32LE(policyBytes.length, 8);
  signedPrefix.writeBigUInt64LE(BigInt(issuedAt), 12);
  signedPrefix.writeBigUInt64LE(BigInt(expiresAt), 20);
  const signedData = Buffer.concat([domain, signedPrefix, policyBytes]);
  const signature = crypto.sign('sha256', signedData, {
    key: policyPrivateKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: 32
  });
  header.writeUInt32LE(signature.length, 12);
  return Buffer.concat([header, policyBytes, signature]);
}

function readBody(req, limit, drainOnOverflow = false) {
  const max = limit || MAX_BODY;
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let failed = false;
    req.on('data', (chunk) => {
      if (failed) return;
      total += chunk.length;
      if (total > max) {
        failed = true;
        reject(new HttpError(413, 'body_too_large'));
        if (drainOnOverflow) req.resume();
        else req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => { if (!failed) resolve(Buffer.concat(chunks)); });
    req.on('error', (err) => { if (!failed) reject(err); });
  });
}

async function readJson(req) {
  const body = await readBody(req, MAX_JSON_BODY);
  if (body.length === 0) return {};
  let parsed;
  try {
    parsed = JSON.parse(body.toString('utf8'));
  } catch {
    throw new HttpError(400, 'invalid_json');
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new HttpError(400, 'invalid_json');
  return parsed;
}

function optionalString(value, name) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.length > 4096) throw new HttpError(400, 'invalid_' + name);
  return value;
}

function requiredString(value, name) {
  if (typeof value !== 'string' || value.length === 0 || value.length > 4096)
    throw new HttpError(400, 'missing_or_invalid_' + name);
  return value;
}

function sendJson(res, status, value) {
  const body = Buffer.from(JSON.stringify(value), 'utf8');
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': body.length, 'Cache-Control': 'no-store' });
  res.end(body);
}

/* ---------- sessions / challenges ---------- */

function publicChallenge(ch) {
  return { challenge_id: ch.challenge_id, nonce: ch.nonce, expires_at_ms: ch.expires_at_ms };
}

function issueChallenge(session, kind, ttlMs, now) {
  if (kind === 'session' && session.challenge) {
    const prev = challenges.get(session.challenge.challenge_id);
    if (prev) { prev.used = true; prev.used_at_ms = now; }
  }
  const challenge = {
    challenge_id: (kind === 'attest' ? 'att_' : 'chg_') + crypto.randomBytes(12).toString('hex'),
    nonce: crypto.randomBytes(32).toString('hex'),
    session_id: session.session_id,
    player_id: session.player_id,
    kind,
    created_at_ms: now,
    expires_at_ms: now + ttlMs,
    used: false,
    used_at_ms: null
  };
  challenges.set(challenge.challenge_id, challenge);
  if (kind === 'session') session.challenge = challenge;
  return challenge;
}

function getSessionForPlayer(sessionId, playerId, options) {
  if (typeof sessionId !== 'string' || sessionId.length === 0) throw new HttpError(400, 'missing_session_id');
  const session = sessions.get(sessionId);
  if (!session) throw new HttpError(404, 'session_not_found');
  if (session.player_id !== playerId) throw new HttpError(403, 'session_forbidden');
  if (session.ended && !(options && options.allowEnded)) throw new HttpError(409, 'session_ended');
  return session;
}

function pendingTasks(session, now) {
  return session.tasks.filter(t => !t.revoked && !t.delivered_at_ms && t.expires_at_ms > now);
}

function taskView(task) {
  return {
    task_id: task.task_id,
    session_id: task.session_id,
    kind: task.kind,
    parameters: task.parameters,
    ttl_ms: task.ttl_ms,
    created_at_ms: task.created_at_ms,
    expires_at_ms: task.expires_at_ms
  };
}

function deliverTasks(tasks, now) {
  for (const task of tasks) task.delivered_at_ms = now;
  return tasks.map(taskView);
}

/* ---------- bans / verdicts / acks ---------- */

function normalizeHwidHash(value) {
  if (typeof value !== 'string') return '';
  let s = value.trim().toLowerCase();
  if (s.startsWith('0x')) s = s.slice(2);
  return s;
}

function evidenceHwidCandidates(evidence) {
  const out = new Set();
  const hwid = evidence && evidence.hwid;
  if (!hwid || typeof hwid !== 'object') return out;
  const add = (v) => { const n = normalizeHwidHash(v); if (n) out.add(n); };
  add(hwid.fingerprint);
  add(hwid.machine_guid_sha256);
  add(hwid.smbios_uuid_sha256);
  add(hwid.disk_serial_sha256);
  if (Array.isArray(hwid.mac_sha256)) for (const mac of hwid.mac_sha256) add(mac);
  return out;
}

function activeBan(record, now) {
  if (!record) return null;
  if (record.expires_at_ms !== null && record.expires_at_ms !== undefined && record.expires_at_ms <= now) return null;
  return record;
}

function banStateFor(playerId, hwidCandidates, now) {
  const state = {
    banned: false,
    player_banned: false,
    hwid_banned: false,
    reason: null,
    banned_at_ms: null,
    expires_at_ms: null,
    hwid_hash: null,
    player_id: playerId || null
  };
  const playerBan = playerId ? activeBan(playerBans.get(playerId), now) : null;
  const currentBan = enforceRules && moderationPlayers.has(playerId) ?
    moderation.state(playerId,now).actions.find(a=>a.kind==='ban') : null;
  if (currentBan) {
    state.player_banned=true;
    state.reason='account_banned';
    state.banned_at_ms=currentBan.created_at_ms;
    state.expires_at_ms=currentBan.expires_at_ms;
  }
  if (playerBan) {
    state.player_banned = true;
    state.reason = playerBan.reason;
    state.banned_at_ms = playerBan.banned_at_ms;
    state.expires_at_ms = playerBan.expires_at_ms;
  }
  let hwidBan = null;
  for (const candidate of hwidCandidates || []) {
    const found = activeBan(hwidBans.get(candidate), now);
    if (found) { hwidBan = found; state.hwid_banned = true; state.hwid_hash = candidate; break; }
  }
  if (hwidBan && !state.player_banned) {
    state.reason = hwidBan.reason;
    state.banned_at_ms = hwidBan.banned_at_ms;
    state.expires_at_ms = hwidBan.expires_at_ms;
  }
  state.banned = state.player_banned || state.hwid_banned;
  return state;
}

function buildVerdictView(session, playerId, banState) {
  let record = session ? session.verdict : null;
  if (!record && playerId) record = playerVerdicts.get(playerId) || null;
  const state=enforceRules && moderationPlayers.has(playerId) ? moderation.state(playerId,Date.now()) : null;
  return {
    ...clientRules(state),
    action: record ? record.action : 'unknown',
    effective_action: effectiveAction(banState,state,record?.action ?? 'unknown'),
    banned: banState.banned,
    score: record ? record.score : 0,
    policy_version: record ? record.policy_version : null,
    in_rollout: record ? record.in_rollout : null,
    active_families: record ? record.active_families : [],
    decided_at_ms: record ? record.decided_at_ms : null,
    evidence_sha256: record ? record.evidence_sha256 : null,
    session_id: record ? record.session_id : (session ? session.session_id : null)
  };
}

function effectiveAction(ban,state,decision) {
  if (ban.banned || state?.primary==='ban') return 'ban';
  if (state?.primary==='suspend') return 'suspend';
  if (state?.primary==='restrict' && !['ban_candidate','enforcement_review'].includes(decision)) return 'restrict';
  return decision;
}

function makeEvidenceAck(evidenceSha256, requestId, sessionId, receivedAtMs, playerId) {
  const fields = {
    ack_id: 'ack_' + crypto.randomBytes(12).toString('hex'),
    evidence_sha256: evidenceSha256,
    request_id: requestId,
    session_id: sessionId,
    received_at_ms: receivedAtMs,
    player_id: playerId || null
  };
  const signedPayload = Buffer.from('EACGUARD-EVIDENCE-ACK-V1\n' + JSON.stringify(fields), 'utf8');
  const signature = crypto.sign('sha256', signedPayload, {
    key: policyPrivateKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: 32
  });
  return {
    ...fields,
    signature_alg: 'RSA-PSS-SHA256',
    key_id: 'policy',
    signed_payload: signedPayload.toString('base64'),
    signature: signature.toString('base64')
  };
}

function compareVersions(a, b) {
  const pa = String(a || '0').split('.').map(x => parseInt(x, 10) || 0);
  const pb = String(b || '0').split('.').map(x => parseInt(x, 10) || 0);
  for (let i = 0; i < 3; i++) {
    const x = pa[i] || 0;
    const y = pb[i] || 0;
    if (x < y) return -1;
    if (x > y) return 1;
  }
  return 0;
}

function buildClientVersion(now, clientVersion) {
  const latest = process.env.EG_CLOUD_CLIENT_VERSION || '1.0.0';
  const minimum = process.env.EG_CLOUD_CLIENT_MIN_VERSION || '1.0.0';
  const sha256 = process.env.EG_CLOUD_CLIENT_SHA256 ||
    sha256Hex('eacguard-dev-client-build');
  const version = {
    latest,
    minimum,
    url: process.env.EG_CLOUD_CLIENT_URL || 'https://downloads.example.invalid/eacguard/eac_guard_client.exe',
    sha256,
    notes: process.env.EG_CLOUD_CLIENT_NOTES || 'reference development build metadata',
    issued_at_ms: now,
    expires_at_ms: now + VERSION_TTL_MS
  };
  const signedPayload = Buffer.from('EACGUARD-CLIENT-VERSION-V1\n' + JSON.stringify(version), 'utf8');
  const signature = crypto.sign('sha256', signedPayload, {
    key: policyPrivateKey,
    padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
    saltLength: 32
  });
  const response = {
    ok: true,
    schema: 'eacguard.cloud.client_version.v1',
    signed_payload: signedPayload.toString('base64'),
    signature_alg: 'RSA-PSS-SHA256',
    key_id: 'policy',
    signature: signature.toString('base64'),
    version,
    server_time_ms: now
  };
  if (typeof clientVersion === 'string' && clientVersion.length > 0) {
    response.client_version = clientVersion;
    response.update_required = compareVersions(clientVersion, minimum) < 0;
  }
  return response;
}

/* ---------- TPM2_Quote attestation helpers ---------- */

function certificateFailureCode(prefix, reason) {
  if (reason === 'leaf_expired') return prefix + '_cert_expired';
  if (reason === 'leaf_not_yet_valid') return prefix + '_cert_not_yet_valid';
  if (reason === 'invalid_leaf' || reason === 'leaf_is_ca' || reason === 'leaf_invalid_dates') return prefix + '_cert_invalid';
  return prefix + '_cert_untrusted';
}

function evaluateAkTrust(akCertPem, akPublicKey, now) {
  if (!akCertPem) {
    if (TPM_DEV_SELF_SIGNED) {
      return { trust: 'dev_no_cert', hardware_verified: false, certFingerprint: null, chainFingerprints: [], leaf: null };
    }
    throw new HttpError(400, 'ak_cert_required');
  }
  let certs;
  try { certs = parseCertificatesPem(akCertPem); } catch { throw new HttpError(400, 'ak_cert_invalid'); }
  const leaf = certs[0];
  let leafSpki;
  try { leafSpki = spkiDer(leaf.publicKey); } catch { throw new HttpError(400, 'ak_cert_invalid'); }
  if (!leafSpki.equals(spkiDer(akPublicKey))) throw new HttpError(400, 'ak_public_key_mismatch');
  const chain = verifyCertificateChain(certs, TPM_AK_ROOTS, { now });
  if (chain.trusted) {
    return {
      trust: 'trusted_root',
      hardware_verified: true,
      certFingerprint: chain.leafFingerprint,
      chainFingerprints: chain.chainFingerprints,
      leaf
    };
  }
  if (TPM_DEV_SELF_SIGNED && leaf.ca !== true && isSelfSignedCertificate(leaf, now)) {
    return {
      trust: 'dev_self_signed',
      hardware_verified: false,
      certFingerprint: chain.leafFingerprint,
      chainFingerprints: [chain.leafFingerprint],
      leaf
    };
  }
  throw new HttpError(400, certificateFailureCode('ak', chain.reason));
}

function evaluateEkTrust(ekCertPem, now) {
  let certs;
  try { certs = parseCertificatesPem(ekCertPem); } catch { throw new HttpError(400, 'ek_cert_invalid'); }
  const leaf = certs[0];
  const chain = verifyCertificateChain(certs, TPM_EK_ROOTS, { now });
  if (chain.trusted) {
    return {
      trust: 'trusted_root',
      certFingerprint: chain.leafFingerprint,
      chainFingerprints: chain.chainFingerprints,
      leaf
    };
  }
  if (TPM_DEV_SELF_SIGNED && leaf.ca !== true && isSelfSignedCertificate(leaf, now)) {
    return {
      trust: 'dev_self_signed',
      certFingerprint: chain.leafFingerprint,
      chainFingerprints: [chain.leafFingerprint],
      leaf
    };
  }
  throw new HttpError(400, certificateFailureCode('ek', chain.reason));
}

function decodeBase64Field(value, name, maxBytes) {
  if (typeof value !== 'string' || value.length === 0) throw new HttpError(400, 'missing_or_invalid_' + name);
  const compact = value.replace(/\s+/g, '');
  if (compact.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(compact)) throw new HttpError(400, 'invalid_' + name);
  if (compact.length > Math.ceil(maxBytes / 3) * 4 + 4) throw new HttpError(400, 'invalid_' + name);
  const buf = Buffer.from(compact, 'base64');
  if (buf.length === 0 || buf.length > maxBytes) throw new HttpError(400, 'invalid_' + name);
  return buf;
}

function optionalPemField(value, name) {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string' || value.length === 0 || value.length > 65536) throw new HttpError(400, 'invalid_' + name);
  return value;
}

function tpm2QuoteCapabilities() {
  return {
    request_format: 'tpm2_quote',
    extra_data_format: 'raw_nonce_bytes',
    extra_data_encoding: 'TPMS_ATTEST.extraData must equal the 32 bytes decoded from challenge.nonce (hex)',
    quote_encoding: 'base64(TPMS_ATTEST || TPMT_SIGNATURE), or separate base64 attest and signature fields',
    signature_algorithms: ['rsa-pss-sha256', 'rsa-ssa-sha256', 'ecdsa-sha256'],
    pcr_digest_hash: 'sha256',
    pcr_policy: {
      required_banks: TPM_PCR_POLICY.banks.map((b) => ({ algorithm: b.algorithm, indices: [...b.indices] })),
      expected_digest_required: TPM_PCR_POLICY.expectedDigestHex !== null
    },
    ak_cert_required: !TPM_DEV_SELF_SIGNED,
    dev_self_signed_allowed: TPM_DEV_SELF_SIGNED,
    pcr_selection_format: '[{"algorithm":"sha256","indices":[0,4,7]}]',
    pcr_values_format: '[{"algorithm":"sha256","values":[{"index":0,"value":"<hex>"}]}]'
  };
}

/*
 * Verify a format="tpm2_quote" submission and build the attestation record.
 * The challenge is consumed before cryptographic verification so a failed
 * attempt cannot be retried with the same challenge.
 */
function verifyTpm2QuoteSubmission(body, session, now) {
  const challengeId = requiredString(body.challenge_id, 'challenge_id');
  const challenge = challenges.get(challengeId);
  if (!challenge || challenge.kind !== 'attest' || challenge.session_id !== session.session_id)
    throw new HttpError(400, 'invalid_attestation_challenge');
  if (challenge.used) throw new HttpError(400, 'attestation_challenge_used');
  if (challenge.expires_at_ms <= now) {
    challenge.used = true;
    challenge.used_at_ms = now;
    throw new HttpError(400, 'attestation_challenge_expired');
  }
  challenge.used = true;
  challenge.used_at_ms = now;

  const akPem = requiredString(body.ak_public_key_pem, 'ak_public_key_pem');
  let akPublicKey;
  try { akPublicKey = crypto.createPublicKey(akPem); } catch { throw new HttpError(400, 'invalid_ak_public_key'); }

  let attestParsed;
  let sigParsed;
  try {
    const hasQuote = body.quote !== undefined && body.quote !== null;
    const hasAttest = body.attest !== undefined && body.attest !== null;
    const hasSignature = body.signature !== undefined && body.signature !== null;
    if (hasQuote && (hasAttest || hasSignature)) throw new HttpError(400, 'ambiguous_quote_fields');
    if (hasQuote) {
      const quoteBuf = decodeBase64Field(body.quote, 'quote', 8192);
      const parsed = parseQuoteBundle(quoteBuf);
      attestParsed = parsed.attest;
      sigParsed = parsed.signature;
    } else if (hasAttest && hasSignature) {
      const attestBuf = decodeBase64Field(body.attest, 'attest', 4096);
      const sigBuf = decodeBase64Field(body.signature, 'signature', 4096);
      const parsed = parseQuoteParts(attestBuf, sigBuf);
      attestParsed = parsed.attest;
      sigParsed = parsed.signature;
    } else {
      throw new HttpError(400, 'missing_quote');
    }
  } catch (err) {
    if (err instanceof HttpError) throw err;
    if (err instanceof TpmQuoteError) throw new HttpError(400, err.code);
    throw new HttpError(400, 'invalid_tpm2_quote');
  }

  let sigResult;
  try {
    if (sigParsed.hashAlgId !== TPM_ALG.SHA256) throw new TpmQuoteError('unsupported_signature_algorithm');
    if (attestParsed.pcrDigest.length !== 32) throw new TpmQuoteError('invalid_pcr_digest_length');
    sigResult = verifyQuoteSignature(attestParsed.raw, sigParsed, akPublicKey);
  } catch (err) {
    if (err instanceof TpmQuoteError) throw new HttpError(400, err.code);
    throw new HttpError(400, 'attestation_signature_invalid');
  }

  const expectedExtra = Buffer.from(challenge.nonce, 'hex');
  if (attestParsed.extraData.length !== expectedExtra.length ||
      !crypto.timingSafeEqual(attestParsed.extraData, expectedExtra)) {
    throw new HttpError(400, 'quote_challenge_mismatch');
  }

  let requestSelection = null;
  if (body.pcr_selection !== undefined && body.pcr_selection !== null) {
    try {
      requestSelection = canonicalizePcrSelectionInput(body.pcr_selection);
    } catch (err) {
      if (err instanceof TpmQuoteError) throw new HttpError(400, err.code);
      throw new HttpError(400, 'invalid_pcr_selection');
    }
    if (selectionKey(requestSelection) !== selectionKey(attestParsed.pcrSelection)) {
      throw new HttpError(400, 'pcr_selection_mismatch');
    }
  }

  if (body.pcr_digest !== undefined && body.pcr_digest !== null) {
    if (typeof body.pcr_digest !== 'string' || !/^[0-9a-fA-F]+$/.test(body.pcr_digest) ||
        body.pcr_digest.length % 2 !== 0) {
      throw new HttpError(400, 'invalid_pcr_digest');
    }
    const suppliedDigest = Buffer.from(body.pcr_digest, 'hex');
    if (suppliedDigest.length !== attestParsed.pcrDigest.length ||
        !crypto.timingSafeEqual(suppliedDigest, attestParsed.pcrDigest)) {
      throw new HttpError(400, 'pcr_digest_mismatch');
    }
  }

  if (!policyCoveredBySelection(TPM_PCR_POLICY.banks, attestParsed.pcrSelection)) {
    throw new HttpError(400, 'pcr_policy_mismatch');
  }
  const expectedDigest = TPM_PCR_POLICY.expectedDigestHex
    ? Buffer.from(TPM_PCR_POLICY.expectedDigestHex, 'hex') : null;
  let pcrSource;
  let valuesProvided = false;
  if (body.pcr_values !== undefined && body.pcr_values !== null) {
    valuesProvided = true;
    try {
      const valuesMap = parsePcrValuesInput(body.pcr_values);
      verifyPcrValues(attestParsed.pcrSelection, attestParsed.pcrDigest, valuesMap);
    } catch (err) {
      if (err instanceof TpmQuoteError) throw new HttpError(400, err.code);
      throw new HttpError(400, 'invalid_pcr_values');
    }
    if (expectedDigest) {
      if (!crypto.timingSafeEqual(expectedDigest, attestParsed.pcrDigest)) {
        throw new HttpError(400, 'pcr_policy_mismatch');
      }
      pcrSource = 'values_and_expected_digest';
    } else {
      pcrSource = 'computed_from_values';
    }
  } else {
    if (!expectedDigest) throw new HttpError(400, 'pcr_policy_unverifiable');
    if (!crypto.timingSafeEqual(expectedDigest, attestParsed.pcrDigest)) {
      throw new HttpError(400, 'pcr_policy_mismatch');
    }
    pcrSource = 'configured_expected_digest';
  }

  const akCertPem = optionalPemField(body.ak_cert_pem, 'ak_cert_pem');
  const akTrust = evaluateAkTrust(akCertPem, akPublicKey, now);

  let ekTrust = null;
  let akEkBinding = null;
  const ekCertPem = optionalPemField(body.ek_cert_pem, 'ek_cert_pem');
  if (ekCertPem) {
    ekTrust = evaluateEkTrust(ekCertPem, now);
    const akSan = akTrust.leaf ? tpmSanFromCertificate(akTrust.leaf) : null;
    const ekSan = tpmSanFromCertificate(ekTrust.leaf);
    const binding = compareTpmSans(akSan, ekSan);
    if (binding.binding === 'tpm_san_inconsistent') throw new HttpError(400, 'ak_ek_binding_mismatch');
    akEkBinding = {
      result: binding.binding,
      detail: binding.detail,
      ak_tpm_san: akSan,
      ek_tpm_san: ekSan
    };
  }

  const hardwareVerified = akTrust.trust === 'trusted_root' && akTrust.hardware_verified === true;
  return {
    verified: true,
    format: 'tpm2_quote',
    quote_type: 'TPM2_Quote',
    hardware_verified: hardwareVerified,
    algorithm: sigResult.algorithm,
    signature_algorithm: sigResult.algorithm,
    signature_hash: 'sha256',
    ak_fingerprint: sha256Hex(spkiDer(akPublicKey)),
    ak_cert_fingerprint: akTrust.certFingerprint,
    ak_cert_trust: akTrust.trust,
    root_trust_result: akTrust.trust,
    ak_cert_chain_fingerprints: akTrust.chainFingerprints,
    pcr_digest: attestParsed.pcrDigest.toString('hex'),
    pcr_selection: selectionToJson(attestParsed.pcrSelection),
    pcr_policy: {
      verified: true,
      source: pcrSource,
      required_banks: TPM_PCR_POLICY.banks.map((b) => ({ algorithm: b.algorithm, indices: [...b.indices] })),
      expected_digest_configured: expectedDigest !== null,
      values_supplied: valuesProvided
    },
    pcr_values_verified: valuesProvided,
    ek_cert_fingerprint: ekTrust ? ekTrust.certFingerprint : null,
    ek_cert_trust: ekTrust ? ekTrust.trust : null,
    ek_root_trust_result: ekTrust ? ekTrust.trust : null,
    ak_ek_binding: akEkBinding ? akEkBinding.result : null,
    ak_ek_binding_detail: akEkBinding ? akEkBinding.detail : null,
    ak_tpm_san: akEkBinding ? akEkBinding.ak_tpm_san : null,
    ek_tpm_san: akEkBinding ? akEkBinding.ek_tpm_san : null,
    challenge_id: challengeId,
    nonce_binding: 'extra_data_equals_challenge_nonce',
    extra_data: attestParsed.extraData.toString('hex'),
    qualified_signer: attestParsed.qualifiedSigner.toString('hex'),
    clock_info: {
      clock_ms: attestParsed.clockInfo.clockMs,
      clock: attestParsed.clockInfo.clock,
      reset_count: attestParsed.clockInfo.resetCount,
      restart_count: attestParsed.clockInfo.restartCount,
      safe: attestParsed.clockInfo.safe
    },
    firmware_version: attestParsed.firmwareVersionHex,
    attested_at_ms: now,
    session_id: session.session_id,
    note: hardwareVerified
      ? 'TPM2_Quote structure, TPMS_ATTEST challenge binding, TPMT_SIGNATURE and AK certificate chain verified. PCR policy enforced. EK credential activation and revocation are not checked.'
      : 'TPM2_Quote structure and TPMT_SIGNATURE verified, but AK trust is not rooted in configured trust roots (development self-signed mode). This record is not hardware-rooted.'
  };
}

/* Diagnostic uploads are independent of evidence, scoring and task delivery. */
async function diagnosticRequest(req,res,url,now) {
  const auth=authenticateTelemetry(req,now);
  if (!auth) throw new HttpError(401,'unauthorized');
  const scope=auth.scope ?? 'player/' + auth.player_id;
  const reply=data=>sendJson(res,200,data);
  const path=url.pathname;
  const validateId=id=>{
    if (typeof id!=='string' || !/^[a-f0-9]{32}$/.test(id)) throw new HttpError(400,'invalid_report_id');
    return id;
  };
  if (req.method==='GET') {
    switch (path) {
      case '/v1/features/catalog': return reply({ok:true,feature_catalog:catalog});
      case '/v1/diagnostics/catalog': return reply({ok:true,diagnostic_catalog:diagnosticCatalog});
      case '/v1/diagnostics/receipt':
        return reply({ok:true,receipt:diagnostics.lookup(scope,validateId(url.searchParams.get('id')),now)});
      case '/v1/diagnostics/receipts': return reply({ok:true,receipts:diagnostics.list(scope,now)});
      case '/v1/diagnostics/summary': return reply({ok:true,summary:diagnostics.summary(scope,now)});
    }
  }
  if (req.method==='POST' && path==='/v1/diagnostics/delete') {
    const bytes=await readBody(req,256,true);
    let data;
    try { data=JSON.parse(bytes.toString('utf8')); }
    catch { throw new HttpError(400,'invalid_report_id'); }
    if (!data || Object.keys(data).length!==1) throw new HttpError(400,'invalid_report_id');
    const id=validateId(data.report_id);
    if (!authenticateTelemetry(req,Date.now())) throw new HttpError(401,'unauthorized');
    if (!diagnostics.remove(scope,id)) throw new HttpError(404,'diagnostic_not_found');
    return reply({ok:true,deleted:true});
  }
  if (req.method==='POST' && path==='/v1/diagnostics') {
    const body=await readBody(req,diagnosticCatalog.max_encrypted_bytes,true);
    let plain;
    try {
      if (!authenticateTelemetry(req,Date.now())) throw new HttpError(401,'unauthorized');
      if (auth.kind==='player') checkAccount(auth.player_id,'diagnostics');
      plain=decryptEnvelope(body);
      const report=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(plain));
      const receipt=diagnostics.put(scope,report,body,sha256Hex(plain),Date.now());
      return reply(receipt);
    } catch (e) {
      if (e instanceof DiagnosticError || e instanceof HttpError || e instanceof ModerationError) throw e;
      // Never log a parse exception, encrypted bytes or any report fields.
      throw new HttpError(400,'invalid_diagnostic_envelope');
    } finally {
      plain?.fill(0);
      body.fill(0);
    }
  }
  throw new HttpError(404,'not_found');
}

function taskState(task,now) {
  if (task.revoked) return 'revoked';
  if (task.delivered_at_ms!=null) return 'delivered';
  return task.expires_at_ms<=now ? 'expired' : 'pending';
}

/* ---------- HTTP handler ---------- */
const assets=new Map([
  ['/review',['review.html','text/html']],
  ['/review.js',['review.js','text/javascript']],
  ['/review.css',['review.css','text/css']]
]);

const requestHandler = async (req, res) => {
  try {
    const url = new URL(req.url, 'http://localhost');
    const method = req.method || '';
    const pathname = url.pathname;
    const now = Date.now();
    pruneState(now);
    if (roster.enabled && method==='GET' && assets.has(pathname) && !url.search) {
      const [file,mime]=assets.get(pathname);
      const content=fs.readFileSync(path.join(__dirname,file));
      res.writeHead(200,{'Content-Type':mime+'; charset=utf-8','Cache-Control':'no-store',
        'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer',
        'Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"});
      res.end(content);
      return;
    }
    if (pathname.startsWith('/v1/admin/ops/')) {
      await staffRequest(req,res,url,pathname.slice('/v1/admin/ops/'.length));
      return;
    }
    if (pathname==='/v1/admin/moderation/revoke' && roster.identify(bearerToken(req))) {
      await staffRequest(req,res,url,'revoke');
      return;
    }
    if (pathname==='/v1/session/relations' || pathname==='/v1/session/relations/delete') {
      await sessionSampleRequest(req,res,url);
      return;
    }
    if (pathname==='/v1/session/play-input' || pathname==='/v1/session/play-input/delete' || pathname==='/v1/session/range') {
      await sessionSampleRequest(req,res,url,true);
      return;
    }
    if (pathname==='/v1/session/page-metrics' || pathname==='/v1/session/page-metrics/delete') {
      await pageRequest(req,res,url);
      return;
    }
    if (pathname.startsWith('/v1/admin/moderation/') || pathname==='/v1/moderation/me' ||
        pathname==='/v1/session/heartbeat-challenge') {
      await moderationRequest(req,res,url);
      return;
    }
    if (pathname==='/v1/features/catalog' || pathname==='/v1/diagnostics' ||
        pathname.startsWith('/v1/diagnostics/')) {
      await diagnosticRequest(req,res,url,now);
      return;
    }
    if (method==='GET' && (pathname==='/v1/session/task-summary' || pathname==='/v1/session/task-status')) {
      const auth=requirePlayer(req,now);
      const session=getSessionForPlayer(url.searchParams.get('session_id'),auth.player_id,{allowEnded:true});
      if (session.expires_at_ms<=now) throw new HttpError(410,'session_expired');
      if (pathname==='/v1/session/task-summary') {
        const counts={pending:0,delivered:0,expired:0,revoked:0};
        for (const task of session.tasks) ++counts[taskState(task,now)];
        sendJson(res,200,{ok:true,ended:session.ended,counts,total:session.tasks.length});
      } else {
        const id=requiredString(url.searchParams.get('task_id'),'task_id');
        const task=session.tasks.find(t=>t.task_id===id);
        if (!task) throw new HttpError(404,'task_not_found');
        sendJson(res,200,{ok:true,task_id:id,state:taskState(task,now),created_at_ms:task.created_at_ms,
          expires_at_ms:task.expires_at_ms,delivered_at_ms:task.delivered_at_ms});
      }
      return;
    }

    if (method === 'GET' && pathname === '/health') {
      sendJson(res, 200, { ok: true, service: 'eacguard-cloud', version: 1, time_ms: now });
      return;
    }

    if (method === 'GET' && pathname === '/v1/policy') {
      const cohort = url.searchParams.get('cohort') || 'anonymous';
      const { active, baseline } = readPolicies();
      const chosen = choosePolicy(active, baseline, cohort);
      const blob = signPolicy(chosen.policy);
      console.log('[policy] cohort=' + cohort + ' version=' + chosen.policy.version + ' in_rollout=' + chosen.inRollout);
      res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': blob.length });
      res.end(blob);
      return;
    }

    if (method === 'GET' && pathname === '/v1/client/version') {
      sendJson(res, 200, buildClientVersion(now, url.searchParams.get('client_version') || ''));
      return;
    }

    /* ----- authentication ----- */

    if (method === 'POST' && pathname === '/v1/auth/login') {
      const body = await readJson(req);
      const username = body.username;
      const password = body.password;
      if (typeof username !== 'string' || username.length === 0 || typeof password !== 'string' || password.length === 0)
        throw new HttpError(400, 'missing_credentials');
      optionalString(body.device_id, 'device_id');
      optionalString(body.client_version, 'client_version');
      const user = USERS.get(username);
      if (!user || !safeEqual(password, user.password)) throw new HttpError(401, 'invalid_credentials');
      checkAccount(user.player_id,'auth');
      const familyId = 'fam_' + crypto.randomBytes(12).toString('hex');
      const tokens = issueTokenPair(username, user.player_id, familyId, now);
      console.log('[auth] login user=' + username + ' player=' + user.player_id);
      sendJson(res, 200, {
        ok: true,
        token_type: 'Bearer',
        username,
        player_id: user.player_id,
        ...tokens
      });
      return;
    }

    if (method === 'POST' && pathname === '/v1/auth/refresh') {
      const body = await readJson(req);
      const refreshToken = body.refresh_token;
      if (typeof refreshToken !== 'string' || refreshToken.length === 0)
        throw new HttpError(400, 'missing_refresh_token');
      const entry = refreshTokens.get(refreshToken);
      if (!entry) throw new HttpError(401, 'invalid_refresh_token');
      if (entry.used) {
        // Rotation reuse: revoke the whole token family.
        revokeFamily(entry.family_id, now);
        console.log('[auth] refresh token reuse detected; family revoked family=' + entry.family_id);
        throw new HttpError(401, 'refresh_token_reused');
      }
      if (entry.expires_at_ms <= now) {
        refreshTokens.delete(refreshToken);
        throw new HttpError(401, 'refresh_token_expired');
      }
      const family = tokenFamilies.get(entry.family_id);
      if (!family || family.revoked) throw new HttpError(401, 'refresh_token_revoked');
      checkAccount(entry.player_id,'auth');
      entry.used = true;
      entry.used_at_ms = now;
      const tokens = issueTokenPair(entry.username, entry.player_id, entry.family_id, now);
      console.log('[auth] refresh user=' + entry.username + ' player=' + entry.player_id);
      sendJson(res, 200, {
        ok: true,
        token_type: 'Bearer',
        username: entry.username,
        player_id: entry.player_id,
        ...tokens
      });
      return;
    }

    /* ----- sessions ----- */

    if (method === 'POST' && pathname === '/v1/session/create') {
      const auth = requirePlayer(req, now);
      const body = await readJson(req);
      const deviceId = optionalString(body.device_id, 'device_id');
      const hwidFingerprint = optionalString(body.hwid_fingerprint, 'hwid_fingerprint');
      const clientVersion = optionalString(body.client_version, 'client_version');
      const createdAt = Date.now();
      requirePlayer(req,createdAt);
      const account=checkAccount(auth.player_id,'new_sessions',createdAt);
      const sessionId = 'sess_' + crypto.randomBytes(16).toString('hex');
      const session = {
        session_id: sessionId,
        player_id: auth.player_id,
        username: auth.username,
        device_id: deviceId || null,
        hwid_fingerprint: hwidFingerprint || null,
        hwid_candidates: [],
        client_version: clientVersion || null,
        created_at_ms: createdAt,
        expires_at_ms: createdAt + SESSION_TTL_MS,
        last_heartbeat_ms: null,
        last_sequence: 0,
        heartbeat_interval_ms: HEARTBEAT_INTERVAL_MS,
        challenge: null,
        verdict: null,
        attestation: null,
        tasks: [],
        ended: false,
        ended_at_ms: null
      };
      const normalizedHwid = normalizeHwidHash(hwidFingerprint);
      if (normalizedHwid) session.hwid_candidates.push(normalizedHwid);
      sessions.set(sessionId, session);
      if (deviceId==='range-v14' || deviceId==='range-v14-eval') lab.warm();
      const challenge = issueChallenge(session, 'session', CHALLENGE_TTL_MS, createdAt);
      const { active } = readPolicies();
      const ban = banStateFor(session.player_id, session.hwid_candidates, createdAt);
      countObserved(account,'sessions_created');
      console.log('[session] create session=' + sessionId + ' player=' + session.player_id);
      sendJson(res, 200, {
        ok: true,
        session_id: sessionId,
        player_id: session.player_id,
        username: session.username,
        device_id: session.device_id,
        hwid_fingerprint: session.hwid_fingerprint,
        client_version: session.client_version,
        created_at_ms: createdAt,
        expires_at_ms: session.expires_at_ms,
        heartbeat_interval_ms: session.heartbeat_interval_ms,
        policy_version: active.version,
        challenge: publicChallenge(challenge),
        challenge_response_format: 'sha256_hex(nonce + "|" + session_id + "|" + sequence)',
        ...clientRules(account),
        ban,
        server_time_ms: createdAt
      });
      return;
    }

    if (method === 'POST' && pathname === '/v1/session/end') {
      const auth = requirePlayer(req, now);
      const body = await readJson(req);
      const session = getSessionForPlayer(body.session_id, auth.player_id, { allowEnded: true });
      const endedAt = Date.now();
      if (session.ended) {
        sendJson(res, 200, {
          ok: true, session_id: session.session_id, already_ended: true,
          ended_at_ms: session.ended_at_ms, revoked_challenges: 0, revoked_tasks: 0,
          server_time_ms: endedAt
        });
        return;
      }
      let revokedChallenges = 0;
      for (const challenge of challenges.values()) {
        if (challenge.session_id === session.session_id && !challenge.used) {
          challenge.used = true;
          challenge.used_at_ms = endedAt;
          revokedChallenges++;
        }
      }
      let revokedTasks = 0;
      for (const task of session.tasks) {
        if (!task.revoked && !task.delivered_at_ms && task.expires_at_ms > endedAt) {
          task.revoked = true;
          revokedTasks++;
        }
      }
      session.ended = true;
      live.end(session);
      relations.end(session);
      rangeLab.end(session);
      judgment.clear(session);
      play.end(session);
      session.ended_at_ms = endedAt;
      console.log('[session] end session=' + session.session_id + ' revoked_challenges=' + revokedChallenges + ' revoked_tasks=' + revokedTasks);
      sendJson(res, 200, {
        ok: true,
        session_id: session.session_id,
        ended_at_ms: endedAt,
        revoked_challenges: revokedChallenges,
        revoked_tasks: revokedTasks,
        server_time_ms: endedAt
      });
      return;
    }

    if (method === 'POST' && pathname === '/v1/session/heartbeat') {
      const auth = requirePlayer(req, now);
      const body = await readJson(req);
      const session = getSessionForPlayer(body.session_id, auth.player_id);
      const beatAt = Date.now();
      if (session.expires_at_ms <= beatAt) throw new HttpError(410, 'session_expired');
      requirePlayer(req,beatAt);
      const account=checkAccount(session.player_id,'heartbeat',beatAt);
      const requireProof=account?.required_features.includes('heartbeat_challenge');
      if (requireProof &&
          (!body.challenge_id || !body.challenge_response)) denied(account,'heartbeat_challenge_required');
      const sequence = body.sequence;
      if (!Number.isInteger(sequence) || sequence <= 0) throw new HttpError(400, 'invalid_sequence');
      if (sequence <= session.last_sequence) throw new HttpError(409, 'non_sequential_heartbeat');
      // Preserve V8 sequence semantics unless proof is required. In that mode a
      // failed proof consumes its nonce, but cannot advance the accepted sequence.
      if (!requireProof) session.last_sequence = sequence;
      let nextChallenge = null;
      if (body.challenge_id !== undefined || body.challenge_response !== undefined) {
        if (typeof body.challenge_id !== 'string' || body.challenge_id.length === 0 ||
            typeof body.challenge_response !== 'string' || body.challenge_response.length === 0)
          throw new HttpError(400, 'invalid_challenge_fields');
        const challenge = challenges.get(body.challenge_id);
        if (!challenge || challenge.kind !== 'session' || challenge.session_id !== session.session_id)
          throw new HttpError(400, 'invalid_challenge');
        if (challenge.used) throw new HttpError(400, 'challenge_used');
        if (challenge.expires_at_ms <= beatAt) {
          challenge.used = true;
          challenge.used_at_ms = beatAt;
          throw new HttpError(400, 'challenge_expired');
        }
        challenge.used = true;
        challenge.used_at_ms = beatAt;
        const expected = sha256Hex(challenge.nonce + '|' + session.session_id + '|' + String(sequence));
        if (!safeEqual(body.challenge_response.toLowerCase(), expected))
          throw new HttpError(400, 'invalid_challenge_response');
        automatic.proved(session);
        nextChallenge = issueChallenge(session, 'session', CHALLENGE_TTL_MS, beatAt);
      }
      if (requireProof) session.last_sequence = sequence;
      session.last_heartbeat_ms = beatAt;
      session.expires_at_ms = beatAt + SESSION_TTL_MS;
      const pending = account?.restrictions.includes('task_delivery') ? [] : pendingTasks(session, beatAt);
      const tasks = deliverTasks(pending, beatAt);
      countObserved(account,'heartbeats');
      countObserved(account,'tasks_delivered',tasks.length);
      const ban = banStateFor(session.player_id, session.hwid_candidates, beatAt);
      const verdict = buildVerdictView(session, session.player_id, ban);
      const { active } = readPolicies();
      sendJson(res, 200, {
        ok: true,
        session_id: session.session_id,
        sequence,
        ...clientRules(account),
        server_time_ms: beatAt,
        expires_at_ms: session.expires_at_ms,
        next_heartbeat_interval_ms: session.heartbeat_interval_ms,
        verdict,
        ban,
        pending_task_count: pending.length,
        tasks,
        challenge: nextChallenge ? publicChallenge(nextChallenge) : null,
        policy_version: active.version
      });
      return;
    }

    if (method === 'GET' && pathname === '/v1/verdict') {
      const auth = requirePlayer(req, now);
      const sessionId = url.searchParams.get('session_id');
      const session = sessionId ? getSessionForPlayer(sessionId, auth.player_id, { allowEnded: true }) : null;
      const candidates = session ? session.hwid_candidates : [];
      const ban = banStateFor(auth.player_id, candidates, now);
      const verdict = buildVerdictView(session, auth.player_id, ban);
      sendJson(res, 200, {
        ok: true,
        player_id: auth.player_id,
        session_id: session ? session.session_id : null,
        verdict,
        ban,
        server_time_ms: now
      });
      return;
    }

    if (method === 'GET' && pathname === '/v1/session/scan-tasks') {
      const auth = requirePlayer(req, now);
      const session = getSessionForPlayer(url.searchParams.get('session_id'), auth.player_id);
      const at = Date.now();
      if (session.expires_at_ms <= at) throw new HttpError(410, 'session_expired');
      const account=checkAccount(session.player_id,'task_delivery',at);
      const pending = pendingTasks(session, at);
      const tasks = deliverTasks(pending, at);
      countObserved(account,'tasks_delivered',tasks.length);
      sendJson(res, 200, {
        ok: true,
        session_id: session.session_id,
        server_time_ms: at,
        pending_task_count: tasks.length,
        tasks
      });
      return;
    }

    /* ----- admin ----- */

    if (method === 'POST' && pathname === '/v1/admin/ban') {
      requireAdmin(req);
      const body = await readJson(req);
      const playerId = optionalString(body.player_id, 'player_id');
      const hwidRaw = optionalString(body.hwid_hash, 'hwid_hash');
      const hwidHash = normalizeHwidHash(hwidRaw);
      if (!playerId && !hwidHash) throw new HttpError(400, 'missing_ban_target');
      const reason = optionalString(body.reason, 'reason') || 'manual';
      let evidenceIds = [];
      if (body.evidence_ids !== undefined && body.evidence_ids !== null) {
        if (!Array.isArray(body.evidence_ids) || body.evidence_ids.length > 256 ||
            body.evidence_ids.some(v => typeof v !== 'string' || v.length > 512))
          throw new HttpError(400, 'invalid_evidence_ids');
        evidenceIds = body.evidence_ids.slice();
      }
      let durationMs = null;
      if (body.duration_ms !== undefined && body.duration_ms !== null) {
        if (typeof body.duration_ms !== 'number' || !Number.isFinite(body.duration_ms) || body.duration_ms <= 0)
          throw new HttpError(400, 'invalid_duration_ms');
        durationMs = Math.min(Math.floor(body.duration_ms), 365 * 24 * 3600 * 1000);
      }
      const expiresAt = durationMs !== null ? now + durationMs : null;
      const playerBan = playerId ? {
        player_id: playerId,
        reason,
        evidence_ids: evidenceIds,
        hwid_hash: hwidHash || null,
        banned_at_ms: now,
        expires_at_ms: expiresAt,
        duration_ms: durationMs
      } : null;
      const hwidBan = hwidHash ? {
        hwid_hash: hwidHash,
        player_id: playerId || null,
        reason,
        evidence_ids: evidenceIds,
        banned_at_ms: now,
        expires_at_ms: expiresAt,
        duration_ms: durationMs
      } : null;
      legacyAdminEvent('legacy_ban',playerId,hwidHash,{playerBan,hwidBan});
      if (playerBan) playerBans.set(playerId, playerBan);
      if (hwidBan) hwidBans.set(hwidHash, hwidBan);
      console.log('[admin] ban player_target=' + !!playerId + ' hardware_target=' + !!hwidHash);
      sendJson(res, 200, { ok: true, ban: playerBan, hwid_ban: hwidBan, server_time_ms: now });
      return;
    }

    if (method === 'POST' && pathname === '/v1/admin/unban') {
      requireAdmin(req);
      const body = await readJson(req);
      const playerId = optionalString(body.player_id, 'player_id');
      const hwidRaw = optionalString(body.hwid_hash, 'hwid_hash');
      const hwidHash = normalizeHwidHash(hwidRaw);
      if (!playerId && !hwidHash) throw new HttpError(400, 'missing_ban_target');
      legacyAdminEvent('legacy_unban',playerId,hwidHash,{removePlayer:playerId,removeHardware:hwidHash});
      const playerRemoved = playerId ? playerBans.delete(playerId) : false;
      let hwidRemoved = false;
      if (hwidHash && hwidBans.delete(hwidHash)) hwidRemoved = true;
      if (playerId) {
        for (const [hash, ban] of hwidBans) {
          if (ban.player_id === playerId) { hwidBans.delete(hash); hwidRemoved = true; }
        }
      }
      console.log('[admin] unban player_removed=' + playerRemoved + ' hwid_removed=' + hwidRemoved);
      sendJson(res, 200, {
        ok: true,
        player_id: playerId || null,
        hwid_hash: hwidHash || null,
        player_unbanned: playerRemoved,
        hwid_unbanned: hwidRemoved,
        server_time_ms: now
      });
      return;
    }

    if (method === 'GET' && pathname === '/v1/admin/hwid-ban') {
      requireAdmin(req);
      const hash = normalizeHwidHash(url.searchParams.get('hash') || '');
      if (!hash) throw new HttpError(400, 'missing_hash');
      const ban = activeBan(hwidBans.get(hash), now) || null;
      legacyAdminEvent('legacy_hwid_query',null,true);
      sendJson(res, 200, { ok: true, hash, banned: !!ban, ban, server_time_ms: now });
      return;
    }

    if (method === 'POST' && pathname === '/v1/admin/scan-task') {
      requireAdmin(req);
      const body = await readJson(req);
      const sessionId = requiredString(body.session_id, 'session_id');
      const session = sessions.get(sessionId);
      if (!session) throw new HttpError(404, 'session_not_found');
      if (session.ended) throw new HttpError(409, 'session_ended');
      checkAccount(session.player_id,'enqueue');
      const kind = requiredString(body.kind, 'kind');
      if (kind.length > 128) throw new HttpError(400, 'invalid_kind');
      let parameters = {};
      if (body.parameters !== undefined && body.parameters !== null) {
        if (typeof body.parameters !== 'object' || Array.isArray(body.parameters))
          throw new HttpError(400, 'invalid_parameters');
        parameters = body.parameters;
      }
      let ttlMs = SCAN_TASK_TTL_MS;
      if (body.ttl_ms !== undefined && body.ttl_ms !== null) {
        if (typeof body.ttl_ms !== 'number' || !Number.isFinite(body.ttl_ms) || body.ttl_ms <= 0)
          throw new HttpError(400, 'invalid_ttl_ms');
        ttlMs = Math.min(Math.floor(body.ttl_ms), SCAN_TASK_TTL_MAX_MS);
      }
      const at = Date.now();
      const task = {
        task_id: 'task_' + crypto.randomBytes(12).toString('hex'),
        session_id: session.session_id,
        kind,
        parameters,
        ttl_ms: ttlMs,
        created_at_ms: at,
        expires_at_ms: at + ttlMs,
        delivered_at_ms: null,
        revoked: false
      };
      legacyAdminEvent('legacy_scan_task',session.player_id);
      session.tasks.push(task);
      console.log('[admin] scan-task queued task=' + task.task_id);
      sendJson(res, 200, { ok: true, task: taskView(task), pending_task_count: pendingTasks(session, at).length, server_time_ms: at });
      return;
    }

    /* ----- attestation: format "reference" envelope or "tpm2_quote" ----- */

    if (method === 'POST' && pathname === '/v1/attest/challenge') {
      const auth = requirePlayer(req, now);
      const body = await readJson(req);
      const sessionId = (typeof body.session_id === 'string' && body.session_id)
        ? body.session_id : (url.searchParams.get('session_id') || '');
      const session = getSessionForPlayer(sessionId, auth.player_id);
      const at = Date.now();
      checkAccount(session.player_id,'attestation',at);
      if (session.expires_at_ms <= at) throw new HttpError(410, 'session_expired');
      const challenge = issueChallenge(session, 'attest', ATTEST_CHALLENGE_TTL_MS, at);
      sendJson(res, 200, {
        ok: true,
        session_id: session.session_id,
        challenge: { ...publicChallenge(challenge), purpose: 'attestation' },
        signed_message_format: 'utf8(challenge_id + ":" + nonce) || pcr_digest_bytes',
        signature_algorithms: ['rsa-pss-sha256', 'ecdsa-sha256'],
        limitation: 'Reference attestation envelope only; not TPM2_Quote / TPM AK certificate-chain validation.',
        formats: {
          reference: {
            request_format: 'reference',
            signed_message_format: 'utf8(challenge_id + ":" + nonce) || pcr_digest_bytes',
            signature_algorithms: ['rsa-pss-sha256', 'ecdsa-sha256'],
            hardware_verified: false,
            limitation: 'Reference attestation envelope only; not TPM2_Quote / TPM AK certificate-chain validation.'
          },
          tpm2_quote: tpm2QuoteCapabilities()
        },
        server_time_ms: at
      });
      return;
    }

    if (method === 'POST' && pathname === '/v1/attest/tpm') {
      const auth = requirePlayer(req, now);
      const body = await readJson(req);
      const sessionId = requiredString(body.session_id, 'session_id');
      const session = getSessionForPlayer(sessionId, auth.player_id);
      checkAccount(session.player_id,'attestation');
      const rawFormat = body.format;
      if (rawFormat !== undefined && rawFormat !== null && typeof rawFormat !== 'string')
        throw new HttpError(400, 'invalid_attestation_format');
      const format = (rawFormat === undefined || rawFormat === null || rawFormat === '' || rawFormat === 'reference')
        ? 'reference' : rawFormat;
      if (format === 'tpm2_quote') {
        const attestation = verifyTpm2QuoteSubmission(body, session, now);
        session.attestation = attestation;
        console.log('[attest] verified session=' + session.session_id + ' format=tpm2_quote algorithm=' + attestation.algorithm +
                    ' ak=' + attestation.ak_fingerprint.slice(0, 16) + ' trust=' + attestation.ak_cert_trust +
                    ' hardware_verified=' + attestation.hardware_verified + ' pcr_source=' + attestation.pcr_policy.source);
        sendJson(res, 200, {
          ok: true,
          verified: true,
          hardware_verified: attestation.hardware_verified,
          format: 'tpm2_quote',
          session_id: session.session_id,
          attestation,
          limitations: [
            'EK credential activation (TPM2_MakeCredential/ActivateCredential) is not performed; AK-to-EK binding is limited to TPM subjectAltName manufacturer/model comparison when certificates carry it.',
            'TPM vendor EK endorsement semantics, certificate revocation and TPM2 spec edge cases (clock rollback, firmware version policy) are not validated.',
            'hardware_verified=true means the AK certificate chains to a configured trust root and the TPM2_Quote signature and PCR policy verified; it does not by itself prove which physical TPM produced the quote.'
          ],
          server_time_ms: now
        });
        return;
      }
      if (format !== 'reference') throw new HttpError(400, 'unsupported_attestation_format');
      const challengeId = requiredString(body.challenge_id, 'challenge_id');
      const pem = requiredString(body.ak_public_key_pem, 'ak_public_key_pem');
      const signatureB64 = requiredString(body.signature, 'signature');
      const algorithmRaw = requiredString(body.signature_algorithm, 'signature_algorithm');
      const pcrDigest = requiredString(body.pcr_digest, 'pcr_digest');
      const algorithm = algorithmRaw.toLowerCase().replace(/_/g, '-');
      if (algorithm !== 'rsa-pss-sha256' && algorithm !== 'ecdsa-sha256')
        throw new HttpError(400, 'unsupported_signature_algorithm');
      if (!/^[0-9a-fA-F]+$/.test(pcrDigest) || pcrDigest.length % 2 !== 0)
        throw new HttpError(400, 'invalid_pcr_digest');
      if (!/^[A-Za-z0-9+/=\s]+$/.test(signatureB64)) throw new HttpError(400, 'invalid_signature_encoding');
      const signature = Buffer.from(signatureB64, 'base64');
      if (signature.length === 0) throw new HttpError(400, 'invalid_signature_encoding');
      const challenge = challenges.get(challengeId);
      if (!challenge || challenge.kind !== 'attest' || challenge.session_id !== session.session_id)
        throw new HttpError(400, 'invalid_attestation_challenge');
      if (challenge.used) throw new HttpError(400, 'attestation_challenge_used');
      const at = Date.now();
      if (challenge.expires_at_ms <= at) {
        challenge.used = true;
        challenge.used_at_ms = at;
        throw new HttpError(400, 'attestation_challenge_expired');
      }
      challenge.used = true;
      challenge.used_at_ms = at;
      let publicKey;
      try {
        publicKey = crypto.createPublicKey(pem);
      } catch {
        throw new HttpError(400, 'invalid_ak_public_key');
      }
      const keyType = publicKey.asymmetricKeyType;
      if ((algorithm === 'rsa-pss-sha256' && keyType !== 'rsa') ||
          (algorithm === 'ecdsa-sha256' && keyType !== 'ec')) {
        throw new HttpError(400, 'key_type_mismatch');
      }
      const pcrBytes = Buffer.from(pcrDigest, 'hex');
      const signedData = Buffer.concat([Buffer.from(challengeId + ':' + challenge.nonce, 'utf8'), pcrBytes]);
      let verified = false;
      try {
        if (algorithm === 'rsa-pss-sha256') {
          verified = crypto.verify('sha256', signedData, {
            key: publicKey,
            padding: crypto.constants.RSA_PKCS1_PSS_PADDING,
            saltLength: 32
          }, signature);
        } else {
          verified = crypto.verify('sha256', signedData, { key: publicKey, dsaEncoding: 'der' }, signature);
        }
      } catch {
        verified = false;
      }
      if (!verified) throw new HttpError(400, 'attestation_signature_invalid');
      const attestation = {
        verified: true,
        format: 'reference',
        quote_type: 'reference_envelope',
        hardware_verified: false,
        root_trust_result: 'not_applicable',
        algorithm,
        ak_fingerprint: sha256Hex(publicKey.export({ type: 'spki', format: 'der' })),
        pcr_digest: pcrDigest.toLowerCase(),
        challenge_id: challengeId,
        attested_at_ms: at,
        session_id: session.session_id,
        note: 'Reference attestation envelope; no TPM2_Quote, AK certificate chain, PCR quote validation or EK endorsement proof.'
      };
      session.attestation = attestation;
      console.log('[attest] verified session=' + session.session_id + ' algorithm=' + algorithm + ' ak=' + attestation.ak_fingerprint.slice(0, 16));
      sendJson(res, 200, {
        ok: true,
        verified: true,
        hardware_verified: false,
        format: 'reference',
        session_id: session.session_id,
        attestation,
        limitation: 'Reference attestation envelope only; not TPM2_Quote / TPM AK certificate-chain validation.',
        server_time_ms: at
      });
      return;
    }

    /* ----- evidence ack lookup ----- */

    if (method === 'GET' && pathname === '/v1/evidence/ack') {
      const auth = authenticateTelemetry(req, now);
      if (!auth) throw new HttpError(401, 'unauthorized');
      const id = url.searchParams.get('id') || '';
      if (!id) throw new HttpError(400, 'missing_ack_id');
      const record = acks.get(id);
      if (!record || record.expires_at_ms <= now) {
        acks.delete(id);
        summaries.delete(id);
        throw new HttpError(404, 'ack_not_found');
      }
      if (record.player_id && auth.kind === 'player' && auth.player_id !== record.player_id)
        throw new HttpError(403, 'ack_forbidden');
      sendJson(res, 200, {
        ok: true,
        ack: record.ack,
        feature_summary: record.scope === (auth.scope ?? 'player/' + auth.player_id) ?
          summaries.get(id) ?? null : null,
        ...(url.searchParams.get('catalog') === '1' ? { feature_catalog: catalog } : {}),
        player_id: record.player_id,
        server_time_ms: now
      });
      return;
    }

    /* ----- telemetry (Round-8 contract + ack/ban extensions) ----- */

    if (method === 'POST' && pathname === '/v1/telemetry') {
      const auth = authenticateTelemetry(req, now);
      if (!auth) { sendJson(res, 401, { accepted: false, error: 'unauthorized' }); return; }
      const body = await readBody(req, MAX_BODY);
      if (!authenticateTelemetry(req,Date.now())) throw new HttpError(401,'unauthorized');
      const plain = decryptEnvelope(body);
      const evidenceSha256 = sha256Hex(plain);
      const evidence = JSON.parse(plain.toString('utf8'));
      const wireSchema = evidence?.schema;
      if (wireSchema !== standardSchema && wireSchema !== compactSchema) {
        sendJson(res, 400, { accepted: false, error: 'unsupported_schema' }); return;
      }
      if (typeof evidence.session_id !== 'string' || evidence.session_id.length === 0 ||
          typeof evidence.request_id !== 'string' || evidence.request_id.length < 16) {
        sendJson(res, 400, { accepted: false, error: 'missing_session_or_request_id' }); return;
      }
      const sentAt = Number(evidence.sent_at_ms);
      if (!Number.isFinite(sentAt) || Math.abs(now - sentAt) > MAX_CLOCK_SKEW_MS) {
        sendJson(res, 400, { accepted: false, error: 'stale_or_invalid_timestamp' }); return;
      }
      const evidenceSession = sessions.get(evidence.session_id);
      if (evidenceSession && auth.kind!=='player')
        throw new HttpError(403,'session_requires_player');
      if (auth.kind === 'player' && evidenceSession && evidenceSession.player_id !== auth.player_id) {
        sendJson(res, 403, { accepted: false, error: 'session_owner_mismatch' }); return;
      }
      const receivedAt = Date.now();
      const scope = auth.scope ?? 'player/' + auth.player_id;
      const replayKey = JSON.stringify([scope, evidence.session_id, evidence.request_id]);
      const cached = replayCache.get(replayKey);
      const ownerId=evidenceSession?.player_id ?? auth.player_id ??
        (cached && cached.expiresAt>receivedAt ? cached.response.player_id : null);
      let account=checkAccount(ownerId,'evidence_upload',receivedAt);
      if (account?.required_features.includes('bound_session') &&
          (auth.kind!=='player' || !evidenceSession || evidenceSession.ended ||
           evidenceSession.expires_at_ms<=receivedAt)) denied(account,'bound_session_required');
      if (account?.required_features.includes('versioned_reports') && evidence.collection?.version!==1)
        denied(account,'versioned_report_required');
      if (cached && cached.expiresAt > receivedAt) {
        if (cached.response.ack.evidence_sha256 !== evidenceSha256)
          throw new HttpError(409, 'request_content_conflict');
        const id = cached.response.ack.ack_id;
        const available = acks.get(id)?.expires_at_ms > receivedAt;
        const candidates=evidenceHwidCandidates(evidence);
        for (const candidate of evidenceSession?.hwid_candidates ?? []) candidates.add(candidate);
        const current=banStateFor(ownerId,candidates,receivedAt);
        sendJson(res, 200, { ...cached.response, ...clientRules(account), duplicate:true, ack_available:available,
          ban:current,effective_action:effectiveAction(current,account,cached.response.decision.action),
          feature_summary: available ? uploadSummary(summaries.get(id) ?? projectReport(evidence),url) : null });
        return;
      }
      if (cached) replayCache.delete(replayKey);
      if (/^sess_[a-f0-9]{32}$/.test(evidence.session_id) &&
          (!evidenceSession || evidenceSession.ended || evidenceSession.expires_at_ms<=receivedAt))
        throw new HttpError(410,'inactive_evidence_session');
      const summary = projectReport(evidence);
      const { active, baseline } = readPolicies();
      const owner = evidence?.options?.cohort || evidence?.session_id || 'anonymous';
      const chosen = choosePolicy(active, baseline, owner);
      const reviewable=roster.enabled && auth.kind==='player' && evidenceSession &&
        !evidenceSession.ended && evidenceSession.expires_at_ms>receivedAt &&
        moderationPlayers.has(evidenceSession.player_id);
      const {decision,context}=evaluateWithContext(evidence,chosen.policy,chosen.inRollout,summary,
        reviewable ? live.inputs(evidenceSession,receivedAt) : null);
      const hwidSet = evidenceHwidCandidates(evidence);
      if (evidenceSession) for (const c of evidenceSession.hwid_candidates) hwidSet.add(c);
      const hwidList = [...hwidSet];
      const playerId = evidenceSession ? evidenceSession.player_id : (auth.kind === 'player' ? auth.player_id : null);
      const verdictRecord = {
        action: decision.action,
        score: decision.score,
        policy_version: chosen.policy.version,
        in_rollout: chosen.inRollout,
        active_families: decision.active_families,
        decided_at_ms: now,
        session_id: evidence.session_id,
        evidence_sha256: evidenceSha256,
        request_id: evidence.request_id
      };
      if (evidenceSession) {
        evidenceSession.verdict = verdictRecord;
        for (const c of hwidList) {
          if (!evidenceSession.hwid_candidates.includes(c)) evidenceSession.hwid_candidates.push(c);
        }
      }
      if (playerId) playerVerdicts.set(playerId, verdictRecord);
      const ban = banStateFor(playerId, hwidList, now);
      const ack = makeEvidenceAck(evidenceSha256, evidence.request_id, evidence.session_id, receivedAt, playerId);
      const action=auth.kind==='player' && evidenceSession && !ban.banned ?
        automatic.rules(evidenceSession,decision,summary,evidence,receivedAt) : undefined;
      if (action?.kind==='suspend') account=moderation.state(playerId,receivedAt);
      acks.set(ack.ack_id, { ack, scope, player_id: playerId, expires_at_ms: receivedAt + ACK_TTL_MS });
      summaries.set(ack.ack_id, summary);
      if (context) {
        live.save(evidenceSession,context,receivedAt);
        play.bind(evidenceSession,context);
        relations.record(evidenceSession,context,decision,evidence.request_id,receivedAt);
        if (reviewable) suggestReview(evidenceSession,'rules',decision.action,receivedAt);
      }
      if (summaries.size > MAX_SUMMARIES) summaries.delete(summaries.keys().next().value);
      const response = {
        accepted: true,
        authenticated: true,
        schema: wireSchema,
        policy_version: chosen.policy.version,
        in_rollout: chosen.inRollout,
        decision,
        effective_action: action?.kind==='suspend' ? 'suspend' : ban.banned ? 'ban' : decision.action,
        player_id: playerId,
        ban,
        ack
      };
      replayCache.set(replayKey, { expiresAt: receivedAt + REPLAY_TTL_MS, response });
      pruneReplayCache(receivedAt);
      console.log('[telemetry] schema=' + evidence.schema + ' session=' + evidence.session_id +
                  ' score=' + decision.score + ' action=' + decision.action +
                  ' policy=' + chosen.policy.version + ' families=' + decision.active_families.join(',') +
                  ' banned=' + ban.banned);
      countObserved(account,'reports');
      sendJson(res, 200, { ...response, ...clientRules(account),...(action ? {response_action:action} : {}),
        effective_action:effectiveAction(ban,account,decision.action),feature_summary:uploadSummary(summary,url) });
      return;
    }

    sendJson(res, 404, { error: 'not_found' });
  } catch (err) {
    if (err instanceof HttpError || err instanceof DiagnosticError || err instanceof ModerationError) {
      sendJson(res, err.status, { ok: false, accepted: false, error: err.code });
      return;
    }
    console.error('[error]', err?.message || err);
    sendJson(res, 400, { ok: false, accepted: false, error: String(err?.message || err) });
  }
};

let server;
if (TLS_ENABLED) {
  server = https.createServer({
    cert: fs.readFileSync(process.env.EG_TLS_CERT),
    key: fs.readFileSync(process.env.EG_TLS_KEY)
  }, requestHandler);
} else {
  server = http.createServer(requestHandler);
}
const scheme = TLS_ENABLED ? 'https' : 'http';
server.listen(PORT, HOST, () => {
  console.log('[eacguard-cloud] listening on ' + scheme + '://' + HOST + ':' + server.address().port);
  console.log('[eacguard-cloud] moderation=' + (moderationPath ? 'sqlite' : 'memory') +
              ' legacy_ban_persistence=' + (persistBans ? '1' : '0') + ' users=' + USERS.size +
              ' admin_token=' + (process.env.EG_CLOUD_ADMIN_TOKEN ? 'env' : 'dev-default') +
              ' dev_user=' + (USERS.has(DEV_USER) && USERS.get(DEV_USER).password === DEV_PASSWORD ? 'default' : 'custom'));
  console.log('[eacguard-cloud] tpm attestation: dev_self_signed=' + (TPM_DEV_SELF_SIGNED ? '1' : '0') +
              ' ak_roots=' + TPM_AK_ROOTS.length + ' ek_roots=' + TPM_EK_ROOTS.length +
              ' pcr_policy=' + TPM_PCR_POLICY.banks.map((b) => b.algorithm + ':' + b.indices.join(',')).join(';') +
              ' expected_pcr_digest=' + (TPM_PCR_POLICY.expectedDigestHex ? 'set' : 'unset'));
});

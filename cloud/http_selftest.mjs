// Reference REST selftest for cloud/server.mjs (development aid, Node built-ins only).
// Usage: <node> cloud/http_selftest.mjs [baseUrl]
// Exercises login/refresh rotation, session lifecycle, challenge-response, admin
// ban/unban/hwid-ban/scan-task, attestation challenge/submit (reference envelope),
// client version signature, telemetry EGC1 upload + signed ack, ack lookup and
// policy signature.
//
// It also runs synthetic TPM2_Quote tests (no TPM required):
// - parser/signature/PCR/trust-chain unit checks against cloud/tpm2_quote.mjs,
// - two isolated server instances (trusted-root mode and dev self-signed mode)
//   started with their own temporary config, exercising success and failure
//   paths over HTTP.
//
// TPM2_Quote HTTP tests spawn child servers with output redirected to files
// (not pipes) and clean them up before exit.

import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import * as tpm from './tpm2_quote.mjs';
import * as tk from './tpm2_quote_testkit.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BASE = (process.argv[2] || process.env.EG_TEST_URL || 'http://127.0.0.1:8765').replace(/\/+$/, '');
const USER = process.env.EG_TEST_USER || 'dev';
const PASSWORD = process.env.EG_TEST_PASSWORD || 'dev-pass';
const ADMIN = process.env.EG_TEST_ADMIN_TOKEN || 'dev-admin-token';
const uploadPublicKey = crypto.createPublicKey(fs.readFileSync(path.join(__dirname, 'keys', 'upload_public.pem')));
const policyPublicKey = crypto.createPublicKey(fs.readFileSync(path.join(__dirname, 'keys', 'policy_public.pem')));

let failures = 0;
function check(name, cond, extra) {
  if (cond) console.log('PASS ' + name);
  else { failures++; console.log('FAIL ' + name + (extra ? ' :: ' + extra : '')); }
}
function sha256Hex(data) { return crypto.createHash('sha256').update(data).digest('hex'); }
function b64urlNoop(x) { return x; }

async function callAt(baseUrl, method, pathname, opts = {}) {
  const headers = {};
  if (opts.token) headers['Authorization'] = 'Bearer ' + opts.token;
  if (opts.admin) headers['Authorization'] = 'Bearer ' + opts.admin;
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(baseUrl + pathname, {
    method,
    headers,
    body: opts.raw !== undefined ? opts.raw : (opts.body !== undefined ? JSON.stringify(opts.body) : undefined)
  });
  const buf = Buffer.from(await res.arrayBuffer());
  let json = null;
  try { json = JSON.parse(buf.toString('utf8')); } catch { /* non-JSON (policy blob) */ }
  return { status: res.status, json, buf };
}
async function call(method, pathname, opts = {}) {
  return callAt(BASE, method, pathname, opts);
}

function sealEvidence(evidence) {
  const plain = Buffer.from(JSON.stringify(evidence), 'utf8');
  const aesKey = crypto.randomBytes(32);
  const nonce = crypto.randomBytes(12);
  const wrapped = crypto.publicEncrypt({ key: uploadPublicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, aesKey);
  const header = Buffer.alloc(32);
  header.writeUInt32LE(0x31434745, 0);
  header.writeUInt32LE(1, 4);
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(1, 12);
  header.writeUInt32LE(wrapped.length, 16);
  header.writeUInt32LE(nonce.length, 20);
  header.writeUInt32LE(plain.length, 24);
  header.writeUInt32LE(16, 28);
  const cipher = crypto.createCipheriv('aes-256-gcm', aesKey, nonce);
  cipher.setAAD(header);
  const ct = Buffer.concat([cipher.update(plain), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { envelope: Buffer.concat([header, nonce, wrapped, ct, tag]), evidenceSha: sha256Hex(plain) };
}

function verifySignedPayload(signedPayloadB64, signatureB64, publicKey, prefix) {
  const payload = Buffer.from(signedPayloadB64, 'base64');
  const signature = Buffer.from(signatureB64, 'base64');
  const ok = crypto.verify('sha256', payload, {
    key: publicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32
  }, signature);
  if (!ok) return { ok: false };
  const text = payload.toString('utf8');
  if (prefix && !text.startsWith(prefix)) return { ok: false, reason: 'prefix_mismatch' };
  let json = null;
  try { json = JSON.parse(text.slice(prefix ? prefix.length : 0)); } catch { return { ok: false, reason: 'payload_json' }; }
  return { ok: true, payload, json };
}

function verifyPolicyBlob(buf) {
  if (buf.length < 32) return { ok: false, reason: 'short' };
  const magic = buf.readUInt32LE(0);
  const version = buf.readUInt32LE(4);
  const policyLen = buf.readUInt32LE(8);
  const sigLen = buf.readUInt32LE(12);
  const issuedAt = buf.readBigUInt64LE(16);
  const expiresAt = buf.readBigUInt64LE(24);
  if (magic !== 0x31504745) return { ok: false, reason: 'magic' };
  if (32 + policyLen + sigLen !== buf.length) return { ok: false, reason: 'length' };
  const prefix = Buffer.alloc(28);
  prefix.writeUInt32LE(magic, 0);
  prefix.writeUInt32LE(version, 4);
  prefix.writeUInt32LE(policyLen, 8);
  prefix.writeBigUInt64LE(issuedAt, 12);
  prefix.writeBigUInt64LE(expiresAt, 20);
  const signed = Buffer.concat([Buffer.from('EACGUARD-POLICY-EGP1', 'ascii'), prefix, buf.subarray(32, 32 + policyLen)]);
  const sig = buf.subarray(32 + policyLen, 32 + policyLen + sigLen);
  const ok = crypto.verify('sha256', signed, {
    key: policyPublicKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32
  }, sig);
  return { ok, version, policy: ok ? JSON.parse(buf.subarray(32, 32 + policyLen).toString('utf8')) : null };
}

const HWID = '0x1122334455667788';

function buildEvidence(sessionId, requestId) {
  return {
    schema: 'eacguard.cloud.evidence.v1',
    product: 'EacGuard',
    session_id: sessionId,
    request_id: requestId,
    sent_at_ms: Date.now(),
    collected_utc: new Date().toISOString(),
    options: { deep_scan: true, target_details: false, cohort: 'dev' },
    status: { driver_state: 3, auth_flags: 1, protected_pid: 1234, self_check_completed: 1, self_result_valid: 1, self_overall_result: 1 },
    dma: { flags: 0, dma_protections_available: 1, dma_protections_in_use: 1, vbs_enabled: 1, hvci_enabled: 1, secure_boot_enabled: 1, tpm_present: 1, pcie_device_count: 12, suspicious_pcie_count: 0, dma_helper_count: 0, physical_memory_handle_count: 0, dma_risk_score: 0 },
    hwid: { fingerprint: HWID, machine_guid_sha256: 'a'.repeat(64), smbios_uuid_sha256: 'b'.repeat(64), disk_serial_sha256: 'c'.repeat(64), mac_count: 1, mac_sha256: ['d'.repeat(64)] },
    scan: {
      flags: 3, target_pid: 1234, finding_count: 2, findings: [
        { id: 38, severity: 3, pid: 0, tid: 0, aux: 0, address: '0x0', name: 'pci.sys', detail: 'selftest hardware module .text mismatch' },
        { id: 13, severity: 3, pid: 4321, tid: 0, aux: 0, address: '0x0', name: 'physical', detail: 'selftest PhysicalMemory section handle' }
      ]
    },
    processes: [], modules: [], target: null
  };
}

/* ---------- TPM2_Quote synthetic tests ---------- */

async function tpmQuoteUnitTests() {
  const selection = [{ algorithm: 'sha256', indices: [0, 4, 7] }];
  const values = tk.makePcrValues(selection, (alg, idx) => 0x10 + idx);
  const nonce = crypto.randomBytes(32);

  const caKeys = tk.createEcKeyPair();
  const rootCa = tk.createCertificate({ subjectCn: 'EG Unit TPM Root CA', subjectPublicKey: caKeys.publicKey, issuerPrivateKey: caKeys.privateKey, isCa: true, keyUsage: ['keyCertSign', 'cRLSign'], serial: 1 });
  const rsaAk = tk.createRsaKeyPair();
  const rsaAkCert = tk.createCertificate({ subjectCn: 'EG Unit RSA AK', subjectPublicKey: rsaAk.publicKey, issuerCn: 'EG Unit TPM Root CA', issuerPrivateKey: caKeys.privateKey, keyUsage: ['digitalSignature'], tpmSan: { manufacturer: 'IFX', model: 'SLB9670', version: '7.85' }, serial: 2 });
  const ecAk = tk.createEcKeyPair();
  const ecAkCert = tk.createCertificate({ subjectCn: 'EG Unit ECDSA AK', subjectPublicKey: ecAk.publicKey, issuerCn: 'EG Unit TPM Root CA', issuerPrivateKey: caKeys.privateKey, keyUsage: ['digitalSignature'], serial: 3 });
  const otherCaKeys = tk.createEcKeyPair();
  const otherAkKeys = tk.createRsaKeyPair();
  const untrustedAkCert = tk.createCertificate({ subjectCn: 'EG Unit Untrusted AK', subjectPublicKey: otherAkKeys.publicKey, issuerCn: 'EG Unit Other CA', issuerPrivateKey: otherCaKeys.privateKey, keyUsage: ['digitalSignature'], serial: 11 });
  const selfSignedAkCert = tk.createCertificate({ subjectCn: 'EG Unit Self-Signed AK', subjectPublicKey: rsaAk.publicKey, issuerPrivateKey: rsaAk.privateKey, keyUsage: ['digitalSignature'], serial: 4 });
  const expiredAkCert = tk.createCertificate({ subjectCn: 'EG Unit Expired AK', subjectPublicKey: rsaAk.publicKey, issuerCn: 'EG Unit TPM Root CA', issuerPrivateKey: caKeys.privateKey, keyUsage: ['digitalSignature'], notBefore: new Date('2020-01-01T00:00:00Z'), notAfter: new Date('2021-01-01T00:00:00Z'), serial: 5 });

  const rsaQuote = tk.buildSyntheticQuote({ selection, pcrValues: values, extraData: nonce, privateKey: rsaAk.privateKey, scheme: 'rsapss' });
  const parsed = tpm.parseQuoteBundle(rsaQuote.quote);
  check('tpm2 unit: parser accepts synthetic RSAPSS quote',
    parsed.attest.magic === 0xff544347 && parsed.attest.type === 0x8018 &&
    parsed.attest.pcrSelection.length === 1 && parsed.signature.sigAlgName === 'rsapss',
    JSON.stringify({ magic: parsed.attest.magic, type: parsed.attest.type, sig: parsed.signature.sigAlgName }));
  check('tpm2 unit: extraData carries challenge nonce', Buffer.compare(parsed.attest.extraData, nonce) === 0);
  check('tpm2 unit: RSA-PSS AK signature verifies',
    tpm.verifyQuoteSignature(parsed.attest.raw, parsed.signature, rsaAk.publicKey).algorithm === 'rsa-pss-sha256');

  const ecQuote = tk.buildSyntheticQuote({ selection, pcrValues: values, extraData: nonce, privateKey: ecAk.privateKey, scheme: 'ecdsa' });
  const ecParsed = tpm.parseQuoteBundle(ecQuote.quote);
  check('tpm2 unit: ECDSA AK signature verifies',
    tpm.verifyQuoteSignature(ecParsed.attest.raw, ecParsed.signature, ecAk.publicKey).algorithm === 'ecdsa-sha256');

  const parts = tpm.parseQuoteParts(rsaQuote.attest, rsaQuote.signature);
  check('tpm2 unit: separate attest/signature parts parse and verify',
    tpm.verifyQuoteSignature(parts.attest.raw, parts.signature, rsaAk.publicKey).algorithm === 'rsa-pss-sha256');

  let badMagicCode = '';
  try {
    tpm.parseQuoteBundle(tk.buildSyntheticQuote({ selection, pcrValues: values, extraData: nonce, privateKey: rsaAk.privateKey, scheme: 'rsapss', magic: 0x12345678 }).quote);
  } catch (err) { badMagicCode = err.code; }
  check('tpm2 unit: bad magic rejected', badMagicCode === 'invalid_quote_magic', badMagicCode);

  let badTypeCode = '';
  try {
    tpm.parseQuoteBundle(tk.buildSyntheticQuote({ selection, pcrValues: values, extraData: nonce, privateKey: rsaAk.privateKey, scheme: 'rsapss', type: 0x8017 }).quote);
  } catch (err) { badTypeCode = err.code; }
  check('tpm2 unit: non-quote attestation type rejected', badTypeCode === 'invalid_quote_type', badTypeCode);

  const tamperedQuote = Buffer.from(rsaQuote.quote);
  tamperedQuote[tamperedQuote.length - 1] ^= 0x01;
  const tamperedParsed = tpm.parseQuoteBundle(tamperedQuote);
  let tamperedCode = '';
  try { tpm.verifyQuoteSignature(tamperedParsed.attest.raw, tamperedParsed.signature, rsaAk.publicKey); } catch (err) { tamperedCode = err.code; }
  check('tpm2 unit: tampered signature rejected', tamperedCode === 'attestation_signature_invalid', tamperedCode);

  let keyTypeCode = '';
  try { tpm.verifyQuoteSignature(ecParsed.attest.raw, ecParsed.signature, rsaAk.publicKey); } catch (err) { keyTypeCode = err.code; }
  check('tpm2 unit: ECDSA signature with RSA AK key rejected', keyTypeCode === 'key_type_mismatch', keyTypeCode);

  const recomputed = tpm.verifyPcrValues(parsed.attest.pcrSelection, parsed.attest.pcrDigest, tpm.parsePcrValuesInput(rsaQuote.pcrValues));
  check('tpm2 unit: quoted PCR digest recomputed from reported values', recomputed.equals(rsaQuote.pcrDigest));

  const wrongValues = tk.makePcrValues(selection, (alg, idx) => (idx === 4 ? 0x66 : 0x10 + idx));
  let pcrCode = '';
  try {
    tpm.verifyPcrValues(parsed.attest.pcrSelection, parsed.attest.pcrDigest, tpm.parsePcrValuesInput(tk.pcrValuesJson(selection, wrongValues)));
  } catch (err) { pcrCode = err.code; }
  check('tpm2 unit: PCR values that do not match quoted digest rejected', pcrCode === 'pcr_policy_mismatch', pcrCode);

  const policy = tpm.parsePcrPolicy('sha256:0,4,7;sha1:0,4');
  const policySha256 = policy.banks.find((bank) => bank.algorithm === 'sha256');
  const policySha1 = policy.banks.find((bank) => bank.algorithm === 'sha1');
  check('tpm2 unit: PCR policy parser accepts multi-bank spec',
    policy.banks.length === 2 && !!policySha256 && policySha256.indices.join(',') === '0,4,7' && !!policySha1,
    JSON.stringify(policy.banks));
  const defaultPolicy = tpm.parsePcrPolicy('');
  check('tpm2 unit: default PCR policy is sha256:0,4,7',
    defaultPolicy.banks.length === 1 && defaultPolicy.banks[0].algorithm === 'sha256' && defaultPolicy.banks[0].indices.join(',') === '0,4,7');
  check('tpm2 unit: policy coverage check detects missing required PCR',
    tpm.policyCoveredBySelection(policy.banks, parsed.attest.pcrSelection) === false &&
    tpm.policyCoveredBySelection(tpm.canonicalizePcrSelectionInput([{ algorithm: 'sha256', indices: [0] }]), parsed.attest.pcrSelection) === true);

  const roots = tpm.parseCertificatesPem(rootCa.pem);
  const goodChain = tpm.verifyCertificateChain(tpm.parseCertificatesPem(rsaAkCert.pem), roots);
  check('tpm2 unit: AK cert chain validates to trusted root',
    goodChain.trusted === true && goodChain.chainFingerprints.length === 2, JSON.stringify({ trusted: goodChain.trusted, reason: goodChain.reason }));
  const untrustedChain = tpm.verifyCertificateChain(tpm.parseCertificatesPem(untrustedAkCert.pem), roots);
  check('tpm2 unit: AK cert from non-root CA rejected',
    untrustedChain.trusted === false, JSON.stringify({ trusted: untrustedChain.trusted, reason: untrustedChain.reason }));
  const selfChain = tpm.verifyCertificateChain(tpm.parseCertificatesPem(selfSignedAkCert.pem), roots);
  check('tpm2 unit: self-signed AK cert is not trusted by roots',
    selfChain.trusted === false && selfChain.reason === 'self_signed_untrusted', selfChain.reason);
  check('tpm2 unit: self-signed AK cert detected for dev-mode fallback',
    tpm.isSelfSignedCertificate(selfSignedAkCert.x509) === true);
  const expiredChain = tpm.verifyCertificateChain(tpm.parseCertificatesPem(expiredAkCert.pem), roots);
  check('tpm2 unit: expired AK cert rejected',
    expiredChain.trusted === false && expiredChain.reason === 'leaf_expired', expiredChain.reason);
  check('tpm2 unit: AK public key matches certificate SPKI',
    tpm.spkiDer(rsaAk.publicKey).equals(tpm.spkiDer(rsaAkCert.x509.publicKey)));
  check('tpm2 unit: mismatched AK public key differs from certificate SPKI',
    !tpm.spkiDer(ecAk.publicKey).equals(tpm.spkiDer(rsaAkCert.x509.publicKey)));

  const akSan = tpm.tpmSanFromCertificate(rsaAkCert.x509);
  check('tpm2 unit: TPM SAN manufacturer/model parsed from AK cert',
    !!akSan && akSan.manufacturer === 'IFX' && akSan.model === 'SLB9670', JSON.stringify(akSan));
  check('tpm2 unit: matching AK/EK TPM SANs reported consistent',
    tpm.compareTpmSans(akSan, { manufacturer: 'IFX', model: 'SLB9670', version: '7.85' }).binding === 'tpm_san_consistent');
  check('tpm2 unit: differing TPM manufacturer detected',
    tpm.compareTpmSans(akSan, { manufacturer: 'NTC', model: 'NPCT75x', version: '1.0' }).binding === 'tpm_san_inconsistent');
}

function stripTpmServerEnv(env) {
  const out = {};
  const drop = new Set([
    'EG_HOST', 'EG_PORT', 'EG_CLOUD_USERS', 'EG_CLOUD_ADMIN_TOKEN', 'EG_CLOUD_TOKENS',
    'EG_CLOUD_MODERATOR_TOKEN', 'EG_CLOUD_AUDITOR_TOKEN','EG_CLOUD_MODERATION_DB',
    'EG_CLOUD_STAFF','EG_CLOUD_STAFF_TOKEN','EG_CLOUD_PERSIST_LEGACY_BANS',
    'EG_CLOUD_ACCESS_TTL_MS', 'EG_CLOUD_REFRESH_TTL_MS', 'EG_CLOUD_SESSION_TTL_MS',
    'EG_CLOUD_CHALLENGE_TTL_MS', 'EG_CLOUD_ATTEST_CHALLENGE_TTL_MS'
  ]);
  for (const [key, value] of Object.entries(env)) {
    if (key.startsWith('EG_CLOUD_TPM') || key.startsWith('EG_TEST_')) continue;
    if (drop.has(key)) continue;
    out[key] = value;
  }
  return out;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
  });
}

async function startTpmTestServer(envOverrides, logPath) {
  const port = await getFreePort();
  const env = { ...stripTpmServerEnv(process.env), EG_HOST: '127.0.0.1', EG_PORT: String(port), ...envOverrides };
  const logFd = fs.openSync(logPath, 'a');
  const child = spawn(process.execPath, [path.join(__dirname, 'server.mjs')], {
    env,
    stdio: ['ignore', logFd, logFd],
    cwd: __dirname
  });
  let exited = false;
  child.on('exit', () => { exited = true; });
  const base = 'http://127.0.0.1:' + port;
  const stop = async () => {
    if (!exited) {
      try { child.kill(); } catch { /* ignore */ }
      for (let i = 0; i < 30 && !exited; i++) await new Promise((r) => setTimeout(r, 100));
      if (!exited) { try { child.kill('SIGKILL'); } catch { /* ignore */ } }
    }
    try { fs.closeSync(logFd); } catch { /* ignore */ }
  };
  let healthy = false;
  for (let i = 0; i < 100 && !exited; i++) {
    try {
      const res = await fetch(base + '/health');
      if (res.ok) { healthy = true; break; }
    } catch { /* not listening yet */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  if (!healthy) {
    await stop();
    let log = '';
    try { log = fs.readFileSync(logPath, 'utf8'); } catch { /* ignore */ }
    throw new Error('TPM selftest server failed to start: ' + log.slice(-2000));
  }
  return { base, stop, port };
}

async function createTpmTestSession(baseUrl) {
  let res = await callAt(baseUrl, 'POST', '/v1/auth/login', { body: { username: 'dev', password: 'dev-pass', device_id: 'tpm-selftest', client_version: '1.0.0' } });
  if (res.status !== 200) throw new Error('tpm selftest login failed: ' + JSON.stringify(res.json));
  const access = res.json.access_token;
  res = await callAt(baseUrl, 'POST', '/v1/session/create', { token: access, body: { device_id: 'tpm-selftest', client_version: '1.0.0' } });
  if (res.status !== 200) throw new Error('tpm selftest session create failed: ' + JSON.stringify(res.json));
  return { access, sessionId: res.json.session_id };
}

async function getAttestChallenge(baseUrl, session) {
  const res = await callAt(baseUrl, 'POST', '/v1/attest/challenge', { token: session.access, body: { session_id: session.sessionId } });
  if (res.status !== 200 || !res.json?.challenge?.challenge_id) {
    throw new Error('tpm selftest challenge failed: ' + JSON.stringify(res.json));
  }
  return res.json.challenge;
}

/*
 * Submit a synthetic TPM2_Quote with a fresh challenge.
 * actor: { selection, pcrValues, privateKey, publicKeyPem, certPem, scheme }
 * options: { quoteOptions, bodyExtra, omitKeys, mutateQuote, separateFields }
 */
async function submitTpmQuote(baseUrl, session, actor, options = {}) {
  const quoteOptions = options.quoteOptions || {};
  const bodyExtra = options.bodyExtra || {};
  const omitKeys = options.omitKeys || [];
  const challenge = await getAttestChallenge(baseUrl, session);
  const quote = tk.buildSyntheticQuote({
    selection: actor.selection,
    pcrValues: actor.pcrValues,
    extraData: Buffer.from(challenge.nonce, 'hex'),
    privateKey: actor.privateKey,
    scheme: actor.scheme || 'rsapss',
    ...quoteOptions
  });
  if (options.mutateQuote) options.mutateQuote(quote);
  const body = {
    session_id: session.sessionId,
    challenge_id: challenge.challenge_id,
    format: 'tpm2_quote',
    quote: quote.quote.toString('base64'),
    ak_public_key_pem: actor.publicKeyPem,
    ak_cert_pem: actor.certPem,
    pcr_selection: quote.selection.map((bank) => ({ algorithm: bank.algorithm, indices: [...bank.indices] })),
    pcr_values: quote.pcrValues,
    pcr_digest: quote.pcrDigestHex
  };
  if (options.separateFields) {
    delete body.quote;
    body.attest = quote.attest.toString('base64');
    body.signature = quote.signature.toString('base64');
  }
  Object.assign(body, bodyExtra);
  for (const key of omitKeys) delete body[key];
  const res = await callAt(baseUrl, 'POST', '/v1/attest/tpm', { token: session.access, body });
  return { res, quote, challenge, body };
}

async function tpmQuoteHttpTests() {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'eg-tpm-selftest-'));
  const servers = [];
  try {
    const selection = [{ algorithm: 'sha256', indices: [0, 4, 7] }];
    const validValues = tk.makePcrValues(selection, (alg, idx) => 0x20 + idx);
    const wrongValues = tk.makePcrValues(selection, (alg, idx) => (idx === 4 ? 0x66 : 0x20 + idx));
    const validDigestHex = tk.computeSyntheticPcrDigest(selection, validValues).toString('hex');

    const caKeys = tk.createEcKeyPair();
    const rootCert = tk.createCertificate({ subjectCn: 'EG Selftest TPM Root CA', subjectPublicKey: caKeys.publicKey, issuerPrivateKey: caKeys.privateKey, isCa: true, keyUsage: ['keyCertSign', 'cRLSign'], serial: 1 });
    const rootPath = path.join(tmpDir, 'tpm-ak-root.pem');
    fs.writeFileSync(rootPath, rootCert.pem);

    const tpmSan = { manufacturer: 'IFX', model: 'SLB9670', version: '7.85' };
    const rsaAkKeys = tk.createRsaKeyPair();
    const rsaAkPublicPem = rsaAkKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const rsaAkCert = tk.createCertificate({ subjectCn: 'EG Selftest RSA AK', subjectPublicKey: rsaAkKeys.publicKey, issuerCn: 'EG Selftest TPM Root CA', issuerPrivateKey: caKeys.privateKey, keyUsage: ['digitalSignature'], tpmSan, serial: 2 });
    const rsaActor = { selection, pcrValues: validValues, privateKey: rsaAkKeys.privateKey, publicKeyPem: rsaAkPublicPem, certPem: rsaAkCert.pem, scheme: 'rsapss' };

    const ecAkKeys = tk.createEcKeyPair();
    const ecAkCert = tk.createCertificate({ subjectCn: 'EG Selftest ECDSA AK', subjectPublicKey: ecAkKeys.publicKey, issuerCn: 'EG Selftest TPM Root CA', issuerPrivateKey: caKeys.privateKey, keyUsage: ['digitalSignature'], serial: 3 });
    const ecActor = { selection, pcrValues: validValues, privateKey: ecAkKeys.privateKey, publicKeyPem: ecAkKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString(), certPem: ecAkCert.pem, scheme: 'ecdsa' };

    const ekKeys = tk.createRsaKeyPair();
    const ekCert = tk.createCertificate({ subjectCn: 'EG Selftest EK', subjectPublicKey: ekKeys.publicKey, issuerCn: 'EG Selftest TPM Root CA', issuerPrivateKey: caKeys.privateKey, keyUsage: ['keyEncipherment'], tpmSan, serial: 4 });
    const ekCertMismatch = tk.createCertificate({ subjectCn: 'EG Selftest EK Other', subjectPublicKey: ekKeys.publicKey, issuerCn: 'EG Selftest TPM Root CA', issuerPrivateKey: caKeys.privateKey, keyUsage: ['keyEncipherment'], tpmSan: { manufacturer: 'NTC', model: 'NPCT75x', version: '1.0' }, serial: 5 });
    const ekSelfSigned = tk.createCertificate({ subjectCn: 'EG Selftest Untrusted EK', subjectPublicKey: ekKeys.publicKey, issuerPrivateKey: ekKeys.privateKey, keyUsage: ['keyEncipherment'], tpmSan, serial: 6 });

    const selfSignedAkCert = tk.createCertificate({ subjectCn: 'EG Selftest Self-Signed AK', subjectPublicKey: rsaAkKeys.publicKey, issuerPrivateKey: rsaAkKeys.privateKey, keyUsage: ['digitalSignature'], tpmSan, serial: 7 });
    const otherCaKeys = tk.createEcKeyPair();
    const untrustedAkKeys = tk.createRsaKeyPair();
    const untrustedAkCert = tk.createCertificate({ subjectCn: 'EG Selftest Untrusted AK', subjectPublicKey: untrustedAkKeys.publicKey, issuerCn: 'EG Selftest Other CA', issuerPrivateKey: otherCaKeys.privateKey, keyUsage: ['digitalSignature'], serial: 8 });
    const untrustedActor = { selection, pcrValues: validValues, privateKey: untrustedAkKeys.privateKey, publicKeyPem: untrustedAkKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString(), certPem: untrustedAkCert.pem, scheme: 'rsapss' };

    const otherRsaAkKeys = tk.createRsaKeyPair();
    const otherRsaActor = {
      selection, pcrValues: validValues, privateKey: otherRsaAkKeys.privateKey,
      publicKeyPem: otherRsaAkKeys.publicKey.export({ type: 'spki', format: 'pem' }).toString(),
      certPem: rsaAkCert.pem, scheme: 'rsapss'
    };

    const missingPcrSelection = [{ algorithm: 'sha256', indices: [0, 4] }];
    const missingPcrActor = {
      ...rsaActor,
      selection: missingPcrSelection,
      pcrValues: tk.makePcrValues(missingPcrSelection, (alg, idx) => 0x20 + idx)
    };
    const wrongDigestActor = { ...rsaActor, pcrValues: wrongValues };

    /* ----- server A: trusted root mode, expected PCR digest configured ----- */
    const logA = path.join(tmpDir, 'server-prod.log');
    const serverA = await startTpmTestServer({
      EG_CLOUD_TPM_AK_ROOTS: rootPath,
      EG_CLOUD_TPM_EK_ROOTS: rootPath,
      EG_CLOUD_TPM_PCR_POLICY: 'sha256:0,4,7',
      EG_CLOUD_TPM_EXPECTED_PCR_DIGEST: validDigestHex,
      EG_CLOUD_ATTEST_CHALLENGE_TTL_MS: '120000'
    }, logA);
    servers.push(serverA);
    const sessionA = await createTpmTestSession(serverA.base);
    if (process.env.EG_V7_FIXTURES) {
      const token=crypto.randomBytes(32).toString('hex');
      const root='/v1/admin/moderation/';
      const read=await callAt(serverA.base,'GET',root+'catalog',{token});
      const write=await callAt(serverA.base,'POST',root+'apply',{token,body:{}});
      check('V9 credentials disabled by default while V8 login and session creation work',
        !!sessionA.sessionId && read.status===403 && write.status===403);
    }

    const capRes = await callAt(serverA.base, 'POST', '/v1/attest/challenge', { token: sessionA.access, body: { session_id: sessionA.sessionId } });
    const caps = capRes.json?.formats?.tpm2_quote;
    check('tpm2 http: challenge advertises tpm2_quote capabilities',
      capRes.status === 200 && caps?.extra_data_format === 'raw_nonce_bytes' &&
      caps?.pcr_policy?.required_banks?.[0]?.indices?.join(',') === '0,4,7' &&
      caps?.pcr_policy?.expected_digest_required === true && caps?.ak_cert_required === true,
      JSON.stringify(capRes.json?.formats?.tpm2_quote));

    let r = await submitTpmQuote(serverA.base, sessionA, rsaActor, { bodyExtra: { ek_cert_pem: ekCert.pem } });
    let att = r.res.json?.attestation;
    check('tpm2 http: trusted AK/EK chain + PCR values + expected digest accepted',
      r.res.status === 200 && r.res.json?.verified === true && r.res.json?.hardware_verified === true &&
      r.res.json?.format === 'tpm2_quote' && att?.quote_type === 'TPM2_Quote' &&
      att?.pcr_digest === validDigestHex && att?.pcr_selection?.[0]?.indices?.join(',') === '0,4,7' &&
      att?.ak_cert_trust === 'trusted_root' && att?.root_trust_result === 'trusted_root' &&
      att?.pcr_policy?.source === 'values_and_expected_digest' && att?.pcr_values_verified === true &&
      att?.ek_cert_trust === 'trusted_root' && att?.ak_ek_binding === 'tpm_san_consistent',
      JSON.stringify(r.res.json));
    check('tpm2 http: attestation stores AK fingerprint and verified PCR digest',
      att?.ak_fingerprint === sha256Hex(tpm.spkiDer(rsaAkKeys.publicKey)) && att?.pcr_digest === r.quote.pcrDigestHex);

    const reuse = await callAt(serverA.base, 'POST', '/v1/attest/tpm', { token: sessionA.access, body: r.body });
    check('tpm2 http: quote challenge is one-time',
      reuse.status === 400 && reuse.json?.error === 'attestation_challenge_used', JSON.stringify(reuse.json));

    r = await submitTpmQuote(serverA.base, sessionA, ecActor, { omitKeys: ['pcr_values'] });
    att = r.res.json?.attestation;
    check('tpm2 http: ECDSA AK quote accepted via configured expected digest',
      r.res.status === 200 && r.res.json?.hardware_verified === true && att?.algorithm === 'ecdsa-sha256' &&
      att?.pcr_digest === validDigestHex && att?.pcr_policy?.source === 'configured_expected_digest' &&
      att?.pcr_values_verified === false,
      JSON.stringify(r.res.json));

    r = await submitTpmQuote(serverA.base, sessionA, rsaActor, { separateFields: true });
    check('tpm2 http: separate attest/signature fields accepted',
      r.res.status === 200 && r.res.json?.verified === true && r.res.json?.hardware_verified === true, JSON.stringify(r.res.json));

    let fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { quoteOptions: { magic: 0x12345678 } });
    check('tpm2 http: bad quote magic rejected',
      fail.res.status === 400 && fail.res.json?.error === 'invalid_quote_magic', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { quoteOptions: { type: 0x8017 } });
    check('tpm2 http: non-quote attestation type rejected',
      fail.res.status === 400 && fail.res.json?.error === 'invalid_quote_type', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { quoteOptions: { extraData: crypto.randomBytes(32) } });
    check('tpm2 http: wrong challenge binding rejected',
      fail.res.status === 400 && fail.res.json?.error === 'quote_challenge_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, {
      mutateQuote: (q) => { q.quote[q.quote.length - 1] ^= 0x01; }
    });
    check('tpm2 http: tampered quote signature rejected',
      fail.res.status === 400 && fail.res.json?.error === 'attestation_signature_invalid', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, untrustedActor);
    check('tpm2 http: AK cert from untrusted CA rejected',
      fail.res.status === 400 && fail.res.json?.error === 'ak_cert_untrusted', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, { ...rsaActor, certPem: selfSignedAkCert.pem });
    check('tpm2 http: self-signed AK cert rejected outside dev mode',
      fail.res.status === 400 && fail.res.json?.error === 'ak_cert_untrusted', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { omitKeys: ['ak_cert_pem'] });
    check('tpm2 http: missing AK cert rejected in production mode',
      fail.res.status === 400 && fail.res.json?.error === 'ak_cert_required', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, otherRsaActor);
    check('tpm2 http: AK public key not matching certificate SPKI rejected',
      fail.res.status === 400 && fail.res.json?.error === 'ak_public_key_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { bodyExtra: { ek_cert_pem: ekSelfSigned.pem } });
    check('tpm2 http: untrusted EK cert rejected',
      fail.res.status === 400 && fail.res.json?.error === 'ek_cert_untrusted', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { bodyExtra: { ek_cert_pem: ekCertMismatch.pem } });
    check('tpm2 http: AK/EK TPM manufacturer mismatch rejected',
      fail.res.status === 400 && fail.res.json?.error === 'ak_ek_binding_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { bodyExtra: { pcr_selection: [{ algorithm: 'sha256', indices: [0, 4] }] } });
    check('tpm2 http: request pcr_selection not matching quote rejected',
      fail.res.status === 400 && fail.res.json?.error === 'pcr_selection_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { bodyExtra: { pcr_digest: 'f'.repeat(64) } });
    check('tpm2 http: request pcr_digest not matching quote rejected',
      fail.res.status === 400 && fail.res.json?.error === 'pcr_digest_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, missingPcrActor);
    check('tpm2 http: quote selection missing a policy-required PCR rejected',
      fail.res.status === 400 && fail.res.json?.error === 'pcr_policy_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, wrongDigestActor);
    check('tpm2 http: quoted PCR digest not matching configured expected digest rejected',
      fail.res.status === 400 && fail.res.json?.error === 'pcr_policy_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { bodyExtra: { pcr_values: tk.pcrValuesJson(selection, wrongValues) } });
    check('tpm2 http: supplied PCR values not matching quoted digest rejected',
      fail.res.status === 400 && fail.res.json?.error === 'pcr_policy_mismatch', JSON.stringify(fail.res.json));

    fail = await submitTpmQuote(serverA.base, sessionA, rsaActor, { bodyExtra: { format: 'bogus' } });
    check('tpm2 http: unknown attestation format rejected',
      fail.res.status === 400 && fail.res.json?.error === 'unsupported_attestation_format', JSON.stringify(fail.res.json));

    /* ----- server B: dev self-signed mode, short challenge TTL ----- */
    const logB = path.join(tmpDir, 'server-dev.log');
    const serverB = await startTpmTestServer({
      EG_CLOUD_TPM_DEV_SELF_SIGNED: '1',
      EG_CLOUD_TPM_PCR_POLICY: 'sha256:0,4,7',
      EG_CLOUD_ATTEST_CHALLENGE_TTL_MS: '1500'
    }, logB);
    servers.push(serverB);
    const sessionB = await createTpmTestSession(serverB.base);

    const devCapRes = await callAt(serverB.base, 'POST', '/v1/attest/challenge', { token: sessionB.access, body: { session_id: sessionB.sessionId } });
    const devCaps = devCapRes.json?.formats?.tpm2_quote;
    check('tpm2 http: dev mode advertises optional AK cert and no expected digest',
      devCapRes.status === 200 && devCaps?.ak_cert_required === false && devCaps?.dev_self_signed_allowed === true &&
      devCaps?.pcr_policy?.expected_digest_required === false,
      JSON.stringify(devCaps));

    const devActor = { ...rsaActor, certPem: selfSignedAkCert.pem };
    let dr = await submitTpmQuote(serverB.base, sessionB, devActor);
    check('tpm2 http: dev self-signed AK accepted but marked non-hardware-rooted',
      dr.res.status === 200 && dr.res.json?.verified === true && dr.res.json?.hardware_verified === false &&
      dr.res.json?.attestation?.ak_cert_trust === 'dev_self_signed' &&
      dr.res.json?.attestation?.root_trust_result === 'dev_self_signed' &&
      dr.res.json?.attestation?.pcr_policy?.source === 'computed_from_values',
      JSON.stringify(dr.res.json));

    dr = await submitTpmQuote(serverB.base, sessionB, rsaActor, { omitKeys: ['ak_cert_pem'] });
    check('tpm2 http: dev mode accepts missing AK cert and marks dev_no_cert',
      dr.res.status === 200 && dr.res.json?.verified === true && dr.res.json?.hardware_verified === false &&
      dr.res.json?.attestation?.ak_cert_trust === 'dev_no_cert',
      JSON.stringify(dr.res.json));

    dr = await submitTpmQuote(serverB.base, sessionB, devActor, { omitKeys: ['pcr_values'] });
    check('tpm2 http: quote without PCR values or expected digest rejected',
      dr.res.status === 400 && dr.res.json?.error === 'pcr_policy_unverifiable', JSON.stringify(dr.res.json));

    const staleChallenge = await getAttestChallenge(serverB.base, sessionB);
    await new Promise((resolve) => setTimeout(resolve, 1900));
    const staleQuote = tk.buildSyntheticQuote({ selection, pcrValues: validValues, extraData: Buffer.from(staleChallenge.nonce, 'hex'), privateKey: rsaAkKeys.privateKey, scheme: 'rsapss' });
    const staleRes = await callAt(serverB.base, 'POST', '/v1/attest/tpm', {
      token: sessionB.access,
      body: {
        session_id: sessionB.sessionId,
        challenge_id: staleChallenge.challenge_id,
        format: 'tpm2_quote',
        quote: staleQuote.quote.toString('base64'),
        ak_public_key_pem: rsaAkPublicPem,
        ak_cert_pem: selfSignedAkCert.pem,
        pcr_selection: [{ algorithm: 'sha256', indices: [0, 4, 7] }],
        pcr_values: staleQuote.pcrValues
      }
    });
    check('tpm2 http: stale challenge rejected',
      staleRes.status === 400 && staleRes.json?.error === 'attestation_challenge_expired', JSON.stringify(staleRes.json));
  } finally {
    for (const server of servers.reverse()) {
      try { await server.stop(); } catch { /* ignore */ }
    }
    try { fs.rmSync(tmpDir, { recursive: true, force: true }); } catch { /* ignore */ }
  }
}

async function testFeatureReports(access, legacy) {
  if (!/^http:\/\/127\.0\.0\.1:\d+$/.test(BASE)) throw new Error('V7 fixtures require loopback');
  const read = name => {
    const data = JSON.parse(fs.readFileSync(path.join(process.env.EG_V7_FIXTURES, name + '.json'),'utf8'));
    data.sent_at_ms = Date.now();
    data.request_id = crypto.randomBytes(16).toString('hex');
    return data;
  };
  const send = (e,token='dev-token',base=BASE) =>
    callAt(base, 'POST','/v1/telemetry',{token,raw:sealEvidence(e).envelope});
  const lookup = (id, token='dev-token',base=BASE) =>
    callAt(base,'GET','/v1/evidence/ack?id='+encodeURIComponent(id)+'&catalog=1',{token});
  check('V7 legacy evidence remains supported', legacy.feature_summary?.reported === false);
  let full;
  for (const [name,counts] of Object.entries({
    ok:[10,0,0,0], empty:[5,5,0,0], failed:[1,0,9,0], skipped:[8,0,0,2],
    'no-pid':[8,0,0,2], dups:[10,0,0,0], compact:[10,0,0,0]
  })) {
    const data = read(name);
    const reply = await send(data);
    const result = reply.json;
    const summary = result?.feature_summary;
    check('V7 native builder '+name, reply.status === 200 && result?.accepted && summary?.reported &&
      ['ok','empty','failed','skipped'].every((k,i)=>summary[k]===counts[i]));
    if (name==='dups') full=result;
    if (name!=='compact' || !result?.accepted) continue;
    check('V7 compact restores all rows and original decision', summary.restored_rows === 2 &&
      summary.duplicate_rows === 2 && summary.lists.scan.count===4 &&
      JSON.stringify(full?.decision)===JSON.stringify(result.decision));
    const ack=result.ack;
    const signed=verifySignedPayload(ack.signed_payload,ack.signature,policyPublicKey,'EACGUARD-EVIDENCE-ACK-V1\n');
    check('V7 ack signs exact submitted bytes', signed.ok &&
      signed.json.evidence_sha256===sha256Hex(Buffer.from(JSON.stringify(data),'utf8')));
    const saved=await lookup(ack.ack_id);
    const catalog=saved.json?.feature_catalog;
    check('V7 catalog on demand', saved.status === 200 && !result.feature_catalog &&
      catalog?.features?.length===14 && Object.keys(catalog.findings).length===55 &&
      catalog.cloud_api.includes('EgCloudGetFeatureCoverage') &&
      JSON.stringify(summary)===JSON.stringify(saved.json.feature_summary));
    const other=await lookup(ack.ack_id,access);
    check('V7 summary scoped to submitter', other.status===403 || (other.status===200 && other.json.feature_summary===null));
    const retry=await send(data);
    check('V7 fresh envelope same plaintext deduplicated', retry.status===200 &&
      retry.json.duplicate===true && retry.json.ack_available && retry.json.ack.ack_id===ack.ack_id &&
      JSON.stringify(retry.json.feature_summary)===JSON.stringify(summary));
    const brief=await call('POST','/v1/telemetry?summary=counts',{token:'dev-token',raw:sealEvidence(data).envelope});
    const shortView=brief.json?.feature_summary;
    check('V7 compact receipt totals on retry, full details retrievable',brief.status===200 &&
      brief.json.duplicate && brief.json.ack.ack_id===ack.ack_id && shortView?.restored_rows===2 &&
      shortView.duplicate_rows===2 && !shortView.lists && brief.buf.length<retry.buf.length &&
      (await lookup(ack.ack_id)).json?.feature_summary?.lists?.scan?.count===4);
    const scoped=await send(data,access);
    check('V7 independent identity independent receipt', scoped.status===200 &&
      scoped.json.ack.ack_id!==ack.ack_id && !scoped.json.duplicate);
    data.status.pending_work++;
    const conflict=await send(data);
    check('V7 request identity conflict', conflict.status===409 && conflict.json.error==='request_content_conflict');
    data.status.pending_work--;
    data.sent_at_ms-=360000;
    const stale=await send(data);
    check('V7 freshness validated before replay', stale.status===400 && stale.json.error==='stale_or_invalid_timestamp');
  }
  const inconsistent=read('ok');
  inconsistent.collection.sources.modules='empty';
  const rejected=await send(inconsistent);
  check('V7 contradictory label rejected', rejected.status===400 && rejected.json.error==='invalid_collection');
  inconsistent.collection.sources.modules='ok';
  const fixed=await send(inconsistent);
  check('V7 invalid request did not reserve ID', fixed.status===200 && !fixed.json.duplicate);
  const bad=read('compact');
  bad.processes[1]=2;
  const malformed=await send(bad);
  check('V7 bad reference rejected', malformed.status===400 && malformed.json.error==='invalid_collection');
  const delimiter=read('ok');
  delimiter.session_id='left:part';
  const one=await send(delimiter);
  delimiter.session_id='left';
  delimiter.request_id='part:'+delimiter.request_id;
  const two=await send(delimiter);
  check('V7 identifiers containing punctuation', one.status===200 && two.status===200 &&
    one.json.ack.ack_id!==two.json.ack.ack_id && !two.json.duplicate);
  const short=await startTpmTestServer({EG_CLOUD_ACK_TTL_MS:'60'},path.join(os.tmpdir(),'v7-short.log'));
  try {
    const e=read('ok');
    const original=await send(e,'dev-token',short.base);
    await new Promise(resolve=>setTimeout(resolve,110));
    const replay=await send(e,'dev-token',short.base);
    const missing=await lookup(original.json.ack.ack_id,'dev-token',short.base);
    check('V7 short receipt TTL never re-scores', replay.status===200 && replay.json.duplicate &&
      !replay.json.ack_available && replay.json.feature_summary===null && missing.status===404);
  } finally { await short.stop(); }
}

async function main() {
  let r = await call('GET', '/health');
  check('health', r.status === 200 && r.json?.ok === true);

  r = await call('POST', '/v1/auth/login', { body: { username: USER, password: 'wrong-password', device_id: 'http-selftest', client_version: '1.0.0' } });
  check('login rejects bad password', r.status === 401 && r.json?.error === 'invalid_credentials', JSON.stringify(r.json));
  r = await call('POST', '/v1/auth/login', { body: { username: USER, password: PASSWORD, device_id: 'http-selftest', client_version: '1.0.0' } });
  check('login ok', r.status === 200 && typeof r.json?.access_token === 'string' && typeof r.json?.refresh_token === 'string' && typeof r.json?.expires_at_ms === 'number' && typeof r.json?.player_id === 'string', JSON.stringify(r.json));
  const loginA = r.json;

  r = await call('POST', '/v1/auth/refresh', { body: { refresh_token: loginA.refresh_token } });
  check('refresh rotates tokens', r.status === 200 && r.json?.refresh_token !== loginA.refresh_token && r.json?.access_token !== loginA.access_token, JSON.stringify(r.json));
  const loginB = r.json;
  r = await call('POST', '/v1/auth/refresh', { body: { refresh_token: loginA.refresh_token } });
  check('reused refresh rejected', r.status === 401 && r.json?.error === 'refresh_token_reused', JSON.stringify(r.json));
  r = await call('POST', '/v1/session/create', { token: loginB.access_token, body: { device_id: 'x' } });
  check('reuse revokes rotated family access token', r.status === 401, String(r.status));

  r = await call('POST', '/v1/auth/login', { body: { username: USER, password: PASSWORD, device_id: 'http-selftest', client_version: '1.0.0' } });
  const login = r.json;
  const access = login.access_token;
  const playerId = login.player_id;
  check('second login ok', r.status === 200 && !!access);

  r = await call('POST', '/v1/session/create', { token: 'dev-token', body: { device_id: 'x' } });
  check('static telemetry token cannot create session', r.status === 401, JSON.stringify(r.json));

  r = await call('POST', '/v1/session/create', { token: access, body: { device_id: 'http-selftest-device', hwid_fingerprint: HWID, client_version: '1.0.0' } });
  check('session create', r.status === 200 && typeof r.json?.session_id === 'string' && typeof r.json?.challenge?.nonce === 'string' && typeof r.json?.challenge?.challenge_id === 'string' && typeof r.json?.heartbeat_interval_ms === 'number', JSON.stringify(r.json));
  const sessionId = r.json.session_id;
  const challenge1 = r.json.challenge;

  const challengeResponse = (nonce, sid, seq) => sha256Hex(nonce + '|' + sid + '|' + String(seq));
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 1 } });
  check('heartbeat without challenge', r.status === 200 && r.json?.ok === true && typeof r.json?.next_heartbeat_interval_ms === 'number', JSON.stringify(r.json));
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 1 } });
  check('non-monotonic sequence rejected', r.status === 409 && r.json?.error === 'non_sequential_heartbeat', JSON.stringify(r.json));

  // Fresh login/session for challenge tests (challenge1 is still valid on the first session; use it here).
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 2, challenge_id: challenge1.challenge_id, challenge_response: challengeResponse(challenge1.nonce, sessionId, 2) } });
  check('heartbeat with challenge response issues next challenge', r.status === 200 && typeof r.json?.challenge?.challenge_id === 'string', JSON.stringify(r.json));
  const challenge2 = r.json.challenge;
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 3, challenge_id: challenge2.challenge_id, challenge_response: 'deadbeef' } });
  check('wrong challenge response rejected', r.status === 400 && r.json?.error === 'invalid_challenge_response', JSON.stringify(r.json));
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 4, challenge_id: challenge2.challenge_id, challenge_response: challengeResponse(challenge2.nonce, sessionId, 4) } });
  check('challenge is one-time', r.status === 400 && r.json?.error === 'challenge_used', JSON.stringify(r.json));
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 5 } });
  check('heartbeat after failed challenge still works', r.status === 200, JSON.stringify(r.json));

  // admin scan task + fetch
  r = await call('POST', '/v1/admin/scan-task', { admin: ADMIN, body: { session_id: sessionId, kind: 'memory_scan', parameters: { target: 'process_list', deep: true }, ttl_ms: 60000 } });
  check('admin scan-task enqueue', r.status === 200 && typeof r.json?.task?.task_id === 'string', JSON.stringify(r.json));
  const taskId = r.json?.task?.task_id;
  const queryTasks = '/v1/session/task-summary?session_id='+encodeURIComponent(sessionId);
  const queryTask = '/v1/session/task-status?session_id='+encodeURIComponent(sessionId)+'&task_id='+encodeURIComponent(taskId);
  r=await call('GET',queryTasks,{token:access});
  check('V8 non-consuming task counts',r.status===200 && r.json.counts?.pending===1 && r.json.total===1);
  r=await call('GET',queryTask,{token:access});
  check('V8 read-only pending state',r.status===200 && r.json.state==='pending' && !r.json.parameters);
  r=await call('GET',queryTask+'missing',{token:access});
  check('V8 missing task rejected',r.status===404);
  r=await call('GET',queryTasks);
  check('V8 task summary requires player',r.status===401);
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 6 } });
  check('heartbeat returns pending task', r.status === 200 && r.json?.pending_task_count === 1 && r.json?.tasks?.[0]?.task_id === taskId, JSON.stringify(r.json));
  r = await call('GET', '/v1/session/scan-tasks?session_id=' + encodeURIComponent(sessionId), { token: access });
  check('scan-tasks consumed after delivery', r.status === 200 && r.json?.tasks?.length === 0, JSON.stringify(r.json));
  r=await call('GET',queryTask,{token:access});
  check('V8 task delivered exactly once',r.status===200 && r.json.state==='delivered' && !!r.json.delivered_at_ms);
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 7 } });
  check('pending task count drops', r.status === 200 && r.json?.pending_task_count === 0, JSON.stringify(r.json));

  // attestation: RSA-PSS and ECDSA
  const pcrDigest = sha256Hex('eacguard-reference-pcr');
  async function attest(kind) {
    const cr = await call('POST', '/v1/attest/challenge', { token: access, body: { session_id: sessionId } });
    if (cr.status !== 200) return { ok: false, stage: 'challenge', response: cr };
    const ch = cr.json.challenge;
    const keys = kind === 'rsa-pss-sha256'
      ? crypto.generateKeyPairSync('rsa', { modulusLength: 2048 })
      : crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const pem = keys.publicKey.export({ type: 'spki', format: 'pem' });
    const signedData = Buffer.concat([Buffer.from(ch.challenge_id + ':' + ch.nonce, 'utf8'), Buffer.from(pcrDigest, 'hex')]);
    const sig = kind === 'rsa-pss-sha256'
      ? crypto.sign('sha256', signedData, { key: keys.privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 })
      : crypto.sign('sha256', signedData, { key: keys.privateKey, dsaEncoding: 'der' });
    const sr = await call('POST', '/v1/attest/tpm', {
      token: access,
      body: { session_id: sessionId, challenge_id: ch.challenge_id, ak_public_key_pem: pem, signature: sig.toString('base64'), signature_algorithm: kind, pcr_digest: pcrDigest }
    });
    return { ok: sr.status === 200 && sr.json?.verified === true, stage: 'submit', response: sr, challengeId: ch.challenge_id };
  }
  let att = await attest('rsa-pss-sha256');
  check('attest RSA-PSS verified', att.ok, JSON.stringify(att.response?.json));
  check('reference attestation is labeled non-hardware-rooted',
    att.response?.json?.format === 'reference' && att.response?.json?.hardware_verified === false &&
    att.response?.json?.attestation?.format === 'reference' &&
    att.response?.json?.attestation?.quote_type === 'reference_envelope' &&
    att.response?.json?.attestation?.hardware_verified === false,
    JSON.stringify(att.response?.json).slice(0, 300));
  const usedChallenge = att.challengeId;
  r = await call('POST', '/v1/attest/tpm', { token: access, body: { session_id: sessionId, challenge_id: usedChallenge, ak_public_key_pem: 'x', signature: 'x', signature_algorithm: 'rsa-pss-sha256', pcr_digest: pcrDigest } });
  check('attest challenge one-time', r.status === 400, JSON.stringify(r.json));
  att = await attest('ecdsa-sha256');
  check('attest ECDSA verified', att.ok, JSON.stringify(att.response?.json));

  // telemetry upload + ack verification
  const evidence = buildEvidence(sessionId, crypto.randomBytes(16).toString('hex'));
  const sealed = sealEvidence(evidence);
  r = await call('POST', '/v1/telemetry', { token: access, raw: sealed.envelope, body: undefined });
  check('telemetry accepted with access token', r.status === 200 && r.json?.accepted === true && r.json?.ack?.ack_id, JSON.stringify(r.json).slice(0, 300));
  const telemetry = r.json;
  const ackFields = verifySignedPayload(telemetry.ack.signed_payload, telemetry.ack.signature, policyPublicKey, 'EACGUARD-EVIDENCE-ACK-V1\n');
  check('ack signature verifies with policy key', ackFields.ok, JSON.stringify(ackFields));
  check('ack evidence_sha256 matches', ackFields.ok && ackFields.json.evidence_sha256 === sealed.evidenceSha, JSON.stringify(ackFields.json));
  check('ack fields match top-level', ackFields.ok && telemetry.ack.ack_id === ackFields.json.ack_id && telemetry.ack.player_id === playerId, JSON.stringify(ackFields.json));
  check('telemetry decision present', typeof telemetry.decision?.action === 'string' && telemetry.decision.score >= 0, JSON.stringify(telemetry.decision));

  // replay idempotency
  r = await call('POST', '/v1/telemetry', { token: access, raw: sealed.envelope, body: undefined });
  check('telemetry replay cached', r.status === 200 && r.json?.duplicate === true && r.json?.ack?.ack_id === telemetry.ack.ack_id, JSON.stringify(r.json).slice(0, 200));

  r = await call('GET', '/v1/evidence/ack?id=' + encodeURIComponent(telemetry.ack.ack_id), { token: access });
  check('evidence ack lookup', r.status === 200 && r.json?.ack?.ack_id === telemetry.ack.ack_id, JSON.stringify(r.json).slice(0, 200));
  const ackLookupFields = verifySignedPayload(r.json.ack.signed_payload, r.json.ack.signature, policyPublicKey, 'EACGUARD-EVIDENCE-ACK-V1\n');
  check('looked-up ack verifies', ackLookupFields.ok && ackLookupFields.json.evidence_sha256 === sealed.evidenceSha);
  r = await call('GET', '/v1/evidence/ack?id=ack_missing', { token: access });
  check('unknown ack 404', r.status === 404, String(r.status));

  r = await call('GET', '/v1/verdict?session_id=' + encodeURIComponent(sessionId), { token: access });
  check('verdict query', r.status === 200 && r.json?.verdict?.score >= 0 && typeof r.json?.verdict?.action === 'string', JSON.stringify(r.json));
  const preBanVerdict = r.json;

  // admin ban + influence
  r = await call('POST', '/v1/admin/ban', { admin: ADMIN, body: { player_id: playerId, reason: 'http-selftest ban', evidence_ids: [telemetry.ack.ack_id], duration_ms: 60000, hwid_hash: HWID } });
  check('admin ban', r.status === 200 && r.json?.ban?.player_id === playerId && r.json?.hwid_ban?.hwid_hash === '1122334455667788', JSON.stringify(r.json));
  r = await call('GET', '/v1/admin/hwid-ban?hash=' + encodeURIComponent(HWID), { admin: ADMIN });
  check('admin hwid-ban query', r.status === 200 && r.json?.banned === true, JSON.stringify(r.json));
  r = await call('GET', '/v1/admin/hwid-ban?hash=' + encodeURIComponent(HWID), { admin: 'wrong-admin-token' });
  check('admin auth required', r.status === 401, String(r.status));
  r = await call('GET', '/v1/verdict?session_id=' + encodeURIComponent(sessionId), { token: access });
  check('ban influences verdict', r.status === 200 && r.json?.ban?.banned === true && r.json?.verdict?.effective_action === 'ban', JSON.stringify(r.json));
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 8 } });
  check('ban influences heartbeat', r.status === 200 && r.json?.ban?.banned === true && r.json?.verdict?.banned === true, JSON.stringify(r.json));

  const evidence2 = buildEvidence(sessionId, crypto.randomBytes(16).toString('hex'));
  const sealed2 = sealEvidence(evidence2);
  r = await call('POST', '/v1/telemetry', { token: access, raw: sealed2.envelope, body: undefined });
  check('ban influences telemetry', r.status === 200 && r.json?.ban?.banned === true && r.json?.effective_action === 'ban' && r.json?.decision?.action !== 'ban', JSON.stringify(r.json).slice(0, 300));

  r = await call('POST', '/v1/admin/unban', { admin: ADMIN, body: { player_id: playerId, hwid_hash: HWID } });
  check('admin unban', r.status === 200 && r.json?.player_unbanned === true && r.json?.hwid_unbanned === true, JSON.stringify(r.json));
  r = await call('GET', '/v1/admin/hwid-ban?hash=' + encodeURIComponent(HWID), { admin: ADMIN });
  check('hwid ban cleared', r.status === 200 && r.json?.banned === false, JSON.stringify(r.json));
  r = await call('GET', '/v1/verdict?session_id=' + encodeURIComponent(sessionId), { token: access });
  check('verdict ban cleared', r.status === 200 && r.json?.ban?.banned === false && r.json?.verdict?.effective_action !== 'ban', JSON.stringify(r.json));

  // client version
  r = await call('GET', '/v1/client/version?client_version=0.9.0');
  const versionInfo = r.json;
  const versionSigned = verifySignedPayload(versionInfo.signed_payload, versionInfo.signature, policyPublicKey, 'EACGUARD-CLIENT-VERSION-V1\n');
  check('client version signed payload verifies', versionSigned.ok, JSON.stringify(versionSigned));
  check('client version fields + update_required', versionSigned.ok && typeof versionSigned.json.latest === 'string' && typeof versionSigned.json.minimum === 'string' && typeof versionSigned.json.sha256 === 'string' && versionSigned.json.expires_at_ms > Date.now() && versionInfo.update_required === true, JSON.stringify(versionSigned.json));

  // policy blob signature
  r = await call('GET', '/v1/policy?cohort=dev');
  const policy = verifyPolicyBlob(r.buf);
  check('policy EGP1 blob verifies', policy.ok && policy.policy?.version === 2, JSON.stringify(policy));

  // session end
  if (process.env.EG_V7_FIXTURES) {
    const enqueue=ttl_ms=>call('POST','/v1/admin/scan-task',{admin:ADMIN,
      body:{session_id:sessionId,kind:'test-status',ttl_ms}});
    const expires=await enqueue(2);
    const pending=await enqueue(60000);
    await new Promise(resolve=>setTimeout(resolve,20));
    const state=await call('GET',queryTasks,{token:access});
    check('V8 expired and pending tasks counted without delivery',expires.status===200 && pending.status===200 &&
      state.json?.counts?.expired===1 && state.json.counts.pending===1 && state.json.counts.delivered===1);
  }
  r = await call('POST', '/v1/session/end', { token: access, body: { session_id: sessionId } });
  check('session end', r.status === 200 && r.json?.ok === true && typeof r.json?.ended_at_ms === 'number', JSON.stringify(r.json));
  r = await call('POST', '/v1/session/heartbeat', { token: access, body: { session_id: sessionId, sequence: 9 } });
  check('heartbeat after end rejected', r.status === 409 && r.json?.error === 'session_ended', JSON.stringify(r.json));
  r = await call('POST', '/v1/session/end', { token: access, body: { session_id: sessionId } });
  check('session end idempotent', r.status === 200 && r.json?.already_ended === true, JSON.stringify(r.json));

  r = await call('GET', '/v1/verdict?session_id=' + encodeURIComponent(sessionId), { token: access });
  check('verdict available after end', r.status === 200 && typeof r.json?.verdict?.action === 'string', JSON.stringify(r.json));

  if (process.env.EG_V7_FIXTURES) {
    const state=await call('GET',queryTasks,{token:access});
    check('V8 ended session separates revoked tasks from delivered or expired',state.json?.ended===true &&
      state.json.counts.revoked===1 && state.json.counts.delivered===1 &&
      state.json.counts.expired===1 && state.json.counts.pending===0);
    await testFeatureReports(access,telemetry);
    const {testDiagnostics}=await import('./diagnostics_http.mjs');
    await testDiagnostics({call,sealEvidence,check,access});
    const {testModeration}=await import('./moderation_http.mjs');
    await testModeration({call,sealEvidence,buildEvidence,check,
      moderator:process.env.EG_CLOUD_MODERATOR_TOKEN,auditor:process.env.EG_CLOUD_AUDITOR_TOKEN});
    const {testOps}=await import('./ops_http.mjs');
    await testOps({call,sealEvidence,buildEvidence,check,operator:process.env.EG_TEST_OPERATOR,
      supervisor:process.env.EG_TEST_SUPERVISOR,peer:process.env.EG_TEST_PEER,
      analyst:process.env.EG_TEST_ANALYST,auditor:process.env.EG_TEST_AUDITOR,
      moderator:process.env.EG_CLOUD_MODERATOR_TOKEN});
    const {testRelations}=await import('./relations_http.mjs');
    await testRelations({call,sealEvidence,buildEvidence,check,operator:process.env.EG_TEST_OPERATOR,
      supervisor:process.env.EG_TEST_SUPERVISOR,analyst:process.env.EG_TEST_ANALYST,
      auditor:process.env.EG_TEST_AUDITOR});
    const {testPlay}=await import('./play_http.mjs');
    await testPlay({call,sealEvidence,buildEvidence,check,operator:process.env.EG_TEST_OPERATOR,
      analyst:process.env.EG_TEST_ANALYST});
    const {testReviews}=await import('./reviews_http.mjs');
    await testReviews({call,sealEvidence,buildEvidence,check,operator:process.env.EG_TEST_OPERATOR,
      analyst:process.env.EG_TEST_ANALYST,supervisor:process.env.EG_TEST_SUPERVISOR,auditor:process.env.EG_TEST_AUDITOR});
    if (process.env.EG_V14_CHECK==='1') {
      const {testAuto}=await import('./auto_http.mjs');
      await testAuto({call,sealEvidence,check,supervisor:process.env.EG_TEST_SUPERVISOR});
    }
  }
  // Synthetic TPM2_Quote verification tests (parser + isolated HTTP servers).
  try {
    await tpmQuoteUnitTests();
  } catch (err) {
    failures++;
    console.log('FAIL tpm2 unit tests threw :: ' + (err?.stack || err));
  }
  try {
    await tpmQuoteHttpTests();
  } catch (err) {
    failures++;
    console.log('FAIL tpm2 http tests threw :: ' + (err?.stack || err));
  }

  console.log(failures === 0 ? 'HTTP SELFTEST OK' : ('HTTP SELFTEST FAILED: ' + failures));
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => { console.error('http_selftest fatal:', err); process.exit(1); });

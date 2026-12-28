// EacGuard TPM 2.0 Quote verification helpers (Node built-ins only).
//
// This module parses the TPM 2.0 wire structures returned by TPM2_Quote:
//   TPMS_ATTEST (type TPM_ST_ATTEST_QUOTE) and TPMT_SIGNATURE.
// It verifies TPMT_SIGNATURE over the exact TPMS_ATTEST bytes with a supplied
// AK public key, recomputes the quoted PCR digest from reported PCR values and
// validates AK/EK certificate chains against configured PEM trust roots.
//
// It is deliberately independent of the reference attestation envelope in
// server.mjs: that envelope signs a custom blob, this module verifies a real
// TPM2_Quote structure.

import crypto from 'node:crypto';

export const TPM_GENERATED_VALUE = 0xff544347;
export const TPM_ST_ATTEST_QUOTE = 0x8018;

export const TPM_ALG = Object.freeze({
  RSA: 0x0001,
  SHA1: 0x0004,
  AES: 0x0006,
  KEYEDHASH: 0x0008,
  SHA256: 0x000b,
  SHA384: 0x000c,
  SHA512: 0x000d,
  NULL: 0x0010,
  RSASSA: 0x0014,
  RSAPSS: 0x0016,
  ECDSA: 0x0018
});

const HASHES = new Map([
  [TPM_ALG.SHA1, { name: 'sha1', size: 20 }],
  [TPM_ALG.SHA256, { name: 'sha256', size: 32 }],
  [TPM_ALG.SHA384, { name: 'sha384', size: 48 }],
  [TPM_ALG.SHA512, { name: 'sha512', size: 64 }]
]);

export const MAX_PCR_INDEX = 31;
export const MAX_PCR_SELECT_BYTES = 4;
export const MAX_PCR_BANKS = 16;
export const PCR_POLICY_DEFAULT = 'sha256:0,4,7';
export const PCR_DIGEST_HASH = 'sha256';

export class TpmQuoteError extends Error {
  constructor(code, detail) {
    super(detail || code);
    this.name = 'TpmQuoteError';
    this.code = code;
  }
}

export function hashInfo(algId) {
  return HASHES.get(algId) || null;
}

export function hashAlgIdFromName(name) {
  if (typeof name !== 'string') return null;
  const wanted = name.trim().toLowerCase();
  for (const [id, info] of HASHES) {
    if (info.name === wanted) return id;
  }
  return null;
}

/* ---------- wire reader ---------- */

class ByteReader {
  constructor(buf, label) {
    if (!Buffer.isBuffer(buf)) throw new TpmQuoteError('invalid_quote', label + ' is not a buffer');
    this.buf = buf;
    this.off = 0;
    this.label = label || 'quote';
  }
  remaining() { return this.buf.length - this.off; }
  need(n) {
    if (n < 0 || this.off + n > this.buf.length) {
      throw new TpmQuoteError('invalid_quote_structure', 'truncated ' + this.label);
    }
  }
  u8() { this.need(1); const v = this.buf[this.off]; this.off += 1; return v; }
  u16() { this.need(2); const v = this.buf.readUInt16BE(this.off); this.off += 2; return v; }
  u32() { this.need(4); const v = this.buf.readUInt32BE(this.off); this.off += 4; return v; }
  u64() { this.need(8); const v = this.buf.readBigUInt64BE(this.off); this.off += 8; return v; }
  bytes(n) {
    this.need(n);
    const b = Buffer.from(this.buf.subarray(this.off, this.off + n));
    this.off += n;
    return b;
  }
  tpm2b(max, label) {
    const n = this.u16();
    if (n > max) throw new TpmQuoteError('invalid_quote_structure', label + ' exceeds maximum length');
    return this.bytes(n);
  }
  rest() {
    const b = Buffer.from(this.buf.subarray(this.off));
    this.off = this.buf.length;
    return b;
  }
}

function readPcrSelection(reader) {
  const count = reader.u32();
  if (count === 0 || count > MAX_PCR_BANKS) throw new TpmQuoteError('invalid_quote_pcr_selection');
  const selection = [];
  const seen = new Set();
  for (let i = 0; i < count; i++) {
    const algId = reader.u16();
    const info = HASHES.get(algId);
    if (!info || seen.has(algId)) throw new TpmQuoteError('invalid_quote_pcr_selection');
    seen.add(algId);
    const sizeofSelect = reader.u8();
    if (sizeofSelect < 1 || sizeofSelect > MAX_PCR_SELECT_BYTES) {
      throw new TpmQuoteError('invalid_quote_pcr_selection');
    }
    const bits = reader.bytes(sizeofSelect);
    const indices = [];
    for (let idx = 0; idx < sizeofSelect * 8; idx++) {
      if (bits[idx >> 3] & (1 << (idx & 7))) indices.push(idx);
    }
    if (indices.length === 0) throw new TpmQuoteError('invalid_quote_pcr_selection');
    selection.push({
      algorithm: info.name,
      algId,
      hashSize: info.size,
      indices,
      sizeofSelect
    });
  }
  return selection;
}

function readTpmsAttest(reader) {
  const start = reader.off;
  const magic = reader.u32();
  if (magic !== TPM_GENERATED_VALUE) throw new TpmQuoteError('invalid_quote_magic');
  const type = reader.u16();
  if (type !== TPM_ST_ATTEST_QUOTE) throw new TpmQuoteError('invalid_quote_type');
  const qualifiedSigner = reader.tpm2b(128, 'qualifiedSigner');
  const extraData = reader.tpm2b(64, 'extraData');
  const clock = reader.u64();
  const resetCount = reader.u32();
  const restartCount = reader.u32();
  const safeRaw = reader.u8();
  if (safeRaw > 1) throw new TpmQuoteError('invalid_quote_structure', 'clockInfo.safe is not a BOOL');
  const firmwareVersion = reader.u64();
  const pcrSelection = readPcrSelection(reader);
  const pcrDigest = reader.tpm2b(64, 'pcrDigest');
  if (pcrDigest.length === 0) throw new TpmQuoteError('invalid_quote_structure', 'empty pcrDigest');
  const raw = Buffer.from(reader.buf.subarray(start, reader.off));
  return {
    magic,
    type,
    qualifiedSigner,
    extraData,
    clockInfo: {
      clock: clock.toString(),
      clockMs: clock <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(clock) : null,
      resetCount,
      restartCount,
      safe: safeRaw === 1
    },
    firmwareVersion: firmwareVersion.toString(),
    firmwareVersionHex: '0x' + firmwareVersion.toString(16).padStart(16, '0'),
    pcrSelection,
    pcrDigest,
    raw,
    byteLength: raw.length
  };
}

/* Parse a standalone TPMS_ATTEST (TPM_ST_ATTEST_QUOTE). Requires exact length. */
export function parseTpmsAttest(buf) {
  if (!Buffer.isBuffer(buf)) throw new TpmQuoteError('invalid_quote');
  if (buf.length === 0 || buf.length > 4096) throw new TpmQuoteError('invalid_quote_structure');
  const reader = new ByteReader(buf, 'TPMS_ATTEST');
  const parsed = readTpmsAttest(reader);
  if (reader.remaining() !== 0) throw new TpmQuoteError('invalid_quote_trailing_bytes');
  return parsed;
}

/* Parse a standalone TPMT_SIGNATURE (RSAPSS, RSASSA or ECDSA). Exact length. */
export function parseTpmtSignature(buf) {
  if (!Buffer.isBuffer(buf)) throw new TpmQuoteError('invalid_quote_signature');
  if (buf.length === 0 || buf.length > 4096) throw new TpmQuoteError('invalid_quote_signature');
  const reader = new ByteReader(buf, 'TPMT_SIGNATURE');
  const sigAlg = reader.u16();
  const hashAlgId = reader.u16();
  const hash = HASHES.get(hashAlgId);
  if (!hash) throw new TpmQuoteError('unsupported_signature_algorithm');
  let parsed;
  if (sigAlg === TPM_ALG.RSAPSS || sigAlg === TPM_ALG.RSASSA) {
    const rsaSignature = reader.tpm2b(1024, 'rsaSignature');
    if (rsaSignature.length === 0) throw new TpmQuoteError('invalid_quote_signature');
    parsed = {
      sigAlg,
      sigAlgName: sigAlg === TPM_ALG.RSAPSS ? 'rsapss' : 'rsassa',
      hashAlgId,
      hashAlgName: hash.name,
      hashSize: hash.size,
      rsaSignature,
      signature: rsaSignature
    };
  } else if (sigAlg === TPM_ALG.ECDSA) {
    const r = reader.tpm2b(66, 'ecdsaR');
    const s = reader.tpm2b(66, 'ecdsaS');
    if (r.length === 0 || s.length === 0) throw new TpmQuoteError('invalid_quote_signature');
    parsed = {
      sigAlg,
      sigAlgName: 'ecdsa',
      hashAlgId,
      hashAlgName: hash.name,
      hashSize: hash.size,
      r,
      s
    };
  } else {
    throw new TpmQuoteError('unsupported_signature_algorithm');
  }
  if (reader.remaining() !== 0) throw new TpmQuoteError('invalid_quote_signature_trailing_bytes');
  return parsed;
}

/* Parse base64-decoded TPMS_ATTEST || TPMT_SIGNATURE (TPM2B wrappers stripped). */
export function parseQuoteBundle(buf) {
  if (!Buffer.isBuffer(buf)) throw new TpmQuoteError('invalid_quote');
  if (buf.length === 0 || buf.length > 8192) throw new TpmQuoteError('invalid_quote_structure');
  const reader = new ByteReader(buf, 'quote bundle');
  const attest = readTpmsAttest(reader);
  const signature = parseTpmtSignature(reader.rest());
  return { attest, signature };
}

export function parseQuoteParts(attestBuf, signatureBuf) {
  return { attest: parseTpmsAttest(attestBuf), signature: parseTpmtSignature(signatureBuf) };
}

/* ---------- PCR selection / policy ---------- */

export function selectionKey(selection) {
  if (!Array.isArray(selection)) return '';
  return [...selection]
    .map((b) => ({ algId: b.algId, indices: [...new Set(b.indices)].sort((x, y) => x - y) }))
    .sort((a, b) => a.algId - b.algId)
    .map((b) => b.algId + ':' + b.indices.join(','))
    .join('|');
}

export function selectionToJson(selection) {
  return (selection || []).map((b) => ({
    algorithm: b.algorithm,
    indices: [...b.indices].sort((x, y) => x - y)
  }));
}

/* Accept [{algorithm:"sha256",indices:[0,4,7]}] or {banks:[...]}. */
export function canonicalizePcrSelectionInput(input) {
  let banks;
  if (Array.isArray(input)) banks = input;
  else if (input && typeof input === 'object' && !Array.isArray(input) && Array.isArray(input.banks)) banks = input.banks;
  else throw new TpmQuoteError('invalid_pcr_selection');
  if (banks.length === 0 || banks.length > MAX_PCR_BANKS) throw new TpmQuoteError('invalid_pcr_selection');
  const out = [];
  const seen = new Set();
  for (const bank of banks) {
    if (!bank || typeof bank !== 'object' || Array.isArray(bank)) throw new TpmQuoteError('invalid_pcr_selection');
    if (typeof bank.algorithm !== 'string') throw new TpmQuoteError('invalid_pcr_selection');
    const algId = hashAlgIdFromName(bank.algorithm);
    const info = HASHES.get(algId);
    if (!info || seen.has(algId)) throw new TpmQuoteError('invalid_pcr_selection');
    if (!Array.isArray(bank.indices) || bank.indices.length === 0 || bank.indices.length > 32) {
      throw new TpmQuoteError('invalid_pcr_selection');
    }
    const indices = [];
    for (const idx of bank.indices) {
      if (!Number.isInteger(idx) || idx < 0 || idx > MAX_PCR_INDEX) {
        throw new TpmQuoteError('invalid_pcr_selection');
      }
      if (!indices.includes(idx)) indices.push(idx);
    }
    indices.sort((x, y) => x - y);
    out.push({ algorithm: info.name, algId, indices });
    seen.add(algId);
  }
  return out;
}

export function parseExpectedPcrDigest(raw) {
  if (typeof raw !== 'string') throw new TpmQuoteError('invalid_pcr_policy_config');
  const hex = raw.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(hex)) throw new TpmQuoteError('invalid_pcr_policy_config');
  return hex;
}

/*
 * PCR policy configuration:
 *   - compact: "sha256:0,4,7" or "sha256:0,4,7;sha1:0,4" ("all" = PCR 0..23)
 *   - JSON:    {"banks":[{"algorithm":"sha256","indices":[0,4,7]}],"expected_digest":"<64 hex>"}
 * When empty, defaults to sha256:0,4,7 with no expected digest.
 */
export function parsePcrPolicy(raw) {
  const text = typeof raw === 'string' ? raw.trim() : '';
  if (!text) {
    return {
      banks: canonicalizePcrSelectionInput([{ algorithm: 'sha256', indices: [0, 4, 7] }]),
      expectedDigestHex: null
    };
  }
  if (text.startsWith('{')) {
    let obj;
    try { obj = JSON.parse(text); } catch { throw new TpmQuoteError('invalid_pcr_policy_config'); }
    if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new TpmQuoteError('invalid_pcr_policy_config');
    const banksRaw = obj.banks !== undefined ? obj.banks : [{ algorithm: 'sha256', indices: [0, 4, 7] }];
    let banks;
    try { banks = canonicalizePcrSelectionInput(banksRaw); } catch { throw new TpmQuoteError('invalid_pcr_policy_config'); }
    let expectedDigestHex = null;
    if (obj.expected_digest !== undefined && obj.expected_digest !== null && obj.expected_digest !== '') {
      expectedDigestHex = parseExpectedPcrDigest(obj.expected_digest);
    }
    return { banks, expectedDigestHex };
  }
  const banks = [];
  const seen = new Set();
  for (const part of text.split(/[;+]/)) {
    const piece = part.trim();
    if (!piece) continue;
    const colon = piece.indexOf(':');
    if (colon <= 0) throw new TpmQuoteError('invalid_pcr_policy_config');
    const algId = hashAlgIdFromName(piece.slice(0, colon));
    const info = HASHES.get(algId);
    if (!info || seen.has(algId)) throw new TpmQuoteError('invalid_pcr_policy_config');
    const listText = piece.slice(colon + 1).trim().toLowerCase();
    let indices;
    if (listText === 'all') {
      indices = Array.from({ length: 24 }, (_, i) => i);
    } else {
      if (!listText) throw new TpmQuoteError('invalid_pcr_policy_config');
      indices = [];
      for (const item of listText.split(',')) {
        const s = item.trim();
        if (!/^\d+$/.test(s)) throw new TpmQuoteError('invalid_pcr_policy_config');
        const n = Number(s);
        if (!Number.isInteger(n) || n < 0 || n > MAX_PCR_INDEX) throw new TpmQuoteError('invalid_pcr_policy_config');
        indices.push(n);
      }
    }
    indices = [...new Set(indices)].sort((a, b) => a - b);
    if (indices.length === 0) throw new TpmQuoteError('invalid_pcr_policy_config');
    banks.push({ algorithm: info.name, algId, indices });
    seen.add(algId);
  }
  if (banks.length === 0) throw new TpmQuoteError('invalid_pcr_policy_config');
  banks.sort((a, b) => a.algId - b.algId);
  return { banks, expectedDigestHex: null };
}

/* Check that the quoted selection covers every policy-required bank + PCR. */
export function policyCoveredBySelection(policyBanks, quotedSelection) {
  for (const required of policyBanks) {
    const quoted = quotedSelection.find((bank) => bank.algId === required.algId);
    if (!quoted) return false;
    for (const idx of required.indices) {
      if (!quoted.indices.includes(idx)) return false;
    }
  }
  return true;
}

/*
 * Parse request pcr_values:
 *   [{"algorithm":"sha256","values":[{"index":0,"value":"<hex>"}, ...]}]
 * Returns Map("algId:index" -> Buffer).
 */
export function parsePcrValuesInput(input) {
  if (!Array.isArray(input) || input.length === 0 || input.length > 8) {
    throw new TpmQuoteError('invalid_pcr_values');
  }
  const map = new Map();
  for (const bank of input) {
    if (!bank || typeof bank !== 'object' || Array.isArray(bank)) throw new TpmQuoteError('invalid_pcr_values');
    const algId = hashAlgIdFromName(bank.algorithm);
    const info = HASHES.get(algId);
    if (!info) throw new TpmQuoteError('invalid_pcr_values');
    if (!Array.isArray(bank.values) || bank.values.length === 0 || bank.values.length > 32) {
      throw new TpmQuoteError('invalid_pcr_values');
    }
    for (const entry of bank.values) {
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) throw new TpmQuoteError('invalid_pcr_values');
      const index = entry.index;
      if (!Number.isInteger(index) || index < 0 || index > MAX_PCR_INDEX) {
        throw new TpmQuoteError('invalid_pcr_values');
      }
      if (typeof entry.value !== 'string' || !/^[0-9a-fA-F]+$/.test(entry.value) || entry.value.length % 2 !== 0) {
        throw new TpmQuoteError('invalid_pcr_values');
      }
      const value = Buffer.from(entry.value, 'hex');
      if (value.length !== info.size) throw new TpmQuoteError('invalid_pcr_values');
      const key = algId + ':' + index;
      if (map.has(key)) throw new TpmQuoteError('invalid_pcr_values');
      map.set(key, value);
    }
  }
  return map;
}

/*
 * TPM2_Quote computes pcrDigest with the hash algorithm from the signature
 * scheme (SHA-256 for every signature accepted here). The hash input is the
 * concatenation of PCR values in TPMS_PCR_SELECTION order, with PCR indices
 * ascending inside each bank.
 */
export function computePcrDigest(selection, pcrValues) {
  const hash = crypto.createHash(PCR_DIGEST_HASH);
  for (const bank of selection) {
    for (const idx of [...bank.indices].sort((a, b) => a - b)) {
      const value = pcrValues.get(bank.algId + ':' + idx);
      if (!value) throw new TpmQuoteError('invalid_pcr_values');
      hash.update(value);
    }
  }
  return hash.digest();
}

export function verifyPcrValues(selection, quotedDigest, pcrValues) {
  if (!(pcrValues instanceof Map)) throw new TpmQuoteError('invalid_pcr_values');
  const required = new Set();
  for (const bank of selection) {
    for (const idx of bank.indices) required.add(bank.algId + ':' + idx);
  }
  if (pcrValues.size !== required.size) throw new TpmQuoteError('invalid_pcr_values');
  for (const key of required) {
    if (!pcrValues.has(key)) throw new TpmQuoteError('invalid_pcr_values');
  }
  const computed = computePcrDigest(selection, pcrValues);
  if (computed.length !== quotedDigest.length || !crypto.timingSafeEqual(computed, quotedDigest)) {
    throw new TpmQuoteError('pcr_policy_mismatch');
  }
  return computed;
}

/* ---------- signature verification ---------- */

function derLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derWrap(tag, body) {
  return Buffer.concat([Buffer.from([tag]), derLength(body.length), body]);
}

function derUnsignedInteger(buf) {
  let i = 0;
  while (i < buf.length - 1 && buf[i] === 0) i++;
  let body = Buffer.from(buf.subarray(i));
  if (body.length === 0) body = Buffer.from([0]);
  if (body[0] & 0x80) body = Buffer.concat([Buffer.from([0]), body]);
  return derWrap(0x02, body);
}

export function ecdsaRawToDer(r, s) {
  return derWrap(0x30, Buffer.concat([derUnsignedInteger(r), derUnsignedInteger(s)]));
}

export function verifyQuoteSignature(attestRaw, signature, publicKey) {
  if (!Buffer.isBuffer(attestRaw) || !signature || !publicKey) throw new TpmQuoteError('invalid_quote');
  if (signature.hashAlgId !== TPM_ALG.SHA256) throw new TpmQuoteError('unsupported_signature_algorithm');
  let algorithm;
  if (signature.sigAlg === TPM_ALG.RSAPSS || signature.sigAlg === TPM_ALG.RSASSA) {
    if (publicKey.asymmetricKeyType !== 'rsa') throw new TpmQuoteError('key_type_mismatch');
    const modulusBits = publicKey.asymmetricKeyDetails?.modulusLength || 0;
    if (modulusBits < 2048) throw new TpmQuoteError('ak_key_too_small');
    const isPss = signature.sigAlg === TPM_ALG.RSAPSS;
    const padding = isPss ? crypto.constants.RSA_PKCS1_PSS_PADDING : crypto.constants.RSA_PKCS1_PADDING;
    const verifyOptions = isPss
      ? { key: publicKey, padding, saltLength: 32 }
      : { key: publicKey, padding };
    let ok = false;
    try { ok = crypto.verify('sha256', attestRaw, verifyOptions, signature.rsaSignature); } catch { ok = false; }
    if (!ok) throw new TpmQuoteError('attestation_signature_invalid');
    algorithm = isPss ? 'rsa-pss-sha256' : 'rsa-ssa-sha256';
  } else if (signature.sigAlg === TPM_ALG.ECDSA) {
    if (publicKey.asymmetricKeyType !== 'ec') throw new TpmQuoteError('key_type_mismatch');
    const curve = publicKey.asymmetricKeyDetails?.namedCurve || '';
    if (!['prime256v1', 'secp384r1', 'secp521r1'].includes(curve)) {
      throw new TpmQuoteError('unsupported_ak_key');
    }
    const derSignature = ecdsaRawToDer(signature.r, signature.s);
    let ok = false;
    try {
      ok = crypto.verify('sha256', attestRaw, { key: publicKey, dsaEncoding: 'der' }, derSignature);
    } catch { ok = false; }
    if (!ok) throw new TpmQuoteError('attestation_signature_invalid');
    algorithm = 'ecdsa-sha256';
  } else {
    throw new TpmQuoteError('unsupported_signature_algorithm');
  }
  return { algorithm, signature_algorithm: algorithm, signature_hash: 'sha256' };
}

export function spkiDer(publicKey) {
  return publicKey.export({ type: 'spki', format: 'der' });
}

/* ---------- certificates ---------- */

export function certificateFingerprint(cert) {
  return crypto.createHash('sha256').update(cert.raw).digest('hex');
}

/* Parse every CERTIFICATE block in a PEM string; first block is the leaf. */
export function parseCertificatesPem(pemText) {
  if (typeof pemText !== 'string' || pemText.length === 0 || pemText.length > 262144) {
    throw new TpmQuoteError('invalid_certificate');
  }
  const blocks = [];
  const re = /-----BEGIN CERTIFICATE-----([\s\S]*?)-----END CERTIFICATE-----/g;
  let match;
  while ((match = re.exec(pemText)) !== null) {
    const b64 = match[1].replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/]+={0,2}$/.test(b64)) throw new TpmQuoteError('invalid_certificate');
    const der = Buffer.from(b64, 'base64');
    if (der.length < 100 || der.length > 32768) throw new TpmQuoteError('invalid_certificate');
    try {
      blocks.push(new crypto.X509Certificate(der));
    } catch {
      throw new TpmQuoteError('invalid_certificate');
    }
  }
  if (blocks.length === 0) throw new TpmQuoteError('invalid_certificate');
  if (blocks.length > 32) throw new TpmQuoteError('invalid_certificate');
  return blocks;
}

function certValidityError(cert, nowMs) {
  let nb;
  let na;
  try {
    nb = cert.validFromDate ? cert.validFromDate.getTime() : Date.parse(cert.validFrom);
    na = cert.validToDate ? cert.validToDate.getTime() : Date.parse(cert.validTo);
  } catch {
    return 'invalid_dates';
  }
  if (!Number.isFinite(nb) || !Number.isFinite(na)) return 'invalid_dates';
  if (nowMs < nb) return 'not_yet_valid';
  if (nowMs > na) return 'expired';
  return null;
}

export function certificateValidityProblem(cert, now = Date.now()) {
  return certValidityError(cert, now);
}

export function isSelfSignedCertificate(cert, now = Date.now()) {
  if (certValidityError(cert, now)) return false;
  if (cert.issuer !== cert.subject) return false;
  try { return cert.verify(cert.publicKey); } catch { return false; }
}

/*
 * Verify leaf[0] (optionally followed by intermediates) up to one of the
 * supplied trust roots. Only basic X.509 checks are performed: validity,
 * leaf-is-not-a-CA, issuer name match and signature verification. No keyUsage,
 * EKU, revocation, name-constraint or policy-constraint processing is performed.
 */
export function verifyCertificateChain(leafCerts, rootCerts, options = {}) {
  const nowMs = Number.isFinite(options.now) ? options.now : Date.now();
  const maxDepth = Number.isInteger(options.maxDepth) ? Math.min(Math.max(options.maxDepth, 1), 16) : 8;
  const finish = (trusted, reason, chain = []) => ({
    trusted,
    reason,
    chain,
    leafFingerprint: leafCerts?.[0] ? certificateFingerprint(leafCerts[0]) : null,
    chainFingerprints: chain.map(certificateFingerprint)
  });
  if (!Array.isArray(leafCerts) || leafCerts.length === 0 ||
      !(leafCerts[0] instanceof crypto.X509Certificate)) return finish(false, 'invalid_leaf');
  if (!Array.isArray(rootCerts) || rootCerts.length === 0) return finish(false, 'no_roots_configured');
  const roots = rootCerts.filter((c) => c instanceof crypto.X509Certificate);
  if (roots.length === 0) return finish(false, 'no_roots_configured');
  const leaf = leafCerts[0];
  if (leaf.ca === true) return finish(false, 'leaf_is_ca');
  const leafProblem = certValidityError(leaf, nowMs);
  if (leafProblem) return finish(false, 'leaf_' + leafProblem);
  let current = leaf;
  const chain = [leaf];
  const visited = new Set([certificateFingerprint(leaf)]);
  for (let depth = 0; depth <= maxDepth; depth++) {
    for (const root of roots) {
      if (root.ca !== true) continue;
      if (certValidityError(root, nowMs)) continue;
      if (current.issuer !== root.subject) continue;
      let sigOk = false;
      try { sigOk = current.verify(root.publicKey); } catch { sigOk = false; }
      if (sigOk) return finish(true, 'ok', [...chain, root]);
    }
    let next = null;
    for (const candidate of leafCerts.slice(1)) {
      if (!(candidate instanceof crypto.X509Certificate)) continue;
      const fp = certificateFingerprint(candidate);
      if (visited.has(fp)) continue;
      if (candidate.ca !== true) continue;
      if (certValidityError(candidate, nowMs)) continue;
      if (current.issuer !== candidate.subject) continue;
      let sigOk = false;
      try { sigOk = current.verify(candidate.publicKey); } catch { sigOk = false; }
      if (sigOk) { next = candidate; break; }
    }
    if (!next) {
      let selfSigned = false;
      try {
        selfSigned = current.issuer === current.subject && current.verify(current.publicKey);
      } catch { selfSigned = false; }
      return finish(false, selfSigned ? 'self_signed_untrusted' : 'untrusted_issuer', chain);
    }
    visited.add(certificateFingerprint(next));
    chain.push(next);
    current = next;
  }
  return finish(false, 'depth_exceeded', chain);
}

/* ---------- TPM subjectAltName (manufacturer/model/version) ---------- */

function derRead(buf, off, end) {
  if (off + 2 > end) return null;
  const tag = buf[off];
  let length = buf[off + 1];
  let headerLength = 2;
  if (length & 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 4 || off + 2 + count > end) return null;
    length = 0;
    for (let i = 0; i < count; i++) length = (length * 256) + buf[off + 2 + i];
    headerLength = 2 + count;
  }
  if (length < 0 || off + headerLength + length > end) return null;
  return { tag, contentStart: off + headerLength, end: off + headerLength + length };
}

function derChildren(buf, start, end) {
  const out = [];
  let off = start;
  while (off < end) {
    const tlv = derRead(buf, off, end);
    if (!tlv) return null;
    out.push(tlv);
    off = tlv.end;
  }
  return off === end ? out : null;
}

function derOidFromTlv(buf, tlv) {
  if (tlv.tag !== 0x06) return null;
  const b = buf.subarray(tlv.contentStart, tlv.end);
  if (b.length === 0) return null;
  const arcs = [Math.floor(b[0] / 40), b[0] % 40];
  let value = 0;
  for (let i = 1; i < b.length; i++) {
    value = value * 128 + (b[i] & 0x7f);
    if (!(b[i] & 0x80)) { arcs.push(value); value = 0; }
  }
  return arcs.join('.');
}

function derStringFromTlv(buf, tlv) {
  if (![0x0c, 0x13, 0x16, 0x04].includes(tlv.tag)) return null;
  return buf.subarray(tlv.contentStart, tlv.end).toString('utf8');
}

/*
 * Extract TCG TPM manufacturer/model/version from subjectAltName otherName
 * entries (OIDs 2.23.133.2.1/.2/.3). Returns null when absent or unparsable.
 * This is informational; it is not a cryptographic AK-to-EK binding.
 */
export function tpmSanFromCertificate(cert) {
  try {
    const raw = cert.raw;
    const outer = derRead(raw, 0, raw.length);
    if (!outer || outer.tag !== 0x30 || outer.end !== raw.length) return null;
    const certKids = derChildren(raw, outer.contentStart, outer.end);
    if (!certKids || certKids.length < 3 || certKids[0].tag !== 0x30) return null;
    const tbs = certKids[0];
    const fields = derChildren(raw, tbs.contentStart, tbs.end);
    if (!fields) return null;
    let i = fields[0].tag === 0xa0 ? 1 : 0;
    i += 6; // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    for (; i < fields.length; i++) {
      if (fields[i].tag !== 0xa3) continue;
      const extSeq = derRead(raw, fields[i].contentStart, fields[i].end);
      if (!extSeq || extSeq.tag !== 0x30) continue;
      const exts = derChildren(raw, extSeq.contentStart, extSeq.end) || [];
      for (const ext of exts) {
        if (ext.tag !== 0x30) continue;
        const parts = derChildren(raw, ext.contentStart, ext.end);
        if (!parts || parts.length < 2) continue;
        if (derOidFromTlv(raw, parts[0]) !== '2.5.29.17') continue;
        const value = parts[parts.length - 1];
        if (value.tag !== 0x04) continue;
        const names = derRead(raw, value.contentStart, value.end);
        if (!names || names.tag !== 0x30) return null;
        const entries = derChildren(raw, names.contentStart, names.end) || [];
        const san = { manufacturer: null, model: null, version: null };
        const fieldsByOid = { '2.23.133.2.1': 'manufacturer', '2.23.133.2.2': 'model', '2.23.133.2.3': 'version' };
        for (const entry of entries) {
          if (entry.tag !== 0xa0) continue;
          const parts2 = derChildren(raw, entry.contentStart, entry.end);
          if (!parts2 || parts2.length < 2) continue;
          const oid = derOidFromTlv(raw, parts2[0]);
          const field = fieldsByOid[oid];
          if (!field) continue;
          let valueTlv = parts2[1];
          if (valueTlv.tag === 0xa0) valueTlv = derRead(raw, valueTlv.contentStart, valueTlv.end);
          if (!valueTlv) continue;
          const text = derStringFromTlv(raw, valueTlv);
          if (text !== null) san[field] = text;
        }
        if (san.manufacturer === null && san.model === null && san.version === null) return null;
        return san;
      }
    }
    return null;
  } catch {
    return null;
  }
}

export function compareTpmSans(akSan, ekSan) {
  if (!akSan || !ekSan) {
    return { binding: 'unverified_no_tpm_san', detail: 'AK and/or EK certificate has no TPM subjectAltName' };
  }
  const norm = (s) => String(s).trim().toLowerCase();
  if (!akSan.manufacturer || !ekSan.manufacturer) {
    return { binding: 'unverified_no_tpm_san', detail: 'TPM manufacturer SAN missing' };
  }
  if (norm(akSan.manufacturer) !== norm(ekSan.manufacturer)) {
    return { binding: 'tpm_san_inconsistent', detail: 'TPM manufacturer SAN differs between AK and EK certificates' };
  }
  if (akSan.model && ekSan.model && norm(akSan.model) !== norm(ekSan.model)) {
    return { binding: 'tpm_san_inconsistent', detail: 'TPM model SAN differs between AK and EK certificates' };
  }
  let versionNote = 'version_uncompared';
  if (akSan.version && ekSan.version) {
    versionNote = norm(akSan.version) === norm(ekSan.version) ? 'version_match' : 'version_differs';
  }
  return {
    binding: 'tpm_san_consistent',
    detail: 'TPM manufacturer/model SAN values agree (' + versionNote + '); this is not credential-activation proof'
  };
}

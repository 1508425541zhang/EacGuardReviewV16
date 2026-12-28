// Test-only builders for synthetic TPM2_Quote attestations and X.509 test
// certificates. Node built-ins only. This file is intentionally NOT imported by
// cloud/server.mjs: it exists so http_selftest.mjs can craft quotes without a
// TPM and exercise the server's parser/verifier failure paths.

import crypto from 'node:crypto';

const ALG_ID = { sha1: 0x0004, sha256: 0x000b, sha384: 0x000c, sha512: 0x000d };
const ALG_NAME = { 0x0004: 'sha1', 0x000b: 'sha256', 0x000c: 'sha384', 0x000d: 'sha512' };
const ALG_SIZE = { sha1: 20, sha256: 32, sha384: 48, sha512: 64 };

function u8(value) { const b = Buffer.alloc(1); b.writeUInt8(value & 0xff, 0); return b; }
function u16(value) { const b = Buffer.alloc(2); b.writeUInt16BE(value & 0xffff, 0); return b; }
function u32(value) { const b = Buffer.alloc(4); b.writeUInt32BE(value >>> 0, 0); return b; }
function u64(value) { const b = Buffer.alloc(8); b.writeBigUInt64BE(BigInt(value), 0); return b; }
function tpm2b(buf) { return Buffer.concat([u16(buf.length), buf]); }

export function algIdOf(name) {
  const id = ALG_ID[String(name).toLowerCase()];
  if (id === undefined) throw new Error('unknown hash algorithm ' + name);
  return id;
}
function algNameOf(id) {
  const name = ALG_NAME[id];
  if (!name) throw new Error('unknown hash algorithm id ' + id);
  return name;
}
function normalizeSelection(selection) {
  return selection.map((bank) => {
    const algorithm = bank.algorithm ? String(bank.algorithm).toLowerCase() : algNameOf(bank.algId);
    return { algorithm, algId: bank.algId !== undefined ? bank.algId : algIdOf(algorithm), indices: [...bank.indices].sort((a, b) => a - b) };
  });
}

/* ---------- minimal DER encoder ---------- */

export function derLength(n) {
  if (n < 0x80) return Buffer.from([n]);
  const bytes = [];
  let v = n;
  while (v > 0) { bytes.unshift(v & 0xff); v = Math.floor(v / 256); }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}
export function tlv(tag, content) {
  return Buffer.concat([Buffer.from([tag]), derLength(content.length), content]);
}
export function derSeq(...items) { return tlv(0x30, Buffer.concat(items)); }
export function derSet(...items) { return tlv(0x31, Buffer.concat(items)); }
export function derBool(value) { return tlv(0x01, Buffer.from([value ? 0xff : 0x00])); }
export function derInteger(value) {
  let b;
  if (typeof value === 'number' || typeof value === 'bigint') {
    if (value < 0) throw new Error('negative integer not supported');
    let hex = BigInt(value).toString(16);
    if (hex.length % 2) hex = '0' + hex;
    b = Buffer.from(hex, 'hex');
    if (b.length === 0) b = Buffer.from([0]);
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  } else {
    b = Buffer.from(value);
    if (b.length === 0) b = Buffer.from([0]);
    if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]);
  }
  return tlv(0x02, b);
}
export function encodeOid(oid) {
  const arcs = String(oid).split('.').map((x) => Number(x));
  if (arcs.length < 2 || arcs.some((x) => !Number.isInteger(x) || x < 0)) throw new Error('bad oid');
  const out = [arcs[0] * 40 + arcs[1]];
  for (const arc of arcs.slice(2)) {
    if (arc < 0x80) { out.push(arc); continue; }
    const stack = [];
    let v = arc;
    while (v > 0) { stack.unshift(v & 0x7f); v = Math.floor(v / 128); }
    for (let i = 0; i < stack.length; i++) out.push(i === stack.length - 1 ? stack[i] : (stack[i] | 0x80));
  }
  return Buffer.from(out);
}
export function derOid(oid) { return tlv(0x06, encodeOid(oid)); }
export function derUtf8(text) { return tlv(0x0c, Buffer.from(String(text), 'utf8')); }
export function derOctetString(buf) { return tlv(0x04, buf); }
export function derBitString(buf, unused = 0) { return tlv(0x03, Buffer.concat([Buffer.from([unused]), buf])); }
export function derNull() { return Buffer.from([0x05, 0x00]); }
function utcTime(date) {
  const p = (n) => String(n).padStart(2, '0');
  return tlv(0x17, Buffer.from(p(date.getUTCFullYear() % 100) + p(date.getUTCMonth() + 1) + p(date.getUTCDate()) +
    p(date.getUTCHours()) + p(date.getUTCMinutes()) + p(date.getUTCSeconds()) + 'Z', 'ascii'));
}
function nameDer(cn) {
  return derSeq(derSet(derSeq(derOid('2.5.4.3'), derUtf8(cn))));
}

/* ---------- X.509 test certificates (ECDSA CA signing RSA/EC subjects) ---------- */

function extension(oid, critical, valueDer) {
  const parts = [derOid(oid)];
  if (critical) parts.push(derBool(true));
  parts.push(derOctetString(valueDer));
  return derSeq(...parts);
}
function basicConstraintsExt(isCa) {
  return extension('2.5.29.19', true, isCa ? derSeq(derBool(true)) : derSeq());
}
function keyUsageExt(bits) {
  const order = ['digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment', 'keyAgreement', 'keyCertSign', 'cRLSign'];
  const flags = order.map((n) => bits.includes(n));
  let last = -1;
  flags.forEach((f, i) => { if (f) last = i; });
  if (last < 0) throw new Error('empty key usage');
  const byteCount = Math.floor(last / 8) + 1;
  const bytes = Buffer.alloc(byteCount);
  flags.forEach((f, i) => { if (f) bytes[Math.floor(i / 8)] |= 0x80 >> (i % 8); });
  return extension('2.5.29.15', true, derBitString(bytes, byteCount * 8 - (last + 1)));
}
function tpmSanExt(san) {
  const oids = { manufacturer: '2.23.133.2.1', model: '2.23.133.2.2', version: '2.23.133.2.3' };
  const entries = [];
  for (const [field, oid] of Object.entries(oids)) {
    if (!san[field]) continue;
    entries.push(tlv(0xa0, Buffer.concat([derOid(oid), tlv(0xa0, derUtf8(san[field]))])));
  }
  return extension('2.5.29.17', false, derSeq(...entries));
}

export function derToPem(der) {
  const b64 = der.toString('base64');
  let lines = '';
  for (let i = 0; i < b64.length; i += 64) lines += b64.slice(i, i + 64) + '\n';
  return '-----BEGIN CERTIFICATE-----\n' + lines + '-----END CERTIFICATE-----\n';
}

/*
 * Create an X.509 v3 certificate. The issuer key must be an EC P-256 key;
 * the subject key may be RSA or EC. signatureAlgorithm is ecdsa-with-SHA256.
 */
export function createCertificate(options) {
  const {
    subjectCn,
    subjectPublicKey,
    issuerCn = subjectCn,
    issuerPrivateKey,
    notBefore = new Date(Date.now() - 3600 * 1000),
    notAfter = new Date(Date.now() + 365 * 24 * 3600 * 1000),
    isCa = false,
    keyUsage = null,
    tpmSan = null,
    serial = 1
  } = options;
  const rsaIssuer = issuerPrivateKey.asymmetricKeyType === 'rsa';
  const sigAlg = rsaIssuer
    ? derSeq(derOid('1.2.840.113549.1.1.11'), derNull())
    : derSeq(derOid('1.2.840.10045.4.3.2'));
  const spki = subjectPublicKey.export({ type: 'spki', format: 'der' });
  const exts = [basicConstraintsExt(!!isCa)];
  if (keyUsage) exts.push(keyUsageExt(keyUsage));
  if (tpmSan) exts.push(tpmSanExt(tpmSan));
  const version = tlv(0xa0, derInteger(2));
  const tbs = derSeq(
    version,
    derInteger(serial),
    sigAlg,
    nameDer(issuerCn),
    derSeq(utcTime(notBefore), utcTime(notAfter)),
    nameDer(subjectCn),
    spki,
    tlv(0xa3, derSeq(...exts))
  );
  const sig = rsaIssuer
    ? crypto.sign('sha256', tbs, { key: issuerPrivateKey, padding: crypto.constants.RSA_PKCS1_PADDING })
    : crypto.sign('sha256', tbs, issuerPrivateKey);
  const der = derSeq(tbs, sigAlg, derBitString(sig));
  return { der, pem: derToPem(der), x509: new crypto.X509Certificate(der) };
}

export function createEcKeyPair() {
  return crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}
export function createRsaKeyPair() {
  return crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

/* ---------- TPM2_Quote synthetic wire structures ---------- */

export function encodeTpmlPcrSelection(selection, sizeofSelect = 3) {
  const normalized = normalizeSelection(selection);
  const parts = [u32(normalized.length)];
  for (const bank of normalized) {
    const bits = Buffer.alloc(sizeofSelect);
    for (const idx of bank.indices) {
      if (!Number.isInteger(idx) || idx < 0 || idx >= sizeofSelect * 8) throw new Error('PCR index out of range');
      bits[idx >> 3] |= 1 << (idx & 7);
    }
    parts.push(u16(bank.algId), u8(sizeofSelect), bits);
  }
  return Buffer.concat(parts);
}

export function encodeTpmsAttest(options) {
  const {
    extraData = Buffer.alloc(0),
    qualifiedSigner = Buffer.concat([u32(0x80000001), crypto.createHash('sha256').update('synthetic-ak-name').digest()]),
    clock = 123456n,
    resetCount = 1,
    restartCount = 0,
    safe = 1,
    firmwareVersion = 0x0001000200030004n,
    selection,
    pcrDigest,
    magic = 0xff544347,
    type = 0x8018,
    sizeofSelect = 3
  } = options;
  return Buffer.concat([
    u32(magic),
    u16(type),
    tpm2b(qualifiedSigner),
    tpm2b(extraData),
    u64(clock),
    u32(resetCount),
    u32(restartCount),
    u8(safe),
    u64(firmwareVersion),
    encodeTpmlPcrSelection(selection, sizeofSelect),
    tpm2b(pcrDigest)
  ]);
}

export function normalizePcrValueMap(pcrValues) {
  const map = new Map();
  if (Array.isArray(pcrValues)) {
    for (const bank of pcrValues) {
      const algorithm = String(bank.algorithm).toLowerCase();
      for (const entry of bank.values) {
        const key = algorithm + ':' + entry.index;
        if (map.has(key)) throw new Error('duplicate PCR value ' + key);
        map.set(key, Buffer.from(entry.value, 'hex'));
      }
    }
  } else if (pcrValues instanceof Map) {
    for (const [key, value] of pcrValues) map.set(key, Buffer.from(value));
  } else if (pcrValues && typeof pcrValues === 'object') {
    for (const [key, value] of Object.entries(pcrValues)) map.set(key, Buffer.from(value, 'hex'));
  } else {
    throw new Error('unsupported pcrValues');
  }
  return map;
}

export function pcrValuesJson(selection, valueMap) {
  const normalized = normalizeSelection(selection);
  const map = normalizePcrValueMap(valueMap);
  const banks = [];
  for (const bank of normalized) {
    const values = bank.indices.map((index) => {
      const v = map.get(bank.algorithm + ':' + index);
      if (!v) throw new Error('missing PCR value ' + bank.algorithm + ':' + index);
      return { index, value: v.toString('hex') };
    });
    banks.push({ algorithm: bank.algorithm, values });
  }
  return banks;
}

export function computeSyntheticPcrDigest(selection, valueMap) {
  const normalized = normalizeSelection(selection);
  const map = normalizePcrValueMap(valueMap);
  const hash = crypto.createHash('sha256');
  for (const bank of normalized) {
    for (const idx of [...bank.indices].sort((a, b) => a - b)) {
      const v = map.get(bank.algorithm + ':' + idx);
      if (!v) throw new Error('missing PCR value ' + bank.algorithm + ':' + idx);
      hash.update(v);
    }
  }
  return hash.digest();
}

export function encodeSyntheticSignature(options) {
  const { attest, privateKey, scheme = 'rsapss' } = options;
  if (scheme === 'rsapss' || scheme === 'rsassa') {
    const isPss = scheme === 'rsapss';
    const sig = crypto.sign('sha256', attest, isPss
      ? { key: privateKey, padding: crypto.constants.RSA_PKCS1_PSS_PADDING, saltLength: 32 }
      : { key: privateKey, padding: crypto.constants.RSA_PKCS1_PADDING });
    return Buffer.concat([u16(isPss ? 0x0016 : 0x0014), u16(0x000b), tpm2b(sig)]);
  }
  if (scheme === 'ecdsa') {
    const sizes = { prime256v1: 32, secp384r1: 48, secp521r1: 66 };
    const curve = privateKey.asymmetricKeyDetails?.namedCurve;
    const size = sizes[curve];
    if (!size) throw new Error('unsupported EC curve ' + curve);
    const raw = crypto.sign('sha256', attest, { key: privateKey, dsaEncoding: 'ieee-p1363' });
    return Buffer.concat([u16(0x0018), u16(0x000b), tpm2b(raw.subarray(0, size)), tpm2b(raw.subarray(size))]);
  }
  throw new Error('unsupported scheme ' + scheme);
}

/*
 * Build a synthetic TPM2_Quote response: TPMS_ATTEST signed by the supplied AK.
 * pcrValues must cover exactly the selected PCRs. Returns the concatenated
 * TPM2B-stripped quote plus separate parts and the expected digest hex.
 */
export function buildSyntheticQuote(options) {
  const {
    selection,
    pcrValues,
    extraData,
    privateKey,
    scheme = 'rsapss',
    magic,
    type,
    sizeofSelect = 3
  } = options;
  const normalizedSelection = normalizeSelection(selection);
  const digest = computeSyntheticPcrDigest(normalizedSelection, pcrValues);
  const attest = encodeTpmsAttest({
    extraData,
    selection: normalizedSelection,
    pcrDigest: digest,
    magic,
    type,
    sizeofSelect
  });
  const signature = encodeSyntheticSignature({ attest, privateKey, scheme });
  return {
    attest,
    signature,
    quote: Buffer.concat([attest, signature]),
    pcrDigest: digest,
    pcrDigestHex: digest.toString('hex'),
    selection: normalizedSelection,
    pcrValues: pcrValuesJson(normalizedSelection, pcrValues)
  };
}

/* Fixed deterministic PCR value set for tests. */
export function makePcrValues(selection, fill) {
  const normalized = normalizeSelection(selection);
  const map = new Map();
  for (const bank of normalized) {
    for (const idx of bank.indices) {
      const byte = typeof fill === 'function' ? fill(bank.algorithm, idx) : fill;
      map.set(bank.algorithm + ':' + idx, Buffer.alloc(ALG_SIZE[bank.algorithm] || 32, byte));
    }
  }
  return map;
}

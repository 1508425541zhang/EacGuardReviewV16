// tools/tpm_quote.cpp
//
// Standalone TPM 2.0 quote producer for EacGuard, Windows TBS user-mode.
// It has NO dependency on the cloud SDK or the agent.
//
// What it does:
//   1. Opens a TBS context (TPM 2.0 only).
//   2. Unless --persistent-ak is supplied, creates a transient RSA-2048 storage
//      primary under TPM_RH_OWNER, creates a restricted signing AK
//      (fixedTPM|fixedParent|sensitiveDataOrigin|userWithAuth|restricted|sign)
//      under it and loads the AK. The AK scheme is RSAPSS/SHA-256 by default
//      (or RSASSA/SHA-256 with --scheme rsassa).
//   3. Reads the requested PCR bank/indices with TPM2_PCR_Read.
//   4. Issues TPM2_Quote with qualifyingData = the challenge nonce bytes.
//   5. Prints JSON (or --text summary) containing the TPM2B-stripped quote
//      (TPMS_ATTEST || TPMT_SIGNATURE), separate attest/signature base64,
//      AK public key PEM, PCR selection/values and the quoted PCR digest.
//
// It does NOT create an AK certificate. In production the server requires
// ak_cert_pem chaining to EG_CLOUD_TPM_AK_ROOTS; a self-signed ephemeral AK
// only works with EG_CLOUD_TPM_DEV_SELF_SIGNED=1 on the server.
//
// Build (x64 Native Tools prompt):
//   cl /nologo /EHsc /O2 /W3 /utf-8 /Fe:out\tpm_quote.exe tools\tpm_quote.cpp tbs.lib bcrypt.lib
//
// Usage:
//   tpm_quote.exe --nonce <hex> [--pcrs 0,4,7] [--bank sha256]
//                 [--scheme rsapss|rsassa] [--persistent-ak 0x81000001]
//                 [--challenge-id <id>] [--session-id <id>]
//                 [--out <file>] [--text]
//
// Server binding expectation: TPMS_ATTEST.extraData must equal the raw bytes
// decoded from the challenge nonce (hex). This tool passes exactly those bytes
// as TPM2_Quote qualifyingData.
//
// If no usable TPM 2.0 is present it fails with a clear error and produces no
// synthetic quote. Hardware verification is only claimed after running this
// tool on a machine that actually has a TPM 2.0.

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif

#include <windows.h>
#include <tbs.h>
#include <bcrypt.h>

#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "bcrypt.lib")

namespace {

/* ---------- TPM constants ---------- */

const uint32_t kTpmGenerated = 0xFF544347u;
const uint16_t kStAttestQuote = 0x8018;
const uint16_t kStNoSessions = 0x8001;
const uint16_t kStSessions = 0x8002;

const uint32_t kCcCreatePrimary = 0x00000131u;
const uint32_t kCcCreate = 0x00000153u;
const uint32_t kCcLoad = 0x00000157u;
const uint32_t kCcQuote = 0x00000158u;
const uint32_t kCcReadPublic = 0x00000173u;
const uint32_t kCcPcrRead = 0x0000017Eu;
const uint32_t kCcFlushContext = 0x00000165u;

const uint32_t kRhOwner = 0x40000001u;
const uint32_t kRsPw = 0x40000009u;

const uint16_t kAlgRsa = 0x0001;
const uint16_t kAlgSha1 = 0x0004;
const uint16_t kAlgAes = 0x0006;
const uint16_t kAlgSha256 = 0x000B;
const uint16_t kAlgSha384 = 0x000C;
const uint16_t kAlgSha512 = 0x000D;
const uint16_t kAlgNull = 0x0010;
const uint16_t kAlgRsassa = 0x0014;
const uint16_t kAlgRsapss = 0x0016;
const uint16_t kAlgEcdsa = 0x0018;
const uint16_t kAlgCfb = 0x0043;

const uint32_t kObjFixedTpm = 0x00000002u;
const uint32_t kObjFixedParent = 0x00000010u;
const uint32_t kObjSensitiveDataOrigin = 0x00000020u;
const uint32_t kObjUserWithAuth = 0x00000040u;
const uint32_t kObjNoDa = 0x00000400u;
const uint32_t kObjRestricted = 0x00010000u;
const uint32_t kObjDecrypt = 0x00020000u;
const uint32_t kObjSign = 0x00040000u;

const uint32_t kPrimaryAttrs = kObjFixedTpm | kObjFixedParent | kObjSensitiveDataOrigin |
                               kObjUserWithAuth | kObjNoDa | kObjRestricted | kObjDecrypt;
const uint32_t kAkAttrs = kObjFixedTpm | kObjFixedParent | kObjSensitiveDataOrigin |
                          kObjUserWithAuth | kObjRestricted | kObjSign;

/* ---------- small utilities ---------- */

void PutU8(std::vector<uint8_t>& v, uint8_t x) { v.push_back(x); }
void PutU16(std::vector<uint8_t>& v, uint16_t x) {
  v.push_back(static_cast<uint8_t>(x >> 8));
  v.push_back(static_cast<uint8_t>(x & 0xFF));
}
void PutU32(std::vector<uint8_t>& v, uint32_t x) {
  v.push_back(static_cast<uint8_t>(x >> 24));
  v.push_back(static_cast<uint8_t>((x >> 16) & 0xFF));
  v.push_back(static_cast<uint8_t>((x >> 8) & 0xFF));
  v.push_back(static_cast<uint8_t>(x & 0xFF));
}
void PutU64(std::vector<uint8_t>& v, uint64_t x) {
  PutU32(v, static_cast<uint32_t>(x >> 32));
  PutU32(v, static_cast<uint32_t>(x & 0xFFFFFFFFu));
}
void PutBytes(std::vector<uint8_t>& v, const uint8_t* p, size_t n) {
  v.insert(v.end(), p, p + n);
}
void PutBytes(std::vector<uint8_t>& v, const std::vector<uint8_t>& b) {
  v.insert(v.end(), b.begin(), b.end());
}
void PutTpm2b(std::vector<uint8_t>& v, const std::vector<uint8_t>& b) {
  PutU16(v, static_cast<uint16_t>(b.size()));
  PutBytes(v, b);
}

uint16_t ReadBe16(const uint8_t* p) {
  return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t ReadBe32(const uint8_t* p) {
  return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
         (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

std::string HexEncode(const uint8_t* p, size_t n) {
  static const char* digits = "0123456789abcdef";
  std::string out;
  out.reserve(n * 2);
  for (size_t i = 0; i < n; ++i) {
    out.push_back(digits[(p[i] >> 4) & 0xF]);
    out.push_back(digits[p[i] & 0xF]);
  }
  return out;
}
std::string HexEncode(const std::vector<uint8_t>& v) {
  return HexEncode(v.data(), v.size());
}

int HexNibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

bool HexDecode(const std::string& hex, std::vector<uint8_t>& out) {
  out.clear();
  if (hex.size() % 2 != 0) return false;
  for (size_t i = 0; i < hex.size(); i += 2) {
    int hi = HexNibble(hex[i]);
    int lo = HexNibble(hex[i + 1]);
    if (hi < 0 || lo < 0) return false;
    out.push_back(static_cast<uint8_t>((hi << 4) | lo));
  }
  return true;
}

std::string Base64Encode(const uint8_t* data, size_t len) {
  static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  out.reserve(((len + 2) / 3) * 4);
  size_t i = 0;
  while (i + 3 <= len) {
    uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                 (static_cast<uint32_t>(data[i + 1]) << 8) | data[i + 2];
    out.push_back(tbl[(v >> 18) & 63]);
    out.push_back(tbl[(v >> 12) & 63]);
    out.push_back(tbl[(v >> 6) & 63]);
    out.push_back(tbl[v & 63]);
    i += 3;
  }
  if (len - i == 1) {
    uint32_t v = static_cast<uint32_t>(data[i]) << 16;
    out.push_back(tbl[(v >> 18) & 63]);
    out.push_back(tbl[(v >> 12) & 63]);
    out.push_back('=');
    out.push_back('=');
  } else if (len - i == 2) {
    uint32_t v = (static_cast<uint32_t>(data[i]) << 16) | (static_cast<uint32_t>(data[i + 1]) << 8);
    out.push_back(tbl[(v >> 18) & 63]);
    out.push_back(tbl[(v >> 12) & 63]);
    out.push_back(tbl[(v >> 6) & 63]);
    out.push_back('=');
  }
  return out;
}
std::string Base64Encode(const std::vector<uint8_t>& v) {
  return Base64Encode(v.data(), v.size());
}

std::string JsonEscape(const std::string& s) {
  std::string out;
  for (unsigned char c : s) {
    switch (c) {
      case '\"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          out += buf;
        } else {
          out.push_back(static_cast<char>(c));
        }
        break;
    }
  }
  return out;
}

std::string FormatF(const char* fmt, ...) {
  char buf[512];
  va_list args;
  va_start(args, fmt);
  std::vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);
  return std::string(buf);
}

/* ---------- byte reader ---------- */

struct Reader {
  const uint8_t* p = nullptr;
  size_t len = 0;
  size_t off = 0;
  bool ok = true;
  std::string err;

  Reader() = default;
  Reader(const uint8_t* data, size_t length) : p(data), len(length) {}
  explicit Reader(const std::vector<uint8_t>& v) : p(v.data()), len(v.size()) {}

  bool Take(size_t n, const char* what) {
    if (!ok) return false;
    if (off + n > len) {
      ok = false;
      err = std::string("truncated ") + what;
      return false;
    }
    return true;
  }
  uint8_t U8(const char* what) {
    if (!Take(1, what)) return 0;
    return p[off++];
  }
  uint16_t U16(const char* what) {
    if (!Take(2, what)) return 0;
    uint16_t v = ReadBe16(p + off);
    off += 2;
    return v;
  }
  uint32_t U32(const char* what) {
    if (!Take(4, what)) return 0;
    uint32_t v = ReadBe32(p + off);
    off += 4;
    return v;
  }
  uint64_t U64(const char* what) {
    uint64_t hi = U32(what);
    uint64_t lo = U32(what);
    return (hi << 32) | lo;
  }
  std::vector<uint8_t> Bytes(size_t n, const char* what) {
    std::vector<uint8_t> out;
    if (!Take(n, what)) return out;
    out.assign(p + off, p + off + n);
    off += n;
    return out;
  }
  bool Tpm2b(size_t maxLen, std::vector<uint8_t>& out, const char* what) {
    uint16_t n = U16(what);
    if (!ok) return false;
    if (n > maxLen) {
      ok = false;
      err = std::string(what) + " exceeds maximum length";
      return false;
    }
    out = Bytes(n, what);
    return ok;
  }
  size_t Remaining() const { return len - off; }
};

/* ---------- DER / SPKI ---------- */

void DerPushLength(std::vector<uint8_t>& v, size_t len) {
  if (len < 0x80) {
    v.push_back(static_cast<uint8_t>(len));
    return;
  }
  uint8_t tmp[8];
  int n = 0;
  size_t x = len;
  while (x > 0) {
    tmp[n++] = static_cast<uint8_t>(x & 0xFF);
    x >>= 8;
  }
  v.push_back(static_cast<uint8_t>(0x80 | n));
  for (int i = n - 1; i >= 0; --i) v.push_back(tmp[i]);
}

std::vector<uint8_t> DerWrap(uint8_t tag, const std::vector<uint8_t>& body) {
  std::vector<uint8_t> out;
  out.push_back(tag);
  DerPushLength(out, body.size());
  out.insert(out.end(), body.begin(), body.end());
  return out;
}

std::vector<uint8_t> DerUnsignedInteger(const std::vector<uint8_t>& raw) {
  size_t i = 0;
  while (i + 1 < raw.size() && raw[i] == 0) ++i;
  std::vector<uint8_t> body(raw.begin() + i, raw.end());
  if (body.empty()) body.push_back(0);
  if (body[0] & 0x80) body.insert(body.begin(), 0);
  return DerWrap(0x02, body);
}

std::string WrapPem(const std::string& label, const std::vector<uint8_t>& der) {
  std::string b64 = Base64Encode(der);
  std::string pem = "-----BEGIN " + label + "-----\n";
  for (size_t i = 0; i < b64.size(); i += 64) {
    pem += b64.substr(i, 64);
    pem.push_back('\n');
  }
  pem += "-----END " + label + "-----\n";
  return pem;
}

std::string BuildRsaSpkiPem(const std::vector<uint8_t>& modulus, uint32_t exponent) {
  uint32_t e = (exponent == 0) ? 65537u : exponent;
  std::vector<uint8_t> expBytes;
  while (e > 0) {
    expBytes.insert(expBytes.begin(), static_cast<uint8_t>(e & 0xFF));
    e >>= 8;
  }
  if (expBytes.empty()) expBytes.push_back(0);

  std::vector<uint8_t> rsaPubBody;
  PutBytes(rsaPubBody, DerUnsignedInteger(modulus));
  PutBytes(rsaPubBody, DerUnsignedInteger(expBytes));
  std::vector<uint8_t> rsaPub = DerWrap(0x30, rsaPubBody);

  std::vector<uint8_t> bitBody;
  bitBody.push_back(0x00);
  PutBytes(bitBody, rsaPub);
  std::vector<uint8_t> bitString = DerWrap(0x03, bitBody);

  const uint8_t rsaOid[] = {0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01};
  std::vector<uint8_t> oidContent(rsaOid, rsaOid + sizeof(rsaOid));
  std::vector<uint8_t> algContent;
  PutBytes(algContent, DerWrap(0x06, oidContent));
  PutU8(algContent, 0x05);
  PutU8(algContent, 0x00);
  std::vector<uint8_t> algSeq = DerWrap(0x30, algContent);

  std::vector<uint8_t> spkiContent;
  PutBytes(spkiContent, algSeq);
  PutBytes(spkiContent, bitString);
  std::vector<uint8_t> spki = DerWrap(0x30, spkiContent);
  return WrapPem("PUBLIC KEY", spki);
}

/* ---------- SHA-256 via BCrypt ---------- */

bool Sha256(const std::vector<uint8_t>& data, std::vector<uint8_t>& out) {
  BCRYPT_ALG_HANDLE alg = nullptr;
  BCRYPT_HASH_HANDLE hash = nullptr;
  std::vector<uint8_t> obj;
  bool ok = false;
  if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) return false;
  DWORD objLen = 0;
  DWORD cb = 0;
  if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &cb, 0) < 0) goto done;
  obj.resize(objLen);
  if (BCryptCreateHash(alg, &hash, obj.data(), objLen, nullptr, 0, 0) < 0) goto done;
  if (!data.empty() && BCryptHashData(hash, const_cast<PUCHAR>(data.data()), static_cast<ULONG>(data.size()), 0) < 0) goto done;
  out.resize(32);
  if (BCryptFinishHash(hash, out.data(), 32, 0) < 0) goto done;
  ok = true;
done:
  if (hash) BCryptDestroyHash(hash);
  if (alg) BCryptCloseAlgorithmProvider(alg, 0);
  return ok;
}

/* ---------- TBS transport ---------- */

std::string TbsErrorText(TBS_RESULT rc) {
  // Do not use FormatMessage here: TBS error strings are not reliably present and
  // localized messages can be unreadable depending on the console code page.
  const char* hint = "";
  switch (rc) {
    case 0x80284001u: hint = " (TBS internal error; no usable TPM 2.0 or TPM support disabled)"; break;
    case 0x8028400Fu: hint = " (TPM 2.0 not found)"; break;
    case 0x80284008u: hint = " (TPM Base Services not running)"; break;
    case 0x80284010u: hint = " (TPM Base Services disabled)"; break;
    case 0x80284012u: hint = " (access denied; elevated privileges may be required)"; break;
    case 0x80284006u: hint = " (TBS I/O error)"; break;
    default: break;
  }
  return "TBS error 0x" + FormatF("%08X", static_cast<unsigned>(rc)) + hint;
}

struct TbsClient {
  TBS_HCONTEXT ctx = nullptr;
  TbsClient() = default;
  TbsClient(const TbsClient&) = delete;
  TbsClient& operator=(const TbsClient&) = delete;
  ~TbsClient() { Close(); }

  bool Open(std::string& err) {
    TBS_CONTEXT_PARAMS2 params{};
    params.version = TBS_CONTEXT_VERSION_TWO;
    params.requestRaw = 0;
    params.includeTpm12 = 0;
    params.includeTpm20 = 1;
    TBS_RESULT rc = Tbsi_Context_Create(reinterpret_cast<PCTBS_CONTEXT_PARAMS>(&params), &ctx);
    if (rc != TBS_SUCCESS) {
      ctx = nullptr;
      err = "TPM 2.0 unavailable via TBS (" + TbsErrorText(rc) +
            "); a hardware TPM 2.0 and TBS access are required. No synthetic quote was produced.";
      return false;
    }
    return true;
  }

  void Close() {
    if (ctx) {
      Tbsip_Context_Close(ctx);
      ctx = nullptr;
    }
  }

  bool Submit(const std::vector<uint8_t>& cmd, std::vector<uint8_t>& resp, std::string& err) {
    if (!ctx) {
      err = "TBS context is not open";
      return false;
    }
    resp.assign(64 * 1024, 0);
    UINT32 outSize = static_cast<UINT32>(resp.size());
    TBS_RESULT rc = Tbsip_Submit_Command(ctx, TBS_COMMAND_LOCALITY_ZERO, TBS_COMMAND_PRIORITY_NORMAL,
                                         cmd.data(), static_cast<UINT32>(cmd.size()),
                                         resp.data(), &outSize);
    if (rc != TBS_SUCCESS) {
      err = "Tbsip_Submit_Command failed (" + TbsErrorText(rc) + ")";
      return false;
    }
    if (outSize < 10) {
      err = "truncated TPM response from TBS";
      return false;
    }
    if (outSize > resp.size()) {
      err = "TBS returned an oversized response";
      return false;
    }
    resp.resize(outSize);
    return true;
  }
};

/* ---------- TPM command construction ---------- */

struct CmdBuilder {
  std::vector<uint8_t>& out;
  explicit CmdBuilder(std::vector<uint8_t>& buffer) : out(buffer) {}

  void Begin(uint16_t tag, uint32_t cc) {
    out.clear();
    PutU16(out, tag);
    PutU32(out, 0);
    PutU32(out, cc);
  }
  void Finish() {
    uint32_t size = static_cast<uint32_t>(out.size());
    out[2] = static_cast<uint8_t>(size >> 24);
    out[3] = static_cast<uint8_t>((size >> 16) & 0xFF);
    out[4] = static_cast<uint8_t>((size >> 8) & 0xFF);
    out[5] = static_cast<uint8_t>(size & 0xFF);
  }
};

void AddPasswordSession(std::vector<uint8_t>& v) {
  PutU32(v, kRsPw);
  PutU16(v, 0);
  PutU8(v, 0);
  PutU16(v, 0);
}

std::vector<uint8_t> BuildStoragePrimaryPublic() {
  std::vector<uint8_t> pub;
  PutU16(pub, kAlgRsa);
  PutU16(pub, kAlgSha256);
  PutU32(pub, kPrimaryAttrs);
  PutU16(pub, 0);                 // authPolicy empty
  PutU16(pub, kAlgAes);
  PutU16(pub, 128);
  PutU16(pub, kAlgCfb);
  PutU16(pub, kAlgNull);          // scheme
  PutU16(pub, 2048);
  PutU32(pub, 0);                 // exponent 0 = 65537
  PutU16(pub, 0);                 // unique empty
  std::vector<uint8_t> tpm2b;
  PutTpm2b(tpm2b, pub);
  return tpm2b;
}

std::vector<uint8_t> BuildAkPublic(uint16_t scheme) {
  std::vector<uint8_t> pub;
  PutU16(pub, kAlgRsa);
  PutU16(pub, kAlgSha256);
  PutU32(pub, kAkAttrs);
  PutU16(pub, 0);                 // authPolicy empty
  PutU16(pub, kAlgNull);          // symmetric NULL (2 bytes)
  PutU16(pub, scheme);
  PutU16(pub, kAlgSha256);
  PutU16(pub, 2048);
  PutU32(pub, 0);
  PutU16(pub, 0);                 // unique empty
  std::vector<uint8_t> tpm2b;
  PutTpm2b(tpm2b, pub);
  return tpm2b;
}

void AddSensitiveCreateEmpty(std::vector<uint8_t>& v) {
  PutU16(v, 4);   // TPM2B_SENSITIVE_CREATE size: data(0) + userAuth(0)
  PutU16(v, 0);
  PutU16(v, 0);
}

std::vector<uint8_t> BuildCreatePrimaryCmd() {
  std::vector<uint8_t> cmd;
  CmdBuilder b(cmd);
  b.Begin(kStSessions, kCcCreatePrimary);
  PutU32(cmd, kRhOwner);
  PutU32(cmd, 9);
  AddPasswordSession(cmd);
  AddSensitiveCreateEmpty(cmd);
  PutBytes(cmd, BuildStoragePrimaryPublic());
  PutU16(cmd, 0);                 // outsideInfo
  PutU32(cmd, 0);                 // creationPCR count
  b.Finish();
  return cmd;
}

std::vector<uint8_t> BuildCreateCmd(uint32_t parent, const std::vector<uint8_t>& akPublic) {
  std::vector<uint8_t> cmd;
  CmdBuilder b(cmd);
  b.Begin(kStSessions, kCcCreate);
  PutU32(cmd, parent);
  PutU32(cmd, 9);
  AddPasswordSession(cmd);
  AddSensitiveCreateEmpty(cmd);
  PutBytes(cmd, akPublic);
  PutU16(cmd, 0);
  PutU32(cmd, 0);
  b.Finish();
  return cmd;
}

std::vector<uint8_t> BuildLoadCmd(uint32_t parent, const std::vector<uint8_t>& inPrivateTpm2b,
                                  const std::vector<uint8_t>& inPublicTpm2b) {
  std::vector<uint8_t> cmd;
  CmdBuilder b(cmd);
  b.Begin(kStSessions, kCcLoad);
  PutU32(cmd, parent);
  PutU32(cmd, 9);
  AddPasswordSession(cmd);
  PutBytes(cmd, inPrivateTpm2b);
  PutBytes(cmd, inPublicTpm2b);
  b.Finish();
  return cmd;
}

std::vector<uint8_t> EncodeTpmlPcrSelection(uint16_t bank, const std::vector<int>& indices) {
  std::vector<uint8_t> out;
  PutU32(out, 1);
  PutU16(out, bank);
  PutU8(out, 3);                  // sizeofSelect = 3 (PCR 0..23)
  uint8_t bits[3] = {0, 0, 0};
  for (int idx : indices) {
    if (idx >= 0 && idx < 24) bits[idx / 8] = static_cast<uint8_t>(bits[idx / 8] | (1u << (idx % 8)));
  }
  PutBytes(out, bits, 3);
  return out;
}

std::vector<uint8_t> BuildQuoteCmd(uint32_t akHandle, const std::vector<uint8_t>& qualifyingData,
                                   uint16_t bank, const std::vector<int>& indices) {
  std::vector<uint8_t> cmd;
  CmdBuilder b(cmd);
  b.Begin(kStSessions, kCcQuote);
  PutU32(cmd, akHandle);
  PutU32(cmd, 9);
  AddPasswordSession(cmd);
  PutTpm2b(cmd, qualifyingData);
  PutU16(cmd, kAlgNull);          // TPMT_SIG_SCHEME: use the AK's scheme
  PutBytes(cmd, EncodeTpmlPcrSelection(bank, indices));
  b.Finish();
  return cmd;
}

std::vector<uint8_t> BuildPcrReadCmd(uint16_t bank, const std::vector<int>& indices) {
  std::vector<uint8_t> cmd;
  CmdBuilder b(cmd);
  b.Begin(kStNoSessions, kCcPcrRead);
  PutBytes(cmd, EncodeTpmlPcrSelection(bank, indices));
  b.Finish();
  return cmd;
}

std::vector<uint8_t> BuildReadPublicCmd(uint32_t handle) {
  std::vector<uint8_t> cmd;
  CmdBuilder b(cmd);
  b.Begin(kStNoSessions, kCcReadPublic);
  PutU32(cmd, handle);
  b.Finish();
  return cmd;
}

std::vector<uint8_t> BuildFlushCmd(uint32_t handle) {
  std::vector<uint8_t> cmd;
  CmdBuilder b(cmd);
  b.Begin(kStNoSessions, kCcFlushContext);
  PutU32(cmd, handle);
  b.Finish();
  return cmd;
}

/* ---------- TPM response parsing ---------- */

struct TpmResponse {
  uint16_t tag = 0;
  uint32_t rc = 0;
  std::vector<uint32_t> handles;
  std::vector<uint8_t> params;
};

bool ParseTpmResponse(const std::vector<uint8_t>& resp, int expectedHandles, TpmResponse& out, std::string& err) {
  if (resp.size() < 10) {
    err = "truncated TPM response";
    return false;
  }
  out.tag = ReadBe16(resp.data());
  uint32_t sizeField = ReadBe32(resp.data() + 2);
  out.rc = ReadBe32(resp.data() + 6);
  if (out.rc != 0) {
    err = FormatF("TPM_RC=0x%08X", static_cast<unsigned>(out.rc));
    return false;
  }
  if (sizeField < 10 || sizeField > resp.size()) {
    err = "invalid TPM response size field";
    return false;
  }
  size_t size = sizeField;
  size_t off = 10;
  if (out.tag == kStSessions) {
    for (int i = 0; i < expectedHandles; ++i) {
      if (off + 4 > size) {
        err = "truncated TPM response handles";
        return false;
      }
      out.handles.push_back(ReadBe32(resp.data() + off));
      off += 4;
    }
    if (off + 4 > size) {
      err = "truncated TPM response parameter size";
      return false;
    }
    uint32_t paramSize = ReadBe32(resp.data() + off);
    off += 4;
    if (off + paramSize > size) {
      err = "TPM response parameter size exceeds packet";
      return false;
    }
    out.params.assign(resp.begin() + off, resp.begin() + off + paramSize);
  } else if (out.tag == kStNoSessions) {
    out.params.assign(resp.begin() + off, resp.begin() + size);
  } else {
    err = FormatF("unexpected TPM response tag 0x%04X", out.tag);
    return false;
  }
  return true;
}

bool RunTpm(TbsClient& tbs, const char* name, const std::vector<uint8_t>& cmd, int expectedHandles,
            TpmResponse& out, std::string& err) {
  std::vector<uint8_t> resp;
  std::string inner;
  if (!tbs.Submit(cmd, resp, inner)) {
    err = std::string(name) + ": " + inner;
    return false;
  }
  if (!ParseTpmResponse(resp, expectedHandles, out, inner)) {
    err = std::string(name) + ": " + inner;
    return false;
  }
  return true;
}

void FlushContext(TbsClient& tbs, uint32_t handle) {
  if (!handle) return;
  TpmResponse ignored;
  std::string ignoredErr;
  std::vector<uint8_t> cmd = BuildFlushCmd(handle);
  RunTpm(tbs, "TPM2_FlushContext", cmd, 0, ignored, ignoredErr);
}

struct HandleGuard {
  TbsClient* tbs = nullptr;
  std::vector<uint32_t> handles;
  ~HandleGuard() {
    if (!tbs) return;
    for (uint32_t h : handles) FlushContext(*tbs, h);
  }
};

/* ---------- public area parsing ---------- */

struct RsaPublicInfo {
  uint16_t type = 0;
  uint16_t nameAlg = 0;
  uint16_t scheme = 0;
  uint16_t keyBits = 0;
  uint32_t exponent = 0;
  std::vector<uint8_t> modulus;
};

bool ParseRsaPublic(const std::vector<uint8_t>& tpm2bPublic, RsaPublicInfo& out, std::string& err) {
  Reader r(tpm2bPublic);
  uint16_t total = r.U16("outPublic size");
  if (!r.ok) { err = r.err; return false; }
  if (total != r.Remaining()) {
    err = "outPublic length mismatch";
    return false;
  }
  out.type = r.U16("public type");
  out.nameAlg = r.U16("public nameAlg");
  uint32_t attrs = r.U32("public attributes");
  (void)attrs;
  std::vector<uint8_t> authPolicy;
  r.Tpm2b(64, authPolicy, "authPolicy");
  uint16_t symAlg = r.U16("symmetric algorithm");
  if (symAlg != kAlgNull) {
    r.U16("symmetric keyBits");
    r.U16("symmetric mode");
  }
  uint16_t scheme = r.U16("scheme");
  if (scheme != kAlgNull) {
    r.U16("scheme hash");
  }
  out.scheme = scheme;
  out.keyBits = r.U16("keyBits");
  out.exponent = r.U32("exponent");
  r.Tpm2b(1024, out.modulus, "modulus");
  if (!r.ok) { err = r.err; return false; }
  if (r.Remaining() != 0) {
    err = "trailing bytes in outPublic";
    return false;
  }
  if (out.type != kAlgRsa) {
    err = FormatF("unsupported AK key type 0x%04X (only RSA AKs are supported by this tool)", out.type);
    return false;
  }
  if (out.keyBits < 2048 || out.keyBits > 4096) {
    err = FormatF("unsupported AK RSA key size %u (need 2048..4096 bits)", out.keyBits);
    return false;
  }
  if (out.modulus.size() * 8 != out.keyBits) {
    err = "AK modulus length does not match keyBits";
    return false;
  }
  return true;
}

struct PcrSelectionOut {
  uint16_t bank = 0;
  std::vector<int> indices;
};

bool ParseTpmlPcrSelection(Reader& r, std::vector<PcrSelectionOut>& out, std::string& err) {
  out.clear();
  uint32_t count = r.U32("pcr selection count");
  if (!r.ok) { err = r.err; return false; }
  if (count == 0 || count > 16) {
    err = FormatF("invalid PCR selection count %u", count);
    return false;
  }
  for (uint32_t i = 0; i < count; ++i) {
    PcrSelectionOut sel;
    sel.bank = r.U16("pcr selection bank");
    uint8_t sizeofSelect = r.U8("pcr selection sizeofSelect");
    if (!r.ok) { err = r.err; return false; }
    if (sizeofSelect < 1 || sizeofSelect > 4) {
      err = "invalid pcr selection sizeofSelect";
      return false;
    }
    std::vector<uint8_t> bits = r.Bytes(sizeofSelect, "pcr selection bitmap");
    if (!r.ok) { err = r.err; return false; }
    for (int idx = 0; idx < sizeofSelect * 8; ++idx) {
      if (bits[idx / 8] & (1u << (idx % 8))) sel.indices.push_back(idx);
    }
    out.push_back(sel);
  }
  return true;
}

struct QuoteInfo {
  uint16_t type = 0;
  std::vector<uint8_t> extraData;
  std::vector<PcrSelectionOut> selection;
  std::vector<uint8_t> pcrDigest;
};

bool ParseTpmsAttestQuote(const std::vector<uint8_t>& attest, QuoteInfo& out, std::string& err) {
  Reader r(attest);
  uint32_t magic = r.U32("attest magic");
  out.type = r.U16("attest type");
  if (!r.ok) { err = r.err; return false; }
  if (magic != kTpmGenerated) {
    err = "TPM quote magic is not 0xFF544347";
    return false;
  }
  if (out.type != kStAttestQuote) {
    err = FormatF("unexpected attestation type 0x%04X", out.type);
    return false;
  }
  std::vector<uint8_t> qualifiedSigner;
  r.Tpm2b(128, qualifiedSigner, "qualifiedSigner");
  r.Tpm2b(64, out.extraData, "extraData");
  r.U64("clock");
  r.U32("resetCount");
  r.U32("restartCount");
  r.U8("safe");
  r.U64("firmwareVersion");
  if (!r.ok) { err = r.err; return false; }
  if (!ParseTpmlPcrSelection(r, out.selection, err)) return false;
  r.Tpm2b(64, out.pcrDigest, "pcrDigest");
  if (!r.ok) { err = r.err; return false; }
  if (r.Remaining() != 0) {
    err = "trailing bytes in TPMS_ATTEST";
    return false;
  }
  return true;
}

std::string SignatureAlgorithmName(const std::vector<uint8_t>& signature, std::string& err) {
  Reader r(signature);
  uint16_t sigAlg = r.U16("signature alg");
  uint16_t hashAlg = r.U16("signature hash");
  if (!r.ok) { err = r.err; return ""; }
  if (hashAlg != kAlgSha256) {
    err = FormatF("unsupported TPM signature hash algorithm 0x%04X (expected SHA-256)", hashAlg);
    return "";
  }
  if (sigAlg == kAlgRsapss) return "rsa-pss-sha256";
  if (sigAlg == kAlgRsassa) return "rsa-ssa-sha256";
  if (sigAlg == kAlgEcdsa) return "ecdsa-sha256";
  err = FormatF("unsupported TPM signature algorithm 0x%04X", sigAlg);
  return "";
}

/* ---------- PCR read (loops until all requested indices are collected) ---------- */

bool ReadPcrs(TbsClient& tbs, uint16_t bank, const std::vector<int>& requested,
              std::vector<std::vector<uint8_t>>& valuesOut, std::string& err) {
  valuesOut.assign(requested.size(), std::vector<uint8_t>());
  std::vector<int> remaining = requested;
  std::vector<bool> fetched(requested.size(), false);
  uint32_t updateCounter = 0;
  bool haveCounter = false;

  for (int round = 0; round < 16 && !remaining.empty(); ++round) {
    std::vector<uint8_t> cmd = BuildPcrReadCmd(bank, remaining);
    TpmResponse resp;
    if (!RunTpm(tbs, "TPM2_PCR_Read", cmd, 0, resp, err)) return false;
    Reader r(resp.params);
    uint32_t counter = r.U32("pcr updateCounter");
    std::vector<PcrSelectionOut> selectionOut;
    if (!r.ok) { err = r.err; return false; }
    if (!ParseTpmlPcrSelection(r, selectionOut, err)) return false;
    uint32_t digestCount = r.U32("pcr value count");
    if (!r.ok) { err = r.err; return false; }
    if (digestCount > 32) {
      err = "TPM returned too many PCR values";
      return false;
    }
    std::vector<std::vector<uint8_t>> digests;
    digests.reserve(digestCount);
    for (uint32_t i = 0; i < digestCount; ++i) {
      std::vector<uint8_t> d;
      r.Tpm2b(64, d, "pcr value");
      if (!r.ok) { err = r.err; return false; }
      digests.push_back(d);
    }
    if (!r.ok) { err = r.err; return false; }

    if (haveCounter && counter != updateCounter) {
      err = "PCR updateCounter changed during read; retry";
      return false;
    }
    updateCounter = counter;
    haveCounter = true;

    size_t totalSelected = 0;
    for (const auto& sel : selectionOut) totalSelected += sel.indices.size();
    if (totalSelected != digests.size()) {
      err = "TPM PCR selection/digest count mismatch";
      return false;
    }

    size_t di = 0;
    bool progress = false;
    for (const auto& sel : selectionOut) {
      for (int idx : sel.indices) {
        if (di >= digests.size()) break;
        if (sel.bank == bank) {
          for (size_t ri = 0; ri < requested.size(); ++ri) {
            if (!fetched[ri] && requested[ri] == idx) {
              valuesOut[ri] = digests[di];
              fetched[ri] = true;
              progress = true;
              break;
            }
          }
        }
        ++di;
      }
    }
    if (!progress) {
      err = "TPM2_PCR_Read returned no requested PCR values";
      return false;
    }
    remaining.clear();
    for (size_t i = 0; i < requested.size(); ++i) {
      if (!fetched[i]) remaining.push_back(requested[i]);
    }
  }
  if (!remaining.empty()) {
    err = "TPM2_PCR_Read did not return all requested PCRs";
    return false;
  }
  return true;
}

/* ---------- CLI ---------- */

struct Options {
  std::string nonceHex;
  std::string bank = "sha256";
  std::string scheme = "rsapss";
  std::vector<int> pcrs = {0, 4, 7};
  uint32_t persistentAk = 0;
  bool hasPersistentAk = false;
  std::string challengeId;
  std::string sessionId;
  std::string outPath;
  bool textMode = false;
};

#ifndef EG13_TPM_LIBRARY
void PrintUsage() {
  std::fputs(
      "Usage: tpm_quote.exe --nonce <hex> [options]\n"
      "\n"
      "  --nonce <hex>            Challenge nonce bytes from /v1/attest/challenge (hex, 1..64 bytes)\n"
      "  --pcrs <list>            Comma-separated PCR indices (default 0,4,7; range 0..23)\n"
      "  --bank <name>            sha1|sha256|sha384|sha512 (default sha256)\n"
      "  --scheme <name>          rsapss|rsassa for the created AK (default rsapss)\n"
      "  --persistent-ak <hex>    Use an existing persistent RSA AK handle instead of creating one\n"
      "  --challenge-id <id>      Echoed into the output JSON\n"
      "  --session-id <id>        Echoed into the output JSON\n"
      "  --out <file>             Write output to a file instead of stdout\n"
      "  --text                   Print a human-readable summary instead of JSON\n"
      "  --help                   Show this help\n"
      "\n"
      "The quote is produced by the host TPM 2.0 via TBS. If no usable TPM is present\n"
      "the tool exits with an error and never emits a synthetic quote.\n",
      stderr);
}

bool ParseHandle(const std::string& text, uint32_t& out) {
  if (text.empty()) return false;
  char* end = nullptr;
  unsigned long long value = std::strtoull(text.c_str(), &end, 0);
  if (!end || *end != '\0' || value > 0xFFFFFFFFull) return false;
  out = static_cast<uint32_t>(value);
  return true;
}

bool ParsePcrList(const std::string& text, std::vector<int>& out) {
  out.clear();
  size_t start = 0;
  while (start <= text.size()) {
    size_t comma = text.find(',', start);
    std::string item = text.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
    if (item.empty()) return false;
    for (char c : item) {
      if (c < '0' || c > '9') return false;
    }
    int idx = std::atoi(item.c_str());
    if (idx < 0 || idx > 23) return false;
    if (std::find(out.begin(), out.end(), idx) == out.end()) out.push_back(idx);
    if (comma == std::string::npos) break;
    start = comma + 1;
  }
  std::sort(out.begin(), out.end());
  return !out.empty() && out.size() <= 24;
}

bool ParseOptions(int argc, char** argv, Options& opt, bool& help) {
  help = false;
  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    auto needValue = [&](const char* name) -> std::string {
      if (i + 1 >= argc) {
        std::fprintf(stderr, "tpm_quote: missing value for %s\n", name);
        help = true;
        return std::string();
      }
      return std::string(argv[++i]);
    };
    if (arg == "--help" || arg == "-h") { help = true; return true; }
    if (arg == "--nonce") { opt.nonceHex = needValue("--nonce"); if (help) return false; }
    else if (arg == "--pcrs") { std::string v = needValue("--pcrs"); if (help) return false; if (!ParsePcrList(v, opt.pcrs)) { std::fprintf(stderr, "tpm_quote: invalid --pcrs (range 0..23)\n"); return false; } }
    else if (arg == "--bank") { opt.bank = needValue("--bank"); if (help) return false; }
    else if (arg == "--scheme") { opt.scheme = needValue("--scheme"); if (help) return false; }
    else if (arg == "--persistent-ak") {
      std::string v = needValue("--persistent-ak");
      if (help) return false;
      if (!ParseHandle(v, opt.persistentAk)) { std::fprintf(stderr, "tpm_quote: invalid --persistent-ak handle\n"); return false; }
      opt.hasPersistentAk = true;
    }
    else if (arg == "--challenge-id") { opt.challengeId = needValue("--challenge-id"); if (help) return false; }
    else if (arg == "--session-id") { opt.sessionId = needValue("--session-id"); if (help) return false; }
    else if (arg == "--out") { opt.outPath = needValue("--out"); if (help) return false; }
    else if (arg == "--text") { opt.textMode = true; }
    else {
      std::fprintf(stderr, "tpm_quote: unknown argument %s\n", arg.c_str());
      return false;
    }
  }
  if (opt.nonceHex.empty()) {
    std::fprintf(stderr, "tpm_quote: --nonce is required\n");
    return false;
  }
  for (char& c : opt.bank) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  for (char& c : opt.scheme) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  if (opt.bank != "sha1" && opt.bank != "sha256" && opt.bank != "sha384" && opt.bank != "sha512") {
    std::fprintf(stderr, "tpm_quote: unsupported --bank %s\n", opt.bank.c_str());
    return false;
  }
  if (opt.scheme != "rsapss" && opt.scheme != "rsassa") {
    std::fprintf(stderr, "tpm_quote: unsupported --scheme %s\n", opt.scheme.c_str());
    return false;
  }
  return true;
}

#endif
uint16_t BankAlgId(const std::string& name) {
  if (name == "sha1") return kAlgSha1;
  if (name == "sha256") return kAlgSha256;
  if (name == "sha384") return kAlgSha384;
  return kAlgSha512;
}

size_t BankDigestSize(uint16_t alg) {
  switch (alg) {
    case kAlgSha1: return 20;
    case kAlgSha256: return 32;
    case kAlgSha384: return 48;
    default: return 64;
  }
}

struct QuoteResult {
  uint32_t akHandle = 0;
  std::vector<uint8_t> nonce;
  std::string akPem, signatureAlg;
  std::vector<uint8_t> attest, signature, quotedDigest;
  std::vector<std::vector<uint8_t>> pcrValues;
};

// Shared in-memory operation. The game build cannot create or load new keys.
int ReadQuote(const Options& opt, QuoteResult& output) {
#ifdef EG13_TPM_LIBRARY
  if (!opt.hasPersistentAk || (opt.persistentAk >> 24) != 0x81 ||
      opt.nonceHex.size() != 64 || opt.bank != "sha256" || opt.pcrs.empty()) return 2;
#endif
  auto& nonce = output.nonce;
  if (!HexDecode(opt.nonceHex, nonce) || nonce.empty() || nonce.size() > 64) {
    std::fprintf(stderr, "tpm_quote: --nonce must be 1..64 bytes of hex\n");
    return 2;
  }

  const uint16_t bankId = BankAlgId(opt.bank);
  const size_t digestSize = BankDigestSize(bankId);

  TbsClient tbs;
  std::string err;
  if (!tbs.Open(err)) {
    std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
    return 2;
  }
  HandleGuard guard;
  guard.tbs = &tbs;

  auto& akHandle = output.akHandle;
  std::vector<uint8_t> outPublicTpm2b;

  if (opt.hasPersistentAk) {
    akHandle = opt.persistentAk;
    TpmResponse rp;
    std::vector<uint8_t> cmd = BuildReadPublicCmd(akHandle);
    if (!RunTpm(tbs, "TPM2_ReadPublic", cmd, 0, rp, err)) {
      std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
      return 3;
    }
    Reader r(rp.params);
    std::vector<uint8_t> publicArea;
    r.Tpm2b(8192, publicArea, "outPublic");
    if (!r.ok) {
      std::fprintf(stderr, "tpm_quote: TPM2_ReadPublic: %s\n", r.err.c_str());
      return 4;
    }
    // Reader::Tpm2b strips the length, but ParseRsaPublic reads a TPM2B.
    PutTpm2b(outPublicTpm2b, publicArea);
  }
#ifndef EG13_TPM_LIBRARY
  else {
    const uint16_t akScheme = (opt.scheme == "rsapss") ? kAlgRsapss : kAlgRsassa;
    // 1. storage primary
    TpmResponse primaryResp;
    std::vector<uint8_t> cp = BuildCreatePrimaryCmd();
    if (!RunTpm(tbs, "TPM2_CreatePrimary", cp, 1, primaryResp, err)) {
      std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
      return 3;
    }
    if (primaryResp.handles.empty()) {
      std::fprintf(stderr, "tpm_quote: TPM2_CreatePrimary returned no primary handle\n");
      return 4;
    }
    uint32_t primaryHandle = primaryResp.handles[0];
    guard.handles.push_back(primaryHandle);

    // 2. create restricted signing AK under the primary
    std::vector<uint8_t> akPublic = BuildAkPublic(akScheme);
    TpmResponse createResp;
    std::vector<uint8_t> cc = BuildCreateCmd(primaryHandle, akPublic);
    if (!RunTpm(tbs, "TPM2_Create", cc, 0, createResp, err)) {
      std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
      return 3;
    }
    Reader cr(createResp.params);
    std::vector<uint8_t> outPrivate, outPublic;
    cr.Tpm2b(8192, outPrivate, "outPrivate");
    cr.Tpm2b(8192, outPublic, "outPublic");
    if (!cr.ok) {
      std::fprintf(stderr, "tpm_quote: TPM2_Create response: %s\n", cr.err.c_str());
      return 4;
    }
    std::vector<uint8_t> inPrivateTpm2b, inPublicTpm2b;
    PutTpm2b(inPrivateTpm2b, outPrivate);
    PutTpm2b(inPublicTpm2b, outPublic);

    // 3. load the AK
    TpmResponse loadResp;
    std::vector<uint8_t> cl = BuildLoadCmd(primaryHandle, inPrivateTpm2b, inPublicTpm2b);
    if (!RunTpm(tbs, "TPM2_Load", cl, 1, loadResp, err)) {
      std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
      return 3;
    }
    if (loadResp.handles.empty()) {
      std::fprintf(stderr, "tpm_quote: TPM2_Load returned no AK handle\n");
      return 4;
    }
    akHandle = loadResp.handles[0];
    guard.handles.push_back(akHandle);
    outPublicTpm2b = inPublicTpm2b;
  }
#endif

  RsaPublicInfo akPub;
  if (!ParseRsaPublic(outPublicTpm2b, akPub, err)) {
    std::fprintf(stderr, "tpm_quote: AK public area: %s\n", err.c_str());
    return 4;
  }
  output.akPem = BuildRsaSpkiPem(akPub.modulus, akPub.exponent);

  // 4. read PCR values, issue quote, verify consistency locally (retry once on PCR change)
  auto& attest = output.attest;
  auto& signature = output.signature;
  auto& pcrValues = output.pcrValues;
  auto& quotedDigest = output.quotedDigest;
  auto& signatureAlg = output.signatureAlg;
  bool consistent = false;
  for (int attempt = 0; attempt < 2 && !consistent; ++attempt) {
    TpmResponse quoteResp;
    std::vector<uint8_t> cq = BuildQuoteCmd(akHandle, nonce, bankId, opt.pcrs);
    if (!RunTpm(tbs, "TPM2_Quote", cq, 0, quoteResp, err)) {
      std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
      return 3;
    }
    Reader qr(quoteResp.params);
    std::vector<uint8_t> quotedAttest;
    qr.Tpm2b(4096, quotedAttest, "quoted");
    if (!qr.ok) {
      std::fprintf(stderr, "tpm_quote: TPM2_Quote response: %s\n", qr.err.c_str());
      return 4;
    }
    if (qr.Remaining() == 0) {
      std::fprintf(stderr, "tpm_quote: TPM2_Quote returned no signature\n");
      return 4;
    }
    signature.assign(quoteResp.params.begin() + static_cast<long>(qr.off), quoteResp.params.end());
    attest = quotedAttest;

    QuoteInfo qi;
    if (!ParseTpmsAttestQuote(attest, qi, err)) {
      std::fprintf(stderr, "tpm_quote: TPMS_ATTEST: %s\n", err.c_str());
      return 4;
    }
    if (qi.extraData != nonce) {
      std::fprintf(stderr, "tpm_quote: TPMS_ATTEST.extraData does not equal the supplied nonce\n");
      return 4;
    }
    if (qi.selection.size() != 1 || qi.selection[0].bank != bankId ||
        qi.selection[0].indices != opt.pcrs) {
      std::fprintf(stderr, "tpm_quote: TPM quoted a different PCR selection than requested\n");
      return 4;
    }
    if (qi.pcrDigest.size() != digestSize) {
      std::fprintf(stderr, "tpm_quote: quoted PCR digest has unexpected size %u\n",
                   static_cast<unsigned>(qi.pcrDigest.size()));
      return 4;
    }
    if (!ReadPcrs(tbs, bankId, opt.pcrs, pcrValues, err)) {
      std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
      return 3;
    }
    std::vector<uint8_t> concat;
    for (size_t i = 0; i < pcrValues.size(); ++i) {
      if (pcrValues[i].size() != digestSize) {
        std::fprintf(stderr, "tpm_quote: PCR value %d has unexpected size %u\n",
                     opt.pcrs[i], static_cast<unsigned>(pcrValues[i].size()));
        return 4;
      }
      PutBytes(concat, pcrValues[i]);
    }
    std::vector<uint8_t> computed;
    if (!Sha256(concat, computed)) {
      std::fprintf(stderr, "tpm_quote: BCrypt SHA-256 failed\n");
      return 4;
    }
    consistent = (computed == qi.pcrDigest);
    quotedDigest = qi.pcrDigest;
    if (!consistent && attempt == 1) {
      std::fprintf(stderr, "tpm_quote: PCR values read from the TPM do not match the quoted PCR digest "
                           "(PCRs changed during the operation); retry\n");
      return 4;
    }
  }

  signatureAlg = SignatureAlgorithmName(signature, err);
  if (signatureAlg.empty()) {
    std::fprintf(stderr, "tpm_quote: %s\n", err.c_str());
    return 4;
  }

  return 0;
}
}  // namespace

#ifndef EG13_TPM_LIBRARY
int main(int argc, char** argv) {
  Options opt;
  bool help = false;
  if (!ParseOptions(argc, argv, opt, help)) return 2;
  if (help) {
    PrintUsage();
    return 0;
  }
  QuoteResult result;
  const int rc = ReadQuote(opt, result);
  if (rc) return rc;
  const auto& akHandle = result.akHandle;
  const auto& akPem = result.akPem;
  const auto& nonce = result.nonce;
  const auto& attest = result.attest;
  const auto& signature = result.signature;
  const auto& pcrValues = result.pcrValues;
  const auto& quotedDigest = result.quotedDigest;
  const auto& signatureAlg = result.signatureAlg;
  std::vector<uint8_t> quoteBytes;
  PutBytes(quoteBytes, attest);
  PutBytes(quoteBytes, signature);

  std::string json;
  json += "{\n";
  json += "  \"schema\": \"eacguard.tpm2_quote.v1\",\n";
  json += "  \"format\": \"tpm2_quote\",\n";
  if (!opt.challengeId.empty()) json += "  \"challenge_id\": \"" + JsonEscape(opt.challengeId) + "\",\n";
  if (!opt.sessionId.empty()) json += "  \"session_id\": \"" + JsonEscape(opt.sessionId) + "\",\n";
  json += "  \"quote\": \"" + Base64Encode(quoteBytes) + "\",\n";
  json += "  \"attest\": \"" + Base64Encode(attest) + "\",\n";
  json += "  \"signature\": \"" + Base64Encode(signature) + "\",\n";
  json += "  \"ak_public_key_pem\": \"" + JsonEscape(akPem) + "\",\n";
  json += "  \"ak_handle\": \"" + FormatF("0x%08X", static_cast<unsigned>(akHandle)) + "\",\n";
  json += std::string("  \"ak_source\": \"") + (opt.hasPersistentAk ? "persistent" : "transient-created") + "\",\n";
  json += "  \"signature_algorithm\": \"" + signatureAlg + "\",\n";
  json += "  \"extra_data_hex\": \"" + HexEncode(nonce) + "\",\n";
  json += "  \"pcr_selection\": [{\"algorithm\": \"" + opt.bank + "\", \"indices\": [";
  for (size_t i = 0; i < opt.pcrs.size(); ++i) {
    if (i) json += ", ";
    json += FormatF("%d", opt.pcrs[i]);
  }
  json += "]}],\n";
  json += "  \"pcr_values\": [{\"algorithm\": \"" + opt.bank + "\", \"values\": [";
  for (size_t i = 0; i < opt.pcrs.size(); ++i) {
    if (i) json += ", ";
    json += "{\"index\": " + FormatF("%d", opt.pcrs[i]) + ", \"value\": \"";
    json += HexEncode(pcrValues[i]);
    json += "\"}";
  }
  json += "]}],\n";
  json += "  \"pcr_digest\": \"" + HexEncode(quotedDigest) + "\",\n";
  json += "  \"pcr_values_consistent_with_quote\": true,\n";
  json += "  \"note\": \"TPM2_Quote produced by the host TPM 2.0 via TBS. The AK certificate (ak_cert_pem) is not created by this tool; production servers require a trusted AK certificate chain.\"\n";
  json += "}\n";

  std::string text;
  if (opt.textMode) {
    text += "TPM2_Quote complete (TPM 2.0 via TBS)\n";
    text += "AK handle: " + FormatF("0x%08X", static_cast<unsigned>(akHandle)) +
            (opt.hasPersistentAk ? " (persistent)\n" : " (transient)\n");
    text += "Signature algorithm: " + signatureAlg + "\n";
    text += "PCR bank: " + opt.bank + " indices:";
    for (int idx : opt.pcrs) text += " " + FormatF("%d", idx);
    text += "\nPCR digest: " + HexEncode(quotedDigest) + "\n";
    text += "Quote (base64 TPMS_ATTEST||TPMT_SIGNATURE):\n" + Base64Encode(quoteBytes) + "\n";
    text += "Attest (base64):\n" + Base64Encode(attest) + "\n";
    text += "Signature (base64):\n" + Base64Encode(signature) + "\n";
    text += "AK public key (PEM):\n" + akPem;
    text += "PCR values:\n";
    for (size_t i = 0; i < opt.pcrs.size(); ++i) {
      text += FormatF("  %s:%d = ", opt.bank.c_str(), opt.pcrs[i]) + HexEncode(pcrValues[i]) + "\n";
    }
  }

  const std::string& output = opt.textMode ? text : json;
  if (!opt.outPath.empty()) {
    FILE* f = std::fopen(opt.outPath.c_str(), "wb");
    if (!f) {
      std::fprintf(stderr, "tpm_quote: cannot open output file %s\n", opt.outPath.c_str());
      return 2;
    }
    std::fwrite(output.data(), 1, output.size(), f);
    std::fclose(f);
  } else {
    std::fwrite(output.data(), 1, output.size(), stdout);
  }
  return 0;
}
#endif

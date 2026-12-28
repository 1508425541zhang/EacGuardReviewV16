// EacGuard cloud SDK - hybrid AES-GCM + RSA-OAEP evidence sealing,
// signed policy fetch/verification, and WinHTTP transport.
#pragma once
#include <windows.h>
#include "eac_guard_local_sdk.h"

#ifdef __cplusplus
extern "C" {
#endif

#define EG_CLOUD_OK 0
#define EG_CLOUD_ERR_PARAM 1
#define EG_CLOUD_ERR_MEMORY 2
#define EG_CLOUD_ERR_CRYPTO 3
#define EG_CLOUD_ERR_NETWORK 4
#define EG_CLOUD_ERR_FORMAT 5
#define EG_CLOUD_ERR_VERIFY 6
#define EG_CLOUD_ERR_INSECURE 7
#define EG_CLOUD_ERR_AUTH 8
#define EG_CLOUD_ERR_LOCAL_STATUS 9
#define EG_CLOUD_ERR_CONFLICT 10   /* same upload ID but different content */
#define EG_CLOUD_ERR_NOT_FOUND 11
#define EG_CLOUD_ERR_LOCAL_METRICS 12
#define EG_CLOUD_ERR_EXPIRED 13

#define EG_CLOUD_ENVELOPE_MAGIC 0x31434745u   /* "EGC1" */
#define EG_CLOUD_POLICY_MAGIC   0x31504745u   /* "EGP1" */
#define EG_CLOUD_PROTOCOL_VERSION 1u
#define EG_CLOUD_ALGORITHM_RSA_OAEP_AES_256_GCM 1u

typedef struct _EG_CLOUD_OPTIONS {
    const wchar_t *BaseUrl;       /* e.g. http://127.0.0.1:8765 */
    const char *AuthToken;        /* optional Bearer token, sent only over HTTP(S) */
    const char *Cohort;           /* optional cohort for policy selection */
    const char *SessionId;        /* optional session id; generated when NULL */
    int IncludeDeepScan;
    int IncludeTargetDetails;
} EG_CLOUD_OPTIONS;

typedef struct _EG_CLOUD_ENVELOPE_HEADER {
    unsigned int Magic;
    unsigned int Version;
    unsigned int KeyId;
    unsigned int Algorithm;
    unsigned int WrappedKeyLength;
    unsigned int NonceLength;
    unsigned int CiphertextLength;
    unsigned int TagLength;
} EG_CLOUD_ENVELOPE_HEADER;

typedef struct _EG_CLOUD_POLICY_HEADER {
    unsigned int Magic;
    unsigned int Version;
    unsigned int PolicyLength;
    unsigned int SignatureLength;
    unsigned long long IssuedAtMs;
    unsigned long long ExpiresAtMs;
} EG_CLOUD_POLICY_HEADER;

/* Collect rich, cloud-only evidence from the local driver. JSON is UTF-8. */
int EgCloudCollectEvidenceJson(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options,
                               char **JsonOut, unsigned int *JsonLength);

/* Opt-in for servers supporting eacguard.cloud.evidence.v1.r1. Only duplicate
   rows are replaced with prior indices in the same list. No change to the
   standard builder, options ABI, or signed receipt over the actual wire bytes. */
int EgCloudCollectCompactEvidenceJson(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options,
                                      char **JsonOut, unsigned int *JsonLength);

/* AES-256-GCM + RSA-OAEP-SHA256 envelope using only the embedded cloud public key. */
int EgCloudSealEnvelope(const void *Plain, unsigned int PlainLength,
                        void **EnvelopeOut, unsigned int *EnvelopeLength);

/* POST a sealed envelope (or any body) to a full URL; returns HTTP response bytes. */
int EgCloudPostEnvelope(const wchar_t *Url, const void *Envelope, unsigned int EnvelopeLength,
                        const char *AuthToken, char **ResponseOut, unsigned int *ResponseLength);

/* Collect, seal, and POST to <BaseUrl>/v1/telemetry. */
int EgCloudSendEvidence(EG_LOCAL_CTX *Local, const EG_CLOUD_OPTIONS *Options,
                        char **ResponseOut, unsigned int *ResponseLength);

/* GET <BaseUrl>/v1/policy?cohort=...; verify RSA-PSS signature and return policy JSON. */
int EgCloudFetchPolicy(const wchar_t *BaseUrl, const char *Cohort, const char *AuthToken,
                       char **PolicyOut, unsigned int *PolicyLength,
                       unsigned int *PolicyVersion);

/* Verify an EGP1 policy blob (header + policy bytes + detached signature). */
int EgCloudVerifyPolicyBlob(const void *Blob, unsigned int Length,
                            char **PolicyOut, unsigned int *PolicyLength,
                            unsigned int *PolicyVersion);

/* Optional server-certificate SHA-256 pin (hex, 64 chars); applies to HTTPS. */
int EgCloudSetServerCertSha256(const char *Sha256Hex);

/* ---------- Account / session / admin / attestation / ack API ----------
 * All *ResponseOut / *JsonOut strings are UTF-8 JSON allocated with malloc and
 * released with EgCloudFree. Login tokens are passed to the functions above and
 * below through the existing AuthToken parameters (Authorization: Bearer).
 * The cloud SDK never holds private keys: login tokens are opaque bearer
 * credentials; signatures are verified with the embedded public keys only. */

#define EG_CLOUD_CHALLENGE_RESPONSE_HEX_LEN 65u /* includes NUL terminator */

/* Generic JSON helper. Method is L"GET" or L"POST"; JsonBody may be NULL for GET.
   AuthToken may be NULL, a static telemetry token, a login access token, or an
   admin token. No automatic retry is performed (the caller decides). */
int EgCloudRequestJson(const wchar_t *Method, const wchar_t *Url, const char *AuthToken,
                       const char *JsonBody, char **ResponseOut, unsigned int *ResponseLength);

/* POST /v1/auth/login. Password is sent over the transport (HTTPS required for
   non-loopback) and is never logged or stored by the SDK. */
int EgCloudAuthLogin(const wchar_t *BaseUrl, const char *Username, const char *Password,
                     const char *DeviceId, const char *ClientVersion,
                     char **ResponseOut, unsigned int *ResponseLength);

/* POST /v1/auth/refresh: rotates the refresh token. Single attempt so a lost
   response cannot trigger refresh-reuse detection on the server. */
int EgCloudAuthRefresh(const wchar_t *BaseUrl, const char *RefreshToken,
                       char **ResponseOut, unsigned int *ResponseLength);

/* Session lifecycle. AccessToken is a login access token (not an admin token). */
int EgCloudSessionCreate(const wchar_t *BaseUrl, const char *AccessToken,
                         const char *DeviceId, const char *HwidFingerprint,
                         const char *ClientVersion,
                         char **ResponseOut, unsigned int *ResponseLength);
int EgCloudSessionEnd(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                      char **ResponseOut, unsigned int *ResponseLength);
int EgCloudSessionHeartbeat(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                            unsigned long long Sequence,
                            const char *ChallengeId, const char *ChallengeResponse,
                            char **ResponseOut, unsigned int *ResponseLength);
int EgCloudSessionScanTasks(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                            char **ResponseOut, unsigned int *ResponseLength);

/* Compute the heartbeat challenge response:
   lowercase hex SHA-256 of UTF-8 "nonce|session_id|sequence".
   OutHex must have room for EG_CLOUD_CHALLENGE_RESPONSE_HEX_LEN bytes. */
int EgCloudSessionChallengeResponse(const char *Nonce, const char *SessionId,
                                    unsigned long long Sequence,
                                    char *OutHex, unsigned int OutHexSize);

/* GET /v1/verdict?session_id=... (SessionId may be NULL for the player-wide verdict). */
int EgCloudGetVerdict(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                      char **ResponseOut, unsigned int *ResponseLength);

/* Admin APIs. AdminToken is the EG_CLOUD_ADMIN_TOKEN credential. */
int EgCloudAdminBan(const wchar_t *BaseUrl, const char *AdminToken,
                    const char *PlayerId, const char *Reason,
                    const char *const *EvidenceIds, unsigned int EvidenceIdCount,
                    unsigned long long DurationMs, /* 0 = permanent */
                    const char *HwidHash,
                    char **ResponseOut, unsigned int *ResponseLength);
int EgCloudAdminUnban(const wchar_t *BaseUrl, const char *AdminToken,
                      const char *PlayerId, const char *HwidHash,
                      char **ResponseOut, unsigned int *ResponseLength);
int EgCloudAdminHwidBanQuery(const wchar_t *BaseUrl, const char *AdminToken, const char *HwidHash,
                             char **ResponseOut, unsigned int *ResponseLength);
int EgCloudAdminScanTask(const wchar_t *BaseUrl, const char *AdminToken, const char *SessionId,
                         const char *Kind, const char *ParametersJson, /* optional JSON object */
                         unsigned long long TtlMs, /* 0 = server default */
                         char **ResponseOut, unsigned int *ResponseLength);

/* Signed client version metadata. Fetch verifies the RSA-PSS/SHA-256 signature
   with the embedded policy public key, checks issued/expires, and returns the
   verified version JSON object (latest/minimum/url/sha256/issued/expires).
   VerifyClientVersion applies the same checks to an already-fetched response. */
int EgCloudFetchClientVersion(const wchar_t *BaseUrl, const char *ClientVersion,
                              char **VersionJsonOut, unsigned int *VersionLength);
int EgCloudVerifyClientVersion(const char *ResponseJson, char **VersionJsonOut,
                               unsigned int *VersionLength);

/* Reference attestation envelope (NOT full TPM2_Quote / AK certificate chain
   validation). Challenge issues a one-time nonce-based challenge bound to the
   session. Submit posts the client's AK public key PEM, a base64 signature
   (RSA-PSS/SHA-256 salt 32, or ECDSA/SHA-256 DER) over
   utf8(challenge_id + ":" + nonce) || pcr_digest_bytes, signature_algorithm
   ("rsa-pss-sha256" or "ecdsa-sha256") and the PCR digest hex. */
int EgCloudAttestChallenge(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                           char **ResponseOut, unsigned int *ResponseLength);
int EgCloudAttestSubmit(const wchar_t *BaseUrl, const char *AccessToken,
                        const char *SessionId, const char *ChallengeId,
                        const char *AkPublicKeyPem, const char *SignatureBase64,
                        const char *SignatureAlgorithm, const char *PcrDigestHex,
                        char **ResponseOut, unsigned int *ResponseLength);

/* Evidence upload ack verification. Accepts the full /v1/telemetry response or
   the /v1/evidence/ack response: verifies the RSA-PSS/SHA-256 signature (embedded
   policy public key) over ack.signed_payload, extracts the signed ack fields and
   compares evidence_sha256 with ExpectedEvidenceSha256 when it is non-NULL.
   AckJsonOut (optional) receives the signed ack JSON object. */
int EgCloudVerifyEvidenceAck(const char *ResponseJson, const char *ExpectedEvidenceSha256,
                             char **AckJsonOut, unsigned int *AckLength);

/* GET /v1/evidence/ack?id=...; returns the raw ack response JSON. */
int EgCloudGetEvidenceAck(const wchar_t *BaseUrl, const char *AuthToken, const char *AckId,
                          char **ResponseOut, unsigned int *ResponseLength);

/* Same authenticated lookup, with the static catalog included once on demand.
   feature_summary and feature_catalog are informational siblings of the signed ack. */
int EgCloudGetFeatureCoverage(const wchar_t *BaseUrl, const char *AuthToken, const char *AckId,
                              char **ResponseOut, unsigned int *ResponseLength);

/* Lowercase hex SHA-256 helper (OutHex needs 65 bytes including NUL). */
int EgCloudSha256Hex(const void *Data, unsigned int Length, char *OutHex, unsigned int OutHexSize);

/* V8 opt-in diagnostics. These group bits are local choices and are never
   set by policy, session tasks or the existing evidence collector. */
#define EG_DIAG_PLATFORM     0x01u
#define EG_DIAG_MEMORY       0x02u
#define EG_DIAG_PERFORMANCE  0x04u
#define EG_DIAG_RELIABILITY  0x08u
#define EG_DIAG_ARCH_OTHER   0u
#define EG_DIAG_ARCH_X86     1u
#define EG_DIAG_ARCH_X64     2u
#define EG_DIAG_ARCH_ARM     3u
#define EG_DIAG_ARCH_ARM64   4u

typedef struct _EG_CLOUD_DIAGNOSTICS {
    unsigned int Size, Groups;
    unsigned int Architecture, CpuBucket, RamGiBBucket;
    unsigned int LoadPercent, AvailableGiBBucket;
    unsigned int CollectionMs, UploadMs, QueueDepth;
    unsigned int Successful, Failed, Retries, LastErrorCode;
} EG_CLOUD_DIAGNOSTICS;

/* Local only. Select PLATFORM and/or MEMORY. The other two groups are
   caller-supplied counters. Bucket capacities round down to powers of two. */
int EgCloudReadRuntimeDiagnostics(unsigned int Groups, EG_CLOUD_DIAGNOSTICS *Out);
/* The local serializer returns only a sealed EGC1 envelope. To retry an
   ambiguous upload, post the same envelope. Release buffers via EgCloudFree. */
int EgCloudSealDiagnostics(const EG_CLOUD_DIAGNOSTICS *Data, void **EnvelopeOut,
                           unsigned int *EnvelopeLength);
int EgCloudPostDiagnostics(const wchar_t *BaseUrl, const char *Token, const void *Envelope,
                           unsigned int EnvelopeLength, char **ResponseOut, unsigned int *ResponseLength);
int EgCloudSendDiagnostics(const wchar_t *BaseUrl, const char *Token, const EG_CLOUD_DIAGNOSTICS *Data,
                           char **ResponseOut, unsigned int *ResponseLength);
int EgCloudGetFeatureCatalog(const wchar_t *BaseUrl, const char *Token,
                             char **ResponseOut, unsigned int *ResponseLength);
int EgCloudGetDiagnosticCatalog(const wchar_t *BaseUrl, const char *Token,
                                char **ResponseOut, unsigned int *ResponseLength);
int EgCloudGetDiagnosticReceipt(const wchar_t *BaseUrl, const char *Token, const char *ReportId,
                                char **ResponseOut, unsigned int *ResponseLength);
int EgCloudListDiagnosticReceipts(const wchar_t *BaseUrl, const char *Token,
                                  char **ResponseOut, unsigned int *ResponseLength);
int EgCloudGetDiagnosticSummary(const wchar_t *BaseUrl, const char *Token,
                                char **ResponseOut, unsigned int *ResponseLength);
int EgCloudDeleteDiagnostics(const wchar_t *BaseUrl, const char *Token, const char *ReportId,
                             char **ResponseOut, unsigned int *ResponseLength);
/* Neither of these two lookups consumes pending tasks. */
int EgCloudGetTaskSummary(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                          char **ResponseOut, unsigned int *ResponseLength);
int EgCloudGetTaskStatus(const wchar_t *BaseUrl, const char *AccessToken, const char *SessionId,
                         const char *TaskId, char **ResponseOut, unsigned int *ResponseLength);

/* V9 moderation. Input strings are borrowed UTF-8. The caller sets Size to
   sizeof(EG_CLOUD_MODERATION_ACTION). Use the same request ID for a preview
   and its matching apply. Generate a fresh ID for a different operation.
   Release successful response buffers with EgCloudFree. */
typedef struct _EG_CLOUD_MODERATION_ACTION {
    unsigned int Size;
    const char *PlayerId;
    const char *RequestId;   /* 32 lowercase hexadecimal characters */
    const char *Kind;        /* observe, restrict, suspend, ban, require_feature */
    const char *Scope;       /* required for restrict and require_feature, otherwise NULL */
    const char *ReasonCode;  /* 2..48 uppercase ASCII letters, digits or underscores */
    unsigned int DurationMs; /* 1000..2592000000 */
} EG_CLOUD_MODERATION_ACTION;

/* Supply at least 33 bytes, including the terminating NUL. */
int EgCloudCreateActionRequestId(char *out, unsigned int size);
int EgCloudAdminModerationCatalog(const wchar_t *base, const char *token, char **out, unsigned int *len);
int EgCloudAdminGetModerationState(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len);
int EgCloudAdminGetModerationHistory(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len);
int EgCloudAdminGetObservation(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len);
int EgCloudGetMyModeration(const wchar_t *base, const char *token, char **out, unsigned int *len);
int EgCloudRequestHeartbeatChallenge(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len);
int EgCloudAdminPreviewAction(const wchar_t *base, const char *token, const EG_CLOUD_MODERATION_ACTION *action, char **out, unsigned int *len);
int EgCloudAdminApplyAction(const wchar_t *base, const char *token, const EG_CLOUD_MODERATION_ACTION *action, char **out, unsigned int *len);
int EgCloudAdminRevokeAction(const wchar_t *base, const char *token, const char *player, const char *actionId, const char *reason, const char *requestId, char **out, unsigned int *len);

/* V10 operator and supervisor workflows. Create a distinct request ID for
   each proposal and each decision. A failed write is never retried by the SDK. */
int EgCloudAdminWhoAmI(const wchar_t *base, const char *token, char **out, unsigned int *len);
int EgCloudAdminListRoles(const wchar_t *base, const char *token, char **out, unsigned int *len);
int EgCloudAdminListAudit(const wchar_t *base, const char *token, char **out, unsigned int *len);
/* Set Size to sizeof(EG_CLOUD_AUDIT_QUERY). Empty or NULL strings and zero
   numbers omit the corresponding filters. Pass the previous next_before
   value as Before to read older events. Limit accepts 1 through 100. */
typedef struct _EG_CLOUD_AUDIT_QUERY {
    unsigned int Size;
    const char *ActorId;
    const char *PlayerId;
    const char *Operation;
    unsigned long long Before;
    unsigned int Limit;
} EG_CLOUD_AUDIT_QUERY;
int EgCloudAdminQueryAudit(const wchar_t *base, const char *token, const EG_CLOUD_AUDIT_QUERY *query, char **out, unsigned int *len);
int EgCloudAdminListProposals(const wchar_t *base, const char *token, char **out, unsigned int *len);
int EgCloudAdminGetAccount(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len);
int EgCloudAdminGetHeuristicContext(const wchar_t *base, const char *token, const char *player, char **out, unsigned int *len);
int EgCloudAdminProposeAction(const wchar_t *base, const char *token, const EG_CLOUD_MODERATION_ACTION *action, char **out, unsigned int *len);
int EgCloudAdminApproveProposal(const wchar_t *base, const char *token, const char *proposalId, const char *reason, const char *requestId, char **out, unsigned int *len);
int EgCloudAdminRejectProposal(const wchar_t *base, const char *token, const char *proposalId, const char *reason, const char *requestId, char **out, unsigned int *len);
int EgCloudAdminCancelProposal(const wchar_t *base, const char *token, const char *proposalId, const char *reason, const char *requestId, char **out, unsigned int *len);

/* Local aggregate counters. PageSize is in bytes. The four counters are
   measured in pages. Reading is local and does not schedule a transmission.
   Sending uses only the supplied sample, session and request identifiers.
   Release response buffers with EgCloudFree. */
typedef struct _EG_CLOUD_PAGE_METRICS {
    unsigned int Size, PageSize;
    unsigned long long TotalPages, AvailablePages, CommitPages, CommitLimitPages;
} EG_CLOUD_PAGE_METRICS;
int EgCloudReadPageMetrics(EG_CLOUD_PAGE_METRICS *out);
int EgCloudSendPageMetrics(const wchar_t *base, const char *token, const char *session, const char *requestId, const EG_CLOUD_PAGE_METRICS *metrics, char **out, unsigned int *len);
int EgCloudGetPageMetrics(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len);
int EgCloudDeletePageMetrics(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len);

/* Optional V11 relation samples. All indices are zero-based. Each Tx row
   and Rx vector contains two consecutive groups of 16 signed integers,
   in units of 1/40. Only the entries selected by the counts are sent. */
typedef struct _EG_CLOUD_RELATION_WINDOW {
    unsigned int Times[4];      /* strictly increasing seconds, 0..39 */
    unsigned int Severity[4];   /* 0..3 */
    unsigned int Candidate;     /* index into this layer's Tx */
    int Owner;                  /* Tx index or -1 when unavailable */
    unsigned int Thread;        /* synthetic alias 1000..7999, never an OS thread ID */
    unsigned int Tail;          /* 42, 45 or 48 */
} EG_CLOUD_RELATION_WINDOW;

typedef struct _EG_CLOUD_RELATION_PORT {
    unsigned int Mode;          /* 0..2 */
    int Rx[32];                 /* -95..95 */
    EG_CLOUD_RELATION_WINDOW Window;
} EG_CLOUD_RELATION_PORT;

typedef struct _EG_CLOUD_RELATION_NODE {
    unsigned int PortCount;     /* 1..2 */
    EG_CLOUD_RELATION_PORT Ports[2];
} EG_CLOUD_RELATION_NODE;

typedef struct _EG_CLOUD_RELATION_LAYER {
    unsigned int Dt;            /* 1..604800 seconds */
    unsigned int TxCount;       /* 3..6 roots initially, then previous NodeCount */
    unsigned int NodeCount;     /* root count..9, exactly root count on last layer */
    int Tx[9][32];              /* -120..120 */
    EG_CLOUD_RELATION_NODE Nodes[9];
} EG_CLOUD_RELATION_LAYER;

typedef struct _EG_CLOUD_RELATIONS {
    unsigned int Size;          /* sizeof(EG_CLOUD_RELATIONS) */
    unsigned int Query;         /* index into final layer's Nodes */
    unsigned int LayerCount;    /* 1..16 */
    const EG_CLOUD_RELATION_LAYER *Layers; /* borrowed until the call returns */
    unsigned int EpochSeconds;  /* optional synthetic offset 10000000..29999999, 0 uses default */
} EG_CLOUD_RELATIONS;

/* Submit only caller-supplied samples. Use the corresponding telemetry
   ack.request_id, and EgCloudFree for each successful response. */
int EgCloudSubmitRelations(const wchar_t *base, const char *token, const char *session, const char *requestId, const EG_CLOUD_RELATIONS *relations, char **out, unsigned int *len);
int EgCloudGetRelations(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len);
int EgCloudDeleteRelations(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len);
int EgCloudAdminGetEngineStatus(const wchar_t *base, const char *token, char **out, unsigned int *len);

/* V12. Supply only foreground gameplay frames from the game's own action
   mapping. No text, virtual keys, scan codes or absolute cursor positions.
   End states and edge masks cover the same 40 ms interval. A bit present
   in both edge masks can finish in either state. */
typedef struct _EG_CLOUD_PLAY_FRAME {
    int Dx, Dy, Wheel;  /* signed deltas, each -32768..32767 */
    unsigned Mouse, MousePressed, MouseReleased;          /* low 5 bits */
    unsigned Actions, ActionsPressed, ActionsReleased;    /* low ActionCount bits */
} EG_CLOUD_PLAY_FRAME;

typedef struct _EG_CLOUD_PLAY_BATCH {
    unsigned Size;          /* sizeof(EG_CLOUD_PLAY_BATCH) */
    unsigned ActionCount;   /* 0..10 fixed game actions */
    unsigned FrameCount;    /* 1..25 consecutive frames at 25 Hz */
    unsigned long long Sequence; /* 1..9007199254740991 */
    EG_CLOUD_PLAY_FRAME Frames[25];
} EG_CLOUD_PLAY_BATCH;

/* Explicit synchronous upload. Use a fresh 32-character lowercase hex
   requestId per batch. Free successful replies with EgCloudFree. */
int EgCloudSubmitPlayInput(const wchar_t *base, const char *token, const char *session, const char *requestId, const EG_CLOUD_PLAY_BATCH *batch, char **out, unsigned int *len);
int EgCloudGetPlayInput(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len);
int EgCloudDeletePlayInput(const wchar_t *base, const char *token, const char *session, char **out, unsigned int *len);

VOID EgCloudFree(void *Ptr);

#ifdef __cplusplus
}
#endif

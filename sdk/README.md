# EacGuard SDKs

## V12 game input

See [the 25 Hz sampler guide](../PLAY-INPUT-V12.md) and
[the foreground game integration example](../examples/play_input_example.cpp).
Game actions are limited to ten fixed slots. Initialization, in-game state,
consent and uploads are explicit. No system-wide input is read.

## V11 optional relation samples

[LabV9 input and receipt guide](../LABV9-V11.md) covers the four additional calls,
their typed fields, and the requirement to reuse the corresponding telemetry
request ID. See [the synthetic C++ example](../examples/relations_example.cpp).
The existing collector does not synthesize missing activity vectors.

## V10 named staff and optional counters

Read [the V10 API guide](../OPERATIONS-V10.md) and the
[C++ example](../examples/operations_example.cpp). Keep `operations.inl` with
the SDK source. Local access to system page counts is explicit and independent
of submission. The SDK does not automatically send sampled values. The
administrative functions use individual staff credentials on a trusted backend.
The V9 management and V8 diagnostic APIs remain available.

## V9 account actions

The [V9 reference](../MODERATION-V9.md) describes ten new C functions and the
[C++ preview example](../examples/moderation_preview.cpp). Keep `moderation.inl`
and `diagnostics.inl` with the cloud SDK source. Only a trusted backend should
hold administrative credentials. Player applications can call `EgCloudGetMyModeration`
and `EgCloudRequestHeartbeatChallenge` with an existing access token.

## V8 optional diagnostic reports

The [V8 API reference](../DIAGNOSTICS-V8.md) covers 12 additional C entry points. When building from source, ship `sdk/cloud/diagnostics.inl` with the SDK implementation. To consume a prebuilt library, use the public headers with both SDK libraries. Normal evidence uploads do not enable runtime sampling. `EgCloudReadRuntimeDiagnostics` samples selected platform or memory categories locally. The application supplies performance and reliability counters. `EgCloudSendDiagnostics` seals and posts a report, while `EgCloudSealDiagnostics` and `EgCloudPostDiagnostics` allow a caller to reuse the same sealed buffer after an ambiguous transport failure. Do not use the general JSON request helper for diagnostic data.

## V7 collection and receipt lookup

Build the two static libraries and agent with `build_sdk.cmd`. Run `tests\verify_sdk.cmd` from the project root for an isolated test with mock device replies and loopback HTTP.

The standard builder adds a versioned `collection.sources` object to v1 evidence. It reports the result of each read. Queries can return `ok`, `empty`, `failed` or `skipped`. A failed mandatory local status query aborts collection with `EG_CLOUD_ERR_LOCAL_STATUS` (9). List callers retain ownership through `EgLocalFree`. They receive no partially populated array on an error.

`EgCloudCollectCompactEvidenceJson` and the agent's `collect --compact` enable same-list back-references. Use these only against a server that accepts `eacguard.cloud.evidence.v1.r1`. A report with no repetitions still uses v1. `--json` writes exactly the JSON that will be sealed. The standard builder and `EgCloudSendEvidence` keep full rows. For POST to `/v1/telemetry`, a 400 maps to `EG_CLOUD_ERR_FORMAT` and a 409 to `EG_CLOUD_ERR_CONFLICT` (10). Neither response triggers an automatic retry.

`EgCloudGetFeatureCoverage` takes the same parameters as `EgCloudGetEvidenceAck` and includes the public catalog in the JSON result. Free the result with `EgCloudFree`. Verify the signed receipt with `EgCloudVerifyEvidenceAck` against the hash of the submitted plaintext bytes. The separate summary and catalog are informational. See the [V7 coverage table](../COVERAGE-V7.md).

## Local SDK

- Header: sdk/local/eac_guard_local_sdk.h
- Source: sdk/local/eac_guard_local_sdk.cpp
- Output: out/eac_guard_local_sdk.lib

The V16 local SDK supports ping/status/DMA/capture/HWID, scans, paged process and module enumeration, target modules/threads and protection. Release returned arrays with EgLocalFree. Confirm EAC_CAP_TARGET_PID before relying on launcher handoff. EAC_CAP_RESTRICTED_IO identifies the V16 build with ENFORCE, PHYS_RW and READ_PROCESS unavailable. EgLocalEnforce retains its ABI and returns FALSE with ERROR_NOT_SUPPORTED.

Build include paths:
- /I src (eac_guard_ioctl.h)
- /I sdk/local

## Cloud SDK

- Header: sdk/cloud/eac_guard_cloud_sdk.h
- Source: sdk/cloud/eac_guard_cloud_sdk.cpp
- Public key header: sdk/cloud/eg_cloud_public_keys.h
- JSON: cJSON (sdk/cloud/cjson, MIT license)
- Output: out/eac_guard_cloud_sdk.lib

Note: tools/eac_guard_cloud_agent.cpp includes cJSON through the relative path ../sdk/cloud/cjson/cJSON.h (build.bat's agent step adds sdk/cloud but not sdk/cloud/cjson to the include path); the cJSON symbols come from eac_guard_cloud_sdk.lib (cjson.obj is linked into it).

Functions:
- EgCloudCollectEvidenceJson: rich cloud-only evidence JSON from the local driver; final serialization/validation through cJSON.
- EgCloudSealEnvelope: AES-256-GCM payload with full header as AAD + RSA-3072-OAEP/SHA-256 key wrap using the embedded public key; temporary AES key is securely cleared.
- EgCloudPostEnvelope: WinHTTP POST with HTTPS enforcement, 3-attempt retry/backoff and persistent session/connection reuse.
- EgCloudSendEvidence: collect + seal + POST to /v1/telemetry; requires an authenticated session token.
- EgCloudFetchPolicy: fetch EGP1 policy and verify RSA-PSS/SHA-256 signature, freshness window and signed metadata.
- EgCloudVerifyPolicyBlob: verify a policy bundle directly.
- EgCloudSetServerCertSha256: optional server certificate SHA-256 pin for HTTPS.
- EgCloudRequestJson: generic JSON request helper (method L"GET"/L"POST", URL, bearer token, optional JSON body); single attempt; returns the raw UTF-8 JSON response.
- EgCloudAuthLogin: POST /v1/auth/login; response JSON carries access_token, refresh_token, expires_at_ms, refresh_expires_at_ms and player_id. The access_token is a normal bearer credential that can be passed as AuthToken to telemetry and to all player/session APIs; refresh_token is only for EgCloudAuthRefresh.
- EgCloudAuthRefresh: POST /v1/auth/refresh; rotates both tokens in the same token family. Single attempt so a lost response cannot cause refresh-reuse revocation.
- EgCloudSessionCreate: POST /v1/session/create; returns session_id, one-time challenge (challenge_id + nonce + expiry), heartbeat interval, policy version and current ban state.
- EgCloudSessionEnd: POST /v1/session/end; ends the session and revokes pending challenges/tasks.
- EgCloudSessionHeartbeat: POST /v1/session/heartbeat with a strictly increasing sequence and optional challenge_id/challenge_response; returns verdict, ban, pending task delivery, next heartbeat challenge and interval.
- EgCloudSessionChallengeResponse: compute "hex(SHA-256(nonce + \"|\" + session_id + \"|\" + sequence))" into a caller buffer (EG_CLOUD_CHALLENGE_RESPONSE_HEX_LEN bytes).
- EgCloudSessionScanTasks: GET /v1/session/scan-tasks; returns and marks delivered the session's pending tasks.
- EgCloudGetVerdict: GET /v1/verdict (optionally session-scoped); returns latest verdict, effective action and ban state.
- EgCloudAdminBan: POST /v1/admin/ban (player_id and/or hwid_hash, reason, evidence_ids, optional duration_ms); requires EG_CLOUD_ADMIN_TOKEN supplied by the caller.
- EgCloudAdminUnban: POST /v1/admin/unban (player_id and/or hwid_hash).
- EgCloudAdminHwidBanQuery: GET /v1/admin/hwid-ban?hash=...
- EgCloudAdminScanTask: POST /v1/admin/scan-task (session_id, kind, optional parameters JSON object, optional ttl_ms).
- EgCloudFetchClientVersion: GET /v1/client/version and verify the RSA-PSS/SHA-256 signature over signed_payload with the embedded policy public key; enforces issued_at_ms/expires_at_ms (5 minute skew) and returns the verified version JSON object.
- EgCloudVerifyClientVersion: verify an already-fetched /v1/client/version response with the same rules.
- EgCloudAttestChallenge: POST /v1/attest/challenge; issues a one-time attestation nonce bound to the session. The response also includes formats.tpm2_quote describing the server's current TPM policy (PCR banks, whether expected digest/ak_cert are required, dev mode flag).
- EgCloudAttestSubmit: POST /v1/attest/tpm; submits the reference attestation envelope request (AK public key PEM, base64 signature, signature algorithm and PCR digest hex). This helper does not send a format field, so the server treats it as format "reference": reference attestation envelope only (no TPM2_Quote / AK certificate-chain validation). The agent's demo signs with an ephemeral RSA AK generated in-process. Responses are labeled format:"reference", quote_type:"reference_envelope", hardware_verified:false.
- EgCloudVerifyEvidenceAck: verify the signed ack returned by /v1/telemetry or /v1/evidence/ack (RSA-PSS/SHA-256 over ack.signed_payload with the embedded policy public key), compare evidence_sha256 with the expected plaintext digest, and optionally return the signed ack JSON.
- EgCloudGetEvidenceAck: GET /v1/evidence/ack?id=...; returns the raw lookup response.
- EgCloudSha256Hex: lowercase SHA-256 hex helper (e.g., for the evidence digest needed by ack verification).
- EgCloudFree.

### TPM2_Quote (real) submissions

The C SDK does not have a dedicated wrapper for the real TPM2_Quote format yet. Use
the generic helper plus the standalone producer:

1. Get an attestation challenge with EgCloudAttestChallenge and read challenge.nonce
   (hex) and formats.tpm2_quote (required PCR banks, ak_cert_required).
2. On the TPM 2.0 host, run tools/tpm_quote.exe --nonce <hex> (built from
   tools/tpm_quote.cpp with tbs.lib + bcrypt.lib; it has no cloud SDK dependency).
   Its JSON output provides quote, attest, signature, ak_public_key_pem,
   pcr_selection, pcr_values and pcr_digest. Tool flags: --pcrs, --bank, --scheme,
   --persistent-ak, --text, --out.
3. Submit the challenge_id, format:"tpm2_quote", quote, ak_public_key_pem, optional
   ak_cert_pem/ek_cert_pem, pcr_selection/pcr_values/pcr_digest via
   EgCloudRequestJson(L"POST", <base>/v1/attest/tpm, accessToken, bodyJson, ...).
   In production the server requires ak_cert_pem chaining to EG_CLOUD_TPM_AK_ROOTS;
   without a trusted AK chain it returns 400 ak_cert_required / ak_cert_untrusted.

The server parses TPMS_ATTEST/TPMT_SIGNATURE, verifies RSA-PSS/SHA-256, RSASSA/SHA-256
or ECDSA/SHA-256 over the exact attestation bytes, requires TPMS_ATTEST.extraData to
equal the challenge nonce bytes, enforces the configured PCR policy and records
ak_fingerprint, pcr_digest, pcr_selection and root_trust_result. It sets
hardware_verified:true only when the AK certificate chain chains to configured roots;
dev self-signed mode (EG_CLOUD_TPM_DEV_SELF_SIGNED=1) and the reference envelope are
always hardware_verified:false. Full schema, failure codes, env vars and the
verified/unverified matrix are in cloud/README.md. EK credential activation
(TPM2_MakeCredential/ActivateCredential) is not implemented.

Transport/security rules:
- Non-loopback HTTP is rejected with EG_CLOUD_ERR_INSECURE. Loopback HTTP is allowed only for local development; production endpoints use HTTPS.
- Telemetry upload requires AuthToken (Bearer). The token is a per-session credential supplied by the game/login layer and is not a cloud private key or a static symmetric payload key. Login access tokens and the static EG_CLOUD_TOKENS development tokens are both accepted by the server; player/session APIs require a login access token.
- Encryption protects confidentiality/integrity; source authentication comes from the authenticated TLS session and bearer credential.
- Policy and client-version verification use RSA-PSS/SHA-256 with a public key and enforce a signed issued/expiry window.
- Evidence acknowledgment verification uses RSA-PSS/SHA-256 with the embedded policy public key and binds ack_id, evidence_sha256, request_id, session_id, received_at_ms and player_id in signed_payload.
- The SDK never contains cloud private keys or long-term symmetric keys. Only public keys are compiled in. Admin tokens and user passwords are caller-supplied; the SDK does not persist or log them.
- The login password and bearer tokens travel only over the configured HTTP(S) transport; non-loopback deployments must use HTTPS (or the SDK refuses the request before sending credentials).
- Stateful/non-idempotent calls use a single HTTP attempt (no automatic retry): refresh, session create/end/heartbeat, admin scan-task, attestation challenge/submit. Telemetry (replay cache), policy, client version, verdict, task fetch and idempotent admin calls keep the 3-attempt network retry.
- HTTP 401/403 are surfaced as EG_CLOUD_ERR_AUTH; other non-200 statuses are surfaced as EG_CLOUD_ERR_NETWORK by the reference transport (server error bodies are JSON with ok=false and an error code when calling the HTTP API directly).

Run the local reference service:

    <node> cloud/server.mjs

Run the end-to-end C flow selftest (login, refresh, version, session, heartbeat+challenge, admin scan task, task delivery, attestation, evidence+ack verification, verdict, ban/hwid-ban/unban, session end, policy):

    out\eac_guard_cloud_agent.exe flow --url http://127.0.0.1:8765

    Dev defaults are user=dev, password=dev-pass, admin-token=dev-admin-token; override with --user, --password, --admin-token. Server-side admin credentials must match EG_CLOUD_ADMIN_TOKEN.

Run the legacy end-to-end selftest (static dev-token, verifies policy + signed ack):

    out\eac_guard_cloud_agent.exe selftest --url http://127.0.0.1:8765 --token dev-token --strong --cohort dev

Run against a loaded driver:

    out\eac_guard_cloud_agent.exe collect --url http://127.0.0.1:8765 --token dev-token --deep --cohort dev --out envelope.bin --json evidence.json

Run the REST selftest (Node built-ins only, covers every endpoint including negative cases). It also runs synthetic TPM2_Quote parser/signature/PCR/certificate-chain tests and spawns two isolated servers (trusted-root and dev self-signed modes) to exercise the tpm2_quote path; no TPM is required:

    <node> cloud/http_selftest.mjs http://127.0.0.1:8765

cloud/README.md documents the wire formats, auth flow, admin token, dev defaults, TPM2_Quote attestation formats/trust-root env vars/PCR policy, the standalone tpm_quote producer, ack verification, policy signing and rollout flow.

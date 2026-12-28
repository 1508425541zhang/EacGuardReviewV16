# EacGuard reference cloud service

## V12 gameplay summaries

See [the input guide](../PLAY-INPUT-V12.md) for the encrypted player session
endpoint, fixed 25 Hz frames, ten-action limit, expiration and deletion.
Only the most recent batch summary is available to authorized reviewers.

## V11 optional LabV9 assistance

[Model setup and review controls](../LABV9-V11.md) describes the local Python
worker, five pinned checkpoints, encrypted session graph, and the analyst and
supervisor engine view. The original rule path remains available on its own.

## V10 named staff and review data

See [the V10 guide](../OPERATIONS-V10.md) for role scopes, two-person decisions,
the audit cursor and optional page counters. Keep `operations.mjs`,
`engine_context.mjs` and `live_metrics.mjs` beside `server.mjs`. The new
[staff CLI](../tools/operations.mjs) reads only its individual staff token.
Setting `EG_CLOUD_STAFF` enables named reviewers. A configured supervisor
also satisfies the startup requirement for the optional moderation database.
The existing account commands retain their own credentials and permissions.
Only the new proposal path requires a different supervisor to approve.
Keep old direct-write credentials separate if those paths must be restricted.

## V9 account actions

Ship `moderation.mjs` and `moderation_db.mjs` alongside `server.mjs`. The
[V9 reference](../MODERATION-V9.md) covers the seven administrator routes,
the two player routes and the separate [administration CLI](../tools/moderation.mjs).
Only an explicitly configured moderator credential can apply or revoke a rule.
To keep rules across restarts, set `EG_CLOUD_MODERATION_DB` to an absolute,
dedicated local database path for one service process. Protect this file with
service-account permissions. Observation counters reset on restart.

## V8 diagnostics and task views

Keep `diagnostics.mjs` in the service directory and update `feature_catalog.json` with the V8 SDK. [V8 API reference](../DIAGNOSTICS-V8.md) lists the nine authenticated routes and four optional data groups. Diagnostics use their own envelope endpoint and never feed the evidence scoring engine. Payload blobs remain encrypted in a bounded in-process cache. Only the service decrypts them for validation and for computing the receipt metadata and activity indicators. Access is scoped to the authenticated player or static token. Different clients sharing a static token also share its scope. Use distinct identities where isolation is needed.

## V7 summary and compact reports

Keep `feature_summary.mjs` and `feature_catalog.json` beside `server.mjs`. The V7 copy excludes operational private keys. The [isolated harness](../tests/cloud_loopback.mjs) uses disposable keys. Run `tests\verify_sdk.cmd` from the project root to build its fixtures and native client.

Both v1 and the opt-in v1.r1 upload return a sibling `feature_summary`. An r1 integer in a supported list refers directly to an earlier full entry in that same list. Indices start at zero. The server rejects chains, forward references and oversized lists. It hashes the original bytes and restores all rows before calling the same policy engine. Offline consumers of r1 must call `restoreRows(parsed)` from `feature_summary.mjs` and validate with `summarize(parsed)` before using v1 readers. Do not reserialize the restored copy to check the original receipt digest.

The summary lists per-source state, selected counters, flag names, the finding histogram, row counts, diagnostic counters and timing. The optional end marker describes the scan snapshot. Page counts come from later queries. Stage conditions do not attest to completion or passing a check. Existing access rules apply to the receipt. The separate summary is scoped to the submitting player or static token, and is unsigned. It becomes null when unavailable. The process holds at most 8,192 summaries, removed in insertion order or on receipt expiry. See the [V7 reference](../COVERAGE-V7.md).

## Files

- cloud/server.mjs: HTTP/HTTPS service. Round-8 endpoints: /v1/telemetry, /v1/policy, /health. Reference account/session/support endpoints added on top:
  - POST /v1/auth/login, POST /v1/auth/refresh
  - POST /v1/session/create, POST /v1/session/end, POST /v1/session/heartbeat, GET /v1/session/scan-tasks
  - GET /v1/verdict
  - POST /v1/admin/ban, POST /v1/admin/unban, GET /v1/admin/hwid-ban, POST /v1/admin/scan-task
  - GET /v1/client/version
  - POST /v1/attest/challenge, POST /v1/attest/tpm
  - GET /v1/evidence/ack
- cloud/http_selftest.mjs: Node-built-in REST selftest that exercises every endpoint above (development aid). It also runs synthetic TPM2_Quote parser/trust-chain/PCR-policy tests and spawns two isolated server instances (trusted-root mode and dev self-signed mode) with temporary config.
- cloud/tpm2_quote.mjs: TPM 2.0 TPMS_ATTEST/TPMT_SIGNATURE parser, signature verifier, PCR digest recomputation and X.509 chain validation used by the tpm2_quote attestation path (Node built-ins only).
- cloud/tpm2_quote_testkit.mjs: test-only synthetic quote and X.509 certificate builders used by http_selftest.mjs (not imported by server.mjs).
- tools/tpm_quote.cpp: standalone Windows TBS TPM2_Quote producer (no cloud SDK dependency); see "Standalone TPM2_Quote producer" below.
- cloud/heuristic_engine.mjs: evidence-family scoring and rollout selection
- cloud/policy.json: active policy (version 2, rollout 100% in development)
- cloud/policy_baseline.json: baseline policy (version 1, rollout 0%)
- cloud/keys/upload_private.pem: development RSA-3072 upload private key
- cloud/keys/policy_private.pem: development RSA-3072 policy signing private key
- sdk/cloud/eg_cloud_public_keys.h: corresponding public keys embedded in the client

Private keys are development keys and must be rotated before deployment. Never ship cloud/keys to client machines.

## Transport and authentication

- The SDK rejects non-loopback HTTP. Use HTTPS for every non-loopback endpoint.
- The reference server runs on localhost HTTP by default. For TLS set EG_TLS_CERT and EG_TLS_KEY to a certificate/key pair (EG_HOST / EG_PORT select bind address and port).
- Non-loopback HOST without TLS is refused at startup, and non-loopback startup without EG_CLOUD_TOKENS is refused. Non-loopback startup also refuses the development admin token and dev users: set EG_CLOUD_ADMIN_TOKEN and EG_CLOUD_USERS explicitly.
- Telemetry requires Authorization: Bearer <token>. Accepted tokens are either the static entries from EG_CLOUD_TOKENS (comma-separated; development default dev-token, the Round-8 contract) or an access token issued by POST /v1/auth/login.
- Player endpoints (/v1/session/*, /v1/verdict, /v1/attest/*) require a login-issued access token in Authorization: Bearer. A static EG_CLOUD_TOKENS entry is rejected there because it carries no player identity.
- Admin endpoints (/v1/admin/*) require EG_CLOUD_ADMIN_TOKEN (development default dev-admin-token), sent as Authorization: Bearer <admin token> or X-Admin-Token. Admin credentials are required for ban/unban/scan-task/hwid-ban only.
- GET /v1/policy and GET /v1/client/version are anonymous but signed; the client verifies the signature and freshness before trusting them.
- Production should replace this reference auth store and dev defaults with real launcher identity; never ship dev-token, dev-admin-token or the dev user credentials.

## Envelope EGC1

Little-endian header (32 bytes), authenticated as AES-GCM AAD:
- magic 0x31434745 ("EGC1")
- version 1
- key id 1
- algorithm 1 (RSA-OAEP-SHA256 + AES-256-GCM)
- wrappedKeyLength (384 for RSA-3072)
- nonceLength (12)
- ciphertextLength
- tagLength (16)

Then: nonce, RSA-OAEP wrapped 32-byte AES key, AES-GCM ciphertext, AES-GCM tag.

Header, version, key id, algorithm, lengths, nonce and wrapped key are covered by the GCM AAD/authentication. The server decrypts the wrapped key with upload_private.pem, decrypts and authenticates the payload, then parses JSON.

Evidence JSON top-level contains:
- schema, product, session_id, request_id, sent_at_ms, collected_utc, options
- ping, status, dma, capture, hwid, scan, processes, modules, target

Freshness and replay:
- sent_at_ms must be within EG_CLOUD_MAX_SKEW_MS (default 5 minutes) of server time.
- The cache key includes the authenticated scope, session_id and request_id. While the timestamp remains valid and the cache entry exists (default 10 minutes, 100,000 entries), resending identical plaintext returns the original signed ack with duplicate=true. A different plaintext with this same key returns 409 request_content_conflict. A shorter configured receipt lifetime can produce duplicate=true and ack_available=false. No re-evaluation occurs in that case.
- HWID fields are hashed (SHA-256) where individual identifiers are needed; raw MachineGuid, SMBIOS UUID, disk serial, BIOS/system/board strings and MAC addresses are not uploaded.
- If the bearer is a login access token and the evidence session_id belongs to a different player, the upload is rejected with 403 session_owner_mismatch.

## Policy EGP1

Little-endian header (32 bytes):
- magic 0x31504745 ("EGP1")
- version
- policyLength
- signatureLength
- issuedAtMs (64-bit)
- expiresAtMs (64-bit)

Then policy JSON bytes, then RSA-PSS/SHA-256 signature (salt 32).

Signed bytes are:
- domain "EACGUARD-POLICY-EGP1"
- magic, version, policyLength (LE)
- issuedAtMs, expiresAtMs (LE)
- policy JSON bytes

This authenticates version, lifetime, length, magic and payload together. The client rejects expired/not-yet-valid policies and version metadata that does not verify.

## Gray rollout

choosePolicy hashes cohort or session + active policy version to a 0-99 bucket. If bucket < active rollout_percentage, the active policy is used; otherwise the baseline policy. For a canary:
1. Edit policy.json weights/thresholds/version.
2. Set rollout_percentage to the desired canary percentage.
3. Keep policy_baseline.json as the fallback.
4. Fetch/telemetry report in_rollout and policy_version.

## Accounts and tokens

All reference state is in-process memory; see "State model and limitations" below.

Environment configuration (reference defaults in parentheses):
- EG_CLOUD_USERS: user store. Either a JSON object `{"user":"password"}` or `{"user":{"password":"...","player_id":"optional"}}`, or a simple `user:password,user2:password2` list. Development default when unset: `dev` / `dev-pass`.
- EG_CLOUD_ADMIN_TOKEN (dev-admin-token)
- EG_CLOUD_ACCESS_TTL_MS (900000 = 15 min)
- EG_CLOUD_REFRESH_TTL_MS (604800000 = 7 days)
- EG_CLOUD_SESSION_TTL_MS (3600000 = 1 hour, renewed by heartbeat)
- EG_CLOUD_HEARTBEAT_INTERVAL_MS (30000)
- EG_CLOUD_CHALLENGE_TTL_MS (120000)
- EG_CLOUD_ATTEST_CHALLENGE_TTL_MS (120000)
- EG_CLOUD_ACK_TTL_MS (3600000)
- EG_CLOUD_SCAN_TASK_TTL_MS (60000; ttl_ms is clamped to 3600000)
- EG_CLOUD_VERSION_TTL_MS (600000)
- EG_CLOUD_TPM_AK_ROOTS: AK certificate trust anchors. PEM file path(s) separated by ";" or newlines, or inline PEM (literal newlines or "\n" escapes). Empty = no AK roots configured (production tpm2_quote submissions then fail with ak_cert_untrusted unless a dev flag is set). Invalid configuration is fatal at startup.
- EG_CLOUD_TPM_EK_ROOTS: EK certificate trust anchors, same syntax as EG_CLOUD_TPM_AK_ROOTS. Empty = no EK roots.
- EG_CLOUD_TPM_DEV_SELF_SIGNED: set to "1" to allow a self-signed AK certificate (or no AK certificate) and a self-signed EK certificate in development only. Never enable in production. Records accepted this way carry hardware_verified=false and ak_cert_trust "dev_self_signed"/"dev_no_cert".
- EG_CLOUD_TPM_PCR_POLICY: required PCR policy. Compact form "sha256:0,4,7" (multi-bank with ";" or "+", "all" = PCR 0..23), or JSON {"banks":[{"algorithm":"sha256","indices":[0,4,7]}],"expected_digest":"<64 hex>"}. Default when unset: sha256:0,4,7. Invalid configuration is fatal at startup.
- EG_CLOUD_TPM_EXPECTED_PCR_DIGEST: 64 hex chars, expected quoted PCR digest (SHA-256). Overrides/merges with expected_digest from EG_CLOUD_TPM_PCR_POLICY; a conflict is fatal at startup.

player_id is derived deterministically as `pl_` + the first 24 hex chars of SHA-256("eacguard-player:" + username), unless the JSON user entry supplies an explicit player_id.

POST /v1/auth/login
- Request: `{"username":"dev","password":"dev-pass","device_id":"optional","client_version":"optional"}`
- Success 200: {ok, token_type:"Bearer", username, player_id, access_token, refresh_token, expires_at_ms, refresh_expires_at_ms}
- Bad credentials 401 {ok:false, accepted:false, error:"invalid_credentials"}; missing fields 400 missing_credentials.
- Access tokens are random 32-byte hex values prefixed eg_at_; refresh tokens eg_rt_. They are stored in memory with expiry and a family id.

POST /v1/auth/refresh
- Request: `{"refresh_token":"..."}`
- Success 200 has the same shape as login and rotates both tokens inside the same token family. The presented refresh token is marked used.
- Reusing a used refresh token returns 401 refresh_token_reused and revokes the whole token family (all its access and refresh tokens), so the rotated tokens from that family stop working. Expired tokens return 401 refresh_token_expired; unknown tokens 401 invalid_refresh_token.
- The C SDK performs refresh with a single attempt (no automatic retry) so a lost response cannot cause a double rotation.

When tokens expire or a family is revoked, the bearer is rejected by telemetry and player endpoints (401; recently expired access tokens report token_expired, older/unknown tokens report unauthorized). Recently expired refresh tokens are retained for 10 minutes to report refresh_token_expired; after pruning they report invalid_refresh_token. The server lazily prunes expired tokens/challenges/sessions/acks/bans; token maps are capped at 50000 entries.

## Sessions and challenges

POST /v1/session/create (player auth)
- Request: {"device_id":"optional","hwid_fingerprint":"optional","client_version":"optional"}
- Success 200:
  - session_id ("sess_" + 32 hex), player_id, username, device_id, hwid_fingerprint, client_version
  - created_at_ms, expires_at_ms, heartbeat_interval_ms, policy_version
  - challenge: {challenge_id, nonce, expires_at_ms}
  - challenge_response_format: sha256_hex(nonce + "|" + session_id + "|" + sequence)
  - ban: current ban state for the player/hwid (does not block session creation)
- The challenge is a 32-byte random nonce bound to the session, one-time and expiring after EG_CLOUD_CHALLENGE_TTL_MS.

POST /v1/session/heartbeat (player auth)
- Request: {"session_id":"...","sequence":N,"challenge_id":"optional","challenge_response":"optional"}
- sequence must be an integer strictly greater than the previous one for that session. Non-increasing values return 409 non_sequential_heartbeat. The sequence is recorded once the ordering check passes, even if the optional challenge check then fails.
- If challenge_id is supplied, challenge_response must be lowercase hex SHA-256 of UTF-8 "nonce|session_id|sequence" using the concatenation above. The challenge must belong to the session, be unused and unexpired. A presented challenge is consumed whether or not the response matches; failures return 400 invalid_challenge / challenge_used / challenge_expired / invalid_challenge_response. Expired challenges are retained for 60 seconds so they report challenge_expired; later or unknown ids report invalid_challenge. A successful challenge check issues a new session challenge returned as challenge in the response. Heartbeats without challenge fields still succeed and do not issue a new challenge.
- Success 200: {ok, session_id, sequence, server_time_ms, expires_at_ms, next_heartbeat_interval_ms, verdict, ban, pending_task_count, tasks, challenge (or null), policy_version}.
- Heartbeat renews the session expiry to now + EG_CLOUD_SESSION_TTL_MS. Ended sessions return 409 session_ended; expired sessions return 410 session_expired.

POST /v1/session/end (player auth)
- Request: {"session_id":"..."}
- Marks the session ended, invalidates pending challenges for the session, revokes undelivered scan tasks, and returns {ok, session_id, ended_at_ms, revoked_challenges, revoked_tasks, server_time_ms}. Repeating the call returns already_ended=true.

GET /v1/session/scan-tasks?session_id=... (player auth)
- Returns undelivered, unexpired tasks and marks them delivered: {ok, session_id, server_time_ms, pending_task_count, tasks}.

## Verdicts, bans and scan tasks

GET /v1/verdict?session_id=... (player auth; session_id optional)
- Returns {ok, player_id, session_id, verdict, ban, server_time_ms}. With a session_id the latest verdict for that session (falling back to the player's latest) is returned; without it the player's latest verdict and ban state are returned. Ended sessions can still be queried.
- verdict fields: action, effective_action, banned, score, policy_version, in_rollout, active_families, decided_at_ms, evidence_sha256, session_id. effective_action is "ban" while a ban is active, otherwise the latest heuristic action; the heuristic decision itself is never rewritten.

Admin authentication: Authorization: Bearer <EG_CLOUD_ADMIN_TOKEN> or X-Admin-Token. Missing/invalid admin credentials return 401 admin_unauthorized.

POST /v1/admin/ban
- Request: {"player_id":"optional","reason":"...","evidence_ids":["optional"],"duration_ms":60000,"hwid_hash":"optional"}
- At least one of player_id or hwid_hash is required. duration_ms is optional; when omitted the ban is permanent. evidence_ids must be an array of strings (max 256).
- Returns {ok, ban, hwid_ban, server_time_ms}. The ban affects verdict.effective_action/banned, heartbeat ban+verdict, and telemetry ban/effective_action fields; the heuristic decision.action stays as computed.
- hwid_hash is normalized to lowercase with an optional 0x prefix removed. It is matched against evidence hwid.fingerprint and the hashed component fields (machine_guid_sha256, smbios_uuid_sha256, disk_serial_sha256, mac_sha256[]) and the session's hwid_fingerprint. Store the already-hashed identifiers, never raw identifiers.

POST /v1/admin/unban
- Request: {"player_id":"optional","hwid_hash":"optional"} (at least one required)
- Removes the player ban, the named hwid ban, and any hwid bans issued for that player_id. Returns {ok, player_id, hwid_hash, player_unbanned, hwid_unbanned, server_time_ms}.

GET /v1/admin/hwid-ban?hash=...
- Returns {ok, hash, banned, ban (or null), server_time_ms}; hash uses the same normalization as ban.

POST /v1/admin/scan-task
- Request: {"session_id":"...","kind":"memory_scan","parameters":{"optional":"object"},"ttl_ms":60000}
- The session must exist and not be ended. kind is required (max 128 chars); parameters is an optional JSON object; ttl_ms defaults to EG_CLOUD_SCAN_TASK_TTL_MS and is clamped to 3600000.
- Returns {ok, task, pending_task_count, server_time_ms}. task has task_id ("task_" + 24 hex), session_id, kind, parameters, ttl_ms, created_at_ms, expires_at_ms.
- Tasks are delivered exactly once, either in the next heartbeat response (tasks list, with pending_task_count equal to the number delivered there) or by GET /v1/session/scan-tasks, whichever comes first. After delivery they no longer appear or count; expired tasks are dropped at read time.

## Client version metadata

GET /v1/client/version?client_version=<optional>
- Anonymous. Returns {ok, schema:"eacguard.cloud.client_version.v1", signed_payload, signature_alg:"RSA-PSS-SHA256", key_id:"policy", signature, version, server_time_ms, client_version?, update_required?}.
- The signed bytes are base64-encoded in signed_payload: UTF-8 "EACGUARD-CLIENT-VERSION-V1\n" followed by JSON with fields latest, minimum, url, sha256, notes, issued_at_ms, expires_at_ms. The signature is RSA-PSS/SHA-256 (salt 32) with the policy private key.
- The duplicated version object is informational; clients must verify signed_payload with the embedded policy public key and enforce issued/expires (5 minute clock skew) before trusting it. The SDK returns the verified version JSON.
- update_required is true when the optional client_version query parameter is numerically below minimum.
- Server-side defaults can be overridden with EG_CLOUD_CLIENT_VERSION (latest, 1.0.0), EG_CLOUD_CLIENT_MIN_VERSION (minimum, 1.0.0), EG_CLOUD_CLIENT_URL, EG_CLOUD_CLIENT_SHA256 (default is SHA-256 of the string "eacguard-dev-client-build" so the field is always present), EG_CLOUD_CLIENT_NOTES.

## Attestation

There are two submission formats on POST /v1/attest/tpm, selected by the
"format" field. They are deliberately separate:

- "reference" (also selected when format is absent): the legacy reference
  envelope. It is NOT TPM2_Quote and is never labeled hardware-verified.
- "tpm2_quote": real TPMS_ATTEST + TPMT_SIGNATURE verification with AK/EK
  certificate-chain validation and a server-side PCR policy.
- Any other format value returns 400 unsupported_attestation_format.

The latest attestation record is stored on the session (session.attestation),
replacing the previous record.

POST /v1/attest/challenge (player auth)
- Request: {"session_id":"..."} (session must be active and owned by the caller).
- Returns {ok, session_id, challenge:{challenge_id, nonce, expires_at_ms, purpose:"attestation"}, signed_message_format, signature_algorithms:["rsa-pss-sha256","ecdsa-sha256"], limitation, formats:{reference, tpm2_quote}, server_time_ms}.
- formats.tpm2_quote advertises the server's current policy: extra_data_format:"raw_nonce_bytes", signature_algorithms, pcr_policy.required_banks, pcr_policy.expected_digest_required, ak_cert_required and dev_self_signed_allowed.
- The challenge must be an unused, unexpired attestation challenge bound to the session. It is consumed when verification is attempted, even if verification later fails (quote parsing, signature, PCR policy and certificate checks included). A quote challenge is one-time.

### format "reference" (legacy reference envelope)

- Request: {"session_id":"...","challenge_id":"att_...","ak_public_key_pem":"-----BEGIN PUBLIC KEY-----...","signature":"<base64>","signature_algorithm":"rsa-pss-sha256"|"ecdsa-sha256","pcr_digest":"<hex>","format":"reference"} (format optional).
- Signed data = UTF-8 bytes of challenge_id + ":" + nonce, followed by the bytes decoded from pcr_digest (hex). rsa-pss-sha256 uses RSA-PSS/SHA-256 salt 32 and requires an RSA AK key; ecdsa-sha256 uses ECDSA/SHA-256 with DER signatures and requires an EC AK key.
- Success returns {ok, verified:true, hardware_verified:false, format:"reference", session_id, attestation:{verified:true, format:"reference", quote_type:"reference_envelope", hardware_verified:false, root_trust_result:"not_applicable", algorithm, ak_fingerprint (SHA-256 of SPKI DER), pcr_digest, challenge_id, attested_at_ms, session_id, note}, limitation, server_time_ms}.
- IMPORTANT: any client-generated key pair whose public key is submitted can produce a verifying signature. This path performs no TPM2_Quote parsing, no check that the AK is TPM-held, no AK certificate chain or EK endorsement validation and no PCR quote verification. Treat it as a protocol/format placeholder, not a hardware-rooted trust signal.

### format "tpm2_quote" (real TPM2_Quote)

Request fields:
- session_id, challenge_id (required), format:"tpm2_quote".
- ak_public_key_pem (required): PEM SubjectPublicKeyInfo of the AK. RSA >= 2048 bits for RSA-PSS/RSASSA, EC P-256/P-384/P-521 for ECDSA.
- quote: base64 of TPMS_ATTEST || TPMT_SIGNATURE with the TPM2B_ATTEST size prefix stripped (tools/tpm_quote.cpp emits exactly this as "quote").
  Alternative: separate base64 fields attest (TPMS_ATTEST) and signature (TPMT_SIGNATURE). Supplying quote together with attest/signature returns ambiguous_quote_fields; supplying neither returns missing_quote.
- ak_cert_pem (optional in dev mode, required in production): PEM certificate chain for the AK, leaf first, optionally followed by intermediates. The leaf SPKI must equal ak_public_key_pem.
- ek_cert_pem (optional): PEM certificate chain for the EK; validated against the EK trust roots.
- pcr_selection (optional): [{"algorithm":"sha256","indices":[0,4,7]}] or {"banks":[...]}. If supplied it must match the TPMS_ATTEST pcrSelect exactly as a set of bank+index pairs; otherwise pcr_selection_mismatch.
- pcr_values (optional): [{"algorithm":"sha256","values":[{"index":0,"value":"<hex>"},...]}]. If supplied it must cover exactly the PCRs selected in TPMS_ATTEST and the digest recomputed from these values must equal the quoted pcrDigest. Digest sizes must match the bank (sha1 20, sha256 32, sha384 48, sha512 64 bytes).
- pcr_digest (optional): hex; if supplied it must equal the quoted pcrDigest (pcr_digest_mismatch).

Verification pipeline (failures return HTTP 400 {ok:false, accepted:false, error:"<code>"}):
1. Challenge lookup: kind attest, same session, unused, unexpired. The challenge is consumed before quote parsing.
2. Parse TPMS_ATTEST. magic must be 0xFF544347 (invalid_quote_magic); type must be TPM_ST_ATTEST_QUOTE 0x8018 (invalid_quote_type). Parses qualifiedSigner, extraData (<= 64 bytes), clockInfo {clock, resetCount, restartCount, safe}, firmwareVersion, TPML_PCR_SELECTION and pcrDigest. Trailing bytes and malformed selections are rejected.
3. Parse TPMT_SIGNATURE. Supported sigAlg: RSAPSS 0x0016, RSASSA 0x0014 (extension beyond the minimum requirement) and ECDSA 0x0018; hashAlg must be SHA-256 0x000B. RSA-PSS is verified with SHA-256 and salt length 32 (TPM uses the digest length as PSS salt length); RSASSA with PKCS#1 v1.5; ECDSA TPM r/s values are converted to DER. The signature is verified over the exact TPMS_ATTEST bytes with the submitted AK public key. Failures: unsupported_signature_algorithm, key_type_mismatch, ak_key_too_small, attestation_signature_invalid.
4. Challenge binding: TPMS_ATTEST.extraData must equal the raw 32 bytes decoded from challenge.nonce (hex). TPM2_Quote must be called with qualifyingData = those nonce bytes. Any other extraData returns quote_challenge_mismatch.
5. PCR policy (see below).
6. AK trust (see below), then optional EK trust and AK/EK binding (see below).
7. The attestation record is built only after all checks pass.

PCR policy:
- EG_CLOUD_TPM_PCR_POLICY: compact "sha256:0,4,7" (multi-bank separated by ";" or "+"; "all" = PCR 0..23) or JSON {"banks":[{"algorithm":"sha256","indices":[0,4,7]}],"expected_digest":"<64 hex>"}. Default when unset: sha256:0,4,7.
- EG_CLOUD_TPM_EXPECTED_PCR_DIGEST: 64-hex SHA-256 expected quoted PCR digest. If both the env var and JSON expected_digest are set they must be identical, otherwise startup fails.
- The quoted selection must cover every policy-required bank and PCR index; otherwise pcr_policy_mismatch.
- The quoted pcrDigest must be 32 bytes. TPM2_Quote computes the digest with the hash algorithm from the signature scheme (TPM 2.0 Part 4 TPM2_Quote uses inScheme.details.any.hashAlg); every accepted signature here uses SHA-256, so SHA-256 is used.
- Digest recomputation rule: concatenate the PCR values in TPMS_PCR_SELECTION order (bank order as it appears in the quote), with PCR indices ascending inside each bank, then SHA-256 the concatenation. This matches tpm2-tools' tpm2_openssl_hash_pcr_banks order.
- If pcr_values are supplied: exact coverage of the quoted selection is required (invalid_pcr_values otherwise) and the recomputed digest must equal the quoted pcrDigest (pcr_policy_mismatch otherwise).
- If an expected digest is configured: the quoted pcrDigest must equal it (pcr_policy_mismatch). If both pcr_values and expected digest are present, both checks apply and pcr_policy.source is "values_and_expected_digest" (otherwise "computed_from_values" or "configured_expected_digest").
- If pcr_values are absent and no expected digest is configured: 400 pcr_policy_unverifiable. The server never silently accepts an unverifiable PCR digest.
- Record: attestation.pcr_digest, attestation.pcr_selection (list of {algorithm, indices}), attestation.pcr_policy {verified, source, required_banks, expected_digest_configured, values_supplied}, attestation.pcr_values_verified.

AK certificate trust:
- EG_CLOUD_TPM_AK_ROOTS trust anchors are parsed at startup. When the env var is unset no AK roots are configured and production submissions fail until roots (or the dev flag) are provided; startup logs a warning.
- Chain building: leaf = first certificate in ak_cert_pem, then intermediates from the same PEM toward a configured root. Checked: validity window of leaf and every issuer/root used, leaf is not a CA, issuer subject equality, signature verification. No revocation, EKU, keyUsage, name constraints or certificate policy processing is performed.
- Chain failures map to ak_cert_expired, ak_cert_not_yet_valid, ak_cert_untrusted or ak_cert_invalid.
- The leaf SPKI must equal the submitted AK public key (ak_public_key_mismatch).
- Production (EG_CLOUD_TPM_DEV_SELF_SIGNED != "1"): ak_cert_pem is required (ak_cert_required) and must chain to EG_CLOUD_TPM_AK_ROOTS. Arbitrary, self-signed or untrusted AKs are rejected.
- Development (EG_CLOUD_TPM_DEV_SELF_SIGNED=1): a self-signed leaf (issuer == subject, verifies with its own key, valid, not a CA) is accepted with ak_cert_trust/root_trust_result "dev_self_signed"; a missing ak_cert_pem is accepted with "dev_no_cert". Both keep hardware_verified=false. A non-self-signed untrusted chain is still rejected.
- hardware_verified is true only when ak_cert_trust == "trusted_root" and the structure, signature, challenge binding and PCR policy checks all passed. It is a trust-policy decision; it does not prove which physical TPM produced the quote beyond the AK certificate chain.
- Record: ak_fingerprint (SHA-256 of SPKI DER), ak_cert_fingerprint, ak_cert_trust, root_trust_result, ak_cert_chain_fingerprints.

EK certificate trust and AK/EK binding:
- EG_CLOUD_TPM_EK_ROOTS is a separate set of EK trust anchors (same syntax as AK roots).
- If ek_cert_pem is supplied it must chain to EK roots, or be a self-signed valid leaf only in dev mode; failures return ek_cert_expired / ek_cert_not_yet_valid / ek_cert_invalid / ek_cert_untrusted. ek_cert_fingerprint, ek_cert_trust and ek_root_trust_result are recorded.
- Where feasible, TCG TPM subjectAltName otherName values 2.23.133.2.1 (manufacturer), .2 (model) and .3 (version) are parsed from the AK and EK leaf certificates. If both carry a manufacturer and they differ, or both carry a model and they differ, the request is rejected with ak_ek_binding_mismatch. Otherwise ak_ek_binding is tpm_san_consistent or unverified_no_tpm_san. Matching SAN text is weak evidence, not a cryptographic binding.
- GAP: TPM2_MakeCredential / TPM2_ActivateCredential credential activation is NOT implemented. The server does not prove that the AK and EK reside in the same TPM. EK endorsement (TCG EK credential profile semantics and vendor trust policy) and revocation are not implemented.

Success response (tpm2_quote):
{ok:true, verified:true, hardware_verified:true|false, format:"tpm2_quote", session_id, attestation:{...}, limitations:[...], server_time_ms}.
The attestation record includes: format "tpm2_quote", quote_type "TPM2_Quote", hardware_verified, algorithm/signature_algorithm ("rsa-pss-sha256" | "rsa-ssa-sha256" | "ecdsa-sha256"), signature_hash "sha256", ak_fingerprint, ak_cert_fingerprint, ak_cert_trust, root_trust_result, ak_cert_chain_fingerprints, pcr_digest, pcr_selection, pcr_policy, pcr_values_verified, ek_cert_fingerprint, ek_cert_trust, ek_root_trust_result, ak_ek_binding (+ detail/SAN values when EK supplied), challenge_id, nonce_binding "extra_data_equals_challenge_nonce", extra_data, qualified_signer, clock_info, firmware_version, attested_at_ms, session_id and note.

Verified vs unverified matrix:

| Property | reference | tpm2_quote dev (self-signed/no cert) | tpm2_quote trusted root |
| --- | --- | --- | --- |
| TPMS_ATTEST magic/type/structure parsed | no | yes | yes |
| TPMT_SIGNATURE over exact TPMS_ATTEST verified with AK | no (custom signed blob) | yes | yes |
| Challenge bound inside the signed structure | custom blob (challenge_id:nonce) | yes (extraData == nonce) | yes (extraData == nonce) |
| Quoted PCR selection recorded and request selection matched | no | yes | yes |
| PCR values reprocessed to the quoted digest | no | yes when pcr_values supplied | yes when pcr_values supplied |
| Expected PCR digest enforced | no | only if configured | only if configured |
| AK cert SPKI matches submitted AK key | no | when ak_cert_pem supplied | yes (required) |
| AK certificate chain to configured roots | no | no (self-signed accepted only in dev) | yes |
| hardware_verified reported true | never | never | yes |
| EK certificate chain to configured EK roots | no | only if supplied and roots/dev accept | only if supplied and roots accept |
| AK and EK in the same TPM cryptographically proven (credential activation) | no | no | no |
| Revocation, EKU, keyUsage, name/policy constraints | no | no | no |
| EK endorsement semantics / vendor root policy | no | no | no |
| TPM clock rollback / firmware version policy | no | no | no |

## Evidence acknowledgment

/v1/telemetry success responses now include an `ack` object in addition to the Round-8 fields:
- ack_id ("ack_" + 24 hex), evidence_sha256 (SHA-256 hex of the decrypted evidence JSON bytes), request_id, session_id, received_at_ms, player_id (or null), signature_alg:"RSA-PSS-SHA256", key_id:"policy", signed_payload, signature.
- Signed bytes (base64 in signed_payload): UTF-8 "EACGUARD-EVIDENCE-ACK-V1\n" followed by JSON with the fields ack_id, evidence_sha256, request_id, session_id, received_at_ms, player_id in that order. The signature is RSA-PSS/SHA-256 (salt 32) with the policy private key.
- Clients verify signed_payload with the embedded policy public key, and compare evidence_sha256 with the SHA-256 of the plaintext evidence they uploaded. The server keeps the latest acks in memory for EG_CLOUD_ACK_TTL_MS; replay-cached telemetry responses carry the original ack.
- GET /v1/evidence/ack?id=<ack_id> returns {ok, ack, feature_summary, player_id, server_time_ms}. Append &catalog=1 to include feature_catalog. The service requires a telemetry or player token. A player cannot read another player's bound receipt. Missing or expired receipts return 404 ack_not_found.
- The cloud SDK helper EgCloudVerifyEvidenceAck accepts either the telemetry response or the lookup response and returns the signed ack fields after verification.

## State model and limitations

- The original account store, tokens, sessions, challenges, legacy bans, verdicts, acks, tasks and telemetry replay cache remain process-local. V9 can persist the new moderation rules, their audit records and their retry receipts in a dedicated SQLite file. Multiple servers cannot share this file.
- Rate limiting, login lockout/brute-force protection, password hashing, audit logging, admin RBAC and OAuth/OIDC federation are out of scope for this reference. Passwords come from EG_CLOUD_USERS in plaintext and are compared with a constant-time equality check.
- Cleanup is lazy: expired tokens/challenges/sessions/acks/bans are pruned on request; token and session maps are capped (50000 each).
- Challenge state is one-time but not persisted; an expired challenge is always rejected. A challenge consumed by a failed response is not restored.
- The reference server has no per-player session limit; creating many sessions is bounded only by the global session cap.
- The reference attestation envelope is not hardware-rooted. Only format "tpm2_quote" with hardware_verified=true (trusted AK certificate chain plus verified quote and PCR policy) is reported as hardware-verified; see the matrix above. EK credential activation, revocation and vendor endorsement policy remain unimplemented.
- Attestation records are stored only in memory on the session. There is no attestation history, device-binding enforcement or ban action driven by attestation results in this reference server.
- The static EG_CLOUD_TOKENS bearer tokens are not per-player and are intended only for the dev selftest path; use login access tokens for player/session APIs.

## Standalone TPM2_Quote producer (tools/tpm_quote.cpp)

The producer is standalone (TBS + BCrypt only, no cloud SDK) and can be built and
run by the agent/client:

    cl /nologo /EHsc /O2 /W3 /utf-8 /Fe:out\tpm_quote.exe /Fo:out\tpm_quote.obj tools\tpm_quote.cpp tbs.lib bcrypt.lib

Run:

    out\tpm_quote.exe --nonce <challenge nonce hex> --pcrs 0,4,7 --bank sha256 --challenge-id att_... --session-id sess_...

Optional flags: --scheme rsapss|rsassa (created AK scheme, default rsapss),
--persistent-ak 0x81000001 (use an existing persistent RSA AK instead of
creating a transient one), --text, --out <file>, --help.

Behavior:
- Connects to the Windows TPM through Tbsi_Context_Create / Tbsip_Submit_Command
  (TBS_CONTEXT_VERSION_TWO, includeTpm20=1).
- Unless --persistent-ak is supplied, creates a transient RSA-2048 storage primary
  under TPM_RH_OWNER (standard SRK-style template), creates a restricted signing
  RSA-2048 AK under it (RSAPSS/SHA-256 by default, fixedTPM|fixedParent|
  sensitiveDataOrigin|userWithAuth|restricted|sign, empty auth) and loads the AK.
- Reads the requested PCR bank/indices using TPM2_PCR_Read and issues TPM2_Quote
  with qualifyingData = the nonce bytes. Locally checks that TPMS_ATTEST.extraData
  equals the nonce and that the quoted PCR digest is SHA-256 over the PCR values
  it read (retries once if PCRs changed during the operation).
- Emits JSON with schema "eacguard.tpm2_quote.v1", format "tpm2_quote", quote
  (base64 TPMS_ATTEST || TPMT_SIGNATURE, TPM2B_ATTEST size prefix stripped),
  attest, signature, ak_public_key_pem (RSA SPKI PEM), ak_handle, ak_source,
  signature_algorithm, extra_data_hex, pcr_selection, pcr_values, pcr_digest
  (quoted digest), pcr_values_consistent_with_quote and note.
- Exit codes: 0 success; 2 usage or TBS unavailable (no usable TPM 2.0); 3 TPM
  command error (printed as TPM_RC=0x...); 4 internal parse/consistency error.
  Without a usable TPM it prints a clear TBS error and never fabricates a quote.

Tool limitations:
- Only RSA AKs are supported (created RSA-2048 or a persistent RSA AK). An EC
  persistent AK is rejected with a clear error.
- No AK certificate is created. The caller must obtain/attach ak_cert_pem
  separately; production servers require it to chain to EG_CLOUD_TPM_AK_ROOTS.
  An ephemeral AK without a certificate only works on a dev server with
  EG_CLOUD_TPM_DEV_SELF_SIGNED=1 and yields hardware_verified=false.
- TBS may require an elevated process for raw command submission depending on
  host policy; access denial is reported as a TBS error.
- The build host for this round has no usable TPM 2.0: the tool compiled
  successfully and its no-TPM path was executed (TBS error 0x80284001, exit 2),
  but TPM2_CreatePrimary/Create/Load/PCR_Read/Quote have NOT been exercised on
  real TPM hardware. Verify on a TPM-equipped machine before claiming hardware
  attestation.

## Development commands

Start the reference service with the bundled Node runtime:

    node cloud\server.mjs

Environment examples (cmd):

    set EG_PORT=8765
    set EG_CLOUD_USERS=dev:dev-pass,alice:secret
    set EG_CLOUD_ADMIN_TOKEN=change-me
    set EG_CLOUD_TOKENS=dev-token,other-static-token

TPM2_Quote development configuration (cmd):

    set EG_CLOUD_TPM_DEV_SELF_SIGNED=1
    set EG_CLOUD_TPM_PCR_POLICY=sha256:0,4,7
    rem no expected digest in dev mode; the request must carry pcr_values

TPM2_Quote production configuration (cmd, do not set EG_CLOUD_TPM_DEV_SELF_SIGNED):

    set EG_CLOUD_TPM_AK_ROOTS=C:\path\to\ak-roots.pem
    set EG_CLOUD_TPM_EK_ROOTS=C:\path\to\ek-roots.pem
    set EG_CLOUD_TPM_PCR_POLICY=sha256:0,4,7
    set EG_CLOUD_TPM_EXPECTED_PCR_DIGEST=<64 hex chars of the measured-good quoted digest>

REST selftest (all endpoints, Node built-ins only):

    node cloud\http_selftest.mjs http://127.0.0.1:8765

The selftest runs the original endpoint tests against the given URL, then runs
synthetic TPM2_Quote unit tests (cloud/tpm2_quote.mjs + cloud/tpm2_quote_testkit.mjs)
and spawns two isolated servers on loopback with temporary config: one trusted-root
server (AK/EK roots + expected PCR digest) and one dev self-signed server (short
challenge TTL for the stale-challenge test). It does not require a TPM and cleans
up its child processes and temporary directory. Last verified result on this host:
100 PASS, 0 FAIL ("HTTP SELFTEST OK").

C SDK end-to-end flow (uses dev/dev-pass + dev-admin-token by default; the flow
still uses the reference attestation envelope, which is labeled non-hardware-rooted):

    out\eac_guard_cloud_agent.exe flow --url http://127.0.0.1:8765

Legacy synthetic telemetry selftest (static dev-token, verifies policy + ack):

    out\eac_guard_cloud_agent.exe selftest --url http://127.0.0.1:8765 --token dev-token --strong --cohort dev

## Production requirements for tpm2_quote

1. Supply real TPM vendor AK trust roots (and EK roots if EK certificates are sent) via EG_CLOUD_TPM_AK_ROOTS / EG_CLOUD_TPM_EK_ROOTS. No vendor roots are bundled with this repository.
2. Keep EG_CLOUD_TPM_DEV_SELF_SIGNED unset. Production requires ak_cert_pem on every tpm2_quote submission and rejects arbitrary/self-signed AKs.
3. Provision the AK and its certificate chain through your TPM enrollment/attestation CA flow (not implemented in this reference). Ephemeral AKs from tools/tpm_quote.cpp need an externally issued certificate to be trusted in production.
4. Set EG_CLOUD_TPM_EXPECTED_PCR_DIGEST (or expected_digest in EG_CLOUD_TPM_PCR_POLICY) to a measured-good quote digest and configure the required PCR banks/indices. The default sha256:0,4,7 policy is only a development starting point; validate which PCRs are stable for your boot configuration.
5. Validate the TBS/TPM2_Quote producer on real TPM 2.0 hardware and add vendor-specific certificate policy/EKU checks and revocation handling as required by your threat model.
6. Persist attestation records and auth state outside this in-memory reference server, and use HTTPS for non-loopback deployments.

## Reliability

- SDK POST/GET uses three attempts with 250/500 ms backoff on network errors; the server replay cache makes telemetry retries idempotent. Stateful reference calls added for login/refresh/session/attestation (refresh, session create/end/heartbeat, admin scan-task, attestation) use a single attempt where a retry could duplicate an effect or trigger refresh-reuse revocation; safe GETs and idempotent admin calls keep retries.
- SDK reuses persistent WinHTTP session/connect handles per host; request handles are per-call.
- Optional server-certificate SHA-256 pin via EgCloudSetServerCertSha256.

## References used for the design

- EAC cloud integration / session + heartbeat architecture: https://cloud.tencent.com.cn/developer/article/2411386
- BattlEye BEServer client emulation and heartbeat sequence: https://cloud.tencent.cn/developer/article/1691430
- EAC/BattlEye virtualization detection: https://cloud.tencent.com.cn/developer/article/1768958
- Ricochet TPM 2.0 remote attestation example: https://www.callofduty.com/cn/zh/blog/2026/06/call-of-duty-black-ops-7-warzone-ricochet-anti-cheat-season-04

- Microsoft supported PCI configuration-space access: https://learn.microsoft.com/en-us/windows-hardware/drivers/pci/accessing-pci-device-configuration-space
- BattlEye ACM reverse-engineering paper: https://dl.acm.org/doi/10.1145/3733817.3762701
- EAC-EOS architecture reverse engineering: https://github.com/tylerkenyon/eac-eos-fortnite-analysis
- EAC backend policy-service pattern: https://accelbyte.io/blog/open-source-way-to-connect-epic-online-services-easy-anti-cheat-to-any-backend
- BattlEye component architecture: https://ar5iv.labs.arxiv.org/html/2408.00500
- Open-source evidence correlator: https://github.com/CmdSuv/NoEscapeAC
- ACE server-side detection/telemetry: https://intl.anticheatexpert.com/resource-center/content-112.html

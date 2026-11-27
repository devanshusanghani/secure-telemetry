# System requirements specification (SRS)

Requirements STR-001..STR-018 in EARS form. The same statements are the
`requirement def` docs in [`docs/sysml/02-requirements.sysml`](../sysml/02-requirements.sysml);
if the two ever disagree, the SysML model is updated first and this file follows.
Parent needs are in [stakeholder-needs.md](stakeholder-needs.md); verification
is traced in [../vv/rtm.md](../vv/rtm.md).

Verification methods: **T** test, **A** analysis (including model checking),
**I** inspection, **D** demonstration on the deployed system.

| ID | Requirement (EARS) | Parent | Method | Implemented in |
|---|---|---|---|---|
| STR-001 | When any client connects to any listener, or the gateway connects to the server, the system shall use TLS 1.3 only and shall refuse TLS 1.2 and plaintext connections. | SN-06 | T, D | `tls.py` (`server_context`, `client_context`: min = max = TLS 1.3, no session tickets); `api_main.py` |
| STR-002 | When a gateway publishes telemetry, the ingest server shall require a CA-signed client certificate, map its SHA-256 fingerprint via the access policy to exactly one asset and the publish action, and shall refuse unlisted or untrusted certificates (403) and any batch for another asset. | SN-07 | T, D | `ingest_server.py`, `policy.py`, `deploy/pki/make_leaf.py` |
| STR-003 | When any subject requests any action, the system shall evaluate the request in `pdp.decide()` against subject kind, asset, ownership epoch, grants and time, and shall deny with a reason code whenever a precondition fails or an error occurs (fail closed, `indeterminate`). | SN-01 | T, A | `pdp.py`, `api.py` |
| STR-004 | When an authenticated subject requests access, the system shall grant nothing on the strength of authentication or organization label alone; a person shall receive data only as current owner or through an owner-created scoped grant, no account shall alter an asset it does not own, and there shall be no self-registration route. | SN-01, SN-03, SN-04, SN-05 | T, A | `pdp.py` (`_ALLOWED_BY_KIND`), `ownership.py`, `api.py` |
| STR-005 | When a subject performs a sensitive action (grant, revoke, offer, cancel, accept, enroll), the system shall require MFA verified within the last 300 s, refreshed only by a non-replayed TOTP, and shall deny `stale_mfa` otherwise. | SN-02, SN-05 | T, A | `auth.py` (`reauth`), `model.py` (`MFA_FRESH_SECONDS`), `pdp.py` (`_mfa_fresh`) |
| STR-006 | When a subject reads telemetry, the system shall return only rows stamped with the asset's current ownership epoch, and a grant shall authorize reads only while `grant.epoch == asset.epoch` and now is within [not_before, not_after]. | SN-01, SN-02 | T, A | `pdp.py`, `storage.py` |
| STR-007 | When the named buyer accepts a pending, unexpired offer bound to the current epoch, the system shall in one `BEGIN IMMEDIATE` transaction set the owner to the buyer, increment the epoch, record the epochs row, delete all grants for the asset and mark the offer accepted; on any failure it shall roll back with no partial state. | SN-02 | T, A | `ownership.py` (`accept_transfer`), `db.py` (one pending transfer per asset) |
| STR-008 | When a claimant enrolls an asset, the system shall accept a one-time enrollment code of at least 128 bits stored only as a hash and valid for 24 h, only for an unowned asset, and shall consume the code on success; an admin shall never touch an asset that already has an owner. | SN-05 | T | `ownership.py` (`register_asset`, `enroll`), `cli.py` |
| STR-009 | When samples are stored, the system shall seal each row with AES-256-GCM under K_row with AAD binding `asset|epoch|signal|seq|capture_ts`, inside a SQLCipher-encrypted database under K_db, such that a row moved or altered for any of those fields fails to open. | SN-06 | T, I | `storage.py` (`SampleCipher`, `aad_for`), `db.py` |
| STR-010 | When the gateway reads a CAN bus, it shall only listen (via a read-only restricted SSH candump key, a replay log, or a receive-only SocketCAN socket), shall never transmit on the bus, and shall keep undelivered samples only in a bounded in-memory buffer with nothing persisted on the device. | SN-08 | T, I | `gateway/sources.py`, `gateway/uplink.py`, `deploy/restricted-ssh.md` |
| STR-011 | When the gateway receives a CAN frame from source address 0x27 (the MITM device), it shall drop the frame before any decoding and count it. | SN-09 | T, D | `gateway/pipeline.py`, `j1939/decode.py` (`MITM_SA`) |
| STR-012 | When the gateway decodes a signal, it shall pin each signal to exactly one source address in the per-asset catalog and shall emit no sample when the raw value is a J1939-71 not-available/error code (above 0xFA / 0xFAFF / 0xFAFFFFFF), when the field is not a value, or when the frame is not an extended 29-bit J1939 id; the PGN shall include the data-page and extended-data-page bits. | SN-09 | T | `j1939/decode.py` (`RAW_MAX`), `j1939/catalog.py` |
| STR-013 | When the repository, deployment or an archive is produced, it shall contain no private keys, databases, TOTP seeds or raw study data; the CA key shall live only on the team's machines, and startup shall refuse shared or world-readable key files. | SN-10 | T, I | `.gitignore`, `.secrets.baseline`, `tools/check.sh`, `config.py` (`check_key_files`), `deploy/pki/` |
| STR-014 | When any request fails, the system shall return a uniform JSON body `{"error": code}` from the fixed code set (`unauthenticated`, `forbidden`, `bad_request`, `conflict`, `not_found`, `too_large`, `rate_limited`, `internal`) and shall not expose stack traces, SQL, paths or key material. | SN-13 | T | `ingest_server.py`, `api.py` exception handlers |
| STR-015 | When an ownership decision, an allowed or denied read, a grant or audit listing, or an ingest denial (wrong asset, unregistered asset, replayed seq) is made, the system shall append exactly one audit row recording actor, action, asset, outcome and reason; the audit table shall reject every update, delete and replace, and an owner shall see only the current ownership epoch's events. Accepted ingest batches are not audited (CAN-rate volume); they are traceable through `ingest_seq` and the access log. | SN-11 | T | `db.py` (`audit_no_update`, `audit_no_delete` triggers), `ownership.py` (`record_audit`) |
| STR-016 | When a batch arrives, the server shall require a per-asset `seq` strictly greater than the last seen and shall answer 409 `conflict` otherwise; the gateway shall never reuse a sequence number, including across restarts. | SN-09 | T | `ingest_server.py` (`ingest_seq` table), `gateway/uplink.py` |
| STR-017 | When a batch arrives, the server shall accept a sample timestamp only within [receipt − 300 s, receipt + 30 s] and shall answer 400 otherwise, stamping each stored sample with the ownership epoch in force at capture time; the gateway shall drop samples older than 290 s before sending. | SN-09, SN-02 | T | `ingest_server.py` (`PAST_WINDOW`, `FUTURE_WINDOW`), `ownership.py` (`epoch_at`), `gateway/uplink.py` (`MAX_AGE`) |
| STR-018 | When a client exceeds a configured limit (account lockout after 5 failed password or TOTP attempts for 900 s, a session's 5th failed reauth, ingest token bucket per certificate fingerprint, an ingest body over 1 MiB or an API body over 64 KiB, or over 2000 samples in a batch), the system shall refuse the request with 429 (lockout, rate), 401 with the session ended (reauth), 413 (size) or 400 (samples) respectively. | SN-12 | T | `auth.py` (`LOCKOUT_FAILURES`, `LOCKOUT_SECONDS`), `ingest_server.py` (`MAX_BODY_BYTES`, `MAX_SAMPLES`, rate limiter) |

## Constants pinned by these requirements

| Constant | Value | Where |
|---|---|---|
| TLS version | 1.3 only, 0 session tickets | `tls.py` |
| Session idle / absolute | 900 s / 28 800 s | `auth.py` `IDLE_SECONDS`, `ABSOLUTE_SECONDS` |
| MFA token lifetime (login → TOTP) | 120 s, single use | `auth.py` `MFA_TOKEN_SECONDS` |
| Fresh MFA window | 300 s | `model.py` `MFA_FRESH_SECONDS` |
| TOTP | RFC 6238, ±1 step, same-step replay rejected | `auth.py` |
| Lockout | 5 failures → 900 s | `auth.py` |
| Enrollment code / offer lifetime | 86 400 s each | `ownership.py` |
| Ingest body cap / drain cap / samples per batch / max seq | 1 MiB / 4 MiB / 2000 / 2^53 | `ingest_server.py` |
| API body cap | 64 KiB | `api.py` `MAX_REQUEST_BYTES` |
| Audit view | current epoch, newest 1,000 | `ownership.py` `AUDIT_VIEW_LIMIT` |
| Ingest time window | −300 s / +30 s | `ingest_server.py` |
| Gateway stale drop / buffer | 290 s / 10 000 samples, oldest dropped | `gateway/uplink.py` |
| Identifier syntax | `[A-Za-z0-9_.-]{1,64}` | `ingest_server.py`, `storage.py`, `policy.py` |
| Ports | ingest 8443, API 9443, bound to 127.0.0.1 (the units do not listen on 192.168.1.1) | `deploy/systemd/` |

## Out of scope (future requirements)

Vehicle command and control; dealer portal; legal title adjudication; radio
links; HSM / secure boot; certificate revocation lists and OCSP; automated key
rotation; MFA recovery; GUI; owner notification beyond the audit log; the
gateway-side live endpoint with PDP callback. See
[../security/known-weaknesses.md](../security/known-weaknesses.md).

# Secure Telemetry Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deploy on daily-server a TLS 1.3 telemetry system in which J1939 data from live lab ECUs (and a replayed truck log) reaches only the parties the current owner granted, with MFA, least-privilege roles, and atomic ownership transfer.

**Architecture:** Per-asset gateway processes read CAN frames (SSH candump from the lab boards, or S01 replay), decode a small signal catalog, and post batches over mTLS to an ingest server (hardened stdlib, cert fingerprint → asset). A separate FastAPI reader/owner API (TLS 1.3, password + TOTP sessions) answers every request through one pure decision function. Both server processes share one SQLCipher database; samples are additionally AES-GCM sealed with an AAD that binds asset, epoch, signal, seq and time.

**Tech Stack:** Python 3.10, stdlib `ssl`/`http.server`, FastAPI + uvicorn, `sqlcipher3-binary`, `cryptography`, `argon2-cffi`, `pyotp`, pytest + hypothesis, TLA+/TLC, SysML v2 textual + PlantUML.

**Spec:** `docs/superpowers/specs/2026-11-25-secure-telemetry-design.md` (rev 3). Read it before any task.

## Global Constraints

- Python **3.10** compatible (daily-server runs 3.10.12): no `tomllib`, `typing.Self`, `ExceptionGroup`, `datetime.UTC`.
- **TLS 1.3 only** on every listener and client (`minimum_version = maximum_version = TLSv1_3`).
- Ingest: `CERT_REQUIRED`; asset ID comes from the client cert binding, never from the body alone.
- **Deny by default.** Any exception or missing state in authorization → deny (`indeterminate`).
- Client-facing errors are uniform and honest: `{"error": "<code>"}` with codes `unauthenticated`, `forbidden`, `bad_request`, `conflict`, `not_found`, `too_large`, `rate_limited`, `internal`. No stack traces, SQL, paths or key material in responses or logs.
- **No secrets in git or logs**: keys, certs, DBs, TOTP seeds, captures with keylogs, `CAN_Data/`, `AI Documents/`, `Documents/`.
- Three distinct key files: TLS private key, `K_db` (SQLCipher), `K_row` (sample AEAD); startup refuses if any two resolve to the same path or any is group/world-readable.
- Collector never transmits on CAN; lab boards are read passively.
- J1939 validity: raw > 0xFA (1 B) / 0xFAFF (2 B) / 0xFAFFFFFF (4 B) = not available → no sample. SA 0x27 always dropped. One source address per signal.
- Session: opaque 256-bit token, stored SHA-256-hashed, idle 15 min, absolute 8 h. Fresh MFA for sensitive actions = TOTP verified ≤ 5 min ago.
- Enrollment code ≥ 128-bit random, stored hashed, 24 h expiry. Transfer offer 24 h expiry, one pending per asset.
- Ingest `capture_ts` accepted only in [receipt − 300 s, receipt + 30 s]; batch `seq` strictly increasing per asset.
- Ports: ingest **8443**, API **9443**; bind `127.0.0.1` and `192.168.1.1` on daily-server.
- Pytest markers: `unit integration regression e2e conformance acceptance fuzz pentest chaos`. `e2e`/`conformance` run only when `ST_BASE_URL` is set.
- Coverage: ≥ 90 % lines on `pdp`, `auth`, `ownership`; ≥ 80 % overall.

## Review Focus

1. **Clock skew** (gateway vs server, TOTP vs phone): a sample 301 s old gets `400 bad_request`; a TOTP one step off is accepted, two steps off is rejected. Tests in Tasks 5 and 7.
2. **Odd CAN input** (DM1 multi-packet transport frames, DLC < 8, 11-bit IDs, garbage lines, CRLF): skipped and counted, never a crash or a fabricated value. Tests in Task 9.
3. **Concurrent or interrupted transfer** (two accepts race; process killed mid-accept): exactly one wins; no state where the owner changed but grants survived. Tests in Task 6.
4. **Deploy-time mistakes** (key 0644, same file for two keys, missing policy, TLS cert/key mismatch): refuse to start with a one-line reason naming the setting, not the secret. Tests in Task 2.
5. **Live source drops** (board reboots, SSH dies, bus goes quiet): the gateway reconnects with backoff and reports `no_frames` in its health line; the server keeps serving. Tests in Task 9.

---

## File structure

```
AGENTS.md  CLAUDE.md(→AGENTS.md)  pyproject.toml  requirements*.txt  .gitignore
.agents/skills/secure-telemetry/SKILL.md
secure_telemetry/
  tls.py          TLS 1.3 server/client contexts, cert fingerprint
  config.py       key-file checks, ServiceConfig loaders
  db.py           SQLCipher connect + schema
  storage.py      SampleCipher (AEAD+AAD), sample repository   [refactor of existing]
  policy.py       machine identities: fingerprint → actions + asset   [extends Daniel's]
  model.py        enums + dataclasses
  pdp.py          decide()
  auth.py         argon2, TOTP, sessions
  ownership.py    enroll/grant/revoke/offer/cancel/accept + audit
  ingest_server.py  hardened stdlib mTLS server   [replaces server.py]
  api.py  api_main.py   FastAPI app + uvicorn TLS runner
  cli.py          provisioning + demo client
  j1939/ candump.py  decode.py  catalog.py      [vendored from DriverID_Pipeline]
  gateway/ sources.py  pipeline.py  uplink.py  __main__.py
tests/ conftest.py (PKI + db fixtures) unit/ integration/ regression/ acceptance/ pentest/ chaos/ e2e/ conformance/ fixtures/
models/ TelemetryPolicy.tla/.cfg  results.md  (existing models kept)
deploy/ pki/  systemd/  deploy.sh  smoke.sh  restricted-ssh.md
tools/ check.sh  trim_fixture.py  pcap_to_sequence.py  render_sysml.sh
docs/ ai/ requirements/ architecture/ security/ interfaces/ vv/ sysml/
evidence/ (generated, redacted)
```

Package stays at repo root (`secure_telemetry/`), following the existing layout rather than the spec sketch's `src/`.

---

### Task 1: Repo hygiene and AI scaffolding

**Files:** Create `AGENTS.md`, `CLAUDE.md`, `.agents/skills/secure-telemetry/SKILL.md`, `docs/ai/{MEMORY,CONTEXT,GLOSSARY}.md`, `pyproject.toml`, `tools/check.sh`. Modify `.gitignore`, `requirements.txt`, `requirements-dev.txt`. Test `tests/regression/test_reg_d4_gitignore.py`.

**Interfaces:** Produces the marker set, `tools/check.sh` (exit 0 = ruff, mypy, bandit, pip-audit, secret scan, pytest all pass).

- [ ] **Step 1: Failing test** `test_reg_d4_secret_paths_ignored`: for each of `x.pem x.key k.bin t.sqlite3 t.db cap.pcap keylog.txt CAN_Data/S01_bb "AI Documents/fable.json" Documents/a.pdf evidence/raw/x.pcap`, `git check-ignore -q <path>` returns 0.
- [ ] **Step 2:** Run `pytest tests/regression/test_reg_d4_gitignore.py -v` → FAIL.
- [ ] **Step 3:** Extend `.gitignore`; add `pyproject.toml` (pytest markers above, `addopts = -m "not e2e and not conformance"`, ruff, mypy strict for `pdp auth ownership`); pin deps: `cryptography>=44 fastapi uvicorn sqlcipher3-binary argon2-cffi pyotp` (runtime), `pytest hypothesis httpx ruff mypy bandit pip-audit detect-secrets` (dev); `python-can` optional extra `[gateway-socketcan]`.
- [ ] **Step 4:** Write `AGENTS.md`: mission (one paragraph), hard rules (= Global Constraints), the loop (TLA+ → test → code → trace), commands, where things live, "never" list, definition of done (`tools/check.sh` green + evidence updated). `CLAUDE.md` = one line `@AGENTS.md`. `SKILL.md` (frontmatter `name: secure-telemetry`, description "Use when changing anything in this repo") = the loop step by step + how to add a signal, a route, a TLA+ action, a regression test. `docs/ai/MEMORY.md`: dated decision log seeded with spec §5.8 decisions, D1–D5, open risks. `CONTEXT.md`: one-page system summary. `GLOSSARY.md`: PGN, SPN, SA, DM1, epoch, grant, PDP, AAL2, AAD.
- [ ] **Step 5:** `tools/check.sh` (bash, `set -euo pipefail`), run it → only lint/type findings in old code remain; fix them.
- [ ] **Step 6:** Commit `chore: repo hygiene, AGENTS.md, project skill, AI memory docs`.

### Task 2: TLS 1.3 contexts and startup configuration checks

**Files:** Create `secure_telemetry/tls.py`, `secure_telemetry/config.py`. Test `tests/unit/test_tls_config.py`.

**Interfaces:** Produces
`server_context(cert: Path, key: Path, client_ca: Path | None) -> ssl.SSLContext` (TLS 1.3 only; `CERT_REQUIRED` iff `client_ca`),
`client_context(ca: Path, cert: Path | None = None, key: Path | None = None) -> ssl.SSLContext`,
`fingerprint(der: bytes) -> str` (lowercase sha256 hex),
`check_key_files(*paths: Path) -> None` (raises `ConfigError` with the setting name),
`class ConfigError(ValueError)`.

- [ ] **Step 1: Failing tests:** `test_tls12_client_refused` (client forced to TLS 1.2 → `ssl.SSLError`); `test_tls13_roundtrip`; `test_same_key_path_refused`; `test_world_readable_key_refused` (chmod 0644 → `ConfigError` whose message names the file *role*, contains no key bytes); `test_missing_key_refused`; `test_cert_key_mismatch_refused`. Use PKI fixture moved into `tests/conftest.py` (from existing test helpers).
- [ ] **Step 2:** Run → FAIL.
- [ ] **Step 3:** Implement. On Windows dev machines the permission check is skipped with a logged warning (`os.name == "nt"`).
- [ ] **Step 4:** Run → PASS. Commit `feat: TLS 1.3 contexts and fail-closed key-file checks`.

### Task 3: SQLCipher database and AAD-bound sample storage

**Files:** Create `secure_telemetry/db.py`. Modify `secure_telemetry/storage.py`. Tests `tests/unit/test_db.py`, `tests/regression/test_reg_d3_row_binding.py`; keep the old storage tests passing after adapting them.

**Interfaces:** Produces
`connect(path: Path, key_file: Path) -> sqlite3.Connection` (SQLCipher; `PRAGMA key` from hex of the 32-byte file; `journal_mode=WAL`, `temp_store=MEMORY`, `foreign_keys=ON`; applies schema),
schema tables: `users(id, username UNIQUE, org, kind, pw_hash, totp_secret, totp_last_step, failed, locked_until)`, `sessions(token_hash PK, user_id, created, last_seen, mfa_at)`, `assets(id PK, owner_id NULL, epoch INT, enroll_code_hash, enroll_expires)`, `epochs(asset_id, epoch, started_at)`, `grants(id, asset_id, grantee_id, signals JSON, modes JSON, not_before, not_after, epoch, created_by)`, `transfers(id, asset_id, from_id, to_id, epoch, status, expires)` with partial unique index on `(asset_id) WHERE status='pending'`, `samples(id, asset_id, epoch, signal, seq, capture_ts, envelope)`, `ingest_seq(asset_id PK, last_seq)`, `audit(id, ts, actor, action, asset_id, outcome, reason)`,
`SampleCipher(key_file: Path)` with `seal(s: Sample) -> bytes` and `open(row: SampleRow) -> float`; AAD = `f"{asset}|{epoch}|{signal}|{seq}|{capture_ts:.6f}".encode()`.
`users.org` ∈ {individual, service, manufacturer, dealer} is a **label only**; nothing reads it for decisions. `users.kind` ∈ {person, admin}.

- [ ] **Step 1: Failing tests:** `test_db_file_is_ciphertext` (header ≠ `SQLite format 3\0`, a written username absent from file and `-wal` bytes); `test_wrong_db_key_refused`; `test_reg_d3_row_moved_to_other_asset_fails` (copy envelope into a row with different `asset_id` → `InvalidTag`); same for different `epoch` and `seq`; `test_sample_roundtrip`.
- [ ] **Step 2–4:** Run FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat: SQLCipher database and AAD-bound sample sealing`.

### Task 4: Domain model and the decision function

**Files:** Create `secure_telemetry/model.py`, `secure_telemetry/pdp.py`. Tests `tests/unit/test_pdp_table.py`, `tests/unit/test_pdp_properties.py` (marker `unit` + `fuzz`).

**Interfaces:** Produces
`class Action(str, Enum)`: `READ_STORED, READ_LIVE, GRANT, REVOKE, OFFER, CANCEL, ACCEPT, ENROLL, READ_AUDIT, INGEST, ADMIN`.
`class Mode(str, Enum)`: `STORED, LIVE`.
`@dataclass(frozen=True) Subject(kind: Literal["person","admin","gateway","anonymous"], user_id: int | None, gateway_asset: str | None, mfa_at: float | None)`.
`@dataclass(frozen=True) AssetState(id: str, owner_id: int | None, epoch: int)`.
`@dataclass(frozen=True) GrantView(grantee_id: int, signals: frozenset[str], modes: frozenset[Mode], not_before: float, not_after: float, epoch: int)`.
`@dataclass(frozen=True) Decision(allow: bool, reason: str)`.
`decide(subject, action, asset: AssetState | None, grants: Sequence[GrantView], now: float, signal: str | None = None, transfer_to: int | None = None) -> Decision`. Rules = spec §5.4, plus: `ACCEPT` allowed only when `subject.user_id == transfer_to`; `ENROLL` only when `asset.owner_id is None` (code checked in Task 6); `INGEST` only for `gateway` with `gateway_asset == asset.id`; `admin` gets only `ADMIN`; sensitive set = {GRANT, REVOKE, OFFER, CANCEL, ACCEPT, ENROLL} needs `now - mfa_at ≤ 300`. Wrap the body so any exception → `Decision(False, "indeterminate")`.

- [ ] **Step 1: Failing table test** `test_decision_table`: a parametrized list of ≥ 40 named rows, including: owner reads S1 → allow; **dealer (org=dealer) with no grant reads → deny `no_grant`**; **manufacturer no grant → deny**; service with grant {S1,S2,S3} reads S4 → deny; grant for asset A used on asset B → deny; grant epoch 1 after epoch 2 → deny; grant expired/not yet valid → deny; LIVE read with STORED-only grant → deny; owner OFFER with mfa 301 s old → deny `stale_mfa`; non-named user ACCEPT → deny; admin READ_STORED → deny; gateway READ_STORED → deny; gateway INGEST other asset → deny; anonymous anything → deny `unauthenticated`; `asset=None` → deny.
- [ ] **Step 2: Failing property test** `test_random_histories_hold_invariants`: hypothesis generates op sequences over 3 users × 2 assets against a tiny in-memory reference state machine that mirrors `models/TelemetryPolicy.tla` (enroll, grant, revoke, offer, cancel, accept, read, attacker ops). After each step assert: exactly ≤ 1 owner per asset; every allowed read is by the owner or by a grantee whose grant epoch == asset epoch and covers signal+mode; no allowed sensitive action without fresh MFA; after accept, no grant with old epoch authorizes anything.
- [ ] **Step 3–4:** Run FAIL → implement `decide` → PASS.
- [ ] **Step 5:** Commit `feat: deny-by-default decision function with exhaustive and property tests`.

### Task 5: Authentication — passwords, TOTP, sessions

**Files:** Create `secure_telemetry/auth.py`. Test `tests/unit/test_auth.py`.

**Interfaces:** Consumes `db.connect`. Produces
`create_user(conn, username: str, password: str, org: str, kind: str = "person") -> tuple[int, str]` (returns user id and the `otpauth://` URI, shown once),
`begin_login(conn, username, password, now) -> str` (short-lived `mfa_token`, 120 s, single-use; raises `AuthError("unauthenticated")` uniformly for unknown user or wrong password; lockout 5 failures → 15 min),
`complete_mfa(conn, mfa_token, code, now) -> str` (session token; TOTP `valid_window=1`; same step reuse rejected via `totp_last_step`),
`reauth(conn, token, code, now) -> None` (sets `mfa_at`),
`resolve_session(conn, token, now) -> Subject | None` (enforces idle/absolute limits, updates `last_seen`),
`logout(conn, token) -> None`.

- [ ] **Step 1: Failing tests:** `test_login_happy_path`; `test_unknown_user_and_wrong_password_same_error_and_timing_class` (both raise same message); `test_totp_replay_same_step_rejected`; `test_totp_one_step_skew_ok_two_steps_rejected` (Review Focus 1); `test_session_idle_expiry_15min`; `test_session_absolute_expiry_8h`; `test_session_token_stored_hashed` (raw token not in `sessions`); `test_lockout_after_5_failures`; `test_no_self_registration_route_exists` (moved to Task 8 integration).
- [ ] **Step 2–4:** FAIL → implement (argon2 default params; `secrets.token_urlsafe(32)`) → PASS.
- [ ] **Step 5:** Commit `feat: password + TOTP MFA and hashed server-side sessions`.

### Task 6: Ownership, grants and audit

**Files:** Create `secure_telemetry/ownership.py`. Tests `tests/unit/test_ownership.py`, `tests/chaos/test_transfer_race.py`.

**Interfaces:** Consumes `pdp.decide`, `auth` `Subject`. Every function takes `(conn, subject: Subject, ..., now: float)`, calls `decide` first, writes one `audit` row (allow or deny) and raises `Denied(reason)` on deny. Produces
`register_asset(conn, admin, asset_id: str, now) -> str` (returns enrollment code once),
`enroll(conn, subject, asset_id, code, now) -> None`,
`create_grant(conn, owner, asset_id, grantee_username, signals: set[str], modes: set[Mode], not_after: float, now) -> int`,
`revoke_grant(conn, owner, grant_id, now) -> None`,
`offer_transfer(conn, owner, asset_id, buyer_username, now) -> int`,
`cancel_transfer(conn, owner, transfer_id, now) -> None`,
`accept_transfer(conn, buyer, transfer_id, now) -> None` — `BEGIN IMMEDIATE`; re-read offer and asset inside the transaction; owner := buyer, epoch += 1, insert `epochs` row, `DELETE FROM grants WHERE asset_id=?`, offer status = `accepted`; commit.
`load_decision_inputs(conn, asset_id, subject) -> tuple[AssetState | None, list[GrantView]]`,
`epoch_at(conn, asset_id, ts: float) -> int | None`,
`audit_for(conn, owner, asset_id, now) -> list[dict]`.

- [ ] **Step 1: Failing tests:** `test_enroll_code_single_use`; `test_enroll_code_expired`; `test_enroll_wrong_asset_code`; `test_admin_cannot_enroll_or_reenroll_owned_asset` (Kia); `test_grant_then_revoke`; `test_offer_requires_owner_and_fresh_mfa`; `test_second_pending_offer_conflict`; `test_accept_by_wrong_user_denied`; `test_accept_after_cancel_denied`; `test_accept_expired_denied`; `test_accept_atomic` (owner changed, epoch +1, grants empty, old owner `READ_STORED` denied, old grantee denied, buyer sees no epoch-1 samples); `test_every_attempt_audited` (denies too, with reason).
- [ ] **Step 2: Failing chaos tests** (Review Focus 3): `test_two_threads_accept_one_wins` (two connections, barrier, both call accept → exactly one succeeds, epoch == 2); `test_crash_mid_accept_leaves_no_partial_state` (raise inside the transaction after the owner update via monkeypatch → epoch, owner and grants all unchanged).
- [ ] **Step 3–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat: enrollment, scoped grants, atomic transfer, audit log`.

### Task 7: Hardened mTLS ingest server

**Files:** Create `secure_telemetry/ingest_server.py`, `secure_telemetry/j1939/catalog.py` (IDs only for now: `signal_ids(asset_id: str) -> frozenset[str]`; Task 9 adds decode definitions); modify `secure_telemetry/policy.py` (machine identities), delete `secure_telemetry/server.py` after porting its tests to `tests/integration/test_ingest.py`; `secure_telemetry/__main__.py` dispatches subcommands `ingest|api|gateway|cli`. Tests `tests/integration/test_ingest.py`, `tests/regression/test_reg_d1_idle_socket.py`, `tests/regression/test_reg_d2_cert_scope.py`.

**Interfaces:** Policy file becomes `{"clients": {"<fp>": {"actions": ["publish"], "asset": "A-ENG-45"}}}`; `AccessPolicy.identity(der: bytes | None) -> MachineIdentity | None` with `MachineIdentity(fingerprint: str, actions: frozenset[str], asset: str | None)`; keep `allows()`. `create_ingest_server(cfg: IngestConfig, conn_factory) -> ThreadingHTTPServer`. Route `POST /v1/ingest` body `{"asset_id": str, "seq": int, "samples": [{"signal": str, "ts": float, "value": float}]}` (≤ 1 MiB, ≤ 2000 samples); `GET /health` (health action). Epoch per sample = `epoch_at(asset, ts)`; signal not in `signal_ids(asset)` → 400. Per-identity rate limit 20 req/s → 429 `rate_limited`.

- [ ] **Step 1: Failing tests:** `test_reg_d1_idle_socket_does_not_block` (open a raw TCP socket and send nothing; a real client still gets `/health` within 2 s; handshake timeout 5 s); `test_reg_d2_reader_cert_cannot_publish`; `test_publish_for_other_asset_403`; `test_seq_replay_409`; `test_ts_301s_old_400` and `test_ts_31s_future_400` (Review Focus 1); `test_body_too_large_413`; `test_rate_limit_429`; `test_unknown_signal_400`; `test_malformed_json_400_no_trace`; `test_samples_stored_sealed_with_epoch`; ported: plaintext refused, untrusted client/server certs refused, TLS 1.2 refused.
- [ ] **Step 2–4:** FAIL → implement. D1 fix: `wrap_socket(..., do_handshake_on_connect=False)`; in `process_request` thread call `settimeout(5)` then `do_handshake()`; close on error. → PASS.
- [ ] **Step 5:** Commit `feat: hardened TLS 1.3 mTLS ingest bound to asset identity`.

### Task 8: Reader/owner API (FastAPI)

**Files:** Create `secure_telemetry/api.py`, `secure_telemetry/api_main.py`, `docs/interfaces/api-contract.md`, `tests/fixtures/openapi.json`. Tests `tests/integration/test_api.py`, `tests/acceptance/test_stakeholder_scenarios.py`, `tests/conformance/probe.py`.

**Interfaces:** `create_app(db_path: Path, db_key: Path, row_key: Path, clock: Callable[[], float] = time.time) -> FastAPI`. Routes exactly as spec §6.2–6.4, all under `/v1`, Bearer session. Every handler: resolve session → `load_decision_inputs` → `decide` → act. Error JSON per Global Constraints. `api_main.run(host, port, cert, key)` builds uvicorn `Config`, calls `config.load()`, then sets `config.ssl.minimum_version = config.ssl.maximum_version = TLSv1_3`. `GET /v1/assets/{id}/latest` returns newest sample per granted signal if ≤ 10 s old.

- [ ] **Step 1: Failing integration tests:** `test_no_registration_route` (`POST /v1/auth/register` → 404, and no route in OpenAPI contains `register`); `test_reads_filtered_to_granted_signals`; `test_cross_asset_read_403`; `test_dealer_and_manufacturer_default_403`; `test_owner_reads_audit`; `test_error_bodies_uniform_no_internals` (force a DB error → `{"error":"internal"}`, no traceback text); `test_openapi_matches_snapshot` (contract); `test_api_tls13_only` (real uvicorn on an ephemeral port).
- [ ] **Step 2: Failing acceptance tests** (named for the demo, each one stakeholder need): `test_acc_owner_sees_all_current_signals`, `test_acc_service_sees_only_service_signals`, `test_acc_manufacturer_sees_nothing_until_granted`, `test_acc_dealer_cannot_take_over` (dealer tries offer/enroll/accept → all 403, audited), `test_acc_transfer_cuts_off_old_parties`, `test_acc_buyer_cannot_see_previous_owner_history`.
- [ ] **Step 3:** `tests/conformance/probe.py`: standalone script + pytest module; given `ST_BASE_URL`, `ST_CA`, creds via env, checks TLS 1.3, plaintext refused, unauth 401, cross-asset 403, allowed read 200, transfer cut-off; prints `PASS n/N`.
- [ ] **Step 4–5:** FAIL → implement → PASS. Commit `feat: TLS 1.3 reader/owner API with acceptance scenarios and probe`.

### Task 9: J1939 decoding and gateway

**Files:** Create `secure_telemetry/j1939/{candump,decode,catalog}.py` (vendored, attribution header: "from DriverID_Pipeline by D. Sanghani"), `secure_telemetry/gateway/{sources,pipeline,uplink,__main__}.py`, `tools/trim_fixture.py`, `tests/fixtures/s01_excerpt.log` (≤ 2 MB; S01 PGNs in the catalog + all SA 0x27 frames of the first attack window; no PGNs 65267/65256/0xFEF3 GPS). Tests `tests/unit/test_j1939.py`, `tests/unit/test_gateway_pipeline.py`, `tests/chaos/test_gateway_resilience.py`.

**Interfaces:** `parse_line(line: str) -> Frame | None` (`Frame(ts, channel, can_id: int, extended: bool, data: bytes)`); `decode(frame, catalog: Catalog) -> list[tuple[str, float]]`; `Catalog.for_asset(asset_id) -> Catalog` holding `SignalDef(id, spn, pgn, source_sa, start_byte, n_bytes, scale, offset, unit)`; catalogs: `A-S01`, `A-ENG-45`, `A-DET-46` = engine set S1–S5 (S5 from SA 0x31 for `A-S01`), `A-BRK-51` = EBC1 SPN 521/563 + FE6E wheel speeds. Sources yield `Frame`: `LogReplaySource(path, speed: float, rebase_to: float)`, `SshCandumpSource(host_alias: str, iface: str)` (subprocess `ssh -o BatchMode=yes <alias> candump -L <iface>`; restart with backoff 1→30 s), `SocketCanSource(iface)` (optional import). `Pipeline(catalog).process(frame) -> list[Sample]` drops SA 0x27 and non-catalog SAs and counts them in `stats: dict[str,int]`. `Uplink(url, ctx, asset_id, batch_ms=1000, max_buffer=10_000).send(samples)`; seq persisted only in memory, starting at `int(time.time()*1000)` so restarts stay monotonic.

- [ ] **Step 1: Failing tests:** `test_tap_compare_engine_speed` (decoded rpm for 5 fixed fixture frames equals the DriverID reference values computed in the test from raw bytes); `test_validity_rule_no_sample_for_0xff`; `test_fuel_level_taken_from_sa_0x31_for_s01`; `test_mitm_sa_0x27_dropped_and_counted`; `test_odd_lines_skipped` (Review Focus 2: `""`, `"garbage"`, 11-bit ID, DLC 3, CRLF, TP.DT `0x1CEBFF00` multi-packet) — no exception, `stats["malformed"]`/`["unwanted"]` incremented; `test_parse_line_fuzz` (hypothesis text → never raises); `test_replay_rebases_to_wallclock`.
- [ ] **Step 2: Failing chaos tests** (Review Focus 5): `test_uplink_buffers_when_server_down_then_drains` (server stopped, 3 batches buffered, restarted, all delivered in order, seq increasing); `test_buffer_bounded_drops_oldest`; `test_ssh_source_restarts_after_exit` (fake `ssh` script on PATH that exits; source restarts, health shows `no_frames` when silent > 5 s).
- [ ] **Step 3–4:** FAIL → implement → PASS.
- [ ] **Step 5:** Commit `feat: J1939 decoding, MITM-aware filtering and resilient gateway`.

### Task 10: Live catalogs from the lab boards (needs Dev)

**Files:** Modify `secure_telemetry/j1939/catalog.py`; create `evidence/live/<asset>-inventory.md`.

- [ ] **Step 1 (Dev runs):** `for h in beacon_4 beacon_46 beaglebone; do ssh $h "timeout 20 candump -L any" > $h.log; done` (beaglebone uses can1).
- [ ] **Step 2:** `python tools/trim_fixture.py --inventory <log>` prints PGN/SA/valid-fraction per catalog signal; keep only signals that decode valid on that board; write the inventory file.
- [ ] **Step 3:** Add `tests/unit/test_live_catalogs.py::test_catalog_signals_decode_valid` over 200-line excerpts committed per board (no GPS, no VIN). Commit `feat: per-asset catalogs from live lab captures`.

### Task 11: PKI, provisioning CLI and demo client

**Files:** Create `deploy/pki/{make_ca.py,make_leaf.py}`, `secure_telemetry/cli.py`. Test `tests/integration/test_cli.py`.

**Interfaces:** `make_ca.py --out DIR` (CA key never leaves the laptop); `make_leaf.py --ca DIR --name N --kind server|gateway --san ...` prints fingerprint. CLI: `admin create-user`, `admin register-asset --asset A --gateway-fp FP`, `login`, `read`, `latest`, `grant`, `revoke`, `offer`, `accept`, `cancel`, `audit`. Session token kept in `~/.st_session` (0600).

- [ ] Steps: failing tests for `create-user` printing the otpauth URI once and `register-asset` writing the policy entry → implement → PASS → commit `feat: PKI scripts and provisioning/demo CLI`.

### Task 12: Deploy to daily-server (Dev runs the script)

**Files:** Create `deploy/deploy.sh`, `deploy/smoke.sh`, `deploy/systemd/{st-ingest,st-api,st-gateway@}.service`, `deploy/restricted-ssh.md`. Tests `tests/e2e/test_deployed.py`.

- [ ] **Step 1:** `deploy.sh` (idempotent): create users `tsrv`, `tgw`; venv under `/opt/secure-telemetry`; install wheels; place keys from `~/st-secrets/` into `/etc/secure-telemetry/{server,gateway}` with `0600`; install units; `systemctl restart`. Uses `sudo`; prints each step; no secret echoed.
- [ ] **Step 2:** `restricted-ssh.md` + snippet: per-asset key for `tgw`, `authorized_keys` line `command="candump -L can0",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 …` (can1 for beaglebone); fallback when the Beacon's dropbear rejects ed25519: RSA 3072.
- [ ] **Step 3:** `smoke.sh`: health on both ports; TLS 1.2 refused; one allowed and one denied read.
- [ ] **Step 4:** `tests/e2e/test_deployed.py` (marker `e2e`): runs the probe plus the acceptance scenarios against `ST_BASE_URL`. Dev runs `ST_BASE_URL=https://127.0.0.1:9443 pytest -m "e2e or conformance"` on daily-server → PASS.
- [ ] **Step 5:** Commit `feat: daily-server deployment, smoke and e2e tests`.

### Task 13: Formal model with an attacker

**Files:** Create `models/TelemetryPolicy.tla`, `models/TelemetryPolicy.cfg`, `models/TelemetryPolicy_proof.tla` (TLAPS, stretch). Modify `models/results.md`, `models/README.md`. Test `tests/regression/test_reg_d5_model_can_fail.py`.

**Interfaces:** Variables `owner, epoch, grants, pending, sessions(mfaFresh), log`; honest actions Enroll/Grant/Revoke/Offer/Cancel/Accept/Read; attacker actions `SelfRegisterAsDealer`, `DealerOffer`, `ReplayAccept`, `WrongBuyerAccept`, `StaleGrantRead`, `CrossAssetRead`. Invariants: `OwnerUnique`, `ReadsAuthorized`, `NoStaleAuthority`, `SensitiveNeedsFreshMfa`. Two assets, three users.

- [ ] **Step 1:** D5 check: `test_reg_d5_model_can_fail` runs TLC on `TelemetryPolicy_bug.cfg` (a config that disables the epoch check via a constant `EpochCheck = FALSE`) and asserts TLC reports `Invariant NoStaleAuthority is violated`; skips if `java`/`tla2tools.jar` absent (`TLA2TOOLS` env).
- [ ] **Step 2:** Write the spec; run TLC on the good config → no error; record states/depth in `results.md`; save the bug config's counterexample trace to `models/traces/` and turn it into `tests/regression/test_reg_tlc_stale_grant.py` against `decide`.
- [ ] **Step 3 (stretch):** TLAPS proof of `OwnerUnique ∧ NoStaleAuthority` as an inductive invariant; if not finished, commit the proof outline marked unproved.
- [ ] **Step 4:** Commit `feat: TLA+ policy model with attacker actions and checked results`.

### Task 14: Traffic evidence and pentest

**Files:** Create `tools/pcap_to_sequence.py`, `tests/pentest/test_attacks.py`, `evidence/README.md`.

**Interfaces:** `pcap_to_sequence.py --pcap P --log L --out D` joins TCP/TLS flows (tshark JSON: time, src, dst, ports, TLS handshake type, record lengths) with redacted request-ID log lines (route, status, decision reason) → one PlantUML sequence diagram per test ID with real timestamps and endpoints.

- [ ] **Step 1:** Pentest module (marker `pentest`, runs locally and with `ST_BASE_URL`): Kia escalation chain, self-registration, cross-asset, replayed accept, ingest replay, TLS 1.2 and plaintext attempts, unlisted cert, expired session.
- [ ] **Step 2 (Dev on daily-server):** `sudo tcpdump -i any -w evidence/raw/run.pcap 'port 8443 or port 9443'` while running e2e; then `pcap_to_sequence.py` → `evidence/sequence/*.puml|svg`. Raw pcaps stay git-ignored; only redacted summaries + diagrams are committed.
- [ ] **Step 3:** Commit `feat: pentest suite and capture-to-sequence-diagram evidence`.

### Task 15: SysML v2 model and diagrams

**Files:** Create `docs/sysml/{context,requirements,structure,states,actions,sequences,verification}.sysml`, `docs/sysml/rendered/*.svg`, `docs/sysml/README.md`, `tools/render_sysml.sh`.

- [ ] **Step 1:** Spike 30 min: install SysML v2 Pilot Implementation's Jupyter kernel and render one view. If it fails, use PlantUML in SysML v2 graphical conventions, generated from the same `.sysml` sources by hand (decision logged in `docs/ai/MEMORY.md`).
- [ ] **Step 2:** Author the seven views of spec §9; requirement IDs match `docs/requirements/srs.md`; `satisfy` links to parts, `verify` links to test IDs.
- [ ] **Step 3:** Each diagram has a one-paragraph narrative for presenting in `docs/sysml/README.md`. Commit `docs: SysML v2 model and rendered diagrams`.

### Task 16: Systems-engineering and security documents

**Files:** Create `docs/requirements/{stakeholder-needs,srs}.md` (EARS "shall"), `docs/vv/{vv-plan,rtm}.md`, `docs/security/{threat-model,known-weaknesses,assumptions,ssdf}.md`, `docs/architecture/architecture.md`, `docs/vv/post-prototype-review.md`, directory `README.md`s.

- [ ] **Step 1:** Use the `anthropic-skills:systems-engineering` skill: needs → SRS → RTM/VCRM, each requirement → test ID(s) → result.
- [ ] **Step 2:** Threat model STRIDE per trust boundary TB0–TB2 incl. SSH-candump link, loopback gateway link, shared server host; known weaknesses honest (no CRL, manual keys, no batch signatures, gateway on server host).
- [ ] **Step 3:** EGM bootstrap for directory READMEs; EGM review loop on spec, SRS, threat model, architecture; apply fixes.
- [ ] **Step 4:** Commit `docs: requirements, RTM, threat model, architecture, SSDF mapping`.

### Task 17: Final verification and submission

**Files:** Create `docs/demo-runbook.md`, `tools/build_archive.sh`.

- [ ] **Step 1:** `tools/check.sh` green; coverage gates met. P2 if time: mutation run on `pdp`/`ownership` (`mutmut`); `tests/unit/test_bench.py` asserting `decide()` p99 < 1 ms over 10 k calls and argon2 verify < 0.5 s; load = S01 replay at 10× for 5 min with zero ingest errors; soak = full replay overnight on daily-server with a memory check.
- [ ] **Step 2:** Fresh-context whole-branch review (security focus) and fixes.
- [ ] **Step 3:** `build_archive.sh` builds from a git tag via `git archive`, runs the secret scan on the archive, refuses on any hit.
- [ ] **Step 4:** Demo runbook: 30-min script (5 architecture/model, 15 live allow/deny/transfer/MITM replay, 5 evidence, 5 Q&A), fallback to `A-S01` replay, recovery steps.
- [ ] **Step 5:** Dev on daily-server: redeploy from the tag, `smoke.sh`, `pytest -m "e2e or conformance"` → all PASS. Submit by 15:00 Mon.

---

## Schedule (Dev's hands-on time is Thu–Fri)

| Day | Tasks | Dev needed for |
|---|---|---|
| Thu 26 | 1–4 | review |
| Fri 27 | 5–9, 10, 11, **12** | live captures, first deploy (sudo), SSH keys on boards |
| Sat 28 | 13–15, redeploy | one `git pull && deploy/deploy.sh` (~5 min) |
| Sun 29 | 16, 17 rehearsal | rehearsal, capture run |
| Mon 30 | final redeploy + submit | 15 min |

# Secure Telemetry Agent Guide

## Mission

Build secure J1939 telemetry for SYSE 549 so data reaches only the stakeholders the current owner authorizes. Authentication never implies authorization: every request is checked against identity, role, asset, action, signal, and ownership epoch. The Kia lesson forbids login-only authorization, dealer escalation, and self-registration; the Ziv lesson requires per-asset credentials, scoped readers, passive CAN collection, network separation, and verified encrypted channels.

## Hard rules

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
- Ports: ingest **8443**, API **9443**; the systemd units bind `127.0.0.1` only. Add `192.168.1.1` only if the probe must reach the services from the lab subnet.
- Pytest markers: `unit integration regression e2e conformance acceptance fuzz pentest chaos`. `e2e`/`conformance` run only when `ST_BASE_URL` is set.
- Coverage: ≥ 90 % lines on `pdp`, `auth`, `ownership`; ≥ 80 % overall.

## The loop

1. Model the security behavior and invariant in TLA+.
2. Write a failing pytest that exercises the modeled behavior.
3. Implement the smallest code change that makes the test pass.
4. Capture a trace or evidence artifact tied to the test ID.
5. Confirm the model, tests, code, and traces agree before moving on.

## Commands

```bash
pip install -r requirements-dev.txt
pytest
bash tools/check.sh
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\AccessPolicy.cfg models\AccessPolicy.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransfer.cfg models\OwnershipTransfer.tla
```

## Where things live

```text
AGENTS.md  CLAUDE.md(->AGENTS.md)  pyproject.toml  requirements*.txt  .gitignore
.agents/skills/secure-telemetry/SKILL.md
secure_telemetry/
  tls.py          TLS 1.3 server/client contexts, cert fingerprint
  config.py       key-file checks, ServiceConfig loaders
  db.py           SQLCipher connect + schema
  storage.py      SampleCipher (AEAD+AAD), sample repository   [refactor of existing]
  policy.py       machine identities: fingerprint -> actions + asset   [extends Daniel's]
  model.py        enums + dataclasses
  pdp.py          decide()
  auth.py         argon2, TOTP, sessions
  ownership.py    enroll/grant/revoke/offer/cancel/accept + audit
  invites.py      single-use invite codes (dealer or vehicle owner invites; invitee sets password + TOTP)
  roles.py        read-only role labels for /v1/me and /v1/assets/{id}/access (labels never authorize)
  device_ownership.py  ownership_storage.py   device-held ownership design study (WBS 1.6) — tested, NOT deployed; ownership.py is the authority
  ingest_server.py  hardened stdlib mTLS server   [replaces server.py]
  api.py  api_main.py   FastAPI app + uvicorn TLS runner
  cli.py          provisioning + demo client
  j1939/ candump.py  decode.py  catalog.py      [vendored from DriverID_Pipeline]
  gateway/ sources.py  pipeline.py  uplink.py  __main__.py
tests/ conftest.py (PKI + db fixtures) unit/ integration/ regression/ acceptance/ pentest/ chaos/ e2e/ conformance/ fixtures/
models/ TelemetryPolicy.tla/.cfg  results.md  (existing models kept)
deploy/ pki/  systemd/  deploy.sh  smoke.sh  restricted-ssh.md
tools/ check.sh  local_stack.sh  local_accounts.py  demo_env.sh  demo_rehearsal.sh  demo_console/ (local-only browser console, TLS handshake view)  build_archive.sh  check_deck.py  trim_fixture.py  pcap_to_sequence.py  render_sysml.sh
docs/ how-to-guide.md  user-guide.md  demo-scenarios.md  glossary.md  demo-runbook.md  ai/ requirements/ architecture/ security/ interfaces/ vv/ sysml/
evidence/ (generated, redacted)
```

## Never

- Commit secrets, keys, databases, captures, or raw CAN logs.
- Disable TLS or certificate verification.
- Add a self-registration route.
- Trust a CAN source address as identity.
- Transmit on CAN.
- Log tokens, TOTP codes, passwords, or keys.

## Definition of done

- `tools/check.sh` is green.
- Tests named in the implementation plan exist and pass.
- `docs/ai/MEMORY.md` is updated with any decision.

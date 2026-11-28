# Secure Telemetry Memory

## How to use

This is an append-only decision log. Add dated entries under the relevant heading, newest last. Do not rewrite history; append a correction that cites the superseded entry.

## Decisions

- 2026-11-26: Plan B was chosen: FastAPI plus uvicorn for the reader/owner HTTP layer, with the existing storage retained and password plus TOTP authentication.
- 2026-11-26: The server is split. The stdlib ingest service handles mTLS identity because uvicorn and hypercorn do not expose client certificates to ASGI; FastAPI serves the human API.
- 2026-11-26: Storage uses SQLCipher plus per-sample AES-GCM. AAD binds asset ID, epoch, signal, sequence number, and capture timestamp.
- 2026-11-26: Live assets are A-ENG-45 (`beacon_4`), A-DET-46 (`beacon_46`), and A-BRK-51 (`beaglebone`). They are read passively over SSH `candump` with restricted per-asset keys. A-S01 is the replay asset.
- 2026-11-26: Daniel is unavailable; Dev and AI perform the build.
- 2026-11-26: The S01 raw log never enters git. Only a trimmed, approved fixture without GPS PGNs may be committed.

## Known defects

- D1 TLS handshake in the accept loop stalls the whole server (reproduced);
- D2 any CA-trusted cert can read everything and reach `/admin/*`;
- D3 constant AAD lets rows be swapped/replayed/moved between assets;
- D4 `.gitignore` does not exclude keys, DBs, captures, `CAN_Data/`, `AI Documents/`, `Documents/`;
- D5 `TransferSessionAuthorization` is true by construction and neither model contains an attacker.

## Open risks

- **No powered team ECU yet.** Power the Bendix ECU on beacon_47, or get bbb_48 back online, before the demo.
- **Probe contract unknown.**
- **Availability:** Dev has hands-on time Thu–Fri; Daniel is unavailable.
- **Python 3.10 on the server.**

## Build log

- 2026-11-26 T1: D4 fixed (`test_reg_d4_secret_paths_ignored`). Ruff uses an explicit rule set (E,F,W,I,UP,B,S,SIM); EXE rules off because the Windows-mounted checkout marks every file executable. Secret scan gate uses `.secrets.baseline`; only human-audited false positives (`"is_secret": false`) may stay in it.
- 2026-11-27 T15–T16: SysML v2 set committed (1eb09d7). SE/SSDLC docs committed (948c04d): `docs/requirements/` (SN-01..14, STR-001..018), `docs/vv/rtm.md` + `vv-plan.md`, `docs/security/` (STRIDE T1–T30, weaknesses W1–W20, assumptions A1–A11, SSDF), `docs/architecture/architecture.md`, `docs/post-prototype-review.md` (part 2 after the demo).
- 2026-11-27 T17 (partial): `tools/build_archive.sh REV OUT.zip` builds the submission from a commit and refuses keys/DBs/captures/raw CAN/>2 MB files and any unaudited detect-secrets finding. Committed tree: 249 passed, 3 skipped.
- 2026-11-27 Final review (fresh reviewer): no Critical; 9 Important fixed in cda53f0 (DB threads, TOTP/lockout, transfer races, audit of allowed reads, newest-rows cap, gateway health timer, deploy runnable as tsrv, runbook secrets on stdin). Deferred minors are W21–W25 in `docs/security/known-weaknesses.md`. Suite 263 passed on Python 3.10.
- 2026-11-27 Second review (Fable 5.2 over OpenCode, 10 per-commit batches; reports in the git-ignored review2/ folder). Fixed: ingest seq+samples in one transaction, binding check before body validation (audited under caller's asset), hostile ingest input → 400 JSON, PGN DP/EDP bits, audit REPLACE trigger, password lockout no longer ends sessions, per-session reauth limit, pending-MFA purge, audit view current-epoch + capped, accept audited in-txn, gateway source errors re-raised, SSH reader survives bad bytes, replay timestamps follow speed, host/iface validation, API 64 KiB body cap + exception guard, archive builder hardening, deploy from git archive as root + public CA + specific smoke checks, inode/content key check, register-asset checks policy first, TLA+ guards switchable with four bug configs. Not fixed (documented W26–W31): per-instance gateway isolation, admin-set first passwords, no gateway rebind, dealer can enroll with a valid code, gateway seq vs clock step, .sysml not tool-validated.

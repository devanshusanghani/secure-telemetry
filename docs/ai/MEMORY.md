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

# Architecture description

Viewpoints follow the SysML v2 model in [`docs/sysml/`](../sysml/README.md).
Each section names the diagram to show when presenting it.

## 1. Context (diagram 01)

J1939 data leaves a vehicle's CAN bus and reaches only the people the
**current owner** has authorized, for the signals and modes the owner chose,
over TLS 1.3. Actors: Owner, Service, Manufacturer, Dealer, Buyer,
Provisioning admin, Gateway (machine), and an Attacker who holds a valid
login or a valid certificate.

## 2. Components and deployment (diagram 03)

```
 Lab board (other student's, passive)        daily-server (Ubuntu 22.04, Python 3.10)
┌──────────────────────────┐  SSH, forced   ┌──────────────────────────────────────────────┐
│ CAN bus ── candump -L ifc│  command key   │ st-gateway@<asset>  (user tgw)               │
└──────────────────────────┘ ─────────────▶ │  SshCandumpSource → Pipeline → Uplink        │
                                            │        │ HTTPS mTLS 1.3, 127.0.0.1:8443      │
 S01 replay (A-S01) ── LogReplaySource ───▶ │        ▼                                     │
                                            │ st-ingest  (user tsrv)  stdlib mTLS server   │
                                            │        │ PDP(INGEST) → seal → store          │
                                            │        ▼                                     │
                                            │  SQLCipher DB (K_db) + AES-GCM rows (K_row)  │
                                            │        ▲                                     │
                                            │ st-api  (user tsrv)  FastAPI/uvicorn TLS 1.3 │
                                            │        │ auth → PDP → filtered reads          │
                                            └────────┼─────────────────────────────────────┘
                                                     │ HTTPS 127.0.0.1:9443               
                                              Human client (curl / CLI) from a daily-server shell
 Team laptop: offline CA (deploy/pki) ── signs server leaf + one client leaf per gateway
```

| Component | Module | Responsibility |
|---|---|---|
| Frame sources | `gateway/sources.py` | `SshCandumpSource` (fixed argv, restarts on exit, reports "no frames"), `LogReplaySource` (rebases S01 to wall clock, speed factor), `SocketCanSource` (receive only) |
| Decoder | `j1939/candump.py`, `decode.py`, `catalog.py` | Parse `candump -L`; PGN/SA; per-asset catalog with one SA per signal; J1939-71 validity rule |
| Pipeline | `gateway/pipeline.py` | Drop SA 0x27 first, decode, count drops |
| Gateway loop | `gateway/__main__.py` `pump()` | Reads frames on a helper thread so flush (1 s) and the health line (10 s) keep running while the bus is quiet |
| Uplink | `gateway/uplink.py` | Bounded memory buffer (10 000, oldest dropped), stale drop at 290 s, monotonic seq across restarts, mTLS POST |
| Ingest server | `ingest_server.py`, `policy.py` | TLS 1.3 + `CERT_REQUIRED`; handshake off the accept loop; fingerprint → identity; authorize before parsing content; validate; rate limit; seq and time checks; seal and store |
| Reader/owner API | `api.py`, `api_main.py` | Routes in `docs/interfaces/api-contract.md`; sessions; one PDP call per requested signal or action |
| PDP | `pdp.py`, `model.py` | `decide()` deny-by-default, reason codes, fail closed |
| Auth | `auth.py` | argon2id, TOTP, MFA token, sessions, lockout, reauth |
| Ownership | `ownership.py` | Register, enroll, grant, revoke, offer, cancel, accept (atomic), epochs, audit. **The deployed ownership authority.** |
| Device-side ownership (design study) | `device_ownership.py`, `ownership_storage.py` | Device-held ownership record with an injected authentication authority (WBS 1.6). Tested (`tests/test_ownership.py`, `tests/test_device_ownership.py`) and model-checked (`models/OwnershipTransfer*.tla`), **not wired to any service and not deployed**; its version is not linked to the server epoch |
| Storage | `db.py`, `storage.py` | SQLCipher schema with constraints and triggers; `SampleCipher` with AAD |
| Provisioning | `cli.py`, `deploy/pki/` | Bootstrap admin, create user, register asset (prints enrollment code once, writes policy entry) |

Two server processes share one SQLCipher database. They are split because
neither uvicorn nor hypercorn hands the client certificate to the ASGI app,
so mTLS asset binding has to live in the stdlib ingest server (design §5.6).

## 3. Key material

| File | Owner, mode | Used by |
|---|---|---|
| Server TLS key + cert | `tsrv`, 0600 | ingest, API |
| CA cert | readable | all verifiers |
| `K_db` (raw 32-byte hex) | `tsrv`, 0600 | SQLCipher |
| `K_row` | `tsrv`, 0600 | per-sample AEAD |
| Gateway client key + cert (one per asset) | `tgw`, 0600 | uplink |
| SSH key per lab board (forced command) | `tgw`, 0600, home `/etc/secure-telemetry/gateway/home` | `SshCandumpSource` |
| CA key | team laptop only | `deploy/pki/make_leaf.py` |

Startup refuses if any two of the TLS key, `K_db` and `K_row` resolve to the
same path, or any of them is group/world-readable (`config.check_key_files`).

## 4. Behaviour

### 4.1 Authorization decision (diagram 05-authorization-decision)

Order inside `decide(subject, action, asset, grants, now, signal, offer)`:

1. Anonymous, or a person/admin without completed MFA → `unauthenticated`
2. Action not allowed for the subject kind (person / admin / gateway) → `forbidden_action`
3. ADMIN: needs fresh MFA; never on an owned asset (`already_enrolled`)
4. Unknown asset → `no_asset`
5. INGEST: allowed only for the gateway's bound asset → `wrong_asset`
6. Sensitive actions need MFA ≤ 300 s → `stale_mfa`. This is checked **before**
   ownership, so a stale session learns nothing about who owns the asset.
7. ENROLL only if unowned; ACCEPT only if the stored offer names this subject, is pending, unexpired, from the owner and for this epoch → `not_named_buyer`
8. GRANT, REVOKE, OFFER, CANCEL, READ_AUDIT: owner only → `no_grant`
9. Reads: owner, or a grant matching asset, grantee, epoch, time window, signal and mode → else `no_grant`
10. Any exception → `indeterminate`

`Decision` raises if used as a boolean, so a caller cannot write
`if decide(...)` by mistake.

### 4.2 Ownership lifecycle (diagram 04-ownership-states)

`Registered → Owned(1) → TransferPending(n) → Owned(n+1)`. Cancel and expiry
return to `Owned(n)`. Accept runs in one `BEGIN IMMEDIATE` transaction:
owner := buyer, epoch += 1, epochs row written, all grants deleted, offer
marked accepted and the accept audited, all in the same transaction (the
offer was audited when made). Grant, revoke, offer and cancel also decide and
write under `BEGIN IMMEDIATE`, so a concurrent accept cannot slip between the
check and the write.

### 4.3 Session lifecycle (diagram 04-session-states)

Login (password) → MFA pending (120 s, single use) → session (15 min idle,
8 h absolute) → fresh-MFA sub-state for 300 s after login or reauth → logout,
expiry, 5 failed reauths on that session, or an account lock caused by TOTP
guessing. A lock caused by wrong passwords only blocks new logins.

### 4.4 Ingest pipeline (diagram 05-ingest-pipeline, 06-seq-ingest)

TLS handshake (timeout) → certificate fingerprint → policy identity with the
`publish` action (403) → rate limit per fingerprint (429) → Content-Length and
size cap (411/400/413) → JSON decode, read `asset_id` only (400) → the
certificate's bound asset must equal the body's asset (403, audited
`wrong_asset` under the caller's own asset, before the rest of the body is
looked at) → exact shape, `0 ≤ seq ≤ 2^53`, finite numbers (400) → signal
catalog (400) → time window (400) → PDP INGEST (asset registered, 403) →
`BEGIN IMMEDIATE`: seq > last (409) → `epoch_at(capture_ts)` → seal with AAD →
seq advance and samples commit together.

### 4.5 Sequences (diagram 06-*)

Login + TOTP; allowed and denied reads (outsider, dealer, wrong signal,
cross-asset); transfer offer/accept and old-owner denial.

## 5. Key decisions

| Decision | Alternatives | Reason |
|---|---|---|
| FastAPI for humans, stdlib for mTLS ingest | All FastAPI; all stdlib | ASGI servers do not expose the client cert; FastAPI reduces hand-written auth plumbing |
| HTTPS (not MQTT) gateway → server | MQTT broker | A broker is another trust boundary; the Ziv chain went through one |
| Epoch on every grant and sample | Delete grants only | Two independent guards; TLC showed the single guard fails when removed |
| SQLCipher + per-row AEAD | One or the other | File-level confidentiality plus row binding against SQL-level moves (D3) |
| Gateway on daily-server reading over SSH | Gateway on the lab boards | The boards are other students'; nothing may be installed |
| Opaque hashed sessions, authority from the PDP at request time | JWT with roles | Revocation is immediate; no authority cached in tokens |

## 6. Interfaces

- Reader/owner API: [`docs/interfaces/api-contract.md`](../interfaces/api-contract.md), OpenAPI snapshot `tests/fixtures/openapi.json`.
- Ingest: `POST /v1/ingest {asset_id, seq, samples:[{signal, ts, value}]}` → 201 / 400 / 403 / 409 / 413 / 429; `GET /health` with the `health` action.
- Deployment: `deploy/README.md`, units in `deploy/systemd/`.

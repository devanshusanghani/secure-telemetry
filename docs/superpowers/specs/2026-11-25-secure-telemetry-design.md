# Secure Telemetry — Design

**Course:** SYSE 549 · **Team:** CANopy Security (Daniel Way, Dev Sanghani). Daniel unavailable from 2026-11-26; Dev + AI build everything from his commit `b4a1617`
**Due:** Mon 2026-11-30 17:15 MT (target submission 15:00) · **Status:** approved with changes by Dev (rev 3, 2026-11-26)
**Supersedes:** nothing; refines the WBS in `README.md` and incorporates the
`AI Documents/fable.json` plan review.

---

## 1. Intent and why

Build and deploy a telemetry system on `daily-server.research.colostate.edu`
in which J1939 data from a vehicle reaches **only** the stakeholders the
current owner has authorized, at the granularity the owner chose, over
encrypted and authenticated channels. Ownership of the asset can be transferred,
and the transfer cleanly cuts off everyone who had access under the old owner.

The design is a direct answer to two real failures:

| Source | What went wrong | Our rule |
|---|---|---|
| Kia dealer portal (Curry et al., 2024) | Any self-registered account got a dealer session; dealer APIs checked "logged in" but not role or entitlement; a VIN + email was enough to demote the owner and take over, with no MFA and no notification. | **Authentication never implies authorization.** Every request is checked against *who × role × asset × action × signal × ownership epoch*. Roles come only from provisioning or an owner grant. Ownership changes need the current owner **and** the named buyer, each with fresh MFA, and are audited. |
| Ziv & Alfasi, escar USA 2025 | Default passwords, open debug ports, one hardcoded MQTT credential shared across the fleet, any subscriber saw all vehicles' data, weak challenge-response. | **One credential per asset**, never in code or the repo; publishers are write-only; readers are scoped per signal; the collector never transmits on CAN; network zones separated; TLS 1.3 with mutual authentication for machines. |

Primary audience for the result: the instructor's live demo, conformance
probe, and code review (30 of 50 points are scored against the running,
deployed system), and peers the team will explain the logic to — hence
SysML v2 diagrams for every piece of logic.

## 2. Goals, non-goals, anti-goals

**Goals (must ship)**
1. HTTPS everywhere outside the asset: TLS 1.3 only; mutual TLS for the
   gateway→server machine channel; server-authenticated TLS + MFA for humans.
2. Least-privilege access control for **Owner, Service (maintenance),
   Manufacturer, Dealer**, plus machine/admin roles — deny by default.
3. Ownership enrollment and transfer with atomic revocation of the previous
   owner's and recipients' access.
4. Encrypted at rest: SQLCipher for the whole server DB plus per-sample AEAD.
5. Real J1939 data: live from the daily-server CAN interface via SocketCAN,
   or replayed from `CAN_Data/S01_bb` through the *same* code path.
6. Evidence: pytest unit / integration / regression / end-to-end / conformance
   tiers; TLA+ models checked by TLC (with an attacker); labeled sequence
   diagrams generated from captured traffic; SysML v2 model + diagrams;
   requirements traced to tests (RTM/VCRM).
7. A structured repo that AI agents can work in safely: `AGENTS.md`, a
   project skill, a project memory/decision log, and AI-readable docs.

**Non-goals (written up as assumptions / future requirements)**
Command and control of the vehicle; a dealer portal; legal title
adjudication; radio links; HSM / secure boot; certificate revocation lists;
key rotation automation; GUI.

**Anti-goals (fail even if it "works")**
- Any path where a valid login or valid certificate alone yields data
  (the Kia failure).
- Any secret, private key, TOTP seed, storage key, or raw study data in git,
  logs, or the submitted archive (code review scores this as zero).
- A demo that only shows the happy path.
- Error messages that leak internals (stack traces, SQL, key paths).
- Disabling TLS (or exporting TLS key logs) to make a capture readable.

## 3. Constraints and facts established

- **Deadline:** 5 working days, including Thanksgiving (Thu 26).
- **Lab topology (from `ssh-server-scripts/`):** `daily-server` (private
  address, reached over CSU VPN; Dev is an admin there) is the jump host for the
  `192.168.1.0/26` device subnet. Two BeagleBone Blacks with CAN capes sit on
  that subnet, each wired to a real brake ECU:
  **bbb_48 @ 192.168.1.48 (Dev, WABCO ABS)** and
  **beacon_47 @ 192.168.1.47 (Daniel, Bendix brakes)**. Operators reach them by
  `ProxyJump daily-server` or the SOCKS/port-forward tunnel in
  `2-Subnet-Tunnel.bat`.
  ⇒ **Each BeagleBone is a deployable asset running the gateway; daily-server
  runs the telemetry server.** Gateway→server traffic crosses a real network
  segment, so it can be captured on daily-server. Two physical assets make
  cross-asset denial tests real rather than simulated.
- **daily-server inventory (2026-11-26):** Ubuntu 22.04.5, **Python 3.10.12**
  (code must stay 3.10-compatible), `tcpdump` installed, Dev has sudo. Existing
  listeners are loopback-only (8000–8011, 8291, 8765, 8787, 4007/8, 11434), plus
  DNS on 192.168.1.1. 8443 and 9443 appear free; recheck at deploy.
- **Live CAN assets (decided by Dev, 2026-11-26):** the devices with good
  data right now, all 250 kbps, all reached from daily-server:

  | Asset ID | Device | Bus | Talkers | Character |
  |---|---|---|---|---|
  | `A-ENG-45` | beacon_4 (DG Beacon, .45) | can0 | 0x00 engine (Cummins), 0x0F retarder | Fullest engine set: EEC1/EEC2, CCVS, ET1, fluids; 0 rpm (key on, engine off); DM1 faults |
  | `A-DET-46` | beacon_46 (DG Beacon, .46) | can0 | 0x00 engine (Detroit CPC4) | Many fields carry error/N/A codes; good for showing the validity rule |
  | `A-BRK-51` | beaglebone (Debian, .51) | **can1** | 0x0B Bendix brakes | EBC1/EBC2, high-resolution wheel speed FE6E; DM1 |
  | `A-S01` | S01_bb replay | can0/can1 | engine, transmission, body, **MITM 0x27** | Recorded truck drive; spoofing demo |

  These boards belong to other students, so access is **strictly passive**:
  nothing is installed on them and nothing is transmitted on their buses. The
  team's own devices (beacon_47: ECU unpowered; bbb_48: offline) join later
  if they come up.
- **Probe and demo vantage:** the instructor connects over campus network or
  VPN, SSHes into daily-server, and jumps to the device from there. Services
  therefore need to be reachable **from the daily-server shell and the subnet**,
  not from campus. API on `127.0.0.1:9443` and `192.168.1.1:9443`; ingest on
  `192.168.1.1:8443` and `127.0.0.1:8443`.
- **Daniel's commit `b4a1617` (2026-11-26):** a deny-by-default
  `AccessPolicy` mapping client-certificate SHA-256 fingerprints to
  `read|publish|health|admin`, enforced per route, with tests, plus an
  expanded README threat model and access matrix. We build on it: it becomes
  the machine-identity registry (fingerprint → role + bound asset).
- **S01 data use: approved by Dev.** The raw 738 MB log never goes in git; a
  trimmed excerpt (selected PGNs + 0x27 attack frames, no GPS PGNs) is committed
  as a fixture.
- **Conformance probe:** not in the repo; contract unknown. We publish our own
  API contract (§6.5) and an in-repo probe that exercises it; when the
  instructor's probe arrives, adapting to it is the top-priority task.
- **CAN data verified from `S01_bb`** (candump ASCII, relative timestamps,
  ~4,906 s, buses `can0` and `can1`). `can1` is the J1939 vehicle bus
  (engine SA 0x00, transmission 0x03, brakes 0x0B, body controller 0x31).
  `can0` carries cluster traffic **including frames injected by the Phase-2
  MITM device at SA 0x27** (two approved attack windows in S01: ~220 s at
  44 min, ~37 s at 57 min). That gives us a real spoofing scenario to replay.
- **Reusable code:** `DriverID_Pipeline/pipeline/candump.py` (streaming
  reader) and `MergedDatasetCode/j1939_decode.py` (SPN table, J1939-71 "not
  available" rule, one source address per signal, 0x27 excluded). Same author;
  we vendor a trimmed copy with attribution rather than depend on that repo.
- **Existing assets kept:** `secure_telemetry/storage.py` (AES-256-GCM envelope),
  the 9 passing transport/storage tests, and the two TLA+ models.
- **Known defects to fix (with regression tests):**
  D1 TLS handshake in the accept loop stalls the whole server (reproduced);
  D2 any CA-trusted cert can read everything and reach `/admin/*`;
  D3 constant AAD lets rows be swapped/replayed/moved between assets;
  D4 `.gitignore` does not exclude keys, DBs, captures, `CAN_Data/`,
  `AI Documents/`, `Documents/`;
  D5 `TransferSessionAuthorization` is true by construction and neither model
  contains an attacker.

## 4. Approaches considered

| | Approach | Trade-off | Decision |
|---|---|---|---|
| A | Harden the standard-library `http.server` (fable plan's default) | Fewest dependencies, but the most hand-written security plumbing (handshake threading, auth middleware, input parsing) — exactly what code review scores. | Rejected |
| **B** | **FastAPI + uvicorn for the HTTP layer; keep `storage.py`; password (argon2) + TOTP (pyotp) MFA; opaque server-side sessions; one policy decision function on every route; two services (gateway, server)** | ~½ day to port transport tests; far less custom security code; per-request tracing is easy to demo; uvicorn fixes D1 by design. | **Chosen by Dev** |
| C | External IdP (Keycloak/Authelia) for MFA, app does authorization only | Most "authoritative" MFA story, but heavy install on a shared research server in a holiday week; a live-demo single point of failure. | Rejected |

Also decided: HTTPS (not MQTT) from gateway to server — a broker is a second
trust boundary to secure and explain (the Ziv chain went through one).

## 5. Architecture

### 5.1 Components and trust boundaries

```
 TB0: asset = BeagleBone + brake ECU      TB1: daily-server host                   TB2: Internet/campus
┌──────────────────────────────┐   mTLS   ┌──────────────────────────────────┐ TLS ┌─────────────────────┐
│ CAN bus (can1 J1939, can0)   │  1.3     │ telemetry-server  (uid: tsrv)    │ 1.3 │ Owner / Service /   │
│   │ listen-only              │ :8443    │  ├ Ingest API  (mTLS, per-asset  │:9443│ Manufacturer /      │
│ gateway (uid: tgw)           │─────────▶│  │   client cert → asset binding)│◀────│ Dealer / Buyer      │
│  ├ CanSource: SocketCAN |    │          │  ├ Reader API  (password+TOTP →  │     │ (CLI client / curl) │
│  │   LogReplay(S01_bb)       │          │  │   session token)              │     └─────────────────────┘
│  ├ J1939 decoder + SA allow- │          │  ├ PDP: decide(subject, action,  │
│  │   list, drops SA 0x27     │          │  │   asset, signal, mode, epoch) │
│  ├ Signal filter (5 SPNs)    │          │  ├ Ownership service             │
│  └ Batcher (seq#, sign by    │          │  ├ Audit log (append-only table) │
│     mTLS identity)           │          │  └ EncryptedStore (AES-GCM, AAD) │
└──────────────────────────────┘          └──────────────────────────────────┘
        keys: /etc/secure-telemetry/gateway/*  (0600 tgw)      keys: /etc/secure-telemetry/server/* (0600 tsrv)
```

- **Gateway** (deployable asset): reads CAN, never writes to it, decodes only
  the selected signals, drops frames from non-allowlisted source addresses
  (counted and logged — a data-quality control, *not* authentication; a CAN
  source address proves nothing cryptographically), batches samples with a
  monotonic sequence number and POSTs them over mTLS with its **own**
  per-asset certificate.
- **Server**: two listeners in one process or two processes (builder's call):
  ingest (:8443, mTLS required) and reader API (:9443, server-auth TLS only).
  Both run as a dedicated Linux user with key files `0600`.
- **PKI**: a private CA generated by `deploy/pki/` scripts on the team's
  machines; CA key never on the server. Server cert SAN =
  `daily-server.research.colostate.edu`. One client cert per asset,
  SAN URI `urn:asset:<asset_id>`.
- **Live endpoint on the gateway** (stretch, §11): if built, it asks the
  server PDP over mTLS for every request and **denies if the PDP is
  unreachable** (fail-closed).

### 5.2 Signal set

**Per-asset signal catalogs.** Each asset has its own catalog; the access
matrix is written per signal class, so it applies unchanged. The engine set
below fits `A-ENG-45`, `A-DET-46` and `A-S01`; `A-BRK-51` uses brake signals
from EBC1/EBC2/FE6E. Catalogs are confirmed from a live candump at build time.
The engine set is verified in `S01_bb` (bus `can1`). Brake signals for
`A-BRK-51` (SA 0x0B): EBC1 61441 (SPN 521 brake pedal position, SPN 563 ABS
active) and FE6E 65134 high-resolution wheel speed; sensitivity class
"Operational".

| ID | SPN | PGN (name) | Source | Decode | Sensitivity |
|---|---|---|---|---|---|
| S1 | 190 Engine speed | 61444 EEC1 | 0x00 | bytes 3–4 LE × 0.125 rpm | Operational |
| S2 | 110 Coolant temp | 65262 ET1 | 0x00 | byte 0 − 40 °C | Health |
| S3 | 100 Oil pressure | 65263 EFL/P1 | 0x00 | byte 3 × 4 kPa | Health |
| S4 | 84 Wheel-based speed | 65265 CCVS1 | 0x00 | bytes 1–2 LE / 256 km/h | **Behavioral / private** |
| S5 | 96 Fuel level | 65276 DD1 | **0x31** (engine sends N/A) | byte 1 × 0.4 % | Owner-business |

Rules: J1939-71 validity (raw > 0xFA / 0xFAFF → not available, never scaled);
one source address per signal; SA 0x27 always dropped. Storage keeps decoded
samples, not raw frames ("not all CAN messages need to be harvested").

### 5.3 Roles and least privilege

Roles grant **nothing** by themselves except the owner's rights over the asset
the owner currently owns. Everything else is an explicit, scoped **grant**
created by the current owner.

| Principal | Default rights | Can be granted | Can never |
|---|---|---|---|
| **Owner** (current epoch only) | Read S1–S5 (live + stored) for the current ownership epoch; create/revoke grants; offer transfer; read the asset's audit log | — | Read data from a previous owner's epoch; act on assets they don't own |
| **Service** (maintenance) | Nothing | Read a subset (default template: S1, S2, S3), stored and/or live, time-boxed | Grant, transfer, read S4/S5 unless explicitly granted |
| **Manufacturer** | **Nothing** (Kia/README: manufacturer status grants no access) | Read a subset (template: S2, S3) | Same as Service |
| **Dealer** | **Nothing** (Kia lesson: the dealer role is not an ownership authority) | A read grant like any recipient; can be the **named buyer** in a transfer (trade-in) | Look up owners, demote or replace an owner, initiate a transfer, enroll an asset |
| **Gateway** (machine, mTLS) | Write samples for its bound asset only | — | Read anything; write for another asset |
| **Provisioning admin** | Register an asset + gateway cert; issue a one-time enrollment code | — | Read telemetry; change owner of an enrolled asset; create grants |
| **Unauthenticated / unknown** | Nothing | — | — |

A *grant* = (grantee, asset, signals ⊆ S1–S5, modes ⊆ {stored, live},
not_before, not_after, epoch). Valid only while `grant.epoch ==
asset.epoch` and now ∈ [not_before, not_after].

### 5.4 Authorization decision (single function, every route)

`decide(subject, action, asset, signal?, mode?) → Allow | Deny(reason_code)`:

1. Subject authenticated? (session valid, not expired, MFA level sufficient
   for the action; or mTLS identity for machines) — else `Deny(unauthenticated)`.
2. Action is one the subject's *principal type* may ever perform? — else
   `Deny(forbidden_action)`.
3. Asset exists and the subject is its **current owner** at `asset.epoch`, or
   holds a live grant covering (asset, signal, mode) at `asset.epoch` — else
   `Deny(no_grant)`.
4. Sensitive actions (grant, revoke, offer, accept, cancel) require MFA within
   the last 5 minutes — else `Deny(stale_mfa)`.
5. Data rows returned are filtered to `row.epoch == asset.epoch` and the
   granted signals — never the server's copy of anything wider.

Any exception or missing state → `Deny(indeterminate)` (fail closed). Deny
responses are uniform (`403 {"error":"forbidden"}`; `404` is not used to hide
existence because asset IDs are not secret — builder may revisit); the reason
code goes to the audit log, not the client.

### 5.5 Ownership lifecycle

States: `Registered → Owned(epoch=n) ⇄ TransferPending(n) → Owned(n+1)`.

1. **Register** (admin): asset + gateway cert; one-time enrollment code
   (≥128-bit random, stored hashed, expires 24 h).
2. **Enroll** (claimant, fresh MFA, presents code): code consumed; owner set;
   epoch = 1.
3. **Offer** (current owner, fresh MFA, names buyer account): one pending offer
   per asset (DB unique constraint); expires 24 h; bound to the current epoch.
4. **Cancel** (owner) or **Expire**.
5. **Accept** (the named buyer only, fresh MFA, offer epoch == asset epoch,
   not expired) — **one transaction**: owner := buyer; epoch += 1; delete all
   grants for the asset; mark offer used; audit both parties.
6. After accept: previous owner and all prior grantees are denied immediately
   because their authority is tied to the old epoch; the buyer sees only data
   stamped with the new epoch. Samples are stamped with the epoch in force at
   **capture time**, so late-arriving pre-transfer data is never shown to the
   buyer.

Competing offers, replayed accepts, accept by the wrong account, accept after
cancel, and accept with a stale MFA are all denied and are explicit test cases
and TLA+ attacker actions.

### 5.6 Transport security

- TLS **1.3 only** on all listeners (RFC 8446); certificate verification on
  every client; no plaintext listener; HSTS not applicable (non-browser).
- **Server split (from a spike on 2026-11-26):** neither uvicorn 0.54 nor
  hypercorn 0.18 passes the client certificate through to the ASGI app, so
  FastAPI cannot bind an mTLS identity to an asset. Therefore:
  - **Ingest** stays on the standard-library server, hardened: handshake moved
    off the accept loop with a timeout (fixes D1), and Daniel's fingerprint
    policy extended to bind fingerprint → asset.
  - **Reader / owner API** runs on FastAPI under uvicorn with server-auth
    TLS 1.3, set by tightening the `SSLContext` uvicorn builds.
  - They are two processes that share the SQLCipher database through one
    storage module.
- Ingest: `CERT_REQUIRED`; the asset ID is taken from the client certificate
  SAN, never from the request body; body asset ID must match or `403`.
- Replay protection on ingest: per-asset monotonically increasing batch
  sequence number; ≤ last seen → `409`, logged.
- Timeouts: handshake and request timeouts configured (fixes D1); body size cap.
- **Storage, two layers (decided by Dev 2026-11-26):**
  1. **SQLCipher 4** (`sqlcipher3-binary`; verified locally that the file header
     and contents are ciphertext and a wrong key is refused). It encrypts every
     page of the server database, including users, password hashes, TOTP
     seeds, sessions, grants, ownership and audit tables, plus the WAL.
     `temp_store=MEMORY`; backups only via the backup API into another SQLCipher
     database; key `K_db` comes from its own `0600` file. Its library logs on a
     wrong key are checked to contain no key material.
  2. **Per-sample AES-256-GCM** (existing envelope) with **AAD =
     asset_id ‖ epoch ‖ signal ‖ seq ‖ capture_ts** under a separate key `K_row`
     (fixes D3). SQLCipher stops offline reading and tampering of the file;
     the AAD binding stops a row being moved to another asset or epoch through
     the application or SQL layer.
  `K_db`, `K_row` and the TLS private key are three distinct files; startup
  refuses if any two are the same path (extends the existing check).
- **Gateway buffering:** memory only, bounded (e.g. 10 k samples, oldest
  dropped and counted). Nothing is persisted on the BeagleBone, so there is no
  at-rest copy there. Data lost on power-off is accepted and stated.

### 5.7 Authentication (humans)

Password (argon2id via `argon2-cffi`) + TOTP (RFC 6238, `pyotp`, ±1 step,
replay of the same code rejected) → opaque 256-bit session token, stored
**hashed**, 15 min idle / 8 h absolute, bound to the user only (authority comes
from the PDP at request time, so revocation is immediate). Login failures are
rate-limited per account. This targets NIST SP 800-63B AAL2; IAL2 proofing is
assumed from the prior assignment and the demo accounts are labeled simulated.
Accounts are created by the provisioning script; there is **no
self-registration endpoint** (Kia).

### 5.8 Builder-check decisions (Claude's calls, correctable)

- **Live data path:** one gateway pipeline with two frame sources, plus
  replay:
  1. `SshCandumpSource` (all live assets): one gateway process per asset runs on
     daily-server as user `tgw`. It reads `candump -L <if>` from the device
     over SSH with a **dedicated per-asset key restricted in the device's
     `authorized_keys`** (`command="candump -L can0",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding`).
     That key can only read the bus: least privilege, and the opposite of the
     Ziv fleet-wide credential. The frames cross the subnet inside SSH; the
     trusted gateway mediating the CAN interface (README) is on daily-server.
  2. `LogReplaySource`: S01_bb, wall-clock rebased, with a speed factor.
  3. `SocketCanSource`: kept for a device we control (bbb_48) if it returns.

  If a live device goes quiet during the demo, its gateway reports
  "no frames" and the demo switches to `A-S01`.
- **Gateway → server link:** loopback on daily-server for live assets
  (separation by Linux user, key files and listeners; captured with
  `tcpdump -i lo`). A replay gateway can also run on the laptop through the SSH
  tunnel for a capture over a real interface. Stated honestly in the threat
  model.
- **Gateway runtime constraints:** minimal dependencies (stdlib `ssl` +
  `python-can`, no web framework) so it can run on a BeagleBone without PyPI
  access; wheels staged through daily-server if needed.
- **Batch authenticity:** comes from the mTLS channel only. There is no
  application-level signature per batch (a stated weakness: no
  non-repudiation of stored samples).
- **Live vs stored on the server:** `mode=live` authorizes
  `GET /v1/assets/{id}/latest`, the newest value per granted signal, if it is
  no older than 10 s. `mode=stored` authorizes the history query. The gateway's
  own live endpoint stays a stretch goal.
- **Epoch stamping time:** the gateway reports wall-clock `capture_ts`. The
  server accepts it only within [receipt − 5 min, receipt + 30 s], otherwise
  `400`. The server assigns the epoch whose ownership interval contains
  `capture_ts`. LogReplay rebases S01's relative timestamps to wall-clock at
  replay start. The TLA+ model treats a late sample as an ingest action
  carrying an older epoch.

## 6. Interfaces

### 6.1 Ingest (gateway → server, :8443, mTLS)
`POST /v1/ingest` `{asset_id, seq, samples:[{signal, ts, value}]}` → 201 | 400 | 403 | 409 | 413.

### 6.2 Auth (:9443)
`POST /v1/auth/login {username,password}` → `{mfa_token}`;
`POST /v1/auth/mfa {mfa_token,totp}` → `{session}`;
`POST /v1/auth/reauth {totp}` (refresh MFA timestamp); `POST /v1/auth/logout`.

### 6.3 Data
`GET /v1/assets/{id}/telemetry?signal=&from=&to=` (stored) and `GET /v1/assets/{id}/latest` (live) → samples filtered by PDP.

### 6.4 Grants and ownership
`POST/GET/DELETE /v1/assets/{id}/grants` (owner);
`POST /v1/assets/{id}/transfers` (owner) · `POST /v1/transfers/{tid}/accept` (named buyer) ·
`POST /v1/transfers/{tid}/cancel` (owner) · `POST /v1/assets/{id}/enroll` (claimant + code) ·
`GET /v1/assets/{id}/audit` (owner).

### 6.5 Contract and probe
`docs/interfaces/api-contract.md` (+ FastAPI's OpenAPI JSON) is the contract;
`tests/conformance/` is our probe of it, runnable against any base URL. When
the instructor's probe arrives, it replaces or extends ours.

## 7. Verification and validation

| Tier | What | Where |
|---|---|---|
| Unit | PDP decision table (exhaustive over roles × actions × signals × epochs), J1939 decode + validity rule + SA filter, envelope/AAD, TOTP replay, session expiry | `tests/unit/` |
| Property / model-based | `hypothesis` generates random operation sequences (enroll, grant, revoke, offer, cancel, accept, read, attacker actions) and checks the same invariants as the TLA+ models after every step | `tests/unit/test_policy_properties.py` |
| Integration | Real uvicorn with TLS 1.3 in-process; mTLS ingest; login+MFA; reads allowed/denied; transfer race | `tests/integration/` |
| Regression | One test per defect D1–D5 and per TLC counterexample, named `test_reg_<id>` | `tests/regression/` |
| End-to-end | Against the deployed daily-server (env-gated `ST_BASE_URL`), incl. LogReplay of the S01 MITM window showing SA 0x27 frames dropped | `tests/e2e/` |
| Conformance | Our probe (§6.5); later the instructor's | `tests/conformance/` |
| Formal | TLC: `TelemetryPolicy.tla` with attacker actions (self-register, dealer escalation, replayed accept, competing offer, stale session, cross-asset read); TLAPS proof of `OwnerUnique ∧ NoStaleAuthority` (bonus, stretch) | `models/` |
| Security | `bandit`, `pip-audit`, `gitleaks` (or `detect-secrets`) in `make check`; `.gitignore` + pre-commit hook | `tools/` |
| Traffic evidence | Captures on the server (or the laptop over VPN) → script → labeled PlantUML/Mermaid sequence diagrams tied to test IDs and redacted request-ID logs | `evidence/` |

#### 7.1 Test strategy mapped to the "testing in production" chart (Dev's reference)

Every technique on the chart gets a place, a lean variant, or a stated N/A,
so the coverage is explicit rather than implied. **P1** = must ship;
**P2** = if time allows.

| Phase | Technique | Our use | Pri |
|---|---|---|---|
| Pre-prod | Unit / functional / component | PDP, decoder, envelope, TOTP; FastAPI TestClient per route; gateway and server as separate components | P1 |
| | Fuzz | `hypothesis` on the candump line parser, ingest JSON, policy JSON loader, `decide()` inputs | P1 |
| | Property-based | Random operation sequences vs the TLA+ invariants (§7) | P1 |
| | Formal verification | TLC models with an attacker; TLAPS proof of the ownership invariant | P1 / P2 |
| | Static analysis, lint | `ruff`, `mypy` (strict on policy/auth/ownership), `bandit`, `pip-audit`, secret scan | P1 |
| | Mutation | `mutmut` on `policy` + `ownership` only, time-boxed; shows that auth bugs get caught | P2 |
| | Coverage | Gates in §7 | P1 |
| | Benchmark / performance | `decide()` latency; ingest throughput ≥ 10× the CAN signal rate; argon2 cost ≤ 0.5 s | P2 |
| | Contract | OpenAPI schema snapshot + our conformance probe | P1 |
| | Acceptance | Stakeholder demo scenarios as named tests (validation, not just verification) | P1 |
| | Regression / smoke | `test_reg_*` per defect; post-deploy smoke = health + one allow + one deny | P1 |
| | Usability, UI/UX | No GUI. CLI messages reviewed for honesty and clarity; otherwise N/A | — |
| | Penetration | Scripted attacker suite: Kia escalation, self-registration, cross-asset, replay, wrong-buyer accept, TLS 1.2 downgrade (`openssl s_client`), port scan of the deployed host | P1 |
| | Threat modeling | STRIDE per trust boundary, in `docs/security/` | P1 |
| Deploy | Integration | On daily-server against the deployed services | P1 |
| | Tap compare | Gateway-decoded values vs the DriverID reference decoder on the same frames | P1 |
| | Load / soak | Replay S01 at 10× (load); full 82-min replay unattended (soak) | P2 |
| | Shadowing | Replay gateway alongside the live gateway on a second asset ID | P2 |
| | Config tests | Startup refuses: shared key paths, TLS < 1.3, missing or invalid policy, world-readable key files | P1 |
| Release | Canarying | Single deployment: stage on alternate ports, smoke-test, then switch | P2 |
| | Monitoring, exception tracking | `/health`; structured JSON logs with request ID; counters (denials, dropped-SA frames); no stack traces to clients | P1 |
| | Traffic shaping | Login and ingest rate limits | P1 |
| | Feature flagging | Config switches for stretch features (gateway live endpoint) | P2 |
| Post-release | Logs/events, auditing | Append-only audit table; owner can read it; archive secret scan | P1 |
| | Tracing | Request IDs correlated with packet captures → sequence diagrams | P1 |
| | Chaos | Kill the server mid-ingest (gateway buffers and resumes); PDP state unavailable → deny; expired cert; TOTP clock skew | P1 |
| | Dynamic exploration | One time-boxed manual pentest session against the deployment, findings logged | P2 |
| | Profiling | Only if a benchmark misses | P2 |
| | Teeing, A/B, RUM, on-call | N/A for a single-tenant prototype; a demo runbook replaces on-call | — |

Pytest markers: `unit`, `integration`, `regression`, `e2e`, `conformance`, `acceptance`, `fuzz`, `pentest`, `chaos`.
Coverage gate: ≥ 90 % lines on `policy`, `auth`, `ownership`; ≥ 80 % overall.

Traceability: stakeholder needs → system requirements (EARS "shall"
statements) → design elements → verification method + test ID, kept in
`docs/requirements/` (SRS) and `docs/vv/rtm.md` (RTM/VCRM), and mirrored in
SysML v2 `satisfy`/`verify` relationships.

## 8. SSDLC (NIST SSDF SP 800-218 mapping)

| SSDF group | Our practice |
|---|---|
| PO – Prepare the organization | `AGENTS.md` rules, `CONSTRAINTS` (no secrets, deny by default, TLS 1.3), roles in §5.3, tooling in `make check` |
| PS – Protect the software | Keys outside the repo; `.gitignore` + secret scan pre-commit; signed tags for the submission; pinned dependencies |
| PW – Produce well-secured software | Threat model (STRIDE per trust boundary) before code; TLA+ → tests → code loop from the README; peer review swap; maintained libraries for crypto/auth |
| RV – Respond to vulnerabilities | Defects D1–D5 tracked with regression tests; `docs/security/known-weaknesses.md` stays honest |

## 9. SysML v2 model and diagrams

Source of truth: textual SysML v2 (`docs/sysml/*.sysml`). Rendered with the
SysML v2 Pilot Implementation's PlantUML visualization if it installs
(Java is present on the dev machine); fallback is hand-maintained PlantUML
in SysML v2 graphical conventions generated from the same model. Diagrams,
each with a one-paragraph narrative for presenting:

1. Context / use cases (actors: Owner, Service, Manufacturer, Dealer, Buyer, Admin, Gateway, Attacker)
2. Requirements with `satisfy` / `verify` links
3. Structure: parts and interconnection (gateway, server, PKI, stores, trust boundaries)
4. State machines: ownership lifecycle; session lifecycle; grant lifecycle
5. Actions: authorization decision (§5.4); ingest pipeline (CAN → decode → filter → batch → mTLS → store)
6. Sequences: mTLS ingest; login + TOTP; allowed read; denied reads (outsider, dealer, wrong signal, cross-asset, revoked); transfer offer/accept; post-transfer denial
7. Verification cases mapped to pytest IDs

## 10. AI-ready project structure

```
AGENTS.md                      rules for any AI agent (also read by Claude/opencode)
.agents/skills/secure-telemetry/SKILL.md   the model→test→code→trace loop, commands, gates
docs/ai/MEMORY.md              decisions log + open questions + current state (append-only, dated)
docs/ai/CONTEXT.md             one-page system summary for a cold-start agent
docs/ai/GLOSSARY.md            J1939/SPN/PGN, epoch, grant, PDP, AAL2…
docs/superpowers/specs/        this design
docs/requirements/             SRS (EARS), stakeholder needs
docs/architecture/             architecture description + figures
docs/security/                 threat model, known weaknesses, assumptions
docs/interfaces/               API contract
docs/vv/                       V&V plan, RTM/VCRM, results
docs/sysml/                    .sysml sources + rendered diagrams
models/                        TLA+ / TLAPS
src/secure_telemetry/          common/, storage/, policy/, auth/, ownership/, server/, gateway/
tests/                         unit/ integration/ regression/ e2e/ conformance/
deploy/                        pki scripts (no keys), systemd units, deploy + smoke scripts
tools/                         capture→sequence-diagram, secret scan, fixture trimmer
evidence/                      redacted captures, generated diagrams, test reports
```

Directory `README.md`s generated/kept current with the EGM bootstrap; design
and requirement docs pass an EGM review loop before submission.

## 11. Scope: build order and cut line

Build in this order; anything below the line is cut first:

1. Repo restructure + `.gitignore`/secret scan + AGENTS/skill/memory docs
2. TLS 1.3 FastAPI server (ingest + reader listeners) with D1/D3 fixed; **SQLCipher store**; port existing tests
3. PDP + roles + grants (TDD, exhaustive decision table, property tests)
4. Auth: password + TOTP + sessions + reauth
5. Gateway: CanSource (SocketCAN, LogReplay), decoder, SA filter, batcher, mTLS client
6. Ownership: enroll, offer, cancel, accept (atomic), audit
7. Deploy to daily-server (systemd or `tmux` fallback), e2e + conformance green
8. TLA+ upgrade with attacker; TLC results
9. Captures → sequence diagrams; SysML v2 diagrams; requirements + RTM; threat model
—— cut line ——
10. Gateway live endpoint with PDP callback (fail-closed demo)
11. TLAPS proof
12. Owner notification channel beyond the audit log

## 12. Resolved questions and remaining risks

Resolved 2026-11-26: database encryption (SQLCipher), S01 use (approved,
excerpt only), probe vantage (daily-server shell), server capabilities
(inventory above), devices (team devices only).

Remaining risks:
- **No powered team ECU yet.** Power the Bendix ECU on beacon_47, or get bbb_48
  back online, before the demo.
- **Probe contract unknown.**
- **Availability:** Dev has hands-on time Thu–Fri; Daniel is unavailable.
- **Python 3.10 on the server.**

**Split:** Daniel is unavailable. The AI builds every track in small,
reviewed slices. Dev reviews each slice, runs the deployment steps that need
his credentials (SSH keys, sudo), and must be able to explain every part,
since the rubric still expects two presenters. Daniel should at least
rehearse his share of the presentation.

## 13. Left to the builder

Process layout (one vs two server processes), DB schema details, exact
timeouts/limits, CLI client shape, PlantUML styling, test fixture trimming
method, Make vs `noxfile`.

## 14. Post-prototype review (assignment question)

Record after the demo: what measured results changed about grant
granularity, MFA recovery (none implemented — lost TOTP = admin re-provision),
revocation timing (immediate by epoch; cached gateway decisions would weaken
this), key management (manual), historical-data cutover, and availability
(single server, fail-closed means outage = no access).

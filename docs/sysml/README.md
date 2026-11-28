# SysML v2 model of Secure Telemetry

**Source of truth:** the textual SysML v2 files `01-context.sysml` …
`07-verification.sysml`. They use the real names from the code (actions,
reason codes, routes, signals, tables) so the model, the code and the tests
can be checked against each other.

**Tool status:** the `.sysml` files use SysML v2 textual notation, but they have
not been parsed by a SysML v2 tool (no validator is installed in this project).
Decision logic in `05-actions.sysml` is written as readable condition chains; a
tool would require it as decide/merge successions. The PlantUML views below are
what is presented, and they are checked against the code and tests.

**For presenting:** `diagrams/*.puml` draws each view in SysML-style graphics;
`rendered/*.svg` are generated (`PLANTUML_JAR=… bash tools/render_sysml.sh`).

| # | View | Diagram(s) | Code / tests it corresponds to |
| --- | --- | --- | --- |
| 1 | Context and use cases | `01-context` | actors and attacker use cases; `tests/acceptance`, `tests/pentest` |
| 2 | Requirements (EARS, satisfy/verify) | `02-requirements` | `docs/requirements/srs.md`, `docs/vv/rtm.md` |
| 3 | Structure and trust boundaries | `03-structure` | `secure_telemetry/*`, `deploy/` |
| 4 | State machines | `04-ownership-states`, `04-session-states` | `ownership.py`, `auth.py` |
| 5 | Actions | `05-authorization-decision`, `05-ingest-pipeline`, `05-accept-transfer` | `pdp.py`, `gateway/*` + `ingest_server.py`, `ownership.accept_transfer` |
| 6 | Sequences | `06-seq-ingest`, `06-seq-login`, `06-seq-read-allowed-denied`, `06-seq-transfer` | `api.py`, `ingest_server.py`; real captures in `evidence/` |
| 7 | Verification | `07-verification` | named pytest ids and TLC (`models/results.md`) |

## What to say for each diagram

1. **Context.** Five human stakeholders, one machine (the gateway) and an
   attacker. The attacker's use cases are the Kia dealer takeover, a spoofed
   CAN source (the Phase-2 MITM device at SA 0x27), ingest replay, cross-asset
   reads and TLS downgrade. Each one has a named test (`tests/pentest` for the
   takeover, cross-asset and spoofed-gateway attacks; unit/integration tests for
   SA 0x27, ingest replay and TLS downgrade), traced in `docs/vv/rtm.md`.
2. **Requirements.** Each requirement is an EARS sentence, satisfied by a
   named part and verified by a named test. The core one: *authentication
   never implies authorization* — an organisation label like "dealer" or
   "manufacturer" is not even an input to the decision.
3. **Structure.** Three trust boundaries. TB0 is the lab boards and their CAN
   buses, which we only read (forced-command SSH keys). TB1 is daily-server:
   the mTLS ingest on 8443, the API on 9443, the decision point, the encrypted
   store and the audit log, all bound to loopback. TB2 is the clients, who reach
   the API through SSH to daily-server. The CA key never touches the server.
4. **States.** An asset moves Registered → Owned(epoch 1) → TransferPending →
   Owned(epoch 2). Every grant and every stored sample carries its epoch, so
   moving to a new epoch is what cuts off the previous owner and their grantees.
   Sessions: password → 120 s MFA token → TOTP → active (15 min idle, 8 h max);
   sensitive actions need TOTP within the last 5 minutes.
5. **Actions.** The authorization decision is a fixed rule order: authenticated
   (with completed MFA) → allowed for this kind of principal → admin branch →
   asset exists → ingest branch → fresh MFA for sensitive actions → enroll /
   accept / owner-only / read. Any exception denies. The ingest pipeline drops
   SA 0x27 frames and J1939 "not available" values before anything is sent,
   then the server checks certificate→asset binding before the content.
   Accepting a transfer is one database transaction under a write lock.
6. **Sequences.** What actually crosses the wire: TLS 1.3 handshakes, the
   login + TOTP exchange, one allowed read and five denied ones with their
   status codes, and the transfer. `evidence/sequence/` holds the same flows
   drawn from real packet captures.
7. **Verification.** Each requirement group points at the tests that prove it,
   plus the TLA+ model: TLC finds no error in the real policy and finds a
   counterexample as soon as the epoch check is removed.

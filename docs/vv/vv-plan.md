# Verification and validation plan

**Verification** checks that the system meets STR-001..018 ([SRS](../requirements/srs.md)).
**Validation** checks that it meets the stakeholder needs ([needs](../requirements/stakeholder-needs.md))
through stakeholder scenarios run as acceptance tests and in the live demo.
The trace from each requirement to its tests is in [rtm.md](rtm.md).

## 1. Methods

| Method | Used for | Artifacts |
|---|---|---|
| Test | Every STR | `tests/` (pytest, markers below) |
| Analysis: model checking | Ownership and grant invariants under an attacker | `models/TelemetryPolicy.tla`, `models/results.md` |
| Analysis: mutation (planted bugs) | Showing the tests can catch a security bug | Per-task planted bugs, recorded in the build ledger (see §5) |
| Inspection | Config, deploy units, restricted SSH key, repo hygiene | `tests/unit/test_deploy_config.py`, `deploy/restricted-ssh.md`, secret scan |
| Demonstration | Deployed behaviour on daily-server | `deploy/smoke.sh`, `tests/e2e/`, `tests/conformance/`, `evidence/` |

## 2. Test tiers

| Tier (marker) | Location | Tests | Runs in the default `pytest` |
|---|---|---:|---|
| unit | `tests/unit/` | 115 functions (parameterized: 68 rows in the decision table) | yes |
| integration | `tests/integration/` | 49 | yes |
| regression | `tests/regression/` | 14 (D5 runs 5 TLC configurations) | yes (D5 needs `TLA2TOOLS` to point at `tla2tools.jar`, otherwise skipped) |
| acceptance | `tests/acceptance/` | 7 | yes |
| pentest | `tests/pentest/` | 10 | yes |
| chaos | `tests/chaos/` | 9 | yes |
| conformance | `tests/conformance/` | 1 probe | only with `ST_BASE_URL` |
| e2e | `tests/e2e/` | 1 | only with `ST_BASE_URL` |

Integration tests run real servers in-process: the stdlib mTLS ingest server
and uvicorn with TLS 1.3, with a throwaway CA from `tests/helpers/pki.py`.
Replay data comes from `tests/fixtures/s01_excerpt.log`, a 326 KB GPS-free
excerpt of S01. The raw S01 log is never committed.

## 3. Gates

`bash tools/check.sh` must be green before every commit. It runs:

1. `ruff` (rules E, F, W, I, UP, B, S, SIM) on `secure_telemetry`, `tests`, `deploy`, `tools`
2. `mypy`, strict on `pdp`, `auth`, `ownership`
3. `bandit`
4. `pip-audit` (skipped only when `ST_ALLOW_OFFLINE_AUDIT=1`, and it says so)
5. `detect-secrets` against the audited `.secrets.baseline`, matched on (file, type, hashed secret)
6. `pytest`

Every commit is also verified on the **committed** tree, not the working copy:
`git archive HEAD` into a clean directory, then pytest there. This catches files
that were edited but never committed.

## 4. Strategy mapped to the testing chart

Dev's reference chart groups techniques by phase. Each technique has a status
below: ✅ done · ⏳ needs the deployed system · ➖ not done (reason given) · N/A.

| Phase | Technique | What we did | Status |
|---|---|---|---|
| Pre-production | Unit / functional / component | PDP table, auth, ownership, DB, TLS config, J1939, pipeline, sources | ✅ |
| | Fuzz | `test_parse_line_fuzz` (hypothesis on the candump parser) | ✅ (parser only) |
| | Property-based | `test_random_histories_hold_invariants`: random enroll/grant/revoke/offer/cancel/accept/read/attack sequences checked against the TLA+ invariants | ✅ |
| | Formal verification | TLC on `TelemetryPolicy.tla`: any user may try any action; four guards (epoch, owner, buyer, asset) are switches. Good config holds (716,048 distinct states, depth 29); each of the four bug configs fails with a named violation | ✅ (bounded); TLAPS proof ➖ (cut line) |
| | Static analysis, lint | ruff, mypy strict, bandit, pip-audit, detect-secrets | ✅ |
| | Mutation | Hand-planted bugs per security task, e.g. dropping `BEGIN IMMEDIATE` and removing the epoch check; each was caught. `mutmut` was not run | ✅ manual / ➖ tool |
| | Coverage | Targets ≥ 90 % lines on `pdp`, `auth`, `ownership`; ≥ 80 % overall | ➖ not yet measured on the final tree |
| | Benchmark / performance | — | ➖ (P2, time) |
| | Contract | `tests/fixtures/openapi.json` snapshot (`test_openapi_matches_snapshot`), `docs/interfaces/api-contract.md` | ✅ |
| | Acceptance | 7 stakeholder scenarios (`test_acc_*`) | ✅ |
| | Regression / smoke | `test_reg_*` per defect; `deploy/smoke.sh` | ✅ / ⏳ smoke |
| | Usability, UI/UX | No GUI; CLI messages reviewed | N/A |
| | Penetration | 10 scripted attacks (`tests/pentest/test_attacks.py`): Kia takeover chain, self-registration, password-only read, brute force, cross-asset, replayed accept, injection/mass assignment, spoofed gateway | ✅ local / ⏳ against deployment |
| | Threat modeling | STRIDE per trust boundary: [../security/threat-model.md](../security/threat-model.md) | ✅ |
| Deploy | Integration on target | `tests/e2e/test_deployed.py` against daily-server | ⏳ |
| | Tap compare | `test_tap_compare_engine_speed` (our decoder vs the DriverID reference values) | ✅ |
| | Config tests | Startup refuses shared/world-readable/missing keys, cert/key mismatch, invalid policy, TLS < 1.3; hardened units | ✅ |
| | Load / soak, shadowing | — | ➖ (P2, time) |
| Release | Canarying, feature flags | Single deployment | N/A |
| | Monitoring | Ingest `/health` (needs the `health` action); structured logs with client port; drop counters | ✅ |
| | Traffic shaping | Login lockout, ingest token bucket, body caps | ✅ |
| Post-release | Logs, auditing | Append-only audit table, owner-readable | ✅ |
| | Tracing | `tools/pcap_to_sequence.py` turns a capture plus the access log into a labeled sequence diagram | ✅ tool / ⏳ captures |
| | Chaos | Server down → gateway buffers and drains; bounded buffer; restart keeps seq increasing; concurrent accept; crash mid-accept; exception in PDP → deny | ✅ |
| | Expired certificate, clock skew | TOTP skew ±1 accepted, ±2 rejected; expired gateway cert not yet tested | ✅ / ➖ cert |
| | Dynamic exploration | One manual session against the deployment | ⏳ |
| | Teeing, A/B, RUM, on-call | Single-tenant prototype; the demo runbook replaces on-call | N/A |

## 5. Independent review

- Fable 5.2 reviewed every commit in ten batches (second review); Important findings were fixed with a failing test first (FR2-1..14 in `rtm.md`), the rest are W21–W31.
- Fable 5.2 reviewed batch 1 (Tasks 1–6). Every finding at Important or above
  was fixed in `b5ba212`; minors were deferred and are listed in
  [../security/known-weaknesses.md](../security/known-weaknesses.md).
- A whole-branch final review on the most capable model is Task 17, followed by one fix pass.
- Planted-bug checks, the decision behind each, and its cost if wrong are kept in the
  build ledger (`.superpowers/sdd/.../progress.md`, git-ignored) and copied
  into the final report.

## 6. Remaining verification (needs Dev on the lab network)

1. Deploy per `deploy/README.md`; run `deploy/smoke.sh`.
2. `ST_BASE_URL=... pytest -m "e2e or conformance"`.
3. Live captures from beacon_4, beacon_46 and the BeagleBone (passive); confirm per-asset catalogs.
4. Record the six evidence scenarios in `evidence/README.md`.
5. Run the instructor's conformance probe when it arrives; it takes priority.

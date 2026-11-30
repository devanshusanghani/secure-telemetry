# Post-prototype review

The assignment asks what we would change after building the prototype. Part 1
is written before the demo from what building it taught us. Part 2 is filled
in after the demo from measured results.

## Part 1: what building it taught us (2026-11-27)

| Topic | What we planned | What we learned | What we would change |
|---|---|---|---|
| Server framework | FastAPI for everything | uvicorn and hypercorn do not pass the client certificate to the app, so FastAPI cannot bind an mTLS identity to an asset | Keep the split, or put ingest behind a proxy that forwards a verified identity header on a private socket |
| Revocation timing | Delete grants on transfer | Model checking showed that one guard is not enough: with the epoch check removed, a grant survives the sale (TLC counterexample at depth 9) | Keep both guards: delete grants, and tie every grant and sample to the epoch |
| Transfer atomicity | One transaction | The first race test did not actually race and passed even with the lock removed | Race tests need a forced interleaving (a slowed check) and a strict expected result |
| Property tests | Random histories | Random histories rarely reached interesting states; planted bugs survived until every history was seeded with enroll, grant and offer | Seed generators with the states that matter; check that a planted bug is caught |
| Error codes vs authorization order | Validate the body, then authorize | The pentest found a cross-asset certificate got 400, which told the attacker the request was well-formed for another asset | Authorize first, then validate |
| Live data | Run the gateway on the team boards | The team boards were offline or unpowered; the boards with data belong to other students | Passive SSH read with forced-command keys; replay through the same code path |
| Model size | 4 users, 2 signals | Did not finish in 3 minutes | Smallest configuration that still contains the attack (3 users, 1 signal); prove the general case with TLAPS later |
| Grant granularity | Per signal, per mode, time-boxed | Sufficient for the scenarios; owners will want templates ("service default") | Named templates per role |
| MFA recovery | None | Lost TOTP means admin re-provisioning, which puts trust in the admin | Recovery codes with their own audit trail |
| Key management | Manual files | Three distinct keys plus per-gateway certs are already error-prone by hand | Short-lived certs, a rotation tool, TPM-held keys |
| Historical data at transfer | Hidden from everyone | Safe, but the seller cannot export their own history | Owner export before the offer, and a retention policy |
| Availability | Fail closed | Correct for security; an outage is total | A read-only standby |

## Part 2: measured results (fill in after the demo)

| Question | Result | Change it implies |
|---|---|---|
| Did the conformance probe pass unchanged? | | |
| Ingest throughput vs the live CAN signal rate | | |
| Login latency (argon2 cost) | | |
| Any denial the evaluator expected to be an allow, or vice versa | | |
| Frames dropped from SA 0x27 during the MITM replay window | | |
| Live boards: frames seen per asset, signals with N/A values | | |
| Anything that leaked in errors or logs | | |
| What the evaluator found that our tests did not | | |

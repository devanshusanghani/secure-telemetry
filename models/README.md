# Focused policy models

| Model | Scope | Checked goals |
| --- | --- | --- |
| [AccessPolicy](AccessPolicy.tla) | Eligible users and role-specific data subsets | Only enrollees read, within their assigned roles. |
| [OwnershipTransfer](OwnershipTransfer.tla) | One transfer, scoped sessions, lost participants, expiring/replacement offers | Always-owned state, authorized transfer, abandonment safety and deadline cleanup. |
| [OwnershipTransferRefined](OwnershipTransferRefined.tla) | Competing buyers, two transfers, expiring sessions/offers | Fresh acceptance, atomic invalidation, abandonment safety and cleanup. |
| [OwnershipTransferAsync](OwnershipTransferAsync.tla) | Separate requests, authentication, commit, acknowledgment, retries, and participant knowledge | Safe/idempotent commits, bounded reads, abandonment safety and cleanup. |

## Access boundary

`RoleAssignments` maps each enrollee to roles; `RolePermissions` maps roles to
data subsets. A read is allowed by any assigned role and recorded in `readLog`.
Non-enrollees have no read transition. Authentication, role provisioning,
permission updates, sessions, endpoints, and transport are outside this model.

The access configuration has four users, three enrollees, three roles, and
three data items. Representative modeled actions, not captured traffic:

- `Read(maintenance, engineSpeed)` is allowed by `maintenanceRole`.
- `Read(outsider, engineSpeed)` is disabled: outsider is not an enrollee.
- `Read(maintenance, fuelLevel)` is disabled: no assigned role permits it.
- Manufacturer and owner roles have distinct subsets listed in
  [AccessPolicy.cfg](AccessPolicy.cfg); manufacturer cannot read engine speed.

WBS 1.4 should test each role's allowed/denied subsets and combined permissions.
Repeat authorization tests across live, device-stored, and server-stored paths
so an alternate endpoint cannot bypass policy. Endpoint count is not fixed.
Historical access scope does not model disclosure or retained downloaded copies.

## Ownership and state

Assets start with an owner at version 1, such as a dealer/manufacturer.
Customer acquisition uses ordinary transfer; there is no unowned state or
enrollment token. Human eligibility and correct initial ownership are assumed.
Manufacturer status alone does not authorize other assets.

The `device` record holds authoritative state. `recordHolder`, device-availability
toggles, and synthetic freshness-observation logs were removed. Named records
group ownership, sessions/offers, asynchronous worker state, and client state.
Tuples remain only for TLC variable vectors and `UNCHANGED` framing, not
positional protocol data. Read delivery is derived from client observations.

## Abandonment

- Current owner, successor, or authentication provider may disappear.
  Their absence never erases ownership or changes device grants.
- A pending offer expires after one logical time unit. Device cleanup clears
  pending intent and scoped authorizations, not ownership or existing grants.
  A participating owner can then issue a new offer with a distinct offer ID.
- Acceptance checks the exact offer ID and deadline at device commit.
  Late requests cannot accept an expired or replacement offer.
- In the local abstractions, an absent participant cannot perform an action.
  In the asynchronous model, a previously submitted request with a fresh
  assertion can still commit after its sender/provider disappears. Remote
  liveness is **not** an atomic device guard.
- Once acceptance commits, disappearance or acknowledgment loss never rolls
  ownership back. Retries recover the historical durable result, not new
  authority. Provider loss before issuing a proof blocks authentication;
  an already issued proof remains valid until its expiry.

`AbandonmentProgress` guarantees cleanup **once the deadline is reached**,
under weak fairness of cleanup. It does not force time to advance, a buyer to
accept, a provider to return, or packets to arrive. The finite clock bound can
leave the last offer beyond the explored time horizon. Lost-owner credential
recovery and device destruction/key loss are outside these models.

## Asynchronous boundaries

Requests, provider query/reply, device commit, acknowledgments, and offer
notifications are separate actions. Only the device record and durable
request outcome commit atomically. Messages may be lost, delayed, reordered,
or processed repeatedly; identical simultaneous copies collapse in the set
channel. `ResetWorker` discards in-flight work without discarding device state.

Each immutable request ID names its operation and offer attempt. Changed
payloads require new IDs. Authenticated transport and valid scoped assertions
are assumed; cryptography and a formal refinement proof are not modeled.

Each new bounded read is authorized by the device at processing time.
A pre-cutover result may arrive after transfer; retry returns that same read,
not a reusable grant or ongoing stream permission.

## Run

From the repository root, using a local TLA+ tools JAR:

```powershell
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\AccessPolicy.cfg models\AccessPolicy.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransfer.cfg models\OwnershipTransfer.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransferRefined.cfg models\OwnershipTransferRefined.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransferAsyncQuick.cfg models\OwnershipTransferAsync.tla
```

Run both commands from the repository root. TLC's console output is the
verification record; retain it with any generated counterexample traces when
rechecking a changed model. The checked-in `results.md` records the run
configuration and outcome.

## Model boundaries and goals

| Model | Abstract boundary | High-level checked goal |
| --- | --- | --- |
| `AccessPolicy.tla` | A fixed set of users, a subset of enrollees, role assignments, role-to-data permissions, and a read log | Only enrollees can read; every recorded read is within the data subset permitted by at least one of that enrollee's roles. |
| `OwnershipTransfer.tla` | One asset, a fixed set of enrollees, an initial owner, a named successor, operation-scoped sessions, a single-use enrollment authorization, and a finite grant set | `TransferSessionAuthorization` checks session eligibility for enrollment, transfer offer, and acceptance. Each operation requires its corresponding session; acceptance is limited to the named successor, increments ownership version, and atomically clears prior grants and sessions. A pending transfer eventually completes under the explicit weak-fairness assumptions. |

The access model deliberately uses two mappings rather than modeling ownership,
grants, or sessions. `RoleAssignments` maps each enrollee to its roles, and
`RolePermissions` maps each role to its allowed data subset. An enrollee may
read data permitted by any assigned role. `Read` is enabled only for an
enrollee and permitted data. `AccessSafety` checks all successful reads
recorded in `readLog`. Non-enrollees are included in `Users` but have no read
transition. The model does not cover authentication, role provisioning,
permission updates, sessions, endpoints, or transport.

The transfer model deliberately bounds one enrollment and one transfer.
`Enrollees` is a fixed set; it does not model account provisioning. Each
operation's session is authorized at session creation and consumed by that
operation. Session creation abstracts successful authentication, including
fresh MFA for these sensitive operations; provider/factor validation is not
modeled. The model does not cover races among multiple successors,
cancellation, disconnected endpoints, or historical data movement. TLC results
apply only to the finite sets and assumptions in the `.cfg` files.

The access configuration uses four users, three enrollees, three roles, and
three data items. The role subsets deliberately differ: maintenance can read
engine speed but not fuel level; the manufacturer can read coolant temperature
but not engine speed. The transfer configuration uses an owner, a successor,
and one initial recipient. These are bounded examples, not claims about
production cardinality.

## Representative modeled traces

These are action-level illustrations of the specifications, not captured
traffic:

- Allowed read: `Read(maintenance, engineSpeed)` succeeds because maintenance
  has `maintenanceRole`, which permits engine speed.
- Denied non-enrollee read: `Read(outsider, engineSpeed)` is disabled because
  `outsider` is not in `Enrollees`.
- Denied out-of-role read: `Read(maintenance, fuelLevel)` is disabled because
  no role assigned to maintenance permits fuel level.
- The owner and manufacturer roles have their own distinct data subsets, as
  listed in `AccessPolicy.cfg`.
- Transfer: create the initial owner's enrollment-scoped session and enroll
  using the valid token; create the owner's offer-scoped session and offer the
  transfer; create the named successor's accept-scoped session and accept.
  Acceptance changes owner/version and clears grants and sessions atomically.

## Model-to-implementation and future test mapping

| Model goal / scenario | Planned implementation surface | Future test scenario (not implemented in WBS 1.1) |
| --- | --- | --- |
| `AccessPolicy.AccessSafety`: only enrollees read, and only data allowed by an assigned role | Role assignment and read authorization policy | Allow reads from each role's permitted subset; deny non-enrollee reads and reads outside the enrollee's combined role permissions. |
| Endpoint set includes live, device-stored, and server-stored paths | Endpoint adapter/gateway policy enforcement | Repeat allow/deny cases at each available path; verify an alternate endpoint cannot bypass the same policy. |
| `OwnershipTransfer.TransferSafety`: consumed enrollment authorization and atomic invalidation | Enrollment and ownership-transfer service; session and grant/version persistence boundary | Reject reused enrollment authorization; require operation-scoped sessions; after transfer, ensure prior grants and sessions no longer authorize actions. |
| `OwnershipTransfer.TransferProgress`: named successor completes a pending transfer under fairness | Transfer acceptance handler and session creation/validation | Accept through the named successor's authorized session; deny an ineligible enrollee or missing session; exercise pending-offer completion. |

## Assumptions

- Membership in `Enrollees` is assumed; the model does not prove identity or
  model how accounts become enrolled.
- Transfer-operation session creation abstracts successful authentication and
  fresh MFA; neither is independently verified by TLC.
- Endpoint count is intentionally not fixed by the project; the access
  configuration uses a small finite representative set.
- Historical access periods are represented as grant-scope values. Data
  disclosure and copy retention are outside these state machines.

## TelemetryPolicy.tla — the attacker model for the server-side record

`TelemetryPolicy.tla` models the **server-side** ownership record that the
deployed API uses (`secure_telemetry/ownership.py`, `pdp.py`). The
`OwnershipTransfer*` models above describe the **device-held** record of the
design study (`secure_telemetry/device_ownership.py`), which is not deployed.
The two are not yet linked: nothing maps the device `version` to the server
`epoch`.

`TelemetryPolicy.tla` mirrors `secure_telemetry/pdp.py` and `ownership.py` with
two assets and three users, one of them a dealer. The attacker is any user
taking any action with any arguments: `Next` lets every user try every enroll,
grant, revoke, offer, cancel, accept and read on every asset. Invariants:
`TypeOK`, `OwnerUnique`, `ReadsAuthorized` (a grant authorizes only its own
asset and epoch), `NoStaleAuthority`, `OffersFromOwner`; action properties
`SensitiveNeedsFreshMfa` (all six sensitive actions) and
`TransferOnlyToNamedBuyer`.

Four guards are switches, and each has a broken configuration that TLC must
reject with a named violation (defect D5: the model must be able to fail):

| Config | Guard removed | Expected violation |
| --- | --- | --- |
| `TelemetryPolicy.cfg` | none | no error |
| `TelemetryPolicy_bug.cfg` | `EpochCheck` (grant epoch; accept keeps old grants) | `NoStaleAuthority` |
| `TelemetryPolicy_bug_owner.cfg` | `OwnerCheck` (anyone offers / cancels) | `OffersFromOwner` |
| `TelemetryPolicy_bug_buyer.cfg` | `BuyerCheck` (anyone accepts) | `TransferOnlyToNamedBuyer` |
| `TelemetryPolicy_bug_asset.cfg` | `AssetCheck` (grant valid on any asset) | `ReadsAuthorized` |

Results: `results.md`; trace: `traces/`; replayed against the code by
`tests/regression/test_reg_tlc_stale_grant.py`; TLC itself is run for all five
configurations by `tests/regression/test_reg_d5_model_can_fail.py` when
`TLA2TOOLS` is set.

| Model element | Implementation | Tests |
| --- | --- | --- |
| Read guard (owner, or grant with same asset, signal and epoch) | `pdp.decide` rule 9 | `test_pdp_table.py` rows `grant_old_epoch_denied`, `grant_for_asset_a_used_on_asset_b_same_epoch_denied` |
| Accept: pending offer, named buyer, same epoch, fresh MFA | `pdp._offer_names`, `ownership.accept_transfer` | `accept_*_denied` rows, `test_transfer_race.py` |
| Accept drops the asset's grants | `ownership._clear_grants` | `test_accept_atomic`, `test_reg_tlc_stale_grant` |
| Sensitive actions need fresh MFA | `pdp._mfa_fresh` | `*_stale_mfa_*` rows, property test |
| Dealer label grants nothing | no `org` input to `decide` | `test_kia_dealer_takeover_chain_fails` |
The [full asynchronous configuration](OwnershipTransferAsync.cfg) allows two
offer attempts; the [quick configuration](OwnershipTransferAsyncQuick.cfg)
allows one. Both bound simultaneous messages to one and logical time to 0..2.
Asynchronous attempts target the same fixed buyer and allow only one transfer;
the local refinement explores different successors and repeat transfers.
The refined model bounds two sessions, two offers, and versions 1..3.
Use separate `-metadir` paths when running TLC concurrently.
See [results and revision limits](results.md).

### Expected-failure reachability probes

Run each configuration against `OwnershipTransferAsync.tla`. These deliberately
negated goals should fail, demonstrating a reachable scenario—not a safety bug:

| Configuration | Expected witness |
| --- | --- |
| [LostAck](OwnershipTransferAsyncLostAck.cfg) | Committed transfer unknown to the successor. |
| [DelayedRead](OwnershipTransferAsyncDelayedRead.cfg) | Pre-authorized read first delivered after transfer. |
| [Abandonment](OwnershipTransferAsyncAbandonment.cfg) | Lost successor; expired offer replaced while the original owner remains. |
| [OwnerLost](OwnershipTransferAsyncOwnerLost.cfg) | Acceptance commits after the current owner is lost. |
| [SuccessorLost](OwnershipTransferAsyncSuccessorLost.cfg) | Acceptance commits after the successor is lost. |
| [ProviderLost](OwnershipTransferAsyncProviderLost.cfg) | Acceptance commits after the authentication provider is lost. |

## Implementation gap

[device-side Python ownership code](../secure_telemetry/device_ownership.py) and
[sequence diagrams](../documents/ownership-transfer.md) still describe the
earlier enrollment/token flow and non-expiring offers. Always-owned creation,
offer expiration/replacement IDs, asynchronous transport, and durable retry
outcomes are **not implemented there**. Existing tests prove local prototype
behavior, not conformance to this revised protocol or deployed endpoints.

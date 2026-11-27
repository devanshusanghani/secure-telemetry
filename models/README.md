# WBS 1.1: Focused policy models

These are deliberately small, independent models. They check policy goals at
the boundary rather than attempting to model a complete service or assigning a
separate property to every state transition.

## Run

Use Java and a local TLA+ tools JAR. The checked-in results below were
produced with TLC2 `2026.11.15.002146` (revision `bc1b506`):

```powershell
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\AccessPolicy.cfg models\AccessPolicy.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransfer.cfg models\OwnershipTransfer.tla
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

## TelemetryPolicy.tla — the attacker model (current, supersedes the two above)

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

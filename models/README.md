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

[Python ownership code](../secure_telemetry/ownership.py) and
[sequence diagrams](../documents/ownership-transfer.md) still describe the
earlier enrollment/token flow and non-expiring offers. Always-owned creation,
offer expiration/replacement IDs, asynchronous transport, and durable retry
outcomes are **not implemented there**. Existing tests prove local prototype
behavior, not conformance to this revised protocol or deployed endpoints.

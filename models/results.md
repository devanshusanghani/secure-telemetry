# TLC verification record

TLC2 `2026.11.15.002146` (revision `bc1b506`), Java 21.0.10, Windows x64.
Both checks used one worker and `-XX:+UseParallelGC`.

| Model/configuration | Result | States generated | Distinct states | Complete graph depth |
| --- | --- | ---: | ---: | ---: |
| `AccessPolicy.tla` / `AccessPolicy.cfg` | No error; `AccessSafety` holds | 161 | 32 | 6 |
| `OwnershipTransfer.tla` / `OwnershipTransfer.cfg` | No error; `TransferSafety`, `TransferProgress`, and `TransferSessionAuthorization` hold | 11 | 9 | 7 |

No counterexample traces were produced. See the modeled examples in
[`README.md`](./README.md); they are abstract action sequences, not captured
traffic or TLC counterexamples.

## Earlier WBS 1.6 recheck (before device-authority changes)

On November 26, 2026, the unchanged ownership baseline and new refinement were
exhaustively checked with the same TLC revision and Java version above, one
worker, through the TLA+ checking tool. Both completed with exit code 0 and
no counterexamples.

| Model/configuration | Result | States generated | Distinct states | Complete graph depth |
| --- | --- | ---: | ---: | ---: |
| `OwnershipTransfer.tla` / `OwnershipTransfer.cfg` | `TransferSafety`, `TransferProgress`, and `TransferSessionAuthorization` hold | 11 | 9 | 7 |
| `OwnershipTransferRefined.tla` / `OwnershipTransferRefined.cfg` | `TransferSafety` and `AtomicInvalidation` hold | 730 | 346 | 13 |

The refined configuration has three enrollees, logical clock 0 through 2,
enrollment-token expiry at 1, ownership versions 0 through 3, and two distinct
authorization IDs. It checks competing successor choices, outstanding
sessions, and two successive transfers. Expired sessions are garbage-collected
on clock advancement. No unconditional progress property is claimed for
expiring credentials and voluntary human acceptance.

These results are finite model checks, not a formal refinement proof or proof
of provider MFA, encryption, database failure recovery, network-partition
behavior, or historical-data confidentiality. The WBS 1.6 implementation
checks those applicable local boundaries separately: 36 ownership tests plus
12 existing transport/storage tests passed together (48 total), with Python
syntax compilation passing. The tests use explicitly simulated MFA and local
SQLite, not deployed endpoint traces.

## Earlier device-authority checks (with enrollment)

On November 26, 2026, both ownership models were updated to make the owned
device the sole durable record holder. Exhaustive TLC checks completed with
exit code 0 and no counterexamples, using the same tool revision/Java and
one worker.

| Model/configuration | Checked properties | States generated | Distinct states | Depth |
| --- | --- | ---: | ---: | ---: |
| `OwnershipTransfer.tla` / `OwnershipTransfer.cfg` | `TransferSafety`, `TransferSessionAuthorization`, `DeviceAuthoritySafety`, availability-conditional `TransferProgress` | 63 | 36 | 10 |
| `OwnershipTransferRefined.tla` / `OwnershipTransferRefined.cfg` | `TransferSafety`, `AtomicInvalidation`, `DeviceAuthoritySafety` | 11060 | 5076 | 19 |

`DeviceOffline`/`DeviceOnline` preserve the device record. Ownership operations
and current-version observations cannot run offline; enrolled ownership never
returns to `NoOwner`. The baseline's progress property now requires eventual
sustained availability; permanent outages do not violate safety or imply
eventual acceptance. The refined clock may advance offline and expire
authorization without erasing ownership.

The implementation passed 59 tests: 11 device-composition/outage tests,
36 ownership tests, and 12 transport/storage regressions. Syntax compilation
passed. These use simulated availability/MFA and local durable storage, not
lab deployment or a implemented remote protocol. Durable-record survival,
physical device identity, key protection, clock trust, and recovery remain
deployment assumptions. Earlier results above apply to the earlier revisions.

## Earlier asynchronous protocol checks (with enrollment)

`OwnershipTransferAsync.tla` / `OwnershipTransferAsync.cfg` completed
exhaustive TLC checking on November 26, 2026, with the same TLC/Java version
and one worker. `OwnershipSafety`, `ProtocolSafety`, `AtomicDeviceCommit`,
and `Idempotency` hold: **67,326,324 generated states, 11,978,051 distinct
states, depth 118**, exit code 0, no safety counterexamples.

Bounds: one device, owner, successor, and reader; four immutable request IDs;
logical clock 0 through 1; two simultaneous messages. Local commits remain
atomic; requests, provider verification, acknowledgments, and participant
observations do not. Arbitrary loss, delay, reordered delivery, repeated
request IDs, provider revocation, and crash/restart are permitted. Liveness,
cryptography, unbounded queues, and Python protocol implementation are not proved.

Separate reachability probes used one simultaneous message:

| Probe | Expected result | Meaning |
| --- | --- | --- |
| `NoUnknownCommittedTransfer` invariant | Violated, exit 12 | Device commits acceptance then crashes before acknowledgment; buyer has no success observation. |
| `NoPostTransferReadDelivery` action property | Violated, exit 13 | Reader's first delivery occurs at epoch 2 for a bounded read authorized at epoch 1. |

These are deliberately negated reachability goals, not failed safety checks.
The checked-in witness configurations reproduce these paths; ordinary safety
configuration does not include them. The initial single-message safety check
also passed (486,069 generated, 125,233 distinct states, depth 79).

## Earlier always-owned model checks (before abandonment)

On November 26, 2026, all ownership models were changed to start with a
dealer owner at version/epoch 1. Enrollment actions, tokens, and `NoOwner`
were removed. Customer acquisition uses normal transfer. The same TLC/Java
revision and one worker completed exhaustive checks with no safety errors:

| Model/configuration | Generated states | Distinct states | Depth |
| --- | ---: | ---: | ---: |
| `OwnershipTransfer.tla` / `OwnershipTransfer.cfg` | 57 | 32 | 8 |
| `OwnershipTransferRefined.tla` / `OwnershipTransferRefined.cfg` | 11012 | 5052 | 17 |
| `OwnershipTransferAsync.tla` / `OwnershipTransferAsync.cfg` | 8318505 | 1471208 | 89 |

All configured safety/action properties hold; baseline progress remains
conditional on eventual sustained availability and fairness. Every initial
and reachable device state has one eligible owner. Ownership initialization
is trusted; these checks do not establish the real-world initial owner's title.
The refined model still checks session expiry, competing offers, and two
transfers; the asynchronous model retains loss/reordering, crashes, retries,
and delayed read delivery.

Both reachability probes still produce their expected witnesses:
`NoUnknownCommittedTransfer` fails with exit 12; `NoPostTransferReadDelivery`
fails with exit 13. These are not safety failures. Python and sequence
diagrams were deliberately left unchanged; their enrollment flow does not
match the current always-owned initialization. Earlier results above describe
earlier model revisions, not the current files.

## Current record-map and abandonment checks

Constant-valued `recordHolder`, availability toggles, and synthetic authority
checks were removed. Named device/participant/worker records now represent
the protocol. Read delivery is derived rather than separately stored.
Pending offers expire; distinct attempt IDs prevent stale acceptance of a
replacement offer. Owner, successor, and authentication-provider loss are
modeled independently of ownership.

Completed TLC checks on November 26, 2026, using the revision/Java above:

| Configuration | Generated states | Distinct states | Depth | Result |
| --- | ---: | ---: | ---: | --- |
| `OwnershipTransfer.cfg` | 649 | 272 | 13 | All configured safety/progress properties pass. |
| `OwnershipTransferRefined.cfg` | 19409 | 6640 | 15 | All configured safety/progress properties pass. |
| `OwnershipTransferAsync.cfg`, final model/properties | 16319029 | 3716288 | 85 | All configured properties pass. |
| `OwnershipTransferAsyncQuick.cfg`, final model/properties | 818949 | 178464 | 53 | All configured properties pass. |

The final full two-offer and quick one-offer checks completed with exit 0,
including explicit offer-ID checking in `AbandonmentSafety` and grouping of
its participant-loss implication. An earlier interrupted full rerun was
stopped and replaced by the completed full check above.

All six reachability probes produced expected failures: lost-ack and
abandoned-offer replacement invariant probes exit 12; delayed-read and
owner/successor/provider loss-at-commit action probes exit 13. The latter
check the loss **before acceptance commit**, not just disappearance afterward.
The replacement witness includes buyer loss, first-offer expiry, and a second
offer while ownership remains with the dealer.

`AbandonmentProgress` is conditional on reaching the deadline and fair cleanup,
not unconditional transfer completion. The full model bounds two attempts,
one simultaneous message, and clock 0..2; the quick model bounds one attempt.
Python/diagrams remain unchanged and do not implement these revised rules.

Commands from the repository root (replace the JAR path with the local
TLA+ tools JAR location):

```powershell
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\AccessPolicy.cfg models\AccessPolicy.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransfer.cfg models\OwnershipTransfer.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransferRefined.cfg models\OwnershipTransferRefined.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransferAsync.cfg models\OwnershipTransferAsync.tla
java -XX:+UseParallelGC -cp C:\path\to\tla2tools.jar tlc2.TLC -workers 1 -config models\OwnershipTransferAsyncQuick.cfg models\OwnershipTransferAsync.tla
```

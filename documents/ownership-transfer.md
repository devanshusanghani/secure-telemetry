# WBS 1.6: Ownership transfer

This document covers transfer from an **already enrolled current owner** to an
**eligible successor**. Initial asset registration and owner enrollment are
preconditions, not part of this flow. The models start with an owner; the Python
prototype still has a separate enrollment bootstrap.

The owned device retains the authoritative record. The current owner creates
an offer; only its named successor can accept. Real MFA, grant policy, and
public endpoint wiring remain WBS 1.4/1.5/1.7 work. Existing telemetry routes
are unchanged.

## Message sequences

- [Successful transfer](#successful-transfer) (Mermaid sequence diagram;
  standalone [presentation source](ownership-happy.mmd)).
- [Failure scenarios](ownership-failures.svg) ([Graphviz source](ownership-failures.dot)).

Read top to bottom: solid arrows are calls; dashed arrows are returns or
out-of-band delivery. These are role-level sequences, not captured traffic.
The authentication authority is a separate logical service that can be
unavailable independently; its physical deployment location is unspecified.
It verifies identity/MFA but does not hold ownership records. Only the owned
device holds and updates authoritative ownership. MFA checks are condensed;
the Python service now receives an `AuthenticationAuthority` dependency.
Verification and successor-eligibility lookups happen before acquiring the
device database transaction; verified identity and freshness are rechecked
against the operation/session inside it. This is a service boundary, not a
deployed network client: the interface is synchronous, its physical location
is unspecified, and no authentication transport is implemented.

## Successful transfer

```mermaid
sequenceDiagram
    participant O as Enrolled current owner
    participant B as Eligible successor
    participant D as Owned device
    participant A as Authentication authority
    participant R as Device-held ownership record

    O->>D: CreateSession(offer, credential)
    D->>A: Verify owner + fresh MFA
    A-->>D: Verified identity/scope
    O->>D: Offer(successor, session)
    D->>A: Check successor eligibility
    A-->>D: Eligible
    D->>R: Persist pending offer
    R-->>D: Offer recorded, ownership and grants unchanged
    O-->>B: Offer details delivered out of band
    B->>D: CreateSession(accept, credential)
    D->>A: Verify successor + fresh MFA
    A-->>D: Verified identity/scope
    B->>D: Accept(session, credential)
    D->>R: Atomic owner/version update, clearing grants, offer, and sessions
    R-->>D: Commit
    D-->>B: Transfer succeeded

    Note over A: Separate logical service. Deployment location unspecified.<br/>Verifies identity/MFA, but holds no ownership records.
    Note over D,R: Only the owned device's durable record is authoritative.
```

1. The current owner requests a fresh, offer-scoped session and names an
   eligible successor. The device records one pending offer; ownership and
   grants do not change.
2. The successor learns of the offer out of band, then obtains a fresh,
   acceptance-scoped session.
3. The named successor accepts. The device commits the new owner and increments
   the ownership version atomically, clearing the pending offer, existing
   grants, and operation sessions.
4. The successor must explicitly authorize recipients again. Ownership does
   not automatically transfer historical data access.

See the repeat-transfer test in [ownership tests](../tests/test_ownership.py).

## Failure paths

| Failure | Result |
| --- | --- |
| Requester is not the current owner or named successor; session is missing, expired, replayed, or wrong-scope | Deny without committed ownership change. |
| MFA is missing, invalid, stale, or authentication is unavailable | Fail closed; obtain valid fresh authentication. |
| Another offer is already pending | Reject the competing offer; current owner and grants remain unchanged. |
| Device record write or commit fails | Roll back; old owner and grants remain authoritative. |
| Device is unavailable or its record/key is invalid | Return an explicit unavailable/integrity error; do not use a stale copy or recreate authority. |
| An asynchronous response or acknowledgment is lost | The model allows retry/recovery of the recorded outcome; remote knowledge can lag device commit. |

[Tests](../tests/test_ownership.py) cover replay, concurrency, rollback,
restart, integrity, and stale/disconnected authority. The [TLA+ models](../models/README.md)
cover always-owned initialization, competing successors, repeat transfers,
participant loss, and expiring offers. **Offer expiry/replacement and the
asynchronous durable-outcome protocol are model-only; they are not implemented
in Python.** Only the device-local commit is atomic; remote parties may learn
the result later.

## Integration handoff

- **Authentication (1.5):** implement the injected `AuthenticationAuthority`
  contract in [device_ownership.py](../secure_telemetry/device_ownership.py). Verify identity,
  asset, and operation scope at session creation and consumption; resolve
  successor eligibility. Calls must fail explicitly when unavailable. Never
  trust client MFA flags. A remote implementation should return a verifiable,
  short-lived assertion; the prototype itself does not define transport or
  cryptographic verification for remote assertions.
- **Grants (1.4):** bind grants and reader sessions to asset and ownership
  version. Transfer invalidates existing grants, but downloaded copies and
  provider logins cannot be revoked retroactively. Preserve historical data's
  original authorization period.
- **Endpoints:** every authorization check must consult current device-held
  state; streams need ongoing checks. If the device cannot respond, deny
  rather than using a server copy.
- **Storage:** use device-local durable storage and a separately provisioned
  key. Backup/anti-rollback controls and a trusted clock remain deployment
  requirements.

The Python ownership API is an in-process prototype, not public HTTP wiring or
a deployed remote protocol. See [device-side integration details](../secure_telemetry/device_ownership.py).
The server-side module `secure_telemetry/ownership.py` is the authority used by
the deployed API; this device-side service is not wired to any endpoint yet.

## Render diagrams

The successful-transfer diagram is Mermaid and renders in compatible Markdown
viewers. The failure-scenarios diagram uses fixed-position Graphviz layout.

From the repository root, render the failure-scenarios diagram with:

```powershell
& 'C:\Program Files\Graphviz\bin\neato.exe' -n2 -Tsvg documents\ownership-failures.dot -o documents\ownership-failures.svg
```

# Secure Telemetry: Work Breakdown Structure

SYSE549 Secure Telemetry Project

**Team members:** Daniel Way and Dev Sanghani.
**Due:** November 30, 2026; confirm submission time and time zone.
**Proposed group:** CANopy Security; confirm the name and prior-collaboration eligibility.

## Use Case: Owner-Controlled Equipment Telemetry

A contractor owns a mobile equipment asset with sensors communicating over J1939 CAN. Its telemetry system may consist of a plurality of endpoints providing live data, stored data, or both; the daily server is one stored-data endpoint. No fixed number of live endpoints is prescribed. The owner authorizes a maintenance provider to read a service-related subset and optionally shares a different subset with the manufacturer. Each party uses MFA; the telemetry system enforces the owner's endpoint- and signal-level permissions. Manufacturer status alone grants no access.

When the contractor sells the equipment, the current owner initiates a transfer and the buyer accepts with fresh MFA. The former owner and existing recipients lose access; the buyer decides which parties to authorize going forward. Historical data is not automatically disclosed to the buyer. This story exercises access levels, confidentiality, enrollment, and transfer without any command/control of the equipment.

### Lab Mapping and Architecture

Use the available J1939 sensor data from the CAN-connected devices attached to the daily server. Model the asset's telemetry as a plurality of endpoints with live and/or stored access according to their capabilities, without fixing their count. The daily server is one stored-data endpoint, not the sole telemetry access point. The equipment story is fictional; sensor selection and demonstrations must use the actual supplied CAN data.

```mermaid
flowchart LR
	subgraph Asset[Lab Asset - J1939 CAN]
		Devices[CAN-Connected Devices - Endpoint Count Unspecified]
		Access[Live and/or Stored Endpoint Enforcement]
		Devices --> Access
	end
	subgraph Daily[Daily Server - Stored-Data Endpoint]
		Collector[J1939 Collector and Authenticated Ingestion]
		Store[Encrypted Telemetry Store]
		Port[Stored-Data Access Enforcement]
		Collector --> Store --> Port
	end
	Devices -->|J1939 frames| Collector
	Access -->|MFA-authorized TLS responses| Users[Owner / Maintenance / Manufacturer / Buyer]
	Port -->|MFA-authorized TLS responses| Users
	Policy[Authoritative Owner Roles and Ownership Version] -.-> Access
	Policy -.-> Port
```

Each endpoint releases data only through telemetry access enforcement, implemented on the device or in a trusted gateway mediating its CAN interface. Gateway hosting does not turn a device's live/stored endpoint into the daily server's logging database. Do not assume the controllers natively support TLS or MFA: raw J1939 stays inside the trusted asset/collector boundary, while externally exposed access and network ingestion paths require authenticated encryption. Encrypt stored telemetry on devices and server, or document the trusted encrypted storage mechanism protecting a device endpoint. This conceptual figure is not a recorded-traffic sequence diagram.

Confirm device live/stored access mechanisms, storage/encryption capabilities, CAN/interface topology, and hostname mapping to `daily-server.research.colostate.edu`. Select a small signal set from supplied J1939 definitions: record each PGN/SPN, controller/source address, units, decoding, and unavailable/error-value handling. Do not invent sensor availability or infer cryptographic identity from a CAN source address; authenticate collector/gateway service identities separately.

## Scope and Assumptions

Build a confidential telemetry system supporting a plurality of live and/or stored-data endpoints, including a stored-data endpoint on `daily-server.research.colostate.edu`. Endpoint count and device capabilities are determined by the lab configuration, not fixed by this plan. Deploy device-side enforcement or trusted gateways plus server logging/access services. All endpoints enforce the same MFA, owner-controlled rights, revocation, and transfer policy. Asset command/control, dealer portals, and legal title adjudication are out of scope.

- IAL2 human identity proofing is assumed from the prior assignment, not rebuilt. Reference its evidence or label test identities as simulated. IAL2 does not establish MFA, asset ownership, or data permissions.
- The supplied controllers and sensors are the required J1939 data source; the collector passively receives available traffic through the approved server-connected CAN interface. The telemetry access port mediates external access; raw CAN is not exposed. Recorded frames may support repeatable pytest fixtures, but simulated JSON is not a substitute for the live lab data path.
- Inventory the available endpoints and their supported live/stored access modes, including the server's stored path. Test endpoint-specific rights without allowing a server copy, alternate endpoint, or stale device policy to bypass restrictions; fail closed when current authorization cannot be established.
- A telemetry endpoint may communicate over a wireless or radio link. Treat that link as untrusted: require authenticated encryption and replay protection appropriate to the transport, with the same human MFA and owner-controlled rights as wired access; radio range or link-layer security alone does not establish authorization. Actual radio hardware is not assumed to be available for the prototype.
- Each asset has one current owner and multiple possible data recipients. Owners, not just manufacturers, control access roles. Initial legal entitlement is externally established; the prototype must still enforce ownership enrollment and transfer.
- Demonstrate the owner, maintenance provider, manufacturer, and successor as distinct test accounts. Derive their reader scopes from the actual available signals; use a separate logical asset fixture for cross-asset denial tests if only one physical asset is available.
- Confirm server access, ports, TLS, capture permissions, and the supplied conformance contract early. Use maintained identity and cryptography libraries, approved lab sensor data, and no committed secrets.
- Trusted runtimes and key administrators are outside the confidentiality threat boundary; encryption does not protect against a compromised runtime or revoke downloaded copies.

## High-Level WBS

The parent deliverable is **1.0 Secure Telemetry Prototype**. Daniel and Dev will divide implementation and cross-review each other's work; both own integration and the demonstration.

### Iteration Within Every Work Package

1. Define or update the TLA+ behavior, assumptions, and safety properties; run TLC and resolve counterexamples before implementing the affected behavior.
2. Derive pytest unit/integration cases from model rules and allowed/denied scenarios, including regressions for counterexamples; write these before implementing the change.
3. Implement the smallest design increment, run the tests, and refine until they pass. Exercise real service boundaries, record authorized traffic plus redacted correlated logs, and update labeled sequence diagrams tied to test IDs, capture frames/streams, endpoints, protocols, timestamps, and outcomes.
4. Review model results, tests, implementation, and graphical traces together; repeat when behavior changes. A work package is complete only when applicable model checks, tests, and trace evidence agree. Encryption mechanisms and CAN decoding need implementation tests even where abstracted by the model.

Testing and evidence are part of each task, not later phases. Use pytest unit, integration, and regression suites throughout; run applicable checks from the unmodified supplied conformance probe as deployed capabilities become available and the full probe before submission. For policy/model-only increments, use explicit modeled traces until implementation exists; label them as modeled, not captured traffic. TLS ciphertext alone does not establish application outcomes; correlate it with safe logs, never disable encryption, and protect sensitive evidence.

| WBS | Work package | Deliverable / demonstration |
| --- | --- | --- |
| 1.1 | Model and check the security policy | Build a small TLA+ state machine; run TLC on access, MFA state, enrollment, ownership transfer, and endpoint consistency before implementation. Retain the specification, finite configuration, results, and example/counterexample traces; map properties and actions to planned code and pytest cases. |
| 1.2 | Transport and storage encryption | First implementation increment after the initial model checks. Test, implement, and trace authenticated TLS for device/server access, uploads, and administration; reject plaintext and invalid certificates. Encrypt persisted telemetry, buffers, and backups with separate keys; test keyless decryption failure and inspect captures/logs for disclosure. |
| 1.3 | Boundary and access policy | Refine the model into an architecture figure, short threat model, and stakeholder access matrix for device live/stored and daily-server stored endpoints. Map per-asset/endpoint rights to deny-by-default enforcement and model-derived tests. |
| 1.4 | Access levels | Use checked grant/read/revoke rules to test, implement, and trace scopes by asset, endpoint, live/stored mode, signal set, and ownership period. Demonstrate independent recipients and revocation, plus anonymous/wrong-role/cross-asset and alternate-copy denial. Manufacturers have no implicit access. |
| 1.5 | MFA and sessions | Refine modeled MFA/freshness assumptions into a maintained-provider integration with two independent factors or a properly configured multi-factor authenticator. Test and trace verified sessions, fresh MFA for sensitive actions, failed/missing MFA, stale sessions, and recovery/alternate-endpoint bypasses. Publishers use separate machine credentials. |
| 1.6 | Ownership enrollment and transfer | Implement checked enrollment/transfer rules with asset-bound, expiring, single-use enrollment authorization, current-owner initiation, and named-successor acceptance with fresh MFA. Test and trace atomic ownership/grant changes, stale sessions, disconnected endpoints, replay, and competing transfers using model-derived scenarios. |
| 1.7 | J1939 integration and deployment | Deploy device/gateway and daily-server access services; validate the implementation against model-derived scenarios. Test PGN/SPN decoding using supplied definitions and CAN fixtures; trace supported endpoint reads and authenticated server ingestion. Exercise recovery and the supplied probe; retain regression results and observed sequence diagrams. |
| 1.8 | Review and presentation | Cross-review each increment's tests, code, traces, secret handling, and denial behavior; assemble a clean archive from those artifacts. Rehearse the 30-minute live demo, rerun full pytest/probe checks, refresh traces after fixes, and record requirements changes. Both members explain end-to-end execution and implemented guidance. |

### Access Levels and Ownership Defaults

| Role | Rights |
| --- | --- |
| Owner | Read permitted data from the current ownership period across device and server endpoints; assign/revoke reader scopes; initiate ownership transfer. |
| Scoped reader | Read only owner-approved assets, endpoints, live/stored modes, signals, and ownership periods; no role or ownership changes. Multiple parties can hold different scopes concurrently. |
| Publisher | Upload allowed telemetry only for its bound asset; no stakeholder read or role-management rights. |
| Provisioning administrator | Configure publisher identities and externally approved initial enrollment; no implicit telemetry reads or override of an enrolled owner's authority. |
| Unauthenticated or ungranted party | No protected telemetry access. |

Proposed transfer default: previous grants do not survive transfer; the successor explicitly reauthorizes recipients. Historical telemetry does not automatically pass to the successor, and delayed pre-transfer data must not be exposed as new-owner data. Every access port checks current ownership/grant state and fails closed if it cannot establish authority. Define the cutover and revocation deadline before testing.

## Model First: TLA+ and TLC

Model principals, assets, a configurable set of live/stored endpoints, current owner, enrollment authorization, scoped grants, MFA session/freshness, pending transfer, and ownership version. Actions include enroll, authenticate, read, grant, revoke, offer, and accept transfer, plus expiry/cancellation and endpoint disconnection. Production endpoint count remains unspecified; TLC explores documented small finite configurations.

Check these safety properties before implementing their corresponding operations:

- An enrolled asset has exactly one owner; initial enrollment requires a valid, unused asset-bound authorization and fresh MFA.
- Data release requires verified MFA plus current asset/endpoint/mode/signal/period rights; device live/stored paths and server copies cannot bypass policy or use stale ownership authority.
- Only the current owner can change grants or initiate transfer; only the named eligible recipient with fresh MFA can accept.
- Transfer changes owner and invalidates old grants atomically; stale offers, sessions, and concurrent requests cannot restore old authority.

Use TLC counterexamples to revise the design, then preserve those scenarios as pytest regressions. Map checked actions to implementation handlers and allowed/denied model scenarios to tests and diagrams. Record the model version, configuration, completed exploration results, and limitations; no-counterexample results apply only to the configurations explored, not arbitrary deployments.

IAL2 proofing, correct MFA-provider behavior, and cryptography are abstract assumptions; test their integration and actual TLS/storage encryption separately. TLC is model checking, not theorem proving. For the assignment's optional theorem-prover bonus, propose an inductive proof of a small ownership/authorization invariant with TLAPS; checked proofs are stretch work, not a prerequisite for implementation or claimed results.

## Milestones

| Dates in 2026 | Target |
| --- | --- |
| November 16-18 | Confirm contract/host access; build and check the initial TLA+/TLC model and derive initial pytest scenarios (1.1). Begin encryption as the first implementation increment after that check (1.2). |
| November 19-23 | Iterate model checks -> tests -> implementation -> recorded traces/diagrams for encryption, access, MFA, and ownership; establish device/server paths early (1.2-1.7). |
| November 24-26 | Recheck model changes and refine implementation for confidentiality, denial, transfer races, and recovery; rerun regression/probe checks and refresh affected diagrams (1.1-1.7). |
| November 27-29 | Resolve remaining failures through the same loop, review accumulated artifacts, revise requirements, run final checks, and rehearse (1.8). |
| November 30 | Final deployed-service check and submission. |

**Demo allocation:** 5 minutes model findings and architecture/assumptions, 15 minutes live access/MFA/encryption/enrollment/transfer and denials, 5 minutes model-to-test/traffic evidence and recovery, 5 minutes questions. Both members must explain components they did not build.

**Post-prototype review:** Record what measured results change about access granularity, MFA recovery, revocation timing, key management, historical-data cutover, and availability requirements. Separate implemented behavior from production follow-up.

## Motivation and Guidance

- [Curry: Hacking Kia](https://samcurry.net/hacking-kia): valid identity must not imply privileged roles, ownership, or access to another asset's data.
- [Ziv and Alfasi: Fast and Compromised](https://zenodo.org/records/18716321): apply the credential and transport-security lessons to telemetry; do not reproduce command/control functionality.
- [NIST SP 800-63](https://pages.nist.gov/800-63-4/): distinguish assumed IAL2 proofing from implemented authentication/MFA; document the edition and assurance claims actually supported.
- [NIST SP 800-207](https://doi.org/10.6028/NIST.SP.800-207) and [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446): connect per-request authorization and TLS decisions to the running deployment.

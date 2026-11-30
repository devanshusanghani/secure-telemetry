# Secure Telemetry Glossary

Short agent-facing list. The full glossary for people, with every abbreviation and short
name used in the project, is [`docs/glossary.md`](../glossary.md).

- **PGN (Parameter Group Number):** J1939 message-group identifier derived from the 29-bit CAN identifier. It identifies the message layout and group of parameters, not a cryptographic identity.
- **SPN (Suspect Parameter Number):** Standard identifier for one J1939 parameter, including its byte position, scaling, offset, unit, and validity encoding.
- **SA (Source Address):** Eight-bit J1939 address of the transmitting node. It is used to filter expected signal sources but must never be trusted as identity. SA 0x27 is always dropped in this system.
- **DM1 (Diagnostic Message 1):** J1939 active-diagnostic-trouble-code message, commonly PGN 65226, which can use transport protocol when it exceeds one frame.
- **TP / multi-packet:** J1939 Transport Protocol messages (TP.CM and TP.DT) that segment payloads larger than eight bytes. The simple signal decoder skips them unless explicit reassembly is implemented.
- **J1939 not-available rule:** Raw values above 0xFA for one byte, 0xFAFF for two bytes, or 0xFAFFFFFF for four bytes mean error or not available and must not be scaled into a sample.
- **Epoch:** Monotonically increasing ownership version for an asset. Owners, grants, and samples are authorized only within the matching epoch.
- **Grant:** Owner-created authority scoped to a grantee, asset, signal set, stored/live modes, time window, and ownership epoch.
- **PDP (Policy Decision Point):** The single deny-by-default `decide()` function that evaluates a subject's requested action and returns allow or a reason-coded denial.
- **AAL2 (Authenticator Assurance Level 2):** NIST SP 800-63B authentication level requiring two distinct factors. This prototype targets AAL2 with password plus TOTP.
- **IAL2 (Identity Assurance Level 2):** NIST identity-proofing level. Proofing is inherited as an assumption from the prior assignment; demo identities are simulated.
- **AAD (Additional Authenticated Data):** Unencrypted metadata authenticated by AES-GCM. Here it binds ciphertext to asset, epoch, signal, sequence number, and capture timestamp.
- **mTLS (mutual TLS):** TLS in which both client and server present verified certificates. Gateway ingest uses TLS 1.3 mTLS and per-asset client certificates.
- **SQLCipher:** SQLite-compatible database encryption that protects database pages, including sensitive account, ownership, grant, session, audit, and sample data.
- **TOTP (Time-based One-Time Password):** RFC 6238 second factor based on a shared secret and time step. The server accepts plus or minus one step and rejects reuse of the same step.
- **EARS (Easy Approach to Requirements Syntax):** Structured requirements-writing pattern used to express testable system requirements with explicit triggers, conditions, and required responses.

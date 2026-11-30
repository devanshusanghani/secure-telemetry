# Glossary: every short name and abbreviation

Alphabetical within each group. Where a term has a project-specific meaning, that meaning is
given. See also the [user guide](user-guide.md).

## Security, cryptography and identity

| Term | Meaning |
|---|---|
| **AAD** | Additional Authenticated Data. Data that AES-GCM authenticates but does not encrypt. Here it binds each stored sample to its asset, epoch, signal, sequence number and capture time, so a sealed row cannot be moved to another vehicle, ownership, signal, sequence or time (replayed batches are stopped separately by `seq`) |
| **AAL2** | Authenticator Assurance Level 2 (NIST SP 800-63B): login with two different factors. The target here: password + TOTP |
| **AEAD** | Authenticated Encryption with Associated Data, for example AES-GCM |
| **AES-256-GCM** | AES block cipher with a 256-bit key in Galois/Counter Mode (an AEAD); seals each sample row |
| **argon2id** | Memory-hard password-hashing function used for stored passwords |
| **CA** | Certificate Authority. The project's own CA signs the server and gateway certificates; its certificate is `ca.pem` (public) and its key `ca.key` (stays on Dev's laptop) |
| **CRL / OCSP** | Certificate Revocation List / Online Certificate Status Protocol: ways to publish and check whether a certificate has been revoked. Not implemented (weakness W1) |
| **CSP** | Content-Security-Policy, a browser header. The console sends `default-src 'self'; frame-ancestors 'none'` (only its own files; it cannot be put inside another page) |
| **CSRF** | Cross-Site Request Forgery: another website making your browser send requests. The console blocks it with a per-launch token |
| **DNS rebinding** | A trick that makes a malicious site name point to 127.0.0.1. The console blocks it by accepting only the Host names `127.0.0.1` and `localhost` |
| **Fingerprint** | SHA-256 of a certificate; ingest maps each gateway certificate's fingerprint to exactly one asset |
| **HMAC** | Hash-based Message Authentication Code. The project computes no HMACs itself; it uses `hmac.compare_digest` from Python's `hmac` module for constant-time comparison of codes and tokens |
| **HSM / TPM** | Hardware Security Module / Trusted Platform Module: hardware that keeps keys. Not used (W5) |
| **IAL2** | Identity Assurance Level 2 (NIST SP 800-63A): identity proofing. Assumed, not implemented; demo identities are simulated |
| **K_db, K_row** | The two server keys: `k_db.bin` opens the SQLCipher database, `k_row.bin` seals sample rows |
| **MFA** | Multi-Factor Authentication (password + TOTP). "Fresh MFA" means a TOTP code verified in the last 300 s |
| **mfa_token** | Short-lived (120 s, single use) token between the password step and the TOTP step of login |
| **MITM** | Man-in-the-Middle: an attacker placed between two parties who can read, change or inject traffic. In this project the label means the node on the CAN bus at source address 0x27 that injects spoofed frames; the gateway drops them |
| **mTLS** | Mutual TLS: both sides present certificates. Gateways use it to reach ingest |
| **nosniff** | `X-Content-Type-Options: nosniff`, stops the browser guessing file types |
| **otpauth URI** | The `otpauth://totp/…` link (its `secret` parameter holds the TOTP key) (or its QR code) that loads a TOTP secret into an authenticator app. Shown once. The server keeps the secret (it needs it to check codes) only inside the SQLCipher-encrypted database; the archive builder refuses files containing such a link |
| **PDP** | Policy Decision Point: the single deny-by-default `decide()` function every request goes through |
| **PKI** | Public Key Infrastructure: the CA, certificates and keys (`deploy/pki/`) |
| **QR code** | The picture form of an otpauth URI, scanned by an authenticator app (`qrencode` draws it in the terminal) |
| **SAN** | Subject Alternative Name: the host names a certificate is valid for. The server certificate names `daily-server.research.colostate.edu`, `localhost`, `127.0.0.1` and `192.168.1.1` |
| **Session** | Opaque random token after a full login; stored hashed; ends after 15 min idle or 8 h |
| **SHA-256** | Hash function; invite and enrollment codes are stored only as SHA-256 hashes |
| **SQLCipher** | SQLite with whole-database encryption |
| **TLS 1.3** | Transport Layer Security version 1.3, the only version accepted. Handshake messages shown by the console: ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished. The servers issue no NewSessionTicket (`num_tickets = 0`): no resumption, every connection is fully authenticated |
| **TOTP** | Time-based One-Time Password (RFC 6238): the 6-digit code from an authenticator app, new every 30 s; ±1 step accepted; each step usable once |
| **X-Frame-Options: DENY** | Header that forbids showing the console inside another page (clickjacking) |
| **XSS** | Cross-Site Scripting; the console inserts every value as text, never as HTML |

## Vehicles, CAN and J1939

| Term | Meaning |
|---|---|
| **ABS** | Anti-lock Braking System (signal `abs_active`) |
| **CAN** | Controller Area Network, the in-vehicle bus. The gateway only listens (`candump`) |
| **candump** | Linux tool that prints CAN frames; the boards' restricted SSH keys can run only `candump -L can0` (or `can1`) |
| **DM1** | J1939 Diagnostic Message 1 (active fault codes), PGN 65226 |
| **ECU** | Electronic Control Unit: a computer on the bus |
| **J1939** | SAE standard for heavy-vehicle CAN messages |
| **N/A codes** | J1939 "not available / error" raw values (above 0xFA, 0xFAFF, 0xFAFFFFFF); never scaled into a sample; counted as `not_available` |
| **PGN** | Parameter Group Number: identifies a J1939 message layout |
| **SA** | Source Address: 8-bit sender address. Not identity; SA 0x27 is always dropped and each signal is pinned to one SA |
| **SPN** | Suspect Parameter Number: one J1939 parameter (position, scale, offset, unit) |
| **TP** | J1939 Transport Protocol (TP.CM / TP.DT), for messages over 8 bytes |
| **Signals** | Names the API uses, for example `engine_speed`, `coolant_temp`, `oil_pressure`, `vehicle_speed`, `fuel_level` (full list: `secure_telemetry/j1939/catalog.py`) |
| **Stored / live** | Grant modes: read history (`stored`) and/or new values as they arrive (`live`) |

## Project terms

| Term | Meaning |
|---|---|
| **Access view** | `GET /v1/assets/{id}/access`: owner, live grants and pending transfer; owner only |
| **Account label** | Administrator, Dealer, Service provider, Manufacturer, Individual. Describes an account; never authorizes anything |
| **Asset** | A vehicle. IDs: `A-S01` (the S01 truck replay), `A-ENG-45` (engine board, 192.168.1.45), `A-DET-46` (Detroit engine board, .46), `A-BRK-51` (brake BeagleBone, .51) |
| **Audit log** | Append-only record of every decision (allow/deny, reason). The owner sees the current epoch's events |
| **Enrollment code** | One-time code printed by `register-asset`; the first owner claims the vehicle with it |
| **Epoch** | Ownership version of a vehicle; +1 at every transfer. Grants and samples belong to one epoch, so a buyer never sees the previous owner's data and old grants die |
| **Gateway** | Process that reads one vehicle's CAN bus and sends batches to ingest (`st-gateway@<ASSET>`) |
| **Grant / grantee** | Owner-made permission for one person to read chosen signals and modes until a time; the grantee cannot re-share |
| **Health line** | The gateway's log line every 10 s: `health=… pipeline={frames, malformed, mitm_dropped, unwanted, not_available, samples} uplink={sent, …}` |
| **Ingest** | The mTLS server (port 8443) that accepts gateway batches (`st-ingest`) |
| **Invite / invite code** | Single-use, 24 h code with which a dealer or a vehicle owner lets a person create an account |
| **Kia lesson** | From *Hacking Kia* (Curry et al., 2024): any logged-in account was treated as a dealer. Here, logging in grants nothing |
| **Ziv lesson** | From Ziv & Alfasi (escar USA 2025): one shared fleet credential exposed every vehicle. Here, each gateway certificate is bound to one vehicle |
| **Offer / transfer / accept** | Sale of a vehicle: the owner offers to a named buyer, who accepts; `transfer_id` identifies the offer |
| **Prospective owner** | Role shown to a buyer while a transfer to them is pending |
| **Redeem** | Using an invite code to create the account (`POST /v1/auth/redeem-invite`) |
| **Replay** | Playing a recorded candump log (`S01`) into the gateway instead of a live bus |
| **S01** | The recorded truck drive (`CAN_Data/S01_bb`, 738 MB; never committed). The repository has a 5,299-frame excerpt (`tests/fixtures/s01_excerpt.log`) |
| **Seq** | Per-asset batch sequence number; must increase, so old batches cannot be replayed |
| **Vehicle owner** | The person who currently owns the asset (only one) |

## Requirements, design and verification

| Term | Meaning |
|---|---|
| **§** | Section, for example "runbook §6b" |
| **A / D / I / T** | Verification methods: Analysis, Demonstration, Inspection, Test |
| **conformance probe** | Instructor-provided checker run against the API (`-m conformance`) |
| **e2e** | End-to-end tests against a running system (`-m e2e`, needs `ST_BASE_URL`) |
| **EARS** | Easy Approach to Requirements Syntax ("When …, the system shall …") |
| **NIST** | US National Institute of Standards and Technology (SP 800-63 identity, SP 800-218 SSDF) |
| **RFC** | Request for Comments, an Internet standard (RFC 6238 is TOTP) |
| **RTM / VCRM** | Requirements Traceability Matrix / Verification Cross-Reference Matrix (`docs/vv/rtm.md`) |
| **SN-01 … SN-09** | Stakeholder needs (`docs/requirements/stakeholder-needs.md`) |
| **SRS** | Software (system) Requirements Specification (`docs/requirements/srs.md`) |
| **SSDF** | NIST Secure Software Development Framework, SP 800-218 (`docs/security/ssdf.md`) |
| **STR-001 … STR-018** | System requirements (EARS), traced in the RTM |
| **STRIDE** | Threat categories: Spoofing, Tampering, Repudiation, Information disclosure, Denial of service, Elevation of privilege |
| **SysML v2** | Systems Modeling Language version 2 (`docs/sysml/*.sysml`); diagrams are PlantUML (`.puml`) |
| **T1, T2, …** | Threats in `docs/security/threat-model.md` |
| **TB1a, TB2, …** | Trust boundaries in the threat model (for example TB2: person ↔ API) |
| **TDD** | Test-Driven Development: the test is written and seen failing before the code |
| **TLA+ / TLC** | Formal specification language / its model checker (`models/`); properties such as `NoStaleAuthority` |
| **V&V** | Verification and Validation (`docs/vv/vv-plan.md`) |
| **W1 … W39** | Known weaknesses (`docs/security/known-weaknesses.md`) |
| **WBS** | Work Breakdown Structure item number in the plan |

## Infrastructure, tools and files

| Term | Meaning |
|---|---|
| **API** | Application Programming Interface; here the HTTPS JSON service on port 9443 (`st-api`) |
| **bandit** | Python security linter (in `tools/check.sh`) |
| **Bitwarden** | Password manager; `bitwarden-import.csv` imports the local accounts with their TOTP |
| **CLI** | Command-Line Interface: `python -m secure_telemetry cli …` (admin commands) |
| **console** | The local browser demo console (`tools/demo_console`, port 8088) |
| **daily-server** | `daily-server.research.colostate.edu`, the lab server that runs the deployment and gates the 192.168.1.0/26 board subnet. Also Dev's SSH alias for it |
| **detect-secrets** | Secret scanner used by `check.sh` and the archive builder; audited false positives are in `.secrets.baseline` |
| **Lab boards** | `beacon_4` (.45), `beacon_46` (.46), BeagleBone (.51) belong to other students; `beacon47` (.47) and `bbb48` (.48) are the team's own |
| **FastAPI / uvicorn** | Python web framework / server used by the API and the console |
| **JSON** | JavaScript Object Notation, the format of every request and reply |
| **mypy / ruff** | Python type checker / linter |
| **OpenCode** | The agent tool used for reviews (Azure model-router, GPT Sol, Fable) |
| **Option A / Option B** | How-to guide paths: A = whole system on the laptop; B = deploy to daily-server |
| **pip-audit** | Checks dependencies for known vulnerabilities |
| **PlantUML** | Text-to-diagram tool (`C:\plantUML\plantuml.jar` on Dev's PC) |
| **smoke test** | `deploy/smoke.sh`: nine quick checks of a running deployment |
| **SSH tunnel** | `ssh -N -L 9443:127.0.0.1:9443 …` makes the server's loopback API reachable as `127.0.0.1:9443` on another PC |
| **st-api, st-ingest, st-gateway@ASSET** | The systemd services on daily-server |
| **systemd** | Linux service manager (`systemctl`, `journalctl`) |
| **tsrv, tgw** | Linux service users on daily-server: `tsrv` runs ingest and API, `tgw` runs the gateways |
| **WSL** | Windows Subsystem for Linux (Ubuntu inside Windows); all the shell commands run there |
| **`.venv-wsl`** | The Python virtual environment for WSL (the `.venv` folder is the Windows one) |
| **`.st-local`** | Marker file in a folder made by `local_stack.sh`; tools that write credentials refuse folders without it |

## Environment variables

| Variable | Meaning |
|---|---|
| `ST_LOCAL` | Folder of the local stack (default `~/st-local`) |
| `ST_API` | API base URL for `demo_env.sh` (default `https://127.0.0.1:9443/v1`); refused with `--local` |
| `ST_CA` | CA certificate for `demo_env.sh`; refused with `--local` |
| `ST_BASE_URL` | Target of the e2e and conformance tests |
| `ST_SECRETS` | Folder with the deployment certificates for `deploy/deploy.sh` |
| `PLANTUML_JAR` | Path of `plantuml.jar` for `render_sysml.sh` |
| `PYTHON` | Python used by `local_stack.sh` (default `python3`) |
| `API`, `CA`, `SIG`, `NA` | Set by `demo_env.sh`: API URL, CA file, five-signal query string, "one hour from now" |
| `OWNER`, `BUYER`, `BUYER1`, `SERVICE`, `MAKER`, `DEALER`, `TID`, `CODE1` | Shell variables the runbook uses for session tokens, a transfer id and an invite code |

## Accounts and people in the demo

| Name | Who |
|---|---|
| `admin` | Administrator account |
| `owner` | First owner of A-S01 (individual) |
| `buyer` | Buys A-S01 from owner (§6), then resells it (§6b) |
| `buyer1`, `buyer2` | Invited during §6b; buyer1 buys from buyer |
| `service` | Service shop (Service provider label) |
| `maker` | Manufacturer label |
| `dealer` | Dealer label; can invite, cannot read or take over |
| `cust9`, `sneaky1` | Names used only by the rehearsal's checks |
| Dev | Dev Sanghani, runs the deployment and plays the seller |
| Daniel | Teammate who joins from his own PC as `buyer1` |

# Assumptions

The security argument in [threat-model.md](threat-model.md) holds only while
these assumptions hold. Each names what breaks if it does not.

| ID | Assumption | If false |
|---|---|---|
| A1 | The daily-server OS, root, and the `tsrv` / `tgw` accounts are not compromised. | All server-side controls fall (W4, W5). |
| A2 | The `192.168.1.0/26` lab subnet is reachable only through daily-server, and users reach the services from a daily-server shell (the units bind 127.0.0.1). | If the services are later bound to 192.168.1.1, anyone on the subnet can connect; TLS and authorization still apply. |
| A3 | Identity proofing (IAL2) of real users happened outside the system; demo accounts are labeled simulated. The admin creating accounts is trusted. | Wrong person gets an account; authorization still limits them to what owners grant. |
| A4 | Server and gateway clocks are NTP-synced within a few seconds. | TOTP, session expiry, the ingest time window and epoch stamping misbehave. |
| A5 | The lab boards (beacon_4, beacon_46, the BeagleBone) belong to other students; Dev has authorization to read their buses passively over SSH, and nothing is installed or transmitted. | Ethical and policy violation; must stop and use replay. |
| A6 | The CA private key stays on the team laptop and is protected by that machine's account security. | An attacker could mint gateway or server certs. |
| A7 | The CA, server and gateway certificates are distributed once, by the team, over SSH. | Wrong trust anchors. |
| A8 | Python 3.10.12 on daily-server, and the dependency versions installed when the tests ran (`requirements.txt` sets lower bounds only), are what was tested. | Behavior differences (TLS defaults, SQLCipher binding). |
| A9 | S01 data use is approved by Dev; only a trimmed, GPS-free excerpt is committed. | Privacy breach of study data. |
| A10 | The instructor's conformance probe talks HTTPS + JSON in a shape close to `docs/interfaces/api-contract.md`. | Adapter work needed before scoring. |
| A11 | J1939 frames from the listed ECUs follow J1939-71 scaling and not-available conventions. | Wrong values or missing samples (W3). |

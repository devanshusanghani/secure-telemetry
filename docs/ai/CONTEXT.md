# Secure Telemetry Context

Secure Telemetry is a Python 3.10 system for collecting selected J1939 vehicle signals without transmitting on CAN, then serving those signals only to parties authorized by the current asset owner. Authentication is necessary but never sufficient: a single policy decision point checks subject, action, asset, signal, access mode, grant lifetime, and ownership epoch for every request.

## Components

- **Gateway:** reads live frames through restricted SSH `candump`, direct SocketCAN on a controlled board, or an A-S01 log replay. It validates J1939 values, drops SA 0x27 and non-catalog sources, decodes only cataloged signals, batches samples with increasing sequence numbers, and publishes over mTLS.
- **Ingest service:** a hardened stdlib HTTPS server on port **8443**. It requires TLS 1.3 client certificates, binds each certificate fingerprint to exactly one asset, rejects replayed sequences and out-of-window timestamps, assigns the capture-time ownership epoch, and stores sealed samples.
- **Reader/owner API:** FastAPI under uvicorn on port **9443**, with TLS 1.3 server authentication. Humans use password plus TOTP to obtain opaque server-side sessions. It exposes telemetry, grants, ownership transfers, enrollment, and audit operations through the PDP.
- **PDP:** the deny-by-default `decide()` function. Missing state or exceptions produce `indeterminate` denial.
- **Ownership service:** manages enrollment, scoped/time-boxed grants, transfer offers, cancellation, and atomic acceptance. Acceptance increments the epoch and removes all old grants in one transaction.
- **Encrypted store:** SQLCipher protects the database and WAL. Each sample is also AES-256-GCM sealed with AAD binding asset, epoch, signal, sequence, and capture time.
- **PKI and provisioning:** one machine credential per asset. The CA private key remains off the server; human accounts are provisioned, never self-registered.

## Trust boundaries

- **TB0, asset:** CAN bus, ECU, and passive collection point. A CAN source address is data quality metadata, not identity.
- **TB1, daily-server:** gateway processes, ingest service, reader API, PDP, ownership logic, audit log, and encrypted database. Linux users and key-file permissions separate gateway and server duties.
- **TB2, campus/Internet:** Owner, Service, Manufacturer, Dealer, Buyer, Provisioning Admin, and attacker clients. Human traffic crosses server-authenticated TLS; machine ingest crosses mTLS.

## Roles and authority

The current **Owner** can read current-epoch data and manage grants and transfers for their asset. **Service**, **Manufacturer**, and **Dealer** have no telemetry rights by role alone; they need an owner-created grant scoped by asset, signals, stored/live mode, time, and epoch. A Dealer may be the named buyer but cannot initiate or redirect a transfer. A **Gateway** can publish only for its certificate-bound asset. A **Provisioning Admin** can create accounts and register assets but cannot read telemetry or change an enrolled owner.

## Epoch rule

Every asset has an ownership epoch. Grants and samples carry that epoch. A transfer acceptance atomically changes the owner, increments the epoch, deletes prior grants, and prevents both the old owner and buyer from seeing data outside their respective epochs. Late samples are stamped according to the epoch active at capture time.

The deployment binds ingest on `127.0.0.1:8443` and `192.168.1.1:8443`, and the API on `127.0.0.1:9443` and `192.168.1.1:9443`.

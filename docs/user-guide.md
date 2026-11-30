# User guide: Secure Telemetry

One place for **what the system does, who can do what, every command, and how to do each
task**. The step-by-step install and deployment walk-through is
[`how-to-guide.md`](how-to-guide.md); the live demo script is
[`demo-runbook.md`](demo-runbook.md); every demo scenario done both in the browser and in the
terminal is [`demo-scenarios.md`](demo-scenarios.md); every short name and abbreviation is
explained in [`glossary.md`](glossary.md).

Contents: [1 What it is](#1-what-it-is) · [2 Features](#2-features) ·
[3 Accounts and roles](#3-accounts-and-roles) · [4 Quick start on the laptop](#4-quick-start-on-the-laptop) ·
[5 Deploy on daily-server](#5-deploy-on-daily-server) · [6 Command reference](#6-command-reference) ·
[7 How to…](#7-how-to) · [8 Limits and timings](#8-limits-and-timings) ·
[9 Questions and answers](#9-questions-and-answers)

---

## 1. What it is

A gateway reads a truck's J1939 CAN bus (only listening), decodes engine signals, and sends
them over mutually authenticated TLS 1.3 to an ingest server, which stores each sample
encrypted. People read the data through a TLS 1.3 API after logging in with a password and a
6-digit TOTP code. Being logged in gives nothing by itself: only the vehicle's owner, or
someone the owner granted specific signals to, can read anything.

```text
 CAN bus ──(read only)──▶ gateway ──TLS 1.3 + client cert──▶ ingest :8443 ──▶ encrypted database
                                                                                   │
 person ──password + TOTP──▶ API :9443 (TLS 1.3) ── decision: owner or grant? ─────┘
                               ▲
          browser console :8088 (optional, local only; shows each TLS handshake)
```

All three listeners bind to 127.0.0.1. On daily-server, people reach the API through SSH.

## 2. Features

| Feature | What you get | Where |
|---|---|---|
| TLS 1.3 everywhere | TLS 1.2 and plain HTTP are refused; certificates are checked against the project CA | `secure_telemetry/tls.py` |
| Gateway identity | Each vehicle's gateway has its own certificate, bound to exactly one asset; it cannot publish for another vehicle | `policy.py`, `ingest_server.py` |
| Spoofed frames dropped | CAN frames from source address 0x27 (the MITM device) are dropped; each signal is pinned to one sender | `gateway/pipeline.py` |
| Encrypted storage | Database encrypted with SQLCipher; each sample sealed with AES-256-GCM, bound to vehicle, epoch, signal and time | `db.py`, `storage.py` |
| Two-factor login | Password (argon2id) plus TOTP; lockout after 5 failures | `auth.py` |
| Deny by default | One decision function for every request; labels such as "dealer" grant nothing | `pdp.py` |
| Enrollment | The first owner claims a vehicle with a one-time code printed when the admin registers it | `ownership.py` |
| Scoped grants | The owner shares chosen signals (stored and/or live) with one person until a time; no re-sharing | `ownership.py` |
| Clean ownership transfer | Owner offers, named buyer accepts; the old owner and every grant are cut off at once; the buyer sees only data from their own ownership | `ownership.py` |
| Invitations *(new)* | A dealer, or the current owner of a vehicle, invites a person with a single-use code; the person sets their own password and TOTP | `invites.py` |
| Roles view *(new)* | `GET /v1/me` shows your account label and your role on each vehicle; the owner can see who has access (`GET /v1/assets/{id}/access`) | `roles.py` |
| Audit log | Every decision, allowed or denied, with its reason; append-only; the owner sees the current ownership's events | `ownership.py` |
| Local stack | The whole system on a laptop with the S01 truck replay, generated accounts and codes | `tools/local_stack.sh` |
| Shell helpers | `login`, `call`, `offer`, `invite`, … for the demo; secrets never on a command line | `tools/demo_env.sh` |
| Browser console *(new)* | Two people side by side, every request's real TLS handshake shown | `tools/demo_console/` |
| Rehearsal | The whole demo checked unattended (36 checks) | `tools/demo_rehearsal.sh` |

## 3. Accounts and roles

**Account labels** (set when the account is made, shown by `me`). They describe; they do not
authorize.

| Label | Made by | Notes |
|---|---|---|
| Administrator | `bootstrap-admin` (once) | Registers vehicles and creates accounts from the CLI; cannot enroll or touch an owned vehicle |
| Dealer | admin (`--org dealer`) | May invite people; otherwise like anyone else |
| Service provider | admin (`--org service`) | Reads only what an owner grants |
| Manufacturer | admin (`--org manufacturer`) | Reads only what an owner grants |
| Individual | admin (`--org individual`), or an invitation | Owners and buyers are individuals |

**Vehicle roles** (per vehicle, current ownership epoch only): **Vehicle owner**,
**Prospective owner** (a transfer is offered to you; shows the `transfer_id`), **Grantee**
(signals, modes and end time of your grant).

**Who can do what**

| Action | Who | Needs fresh MFA (≤ 5 min) |
|---|---|---|
| Read latest values / last hour | Owner; a grantee for the granted signals and modes | no |
| Enroll a vehicle | A logged-in person holding the vehicle's one-time code, while it has no owner | yes |
| Grant or revoke a read | Owner | yes |
| Offer or cancel a transfer | Owner | yes |
| Accept a transfer | The named buyer | yes |
| Invite a person | A Dealer account, or the current owner of any vehicle (max 5 pending) | yes |
| Redeem an invite | Anyone holding the code (no login; it creates the account) | — |
| See who has access, read the audit log | Owner | no |
| See my roles (`me`) | Everyone logged in | no |
| Register a vehicle, create accounts directly | Administrator, from the CLI on the server | password + TOTP on each command |

**Demo accounts** (simulated people): `admin`, `owner`, `service`, `maker`, `dealer`, `buyer`;
invited during the demo: `buyer1`, `buyer2`.

## 4. Quick start on the laptop

In WSL (Ubuntu), from the repository on `D:`:

```bash
cd /mnt/d/SystemsCyber/secure-telemetry
bash tools/local_stack.sh up             # CA, keys, database and the three services in ~/st-local
bash tools/local_stack.sh setup --auto   # admin, A-S01, demo accounts; passwords and codes saved
bash tools/local_stack.sh status         # everything running? (smoke checks + gateway health)
bash tools/demo_rehearsal.sh             # optional: the whole demo, checked (36 passed)
```

The rehearsal uses up the one-time enrollment and resells A-S01, so before a real run:
`bash tools/local_stack.sh reset && bash tools/local_stack.sh up && bash tools/local_stack.sh setup --auto`.

Then either the terminal (`source tools/demo_env.sh --local`, then the runbook) or the browser
(`bash tools/local_stack.sh console`, then open http://127.0.0.1:8088/ in Windows).

Prerequisites (once, how-to-guide Part 1): WSL Ubuntu with `python3`, `python3-venv`, `curl`
and `openssl`, and the virtual environment `.venv-wsl` with `requirements.txt` installed. Run
`source .venv-wsl/bin/activate` in every new terminal before the commands above.

Full detail: how-to-guide **Option A** (A1–A8).

## 5. Deploy on daily-server

**First deployment** (how-to-guide **Option B**, about 2 hours). B0 (SSH from WSL) and B6
(evidence diagrams) are only in the how-to guide; the rest in short:

1. **B1 on the laptop:** make the CA and the server and gateway certificates in `~/st-secrets`
   (the CA key never leaves the laptop), then copy the deployment folder so it lands at
   `~/st-secrets/deploy` on daily-server:
   `ssh daily-server 'mkdir -p -m 700 ~/st-secrets' && scp -r ~/st-secrets/deploy daily-server:st-secrets/ && ssh daily-server 'chmod -R go-rwx ~/st-secrets'`.
2. **B2 on daily-server:** clone the repository, switch to `feature/secure-telemetry`, run
   `sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh`. It creates the `tsrv` and
   `tgw` users, the database keys and the systemd units `st-ingest`, `st-api` and
   `st-gateway@<ASSET>`. Then `bootstrap-admin`, `register-asset` for each vehicle (each prints
   an enrollment code) and `create-user` for the demo accounts.
3. **B3:** connect the live lab boards read-only (restricted SSH keys, `candump` only).
4. **B4:** `bash deploy/smoke.sh` (expect 9 passed), then the e2e and conformance tests.
5. **B5:** run the demo with `docs/demo-runbook.md`.

**Redeploy after pulling new code** (today's invitations and console included):

```bash
ssh daily-server
cd ~/secure-telemetry && git pull
sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh   # copies the code, keeps keys and data, restarts all services
bash deploy/smoke.sh                                            # expect: smoke: 9 passed, 0 failed
```

The database, its keys, the accounts and the enrolled vehicles are kept: `deploy.sh` makes keys
only if they do not exist, and the new `invites` table is added automatically when the API
next opens the database (no migration step).

**A second person on another PC** (for example Daniel as `buyer1`): runbook §6b, "Two PCs".
In short, all in **WSL**, in this order:
1. His own daily-server login with port forwarding allowed (the server admin creates it).
2. A checkout of the repository in WSL (`git clone …`, then `cd secure-telemetry`).
3. The CA certificate from daily-server:
   `scp <login>@daily-server.research.colostate.edu:/etc/secure-telemetry/ca.pem ~/st-ca.pem`
   (or Dev sends him the file; it is public, never `ca.key`).
4. Terminal A, left open:
   `ssh -N -o ExitOnForwardFailure=yes -L 9443:127.0.0.1:9443 <login>@daily-server.research.colostate.edu`
5. Terminal B, in the repository: `ST_CA=~/st-ca.pem source tools/demo_env.sh`.

## 6. Command reference

### 6.1 `tools/local_stack.sh` (laptop only)

| Command | What it does |
|---|---|
| `up [--replay FILE] [--speed N] [--max-gap S]` | Start ingest, API and the A-S01 replay gateway (makes the CA and keys on first run). Default replay: the S01 excerpt |
| `setup` | Create the admin, register A-S01 and the demo accounts; you type passwords and codes |
| `setup --auto` | The same with generated passwords, saved to `~/st-local/credentials` (`credentials.txt`, `bitwarden-import.csv`, `credentials.json`) |
| `otp [USER] [--watch]` | Current TOTP codes (all users, or one; `--watch` refreshes) |
| `creds` | Open `credentials.txt` in Notepad (WSL) or print its path |
| `status` | Processes, smoke checks, last gateway health line |
| `restart` | Restart all three with the same replay options |
| `console [--port N]` | Browser console on http://127.0.0.1:8088/ (Ctrl-C stops it; the stack keeps running) |
| `down` | Stop everything; data stays |
| `reset` | Stop and delete `~/st-local` (asks first) |

`ST_LOCAL=/other/dir` uses another folder (it must be on the Linux file system, never `/mnt/c`
or `/mnt/d`, and never inside the repository).

### 6.2 Shell helpers: `source tools/demo_env.sh`

| Mode | Command |
|---|---|
| daily-server (you type passwords and codes) | `source tools/demo_env.sh` |
| laptop, local stack (nothing typed) | `source tools/demo_env.sh --local` |
| through an SSH tunnel from another PC | `ST_CA=~/st-ca.pem source tools/demo_env.sh` |

| Helper | Does | Prints |
|---|---|---|
| `login USER` | Password, then TOTP | a session token: `OWNER=$(login owner)` |
| `call TOKEN METHOD PATH [JSON]` | Any API request | the reply and `[HTTP code]` |
| `reauth TOKEN USER` | Fresh TOTP, so sensitive actions are allowed for 5 min | reply |
| `enrollment_code` | The A-S01 code (local) or asks for it | the code |
| `offer TOKEN BUYER` | Offer A-S01 to BUYER | the transfer id |
| `pending TOKEN` | Find the transfer offered to me | the transfer id |
| `accept TOKEN ID` | Accept transfer ID | reply |
| `me TOKEN` | My account label and vehicle roles | reply |
| `access TOKEN [ASSET]` | Who can reach the vehicle (owner only; default A-S01) | reply |
| `invite TOKEN USER` | Invite USER | the single-use code |
| `redeem USER CODE` | Create USER from the code (local: generated password, saved; server: you choose, QR shown once) | — |
| `gateway_health` | Last gateway health line (`mitm_dropped`, `samples`, …) | the line |

Variables it sets: `API`, `CA`, `SIG` (five engine signals as a query string), `NA` (one hour
from now, for grant end times). Tokens live only in that shell; each terminal logs in for itself.

### 6.3 Browser console

`bash tools/local_stack.sh console` (local), or on a laptop through the tunnel:
`python3 tools/demo_console/app.py --ca ~/st-ca.pem [--api https://127.0.0.1:9443/v1] [--port 8088]`.
Each panel: user name (plus password and 6-digit code when there is no local credential store),
**Log in**, then the buttons: Who am I (roles), Latest values, Last hour, Enroll with code,
Grant to other user, Offer to other user, Find my offer, Accept offer, Invite other user,
Redeem code as other user (local), Who has access, Audit log. Above the panels, the **Live
sequence diagram** draws each press as it happens (Browser → Console → API → PDP + DB, the
handshake, the encrypted request, the server's check, the answer; refusals in red). Fields: asset, other user, code,
transfer id. Each result shows the TLS handshake (ClientHello → … → Finished; no session tickets,
because the server issues none, so every request does a full handshake),
the server certificate and fingerprint, TLS version and cipher, and the HTTP status.

### 6.4 Admin CLI (server and laptop)

```bash
python -m secure_telemetry cli --db DB --db-key K_DB bootstrap-admin --username admin
python -m secure_telemetry cli --db DB --db-key K_DB --admin admin create-user --username NAME --org individual|service|manufacturer|dealer [--kind person|admin]
python -m secure_telemetry cli --db DB --db-key K_DB --admin admin register-asset --asset ID --gateway-cert PEM --policy access-policy.json
```
Every `--admin` command asks for the admin password and a TOTP code (a code works once: wait for
the next one between commands). `create-user` prints the new account's TOTP link once.
On daily-server: `sudo -u tsrv /opt/secure-telemetry/venv/bin/python -m secure_telemetry cli`
with `--db /var/lib/secure-telemetry/telemetry.db --db-key /etc/secure-telemetry/server/k_db.bin`,
run from `/opt/secure-telemetry/app`.

### 6.5 API (`https://127.0.0.1:9443`, all JSON)

| Method and path | Who | Purpose |
|---|---|---|
| `POST /v1/auth/login` | anyone | password → short-lived `mfa_token` |
| `POST /v1/auth/mfa` | anyone with an `mfa_token` | TOTP → session |
| `POST /v1/auth/reauth` | logged in | TOTP → fresh MFA |
| `POST /v1/auth/logout` | logged in | end the session |
| `POST /v1/auth/redeem-invite` | holder of an invite code | create the invited account; returns its TOTP link once |
| `POST /v1/invites` | dealer or vehicle owner | invite a username; returns the code once |
| `GET /v1/me` | logged in | my label, my vehicles and roles, my pending invites |
| `POST /v1/assets/{id}/enroll` | holder of the enrollment code | become the first owner |
| `GET /v1/assets/{id}/latest?signal=…` | owner, grantee | newest value per signal |
| `GET /v1/assets/{id}/telemetry?signal=…[&since=…&until=…]` | owner, grantee | last hour, or the window given (Unix seconds) |
| `GET /v1/assets/{id}/grants`, `POST …/grants`, `DELETE …/grants/{gid}` | owner | list, create, revoke grants |
| `POST /v1/assets/{id}/transfers` | owner | offer to a buyer |
| `POST /v1/transfers/{tid}/accept`, `…/cancel` | buyer / owner | finish or withdraw a transfer |
| `GET /v1/assets/{id}/access` | owner | owner, live grants, pending transfer |
| `GET /v1/assets/{id}/audit` | owner | this ownership's audit events (newest 1,000) |

Errors are always `{"error": "<reason>"}`: `bad_request` 400, `unauthenticated` 401, `forbidden` / `stale_mfa` /
`invalid_invite` 403, `not_found` 404, `conflict` 409, `rate_limited` 429. The full contract
is [`interfaces/api-contract.md`](interfaces/api-contract.md).

### 6.6 Other tools

| Command | Purpose |
|---|---|
| `bash tools/check.sh` | Lint (ruff), types (mypy), security lint (bandit), dependency audit, secret scan, tests |
| `bash tools/demo_rehearsal.sh` | The runbook §1–§7 and §6b, checked against a fresh local stack |
| `bash tools/demo_walkthrough.sh [--trace] [--list] [--from N] [--auto] [--server]` | The same demo one step at a time: shows each command and its reply, checks the status; `--trace` shows the TLS handshake and request line under each request |
| `bash deploy/smoke.sh` | Nine no-credential checks of a running deployment |
| `bash tools/build_archive.sh [REV] [OUT.zip]` | Submission zip; refuses if it finds keys, TOTP links, TLS key logs or unaudited secrets |
| `bash tools/render_sysml.sh` | Render the PlantUML diagrams (`PLANTUML_JAR=/mnt/c/plantUML/plantuml.jar`) |
| `python tools/pcap_to_sequence.py` | Turn a packet capture into a sequence diagram (evidence) |
| `python tools/local_accounts.py … otp\|code\|password\|enrollment-code\|add` | The local credential store behind `setup --auto` (local stack only) |

## 7. How to…

All examples use the shell helpers (§6.2). In the console, the button of the same name does
the same thing.

Two rules before you paste:
- **(MFA)** marks actions that need a code from the last 5 minutes. Within 5 minutes of `login`
  or `reauth`, go ahead; otherwise run `reauth $TOKEN user` first (for example
  `reauth $OWNER owner`) and check it answered `[HTTP 204]`.
- **A code works once per 30 s.** With `--local` the helpers wait for an unused code by
  themselves. On daily-server, if `reauth` right after a login says the code was refused, wait
  for the next code and run it again. (`call` prints the HTTP status but does not stop a
  command line on a 4xx, so read the status before you go on.)

**Log in as someone else.** Each `login` gives a separate token, so hold several at once:
`OWNER=$(login owner); BUYER=$(login buyer)`. Locally nothing is typed; on daily-server you
type that account's password and current code.

**Enroll a vehicle (first owner). (MFA)**
`call $OWNER POST /assets/A-S01/enroll "{\"code\":\"$(enrollment_code)\"}"` → 204. The code
works once; afterwards the vehicle has an owner and nobody can enroll it again.

**Read data.** `call $OWNER GET "/assets/A-S01/latest?$SIG"` (newest values) or
`call $OWNER GET "/assets/A-S01/telemetry?signal=engine_speed"` (last hour).

**Share signals with a service shop. (MFA)**
`call $OWNER POST /assets/A-S01/grants "{\"grantee\":\"service\",\"signals\":[\"coolant_temp\",\"oil_pressure\",\"engine_speed\"],\"modes\":[\"stored\",\"live\"],\"not_after\":$NA}"`
→ 201 `{"grant_id": N}`. Revoke (MFA) with that number, for example
`call $OWNER DELETE /assets/A-S01/grants/1` (1 is the `grant_id` from the reply).

**Sell the vehicle. (MFA, both sides)** Seller: `offer $OWNER buyer` → 201. Buyer (any
terminal): `TID=$(pending $BUYER) && accept $BUYER $TID` → 204. The seller and every
grantee now get 403; the buyer sees only data from the new ownership.

**Invite a new person. (MFA)** A dealer, or any current owner (here `buyer`, after the sale):
`CODE=$(invite $BUYER buyer1); echo "$CODE"` and hand the code over. New person: `redeem buyer1 'THE-CODE'`, then `BUYER1=$(login buyer1)`.
They start with no vehicle.

**See roles and access.** `me $BUYER1` (my label and vehicles). `access TOKEN` with the
*current* owner's token (`$OWNER` before the sale, `$BUYER` after it) shows who can reach A-S01:
owner, live grants, pending transfer. Anyone else gets 403.

**Read the audit log.** With the current owner's token:
`call $OWNER GET /assets/A-S01/audit` (this ownership's events, allowed and denied, with
reasons; after a sale the new owner sees only events from the sale on).

**Two people at once.** Two WSL windows on one laptop (`source tools/demo_env.sh --local` in
each), or a second PC through the SSH tunnel (§5). Runbook §6b is the full script.

**Show the TLS handshake.** `bash tools/local_stack.sh console`, log in Person A as `owner` and
Person B as `buyer`, press buttons; each card lists the handshake messages and certificate.

**Show that spoofed frames are dropped.** `gateway_health` (or `status`): `mitm_dropped` above 0.

**Get a TOTP code locally.** `bash tools/local_stack.sh otp owner` (or `otp --watch`). To use a
phone app instead, import `~/st-local/credentials/bitwarden-import.csv` into Bitwarden.

**Start over locally.** `bash tools/local_stack.sh reset`, then `up` and `setup --auto`.

## 8. Limits and timings

| Item | Value |
|---|---|
| TOTP step / accepted skew | 30 s / ±1 step; a code is refused if its step was already used |
| MFA token (between password and code) | 120 s, single use |
| Fresh MFA for sensitive actions and invites | 300 s (5 min); `reauth` renews it |
| Session | ends after 15 min idle or 8 h in total |
| Lockout | 5 failed password or code attempts → 15 min |
| Enrollment code | single use, 24 h, ≥ 128 bits, stored only as a hash |
| Transfer offer | 24 h; one pending offer per vehicle |
| Invite code | single use, 24 h, 128 bits, stored only as a hash; ≤ 5 pending per inviter |
| Redeem attempts | 5 per username and 120 overall per minute |
| API body | 64 KiB; telemetry replies ≤ 10,000 rows (`truncated` flag) |
| Ingest | 1 MiB per batch, ≤ 2,000 samples, 20 requests/s per gateway certificate; sample time within the last 300 s and at most 30 s ahead |
| Audit view | newest 1,000 events of the current ownership |

## 9. Questions and answers

**Why does a logged-in dealer get 403?** Logging in proves who you are, not what you may read.
Only the owner or a grantee can read (the Kia lesson; runbook §2).

**Why did `offer`, `accept`, `invite`, `enroll` or a grant answer 403 `stale_mfa`?** They need
a TOTP check passed within the last 5 minutes. Run `reauth $TOKEN user` with a *new* code (not
the one you just logged in with), then repeat the action.

**`reauth` or login says the code was refused, but it is correct.** A code works once per
30-second step. Wait for the next code.

**`latest` returns `"samples": []`.** For about 30 s of each 60 s loop the S01 replay contains
the attacker's frames (source address 0x27). The gateway drops them, so for a moment there are no
fresh values. Wait 20–30 s, or use `/telemetry`, which returns the stored history of the last hour.

**The rehearsal stops at "A-S01 could not be enrolled".** The stack was rehearsed already
(enrollment is one-time). `reset`, `up`, `setup --auto`, then rehearse again.

**Can someone invite themselves into owning a car?** No. An invite only creates a plain
individual with no vehicle. Vehicles change hands only by enrollment code or by the owner's
transfer.

**I lost an invite code / it expired.** An invite lasts 24 h from when it was made, and the
same name cannot be invited again while its invite is pending (`conflict`). Once it has expired
(or been used), invite that name again; before that, invite a different name. A wrong, used or
expired code always answers `invalid_invite`.

**Who sees an invite code?** Only the inviter (once, in the reply) and whoever they hand it to;
the server stores only its hash. Until redeemed it is like a password: send it by a separate
channel.

**Does the browser console weaken security?** Slightly, and only on the PC it runs on: it
holds live sessions in a local process, so anyone using that Windows/WSL account while it runs
can act as the people logged in to it. Against other machines and web pages it is protected: it
binds to 127.0.0.1, refuses any other Host
header, needs a per-launch token on every action, and cannot be framed. Sessions stay inside
the console process; passwords, codes and session tokens are blanked before anything reaches
the page. The one value it shows on purpose is an invite code, so it can be handed over.

**The console says "TLS trace unavailable".** The handshake view uses a private Python hook
that this Python lacks. Requests still work and are still verified.

**Daniel's tunnel: `bind: Address already in use`.** Something already uses port 9443 on his PC
(often a local stack): `bash tools/local_stack.sh down`, then open the tunnel again.

**Daniel gets a certificate error.** He must use the daily-server CA (`ST_CA=~/st-ca.pem`), and
his tunnel and shell must both be in WSL.

**Where are the passwords for the local stack?** `~/st-local/credentials/credentials.txt`
(`bash tools/local_stack.sh creds`). They are for the local stack only and never used on
daily-server.

**Will the redeploy wipe the database?** No (§5).

**Where is the list of known weaknesses?** [`security/known-weaknesses.md`](security/known-weaknesses.md)
(W1–W39), with what would close each.

# Demo runbook

A 10–12 minute live demo on daily-server that shows every security claim,
the denials included. Each step names the test that proves the same behaviour
automatically, so a failed live step can be backed by its test output.

**Before the demo** (deployment per [`deploy/README.md`](../deploy/README.md)):

> **On the laptop (Option A):** there are no systemd units, so skip the `systemctl` lines below.
> `bash tools/local_stack.sh status` checks the three services, the smoke tests and the replay
> gateway; `bash tools/local_stack.sh setup --auto` made the five accounts and the enrollment code.

- Services up: `systemctl is-active st-ingest st-api`, and `bash deploy/smoke.sh` shows 9 PASS.
- The replay gateway runs for `A-S01`: `sudo systemctl start st-gateway@A-S01`. This is
  the S01 excerpt, which has engine data and the MITM frames at SA 0x27.
- Live gateways if the boards are up: `st-gateway@A-ENG-45`, `@A-DET-46`, `@A-BRK-51`.
- Demo accounts exist: `owner` (individual), `service` (service), `maker`
  (manufacturer), `dealer` (dealer), `buyer` (individual). Each has an authenticator entry.
  All are simulated identities.
- The enrollment code printed by `register-asset` for `A-S01` is at hand.
  It is single use and valid for 24 h; if it has expired, re-register the asset.

## 0. Shell helpers (source once)

```bash
cd ~/secure-telemetry && source tools/demo_env.sh          # daily-server: you type passwords and codes
cd /mnt/d/SystemsCyber/secure-telemetry && source tools/demo_env.sh --local   # laptop, Option A
```
Tokens live only in shell variables for this session and are never written to
disk. curl reads its URL, headers and body from stdin (`-K -`), so passwords,
TOTP codes, MFA tokens and session tokens never appear on a command line where
another user on daily-server could see them with `ps`. With `--local` the
passwords, codes and the enrollment code come from `~/st-local/credentials`
(`bash tools/local_stack.sh setup --auto`), so nothing is typed.

It defines `login USER` (prints a session token; if the login is refused it says why and stops),
`call TOKEN METHOD PATH [JSON]`, `enrollment_code`, `offer TOKEN BUYER` (prints the transfer id),
`reauth TOKEN USER`, `gateway_health`, and `CA`, `API`, `SIG`, `NA` (one hour from now).
For accounts and roles: `me TOKEN` (my account role and my role on each vehicle), `access TOKEN`
(who can reach A-S01; owner only), `invite TOKEN USER` (prints a single-use code),
`redeem USER CODE` (creates the account), `pending TOKEN` (the transfer id offered to me) and
`accept TOKEN ID`.
**Nothing below needs editing before you paste it**, except `PASTE-CODE-HERE` in §6b: the second person pastes the invite code they were handed.

To check the whole demo on the laptop first, unattended: `bash tools/demo_rehearsal.sh` (it uses up
the one-time enrollment, so make a fresh stack afterwards: `reset`, `up`, `setup --auto`).

## 1. Transport: TLS 1.3 only (STR-001)

```bash
echo | openssl s_client -connect 127.0.0.1:9443 -tls1_2 -CAfile $CA 2>&1 | grep -E 'alert|error' | head -2   # refused
echo | openssl s_client -connect 127.0.0.1:9443 -tls1_3 -CAfile $CA 2>&1 | grep -E '^ *Protocol|Verify return' # TLSv1.3, ok
curl -s --cacert $CA https://127.0.0.1:8443/health; echo "exit=$?"        # ingest: no client cert -> handshake fails
```
Say: there is no plaintext listener anywhere, and machines must present a per-asset client certificate.
Tests: `test_tls12_client_refused`, `test_plaintext_refused`, `test_client_without_cert_refused_when_ca_required`.

## 2. Authentication is not authorization (STR-004, the Kia lesson)

```bash
curl -s --cacert $CA -X POST $API/auth/register -w '  [HTTP %{http_code}]\n'   # 404: no self-registration
DEALER=$(login dealer)
call $DEALER GET "/assets/A-S01/telemetry?signal=engine_speed"               # 403: logged in, but no grant
MAKER=$(login maker)
call $MAKER GET "/assets/A-S01/telemetry?signal=coolant_temp"                # 403: "manufacturer" grants nothing
```
Tests: `test_no_registration_route`, `test_dealer_and_manufacturer_default_403`.

## 3. Owner enrolls and reads (STR-008, STR-006)

```bash
OWNER=$(login owner)
CODE=$(enrollment_code)                                                      # asks for it (server) or reads it (--local)
call $OWNER POST /assets/A-S01/enroll "{\"code\":\"$CODE\"}"               # 204
call $OWNER POST /assets/A-S01/enroll "{\"code\":\"$CODE\"}"               # 403: single use (already_enrolled)
call $OWNER GET "/assets/A-S01/latest?$SIG"                                  # newest value per signal (≤ 10 s old)
call $OWNER GET "/assets/A-S01/telemetry?signal=engine_speed"                # last hour, stored
```
Test: `test_acc_owner_sees_all_current_signals`.

## 4. Least privilege: scoped grants (STR-004, STR-006)

```bash
call $OWNER POST /assets/A-S01/grants \
  "{\"grantee\":\"service\",\"signals\":[\"engine_speed\",\"coolant_temp\",\"oil_pressure\"],\"modes\":[\"stored\",\"live\"],\"not_after\":$NA}"
SERVICE=$(login service)
call $SERVICE GET "/assets/A-S01/latest?signal=coolant_temp"                 # 200
call $SERVICE GET "/assets/A-S01/latest?signal=vehicle_speed"                # 403: behavioral signal not granted
call $SERVICE POST /assets/A-S01/grants \
  "{\"grantee\":\"dealer\",\"signals\":[\"coolant_temp\"],\"modes\":[\"stored\"],\"not_after\":$NA}"  # 403: cannot re-share
```
Tests: `test_acc_service_sees_only_service_signals`, `test_grantee_cannot_grant_onwards`.

## 5. Dealer takeover attempt (the Kia chain)

```bash
call $DEALER POST /assets/A-S01/transfers '{"buyer":"dealer"}'              # 403: only the owner offers
call $DEALER POST /transfers/1/accept                                         # 403: no offer names the dealer
```
Test: `test_kia_dealer_takeover_chain_fails`.

## 6. Ownership transfer cuts everyone off (STR-005, STR-007)

```bash
TID=$(offer $OWNER buyer)                                                    # 201 {"transfer_id": N}; TID holds N
#   403 here means the owner logged in more than 5 minutes ago (stale MFA):
#   reauth $OWNER owner   then run the TID= line again
BUYER=$(login buyer)                                                         # in a second terminal: TID=$(pending $BUYER)
call $BUYER POST /transfers/$TID/accept                                       # 204: owner := buyer, epoch += 1, grants deleted
call $BUYER POST /transfers/$TID/accept                                       # 403: replayed accept (offer no longer pending)
call $OWNER GET "/assets/A-S01/latest?signal=engine_speed"                   # 403: old owner cut off
call $SERVICE GET "/assets/A-S01/latest?signal=coolant_temp"                 # 403: old grant gone
call $BUYER GET "/assets/A-S01/telemetry?signal=engine_speed"                # 200: only epoch-2 samples
call $BUYER GET /assets/A-S01/audit                                           # this ownership epoch's events (from the accept on), with reasons
```
Tests: `test_acc_transfer_cuts_off_old_parties`, `test_acc_buyer_cannot_see_previous_owner_history`,
`test_replayed_accept_and_stale_session_fail`, `test_acc_stale_mfa_blocks_transfer_until_reauth`.
Model: TLC `NoStaleAuthority`, and the bug configuration that violates it (`models/results.md`).

## 6b. Invite and resell: two people, two terminals (STR-004, STR-005)

Nobody signs themselves up (§2). A dealer, or the current owner of a vehicle, invites a person;
the invite is a single-use code, valid 24 h, and the invitee picks their own password and TOTP.
Every account can see its labels: `me` shows the account role (Administrator, Dealer, Service
provider, Manufacturer, Individual) and, per vehicle, Vehicle owner, Prospective owner or Grantee.
Labels describe; only ownership and grants decide (§2).

**Terminal 1** is the shell that ran §1–§6 (it holds `$BUYER`, `$MAKER`). After §6 the seller is
`buyer`, who now owns A-S01. Inviting, offering and accepting all need MFA from the last 5 minutes,
so each block starts with `reauth`. A code works once per 30 s: on daily-server, if `reauth`
right after a login is refused, wait for the next code and repeat it (`--local` waits by itself).

**Terminal 1, the seller:**
```bash
reauth $BUYER buyer                                                          # 204
CODE1=$(invite $BUYER buyer1); echo "$CODE1"                                 # 201; give this code to buyer1
```
**Terminal 2, buyer1.** Locally: a second WSL window with
`cd /mnt/d/SystemsCyber/secure-telemetry && source tools/demo_env.sh --local`. On Daniel's PC: the
shell from step 4 below (do not source again). Paste the code where it says PASTE-CODE-HERE:
```bash
redeem buyer1 'PASTE-CODE-HERE'                                              # 201; Daniel chooses a password and scans the QR
BUYER1=$(login buyer1)
me $BUYER1                                                                   # Individual, "vehicles": []
```
**Terminal 1:**
```bash
reauth $BUYER buyer                                                          # 204
offer $BUYER buyer1                                                          # 201 {"transfer_id": N}
```
**Terminal 2:**
```bash
reauth $BUYER1 buyer1                                                        # 204 (asks for a fresh code on daily-server)
TID2=$(pending $BUYER1) && accept $BUYER1 $TID2                              # 204: buyer1 owns A-S01, epoch += 1
me $BUYER1                                                                   # role "Vehicle owner" on A-S01
access $BUYER1                                                               # who can reach A-S01 now: only buyer1
invite $BUYER1 buyer2                                                        # 201: the new owner can invite the next buyer
```
**Terminal 1:**
```bash
call $BUYER GET "/assets/A-S01/latest?signal=engine_speed"                   # 403: the seller is cut off
call $MAKER POST /invites '{"username":"sneaky1"}'                           # 403: a manufacturer cannot invite
```
Tests: `tests/unit/test_invites.py`, `tests/unit/test_roles.py`, the invite and roles cases in
`tests/integration/test_api.py`, and `tools/demo_rehearsal.sh` §6b.

**Two terminals on one laptop:** with `--local`, `redeem` makes the password itself and saves
buyer1 to `~/st-local/credentials`, so `login buyer1` and `reauth` need no typing.

**Two PCs, daily-server** (Dev is the seller on daily-server; Daniel is buyer1 on his own PC).
The API listens on 127.0.0.1 only, so Daniel reaches it through an SSH tunnel. Daniel uses
**WSL only**: the tunnel, the shell and the CA file must all be inside WSL, because a tunnel opened
in PowerShell or Git Bash is not on WSL's 127.0.0.1.
1. Before the demo: Daniel has his own login on daily-server (ask the server admin; it must allow
   port forwarding), can `ssh <his-login>@daily-server.research.colostate.edu` from WSL, and has
   the repository plus `curl`, `python3` and `qrencode` (`sudo apt install qrencode`) in WSL.
2. Dev sends him the CA *certificate* `/etc/secure-telemetry/ca.pem` (public; never `ca.key`).
   Daniel saves it as `~/st-ca.pem` inside WSL.
3. Daniel, WSL terminal A (leave it open; nothing else may use port 9443, so no local stack):
   ```bash
   ssh -N -o ExitOnForwardFailure=yes -L 9443:127.0.0.1:9443 <his-login>@daily-server.research.colostate.edu
   ```
4. Daniel, WSL terminal B:
   ```bash
   cd ~/secure-telemetry && ST_CA=~/st-ca.pem source tools/demo_env.sh
   ```
   The server certificate names `127.0.0.1` and `localhost`, so TLS verification passes through the
   tunnel. This is his Terminal 2: run its blocks above here, without sourcing again.
5. Dev sends CODE1 by a separate channel (chat or spoken; it is a bearer secret until redeemed).
   `redeem` asks for Daniel's new password twice and shows the TOTP QR once; he scans it into his
   authenticator app. `login` and `reauth` then ask for his password and a code.

## 7. Spoofing on the bus (STR-011, STR-012)

```bash
gateway_health                                                               # server: journalctl; --local: the log file
#   shows mitm_dropped > 0 (frames from SA 0x27). not_available counts J1939 N/A codes;
#   it is 0 for the S01 excerpt and non-zero on A-DET-46 (Detroit), whose fields carry N/A codes
```
Say: a CAN source address is not authentication. We drop the known attacker
address and pin one source per signal, but any ECU on the bus could still lie (W3).
Tests: `test_mitm_sa_0x27_dropped_and_counted`, `test_validity_rule_no_sample_for_0xff`.

## 8. A stolen gateway credential is one vehicle (STR-002, the Ziv lesson)

Shown by the test rather than live, because a live run would need a second
gateway key copied around:
`pytest -q tests/pentest/test_attacks.py::test_spoofed_gateway_cannot_inject_for_another_vehicle`.
The gateway certificate for `A-ENG-45` is refused (403) for `A-S01`, and the attempt is audited `wrong_asset`.

## 9. Evidence to show if asked

- SysML diagrams: `docs/sysml/rendered/*.svg`; talk track in `docs/sysml/README.md`
- Traceability: `docs/vv/rtm.md`; threat model `docs/security/threat-model.md`
- Model checking: `models/results.md`
- Traffic: `evidence/sequence/*/sequence.svg` (TLS 1.3 handshake + encrypted records + route/status labels)

## If something goes wrong

| Symptom | Action |
|---|---|
| A live board is quiet | Its gateway logs `no frames`; use `A-S01` |
| `login` says `refused: {"error":"unauthenticated"}` | Wrong password (or, locally, `setup` was done by hand, so `--local` has no saved password) | Retype it; locally use `setup --auto` |
| Every owner step is 403 after `enroll` | The enrollment did not happen: wrong or already used code | `enroll` must say 204; locally `reset`, `up`, `setup --auto` for a new code |
| `latest` returns no samples | The S01 excerpt loops about every 60 s: 30 s of engine data, then 30 s of the MITM window, whose SA 0x27 frames are dropped, so `latest` (≤ 10 s old) can be empty for about 20 s. Wait and repeat, or show `/telemetry` (last hour). Otherwise the gateway is not running: `systemctl status st-gateway@A-S01` |
| 401 after a pause | Session idle > 15 min; log in again |
| 403 on offer/accept/grant | MFA older than 5 min; `POST /auth/reauth` |
| 429 on login | Lockout after 5 failures; wait 15 min or use another demo account |
| Enrollment code expired | Re-register: `cli ... register-asset` prints a new code |

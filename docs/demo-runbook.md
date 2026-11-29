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
**Nothing below needs editing before you paste it.**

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
BUYER=$(login buyer)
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

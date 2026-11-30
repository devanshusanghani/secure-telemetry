# Demo scenarios, step by step: in the browser and in the terminal

Every scenario can be shown two ways against the same running system:

- **Browser:** the demo console, two people side by side (Person A, Person B). Each button press
  is one real TLS 1.3 request; its card shows the handshake, the certificate and the answer.
- **Terminal:** two WSL windows (Terminal A, Terminal B) with the shell helpers.

Background and every command: [`user-guide.md`](user-guide.md). Short names: [`glossary.md`](glossary.md).
The same story as a script for daily-server: [`demo-runbook.md`](demo-runbook.md).

### Showing what happens behind each step

- **Terminal, one step at a time:** `bash tools/demo_walkthrough.sh --trace` runs the whole
  demo (scenarios 1–3, 4, 5, 6, 7 and 9 below, 46 steps) from one terminal. For each step it
  prints what to say and the exact command (with `$OWNER`, never the token), waits for you
  (`Enter` run, `s` skip, `a` run the rest, `q` quit), runs it, shows the reply and marks it
  ✔ or ✘ against the expected HTTP status. `--trace` adds, under every request, what happened on
  the wire: the TLS 1.3 handshake messages, the certificate check against our CA, the request
  line (inside TLS) and the status. Headers are never shown (they carry the token).
  Other options: `--list` (the steps), `--from N` (start later), `--auto` (no pauses),
  `--server` (daily-server: you type passwords and codes). Like the rehearsal it uses the
  one-time enrollment and sells the car, so run it on a fresh stack (§0) and set up again after.
- **Browser, live diagram:** the console's **Live sequence diagram** (top of the page) draws
  each button press as it happens: Browser → Console → API → PDP and encrypted database, with
  the real handshake messages, the encrypted request, what the server checks, and the answer
  (red when refused). Press **Log in** to show the two-step login (password, then TOTP).

---

## 0. Set up (once before each demo, about 3 minutes)

In WSL:

```bash
cd /mnt/d/SystemsCyber/secure-telemetry && source .venv-wsl/bin/activate
bash tools/local_stack.sh reset          # only if a stack exists; answer y (deletes ~/st-local)
bash tools/local_stack.sh up
bash tools/local_stack.sh setup --auto   # accounts: admin owner service maker dealer buyer
curl -s -o /dev/null -w '%{http_code}\n' --cacert ~/st-local/ca/ca.pem https://127.0.0.1:9443/v1/me
```

The last line must print **401**. A 404 means an old API is still running from before a code
update: `bash tools/local_stack.sh down`, then `up` again.

**Do not run `tools/demo_rehearsal.sh` after this.** It uses the one-time enrollment and sells the
car, so the live demo would start from the wrong state. Rehearse first, then set up again.

### Browser

```bash
bash tools/local_stack.sh console        # leave it running; Ctrl-C stops it
```
Open **http://127.0.0.1:8088/** in Windows. Each panel has:

| Part | Use |
|---|---|
| user name box, **Log in** | Who this panel is. Locally only the name is needed (the console fills in the password and the 6-digit code) |
| status line | What happened, or what to do next |
| **asset** | `A-S01` (leave it) |
| **other user** | The other person for Grant, Offer, Invite and Redeem |
| **code** | Enrollment code (leave empty locally) or an invite code |
| **transfer id** | Filled by **Find my offer** |
| buttons | Who am I (roles) · Latest values · Last hour · Enroll with code · Grant to other user · Offer to other user · Find my offer · Accept offer · Invite other user · Redeem code as other user (local) · Who has access · Audit log |

Every card, newest on top: the TLS 1.3 handshake (ClientHello → ServerHello →
EncryptedExtensions → Certificate → CertificateVerify → Finished), the certificate it checked
(name, SHA-256 fingerprint, TLSv1.3, cipher), the encrypted request, the status, and the reply
with every password, code and session token shown as `***`.

### Terminal

Open two WSL windows. In **each**:
```bash
cd /mnt/d/SystemsCyber/secure-telemetry && source .venv-wsl/bin/activate && source tools/demo_env.sh --local
```
Tokens live only in the window that made them, so each person logs in in their own window.
Every `call` prints the reply and `[HTTP code]`.

### Two rules for both

- **Offer, accept, enroll, grant, revoke and invite** need a login from the last 5 minutes. If one
  answers 403 `stale_mfa`: browser, press **Log in** again; terminal, `reauth $TOKEN user`.
- `latest` can be empty (`"samples": []`) for about 20 s of each minute: the replay is in the
  window where the attacker's frames are dropped (scenario 7). Wait, or use **Last hour**.

---

## Overview

| # | Scenario | Shows | Ends with |
|---|---|---|---|
| 1 | TLS 1.3 only | Transport security | — |
| 2 | Logged in is not allowed | Authentication ≠ authorization (the Kia lesson) | — |
| 3 | Owner enrolls and reads | One-time enrollment; owner sees data | owner owns A-S01 |
| 4 | Share with a service shop | Least privilege, no re-sharing, revoke | — |
| 5 | Dealer takeover attempt | Only the owner sells, only the named buyer buys | — |
| 6 | Sell the car | Transfer cuts everyone off; buyer sees only new data | buyer owns A-S01 |
| 7 | Invite a new person and resell | Accounts by invitation, roles view | buyer1 owns A-S01 |
| 8 | Roles, access and audit | Who is who, who can see what, what happened | — |
| 9 | Spoofing on the bus | SA 0x27 frames dropped | — (terminal) |
| 10 | Stolen gateway key | One certificate = one vehicle (the Ziv lesson) | — (test) |

Run 3 before 4–8; run 6 before 7. Scenarios 1, 2, 9 and 10 can go anywhere.

---

## 1. TLS 1.3 only

**Browser.** Person A: `owner` → **Log in**. Open the first card: the handshake list ends in
Finished, the certificate line says **TLSv1.3** and **TLS_AES_256_GCM_SHA384**, and the server
name and fingerprint come from the project CA. There is no plain-HTTP way in.

**Terminal (A):**
```bash
echo | openssl s_client -connect 127.0.0.1:9443 -tls1_2 -CAfile $CA 2>&1 | grep -E 'alert|error' | head -2   # refused
echo | openssl s_client -connect 127.0.0.1:9443 -tls1_3 -CAfile $CA 2>&1 | grep -E '^ *Protocol|Verify return' # TLSv1.3, ok
curl -s --cacert $CA https://127.0.0.1:8443/health; echo "exit=$?"     # ingest without a client certificate: fails
```

**Point out:** TLS 1.2 is refused; gateways must also present their own certificate (mTLS).

## 2. Logged in is not allowed

**Browser.** Person B: `dealer` → **Log in** (both steps 200) → **Latest values** → **403**.
Then B: `maker` → **Log in** → **Last hour** → **403**. **Who am I** shows the label
(*Dealer*, *Manufacturer*) and no vehicles.

**Terminal (B):**
```bash
curl -s --cacert $CA -X POST $API/auth/register -w '  [HTTP %{http_code}]\n'   # 404: no self-registration
DEALER=$(login dealer)
call $DEALER GET "/assets/A-S01/telemetry?signal=engine_speed"               # 403
MAKER=$(login maker)
call $MAKER GET "/assets/A-S01/telemetry?signal=coolant_temp"                # 403
me $DEALER                                                                   # "account_role": "Dealer", "vehicles": []
```

**Point out:** a password and a TOTP code prove who you are, not what you may see. Labels such
as Dealer grant nothing; nobody can sign themselves up.

## 3. Owner enrolls and reads

**Browser.** Person A (`owner`, logged in): leave **code** empty → **Enroll with code** → **204**.
Press it again → **403** (the code works once). **Latest values** → 200 (newest engine values);
**Last hour** → 200 (stored history). Compare: Person B still `dealer` → **Latest values** → 403.

**Terminal (A):**
```bash
OWNER=$(login owner)
CODE=$(enrollment_code)
call $OWNER POST /assets/A-S01/enroll "{\"code\":\"$CODE\"}"               # 204
call $OWNER POST /assets/A-S01/enroll "{\"code\":\"$CODE\"}"               # 403: single use
call $OWNER GET "/assets/A-S01/latest?$SIG"                                  # 200, newest values
call $OWNER GET "/assets/A-S01/telemetry?signal=engine_speed"                # 200, last hour
```

**Point out:** the admin registered the car and printed a one-time code; whoever holds it first
becomes the owner. The admin itself can never enroll or touch an owned car.

## 4. Share with a service shop (least privilege)

**Browser.**
1. Person A (`owner`): **other user** = `service` → **Grant to other user** → **201** (shares
   `engine_speed`, stored and live, for one hour).
2. Person B: `service` → **Log in** → **Last hour** → **200**, only `engine_speed`.
3. B **Latest values** → **403**: that button also asks for `coolant_temp`, which was not granted,
   and one ungranted signal refuses the whole request.
4. B: **other user** = `dealer` → **Grant to other user** → **403**: a grantee cannot re-share.
5. A **Who has access** → the grant to service, with its signals and end time.

**Terminal:** A:
```bash
call $OWNER POST /assets/A-S01/grants \
  "{\"grantee\":\"service\",\"signals\":[\"engine_speed\",\"coolant_temp\",\"oil_pressure\"],\"modes\":[\"stored\",\"live\"],\"not_after\":$NA}"   # 201 {"grant_id": N}
```
B:
```bash
SERVICE=$(login service)
call $SERVICE GET "/assets/A-S01/latest?signal=coolant_temp"                 # 200
call $SERVICE GET "/assets/A-S01/latest?signal=vehicle_speed"                # 403: not granted
call $SERVICE POST /assets/A-S01/grants \
  "{\"grantee\":\"dealer\",\"signals\":[\"coolant_temp\"],\"modes\":[\"stored\"],\"not_after\":$NA}"   # 403: cannot re-share
```
To revoke (A, terminal only): `call $OWNER DELETE /assets/A-S01/grants/N` with N from the
grant reply → 204; service is then refused.

## 5. Dealer takeover attempt

**Browser.** Person B: `dealer` → **Log in**. **other user** = `dealer` → **Offer to other
user** → **403** (only the owner offers). Type `1` in **transfer id** → **Accept offer** → **403**
(no offer names the dealer).

**Terminal (B):**
```bash
call $DEALER POST /assets/A-S01/transfers '{"buyer":"dealer"}'              # 403
call $DEALER POST /transfers/1/accept                                         # 403
```

**Point out:** in the Kia case a dealer account could take over a car. Here the dealer label
gives no path to ownership.

## 6. Sell the car

**Browser.**
1. Person A (`owner`): **other user** = `buyer` → **Offer to other user** → **201** `{"transfer_id": 1}`.
2. Person B: `buyer` → **Log in** → **Who am I** → role *Prospective owner* on A-S01.
3. B **Find my offer** → the transfer id fills in → **Accept offer** → **204**.
4. Compare: A **Latest values** → **403** (cut off at once); B **Latest values** / **Last hour**
   → **200** with `"epoch": 2` (only data from the new ownership). If you did scenario 4,
   `service` is now refused too.

**Terminal.** A:
```bash
offer $OWNER buyer                                   # 201; prints the transfer id
```
B:
```bash
BUYER=$(login buyer)
me $BUYER                                            # role "Prospective owner"
TID=$(pending $BUYER) && accept $BUYER $TID          # 204
call $BUYER GET "/assets/A-S01/telemetry?signal=engine_speed"   # 200, "epoch": 2
```
A:
```bash
call $OWNER GET "/assets/A-S01/latest?signal=engine_speed"      # 403: the old owner is out
```

**Point out:** the transfer moves the epoch from 1 to 2. Old grants and the old owner belong to
epoch 1, so they stop working instantly, and the buyer cannot read the previous owner's data.

## 7. Invite a new person and resell (buyer → buyer1)

After scenario 6, `buyer` owns the car, so `buyer` may invite (so may any dealer).

**Browser.**
1. Person B (`buyer`): **other user** = `buyer1` → **Invite other user** → **201**. B's panel shows
   "hand this code to buyer1: …". Person A's panel is prepared automatically: its **code** and
   **other user** (`buyer1`) are filled in and its status says the invite is ready.
2. Person A → **Redeem code as other user (local)** → **201**, status "buyer1 saved to the local
   credential store". A's user name box now says `buyer1`.
3. A → **Log in** (as buyer1) → **Who am I** → *Individual*, no vehicles.
4. B → **other user** = `buyer1` → **Offer to other user** → 201 (press **Log in** first if it
   says `stale_mfa`).
5. A → **Find my offer** → **Accept offer** → 204 → **Who am I** → *Vehicle owner*.
6. B → **Latest values** → 403 (the seller is out).

**Terminal.** B:
```bash
reauth $BUYER buyer
CODE1=$(invite $BUYER buyer1); echo "$CODE1"         # 201; this is the code to hand over
```
A (paste the code where it says PASTE-CODE-HERE):
```bash
redeem buyer1 'PASTE-CODE-HERE'                      # 201; locally the password is made and saved
BUYER1=$(login buyer1)
me $BUYER1                                           # Individual, "vehicles": []
```
B:
```bash
reauth $BUYER buyer && offer $BUYER buyer1           # 201
```
A:
```bash
reauth $BUYER1 buyer1
TID2=$(pending $BUYER1) && accept $BUYER1 $TID2      # 204
me $BUYER1                                           # "Vehicle owner"
```

**Where are buyer1's password and code?** After a successful redeem, buyer1 is added to the same
files as the other accounts: `~/st-local/credentials/credentials.txt`,
`credentials.json` and `bitwarden-import.csv` (`bash tools/local_stack.sh creds` opens the
text file; `bash tools/local_stack.sh otp buyer1` prints its current code). If buyer1 is not
there, the redeem did not happen: look for a 201 **redeem** card (browser) or "redeem: buyer1
created" (terminal).

**Point out:** nobody signs up alone. A dealer or a current owner invites; the code is single use,
valid 24 h and stored only as a hash; the new person sets their own password and TOTP and starts
with nothing. Cars still change hands only by enrollment or by the owner's transfer.

## 8. Roles, access and audit

**Browser.** Any panel → **Who am I (roles)**: account label and role per vehicle (Vehicle
owner, Prospective owner, Grantee). The current owner → **Who has access** (owner, live grants,
pending transfer) and **Audit log** (every allowed and denied action of this ownership, with
the reason). Anyone else pressing those two → 403.

**Terminal:**
```bash
me $BUYER1                                            # my label and vehicles
access $BUYER1                                        # the current owner only
call $BUYER1 GET /assets/A-S01/audit                  # this ownership's events, with reasons
```

## 9. Spoofing on the bus (terminal)

```bash
gateway_health                     # or: bash tools/local_stack.sh status
```
The line shows `mitm_dropped` above 0: frames from source address 0x27 (the attacker's device in
the S01 log) were dropped, and each signal is accepted only from its one expected sender. In the
browser this is the reason **Latest values** is sometimes briefly empty.

**Point out:** a CAN source address is not proof of identity; the gateway pins senders and drops
the known attacker, but an ECU on the bus could still lie (weakness W3).

## 10. A stolen gateway key opens one vehicle only (test)

```bash
python -m pytest -q tests/pentest/test_attacks.py::test_spoofed_gateway_cannot_inject_for_another_vehicle
```
The A-ENG-45 gateway certificate is refused (403) when it publishes for A-S01, and the attempt
is audited as `wrong_asset`. Shown as a test because a live run would mean copying a gateway key.

---

## Start again

Browser: Ctrl-C the console. Then, for both ways:
```bash
bash tools/local_stack.sh reset && bash tools/local_stack.sh up && bash tools/local_stack.sh setup --auto
bash tools/local_stack.sh console        # browser only
```
In the terminals, `source tools/demo_env.sh --local` again (old tokens are gone).

## When something answers differently

| You see | Why | Do |
|---|---|---|
| **Who am I** → 404 | The API is older than the console (started before a code update) | `bash tools/local_stack.sh down`, `up`; the `curl` check in §0 must print 401 |
| **Enroll** → 403 on the first press | The car was enrolled already (often by a rehearsal) | Start again |
| **Offer** → 403 `forbidden` | This account is not the current owner (sold already, or never enrolled) | **Who am I** shows who owns what |
| **Offer/Accept/Grant/Invite** → 403 `stale_mfa` | Login older than 5 minutes | **Log in** again / `reauth` |
| "no offer for buyer yet" | The owner has not pressed **Offer** to this user | Offer first, then **Find my offer** |
| "no transfer id yet" | **Accept** before **Find my offer** | Press **Find my offer** |
| "put the invite code in the code field" | Redeem without a code | Invite again from the other panel, or paste the code |
| buyer1 missing from `credentials.txt` | Redeem never succeeded | Redeem (201), then look again |
| `latest` → `"samples": []` | The replay's attacker window | Wait 20–30 s or use **Last hour** |
| 401 after a pause | Session idle more than 15 minutes | **Log in** / `login` again |

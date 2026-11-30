# How-to guide: run, check, deploy, demo and submit Secure Telemetry

Step-by-step, in the order you do them. Each part says how long it takes and
what you should see when it worked. For features, who can do what, every command and
questions and answers see [`user-guide.md`](user-guide.md); each demo scenario in the browser
and in the terminal is in [`demo-scenarios.md`](demo-scenarios.md); every abbreviation is in
[`glossary.md`](glossary.md).

**On Windows, everything runs in WSL (Ubuntu).** Native Windows does not work:
`pip` finds no `sqlcipher3-binary` wheel for Windows, and PowerShell cannot
`cd /mnt/d/...`. Open the **Ubuntu** terminal, not PowerShell. The repository is
at `/mnt/d/SystemsCyber/secure-telemetry` there. Keys, certificates and the
local test stack live in your WSL home (`~`), never on `/mnt/c` or `/mnt/d`:
Windows drives show every file as readable by everyone, and the services refuse
key files like that.

| Part | What | Where | Time |
| --- | --- | --- | --- |
| 1 | Get the code and install the tools | laptop (WSL) | 15 min |
| 2 | Run every check (lint, types, security, tests, TLA+) | laptop (WSL) | 15 min |
| **A** | **Option A: run the whole system on the laptop with the S01 replay** | laptop (WSL) | 30 min |
| **B** | **Option B: deploy to daily-server, S01 replay plus the live lab boards** | daily-server | 2–3 h |
| 3 | Build the submission zip and push | laptop (WSL) | 10 min |

**Which option?** Do **A first**. It runs the same three services, the same CLI
and the same demo commands as daily-server, on `127.0.0.1` with a throwaway CA,
so you find problems before touching the server. Nothing leaves the laptop.
Then do **B** for the real deployment, the live boards and the recorded evidence.
A also works as a fallback demo if daily-server is down on the day.

---

## Part 1. Get the code and install the tools (15 min)

1. Open the Ubuntu (WSL) terminal and go to the repository:
   ```bash
   cd /mnt/d/SystemsCyber/secure-telemetry
   git switch feature/secure-telemetry
   git pull --ff-only
   ```
   You should see `Already up to date.` or a fast-forward. If git says a merge is in
   progress, run `git merge --abort` first, then `git pull --ff-only`.
   If git asks for a GitHub password: GitHub no longer accepts passwords. Sign in once with the
   GitHub CLI:
   ```bash
   sudo apt install -y gh
   gh auth login        # GitHub.com, HTTPS, "Login with a web browser"
   gh auth setup-git
   ```
   WSL cannot open a browser itself: open https://github.com/login/device in Windows and type the
   one-time code it prints. `gh` stores the token in plain text in `~/.config/gh/hosts.yml`, so keep
   your WSL account to yourself.
2. Install the system packages (Java runs TLA+ and PlantUML):
   ```bash
   sudo apt update
   sudo apt install -y python3-venv openjdk-21-jre-headless openssl curl
   java -version        # 11 or newer
   ```
   If apt asks for a versioned venv package (for example `python3.14-venv`), install that one.
3. Make a WSL virtual environment (separate from the Windows `.venv`; both are git-ignored) and
   install the dependencies (Python 3.10 or newer):
   ```bash
   python3 -m venv .venv-wsl
   source .venv-wsl/bin/activate
   pip install -r requirements-dev.txt
   ```
   Run `source .venv-wsl/bin/activate` again in every new terminal.
4. TLA+ tools: the jar is already at `.superpowers/tools/tla2tools.jar` (git-ignored).
   On another machine, download `tla2tools.jar` from
   https://github.com/tlaplus/tlaplus/releases and put it in the same place.
5. PlantUML (only to re-render the SysML and evidence diagrams). Yours is at
   `C:\plantUML\plantuml.jar`, which WSL sees as `/mnt/c/plantUML/plantuml.jar`.
   A Windows-style path such as `c\plantUML\plantuml.jar` does not work in WSL.
6. Set both paths for this terminal, and add the same two lines to `~/.bashrc` to keep them:
   ```bash
   export TLA2TOOLS=/mnt/d/SystemsCyber/secure-telemetry/.superpowers/tools/tla2tools.jar
   export PLANTUML_JAR=/mnt/c/plantUML/plantuml.jar
   ```

## Part 2. Run every check (15 min)

1. The full quality gate (ruff, mypy, bandit, pip-audit, secret scan, pytest):
   ```bash
   bash tools/check.sh
   ```
   Working: each `==> Ruff / Mypy / Bandit / Dependency audit / Secret scan / Pytest` header is
   followed by no errors, the script exits 0, and the last line is the pytest summary.
   Offline? `ST_ALLOW_OFFLINE_AUDIT=1 bash tools/check.sh` skips only pip-audit and says so.
2. The test suite on its own, by tier:
   ```bash
   pytest -q -rs                              # everything except e2e/conformance; -rs lists why tests were skipped
   pytest -q tests/unit                       # fast, about 40 s
   pytest -q tests/pentest tests/acceptance   # the attack and stakeholder scenarios
   ```
   Expected on the current branch: **386 passed, 1 skipped** with `TLA2TOOLS` set and Java
   installed (the skip is a Windows-only test). While the Option A stack is running, one more test
   skips ("a service is listening on 8443 or 9443"); that is expected. Without them: **381 passed, 6 skipped**; the 5
   extra skips are the TLA+ tests, and `-rs` says "set TLA2TOOLS ... and install java".
3. The TLA+ model checks through pytest (good model plus four broken ones):
   ```bash
   pytest -q tests/regression/test_reg_d5_model_can_fail.py
   ```
   Expected: **5 passed**, about 4 minutes (the good configuration explores 716,048 states).
   **5 skipped** means `TLA2TOOLS` is not set in this terminal or `java` is missing (Part 1).
4. Or run TLC by hand to show it live:
   ```bash
   J=.superpowers/tools/tla2tools.jar
   java -cp $J tlc2.TLC -workers 2 -config models/TelemetryPolicy.cfg models/TelemetryPolicy.tla
   java -cp $J tlc2.TLC -workers 2 -config models/TelemetryPolicy_bug_buyer.cfg models/TelemetryPolicy.tla
   ```
   The first ends with `No error has been found` (about 2.5 minutes). The second ends with
   `Action property TransferOnlyToNamedBuyer is violated`, which shows the model can catch a broken
   check. It also writes a `models/TelemetryPolicy_TTrace_*.tla` trace file; git ignores it.
   Daniel's device-side models run the same way; their expected results are in `models/results.md`
   (for example `OwnershipTransferAsync.cfg` with `OwnershipTransferAsync.tla`: no error, 3,716,288 distinct states; the largest model, so allow several minutes).
5. Optional: re-render the SysML diagrams with `bash tools/render_sysml.sh`. The SVGs land in `docs/sysml/rendered/`.
6. If `test_rate_limit_429` fails with `ConnectionResetError`: it fired 60 requests from 40 threads
   and failed once on a 32-core machine. The ingest listen backlog has since been raised from 5 to 128.
   To check it on your machine, run it 20 times:
   ```bash
   for i in $(seq 20); do pytest -q tests/integration/test_ingest.py -k rate_limit_429 | tail -1; done | sort | uniq -c
   ```
   Expected: `20 1 passed`. Anything else: send the failing output.

---

## Option A. Run the whole system on the laptop with the S01 replay (30 min)

`tools/local_stack.sh` starts ingest (`127.0.0.1:8443`), the API (`127.0.0.1:9443`) and the
`A-S01` replay gateway, the same programs and flags as the systemd units on daily-server. Its CA,
keys, database and logs go in `~/st-local` (set `ST_LOCAL` to use another Linux folder). The script
refuses a folder inside the repository or on a Windows drive.

### A1. Start it (2 min)

```bash
bash tools/local_stack.sh up
```
The first run makes a throwaway CA, the server certificate, the `A-S01` gateway certificate and the
two database keys. Working, the last lines are (paths print in full):
```
started ingest (pid ..., log ~/st-local/logs/ingest.log)
started api (pid ..., log ~/st-local/logs/api.log)
started gateway-A-S01 (pid ..., log ~/st-local/logs/gateway-A-S01.log)
replaying .../tests/fixtures/s01_excerpt.log at speed 1 (looping)
Next: bash tools/local_stack.sh setup   (until then the gateway gets 403, which is expected)
```

### A2. Create the accounts and register A-S01 (1–5 min)

Pick one of the two ways.

**Quick (recommended for local testing): generated passwords, saved to files**
```bash
bash tools/local_stack.sh setup --auto
```
It creates `admin`, `owner`, `service`, `maker`, `dealer` and `buyer` with random passwords,
registers A-S01, restarts ingest, and writes three files to `~/st-local/credentials/` (owner-only):

| File | What it is for |
| --- | --- |
| `credentials.txt` | Read in Notepad: every username and password, the A-S01 enrollment code, the TOTP links |
| `bitwarden-import.csv` | Bitwarden import: one login per account, with its TOTP, in the folder "Secure Telemetry (local)" |
| `credentials.json` | The source of the other two and of `otp` |

Then:
```bash
bash tools/local_stack.sh creds            # opens credentials.txt in Notepad
bash tools/local_stack.sh otp              # the current 6-digit code for every account
bash tools/local_stack.sh otp owner        # one account
bash tools/local_stack.sh otp --watch      # refreshes every second; Ctrl+C to stop
```
If a code has fewer than 5 seconds left, wait for the next one. To use Bitwarden instead: in the
web vault, **Tools → Import data → File format: Bitwarden (csv)**, and pick the file at the Windows
path `setup --auto` prints (`\\wsl.localhost\Ubuntu\home\<you>\st-local\credentials\bitwarden-import.csv`).
Bitwarden then shows each account's code too.

These files hold both factors together, so they are only for this throwaway local stack. `setup
--auto` refuses to touch accounts it did not make, and `reset` deletes the files with everything else.
For daily-server, keep using your authenticator app and passwords you choose (B2).

**By hand: the same CLI as on daily-server**
```bash
bash tools/local_stack.sh setup
```
1. **Admin.** Type a new admin password (**at least 12 characters**). Scan the printed `otpauth://`
   link into your authenticator app and name the entry "ST local admin".
2. **Register A-S01.** Type the admin password and the current 6-digit code. Write down the
   **enrollment code** it prints; the owner needs it in A4. Ingest restarts to load the new policy.
3. **Demo accounts** `owner`, `service`, `maker`, `dealer`, `buyer`. Each asks for the admin password
   and a code, then the new user's password. Add each printed link to the app.

**A code works once: wait for the next 30-second code before each command.** A short password, or a
reused or mistyped code, stops `setup` with a one-line `refused:` or `admin login failed`. Run it
again: it skips what already exists and carries on.

### A3. Check it (1 min)

```bash
bash tools/local_stack.sh status
```
Working: three `running` lines, `smoke: 8 passed, 0 failed` (the server's ninth check is systemd,
which does not apply here), and a health line where `samples` and `uplink sent` grow,
`mitm_dropped` is above 0, and `failures` stops growing after `setup`.

### A4. Run the demo locally (12 min)

1. Rehearse it unattended first (1 min). It runs every command of `docs/demo-runbook.md` §1–§7 and §6b (invite and resell), and
   checks each expected answer:
   ```bash
   bash tools/demo_rehearsal.sh       # expect: rehearsal: 36 passed, 0 failed
   ```
   It uses up the one-time enrollment, so make a fresh stack before the real run:
   ```bash
   bash tools/local_stack.sh reset && bash tools/local_stack.sh up && bash tools/local_stack.sh setup --auto
   ```
2. Then run the demo by hand, following `docs/demo-runbook.md` from §0 and starting with
   ```bash
   cd /mnt/d/SystemsCyber/secure-telemetry && source tools/demo_env.sh --local
   ```
   With `--local`, `login` takes each password and a fresh code from `~/st-local/credentials`, and
   `enrollment_code` reads the A-S01 code, so nothing is typed. Paste the runbook blocks as they
   are: they have no placeholders to edit. Skip the `systemctl` lines in "Before the demo";
   `status` (A3) covers them.

If `latest` comes back with `"samples": []`, the replay is in the excerpt's MITM window (about 30 s
of every 60 s loop): the attack frames are dropped, so there is no fresh engine data. Wait 20–30 s and
repeat; `/telemetry` (last hour) always has data. The same applies on daily-server.

### A5. End-to-end and conformance tests against the local stack (1 min)

```bash
ST_BASE_URL=https://127.0.0.1:9443 ST_CA=$HOME/st-local/ca/ca.pem pytest -q -m "e2e or conformance" tests
```
Expected: `2 passed`.

### A6. Replay your full S01 drive log (optional, 10 min)

The fixture is a 5,299-frame excerpt. To replay the whole 738 MB drive in `CAN_Data/S01_bb`:
```bash
bash tools/local_stack.sh down
bash tools/local_stack.sh up --replay /mnt/d/SystemsCyber/secure-telemetry/CAN_Data/S01_bb --speed 1
```
The file is read in place from the Windows drive, which is fine because it is data, not a key.
Nothing is copied or committed: `CAN_Data/` is git-ignored and the archive builder refuses it.
Measured: about 1,400 frames/s, with thousands of SA 0x27 frames dropped in the first minute.
`--speed 5` plays five times faster (timestamps are scaled so they stay inside the server's
time window). Pauses longer than 1 s in the log are shortened to 1 s; `--max-gap 5` keeps up to 5 s.
`bash tools/local_stack.sh restart` keeps the file and speed you chose.

### A7. Stop or start over

```bash
bash tools/local_stack.sh down     # stop all three; the data stays for next time
bash tools/local_stack.sh up       # start again (no setup needed)
bash tools/local_stack.sh reset    # stop and delete ~/st-local; asks first
```
After `reset` the next `up` makes a new CA, so run `setup` again and remove the old entries from
the authenticator app.

### A8. Two people, and the browser console (optional, 10 min)

**Two terminals.** Accounts, invitations and the two-person resale are in `docs/demo-runbook.md`
§6b. Each terminal runs `source tools/demo_env.sh --local` itself (tokens are per shell), so one
window can be the seller and the other the buyer. The same section shows how a second person on
another PC joins the daily-server demo through an SSH tunnel.

**Browser console.** The console is a local web page with two side-by-side panels, Person A and
Person B. Each panel logs in as any account and presses buttons for the same actions as the shell
helpers. For every request it shows the real TLS 1.3 handshake, captured from the actual
connection (ClientHello, ServerHello, EncryptedExtensions, Certificate, CertificateVerify,
Finished), the server certificate it verified, and the HTTP status. Passwords, codes and session
tokens never reach the page: sessions stay inside the console process, and replies are redacted.
```bash
bash tools/local_stack.sh console          # then open http://127.0.0.1:8088/ in Windows
```
With `setup --auto` credentials, Log in needs only the user name; Enroll fills in the A-S01 code;
Redeem creates the invitee with a generated password and saves it, so their Log in works next. A
transfer story to try: A=owner Log in, Enroll, Who has access; A sets other user=buyer, then
Offer (a 403 means the login is more than 5 minutes old: press Log in again);
B=buyer Log in, Find my offer, Accept offer; A Latest values (403, cut off).

The console binds 127.0.0.1 only, refuses any other `Host` header, and every button press carries a
per-launch token from the page, so another site open in the browser cannot drive it. Ctrl-C stops it;
the stack keeps running.

On daily-server, use it from a laptop through the tunnel in the runbook's two-PC setup (§6b steps
1–3, all inside WSL, with the local stack down so port 9443 is free), then
`python3 tools/demo_console/app.py --ca ~/st-ca.pem` (after `pip install -r requirements.txt` in
the repository's virtual environment), and type the password and 6-digit code in the
panel's login row. Redeem is terminal-only there (`redeem USER CODE` shows the QR code once).

---

## Option B. Deploy to daily-server: S01 replay plus the live lab boards

### B0. SSH from WSL (10 min)

Your `~/.ssh/config` with `daily-server` and the board aliases (`beacon_4`, `beacon_46`,
`beaglebone`, ...) is on the Windows side, in `C:\Users\Dev\.ssh`. WSL has its own `~/.ssh`, so copy
it once:
```bash
mkdir -p ~/.ssh && chmod 700 ~/.ssh
cp /mnt/c/Users/Dev/.ssh/config /mnt/c/Users/Dev/.ssh/id_rsa ~/.ssh/
cp /mnt/c/Users/Dev/.ssh/known_hosts ~/.ssh/ 2>/dev/null || true
chmod 600 ~/.ssh/config ~/.ssh/id_rsa
ssh daily-server hostname           # prints the server's name
```
Your config uses `IdentityFile ~/.ssh/id_rsa`, which works unchanged in WSL. A line with a Windows
path (`C:\...`) would need to become `~/.ssh/...`.
Optional, before deploying: check that a board is up and its bus is live. This only listens, for 5
seconds, through `ProxyJump daily-server`:
```bash
ssh beacon_4 'timeout 5 candump -L can0' | head -3      # candump lines = live bus
```
Your laptop reaches the boards through `ProxyJump`, with your own key. The gateways on daily-server
already sit on the board subnet, so their `ssh_config` (B1 step 3) has **no ProxyJump**, and uses one
restricted key per board instead of `id_rsa`.

### B1. Make the certificates on the laptop (15 min)

The CA private key never leaves the laptop. Use a folder in your WSL home, outside the repo
(this is a different CA from Option A's throwaway one).

1. Create the CA, the server certificate and one gateway certificate per asset:
   ```bash
   mkdir -p -m 700 ~/st-secrets ~/st-secrets/deploy
   python deploy/pki/make_ca.py   --out ~/st-secrets/ca
   python deploy/pki/make_leaf.py --ca ~/st-secrets/ca --name server --kind server --out ~/st-secrets/deploy
   for a in A-ENG-45 A-DET-46 A-BRK-51 A-S01; do
     python deploy/pki/make_leaf.py --ca ~/st-secrets/ca --name gw-$a --kind gateway --out ~/st-secrets/deploy
   done
   cp ~/st-secrets/ca/ca.pem ~/st-secrets/deploy/
   echo '{"clients": {}}' > ~/st-secrets/deploy/access-policy.json
   ```
2. Write one environment file per asset into `~/st-secrets/deploy/`:
   ```bash
   echo 'GATEWAY_SOURCE_ARGS=--source replay --replay /opt/secure-telemetry/app/tests/fixtures/s01_excerpt.log --speed 1 --loop' > ~/st-secrets/deploy/A-S01.env
   echo 'GATEWAY_SOURCE_ARGS=--source ssh --ssh-host beacon_4 --iface can0'   > ~/st-secrets/deploy/A-ENG-45.env
   echo 'GATEWAY_SOURCE_ARGS=--source ssh --ssh-host beacon_46 --iface can0'  > ~/st-secrets/deploy/A-DET-46.env
   echo 'GATEWAY_SOURCE_ARGS=--source ssh --ssh-host beaglebone --iface can1' > ~/st-secrets/deploy/A-BRK-51.env
   ```
3. Write `~/st-secrets/deploy/ssh_config`: one block per board, for the gateway user `tgw` on
   daily-server. HostName, User and the old-algorithm lines come from your own config; there is
   **no ProxyJump** (the gateways already run on daily-server), and each block uses that board's
   own restricted key from B3:
   ```
   Host beacon_4
       HostName 192.168.1.45
       User delijah4
       IdentityFile /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-ENG-45
       IdentitiesOnly yes
       StrictHostKeyChecking yes
       KexAlgorithms +diffie-hellman-group14-sha1
       HostKeyAlgorithms +ssh-rsa
       PubkeyAcceptedAlgorithms +ssh-rsa
       MACs +hmac-sha1
       Ciphers +aes128-cbc

   Host beacon_46
       HostName 192.168.1.46
       User vlynn17
       IdentityFile /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-DET-46
       # IdentitiesOnly, StrictHostKeyChecking and the five algorithm lines as above

   Host beaglebone
       HostName 192.168.1.51
       User ssoman
       IdentityFile /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-BRK-51
       # IdentitiesOnly, StrictHostKeyChecking and the five algorithm lines as above
   ```
   Write all the lines out in the real file; the comments only shorten this guide. You can do this
   step later, in B3. The board accounts belong to their owners: ask before adding a key.
4. Copy the folder to daily-server and lock it down:
   ```bash
   ssh daily-server 'mkdir -p -m 700 ~/st-secrets'
   scp -r ~/st-secrets/deploy daily-server:st-secrets/
   ssh daily-server 'chmod -R go-rwx ~/st-secrets'
   ```

### B2. Deploy to daily-server (30 min)

1. Log in, install what the deployment needs, and get the code:
   ```bash
   ssh daily-server
   sudo apt install -y git rsync python3-venv openssl curl tcpdump
   git clone https://github.com/devanshusanghani/secure-telemetry.git && cd secure-telemetry
   git switch feature/secure-telemetry
   ```
2. Install and start the services. This creates the `tsrv`/`tgw` users, the database keys and
   the systemd units:
   ```bash
   sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh
   ```
   Working: the final status lists `st-ingest` and `st-api` as active. The gateways start too;
   they get 403 until their asset is registered in step 4, which is expected.
   (`deploy.sh` copies the code, so pull or re-clone the branch before a redeploy.)
3. Create the first admin from the app directory (the service environment holds the
   dependencies; the package is imported from there):
   ```bash
   cd /opt/secure-telemetry/app
   ST="sudo -u tsrv /opt/secure-telemetry/venv/bin/python -m secure_telemetry cli"
   DB="--db /var/lib/secure-telemetry/telemetry.db --db-key /etc/secure-telemetry/server/k_db.bin"
   $ST $DB bootstrap-admin --username admin
   ```
   Scan the printed `otpauth://` link into an authenticator app. It is shown once.
4. Register each asset. Every command asks for the admin password and a TOTP code;
   **a code works once, so wait for the next 30-second code between commands.**
   ```bash
   for a in A-S01 A-ENG-45 A-DET-46 A-BRK-51; do
     $ST $DB --admin admin register-asset --asset $a \
       --gateway-cert /etc/secure-telemetry/server/gateway-certs/gw-$a.pem \
       --policy /etc/secure-telemetry/server/access-policy.json
   done
   sudo systemctl restart st-ingest      # reload the access policy
   ```
   Each one prints an **enrollment code**. Write them down; the owner needs the A-S01 code in the demo.
5. Create the demo accounts (simulated identities; the organisation label grants nothing):
   ```bash
   $ST $DB --admin admin create-user --username owner   --org individual
   $ST $DB --admin admin create-user --username service --org service
   $ST $DB --admin admin create-user --username maker   --org manufacturer
   $ST $DB --admin admin create-user --username dealer  --org dealer
   $ST $DB --admin admin create-user --username buyer   --org individual
   cd -
   ```
   Add each printed TOTP link to the authenticator app.
6. Check the replay gateway is delivering:
   ```bash
   journalctl -u st-gateway@A-S01 -o cat -n 3
   ```
   Working: a `health=... pipeline=... uplink=...` line with `samples` growing and `mitm_dropped` above 0.

### B3. Connect the live lab boards, read-only (20 min per board)

Never install anything on the boards and never transmit on their bus. The board accounts belong to
their owners (delijah4, vlynn17, ssoman): ask before adding a key. If someone says no, use your
team's own devices instead, `beacon47` (192.168.1.47, user `waydan`) or `bbb48` (192.168.1.48,
user `dev`): the same steps, with that HostName and User in the `Host` block.

1. Make one key per board (as `tgw`):
   ```bash
   sudo -u tgw ssh-keygen -t ed25519 -N '' -C "st-gateway A-ENG-45" \
     -f /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-ENG-45
   ```
   Old Beacons (dropbear) may need `-t rsa -b 3072`.
2. Add the public key to the board's `~/.ssh/authorized_keys` with the forced command
   (`can0` on beacon_4 and beacon_46, `can1` on the BeagleBone). After the options, paste the
   **whole** line from the `.pub` file (`ssh-ed25519 AAAA... st-gateway A-ENG-45`, or `ssh-rsa ...`
   for an RSA key):
   ```bash
   sudo cat /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-ENG-45.pub
   ```
   ```
   command="candump -L can0",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... st-gateway A-ENG-45
   ```
3. Make sure its `Host` block is in `~/st-secrets/deploy/ssh_config` (B1 step 3) and redeploy with
   `sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh`.
4. Pin the board's host key for `tgw`, after checking it against the one your laptop already trusts:
   ```bash
   ssh-keyscan 192.168.1.45 > /tmp/beacon_4.keys 2>/dev/null
   ssh-keygen -lf /tmp/beacon_4.keys            # on daily-server
   ssh-keygen -lF 192.168.1.45                  # on the laptop (WSL); the fingerprints must match
   sudo -u tgw tee -a /etc/secure-telemetry/gateway/home/.ssh/known_hosts < /tmp/beacon_4.keys > /dev/null
   ```
   (`sudo -u tgw ssh-keyscan ... >> file` does not work: the `>>` runs as you, not as `tgw`.)
5. Prove the key can only read:
   ```bash
   sudo -u tgw timeout 5 ssh -T beacon_4 | head -3               # candump lines only
   sudo -u tgw timeout 5 ssh -T beacon_4 'cansend can0 123#00' | head -3   # still candump: the command is forced
   sudo -u tgw ssh -T -W 127.0.0.1:22 beacon_4 < /dev/null       # "administratively prohibited": no forwarding
   ```
6. Restart that board's gateway and check its health line:
   ```bash
   sudo systemctl restart st-gateway@A-ENG-45
   journalctl -u st-gateway@A-ENG-45 -o cat -n 3          # health={'state': 'ok', ...}
   ```
   A quiet bus shows `no_frames`; that is reported, not an error.

### B4. Smoke test, e2e and the conformance probe (10 min)

1. Smoke test (no credentials, no sudo):
   ```bash
   bash deploy/smoke.sh
   ```
   Working: `smoke: 9 passed, 0 failed`.
2. End-to-end and conformance tests from a separate test environment (the service
   environment has no test tools):
   ```bash
   python3 -m venv ~/st-dev && ~/st-dev/bin/pip install -q -r requirements-dev.txt
   ST_BASE_URL=https://127.0.0.1:9443 ST_CA=/etc/secure-telemetry/ca.pem \
     ~/st-dev/bin/python -m pytest -m "e2e or conformance" tests
   ```
3. If the instructor's probe arrives, run it unchanged against `https://127.0.0.1:9443`
   from a daily-server shell. The services listen on loopback only.

### B5. Run the demo (12 min)

Follow `docs/demo-runbook.md` step by step. In short:

1. Paste the shell helpers (§0). They send passwords, codes and tokens on stdin so they never
   show up in `ps`.
2. TLS 1.2 is refused and TLS 1.3 works (§1).
3. Dealer and manufacturer get 403 despite being logged in, and there is no registration route (§2).
4. Owner enrolls A-S01 with its code and reads (§3).
5. Owner grants service three engine signals; service reads them, is refused vehicle speed, and cannot re-share (§4).
6. Dealer cannot offer or accept a transfer (§5).
7. Owner offers to buyer; buyer accepts; old owner and service lose access; buyer sees only new data (§6).
8. Gateway log shows SA 0x27 frames dropped (§7).

The table at the end of the runbook lists what to do if a step misbehaves.

### B6. Record the evidence diagrams (20 min)

For each of the six scenarios in `evidence/README.md`:

1. Start a capture:
   ```bash
   mkdir -p evidence/raw evidence/sequence
   sudo tcpdump -i lo -w evidence/raw/dealer.pcap 'tcp port 8443 or tcp port 9443' &
   ```
2. Run the scenario from the demo runbook.
3. Stop the capture and save the logs:
   ```bash
   sudo pkill -INT -x tcpdump
   journalctl -u st-api -u st-ingest -o cat --since -10min > evidence/raw/dealer.log
   ```
4. Turn it into a labeled sequence diagram:
   ```bash
   python3 tools/pcap_to_sequence.py --pcap evidence/raw/dealer.pcap --log evidence/raw/dealer.log \
     --out evidence/sequence/dealer --title "Dealer takeover attempt"
   java -jar "$PLANTUML_JAR" -tsvg evidence/sequence/dealer/sequence.puml
   ```
   daily-server has no PlantUML: copy `sequence.puml` to the laptop
   (`scp daily-server:secure-telemetry/evidence/sequence/dealer/sequence.puml evidence/sequence/dealer/`)
   and run the `java -jar` line there, with `PLANTUML_JAR` from Part 1.
   ```
   ```
   Commit only `evidence/sequence/`. `evidence/raw/` is git-ignored and refused by the archive builder.

---

## Part 3. Build the submission zip and push (10 min)

1. Commit everything you want submitted (`git status` should be clean).
2. Build the archive from that commit:
   ```bash
   bash tools/build_archive.sh HEAD ~/secure-telemetry-submission.zip
   ```
   Working: `OK: .../secure-telemetry-submission.zip (<commit>)`. A `REFUSED:` line names the
   file that must not be submitted (key, database, capture, raw CAN data, or an unaudited secret).
3. Push and update the pull request:
   ```bash
   git push
   ```

---

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| `pip install` fails on `sqlcipher3-binary` in PowerShell | No Windows wheel | Use the Ubuntu (WSL) terminal (Part 1) |
| `Set-Location: Cannot find path 'D:\d\...'` | A WSL/Git Bash `cd` typed into PowerShell | Open Ubuntu and `cd /mnt/d/SystemsCyber/secure-telemetry` |
| `.venv/bin/activate: No such file` in WSL | `.venv` is the Windows venv | Use `.venv-wsl` (Part 1 step 3) |
| `Password authentication is not supported` on pull/push | GitHub needs a token | `gh auth login`, then `gh auth setup-git` (Part 1 step 1) |
| TLA+ tests show `sssss` | `TLA2TOOLS` not set in this terminal, or no `java` | Part 1 steps 2 and 6; `pytest -rs` shows the reason |
| `java -jar "$PLANTUML_JAR"` cannot find the jar | Windows-style path | `export PLANTUML_JAR=/mnt/c/plantUML/plantuml.jar` |
| `local_stack: ... is on a Windows drive` / `inside the repository` | `ST_LOCAL` points at `/mnt/...` or into the repo | Unset it (default `~/st-local`) |
| `local_stack: port 8443 is in use by another program` | Another program, or a stack started by a different `ST_LOCAL` | Stop it, or `ss -ltnp \| grep 8443` to find it |
| `local_stack: ... unfinished first run` | The first `up` was interrupted | `bash tools/local_stack.sh reset`, then `up` |
| `latest` returns `"samples": []` | Owner not enrolled yet, or no sample in the last 10 s | Enroll (runbook §3); check the health line (A3 or B2 step 6) |
| `ssh daily-server` asks for a password in WSL | WSL has no copy of your SSH config and key | B0 |
| `git pull` stops with conflicts | Merging something already on the remote branch | `git merge --abort`, then `git pull --ff-only` |
| `register-asset` says the certificate is bound to another asset | That gateway cert is already in the policy for a different asset | Use the matching `gw-<ASSET>.pem` |
| Gateway log shows 403 | Asset not registered yet, or ingest not restarted after registration | A2 (local) or B2 step 4, then `sudo systemctl restart st-ingest` |
| Gateway log shows 409 | A replayed or old sequence number (for example the clock went backwards) | Check NTP; the next batch with a higher seq is accepted |
| API returns 429 at login | Account locked after 5 failed attempts | Wait 15 minutes or use another demo account |
| 403 on offer/accept/grant | MFA older than 5 minutes, or the account is simply not allowed (the runbook's expected 403s) | `POST /v1/auth/reauth` with a fresh TOTP code (runbook §6) |
| `smoke.sh` says CA not readable | Deployed before `/etc/secure-telemetry/ca.pem` existed | Re-run `deploy.sh` |
| `build_archive.sh` refuses a file | It found a key, DB, capture, raw CAN data or large file | Remove it from the commit; the message names it |

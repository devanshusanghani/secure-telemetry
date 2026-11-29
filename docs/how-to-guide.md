# How-to guide: run, check, deploy, demo and submit Secure Telemetry

Step-by-step, in the order you do them. Each part says how long it takes and
what you should see when it worked. Commands are for a Linux shell (WSL Ubuntu,
the lab VM or daily-server). On Windows use Git Bash or WSL; paths like
`D:\SystemsCyber\secure-telemetry` become `/d/SystemsCyber/secure-telemetry`
(Git Bash) or `/mnt/d/SystemsCyber/secure-telemetry` (WSL).

| Part | What | Where | Time |
| --- | --- | --- | --- |
| 1 | Get the code and install the tools | laptop | 10 min |
| 2 | Run every check (lint, types, security, tests, TLA+) | laptop | 15 min |
| 3 | Make the certificates (offline CA) | laptop | 10 min |
| 4 | Deploy to daily-server | daily-server | 30 min |
| 5 | Connect the live lab boards, read-only | daily-server | 20 min per board |
| 6 | Smoke test, e2e, conformance probe | daily-server | 10 min |
| 7 | Run the demo | daily-server | 12 min |
| 8 | Record the evidence diagrams | daily-server | 20 min |
| 9 | Build the submission zip and push | laptop | 10 min |

---

## Part 1. Get the code and install the tools (10 min)

1. Open a shell in the repository:
   ```bash
   cd /d/SystemsCyber/secure-telemetry      # Git Bash; WSL: /mnt/d/SystemsCyber/secure-telemetry
   git switch feature/secure-telemetry
   git pull --ff-only
   ```
   You should see `Already up to date.` or a fast-forward. If git says a merge
   is in progress, run `git merge --abort` first, then `git pull --ff-only`.
2. Make a virtual environment and install the dependencies (Python 3.10 or newer):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate                # Git Bash on Windows: source .venv/Scripts/activate
   pip install -r requirements-dev.txt
   ```
   `sqlcipher3-binary` provides Linux wheels. If it fails to install on Windows, do Parts 1–2 in WSL.
3. Check Java (needed for TLA+ and the diagrams): `java -version` should print 11 or newer.
4. TLA+ tools: the jar is already at `.superpowers/tools/tla2tools.jar` (git-ignored).
   On another machine, download `tla2tools.jar` from
   https://github.com/tlaplus/tlaplus/releases and put it in the same place.
   ```bash
   export TLA2TOOLS="$PWD/.superpowers/tools/tla2tools.jar"
   ```
5. Optional, only to re-render the SysML diagrams: download `plantuml.jar`
   from https://github.com/plantuml/plantuml/releases and `export PLANTUML_JAR=/path/to/plantuml.jar`.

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
   pytest -q                                  # everything except e2e/conformance
   pytest -q tests/unit                       # fast, about 40 s
   pytest -q tests/pentest tests/acceptance   # the attack and stakeholder scenarios
   ```
   Expected on the current branch: **361 passed, 6 skipped**. The skips are one Windows-only
   test and the 5 TLA+ tests when `TLA2TOOLS` is not set.
3. The TLA+ model checks through pytest (good model plus four broken ones):
   ```bash
   TLA2TOOLS="$PWD/.superpowers/tools/tla2tools.jar" pytest -q tests/regression/test_reg_d5_model_can_fail.py
   ```
   Expected: **5 passed**, about 4 minutes (the good configuration explores 716,048 states).
4. Or run TLC by hand to show it live:
   ```bash
   J=.superpowers/tools/tla2tools.jar
   java -cp $J tlc2.TLC -workers 2 -config models/TelemetryPolicy.cfg models/TelemetryPolicy.tla
   java -cp $J tlc2.TLC -workers 2 -config models/TelemetryPolicy_bug_buyer.cfg models/TelemetryPolicy.tla
   ```
   The first ends with `No error has been found`. The second ends with
   `Action property TransferOnlyToNamedBuyer is violated`, which shows the model can catch a broken check.
   Daniel's device-side models run the same way; their expected results are in `models/results.md`
   (for example `OwnershipTransferAsync.cfg` with `OwnershipTransferAsync.tla`: no error, 3,716,288 distinct states; the largest model, so allow several minutes).
5. Optional: re-render the SysML diagrams with `bash tools/render_sysml.sh`. The SVGs land in `docs/sysml/rendered/`.

## Part 3. Make the certificates on the laptop (10 min)

The CA private key never leaves the laptop. Use a folder outside the repo.

1. Create the CA, the server certificate and one gateway certificate per asset:
   ```bash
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
3. Write `~/st-secrets/deploy/ssh_config` with one `Host` block per board (template in
   `deploy/restricted-ssh.md` §3). You can do this later, in Part 5.
4. Copy the folder to daily-server and lock it down:
   ```bash
   ssh daily-server 'mkdir -p -m 700 ~/st-secrets'
   scp -r ~/st-secrets/deploy daily-server:st-secrets/
   ssh daily-server 'chmod -R go-rwx ~/st-secrets'
   ```

## Part 4. Deploy to daily-server (30 min)

1. Log in and get the code:
   ```bash
   ssh daily-server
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

## Part 5. Connect the live lab boards, read-only (20 min per board)

Never install anything on the boards and never transmit on their bus.

1. Make one key per board (as `tgw`):
   ```bash
   sudo -u tgw ssh-keygen -t ed25519 -N '' -C "st-gateway A-ENG-45" \
     -f /etc/secure-telemetry/gateway/home/.ssh/id_ed25519_A-ENG-45
   ```
   Old Beacons (dropbear) may need `-t rsa -b 3072`.
2. Add the public key to the board's `~/.ssh/authorized_keys` with the forced command
   (`can0` on beacon_4 and beacon_46, `can1` on the BeagleBone):
   ```
   command="candump -L can0",no-pty,no-port-forwarding,no-agent-forwarding,no-X11-forwarding ssh-ed25519 AAAA... st-gateway A-ENG-45
   ```
3. Add its `Host` block to `ssh_config` (template in `deploy/restricted-ssh.md` §3), redeploy
   with `sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh`, and pin the host key
   with `ssh-keyscan` as described there.
4. Prove the key can only read:
   ```bash
   sudo -u tgw ssh beacon_4                               # prints candump lines only
   sudo -u tgw ssh -N -L 9000:127.0.0.1:22 beacon_4       # refused: no forwarding
   ```
5. Restart that board's gateway and check its health line:
   ```bash
   sudo systemctl restart st-gateway@A-ENG-45
   journalctl -u st-gateway@A-ENG-45 -o cat -n 3          # health={'state': 'ok', ...}
   ```
   A quiet bus shows `no_frames`; that is reported, not an error.

## Part 6. Smoke test, e2e and the conformance probe (10 min)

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

## Part 7. Run the demo (12 min)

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

## Part 8. Record the evidence diagrams (20 min)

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
   Commit only `evidence/sequence/`. `evidence/raw/` is git-ignored and refused by the archive builder.

## Part 9. Build the submission zip and push (10 min)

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
| `git pull` stops with conflicts | Merging something already on the remote branch | `git merge --abort`, then `git pull --ff-only` |
| `pip install` fails on `sqlcipher3-binary` | No wheel for this platform | Use WSL Ubuntu or daily-server |
| TLA+ tests show as skipped | `TLA2TOOLS` not set | `export TLA2TOOLS=$PWD/.superpowers/tools/tla2tools.jar` |
| `register-asset` says the certificate is bound to another asset | That gateway cert is already in the policy for a different asset | Use the matching `gw-<ASSET>.pem` |
| Gateway log shows 403 | Asset not registered yet, or ingest not restarted after registration | Part 4 step 4, then `sudo systemctl restart st-ingest` |
| Gateway log shows 409 | A replayed or old sequence number (for example the clock went backwards) | Check NTP; the next batch with a higher seq is accepted |
| API returns 429 at login | Account locked after 5 failed attempts | Wait 15 minutes or use another demo account |
| 403 on offer/accept/grant | MFA older than 5 minutes | `POST /v1/auth/reauth` with a fresh TOTP code (runbook §6) |
| `smoke.sh` says CA not readable | Deployed before `/etc/secure-telemetry/ca.pem` existed | Re-run `deploy.sh` |
| `build_archive.sh` refuses a file | It found a key, DB, capture, raw CAN data or large file | Remove it from the commit; the message names it |

# Deploying to daily-server — step by step

Everything secret is made on your laptop (offline CA) or on daily-server
(database keys). Nothing secret is committed. Commands assume the repo is
checked out on both machines.

## A. On the laptop (once): PKI

```bash
python deploy/pki/make_ca.py   --out ~/st-secrets/ca                 # CA key stays here
python deploy/pki/make_leaf.py --ca ~/st-secrets/ca --name server --kind server --out ~/st-secrets/deploy
for a in A-ENG-45 A-DET-46 A-BRK-51 A-S01; do
  python deploy/pki/make_leaf.py --ca ~/st-secrets/ca --name gw-$a --kind gateway --out ~/st-secrets/deploy
done
cp ~/st-secrets/ca/ca.pem ~/st-secrets/deploy/
echo '{"clients": {}}' > ~/st-secrets/deploy/access-policy.json
```
Write one `<ASSET>.env` per asset into `~/st-secrets/deploy/` (see
`restricted-ssh.md` §5) and an `ssh_config` (§3). Copy the folder over:
`scp -r ~/st-secrets/deploy daily-server:st-secrets/` (then `chmod -R go-rwx`).

## B. On daily-server

```bash
git clone … && cd secure-telemetry && git checkout feature/secure-telemetry
sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh
# The service venv holds the dependencies; the package is imported from the app
# directory (the units set WorkingDirectory the same way), so run the CLI from there.
cd /opt/secure-telemetry/app
ST="sudo -u tsrv /opt/secure-telemetry/venv/bin/python -m secure_telemetry cli"
DB="--db /var/lib/secure-telemetry/telemetry.db --db-key /etc/secure-telemetry/server/k_db.bin"
$ST $DB bootstrap-admin --username admin
#   -> scan the otpauth URI into an authenticator app
# Each command below logs the admin in with password + TOTP. A TOTP code works
# once: wait for the next 30 s code between commands.
for a in A-ENG-45 A-DET-46 A-BRK-51 A-S01; do
  $ST $DB --admin admin register-asset --asset $a \
    --gateway-cert /etc/secure-telemetry/server/gateway-certs/gw-$a.pem \
    --policy /etc/secure-telemetry/server/access-policy.json      # prints the enrollment code
done
sudo systemctl restart st-ingest       # reload the access policy
# demo accounts (simulated identities); the org label grants nothing by itself
$ST $DB --admin admin create-user --username owner   --org individual
$ST $DB --admin admin create-user --username service --org service
$ST $DB --admin admin create-user --username maker   --org manufacturer
$ST $DB --admin admin create-user --username dealer  --org dealer
$ST $DB --admin admin create-user --username buyer   --org individual
cd -
bash deploy/smoke.sh
# e2e + conformance from a dev venv (the service venv has no test tools)
python3 -m venv ~/st-dev && ~/st-dev/bin/pip install -q -r requirements-dev.txt
ST_BASE_URL=https://127.0.0.1:9443 ST_CA=/etc/secure-telemetry/server/ca.pem \
  ~/st-dev/bin/python -m pytest -m "e2e or conformance" tests
```

## C. Live boards (read-only)

Follow `restricted-ssh.md`: one key per board, forced `candump` command, pinned
host keys. Then `sudo systemctl restart st-gateway@A-ENG-45` (etc.) and check
`journalctl -u st-gateway@A-ENG-45` for `health={'state': 'ok'...}`.

## Redeploy after `git pull`

`sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh && bash deploy/smoke.sh`
(K_db/K_row and the access policy are kept.)

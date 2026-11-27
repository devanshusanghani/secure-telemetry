#!/usr/bin/env bash
# Deploy Secure Telemetry on daily-server. Run from the repo checkout:
#   sudo ST_SECRETS=$HOME/st-secrets/deploy bash deploy/deploy.sh
# Idempotent. Never prints key material. Expects in $ST_SECRETS (copied from
# the laptop where the offline CA lives): ca.pem, server.pem, server-key.pem,
# access-policy.json, gw-<ASSET>.pem, gw-<ASSET>-key.pem, <ASSET>.env.
# K_db and K_row are generated HERE and never leave the server.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
SECRETS="${ST_SECRETS:?set ST_SECRETS to the directory with certificates and policy}"
OPT=/opt/secure-telemetry
ETC=/etc/secure-telemetry
VAR=/var/lib/secure-telemetry
step() { printf '\n==> %s\n' "$1"; }
[ "$(id -u)" -eq 0 ] || { echo "run with sudo" >&2; exit 1; }

step "service users (no login shell)"
id tsrv >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin tsrv
# OpenSSH reads ~/.ssh from the passwd home, not $HOME: give tgw a real home.
GW_HOME="$ETC/gateway/home"
if id tgw >/dev/null 2>&1; then usermod -d "$GW_HOME" tgw; else
  useradd --system --no-create-home --home-dir "$GW_HOME" --shell /usr/sbin/nologin tgw; fi

step "directories"
install -d -m 0755 "$OPT" "$OPT/app"
install -d -m 0750 -o tsrv -g tsrv "$ETC/server"
install -d -m 0750 -o tgw -g tgw "$ETC/gateway" "$ETC/gateway/home" "$ETC/gateway/home/.ssh"
# Public gateway certs for register-asset (run as tsrv, which cannot enter $ETC/gateway).
install -d -m 0750 -o tsrv -g tsrv "$ETC/server/gateway-certs"
install -d -m 0700 -o tsrv -g tsrv "$VAR"

step "code and virtualenv (Python $(python3 -V 2>&1 | cut -d' ' -f2))"
# Deploy only tracked files (git archive: no captures, local DBs or keys from the
# checkout), owned by root so the checkout user cannot change code that tsrv runs.
STAGE="$(mktemp -d)"
git -c safe.directory="$REPO" -C "$REPO" archive HEAD | tar -x -C "$STAGE"
rsync -a --delete --chown=root:root --chmod=D755,F644 "$STAGE/" "$OPT/app/"
rm -rf -- "$STAGE"
[ -x "$OPT/venv/bin/python" ] || python3 -m venv "$OPT/venv"
if [ -n "${ST_WHEELS:-}" ]; then
  "$OPT/venv/bin/pip" install -q --no-index --find-links "$ST_WHEELS" -r "$OPT/app/requirements.txt"
else
  "$OPT/venv/bin/pip" install -q -r "$OPT/app/requirements.txt"
fi

step "server keys and certificates"
install -m 0644 -o root -g root "$SECRETS/ca.pem" "$ETC/ca.pem"   # public; smoke/e2e read it
install -m 0644 -o tsrv -g tsrv "$SECRETS/ca.pem" "$SECRETS/server.pem" "$ETC/server/"
install -m 0600 -o tsrv -g tsrv "$SECRETS/server-key.pem" "$ETC/server/"
# The policy is owned by the server once register-asset has written to it.
[ -f "$ETC/server/access-policy.json" ] || \
  install -m 0640 -o tsrv -g tsrv "$SECRETS/access-policy.json" "$ETC/server/"
for k in k_db k_row; do
  if [ ! -f "$ETC/server/$k.bin" ]; then
    (umask 077; head -c 32 /dev/urandom > "$ETC/server/$k.bin")
    chown tsrv:tsrv "$ETC/server/$k.bin"
    echo "generated $k (32 random bytes, 0600, never copied off this host)"
  fi
done

step "gateway certificates, keys and per-asset environment"
install -m 0644 -o tgw -g tgw "$SECRETS/ca.pem" "$ETC/gateway/"
ASSETS=()
for cert in "$SECRETS"/gw-*.pem; do
  case "$cert" in *-key.pem) continue ;; esac
  asset="$(basename "$cert" .pem)"; asset="${asset#gw-}"
  install -m 0644 -o tgw -g tgw "$cert" "$ETC/gateway/"
  install -m 0644 -o tsrv -g tsrv "$cert" "$ETC/server/gateway-certs/"
  install -m 0600 -o tgw -g tgw "$SECRETS/gw-$asset-key.pem" "$ETC/gateway/"
  install -m 0640 -o root -g tgw "$SECRETS/$asset.env" "$ETC/gateway/"
  ASSETS+=("$asset")
done
if [ -f "$SECRETS/ssh_config" ]; then
  install -m 0600 -o tgw -g tgw "$SECRETS/ssh_config" "$ETC/gateway/home/.ssh/config"
fi

step "systemd units"
install -m 0644 "$REPO"/deploy/systemd/*.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now st-ingest.service st-api.service
systemctl restart st-ingest.service st-api.service
for a in "${ASSETS[@]}"; do systemctl enable --now "st-gateway@$a.service"; systemctl restart "st-gateway@$a.service"; done

step "status"
systemctl --no-pager --lines=0 status st-ingest st-api "${ASSETS[@]/#/st-gateway@}" || true
echo "next: bash deploy/smoke.sh"

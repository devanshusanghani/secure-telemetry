#!/usr/bin/env bash
# Run the whole system on this machine (Linux or WSL) with the S01 replay, to test
# before deploying to daily-server. Same services, same CLI, same ports as the
# server, bound to 127.0.0.1; a throwaway CA, keys and database in $ST_LOCAL.
#
#   bash tools/local_stack.sh up [--replay FILE] [--speed N] [--max-gap S]   start (PKI on first run)
#   bash tools/local_stack.sh setup     create admin, register A-S01, create demo users (interactive)
#   bash tools/local_stack.sh setup --auto   the same with generated passwords, saved to
#                                       $ST_LOCAL/credentials (Notepad .txt, Bitwarden .csv, .json)
#   bash tools/local_stack.sh otp [USER] [--watch]   current TOTP codes (after setup --auto)
#   bash tools/local_stack.sh creds     open credentials.txt in Notepad (WSL) or print its path
#   bash tools/local_stack.sh status    processes, smoke checks, last gateway health line
#   bash tools/local_stack.sh restart   restart all three (e.g. after register-asset)
#   bash tools/local_stack.sh console [--port N]   browser demo console on 127.0.0.1:8088
#   bash tools/local_stack.sh down      stop everything
#   bash tools/local_stack.sh reset     stop and delete $ST_LOCAL (asks first)
#
# $ST_LOCAL defaults to ~/st-local. It must be on a Linux filesystem: the services
# refuse key files that group or others can read, and /mnt/c, /mnt/d (Windows
# drives in WSL) show every file as 0777. Nothing here is ever inside the repo.
set -euo pipefail
umask 077  # keys, database and logs: owner only

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIR="$(realpath -m -- "${ST_LOCAL:-$HOME/st-local}")"
PY="${PYTHON:-python3}"
ASSET=A-S01
REPLAY_DEFAULT="$ROOT/tests/fixtures/s01_excerpt.log"
CA="$DIR/ca/ca.pem"
SRV="$DIR/server"
GW="$DIR/gateway"
DB="$DIR/telemetry.db"
RUN="$DIR/run"
LOGS="$DIR/logs"
CREDS="$DIR/credentials"

die() { echo "local_stack: $*" >&2; exit 1; }
say() { printf '\n==> %s\n' "$*"; }

cli() { (cd "$ROOT" && "$PY" -m secure_telemetry cli --db "$DB" --db-key "$SRV/k_db.bin" "$@"); }

db_has() {  # db_has <sql> [arg]: true if the query returns a row in the local database
  (cd "$ROOT" && "$PY" - "$DB" "$SRV/k_db.bin" "$@" <<'PY'
import sys
from pathlib import Path
from secure_telemetry import db
conn = db.connect(Path(sys.argv[1]), Path(sys.argv[2]))
sys.exit(0 if conn.execute(sys.argv[3], tuple(sys.argv[4:])).fetchone() else 1)
PY
  )
}

running() {  # the pid is alive AND is one of our services (a pid can be reused after a reboot)
  local pid
  [ -f "$RUN/$1.pid" ] || return 1
  pid="$(cat "$RUN/$1.pid")"
  kill -0 "$pid" 2>/dev/null && grep -qas 'secure_telemetry' "/proc/$pid/cmdline"
}

port_busy() {
  "$PY" - "$1" <<'PY'
import socket, sys
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)  # as the servers do: TIME_WAIT is not "busy"
try:
    s.bind(("127.0.0.1", int(sys.argv[1])))
except OSError:
    sys.exit(0)  # busy
sys.exit(1)
PY
}

wait_port() {  # wait_port <port> <name>
  for _ in $(seq 1 50); do
    if port_busy "$1"; then
      running "$2" || die "$2 exited, and something else holds port $1"
      return 0
    fi
    running "$2" || { tail -n 20 "$LOGS/$2.log" >&2; die "$2 exited; log above"; }
    sleep 0.2
  done
  die "$2 did not open port $1; see $LOGS/$2.log"
}

start() {  # start <name> <args...>
  local name="$1"; shift
  running "$name" && { echo "$name already running (pid $(cat "$RUN/$name.pid"))"; return; }
  # "cd; cmd &" (not "cd && cmd &"): $! must be the Python process itself, not a
  # subshell, or "down" would orphan the server and the caller's pipe stays open.
  (cd "$ROOT" || exit 1; nohup "$PY" -m secure_telemetry "$@" >>"$LOGS/$name.log" 2>&1 </dev/null & echo $! >"$RUN/$name.pid")
  echo "started $name (pid $(cat "$RUN/$name.pid"), log $LOGS/$name.log)"
}

stop() {
  local name="$1"
  if running "$name"; then
    kill "$(cat "$RUN/$name.pid")" 2>/dev/null || true
    for _ in $(seq 1 25); do running "$name" || break; sleep 0.2; done
    running "$name" && kill -9 "$(cat "$RUN/$name.pid")" 2>/dev/null || true
    echo "stopped $name"
  fi
  rm -f "$RUN/$name.pid"
}

make_pki() {
  case "$DIR/" in "$ROOT"/*) die "ST_LOCAL=$DIR is inside the repository; keys must never be there";; esac
  case "$DIR" in /mnt/[a-z]|/mnt/[a-z]/*) die "ST_LOCAL=$DIR is on a Windows drive; use a folder in your Linux home (default ~/st-local)";; esac
  if [ -e "$DIR" ] && [ ! -f "$DIR/.st-local" ]; then die "$DIR exists and was not made by this script; choose another ST_LOCAL"; fi
  if [ -f "$DIR/.st-local" ]; then die "$DIR holds an unfinished first run; run 'bash tools/local_stack.sh reset' and try again"; fi
  say "First run: throwaway CA, server and $ASSET gateway certificates, keys in $DIR"
  mkdir -p "$DIR"; : >"$DIR/.st-local"
  : >"$DIR/.probe"; chmod 600 "$DIR/.probe"
  [ "$(stat -c %a "$DIR/.probe")" = 600 ] || die "$DIR cannot keep 0600 files (a Windows drive?); use a folder in your Linux home"
  rm -f "$DIR/.probe"
  mkdir -p "$DIR/ca" "$SRV" "$GW" "$RUN" "$LOGS"
  "$PY" "$ROOT/deploy/pki/make_ca.py" --out "$DIR/ca"
  "$PY" "$ROOT/deploy/pki/make_leaf.py" --ca "$DIR/ca" --name server --kind server --out "$SRV"
  "$PY" "$ROOT/deploy/pki/make_leaf.py" --ca "$DIR/ca" --name "gw-$ASSET" --kind gateway --out "$GW"
  for k in k_db k_row; do head -c 32 /dev/urandom >"$SRV/$k.bin"; done
  echo '{"clients": {}}' >"$SRV/access-policy.json"
  : >"$DIR/.pki-complete"  # written last: a failed first run is never mistaken for a finished one
}

up() {
  local replay="$REPLAY_DEFAULT" speed=1 gap=1
  while [ $# -gt 0 ]; do
    case "$1" in
      --replay) [ $# -ge 2 ] || die "--replay needs a file"; replay="$(realpath -- "$2")"; shift 2 ;;
      --speed) [ $# -ge 2 ] || die "--speed needs a number"; speed="$2"; shift 2 ;;
      --max-gap) [ $# -ge 2 ] || die "--max-gap needs seconds"; gap="$2"; shift 2 ;;
      *) die "unknown option $1" ;;
    esac
  done
  [ -r "$replay" ] || die "replay file not readable: $replay"
  [ -f "$DIR/.pki-complete" ] || make_pki
  mkdir -p "$RUN" "$LOGS"
  echo "$replay" >"$RUN/replay.path"; echo "$speed" >"$RUN/replay.speed"; echo "$gap" >"$RUN/replay.gap"
  if port_busy 8443 && ! running ingest; then die "port 8443 is in use by another program"; fi
  if port_busy 9443 && ! running api; then die "port 9443 is in use by another program"; fi
  say "Starting ingest (127.0.0.1:8443), API (127.0.0.1:9443) and the $ASSET replay gateway"
  start ingest ingest --host 127.0.0.1 --port 8443 \
    --tls-certificate "$SRV/server.pem" --tls-private-key "$SRV/server-key.pem" --client-ca "$CA" \
    --db "$DB" --db-key "$SRV/k_db.bin" --row-key "$SRV/k_row.bin" --access-policy "$SRV/access-policy.json"
  wait_port 8443 ingest
  start api api --host 127.0.0.1 --port 9443 \
    --tls-certificate "$SRV/server.pem" --tls-private-key "$SRV/server-key.pem" \
    --db "$DB" --db-key "$SRV/k_db.bin" --row-key "$SRV/k_row.bin"
  wait_port 9443 api
  start "gateway-$ASSET" gateway --asset "$ASSET" --source replay --replay "$replay" --speed "$speed" --max-gap "$gap" --loop \
    --url https://127.0.0.1:8443/v1/ingest --ca "$CA" --cert "$GW/gw-$ASSET.pem" --key "$GW/gw-$ASSET-key.pem"
  sleep 1
  running "gateway-$ASSET" || { tail -n 5 "$LOGS/gateway-$ASSET.log" >&2; die "the gateway exited; log above"; }
  echo "replaying $replay at speed $speed (looping)"
  if ! grep -q '"clients": {}' "$SRV/access-policy.json"; then
    echo "$ASSET is registered; the gateway's batches are accepted."
  else
    echo "Next: bash tools/local_stack.sh setup   (until then the gateway gets 403, which is expected)"
  fi
}

accounts() { (cd "$ROOT" && "$PY" tools/local_accounts.py --db "$DB" --db-key "$SRV/k_db.bin" --out "$CREDS" "$@"); }

setup_auto() {
  say "Creating the admin and demo accounts with generated passwords, registering $ASSET"
  accounts create --asset "$ASSET" --gateway-cert "$GW/gw-$ASSET.pem" --policy "$SRV/access-policy.json"
  stop ingest; up_again >/dev/null
  echo "ingest restarted to load the access policy"
  say "Done. Local test accounts only: passwords and TOTP secrets are stored together."
  echo "  read them:      bash tools/local_stack.sh creds"
  echo "  current codes:  bash tools/local_stack.sh otp [owner] [--watch]"
  echo "  Bitwarden:      import $CREDS/bitwarden-import.csv as 'Bitwarden (csv)'"
  if command -v wslpath >/dev/null 2>&1; then
    echo "                  (Windows path: $(wslpath -w "$CREDS/bitwarden-import.csv"))"
  fi
}

creds() {
  [ -f "$CREDS/credentials.txt" ] || die "no credentials yet; run: bash tools/local_stack.sh setup --auto"
  if command -v notepad.exe >/dev/null 2>&1 && command -v wslpath >/dev/null 2>&1; then
    notepad.exe "$(wslpath -w "$CREDS/credentials.txt")" &
    echo "opened $(wslpath -w "$CREDS/credentials.txt") in Notepad"
  else
    echo "$CREDS/credentials.txt"
  fi
}

setup() {
  { [ -f "$DIR/.pki-complete" ] && running ingest; } || die "run 'bash tools/local_stack.sh up' first"
  if [ "${1:-}" = "--auto" ]; then setup_auto; return; fi
  [ -z "${1:-}" ] || die "unknown option $1"
  cat <<EOF

This runs the same CLI commands as Part B2 of the guide, against the local database.
Passwords must be at least 12 characters. (Or let it pick them: setup --auto)
Every command after the first asks for the admin password and a TOTP code.
A code works once: wait for the next 30-second code between commands.
If a command is refused, run setup again: it skips the steps already done.
EOF
  say "1/3 Admin (scan the printed otpauth:// link into your authenticator app)"
  if db_has "SELECT 1 FROM users WHERE kind='admin'"; then
    echo "admin exists; skipped"
  else
    cli bootstrap-admin --username admin
  fi
  say "2/3 Register $ASSET (write down the enrollment code it prints)"
  if grep -q "\"$ASSET\"" "$SRV/access-policy.json"; then
    echo "$ASSET is registered; skipped"
  else
    cli --admin admin register-asset --asset "$ASSET" \
      --gateway-cert "$GW/gw-$ASSET.pem" --policy "$SRV/access-policy.json"
    stop ingest; up_again >/dev/null
    echo "ingest restarted to load the new access policy"
  fi
  say "3/3 Demo accounts (simulated identities; add each otpauth:// link to the app)"
  for u in owner:individual service:service maker:manufacturer dealer:dealer buyer:individual; do
    if db_has "SELECT 1 FROM users WHERE username=?" "${u%%:*}"; then
      echo "-- ${u%%:*} exists; skipped"
      continue
    fi
    echo "-- ${u%%:*} (${u#*:}); wait for a fresh admin code"
    cli --admin admin create-user --username "${u%%:*}" --org "${u#*:}"
  done
  say "Done. Check with: bash tools/local_stack.sh status"
}

status() {
  local rc=0
  for n in ingest api "gateway-$ASSET"; do
    if running "$n"; then echo "running  $n (pid $(cat "$RUN/$n.pid"))"; else echo "stopped  $n"; fi
  done
  [ -f "$DIR/.pki-complete" ] || return 1
  say "Smoke checks (the same as deploy/smoke.sh on the server, minus systemd)"
  ST_SMOKE_NO_SYSTEMD=1 bash "$ROOT/deploy/smoke.sh" "$CA" || rc=$?
  say "Last gateway health line (time-stamped; pipeline/uplink counters)"
  grep 'health=' "$LOGS/gateway-$ASSET.log" 2>/dev/null | tail -n 1 || echo "(none yet; it logs every 10 s)"
  return "$rc"
}

up_again() {  # "up" with the replay options of the last "up", so restarts keep them
  up --replay "$(cat "$RUN/replay.path" 2>/dev/null || echo "$REPLAY_DEFAULT")" \
    --speed "$(cat "$RUN/replay.speed" 2>/dev/null || echo 1)" \
    --max-gap "$(cat "$RUN/replay.gap" 2>/dev/null || echo 1)"
}

down() { stop "gateway-$ASSET"; stop api; stop ingest; }

console() {
  [ -f "$CA" ] || die "no local stack yet; run: bash tools/local_stack.sh up"
  local creds=()
  # with setup --auto credentials the console fills in passwords and codes itself
  [ -f "$CREDS/credentials.json" ] && creds=(--creds "$CREDS")
  echo "Ctrl-C stops the console; the stack keeps running"
  cd "$ROOT" && exec "$PY" tools/demo_console/app.py --ca "$CA" ${creds[@]+"${creds[@]}"} "$@"
}

reset() {
  down
  [ -d "$DIR" ] || return 0
  [ -f "$DIR/.st-local" ] || die "$DIR was not made by this script; not deleting it"
  read -r -p "Delete $DIR (CA, keys, database, logs)? [y/N] " ok
  [ "$ok" = y ] || { echo "kept $DIR"; return; }
  rm -rf -- "$DIR"
  echo "deleted $DIR"
}

cmd="${1:-}"; shift || true
case "$cmd" in
  up) up "$@" ;;
  setup) setup "$@" ;;
  otp) accounts otp "$@" ;;
  creds) creds ;;
  status) status ;;
  restart) down; up_again ;;
  console) console "$@" ;;
  down) down ;;
  reset) reset ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac

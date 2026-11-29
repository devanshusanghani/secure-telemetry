#!/usr/bin/env bash
# Post-deploy smoke test on daily-server (no credentials needed, no sudo):
#   bash deploy/smoke.sh [ca.pem]
# ST_SMOKE_NO_SYSTEMD=1 skips the systemd check (tools/local_stack.sh status).
# Every refusal check asserts the SPECIFIC refusal (a TLS alert or "no HTTP at
# all"), so a closed port or an unreadable CA cannot make a negative check pass.
set -euo pipefail
CA="${1:-/etc/secure-telemetry/ca.pem}"
pass=0; fail=0
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
tls() {  # tls <port> <s_client flags...>: the s_client transcript, never fails
  echo | timeout 10 openssl s_client -connect "127.0.0.1:$1" "${@:2}" -CAfile "$CA" \
    -verify_return_error -servername localhost 2>&1 || true
}

[ -r "$CA" ] || { echo "FAIL CA not readable: $CA"; exit 1; }
check "api TLS 1.3 handshake verifies"     "tls 9443 -tls1_3 | grep -q 'Verify return code: 0 (ok)'"
# uvicorn's asyncio TLS may drop a TLS 1.2 ClientHello without sending the alert
# (Python 3.13+); "connected, sent the hello, read 0 bytes" is still a refusal and
# cannot come from a closed port, which never gets that far.
check "api refuses TLS 1.2 (alert or no reply)" "tls 9443 -tls1_2 | grep -qE 'alert protocol version|SSL handshake has read 0 bytes and written [1-9]'"
check "api unauthenticated 401 JSON" "[ \"\$(curl -s --max-time 5 --cacert '$CA' -o /dev/null -w '%{http_code}' 'https://127.0.0.1:9443/v1/assets/A-ENG-45/telemetry?signal=engine_speed')\" = 401 ]"
check "api has no register route"    "[ \"\$(curl -s --max-time 5 --cacert '$CA' -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:9443/v1/auth/register)\" = 404 ]"
# curl exit 52/56: connected but got no HTTP reply. A closed port is exit 7 and fails.
check "api refuses plaintext (no HTTP reply)" "rc=0; curl -s -o /dev/null --max-time 3 http://127.0.0.1:9443/ || rc=\$?; [ \$rc -eq 52 ] || [ \$rc -eq 56 ]"
check "ingest TLS 1.3 handshake verifies" "tls 8443 -tls1_3 | grep -q 'New, TLSv1.3'"
# TLS 1.3 sends "certificate required" after the client's Finished: -ign_eof waits for it.
check "ingest requires a client cert (alert)" "tls 8443 -tls1_3 -ign_eof | grep -q 'alert certificate required'"
check "ingest refuses TLS 1.2 (version alert)" "tls 8443 -tls1_2 | grep -q 'alert protocol version'"
[ -n "${ST_SMOKE_NO_SYSTEMD:-}" ] || check "services active"        "systemctl is-active --quiet st-ingest st-api"
echo "smoke: $pass passed, $fail failed"
[ "$fail" -eq 0 ]

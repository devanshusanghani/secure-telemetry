#!/usr/bin/env bash
# Post-deploy smoke test on daily-server (no credentials needed, no sudo):
#   bash deploy/smoke.sh [ca.pem]
# Every refusal check asserts the SPECIFIC refusal (a TLS alert or "no HTTP at
# all"), so a closed port or an unreadable CA cannot make a negative check pass.
set -euo pipefail
CA="${1:-/etc/secure-telemetry/ca.pem}"
pass=0; fail=0
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }
tls() {  # tls <port> <version flag>: the s_client transcript, never fails
  echo | timeout 10 openssl s_client -connect "127.0.0.1:$1" "$2" -CAfile "$CA" \
    -verify_return_error -servername localhost 2>&1 || true
}

[ -r "$CA" ] || { echo "FAIL CA not readable: $CA"; exit 1; }
check "api TLS 1.3 handshake verifies"     "tls 9443 -tls1_3 | grep -q 'Verify return code: 0 (ok)'"
check "api refuses TLS 1.2 (version alert)" "tls 9443 -tls1_2 | grep -q 'alert protocol version'"
check "api unauthenticated 401 JSON" "[ \"\$(curl -s --cacert '$CA' -o /dev/null -w '%{http_code}' 'https://127.0.0.1:9443/v1/assets/A-ENG-45/telemetry?signal=engine_speed')\" = 401 ]"
check "api has no register route"    "[ \"\$(curl -s --cacert '$CA' -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:9443/v1/auth/register)\" = 404 ]"
check "api refuses plaintext (no HTTP reply)" "[ \"\$(curl -s -o /dev/null -w '%{http_code}' --max-time 3 http://127.0.0.1:9443/ || true)\" = 000 ]"
check "ingest TLS 1.3 handshake verifies" "tls 8443 -tls1_3 | grep -q 'New, TLSv1.3'"
check "ingest requires a client cert (alert)" "tls 8443 -tls1_3 | grep -q 'alert certificate required'"
check "ingest refuses TLS 1.2 (version alert)" "tls 8443 -tls1_2 | grep -q 'alert protocol version'"
check "services active"        "systemctl is-active --quiet st-ingest st-api"
echo "smoke: $pass passed, $fail failed"
[ "$fail" -eq 0 ]

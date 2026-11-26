#!/usr/bin/env bash
# Post-deploy smoke test on daily-server (no credentials needed):
#   bash deploy/smoke.sh [ca.pem]
set -euo pipefail
CA="${1:-/etc/secure-telemetry/server/ca.pem}"
pass=0; fail=0
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; pass=$((pass+1)); else echo "FAIL $1"; fail=$((fail+1)); fi; }

check "api TLS 1.3 handshake"  "echo | openssl s_client -connect 127.0.0.1:9443 -tls1_3 -CAfile '$CA' -verify_return_error -servername localhost"
check "api refuses TLS 1.2"    "! (echo | openssl s_client -connect 127.0.0.1:9443 -tls1_2 -CAfile '$CA')"
check "api unauthenticated 401 JSON" "[ \"\$(curl -s --cacert '$CA' -o /dev/null -w '%{http_code}' 'https://127.0.0.1:9443/v1/assets/A-ENG-45/telemetry?signal=engine_speed')\" = 401 ]"
check "api has no register route" "[ \"\$(curl -s --cacert '$CA' -o /dev/null -w '%{http_code}' -X POST https://127.0.0.1:9443/v1/auth/register)\" = 404 ]"
check "api refuses plaintext"  "! curl -s --max-time 3 http://127.0.0.1:9443/ | grep -q HTTP"
check "ingest requires client cert" "! curl -s --cacert '$CA' --max-time 5 https://127.0.0.1:8443/health"
check "ingest refuses TLS 1.2" "! (echo | openssl s_client -connect 127.0.0.1:8443 -tls1_2 -CAfile '$CA')"
check "services active"        "systemctl is-active --quiet st-ingest st-api"
echo "smoke: $pass passed, $fail failed"
[ "$fail" -eq 0 ]

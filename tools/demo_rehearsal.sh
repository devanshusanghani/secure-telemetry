#!/usr/bin/env bash
# Rehearse docs/demo-runbook.md §1-§7 and §6b against the LOCAL stack and check every
# expected answer (36 checks). Needs a fresh stack: up, then setup --auto.
#
#   bash tools/demo_rehearsal.sh
#
# The rehearsal uses the one-time enrollment, transfers A-S01 to buyer and
# resells it to buyer1, so afterwards the live demo needs a fresh stack:
#   bash tools/local_stack.sh reset && bash tools/local_stack.sh up && bash tools/local_stack.sh setup --auto
set -uo pipefail
case "${1:-}" in
  ""|--local) ;;  # always the local stack; --local is accepted for symmetry with demo_env.sh
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
# shellcheck source=tools/demo_env.sh
source "$(dirname "$0")/demo_env.sh" --local
[ "$DEMO_LOCAL" = 1 ] || { echo "rehearsal needs saved credentials: bash tools/local_stack.sh setup --auto" >&2; exit 2; }

pass=0; fail=0
expect() {  # expect STATUS "what" command...   (STATUS is the HTTP code in call's output)
  local want=$1 what=$2 out; shift 2
  out=$("$@" 2>&1)
  if printf '%s' "$out" | grep -q "\[HTTP $want\]"; then
    echo "PASS $what ($want)"; pass=$((pass + 1))
  else
    echo "FAIL $what: wanted $want, got: ${out:0:160}"; fail=$((fail + 1))
  fi
}
check() {  # check "what" command...   (passes if the command succeeds)
  local what=$1; shift
  if "$@" >/dev/null 2>&1; then echo "PASS $what"; pass=$((pass + 1)); else echo "FAIL $what"; fail=$((fail + 1)); fi
}
tls() { echo | timeout 10 openssl s_client -connect "127.0.0.1:$1" "${@:2}" -CAfile "$CA" -servername localhost 2>&1 || true; }

echo "== §1 Transport"
check "API refuses TLS 1.2" bash -c "$(declare -f tls); CA='$CA'; tls 9443 -tls1_2 | grep -qE 'alert protocol version|SSL handshake has read 0 bytes'"
check "API speaks TLS 1.3 with a verified certificate" bash -c "$(declare -f tls); CA='$CA'; tls 9443 -tls1_3 | grep -q 'Verify return code: 0 (ok)'"
check "ingest refuses a client without a certificate" bash -c "! curl -s --max-time 5 --cacert '$CA' https://127.0.0.1:8443/health"

echo "== §2 Authentication is not authorization"
expect 404 "no self-registration route" bash -c "curl -s --max-time 5 --cacert '$CA' -X POST $API/auth/register -w '  [HTTP %{http_code}]\n'"
DEALER=$(login dealer) || exit 1
MAKER=$(login maker) || exit 1
expect 403 "dealer logged in but has no grant" call "$DEALER" GET "/assets/A-S01/telemetry?signal=engine_speed"
expect 403 "manufacturer label grants nothing" call "$MAKER" GET "/assets/A-S01/telemetry?signal=coolant_temp"

echo "== §3 Owner enrolls and reads"
OWNER=$(login owner) || exit 1
CODE=$(enrollment_code)
expect 204 "owner enrolls with the code" call "$OWNER" POST /assets/A-S01/enroll "{\"code\":\"$CODE\"}"
if [ "$fail" -ne 0 ]; then
  echo "STOP: A-S01 could not be enrolled. Enrollment is one-time, so this stack was most likely"
  echo "      rehearsed already. Start fresh, then rehearse again:"
  echo "      bash tools/local_stack.sh reset && bash tools/local_stack.sh up && bash tools/local_stack.sh setup --auto"
  exit 1
fi
expect 403 "the code is single use" call "$OWNER" POST /assets/A-S01/enroll "{\"code\":\"$CODE\"}"
expect 200 "owner reads the latest values" call "$OWNER" GET "/assets/A-S01/latest?$SIG"
expect 200 "owner reads the last hour" call "$OWNER" GET "/assets/A-S01/telemetry?signal=engine_speed"

echo "== §4 Least privilege"
expect 201 "owner grants service three engine signals" call "$OWNER" POST /assets/A-S01/grants \
  "{\"grantee\":\"service\",\"signals\":[\"engine_speed\",\"coolant_temp\",\"oil_pressure\"],\"modes\":[\"stored\",\"live\"],\"not_after\":$NA}"
SERVICE=$(login service) || exit 1
expect 200 "service reads a granted signal" call "$SERVICE" GET "/assets/A-S01/latest?signal=coolant_temp"
expect 403 "service is refused vehicle speed" call "$SERVICE" GET "/assets/A-S01/latest?signal=vehicle_speed"
expect 403 "service cannot re-share" call "$SERVICE" POST /assets/A-S01/grants \
  "{\"grantee\":\"dealer\",\"signals\":[\"coolant_temp\"],\"modes\":[\"stored\"],\"not_after\":$NA}"

echo "== §5 Dealer takeover attempt"
expect 403 "dealer cannot offer the vehicle" call "$DEALER" POST /assets/A-S01/transfers '{"buyer":"dealer"}'
expect 403 "dealer cannot accept a transfer" call "$DEALER" POST /transfers/1/accept

echo "== §6 Ownership transfer"
TID=$(offer "$OWNER" buyer 2>/dev/null)
check "owner offers A-S01 to buyer (transfer id ${TID:-none})" test -n "$TID"
BUYER=$(login buyer) || exit 1
expect 204 "buyer accepts" call "$BUYER" POST "/transfers/$TID/accept"
expect 403 "a replayed accept is refused" call "$BUYER" POST "/transfers/$TID/accept"
expect 403 "the old owner is cut off" call "$OWNER" GET "/assets/A-S01/latest?signal=engine_speed"
expect 403 "the old grant is gone" call "$SERVICE" GET "/assets/A-S01/latest?signal=coolant_temp"
expect 200 "buyer reads (new epoch only)" call "$BUYER" GET "/assets/A-S01/telemetry?signal=engine_speed"
expect 200 "buyer reads this epoch's audit" call "$BUYER" GET /assets/A-S01/audit

echo "== §7 Spoofing on the bus"
# the gateway logs its counters every 10 s; right after `up` there may be no line yet, or
# one from before the first SA 0x27 frame, so wait (up to 25 s) for the condition itself
for _ in $(seq 25); do
  grep 'health=' "$ST_LOCAL/logs/gateway-A-S01.log" 2>/dev/null | tail -n 1 \
    | grep -qE "'mitm_dropped': [1-9]" && break
  sleep 1
done
check "gateway drops SA 0x27 frames (mitm_dropped > 0)" bash -c \
  "grep 'health=' '$ST_LOCAL/logs/gateway-A-S01.log' | tail -n 1 | grep -qE \"'mitm_dropped': [1-9]\""

echo "== §6b Invite and resell (two people)"
reauth "$DEALER" dealer >/dev/null
check "a dealer can invite a customer" test -n "$(invite "$DEALER" cust9 2>/dev/null)"
reauth "$BUYER" buyer >/dev/null
CODE1=$(invite "$BUYER" buyer1 2>/dev/null)
check "the owner (buyer) invites buyer1 (single-use code)" test -n "$CODE1"
check "buyer1 redeems the invite (own password and TOTP)" redeem buyer1 "$CODE1"
BUYER1=$(login buyer1) || exit 1
ME1=$(call "$BUYER1" GET /me)
expect 200 "buyer1 has no vehicles yet" printf '%s\n' "$ME1"
check "buyer1 starts with no vehicle" grep -q '"vehicles":\[\]' <<<"$ME1"
reauth "$BUYER" buyer >/dev/null
TID2=$(offer "$BUYER" buyer1 2>/dev/null)
check "buyer offers A-S01 to buyer1" test -n "$TID2"
check "buyer1 finds the offer itself in /v1/me" test -n "$TID2" -a "$(pending "$BUYER1")" = "$TID2"
reauth "$BUYER1" buyer1 >/dev/null
expect 204 "buyer1 accepts" accept "$BUYER1" "$TID2"
expect 403 "the previous owner (buyer) is cut off" call "$BUYER" GET "/assets/A-S01/latest?signal=engine_speed"
ME2=$(call "$BUYER1" GET /me)
check "buyer1 is now the Vehicle owner" grep -q "Vehicle owner" <<<"$ME2"
CODE2=$(invite "$BUYER1" buyer2 2>/dev/null)
check "the new owner can invite the next buyer" test -n "$CODE2"
reauth "$MAKER" maker >/dev/null  # fresh MFA, so the 403 is the role check, not staleness
expect 403 "a manufacturer cannot invite" call "$MAKER" POST /invites '{"username":"sneaky1"}'

echo "rehearsal: $pass passed, $fail failed"
[ "$fail" -eq 0 ] && echo "A-S01 now belongs to buyer1. For a fresh demo: reset, up, setup --auto"
[ "$fail" -eq 0 ]

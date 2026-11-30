# Shell helpers for docs/demo-runbook.md. Source it (do not run it):
#
#   source tools/demo_env.sh           # daily-server: you type passwords, TOTP codes, the enrollment code
#   source tools/demo_env.sh --local   # laptop (Option A): read from ~/st-local/credentials,
#                                      # made by "bash tools/local_stack.sh setup --auto"
#   Another PC (all in WSL): ssh -N -o ExitOnForwardFailure=yes -L 9443:127.0.0.1:9443 \
#     <login>@daily-server.research.colostate.edu   then   ST_CA=~/st-ca.pem source tools/demo_env.sh
#
# Passwords, codes and tokens live only in shell variables and reach curl on
# stdin (-K -), never on a command line another user could see with ps.
# Functions: login USER, call TOKEN METHOD PATH [JSON], enrollment_code,
# offer TOKEN BUYER (prints the transfer id), reauth TOKEN USER, gateway_health,
# me TOKEN, access TOKEN [ASSET], invite TOKEN USER (prints the single-use code),
# redeem USER CODE (create the account), pending TOKEN (the transfer id offered to me),
# accept TOKEN ID.

_demo_repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEMO_LOCAL=0
CA=/etc/secure-telemetry/ca.pem
if [ "${1:-}" = "--local" ]; then
  # --local keeps both factors in a file: it must only ever talk to the local stack
  if [ -n "${ST_API:-}" ] || [ -n "${ST_CA:-}" ]; then
    echo "demo_env: --local is for the local stack only; unset ST_API and ST_CA first" >&2
    return 1 2>/dev/null || exit 1
  fi
  DEMO_LOCAL=1
  ST_LOCAL="${ST_LOCAL:-$HOME/st-local}"
  CA="$ST_LOCAL/ca/ca.pem"
  _demo_py="${PYTHON:-python3}"
  [ -x "$_demo_repo/.venv-wsl/bin/python" ] && _demo_py="$_demo_repo/.venv-wsl/bin/python"
  if [ ! -f "$ST_LOCAL/credentials/credentials.json" ]; then
    echo "demo_env: no $ST_LOCAL/credentials/credentials.json; you will be asked for passwords and codes" >&2
    echo "          (or run: bash tools/local_stack.sh setup --auto)" >&2
    DEMO_LOCAL=2
  fi
fi
API=${ST_API:-https://127.0.0.1:9443/v1}
if [ -n "${ST_CA:-}" ]; then CA=$ST_CA; fi
SIG='signal=engine_speed&signal=coolant_temp&signal=oil_pressure&signal=vehicle_speed&signal=fuel_level'
NA=$(python3 -c 'import time; print(int(time.time()) + 3600)')  # grants valid for one hour

_acct() {  # _acct password|code USER | enrollment-code  (local mode only)
  "$_demo_py" "$_demo_repo/tools/local_accounts.py" --db "$ST_LOCAL/telemetry.db" \
    --db-key "$ST_LOCAL/server/k_db.bin" --out "$ST_LOCAL/credentials" "$@"
}
q() {  # escape for a curl config string: backslash, quote, and line breaks (curl turns \n back)
  local v=${1//\\/\\\\}
  v=${v//\"/\\\"}; v=${v//$'\n'/\\n}; v=${v//$'\r'/\\r}; v=${v//$'\t'/\\t}
  printf '%s' "$v"
}
js() {  # js VALUE: VALUE as a JSON string; read on stdin, so a secret never reaches argv
  printf '%s' "$1" | python3 -c 'import json,sys; sys.stdout.write(json.dumps(sys.stdin.read()))'
}
j() {  # j KEY: print one field of the JSON on stdin, or fail quietly
  python3 -c 'import json,sys
try:
    print(json.load(sys.stdin)[sys.argv[1]])
except Exception:
    sys.exit(1)' "$1"
}
post_json() {  # post_json <path> <json>   (body via stdin, never argv)
  printf 'url = "%s"\nheader = "content-type: application/json"\ndata = "%s"\n' \
    "$API$1" "$(q "$2")" | _curl --cacert "$CA" -K -
}
_secret() {  # _secret KIND USER: a password or a TOTP code, typed or (local) looked up
  if [ "$DEMO_LOCAL" = 1 ]; then _acct "$1" "$2"; return; fi
  local v; read -rsp "$1 for $2: " v; echo >&2; printf '%s' "$v"
}
login() {  # login USER -> prints a session token; on failure prints the server's answer and fails
  local u=$1 r mt code
  r=$(post_json /auth/login "{\"username\":$(js "$u"),\"password\":$(js "$(_secret password "$u")")}")
  mt=$(printf '%s' "$r" | j mfa_token) || { echo "login $u refused: $r" >&2; return 1; }
  r=$(post_json /auth/mfa "{\"mfa_token\":$(js "$mt"),\"code\":$(js "$(_secret code "$u")")}")
  printf '%s' "$r" | j session || { echo "login $u: code refused: $r" >&2; return 1; }
}
_trace() {  # stdin: curl -v stderr; stdout: handshake, certificate check, request and status lines only
  # Keeps, each prefixed with "   │ " (every other line is dropped, in particular every
  # request/response header, because headers carry the bearer token):
  #   "* TLSv1.3 (OUT), TLS handshake, <Name> (<n>):" -> "TLS 1.3 → <Name>"  (IN -> "TLS 1.3 ←")
  #   "* SSL connection using <X>"                    -> "encrypted with <X>"
  #   "*  subject: <X>" / "*  issuer: <X>"            -> "server certificate: <X>" / "signed by: <X>"
  #   "*  SSL certificate verify ok."                 -> "certificate verified against our CA"
  #   "> <METHOD> <path> HTTP/1.1"                    -> "→ <METHOD> <path> (inside TLS)"
  #   "< HTTP/1.1 <code> <reason>"                    -> "← HTTP <code> <reason>"
  local ln part
  while IFS= read -r ln || [ -n "$ln" ]; do
    ln=${ln%$'\r'}  # curl ends request and status lines with CR
    case $ln in
      '* TLSv1.3 (OUT), TLS handshake, '*)
        part=${ln#"* TLSv1.3 (OUT), TLS handshake, "}; part=${part% \(*):}
        printf '   │ TLS 1.3 → %s\n' "$part" ;;
      '* TLSv1.3 (IN), TLS handshake, '*)
        part=${ln#"* TLSv1.3 (IN), TLS handshake, "}; part=${part% \(*):}
        printf '   │ TLS 1.3 ← %s\n' "$part" ;;
      '* SSL connection using '*)
        part=${ln#"* SSL connection using "}
        printf '   │ encrypted with %s\n' "$part" ;;
      '*  subject: '*)
        part=${ln#"*  subject: "}
        printf '   │ server certificate: %s\n' "$part" ;;
      '*  issuer: '*)
        part=${ln#"*  issuer: "}
        printf '   │ signed by: %s\n' "$part" ;;
      '*  SSL certificate verify ok.')
        printf '   │ certificate verified against our CA\n' ;;
      '> GET '*HTTP/1.1|'> POST '*HTTP/1.1|'> PUT '*HTTP/1.1|'> PATCH '*HTTP/1.1|'> DELETE '*HTTP/1.1)
        part=${ln#"> "}; part=${part% HTTP/1.1}
        printf '   │ → %s (inside TLS)\n' "$part" ;;
      '< HTTP/1.1 '*)
        part=${ln#"< HTTP/1.1 "}
        printf '   │ ← HTTP %s\n' "$part" ;;
    esac
  done
}
_curl() {  # curl -s ARGS..., plus a filtered -v trace on stderr when DEMO_TRACE=1
  if [ "${DEMO_TRACE:-0}" = 1 ]; then
    # stderr goes straight through the filter (no temp file holding the bearer header);
    # stdout keeps its place via fd 3; the status is curl's
    { curl -s -v --http1.1 "$@" 2>&1 1>&3 3>&- | _trace >&2; return "${PIPESTATUS[0]}"; } 3>&1
  fi
  curl -s "$@"
}
call() {  # call TOKEN METHOD PATH [JSON] -> prints the body and the status
  case "${1:-}" in  # an empty, unquoted token shifts METHOD into its place
    ""|GET|POST|PUT|PATCH|DELETE) echo "call: no session token (did the login fail?)" >&2; return 1 ;;
  esac
  local t=$1 m=$2 p=$3 d=${4:-}
  { printf 'url = "%s"\nrequest = "%s"\nheader = "authorization: Bearer %s"\n' "$API$p" "$m" "$(q "$t")"
    if [ -n "$d" ]; then printf 'header = "content-type: application/json"\ndata = "%s"\n' "$(q "$d")"; fi
  } | _curl --cacert "$CA" -K - -w '  [HTTP %{http_code}]\n'
}
enrollment_code() {  # the A-S01 enrollment code printed by register-asset
  if [ "$DEMO_LOCAL" = 1 ]; then _acct enrollment-code; return; fi
  local v; read -rsp "A-S01 enrollment code: " v; echo >&2; printf '%s' "$v"
}
offer() {  # offer TOKEN BUYER: offer A-S01 to BUYER; shows the reply, prints the transfer id
  local r; r=$(call "$1" POST /assets/A-S01/transfers "{\"buyer\":$(js "$2")}")
  echo "$r" >&2
  printf '%s' "${r%%  \[HTTP*}" | j transfer_id
}
me() {  # me TOKEN: this account (username, role, vehicles, ...)
  call "$1" GET /me
}
access() {  # access TOKEN [ASSET]: my access to ASSET (default A-S01)
  call "$1" GET "/assets/${2:-A-S01}/access"
}
invite() {  # invite TOKEN USER: shows the reply, prints the single-use code
  local r; r=$(call "$1" POST /invites "{\"username\":$(js "$2")}")
  echo "$r" >&2
  printf '%s' "${r%%  \[HTTP*}" | j code
}
redeem() {  # redeem USER CODE: create the account; you choose the password
  local u=$1 c=$2 pw pw2 r uri
  if [ "$DEMO_LOCAL" = 1 ]; then
    pw=$("$_demo_py" -c 'import secrets; print(secrets.token_urlsafe(18))')
  else
    read -rsp "new password for $u (12+ chars): " pw; echo >&2
    read -rsp "repeat it: " pw2; echo >&2
    [ "$pw" = "$pw2" ] || { echo "redeem: passwords differ" >&2; return 1; }
  fi
  r=$(post_json /auth/redeem-invite "{\"username\":$(js "$u"),\"code\":$(js "$c"),\"password\":$(js "$pw")}")
  uri=$(printf '%s' "$r" | j otpauth) || { echo "redeem $u refused: $r" >&2; return 1; }
  if [ "$DEMO_LOCAL" = 1 ]; then
    printf '{"password":%s,"otpauth":%s,"org":"individual"}' "$(js "$pw")" "$(js "$uri")" \
      | _acct add "$u" >&2 && echo "redeem: $u created; login $u works now" >&2
  else
    echo "Scan this into your authenticator app (shown once):" >&2
    if command -v qrencode >/dev/null 2>&1; then printf '%s' "$uri" | qrencode -t ansiutf8 >&2; fi
    printf '%s\n' "$uri" >&2
  fi
}
pending() {  # pending TOKEN: the transfer id offered to me (from /v1/me), or nothing
  local r; r=$(call "$1" GET /me)
  printf '%s' "${r%%  \[HTTP*}" | python3 -c 'import json,sys
d=json.load(sys.stdin)
ids=[v["transfer_id"] for v in d.get("vehicles",[]) if v.get("role")=="Prospective owner"]
print(ids[0]) if ids else sys.exit(1)'
}
accept() {  # accept TOKEN ID: accept the transfer offered to me
  call "$1" POST "/transfers/$2/accept"
}
reauth() {  # reauth TOKEN USER: refresh MFA (needed for offer/accept/grant after 5 minutes)
  call "$1" POST /auth/reauth "{\"code\":$(js "$(_secret code "$2")")}"
}
gateway_health() {  # the A-S01 gateway's last health line (mitm_dropped, samples, ...)
  if [ "$DEMO_LOCAL" != 0 ]; then
    grep 'health=' "$ST_LOCAL/logs/gateway-A-S01.log" | tail -n 1
  else
    journalctl -u st-gateway@A-S01 -o cat --since -2min | grep -m1 'pipeline='
  fi
}
[ -r "$CA" ] || echo "demo_env: CA not readable: $CA" >&2

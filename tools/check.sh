#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

stage() {
    printf '\n==> %s\n' "$1"
}

stage "Ruff"
ruff check secure_telemetry tests

stage "Mypy"
mypy secure_telemetry

stage "Bandit"
bandit -q -r secure_telemetry

stage "Dependency audit"
audit_output="$(mktemp)"
trap 'rm -f "$audit_output"' EXIT
if ! pip-audit -r requirements.txt 2>&1 | tee "$audit_output"; then
    if grep -Eqi 'network|connection|timed out|timeout|temporary failure|name resolution|proxy|SSL|certificate verify|host is unreachable|service unavailable|503' "$audit_output"; then
        echo "WARN: pip-audit could not reach its vulnerability service; continuing"
    else
        echo "pip-audit failed for a reason other than network availability" >&2
        exit 1
    fi
fi

stage "Secret scan"
# .secrets.baseline holds findings a human audited as false positives
# ("is_secret": false). Any new or unaudited finding fails the gate.
detect-secrets scan --baseline .secrets.baseline \
    --exclude-files '(^CAN_Data/|^Documents/|^AI Documents/|\.git/|^\.secrets\.baseline$)'
python3 - <<'PY'
import json, sys
data = json.load(open(".secrets.baseline", encoding="utf-8"))
bad = [(f, r["line_number"], r["type"]) for f, rs in data["results"].items()
       for r in rs if r.get("is_secret") is not False]
if bad:
    print("Unaudited secret findings:", *bad, sep="\n  ")
    sys.exit(1)
print("No unaudited secret findings")
PY

stage "Pytest"
python3 -m pytest -q

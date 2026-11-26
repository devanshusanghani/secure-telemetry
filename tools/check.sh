#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

# Resolve a usable interpreter: Linux hosts expose python3, Windows Git Bash
# often has a python3 Store stub that fails, so probe each candidate first.
PY=""
for candidate in python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 \
        && "$candidate" -c "import sys" >/dev/null 2>&1; then
        PY="$candidate"
        break
    fi
done
if [ -z "$PY" ]; then
    echo "no usable python interpreter found (tried python3, python)" >&2
    exit 1
fi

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
secret_output="$(mktemp)"
trap 'rm -f "$audit_output" "$secret_output"' EXIT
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
# ("is_secret": false). The gate always scans fresh, never rewrites the
# baseline, and fails on any finding that is not in the audited set. Paths
# are normalized so one baseline works on POSIX and Windows checkouts.
detect-secrets scan \
    --exclude-files '(^CAN_Data/|^Documents/|^AI Documents/|\.git/|^\.secrets\.baseline$)' \
    > "$secret_output"
"$PY" - "$secret_output" <<'PY'
import json
import sys

scan = json.load(open(sys.argv[1], encoding="utf-8"))
baseline = json.load(open(".secrets.baseline", encoding="utf-8"))


def normalized(path: str) -> str:
    return path.replace("\\", "/")


audited = {
    (normalized(filename), finding["line_number"], finding["type"])
    for filename, findings in baseline.get("results", {}).items()
    for finding in findings
    if finding.get("is_secret") is False
}

findings = [
    (normalized(filename), finding["line_number"], finding["type"])
    for filename, rows in scan.get("results", {}).items()
    for finding in rows
]

unaudited = [finding for finding in findings if finding not in audited]
if unaudited:
    print("Unaudited secret findings:", *unaudited, sep="\n  ")
    sys.exit(1)
print(
    f"No unaudited secret findings "
    f"({len(findings)} scanned, {len(audited)} audited as false positives)"
)
PY

stage "Pytest"
"$PY" -m pytest -q

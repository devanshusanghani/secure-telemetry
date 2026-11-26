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
ruff check secure_telemetry tests deploy tools

stage "Mypy"
mypy secure_telemetry

stage "Bandit"
bandit -q -r secure_telemetry

stage "Dependency audit"
# Offline runs must opt in explicitly and are reported as SKIPPED, never as a pass.
if [ "${ST_ALLOW_OFFLINE_AUDIT:-0}" = "1" ]; then
    echo "SKIPPED: dependency audit (ST_ALLOW_OFFLINE_AUDIT=1)"
else
    pip-audit -r requirements.txt
fi

stage "Secret scan"
# .secrets.baseline holds findings a human audited as false positives
# ("is_secret": false). The gate always scans fresh, never rewrites the
# baseline, and fails on any finding not in the audited set. Findings are
# matched by (file, type, hashed_secret) - not by line - so a real secret
# pasted onto an audited line is still caught. Paths are normalized so one
# baseline works on POSIX and Windows checkouts.
secret_output="$(mktemp)"
trap 'rm -f "$secret_output"' EXIT
detect-secrets scan \
    --exclude-files '(^CAN_Data/|^Documents/|^AI Documents/|\.git/|^\.secrets\.baseline$)' \
    > "$secret_output"
"$PY" - "$secret_output" <<'PY'
import json
import sys

scan = json.load(open(sys.argv[1], encoding="utf-8"))
baseline = json.load(open(".secrets.baseline", encoding="utf-8"))


def key(path: str, finding: dict) -> tuple[str, str, str]:
    return (path.replace("\\", "/"), finding["type"], finding["hashed_secret"])


audited = {
    key(path, f)
    for path, rows in baseline.get("results", {}).items()
    for f in rows
    if f.get("is_secret") is False
}
findings = [(key(path, f), f["line_number"]) for path, rows in scan.get("results", {}).items() for f in rows]
unaudited = [(k[0], line, k[1]) for k, line in findings if k not in audited]
if unaudited:
    print("Unaudited secret findings:", *unaudited, sep="\n  ")
    sys.exit(1)
print(f"No unaudited secret findings ({len(findings)} scanned, {len(audited)} audited)")
PY

stage "Pytest"
"$PY" -m pytest -q

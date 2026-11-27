#!/usr/bin/env bash
# Build the submission archive from a COMMITTED revision and refuse to emit it
# if it contains anything that looks like a secret, key, database, capture or
# raw CAN data. Usage: tools/build_archive.sh [REV] [OUT.zip]
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"

rev="${1:-HEAD}"
out="${2:-secure-telemetry-$(git rev-parse --short "$rev").zip}"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
scan="$(mktemp)"
trap 'rm -rf "$work" "$scan"' EXIT

if [ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]; then
    echo "note: working tree has uncommitted changes; they are NOT in the archive" >&2
fi

git -C "$root" archive --format=tar "$rev" | tar -x -C "$work"

# 1. Forbidden file types and paths.
bad="$(cd "$work" && find . -type f \( \
      -name '*.key' -o -name '*.pem' -o -name '*.p12' -o -name '*.pfx' \
   -o -name '*.db' -o -name '*.sqlite*' -o -name '*-wal' -o -name '*-shm' \
   -o -name '*.pcap' -o -name '*.pcapng' -o -name '*.keylog' -o -name 'policy.json' \
   -o -path './CAN_Data/*' -o -path './Documents/*' -o -path './AI Documents/*' \
   -o -path './ssh-server-scripts/*' -o -path './evidence/raw/*' -o -path './.superpowers/*' \
   \) -print)"
if [ -n "$bad" ]; then
    echo "REFUSED: forbidden files in archive:" >&2
    echo "$bad" >&2
    exit 1
fi

# 2. Private-key and TOTP-seed markers in any text file.
if grep -rIlE -- '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----|otpauth://totp/[^ ]*secret=' "$work" >/dev/null; then
    echo "REFUSED: private key or TOTP URI found:" >&2
    grep -rIlE -- '-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----|otpauth://totp/[^ ]*secret=' "$work" >&2
    exit 1
fi

# 3. Large files (raw logs) - the committed fixture excerpt is ~326 KB.
big="$(cd "$work" && find . -type f -size +2M -print)"
if [ -n "$big" ]; then
    echo "REFUSED: files over 2 MB (raw data?):" >&2
    echo "$big" >&2
    exit 1
fi

# 4. detect-secrets, judged exactly like tools/check.sh: a finding passes only
#    if (file, type, hashed_secret) is audited as a false positive.
(cd "$work" && detect-secrets scan --all-files --exclude-files '(^|/)\.secrets\.baseline$' . > "$scan")
python3 - "$scan" "$root/.secrets.baseline" <<'PY'
import json, sys
scan = json.load(open(sys.argv[1], encoding="utf-8"))
base = json.load(open(sys.argv[2], encoding="utf-8"))
key = lambda p, f: (p.replace("\\", "/").removeprefix("./"), f["type"], f["hashed_secret"])
ok = {key(p, f) for p, rows in base.get("results", {}).items() for f in rows if f.get("is_secret") is False}
bad = [(p, f["line_number"], f["type"]) for p, rows in scan.get("results", {}).items()
       for f in rows if key(p, f) not in ok]
if bad:
    print("REFUSED: unaudited secret findings:", *bad, sep="\n  ", file=sys.stderr)
    sys.exit(1)
PY

(cd "$work" && python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1][:-4], 'zip', '.')" "$out")
echo "OK: $out ($(git rev-parse --short "$rev"))"

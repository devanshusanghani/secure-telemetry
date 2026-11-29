#!/usr/bin/env bash
# Build the submission archive from a COMMITTED revision and refuse to emit it
# if it contains anything that looks like a secret, key, database, capture or
# raw CAN data. Usage: tools/build_archive.sh [REV] [OUT.zip]
#
# Every check fails closed: a scanner error counts as a finding, and the zip is
# written under a temporary name and moved into place only after all checks pass.
set -euo pipefail
export PATH="$HOME/.local/bin:$PATH"

rev="${1:-HEAD}"
out="${2:-secure-telemetry-$(git rev-parse --short "$rev").zip}"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
root="$(git rev-parse --show-toplevel)"
work="$(mktemp -d)"
scan="$(mktemp)"
trap 'rm -rf "$work" "$scan" "$out.partial.zip"' EXIT
rm -f "$out"  # a refused run must not leave an older archive behind

refuse() { echo "REFUSED: $1" >&2; [ -z "${2:-}" ] || printf '%s\n' "$2" >&2; exit 1; }

if [ -n "$(git -C "$root" status --porcelain --untracked-files=no)" ]; then
    echo "note: working tree has uncommitted changes; they are NOT in the archive" >&2
fi

git -C "$root" archive --format=tar "$rev" | tar -x -C "$work"

# 0. Symlinks would carry their target's bytes into the zip.
links="$(cd "$work" && find . -type l -print)"
[ -z "$links" ] || refuse "symbolic links in archive:" "$links"

# 1. Forbidden file types and paths (case-insensitive).
bad="$(cd "$work" && find . -type f \( \
      -iname '*.key' -o -iname '*.pem' -o -iname '*.crt' -o -iname '*.der' -o -iname '*.p8' \
   -o -iname '*.p12' -o -iname '*.pfx' -o -iname '*.jks' -o -iname '*.ppk' -o -iname '*.asc' \
   -o -iname 'id_rsa*' -o -iname 'id_ecdsa*' -o -iname 'id_ed25519*' \
   -o -iname 'k_db*' -o -iname 'k_row*' -o -iname '*.bin' -o -iname '*.hex' -o -iname '*.secret' \
   -o -iname '*.db' -o -iname '*.db3' -o -iname '*.db-journal' -o -iname '*.sqlite*' \
   -o -iname '*.sqlcipher' -o -iname '*-wal' -o -iname '*-shm' -o -iname '*.bak' \
   -o -iname '*.pcap' -o -iname '*.pcapng' -o -iname '*.pcap.gz' -o -iname '*.cap' \
   -o -iname '*.keylog' -o -iname 'sslkeylog*' -o -iname '*.keys' -o -iname 'policy.json' \
   -o -iname '*.blf' -o -iname '*.trc' -o -iname '*.mf4' -o -iname 'candump-*' \
   -o -iname '*.zip' -o -iname '*.gz' -o -iname '*.tgz' -o -iname '*.tar' -o -iname '*.7z' \
   -o -iname '*.xz' -o -iname '*.bz2' \
   -o -path './CAN_Data/*' -o -path './Documents/*' -o -path './AI Documents/*' \
   -o -path './ssh-server-scripts/*' -o -path './evidence/raw/*' -o -path './.superpowers/*' \
   \) -print)"
[ -z "$bad" ] || refuse "forbidden files in archive:" "$bad"

# 2. Content markers: private keys, TOTP/HOTP URIs, TLS key-log lines, SQLite
#    files, and raw candump lines outside the approved fixture directory.
#    grep exits 0 = found, 1 = clean, >1 = error; anything but 1 refuses.
markers='-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|otpauth://(totp|hotp)/[^ ]*secret=|^(CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET) '
rc=0; hits="$(grep -rlaE --exclude=build_archive.sh -- "$markers" "$work")" || rc=$?
[ "$rc" -eq 1 ] || refuse "private key, OTP URI or TLS key log found (or scan error $rc):" "$hits"
rc=0; hits="$(grep -rla '^SQLite format 3' "$work")" || rc=$?
[ "$rc" -eq 1 ] || refuse "SQLite database file found (or scan error $rc):" "$hits"
rc=0
hits="$(grep -rlaE --exclude-dir=fixtures \
        '^ *\([0-9]+\.[0-9]+\) +[a-z]+[0-9]+ +[0-9A-Fa-f]{3,8}(#| +\[[0-9]\])' "$work")" || rc=$?
[ "$rc" -eq 1 ] || refuse "raw candump data outside tests/fixtures (or scan error $rc):" "$hits"

# 3. Large files (raw logs) - the committed fixture excerpt is ~326 KB. The one
#    exception is the team's slide deck, named exactly, capped at 10 MB, and
#    opened: a .pptx is a zip, so its members are listed and scanned below.
DECK='./documents/waydev-secure-telemetry.pptx'
big="$(cd "$work" && find . -type f -size +2M ! -path "$DECK" -print)"
[ -z "$big" ] || refuse "files over 2 MB (raw data?):" "$big"
if [ -f "$work/$DECK" ]; then
    [ "$(stat -c %s "$work/$DECK")" -le 10485760 ] || refuse "slide deck over 10 MB: $DECK"
    python3 - "$work/$DECK" <<'PY' || refuse "slide deck content check failed: $DECK"
import re, sys, zipfile
ALLOWED = (".xml", ".rels", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".emf", ".wmf")
MARKERS = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|otpauth://(totp|hotp)/|SQLite format 3|"
    rb"(^|\n)(CLIENT_RANDOM|CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0) |"
    rb"\([0-9]+\.[0-9]+\) +[a-z]+[0-9]+ +[0-9A-Fa-f]{3,8}(#| +\[[0-9]\])"
)
bad = []
with zipfile.ZipFile(sys.argv[1]) as deck:
    for info in deck.infolist():
        name = info.filename
        if name.endswith("/"):
            continue
        if name.startswith("ppt/embeddings/") or not name.lower().endswith(ALLOWED) \
                and name != "[Content_Types].xml":
            bad.append(f"{name}: embedded object or unexpected member type")
            continue
        if MARKERS.search(deck.read(name)):
            bad.append(f"{name}: key, OTP URI, key log, SQLite or candump content")
for line in bad:
    print("REFUSED (deck):", line, file=sys.stderr)
sys.exit(1 if bad else 0)
PY
fi

# 4. detect-secrets, judged exactly like tools/check.sh: a finding passes only
#    if (file, type, hashed_secret) is audited as a false positive IN THE
#    ARCHIVED REVISION's own baseline (never the working copy's).
[ -f "$work/.secrets.baseline" ] || refuse "no .secrets.baseline in $rev"
(cd "$work" && detect-secrets scan --all-files --exclude-files '(^|/)\.secrets\.baseline$' . > "$scan")
python3 - "$scan" "$work/.secrets.baseline" <<'PY'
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

(cd "$work" && python3 -c "import shutil,sys; shutil.make_archive(sys.argv[1][:-4], 'zip', '.')" "$out.partial.zip")
mv "$out.partial.zip" "$out"
echo "OK: $out ($(git rev-parse --short "$rev"))"

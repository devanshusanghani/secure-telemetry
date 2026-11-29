"""Check the team slide deck before it goes into the submission archive.

A .pptx is a zip. This refuses a deck that could carry a secret or raw data:
embedded objects, member types a slide deck does not need, images whose bytes
are not that image type, duplicate member names, bytes before the zip or in its
comment, a deck that expands past MAX_EXPANDED, and any member (raw, and with
XML tags removed) that contains a private key, OTP URI, TLS key-log line,
SQLite header or candump line. Exit 0 = clean, 1 = refused.

Usage: python3 tools/check_deck.py DECK.pptx
"""

from __future__ import annotations

import re
import sys
import zipfile
from collections import Counter
from collections.abc import Callable

MAX_EXPANDED = 50 * 1024 * 1024
TEXT = (".xml", ".rels", ".svg")
IMAGES: dict[str, Callable[[bytes], bool]] = {
    ".png": lambda b: b.startswith(b"\x89PNG\r\n\x1a\n"),
    ".jpg": lambda b: b.startswith(b"\xff\xd8\xff"),
    ".jpeg": lambda b: b.startswith(b"\xff\xd8\xff"),
    ".gif": lambda b: b[:6] in (b"GIF87a", b"GIF89a"),
    ".emf": lambda b: b[:4] == b"\x01\x00\x00\x00" and b[40:44] == b" EMF",
    ".wmf": lambda b: b[:4] in (b"\xd7\xcd\xc6\x9a", b"\x01\x00\x09\x00", b"\x02\x00\x09\x00"),
}
# Same markers as tools/build_archive.sh section 2.
MARKERS = re.compile(
    rb"-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY-----|otpauth://(totp|hotp)/|SQLite format 3|"
    rb"(^|[\n>])(CLIENT_RANDOM|CLIENT_HANDSHAKE_TRAFFIC_SECRET|SERVER_HANDSHAKE_TRAFFIC_SECRET|"
    rb"CLIENT_TRAFFIC_SECRET_0|SERVER_TRAFFIC_SECRET_0|EXPORTER_SECRET) |"
    rb"\([0-9]+\.[0-9]+\) +[a-z]+[0-9]+ +[0-9A-Fa-f]{3,8}(#| +\[[0-9]\])"
)
TAGS = re.compile(rb"<[^>]*>")


def _text_forms(data: bytes) -> list[bytes]:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        data = data.decode("utf-16", errors="replace").encode("utf-8")
    return [data, TAGS.sub(b"", data)]


def check(path: str) -> list[str]:
    bad: list[str] = []
    with open(path, "rb") as f:
        raw = f.read()
    if not raw.startswith(b"PK\x03\x04"):
        bad.append("bytes before the zip data")
    if MARKERS.search(raw):
        bad.append("key, OTP URI, key log, SQLite or candump content outside a member")
    with zipfile.ZipFile(path) as deck:
        if deck.comment:
            bad.append("zip comment present")
        infos = deck.infolist()
        dupes = [n for n, c in Counter(i.filename for i in infos).items() if c > 1]
        bad += [f"{n}: duplicate member name" for n in dupes]
        if sum(i.file_size for i in infos) > MAX_EXPANDED:
            bad.append(f"deck expands past {MAX_EXPANDED} bytes")
            return bad
        for info in infos:
            name = info.filename
            low = name.lower()
            if name.endswith("/"):
                continue
            ext = low[low.rfind(".") :] if "." in low.rsplit("/", 1)[-1] else ""
            if low.startswith("ppt/embeddings/") or (ext not in TEXT and ext not in IMAGES):
                bad.append(f"{name}: embedded object or unexpected member type")
                continue
            data = deck.read(info)
            if ext in IMAGES and not IMAGES[ext](data):
                bad.append(f"{name}: content is not a {ext[1:]} image")
                continue
            if any(MARKERS.search(t) for t in _text_forms(data)):
                bad.append(f"{name}: key, OTP URI, key log, SQLite or candump content")
    return bad


def main() -> int:
    try:
        bad = check(sys.argv[1])
    except (OSError, zipfile.BadZipFile, IndexError) as exc:
        bad = [f"cannot read deck: {exc}"]
    for line in bad:
        print("REFUSED (deck):", line, file=sys.stderr)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())

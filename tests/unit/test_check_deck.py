"""tools/check_deck.py: the only large file allowed in the archive is the team's
slide deck, and it is opened and checked before the archive is written."""

from __future__ import annotations

import io
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DECK = ROOT / "documents" / "waydev-secure-telemetry.pptx"

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
SLIDE = b'<?xml version="1.0"?><p:sld>hello</p:sld>'
PEM = b"-----BEGIN " + b"PRIVATE KEY-----"


def _deck(tmp_path: Path, members: list[tuple[str, bytes]], comment: bytes = b"") -> Path:
    path = tmp_path / "deck.pptx"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", b"<Types/>")
        for name, data in members:
            z.writestr(name, data)
        z.comment = comment
    return path


def _run(path: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "tools/check_deck.py", str(path)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_the_committed_team_deck_passes() -> None:
    r = _run(DECK)
    assert r.returncode == 0, r.stderr


def test_a_plain_deck_passes(tmp_path: Path) -> None:
    r = _run(_deck(tmp_path, [("ppt/slides/slide1.xml", SLIDE), ("ppt/media/image1.png", PNG)]))
    assert r.returncode == 0, r.stderr


def test_a_private_key_in_slide_text_is_refused(tmp_path: Path) -> None:
    r = _run(_deck(tmp_path, [("ppt/slides/slide1.xml", SLIDE + PEM)]))
    assert r.returncode == 1
    assert "ppt/slides/slide1.xml" in r.stderr


def test_every_tls_key_log_label_is_refused(tmp_path: Path) -> None:
    for label in (b"CLIENT_HANDSHAKE_TRAFFIC_SECRET", b"SERVER_HANDSHAKE_TRAFFIC_SECRET", b"EXPORTER_SECRET"):
        r = _run(_deck(tmp_path, [("ppt/slides/slide1.xml", SLIDE + b"\n" + label + b" ab cd\n")]))
        assert r.returncode == 1, label


def test_a_database_named_as_an_image_is_refused(tmp_path: Path) -> None:
    r = _run(_deck(tmp_path, [("ppt/media/image1.png", b"SQLite format 3\x00" + b"\x00" * 100)]))
    assert r.returncode == 1
    assert "ppt/media/image1.png" in r.stderr


def test_a_nested_zip_named_as_an_image_is_refused(tmp_path: Path) -> None:
    inner = io.BytesIO()
    with zipfile.ZipFile(inner, "w") as z:
        z.writestr("k.pem", PEM)
    r = _run(_deck(tmp_path, [("ppt/media/image1.jpeg", inner.getvalue())]))
    assert r.returncode == 1


def test_a_duplicate_member_name_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "deck.pptx"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("[Content_Types].xml", b"<Types/>")
        z.writestr("ppt/slides/slide1.xml", SLIDE + PEM)
        with __import__("warnings").catch_warnings():
            __import__("warnings").simplefilter("ignore")
            z.writestr("ppt/slides/slide1.xml", SLIDE)
    r = _run(path)
    assert r.returncode == 1
    assert "duplicate" in r.stderr


def test_embeddings_and_unknown_member_types_are_refused(tmp_path: Path) -> None:
    for name in ("ppt/embeddings/oleObject1.bin", "ppt/media/raw.log"):
        r = _run(_deck(tmp_path, [(name, b"data")]))
        assert r.returncode == 1, name


def test_data_in_the_zip_comment_or_before_the_zip_is_refused(tmp_path: Path) -> None:
    r = _run(_deck(tmp_path, [("ppt/slides/slide1.xml", SLIDE)], comment=b"(1.0) can0 18F#00"))
    assert r.returncode == 1
    good = _deck(tmp_path, [("ppt/slides/slide1.xml", SLIDE)])
    prefixed = tmp_path / "prefixed.pptx"
    prefixed.write_bytes(b"(1.0) can0 18FEF100#0011223344556677\n" + good.read_bytes())
    r = _run(prefixed)
    assert r.returncode == 1


def test_a_deck_that_expands_past_the_cap_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "deck.pptx"
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", b"<Types/>")
        z.writestr("ppt/slides/slide1.xml", b"<a>" + b" " * (60 * 1024 * 1024) + b"</a>")
    r = _run(path)
    assert r.returncode == 1
    assert "expands" in r.stderr

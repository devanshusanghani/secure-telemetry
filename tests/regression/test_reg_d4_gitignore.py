"""Regression test for defect D4: `.gitignore` does not exclude keys, DBs or captures.

Spec §3 lists D4 as a known defect: the repository ignored neither private
keys and certificates nor local databases, packet captures, raw CAN logs or
the study documents.  A committed secret or raw study log scores the whole
code review as zero (spec §2, anti-goals), so the ignore rules are guarded by
this regression test: every path that could carry a secret or restricted raw
data must be matched by a `.gitignore` rule.

The check is deliberately done through ``git check-ignore`` rather than by
parsing the ignore file, so it verifies what git actually does, including
negation and precedence rules.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

# The repository root is derived from this test file so the test works no
# matter which directory pytest is launched from.
REPO_ROOT = Path(__file__).resolve().parents[2]

# Paths that must be ignored.  They are representative samples, not an
# exhaustive list: one entry per class of secret or restricted raw data.
#   - private keys / certs / key material
#   - local databases (SQLCipher, SQLite, WAL/SHM side files)
#   - packet captures and TLS key logs
#   - restricted raw study data (cannot be committed per spec §3)
#   - local session token and the executor workspace
SECRET_OR_RAW_PATHS = [
    "x.pem",
    "x.key",
    "k.bin",
    "t.sqlite3",
    "t.db",
    "cap.pcap",
    "keylog.txt",
    "CAN_Data/S01_bb",
    "AI Documents/fable.json",
    "Documents/a.pdf",
    "evidence/raw/x.pcap",
    "ssh-server-scripts/a.bat",
    ".superpowers/x",
    "t.sqlite3-wal",
    "t.sqlite3-shm",
    "x.der",
    "ca.srl",
    "deploy/keys/id_ed25519",
    "id_rsa_candump_A-ENG-45",
]

# Files that MUST stay tracked even though they look like data.
MUST_TRACK = ["tests/fixtures/s01_excerpt.log", "tests/fixtures/live/beacon_4.log"]


def _is_ignored(path: str) -> bool:
    """Return True when ``git check-ignore -q <path>`` exits 0."""
    result = subprocess.run(
        ["git", "check-ignore", "-q", path],
        check=False,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    return result.returncode == 0


@pytest.mark.regression
def test_reg_d4_secret_paths_ignored() -> None:
    """D4: every secret / restricted raw path must be ignored by git."""
    not_ignored = [path for path in SECRET_OR_RAW_PATHS if not _is_ignored(path)]

    assert not not_ignored, (
        "D4 regression: the following paths are NOT ignored by git and could "
        "be committed as secrets or restricted raw data: "
        f"{not_ignored}. Add them to .gitignore under a clearly commented "
        "'Secrets and local data' block."
    )



@pytest.mark.regression
def test_reg_d4_fixtures_are_not_ignored() -> None:
    """The trimmed, approved CAN fixtures must be committable."""
    wrongly_ignored = [path for path in MUST_TRACK if _is_ignored(path)]
    assert not wrongly_ignored, f"fixtures ignored by .gitignore: {wrongly_ignored}"

"""The provisioning CLI reports a refused input in one line, never a traceback."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_short_admin_password_is_a_clear_error(tmp_path: Path) -> None:
    key = tmp_path / "k_db.bin"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    r = subprocess.run(
        [sys.executable, "-m", "secure_telemetry", "cli", "--db", str(tmp_path / "t.db"),
         "--db-key", str(key), "bootstrap-admin", "--username", "admin"],
        cwd=ROOT, input="short\n", capture_output=True, text=True, timeout=60, check=False,
    )
    assert r.returncode != 0
    assert "Traceback" not in r.stderr
    assert "at least 12 characters" in r.stderr

"""D5: the policy model must be able to fail, and the good model must pass.

Runs TLC when TLA2TOOLS points at tla2tools.jar (skipped otherwise).
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
JAR = os.environ.get("TLA2TOOLS", "")
needs_tlc = pytest.mark.skipif(
    not (JAR and Path(JAR).is_file() and shutil.which("java")),
    reason="set TLA2TOOLS=/path/to/tla2tools.jar and install java",
)


def _tlc(cfg: str, tmp_path: Path) -> str:
    r = subprocess.run(
        ["java", "-XX:+UseParallelGC", "-cp", JAR, "tlc2.TLC", "-workers", "2",
         "-metadir", str(tmp_path / "states"), "-config", f"models/{cfg}", "models/TelemetryPolicy.tla"],
        cwd=ROOT, capture_output=True, text=True, timeout=600, check=False,
    )
    return r.stdout + r.stderr


@pytest.mark.regression
@needs_tlc
def test_reg_d5_bug_config_violates_invariant(tmp_path: Path) -> None:
    assert "Invariant NoStaleAuthority is violated" in _tlc("TelemetryPolicy_bug.cfg", tmp_path)


@pytest.mark.regression
@needs_tlc
def test_good_config_has_no_error(tmp_path: Path) -> None:
    assert "No error has been found" in _tlc("TelemetryPolicy.cfg", tmp_path)

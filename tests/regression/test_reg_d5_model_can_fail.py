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
@pytest.mark.parametrize(
    ("cfg", "violation"),
    [
        ("TelemetryPolicy_bug.cfg", "Invariant NoStaleAuthority is violated"),  # EpochCheck
        ("TelemetryPolicy_bug_owner.cfg", "Invariant OffersFromOwner is violated"),  # OwnerCheck
        ("TelemetryPolicy_bug_buyer.cfg", "Action property TransferOnlyToNamedBuyer is violated"),
        ("TelemetryPolicy_bug_asset.cfg", "Invariant ReadsAuthorized is violated"),  # AssetCheck
    ],
)
def test_reg_d5_each_removed_guard_is_caught(cfg: str, violation: str, tmp_path: Path) -> None:
    """Every guard the model can switch off is necessary: removing it yields a named violation."""
    assert violation in _tlc(cfg, tmp_path)


@pytest.mark.regression
@needs_tlc
def test_good_config_has_no_error(tmp_path: Path) -> None:
    assert "No error has been found" in _tlc("TelemetryPolicy.cfg", tmp_path)

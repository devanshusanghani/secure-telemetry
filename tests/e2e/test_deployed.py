"""End-to-end checks against the deployed services (run on daily-server).

    ST_BASE_URL=https://127.0.0.1:9443 ST_CA=/etc/secure-telemetry/server/ca.pem \
        pytest -m "e2e or conformance"
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

pytestmark = pytest.mark.e2e
BASE = os.environ.get("ST_BASE_URL")
CA = os.environ.get("ST_CA")


@pytest.mark.skipif(not (BASE and CA), reason="needs ST_BASE_URL and ST_CA (deployed service)")
def test_probe_passes_against_deployment() -> None:
    from tests.conformance.probe import run

    results = run(BASE or "", Path(CA or ""))
    failed = [name for name, ok, _ in results if not ok]
    assert not failed, failed

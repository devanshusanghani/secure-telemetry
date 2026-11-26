"""Run the credential-free conformance probe against a deployed API."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.conformance.probe import run

pytestmark = pytest.mark.conformance


def test_deployed_api_probe() -> None:
    base_url = os.environ.get("ST_BASE_URL")
    ca = os.environ.get("ST_CA")
    if not base_url or not ca:
        pytest.skip("ST_BASE_URL and ST_CA are required")
    results = run(base_url, Path(ca))
    failures = [(name, detail) for name, passed, detail in results if not passed]
    assert not failures, failures

"""D2: a CA-trusted certificate grants only the actions and asset in the policy."""

from __future__ import annotations

import http.client
import json
import time

import pytest


@pytest.mark.regression
def test_reg_d2_reader_cert_cannot_publish(ingest) -> None:
    body = {"asset_id": "A-ENG-45", "seq": 1,
            "samples": [{"signal": "engine_speed", "ts": time.time(), "value": 1.0}]}
    conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ingest.reader_ctx, timeout=5)
    conn.request("POST", "/v1/ingest", body=json.dumps(body).encode())
    assert conn.getresponse().status == 403


@pytest.mark.regression
def test_reg_d2_no_admin_or_read_routes_on_ingest(ingest) -> None:
    for path in ("/admin/health", "/telemetry", "/v1/assets/A-ENG-45/telemetry"):
        conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ingest.gateway_ctx, timeout=5)
        conn.request("GET", path)
        assert conn.getresponse().status == 404

"""The real gateway uplink posts to the real mTLS ingest server."""

from __future__ import annotations

import time

import pytest

from secure_telemetry import db
from secure_telemetry.gateway.pipeline import DecodedSample
from secure_telemetry.gateway.uplink import Uplink, https_poster
from secure_telemetry.storage import SampleCipher, load_samples


@pytest.mark.integration
def test_uplink_delivers_to_ingest(ingest) -> None:
    post = https_poster(ingest.url + "/v1/ingest", ingest.gateway_ctx)
    up = Uplink(asset_id="A-ENG-45", post=post)
    now = time.time()
    up.add([DecodedSample("engine_speed", now, 650.0), DecodedSample("coolant_temp", now, 82.0)])
    assert up.flush() is True
    conn = db.connect(ingest.db_path, ingest.db_key)
    got = load_samples(conn, SampleCipher(ingest.row_key), "A-ENG-45", 0,
                       {"engine_speed", "coolant_temp"}, now - 5, now + 5)
    conn.close()
    assert sorted(s.value for s in got) == [82.0, 650.0]

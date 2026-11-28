"""Review Focus 5: the gateway survives server outages and keeps order."""

from __future__ import annotations

import pytest

from secure_telemetry.gateway.pipeline import DecodedSample
from secure_telemetry.gateway.uplink import Uplink

pytestmark = pytest.mark.chaos


class FakeServer:
    def __init__(self) -> None:
        self.up = True
        self.batches: list[dict] = []

    def post(self, body: dict) -> int:
        if not self.up:
            raise ConnectionRefusedError("server down")
        if self.batches and body["seq"] <= self.batches[-1]["seq"]:
            return 409
        self.batches.append(body)
        return 201


def samples(n: int, t0: float) -> list[DecodedSample]:
    return [DecodedSample("engine_speed", t0 + i, float(i)) for i in range(n)]


def test_uplink_buffers_when_server_down_then_drains() -> None:
    now = [1000.0]
    server = FakeServer()
    up = Uplink(asset_id="A-ENG-45", post=server.post, clock=lambda: now[0], max_batch=10)
    up.add(samples(10, 1000.0))
    assert up.flush() is True
    server.up = False
    for k in range(3):
        up.add(samples(10, 1010.0 + 10 * k))
        assert up.flush() is False
    assert up.buffered == 30
    server.up = True
    while up.buffered:
        assert up.flush() is True
    seqs = [b["seq"] for b in server.batches]
    assert seqs == sorted(seqs) and len(set(seqs)) == len(seqs)
    values = [s["ts"] for b in server.batches for s in b["samples"]]
    assert values == sorted(values) and len(values) == 40


def test_buffer_bounded_drops_oldest() -> None:
    server = FakeServer()
    server.up = False
    up = Uplink(asset_id="A-ENG-45", post=server.post, clock=lambda: 2000.0, max_buffer=25)
    up.add(samples(40, 1990.0))
    assert up.buffered == 25
    assert up.stats["buffer_dropped"] == 15
    server.up = True
    while up.buffered:
        up.flush()
    assert server.batches[0]["samples"][0]["ts"] == 1990.0 + 15


def test_stale_samples_dropped_before_send() -> None:
    server = FakeServer()
    up = Uplink(asset_id="A-ENG-45", post=server.post, clock=lambda: 5000.0)
    up.add(samples(5, 5000.0 - 400))  # older than the server's 300 s window
    up.add(samples(2, 4999.0))
    assert up.flush() is True
    assert [s["ts"] for s in server.batches[0]["samples"]] == [4999.0, 5000.0]
    assert up.stats["stale_dropped"] == 5


def test_seq_strictly_increasing_across_restarts() -> None:
    server = FakeServer()
    first = Uplink(asset_id="A-ENG-45", post=server.post, clock=lambda: 3000.0)
    first.add(samples(1, 3000.0))
    first.flush()
    second = Uplink(asset_id="A-ENG-45", post=server.post, clock=lambda: 3000.0)  # same second
    second.add(samples(1, 3000.0))
    assert second.flush() is True
    assert server.batches[1]["seq"] > server.batches[0]["seq"]

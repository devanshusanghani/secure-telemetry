"""D1: a client that connects and never sends a ClientHello must not stall others."""

from __future__ import annotations

import http.client
import socket
import time

import pytest


@pytest.mark.regression
def test_reg_d1_idle_socket_does_not_block(ingest) -> None:
    idle = [socket.create_connection((ingest.host, ingest.port), timeout=10) for _ in range(3)]
    try:
        start = time.monotonic()
        conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ingest.reader_ctx, timeout=5)
        conn.request("GET", "/health")
        assert conn.getresponse().status == 200
        assert time.monotonic() - start < 2.0
    finally:
        for s in idle:
            s.close()

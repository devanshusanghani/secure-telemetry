"""Hardened TLS 1.3 mTLS ingest server (Task 7, spec §5.6 and §6.1)."""

from __future__ import annotations

import http.client
import json
import socket
import ssl
import time

import pytest

from secure_telemetry import db
from secure_telemetry.storage import SampleCipher, load_samples

pytestmark = pytest.mark.integration


def post(ingest, ctx, body, path="/v1/ingest", raw: bytes | None = None, headers=None):
    conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ctx, timeout=5)
    data = raw if raw is not None else json.dumps(body).encode()
    conn.request("POST", path, body=data, headers={"Content-Type": "application/json", **(headers or {})})
    resp = conn.getresponse()
    out = resp.status, resp.read()
    conn.close()
    return out


def batch(seq: int, ts: float | None = None, signal: str = "engine_speed", asset: str = "A-ENG-45"):
    t = time.time() if ts is None else ts
    return {"asset_id": asset, "seq": seq, "samples": [{"signal": signal, "ts": t, "value": 812.5}]}


def test_samples_stored_sealed_with_epoch(ingest) -> None:
    status, body = post(ingest, ingest.gateway_ctx, batch(1))
    assert status == 201, body
    conn = db.connect(ingest.db_path, ingest.db_key)
    rows = load_samples(conn, SampleCipher(ingest.row_key), "A-ENG-45", 0, {"engine_speed"}, 0, 2e10)
    assert [r.value for r in rows] == [812.5]
    raw = conn.execute("SELECT envelope FROM samples").fetchone()[0]
    assert b"812.5" not in raw
    conn.close()


def test_health_needs_health_action(ingest) -> None:
    conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ingest.reader_ctx, timeout=5)
    conn.request("GET", "/health")
    assert conn.getresponse().status == 200
    conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ingest.other_gateway_ctx, timeout=5)
    conn.request("GET", "/health")
    resp = conn.getresponse()
    assert resp.status == 403 and json.loads(resp.read()) == {"error": "forbidden"}


def test_unlisted_cert_403(ingest) -> None:
    status, body = post(ingest, ingest.unlisted_ctx, batch(1))
    assert status == 403 and json.loads(body) == {"error": "forbidden"}


def test_publish_for_other_asset_403(ingest) -> None:
    status, _ = post(ingest, ingest.gateway_ctx, batch(1, asset="A-BRK-51"))
    assert status == 403


def test_seq_replay_409(ingest) -> None:
    assert post(ingest, ingest.gateway_ctx, batch(10))[0] == 201
    status, body = post(ingest, ingest.gateway_ctx, batch(10))
    assert status == 409 and json.loads(body) == {"error": "conflict"}
    assert post(ingest, ingest.gateway_ctx, batch(9))[0] == 409


def test_ts_301s_old_400(ingest) -> None:
    status, body = post(ingest, ingest.gateway_ctx, batch(1, ts=time.time() - 301))
    assert status == 400 and json.loads(body) == {"error": "bad_request"}


def test_ts_31s_future_400(ingest) -> None:
    assert post(ingest, ingest.gateway_ctx, batch(1, ts=time.time() + 31))[0] == 400


def test_unknown_signal_400(ingest) -> None:
    assert post(ingest, ingest.gateway_ctx, batch(1, signal="brake_pedal"))[0] == 400


def test_body_too_large_413(ingest) -> None:
    status, body = post(ingest, ingest.gateway_ctx, None, raw=b" " * (1_048_577))
    assert status == 413 and json.loads(body) == {"error": "too_large"}


@pytest.mark.parametrize("raw", [b"{not json", b"[]", b'{"asset_id": "A-ENG-45", "seq": true, "samples": []}',
                                 b'{"asset_id": "A-ENG-45", "seq": 1, "samples": [{"signal": "engine_speed", "ts": "now", "value": 1}]}',
                                 b'{"asset_id": "A-ENG-45", "seq": 1, "samples": [{"signal": "engine_speed", "ts": 1, "value": NaN}]}'])
def test_malformed_body_400_no_trace(ingest, raw) -> None:
    status, body = post(ingest, ingest.gateway_ctx, None, raw=raw)
    assert status == 400 and json.loads(body) == {"error": "bad_request"}
    assert b"Traceback" not in body and b"File " not in body


def test_rate_limit_429(ingest) -> None:
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(max_workers=40) as pool:
        statuses = list(pool.map(lambda i: post(ingest, ingest.gateway_ctx, batch(100 + i))[0], range(60)))
    assert 429 in statuses
    assert set(statuses) <= {201, 409, 429}  # 409: a later seq landed first


def test_unknown_route_404(ingest) -> None:
    status, body = post(ingest, ingest.gateway_ctx, batch(1), path="/telemetry")
    assert status == 404 and json.loads(body) == {"error": "not_found"}


def test_plaintext_refused(ingest) -> None:
    with socket.create_connection((ingest.host, ingest.port), timeout=3) as s:
        s.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n\r\n")
        try:
            data = s.recv(1024)
        except (ConnectionResetError, TimeoutError):
            data = b""
    assert b"HTTP/1.1 200" not in data


def test_untrusted_client_cert_refused(ingest, pki, tmp_path) -> None:
    from tests.helpers.pki import make_ca, make_leaf

    other_ca, other_key, _, _ = make_ca(tmp_path, "rogue-ca")
    cert, key = make_leaf(other_ca, other_key, tmp_path, "rogue", server=False)
    ctx = ssl.create_default_context(cafile=str(ingest.ca_cert))
    ctx.load_cert_chain(str(cert), str(key))
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        post(ingest, ctx, batch(1))


def test_tls12_client_refused(ingest) -> None:
    ctx = ingest.gateway_ctx
    legacy = ssl.create_default_context(cafile=str(ingest.ca_cert))
    legacy.maximum_version = ssl.TLSVersion.TLSv1_2
    with pytest.raises(ssl.SSLError), socket.create_connection(
        (ingest.host, ingest.port), timeout=3
    ) as raw:
        legacy.wrap_socket(raw, server_hostname=ingest.host)
    assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3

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


def test_listen_backlog_absorbs_gateway_bursts(ingest) -> None:
    # socketserver's default backlog is 5; a burst of reconnecting gateways overflows it.
    assert ingest.server.request_queue_size >= 128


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
    """A TLS 1.2 client WITH a valid gateway certificate is refused for its version.

    (Without a certificate the handshake would fail anyway, so that would not
    show that the server pins TLS 1.3.)
    """
    legacy = ssl.create_default_context(cafile=str(ingest.ca_cert))
    legacy.maximum_version = ssl.TLSVersion.TLSv1_2
    legacy.load_cert_chain(str(ingest.gateway_cert), str(ingest.gateway_key))
    with pytest.raises(ssl.SSLError) as caught, socket.create_connection(
        (ingest.host, ingest.port), timeout=3
    ) as raw:
        legacy.wrap_socket(raw, server_hostname=ingest.host)
    assert "PROTOCOL_VERSION" in str(caught.value).upper().replace(" ", "_")
    assert ingest.gateway_ctx.minimum_version == ssl.TLSVersion.TLSv1_3


def _audit_rows(ingest):
    conn = db.connect(ingest.db_path, ingest.db_key)
    rows = conn.execute("SELECT asset_id, outcome, reason, action FROM audit").fetchall()
    conn.close()
    return rows


def test_failed_store_does_not_burn_the_seq(ingest, monkeypatch) -> None:
    """Seq and samples commit together: a failed store can be retried with the same seq."""
    from secure_telemetry import ingest_server

    real = ingest_server.store_samples
    calls = {"n": 0}

    def flaky(*args, **kwargs):  # type: ignore[no-untyped-def]
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("disk full")
        return real(*args, **kwargs)

    monkeypatch.setattr(ingest_server, "store_samples", flaky)
    assert post(ingest, ingest.gateway_ctx, batch(5))[0] == 500
    assert post(ingest, ingest.gateway_ctx, batch(5))[0] == 201


def test_malformed_body_for_other_asset_is_403_and_audited(ingest) -> None:
    """The certificate binding is checked before the rest of the body is validated."""
    bad = {"asset_id": "A-BRK-51", "seq": 1, "samples": [{"signal": "x", "ts": "nope", "value": 1}]}
    status, body = post(ingest, ingest.gateway_ctx, bad)
    assert status == 403 and json.loads(body) == {"error": "forbidden"}
    # audited under the caller's own asset, never in the other owner's log
    assert ("A-ENG-45", "deny", "wrong_asset", "ingest") in _audit_rows(ingest)
    assert not any(r[0] == "A-BRK-51" and r[3] == "ingest" for r in _audit_rows(ingest))


@pytest.mark.parametrize(
    "raw",
    [
        b'{"asset_id":"A-ENG-45","seq":1,"samples":[{"signal":[],"ts":1,"value":1}]}',
        b'{"asset_id":"A-ENG-45","seq":1,"samples":[{"signal":"engine_speed","ts":1,"value":1'
        + b"0" * 400 + b"}]}",
        b'{"asset_id":"A-ENG-45","seq":1,"samples":[{"signal":"engine_speed","ts":NOW,"value":1'
        + b"0" * 400 + b"}]}",
        b"[" * 100_000,
        b'{"asset_id":"A-ENG-45","seq":9007199254740993,"samples":[{"signal":"engine_speed","ts":NOW,"value":1}]}',
    ],
)
def test_hostile_bodies_get_400_json(ingest, raw) -> None:
    raw = raw.replace(b"NOW", str(time.time()).encode())
    status, body = post(ingest, ingest.gateway_ctx, None, raw=raw)
    assert status == 400 and json.loads(body) == {"error": "bad_request"}


def test_unsupported_method_gets_json_error(ingest) -> None:
    conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ingest.gateway_ctx, timeout=5)
    conn.request("PUT", "/v1/ingest", body=b"{}")
    resp = conn.getresponse()
    assert resp.getheader("Content-Type") == "application/json"
    assert json.loads(resp.read())["error"] in {"not_found", "bad_request"}
    conn.close()


def test_body_over_drain_cap_still_gets_413(ingest) -> None:
    conn = http.client.HTTPSConnection(ingest.host, ingest.port, context=ingest.gateway_ctx, timeout=5)
    conn.putrequest("POST", "/v1/ingest")
    conn.putheader("Content-Length", str(4 * 1_048_576 + 1))
    conn.endheaders()
    resp = conn.getresponse()
    assert resp.status == 413 and json.loads(resp.read()) == {"error": "too_large"}
    conn.close()

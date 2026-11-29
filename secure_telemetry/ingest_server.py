"""Hardened TLS 1.3 mutual-TLS ingest server (spec §5.6, §6.1).

Standard library on purpose: the ASGI servers we tested do not expose the
client certificate, and the certificate *is* the gateway's identity here.

Hardening:
- D1: the TLS handshake runs in the per-connection thread with a timeout, so
  a client that connects and sends nothing cannot stall the accept loop.
- D2: every route checks the certificate's policy entry; a publisher can only
  publish for the one asset its certificate is bound to.
- Replay: per-asset batch ``seq`` must strictly increase (409 otherwise).
- Freshness: sample timestamps must be within [receipt-300 s, receipt+30 s].
- Errors are uniform JSON codes; denials are audited; no internals leak.
"""

from __future__ import annotations

import json
import logging
import math
import re
import ssl
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from secure_telemetry import db, ownership
from secure_telemetry.config import check_key_files
from secure_telemetry.j1939.catalog import signal_ids
from secure_telemetry.model import Action, Subject
from secure_telemetry.pdp import decide
from secure_telemetry.policy import AccessPolicy, MachineIdentity
from secure_telemetry.storage import Sample, SampleCipher, store_samples
from secure_telemetry.tls import server_context

log = logging.getLogger("secure_telemetry.ingest")

MAX_BODY_BYTES = 1_048_576
MAX_DRAIN_BYTES = 4 * MAX_BODY_BYTES
MAX_SAMPLES = 2000
PAST_WINDOW = 300.0
FUTURE_WINDOW = 30.0
_IDENT = re.compile(r"[A-Za-z0-9_.-]{1,64}")


@dataclass(frozen=True)
class IngestConfig:
    tls_certificate: Path
    tls_private_key: Path
    client_ca: Path
    db_path: Path
    db_key: Path
    row_key: Path
    access_policy: Path
    host: str = "127.0.0.1"
    port: int = 8443
    handshake_timeout: float = 5.0
    request_timeout: float = 10.0
    rate_per_second: float = 20.0
    clock: Callable[[], float] = time.time


class _RateLimiter:
    """Token bucket per certificate fingerprint (burst = one second of rate)."""

    def __init__(self, rate: float) -> None:
        self._rate = rate
        self._buckets: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def allow(self, key: str, now: float) -> bool:
        with self._lock:
            tokens, last = self._buckets.get(key, (self._rate, now))
            tokens = min(self._rate, tokens + (now - last) * self._rate)
            if tokens < 1.0:
                self._buckets[key] = (tokens, now)
                return False
            self._buckets[key] = (tokens - 1.0, now)
            return True


class _BadRequest(Exception):
    pass


def db_ident_ok(value: str) -> bool:
    """True if value is a well-formed asset id (safe to record in the audit log)."""
    return bool(_IDENT.fullmatch(value))


MAX_SEQ = 2**53  # JSON-safe integer bound; also keeps seq inside SQLite INTEGER


def _decode_batch(raw: bytes) -> dict[str, Any]:
    """Parse the JSON and return the document if it names an asset; nothing else yet.

    The asset is compared with the certificate's binding BEFORE the rest of the
    body is validated, so a malformed batch for another asset is still a 403.
    """
    try:
        doc = json.loads(raw, parse_constant=lambda _c: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeDecodeError, RecursionError):
        raise _BadRequest from None
    if not isinstance(doc, dict) or not isinstance(doc.get("asset_id"), str):
        raise _BadRequest
    return doc


def _validate_batch(doc: dict[str, Any]) -> tuple[int, list[dict[str, Any]]]:
    if set(doc) != {"asset_id", "seq", "samples"}:
        raise _BadRequest
    seq, samples = doc["seq"], doc["samples"]
    if type(seq) is not int or not 0 <= seq <= MAX_SEQ:
        raise _BadRequest
    if not isinstance(samples, list) or not 1 <= len(samples) <= MAX_SAMPLES:
        raise _BadRequest
    for s in samples:
        if not isinstance(s, dict) or set(s) != {"signal", "ts", "value"}:
            raise _BadRequest
        if not isinstance(s["signal"], str):
            raise _BadRequest
        for k in ("ts", "value"):
            v = s[k]
            if isinstance(v, bool) or not isinstance(v, (int, float)):
                raise _BadRequest
            try:
                if not math.isfinite(v):
                    raise _BadRequest
            except OverflowError:  # an int too large for a float
                raise _BadRequest from None
    return seq, samples


def _parse_batch(raw: bytes) -> tuple[str, int, list[dict[str, Any]]]:
    """Decode and fully validate (used by tests and tools)."""
    doc = _decode_batch(raw)
    seq, samples = _validate_batch(doc)
    return doc["asset_id"], seq, samples


class IngestServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 128  # listen backlog; the stdlib default of 5 overflows under bursts

    def __init__(self, cfg: IngestConfig) -> None:
        check_key_files(
            {"tls_private_key": cfg.tls_private_key, "db_key": cfg.db_key, "row_key": cfg.row_key}
        )
        self.cfg = cfg
        self.tls = server_context(cfg.tls_certificate, cfg.tls_private_key, cfg.client_ca)
        self.policy = AccessPolicy.load(cfg.access_policy)
        self.cipher = SampleCipher(cfg.row_key)
        self.limiter = _RateLimiter(cfg.rate_per_second)
        self.write_lock = threading.Lock()
        db.connect(cfg.db_path, cfg.db_key).close()  # fail at startup on a bad key/schema
        super().__init__((cfg.host, cfg.port), _Handler)

    def get_request(self) -> tuple[Any, Any]:
        sock, addr = self.socket.accept()
        # Wrap without handshaking: the handshake happens in the worker thread.
        return self.tls.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            request.settimeout(self.cfg.handshake_timeout)
            request.do_handshake()
            request.settimeout(self.cfg.request_timeout)
        except (ssl.SSLError, OSError):
            self.shutdown_request(request)
            return
        super().process_request_thread(request, client_address)

    def handle_error(self, request: Any, client_address: Any) -> None:
        log.warning("connection error from %s", client_address[0])


class _Handler(BaseHTTPRequestHandler):
    server: IngestServer
    server_version = "SecureTelemetry"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
        # "ip:port <request line> <status>" - the client port lets
        # tools/pcap_to_sequence.py join this line to the captured connection.
        log.info("%s:%s %s", self.client_address[0], self.client_address[1], format % args)

    _STD_CODES = {404: "not_found", 413: "too_large", 429: "rate_limited"}

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """Replace the stdlib HTML error page with the uniform JSON body."""
        self.close_connection = True
        status = code if code in (400, 404, 405, 411, 413, 414, 431, 501) else 400
        name = self._STD_CODES.get(status, "bad_request" if status < 500 else "not_found")
        if status == 501:  # unsupported method: answer as an unknown route
            status, name = 404, "not_found"
        self._send(status, {"error": name})

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _identity(self) -> MachineIdentity | None:
        try:
            der = self.connection.getpeercert(binary_form=True)
        except (ValueError, ssl.SSLError):
            return None
        return self.server.policy.identity(der)

    def _deny(self, status: int, code: str, ident: MachineIdentity | None, reason: str) -> None:
        log.warning("deny %s %s: %s", self.path, ident.fingerprint[:12] if ident else "-", reason)
        self._send(status, {"error": code})

    def _audit_deny(self, ident: MachineIdentity, asset_id: str, reason: str, now: float) -> None:
        with self.server.write_lock:
            conn = db.connect(self.server.cfg.db_path, self.server.cfg.db_key)
            try:
                gateway = Subject("gateway", None, ident.asset, None)
                target = asset_id if db_ident_ok(asset_id) else None
                ownership.record_audit(conn, gateway, Action.INGEST, target, False, reason, now)
            finally:
                conn.close()

    def do_GET(self) -> None:  # noqa: N802 - stdlib name
        ident = self._identity()
        if self.path != "/health":
            self._send(404, {"error": "not_found"})
        elif ident is None or "health" not in ident.actions:
            self._deny(403, "forbidden", ident, "no health action")
        else:
            self._send(200, {"status": "ok"})

    def do_POST(self) -> None:  # noqa: N802 - stdlib name
        cfg = self.server.cfg
        now = cfg.clock()
        ident = self._identity()
        if self.path != "/v1/ingest":
            self._send(404, {"error": "not_found"})
            return
        if ident is None or "publish" not in ident.actions or ident.asset is None:
            self._deny(403, "forbidden", ident, "no publish action")
            return
        if not self.server.limiter.allow(ident.fingerprint, time.monotonic()):
            self._deny(429, "rate_limited", ident, "rate limit")
            return
        header = self.headers.get("Content-Length")
        if header is None or not re.fullmatch(r"[0-9]{1,10}", header):
            self.close_connection = True
            self._send(411 if header is None else 400, {"error": "bad_request"})
            return
        length = int(header)
        if length > MAX_BODY_BYTES:
            self.close_connection = True
            if length <= MAX_DRAIN_BYTES:  # drain so the client can read the 413
                remaining = length
                while remaining > 0:
                    chunk = self.rfile.read(min(65536, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
            self._send(413, {"error": "too_large"})
            return
        raw = self.rfile.read(length)
        try:
            doc = _decode_batch(raw)
        except _BadRequest:
            self._send(400, {"error": "bad_request"})
            return
        asset_id = doc["asset_id"]
        if asset_id != ident.asset:  # authorization before the rest of the body is checked
            # Audited under the caller's own asset: a gateway must not be able to
            # write rows into another owner's audit log.
            self._audit_deny(ident, ident.asset, "wrong_asset", now)
            self._deny(403, "forbidden", ident, "certificate bound to another asset")
            return
        try:
            seq, samples = _validate_batch(doc)
        except _BadRequest:
            self._send(400, {"error": "bad_request"})
            return
        try:
            allowed = signal_ids(asset_id)
        except KeyError:
            allowed = frozenset()
        if any(s["signal"] not in allowed for s in samples):
            self._send(400, {"error": "bad_request"})
            return
        if any(not now - PAST_WINDOW <= s["ts"] <= now + FUTURE_WINDOW for s in samples):
            self._send(400, {"error": "bad_request"})
            return
        try:
            self._store(ident, asset_id, seq, samples, now)
        except Exception as exc:  # noqa: BLE001 - never leak internals
            log.error("ingest failure: %s", type(exc).__name__)  # no traceback, paths or SQL
            self._send(500, {"error": "internal"})

    def _store(
        self,
        ident: MachineIdentity,
        asset_id: str,
        seq: int,
        samples: list[dict[str, Any]],
        now: float,
    ) -> None:
        gateway = Subject("gateway", None, ident.asset, None)
        with self.server.write_lock:
            conn = db.connect(self.server.cfg.db_path, self.server.cfg.db_key)
            try:
                asset, _ = ownership.load_decision_inputs(conn, asset_id, gateway)
                d = decide(gateway, Action.INGEST, asset, [], now)
                if not d.allow:
                    ownership.record_audit(
                        conn, gateway, Action.INGEST, asset_id, False, d.reason, now
                    )
                    self._deny(403, "forbidden", ident, d.reason)
                    return
                conn.execute("BEGIN IMMEDIATE")
                row = conn.execute(
                    "SELECT last_seq FROM ingest_seq WHERE asset_id=?", (asset_id,)
                ).fetchone()
                if row is not None and seq <= int(row[0]):
                    conn.rollback()
                    ownership.record_audit(
                        conn, gateway, Action.INGEST, asset_id, False, "replay", now
                    )
                    self._deny(409, "conflict", ident, "replayed seq")
                    return
                conn.execute(
                    "INSERT INTO ingest_seq(asset_id, last_seq) VALUES (?, ?) "
                    "ON CONFLICT(asset_id) DO UPDATE SET last_seq=excluded.last_seq",
                    (asset_id, seq),
                )
                # No commit here: the seq advance and the samples commit together in
                # store_samples, so a failed store can be retried with the same seq.
                rows = [
                    Sample(
                        asset_id,
                        ownership.epoch_at(conn, asset_id, float(s["ts"])) or 0,
                        s["signal"],
                        seq,
                        float(s["ts"]),
                        float(s["value"]),
                    )
                    for s in samples
                ]
                store_samples(conn, self.server.cipher, rows)
            finally:
                conn.close()
        self._send(201, {"stored": len(samples)})


def create_ingest_server(cfg: IngestConfig) -> IngestServer:
    return IngestServer(cfg)

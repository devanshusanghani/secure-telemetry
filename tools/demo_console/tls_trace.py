"""Traced HTTPS requests for the LOCAL demo console: one request, one NEW
TLS 1.3 connection, the real handshake made visible.

Every call opens a fresh connection, so the console can show the TLS 1.3
handshake that carried that particular request. The messages are recorded
with CPython's ssl message callback (SSLContext._msg_callback, a private
hook) as they cross the wire: message TYPES and sizes only, never payloads,
so certificates, keys and request bodies are never captured.

    from tls_trace import traced_request
    status, body, events, info = traced_request("GET", url, ca_file, {}, None)

``events`` lists the handshake in order (CLIENT_HELLO ... NEWSESSION_TICKET)
with direction, size and milliseconds since the call started; ``info`` holds
the verified server identity (subject, SAN, issuer, not_after, SHA-256 of the
DER certificate). A bad CA fails inside connect() as ssl.SSLError.
"""

from __future__ import annotations

import hashlib
import http.client
import ssl
import time
from dataclasses import asdict, dataclass
from typing import Any, cast
from urllib.parse import urlsplit

_SHOWN = {"CLIENT_HELLO", "SERVER_HELLO", "ENCRYPTED_EXTENSIONS", "CERTIFICATE",
          "CERTIFICATE_VERIFY", "FINISHED", "NEWSESSION_TICKET"}  # CPython's names


@dataclass(frozen=True)
class TlsEvent:
    """One handshake message as the demo console shows it."""

    direction: str   # "client->server" | "server->client"
    message: str
    bytes: int
    t_ms: float

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def traced_request(
    method: str,
    url: str,
    ca: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float = 10.0,
) -> tuple[int, bytes, list[TlsEvent], dict[str, Any]]:
    """Send one HTTPS request over a NEW TLS 1.3 connection and trace it.

    Returns (status, body, handshake events, server info). A handshake
    failure (bad CA etc.) raises ssl.SSLError from connect(), before any
    request byte is sent.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    if parts.scheme != "https" or not host:
        raise ValueError(f"not an https URL with a host: {url!r}")
    port = parts.port or 443
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    ctx = ssl.create_default_context(cafile=ca)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    events: list[TlsEvent] = []
    start = time.perf_counter()
    traced = hasattr(ctx, "_msg_callback")

    def on_msg(
        _conn: object,
        direction: str,
        _version: object,
        content_type: object,
        msg_type: object,
        data: bytes,
    ) -> None:
        if getattr(content_type, "name", "") != "HANDSHAKE":
            return
        name = getattr(msg_type, "name", str(msg_type))
        if name not in _SHOWN:
            return
        events.append(
            TlsEvent(
                "client->server" if direction == "write" else "server->client",
                name,
                len(data),
                round((time.perf_counter() - start) * 1000, 2),
            )
        )

    if traced:
        ctx._msg_callback = on_msg  # type: ignore[attr-defined]
    conn = http.client.HTTPSConnection(host, port, context=ctx, timeout=timeout)
    try:
        conn.connect()  # handshake happens here; SSLError propagates (bad CA etc.)
        sock = cast(ssl.SSLSocket, conn.sock)
        der = sock.getpeercert(binary_form=True) or b""
        peer: dict[str, Any] = sock.getpeercert() or {}
        suite = sock.cipher()
        info: dict[str, Any] = {
            "version": sock.version(),
            "cipher": suite[0] if suite else None,
            "verified": True,
            "trace": "recorded" if traced else "unavailable",
            "server_cert": {
                "subject": peer.get("subject"),
                "san": [v for _, v in peer.get("subjectAltName", ())],
                "issuer": peer.get("issuer"),
                "not_after": peer.get("notAfter"),
                "sha256": hashlib.sha256(der).hexdigest(),
            },
        }
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        data = resp.read()
        return resp.status, data, events, info
    finally:
        conn.close()

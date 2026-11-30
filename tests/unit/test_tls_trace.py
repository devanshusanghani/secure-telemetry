"""tools/demo_console/tls_trace.py: a traced HTTPS request shows the TLS 1.3
handshake, the verified server identity, and what the client actually sent."""

import socket
import ssl
import sys
import threading
from pathlib import Path

import pytest

from tests.helpers.pki import make_ca

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "demo_console"))

import tls_trace  # noqa: E402 - imported by path per the tools/demo_console layout

pytestmark = pytest.mark.unit

TIMEOUT = 3.0

HANDSHAKE_MESSAGES = [
    "CLIENT_HELLO",
    "SERVER_HELLO",
    "ENCRYPTED_EXTENSIONS",
    "CERTIFICATE",
    "CERTIFICATE_VERIFY",
    "FINISHED",
]


class _HttpsServer:
    """Serve exactly one TLS 1.3 request on a loopback port in a daemon thread.

    Replies with a fixed JSON document and records the raw request bytes so
    tests can assert on what the client sent.
    """

    RESPONSE = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 11\r\n"
        b"Connection: close\r\n"
        b"\r\n"
        b'{"ok":true}'
    )

    def __init__(self, pki) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.load_cert_chain(str(pki.server_cert), str(pki.server_key))
        self._context = context
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self._listener.settimeout(TIMEOUT)
        self.port = self._listener.getsockname()[1]
        self.request_bytes = b""
        self.error: Exception | None = None
        self.done = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self) -> "_HttpsServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.done.wait(TIMEOUT)
        self._thread.join(TIMEOUT)
        self._listener.close()

    def _run(self) -> None:
        try:
            raw, _ = self._listener.accept()
            with raw, self._context.wrap_socket(raw, server_side=True) as tls:
                tls.settimeout(TIMEOUT)
                self.request_bytes = self._read_request(tls)
                tls.sendall(self.RESPONSE)
        except (ConnectionError, ssl.SSLError, OSError) as error:
            self.error = error
        except Exception as error:  # noqa: BLE001 - recorded for the test to assert
            self.error = error
        finally:
            self.done.set()

    @staticmethod
    def _read_request(tls: ssl.SSLSocket) -> bytes:
        """Read headers, then Content-Length body bytes; return the raw request."""
        data = bytearray()
        while b"\r\n\r\n" not in data:
            chunk = tls.recv(4096)
            if not chunk:
                break
            data += chunk
        head, _, rest = bytes(data).partition(b"\r\n\r\n")
        length = 0
        for line in head.split(b"\r\n"):
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":", 1)[1])
        while len(rest) < length:
            chunk = tls.recv(4096)
            if not chunk:
                break
            rest += chunk
        return head + b"\r\n\r\n" + rest


def test_trace_records_the_tls13_handshake(pki) -> None:
    with _HttpsServer(pki) as server:
        status, body, events, info = tls_trace.traced_request(
            "GET", f"https://localhost:{server.port}/x", str(pki.ca_cert), {}, None
        )
    assert status == 200
    assert body == b'{"ok":true}'
    assert info["version"] == "TLSv1.3"
    assert info["verified"] is True
    names = [e.message for e in events]
    for message in HANDSHAKE_MESSAGES:
        assert message in names
    assert (
        names.index("CLIENT_HELLO")
        < names.index("SERVER_HELLO")
        < names.index("CERTIFICATE_VERIFY")
    )
    assert events[0].direction == "client->server"
    server_hello = next(e for e in events if e.message == "SERVER_HELLO")
    assert server_hello.direction == "server->client"
    assert all(e.t_ms >= 0 for e in events)


def test_trace_shows_server_identity(pki) -> None:
    with _HttpsServer(pki) as server:
        _, _, _, info = tls_trace.traced_request(
            "GET", f"https://localhost:{server.port}/x", str(pki.ca_cert), {}, None
        )
    cert = info["server_cert"]
    assert "localhost" in str(cert["subject"]) or "localhost" in str(cert["san"])
    assert len(cert["sha256"]) == 64


def test_wrong_ca_is_an_error(pki, tmp_path: Path) -> None:
    _, _, other_ca_cert, _ = make_ca(tmp_path, "other")
    with _HttpsServer(pki) as server, pytest.raises(ssl.SSLError):
        tls_trace.traced_request(
            "GET", f"https://localhost:{server.port}/x", str(other_ca_cert), {}, None
        )


def test_body_and_headers_are_sent(pki) -> None:
    with _HttpsServer(pki) as server:
        status, _, _, _ = tls_trace.traced_request(
            "POST",
            f"https://localhost:{server.port}/x",
            str(pki.ca_cert),
            {"content-type": "application/json"},
            b'{"a":1}',
        )
    assert status == 200
    assert b"POST /x" in server.request_bytes
    assert b'{"a":1}' in server.request_bytes


def test_session_tickets_are_shown(pki) -> None:
    """CPython calls the ticket NEWSESSION_TICKET; it must not be filtered out (review: Fable)."""
    with _HttpsServer(pki) as server:
        _, _, events, _ = tls_trace.traced_request(
            "GET", f"https://localhost:{server.port}/x", str(pki.ca_cert), {}, None
        )
    tickets = [e for e in events if e.message == "NEWSESSION_TICKET"]
    assert tickets and all(e.direction == "server->client" for e in tickets)


def test_only_https_urls_are_accepted(pki) -> None:
    with pytest.raises(ValueError):
        tls_trace.traced_request("GET", "http://localhost:1/x", str(pki.ca_cert), {}, None)
    with pytest.raises(ValueError):
        tls_trace.traced_request("GET", "https:///x", str(pki.ca_cert), {}, None)


def test_empty_path_becomes_root(pki) -> None:
    with _HttpsServer(pki) as server:
        status, _, _, _ = tls_trace.traced_request(
            "GET", f"https://localhost:{server.port}?a=1", str(pki.ca_cert), {}, None
        )
    assert status == 200
    assert server.request_bytes.startswith(b"GET /?a=1 HTTP/1.1")

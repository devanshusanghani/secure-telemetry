"""TLS 1.3 contexts and fail-closed key-file checks (spec 5.6)."""

import hashlib
import logging
import os
import socket
import ssl
import threading
from pathlib import Path

import pytest

from secure_telemetry.config import ConfigError, check_key_files
from secure_telemetry.tls import client_context, fingerprint, server_context

pytestmark = pytest.mark.unit

TIMEOUT = 3.0


class _OneShotServer:
    """Serve exactly one TLS handshake on a loopback port in a daemon thread."""

    def __init__(self, context: ssl.SSLContext) -> None:
        self._context = context
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(1)
        self._listener.settimeout(TIMEOUT)
        self.port = self._listener.getsockname()[1]
        self.error: Exception | None = None
        self.server_version: str | None = None
        self.handshaked = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def __enter__(self) -> "_OneShotServer":
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.handshaked.wait(TIMEOUT)
        self._thread.join(TIMEOUT)
        self._listener.close()

    def _run(self) -> None:
        try:
            raw, _ = self._listener.accept()
            with raw, self._context.wrap_socket(raw, server_side=True) as tls:
                self.server_version = tls.version()
                self.handshaked.set()
                tls.recv(1)
        except (ConnectionError, ssl.SSLError) as error:
            self.error = error
        except Exception as error:  # noqa: BLE001 - recorded for the test to assert
            self.error = error


def test_tls13_roundtrip(pki) -> None:
    context = server_context(pki.server_cert, pki.server_key, pki.ca_cert)
    with _OneShotServer(context) as server:
        client = client_context(pki.ca_cert, pki.client_cert, pki.client_key)
        with socket.create_connection(("127.0.0.1", server.port), timeout=TIMEOUT) as raw, \
                client.wrap_socket(raw, server_hostname="localhost") as ssock:
            assert ssock.version() == "TLSv1.3"
            ssock.sendall(b"x")
            assert server.handshaked.wait(TIMEOUT)
            assert server.server_version == "TLSv1.3"


def test_tls12_client_refused(pki) -> None:
    context = server_context(pki.server_cert, pki.server_key, pki.ca_cert)
    with _OneShotServer(context) as server:
        client = client_context(pki.ca_cert, pki.client_cert, pki.client_key)
        client.minimum_version = ssl.TLSVersion.TLSv1_2
        client.maximum_version = ssl.TLSVersion.TLSv1_2
        with socket.create_connection(
            ("127.0.0.1", server.port), timeout=TIMEOUT
        ) as raw, pytest.raises(ssl.SSLError):
            client.wrap_socket(raw, server_hostname="localhost")


def test_client_without_cert_refused_when_ca_required(pki) -> None:
    context = server_context(pki.server_cert, pki.server_key, pki.ca_cert)
    with _OneShotServer(context) as server:
        client = client_context(pki.ca_cert)
        refused = False
        with socket.create_connection(("127.0.0.1", server.port), timeout=TIMEOUT) as raw:
            try:
                with client.wrap_socket(raw, server_hostname="localhost") as ssock:
                    ssock.sendall(b"x")
                    ssock.recv(1)
            except (ssl.SSLError, ConnectionError, OSError):
                refused = True
    assert refused
    assert isinstance(server.error, (ssl.SSLError, ConnectionError, OSError))


def test_same_key_path_refused(pki) -> None:
    with pytest.raises(ConfigError) as error:
        check_key_files({"tls_private_key": pki.server_key, "db_key": pki.server_key})
    assert "tls_private_key" in str(error.value)
    assert "db_key" in str(error.value)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits are not enforced on Windows")
def test_world_readable_key_refused(pki) -> None:
    pki.server_key.chmod(0o644)
    with pytest.raises(ConfigError) as error:
        check_key_files({"tls_private_key": pki.server_key})
    message = str(error.value)
    assert "tls_private_key" in message
    assert pki.server_key.read_bytes() not in message.encode("utf-8", "ignore")


def test_missing_key_refused(tmp_path: Path) -> None:
    missing = tmp_path / "absent-key.pem"
    with pytest.raises(ConfigError) as error:
        check_key_files({"db_key": missing})
    assert "db_key" in str(error.value)


def test_cert_key_mismatch_refused(pki) -> None:
    with pytest.raises(ConfigError) as error:
        server_context(pki.server_cert, pki.client_key, pki.ca_cert)
    assert "TLS certificate and private key do not match" in str(error.value)


def test_fingerprint_matches_policy(pki) -> None:
    der = pki.server_cert.read_bytes()
    assert fingerprint(der) == hashlib.sha256(der).hexdigest()


def test_windows_skips_permission_check_with_warning(pki, caplog) -> None:
    if os.name != "nt":
        pytest.skip("Windows-only behavior")
    with caplog.at_level(logging.WARNING):
        check_key_files({"tls_private_key": pki.server_key, "db_key": pki.client_key})
    assert any(record.levelno == logging.WARNING for record in caplog.records)


# --- Fable review batch 1, item 10: the client side of "TLS 1.3 only" -----


def _plain_server(pki, *, max_tls12: bool = False) -> "_OneShotServer":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(pki.server_cert), str(pki.server_key))
    if max_tls12:
        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    return _OneShotServer(ctx)


def test_client_refuses_tls12_only_server(pki) -> None:
    with _plain_server(pki, max_tls12=True) as server:
        client = client_context(pki.ca_cert)
        with socket.create_connection(("127.0.0.1", server.port), timeout=TIMEOUT) as raw, \
                pytest.raises(ssl.SSLError):
            client.wrap_socket(raw, server_hostname="localhost")


def test_client_refuses_server_from_untrusted_ca(pki) -> None:
    with _plain_server(pki) as server:
        client = client_context(pki.other_ca_cert)
        with socket.create_connection(("127.0.0.1", server.port), timeout=TIMEOUT) as raw, \
                pytest.raises(ssl.SSLCertVerificationError):
            client.wrap_socket(raw, server_hostname="localhost")


def test_client_refuses_wrong_hostname(pki) -> None:
    with _plain_server(pki) as server:
        client = client_context(pki.ca_cert)
        with socket.create_connection(("127.0.0.1", server.port), timeout=TIMEOUT) as raw, \
                pytest.raises(ssl.SSLCertVerificationError):
            client.wrap_socket(raw, server_hostname="wrong.example")


def test_contexts_pin_tls13_and_verify(pki) -> None:
    client = client_context(pki.ca_cert, pki.client_cert, pki.client_key)
    server = server_context(pki.server_cert, pki.server_key, pki.ca_cert)
    for ctx in (client, server):
        assert ctx.minimum_version == ssl.TLSVersion.TLSv1_3
        assert ctx.maximum_version == ssl.TLSVersion.TLSv1_3
        assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert client.check_hostname is True
    assert server.num_tickets == 0  # no session tickets on the mTLS listener


def test_client_key_without_cert_rejected(pki) -> None:
    with pytest.raises(ConfigError):
        client_context(pki.ca_cert, None, pki.client_key)


@pytest.mark.skipif(os.name == "nt", reason="POSIX inode semantics")
def test_hardlinked_or_copied_key_refused(tmp_path: Path) -> None:
    """Different paths, same key: a hard link or a byte copy of K_db as K_row is refused."""
    import secrets as _secrets

    from secure_telemetry.config import ConfigError, check_key_files

    db_key = tmp_path / "k_db.bin"
    db_key.write_bytes(_secrets.token_bytes(32))
    db_key.chmod(0o600)
    linked = tmp_path / "k_row_link.bin"
    os.link(db_key, linked)
    with pytest.raises(ConfigError, match="different files"):
        check_key_files({"db_key": db_key, "row_key": linked})
    copied = tmp_path / "k_row_copy.bin"
    copied.write_bytes(db_key.read_bytes())
    copied.chmod(0o600)
    with pytest.raises(ConfigError, match="different keys"):
        check_key_files({"db_key": db_key, "row_key": copied})

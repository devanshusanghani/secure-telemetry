import ipaddress
import json
import secrets
import socket
import sqlite3
import ssl
import tempfile
import threading
import unittest
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from secure_telemetry.server import ServiceConfig, create_server
from secure_telemetry.storage import EncryptedSQLiteStore


def _write_private_key(key, path: Path) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _make_ca(directory: Path, name: str):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = directory / f"{name}.pem"
    key_path = directory / f"{name}-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    _write_private_key(key, key_path)
    return certificate, key, cert_path, key_path


def _make_leaf(ca, ca_key, directory: Path, name: str, server: bool):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    eku = ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([eku]), critical=False)
    )
    certificate = builder.sign(ca_key, hashes.SHA256())
    cert_path = directory / f"{name}.pem"
    key_path = directory / f"{name}-key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    _write_private_key(key, key_path)
    return cert_path, key_path


def _https_context(ca_file: Path, client_cert: Path, client_key: Path) -> ssl.SSLContext:
    context = ssl.create_default_context(cafile=str(ca_file))
    context.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))
    return context


class TransportAndStorageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)
        self.ca, self.ca_key, self.ca_file, _ = _make_ca(self.directory, "test-ca")
        self.server_cert, self.server_key = _make_leaf(
            self.ca, self.ca_key, self.directory, "server", server=True
        )
        self.client_cert, self.client_key = _make_leaf(
            self.ca, self.ca_key, self.directory, "client", server=False
        )
        self.storage_key = self.directory / "telemetry-key.bin"
        self.storage_key.write_bytes(secrets.token_bytes(32))
        self.storage_file = self.directory / "telemetry.sqlite3"

    def _start_server(self, ca_file: Path | None = None):
        client_fingerprint = x509.load_pem_x509_certificate(
            self.client_cert.read_bytes()
        ).fingerprint(hashes.SHA256()).hex()
        access_policy = self.directory / "access-policy.json"
        access_policy.write_text(
            json.dumps(
                {
                    "clients": {
                        client_fingerprint: ["read", "publish", "health", "admin"]
                    }
                }
            ),
            encoding="utf-8",
        )
        config = ServiceConfig(
            host="127.0.0.1",
            port=0,
            tls_certificate=self.server_cert,
            tls_private_key=self.server_key,
            client_ca=ca_file or self.ca_file,
            storage_file=self.storage_file,
            storage_key=self.storage_key,
            access_policy=access_policy,
        )
        server = create_server(config)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        return f"https://127.0.0.1:{server.server_address[1]}"

    def _request(self, url: str, context: ssl.SSLContext, method="GET", data=None):
        request = Request(url, data=data, method=method)
        with urlopen(request, context=context, timeout=3) as response:
            return response.status, response.read()

    def test_tls_upload_and_read_round_trip(self) -> None:
        base_url = self._start_server()
        context = _https_context(self.ca_file, self.client_cert, self.client_key)
        payload = b"engineSpeed=1200"

        self.assertEqual(self._request(f"{base_url}/admin/health", context), (200, b"ok"))
        status, _ = self._request(
            f"{base_url}/telemetry", context, method="POST", data=payload
        )
        self.assertEqual(status, 201)
        status, received = self._request(f"{base_url}/telemetry", context)

        self.assertEqual(status, 200)
        self.assertEqual(received, payload)

    def test_trusted_but_unlisted_client_is_denied(self) -> None:
        base_url = self._start_server()
        other_client_cert, other_client_key = _make_leaf(
            self.ca, self.ca_key, self.directory, "unlisted-client", server=False
        )
        context = _https_context(self.ca_file, other_client_cert, other_client_key)

        with self.assertRaises(HTTPError) as error:
            self._request(f"{base_url}/telemetry", context)

        self.assertEqual(error.exception.code, 403)
        self.assertEqual(error.exception.read(), b"forbidden")

    def test_client_action_policy_separates_read_and_publish(self) -> None:
        client_fingerprint = x509.load_pem_x509_certificate(
            self.client_cert.read_bytes()
        ).fingerprint(hashes.SHA256()).hex()
        access_policy = self.directory / "read-only-policy.json"
        access_policy.write_text(
            json.dumps({"clients": {client_fingerprint: ["read"]}}),
            encoding="utf-8",
        )
        config = ServiceConfig(
            host="127.0.0.1",
            port=0,
            tls_certificate=self.server_cert,
            tls_private_key=self.server_key,
            client_ca=self.ca_file,
            storage_file=self.storage_file,
            storage_key=self.storage_key,
            access_policy=access_policy,
        )
        server = create_server(config)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.shutdown)
        base_url = f"https://127.0.0.1:{server.server_address[1]}"
        context = _https_context(self.ca_file, self.client_cert, self.client_key)

        with self.assertRaises(HTTPError) as error:
            self._request(f"{base_url}/telemetry", context)

        self.assertEqual(error.exception.code, 404)
        self.assertEqual(error.exception.read(), b"telemetry not found")
        with self.assertRaises(HTTPError) as error:
            self._request(
                f"{base_url}/telemetry", context, method="POST", data=b"must not store"
            )

        self.assertEqual(error.exception.code, 403)
        self.assertEqual(error.exception.read(), b"forbidden")
        with closing(sqlite3.connect(self.storage_file)) as connection, connection:
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0], 0
            )

    def test_invalid_access_policy_fails_startup(self) -> None:
        access_policy = self.directory / "invalid-policy.json"
        access_policy.write_text(
            json.dumps({"clients": {"not-a-fingerprint": ["read"]}}),
            encoding="utf-8",
        )
        config = ServiceConfig(
            host="127.0.0.1",
            port=0,
            tls_certificate=self.server_cert,
            tls_private_key=self.server_key,
            client_ca=self.ca_file,
            storage_file=self.storage_file,
            storage_key=self.storage_key,
            access_policy=access_policy,
        )

        with self.assertRaisesRegex(ValueError, "SHA-256 fingerprints"):
            create_server(config)

    def test_plaintext_http_is_not_served(self) -> None:
        base_url = self._start_server()
        port = int(base_url.rsplit(":", 1)[1])
        with socket.create_connection(("127.0.0.1", port), timeout=3) as connection:
            connection.sendall(b"GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n")
            connection.settimeout(3)
            try:
                response = connection.recv(1024)
            except ConnectionResetError:
                response = b""
        self.assertNotIn(b"HTTP/1.1 200", response)

    def test_untrusted_client_certificate_is_rejected(self) -> None:
        base_url = self._start_server()
        other_ca, other_ca_key, _, _ = _make_ca(self.directory, "other-ca")
        other_client_cert, other_client_key = _make_leaf(
            other_ca, other_ca_key, self.directory, "untrusted-client", server=False
        )
        context = _https_context(self.ca_file, other_client_cert, other_client_key)

        with self.assertRaises((URLError, ssl.SSLError, ConnectionError)):
            self._request(f"{base_url}/health", context)

    def test_untrusted_server_certificate_is_rejected(self) -> None:
        base_url = self._start_server()
        _, _, other_ca_file, _ = _make_ca(self.directory, "untrusted-server-ca")
        context = _https_context(other_ca_file, self.client_cert, self.client_key)

        with self.assertRaises((URLError, ssl.SSLError, ConnectionError)):
            self._request(f"{base_url}/health", context)

    def test_storage_ciphertext_hides_plaintext_and_requires_original_key(self) -> None:
        payload = b"confidential telemetry value"
        store = EncryptedSQLiteStore(self.storage_file, self.storage_key)

        store.write(payload)

        self.assertEqual(self.storage_file.read_bytes()[:16], b"SQLite format 3\x00")
        with closing(sqlite3.connect(self.storage_file)) as connection, connection:
            ciphertext = connection.execute(
                "SELECT envelope FROM telemetry ORDER BY id DESC LIMIT 1"
            ).fetchone()[0]
        self.assertNotIn(payload, ciphertext)
        self.assertEqual(store.read(), payload)

        wrong_key = self.directory / "wrong-key.bin"
        wrong_key.write_bytes(secrets.token_bytes(32))
        with self.assertRaises(InvalidTag):
            EncryptedSQLiteStore(self.storage_file, wrong_key).read()

    def test_tampered_storage_returns_integrity_error(self) -> None:
        base_url = self._start_server()
        context = _https_context(self.ca_file, self.client_cert, self.client_key)
        store = EncryptedSQLiteStore(self.storage_file, self.storage_key)
        store.write(b"telemetry")
        with closing(sqlite3.connect(self.storage_file)) as connection, connection:
            ciphertext = bytearray(
                connection.execute(
                    "SELECT envelope FROM telemetry ORDER BY id DESC LIMIT 1"
                ).fetchone()[0]
            )
            ciphertext[-1] ^= 1
            connection.execute(
                """
                UPDATE telemetry SET envelope = ?
                WHERE id = (SELECT MAX(id) FROM telemetry)
                """,
                (bytes(ciphertext),),
            )

        with self.assertRaises(HTTPError) as error:
            self._request(f"{base_url}/telemetry", context)

        self.assertEqual(error.exception.code, 500)
        self.assertEqual(error.exception.read(), b"telemetry integrity error")

    def test_sqlite_store_retains_multiple_telemetry_samples(self) -> None:
        store = EncryptedSQLiteStore(self.storage_file, self.storage_key)

        store.write(b"j1939-sample-1")
        store.write(b"j1939-sample-2")

        with closing(sqlite3.connect(self.storage_file)) as connection, connection:
            sample_count = connection.execute(
                "SELECT COUNT(*) FROM telemetry"
            ).fetchone()[0]
        self.assertEqual(sample_count, 2)
        self.assertEqual(store.read(), b"j1939-sample-2")

    def test_missing_or_invalid_storage_key_fails_closed(self) -> None:
        missing_key = self.directory / "missing-key.bin"
        with self.assertRaises(FileNotFoundError):
            EncryptedSQLiteStore(self.storage_file, missing_key)

        invalid_key = self.directory / "short-key.bin"
        invalid_key.write_bytes(b"short")
        with self.assertRaises(ValueError):
            EncryptedSQLiteStore(self.storage_file, invalid_key)

    def test_tls_private_key_cannot_be_used_as_storage_key(self) -> None:
        config = ServiceConfig(
            host="127.0.0.1",
            port=0,
            tls_certificate=self.server_cert,
            tls_private_key=self.server_key,
            client_ca=self.ca_file,
            storage_file=self.storage_file,
            storage_key=self.server_key,
            access_policy=self.directory / "access-policy.json",
        )

        with self.assertRaises(ValueError):
            create_server(config)


if __name__ == "__main__":
    unittest.main()

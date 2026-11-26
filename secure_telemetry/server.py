import argparse
import sqlite3
import ssl
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from cryptography.exceptions import InvalidTag

from secure_telemetry.policy import AccessPolicy
from secure_telemetry.storage import EncryptedSQLiteStore


_MAX_TELEMETRY_BYTES = 1_048_576


@dataclass(frozen=True)
class ServiceConfig:
    tls_certificate: Path
    tls_private_key: Path
    client_ca: Path
    storage_file: Path
    storage_key: Path
    access_policy: Path
    host: str = "127.0.0.1"
    port: int = 8443


def create_server(config: ServiceConfig) -> ThreadingHTTPServer:
    if config.tls_private_key.resolve() == config.storage_key.resolve():
        raise ValueError("TLS private key and storage key must be separate files")

    access_policy = AccessPolicy.load(config.access_policy)
    store = EncryptedSQLiteStore(config.storage_file, config.storage_key)
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
    tls_context.load_cert_chain(
        certfile=str(config.tls_certificate), keyfile=str(config.tls_private_key)
    )
    tls_context.load_verify_locations(cafile=str(config.client_ca))
    tls_context.verify_mode = ssl.CERT_REQUIRED

    class TelemetryHandler(BaseHTTPRequestHandler):
        server_version = "SecureTelemetry"
        sys_version = ""

        def _respond(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _authorized(self, action: str) -> bool:
            certificate = self.connection.getpeercert(binary_form=True)
            if not access_policy.allows(certificate, action):
                self._respond(403, b"forbidden")
                return False
            return True

        def do_GET(self) -> None:
            if self.path == "/health":
                if not self._authorized("health"):
                    return
                self._respond(200, b"ok")
                return
            if self.path == "/admin/health":
                if not self._authorized("admin"):
                    return
                self._respond(200, b"ok")
                return
            if self.path != "/telemetry":
                self._respond(404, b"not found")
                return
            if not self._authorized("read"):
                return
            try:
                payload = store.read()
            except FileNotFoundError:
                self._respond(404, b"telemetry not found")
                return
            except (InvalidTag, ValueError, sqlite3.DatabaseError):
                self.log_error("stored telemetry failed integrity verification")
                self._respond(500, b"telemetry integrity error")
                return
            self._respond(200, payload)

        def do_POST(self) -> None:
            if self.path != "/telemetry":
                self._respond(404, b"not found")
                return
            if not self._authorized("publish"):
                return
            content_length = self.headers.get("Content-Length")
            if content_length is None:
                self._respond(411, b"content length required")
                return
            try:
                body_length = int(content_length)
            except ValueError:
                self._respond(400, b"invalid content length")
                return
            if body_length < 0:
                self._respond(400, b"invalid content length")
                return
            if body_length > _MAX_TELEMETRY_BYTES:
                self._respond(413, b"telemetry payload too large")
                return
            payload = self.rfile.read(body_length)
            if len(payload) != body_length:
                self._respond(400, b"incomplete telemetry payload")
                return
            store.write(payload)
            self._respond(201, b"stored")

    server = ThreadingHTTPServer((config.host, config.port), TelemetryHandler)
    server.daemon_threads = True
    try:
        server.socket = tls_context.wrap_socket(server.socket, server_side=True)
    except (OSError, ssl.SSLError):
        server.server_close()
        raise
    return server


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the secure telemetry prototype")
    parser.add_argument("--tls-certificate", type=Path, required=True)
    parser.add_argument("--tls-private-key", type=Path, required=True)
    parser.add_argument("--client-ca", type=Path, required=True)
    parser.add_argument("--storage-file", type=Path, required=True)
    parser.add_argument("--storage-key", type=Path, required=True)
    parser.add_argument("--access-policy", type=Path, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8443)
    arguments = parser.parse_args()

    config = ServiceConfig(
        tls_certificate=arguments.tls_certificate,
        tls_private_key=arguments.tls_private_key,
        client_ca=arguments.client_ca,
        storage_file=arguments.storage_file,
        storage_key=arguments.storage_key,
        access_policy=arguments.access_policy,
        host=arguments.host,
        port=arguments.port,
    )
    with create_server(config) as server:
        server.serve_forever()

"""TLS 1.3-only uvicorn runner for the reader/owner API."""

from __future__ import annotations

import ssl
from pathlib import Path

import uvicorn

from secure_telemetry.api import create_app
from secure_telemetry.config import check_key_files


def build_server(
    host: str,
    port: int,
    cert: Path,
    key: Path,
    db_path: Path,
    db_key: Path,
    row_key: Path,
) -> uvicorn.Server:
    """Build a loaded uvicorn server and tighten its context to TLS 1.3 only."""
    check_key_files({"tls_private_key": key, "db_key": db_key, "row_key": row_key})
    config = uvicorn.Config(
        create_app(db_path, db_key, row_key),
        host=host,
        port=port,
        ssl_certfile=str(cert),
        ssl_keyfile=str(key),
        server_header=False,
        date_header=False,
        log_level="info",
    )
    config.load()
    if config.ssl is None:
        raise RuntimeError("uvicorn did not create an SSL context")
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3
    config.ssl.maximum_version = ssl.TLSVersion.TLSv1_3
    config.ssl.num_tickets = 0
    return uvicorn.Server(config)


def run(
    host: str,
    port: int,
    cert: Path,
    key: Path,
    db_path: Path,
    db_key: Path,
    row_key: Path,
) -> None:
    """Run the API until stopped."""
    build_server(host, port, cert, key, db_path, db_key, row_key).run()

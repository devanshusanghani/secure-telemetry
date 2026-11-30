"""Fixtures that run the real ingest server on loopback with test PKI."""

from __future__ import annotations

import json
import secrets
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest

from secure_telemetry import db, ownership
from secure_telemetry.model import Subject
from secure_telemetry.tls import client_context, fingerprint
from tests.helpers.pki import make_leaf


def _key(path: Path) -> Path:
    path.write_bytes(secrets.token_bytes(32))
    path.chmod(0o600)
    return path


def _fp(cert: Path) -> str:
    return fingerprint(ssl.PEM_cert_to_DER_cert(cert.read_text(encoding="ascii")))


@dataclass
class Ingest:
    url: str
    host: str
    port: int
    db_path: Path
    db_key: Path
    row_key: Path
    gateway_ctx: ssl.SSLContext  # publish + health, bound to A-ENG-45
    reader_ctx: ssl.SSLContext  # health only, no asset
    other_gateway_ctx: ssl.SSLContext  # publish, bound to A-BRK-51
    unlisted_ctx: ssl.SSLContext  # trusted CA, not in the policy
    ca_cert: Path
    gateway_cert: Path | None = None  # the publish-capable A-ENG-45 leaf
    gateway_key: Path | None = None
    server: Any = None  # the running IngestServer, for tests that steer it


@pytest.fixture
def ingest(pki, tmp_path: Path):
    from secure_telemetry.ingest_server import IngestConfig, create_ingest_server

    leaves = {}
    for name in ("gw-eng45", "reader", "gw-brk51", "unlisted"):
        leaves[name] = make_leaf(pki.ca_obj, pki.ca_key_obj, tmp_path, name, server=False)
    policy = tmp_path / "access-policy.json"
    policy.write_text(json.dumps({"clients": {
        _fp(leaves["gw-eng45"][0]): {"actions": ["publish", "health"], "asset": "A-ENG-45"},
        _fp(leaves["reader"][0]): {"actions": ["health"]},
        _fp(leaves["gw-brk51"][0]): {"actions": ["publish"], "asset": "A-BRK-51"},
    }}), encoding="utf-8")

    db_key, row_key = _key(tmp_path / "k_db.bin"), _key(tmp_path / "k_row.bin")
    pki.server_key.chmod(0o600)
    db_path = tmp_path / "st.db"
    conn = db.connect(db_path, db_key)
    admin_id = conn.execute(
        "INSERT INTO users(username, org, kind, pw_hash, totp_secret) "
        "VALUES ('admin','individual','admin','x','x')"
    ).lastrowid
    conn.commit()
    admin = Subject("admin", int(admin_id), None, time.time())
    for asset in ("A-ENG-45", "A-BRK-51"):
        ownership.register_asset(conn, admin, asset, time.time())
    conn.close()

    cfg = IngestConfig(
        tls_certificate=pki.server_cert, tls_private_key=pki.server_key, client_ca=pki.ca_cert,
        db_path=db_path, db_key=db_key, row_key=row_key, access_policy=policy,
        host="127.0.0.1", port=0, handshake_timeout=2.0, rate_per_second=20.0,
    )
    server = create_ingest_server(cfg)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]

    def ctx(name: str) -> ssl.SSLContext:
        cert, key = leaves[name]
        return client_context(pki.ca_cert, cert, key)

    yield Ingest(
        url=f"https://localhost:{port}", host="localhost", port=port, db_path=db_path,
        db_key=db_key, row_key=row_key, gateway_ctx=ctx("gw-eng45"), reader_ctx=ctx("reader"),
        other_gateway_ctx=ctx("gw-brk51"), unlisted_ctx=ctx("unlisted"), ca_cert=pki.ca_cert,
        gateway_cert=leaves["gw-eng45"][0], gateway_key=leaves["gw-eng45"][1],
        server=server,
    )
    server.shutdown()
    server.server_close()
    thread.join(5)

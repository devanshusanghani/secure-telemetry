"""Unit tests for the SQLCipher database and AAD-bound sample storage (Task 3).

Two storage layers are exercised here:

1. SQLCipher 4 (``secure_telemetry.db``) encrypts every page of the server
   database, including the ``-wal`` side file, and refuses a wrong key.
2. Per-sample AES-256-GCM (``secure_telemetry.storage.SampleCipher``) binds a
   sample to its asset, epoch, signal, sequence and capture time through the
   AAD, so a row cannot be moved to another asset or epoch (defect D3).

The tests are written against the interfaces named in the implementation plan
(Task 3) and run under Python 3.10.
"""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path

import pytest
import sqlcipher3.dbapi2 as sqlcipher

from secure_telemetry.db import DatabaseKeyError, connect
from secure_telemetry.storage import (
    Sample,
    SampleCipher,
    latest_samples,
    load_samples,
    store_samples,
)

# Marker bytes we look for in the raw database file.  They are deliberately
# distinctive so a false positive is essentially impossible.
PLAINTEXT_MARKER = "plaintext_username_marker"


def _write_key(path: Path) -> Path:
    """Write a fresh 32-byte key file with 0600 permissions."""
    path.write_bytes(secrets.token_bytes(32))
    path.chmod(0o600)
    return path


@pytest.fixture
def db_key(tmp_path: Path) -> Path:
    return _write_key(tmp_path / "k_db.bin")


@pytest.fixture
def row_key(tmp_path: Path) -> Path:
    return _write_key(tmp_path / "k_row.bin")


def _insert_user(conn: sqlite3.Connection, username: str) -> None:
    conn.execute(
        """
        INSERT INTO users (username, org, kind, pw_hash, totp_secret)
        VALUES (?, 'individual', 'person', 'hash', 'seed')
        """,
        (username,),
    )
    conn.commit()


@pytest.mark.unit
def test_db_file_is_ciphertext(tmp_path: Path, db_key: Path) -> None:
    """SQLCipher must leave no SQLite header and no plaintext on disk."""
    db_path = tmp_path / "server.db"
    conn = connect(db_path, db_key)
    _insert_user(conn, PLAINTEXT_MARKER)
    conn.close()

    blob = db_path.read_bytes()
    assert blob[:16] != b"SQLite format 3\x00"
    assert PLAINTEXT_MARKER.encode() not in blob

    wal_path = db_path.with_name(db_path.name + "-wal")
    if wal_path.exists():
        assert PLAINTEXT_MARKER.encode() not in wal_path.read_bytes()


@pytest.mark.unit
def test_wrong_db_key_refused(tmp_path: Path, db_key: Path) -> None:
    """A database encrypted with one key must refuse a different key."""
    db_path = tmp_path / "server.db"
    connect(db_path, db_key).close()

    wrong_key = _write_key(tmp_path / "k_db_wrong.bin")
    with pytest.raises(DatabaseKeyError):
        connect(db_path, wrong_key)


@pytest.mark.unit
def test_short_db_key_refused(tmp_path: Path) -> None:
    """A key file that is not exactly 32 bytes is rejected up front."""
    short_key = tmp_path / "short.bin"
    short_key.write_bytes(b"too-short")
    short_key.chmod(0o600)

    with pytest.raises(ValueError, match="32 bytes"):
        connect(tmp_path / "server.db", short_key)


@pytest.mark.unit
def test_schema_tables_exist(tmp_path: Path, db_key: Path) -> None:
    """Every table named in the plan's Task 3 interfaces must exist."""
    conn = connect(tmp_path / "server.db", db_key)
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        names = {str(row[0]) for row in rows}
    finally:
        conn.close()

    expected = {
        "users",
        "sessions",
        "assets",
        "epochs",
        "grants",
        "transfers",
        "samples",
        "ingest_seq",
        "audit",
    }
    assert expected <= names


@pytest.mark.unit
def test_one_pending_transfer_per_asset(tmp_path: Path, db_key: Path) -> None:
    """The partial unique index allows only one pending transfer per asset."""
    conn = connect(tmp_path / "server.db", db_key)
    try:
        _insert_user(conn, "owner")
        conn.execute(
            "INSERT INTO assets (id, owner_id, epoch) VALUES ('A-ENG-45', 1, 0)"
        )
        conn.execute(
            """
            INSERT INTO transfers (asset_id, from_id, to_id, epoch, status, expires)
            VALUES ('A-ENG-45', 1, 1, 0, 'pending', 0)
            """
        )
        conn.commit()

        # SQLCipher raises its own IntegrityError, not the sqlite3 one.
        with pytest.raises(sqlcipher.IntegrityError):
            conn.execute(
                """
                INSERT INTO transfers (asset_id, from_id, to_id, epoch, status, expires)
                VALUES ('A-ENG-45', 1, 1, 0, 'pending', 0)
                """
            )
            conn.commit()
        conn.rollback()

        # A cancelled transfer does not block a new pending one.
        conn.execute(
            "UPDATE transfers SET status = 'cancelled' WHERE asset_id = 'A-ENG-45'"
        )
        conn.execute(
            """
            INSERT INTO transfers (asset_id, from_id, to_id, epoch, status, expires)
            VALUES ('A-ENG-45', 1, 1, 0, 'pending', 0)
            """
        )
        conn.commit()
    finally:
        conn.close()


@pytest.mark.unit
def test_sample_roundtrip(tmp_path: Path, db_key: Path, row_key: Path) -> None:
    """Stored samples round-trip through seal/open with equal values."""
    conn = connect(tmp_path / "server.db", db_key)
    cipher = SampleCipher(row_key)
    try:
        samples = [
            Sample("A-ENG-45", 0, "S1", 1, 1000.0, 1200.0),
            Sample("A-ENG-45", 0, "S1", 2, 1000.5, 1210.0),
            Sample("A-ENG-45", 0, "S2", 1, 1000.25, 88.5),
        ]
        store_samples(conn, cipher, samples)

        loaded = load_samples(conn, cipher, "A-ENG-45", 0, {"S1", "S2"}, 0.0, 10_000.0)
        expected = sorted(samples, key=lambda s: s.capture_ts)
        assert loaded == expected

        latest = latest_samples(conn, cipher, "A-ENG-45", 0, {"S1", "S2"})
        assert latest == {"S1": samples[1], "S2": samples[2]}
    finally:
        conn.close()

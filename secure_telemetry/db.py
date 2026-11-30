"""SQLCipher 4 database: one encrypted server database for every table.

Every page of the database is encrypted by SQLCipher, so the file header is
ciphertext and a wrong key is refused loudly.  The key material comes from a
separate 32-byte ``K_db`` file and is applied as a hex literal in the first
statement, before any other SQL runs.

This module deliberately carries no key material in its error messages: a
rejected key raises :class:`DatabaseKeyError` with a fixed string, and the
caller only ever sees that string.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import cast

import sqlcipher3.dbapi2 as sqlcipher

from secure_telemetry.config import ConfigError

_KEY_BYTES = 32

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    org TEXT NOT NULL CHECK (org IN ('individual', 'service', 'manufacturer', 'dealer')),
    kind TEXT NOT NULL CHECK (kind IN ('person', 'admin')),
    pw_hash TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    totp_last_step INTEGER NOT NULL DEFAULT 0,
    failed INTEGER NOT NULL DEFAULT 0,
    locked_until REAL NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created REAL NOT NULL,
    last_seen REAL NOT NULL,
    mfa_at REAL NOT NULL,
    reauth_failures INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY CHECK (length(id) BETWEEN 1 AND 64 AND id NOT GLOB '*[^A-Za-z0-9_.-]*'),
    owner_id INTEGER REFERENCES users(id),
    epoch INTEGER NOT NULL DEFAULT 0,
    enroll_code_hash TEXT,
    enroll_expires REAL
);

CREATE TABLE IF NOT EXISTS epochs (
    asset_id TEXT NOT NULL REFERENCES assets(id),
    epoch INTEGER NOT NULL,
    started_at REAL NOT NULL,
    PRIMARY KEY (asset_id, epoch)
);

CREATE TABLE IF NOT EXISTS grants (
    id INTEGER PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    grantee_id INTEGER NOT NULL REFERENCES users(id),
    signals TEXT NOT NULL,
    modes TEXT NOT NULL,
    not_before REAL NOT NULL,
    not_after REAL NOT NULL,
    epoch INTEGER NOT NULL,
    created_by INTEGER NOT NULL REFERENCES users(id)
);

CREATE TABLE IF NOT EXISTS transfers (
    id INTEGER PRIMARY KEY,
    asset_id TEXT NOT NULL REFERENCES assets(id),
    from_id INTEGER NOT NULL REFERENCES users(id),
    to_id INTEGER NOT NULL REFERENCES users(id),
    epoch INTEGER NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'cancelled', 'expired')),
    expires REAL NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS one_pending_transfer
    ON transfers(asset_id) WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS invites (
    id INTEGER PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    org TEXT NOT NULL CHECK (org IN ('individual', 'service', 'manufacturer', 'dealer')),
    code_hash TEXT NOT NULL,
    inviter_id INTEGER NOT NULL REFERENCES users(id),
    created REAL NOT NULL,
    expires REAL NOT NULL,
    used REAL
);

CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY,
    asset_id TEXT NOT NULL,
    epoch INTEGER NOT NULL,
    signal TEXT NOT NULL
        CHECK (length(signal) BETWEEN 1 AND 64 AND signal NOT GLOB '*[^A-Za-z0-9_.-]*'),
    seq INTEGER NOT NULL,
    capture_ts REAL NOT NULL,
    envelope BLOB NOT NULL,
    UNIQUE (asset_id, signal, seq, capture_ts)
);

CREATE INDEX IF NOT EXISTS samples_lookup
    ON samples(asset_id, epoch, signal, capture_ts);

CREATE TABLE IF NOT EXISTS ingest_seq (
    asset_id TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY,
    ts REAL NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    asset_id TEXT,
    outcome TEXT NOT NULL CHECK (outcome IN ('allow', 'deny')),
    reason TEXT NOT NULL
);

-- The audit log is append-only (spec §5.4).
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON audit
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_replace BEFORE INSERT ON audit
WHEN NEW.id IS NOT NULL AND EXISTS (SELECT 1 FROM audit WHERE id = NEW.id)
BEGIN SELECT RAISE(ABORT, 'audit is append-only'); END;
"""

#: Bump when the schema changes; connect() refuses a database at another version.
SCHEMA_VERSION = 1



class DatabaseKeyError(Exception):
    """Raised when SQLCipher refuses the supplied database key."""


def connect(path: Path, key_file: Path) -> sqlite3.Connection:
    """Open (creating if needed) a SQLCipher database and apply the schema.

    ``key_file`` must hold exactly 32 bytes; any other length raises
    :class:`ValueError` before the database is touched.  The key is sent as a
    hex literal in the very first statement, so no unkeyed page is ever read.
    """
    key = Path(key_file).read_bytes()
    if len(key) != _KEY_BYTES:
        raise ConfigError(f"db_key must be exactly {_KEY_BYTES} bytes")

    database_path = Path(path)
    database_path.parent.mkdir(parents=True, exist_ok=True)

    # check_same_thread=False: FastAPI opens a request's connection in one
    # threadpool worker and may use it in another. Each connection still
    # belongs to exactly one request and is never shared concurrently.
    conn = sqlcipher.connect(database_path, check_same_thread=False)
    try:
        conn.execute(f"PRAGMA key = \"x'{key.hex()}'\"")
        try:
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except sqlcipher.DatabaseError as error:
            raise DatabaseKeyError("database key rejected") from error

        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA temp_store=MEMORY")
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")

        version = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if version not in (0, SCHEMA_VERSION):
            raise ConfigError(
                f"database schema version {version} does not match {SCHEMA_VERSION}; migrate first"
            )
        conn.executescript(_SCHEMA)
        conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        conn.commit()
    except Exception:
        conn.close()
        raise
    return cast("sqlite3.Connection", conn)

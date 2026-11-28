import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Callable, Iterator

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


_FORMAT = b"STOW\x01"


class OwnershipError(Exception):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class OwnershipTransaction:
    def __init__(self, store: "OwnershipStore", connection: sqlite3.Connection,
                 asset: str) -> None:
        self._store = store
        self._connection = connection
        self._asset = asset

    def read(self) -> bytes | None:
        row = self._connection.execute(
            "SELECT envelope FROM ownership WHERE asset = ?", (self._asset,)
        ).fetchone()
        if row is None:
            return None
        envelope = row[0]
        if not isinstance(envelope, bytes) or len(envelope) < 33 or not envelope.startswith(_FORMAT):
            raise OwnershipError("state_integrity")
        offset = len(_FORMAT)
        try:
            return self._store._cipher.decrypt(
                envelope[offset:offset + 12], envelope[offset + 12:],
                _FORMAT + self._asset.encode("utf-8"),
            )
        except InvalidTag as error:
            raise OwnershipError("state_integrity") from error

    def write(self, payload: bytes) -> None:
        envelope = self._store._seal(self._asset, payload)
        self._connection.execute(
            "INSERT INTO ownership(asset, envelope) VALUES (?, ?) "
            "ON CONFLICT(asset) DO UPDATE SET envelope = excluded.envelope",
            (self._asset, envelope),
        )


class OwnershipStore:
    """Dedicated encrypted state; callers supply deployment-provisioned keys."""

    def __init__(self, path: Path, key_file: Path, *, initialize: bool = True) -> None:
        self.path = Path(path)
        self.key_file = Path(key_file)
        if self.path.resolve() == self.key_file.resolve():
            raise ValueError("ownership database and key must be separate files")
        key = self.key_file.read_bytes()
        if len(key) != 32:
            raise ValueError("ownership key must be exactly 32 bytes")
        self._cipher = AESGCM(key)
        if initialize:
            self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            uri = self.path.resolve().as_uri() + ("?mode=rwc" if initialize else "?mode=rw")
            with closing(sqlite3.connect(uri, uri=True, timeout=5)) as connection:
                with connection:
                    connection.execute("PRAGMA synchronous = FULL")
                    if initialize:
                        connection.execute(
                            "CREATE TABLE IF NOT EXISTS ownership "
                            "(asset TEXT PRIMARY KEY, envelope BLOB NOT NULL)"
                        )
                    else:
                        connection.execute("SELECT asset, envelope FROM ownership LIMIT 0")
        except sqlite3.Error as error:
            raise OwnershipError("state_unavailable") from error

    def bind_device(self, asset: str, *, initialize: bool) -> None:
        """Persist the device identity; normal restart cannot create a binding."""
        with self.transaction(asset) as transaction:
            connection = transaction._connection
            if initialize:
                connection.execute(
                    "CREATE TABLE IF NOT EXISTS device_binding "
                    "(id INTEGER PRIMARY KEY CHECK(id = 1), asset TEXT NOT NULL)"
                )
                if connection.execute(
                    "SELECT 1 FROM ownership WHERE asset != ? LIMIT 1", (asset,)
                ).fetchone() is not None:
                    raise OwnershipError("device_binding_invalid")
                connection.execute(
                    "INSERT OR IGNORE INTO device_binding(id, asset) VALUES (1, ?)", (asset,)
                )
            row = connection.execute("SELECT asset FROM device_binding WHERE id = 1").fetchone()
            if row is None or row[0] != asset:
                raise OwnershipError("device_binding_invalid")

    def _seal(self, asset: str, payload: bytes) -> bytes:
        nonce = os.urandom(12)
        return _FORMAT + nonce + self._cipher.encrypt(
            nonce, payload, _FORMAT + asset.encode("utf-8")
        )

    @contextmanager
    def transaction(self, asset: str, *,
                    before_commit: Callable[[], None] | None = None) -> Iterator[OwnershipTransaction]:
        connection = None
        try:
            # mode=rw prevents a deleted/unavailable authority from becoming
            # a newly created empty database during an ordinary request.
            connection = sqlite3.connect(
                self.path.resolve().as_uri() + "?mode=rw", uri=True, timeout=5
            )
            connection.execute("PRAGMA synchronous = FULL")
            connection.execute("BEGIN IMMEDIATE")
            yield OwnershipTransaction(self, connection, asset)
            if before_commit is not None:
                before_commit()
            connection.commit()
        except sqlite3.Error as error:
            raise OwnershipError("state_unavailable") from error
        finally:
            if connection is not None:
                connection.close()

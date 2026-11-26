import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ENVELOPE = b"STEL\x01"
_NONCE_LENGTH = 12
_KEY_LENGTH = 32


class EncryptedSQLiteStore:
    def __init__(self, path: Path, key_file: Path) -> None:
        self.path = Path(path)
        self.key_file = Path(key_file)
        if self.path.resolve() == self.key_file.resolve():
            raise ValueError("database file and storage key must be separate files")
        key = self.key_file.read_bytes()
        if len(key) != _KEY_LENGTH:
            raise ValueError(f"storage key must be exactly {_KEY_LENGTH} bytes")
        self._cipher = AESGCM(key)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS telemetry (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    envelope BLOB NOT NULL
                )
                """
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(self.path, timeout=5)
        try:
            connection.execute("PRAGMA synchronous = FULL")
            with connection:
                yield connection
        finally:
            connection.close()

    def write(self, plaintext: bytes) -> None:
        nonce = os.urandom(_NONCE_LENGTH)
        ciphertext = self._cipher.encrypt(nonce, plaintext, _ENVELOPE)
        envelope = _ENVELOPE + nonce + ciphertext
        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO telemetry (envelope) VALUES (?)
                """,
                (envelope,),
            )

    def read(self) -> bytes:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT envelope FROM telemetry ORDER BY id DESC LIMIT 1"
            ).fetchone()
        if row is None:
            raise FileNotFoundError("no telemetry record is stored")
        envelope = row[0]
        minimum_length = len(_ENVELOPE) + _NONCE_LENGTH + 16
        if len(envelope) < minimum_length or not envelope.startswith(_ENVELOPE):
            raise ValueError("encrypted telemetry record has an invalid envelope")
        nonce_start = len(_ENVELOPE)
        nonce = envelope[nonce_start : nonce_start + _NONCE_LENGTH]
        ciphertext = envelope[nonce_start + _NONCE_LENGTH :]
        return self._cipher.decrypt(nonce, ciphertext, _ENVELOPE)

import json
import math
import os
import re
import sqlite3
import struct
from collections.abc import Collection, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_ENVELOPE = b"STEL\x01"
_NONCE_LENGTH = 12
_KEY_LENGTH = 32

# Envelope prefix for the AAD-bound per-sample layer (version 2).  The AAD
# binds a sample to its asset, epoch, signal, sequence and capture time so a
# row cannot be moved to another asset or epoch (defect D3).
_SAMPLE_ENVELOPE = b"STEL\x02"
_MIN_SAMPLE_ENVELOPE = len(_SAMPLE_ENVELOPE) + _NONCE_LENGTH + 16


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


@dataclass(frozen=True)
class Sample:
    """A decoded telemetry sample before it is sealed for storage."""

    asset_id: str
    epoch: int
    signal: str
    seq: int
    capture_ts: float
    value: float


@dataclass(frozen=True)
class SampleRow:
    """A stored sample row: the identity metadata plus the opaque envelope."""

    asset_id: str
    epoch: int
    signal: str
    seq: int
    capture_ts: float
    envelope: bytes


def aad_for(asset_id: str, epoch: int, signal: str, seq: int, capture_ts: float) -> bytes:
    """Return the associated data binding a sample to its row identity.

    The same string is used for sealing and opening, so any change to one of
    the five fields makes AES-GCM authentication fail. Identifiers are
    restricted to ``[A-Za-z0-9_.-]{1,64}`` so the ``|`` separator is
    unambiguous (an ID containing ``|`` could otherwise shift fields), and the
    numeric fields must be real ints / a finite float so the text form is
    canonical.
    """
    for name, ident in (("asset_id", asset_id), ("signal", signal)):
        if not isinstance(ident, str) or not _IDENT.fullmatch(ident):
            raise ValueError(f"{name} must match [A-Za-z0-9_.-]{{1,64}}")
    for name, number in (("epoch", epoch), ("seq", seq)):
        if type(number) is not int:
            raise TypeError(f"{name} must be an int")
    capture_ts = float(capture_ts)
    if not math.isfinite(capture_ts):
        raise ValueError("capture_ts must be finite")
    return f"{asset_id}|{epoch}|{signal}|{seq}|{capture_ts:.6f}".encode()


_IDENT = re.compile(r"[A-Za-z0-9_.-]{1,64}")


class SampleCipher:
    """Seal and open individual samples with AES-256-GCM and a row-bound AAD.

    The key comes from its own ``K_row`` file, kept distinct from the SQLCipher
    key ``K_db`` and the TLS private key.  A sealed envelope is
    ``b"STEL\\x02" || nonce || ciphertext``; the plaintext is the sample value
    as a big-endian IEEE-754 double, and the AAD is :func:`aad_for`, so a row
    copied to another asset or epoch fails to open with ``InvalidTag``.
    """

    def __init__(self, key_file: Path) -> None:
        key = Path(key_file).read_bytes()
        if len(key) != _KEY_LENGTH:
            raise ValueError(f"sample key must be exactly {_KEY_LENGTH} bytes")
        self._aead = AESGCM(key)

    def seal(self, s: Sample) -> bytes:
        """Return the sealed envelope for ``s``."""
        nonce = os.urandom(_NONCE_LENGTH)
        aad = aad_for(s.asset_id, s.epoch, s.signal, s.seq, s.capture_ts)
        ciphertext = self._aead.encrypt(nonce, struct.pack(">d", s.value), aad)
        return _SAMPLE_ENVELOPE + nonce + ciphertext

    def open(self, row: SampleRow) -> float:
        """Decrypt ``row`` and return its value; raise ``InvalidTag`` on mismatch."""
        envelope = row.envelope
        if len(envelope) < _MIN_SAMPLE_ENVELOPE or not envelope.startswith(_SAMPLE_ENVELOPE):
            raise ValueError("sample envelope is malformed")
        nonce_start = len(_SAMPLE_ENVELOPE)
        nonce = envelope[nonce_start : nonce_start + _NONCE_LENGTH]
        ciphertext = envelope[nonce_start + _NONCE_LENGTH :]
        aad = aad_for(row.asset_id, row.epoch, row.signal, row.seq, row.capture_ts)
        plaintext = self._aead.decrypt(nonce, ciphertext, aad)
        (value,) = struct.unpack(">d", plaintext)
        return float(value)


def store_samples(
    conn: sqlite3.Connection, cipher: SampleCipher, samples: Sequence[Sample]
) -> None:
    """Seal and insert ``samples`` in a single transaction."""
    rows = [
        (
            s.asset_id,
            s.epoch,
            s.signal,
            s.seq,
            s.capture_ts,
            cipher.seal(s),
        )
        for s in samples
    ]
    with conn:
        conn.executemany(
            """
            INSERT INTO samples (asset_id, epoch, signal, seq, capture_ts, envelope)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            rows,
        )


def load_samples(
    conn: sqlite3.Connection,
    cipher: SampleCipher,
    asset_id: str,
    epoch: int,
    signals: Collection[str],
    since: float,
    until: float,
    limit: int = 10_000,
) -> list[Sample]:
    """Return at most ``limit`` samples for the identity and window, oldest first."""
    if not signals:
        return []
    wanted = set(signals)
    rows = conn.execute(
        """
        SELECT asset_id, epoch, signal, seq, capture_ts, envelope
        FROM samples
        WHERE asset_id = ? AND epoch = ?
          AND capture_ts >= ? AND capture_ts <= ? AND signal IN (SELECT value FROM json_each(?))
        ORDER BY capture_ts
        LIMIT ?
        """,
        (asset_id, epoch, since, until, json.dumps(sorted(wanted)), limit),
    ).fetchall()
    return [
        Sample(row[0], row[1], row[2], row[3], row[4], cipher.open(SampleRow(*row)))
        for row in rows
    ]


def latest_samples(
    conn: sqlite3.Connection,
    cipher: SampleCipher,
    asset_id: str,
    epoch: int,
    signals: Collection[str],
    now: float,
    max_age: float = 10.0,
) -> dict[str, Sample]:
    """Newest sample per signal captured within ``max_age`` seconds of ``now``.

    Only one row per signal is decrypted, so the cost does not grow with the
    amount of stored history (live mode, spec §5.8).
    """
    latest: dict[str, Sample] = {}
    for signal in sorted(set(signals)):
        row = conn.execute(
            """
            SELECT asset_id, epoch, signal, seq, capture_ts, envelope
            FROM samples
            WHERE asset_id = ? AND epoch = ? AND signal = ? AND capture_ts >= ?
            ORDER BY capture_ts DESC, id DESC
            LIMIT 1
            """,
            (asset_id, epoch, signal, now - max_age),
        ).fetchone()
        if row is not None:
            latest[signal] = Sample(
                row[0], row[1], row[2], row[3], row[4], cipher.open(SampleRow(*row))
            )
    return latest

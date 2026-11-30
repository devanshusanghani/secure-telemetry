"""Human authentication with Argon2id passwords, TOTP, and opaque sessions.

Pending MFA challenges are intentionally process-local: they are held only in a
locked in-memory dictionary, expire after two minutes, and do not survive a
process restart. Raw challenge and session tokens are never stored.
"""

from __future__ import annotations

import contextlib
import hashlib
import re
import secrets
import sqlite3
import threading
from typing import Literal, cast

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError

from secure_telemetry.model import Subject, SubjectKind

IDLE_SECONDS = 900
ABSOLUTE_SECONDS = 28_800
MFA_TOKEN_SECONDS = 120
LOCKOUT_FAILURES = 5
LOCKOUT_SECONDS = 900

_USERNAME = re.compile(r"^[a-z0-9_.-]{3,32}$")
_PASSWORD_HASHER = PasswordHasher()
_DUMMY_HASH = _PASSWORD_HASHER.hash(secrets.token_urlsafe(32))
_PENDING_MFA: dict[str, tuple[int, float]] = {}
_PENDING_MFA_LOCK = threading.Lock()

_ErrorCode = Literal["unauthenticated", "rate_limited"]
_ERROR_CODES = frozenset({"unauthenticated", "rate_limited"})


class AuthError(Exception):
    """An authentication failure safe to expose to a client."""

    def __init__(self, code: _ErrorCode) -> None:
        if code not in _ERROR_CODES:
            raise ValueError("invalid authentication error code")
        super().__init__(code)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _matched_totp_step(secret: str, code: str, now: float) -> int | None:
    totp = pyotp.TOTP(secret)
    if not totp.verify(code, for_time=now, valid_window=1):
        return None
    current_step = int(now // 30)
    for offset in (-1, 0, 1):
        step = current_step + offset
        if pyotp.utils.strings_equal(totp.at(step * 30), code):
            return step
    return None


def create_user(
    conn: sqlite3.Connection,
    username: str,
    password: str,
    org: str,
    kind: str = "person",
    *,
    commit: bool = True,
) -> tuple[int, str]:
    """Provision an account and return its id and one-time TOTP setup URI."""
    if _USERNAME.fullmatch(username) is None:
        raise ValueError("invalid username")
    if len(password) < 12:
        raise ValueError("password must be at least 12 characters")

    secret = pyotp.random_base32()
    password_hash = _PASSWORD_HASHER.hash(password)
    cursor = conn.execute(
        """
        INSERT INTO users (username, org, kind, pw_hash, totp_secret)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username, org, kind, password_hash, secret),
    )
    if commit:
        conn.commit()
    user_id = cursor.lastrowid
    if user_id is None:
        raise RuntimeError("user insert did not return an id")
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=username,
        issuer_name="SecureTelemetry",
    )
    return user_id, uri


def _reserve_attempt(
    conn: sqlite3.Connection, user_id: int, now: float, *, end_sessions: bool = True
) -> None:
    """Count one password/TOTP attempt BEFORE verifying it, atomically.

    The counter is reserved under BEGIN IMMEDIATE so concurrent guesses cannot
    lose updates, and it is only reset by a completed MFA (not by a correct
    password), so TOTP guesses are bounded by the same lockout.
    """
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        row = conn.execute(
            "SELECT failed, locked_until FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        if row is None:
            conn.rollback()
            raise AuthError("unauthenticated")
        failed, locked_until = int(row[0]), float(row[1])
        if now < locked_until:
            conn.commit()
            raise AuthError("rate_limited")
        if failed >= LOCKOUT_FAILURES:
            _lock(conn, user_id, now, end_sessions=end_sessions)
            conn.commit()
            raise AuthError("rate_limited")
        conn.execute("UPDATE users SET failed = failed + 1 WHERE id = ?", (user_id,))
        conn.commit()
    except AuthError:
        raise
    except Exception:
        conn.rollback()
        raise


def _lock(conn: sqlite3.Connection, user_id: int, now: float, *, end_sessions: bool) -> None:
    """Block new logins for LOCKOUT_SECONDS.

    Sessions end only when the lock comes from TOTP guessing (the attacker
    already has the password or a session). A lock reached through wrong
    passwords needs no credential at all, so it must not log the real user out.
    """
    conn.execute(
        "UPDATE users SET failed = 0, locked_until = ? WHERE id = ?",
        (now + LOCKOUT_SECONDS, user_id),
    )
    if end_sessions:
        conn.execute("DELETE FROM sessions WHERE user_id = ?", (user_id,))


def _attempt_failed(
    conn: sqlite3.Connection, user_id: int, now: float, *, end_sessions: bool = True
) -> None:
    """After a failed verification: lock once the reserved count reaches the limit."""
    row = conn.execute("SELECT failed FROM users WHERE id = ?", (user_id,)).fetchone()
    if row is not None and int(row[0]) >= LOCKOUT_FAILURES:
        _lock(conn, user_id, now, end_sessions=end_sessions)
    conn.commit()


def _password_ok(conn: sqlite3.Connection, user_id: int) -> None:
    """A correct password is not a failure: return its reservation, keep earlier ones."""
    conn.execute("UPDATE users SET failed = MAX(failed - 1, 0) WHERE id = ?", (user_id,))
    conn.commit()


def _attempt_succeeded(conn: sqlite3.Connection, user_id: int) -> None:
    conn.execute("UPDATE users SET failed = 0, locked_until = 0 WHERE id = ?", (user_id,))


def begin_login(
    conn: sqlite3.Connection,
    username: str,
    password: str,
    now: float,
) -> str:
    """Verify a password and return a short-lived, single-use MFA challenge."""
    row = conn.execute(
        """
        SELECT id, pw_hash
        FROM users WHERE username = ?
        """,
        (username,),
    ).fetchone()
    if row is None:
        with contextlib.suppress(VerifyMismatchError, VerificationError):
            _PASSWORD_HASHER.verify(_DUMMY_HASH, password)
        raise AuthError("unauthenticated")

    user_id = int(row[0])
    password_hash = str(row[1])
    _reserve_attempt(conn, user_id, now, end_sessions=False)

    password_ok: bool = False
    with contextlib.suppress(VerifyMismatchError, VerificationError):
        password_ok = bool(_PASSWORD_HASHER.verify(password_hash, password))

    if not password_ok:
        _attempt_failed(conn, user_id, now, end_sessions=False)
        raise AuthError("unauthenticated")
    _password_ok(conn, user_id)
    token = secrets.token_urlsafe(32)
    with _PENDING_MFA_LOCK:
        # One live challenge per user, and expired ones are dropped, so the
        # table cannot grow without bound.
        for key, (uid, expires) in list(_PENDING_MFA.items()):
            if uid == user_id or expires < now:
                del _PENDING_MFA[key]
        _PENDING_MFA[_token_hash(token)] = (user_id, now + MFA_TOKEN_SECONDS)
    return token


def complete_mfa(
    conn: sqlite3.Connection,
    mfa_token: str,
    code: str,
    now: float,
) -> str:
    """Consume an MFA challenge and create a hashed server-side session."""
    with _PENDING_MFA_LOCK:
        pending = _PENDING_MFA.pop(_token_hash(mfa_token), None)
    if pending is None or now > pending[1]:
        raise AuthError("unauthenticated")

    user_id = pending[0]
    _reserve_attempt(conn, user_id, now)
    row = conn.execute(
        "SELECT totp_secret, totp_last_step FROM users WHERE id = ?",
        (user_id,),
    ).fetchone()
    if row is None:
        raise AuthError("unauthenticated")
    step = _matched_totp_step(str(row[0]), code, now)
    if step is None or step <= int(row[1]):
        _attempt_failed(conn, user_id, now)
        raise AuthError("unauthenticated")

    cursor = conn.execute(
        """
        UPDATE users SET totp_last_step = ?
        WHERE id = ? AND totp_last_step < ?
        """,
        (step, user_id, step),
    )
    if cursor.rowcount != 1:
        conn.rollback()
        raise AuthError("unauthenticated")

    _attempt_succeeded(conn, user_id)
    session_token = secrets.token_urlsafe(32)
    conn.execute(
        """
        INSERT INTO sessions (token_hash, user_id, created, last_seen, mfa_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (_token_hash(session_token), user_id, now, now, now),
    )
    conn.commit()
    return session_token


def reauth(conn: sqlite3.Connection, token: str, code: str, now: float) -> None:
    """Refresh a live session's MFA timestamp after a non-replayed TOTP."""
    subject = resolve_session(conn, token, now)
    if subject is None or subject.user_id is None:
        raise AuthError("unauthenticated")

    token_hash = _token_hash(token)
    _reserve_attempt(conn, subject.user_id, now)
    row = conn.execute(
        """
        SELECT users.totp_secret, users.totp_last_step
        FROM sessions JOIN users ON users.id = sessions.user_id
        WHERE sessions.token_hash = ? AND users.id = ?
        """,
        (token_hash, subject.user_id),
    ).fetchone()
    if row is None:
        raise AuthError("unauthenticated")
    step = _matched_totp_step(str(row[0]), code, now)
    if step is None or step <= int(row[1]):
        # Per-session limit as well: the owner's own successful logins reset the
        # account counter, but never this session's.
        conn.execute(
            "UPDATE sessions SET reauth_failures = reauth_failures + 1 WHERE token_hash = ?",
            (token_hash,),
        )
        conn.execute(
            "DELETE FROM sessions WHERE token_hash = ? AND reauth_failures >= ?",
            (token_hash, LOCKOUT_FAILURES),
        )
        _attempt_failed(conn, subject.user_id, now)
        raise AuthError("unauthenticated")

    cursor = conn.execute(
        """
        UPDATE users SET totp_last_step = ?
        WHERE id = ? AND totp_last_step < ?
        """,
        (step, subject.user_id, step),
    )
    if cursor.rowcount != 1:
        conn.rollback()
        raise AuthError("unauthenticated")
    _attempt_succeeded(conn, subject.user_id)
    conn.execute(
        "UPDATE sessions SET mfa_at = ? WHERE token_hash = ?",
        (now, token_hash),
    )
    conn.commit()


def resolve_session(
    conn: sqlite3.Connection,
    token: str | None,
    now: float,
) -> Subject | None:
    """Resolve a live session, enforcing idle and absolute expiry."""
    if token is None:
        return None
    token_hash = _token_hash(token)
    row = conn.execute(
        """
        SELECT users.id, users.kind, sessions.created,
               sessions.last_seen, sessions.mfa_at
        FROM sessions JOIN users ON users.id = sessions.user_id
        WHERE sessions.token_hash = ?
        """,
        (token_hash,),
    ).fetchone()
    if row is None:
        return None

    created = float(row[2])
    last_seen = float(row[3])
    if now - last_seen > IDLE_SECONDS or now - created > ABSOLUTE_SECONDS:
        conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        conn.commit()
        return None

    conn.execute(
        "UPDATE sessions SET last_seen = ? WHERE token_hash = ?",
        (now, token_hash),
    )
    conn.commit()
    kind = cast(SubjectKind, str(row[1]))
    mfa_at = None if row[4] is None else float(row[4])
    return Subject(kind=kind, user_id=int(row[0]), gateway_asset=None, mfa_at=mfa_at)


def logout(conn: sqlite3.Connection, token: str) -> None:
    """Delete a session identified by its raw bearer token."""
    conn.execute("DELETE FROM sessions WHERE token_hash = ?", (_token_hash(token),))
    conn.commit()

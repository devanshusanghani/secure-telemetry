"""Single-use account invites.

An invite lets a dealer or a current vehicle owner create a single-use code
for a named new account. The invitee chooses their own password and gets
their own TOTP; an invited account is always "individual" and has no data
access until it owns a vehicle or receives a grant. The dealer label matters
here only (it grants no data).
"""

from __future__ import annotations

import hashlib
import hmac
import math
import secrets
import sqlite3

from secure_telemetry import auth, ownership
from secure_telemetry.model import MFA_FRESH_SECONDS, Action, Subject

INVITE_SECONDS = 86400.0
MAX_PENDING = 5

_ANON = Subject("anonymous", None, None, None)


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _fresh(s: Subject, now: float) -> bool:
    if s.mfa_at is None:
        return False
    age = now - s.mfa_at
    return math.isfinite(age) and 0 <= age <= MFA_FRESH_SECONDS


def can_invite(conn: sqlite3.Connection, subject: Subject, now: float) -> bool:
    """A person may invite only if they are a dealer or currently own a vehicle."""
    if subject.user_id is None:
        return False
    row = conn.execute(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND org='dealer') "
        "OR EXISTS(SELECT 1 FROM assets WHERE owner_id=?)",
        (subject.user_id, subject.user_id),
    ).fetchone()
    return row is not None and bool(row[0])


def create_invite(
    conn: sqlite3.Connection, inviter: Subject, username: str, now: float
) -> tuple[str, float]:
    """Create a single-use invite code for a named new account.

    Returns the code and its expiry; only the code's hash is stored.
    """
    with ownership._immediate(conn):

        def refuse(reason: str) -> ownership.Denied:
            return ownership._refuse(conn, inviter, Action.INVITE, None, reason, now)

        if inviter.kind != "person" or inviter.user_id is None:
            raise refuse("not_person")
        if not _fresh(inviter, now):
            raise refuse("stale_mfa")
        if not can_invite(conn, inviter, now):
            raise refuse("not_allowed")
        if auth._USERNAME.fullmatch(username) is None:
            raise refuse("bad_request")
        # Reap expired, unused invites first so a name frees up after 24 h.
        conn.execute("DELETE FROM invites WHERE used IS NULL AND expires < ?", (now,))
        user_row = conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
        invite_row = conn.execute("SELECT 1 FROM invites WHERE username=?", (username,)).fetchone()
        if user_row is not None or invite_row is not None:
            raise refuse("conflict")
        row = conn.execute(
            "SELECT COUNT(*) FROM invites WHERE inviter_id=? AND used IS NULL AND expires >= ?",
            (inviter.user_id, now),
        ).fetchone()
        if (0 if row is None else int(row[0])) >= MAX_PENDING:
            raise refuse("too_many")
        code = secrets.token_urlsafe(16)
        expires = now + INVITE_SECONDS
        conn.execute(
            "INSERT INTO invites(username, org, code_hash, inviter_id, created, expires) "
            "VALUES (?, 'individual', ?, ?, ?, ?)",
            (username, _hash(code), inviter.user_id, now, expires),
        )
        ownership._audit(conn, inviter, Action.INVITE, None, True, "ok", now)
        return code, expires


def redeem_invite(
    conn: sqlite3.Connection, username: str, code: str, password: str, now: float
) -> str:
    """Redeem a single-use invite and return the new account's TOTP setup URI.

    The invitee picks their own password here; every failure looks identical
    so the code cannot be probed.
    """
    if len(password) < 12:
        raise ownership._refuse(conn, _ANON, Action.REDEEM_INVITE, None, "bad_request", now)
    with ownership._immediate(conn):

        def refuse() -> ownership.Denied:
            return ownership._refuse(
                conn, _ANON, Action.REDEEM_INVITE, None, "invalid_invite", now
            )

        row = conn.execute(
            "SELECT id, code_hash, expires, used FROM invites WHERE username=?", (username,)
        ).fetchone()
        if (
            row is None
            or row[3] is not None
            or now > float(row[2])
            or not hmac.compare_digest(str(row[1]), _hash(code))
        ):
            raise refuse()
        cur = conn.execute("UPDATE invites SET used=? WHERE id=? AND used IS NULL", (now, row[0]))
        if cur.rowcount != 1:
            raise refuse()
        try:
            # org is always 'individual', whatever the stored invite row says.
            user_id, uri = auth.create_user(
                conn, username, password, "individual", "person", commit=False
            )
        except ValueError:
            raise refuse() from None
        except Exception as exc:  # sqlcipher3 raises its own IntegrityError class
            if type(exc).__name__ != "IntegrityError":
                raise
            raise refuse() from None
        invitee = Subject("person", user_id, None, None)
        ownership._audit(
            conn, invitee, Action.REDEEM_INVITE, None, True, "ok", now, commit=False
        )
        return uri

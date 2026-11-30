"""Enrollment, scoped grants, atomic ownership transfer and the audit log.

Every public function asks pdp.decide() first, writes exactly one audit row
(allow or deny), and raises Denied(reason) on deny. The buyer for an accept is
always read from the stored pending offer, never taken from the request.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
from collections.abc import Collection, Iterator
from typing import Any

from secure_telemetry.model import (
    Action,
    AssetState,
    Decision,
    GrantView,
    Mode,
    OfferView,
    Subject,
)
from secure_telemetry.pdp import decide

ENROLL_CODE_SECONDS = 86_400.0
OFFER_SECONDS = 86_400.0


class Denied(Exception):
    """Raised when an ownership operation is refused; ``reason`` is a code."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _hash(code: str) -> str:
    return hashlib.sha256(code.encode()).hexdigest()


def _actor(conn: sqlite3.Connection, subject: Subject) -> str:
    if subject.kind == "gateway":
        return f"gateway:{subject.gateway_asset}"
    if subject.user_id is None:
        return "anonymous"
    row = conn.execute("SELECT username FROM users WHERE id=?", (subject.user_id,)).fetchone()
    return str(row[0]) if row else f"user:{subject.user_id}"


def _audit(
    conn: sqlite3.Connection,
    subject: Subject,
    action: Action,
    asset_id: str | None,
    allowed: bool,
    reason: str,
    now: float,
    *,
    commit: bool = True,
) -> None:
    conn.execute(
        "INSERT INTO audit(ts, actor, action, asset_id, outcome, reason) VALUES (?,?,?,?,?,?)",
        (
            now,
            _actor(conn, subject),
            action.value,
            asset_id,
            "allow" if allowed else "deny",
            reason,
        ),
    )
    if commit:
        conn.commit()


def record_audit(
    conn: sqlite3.Connection,
    subject: Subject,
    action: Action,
    asset_id: str | None,
    allowed: bool,
    reason: str,
    now: float,
) -> None:
    """Public audit hook for other services (ingest, API)."""
    _audit(conn, subject, action, asset_id, allowed, reason, now)


def _refuse(
    conn: sqlite3.Connection,
    subject: Subject,
    action: Action,
    asset_id: str | None,
    reason: str,
    now: float,
) -> Denied:
    conn.rollback()
    _audit(conn, subject, action, asset_id, False, reason, now)
    return Denied(reason)


def _asset(conn: sqlite3.Connection, asset_id: str) -> AssetState | None:
    row = conn.execute("SELECT id, owner_id, epoch FROM assets WHERE id=?", (asset_id,)).fetchone()
    return None if row is None else AssetState(str(row[0]), row[1], int(row[2]))


def _grants_for(conn: sqlite3.Connection, asset_id: str, user_id: int | None) -> list[GrantView]:
    if user_id is None:
        return []
    rows = conn.execute(
        "SELECT grantee_id, signals, modes, not_before, not_after, epoch FROM grants "
        "WHERE asset_id=? AND grantee_id=?",
        (asset_id, user_id),
    ).fetchall()
    return [
        GrantView(
            asset_id,
            int(r[0]),
            frozenset(json.loads(r[1])),
            frozenset(Mode(m) for m in json.loads(r[2])),
            float(r[3]),
            float(r[4]),
            int(r[5]),
        )
        for r in rows
    ]


def _user_id(conn: sqlite3.Connection, username: str) -> int | None:
    row = conn.execute(
        "SELECT id FROM users WHERE username=? AND kind='person'", (username,)
    ).fetchone()
    return None if row is None else int(row[0])


def _check(
    conn: sqlite3.Connection,
    subject: Subject,
    action: Action,
    asset: AssetState | None,
    now: float,
    offer: OfferView | None = None,
) -> Decision:
    grants = _grants_for(conn, asset.id, subject.user_id) if asset else []
    return decide(subject, action, asset, grants, now, offer=offer)


def load_decision_inputs(
    conn: sqlite3.Connection, asset_id: str, subject: Subject
) -> tuple[AssetState | None, list[GrantView]]:
    """Current asset state and the subject's own grants for that asset."""
    asset = _asset(conn, asset_id)
    return asset, (_grants_for(conn, asset_id, subject.user_id) if asset else [])


def epoch_at(conn: sqlite3.Connection, asset_id: str, ts: float) -> int | None:
    """Ownership epoch in force at time ``ts`` (None before enrollment)."""
    row = conn.execute(
        "SELECT max(epoch) FROM epochs WHERE asset_id=? AND started_at<=?", (asset_id, ts)
    ).fetchone()
    return None if row is None or row[0] is None else int(row[0])


def register_asset(conn: sqlite3.Connection, admin: Subject, asset_id: str, now: float) -> str:
    """Admin registers an asset (or re-issues a code for an unowned one).

    Returns a one-time enrollment code; only its hash is stored. An admin can
    never touch an asset that already has an owner (Kia lesson).
    """
    existing = _asset(conn, asset_id)
    d = decide(admin, Action.ADMIN, existing, [], now)
    if not d.allow:
        raise _refuse(conn, admin, Action.ADMIN, asset_id, d.reason, now)
    code = secrets.token_urlsafe(16)  # 128 bits
    conn.execute(
        "INSERT INTO assets(id, owner_id, epoch, enroll_code_hash, enroll_expires) "
        "VALUES (?, NULL, 0, ?, ?) ON CONFLICT(id) DO UPDATE SET "
        "enroll_code_hash=excluded.enroll_code_hash, enroll_expires=excluded.enroll_expires",
        (asset_id, _hash(code), now + ENROLL_CODE_SECONDS),
    )
    _audit(conn, admin, Action.ADMIN, asset_id, True, "registered", now)
    return code


def enroll(
    conn: sqlite3.Connection, subject: Subject, asset_id: str, code: str, now: float
) -> None:
    asset = _asset(conn, asset_id)
    d = _check(conn, subject, Action.ENROLL, asset, now)
    if not d.allow:
        raise _refuse(conn, subject, Action.ENROLL, asset_id, d.reason, now)
    row = conn.execute(
        "SELECT enroll_code_hash, enroll_expires FROM assets WHERE id=?", (asset_id,)
    ).fetchone()
    if (
        row is None
        or row[0] is None
        or row[1] is None
        or now > float(row[1])
        or not hmac.compare_digest(str(row[0]), _hash(code))
    ):
        raise _refuse(conn, subject, Action.ENROLL, asset_id, "bad_code", now)
    cur = conn.execute(
        "UPDATE assets SET owner_id=?, epoch=1, enroll_code_hash=NULL, enroll_expires=NULL "
        "WHERE id=? AND owner_id IS NULL",
        (subject.user_id, asset_id),
    )
    if cur.rowcount != 1:
        raise _refuse(conn, subject, Action.ENROLL, asset_id, "already_enrolled", now)
    conn.execute("INSERT INTO epochs(asset_id, epoch, started_at) VALUES (?,1,?)", (asset_id, now))
    _audit(conn, subject, Action.ENROLL, asset_id, True, "ok", now)



@contextlib.contextmanager
def _immediate(conn: sqlite3.Connection) -> Iterator[None]:
    """Decide and write under one write lock (BEGIN IMMEDIATE).

    Without it, a concurrent accept can change the owner between this
    function's check and its write (cancel/offer/grant racing accept).
    A Denied raised inside has already committed its audit row.
    """
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        yield
        conn.commit()
    except Denied:
        conn.commit()
        raise
    except BaseException:
        conn.rollback()
        raise


def create_grant(
    conn: sqlite3.Connection,
    owner: Subject,
    asset_id: str,
    grantee_username: str,
    signals: Collection[str],
    modes: Collection[Mode],
    not_after: float,
    now: float,
) -> int:
    """Owner grants a scoped, time-boxed read. Signal names are validated by the caller."""
    with _immediate(conn):
        asset = _asset(conn, asset_id)
        d = _check(conn, owner, Action.GRANT, asset, now)
        if not d.allow or asset is None:
            raise _refuse(conn, owner, Action.GRANT, asset_id, d.reason, now)
        grantee = _user_id(conn, grantee_username)
        bad = grantee is None or grantee == owner.user_id
        if bad or not signals or not modes or not_after <= now:
            raise _refuse(conn, owner, Action.GRANT, asset_id, "bad_request", now)
        cur = conn.execute(
            "INSERT INTO grants(asset_id, grantee_id, signals, modes, not_before, not_after, "
            "epoch, created_by) VALUES (?,?,?,?,?,?,?,?)",
            (
                asset_id,
                grantee,
                json.dumps(sorted(signals)),
                json.dumps(sorted(m.value for m in modes)),
                now,
                not_after,
                asset.epoch,
                owner.user_id,
            ),
        )
        _audit(conn, owner, Action.GRANT, asset_id, True, "ok", now)
        return int(cur.lastrowid or 0)


def revoke_grant(conn: sqlite3.Connection, owner: Subject, grant_id: int, now: float) -> None:
    with _immediate(conn):
        row = conn.execute("SELECT asset_id FROM grants WHERE id=?", (grant_id,)).fetchone()
        asset = _asset(conn, str(row[0])) if row else None
        d = _check(conn, owner, Action.REVOKE, asset, now)
        if not d.allow or asset is None:
            raise _refuse(conn, owner, Action.REVOKE, asset.id if asset else None, d.reason, now)
        conn.execute("DELETE FROM grants WHERE id=?", (grant_id,))
        _audit(conn, owner, Action.REVOKE, asset.id, True, "ok", now)


def offer_transfer(
    conn: sqlite3.Connection, owner: Subject, asset_id: str, buyer_username: str, now: float
) -> int:
    with _immediate(conn):
        asset = _asset(conn, asset_id)
        d = _check(conn, owner, Action.OFFER, asset, now)
        if not d.allow or asset is None:
            raise _refuse(conn, owner, Action.OFFER, asset_id, d.reason, now)
        buyer = _user_id(conn, buyer_username)
        if buyer is None or buyer == owner.user_id:
            raise _refuse(conn, owner, Action.OFFER, asset_id, "bad_request", now)
        conn.execute(
            "UPDATE transfers SET status='expired' "
            "WHERE asset_id=? AND status='pending' AND expires<?",
            (asset_id, now),
        )
        try:
            cur = conn.execute(
                "INSERT INTO transfers(asset_id, from_id, to_id, epoch, status, expires) "
                "VALUES (?,?,?,?, 'pending', ?)",
                (asset_id, owner.user_id, buyer, asset.epoch, now + OFFER_SECONDS),
            )
        except sqlite3.IntegrityError:
            raise _refuse(conn, owner, Action.OFFER, asset_id, "conflict", now) from None
        except Exception as exc:  # sqlcipher3 raises its own IntegrityError class
            if type(exc).__name__ != "IntegrityError":
                raise
            raise _refuse(conn, owner, Action.OFFER, asset_id, "conflict", now) from None
        _audit(conn, owner, Action.OFFER, asset_id, True, "ok", now)
        return int(cur.lastrowid or 0)


def _transfer(conn: sqlite3.Connection, transfer_id: int) -> tuple[Any, ...] | None:
    row = conn.execute(
        "SELECT asset_id, from_id, to_id, epoch, status, expires FROM transfers WHERE id=?",
        (transfer_id,),
    ).fetchone()
    return None if row is None else tuple(row)


def cancel_transfer(conn: sqlite3.Connection, owner: Subject, transfer_id: int, now: float) -> None:
    with _immediate(conn):
        t = _transfer(conn, transfer_id)
        asset = _asset(conn, str(t[0])) if t else None
        d = _check(conn, owner, Action.CANCEL, asset, now)
        if not d.allow or asset is None or t is None:
            raise _refuse(conn, owner, Action.CANCEL, asset.id if asset else None, d.reason, now)
        if t[4] != "pending":
            raise _refuse(conn, owner, Action.CANCEL, asset.id, "conflict", now)
        cur = conn.execute(
            "UPDATE transfers SET status='cancelled' WHERE id=? AND status='pending'",
            (transfer_id,),
        )
        if cur.rowcount != 1:
            raise _refuse(conn, owner, Action.CANCEL, asset.id, "conflict", now)
        _audit(conn, owner, Action.CANCEL, asset.id, True, "ok", now)


def _clear_grants(conn: sqlite3.Connection, asset_id: str) -> None:
    conn.execute("DELETE FROM grants WHERE asset_id=?", (asset_id,))


def accept_transfer(conn: sqlite3.Connection, buyer: Subject, transfer_id: int, now: float) -> None:
    """Named buyer accepts: owner, epoch, grants and offer change in one transaction."""
    conn.commit()
    conn.execute("BEGIN IMMEDIATE")
    try:
        t = _transfer(conn, transfer_id)
        asset = _asset(conn, str(t[0])) if t else None
        if t is None or asset is None:
            raise _refuse(conn, buyer, Action.ACCEPT, None, "not_named_buyer", now)
        stored = OfferView(str(t[0]), int(t[1]), int(t[2]), int(t[3]), float(t[5]), str(t[4]))
        d = _check(conn, buyer, Action.ACCEPT, asset, now, offer=stored)
        if not d.allow:
            raise _refuse(conn, buyer, Action.ACCEPT, asset.id, d.reason, now)
        new_epoch = asset.epoch + 1
        conn.execute(
            "UPDATE assets SET owner_id=?, epoch=? WHERE id=?", (buyer.user_id, new_epoch, asset.id)
        )
        conn.execute(
            "INSERT INTO epochs(asset_id, epoch, started_at) VALUES (?,?,?)",
            (asset.id, new_epoch, now),
        )
        _clear_grants(conn, asset.id)
        conn.execute("UPDATE transfers SET status='accepted' WHERE id=?", (transfer_id,))
        # The audit row is part of the same transaction (_audit commits it all).
        _audit(conn, buyer, Action.ACCEPT, asset.id, True, "ok", now)
    except Denied:
        raise
    except BaseException:
        conn.rollback()
        raise


AUDIT_VIEW_LIMIT = 1000


def audit_for(
    conn: sqlite3.Connection,
    owner: Subject,
    asset_id: str,
    now: float,
    limit: int = AUDIT_VIEW_LIMIT,
) -> list[dict[str, Any]]:
    """The newest ``limit`` audit events of the current ownership epoch, oldest first.

    Events from before the current epoch began (a previous owner's history,
    their grantees and readers) are not shown to the new owner.
    """
    asset = _asset(conn, asset_id)
    d = _check(conn, owner, Action.READ_AUDIT, asset, now)
    if not d.allow or asset is None:
        raise _refuse(conn, owner, Action.READ_AUDIT, asset_id, d.reason, now)
    _audit(conn, owner, Action.READ_AUDIT, asset_id, True, "ok", now)
    rows = conn.execute(
        "SELECT ts, actor, action, outcome, reason FROM audit "
        "WHERE asset_id=? AND ts >= COALESCE("
        "  (SELECT started_at FROM epochs WHERE asset_id=? AND epoch=?), 0) "
        "ORDER BY id DESC LIMIT ?",
        (asset_id, asset_id, asset.epoch, max(1, int(limit))),
    ).fetchall()
    rows.reverse()
    return [dict(zip(("ts", "actor", "action", "outcome", "reason"), r, strict=True)) for r in rows]

"""Read-only role views.

Account roles come from the account (kind/org label, which grants no data);
vehicle roles are relationships computed from ownership, pending offers and
grants in the CURRENT epoch; nothing here grants access.
"""

from __future__ import annotations

import json
import sqlite3
from typing import Any

from secure_telemetry import invites, ownership
from secure_telemetry.model import Action, Subject

ACCOUNT_LABEL = {
    "dealer": "Dealer",
    "service": "Service provider",
    "manufacturer": "Manufacturer",
    "individual": "Individual",
}


def describe(conn: sqlite3.Connection, subject: Subject, now: float) -> dict[str, Any]:
    """One subject's account role, current vehicle roles and outstanding invites."""
    row = conn.execute(
        "SELECT username, org, kind FROM users WHERE id=?", (subject.user_id,)
    ).fetchone()
    if row is None:
        raise ownership.Denied("unauthenticated")
    vehicles: list[dict[str, Any]] = []
    for r in conn.execute(
        "SELECT id, epoch FROM assets WHERE owner_id=? ORDER BY id", (subject.user_id,)
    ).fetchall():
        vehicles.append({"asset_id": r[0], "role": "Vehicle owner", "epoch": int(r[1])})
    for r in conn.execute(
        "SELECT t.id, t.asset_id, u.username, t.expires FROM transfers t "
        "JOIN assets a ON a.id=t.asset_id "
        "JOIN users u ON u.id=t.from_id "
        "WHERE t.to_id=? AND t.status='pending' AND t.expires>=? "
        "AND t.epoch=a.epoch AND a.owner_id=t.from_id ORDER BY t.id",
        (subject.user_id, now),
    ).fetchall():
        vehicles.append(
            {
                "asset_id": r[1],
                "role": "Prospective owner",
                "transfer_id": int(r[0]),
                "from": r[2],
                "expires": r[3],
            }
        )
    for r in conn.execute(
        "SELECT g.asset_id, g.signals, g.modes, g.not_after FROM grants g "
        "JOIN assets a ON a.id=g.asset_id "
        "WHERE g.grantee_id=? AND g.epoch=a.epoch AND g.not_before<=? "
        "AND g.not_after>? ORDER BY g.id",
        (subject.user_id, now, now),
    ).fetchall():
        vehicles.append(
            {
                "asset_id": r[0],
                "role": "Grantee",
                "signals": json.loads(r[1]),
                "modes": json.loads(r[2]),
                "not_after": r[3],
            }
        )
    invite_list = [
        {
            "username": r[0],
            "expires": r[1],
            "status": "used" if r[2] is not None else ("expired" if r[1] < now else "pending"),
        }
        for r in conn.execute(
            "SELECT username, expires, used FROM invites WHERE inviter_id=? "
            "ORDER BY created, id",
            (subject.user_id,),
        ).fetchall()
    ]
    return {
        "username": row[0],
        "org": row[1],
        "kind": row[2],
        "account_role": "Administrator" if row[2] == "admin" else ACCOUNT_LABEL[row[1]],
        "can_invite": invites.can_invite(conn, subject, now),
        "vehicles": vehicles,
        "invites": invite_list,
    }


def asset_access(
    conn: sqlite3.Connection, owner: Subject, asset_id: str, now: float
) -> dict[str, Any]:
    """Who currently has access to one asset; only its owner may read this view."""
    asset = ownership._asset(conn, asset_id)
    d = ownership._check(conn, owner, Action.READ_AUDIT, asset, now)
    if not d.allow or asset is None:
        raise ownership._refuse(conn, owner, Action.READ_AUDIT, asset_id, d.reason, now)
    owner_row = conn.execute(
        "SELECT username FROM users WHERE id=?", (asset.owner_id,)
    ).fetchone()
    grants = [
        {
            "id": int(r[0]),
            "grantee": r[1],
            "signals": json.loads(r[2]),
            "modes": json.loads(r[3]),
            "not_after": r[4],
        }
        for r in conn.execute(
            "SELECT g.id, u.username, g.signals, g.modes, g.not_after FROM grants g "
            "JOIN users u ON u.id=g.grantee_id "
            "WHERE g.asset_id=? AND g.epoch=? AND g.not_before<=? AND g.not_after>? "
            "ORDER BY g.id",
            (asset_id, asset.epoch, now, now),
        ).fetchall()
    ]
    pending_row = conn.execute(
        "SELECT t.id, u.username, t.expires FROM transfers t "
        "JOIN users u ON u.id=t.to_id "
        "WHERE t.asset_id=? AND t.status='pending' AND t.expires>=? AND t.epoch=?",
        (asset_id, now, asset.epoch),
    ).fetchone()
    pending = (
        None
        if pending_row is None
        else {
            "transfer_id": int(pending_row[0]),
            "buyer": pending_row[1],
            "expires": pending_row[2],
        }
    )
    ownership.record_audit(conn, owner, Action.READ_AUDIT, asset_id, True, "access", now)
    return {
        "asset_id": asset.id,
        "epoch": asset.epoch,
        "owner": None if owner_row is None else str(owner_row[0]),
        "grants": grants,
        "pending_transfer": pending,
    }

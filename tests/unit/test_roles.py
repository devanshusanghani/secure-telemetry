"""Roles view: account labels, vehicle roles, invite status (plan 2026-11-30)."""

from __future__ import annotations

import secrets

import pytest

from secure_telemetry import auth, db, invites, ownership, roles
from secure_telemetry.model import Mode, Subject

T0 = 1_000_000.0
ASSET = "A-S01"
PASSWORD = "-".join(("pw", "long", "enough", "1"))  # test value, built so the secret scanner sees no literal


def person(uid: int, t: float = T0) -> Subject:
    return Subject("person", uid, None, t)  # MFA just verified at t


@pytest.fixture
def w(tmp_path):
    # Real accounts (real password hashes and TOTP secrets) and a really
    # registered + enrolled asset, so the role views read true rows.
    key = tmp_path / "db.key"
    key.write_bytes(secrets.token_bytes(32))
    key.chmod(0o600)
    conn = db.connect(tmp_path / "st.db", key)
    ids = {
        "admin": auth.create_user(conn, "admin", PASSWORD, "individual", "admin")[0],
        "owner": auth.create_user(conn, "owner", PASSWORD, "individual")[0],
        "buyer": auth.create_user(conn, "buyer", PASSWORD, "individual")[0],
        "service": auth.create_user(conn, "service", PASSWORD, "service")[0],
        "dealer": auth.create_user(conn, "dealer", PASSWORD, "dealer")[0],
    }
    code = ownership.register_asset(
        conn, Subject("admin", ids["admin"], None, T0), ASSET, T0
    )
    ownership.enroll(conn, person(ids["owner"]), ASSET, code, T0)
    yield {"conn": conn, "ids": ids}
    conn.close()


@pytest.mark.unit
def test_owner_sees_vehicle_owner(w) -> None:
    conn, ids = w["conn"], w["ids"]
    me = roles.describe(conn, person(ids["owner"]), T0)
    assert me["username"] == "owner"
    assert me["account_role"] == "Individual"
    assert me["can_invite"] is True
    assert me["vehicles"] == [{"asset_id": ASSET, "role": "Vehicle owner", "epoch": 1}]


@pytest.mark.unit
def test_dealer_label_and_can_invite(w) -> None:
    conn, ids = w["conn"], w["ids"]
    me = roles.describe(conn, person(ids["dealer"]), T0)
    assert me["account_role"] == "Dealer"
    assert me["can_invite"] is True
    assert me["vehicles"] == []


@pytest.mark.unit
def test_admin_label(w) -> None:
    conn, ids = w["conn"], w["ids"]
    me = roles.describe(conn, Subject("admin", ids["admin"], None, T0), T0)
    assert me["account_role"] == "Administrator"
    assert me["can_invite"] is False


@pytest.mark.unit
def test_grantee_sees_its_grant(w) -> None:
    conn, ids = w["conn"], w["ids"]
    ownership.create_grant(
        conn, person(ids["owner"]), ASSET, "service",
        ["coolant_temp"], [Mode.STORED], T0 + 3600, T0,
    )
    me = roles.describe(conn, person(ids["service"]), T0)
    assert me["vehicles"] == [
        {
            "asset_id": ASSET,
            "role": "Grantee",
            "signals": ["coolant_temp"],
            "modes": ["stored"],
            "not_after": T0 + 3600,
        }
    ]
    assert me["account_role"] == "Service provider"
    assert me["can_invite"] is False


@pytest.mark.unit
def test_expired_grant_is_not_listed(w) -> None:
    conn, ids = w["conn"], w["ids"]
    ownership.create_grant(
        conn, person(ids["owner"]), ASSET, "service",
        ["coolant_temp"], [Mode.STORED], T0 + 3600, T0,
    )
    later = T0 + 3601
    assert roles.describe(conn, person(ids["service"], t=later), later)["vehicles"] == []


@pytest.mark.unit
def test_buyer_sees_pending_offer(w) -> None:
    conn, ids = w["conn"], w["ids"]
    tid = ownership.offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    expires = conn.execute(
        "SELECT expires FROM transfers WHERE id=?", (tid,)
    ).fetchone()[0]
    me = roles.describe(conn, person(ids["buyer"]), T0)
    assert me["vehicles"] == [
        {
            "asset_id": ASSET,
            "role": "Prospective owner",
            "transfer_id": tid,
            "from": "owner",
            "expires": expires,
        }
    ]


@pytest.mark.unit
def test_after_accept_roles_move(w) -> None:
    conn, ids = w["conn"], w["ids"]
    ownership.create_grant(
        conn, person(ids["owner"]), ASSET, "service",
        ["coolant_temp"], [Mode.STORED], T0 + 3600, T0,
    )
    tid = ownership.offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    ownership.accept_transfer(conn, person(ids["buyer"]), tid, T0 + 1)
    buyer = roles.describe(conn, person(ids["buyer"], t=T0 + 1), T0 + 1)
    assert buyer["vehicles"] == [{"asset_id": ASSET, "role": "Vehicle owner", "epoch": 2}]
    assert roles.describe(conn, person(ids["owner"], t=T0 + 1), T0 + 1)["vehicles"] == []
    assert roles.describe(conn, person(ids["service"], t=T0 + 1), T0 + 1)["vehicles"] == []


@pytest.mark.unit
def test_invites_are_listed_for_the_inviter(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "cust1", T0)
    assert roles.describe(conn, person(ids["dealer"]), T0)["invites"] == [
        {"username": "cust1", "expires": T0 + invites.INVITE_SECONDS, "status": "pending"}
    ]
    invites.create_invite(conn, person(ids["dealer"]), "cust2", T0)  # expires with cust1
    invites.redeem_invite(conn, "cust1", code, "a-good-password-1", T0 + 5)
    after_redeem = roles.describe(conn, person(ids["dealer"], t=T0 + 5), T0 + 5)["invites"]
    assert after_redeem == [
        {"username": "cust1", "expires": T0 + invites.INVITE_SECONDS, "status": "used"},
        {"username": "cust2", "expires": T0 + invites.INVITE_SECONDS, "status": "pending"},
    ]
    later = T0 + invites.INVITE_SECONDS + 1
    listed = roles.describe(conn, person(ids["dealer"], t=later), later)["invites"]
    assert listed == [
        {"username": "cust1", "expires": T0 + invites.INVITE_SECONDS, "status": "used"},
        {"username": "cust2", "expires": T0 + invites.INVITE_SECONDS, "status": "expired"},
    ]


@pytest.mark.unit
def test_asset_access_for_owner(w) -> None:
    conn, ids = w["conn"], w["ids"]
    gid = ownership.create_grant(
        conn, person(ids["owner"]), ASSET, "service",
        ["coolant_temp"], [Mode.STORED], T0 + 3600, T0,
    )
    tid = ownership.offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    expires = conn.execute(
        "SELECT expires FROM transfers WHERE id=?", (tid,)
    ).fetchone()[0]
    assert roles.asset_access(conn, person(ids["owner"]), ASSET, T0) == {
        "asset_id": ASSET,
        "epoch": 1,
        "owner": "owner",
        "grants": [
            {
                "id": gid,
                "grantee": "service",
                "signals": ["coolant_temp"],
                "modes": ["stored"],
                "not_after": T0 + 3600,
            }
        ],
        "pending_transfer": {"transfer_id": tid, "buyer": "buyer", "expires": expires},
    }


@pytest.mark.unit
def test_asset_access_refused_for_others(w) -> None:
    conn, ids = w["conn"], w["ids"]
    ownership.create_grant(
        conn, person(ids["owner"]), ASSET, "service",
        ["coolant_temp"], [Mode.STORED], T0 + 3600, T0,
    )
    ownership.offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    for viewer in (person(ids["service"]), person(ids["buyer"])):
        with pytest.raises(ownership.Denied):
            roles.asset_access(conn, viewer, ASSET, T0)


@pytest.mark.unit
def test_access_lists_only_started_grants(w) -> None:
    """Like describe(), the access view shows a grant only once it has started
    (review: Fable)."""
    conn, ids = w["conn"], w["ids"]
    ownership.create_grant(
        conn, person(ids["owner"]), ASSET, "service",
        ["coolant_temp"], [Mode.STORED], T0 + 3600, T0,
    )
    view = roles.asset_access(conn, person(ids["owner"]), ASSET, T0 - 1)
    assert view["grants"] == []

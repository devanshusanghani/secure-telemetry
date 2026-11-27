"""Ownership lifecycle: enrollment, grants, transfer, audit (spec §5.5)."""

from __future__ import annotations

import secrets

import pytest

from secure_telemetry import db
from secure_telemetry.model import Mode, Subject
from secure_telemetry.ownership import (
    Denied,
    accept_transfer,
    audit_for,
    cancel_transfer,
    create_grant,
    enroll,
    epoch_at,
    load_decision_inputs,
    offer_transfer,
    register_asset,
    revoke_grant,
)

T0 = 1_000_000.0
ASSET = "A-ENG-45"


def _add_user(conn, name: str, org: str = "individual", kind: str = "person") -> int:
    cur = conn.execute(
        "INSERT INTO users(username, org, kind, pw_hash, totp_secret) VALUES (?,?,?,?,?)",
        (name, org, kind, "x", "x"),
    )
    conn.commit()
    return int(cur.lastrowid)


def person(uid: int, now: float = T0) -> Subject:
    return Subject("person", uid, None, now)  # MFA just verified


@pytest.fixture
def world(tmp_path):
    key = tmp_path / "db.key"
    key.write_bytes(secrets.token_bytes(32))
    key.chmod(0o600)
    conn = db.connect(tmp_path / "st.db", key)
    ids = {n: _add_user(conn, n, org) for n, org in [
        ("owner", "individual"), ("service", "service"), ("maker", "manufacturer"),
        ("dealer", "dealer"), ("buyer", "individual")]}
    ids["admin"] = _add_user(conn, "admin", kind="admin")
    admin = Subject("admin", ids["admin"], None, T0)
    code = register_asset(conn, admin, ASSET, T0)
    yield conn, ids, admin, code, tmp_path, key
    conn.close()


def _enrolled(world):
    conn, ids, admin, code, *_ = world
    enroll(conn, person(ids["owner"]), ASSET, code, T0)
    return conn, ids


def _audit(conn):
    return conn.execute("SELECT actor, action, outcome, reason FROM audit ORDER BY id").fetchall()


@pytest.mark.unit
def test_enroll_code_single_use(world) -> None:
    conn, ids, _, code, *_ = world
    enroll(conn, person(ids["owner"]), ASSET, code, T0)
    with pytest.raises(Denied):
        enroll(conn, person(ids["dealer"]), ASSET, code, T0 + 1)
    state, _ = load_decision_inputs(conn, ASSET, person(ids["owner"]))
    assert state is not None and state.owner_id == ids["owner"] and state.epoch == 1


@pytest.mark.unit
def test_enroll_code_expired(world) -> None:
    conn, ids, _, code, *_ = world
    with pytest.raises(Denied) as err:
        enroll(conn, person(ids["owner"], T0 + 86_401), ASSET, code, T0 + 86_401)
    assert err.value.reason == "bad_code"


@pytest.mark.unit
def test_enroll_wrong_code(world) -> None:
    conn, ids, *_ = world
    with pytest.raises(Denied) as err:
        enroll(conn, person(ids["owner"]), ASSET, "not-the-code", T0)
    assert err.value.reason == "bad_code"


@pytest.mark.unit
def test_admin_cannot_enroll_or_reenroll_owned_asset(world) -> None:
    conn, ids, admin, code, *_ = world
    with pytest.raises(Denied):
        enroll(conn, admin, ASSET, code, T0)
    enroll(conn, person(ids["owner"]), ASSET, code, T0)
    with pytest.raises(Denied):
        register_asset(conn, admin, ASSET, T0 + 5)  # cannot re-issue a code for an owned asset


@pytest.mark.unit
def test_grant_then_revoke(world) -> None:
    conn, ids = _enrolled(world)
    gid = create_grant(conn, person(ids["owner"]), ASSET, "service",
                       {"engine_speed"}, {Mode.STORED}, T0 + 3600, T0)
    _, grants = load_decision_inputs(conn, ASSET, person(ids["service"]))
    assert [g.signals for g in grants] == [frozenset({"engine_speed"})]
    revoke_grant(conn, person(ids["owner"]), gid, T0 + 1)
    _, grants = load_decision_inputs(conn, ASSET, person(ids["service"]))
    assert grants == []


@pytest.mark.unit
def test_grantee_cannot_grant_onwards(world) -> None:
    conn, ids = _enrolled(world)
    create_grant(conn, person(ids["owner"]), ASSET, "service", {"engine_speed"}, {Mode.STORED}, T0 + 60, T0)
    with pytest.raises(Denied):
        create_grant(conn, person(ids["service"]), ASSET, "dealer", {"engine_speed"}, {Mode.STORED}, T0 + 60, T0)


@pytest.mark.unit
def test_offer_requires_owner_and_fresh_mfa(world) -> None:
    conn, ids = _enrolled(world)
    with pytest.raises(Denied) as err:
        offer_transfer(conn, Subject("person", ids["owner"], None, T0 - 301), ASSET, "buyer", T0)
    assert err.value.reason == "stale_mfa"
    with pytest.raises(Denied) as err:
        offer_transfer(conn, person(ids["dealer"]), ASSET, "dealer", T0)
    assert err.value.reason == "no_grant"


@pytest.mark.unit
def test_second_pending_offer_conflict(world) -> None:
    conn, ids = _enrolled(world)
    offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    with pytest.raises(Denied) as err:
        offer_transfer(conn, person(ids["owner"]), ASSET, "dealer", T0 + 1)
    assert err.value.reason == "conflict"


@pytest.mark.unit
def test_accept_by_wrong_user_denied(world) -> None:
    conn, ids = _enrolled(world)
    tid = offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    with pytest.raises(Denied) as err:
        accept_transfer(conn, person(ids["dealer"]), tid, T0 + 1)
    assert err.value.reason == "not_named_buyer"


@pytest.mark.unit
def test_accept_after_cancel_denied(world) -> None:
    conn, ids = _enrolled(world)
    tid = offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    cancel_transfer(conn, person(ids["owner"]), tid, T0 + 1)
    with pytest.raises(Denied):
        accept_transfer(conn, person(ids["buyer"], T0 + 2), tid, T0 + 2)


@pytest.mark.unit
def test_accept_expired_denied(world) -> None:
    conn, ids = _enrolled(world)
    tid = offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    late = T0 + 86_401
    with pytest.raises(Denied):
        accept_transfer(conn, person(ids["buyer"], late), tid, late)


@pytest.mark.unit
def test_accept_atomic(world) -> None:
    conn, ids = _enrolled(world)
    create_grant(conn, person(ids["owner"]), ASSET, "service", {"engine_speed"}, {Mode.STORED}, T0 + 3600, T0)
    tid = offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0 + 10)
    accept_transfer(conn, person(ids["buyer"], T0 + 20), tid, T0 + 20)
    state, _ = load_decision_inputs(conn, ASSET, person(ids["buyer"]))
    assert state is not None and state.owner_id == ids["buyer"] and state.epoch == 2
    assert conn.execute("SELECT count(*) FROM grants WHERE asset_id=?", (ASSET,)).fetchone()[0] == 0
    # Data captured before the cutover belongs to epoch 1, after it to epoch 2.
    assert epoch_at(conn, ASSET, T0 + 19) == 1
    assert epoch_at(conn, ASSET, T0 + 20) == 2
    assert epoch_at(conn, ASSET, T0 - 1) is None
    # The previous owner can no longer manage the asset.
    with pytest.raises(Denied):
        create_grant(conn, person(ids["owner"], T0 + 30), ASSET, "dealer", {"engine_speed"},
                     {Mode.STORED}, T0 + 60, T0 + 30)


@pytest.mark.unit
def test_every_attempt_audited(world) -> None:
    conn, ids = _enrolled(world)
    with pytest.raises(Denied):
        offer_transfer(conn, person(ids["dealer"]), ASSET, "dealer", T0)
    rows = _audit(conn)
    assert ("owner", "enroll", "allow", "ok") in [tuple(r) for r in rows]
    assert ("dealer", "offer", "deny", "no_grant") in [tuple(r) for r in rows]


@pytest.mark.unit
def test_owner_reads_audit_others_cannot(world) -> None:
    conn, ids = _enrolled(world)
    events = audit_for(conn, person(ids["owner"]), ASSET, T0 + 1)
    assert any(e["action"] == "enroll" for e in events)
    with pytest.raises(Denied):
        audit_for(conn, person(ids["dealer"]), ASSET, T0 + 1)


@pytest.mark.unit
def test_buyer_does_not_see_previous_owners_audit(world) -> None:
    """After a sale the audit view starts at the new epoch: the seller's history stays private."""
    conn, ids = _enrolled(world)
    create_grant(conn, person(ids["owner"]), ASSET, "service", {"engine_speed"}, {Mode.STORED},
                 T0 + 3600, T0)
    with pytest.raises(Denied):
        offer_transfer(conn, person(ids["dealer"]), ASSET, "dealer", T0 + 1)
    tid = offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0 + 2)
    accept_transfer(conn, person(ids["buyer"], T0 + 3), tid, T0 + 3)
    events = audit_for(conn, person(ids["buyer"], T0 + 4), ASSET, T0 + 4)
    assert {e["actor"] for e in events} == {"buyer"}
    assert [e["action"] for e in events][:1] == ["accept"]


@pytest.mark.unit
def test_audit_view_is_capped_to_newest(world) -> None:
    conn, ids = _enrolled(world)
    for i in range(5):
        with pytest.raises(Denied):
            offer_transfer(conn, person(ids["dealer"]), ASSET, "dealer", T0 + 1 + i)
    events = audit_for(conn, person(ids["owner"], T0 + 10), ASSET, T0 + 10, limit=3)
    assert len(events) == 3
    assert events == sorted(events, key=lambda e: e["ts"])
    assert events[-1]["action"] == "read_audit"  # the newest row is this read itself


@pytest.mark.unit
def test_accept_is_audited_in_the_same_transaction(world, monkeypatch) -> None:
    """If the audit insert fails, the transfer must not have happened."""
    conn, ids = _enrolled(world)
    tid = offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    import secure_telemetry.ownership as own

    real = own._audit

    def failing(conn_, subject, action, *a, **k):  # type: ignore[no-untyped-def]
        if action.value == "accept":
            raise RuntimeError("audit write failed")
        return real(conn_, subject, action, *a, **k)

    monkeypatch.setattr(own, "_audit", failing)
    with pytest.raises(RuntimeError):
        accept_transfer(conn, person(ids["buyer"], T0 + 5), tid, T0 + 5)
    state, _ = load_decision_inputs(conn, ASSET, person(ids["owner"]))
    assert state is not None and state.owner_id == ids["owner"] and state.epoch == 1

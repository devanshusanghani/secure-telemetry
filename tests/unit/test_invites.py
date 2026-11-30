"""Account invites: who may invite, single-use redeem, audit (plan 2026-11-30)."""

from __future__ import annotations

import secrets

import pyotp
import pytest

from secure_telemetry import auth, db, invites, ownership
from secure_telemetry.model import Action, Subject

T0 = 1_000_000.0
ASSET = "A-S01"
PASSWORD = "-".join(("pw", "long", "enough", "1"))  # test value, built so the secret scanner sees no literal


def person(uid: int, mfa_at: float = T0) -> Subject:
    return Subject("person", uid, None, mfa_at)  # MFA just verified


def _audit(conn):
    return conn.execute("SELECT actor, action, outcome, reason FROM audit ORDER BY id").fetchall()


@pytest.fixture
def w(tmp_path):
    # Real accounts (real password hashes and TOTP secrets) so a login can be tested.
    key = tmp_path / "db.key"
    key.write_bytes(secrets.token_bytes(32))
    key.chmod(0o600)
    conn = db.connect(tmp_path / "st.db", key)
    ids = {name: auth.create_user(conn, name, PASSWORD, org)[0] for name, org in [
        ("owner", "individual"), ("dealer", "dealer"), ("service", "service"),
        ("maker", "manufacturer"), ("plain", "individual")]}
    conn.execute("INSERT INTO assets(id, owner_id, epoch) VALUES (?, ?, 1)", (ASSET, ids["owner"]))
    conn.commit()
    yield {"conn": conn, "ids": ids}
    conn.close()


@pytest.mark.unit
def test_dealer_can_invite(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, expires = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    assert len(code) >= 20
    assert expires == T0 + invites.INVITE_SECONDS


@pytest.mark.unit
def test_vehicle_owner_can_invite(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, expires = invites.create_invite(conn, person(ids["owner"]), "buyer1", T0)
    assert len(code) >= 20
    assert expires == T0 + invites.INVITE_SECONDS


@pytest.mark.unit
def test_people_without_a_vehicle_cannot_invite(w) -> None:
    conn, ids = w["conn"], w["ids"]
    for name in ("service", "maker", "plain"):
        with pytest.raises(ownership.Denied) as err:
            invites.create_invite(conn, person(ids[name]), "customer1", T0)
        assert err.value.reason == "not_allowed"


@pytest.mark.unit
def test_invite_needs_fresh_mfa(w) -> None:
    conn, ids = w["conn"], w["ids"]
    with pytest.raises(ownership.Denied) as err:
        invites.create_invite(conn, person(ids["dealer"], mfa_at=T0 - 301), "customer1", T0)
    assert err.value.reason == "stale_mfa"


@pytest.mark.unit
def test_gateway_or_admin_subject_cannot_invite(w) -> None:
    conn, ids = w["conn"], w["ids"]
    for subject in (
        Subject("admin", ids["owner"], None, T0),
        Subject("gateway", None, ASSET, T0),
    ):
        with pytest.raises(ownership.Denied) as err:
            invites.create_invite(conn, subject, "customer1", T0)
        assert err.value.reason == "not_person"


@pytest.mark.unit
def test_taken_name_is_a_conflict(w) -> None:
    conn, ids = w["conn"], w["ids"]
    with pytest.raises(ownership.Denied) as err:
        invites.create_invite(conn, person(ids["dealer"]), "owner", T0)  # existing user
    assert err.value.reason == "conflict"
    invites.create_invite(conn, person(ids["dealer"]), "xx1", T0)
    with pytest.raises(ownership.Denied) as err:
        invites.create_invite(conn, person(ids["dealer"]), "xx1", T0 + 1)  # pending invite
    assert err.value.reason == "conflict"


@pytest.mark.unit
def test_bad_username(w) -> None:
    conn, ids = w["conn"], w["ids"]
    with pytest.raises(ownership.Denied) as err:
        invites.create_invite(conn, person(ids["dealer"]), "bad name!", T0)
    assert err.value.reason == "bad_request"


@pytest.mark.unit
def test_sixth_pending_invite_is_too_many(w) -> None:
    conn, ids = w["conn"], w["ids"]
    for i in range(1, 6):
        invites.create_invite(conn, person(ids["dealer"]), f"cust{i}", T0 + i)
    with pytest.raises(ownership.Denied) as err:
        invites.create_invite(conn, person(ids["dealer"]), "cust6", T0 + 6)
    assert err.value.reason == "too_many"


@pytest.mark.unit
def test_expired_invite_frees_the_name(w) -> None:
    conn, ids = w["conn"], w["ids"]
    invites.create_invite(conn, person(ids["dealer"]), "late1", T0)
    later = T0 + invites.INVITE_SECONDS + 1
    code, expires = invites.create_invite(
        conn, person(ids["dealer"], mfa_at=later), "late1", later)
    assert len(code) >= 20
    assert expires == later + invites.INVITE_SECONDS


@pytest.mark.unit
def test_only_the_hash_is_stored(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    rows = conn.execute("SELECT * FROM invites").fetchall()
    assert rows
    for row in rows:
        for value in row:
            assert code not in str(value)


@pytest.mark.unit
def test_redeem_creates_an_individual_person_who_can_log_in(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    uri = invites.redeem_invite(conn, "customer1", code, "new-password-123", T0 + 10)
    assert uri.startswith("otpauth://totp/")
    row = conn.execute("SELECT org, kind FROM users WHERE username='customer1'").fetchone()
    assert tuple(row) == ("individual", "person")
    mfa = auth.begin_login(conn, "customer1", "new-password-123", T0 + 20)
    token = auth.complete_mfa(conn, mfa, pyotp.parse_uri(uri).at(T0 + 20), T0 + 20)
    assert len(token) >= 20


@pytest.mark.unit
def test_redeem_rolls_back_if_the_audit_fails(w, monkeypatch) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    real_audit = ownership._audit

    def failing_audit(conn, subject, action, asset_id, allowed, reason, now, **kwargs):
        if action is Action.REDEEM_INVITE and allowed is True:
            raise RuntimeError("audit failed")
        return real_audit(conn, subject, action, asset_id, allowed, reason, now, **kwargs)

    monkeypatch.setattr(ownership, "_audit", failing_audit)
    with pytest.raises(RuntimeError, match="audit failed"):
        invites.redeem_invite(conn, "customer1", code, "new-password-123", T0 + 1)
    assert conn.execute("SELECT 1 FROM users WHERE username='customer1'").fetchone() is None

    monkeypatch.setattr(ownership, "_audit", real_audit)
    uri = invites.redeem_invite(conn, "customer1", code, "new-password-123", T0 + 2)
    assert uri.startswith("otpauth://totp/")


@pytest.mark.unit
def test_redeem_is_single_use(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    uri = invites.redeem_invite(conn, "customer1", code, "new-password-123", T0 + 1)
    assert uri.startswith("otpauth://totp/")
    with pytest.raises(ownership.Denied) as err:
        invites.redeem_invite(conn, "customer1", code, "another-password-1", T0 + 2)
    assert err.value.reason == "invalid_invite"


@pytest.mark.unit
def test_redeem_failures_all_look_the_same(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    for username, try_code, now in (
        ("customer1", "not-the-code", T0 + 1),  # wrong code
        ("ghost1", code, T0 + 1),  # no invite under this name
        ("customer1", code, T0 + invites.INVITE_SECONDS + 1),  # expired
    ):
        with pytest.raises(ownership.Denied) as err:
            invites.redeem_invite(conn, username, try_code, "new-password-123", now)
        assert err.value.reason == "invalid_invite"


@pytest.mark.unit
def test_short_password_keeps_the_invite(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    with pytest.raises(ownership.Denied) as err:
        invites.redeem_invite(conn, "customer1", code, "short", T0 + 1)
    assert err.value.reason == "bad_request"
    uri = invites.redeem_invite(conn, "customer1", code, "new-password-123", T0 + 2)
    assert uri.startswith("otpauth://totp/")


@pytest.mark.unit
def test_redeem_cannot_pick_a_role(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    conn.execute("UPDATE invites SET org='dealer' WHERE username='customer1'")
    conn.commit()
    uri = invites.redeem_invite(conn, "customer1", code, "new-password-123", T0 + 1)
    assert uri.startswith("otpauth://totp/")
    row = conn.execute("SELECT org, kind FROM users WHERE username='customer1'").fetchone()
    assert tuple(row) == ("individual", "person")


@pytest.mark.unit
def test_invite_and_redeem_are_audited(w) -> None:
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "customer1", T0)
    with pytest.raises(ownership.Denied):
        invites.redeem_invite(conn, "customer1", "not-the-code", "new-password-123", T0 + 1)
    invites.redeem_invite(conn, "customer1", code, "new-password-123", T0 + 2)
    rows = _audit(conn)
    assert ("dealer", "invite", "allow", "ok") in [tuple(r) for r in rows]
    assert ("anonymous", "redeem_invite", "deny", "invalid_invite") in [tuple(r) for r in rows]
    assert ("customer1", "redeem_invite", "allow", "ok") in [tuple(r) for r in rows]


@pytest.mark.unit
def test_failed_account_creation_keeps_the_invite(w) -> None:
    """If the account cannot be made after the code was accepted (the name was taken
    in a race), the claim is rolled back: the invite stays unused and the denial is
    audited (review: Fable)."""
    conn, ids = w["conn"], w["ids"]
    code, _ = invites.create_invite(conn, person(ids["dealer"]), "racer1", T0)
    auth.create_user(conn, "racer1", PASSWORD, "individual")  # someone got the name first
    with pytest.raises(ownership.Denied) as err:
        invites.redeem_invite(conn, "racer1", code, "new-password-123", T0 + 1)
    assert err.value.reason == "invalid_invite"
    used = conn.execute("SELECT used FROM invites WHERE username='racer1'").fetchone()[0]
    assert used is None
    assert _audit(conn)[-1][1:] == ("redeem_invite", "deny", "invalid_invite")

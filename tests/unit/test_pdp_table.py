"""Decision table for the policy decision point (spec §5.3-5.5).

Each row names one stakeholder situation. Organisation labels (dealer,
manufacturer, service) are deliberately absent from the inputs: the Kia lesson
is that a label must never grant anything, so a "dealer" here is just a person
with no grant.
"""

from __future__ import annotations

import pytest

from secure_telemetry.model import Action, AssetState, Decision, GrantView, Mode, Subject
from secure_telemetry.pdp import decide

NOW = 1_000_000.0
OWNER, SERVICE, MANUF, DEALER, BUYER = 1, 2, 3, 4, 5
ASSET = AssetState(id="A-ENG-45", owner_id=OWNER, epoch=2)
UNOWNED = AssetState(id="A-NEW", owner_id=None, epoch=0)


def person(uid: int | None, mfa_age: float | None = 10.0) -> Subject:
    return Subject(
        kind="person",
        user_id=uid,
        gateway_asset=None,
        mfa_at=None if mfa_age is None else NOW - mfa_age,
    )


ADMIN = Subject(kind="admin", user_id=99, gateway_asset=None, mfa_at=NOW)
GATEWAY = Subject(kind="gateway", user_id=None, gateway_asset="A-ENG-45", mfa_at=None)
ANON = Subject(kind="anonymous", user_id=None, gateway_asset=None, mfa_at=None)


def grant(
    who: int = SERVICE,
    signals: tuple[str, ...] = ("S1", "S2", "S3"),
    modes: tuple[Mode, ...] = (Mode.STORED,),
    epoch: int = 2,
    not_before: float = NOW - 100,
    not_after: float = NOW + 100,
) -> GrantView:
    return GrantView(who, frozenset(signals), frozenset(modes), not_before, not_after, epoch)


ROWS = [
    # --- reads -----------------------------------------------------------
    pytest.param(person(OWNER), Action.READ_STORED, ASSET, [], "S1", None, True, "ok", id="owner_reads_s1"),
    pytest.param(person(OWNER), Action.READ_LIVE, ASSET, [], "S4", None, True, "ok", id="owner_reads_live"),
    pytest.param(person(DEALER), Action.READ_STORED, ASSET, [], "S1", None, False, "no_grant", id="dealer_no_grant_denied"),
    pytest.param(person(MANUF), Action.READ_STORED, ASSET, [], "S2", None, False, "no_grant", id="manufacturer_no_grant_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant()], "S2", None, True, "ok", id="service_grant_reads_s2"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant()], "S4", None, False, "no_grant", id="service_grant_reads_s4_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [], "S1", None, False, "no_grant", id="grant_other_asset_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant(epoch=1)], "S1", None, False, "no_grant", id="grant_old_epoch_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant(not_after=NOW - 1)], "S1", None, False, "no_grant", id="grant_expired_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant(not_before=NOW + 1)], "S1", None, False, "no_grant", id="grant_not_yet_valid_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant(not_after=NOW)], "S1", None, True, "ok", id="grant_boundary_not_after_inclusive_ok"),
    pytest.param(person(SERVICE), Action.READ_LIVE, ASSET, [grant()], "S1", None, False, "no_grant", id="live_read_with_stored_only_grant_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant(modes=(Mode.LIVE,))], "S1", None, False, "no_grant", id="stored_read_with_live_only_grant_denied"),
    pytest.param(person(SERVICE), Action.READ_LIVE, ASSET, [grant(modes=(Mode.LIVE,))], "S1", None, True, "ok", id="live_read_with_live_grant_ok"),
    pytest.param(person(DEALER), Action.READ_STORED, ASSET, [grant()], "S1", None, False, "no_grant", id="someone_elses_grant_denied"),
    pytest.param(person(SERVICE), Action.READ_STORED, ASSET, [grant()], None, None, False, "no_grant", id="non_owner_read_signal_none_denied"),
    pytest.param(person(SERVICE, mfa_age=None), Action.READ_STORED, ASSET, [grant()], "S1", None, True, "ok", id="read_does_not_need_fresh_mfa"),
    # --- owner management --------------------------------------------------
    pytest.param(person(OWNER), Action.GRANT, ASSET, [], None, None, True, "ok", id="owner_grant_ok"),
    pytest.param(person(SERVICE), Action.GRANT, ASSET, [grant()], None, None, False, "no_grant", id="grantee_grant_denied"),
    pytest.param(person(OWNER), Action.REVOKE, ASSET, [], None, None, True, "ok", id="owner_revoke_ok"),
    pytest.param(person(DEALER), Action.REVOKE, ASSET, [], None, None, False, "no_grant", id="non_owner_revoke_denied"),
    pytest.param(person(OWNER), Action.CANCEL, ASSET, [], None, None, True, "ok", id="owner_cancel_ok"),
    pytest.param(person(OWNER), Action.READ_AUDIT, ASSET, [], None, None, True, "ok", id="owner_read_audit_ok"),
    pytest.param(person(SERVICE), Action.READ_AUDIT, ASSET, [grant()], None, None, False, "no_grant", id="non_owner_read_audit_denied"),
    pytest.param(person(OWNER), Action.OFFER, ASSET, [], None, None, True, "ok", id="owner_offer_fresh_mfa_ok"),
    pytest.param(person(OWNER, mfa_age=300.0), Action.OFFER, ASSET, [], None, None, True, "ok", id="owner_offer_mfa_exactly_300s_ok"),
    pytest.param(person(OWNER, mfa_age=301.0), Action.OFFER, ASSET, [], None, None, False, "stale_mfa", id="owner_offer_stale_mfa_301s_denied"),
    pytest.param(person(OWNER, mfa_age=None), Action.OFFER, ASSET, [], None, None, False, "stale_mfa", id="owner_offer_no_mfa_denied"),
    pytest.param(person(SERVICE), Action.OFFER, ASSET, [grant()], None, None, False, "no_grant", id="non_owner_offer_denied"),
    pytest.param(person(DEALER), Action.OFFER, ASSET, [], None, None, False, "no_grant", id="dealer_offer_denied"),
    pytest.param(person(OWNER, mfa_age=301.0), Action.GRANT, ASSET, [], None, None, False, "stale_mfa", id="owner_grant_stale_mfa_denied"),
    # --- transfer acceptance ----------------------------------------------
    pytest.param(person(BUYER), Action.ACCEPT, ASSET, [], None, BUYER, True, "ok", id="named_buyer_accept_ok"),
    pytest.param(person(DEALER), Action.ACCEPT, ASSET, [], None, BUYER, False, "not_named_buyer", id="other_user_accept_denied"),
    pytest.param(person(OWNER), Action.ACCEPT, ASSET, [], None, OWNER, False, "not_named_buyer", id="owner_accept_own_offer_denied"),
    pytest.param(person(BUYER), Action.ACCEPT, ASSET, [], None, None, False, "not_named_buyer", id="accept_without_offer_denied"),
    pytest.param(person(BUYER, mfa_age=301.0), Action.ACCEPT, ASSET, [], None, BUYER, False, "stale_mfa", id="accept_stale_mfa_denied"),
    pytest.param(person(BUYER), Action.ACCEPT, UNOWNED, [], None, BUYER, False, "not_named_buyer", id="accept_on_unowned_denied"),
    # --- enrollment --------------------------------------------------------
    pytest.param(person(OWNER), Action.ENROLL, UNOWNED, [], None, None, True, "ok", id="enroll_unowned_ok"),
    pytest.param(person(DEALER), Action.ENROLL, ASSET, [], None, None, False, "already_enrolled", id="enroll_owned_denied"),
    pytest.param(person(OWNER, mfa_age=None), Action.ENROLL, UNOWNED, [], None, None, False, "stale_mfa", id="enroll_without_mfa_denied"),
    pytest.param(ADMIN, Action.ENROLL, UNOWNED, [], None, None, False, "forbidden_action", id="admin_enroll_denied"),
    # --- principal-type gates ---------------------------------------------
    pytest.param(ADMIN, Action.READ_STORED, ASSET, [], "S1", None, False, "forbidden_action", id="admin_read_denied"),
    pytest.param(ADMIN, Action.OFFER, ASSET, [], None, None, False, "forbidden_action", id="admin_offer_denied"),
    pytest.param(ADMIN, Action.ADMIN, None, [], None, None, True, "ok", id="admin_admin_ok"),
    pytest.param(person(OWNER), Action.ADMIN, None, [], None, None, False, "forbidden_action", id="person_admin_denied"),
    pytest.param(GATEWAY, Action.READ_STORED, ASSET, [], "S1", None, False, "forbidden_action", id="gateway_read_denied"),
    pytest.param(GATEWAY, Action.INGEST, ASSET, [], None, None, True, "ok", id="gateway_ingest_own_asset_ok"),
    pytest.param(GATEWAY, Action.INGEST, AssetState("A-BRK-51", OWNER, 1), [], None, None, False, "wrong_asset", id="gateway_ingest_other_asset_denied"),
    pytest.param(person(OWNER), Action.INGEST, ASSET, [], None, None, False, "forbidden_action", id="person_ingest_denied"),
    pytest.param(ANON, Action.READ_STORED, ASSET, [], "S1", None, False, "unauthenticated", id="anonymous_read_denied"),
    pytest.param(person(None), Action.READ_STORED, ASSET, [], "S1", None, False, "unauthenticated", id="person_without_user_id_denied"),
    pytest.param(person(OWNER), Action.READ_STORED, None, [], "S1", None, False, "no_asset", id="asset_none_denied"),
]


@pytest.mark.unit
@pytest.mark.parametrize(
    ("subject", "action", "asset", "grants", "signal", "transfer_to", "allow", "reason"), ROWS
)
def test_decision_table(subject, action, asset, grants, signal, transfer_to, allow, reason) -> None:
    decision = decide(subject, action, asset, grants, NOW, signal=signal, transfer_to=transfer_to)
    assert decision == Decision(allow, reason)


class _ExplodingGrants:
    def __iter__(self):
        raise RuntimeError("storage failure")


@pytest.mark.unit
def test_exception_inside_decide_is_indeterminate() -> None:
    decision = decide(person(SERVICE), Action.READ_STORED, ASSET, _ExplodingGrants(), NOW, signal="S1")  # type: ignore[arg-type]
    assert decision == Decision(False, "indeterminate")

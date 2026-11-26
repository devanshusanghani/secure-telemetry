"""Exhaustive decision-table tests for the policy decision point (Task 4).

One parametrized test, ``test_decision_table``, walks every rule of spec
§5.4 in the order the implementation plan fixes:

1. authentication (``anonymous``; ``person``/``admin`` without a user id),
2. principal-type gate (``admin`` -> ADMIN only, ``gateway`` -> INGEST only,
   ``person`` -> everything but INGEST/ADMIN),
3. asset required for everything except ADMIN,
4. INGEST bound to the gateway's own asset,
5. fresh MFA (<= 300 s) for the sensitive set, checked *before* ownership,
6. ENROLL only on an unowned asset,
7. ACCEPT only by the named buyer, who is not the current owner,
8. GRANT/REVOKE/OFFER/CANCEL/READ_AUDIT only by the current owner,
9. READ_STORED/READ_LIVE by the owner, or by a grant covering signal and
   mode at the asset's current epoch and inside its time window.

Organisation labels (dealer, manufacturer, service) are *not* inputs to
``decide`` — the rows named ``dealer_*`` / ``manufacturer_*`` model users
whose DB ``org`` label is dealer/manufacturer and assert the label alone
grants nothing.
"""

from __future__ import annotations

from typing import Iterator, Sequence

import pytest

from secure_telemetry.model import Action, AssetState, GrantView, Mode, Subject

# Row clock.  Every MFA timestamp below is expressed relative to this.
NOW = 1000.0
MFA_FRESH = NOW - 60.0  # 60 s ago  -> fresh
MFA_300 = NOW - 300.0  # exactly on the boundary -> fresh
MFA_301 = NOW - 301.0  # one second too old -> stale
NO_MFA = None

# Cast: 1 = owner of A-ENG-45, 2 = grantee / buyer, 3 = dealer- or
# manufacturer-labelled account (no rights of its own), 9 = provisioning admin.
OWNER = Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=None)
BOB = Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=None)
CAROL = Subject(kind="person", user_id=3, gateway_asset=None, mfa_at=MFA_FRESH)
ADMIN = Subject(kind="admin", user_id=9, gateway_asset=None, mfa_at=None)
ADMIN_NO_ID = Subject(kind="admin", user_id=None, gateway_asset=None, mfa_at=None)
ANONYMOUS = Subject(kind="anonymous", user_id=None, gateway_asset=None, mfa_at=None)
GATEWAY_A = Subject(kind="gateway", user_id=None, gateway_asset="A-ENG-45", mfa_at=None)
GATEWAY_B = Subject(kind="gateway", user_id=None, gateway_asset="A-DET-46", mfa_at=None)

ASSET_A = AssetState(id="A-ENG-45", owner_id=1, epoch=1)
ASSET_B = AssetState(id="A-DET-46", owner_id=1, epoch=3)
UNOWNED = AssetState(id="A-BRK-51", owner_id=None, epoch=0)


def _grant(
    grantee: int = 2,
    signals: frozenset[str] = frozenset({"S1", "S2", "S3"}),
    modes: frozenset[Mode] = frozenset({Mode.STORED}),
    not_before: float = 900.0,
    not_after: float = 1100.0,
    epoch: int = 1,
) -> GrantView:
    """A grant for asset A-ENG-45, tweakable per row."""
    return GrantView(
        grantee_id=grantee,
        signals=signals,
        modes=modes,
        not_before=not_before,
        not_after=not_after,
        epoch=epoch,
    )


G_SERVICE = _grant()  # the default service-grantee grant: S1-S3, stored
G_S2_LIVE = _grant(signals=frozenset({"S2"}), modes=frozenset({Mode.LIVE}))

# (subject, action, asset, grants, signal, transfer_to, allow, reason)
ROWS: list[tuple] = [
    # --- rule 9: reads -----------------------------------------------------
    pytest.param(
        OWNER, Action.READ_STORED, ASSET_A, [], "S1", None, True, "ok", id="owner_reads_s1"
    ),
    pytest.param(
        OWNER, Action.READ_LIVE, ASSET_A, [], "S5", None, True, "ok", id="owner_reads_live"
    ),
    pytest.param(
        OWNER, Action.READ_STORED, ASSET_A, [], None, None, True, "ok", id="owner_read_signal_none_ok"
    ),
    # Org labels grant nothing: a dealer- or manufacturer-labelled user is an
    # ordinary person to decide(), so with no grant the read is denied.
    pytest.param(
        CAROL, Action.READ_STORED, ASSET_A, [], "S1", None, False, "no_grant",
        id="dealer_no_grant_denied",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [], "S2", None, False, "no_grant",
        id="manufacturer_no_grant_denied",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [G_SERVICE], "S2", None, True, "ok",
        id="service_grant_reads_s2",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [G_SERVICE], "S4", None, False, "no_grant",
        id="service_grant_reads_s4_denied",
    ),
    pytest.param(
        BOB, Action.READ_LIVE, ASSET_A, [G_SERVICE], "S2", None, False, "no_grant",
        id="live_read_with_stored_only_grant_denied",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [G_S2_LIVE], "S2", None, False, "no_grant",
        id="stored_read_with_live_only_grant_denied",
    ),
    pytest.param(
        BOB, Action.READ_LIVE, ASSET_A, [G_S2_LIVE], "S2", None, True, "ok",
        id="grantee_live_read_ok",
    ),
    # A grant for asset A is simply not passed when deciding asset B.
    pytest.param(
        BOB, Action.READ_STORED, ASSET_B, [], "S2", None, False, "no_grant",
        id="grant_other_asset_denied",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [_grant(epoch=1)], "S1", None, False, "no_grant",
        id="grant_old_epoch_denied",
    ) if False else None,  # placeholder replaced below (see OLD_EPOCH row)
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [_grant(not_after=999.0)], "S1", None, False, "no_grant",
        id="grant_expired_denied",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [_grant(not_before=1001.0)], "S1", None, False,
        "no_grant", id="grant_not_yet_valid_denied",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [_grant(not_after=NOW)], "S1", None, True, "ok",
        id="grant_boundary_not_after_inclusive_ok",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [_grant(not_before=NOW)], "S1", None, True, "ok",
        id="grant_boundary_not_before_inclusive_ok",
    ),
    pytest.param(
        BOB, Action.READ_STORED, ASSET_A, [G_SERVICE], None, None, False, "no_grant",
        id="non_owner_read_signal_none_denied",
    ),
    pytest.param(
        OWNER, Action.READ_STORED, UNOWNED, [], "S1", None, False, "no_grant",
        id="owner_reads_unowned_asset_denied",
    ),
    pytest.param(
        CAROL, Action.READ_LIVE, ASSET_A, [], "S1", None, False, "no_grant",
        id="dealer_live_read_denied",
    ),
    # --- rule 5 + 8: OFFER needs ownership and fresh MFA -------------------
    pytest.param(
        OWNER, Action.OFFER, ASSET_A, [], None, 2, True, "ok", id="owner_offer_fresh_mfa_ok"
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_301),
        Action.OFFER, ASSET_A, [], None, 2, False, "stale_mfa",
        id="owner_offer_stale_mfa_301s_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_300),
        Action.OFFER, ASSET_A, [], None, 2, True, "ok",
        id="owner_offer_mfa_exactly_300s_ok",
    ),
    pytest.param(
        OWNER, Action.OFFER, ASSET_A, [], None, 2, False, "stale_mfa",
        id="owner_offer_no_mfa_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.OFFER, ASSET_A, [], None, 3, False, "no_grant", id="non_owner_offer_denied",
    ),
    pytest.param(
        CAROL, Action.OFFER, ASSET_A, [], None, 3, False, "no_grant", id="dealer_offer_denied",
    ),
    # --- rule 5 + 7: ACCEPT needs the named buyer --------------------------
    pytest.param(
        Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.ACCEPT, ASSET_A, [], None, 2, True, "ok", id="named_buyer_accept_ok",
    ),
    pytest.param(
        Subject(kind="person", user_id=3, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.ACCEPT, ASSET_A, [], None, 2, False, "not_named_buyer",
        id="other_user_accept_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.ACCEPT, ASSET_A, [], None, 1, False, "not_named_buyer",
        id="owner_accept_own_offer_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=MFA_301),
        Action.ACCEPT, ASSET_A, [], None, 2, False, "stale_mfa", id="accept_stale_mfa_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.ACCEPT, UNOWNED, [], None, 2, False, "not_named_buyer",
        id="accept_unowned_asset_denied",
    ),
    # --- rule 5 + 6: ENROLL only on an unowned asset -----------------------
    pytest.param(
        Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.ENROLL, UNOWNED, [], None, None, True, "ok", id="enroll_unowned_ok",
    ),
    pytest.param(
        Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.ENROLL, ASSET_A, [], None, None, False, "already_enrolled",
        id="enroll_owned_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=3, gateway_asset=None, mfa_at=MFA_301),
        Action.ENROLL, UNOWNED, [], None, None, False, "stale_mfa",
        id="enroll_stale_mfa_denied",
    ),
    # --- rule 2: principal-type gate ---------------------------------------
    pytest.param(
        ADMIN, Action.ENROLL, UNOWNED, [], None, None, False, "forbidden_action",
        id="admin_enroll_denied",
    ),
    pytest.param(
        ADMIN, Action.READ_STORED, ASSET_A, [], "S1", None, False, "forbidden_action",
        id="admin_read_denied",
    ),
    pytest.param(
        ADMIN, Action.INGEST, ASSET_A, [], None, None, False, "forbidden_action",
        id="admin_ingest_denied",
    ),
    pytest.param(
        ADMIN, Action.ADMIN, None, [], None, None, True, "ok", id="admin_admin_ok",
    ),
    pytest.param(
        ADMIN, Action.ADMIN, ASSET_A, [], None, None, True, "ok", id="admin_admin_with_asset_ok",
    ),
    pytest.param(
        GATEWAY_A, Action.READ_STORED, ASSET_A, [], "S1", None, False, "forbidden_action",
        id="gateway_read_denied",
    ),
    pytest.param(
        GATEWAY_A, Action.ADMIN, ASSET_A, [], None, None, False, "forbidden_action",
        id="gateway_admin_denied",
    ),
    pytest.param(
        GATEWAY_A, Action.INGEST, ASSET_A, [], None, None, True, "ok",
        id="gateway_ingest_own_asset_ok",
    ),
    pytest.param(
        GATEWAY_A, Action.INGEST, ASSET_B, [], None, None, False, "wrong_asset",
        id="gateway_ingest_other_asset_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.INGEST, ASSET_A, [], None, None, False, "forbidden_action",
        id="person_ingest_denied",
    ),
    # --- rule 1: authentication --------------------------------------------
    pytest.param(
        ANONYMOUS, Action.READ_STORED, ASSET_A, [], "S1", None, False, "unauthenticated",
        id="anonymous_read_denied",
    ),
    pytest.param(
        ANONYMOUS, Action.ADMIN, None, [], None, None, False, "unauthenticated",
        id="anonymous_admin_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=None, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.READ_STORED, ASSET_A, [], "S1", None, False, "unauthenticated",
        id="person_without_user_id_denied",
    ),
    pytest.param(
        ADMIN_NO_ID, Action.ADMIN, None, [], None, None, False, "unauthenticated",
        id="admin_without_user_id_denied",
    ),
    # --- rule 3: asset required ---------------------------------------------
    pytest.param(
        OWNER, Action.READ_STORED, None, [], "S1", None, False, "no_asset",
        id="asset_none_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.GRANT, None, [], None, None, False, "no_asset", id="grant_asset_none_denied",
    ),
    # --- rule 8: owner-only management actions ------------------------------
    pytest.param(
        BOB, Action.READ_AUDIT, ASSET_A, [G_SERVICE], None, None, False, "no_grant",
        id="non_owner_read_audit_denied",
    ),
    pytest.param(
        OWNER, Action.READ_AUDIT, ASSET_A, [], None, None, True, "ok", id="owner_read_audit_ok",
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.GRANT, ASSET_A, [], None, None, True, "ok", id="owner_grant_ok",
    ),
    pytest.param(
        Subject(kind="person", user_id=2, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.GRANT, ASSET_A, [G_SERVICE], None, None, False, "no_grant",
        id="grantee_grant_denied",
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.REVOKE, ASSET_A, [], None, None, True, "ok", id="owner_revoke_ok",
    ),
    pytest.param(
        Subject(kind="person", user_id=1, gateway_asset=None, mfa_at=MFA_FRESH),
        Action.CANCEL, ASSET_A, [], None, None, True, "ok", id="owner_cancel_ok",
    ),
    pytest.param(
        BOB, Action.REVOKE, ASSET_A, [G_SERVICE], None, None, False, "no_grant",
        id="non_owner_revoke_denied",
    ),
]
# The old-epoch row needs the asset's epoch bumped, which _grant() cannot
# express alone; assemble it here to keep the tuple readable.
ROWS[
    [i for i, r in enumerate(ROWS) if r is None][0]
] = pytest.param(  # type: ignore[index, call-overload]
    BOB,
    Action.READ_STORED,
    AssetState(id="A-ENG-45", owner_id=1, epoch=2),
    [_grant(epoch=1)],
    "S1",
    None,
    False,
    "no_grant",
    id="grant_old_epoch_denied",
)
ROWS = [r for r in ROWS if r is not None]


class _ExplodingGrants(Sequence[GrantView]):
    """A grants sequence whose iteration raises, like a broken DB load."""

    def __iter__(self) -> Iterator[GrantView]:
        raise RuntimeError("simulated decision-input failure")


@pytest.mark.unit
@pytest.mark.parametrize(
    ("subject", "action", "asset", "grants", "signal", "transfer_to", "allow", "reason"),
    ROWS,
)
def test_decision_table(
    subject: Subject,
    action: Action,
    asset: AssetState | None,
    grants: Sequence[GrantView],
    signal: str | None,
    transfer_to: int | None,
    allow: bool,
    reason: str,
) -> None:
    """Every named row decides to exactly (allow, reason)."""
    from secure_telemetry.pdp import decide

    decision = decide(subject, action, asset, grants, NOW, signal=signal, transfer_to=transfer_to)
    assert (decision.allow, decision.reason) == (allow, reason)


@pytest.mark.unit
def test_exception_inside_decide_is_indeterminate() -> None:
    """Any exception while deciding fails closed with reason 'indeterminate'."""
    from secure_telemetry.pdp import decide

    decision = decide(BOB, Action.READ_STORED, ASSET_A, _ExplodingGrants(), NOW, signal="S1")
    assert decision.allow is False
    assert decision.reason == "indeterminate"

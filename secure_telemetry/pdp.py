"""Policy decision point: the one function every route and ingest call asks.

Rules follow spec §5.4. Authentication is a precondition, never a grant: a
valid session only gets past rule 1, and every later rule checks ownership,
grants and the current ownership epoch. Any unexpected error denies.
"""

from __future__ import annotations

import math
from collections.abc import Sequence

from secure_telemetry.model import (
    MFA_FRESH_SECONDS,
    SENSITIVE_ACTIONS,
    Action,
    AssetState,
    Decision,
    GrantView,
    Mode,
    OfferView,
    Subject,
)

_ALLOWED_BY_KIND: dict[str, frozenset[Action]] = {
    "admin": frozenset({Action.ADMIN}),
    "gateway": frozenset({Action.INGEST}),
    # invites are decided in invites.py, never by decide()
    "person": frozenset(Action)
    - {Action.INGEST, Action.ADMIN, Action.INVITE, Action.REDEEM_INVITE},
}
_OWNER_ONLY = frozenset(
    {Action.GRANT, Action.REVOKE, Action.OFFER, Action.CANCEL, Action.READ_AUDIT}
)
_READ_MODE = {Action.READ_STORED: Mode.STORED, Action.READ_LIVE: Mode.LIVE}


def _deny(reason: str) -> Decision:
    return Decision(False, reason)


def _mfa_fresh(subject: Subject, now: float) -> bool:
    """MFA verified within the window; future, NaN or missing times fail."""
    if subject.mfa_at is None:
        return False
    age = now - subject.mfa_at
    return math.isfinite(age) and 0.0 <= age <= MFA_FRESH_SECONDS


def _offer_names(subject: Subject, asset: AssetState, offer: OfferView | None, now: float) -> bool:
    """The stored offer is live, for this asset and epoch, from its owner, to this subject."""
    return (
        offer is not None
        and offer.status == "pending"
        and offer.asset_id == asset.id
        and offer.epoch == asset.epoch
        and asset.owner_id is not None
        and offer.from_id == asset.owner_id
        and now <= offer.expires
        and subject.user_id is not None
        and offer.to_id == subject.user_id
        and subject.user_id != asset.owner_id
    )


def _decide(
    subject: Subject,
    action: Action,
    asset: AssetState | None,
    grants: Sequence[GrantView],
    now: float,
    signal: str | None,
    offer: OfferView | None,
) -> Decision:
    # Humans count as authenticated only after completing MFA (spec §5.7).
    if subject.kind == "anonymous" or (
        subject.kind in ("person", "admin")
        and (subject.user_id is None or subject.mfa_at is None)
    ):
        return _deny("unauthenticated")
    if action not in _ALLOWED_BY_KIND.get(subject.kind, frozenset()):
        return _deny("forbidden_action")
    if action is Action.ADMIN:
        if not _mfa_fresh(subject, now):
            return _deny("stale_mfa")
        if asset is not None and asset.owner_id is not None:
            return _deny("already_enrolled")  # admins never touch an owned asset
        return Decision(True, "ok")
    if asset is None:
        return _deny("no_asset")
    if action is Action.INGEST:
        return Decision(True, "ok") if subject.gateway_asset == asset.id else _deny("wrong_asset")

    # Freshness is checked before ownership on purpose: a stale session learns
    # nothing about who owns the asset (spec §5.4, amended).
    if action in SENSITIVE_ACTIONS and not _mfa_fresh(subject, now):
        return _deny("stale_mfa")

    is_owner = asset.owner_id is not None and subject.user_id == asset.owner_id
    if action is Action.ENROLL:
        return Decision(True, "ok") if asset.owner_id is None else _deny("already_enrolled")
    if action is Action.ACCEPT:
        return Decision(True, "ok") if _offer_names(subject, asset, offer, now) else _deny(
            "not_named_buyer"
        )
    if action in _OWNER_ONLY:
        return Decision(True, "ok") if is_owner else _deny("no_grant")

    mode = _READ_MODE[action]
    if is_owner:
        return Decision(True, "ok")
    if not signal:
        return _deny("no_grant")
    for grant in grants:
        if (
            grant.asset_id == asset.id
            and grant.grantee_id == subject.user_id
            and grant.epoch == asset.epoch
            and grant.not_before <= now <= grant.not_after
            and signal in grant.signals
            and mode in grant.modes
        ):
            return Decision(True, "ok")
    return _deny("no_grant")


def decide(
    subject: Subject,
    action: Action,
    asset: AssetState | None,
    grants: Sequence[GrantView],
    now: float,
    signal: str | None = None,
    offer: OfferView | None = None,
) -> Decision:
    """Return allow/deny with a reason code. Fails closed on any exception.

    ``offer`` is the stored transfer offer loaded from the database for ACCEPT;
    decide() itself checks it is pending, unexpired, for this asset and epoch,
    made by the current owner and naming this subject.
    """
    try:
        return _decide(subject, action, asset, grants, now, signal, offer)
    except Exception:  # noqa: BLE001 - authorization must fail closed
        return _deny("indeterminate")

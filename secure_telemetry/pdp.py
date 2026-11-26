"""Policy decision point: the one function every route and ingest call asks.

Rules follow spec §5.4. Authentication is a precondition, never a grant: a
valid session only gets past rule 1, and every later rule checks ownership,
grants and the current ownership epoch. Any unexpected error denies.
"""

from __future__ import annotations

from collections.abc import Sequence

from secure_telemetry.model import (
    MFA_FRESH_SECONDS,
    SENSITIVE_ACTIONS,
    Action,
    AssetState,
    Decision,
    GrantView,
    Mode,
    Subject,
)

_ALLOWED_BY_KIND: dict[str, frozenset[Action]] = {
    "admin": frozenset({Action.ADMIN}),
    "gateway": frozenset({Action.INGEST}),
    "person": frozenset(Action) - {Action.INGEST, Action.ADMIN},
}
_OWNER_ONLY = frozenset(
    {Action.GRANT, Action.REVOKE, Action.OFFER, Action.CANCEL, Action.READ_AUDIT}
)
_READ_MODE = {Action.READ_STORED: Mode.STORED, Action.READ_LIVE: Mode.LIVE}


def _deny(reason: str) -> Decision:
    return Decision(False, reason)


def _decide(
    subject: Subject,
    action: Action,
    asset: AssetState | None,
    grants: Sequence[GrantView],
    now: float,
    signal: str | None,
    transfer_to: int | None,
) -> Decision:
    if subject.kind == "anonymous" or (
        subject.kind in ("person", "admin") and subject.user_id is None
    ):
        return _deny("unauthenticated")
    if action not in _ALLOWED_BY_KIND.get(subject.kind, frozenset()):
        return _deny("forbidden_action")
    if action is Action.ADMIN:
        return Decision(True, "ok")
    if asset is None:
        return _deny("no_asset")
    if action is Action.INGEST:
        return Decision(True, "ok") if subject.gateway_asset == asset.id else _deny("wrong_asset")

    if action in SENSITIVE_ACTIONS and (
        subject.mfa_at is None or now - subject.mfa_at > MFA_FRESH_SECONDS
    ):
        return _deny("stale_mfa")

    is_owner = asset.owner_id is not None and subject.user_id == asset.owner_id
    if action is Action.ENROLL:
        return Decision(True, "ok") if asset.owner_id is None else _deny("already_enrolled")
    if action is Action.ACCEPT:
        named = transfer_to is not None and subject.user_id == transfer_to
        if named and asset.owner_id is not None and not is_owner:
            return Decision(True, "ok")
        return _deny("not_named_buyer")
    if action in _OWNER_ONLY:
        return Decision(True, "ok") if is_owner else _deny("no_grant")

    mode = _READ_MODE[action]
    if is_owner:
        return Decision(True, "ok")
    if signal is None:
        return _deny("no_grant")
    for grant in grants:
        if (
            grant.grantee_id == subject.user_id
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
    transfer_to: int | None = None,
) -> Decision:
    """Return allow/deny with a reason code. Fails closed on any exception.

    ``transfer_to`` must be the buyer named in the *stored* pending offer,
    loaded by the caller from the database; it must never come from the
    request. With no pending offer the caller passes ``None``.
    """
    try:
        return _decide(subject, action, asset, grants, now, signal, transfer_to)
    except Exception:  # noqa: BLE001 - authorization must fail closed
        return _deny("indeterminate")

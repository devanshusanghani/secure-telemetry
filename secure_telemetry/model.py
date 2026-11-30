"""Domain types shared by the decision function, auth, ownership and the API."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Literal


class Action(str, Enum):
    READ_STORED = "read_stored"
    READ_LIVE = "read_live"
    GRANT = "grant"
    REVOKE = "revoke"
    OFFER = "offer"
    CANCEL = "cancel"
    ACCEPT = "accept"
    ENROLL = "enroll"
    READ_AUDIT = "read_audit"
    INGEST = "ingest"
    ADMIN = "admin"
    INVITE = "invite"
    REDEEM_INVITE = "redeem_invite"


class Mode(str, Enum):
    STORED = "stored"
    LIVE = "live"


SubjectKind = Literal["person", "admin", "gateway", "anonymous"]

#: Actions that change who may see data; they need MFA verified recently.
SENSITIVE_ACTIONS: frozenset[Action] = frozenset(
    {Action.GRANT, Action.REVOKE, Action.OFFER, Action.CANCEL, Action.ACCEPT, Action.ENROLL}
)
MFA_FRESH_SECONDS = 300.0


@dataclass(frozen=True)
class Subject:
    """Who is asking. Organisation labels are intentionally not part of it."""

    kind: SubjectKind
    user_id: int | None
    gateway_asset: str | None
    mfa_at: float | None


@dataclass(frozen=True)
class AssetState:
    id: str
    owner_id: int | None
    epoch: int


@dataclass(frozen=True)
class GrantView:
    asset_id: str
    grantee_id: int
    signals: frozenset[str]
    modes: frozenset[Mode]
    not_before: float
    not_after: float
    epoch: int

    def __post_init__(self) -> None:
        # A raw JSON/TEXT value here would turn `signal in signals` into a
        # substring test ("S1" in '["S10"]'); insist on real sets.
        if not isinstance(self.signals, frozenset) or not isinstance(self.modes, frozenset):
            raise TypeError("GrantView.signals and .modes must be frozensets")


@dataclass(frozen=True)
class OfferView:
    """A stored transfer offer, loaded by the caller from the database."""

    asset_id: str
    from_id: int
    to_id: int
    epoch: int
    expires: float
    status: str


@dataclass(frozen=True)
class Decision:
    allow: bool
    reason: str

    def __bool__(self) -> bool:
        raise TypeError("use Decision.allow, not the truth value of a Decision")

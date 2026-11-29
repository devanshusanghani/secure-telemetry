import hashlib
import hmac
import json
import logging
import math
import secrets
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Literal, Protocol

from secure_telemetry.ownership_storage import OwnershipError, OwnershipStore

Scope = Literal["enroll", "offer", "accept"]
_LOGGER = logging.getLogger(__name__)
_TOKEN_LIFETIME = 900
_MFA_FRESHNESS = 300


@dataclass(frozen=True)
class VerifiedIdentity:
    subject: str
    enrollee: bool
    mfa_at: float
    expires_at: float
    asset: str
    scope: Scope


class AuthenticationAuthority(Protocol):
    """Separate authentication service contract; physical location is unspecified."""

    def verify(self, credential: str, asset: str, scope: Scope) -> VerifiedIdentity:
        """Verify identity/MFA, or raise OwnershipError if invalid or unavailable."""
        ...

    def is_enrollee(self, subject: str) -> bool:
        """Consult the trusted enrollee registry; unavailable means error."""
        ...


# Retain the former name for callers integrating the prototype.
MFAAdapter = AuthenticationAuthority


@dataclass(frozen=True)
class Offer:
    buyer: str
    version: int


@dataclass(frozen=True)
class OwnershipSnapshot:
    owner: str | None
    version: int
    token_valid: bool
    grants: tuple[str, ...]
    pending: Offer | None
    sessions: tuple[str, ...]


@dataclass(frozen=True)
class _Session:
    digest: str
    subject: str
    scope: str
    version: int
    expires_at: float


@dataclass
class _State:
    initial_owner: str
    token_digest: str
    token_expires_at: float
    token_valid: bool
    owner: str | None = None
    version: int = 0
    grants: tuple[str, ...] = ()
    pending: Offer | None = None
    sessions: tuple[_Session, ...] = ()

    def snapshot(self) -> OwnershipSnapshot:
        return OwnershipSnapshot(
            self.owner, self.version, self.token_valid, self.grants,
            self.pending, tuple(s.scope for s in self.sessions),
        )


@dataclass(frozen=True)
class _AuthenticationResult:
    identity: VerifiedIdentity
    successor_eligible: bool | None = None


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _text(value: object) -> str:
    if not isinstance(value, str) or not value:
        raise OwnershipError("state_integrity")
    return value


def _integer(value: object) -> int:
    if type(value) is not int or value < 0:
        raise OwnershipError("state_integrity")
    return value


def _number(value: object) -> float:
    if not isinstance(value, (float, int)) or isinstance(value, bool) or not math.isfinite(value):
        raise OwnershipError("state_integrity")
    return float(value)


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or any(not isinstance(k, str) for k in value):
        raise OwnershipError("state_integrity")
    return {str(k): v for k, v in value.items()}


def _array(value: object) -> list[object]:
    if not isinstance(value, list):
        raise OwnershipError("state_integrity")
    return list(value)


def _decode(payload: bytes) -> _State:
    try:
        data = _object(json.loads(payload))
        if set(data) != set(_State.__dataclass_fields__):
            raise OwnershipError("state_integrity")
        pending = None
        if data["pending"] is not None:
            offer = _object(data["pending"])
            pending = Offer(_text(offer["buyer"]), _integer(offer["version"]))
        sessions = []
        for item in _array(data["sessions"]):
            session = _object(item)
            sessions.append(_Session(
                _text(session["digest"]), _text(session["subject"]),
                _text(session["scope"]), _integer(session["version"]),
                _number(session["expires_at"]),
            ))
        if type(data["token_valid"]) is not bool:
            raise OwnershipError("state_integrity")
        state = _State(
            initial_owner=_text(data["initial_owner"]),
            token_digest=_text(data["token_digest"]),
            token_expires_at=_number(data["token_expires_at"]),
            token_valid=data["token_valid"],
            owner=None if data["owner"] is None else _text(data["owner"]),
            version=_integer(data["version"]),
            grants=tuple(_text(g) for g in _array(data["grants"])),
            pending=pending, sessions=tuple(sessions),
        )
        if (
            (state.owner is None) != (state.version == 0)
            or state.token_valid != (state.version == 0)
            or (state.version == 0 and state.grants)
            or (pending is not None and (
                pending.version != state.version or pending.buyer == state.owner
                or state.owner is None
            ))
            or any(s.scope not in {"enroll", "offer", "accept"}
                   or s.version != state.version for s in sessions)
        ):
            raise OwnershipError("state_integrity")
        return state
    except (ValueError, KeyError, UnicodeDecodeError) as error:
        raise OwnershipError("state_integrity") from error


class OwnershipService:
    """Device-side ownership state machine with an injected authentication authority."""

    def __init__(self, store: OwnershipStore,
                 authentication_authority: AuthenticationAuthority | None,
                 clock: Callable[[], float] = time.time) -> None:
        self._store = store
        self._authentication_authority = authentication_authority
        self._clock = clock

    def _check_device(self, asset: str) -> None:
        """Unbound primitive; device composition overrides this guard."""

    @contextmanager
    def _audit(self, asset: str, action: str) -> Iterator[None]:
        correlation = secrets.token_hex(8)
        reference = _digest(asset)[:16]
        try:
            if not asset:
                raise OwnershipError("invalid_asset")
            self._check_device(asset)
            yield
        except OwnershipError as error:
            _LOGGER.warning("ownership action=%s asset=%s correlation=%s outcome=%s",
                            action, reference, correlation, error.code)
            raise
        else:
            _LOGGER.info("ownership action=%s asset=%s correlation=%s outcome=success",
                         action, reference, correlation)

    @contextmanager
    def _state(
        self, asset: str, action: str, mutate: bool = False,
        preflight: Callable[[], _AuthenticationResult] | None = None,
    ) -> Iterator[tuple[_State, _AuthenticationResult | None]]:
        with self._audit(asset, action):
            # Authentication/registry calls may cross a service boundary;
            # perform them before taking the device database write lock.
            authentication = preflight() if preflight is not None else None
            with self._store.transaction(
                asset, before_commit=lambda: self._check_device(asset)
            ) as transaction:
                payload = transaction.read()
                if payload is None:
                    raise OwnershipError("asset_unknown")
                state = _decode(payload)
                yield state, authentication
                self._check_device(asset)
                if mutate:
                    transaction.write(json.dumps(asdict(state), allow_nan=False).encode("utf-8"))

    def provision(self, asset: str, initial_owner: str) -> str:
        """Approved provisioning only; never expose as an owner override."""
        with self._audit(asset, "provision"):
            if not initial_owner:
                raise OwnershipError("invalid_subject")
            with self._store.transaction(
                asset, before_commit=lambda: self._check_device(asset)
            ) as transaction:
                if transaction.read() is not None:
                    raise OwnershipError("asset_exists")
                token = secrets.token_urlsafe(32)
                state = _State(initial_owner, _digest(token),
                               self._clock() + _TOKEN_LIFETIME, True)
                self._check_device(asset)
                transaction.write(json.dumps(asdict(state), allow_nan=False).encode("utf-8"))
        return token

    def _identity(self, credential: str, asset: str, scope: Scope) -> VerifiedIdentity:
        if self._authentication_authority is None:
            raise OwnershipError("authentication_unavailable")
        identity = self._authentication_authority.verify(credential, asset, scope)
        self._validate_identity(identity, asset, scope)
        return identity

    def _validate_identity(self, identity: VerifiedIdentity,
                           asset: str, scope: Scope) -> None:
        if not isinstance(identity, VerifiedIdentity):
            raise OwnershipError("authentication_invalid")
        now = self._clock()
        if (
            not identity.subject or identity.enrollee is not True
            or identity.asset != asset or identity.scope != scope
            or not math.isfinite(identity.mfa_at) or not math.isfinite(identity.expires_at)
            or not 0 <= now - identity.mfa_at < _MFA_FRESHNESS
            or identity.expires_at <= now
        ):
            raise OwnershipError("authentication_invalid")

    def _preflight(self, credential: str, asset: str, scope: Scope,
                   *, successor: str | None = None) -> _AuthenticationResult:
        identity = self._identity(credential, asset, scope)
        eligible = None
        if successor is not None:
            if self._authentication_authority is None:
                raise OwnershipError("authentication_unavailable")
            eligible = bool(successor) and self._authentication_authority.is_enrollee(successor)
        return _AuthenticationResult(identity, eligible)

    def _allowed(self, state: _State, subject: str, scope: Scope,
                 token: str | None = None) -> None:
        if scope == "enroll":
            if state.owner is not None or subject != state.initial_owner:
                raise OwnershipError("enrollment_not_allowed")
            if (
                not state.token_valid or self._clock() >= state.token_expires_at
                or not token or not hmac.compare_digest(_digest(token), state.token_digest)
            ):
                raise OwnershipError("enrollment_token_invalid")
        elif scope == "offer":
            if state.owner != subject:
                raise OwnershipError("not_current_owner")
            if state.pending is not None:
                raise OwnershipError("offer_pending")
        elif scope == "accept":
            if state.pending is None or state.pending.buyer != subject:
                raise OwnershipError("not_named_successor")
            if state.pending.version != state.version:
                raise OwnershipError("stale_offer")
        else:
            raise OwnershipError("invalid_scope")

    def create_session(self, asset: str, scope: Scope, credential: str,
                       *, token: str | None = None) -> str:
        action = "create_" + scope if scope in {"enroll", "offer", "accept"} else "create_invalid"
        with self._state(
            asset, action, True,
            preflight=lambda: self._preflight(credential, asset, scope),
        ) as (state, authentication):
            if authentication is None:
                raise OwnershipError("authentication_unavailable")
            identity = authentication.identity
            self._validate_identity(identity, asset, scope)
            self._allowed(state, identity.subject, scope, token)
            bearer = secrets.token_urlsafe(32)
            now = self._clock()
            state.sessions = tuple(s for s in state.sessions if s.expires_at > now)
            state.sessions += (_Session(
                _digest(bearer), identity.subject, scope, state.version,
                min(identity.expires_at, identity.mfa_at + _MFA_FRESHNESS),
            ),)
        return bearer

    def _consume(self, state: _State, asset: str, bearer: str,
                 identity: VerifiedIdentity,
                 scope: Scope, token: str | None = None) -> None:
        self._validate_identity(identity, asset, scope)
        session = next((s for s in state.sessions
                        if hmac.compare_digest(s.digest, _digest(bearer))), None)
        if session is None:
            raise OwnershipError("session_unknown")
        if session.expires_at <= self._clock():
            raise OwnershipError("session_expired")
        if (session.subject != identity.subject or session.scope != scope
                or session.version != state.version):
            raise OwnershipError("session_scope_invalid")
        self._allowed(state, identity.subject, scope, token)
        state.sessions = tuple(s for s in state.sessions if s != session)

    def enroll(self, asset: str, session: str, credential: str, token: str,
               *, initial_grants: tuple[str, ...] = ()) -> None:
        with self._state(
            asset, "enroll", True,
            preflight=lambda: self._preflight(credential, asset, "enroll"),
        ) as (state, authentication):
            if authentication is None:
                raise OwnershipError("authentication_unavailable")
            if any(not isinstance(g, str) or not g for g in initial_grants):
                raise OwnershipError("invalid_grants")
            if len(set(initial_grants)) != len(initial_grants):
                raise OwnershipError("invalid_grants")
            self._consume(state, asset, session, authentication.identity, "enroll", token)
            state.owner = state.initial_owner
            state.token_valid = False
            state.version = 1
            state.grants = initial_grants
            state.sessions = ()

    def offer(self, asset: str, session: str, credential: str, buyer: str) -> Offer:
        with self._state(
            asset, "offer", True,
            preflight=lambda: self._preflight(
                credential, asset, "offer", successor=buyer
            ),
        ) as (state, authentication):
            if authentication is None:
                raise OwnershipError("authentication_unavailable")
            self._consume(state, asset, session, authentication.identity, "offer")
            if (not buyer or buyer == state.owner
                    or authentication.successor_eligible is not True):
                raise OwnershipError("successor_ineligible")
            pending = Offer(buyer, state.version)
            state.pending = pending
        return pending

    def accept(self, asset: str, session: str, credential: str) -> None:
        with self._state(
            asset, "accept", True,
            preflight=lambda: self._preflight(credential, asset, "accept"),
        ) as (state, authentication):
            if authentication is None:
                raise OwnershipError("authentication_unavailable")
            self._consume(state, asset, session, authentication.identity, "accept")
            if state.pending is None:
                raise OwnershipError("not_named_successor")
            state.owner = state.pending.buyer
            state.version += 1
            state.pending = None
            state.grants = ()
            state.sessions = ()

    def snapshot(self, asset: str) -> OwnershipSnapshot:
        with self._state(asset, "snapshot") as (state, _):
            result = state.snapshot()
        return result


    def require_version(self, asset: str, version: int) -> OwnershipSnapshot:
        """Freshness check only, NOT a read permission or historical-data grant."""
        with self._state(asset, "require_version") as (state, _):
            if type(version) is not int or state.owner is None or state.version != version:
                raise OwnershipError("stale_authority")
            result = state.snapshot()
        return result

    def check_access(self, asset: str, version: int,
                     decision: Callable[[OwnershipSnapshot], bool]) -> OwnershipSnapshot:
        """Run a trusted local WBS 1.4 decision against transaction-current state."""
        with self._state(asset, "check_access") as (state, _):
            if type(version) is not int or state.owner is None or state.version != version:
                raise OwnershipError("stale_authority")
            result = state.snapshot()
            if decision(result) is not True:
                raise OwnershipError("access_denied")
        return result


class DeviceOwnershipService(OwnershipService):
    """Device-local authority, bound to one asset and its durable local records."""

    def __init__(
        self, device_asset: str, state_file: Path, key_file: Path,
        authentication_authority: AuthenticationAuthority | None, *,
        available: Callable[[], bool],
        initialize: bool = False, clock: Callable[[], float] = time.time,
    ) -> None:
        self.device_asset = device_asset
        self._available = available
        # Base audit needs no store, so startup failures use the same safe log.
        with self._audit(device_asset, "device_open"):
            store = OwnershipStore(state_file, key_file, initialize=initialize)
            store.bind_device(device_asset, initialize=initialize)
        super().__init__(store, authentication_authority, clock)

    def _check_device(self, asset: str) -> None:
        if asset != self.device_asset:
            raise OwnershipError("wrong_device")
        if self._available() is not True:
            raise OwnershipError("device_unavailable")

"""FastAPI reader/owner API with session authentication and per-signal PDP checks."""

# ruff: noqa: B008 - FastAPI dependency injection uses Depends in parameter defaults.
from __future__ import annotations

import collections
import json
import logging
import math
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.exceptions import HTTPException as StarletteHTTPException

from secure_telemetry import auth, db, invites, ownership, roles, storage
from secure_telemetry.auth import AuthError
from secure_telemetry.j1939.catalog import signal_ids
from secure_telemetry.model import Action, Mode, Subject
from secure_telemetry.pdp import decide
from secure_telemetry.storage import SampleCipher

log = logging.getLogger("secure_telemetry.api")


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", allow_inf_nan=False)


_NAME = Field(max_length=64)
_CODE = Field(max_length=16)


class LoginBody(_Body):
    username: str = _NAME
    password: str = Field(max_length=1024)


class MfaBody(_Body):
    mfa_token: str = Field(max_length=128)
    code: str = _CODE


class ReauthBody(_Body):
    code: str = _CODE


class GrantBody(_Body):
    grantee: str = _NAME
    signals: list[Annotated[str, Field(max_length=64)]] = Field(min_length=1, max_length=20)
    modes: list[Literal["stored", "live"]] = Field(min_length=1, max_length=2)
    not_after: float


class EnrollBody(_Body):
    code: str = Field(max_length=128)


class TransferBody(_Body):
    buyer: str = _NAME


class InviteBody(_Body):
    username: str = _NAME


class RedeemBody(_Body):
    username: str = _NAME
    code: str = Field(max_length=128)
    password: str = Field(max_length=1024)


MAX_REQUEST_BYTES = 65_536  # every API body is tiny; refuse anything larger before parsing


class _TooLarge(Exception):
    pass


class RequestGuard:
    """Outermost ASGI guard for the human API.

    - refuses bodies over MAX_REQUEST_BYTES (declared or streamed) with 413;
    - turns any exception that would escape the app into a 500 JSON body, so
      uvicorn never logs a traceback (paths, SQL, values) for a client request.
    """

    def __init__(self, app: Any, max_body: int = MAX_REQUEST_BYTES) -> None:
        self.app, self.max_body = app, max_body

    @staticmethod
    async def _json(send: Any, status: int, code: str) -> None:
        body = json.dumps({"error": code}).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers") or []).get(b"content-length")
        if declared is not None and (not declared.isdigit() or int(declared) > self.max_body):
            await self._json(send, 413, "too_large")
            return
        received = 0
        started = False

        async def guarded_receive() -> Any:
            nonlocal received
            message = await receive()
            if message.get("type") == "http.request":
                received += len(message.get("body", b""))
                if received > self.max_body:
                    raise _TooLarge
            return message

        async def tracking_send(message: Any) -> None:
            nonlocal started
            if message.get("type") == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, guarded_receive, tracking_send)
        except _TooLarge:
            if not started:
                await self._json(send, 413, "too_large")
        except Exception as exc:  # noqa: BLE001 - nothing escapes to the server log
            log.error("API request failed (%s)", type(exc).__name__)
            if not started:
                await self._json(send, 500, "internal")


def _error(status: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code})


def _bearer(authorization: str | None) -> str:
    if authorization is None or not authorization.startswith("Bearer "):
        raise AuthError("unauthenticated")
    token = authorization[7:]
    if not token or token.strip() != token:
        raise AuthError("unauthenticated")
    return token


def _sample(sample: storage.Sample) -> dict[str, Any]:
    return {"signal": sample.signal, "ts": sample.capture_ts, "value": sample.value}


# Rows per telemetry response; when more match, the newest are returned and
# "truncated" is true so the client can narrow the window.
MAX_TELEMETRY_ROWS = 10_000

# Redeem attempts allowed per rolling minute; the global ceiling bounds total
# work while the per-user limit prevents one username from blocking another.
REDEEM_PER_USER_PER_MINUTE = 5
REDEEM_PER_MINUTE = 120


def create_app(
    db_path: Path,
    db_key: Path,
    row_key: Path,
    clock: Callable[[], float] = time.time,
) -> FastAPI:
    """Build the human API. Each request gets a fresh, promptly closed DB connection."""
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url="/v1/openapi.json")
    app.add_middleware(RequestGuard)
    cipher = SampleCipher(row_key)

    def connection() -> Iterator[Any]:
        conn = db.connect(db_path, db_key)
        try:
            yield conn
        finally:
            conn.close()

    def authenticated(
        authorization: Annotated[str | None, Header()] = None,
        conn: Any = Depends(connection),
    ) -> tuple[Subject, str]:
        token = _bearer(authorization)
        subject = auth.resolve_session(conn, token, clock())
        if subject is None:
            raise AuthError("unauthenticated")
        return subject, token

    @app.exception_handler(RequestValidationError)
    async def validation_error(_request: Request, _exc: RequestValidationError) -> JSONResponse:
        return _error(400, "bad_request")

    @app.exception_handler(AuthError)
    async def auth_error(_request: Request, exc: AuthError) -> JSONResponse:
        code = str(exc)
        return _error(429 if code == "rate_limited" else 401, code)

    @app.exception_handler(ownership.Denied)
    async def denied_error(_request: Request, exc: ownership.Denied) -> JSONResponse:
        if exc.reason == "conflict":
            return _error(409, "conflict")
        if exc.reason == "bad_request":
            return _error(400, "bad_request")
        if exc.reason == "too_many":
            return _error(429, "rate_limited")
        return _error(403, "forbidden")

    @app.exception_handler(StarletteHTTPException)
    async def http_error(_request: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            return _error(404, "not_found")
        codes = {
            400: "bad_request",
            401: "unauthenticated",
            403: "forbidden",
            409: "conflict",
            429: "rate_limited",
        }
        return _error(exc.status_code, codes.get(exc.status_code, "internal"))

    @app.exception_handler(Exception)
    async def internal_error(_request: Request, exc: Exception) -> JSONResponse:
        log.error("API request failed (%s)", type(exc).__name__)
        return _error(500, "internal")

    redeem_lock = threading.Lock()
    redeem_all: collections.deque[float] = collections.deque()
    redeem_by_user: dict[str, collections.deque[float]] = {}

    @app.post("/v1/auth/login")
    def login(body: LoginBody, conn: Any = Depends(connection)) -> dict[str, str]:
        return {"mfa_token": auth.begin_login(conn, body.username, body.password, clock())}

    @app.post("/v1/auth/mfa")
    def mfa(body: MfaBody, conn: Any = Depends(connection)) -> dict[str, str]:
        return {"session": auth.complete_mfa(conn, body.mfa_token, body.code, clock())}

    @app.post("/v1/auth/reauth", status_code=204)
    def reauth(
        body: ReauthBody,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> Response:
        auth.reauth(conn, identity[1], body.code, clock())
        return Response(status_code=204)

    @app.post("/v1/auth/logout", status_code=204)
    def logout(
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> Response:
        auth.logout(conn, identity[1])
        return Response(status_code=204)

    def checked_read(
        conn: Any,
        subject: Subject,
        asset_id: str,
        signals: list[str],
        action: Action,
        now: float,
    ) -> tuple[Any, set[str]]:
        try:
            available = signal_ids(asset_id)
        except KeyError:
            raise HTTPException(404) from None
        requested = set(signals)
        if not requested <= available:
            raise HTTPException(404)
        asset, grants = ownership.load_decision_inputs(conn, asset_id, subject)
        for signal in requested:
            decision = decide(subject, action, asset, grants, now, signal=signal)
            if not decision.allow:
                ownership.record_audit(conn, subject, action, asset_id, False, decision.reason, now)
                raise ownership.Denied(decision.reason)
        if asset is None:
            raise HTTPException(404)
        # One audit row per allowed read request, so the owner sees who read what.
        ownership.record_audit(conn, subject, action, asset_id, True, "ok", now)
        return asset, requested

    @app.get("/v1/assets/{asset_id}/telemetry")
    def telemetry(
        asset_id: str,
        signal: Annotated[list[str], Query(min_length=1, max_length=10)],
        since: float | None = None,
        until: float | None = None,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, Any]:
        now = clock()
        end = now if until is None else until
        start = end - 3600.0 if since is None else since
        if not (math.isfinite(start) and math.isfinite(end)) or start > end or end - start > 86_400:
            raise HTTPException(400)
        asset, requested = checked_read(
            conn, identity[0], asset_id, signal, Action.READ_STORED, now
        )
        cap = MAX_TELEMETRY_ROWS
        samples = storage.load_samples(
            conn, cipher, asset_id, asset.epoch, requested, start, end, limit=cap + 1
        )
        truncated = len(samples) > cap
        if truncated:
            samples = samples[-cap:]  # keep the newest rows; the oldest one is dropped
        return {
            "asset_id": asset_id,
            "epoch": asset.epoch,
            "samples": [_sample(item) for item in samples],
            "truncated": truncated,
        }

    @app.get("/v1/assets/{asset_id}/latest")
    def latest(
        asset_id: str,
        signal: Annotated[list[str], Query(min_length=1, max_length=10)],
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, Any]:
        now = clock()
        asset, requested = checked_read(conn, identity[0], asset_id, signal, Action.READ_LIVE, now)
        samples = storage.latest_samples(
            conn, cipher, asset_id, asset.epoch, requested, now=now, max_age=10.0
        )
        return {
            "asset_id": asset_id,
            "epoch": asset.epoch,
            "samples": [_sample(samples[key]) for key in sorted(samples)],
        }

    def owner_check(conn: Any, subject: Subject, asset_id: str, action: Action) -> Any:
        now = clock()
        asset, grants = ownership.load_decision_inputs(conn, asset_id, subject)
        decision = decide(subject, action, asset, grants, now)
        if not decision.allow:
            ownership.record_audit(conn, subject, action, asset_id, False, decision.reason, now)
            raise ownership.Denied(decision.reason)
        if asset is None:
            raise HTTPException(404)
        if action is Action.READ_AUDIT:  # listing grants is a read of the asset's record
            ownership.record_audit(conn, subject, action, asset_id, True, "ok", now)
        return asset

    @app.get("/v1/assets/{asset_id}/grants")
    def grants(
        asset_id: str,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> list[dict[str, Any]]:
        asset = owner_check(conn, identity[0], asset_id, Action.READ_AUDIT)
        rows = conn.execute(
            "SELECT grants.id, users.username, grants.signals, grants.modes, "
            "grants.not_before, grants.not_after FROM grants "
            "JOIN users ON users.id=grants.grantee_id "
            "WHERE grants.asset_id=? AND grants.epoch=? ORDER BY grants.id",
            (asset_id, asset.epoch),
        ).fetchall()
        return [
            {
                "id": int(row[0]),
                "grantee": str(row[1]),
                "signals": json.loads(row[2]),
                "modes": json.loads(row[3]),
                "not_before": float(row[4]),
                "not_after": float(row[5]),
            }
            for row in rows
        ]

    @app.post("/v1/assets/{asset_id}/grants", status_code=201)
    def create_grant(
        asset_id: str,
        body: GrantBody,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, int]:
        try:
            available = signal_ids(asset_id)
        except KeyError:
            raise HTTPException(400) from None
        if not set(body.signals) <= available:
            raise HTTPException(400)
        grant_id = ownership.create_grant(
            conn,
            identity[0],
            asset_id,
            body.grantee,
            set(body.signals),
            {Mode(item) for item in body.modes},
            body.not_after,
            clock(),
        )
        return {"grant_id": grant_id}

    @app.delete("/v1/assets/{asset_id}/grants/{grant_id}", status_code=204)
    def revoke_grant(
        asset_id: str,
        grant_id: int,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> Response:
        row = conn.execute("SELECT asset_id FROM grants WHERE id=?", (grant_id,)).fetchone()
        if row is None or str(row[0]) != asset_id:
            ownership.record_audit(
                conn, identity[0], Action.REVOKE, asset_id, False, "no_grant", clock()
            )
            raise ownership.Denied("no_grant")
        ownership.revoke_grant(conn, identity[0], grant_id, clock())
        return Response(status_code=204)

    @app.post("/v1/assets/{asset_id}/enroll", status_code=204)
    def enroll(
        asset_id: str,
        body: EnrollBody,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> Response:
        ownership.enroll(conn, identity[0], asset_id, body.code, clock())
        return Response(status_code=204)

    @app.post("/v1/assets/{asset_id}/transfers", status_code=201)
    def offer_transfer(
        asset_id: str,
        body: TransferBody,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, int]:
        transfer_id = ownership.offer_transfer(conn, identity[0], asset_id, body.buyer, clock())
        return {"transfer_id": transfer_id}

    @app.post("/v1/transfers/{transfer_id}/accept", status_code=204)
    def accept_transfer(
        transfer_id: int,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> Response:
        ownership.accept_transfer(conn, identity[0], transfer_id, clock())
        return Response(status_code=204)

    @app.post("/v1/transfers/{transfer_id}/cancel", status_code=204)
    def cancel_transfer(
        transfer_id: int,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> Response:
        ownership.cancel_transfer(conn, identity[0], transfer_id, clock())
        return Response(status_code=204)

    @app.get("/v1/me")
    def me(
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, Any]:
        return roles.describe(conn, identity[0], clock())

    @app.get("/v1/assets/{asset_id}/access")
    def access(
        asset_id: str,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, Any]:
        return roles.asset_access(conn, identity[0], asset_id, clock())

    @app.post("/v1/invites", status_code=201)
    def create_invite(
        body: InviteBody,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, Any]:
        code, expires = invites.create_invite(conn, identity[0], body.username, clock())
        return {"username": body.username, "code": code, "expires": expires}

    @app.post("/v1/auth/redeem-invite", status_code=201)
    def redeem(
        body: RedeemBody,
        conn: Any = Depends(connection),
    ) -> dict[str, str]:
        now = clock()
        with redeem_lock:
            cutoff = now - 60
            while redeem_all and redeem_all[0] < cutoff:
                redeem_all.popleft()
            for username, times in list(redeem_by_user.items()):
                while times and times[0] < cutoff:
                    times.popleft()
                if not times:
                    del redeem_by_user[username]
            user_times = redeem_by_user.setdefault(body.username, collections.deque())
            if (
                len(redeem_all) >= REDEEM_PER_MINUTE
                or len(user_times) >= REDEEM_PER_USER_PER_MINUTE
            ):
                raise HTTPException(429)
            redeem_all.append(now)
            user_times.append(now)
        return {
            "otpauth": invites.redeem_invite(conn, body.username, body.code, body.password, clock())
        }

    @app.get("/v1/assets/{asset_id}/audit")
    def audit(
        asset_id: str,
        identity: tuple[Subject, str] = Depends(authenticated),
        conn: Any = Depends(connection),
    ) -> dict[str, Any]:
        cap = ownership.AUDIT_VIEW_LIMIT
        events = ownership.audit_for(conn, identity[0], asset_id, clock(), limit=cap + 1)
        truncated = len(events) > cap
        return {"events": events[-cap:], "truncated": truncated}

    return app

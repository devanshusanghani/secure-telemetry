"""Backend for the LOCAL demo console (tools/demo_console, 127.0.0.1 only).

    python tools/demo_console/app.py --api https://127.0.0.1:9443/v1 \
        --ca <stack>/ca/ca.pem --creds <stack>/creds --port 8088

Every API call goes through tls_trace.traced_request on a fresh TLS 1.3
connection so the browser timeline can show the real handshake. Guards keep
this demo local: the Host header must be loopback (DNS-rebinding protection,
which also guards the token-bearing index page), and POSTs under /c/ must
carry the per-run console token and a JSON body. Session tokens live only in
``sessions`` server-side; every step's body passes through redact(), so
passwords, codes and tokens are never returned to the browser. The single
exception is the ``invite`` action with ``{"show": true}``, which returns the
invite code in ``secret_for_handoff`` so it can be passed to the invitee.
"""

from __future__ import annotations

import argparse
import hmac
import http.client
import json
import re
import secrets
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field

sys.path.insert(0, str(Path(__file__).resolve().parent))

from tls_trace import TlsEvent, traced_request  # noqa: E402

HERE = Path(__file__).resolve().parent
STATIC_DIR = HERE / "static"
REPO_ROOT = HERE.parents[1]

_HOST_OK = re.compile(r"^(?:127\.0\.0\.1|localhost)(?::\d+)?$")
_STATIC_OK = re.compile(r"^[a-z0-9_.-]+$")
_SIGNAL_OK = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")  # the API's signal-name rule
_MODES = {"stored", "live"}
_USER_OK = re.compile(r"^[a-z0-9_.-]{3,32}$")
_ASSET_OK = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_REDACT_KEYS = {"code"}  # exact (lower-case) key names
_REDACT_PARTS = ("password", "secret", "token", "session", "otpauth", "_code")  # key substrings


def _secret_key(key: str) -> bool:
    k = key.lower()
    return k in _REDACT_KEYS or any(part in k for part in _REDACT_PARTS)


def redact(obj: Any) -> Any:
    """Recursively blank secret values so the browser timeline never shows them."""
    if isinstance(obj, dict):
        return {k: ("***" if _secret_key(str(k)) else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(item) for item in obj]
    return obj


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginBody(_Body):
    user: str
    password: str | None = None
    code: str | None = None


class DoBody(_Body):
    user: str
    action: str
    args: dict[str, Any] = Field(default_factory=dict)


def create_console(api: str, ca: str, creds: Path | None, token: str) -> FastAPI:
    """Build the local console app. ``sessions`` stays server-side, never in a response."""
    sessions: dict[str, str] = {}
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def local_accounts(cmd: str, user: str | None = None, stdin: str | None = None) -> str:
        """One value (password, fresh TOTP code, enrollment code) from the local stack's
        credential store, or ``add`` a new account read from ``stdin``."""
        if creds is None:
            raise HTTPException(400, "no local credential file; type the password and code")
        argv = [
            sys.executable, "tools/local_accounts.py",
            "--db", str(creds.parent / "telemetry.db"),
            "--db-key", str(creds.parent / "server" / "k_db.bin"),
            "--out", str(creds), cmd, *(["--", user] if user else []),
        ]
        # fixed argv, validated user name, no shell
        done = subprocess.run(  # noqa: S603  # nosec B603
            argv, cwd=REPO_ROOT, capture_output=True, text=True, timeout=120, input=stdin
        )
        if done.returncode != 0 or not done.stdout.strip():
            raise HTTPException(500, f"local_accounts {cmd} {user} failed "
                                     f"(exit {done.returncode}): {done.stderr.strip()[:200]}")
        return done.stdout.strip()

    def call(method: str, path: str, headers: dict[str, str],
             payload: dict[str, Any] | None) -> tuple[dict[str, Any], Any]:
        """One traced request; returns (browser-safe step, RAW parsed body)."""
        send = dict(headers)
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            send["content-type"] = "application/json"
        try:
            status, raw, events, info = traced_request(method, f"{api}{path}", ca, send, data)
        except (OSError, http.client.HTTPException) as exc:  # API down, bad CA, timeout
            step = {"request": {"method": method, "path": path}, "status": 0,
                    "body": {"error": f"{type(exc).__name__}: {exc}"}, "tls": {}, "events": []}
            return step, None
        handshake: list[TlsEvent] = events
        try:
            parsed: Any = json.loads(raw) if raw else None
        except ValueError:
            parsed = raw.decode("utf-8", "replace")[:4000]
        step = {"request": {"method": method, "path": path}, "status": status,
                "body": redact(parsed), "tls": info,
                "events": [event.as_dict() for event in handshake]}
        return step, parsed

    def harden(response: Any) -> Any:
        """No framing (clickjacking), no third-party anything, no sniffing, no referrer."""
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.middleware("http")
    async def guard(request: Request, call_next: Any) -> Any:
        return harden(await _guard(request, call_next))

    async def _guard(request: Request, call_next: Any) -> Any:
        host = request.headers.get("host", "")
        if not _HOST_OK.fullmatch(host):
            return JSONResponse(status_code=403, content={"error": "forbidden_host"})
        if request.method == "POST" and request.url.path.startswith("/c/"):
            sent = request.headers.get("x-console-token", "").encode("utf-8")
            if not hmac.compare_digest(sent, token.encode("utf-8")):
                return JSONResponse(status_code=403, content={"error": "bad_console_token"})
            if not request.headers.get("content-type", "").lower().startswith("application/json"):
                return JSONResponse(status_code=415, content={"error": "json_required"})
        return await call_next(request)

    @app.exception_handler(RequestValidationError)
    async def invalid_body(request: Request, exc: RequestValidationError) -> JSONResponse:
        """FastAPI's default 422 repeats the rejected input (it may be a password)."""
        # only the message: the location can name a field the caller made up
        detail = [{"msg": err.get("msg", "invalid")} for err in exc.errors()]
        return JSONResponse(status_code=422, content={"detail": detail})

    @app.get("/")
    def index() -> HTMLResponse:
        try:
            page = (STATIC_DIR / "index.html").read_text(encoding="utf-8")
        except OSError:
            raise HTTPException(404, "tools/demo_console/static/index.html not found") from None
        return HTMLResponse(page.replace("__CONSOLE_TOKEN__", token))

    @app.get("/static/{name}")
    def static_file(name: str) -> FileResponse:
        if not _STATIC_OK.fullmatch(name) or not (STATIC_DIR / name).is_file():
            raise HTTPException(404)
        return FileResponse(STATIC_DIR / name)

    @app.post("/c/login")
    def login(body: LoginBody) -> dict[str, Any]:
        if not _USER_OK.fullmatch(body.user):
            raise HTTPException(400, "bad user name")
        sessions.pop(body.user, None)  # a refused re-login must not leave the old session usable
        password, code = body.password, body.code
        if creds is not None:
            if not password:
                password = local_accounts("password", body.user)
            if not code:
                code = local_accounts("code", body.user)
        if not password or not code:
            raise HTTPException(400, "password and code are required without --creds")
        steps: list[dict[str, Any]] = []
        step, first = call("POST", "/auth/login", {},
                           {"username": body.user, "password": password})
        steps.append(step)
        ok = False
        mfa_token = first.get("mfa_token") if isinstance(first, dict) else None
        if mfa_token:
            step, second = call("POST", "/auth/mfa", {},
                                {"mfa_token": mfa_token, "code": code})
            steps.append(step)
            session = second.get("session") if isinstance(second, dict) else None
            if session:
                sessions[body.user] = str(session)
                ok = True
        return {"user": body.user, "ok": ok, "steps": steps}

    @app.post("/c/do")
    def do_action(body: DoBody) -> dict[str, Any]:
        if not _USER_OK.fullmatch(body.user):
            raise HTTPException(400, "bad user name")
        action, args = body.action, body.args
        session = sessions.get(body.user)

        def auth() -> dict[str, str]:
            if session is None:
                raise HTTPException(400, f"{body.user} is not logged in")
            return {"authorization": f"Bearer {session}"}

        def asset() -> str:
            value = args.get("asset")
            if not isinstance(value, str) or not _ASSET_OK.fullmatch(value):
                raise HTTPException(400, "bad asset")
            return value

        def username(field: str) -> str:
            value = args.get(field)
            if not isinstance(value, str) or not _USER_OK.fullmatch(value):
                raise HTTPException(400, f"bad {field}")
            return value

        if action == "me":
            step, _ = call("GET", "/me", auth(), None)
            return step
        if action == "access":
            step, _ = call("GET", f"/assets/{asset()}/access", auth(), None)
            return step
        if action == "latest":
            step, _ = call(
                "GET",
                f"/assets/{asset()}/latest?signal=engine_speed&signal=coolant_temp",
                auth(), None)
            return step
        if action == "telemetry":
            step, _ = call("GET", f"/assets/{asset()}/telemetry?signal=engine_speed",
                           auth(), None)
            return step
        if action == "enroll":
            code = args.get("code")
            if not code and creds is not None:
                code = local_accounts("enrollment-code")
            if not isinstance(code, str) or not code:
                raise HTTPException(400, "code required")
            step, _ = call("POST", f"/assets/{asset()}/enroll", auth(), {"code": code})
            return step
        if action == "grant":
            signals = args.get("signals") or ["engine_speed"]
            modes = args.get("modes") or ["stored", "live"]
            if (not isinstance(signals, list) or len(signals) > 32
                    or not all(isinstance(x, str) and _SIGNAL_OK.fullmatch(x) for x in signals)):
                raise HTTPException(400, "signals must be a list of signal names")
            if not isinstance(modes, list) or not set(modes) <= _MODES:
                raise HTTPException(400, "modes must be a list of: stored, live")
            payload = {
                "grantee": username("grantee"),
                "signals": signals,
                "modes": modes,
                "not_after": time.time() + 3600.0,
            }
            step, _ = call("POST", f"/assets/{asset()}/grants", auth(), payload)
            return step
        if action == "offer":
            buyer = username("buyer")
            step, _ = call("POST", f"/assets/{asset()}/transfers", auth(), {"buyer": buyer})
            return step
        if action == "pending":
            step, me = call("GET", "/me", auth(), None)
            transfer_id = None
            for vehicle in (me.get("vehicles") if isinstance(me, dict) else None) or []:
                if isinstance(vehicle, dict) and vehicle.get("role") == "Prospective owner":
                    transfer_id = vehicle.get("transfer_id")
                    break
            return {**step, "transfer_id": transfer_id}
        if action == "accept":
            tid = args.get("tid")
            if isinstance(tid, bool) or not isinstance(tid, int) or not 1 <= tid < 2**31:
                raise HTTPException(400, "tid must be a transfer id (a positive integer)")
            step, _ = call("POST", f"/transfers/{tid}/accept", auth(), None)
            return step
        if action == "invite":
            invitee = username("username")  # arguments are checked before the session
            step, raw = call("POST", "/invites", auth(), {"username": invitee})
            if args.get("show") is True and isinstance(raw, dict) and raw.get("code"):
                step["secret_for_handoff"] = raw["code"]
            return step
        if action == "redeem":
            invitee, code = username("username"), args.get("code")
            if creds is None:
                # the new account's TOTP seed must reach a person, never a browser log
                raise HTTPException(400, f"use the terminal: redeem {invitee} CODE "
                                         "(you choose the password; shows the QR)")
            if not isinstance(code, str) or not code:
                raise HTTPException(400, "code required")
            password = secrets.token_urlsafe(18)
            step, raw = call("POST", "/auth/redeem-invite", {},
                             {"username": invitee, "code": code, "password": password})
            uri = raw.get("otpauth") if isinstance(raw, dict) else None
            if isinstance(uri, str) and uri.startswith("otpauth://"):
                local_accounts("add", invitee, json.dumps(
                    {"password": password, "otpauth": uri, "org": "individual"}))
                step["note"] = f"{invitee} saved to the local credential store; Log in works"
            return step
        if action == "audit":
            step, _ = call("GET", f"/assets/{asset()}/audit", auth(), None)
            return step
        if action == "reauth":
            code = args.get("code")
            if not code and creds is not None:
                code = local_accounts("code", body.user)
            if not isinstance(code, str) or not code:
                raise HTTPException(400, "code required")
            step, _ = call("POST", "/auth/reauth", auth(), {"code": code})
            return step
        raise HTTPException(400, f"unknown action {action}")

    return app


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="demo_console",
        description="Local-only demo console: binds 127.0.0.1, never the network.",
    )
    parser.add_argument("--api", default="https://127.0.0.1:9443/v1",
                        help="base URL of the local API (v1 included)")
    parser.add_argument("--ca", required=True, help="CA certificate that signed the API server")
    parser.add_argument("--creds", type=Path, default=None,
                        help="local_accounts --out dir; lets the console fetch passwords/codes")
    parser.add_argument("--port", type=int, default=8088)
    args = parser.parse_args()
    token = secrets.token_urlsafe(24)
    app = create_console(args.api, args.ca, args.creds, token)
    print(f"Demo console: http://127.0.0.1:{args.port}/  (local only)")
    uvicorn.run(app, host="127.0.0.1", port=args.port)


if __name__ == "__main__":
    main()

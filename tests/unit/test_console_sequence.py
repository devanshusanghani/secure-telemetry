"""Unit tests for the demo console live sequence diagram (static/sequence.js)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

ROOT = Path(__file__).resolve().parents[2]
STATIC = ROOT / "tools" / "demo_console" / "static"
NODE = shutil.which("node")

SKIP_NODE = pytest.mark.skipif(NODE is None, reason="node not installed")

RUN_SCRIPT = """
const S = require("./tools/demo_console/static/sequence.js");
const f = JSON.parse(process.env.FIXTURE);
const out =
  f.mode === "serverCheck"
    ? f.paths.map((p) => S.serverCheck(f.method, p))
    : S.buildSequence(f.action, f.panel, f.user, f.result);
console.log(JSON.stringify(out));
"""


def run_node(fixture: dict) -> object:
    env = {
        "FIXTURE": json.dumps(fixture),
        "PATH": os.environ.get("PATH", ""),
    }
    proc = subprocess.run(
        [NODE, "-e", RUN_SCRIPT],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=True,
    )
    return json.loads(proc.stdout)


def tls_events() -> list:
    return [
        {"direction": "client->server", "message": "CLIENT_HELLO", "bytes": 1455, "t_ms": 1.2},
        {"direction": "server->client", "message": "SERVER_HELLO", "bytes": 305, "t_ms": 1.4},
        {"direction": "server->client", "message": "ENCRYPTED_EXTENSIONS", "bytes": 12, "t_ms": 1.4},
        {"direction": "server->client", "message": "CERTIFICATE", "bytes": 1200, "t_ms": 1.4},
        {"direction": "server->client", "message": "CERTIFICATE_VERIFY", "bytes": 80, "t_ms": 1.4},
        {"direction": "server->client", "message": "FINISHED", "bytes": 40, "t_ms": 1.5},
        {"direction": "client->server", "message": "FINISHED", "bytes": 40, "t_ms": 1.6},
    ]


def tls_block() -> dict:
    return {
        "version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "server_cert": {
            "san": ["daily-server.research.colostate.edu"],
            "sha256": "abc",
            "subject": ["CN=daily-server"],
        },
        "trace": "recorded",
    }


def step(method: str, path: str, status: int, body: dict) -> dict:
    return {
        "request": {"method": method, "path": path},
        "status": status,
        "body": body,
        "tls": tls_block(),
        "events": tls_events(),
    }


LOGIN_STEP = step("POST", "/auth/login", 200, {"mfa_token": "***"})
MFA_STEP = step("POST", "/auth/mfa", 200, {"session": "***"})

LOGIN = {
    "user": "owner",
    "ok": True,
    "steps": [LOGIN_STEP, MFA_STEP],
}

TLS_LABELS = [
    "ClientHello",
    "ServerHello",
    "EncryptedExtensions",
    "Certificate",
    "CertificateVerify",
    "Finished",
    "Finished",
]


def labels(messages: list) -> list:
    return [m["label"] for m in messages]


def kind_of(messages: list, kind: str) -> list:
    return [m for m in messages if m["kind"] == kind]


@SKIP_NODE
def test_login_sequence_starts_in_the_browser_and_ends_with_the_session_kept():
    msgs = run_node({"mode": "build", "action": "login", "panel": "Person A", "user": "owner", "result": LOGIN})
    first = msgs[0]
    assert first["from"] == "browser"
    assert first["to"] == "console"
    assert first["kind"] == "request"
    assert "Person A" in first["label"]
    assert "owner" in first["label"]
    last = msgs[-1]
    assert last["from"] == "console"
    assert last["to"] == "browser"
    assert last["kind"] == "reply"
    assert "session stays in the console" in last["label"]


@SKIP_NODE
def test_every_handshake_message_is_drawn_in_order():
    msgs = run_node({"mode": "build", "action": "login", "panel": "Person A", "user": "owner", "result": LOGIN})
    tls = kind_of(msgs, "tls")
    assert labels(tls) == TLS_LABELS * 2
    assert (tls[0]["from"], tls[0]["to"]) == ("console", "api")
    assert (tls[1]["from"], tls[1]["to"]) == ("api", "console")
    assert (tls[6]["from"], tls[6]["to"]) == ("console", "api")
    assert (tls[7]["from"], tls[7]["to"]) == ("console", "api")
    assert (tls[13]["from"], tls[13]["to"]) == ("console", "api")


@SKIP_NODE
def test_requests_are_shown_encrypted_with_the_server_check():
    msgs = run_node({"mode": "build", "action": "login", "panel": "Person A", "user": "owner", "result": LOGIN})
    login_idx = labels(msgs).index("POST /v1/auth/login (encrypted)")
    mfa_idx = labels(msgs).index("POST /v1/auth/mfa (encrypted)")
    assert msgs[login_idx]["from"] == "console"
    assert msgs[login_idx]["to"] == "api"
    assert msgs[mfa_idx]["from"] == "console"
    assert msgs[mfa_idx]["to"] == "api"

    after_login = msgs[login_idx:mfa_idx]
    checks_login = [m for m in after_login if m["kind"] == "check"]
    assert any(m["from"] == "api" and m["to"] == "store" for m in checks_login)
    assert any("argon2id" in m["label"] for m in checks_login)

    after_mfa = msgs[mfa_idx:]
    checks_mfa = [m for m in after_mfa if m["kind"] == "check"]
    assert any("TOTP" in m["label"] for m in checks_mfa)


@SKIP_NODE
def test_a_denial_is_red():
    result = {
        "user": "owner",
        "ok": False,
        "steps": [step("GET", "/assets/A-S01/latest", 403, {"error": "forbidden"})],
    }
    msgs = run_node({"mode": "build", "action": "latest values", "panel": "Person A", "user": "owner", "result": result})
    api_to_console = [
        m for m in msgs if m["from"] == "api" and m["to"] == "console" and m["kind"] != "tls"
    ]
    assert len(api_to_console) == 1
    assert api_to_console[0]["kind"] == "deny"
    assert api_to_console[0]["label"] == "403 Forbidden · forbidden"
    last = msgs[-1]
    assert last["from"] == "console"
    assert last["to"] == "browser"
    assert last["kind"] == "deny"


@SKIP_NODE
def test_values_are_never_shown():
    body = {"username": "buyer1", "code": "***", "expires": 1.5}
    result = {
        "user": "owner",
        "ok": True,
        "steps": [step("POST", "/invites", 201, body)],
    }
    msgs = run_node({"mode": "build", "action": "invites", "panel": "Person A", "user": "owner", "result": result})
    replies = [m for m in msgs if m["kind"] == "reply" and m["from"] == "api"]
    assert any(m["label"] == "201 Created · {username, code, expires}" for m in replies)
    for m in msgs:
        assert "buyer1" not in m["label"]


@SKIP_NODE
def test_a_failed_connection_is_one_red_arrow():
    result = {
        "user": "owner",
        "ok": False,
        "steps": [{"request": {"method": "GET", "path": "/me"}, "status": 0,
                   "body": {"error": "ConnectionRefusedError"}, "tls": {}, "events": []}],
    }
    msgs = run_node({"mode": "build", "action": "me", "panel": "Person A", "user": "owner", "result": result})
    denies = [m for m in kind_of(msgs, "deny") if m["from"] == "console" and m["to"] == "api"]
    assert len(denies) == 1
    assert "connection failed" in denies[0]["label"]


@SKIP_NODE
def test_server_checks_cover_every_console_route():
    routes = [
        ("POST", "/auth/login", "argon2id"),
        ("POST", "/auth/mfa", "TOTP"),
        ("POST", "/auth/reauth", "sensitive actions"),
        ("POST", "/auth/redeem-invite", "Individual account"),
        ("POST", "/invites", "24 h"),
        ("GET", "/me", "role per vehicle"),
        ("GET", "/assets/X/access", "owner"),
        ("GET", "/assets/X/audit", "audit events"),
        ("GET", "/assets/X/latest", "PDP"),
        ("POST", "/assets/X/enroll", "one-time code"),
        ("POST", "/assets/X/grants", "epoch"),
        ("POST", "/assets/X/transfers", "offer stored"),
        ("POST", "/transfers/X/accept", "epoch + 1"),
    ]
    for method, path, needle in routes:
        got = run_node({"mode": "serverCheck", "method": method, "paths": [path]})
        assert needle in got[0]
        assert got[0] != "PDP decision · audit"

    unknown = run_node({"mode": "serverCheck", "method": "GET", "paths": ["/nope/whatever"]})
    assert unknown[0] == "PDP decision · audit"


def test_page_loads_the_diagram_before_the_app():
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    assert '<div id="sequence">' in html
    seq_pos = html.index("sequence.js")
    app_pos = html.index("app.js")
    assert seq_pos < app_pos

    app_js = (STATIC / "app.js").read_text(encoding="utf-8")
    assert "globalThis.ConsoleSequence" in app_js
    assert ".buildSequence(" in app_js and ".pendingSequence(" in app_js
    assert "try {" in app_js  # a diagram error never stops a panel (review: Fable)

    seq_js = (STATIC / "sequence.js").read_text(encoding="utf-8")
    assert "innerHTML" not in seq_js

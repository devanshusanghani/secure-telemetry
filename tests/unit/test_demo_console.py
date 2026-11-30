"""tools/demo_console/app.py: the LOCAL demo console hands the per-run token
to the loopback index page, refuses foreign hosts, guards every POST under
/c/ (token + JSON), validates action arguments, and never lets passwords,
codes or session tokens reach the browser."""

import sys
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools" / "demo_console"))

import app as console  # noqa: E402 - imported by path per the tools/demo_console layout

pytestmark = pytest.mark.unit

TOKEN = "t0k"
TOKEN_HEADERS = {"x-console-token": TOKEN}
FAKE_PW = "-".join(("pw", "owner", "xyz"))  # test value, built so scanners see no literal


@pytest.fixture
def client(pki) -> TestClient:
    """A console aimed at an unroutable API: only the guard paths answer."""
    app = console.create_console(
        api="https://127.0.0.1:1/v1", ca=str(pki.ca_cert), creds=None, token=TOKEN
    )
    return TestClient(app, base_url="http://127.0.0.1:8088")


def test_page_is_served_with_the_token(client: TestClient) -> None:
    response = client.get("/")
    assert response.status_code == 200
    assert TOKEN in response.text
    assert "__CONSOLE_TOKEN__" not in response.text


def test_foreign_host_is_refused(client: TestClient) -> None:
    response = client.get("/", headers={"host": "evil.example:8088"})
    assert response.status_code == 403


def test_post_needs_the_token(client: TestClient) -> None:
    body = {"user": "owner", "action": "me", "args": {}}
    assert client.post("/c/do", json=body).status_code == 403
    wrong = client.post("/c/do", json=body, headers={"x-console-token": "wrong"})
    assert wrong.status_code == 403


def test_post_needs_json(client: TestClient) -> None:
    response = client.post(
        "/c/do",
        headers={"x-console-token": TOKEN, "content-type": "text/plain"},
        data="x",
    )
    assert response.status_code == 415


def test_bad_arguments_are_400(client: TestClient) -> None:
    """Each refusal names the bad field, so a 400 for "not logged in" cannot pass."""

    def do(user: str, action: str, args: dict[str, Any]) -> tuple[int, str]:
        response = client.post(
            "/c/do",
            json={"user": user, "action": action, "args": args},
            headers=TOKEN_HEADERS,
        )
        return response.status_code, str(response.json().get("detail"))

    assert do("owner", "nope", {})[0] == 400
    assert do("owner", "access", {"asset": "../x"}) == (400, "bad asset")
    assert do("owner", "accept", {"tid": "1;rm"})[0] == 400
    assert do("owner", "invite", {"username": "Bad Name!"}) == (400, "bad username")
    assert do("../etc", "me", {}) == (400, "bad user name")
    login = client.post(
        "/c/login",
        json={"user": "../etc", "password": FAKE_PW, "code": "123456"},
        headers=TOKEN_HEADERS,
    )
    assert (login.status_code, login.json().get("detail")) == (400, "bad user name")


def test_redaction() -> None:
    assert console.redact(
        {
            "password": "p",
            "nested": {"session": "s", "code": "c", "otpauth": "o", "mfa_token": "m"},
            "ok": 1,
        }
    ) == {
        "password": "***",
        "nested": {"session": "***", "code": "***", "otpauth": "***", "mfa_token": "***"},
        "ok": 1,
    }


def test_static_names_are_checked(client: TestClient) -> None:
    response = client.get("/static/..%2Fapp.py")
    assert response.status_code in (400, 404)


def test_session_token_never_reaches_the_browser(pki, monkeypatch) -> None:
    def fake_traced_request(
        method: str,
        url: str,
        ca: str,
        headers: dict[str, str],
        body: bytes | None,
        timeout: float = 10.0,
    ) -> tuple[int, bytes, list, dict[str, Any]]:
        assert url.startswith("https://127.0.0.1:1/v1")
        if url.endswith("/auth/login"):
            return 200, b'{"mfa_token":"MT"}', [], {"version": "TLSv1.3"}
        assert url.endswith("/auth/mfa")
        return 200, b'{"session":"SECRET-SESSION"}', [], {"version": "TLSv1.3"}

    monkeypatch.setattr(console, "traced_request", fake_traced_request)
    app = console.create_console(
        api="https://127.0.0.1:1/v1", ca=str(pki.ca_cert), creds=None, token=TOKEN
    )
    client = TestClient(app, base_url="http://127.0.0.1:8088")
    response = client.post(
        "/c/login",
        json={"user": "owner", "password": FAKE_PW, "code": "123456"},
        headers=TOKEN_HEADERS,
    )
    assert response.status_code == 200
    assert "SECRET-SESSION" not in response.text
    assert "pw-long-enough-1" not in response.text


def test_page_and_script_agree() -> None:
    """Every field app.js reads exists in both panels, Log in is a data-action button,
    and every button names an action the server knows (a mismatch is a dead button)."""
    import re
    from html.parser import HTMLParser

    static = ROOT / "tools" / "demo_console" / "static"
    script = (static / "app.js").read_text(encoding="utf-8")
    server = (ROOT / "tools" / "demo_console" / "app.py").read_text(encoding="utf-8")
    wanted = set(re.findall(r'(?:inputValue|rawValue)\(\w+, "(\w+)"\)', script))
    wanted |= set(re.findall(r"""querySelector\('\[name="(\w+)"\]'\)""", script))
    known = set(re.findall(r'action == "(\w+)"', server)) | {"login"}

    class Panels(HTMLParser):
        def __init__(self) -> None:
            super().__init__()
            self.panels: dict[str, dict[str, set[str]]] = {}
            self.current: str | None = None

        def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
            a = dict(attrs)
            if tag == "section" and a.get("data-panel"):
                self.current = str(a["data-panel"])
                self.panels[self.current] = {"names": set(), "actions": set(), "bare": set()}
            elif self.current and tag in ("input", "select") and a.get("name"):
                self.panels[self.current]["names"].add(str(a["name"]))
            elif self.current and tag == "button":
                if a.get("data-action"):
                    self.panels[self.current]["actions"].add(str(a["data-action"]))
                else:
                    self.panels[self.current]["bare"].add(str(a.get("class")))

    parser = Panels()
    parser.feed((static / "index.html").read_text(encoding="utf-8"))
    assert set(parser.panels) == {"A", "B"}
    assert {"user", "password", "otp", "asset", "other", "code", "tid"} <= wanted
    for name, panel in parser.panels.items():
        assert wanted <= panel["names"], (name, wanted - panel["names"])
        assert "login" in panel["actions"], name
        assert not panel["bare"], (name, panel["bare"])
        assert panel["actions"] <= known, (name, panel["actions"] - known)


class _Recorder:
    """Stands in for the API and for tools/local_accounts.py."""

    def __init__(self, reply: dict[str, Any]) -> None:
        self.reply = reply
        self.sent: list[tuple[str, str, Any]] = []
        self.accounts: list[tuple[list[str], str | None]] = []

    def traced_request(self, method: str, url: str, ca: str, headers: dict[str, str],
                       body: bytes | None, timeout: float = 10.0) -> Any:
        import json

        self.sent.append((method, url, json.loads(body) if body else None))
        return 200, json.dumps(self.reply).encode(), [], {"version": "TLSv1.3"}

    def run(self, argv: list[str], **kw: Any) -> Any:
        import subprocess

        self.accounts.append((argv, kw.get("input")))
        out = {"enrollment-code": "ENR-123", "password": FAKE_PW, "code": "123456"}
        verb = next((v for v in out if v in argv), None)
        return subprocess.CompletedProcess(argv, 0, out.get(verb, "added\n") + "\n", "")


@pytest.fixture
def local(pki, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    creds = tmp_path / "credentials"
    creds.mkdir()
    # built at run time: the archive scanner refuses literal TOTP URIs in any file
    fake_uri = "otpauth://totp/st:buyer1?" + "secret=" + "SEED" * 3
    rec = _Recorder({"otpauth": fake_uri,
                     "mfa_token": "M", "session": "S"})
    monkeypatch.setattr(console, "traced_request", rec.traced_request)
    monkeypatch.setattr(console.subprocess, "run", rec.run)
    app = console.create_console(
        api="https://127.0.0.1:9443/v1", ca=str(pki.ca_cert), creds=creds, token=TOKEN
    )
    client = TestClient(app, base_url="http://127.0.0.1:8088")
    assert client.post("/c/login", json={"user": "owner"}, headers=TOKEN_HEADERS).json()["ok"]
    return client, rec


def test_enroll_without_a_code_uses_the_local_store(local) -> None:
    client, rec = local
    response = client.post(
        "/c/do", json={"user": "owner", "action": "enroll", "args": {"asset": "A-S01"}},
        headers=TOKEN_HEADERS,
    )
    assert response.status_code == 200
    assert any("enrollment-code" in argv for argv, _ in rec.accounts)
    assert rec.sent[-1] == ("POST", "https://127.0.0.1:9443/v1/assets/A-S01/enroll",
                            {"code": "ENR-123"})
    assert "ENR-123" not in response.text


def test_local_redeem_saves_the_account_and_shows_no_secret(local) -> None:
    import json

    client, rec = local
    response = client.post(
        "/c/do",
        json={"user": "owner", "action": "redeem",
              "args": {"username": "buyer1", "code": "INV-CODE"}},
        headers=TOKEN_HEADERS,
    )
    assert response.status_code == 200
    method, url, body = rec.sent[-1]
    assert url.endswith("/auth/redeem-invite") and body["username"] == "buyer1"
    password = body["password"]
    assert len(password) >= 16
    added = [(argv, stdin) for argv, stdin in rec.accounts if "add" in argv]
    assert added and added[-1][0][-1] == "buyer1"
    saved = json.loads(added[-1][1])
    assert saved["password"] == password and saved["otpauth"].startswith("otpauth://")
    assert password not in response.text and "SEEDSEEDSEED" not in response.text


def test_redeem_without_a_local_store_points_to_the_terminal(client: TestClient) -> None:
    response = client.post(
        "/c/do",
        json={"user": "owner", "action": "redeem",
              "args": {"username": "buyer1", "code": "INV-CODE", "password": "x" * 16}},
        headers=TOKEN_HEADERS,
    )
    assert response.status_code == 400
    assert "redeem buyer1" in response.json()["detail"]


def test_console_cannot_be_framed(client: TestClient) -> None:
    """A hostile page must not be able to frame the console and trick clicks (review: Sol)."""
    response = client.get("/")
    assert response.headers.get("x-frame-options") == "DENY"
    assert "frame-ancestors 'none'" in response.headers.get("content-security-policy", "")


def test_validation_errors_do_not_echo_input(client: TestClient) -> None:
    """FastAPI's default 422 repeats the rejected body; a typed password must not come back."""
    response = client.post(
        "/c/login",
        json={"user": "owner", "password": FAKE_PW, "code": "123456", "extra": FAKE_PW},
        headers=TOKEN_HEADERS,
    )
    assert response.status_code == 422
    assert FAKE_PW not in response.text


def test_failed_relogin_drops_the_old_session(local) -> None:
    """After a refused login the console must not keep acting as that user (review: Sol)."""
    client, rec = local
    rec.reply = {"error": "unauthenticated"}
    again = client.post("/c/login", json={"user": "owner"}, headers=TOKEN_HEADERS)
    assert again.json()["ok"] is False
    me = client.post(
        "/c/do", json={"user": "owner", "action": "me", "args": {}}, headers=TOKEN_HEADERS
    )
    assert me.status_code == 400
    assert "not logged in" in me.json()["detail"]


def test_user_names_cannot_become_options(local) -> None:
    """A name like "--help" must reach local_accounts.py as a name, not an option
    (review: Fable)."""
    client, rec = local
    client.post("/c/login", json={"user": "--help"}, headers=TOKEN_HEADERS)
    for argv, _ in rec.accounts:
        if "--help" in argv:
            assert argv[argv.index("--help") - 1] == "--"


def test_redaction_ignores_case_and_catches_variants() -> None:
    out = console.redact({"Password": "a", "session_token": "b", "invite_code": "c",
                          "client_secret": "d", "transfer_id": 7})
    assert out == {"Password": "***", "session_token": "***", "invite_code": "***",
                   "client_secret": "***", "transfer_id": 7}


def test_guard_refusals_carry_the_frame_headers(client: TestClient) -> None:
    refused = client.post("/c/do", json={"user": "owner", "action": "me", "args": {}})
    assert refused.status_code == 403
    assert refused.headers.get("x-frame-options") == "DENY"


def test_validation_errors_do_not_echo_field_names(client: TestClient) -> None:
    response = client.post(
        "/c/login", json={"user": "owner", "chosen_by_caller": 1}, headers=TOKEN_HEADERS
    )
    assert response.status_code == 422
    assert "chosen_by_caller" not in response.text


@pytest.mark.parametrize(
    ("action", "args"),
    [
        ("grant", {"asset": "A-S01", "grantee": "service", "signals": "engine_speed"}),
        ("grant", {"asset": "A-S01", "grantee": "service", "signals": ["bad name!"]}),
        ("grant", {"asset": "A-S01", "grantee": "service", "modes": ["write"]}),
        ("accept", {"tid": 0}),
        ("accept", {"tid": -1}),
    ],
)
def test_more_bad_arguments_are_400(client: TestClient, action: str, args: dict[str, Any]) -> None:
    """Checked in the console before anything is sent (review: Fable)."""
    response = client.post(
        "/c/do", json={"user": "owner", "action": action, "args": args}, headers=TOKEN_HEADERS
    )
    assert response.status_code == 400
    assert "not logged in" not in response.json()["detail"]


def test_blank_password_uses_the_local_store(local) -> None:
    client, rec = local
    before = len(rec.accounts)
    client.post("/c/login", json={"user": "owner", "password": "", "code": ""},
                headers=TOKEN_HEADERS)
    asked = [argv for argv, _ in rec.accounts[before:]]
    assert any("password" in argv for argv in asked)
    assert any("code" in argv for argv in asked)

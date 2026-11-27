"""Integration tests for the reader/owner HTTPS API (Task 8)."""

from __future__ import annotations

import http.client
import json
import secrets
import socket
import ssl
import threading
import time
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pyotp
import pytest
from fastapi.testclient import TestClient

from secure_telemetry import auth, db, ownership, storage
from secure_telemetry.api import create_app
from secure_telemetry.api_main import build_server
from secure_telemetry.model import Subject
from secure_telemetry.storage import Sample, SampleCipher, store_samples

pytestmark = pytest.mark.integration
PASSWORD = "correct horse battery staple"
NOW = 1_800_000_000.0


class FakeClock:
    def __init__(self, value: float = NOW) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


@dataclass
class ApiEnv:
    client: TestClient
    db_path: Path
    db_key: Path
    row_key: Path
    clock: FakeClock
    enroll_codes: dict[str, str]

    def conn(self):
        return db.connect(self.db_path, self.db_key)


def _key(path: Path) -> Path:
    path.write_bytes(secrets.token_bytes(32))
    path.chmod(0o600)
    return path


@pytest.fixture
def api_env(tmp_path: Path) -> Iterator[ApiEnv]:
    db_key = _key(tmp_path / "k_db.bin")
    row_key = _key(tmp_path / "k_row.bin")
    db_path = tmp_path / "api.db"
    clock = FakeClock()
    conn = db.connect(db_path, db_key)
    users: dict[str, int] = {}
    for username, org, kind in (
        ("admin", "individual", "admin"),
        ("owner", "individual", "person"),
        ("service", "service", "person"),
        ("maker", "manufacturer", "person"),
        ("dealer", "dealer", "person"),
        ("buyer", "individual", "person"),
    ):
        users[username], _ = auth.create_user(conn, username, PASSWORD, org, kind)
    admin = Subject("admin", users["admin"], None, clock())
    codes = {
        asset: ownership.register_asset(conn, admin, asset, clock())
        for asset in ("A-ENG-45", "A-BRK-51")
    }
    owner = Subject("person", users["owner"], None, clock())
    ownership.enroll(conn, owner, "A-ENG-45", codes["A-ENG-45"], clock())
    cipher = SampleCipher(row_key)
    store_samples(
        conn,
        cipher,
        [
            Sample("A-ENG-45", 1, "engine_speed", 1, clock() - 5, 800.0),
            Sample("A-ENG-45", 1, "coolant_temp", 2, clock() - 4, 90.0),
            Sample("A-ENG-45", 1, "oil_pressure", 3, clock() - 20, 300.0),
        ],
    )
    conn.close()
    with TestClient(
        create_app(db_path, db_key, row_key, clock), raise_server_exceptions=False
    ) as client:
        yield ApiEnv(client, db_path, db_key, row_key, clock, codes)


def login(env: ApiEnv, username: str) -> dict[str, str]:
    first = env.client.post("/v1/auth/login", json={"username": username, "password": PASSWORD})
    assert first.status_code == 200, first.text
    conn = env.conn()
    secret = str(
        conn.execute("SELECT totp_secret FROM users WHERE username=?", (username,)).fetchone()[0]
    )
    conn.close()
    code = pyotp.TOTP(secret).at(env.clock())
    second = env.client.post(
        "/v1/auth/mfa", json={"mfa_token": first.json()["mfa_token"], "code": code}
    )
    assert second.status_code == 200, second.text
    return {"Authorization": f"Bearer {second.json()['session']}"}


def grant(
    env: ApiEnv,
    owner_headers: dict[str, str],
    grantee: str,
    signals: list[str],
    modes: list[str] | None = None,
) -> int:
    response = env.client.post(
        "/v1/assets/A-ENG-45/grants",
        headers=owner_headers,
        json={
            "grantee": grantee,
            "signals": signals,
            "modes": modes or ["stored", "live"],
            "not_after": env.clock() + 3600,
        },
    )
    assert response.status_code == 201, response.text
    return int(response.json()["grant_id"])


def test_no_registration_route(api_env: ApiEnv) -> None:
    response = api_env.client.post("/v1/auth/register", json={})
    assert response.status_code == 404
    assert response.json() == {"error": "not_found"}
    schema = api_env.client.get("/v1/openapi.json").json()
    assert all("register" not in path for path in schema["paths"])


def test_unauthenticated_401(api_env: ApiEnv) -> None:
    response = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry", params=[("signal", "engine_speed")]
    )
    assert response.status_code == 401
    assert response.json() == {"error": "unauthenticated"}


def test_reads_filtered_to_granted_signals(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    grant(api_env, owner, "service", ["engine_speed"])
    service = login(api_env, "service")
    allowed = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry",
        headers=service,
        params=[("signal", "engine_speed")],
    )
    denied = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry",
        headers=service,
        params=[("signal", "coolant_temp")],
    )
    assert allowed.status_code == 200
    assert {sample["signal"] for sample in allowed.json()["samples"]} == {"engine_speed"}
    assert denied.status_code == 403 and denied.json() == {"error": "forbidden"}


def test_cross_asset_read_403(api_env: ApiEnv) -> None:
    headers = login(api_env, "owner")
    response = api_env.client.get(
        "/v1/assets/A-BRK-51/telemetry",
        headers=headers,
        params=[("signal", "brake_pedal")],
    )
    assert response.status_code == 403


def test_dealer_and_manufacturer_default_403(api_env: ApiEnv) -> None:
    for username in ("dealer", "maker"):
        headers = login(api_env, username)
        response = api_env.client.get(
            "/v1/assets/A-ENG-45/telemetry",
            headers=headers,
            params=[("signal", "engine_speed")],
        )
        assert response.status_code == 403


def test_owner_reads_audit(api_env: ApiEnv) -> None:
    headers = login(api_env, "owner")
    response = api_env.client.get("/v1/assets/A-ENG-45/audit", headers=headers)
    assert response.status_code == 200
    assert isinstance(response.json()["events"], list)


def test_error_bodies_uniform_no_internals(
    api_env: ApiEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    headers = login(api_env, "owner")

    def explode(*_args, **_kwargs):
        raise RuntimeError("SECRET-SQL-DETAIL")

    monkeypatch.setattr(storage, "load_samples", explode)
    response = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry",
        headers=headers,
        params=[("signal", "engine_speed")],
    )
    assert response.status_code == 500
    assert response.json() == {"error": "internal"}
    assert "SECRET" not in response.text


def test_validation_error_is_400_uniform(api_env: ApiEnv) -> None:
    response = api_env.client.post(
        "/v1/auth/login", json={"username": "owner", "password": PASSWORD, "extra": True}
    )
    assert response.status_code == 400
    assert response.json() == {"error": "bad_request"}


def test_openapi_matches_snapshot(api_env: ApiEnv) -> None:
    actual = api_env.client.get("/v1/openapi.json").json()
    fixture = Path(__file__).parents[1] / "fixtures" / "openapi.json"
    expected = json.loads(fixture.read_text(encoding="utf-8"))

    def surface(schema: dict) -> list[str]:
        return sorted(
            f"{method.upper()} {path}"
            for path, methods in schema["paths"].items()
            for method in methods
            if method.lower() in {"get", "post", "delete", "put", "patch"}
        )

    assert surface(actual) == surface(expected)


def test_latest_only_recent(api_env: ApiEnv) -> None:
    headers = login(api_env, "owner")
    response = api_env.client.get(
        "/v1/assets/A-ENG-45/latest",
        headers=headers,
        params=[("signal", "engine_speed"), ("signal", "oil_pressure")],
    )
    assert response.status_code == 200
    assert {sample["signal"] for sample in response.json()["samples"]} == {"engine_speed"}


def test_window_over_24h_400(api_env: ApiEnv) -> None:
    headers = login(api_env, "owner")
    response = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry",
        headers=headers,
        params=[("signal", "engine_speed"), ("since", 0), ("until", 86401)],
    )
    assert response.status_code == 400
    assert response.json() == {"error": "bad_request"}


@pytest.mark.parametrize("bound", ["nan", "inf", "-inf"])
def test_non_finite_window_400(api_env: ApiEnv, bound: str) -> None:
    headers = login(api_env, "owner")
    response = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry",
        headers=headers,
        params=[("signal", "engine_speed"), ("since", bound)],
    )
    assert response.status_code == 400
    assert response.json() == {"error": "bad_request"}


def _free_port() -> int:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return int(listener.getsockname()[1])


def test_api_tls13_only(api_env: ApiEnv, pki) -> None:
    pki.server_key.chmod(0o600)
    port = _free_port()
    server = build_server(
        "127.0.0.1",
        port,
        pki.server_cert,
        pki.server_key,
        api_env.db_path,
        api_env.db_key,
        api_env.row_key,
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    assert server.started
    try:
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert))
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        conn = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=5)
        conn.request("GET", "/v1/assets/A-ENG-45/telemetry?signal=engine_speed")
        response = conn.getresponse()
        assert response.status == 401
        assert json.loads(response.read()) == {"error": "unauthenticated"}
        conn.close()

        legacy = ssl.create_default_context(cafile=str(pki.ca_cert))
        legacy.maximum_version = ssl.TLSVersion.TLSv1_2
        with (
            pytest.raises(ssl.SSLError),
            socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
        ):
            legacy.wrap_socket(raw, server_hostname="localhost")
    finally:
        server.should_exit = True
        thread.join(10)


def test_parallel_requests_never_500(api_env: ApiEnv, pki) -> None:
    """Real uvicorn: overlapping requests must not trip SQLite thread checks."""
    pki.server_key.chmod(0o600)
    port = _free_port()
    server = build_server(
        "127.0.0.1", port, pki.server_cert, pki.server_key,
        api_env.db_path, api_env.db_key, api_env.row_key,
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    assert server.started
    statuses: list[int] = []
    lock = threading.Lock()

    def client() -> None:
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert))
        for _ in range(25):
            conn = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=10)
            conn.request("GET", "/v1/assets/A-ENG-45/telemetry?signal=engine_speed")
            status = conn.getresponse().status
            conn.close()
            with lock:
                statuses.append(status)

    try:
        workers = [threading.Thread(target=client) for _ in range(8)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(60)
    finally:
        server.should_exit = True
        thread.join(10)
    assert len(statuses) == 200
    assert set(statuses) == {401}, {s: statuses.count(s) for s in set(statuses)}


def test_telemetry_cap_returns_newest_and_flags_truncation(
    api_env: ApiEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    from secure_telemetry import api as api_module

    monkeypatch.setattr(api_module, "MAX_TELEMETRY_ROWS", 1)
    owner = login(api_env, "owner")
    capped = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry",
        headers=owner,
        params=[("signal", "engine_speed"), ("signal", "coolant_temp")],
    )
    assert capped.status_code == 200
    body = capped.json()
    assert body["truncated"] is True
    assert [s["signal"] for s in body["samples"]] == ["coolant_temp"]  # the newest row
    monkeypatch.setattr(api_module, "MAX_TELEMETRY_ROWS", 10)
    full = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry", headers=owner, params=[("signal", "engine_speed")]
    ).json()
    assert full["truncated"] is False


def test_allowed_reads_are_audited_for_the_owner(api_env: ApiEnv) -> None:
    """STR-015: the owner can see who read their data, not only who was refused."""
    owner = login(api_env, "owner")
    grant(api_env, owner, "service", ["coolant_temp"])
    service = login(api_env, "service")
    assert api_env.client.get(
        "/v1/assets/A-ENG-45/latest", headers=service, params=[("signal", "coolant_temp")]
    ).status_code == 200
    assert api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry", headers=owner, params=[("signal", "engine_speed")]
    ).status_code == 200
    events = api_env.client.get("/v1/assets/A-ENG-45/audit", headers=owner).json()["events"]
    seen = {(e["actor"], e["action"], e["outcome"]) for e in events}
    assert ("service", "read_live", "allow") in seen
    assert ("owner", "read_stored", "allow") in seen
    again = api_env.client.get("/v1/assets/A-ENG-45/audit", headers=owner).json()["events"]
    assert ("owner", "read_audit", "allow") in {(e["actor"], e["action"], e["outcome"]) for e in again}


def test_grant_listing_hides_other_epochs(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    grant(api_env, owner, "service", ["engine_speed"])
    conn = api_env.conn()
    conn.execute("UPDATE grants SET epoch = 0")  # a row left from another ownership epoch
    conn.commit()
    conn.close()
    listed = api_env.client.get("/v1/assets/A-ENG-45/grants", headers=owner).json()
    assert listed == []


def test_route_exception_does_not_escape_the_app(
    api_env: ApiEnv, monkeypatch: pytest.MonkeyPatch
) -> None:
    """An exception that escapes the ASGI app is what makes uvicorn log a traceback."""
    headers = login(api_env, "owner")

    def explode(*_args, **_kwargs):
        raise RuntimeError("SECRET-SQL-DETAIL")

    monkeypatch.setattr(storage, "load_samples", explode)
    strict = TestClient(
        create_app(api_env.db_path, api_env.db_key, api_env.row_key, api_env.clock),
        raise_server_exceptions=True,
    )
    response = strict.get(
        "/v1/assets/A-ENG-45/telemetry", headers=headers, params=[("signal", "engine_speed")]
    )
    assert response.status_code == 500 and response.json() == {"error": "internal"}


def test_oversized_request_body_refused_before_parsing(api_env: ApiEnv) -> None:
    big = {"username": "owner", "password": "A" * 200_000}
    response = api_env.client.post("/v1/auth/login", json=big)
    assert response.status_code == 413 and response.json() == {"error": "too_large"}


def test_overlong_fields_are_400(api_env: ApiEnv) -> None:
    response = api_env.client.post(
        "/v1/auth/login", json={"username": "owner", "password": "A" * 5000}
    )
    assert response.status_code == 400 and response.json() == {"error": "bad_request"}


def test_parallel_authenticated_reads_and_writes_never_500(api_env: ApiEnv, pki) -> None:
    """Real uvicorn, real sessions: every request writes (last_seen, audit), some take
    BEGIN IMMEDIATE (grants). Overlap must queue on the busy timeout, never 500."""
    owner = login(api_env, "owner")
    pki.server_key.chmod(0o600)
    port = _free_port()
    server = build_server(
        "127.0.0.1", port, pki.server_cert, pki.server_key,
        api_env.db_path, api_env.db_key, api_env.row_key,
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.time() + 10
    while not server.started and time.time() < deadline:
        time.sleep(0.02)
    statuses: list[int] = []
    lock = threading.Lock()
    calls = [
        ("GET", "/v1/assets/A-ENG-45/telemetry?signal=engine_speed", owner, None),
        ("GET", "/v1/assets/A-ENG-45/latest?signal=coolant_temp", owner, None),
        ("GET", "/v1/assets/A-ENG-45/grants", owner, None),
        ("GET", "/v1/assets/A-ENG-45/audit", owner, None),
    ]

    def client(i: int) -> None:
        ctx = ssl.create_default_context(cafile=str(pki.ca_cert))
        for j in range(12):
            method, path, headers, body = calls[(i + j) % len(calls)]
            conn = http.client.HTTPSConnection("localhost", port, context=ctx, timeout=20)
            conn.request(method, path, body=body, headers=headers)
            status = conn.getresponse().status
            conn.close()
            with lock:
                statuses.append(status)

    try:
        workers = [threading.Thread(target=client, args=(i,)) for i in range(8)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(120)
    finally:
        server.should_exit = True
        thread.join(10)
    assert len(statuses) == 96
    assert 500 not in statuses, {s: statuses.count(s) for s in set(statuses)}
    assert set(statuses) == {200}, {s: statuses.count(s) for s in set(statuses)}

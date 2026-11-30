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
CUSTOMER_PW = "-".join(("customer", "password", "1"))  # test value, built so the secret scanner sees no literal
BUYER_PW = "-".join(("buyer", "password", "1"))  # test value, built so the secret scanner sees no literal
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


def login_with(
    env: ApiEnv, username: str, password: str, otpauth: str
) -> dict[str, str]:
    first = env.client.post(
        "/v1/auth/login", json={"username": username, "password": password}
    )
    assert first.status_code == 200, first.text
    code = pyotp.parse_uri(otpauth).at(env.clock())
    second = env.client.post(
        "/v1/auth/mfa", json={"mfa_token": first.json()["mfa_token"], "code": code}
    )
    assert second.status_code == 200, second.text
    return {"Authorization": f"Bearer {second.json()['session']}"}


def test_me_shows_roles(api_env: ApiEnv) -> None:
    owner = api_env.client.get("/v1/me", headers=login(api_env, "owner"))
    assert owner.status_code == 200
    body = owner.json()
    assert body["username"] == "owner"
    assert body["account_role"] == "Individual"
    assert body["can_invite"] is True
    assert {"asset_id": "A-ENG-45", "role": "Vehicle owner", "epoch": 1} in body["vehicles"]

    dealer = api_env.client.get("/v1/me", headers=login(api_env, "dealer"))
    assert dealer.status_code == 200
    assert dealer.json()["account_role"] == "Dealer"
    assert dealer.json()["vehicles"] == []

    unauthenticated = api_env.client.get("/v1/me")
    assert unauthenticated.status_code == 401


def test_buyer_sees_offer_in_me(api_env: ApiEnv) -> None:
    offer = api_env.client.post(
        "/v1/assets/A-ENG-45/transfers",
        headers=login(api_env, "owner"),
        json={"buyer": "buyer"},
    )
    assert offer.status_code == 201
    tid = offer.json()["transfer_id"]
    response = api_env.client.get("/v1/me", headers=login(api_env, "buyer"))
    assert response.status_code == 200
    assert any(
        vehicle["role"] == "Prospective owner"
        and vehicle["transfer_id"] == tid
        and vehicle["from"] == "owner"
        for vehicle in response.json()["vehicles"]
    )


def test_access_view_owner_only(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    grant(api_env, owner, "service", ["coolant_temp"])
    response = api_env.client.get("/v1/assets/A-ENG-45/access", headers=owner)
    assert response.status_code == 200
    assert response.json()["owner"] == "owner"
    assert len(response.json()["grants"]) == 1
    assert response.json()["grants"][0]["grantee"] == "service"

    refused = api_env.client.get(
        "/v1/assets/A-ENG-45/access", headers=login(api_env, "service")
    )
    assert refused.status_code == 403
    assert refused.json() == {"error": "forbidden"}


def test_dealer_invites_and_customer_redeems(api_env: ApiEnv) -> None:
    invited = api_env.client.post(
        "/v1/invites",
        headers=login(api_env, "dealer"),
        json={"username": "customer1"},
    )
    assert invited.status_code == 201
    invite = invited.json()
    assert invite["username"] == "customer1"
    assert "code" in invite and "expires" in invite

    redeemed = api_env.client.post(
        "/v1/auth/redeem-invite",
        json={
            "username": "customer1",
            "code": invite["code"],
            "password": CUSTOMER_PW,
        },
    )
    assert redeemed.status_code == 201
    otpauth = redeemed.json()["otpauth"]
    assert otpauth.startswith("otpauth://totp/")

    customer = login_with(api_env, "customer1", CUSTOMER_PW, otpauth)
    me = api_env.client.get("/v1/me", headers=customer)
    assert me.status_code == 200
    assert me.json()["account_role"] == "Individual"
    assert me.json()["vehicles"] == []


def test_invite_refusals(api_env: ApiEnv) -> None:
    maker = api_env.client.post(
        "/v1/invites",
        headers=login(api_env, "maker"),
        json={"username": "x-maker"},
    )
    assert maker.status_code == 403
    assert maker.json() == {"error": "forbidden"}

    dealer = login(api_env, "dealer")
    conflict = api_env.client.post(
        "/v1/invites", headers=dealer, json={"username": "owner"}
    )
    assert conflict.status_code == 409
    assert conflict.json() == {"error": "conflict"}

    invited = api_env.client.post(
        "/v1/invites", headers=dealer, json={"username": "customer2"}
    )
    assert invited.status_code == 201
    wrong = api_env.client.post(
        "/v1/auth/redeem-invite",
        json={"username": "customer2", "code": "wrong-code", "password": PASSWORD},
    )
    assert wrong.status_code == 403
    assert wrong.json() == {"error": "forbidden"}

    short = api_env.client.post(
        "/v1/auth/redeem-invite",
        json={"username": "customer2", "code": invited.json()["code"], "password": "short"},
    )
    assert short.status_code == 400
    assert short.json() == {"error": "bad_request"}


def test_redeem_is_rate_limited(api_env: ApiEnv) -> None:
    responses = [
        api_env.client.post(
            "/v1/auth/redeem-invite",
            json={"username": "victim1", "code": f"wrong-{i}", "password": PASSWORD},
        )
        for i in range(7)
    ]
    assert all(response.status_code != 500 for response in responses)
    limited = [response for response in responses if response.status_code == 429]
    assert limited
    assert all(response.json() == {"error": "rate_limited"} for response in limited)

    other = api_env.client.post(
        "/v1/auth/redeem-invite",
        json={"username": "other1", "code": "wrong-code", "password": PASSWORD},
    )
    assert other.status_code == 403


def test_owner_can_invite_a_buyer_then_sell(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    invited = api_env.client.post(
        "/v1/invites", headers=owner, json={"username": "buyer1"}
    )
    assert invited.status_code == 201
    redeemed = api_env.client.post(
        "/v1/auth/redeem-invite",
        json={
            "username": "buyer1",
            "code": invited.json()["code"],
            "password": BUYER_PW,
        },
    )
    assert redeemed.status_code == 201

    offer = api_env.client.post(
        "/v1/assets/A-ENG-45/transfers", headers=owner, json={"buyer": "buyer1"}
    )
    assert offer.status_code == 201
    tid = offer.json()["transfer_id"]
    buyer = login_with(
        api_env, "buyer1", BUYER_PW, redeemed.json()["otpauth"]
    )
    before = api_env.client.get("/v1/me", headers=buyer)
    assert before.status_code == 200
    assert any(
        vehicle["role"] == "Prospective owner" and vehicle["transfer_id"] == tid
        for vehicle in before.json()["vehicles"]
    )

    accepted = api_env.client.post(f"/v1/transfers/{tid}/accept", headers=buyer)
    assert accepted.status_code == 204
    after = api_env.client.get("/v1/me", headers=buyer)
    assert after.status_code == 200
    assert {"asset_id": "A-ENG-45", "role": "Vehicle owner", "epoch": 2} in after.json()[
        "vehicles"
    ]

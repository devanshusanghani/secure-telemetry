"""Stakeholder needs exercised end to end through the public API."""

from __future__ import annotations

import pyotp
import pytest

from tests.integration.test_api import ApiEnv, api_env, grant, login

__all__ = ["api_env"]

pytestmark = pytest.mark.acceptance


def read(env: ApiEnv, headers: dict[str, str], signal: str = "engine_speed"):
    return env.client.get(
        "/v1/assets/A-ENG-45/telemetry", headers=headers, params=[("signal", signal)]
    )


def test_acc_owner_sees_all_current_signals(api_env: ApiEnv) -> None:
    headers = login(api_env, "owner")
    response = api_env.client.get(
        "/v1/assets/A-ENG-45/telemetry",
        headers=headers,
        params=[("signal", "engine_speed"), ("signal", "coolant_temp")],
    )
    assert response.status_code == 200
    assert {sample["signal"] for sample in response.json()["samples"]} == {
        "engine_speed",
        "coolant_temp",
    }


def test_acc_service_sees_only_service_signals(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    grant(api_env, owner, "service", ["engine_speed"])
    service = login(api_env, "service")
    assert read(api_env, service).status_code == 200
    assert read(api_env, service, "coolant_temp").status_code == 403


def test_acc_manufacturer_sees_nothing_until_granted(api_env: ApiEnv) -> None:
    maker = login(api_env, "maker")
    assert read(api_env, maker, "coolant_temp").status_code == 403
    api_env.clock.advance(30)
    owner = login(api_env, "owner")
    grant(api_env, owner, "maker", ["coolant_temp"])
    assert read(api_env, maker, "coolant_temp").status_code == 200


def test_acc_dealer_cannot_take_over(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    offer = api_env.client.post(
        "/v1/assets/A-ENG-45/transfers", headers=owner, json={"buyer": "buyer"}
    )
    assert offer.status_code == 201
    api_env.clock.advance(30)
    dealer = login(api_env, "dealer")
    attempts = [
        api_env.client.post(
            "/v1/assets/A-ENG-45/transfers", headers=dealer, json={"buyer": "dealer"}
        ),
        api_env.client.post(
            "/v1/assets/A-ENG-45/enroll",
            headers=dealer,
            json={"code": api_env.enroll_codes["A-BRK-51"]},
        ),
        api_env.client.post(f"/v1/transfers/{offer.json()['transfer_id']}/accept", headers=dealer),
        api_env.client.post(
            "/v1/assets/A-ENG-45/grants",
            headers=dealer,
            json={
                "grantee": "service",
                "signals": ["engine_speed"],
                "modes": ["stored"],
                "not_after": api_env.clock() + 3600,
            },
        ),
    ]
    assert [response.status_code for response in attempts] == [403, 403, 403, 403]
    audit = api_env.client.get("/v1/assets/A-ENG-45/audit", headers=owner).json()["events"]
    denied = [event for event in audit if event["actor"] == "dealer" and event["outcome"] == "deny"]
    assert len(denied) >= 4


def test_acc_transfer_cuts_off_old_parties(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    grant(api_env, owner, "service", ["engine_speed"])
    service = login(api_env, "service")
    offer = api_env.client.post(
        "/v1/assets/A-ENG-45/transfers", headers=owner, json={"buyer": "buyer"}
    )
    assert offer.status_code == 201
    api_env.clock.advance(30)
    buyer = login(api_env, "buyer")
    accepted = api_env.client.post(
        f"/v1/transfers/{offer.json()['transfer_id']}/accept", headers=buyer
    )
    assert accepted.status_code == 204
    assert read(api_env, owner).status_code == 403
    assert read(api_env, service).status_code == 403
    assert read(api_env, buyer).status_code == 200


def test_acc_buyer_cannot_see_previous_owner_history(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    offer = api_env.client.post(
        "/v1/assets/A-ENG-45/transfers", headers=owner, json={"buyer": "buyer"}
    )
    api_env.clock.advance(30)
    buyer = login(api_env, "buyer")
    api_env.client.post(f"/v1/transfers/{offer.json()['transfer_id']}/accept", headers=buyer)
    response = read(api_env, buyer)
    assert response.status_code == 200
    assert response.json()["epoch"] == 2
    assert response.json()["samples"] == []


def test_acc_stale_mfa_blocks_transfer_until_reauth(api_env: ApiEnv) -> None:
    owner = login(api_env, "owner")
    api_env.clock.advance(301)
    stale = api_env.client.post(
        "/v1/assets/A-ENG-45/transfers", headers=owner, json={"buyer": "buyer"}
    )
    assert stale.status_code == 403
    conn = api_env.conn()
    secret = str(conn.execute("SELECT totp_secret FROM users WHERE username='owner'").fetchone()[0])
    conn.close()
    code = pyotp.TOTP(secret).at(api_env.clock())
    assert (
        api_env.client.post("/v1/auth/reauth", headers=owner, json={"code": code}).status_code
        == 204
    )
    fresh = api_env.client.post(
        "/v1/assets/A-ENG-45/transfers", headers=owner, json={"buyer": "buyer"}
    )
    assert fresh.status_code == 201

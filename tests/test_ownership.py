"""Model-derived tests; authentication here is explicitly simulated."""

import logging
import secrets
import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

import pytest

from secure_telemetry.ownership import (
    OwnershipError,
    OwnershipService,
    VerifiedIdentity,
)
from secure_telemetry.ownership_storage import OwnershipStore, OwnershipTransaction


class SimulatedMFA:
    def __init__(self):
        self.time = 1000.0
        self.identity = None
        self.failed = False

    def verify(self, credential, asset, scope):
        if self.failed or credential not in {"owner", "buyer", "reader"}:
            raise OwnershipError("authentication_failed")
        return self.identity or VerifiedIdentity(
            credential, True, self.time, self.time + 300, asset, scope
        )

    def is_enrollee(self, subject):
        if self.failed:
            raise OwnershipError("authentication_unavailable")
        return subject in {"owner", "buyer", "reader"}


@pytest.fixture
def setup(tmp_path):
    key = tmp_path / "ownership.key"
    key.write_bytes(secrets.token_bytes(32))
    store = OwnershipStore(tmp_path / "ownership.sqlite3", key)
    auth = SimulatedMFA()
    service = OwnershipService(store, auth, clock=lambda: auth.time)
    token = service.provision("asset", "owner")
    return service, auth, token, store


def enroll(service, token, grants=("initial-reader",)):
    session = service.create_session("asset", "enroll", "owner", token=token)
    service.enroll("asset", session, "owner", token, initial_grants=grants)


def offer(service, buyer="buyer", owner="owner"):
    session = service.create_session("asset", "offer", owner)
    return service.offer("asset", session, owner, buyer)


def accept(service, buyer="buyer"):
    session = service.create_session("asset", "accept", buyer)
    service.accept("asset", session, buyer)


def test_baseline_trace_and_repeat_transfer(setup):
    service, _, token, _ = setup
    state = service.snapshot("asset")
    assert (state.owner, state.version, state.token_valid, state.grants) == (
        None, 0, True, ()
    )
    enroll(service, token)
    state = service.snapshot("asset")
    assert (state.owner, state.version, state.token_valid, state.grants) == (
        "owner", 1, False, ("initial-reader",)
    )
    assert state.sessions == ()
    # Another outstanding owner authorization must also be cleared at cutover.
    stale = service.create_session("asset", "offer", "owner")
    pending = offer(service)
    assert pending.buyer == "buyer" and pending.version == 1
    assert service.snapshot("asset").owner == "owner"
    accept(service)
    state = service.snapshot("asset")
    assert (state.owner, state.version, state.pending, state.grants, state.sessions) == (
        "buyer", 2, None, (), ()
    )
    with pytest.raises(OwnershipError):
        service.offer("asset", stale, "owner", "reader")
    offer(service, buyer="reader", owner="buyer")
    accept(service, "reader")
    assert service.snapshot("asset").version == 3
    with pytest.raises(OwnershipError):
        service.create_session("asset", "enroll", "owner", token=token)


@pytest.mark.parametrize("scope,credential", [
    ("offer", "owner"), ("accept", "buyer"), ("enroll", "outsider")
])
def test_wrong_state_or_identity(setup, scope, credential):
    service, _, token, _ = setup
    before = service.snapshot("asset")
    with pytest.raises(OwnershipError):
        service.create_session("asset", scope, credential, token=token)
    assert service.snapshot("asset") == before


@pytest.mark.parametrize("kind", ["expired", "wrong", "missing", "wrong_asset"])
def test_enrollment_token_denials(setup, kind):
    service, auth, token, _ = setup
    if kind == "expired":
        auth.time += 900
    if kind == "wrong_asset":
        service.provision("other", "owner")
    with pytest.raises(OwnershipError):
        service.create_session(
            "other" if kind == "wrong_asset" else "asset",
            "enroll", "owner",
            token=None if kind == "missing" else "bad" if kind == "wrong" else token,
        )
    assert service.snapshot("asset").owner is None


@pytest.mark.parametrize("change", [
    {"enrollee": False}, {"mfa_at": 699}, {"mfa_at": 700}, {"mfa_at": 1001},
    {"expires_at": 1000}, {"asset": "other"}, {"scope": "offer"},
    {"mfa_at": float("nan")}, {"expires_at": float("inf")},
])
def test_mfa_guards(setup, change):
    service, auth, token, _ = setup
    auth.identity = replace(
        VerifiedIdentity("owner", True, 1000, 1300, "asset", "enroll"), **change
    )
    with pytest.raises(OwnershipError):
        service.create_session("asset", "enroll", "owner", token=token)
    assert service.snapshot("asset").sessions == ()


def test_revalidate_provider_at_consumption(setup):
    service, auth, token, _ = setup
    session = service.create_session("asset", "enroll", "owner", token=token)
    auth.failed = True
    with pytest.raises(OwnershipError, match="authentication_failed"):
        service.enroll("asset", session, "owner", token)
    auth.failed = False
    service.enroll("asset", session, "owner", token)


def test_expired_scoped_session_and_token_at_consumption(setup):
    service, auth, token, _ = setup
    session = service.create_session("asset", "enroll", "owner", token=token)
    auth.time += 300
    with pytest.raises(OwnershipError, match="session_expired"):
        service.enroll("asset", session, "owner", token)
    assert service.snapshot("asset").owner is None


def test_offer_acceptance_denials_and_replay(setup):
    service, _, token, _ = setup
    enroll(service, token)
    before = service.snapshot("asset")
    with pytest.raises(OwnershipError):
        service.create_session("asset", "offer", "reader")
    with pytest.raises(OwnershipError):
        service.create_session("asset", "accept", "buyer")
    assert service.snapshot("asset") == before
    session = service.create_session("asset", "offer", "owner")
    for target in ("owner", "outsider"):
        with pytest.raises(OwnershipError):
            service.offer("asset", session, "owner", target)
    # Wrong operation does not consume the valid offer session.
    with pytest.raises(OwnershipError):
        service.accept("asset", session, "owner")
    service.offer("asset", session, "owner", "buyer")
    with pytest.raises(OwnershipError):
        service.offer("asset", session, "owner", "reader")
    with pytest.raises(OwnershipError):
        service.create_session("asset", "accept", "reader")
    accepted = service.create_session("asset", "accept", "buyer")
    service.accept("asset", accepted, "buyer")
    with pytest.raises(OwnershipError):
        service.accept("asset", accepted, "buyer")
    assert service.snapshot("asset").version == 2


def test_missing_adapter_and_unknown_asset(setup):
    service, _, token, store = setup
    disconnected = OwnershipService(store, None)
    with pytest.raises(OwnershipError, match="authentication_unavailable"):
        disconnected.create_session("asset", "enroll", "owner", token=token)
    with pytest.raises(OwnershipError, match="asset_unknown"):
        service.snapshot("unknown")


def test_authentication_authority_calls_are_outside_ownership_transaction(setup):
    service, auth, token, store = setup

    class IndependentAuthority(SimulatedMFA):
        def _assert_store_unlocked(self):
            with closing(sqlite3.connect(store.path, timeout=0)) as connection:
                connection.execute("BEGIN IMMEDIATE")
                connection.rollback()

        def verify(self, credential, asset, scope):
            self._assert_store_unlocked()
            return super().verify(credential, asset, scope)

        def is_enrollee(self, subject):
            self._assert_store_unlocked()
            return super().is_enrollee(subject)

    authority = IndependentAuthority()
    service._authentication_authority = authority
    enroll_session = service.create_session("asset", "enroll", "owner", token=token)
    service.enroll("asset", enroll_session, "owner", token)
    offer_session = service.create_session("asset", "offer", "owner")
    service.offer("asset", offer_session, "owner", "buyer")
    accept_session = service.create_session("asset", "accept", "buyer")
    service.accept("asset", accept_session, "buyer")
    assert service.snapshot("asset").owner == "buyer"


def test_restart_encryption_and_wrong_key(setup, tmp_path):
    service, auth, token, store = setup
    enroll(service, token)
    offer(service)
    restarted = OwnershipService(OwnershipStore(store.path, store.key_file), auth)
    assert restarted.snapshot("asset") == service.snapshot("asset")
    database = store.path.read_bytes()
    for secret in (token, "initial-reader", "buyer"):
        assert secret.encode() not in database
    wrong = tmp_path / "wrong.key"
    wrong.write_bytes(secrets.token_bytes(32))
    bad = OwnershipService(OwnershipStore(store.path, wrong), auth)
    with pytest.raises(OwnershipError, match="state_integrity"):
        bad.snapshot("asset")
    with closing(sqlite3.connect(store.path)) as connection, connection:
        connection.execute("UPDATE ownership SET envelope = ?", (b"corrupt",))
    with pytest.raises(OwnershipError, match="state_integrity"):
        service.snapshot("asset")


def test_rollback_and_safe_audit(setup, monkeypatch, caplog):
    service, _, token, store = setup
    enroll(service, token)
    offer(service)
    session = service.create_session("asset", "accept", "buyer")
    before = service.snapshot("asset")
    original = OwnershipTransaction.write

    def fail(transaction, payload):
        original(transaction, payload)
        raise sqlite3.OperationalError("injected write failure")

    monkeypatch.setattr(OwnershipTransaction, "write", fail)
    with caplog.at_level(logging.INFO):
        with pytest.raises(OwnershipError, match="state_unavailable"):
            service.accept("asset", session, "buyer")
    assert service.snapshot("asset") == before
    assert token not in caplog.text and session not in caplog.text
    assert "outcome=success" not in caplog.text
    monkeypatch.setattr(OwnershipTransaction, "write", original)
    service.accept("asset", session, "buyer")


@pytest.mark.parametrize("operation", ["enroll", "offer", "accept"])
def test_two_instance_races(setup, operation):
    service, auth, token, store = setup
    other = OwnershipService(OwnershipStore(store.path, store.key_file), auth,
                             clock=lambda: auth.time)
    if operation == "enroll":
        session = service.create_session("asset", "enroll", "owner", token=token)
        second = other.create_session("asset", "enroll", "owner", token=token)
        def run(instance):
            instance.enroll("asset", session if instance is service else second, "owner", token)
    elif operation == "offer":
        enroll(service, token)
        session = service.create_session("asset", "offer", "owner")
        second = other.create_session("asset", "offer", "owner")
        def run(instance):
            instance.offer("asset", session if instance is service else second,
                           "owner", "buyer" if instance is service else "reader")
    else:
        enroll(service, token)
        offer(service)
        session = service.create_session("asset", "accept", "buyer")
        second = other.create_session("asset", "accept", "buyer")
        def run(instance):
            instance.accept("asset", session if instance is service else second, "buyer")

    def attempt(instance):
        try:
            run(instance)
            return "success"
        except OwnershipError as error:
            return error.code

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(attempt, (service, other)))
    assert results.count("success") == 1
    assert service.snapshot("asset").version == (2 if operation == "accept" else 1)


def test_freshness_contract_no_historical_relabel(setup):
    service, _, token, _ = setup
    enroll(service, token)
    old_period = service.snapshot("asset").version
    service.require_version("asset", old_period)
    offer(service)
    accept(service)
    with pytest.raises(OwnershipError, match="stale_authority"):
        service.require_version("asset", old_period)
    service.require_version("asset", 2)
    assert old_period == 1
    assert service.snapshot("asset").grants == ()


def test_provision_cannot_override_owner(setup):
    service, _, token, _ = setup
    enroll(service, token)
    with pytest.raises(OwnershipError, match="asset_exists"):
        service.provision("asset", "buyer")
    assert service.snapshot("asset").owner == "owner"


def test_token_expires_between_creation_and_enrollment(setup):
    service, auth, token, _ = setup
    auth.time += 899
    session = service.create_session("asset", "enroll", "owner", token=token)
    auth.time += 1
    with pytest.raises(OwnershipError, match="enrollment_token_invalid"):
        service.enroll("asset", session, "owner", token)
    assert service.snapshot("asset").owner is None


def test_session_wrong_asset_and_subject(setup):
    service, _, token, _ = setup
    other_token = service.provision("other", "owner")
    session = service.create_session("asset", "enroll", "owner", token=token)
    with pytest.raises(OwnershipError, match="session_unknown"):
        service.enroll("other", session, "owner", other_token)
    with pytest.raises(OwnershipError, match="session_scope_invalid"):
        service.enroll("asset", session, "buyer", token)
    assert service.snapshot("asset").token_valid
    assert service.snapshot("other").token_valid


def test_disconnected_authority_fails_closed(setup, tmp_path):
    service, _, token, store = setup
    enroll(service, token)
    saved = tmp_path / "disconnected.sqlite3"
    store.path.rename(saved)
    with pytest.raises(OwnershipError, match="state_unavailable"):
        service.require_version("asset", 1)
    assert not store.path.exists()
    saved.rename(store.path)
    assert service.snapshot("asset").version == 1


def test_asset_envelope_substitution_is_detected(setup):
    service, _, _, store = setup
    service.provision("other", "buyer")
    with closing(sqlite3.connect(store.path)) as connection, connection:
        connection.execute(
            "UPDATE ownership SET envelope = "
            "(SELECT envelope FROM ownership WHERE asset = 'other') WHERE asset = 'asset'"
        )
    with pytest.raises(OwnershipError, match="state_integrity"):
        service.snapshot("asset")


def test_transaction_current_access_contract(setup):
    service, _, token, _ = setup
    enroll(service, token)
    assert service.check_access(
        "asset", 1, lambda state: "initial-reader" in state.grants
    ).owner == "owner"
    with pytest.raises(OwnershipError, match="access_denied"):
        service.check_access("asset", 1, lambda state: False)
    offer(service)
    accept(service)
    with pytest.raises(OwnershipError, match="stale_authority"):
        service.check_access("asset", 1, lambda state: True)
    with pytest.raises(OwnershipError, match="access_denied"):
        service.check_access("asset", 2, lambda state: "initial-reader" in state.grants)


def test_store_configuration_validation(tmp_path):
    key = tmp_path / "key"
    key.write_bytes(b"short")
    with pytest.raises(ValueError, match="32 bytes"):
        OwnershipStore(tmp_path / "database", key)
    with pytest.raises(ValueError, match="separate"):
        OwnershipStore(key, key)


def test_corrupt_authenticated_document_fails_explicitly(setup):
    service, _, _, store = setup
    with store.transaction("asset") as transaction:
        transaction.write(b'{"owner": "buyer"}')
    with pytest.raises(OwnershipError, match="state_integrity"):
        service.snapshot("asset")


def test_access_decision_serializes_cutover(setup):
    service, auth, token, store = setup
    enroll(service, token)
    offer(service)
    session = service.create_session("asset", "accept", "buyer")
    other = OwnershipService(OwnershipStore(store.path, store.key_file), auth,
                             clock=lambda: auth.time)
    started = threading.Event()
    futures = []

    def commit():
        started.set()
        other.accept("asset", session, "buyer")

    with ThreadPoolExecutor(max_workers=1) as pool:
        def decision(state):
            assert state.version == 1 and state.owner == "owner"
            futures.append(pool.submit(commit))
            assert started.wait(2)
            assert not futures[0].done()
            return True

        service.check_access("asset", 1, decision)
        futures[0].result(timeout=5)
    assert service.snapshot("asset").version == 2

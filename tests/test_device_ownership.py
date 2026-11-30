"""Device-local composition tests; MFA and device availability are simulated."""

import secrets

import pytest

from secure_telemetry.device_ownership import (
    DeviceOwnershipService,
    OwnershipError,
    VerifiedIdentity,
)
from secure_telemetry.ownership_storage import OwnershipTransaction


class DeviceRuntime:
    def __init__(self):
        self.online = True
        self.time = 1000.0

    def available(self):
        return self.online


class SimulatedAuthenticationAuthority:
    def __init__(self, runtime):
        self.runtime = runtime
        self.failed = False

    def verify(self, credential, asset, scope):
        if self.failed:
            raise OwnershipError("authentication_unavailable")
        if credential not in {"owner", "buyer"}:
            raise OwnershipError("authentication_failed")
        return VerifiedIdentity(
            credential, True, self.runtime.time, self.runtime.time + 300, asset, scope
        )

    def is_enrollee(self, subject):
        if self.failed:
            raise OwnershipError("authentication_unavailable")
        return subject in {"owner", "buyer"}


@pytest.fixture
def device(tmp_path):
    key = tmp_path / "device.key"
    key.write_bytes(secrets.token_bytes(32))
    runtime = DeviceRuntime()
    path = tmp_path / "device.sqlite3"
    authentication_authority = SimulatedAuthenticationAuthority(runtime)

    def open_device(initialize=False, asset="asset"):
        return DeviceOwnershipService(
            asset, path, key, authentication_authority, available=runtime.available,
            initialize=initialize, clock=lambda: runtime.time,
        )

    service = open_device(initialize=True)
    token = service.provision("asset", "owner")
    return service, runtime, token, path, open_device


def enroll(service, token):
    session = service.create_session("asset", "enroll", "owner", token=token)
    service.enroll("asset", session, "owner", token, initial_grants=("reader",))


def pending(service):
    session = service.create_session("asset", "offer", "owner")
    service.offer("asset", session, "owner", "buyer")


@pytest.mark.parametrize("phase", ["unowned", "owned", "pending", "transferred"])
def test_outage_preserves_device_record_and_blocks_operations(device, phase):
    service, runtime, token, path, open_device = device
    enroll_session = service.create_session("asset", "enroll", "owner", token=token)
    if phase != "unowned":
        enroll(service, token)
    offer_session = ""
    if phase in {"owned", "pending", "transferred"}:
        offer_session = service.create_session("asset", "offer", "owner")
    accept_session = ""
    if phase in {"pending", "transferred"}:
        pending(service)
        accept_session = service.create_session("asset", "accept", "buyer")
    if phase == "transferred":
        service.accept("asset", accept_session, "buyer")
    before = service.snapshot("asset")
    bytes_before = path.read_bytes()
    runtime.online = False
    operations = [
        lambda: service.snapshot("asset"),
        lambda: service.require_version("asset", before.version),
        lambda: service.check_access("asset", before.version, lambda state: True),
        lambda: service.provision("asset", "owner"),
        lambda: service.create_session("asset", "enroll", "owner", token=token),
        lambda: service.create_session("asset", "offer", "owner"),
        lambda: service.create_session("asset", "accept", "buyer"),
        lambda: service.enroll("asset", enroll_session, "owner", token),
        lambda: service.offer("asset", offer_session, "owner", "buyer"),
        lambda: service.accept("asset", accept_session, "buyer"),
        open_device,
    ]
    for operation in operations:
        with pytest.raises(OwnershipError, match="device_unavailable"):
            operation()
    assert path.read_bytes() == bytes_before
    runtime.time += 60
    runtime.online = True
    assert open_device().snapshot("asset") == before


def test_pending_transfer_resumes_only_on_device(device):
    service, runtime, token, _, open_device = device
    enroll(service, token)
    pending(service)
    session = service.create_session("asset", "accept", "buyer")
    runtime.online = False
    with pytest.raises(OwnershipError, match="device_unavailable"):
        service.accept("asset", session, "buyer")
    runtime.online = True
    restarted = open_device()
    restarted.accept("asset", session, "buyer")
    assert restarted.snapshot("asset").owner == "buyer"
    assert restarted.snapshot("asset").grants == ()


def test_session_expiry_during_device_outage(device):
    service, runtime, token, _, _ = device
    enroll(service, token)
    pending(service)
    session = service.create_session("asset", "accept", "buyer")
    runtime.online = False
    runtime.time += 301
    runtime.online = True
    with pytest.raises(OwnershipError, match="session_expired"):
        service.accept("asset", session, "buyer")
    assert service.snapshot("asset").owner == "owner"
    fresh = service.create_session("asset", "accept", "buyer")
    service.accept("asset", fresh, "buyer")
    assert service.snapshot("asset").version == 2


def test_authentication_authority_can_be_unavailable_while_device_is_online(device):
    service, runtime, token, _, _ = device
    enroll(service, token)
    pending(service)
    before = service.snapshot("asset")
    authority = service._authentication_authority
    authority.failed = True
    assert runtime.online
    with pytest.raises(OwnershipError, match="authentication_unavailable"):
        service.create_session("asset", "accept", "buyer")
    assert runtime.online
    assert service.snapshot("asset") == before


def test_device_binding_survives_restart(device):
    service, _, _, _, open_device = device
    with pytest.raises(OwnershipError, match="wrong_device"):
        service.provision("other", "owner")
    with pytest.raises(OwnershipError, match="wrong_device"):
        service.snapshot("other")
    with pytest.raises(OwnershipError, match="device_binding_invalid"):
        open_device(asset="other")


def test_restart_never_reinitializes_missing_device_record(device):
    _, _, _, path, open_device = device
    retained = path.with_name("retained.sqlite3")
    path.rename(retained)
    with pytest.raises(OwnershipError, match="state_unavailable"):
        open_device()
    assert not path.exists()
    retained.rename(path)
    assert open_device().snapshot("asset").version == 0


def test_outage_during_acceptance_rolls_back(device, monkeypatch):
    service, runtime, token, _, open_device = device
    enroll(service, token)
    pending(service)
    session = service.create_session("asset", "accept", "buyer")
    before = service.snapshot("asset")
    authority = service._authentication_authority
    original = authority.verify

    def disconnect(credential, asset, scope):
        result = original(credential, asset, scope)
        runtime.online = False
        return result

    monkeypatch.setattr(authority, "verify", disconnect)
    with pytest.raises(OwnershipError, match="device_unavailable"):
        service.accept("asset", session, "buyer")
    runtime.online = True
    monkeypatch.setattr(authority, "verify", original)
    assert open_device().snapshot("asset") == before


def test_outage_during_access_decision_fails_closed(device):
    service, runtime, token, _, _ = device
    enroll(service, token)

    def decision(state):
        runtime.online = False
        return True

    with pytest.raises(OwnershipError, match="device_unavailable"):
        service.check_access("asset", 1, decision)
    runtime.online = True
    assert service.snapshot("asset").owner == "owner"


def test_outage_after_write_before_commit_rolls_back(device, monkeypatch):
    service, runtime, token, _, open_device = device
    enroll(service, token)
    pending(service)
    session = service.create_session("asset", "accept", "buyer")
    before = service.snapshot("asset")
    original = OwnershipTransaction.write

    def write_then_disconnect(transaction, payload):
        original(transaction, payload)
        runtime.online = False

    monkeypatch.setattr(OwnershipTransaction, "write", write_then_disconnect)
    with pytest.raises(OwnershipError, match="device_unavailable"):
        service.accept("asset", session, "buyer")
    runtime.online = True
    monkeypatch.setattr(OwnershipTransaction, "write", original)
    assert open_device().snapshot("asset") == before

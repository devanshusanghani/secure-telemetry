"""Config tests for the deployment files (testing-strategy chart: config tests)."""

from __future__ import annotations

import configparser
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
UNITS = sorted((ROOT / "deploy" / "systemd").glob("*.service"))
pytestmark = pytest.mark.unit

HARDENING = {
    "NoNewPrivileges": "yes",
    "ProtectSystem": "strict",
    "ProtectHome": "yes",
    "PrivateTmp": "yes",
    "PrivateDevices": "yes",
    "CapabilityBoundingSet": "",
    "RestrictSUIDSGID": "yes",
    "LockPersonality": "yes",
    "UMask": "0077",
}


def _unit(path: Path) -> configparser.ConfigParser:
    cp = configparser.ConfigParser(strict=False, interpolation=None)
    cp.optionxform = str  # type: ignore[assignment,method-assign]
    cp.read(path)
    return cp


def test_three_units_exist() -> None:
    assert {p.name for p in UNITS} == {"st-ingest.service", "st-api.service", "st-gateway@.service"}


@pytest.mark.parametrize("unit", UNITS, ids=lambda p: p.name)
def test_unit_is_hardened_and_unprivileged(unit: Path) -> None:
    svc = _unit(unit)["Service"]
    assert svc["User"] in {"tsrv", "tgw"} and svc["User"] != "root"
    for key, value in HARDENING.items():
        assert svc.get(key) == value, f"{unit.name}: {key}"


@pytest.mark.parametrize("unit", [u for u in UNITS if u.name != "st-gateway@.service"], ids=lambda p: p.name)
def test_servers_bind_loopback_and_use_tls_files(unit: Path) -> None:
    exec_start = _unit(unit)["Service"]["ExecStart"]
    assert "--host 127.0.0.1" in exec_start
    assert "--tls-private-key /etc/secure-telemetry/server/" in exec_start


def test_deploy_scripts_fail_fast_and_never_echo_secrets() -> None:
    for name in ("deploy.sh", "smoke.sh"):
        text = (ROOT / "deploy" / name).read_text(encoding="utf-8")
        assert "set -euo pipefail" in text
        assert not re.search(r"\b(cat|echo)\b[^\n]*(k_db|k_row|-key\.pem|id_ed25519)", text), name


def test_no_key_material_in_deploy_dir() -> None:
    for path in (ROOT / "deploy").rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            assert b"PRIVATE KEY-----" not in data or path.suffix == ".py", path
            assert not path.name.endswith((".pem", ".key", ".bin")), path


def test_documented_deploy_steps_are_runnable_as_tsrv() -> None:
    """Final review: tsrv must read the gateway certs, find the package, and e2e needs a dev venv."""
    deploy = (ROOT / "deploy" / "deploy.sh").read_text(encoding="utf-8")
    readme = (ROOT / "deploy" / "README.md").read_text(encoding="utf-8")
    # A: public gateway certs are copied where the server user can read them.
    assert re.search(r'install -m 0644 -o tsrv -g tsrv "\$cert" "\$ETC/server/gateway-certs/"', deploy)
    assert "/etc/secure-telemetry/gateway/gw-" not in readme  # 0750 tgw: tsrv cannot read it
    assert "--gateway-cert /etc/secure-telemetry/server/gateway-certs/gw-$a.pem" in readme
    # B: the CLI runs from the app directory (the venv holds dependencies, not the package).
    assert "cd /opt/secure-telemetry/app" in readme
    # C: e2e runs from a dev venv that has pytest, not the service venv.
    assert "venv/bin/python -m pytest" not in readme
    assert "requirements-dev.txt" in readme

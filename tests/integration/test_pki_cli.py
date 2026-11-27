"""PKI scripts and the admin provisioning CLI (Task 11)."""

from __future__ import annotations

import json
import secrets
import ssl
import stat
import subprocess
import sys
from pathlib import Path

import pyotp
import pytest
from cryptography import x509

from secure_telemetry import db
from secure_telemetry.tls import fingerprint

pytestmark = pytest.mark.integration
ROOT = Path(__file__).resolve().parents[2]


def run(*args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, *args],
        cwd=ROOT,
        input=stdin,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )


def test_make_ca_and_server_leaf_have_required_sans(tmp_path: Path) -> None:
    ca = tmp_path / "ca"
    r = run("deploy/pki/make_ca.py", "--out", str(ca))
    assert r.returncode == 0, r.stderr
    assert stat.S_IMODE((ca / "ca-key.pem").stat().st_mode) == 0o600
    r = run(
        "deploy/pki/make_leaf.py",
        "--ca",
        str(ca),
        "--name",
        "server",
        "--kind",
        "server",
        "--out",
        str(tmp_path),
    )
    assert r.returncode == 0, r.stderr
    cert = x509.load_pem_x509_certificate((tmp_path / "server.pem").read_bytes())
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert "daily-server.research.colostate.edu" in san.get_values_for_type(x509.DNSName)
    ips = {str(i) for i in san.get_values_for_type(x509.IPAddress)}
    assert {"127.0.0.1", "192.168.1.1"} <= ips
    der = ssl.PEM_cert_to_DER_cert((tmp_path / "server.pem").read_text())
    assert fingerprint(der) in r.stdout
    assert stat.S_IMODE((tmp_path / "server-key.pem").stat().st_mode) == 0o600


def test_make_ca_refuses_to_overwrite(tmp_path: Path) -> None:
    ca = tmp_path / "ca"
    assert run("deploy/pki/make_ca.py", "--out", str(ca)).returncode == 0
    r = run("deploy/pki/make_ca.py", "--out", str(ca))
    assert r.returncode != 0 and "exists" in r.stderr


def test_gateway_leaf_is_client_auth_only(tmp_path: Path) -> None:
    ca = tmp_path / "ca"
    run("deploy/pki/make_ca.py", "--out", str(ca))
    r = run(
        "deploy/pki/make_leaf.py",
        "--ca",
        str(ca),
        "--name",
        "gw-A-ENG-45",
        "--kind",
        "gateway",
        "--out",
        str(tmp_path),
    )
    assert r.returncode == 0, r.stderr
    cert = x509.load_pem_x509_certificate((tmp_path / "gw-A-ENG-45.pem").read_bytes())
    eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(eku) == [x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]


@pytest.fixture
def server_files(tmp_path: Path) -> dict[str, Path]:
    keys = {}
    for name in ("k_db", "k_row"):
        p = tmp_path / f"{name}.bin"
        p.write_bytes(secrets.token_bytes(32))
        p.chmod(0o600)
        keys[name] = p
    return {"db": tmp_path / "st.db", "db_key": keys["k_db"], "policy": tmp_path / "policy.json"}


def cli(files: dict[str, Path], *args: str, stdin: str = "") -> subprocess.CompletedProcess[str]:
    return run(
        "-m",
        "secure_telemetry",
        "cli",
        "--db",
        str(files["db"]),
        "--db-key",
        str(files["db_key"]),
        *args,
        stdin=stdin,
    )


def test_bootstrap_admin_prints_otpauth_once(server_files) -> None:
    r = cli(
        server_files,
        "bootstrap-admin",
        "--username",
        "admin",
        stdin="correct horse battery staple\n",
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.count("otpauth://totp/") == 1
    r2 = cli(
        server_files,
        "bootstrap-admin",
        "--username",
        "admin2",
        stdin="correct horse battery staple\n",
    )
    assert r2.returncode != 0 and "already" in r2.stderr  # only the very first admin


def _admin_session_input(files: dict[str, Path]) -> str:
    conn = db.connect(files["db"], files["db_key"])
    secret = conn.execute("SELECT totp_secret FROM users WHERE username='admin'").fetchone()[0]
    conn.close()
    return f"correct horse battery staple\n{pyotp.TOTP(secret).now()}\n"


def test_admin_actions_need_password_and_totp(server_files, tmp_path: Path) -> None:
    cli(
        server_files,
        "bootstrap-admin",
        "--username",
        "admin",
        stdin="correct horse battery staple\n",
    )
    bad = cli(
        server_files,
        "--admin",
        "admin",
        "create-user",
        "--username",
        "owner",
        "--org",
        "individual",
        stdin="correct horse battery staple\n000000\nanother long password\n",
    )
    assert bad.returncode != 0 and "unauthenticated" in bad.stderr
    ok = cli(
        server_files,
        "--admin",
        "admin",
        "create-user",
        "--username",
        "owner",
        "--org",
        "individual",
        stdin=_admin_session_input(server_files) + "another long password\n",
    )
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout.count("otpauth://totp/") == 1


def test_register_asset_writes_policy_and_prints_code(server_files, tmp_path: Path) -> None:
    ca = tmp_path / "ca"
    run("deploy/pki/make_ca.py", "--out", str(ca))
    run(
        "deploy/pki/make_leaf.py",
        "--ca",
        str(ca),
        "--name",
        "gw",
        "--kind",
        "gateway",
        "--out",
        str(tmp_path),
    )
    cli(
        server_files,
        "bootstrap-admin",
        "--username",
        "admin",
        stdin="correct horse battery staple\n",
    )
    r = cli(
        server_files,
        "--admin",
        "admin",
        "register-asset",
        "--asset",
        "A-ENG-45",
        "--gateway-cert",
        str(tmp_path / "gw.pem"),
        "--policy",
        str(server_files["policy"]),
        stdin=_admin_session_input(server_files),
    )
    assert r.returncode == 0, r.stderr
    assert "enrollment code:" in r.stdout
    doc = json.loads(server_files["policy"].read_text())
    der = ssl.PEM_cert_to_DER_cert((tmp_path / "gw.pem").read_text())
    assert doc["clients"][fingerprint(der)] == {
        "actions": ["publish", "health"],
        "asset": "A-ENG-45",
    }


def test_register_asset_checks_the_policy_before_touching_the_database(
    server_files, tmp_path: Path
) -> None:
    """A certificate already bound elsewhere is refused BEFORE a new enrollment code is issued."""
    ca = tmp_path / "ca"
    run("deploy/pki/make_ca.py", "--out", str(ca))
    run("deploy/pki/make_leaf.py", "--ca", str(ca), "--name", "gw", "--kind", "gateway",
        "--out", str(tmp_path))
    cli(server_files, "bootstrap-admin", "--username", "admin",
        stdin="correct horse battery staple\n")
    der = ssl.PEM_cert_to_DER_cert((tmp_path / "gw.pem").read_text())
    server_files["policy"].write_text(json.dumps({"clients": {
        fingerprint(der): {"actions": ["publish", "health"], "asset": "A-ENG-45"}}}))
    r = cli(server_files, "--admin", "admin", "register-asset", "--asset", "A-BRK-51",
            "--gateway-cert", str(tmp_path / "gw.pem"), "--policy", str(server_files["policy"]),
            stdin=_admin_session_input(server_files))
    assert r.returncode != 0
    assert "enrollment code" not in r.stdout
    from secure_telemetry import db as _db

    conn = _db.connect(server_files["db"], server_files["db_key"])
    assert conn.execute("SELECT count(*) FROM assets WHERE id='A-BRK-51'").fetchone()[0] == 0
    conn.close()

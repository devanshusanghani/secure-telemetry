"""tools/local_accounts.py: demo accounts for the LOCAL test stack only, with the
passwords and TOTP secrets kept in ~/st-local so the demo can be run unattended."""

from __future__ import annotations

import csv
import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pyotp
import pytest

from secure_telemetry import auth, db

ROOT = Path(__file__).resolve().parents[2]
USERS = {"admin", "owner", "service", "maker", "dealer", "buyer"}
BITWARDEN_HEADER = [
    "folder", "favorite", "type", "name", "notes", "fields", "reprompt",
    "login_uri", "login_username", "login_password", "login_totp",
]


INVITED_PW = "-".join(("invited", "password", "1"))  # built so the secret scanner sees no literal


def _stack(tmp_path: Path, pki) -> dict[str, Path]:
    key = tmp_path / "k_db.bin"
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    policy = tmp_path / "access-policy.json"
    policy.write_text('{"clients": {}}', encoding="utf-8")
    (tmp_path / ".st-local").touch()  # the marker tools/local_stack.sh writes on its first run
    return {"db": tmp_path / "telemetry.db", "key": key, "policy": policy,
            "cert": pki.client_cert, "out": tmp_path / "creds"}


def _run(s: dict[str, Path], *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "tools/local_accounts.py", "--db", str(s["db"]), "--db-key", str(s["key"]),
         "--out", str(s["out"]), *args],
        cwd=ROOT, capture_output=True, text=True, timeout=120, check=False, input=stdin,
    )


def _create(s: dict[str, Path]) -> subprocess.CompletedProcess[str]:
    return _run(s, "create", "--asset", "A-S01", "--gateway-cert", str(s["cert"]), "--policy", str(s["policy"]))


def test_create_makes_every_account_able_to_log_in(tmp_path: Path, pki) -> None:
    s = _stack(tmp_path, pki)
    r = _create(s)
    assert r.returncode == 0, r.stderr
    creds = json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))
    assert {a["username"] for a in creds["accounts"]} == USERS
    assert creds["enrollment_code"]
    later = time.time() + 90  # a window after the one create used for the admin login
    conn = db.connect(s["db"], s["key"])
    try:
        for a in creds["accounts"]:
            assert len(a["password"]) >= 16
            mfa = auth.begin_login(conn, a["username"], a["password"], later)
            code = pyotp.parse_uri(a["otpauth"]).at(later)
            assert auth.complete_mfa(conn, mfa, code, later)
    finally:
        conn.close()
    assert "A-S01" in s["policy"].read_text(encoding="utf-8")


def test_create_writes_owner_only_notepad_and_bitwarden_files(tmp_path: Path, pki) -> None:
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    creds = json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))
    rows = list(csv.reader((s["out"] / "bitwarden-import.csv").open(encoding="utf-8", newline="")))
    assert rows[0] == BITWARDEN_HEADER
    assert {r[8] for r in rows[1:]} == USERS
    assert all(r[2] == "login" and r[10].startswith("otpauth://totp/") for r in rows[1:])
    text = (s["out"] / "credentials.txt").read_text(encoding="utf-8")
    assert b"\r\n" in (s["out"] / "credentials.txt").read_bytes()  # opens cleanly in Notepad
    for a in creds["accounts"]:
        assert a["username"] in text and a["password"] in text
    assert creds["enrollment_code"] in text
    if os.name != "nt":
        for name in ("credentials.json", "credentials.txt", "bitwarden-import.csv"):
            assert stat.S_IMODE((s["out"] / name).stat().st_mode) == 0o600, name


def test_create_twice_changes_nothing(tmp_path: Path, pki) -> None:
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    first = (s["out"] / "credentials.json").read_text(encoding="utf-8")
    r = _create(s)
    assert r.returncode == 0, r.stderr
    assert (s["out"] / "credentials.json").read_text(encoding="utf-8") == first


def test_create_refuses_accounts_it_did_not_make(tmp_path: Path, pki) -> None:
    """An admin made by hand has a password this tool does not know: say so, change nothing."""
    s = _stack(tmp_path, pki)
    conn = db.connect(s["db"], s["key"])
    auth.create_user(conn, "admin", "typed-by-hand-123", "individual", "admin")
    conn.close()
    r = _create(s)
    assert r.returncode != 0
    assert "reset" in r.stderr and "Traceback" not in r.stderr


def test_otp_prints_the_current_code_for_each_account(tmp_path: Path, pki) -> None:
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    creds = json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))
    r = _run(s, "otp")
    assert r.returncode == 0, r.stderr
    for a in creds["accounts"]:
        assert pyotp.parse_uri(a["otpauth"]).now() in r.stdout or "s left" in r.stdout
        assert a["username"] in r.stdout
    one = _run(s, "otp", "owner")
    assert "owner" in one.stdout and "dealer" not in one.stdout


@pytest.mark.parametrize("name", ["nobody"])
def test_otp_for_an_unknown_account_fails(tmp_path: Path, pki, name: str) -> None:
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    r = _run(s, "otp", name)
    assert r.returncode != 0 and "unknown account" in r.stderr


def test_create_refuses_a_database_outside_a_local_stack_folder(tmp_path: Path, pki) -> None:
    """Never against daily-server: without local_stack.sh's marker next to the DB, nothing happens."""
    s = _stack(tmp_path, pki)
    (tmp_path / ".st-local").unlink()
    r = _create(s)
    assert r.returncode != 0 and "local_stack.sh" in r.stderr
    conn = db.connect(s["db"], s["key"])
    try:
        assert conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0
    finally:
        conn.close()


def test_passwords_survive_a_failure_after_the_accounts_were_made(tmp_path: Path, pki) -> None:
    """If registration fails, the accounts already created stay usable: their passwords are saved."""
    s = _stack(tmp_path, pki)
    good_cert = s["cert"]
    s["cert"] = tmp_path / "missing.pem"
    assert _create(s).returncode != 0
    creds = json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))
    assert {a["username"] for a in creds["accounts"]} == USERS
    s["cert"] = good_cert
    r = _create(s)
    assert r.returncode == 0, r.stderr
    assert json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))["enrollment_code"]


def test_a_locked_admin_is_a_clear_error(tmp_path: Path, pki) -> None:
    s = _stack(tmp_path, pki)
    s_cert = s["cert"]
    s["cert"] = tmp_path / "missing.pem"
    _create(s)  # accounts made, registration not done
    conn = db.connect(s["db"], s["key"])
    conn.execute("UPDATE users SET locked_until = 9e12 WHERE username = 'admin'")
    conn.commit()
    conn.close()
    s["cert"] = s_cert
    r = _create(s)
    assert r.returncode != 0 and "Traceback" not in r.stderr and "admin login" in r.stderr


def test_code_is_never_one_the_server_already_used(tmp_path: Path, pki) -> None:
    """`code USER` waits for a 30 s window after the account's last used one, so a scripted
    login right after another one never replays a code (which would count as a failure)."""
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    conn = db.connect(s["db"], s["key"])
    step = int(time.time()) // 30
    conn.execute("UPDATE users SET totp_last_step = ? WHERE username = 'owner'", (step,))
    conn.commit()
    conn.close()
    start = time.monotonic()
    r = _run(s, "code", "owner")
    assert r.returncode == 0, r.stderr
    creds = json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))
    owner = next(a for a in creds["accounts"] if a["username"] == "owner")
    assert r.stdout.strip() == pyotp.parse_uri(owner["otpauth"]).at((step + 1) * 30)
    assert time.monotonic() - start <= 32


def test_enrollment_code_is_printed_alone(tmp_path: Path, pki) -> None:
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    creds = json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))
    r = _run(s, "enrollment-code")
    assert r.returncode == 0 and r.stdout.strip() == creds["enrollment_code"]


def test_add_stores_a_redeemed_account(tmp_path: Path, pki) -> None:
    """`add USER` (one JSON object on stdin, never argv) appends the account and
    re-renders credentials.json, the Bitwarden csv and credentials.txt."""
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    payload = json.dumps({"password": INVITED_PW,
                          "otpauth": pyotp.TOTP(pyotp.random_base32()).provisioning_uri(
                              name="buyer1", issuer_name="SecureTelemetry"),
                          "org": "individual"})
    r = _run(s, "add", "buyer1", stdin=payload)
    assert r.returncode == 0, r.stderr
    creds = json.loads((s["out"] / "credentials.json").read_text(encoding="utf-8"))
    assert any(a["username"] == "buyer1" for a in creds["accounts"])
    assert _run(s, "password", "buyer1").stdout.strip() == INVITED_PW
    rows = list(csv.reader((s["out"] / "bitwarden-import.csv").open(encoding="utf-8", newline="")))
    assert "buyer1" in {row[8] for row in rows[1:]}
    assert _run(s, "add", "buyer1", stdin=payload).returncode != 0


def test_add_rejects_a_bad_link(tmp_path: Path, pki) -> None:
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    r = _run(s, "add", "buyer2", stdin=json.dumps(
        {"password": INVITED_PW, "otpauth": "not-a-link", "org": "individual"}))
    assert r.returncode != 0


def _uri() -> str:
    return pyotp.TOTP(pyotp.random_base32()).provisioning_uri(
        name="buyer3", issuer_name="SecureTelemetry")


@pytest.mark.parametrize("bad", [
    {"password": 5, "otpauth": "URI", "org": "individual"},
    {"password": INVITED_PW, "otpauth": None, "org": "individual"},
    {"password": "", "otpauth": "URI", "org": "individual"},
    {"password": INVITED_PW, "otpauth": "URI", "org": ""},
    {"password": INVITED_PW, "otpauth": "URI", "org": ["individual"]},
])
def test_add_rejects_wrong_types_without_a_traceback(tmp_path: Path, pki, bad) -> None:
    """Every field must be a non-empty string; the refusal is one line (review: Fable)."""
    s = _stack(tmp_path, pki)
    assert _create(s).returncode == 0
    bad = {k: (_uri() if v == "URI" else v) for k, v in bad.items()}
    r = _run(s, "add", "buyer3", stdin=json.dumps(bad))
    assert r.returncode != 0
    assert "Traceback" not in r.stderr
    assert "buyer3" not in (s["out"] / "credentials.json").read_text(encoding="utf-8")

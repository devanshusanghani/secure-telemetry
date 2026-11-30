"""Demo accounts for the LOCAL test stack (tools/local_stack.sh), saved to files.

    python tools/local_accounts.py --db DB --db-key KEY --out DIR create \
        --asset A-S01 --gateway-cert GW.pem --policy access-policy.json
    python tools/local_accounts.py --db DB --db-key KEY --out DIR otp [USER] [--watch]
    python tools/local_accounts.py ... code USER | password USER | enrollment-code
    python tools/local_accounts.py ... add USER    # one JSON object on stdin

``create`` makes the admin and the five demo accounts (owner, service, maker,
dealer, buyer) with generated passwords, registers the asset with one admin
login, and writes three owner-only files to DIR:

- credentials.json      the source the other two and ``otp`` are made from
- credentials.txt       the same for reading in Notepad (CRLF line endings)
- bitwarden-import.csv  Bitwarden's individual-vault CSV, TOTP as otpauth:// URIs

``add`` appends one more person account, reading one JSON object on stdin
(``{"password": ..., "otpauth": ..., "org": ...}`` -- never argv, so the
secrets stay out of the process list) and refusing a user that already exists.
``otp`` prints each account's current 6-digit code and how long it stays valid.
``code`` prints one code from a 30 s window the server has not seen for that
account (waiting up to 30 s), so scripted logins never replay a code;
``password`` and ``enrollment-code`` print one value each (tools/demo_env.sh).

This deliberately keeps both factors in one place, which is only acceptable for
the throwaway local stack on 127.0.0.1. Never point it at daily-server.
Running ``create`` again changes nothing that already exists.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import secrets
import ssl
import sys
import time
from pathlib import Path
from typing import Any, NoReturn

import pyotp

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from secure_telemetry import auth, db, ownership  # noqa: E402
from secure_telemetry.cli import _load_policy_for, _write_policy  # noqa: E402
from secure_telemetry.tls import fingerprint  # noqa: E402

ACCOUNTS = (  # username, org, kind
    ("admin", "individual", "admin"),
    ("owner", "individual", "person"),
    ("service", "service", "person"),
    ("maker", "manufacturer", "person"),
    ("dealer", "dealer", "person"),
    ("buyer", "individual", "person"),
)
API = "https://127.0.0.1:9443"
BITWARDEN_HEADER = [
    "folder", "favorite", "type", "name", "notes", "fields", "reprompt",
    "login_uri", "login_username", "login_password", "login_totp",
]
WARNING = (
    "LOCAL TEST STACK ONLY (tools/local_stack.sh, 127.0.0.1). Passwords and TOTP "
    "secrets are stored together here, so these accounts have no real second factor. "
    "Never reuse them on daily-server. Delete this folder with: bash tools/local_stack.sh reset"
)


def die(msg: str) -> NoReturn:
    raise SystemExit(f"local_accounts: {msg}")


def _write(path: Path, text: str) -> None:
    """Write owner-only (0600), atomically."""
    tmp = path.with_name(f".{path.name}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
        fh.write(text)
    os.replace(tmp, path)


def _load(out: Path) -> dict[str, Any]:
    path = out / "credentials.json"
    if not path.exists():
        return {"accounts": [], "enrollment_code": None}
    doc: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return doc


def _render(out: Path, doc: dict[str, Any]) -> None:
    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(out, 0o700)  # also tighten a folder that already existed
    _write(out / "credentials.json", json.dumps(doc, indent=2) + "\n")

    rows = [BITWARDEN_HEADER] + [
        ["Secure Telemetry (local)", "", "login", f"ST local - {a['username']}",
         f"org={a['org']}, kind={a['kind']}. {WARNING}", "", "0",
         API, a["username"], a["password"], a["otpauth"]]
        for a in doc["accounts"]
    ]
    buf = io.StringIO()
    csv.writer(buf, lineterminator="\n").writerows(rows)
    _write(out / "bitwarden-import.csv", buf.getvalue())

    lines = [WARNING, "", f"API: {API}/v1    CA: {out.parent / 'ca' / 'ca.pem'}",
             f"Asset {doc.get('asset', 'A-S01')} enrollment code (owner, single use, 24 h): "
             f"{doc.get('enrollment_code') or '-'}", "",
             f"{'user':<8} {'org':<13} password", f"{'-' * 8} {'-' * 13} {'-' * 24}"]
    lines += [f"{a['username']:<8} {a['org']:<13} {a['password']}" for a in doc["accounts"]]
    lines += ["", "Current codes:  bash tools/local_stack.sh otp          (all accounts)",
              "                bash tools/local_stack.sh otp owner    (one account)",
              "                bash tools/local_stack.sh otp --watch  (refresh every second)",
              "", "TOTP setup links (for an authenticator app):"]
    lines += [f"{a['username']:<8} {a['otpauth']}" for a in doc["accounts"]]
    _write(out / "credentials.txt", "\r\n".join(lines) + "\r\n")


def _totp(account: dict[str, Any]) -> pyotp.TOTP:
    otp = pyotp.parse_uri(account["otpauth"])
    if not isinstance(otp, pyotp.TOTP):
        die(f"{account['username']}: not a TOTP link")
    return otp


def _admin_session(conn: Any, admin: dict[str, Any]) -> tuple[Any, str]:
    """Log the admin in with a code from a 30 s window not used before (no lockout risk)."""
    totp = _totp(admin)
    row = conn.execute("SELECT totp_last_step FROM users WHERE username='admin'").fetchone()
    while int(time.time()) // 30 <= int(row[0]):
        time.sleep(1)  # the current code was already used: wait for the next one
    now = time.time()
    try:
        mfa = auth.begin_login(conn, "admin", admin["password"], now)
        token = auth.complete_mfa(conn, mfa, totp.now(), now)
    except auth.AuthError as err:
        die(f"admin login failed: {err} (locked? wait 15 minutes, or reset)")
    subject = auth.resolve_session(conn, token, now)
    if subject is None:
        die("admin login failed")
    return subject, token


def create(a: argparse.Namespace) -> None:
    stack = a.db.resolve().parent
    if not (stack / ".st-local").is_file() or a.out.resolve().parent != stack:
        die(f"{a.db} is not in a folder made by tools/local_stack.sh (no .st-local next to it, "
            "or --out is elsewhere). This tool is for the local test stack only.")
    doc = _load(a.out)
    known = {acc["username"]: acc for acc in doc["accounts"]}
    conn = db.connect(a.db, a.db_key)
    try:
        for username, org, kind in ACCOUNTS:
            in_db = conn.execute("SELECT 1 FROM users WHERE username=?", (username,)).fetchone()
            if in_db and username not in known:
                die(f"{username} already exists but was not made by this tool, so its password "
                    "is unknown here. Use your own passwords, or start over with: "
                    "bash tools/local_stack.sh reset")
            if in_db:
                continue
            password = known.get(username, {}).get("password") or secrets.token_urlsafe(18)
            _, uri = auth.create_user(conn, username, password, org, kind)
            known[username] = {"username": username, "org": org, "kind": kind,
                               "password": password, "otpauth": uri}
            print(f"created {username}")
            doc["accounts"] = [known[u] for u, _, _ in ACCOUNTS if u in known]
            _render(a.out, doc)  # saved at once: a later failure must not lose this password
        doc["accounts"] = [known[u] for u, _, _ in ACCOUNTS]
        doc["asset"] = a.asset

        try:
            der = ssl.PEM_cert_to_DER_cert(a.gateway_cert.read_text(encoding="ascii"))
        except (OSError, ValueError) as err:
            die(f"cannot read the gateway certificate {a.gateway_cert}: {err}")
        fp = fingerprint(der)
        policy = _load_policy_for(a.policy, fp, a.asset)
        if fp not in policy["clients"] or not doc.get("enrollment_code"):
            subject, token = _admin_session(conn, known["admin"])
            try:
                code = ownership.register_asset(conn, subject, a.asset, time.time())
            except ownership.Denied as err:
                die(f"registering {a.asset} refused: {err.reason} (already enrolled? reset)")
            finally:
                auth.logout(conn, token)
            doc["enrollment_code"] = code
            _render(a.out, doc)  # saved before the policy write: the code is single use
            _write_policy(a.policy, fp, a.asset)
            print(f"registered {a.asset}")
    finally:
        conn.close()
    _render(a.out, doc)
    print(f"wrote {a.out}/credentials.txt, bitwarden-import.csv and credentials.json (0600)")


def add(a: argparse.Namespace) -> None:
    stack = a.db.resolve().parent
    if not (stack / ".st-local").is_file() or a.out.resolve().parent != stack:
        die(f"{a.db} is not in a folder made by tools/local_stack.sh (no .st-local next to it, "
            "or --out is elsewhere). This tool is for the local test stack only.")
    try:
        data = json.loads(sys.stdin.read())
    except json.JSONDecodeError as err:
        die(f"stdin is not one JSON object: {err}")
    fields = ("password", "otpauth", "org")
    if not isinstance(data, dict) or not all(
        isinstance(data.get(f), str) and data[f] for f in fields
    ):
        die('stdin must be one JSON object with non-empty strings "password", "otpauth", "org"')
    doc = _load(a.out)
    if any(acc["username"] == a.user for acc in doc["accounts"]):
        die(f"{a.user} is already in {a.out}/credentials.json")
    account = {"username": a.user, "org": data["org"], "kind": "person",
               "password": data["password"], "otpauth": data["otpauth"]}
    try:
        _totp(account)
    except ValueError as err:  # pyotp rejects anything that is not an otpauth:// TOTP link
        die(f"{a.user}: not a TOTP link ({err})")
    doc["accounts"].append(account)
    _render(a.out, doc)
    print(f"added {a.user}")


def _account(doc: dict[str, Any], user: str) -> dict[str, Any]:
    for acc in doc["accounts"]:
        if acc["username"] == user:
            found: dict[str, Any] = acc
            return found
    die(f"unknown account {user!r}")


def fresh_code(a: argparse.Namespace) -> None:
    acc = _account(_load(a.out), a.user)
    conn = db.connect(a.db, a.db_key)
    try:
        row = conn.execute(
            "SELECT totp_last_step FROM users WHERE username=?", (a.user,)
        ).fetchone()
    finally:
        conn.close()
    if row is None:
        die(f"{a.user} is not in the database")
    while int(time.time()) // 30 <= int(row[0]):
        time.sleep(1)
    print(_totp(acc).now())


def otp(a: argparse.Namespace) -> None:
    doc = _load(a.out)
    accounts = [acc for acc in doc["accounts"] if a.user in (None, acc["username"])]
    if not doc["accounts"]:
        die(f"no {a.out}/credentials.json; run: bash tools/local_stack.sh setup --auto")
    if not accounts:
        names = ", ".join(x["username"] for x in doc["accounts"])
        die(f"unknown account {a.user!r}; known: {names}")
    while True:
        left = 30 - int(time.time()) % 30
        lines = [f"{acc['username']:<8} {_totp(acc).now()}" for acc in accounts]
        text = "\n".join(lines) + f"\n({left:>2} s left)"
        if not a.watch:
            print(text)
            return
        print("\033[H\033[J" + text, flush=True)
        time.sleep(1)


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="local_accounts.py")
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--db-key", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create")
    c.add_argument("--asset", default="A-S01")
    c.add_argument("--gateway-cert", type=Path, required=True)
    c.add_argument("--policy", type=Path, required=True)
    o = sub.add_parser("otp")
    o.add_argument("user", nargs="?")
    o.add_argument("--watch", action="store_true")
    sub.add_parser("code").add_argument("user")
    sub.add_parser("password").add_argument("user")
    sub.add_parser("add").add_argument("user")
    sub.add_parser("enrollment-code")
    a = p.parse_args(argv)
    try:
        if a.cmd == "create":
            create(a)
        elif a.cmd == "otp":
            otp(a)
        elif a.cmd == "code":
            fresh_code(a)
        elif a.cmd == "password":
            print(_account(_load(a.out), a.user)["password"])
        elif a.cmd == "add":
            add(a)
        else:
            code = _load(a.out).get("enrollment_code")
            if not code:
                die("no enrollment code saved; run: bash tools/local_stack.sh setup --auto")
            print(code)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()

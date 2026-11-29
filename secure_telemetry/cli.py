"""Server-side provisioning CLI (run on daily-server as the service user).

    python -m secure_telemetry cli --db DB --db-key KEY bootstrap-admin --username admin
    python -m secure_telemetry cli --db DB --db-key KEY --admin admin create-user \
        --username owner --org individual
    python -m secure_telemetry cli --db DB --db-key KEY --admin admin register-asset \
        --asset A-ENG-45 --gateway-cert gw.pem --policy access-policy.json

The very first admin can be bootstrapped only while no admin exists (whoever
holds the database key is the root of trust). Every later admin action needs
that admin's password and a TOTP code; there is no other way in.
Passwords and codes are read from the terminal (or stdin when piped) and never
echoed or logged.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import ssl
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from secure_telemetry import auth, db, ownership
from secure_telemetry.model import Subject
from secure_telemetry.tls import fingerprint


def _secret(prompt: str) -> str:
    if sys.stdin.isatty():
        return getpass.getpass(prompt)
    return sys.stdin.readline().rstrip("\r\n")


def _admin_subject(conn: object, username: str) -> tuple[Subject, str]:
    now = time.time()
    mfa = auth.begin_login(conn, username, _secret("admin password: "), now)  # type: ignore[arg-type]
    token = auth.complete_mfa(conn, mfa, _secret("admin TOTP code: "), now)  # type: ignore[arg-type]
    subject = auth.resolve_session(conn, token, now)  # type: ignore[arg-type]
    if subject is None or subject.kind != "admin":
        auth.logout(conn, token)  # type: ignore[arg-type]
        raise auth.AuthError("unauthenticated")
    return subject, token


def _load_policy_for(path: Path, fp: str, asset: str) -> dict[str, Any]:
    """Read the policy and refuse a certificate bound to another asset.

    Called BEFORE register_asset, so a refused binding never replaces an
    asset's outstanding enrollment code.
    """
    doc = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"clients": {}}
    if not isinstance(doc, dict) or not isinstance(doc.get("clients"), dict):
        raise SystemExit("access policy file is malformed")
    current = doc["clients"].get(fp)
    if current is not None and current.get("asset") != asset:
        raise SystemExit("this gateway certificate is already bound to another asset")
    return doc


def _write_policy(path: Path, fp: str, asset: str) -> None:
    doc = _load_policy_for(path, fp, asset)
    doc["clients"][fp] = {"actions": ["publish", "health"], "asset": asset}
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".policy-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def main(argv: list[str]) -> None:
    ap = argparse.ArgumentParser(prog="secure_telemetry cli")
    ap.add_argument("--db", type=Path, required=True)
    ap.add_argument("--db-key", type=Path, required=True)
    ap.add_argument("--admin", help="admin username (password + TOTP prompted)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("bootstrap-admin")
    b.add_argument("--username", required=True)
    u = sub.add_parser("create-user")
    u.add_argument("--username", required=True)
    u.add_argument(
        "--org", choices=("individual", "service", "manufacturer", "dealer"), required=True
    )
    u.add_argument("--kind", choices=("person", "admin"), default="person")
    r = sub.add_parser("register-asset")
    r.add_argument("--asset", required=True)
    r.add_argument("--gateway-cert", type=Path, required=True)
    r.add_argument("--policy", type=Path, required=True)
    a = ap.parse_args(argv)

    conn = db.connect(a.db, a.db_key)
    try:
        if a.cmd == "bootstrap-admin":
            if conn.execute("SELECT 1 FROM users WHERE kind='admin'").fetchone():
                raise SystemExit(
                    "an admin already exists; use --admin <name> create-user --kind admin"
                )
            try:
                _, uri = auth.create_user(
                    conn, a.username, _secret("new admin password: "), "individual", "admin"
                )
            except ValueError as err:  # weak password, bad username: one line, no traceback
                raise SystemExit(f"refused: {err}") from None
            print(f"admin created. Add this to the authenticator app (shown once):\n{uri}")
            return
        if not a.admin:
            raise SystemExit("--admin is required for this command")
        try:
            admin, token = _admin_subject(conn, a.admin)
        except auth.AuthError as err:
            raise SystemExit(f"admin login failed: {err}") from None
        try:
            if a.cmd == "create-user":
                try:
                    _, uri = auth.create_user(
                        conn, a.username, _secret("new user password: "), a.org, a.kind
                    )
                except ValueError as err:
                    raise SystemExit(f"refused: {err}") from None
                print(f"user {a.username} created. Authenticator URI (shown once):\n{uri}")
            elif a.cmd == "register-asset":
                der = ssl.PEM_cert_to_DER_cert(a.gateway_cert.read_text(encoding="ascii"))
                _load_policy_for(a.policy, fingerprint(der), a.asset)  # refuse before any write
                code = ownership.register_asset(conn, admin, a.asset, time.time())
                _write_policy(a.policy, fingerprint(der), a.asset)
                print(f"asset {a.asset} registered; gateway bound in {a.policy}")
                print(f"enrollment code: {code}  (give it to the owner; single use, 24 h)")
        except ownership.Denied as err:
            raise SystemExit(f"denied: {err.reason}") from None
        finally:
            auth.logout(conn, token)
    finally:
        conn.close()

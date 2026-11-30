"""Unit tests for password, TOTP, and session authentication."""

from __future__ import annotations

import secrets
import sqlite3
from collections.abc import Iterator
from pathlib import Path

import pyotp
import pytest

from secure_telemetry import db
from secure_telemetry.auth import (
    AuthError,
    begin_login,
    complete_mfa,
    create_user,
    logout,
    reauth,
    resolve_session,
)

NOW = 1_800_000_000.0
PASSWORD = "correct horse battery staple"


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    key_file = tmp_path / "k_db.bin"
    key_file.write_bytes(secrets.token_bytes(32))
    key_file.chmod(0o600)
    connection = db.connect(tmp_path / "auth.db", key_file)
    try:
        yield connection
    finally:
        connection.close()


def _secret(conn: sqlite3.Connection, username: str = "alice") -> str:
    row = conn.execute("SELECT totp_secret FROM users WHERE username = ?", (username,)).fetchone()
    assert row is not None
    return str(row[0])


def _login(
    conn: sqlite3.Connection,
    *,
    username: str = "alice",
    password: str = PASSWORD,
    now: float = NOW,
    code_time: float | None = None,
) -> str:
    mfa_token = begin_login(conn, username, password, now)
    secret = _secret(conn, username)
    code = pyotp.TOTP(secret).at(now if code_time is None else code_time)
    return complete_mfa(conn, mfa_token, code, now)


@pytest.mark.unit
def test_login_happy_path(conn: sqlite3.Connection) -> None:
    user_id, uri = create_user(conn, "alice", PASSWORD, "individual")

    assert user_id > 0
    assert uri.startswith("otpauth://totp/SecureTelemetry:alice?")
    token = _login(conn)
    subject = resolve_session(conn, token, NOW + 1)
    assert subject is not None
    assert subject.user_id == user_id
    assert subject.kind == "person"
    assert subject.mfa_at == NOW


@pytest.mark.unit
def test_unknown_user_and_wrong_password_same_error(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")

    for username, password in (("missing", PASSWORD), ("alice", "definitely incorrect")):
        with pytest.raises(AuthError) as caught:
            begin_login(conn, username, password, NOW)
        assert str(caught.value) == "unauthenticated"


@pytest.mark.unit
def test_mfa_token_single_use(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    pending = begin_login(conn, "alice", PASSWORD, NOW)
    code = pyotp.TOTP(_secret(conn)).at(NOW)

    complete_mfa(conn, pending, code, NOW)
    with pytest.raises(AuthError, match="^unauthenticated$"):
        complete_mfa(conn, pending, code, NOW)


@pytest.mark.unit
def test_mfa_token_expires_after_120s(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    pending = begin_login(conn, "alice", PASSWORD, NOW)
    code = pyotp.TOTP(_secret(conn)).at(NOW + 121)

    with pytest.raises(AuthError, match="^unauthenticated$"):
        complete_mfa(conn, pending, code, NOW + 121)


@pytest.mark.unit
def test_totp_replay_same_step_rejected(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    _login(conn)
    pending = begin_login(conn, "alice", PASSWORD, NOW + 1)
    same_step_code = pyotp.TOTP(_secret(conn)).at(NOW + 1)

    with pytest.raises(AuthError, match="^unauthenticated$"):
        complete_mfa(conn, pending, same_step_code, NOW + 1)


@pytest.mark.unit
def test_totp_one_step_skew_ok(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")

    token = _login(conn, code_time=NOW - 30)

    assert resolve_session(conn, token, NOW) is not None


@pytest.mark.unit
def test_totp_two_steps_skew_rejected(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    pending = begin_login(conn, "alice", PASSWORD, NOW)
    code = pyotp.TOTP(_secret(conn)).at(NOW - 60)

    with pytest.raises(AuthError, match="^unauthenticated$"):
        complete_mfa(conn, pending, code, NOW)


@pytest.mark.unit
def test_session_idle_expiry_15min(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    token = _login(conn)

    assert resolve_session(conn, token, NOW + 901) is None
    assert conn.execute("SELECT 1 FROM sessions").fetchone() is None


@pytest.mark.unit
def test_session_absolute_expiry_8h(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    token = _login(conn)

    for elapsed in range(600, 28_801, 600):
        assert resolve_session(conn, token, NOW + elapsed) is not None
    assert resolve_session(conn, token, NOW + 28_801) is None


@pytest.mark.unit
def test_session_token_stored_hashed(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    token = _login(conn)

    row = conn.execute("SELECT * FROM sessions").fetchone()
    assert row is not None
    assert token not in tuple(str(value) for value in row)


@pytest.mark.unit
def test_lockout_after_5_failures(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")

    for attempt in range(5):
        with pytest.raises(AuthError, match="^unauthenticated$"):
            begin_login(conn, "alice", "wrong password", NOW + attempt)
    with pytest.raises(AuthError, match="^rate_limited$"):
        begin_login(conn, "alice", PASSWORD, NOW + 5)

    pending = begin_login(conn, "alice", PASSWORD, NOW + 904)
    assert isinstance(pending, str)


@pytest.mark.unit
def test_reauth_sets_mfa_at(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    token = _login(conn)
    later = NOW + 30
    code = pyotp.TOTP(_secret(conn)).at(later)

    reauth(conn, token, code, later)

    subject = resolve_session(conn, token, later)
    assert subject is not None
    assert subject.mfa_at == later


@pytest.mark.unit
def test_logout_kills_session(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    token = _login(conn)

    logout(conn, token)

    assert resolve_session(conn, token, NOW + 1) is None


@pytest.mark.unit
def test_weak_password_and_bad_username_rejected(conn: sqlite3.Connection) -> None:
    for username in ("ab", "UPPER", "spaces invalid", "a" * 33):
        with pytest.raises(ValueError):
            create_user(conn, username, PASSWORD, "individual")
    with pytest.raises(ValueError):
        create_user(conn, "alice", "short", "individual")
    assert conn.execute("SELECT 1 FROM users").fetchone() is None


@pytest.mark.unit
def test_resolve_returns_subject_kind_from_user(conn: sqlite3.Connection) -> None:
    user_id, _ = create_user(conn, "root.admin", PASSWORD, "individual", kind="admin")
    token = _login(conn, username="root.admin")

    subject = resolve_session(conn, token, NOW + 1)

    assert subject is not None
    assert subject.kind == "admin"
    assert subject.user_id == user_id
    assert subject.gateway_asset is None


def _wrong_code(conn: sqlite3.Connection, at: float) -> str:
    right = pyotp.TOTP(_secret(conn)).at(at)
    return "000000" if right != "000000" else "111111"


@pytest.mark.unit
def test_wrong_totp_counts_toward_lockout(conn: sqlite3.Connection) -> None:
    """A correct password must not reset the counter: TOTP guesses are bounded too."""
    create_user(conn, "alice", PASSWORD, "individual")

    for attempt in range(5):
        pending = begin_login(conn, "alice", PASSWORD, NOW + attempt)
        with pytest.raises(AuthError, match="^unauthenticated$"):
            complete_mfa(conn, pending, _wrong_code(conn, NOW + attempt), NOW + attempt)
    with pytest.raises(AuthError, match="^rate_limited$"):
        begin_login(conn, "alice", PASSWORD, NOW + 6)


@pytest.mark.unit
def test_reauth_guessing_locks_and_kills_session(conn: sqlite3.Connection) -> None:
    """A stolen session token gets at most 5 TOTP guesses before it dies."""
    create_user(conn, "alice", PASSWORD, "individual")
    token = _login(conn)
    later = NOW + 60

    for i in range(5):
        with pytest.raises(AuthError):
            reauth(conn, token, _wrong_code(conn, later + i), later + i)
    assert resolve_session(conn, token, later + 6) is None
    good = pyotp.TOTP(_secret(conn)).at(later + 6)
    with pytest.raises(AuthError):
        reauth(conn, token, good, later + 6)


@pytest.mark.unit
def test_successful_mfa_resets_failure_count(conn: sqlite3.Connection) -> None:
    create_user(conn, "alice", PASSWORD, "individual")
    for attempt in range(4):
        with pytest.raises(AuthError, match="^unauthenticated$"):
            begin_login(conn, "alice", "wrong password", NOW + attempt)
    _login(conn, now=NOW + 40)
    for attempt in range(4):
        with pytest.raises(AuthError, match="^unauthenticated$"):
            begin_login(conn, "alice", "wrong password", NOW + 70 + attempt)
    assert isinstance(begin_login(conn, "alice", PASSWORD, NOW + 80), str)


@pytest.mark.unit
def test_concurrent_wrong_passwords_cannot_exceed_lockout(tmp_path: Path) -> None:
    """Parallel guesses must not lose counter updates (read-verify-write race)."""
    import threading

    key_file = tmp_path / "k_db.bin"
    key_file.write_bytes(secrets.token_bytes(32))
    key_file.chmod(0o600)
    setup = db.connect(tmp_path / "race.db", key_file)
    create_user(setup, "alice", PASSWORD, "individual")
    setup.close()

    results: list[str] = []
    lock = threading.Lock()
    start = threading.Barrier(20)

    def guess() -> None:
        c = db.connect(tmp_path / "race.db", key_file)
        try:
            start.wait()
            begin_login(c, "alice", "wrong password", NOW)
            outcome = "ok"
        except AuthError as err:
            outcome = str(err)
        finally:
            c.close()
        with lock:
            results.append(outcome)

    threads = [threading.Thread(target=guess) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert results.count("unauthenticated") <= 5
    assert results.count("rate_limited") >= 15


@pytest.mark.unit
def test_password_lockout_does_not_end_existing_sessions(conn: sqlite3.Connection) -> None:
    """Anyone can type 5 wrong passwords; that must not log the real user out."""
    create_user(conn, "alice", PASSWORD, "individual")
    token = _login(conn)
    for i in range(5):
        with pytest.raises(AuthError):
            begin_login(conn, "alice", "wrong password", NOW + 1 + i)
    assert resolve_session(conn, token, NOW + 10) is not None


@pytest.mark.unit
def test_stolen_session_guesses_are_bounded_even_if_owner_keeps_logging_in(
    conn: sqlite3.Connection,
) -> None:
    """The reauth limit is per session: the owner's successful logins do not refill it."""
    create_user(conn, "alice", PASSWORD, "individual")
    stolen = _login(conn)
    t = NOW + 60
    for _round in range(2):
        for _ in range(3):
            t += 1
            with pytest.raises(AuthError):
                reauth(conn, stolen, _wrong_code(conn, t), t)
        t += 31  # the owner logs in again on a fresh TOTP step, resetting the account counter
        _login(conn, now=t)
    assert resolve_session(conn, stolen, t + 1) is None


@pytest.mark.unit
def test_pending_mfa_challenges_do_not_accumulate(conn: sqlite3.Connection) -> None:
    from secure_telemetry import auth as auth_module

    create_user(conn, "alice", PASSWORD, "individual")
    auth_module._PENDING_MFA.clear()
    for i in range(20):
        begin_login(conn, "alice", PASSWORD, NOW + i)
    assert len(auth_module._PENDING_MFA) == 1  # one live challenge per user
    begin_login(conn, "alice", PASSWORD, NOW + 1000)  # earlier ones expired
    assert len(auth_module._PENDING_MFA) == 1

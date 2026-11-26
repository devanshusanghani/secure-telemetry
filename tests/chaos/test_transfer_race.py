"""Review Focus 3: concurrent or interrupted transfer never leaves partial state."""

from __future__ import annotations

import threading

import pytest

from secure_telemetry import db, ownership
from secure_telemetry.model import Mode, Subject
from tests.unit.test_ownership import ASSET, T0, _enrolled, person, world  # noqa: F401


@pytest.mark.chaos
def test_two_threads_accept_one_wins(world, monkeypatch) -> None:  # noqa: F811
    conn, ids = _enrolled(world)
    # Widen the race window: each accept pauses after reading the offer and
    # before deciding, so without a write lock both would see it pending.
    real_check = ownership._check

    def slow_check(*args: object, **kwargs: object):  # type: ignore[no-untyped-def]
        import time

        time.sleep(0.3)
        return real_check(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(ownership, "_check", slow_check)
    _, _, _, _, tmp_path, key = world
    tid = ownership.offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)
    barrier = threading.Barrier(2)
    results: list[str] = []

    def attempt() -> None:
        c = db.connect(tmp_path / "st.db", key)
        barrier.wait()
        try:
            ownership.accept_transfer(c, person(ids["buyer"], T0 + 5), tid, T0 + 5)
            results.append("ok")
        except ownership.Denied as exc:
            results.append(exc.reason)
        except Exception as exc:  # a crash is not an acceptable loser outcome
            results.append(f"error:{type(exc).__name__}:{exc}")
        finally:
            c.close()

    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(10)
    # Exactly one winner; the loser is a clean denial, never a crash.
    assert sorted(results) == ["not_named_buyer", "ok"], results
    state, _ = ownership.load_decision_inputs(conn, ASSET, person(ids["buyer"]))
    assert state is not None and state.epoch == 2


@pytest.mark.chaos
def test_crash_mid_accept_leaves_no_partial_state(world, monkeypatch) -> None:  # noqa: F811
    conn, ids = _enrolled(world)
    ownership.create_grant(
        conn, person(ids["owner"]), ASSET, "service", {"engine_speed"}, {Mode.STORED}, T0 + 3600, T0
    )
    tid = ownership.offer_transfer(conn, person(ids["owner"]), ASSET, "buyer", T0)

    def boom(*_a: object) -> None:
        raise RuntimeError("power loss")

    monkeypatch.setattr(ownership, "_clear_grants", boom)
    with pytest.raises(RuntimeError):
        ownership.accept_transfer(conn, Subject("person", ids["buyer"], None, T0 + 5), tid, T0 + 5)
    state, _ = ownership.load_decision_inputs(conn, ASSET, person(ids["owner"]))
    assert state is not None and state.owner_id == ids["owner"] and state.epoch == 1
    assert conn.execute("SELECT count(*) FROM grants").fetchone()[0] == 1
    assert (
        conn.execute("SELECT status FROM transfers WHERE id=?", (tid,)).fetchone()[0] == "pending"
    )

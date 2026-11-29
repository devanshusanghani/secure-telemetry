"""Frame sources: S01 replay and the passive SSH candump reader (Task 9b)."""

from __future__ import annotations

import os
import stat
import time
from pathlib import Path

import pytest

from secure_telemetry.gateway.sources import LogReplaySource, SshCandumpSource

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "s01_excerpt.log"
pytestmark = pytest.mark.unit


def test_replay_rebases_to_wallclock() -> None:
    src = LogReplaySource(FIXTURE, speed=0, rebase_to=1_000_000.0)
    frames = [f for _, f in zip(range(50), src, strict=False)]
    assert frames[0].ts == pytest.approx(1_000_000.0)
    assert all(b.ts >= a.ts for a, b in zip(frames, frames[1:], strict=False))
    assert frames[-1].ts < 1_000_000.0 + 20


def test_replay_paces_by_speed() -> None:
    slept: list[float] = []
    src = LogReplaySource(FIXTURE, speed=2.0, rebase_to=0.0, sleep=slept.append)
    _ = [f for _, f in zip(range(200), src, strict=False)]
    assert sum(slept) > 0
    assert all(s >= 0 for s in slept)


def _fake_ssh(tmp_path: Path, body: str) -> Path:
    script = tmp_path / "fake-ssh"
    script.write_text("#!/bin/sh\n" + body, encoding="ascii")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as fake ssh")
def test_ssh_source_restarts_after_exit(tmp_path: Path) -> None:
    line = "(1764187200.000000) can0 0CF00400#FF00008025FFFFFF"
    fake = _fake_ssh(tmp_path, f'echo "{line}"\necho "{line}"\nexit 0\n')
    src = SshCandumpSource("beacon_4", "can0", ssh_cmd=(str(fake),), backoff=(0.01, 0.05))
    frames = []
    deadline = time.monotonic() + 5.0  # a source that never restarts must fail, not hang
    src.start()
    while len(frames) < 6 and time.monotonic() < deadline:
        frames.extend(src.drain(timeout=0.1))
    src.stop()
    assert len(frames) == 6
    assert src.restarts >= 2
    # Frames are stamped with the gateway's receive time, not the board's clock.
    assert all(abs(f.ts - time.time()) < 30 for f in frames)


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as fake ssh")
def test_ssh_source_reports_no_frames_when_quiet(tmp_path: Path) -> None:
    fake = _fake_ssh(tmp_path, "sleep 5\n")
    src = SshCandumpSource("beacon_4", "can0", ssh_cmd=(str(fake),), backoff=(0.01, 0.05), quiet_after=0.2)
    src.start()
    time.sleep(0.5)
    assert src.health()["state"] == "no_frames"
    src.stop()


def test_ssh_command_is_read_only() -> None:
    src = SshCandumpSource("beacon_4", "can1")
    argv = src.command()
    assert argv[-3:] == ["candump", "-L", "can1"]
    assert "BatchMode=yes" in argv
    assert not any(word in argv for word in ("cansend", "cangen", "canplayer"))


@pytest.mark.unit
def test_quiet_source_still_reports_health(caplog: pytest.LogCaptureFixture) -> None:
    """A board that goes silent must still produce health lines (no_frames)."""
    import logging
    import threading

    from secure_telemetry.gateway.__main__ import pump

    release = threading.Event()

    class QuietSource:
        def __iter__(self):  # type: ignore[no-untyped-def]
            release.wait(5)  # blocks like a silent candump
            return iter(())

        def health(self) -> dict[str, str]:
            return {"state": "no_frames"}

    class NullPipeline:
        stats: dict[str, int] = {}

        def process(self, frame):  # type: ignore[no-untyped-def]
            return []

    class NullUplink:
        buffered = 0
        stats: dict[str, int] = {}

        def add(self, samples) -> None:  # type: ignore[no-untyped-def]
            pass

        def flush(self) -> bool:
            return False

    caplog.set_level(logging.INFO, logger="secure_telemetry.gateway")
    runner = threading.Thread(
        target=pump,
        args=(QuietSource(), NullPipeline(), NullUplink()),
        kwargs={"flush_every": 0.05, "health_every": 0.1},
        daemon=True,
    )
    runner.start()
    time.sleep(0.6)
    release.set()
    runner.join(5)
    assert not runner.is_alive()
    lines = [r.getMessage() for r in caplog.records if "health=" in r.getMessage()]
    assert lines and "no_frames" in lines[0]


def test_replay_timestamps_follow_speed() -> None:
    """At speed 2 the stamped time must advance at the same rate the frames are paced."""
    raw = LogReplaySource(FIXTURE, speed=0, rebase_to=0.0)
    first = [f for _, f in zip(range(300), raw, strict=False)]
    fast = LogReplaySource(FIXTURE, speed=2.0, rebase_to=0.0, sleep=lambda _s: None)
    sped = [f for _, f in zip(range(300), fast, strict=False)]
    assert sped[-1].ts == pytest.approx(first[-1].ts / 2.0)


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as fake ssh")
def test_ssh_source_survives_undecodable_bytes(tmp_path: Path) -> None:
    line = "(1764187200.000000) can0 0CF00400#FF00008025FFFFFF"
    fake = _fake_ssh(tmp_path, f"printf '\\377\\376garbage\\n'\necho \"{line}\"\necho \"{line}\"\nsleep 5\n")
    src = SshCandumpSource("beacon_4", "can0", ssh_cmd=(str(fake),), backoff=(0.01, 0.05))
    frames = []
    deadline = time.monotonic() + 5.0
    src.start()
    while len(frames) < 2 and time.monotonic() < deadline:
        frames.extend(src.drain(timeout=0.1))
    src.stop()
    assert len(frames) == 2


@pytest.mark.parametrize(
    ("host", "iface"),
    [
        ("beacon_4", "can0; cansend can0 123#DEADBEEF"),
        ("beacon_4", "can0 can1"),
        ("-oProxyCommand=touch /tmp/x", "can0"),
        ("", "can0"),
    ],
)
def test_hostile_host_or_iface_rejected(host: str, iface: str) -> None:
    with pytest.raises(ValueError):
        SshCandumpSource(host, iface)


def test_source_error_is_raised_not_swallowed() -> None:
    """A source that fails must stop the gateway (non-zero exit, systemd restarts it)."""
    from secure_telemetry.gateway.__main__ import pump

    class Broken:
        def __iter__(self):  # type: ignore[no-untyped-def]
            raise OSError("interface went down")

        def health(self) -> dict[str, str]:
            return {"state": "error"}

    class Null:
        buffered = 0
        stats: dict[str, int] = {}

        def add(self, samples) -> None:  # type: ignore[no-untyped-def]
            pass

        def flush(self) -> bool:
            return False

        def process(self, frame):  # type: ignore[no-untyped-def]
            return []

    with pytest.raises(OSError, match="interface went down"):
        pump(Broken(), Null(), Null(), flush_every=0.05, health_every=0.1)


def _gapped_log(tmp_path: Path) -> Path:
    # Two windows 2620 s apart, like tests/fixtures/s01_excerpt.log.
    lines = [f"({t:.6f}) can1 18FEF100#0011223344556677" for t in (0.0, 0.5, 1.0, 2621.0, 2621.5)]
    log = tmp_path / "gap.log"
    log.write_text("\n".join(lines) + "\n", encoding="ascii")
    return log


def test_replay_compresses_long_gaps(tmp_path: Path) -> None:
    """A gap between capture windows must not silence the gateway for 44 minutes:
    it is cut to max_gap, in the pacing and in the stamped times alike."""
    slept: list[float] = []
    src = LogReplaySource(_gapped_log(tmp_path), speed=1.0, rebase_to=0.0, sleep=slept.append)
    stamps = [f.ts for f in src]
    assert max(slept) <= 1.0
    assert stamps == pytest.approx([0.0, 0.5, 1.0, 2.0, 2.5])
    assert sum(slept) == pytest.approx(stamps[-1])


def test_replay_gap_limit_is_configurable(tmp_path: Path) -> None:
    slept: list[float] = []
    src = LogReplaySource(_gapped_log(tmp_path), speed=1.0, rebase_to=0.0, sleep=slept.append, max_gap=5.0)
    stamps = [f.ts for f in src]
    assert stamps[3] == pytest.approx(6.0)
    assert max(slept) == pytest.approx(5.0)


@pytest.mark.parametrize("bad", [0.0, -1.0, float("nan"), float("inf")])
def test_replay_rejects_a_bad_gap_limit(tmp_path: Path, bad: float) -> None:
    with pytest.raises(ValueError, match="max_gap"):
        LogReplaySource(_gapped_log(tmp_path), max_gap=bad)

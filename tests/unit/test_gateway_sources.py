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

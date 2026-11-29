"""CAN frame sources for the gateway. All of them only *read* the bus.

- LogReplaySource: a candump log (S01 replay), timestamps rebased to wall-clock.
- SshCandumpSource: ``ssh <alias> candump -L <iface>`` against a lab board. On
  the board the key is restricted in authorized_keys to exactly that command,
  so the gateway's credential can read one bus and nothing else.
- SocketCanSource: a local SocketCAN interface (python-can, optional extra).

Live frames are stamped with the gateway's receive time: the boards' clocks are
not trusted (and some have no RTC).
"""

from __future__ import annotations

import math
import re
import subprocess  # fixed argv, no shell  # noqa: S404  # nosec B404
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from queue import Empty, Queue
from typing import Any

from secure_telemetry.j1939.candump import Frame, parse_line

_IFACE = re.compile(r"[A-Za-z0-9_]{1,15}")  # Linux interface names (IFNAMSIZ - 1)
_HOST_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}")  # an ssh_config Host alias


class LogReplaySource:
    """Replay a candump log, paced by its own timestamps and rebased to now.

    A gap longer than ``max_gap`` log-seconds (a log cut from several capture
    windows, like the S01 excerpt) is shortened to ``max_gap``, in the pacing and
    in the stamped times alike, so the gateway does not go silent for the length
    of the gap and its stamps never run ahead of the wall clock.
    """

    def __init__(
        self,
        path: Path,
        speed: float = 1.0,
        rebase_to: float | None = None,
        sleep: Callable[[float], Any] = time.sleep,
        max_gap: float = 1.0,
    ) -> None:
        if not (math.isfinite(max_gap) and max_gap > 0):
            raise ValueError("max_gap must be a positive number of seconds")
        self.path, self.speed, self.rebase_to, self._sleep = Path(path), speed, rebase_to, sleep
        self.max_gap = max_gap

    def __iter__(self) -> Iterator[Frame]:
        base = time.time() if self.rebase_to is None else self.rebase_to
        # Stamp at the same rate the frames are paced, so a sped-up replay
        # does not drift into the server's future window (or fall behind it).
        rate = self.speed if self.speed > 0 else 1.0
        elapsed = 0.0  # log-seconds replayed so far, with long gaps shortened
        prev: float | None = None
        with self.path.open("r", errors="replace") as fh:
            for line in fh:
                frame = parse_line(line)
                if frame is None:
                    continue
                if prev is not None and frame.ts > prev:
                    step = min(frame.ts - prev, self.max_gap)
                    elapsed += step
                    if self.speed > 0:
                        self._sleep(step / self.speed)
                prev = frame.ts
                yield Frame(
                    base + elapsed / rate,
                    frame.channel,
                    frame.can_id,
                    frame.extended,
                    frame.data,
                )

    def health(self) -> dict[str, Any]:
        return {"state": "ok", "source": "replay"}


class SshCandumpSource:
    def __init__(
        self,
        host_alias: str,
        iface: str,
        ssh_cmd: tuple[str, ...] = ("ssh", "-o", "BatchMode=yes", "-o", "ServerAliveInterval=10"),
        backoff: tuple[float, float] = (1.0, 30.0),
        quiet_after: float = 5.0,
    ) -> None:
        # Defence in depth behind the board's forced command: these values reach
        # the remote shell, so only plain names are accepted.
        if not _HOST_ALIAS.fullmatch(host_alias):
            raise ValueError("ssh host alias must be a plain ssh_config Host name")
        if not _IFACE.fullmatch(iface):
            raise ValueError("CAN interface must be a plain interface name")
        self.host_alias, self.iface = host_alias, iface
        self._ssh = ssh_cmd
        self._backoff = backoff
        self._quiet_after = quiet_after
        self._queue: Queue[Frame] = Queue(maxsize=50_000)
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._proc: subprocess.Popen[str] | None = None
        self.restarts = 0
        self.last_frame_at: float | None = None
        self.started_at: float | None = None

    def command(self) -> list[str]:
        """The exact argv: read-only candump, nothing that can transmit."""
        return [*self._ssh, "--", self.host_alias, "candump", "-L", self.iface]

    def start(self) -> None:
        if self._thread is None:
            self.started_at = time.time()
            self._thread = threading.Thread(target=self._run, daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._proc is not None and self._proc.poll() is None:
            self._proc.kill()

    def _run(self) -> None:
        delay = self._backoff[0]
        while not self._stop.is_set():
            try:
                self._proc = subprocess.Popen(  # fixed argv, no shell  # noqa: S603  # nosec B603
                    self.command(),
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    stdin=subprocess.DEVNULL,
                    text=True,
                    encoding="ascii",
                    errors="replace",  # one bad byte must not kill the reader thread
                )
                if self._proc.stdout is None:
                    raise OSError("no stdout from ssh")
                for line in self._proc.stdout:
                    frame = parse_line(line)
                    if frame is None:
                        continue
                    now = time.time()
                    self.last_frame_at = now
                    delay = self._backoff[0]
                    self._queue.put(
                        Frame(now, frame.channel, frame.can_id, frame.extended, frame.data)
                    )
                    if self._stop.is_set():
                        break
                self._proc.wait()
            except Exception:  # noqa: BLE001 - any failure: back off and reconnect
                if self._proc is not None and self._proc.poll() is None:
                    self._proc.kill()
            if self._stop.is_set():
                break
            self.restarts += 1
            self._stop.wait(delay)
            delay = min(delay * 2, self._backoff[1])

    def drain(self, timeout: float = 0.2) -> list[Frame]:
        """Return the frames received so far (waiting up to ``timeout`` for one)."""
        out: list[Frame] = []
        try:
            out.append(self._queue.get(timeout=timeout))
            while True:
                out.append(self._queue.get_nowait())
        except Empty:
            pass
        return out

    def __iter__(self) -> Iterator[Frame]:
        self.start()
        while not (self._stop.is_set() and self._queue.empty()):
            try:
                yield self._queue.get(timeout=0.2)
            except Empty:
                continue

    def health(self) -> dict[str, Any]:
        ref = self.last_frame_at or self.started_at or time.time()
        age = time.time() - ref
        return {
            "state": "ok" if age <= self._quiet_after else "no_frames",
            "last_frame_age": round(age, 1),
            "restarts": self.restarts,
        }


class SocketCanSource:  # pragma: no cover - needs a CAN interface
    def __init__(self, iface: str) -> None:
        import can  # optional dependency: pip install python-can

        self._bus = can.interface.Bus(
            channel=iface, interface="socketcan", receive_own_messages=False
        )
        self.iface = iface

    def __iter__(self) -> Iterator[Frame]:
        for msg in self._bus:
            yield Frame(
                time.time(), self.iface, msg.arbitration_id, msg.is_extended_id, bytes(msg.data)
            )

    def health(self) -> dict[str, Any]:
        return {"state": "ok", "source": "socketcan"}

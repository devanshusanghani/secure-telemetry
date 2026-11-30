"""Run one gateway for one asset.

    python -m secure_telemetry gateway --asset A-ENG-45 --source ssh --ssh-host beacon_4 \
        --iface can0 --url https://127.0.0.1:8443/v1/ingest --ca ca.pem --cert gw.pem --key gw.key

    python -m secure_telemetry gateway --asset A-S01 --source replay \
        --replay tests/fixtures/s01_excerpt.log --speed 1 --loop ...
"""

from __future__ import annotations

import argparse
import logging
import math
import queue
import threading
import time
from pathlib import Path
from typing import Any

from secure_telemetry.config import check_key_files
from secure_telemetry.gateway.pipeline import Pipeline
from secure_telemetry.gateway.sources import LogReplaySource, SocketCanSource, SshCandumpSource
from secure_telemetry.gateway.uplink import Uplink, https_poster
from secure_telemetry.j1939.catalog import Catalog
from secure_telemetry.tls import client_context

log = logging.getLogger("secure_telemetry.gateway")


def _source(a: argparse.Namespace) -> Any:
    if a.source == "replay":
        return LogReplaySource(a.replay, speed=a.speed, max_gap=a.max_gap)
    if a.source == "ssh":
        return SshCandumpSource(a.ssh_host, a.iface)
    return SocketCanSource(a.iface)



_END = object()


def pump(
    source: Any,
    pipeline: Any,
    uplink: Any,
    *,
    flush_every: float = 1.0,
    health_every: float = 10.0,
) -> None:
    """Move frames from ``source`` to ``uplink`` until the source ends.

    Frames are read on a helper thread so the flush and health timers keep
    running while the bus is quiet: a silent board still logs its health line
    (``no_frames``) and buffered samples still drain.
    """
    frames: queue.Queue[Any] = queue.Queue(maxsize=10_000)

    failure: list[BaseException] = []

    def reader() -> None:
        try:
            for frame in source:
                frames.put(frame)
        except BaseException as exc:  # handed to the main thread, re-raised there
            failure.append(exc)
        finally:
            frames.put(_END)

    threading.Thread(target=reader, name="gateway-reader", daemon=True).start()
    last_flush = last_health = time.monotonic()
    done = False
    while not done:
        try:
            item = frames.get(timeout=min(flush_every, health_every, 0.5))
        except queue.Empty:
            item = None
        if item is _END:
            done = True
        elif item is not None:
            uplink.add(pipeline.process(item))
        now = time.monotonic()
        if now - last_flush >= flush_every:
            while uplink.buffered and uplink.flush():
                pass
            last_flush = now
        if now - last_health >= health_every:
            log.info(
                "health=%s pipeline=%s uplink=%s", source.health(), pipeline.stats, uplink.stats
            )
            last_health = now
    while uplink.buffered and uplink.flush():
        pass
    if failure:  # a failed source stops the gateway with a non-zero exit
        raise failure[0]


def _seconds(text: str) -> float:
    value = float(text)
    if not (math.isfinite(value) and value > 0):
        raise argparse.ArgumentTypeError("must be a positive number of seconds")
    return value


def run(argv: list[str]) -> None:
    p = argparse.ArgumentParser(prog="secure_telemetry gateway")
    p.add_argument("--asset", required=True)
    p.add_argument("--source", choices=("replay", "ssh", "socketcan"), required=True)
    p.add_argument("--replay", type=Path)
    p.add_argument("--speed", type=float, default=1.0)
    p.add_argument("--loop", action="store_true", help="restart the replay at the end")
    p.add_argument(
        "--max-gap", type=_seconds, default=1.0, help="shorten log pauses to this many seconds"
    )
    p.add_argument("--ssh-host")
    p.add_argument("--iface", default="can0")
    p.add_argument("--url", required=True)
    p.add_argument("--ca", type=Path, required=True)
    p.add_argument("--cert", type=Path, required=True)
    p.add_argument("--key", type=Path, required=True)
    a = p.parse_args(argv)
    if a.source == "replay" and a.replay is None:
        p.error("--replay is required with --source replay")
    if a.source == "ssh" and not a.ssh_host:
        p.error("--ssh-host is required with --source ssh")

    check_key_files({"gateway_private_key": a.key})
    pipeline = Pipeline(Catalog.for_asset(a.asset))
    uplink = Uplink(a.asset, https_poster(a.url, client_context(a.ca, a.cert, a.key)))
    while True:
        pump(_source(a), pipeline, uplink)
        if not (a.source == "replay" and a.loop):
            break

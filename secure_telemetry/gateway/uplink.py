"""Gateway uplink: bounded in-memory buffer -> batches -> mTLS POST /v1/ingest.

Nothing is persisted on the device, so there is no at-rest copy there; if the
server is down the buffer fills and the oldest samples are dropped (counted).
Samples older than the server's 300 s window are dropped before sending.
``seq`` starts from the wall clock in milliseconds and strictly increases, so
a restarted gateway never reuses a sequence number.
"""

from __future__ import annotations

import http.client
import json
import ssl
import time
from collections import deque
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from secure_telemetry.gateway.pipeline import DecodedSample

MAX_AGE = 290.0  # a little under the server's 300 s window
_last_seq = 0


def _next_seq(clock: Callable[[], float]) -> int:
    global _last_seq
    _last_seq = max(_last_seq + 1, int(clock() * 1000))
    return _last_seq


def https_poster(
    url: str, ctx: ssl.SSLContext, timeout: float = 10.0
) -> Callable[[dict[str, Any]], int]:
    parts = urlsplit(url)
    host = parts.hostname
    if parts.scheme != "https" or not host:
        raise ValueError("ingest URL must be https://host:port/path")
    hostname: str = host

    def post(body: dict[str, Any]) -> int:
        conn = http.client.HTTPSConnection(
            hostname, parts.port or 443, context=ctx, timeout=timeout
        )
        try:
            conn.request(
                "POST",
                parts.path,
                body=json.dumps(body).encode(),
                headers={"Content-Type": "application/json"},
            )
            resp = conn.getresponse()
            resp.read()
            return resp.status
        finally:
            conn.close()

    return post


class Uplink:
    def __init__(
        self,
        asset_id: str,
        post: Callable[[dict[str, Any]], int],
        clock: Callable[[], float] = time.time,
        max_buffer: int = 10_000,
        max_batch: int = 2000,
    ) -> None:
        self.asset_id = asset_id
        self._post = post
        self._clock = clock
        self._max_batch = max_batch
        self._buf: deque[DecodedSample] = deque()
        self._max_buffer = max_buffer
        self.stats = {
            "sent": 0,
            "buffer_dropped": 0,
            "stale_dropped": 0,
            "rejected": 0,
            "failures": 0,
        }

    @property
    def buffered(self) -> int:
        return len(self._buf)

    def add(self, samples: list[DecodedSample]) -> None:
        for s in samples:
            if len(self._buf) >= self._max_buffer:
                self._buf.popleft()
                self.stats["buffer_dropped"] += 1
            self._buf.append(s)

    def flush(self) -> bool:
        """Send one batch. True if the buffer head was delivered (or empty)."""
        now = self._clock()
        while self._buf and self._buf[0].ts < now - MAX_AGE:
            self._buf.popleft()
            self.stats["stale_dropped"] += 1
        if not self._buf:
            return True
        batch = [self._buf[i] for i in range(min(self._max_batch, len(self._buf)))]
        body = {
            "asset_id": self.asset_id,
            "seq": _next_seq(self._clock),
            "samples": [{"signal": s.signal, "ts": s.ts, "value": s.value} for s in batch],
        }
        try:
            status = self._post(body)
        except (OSError, http.client.HTTPException):
            self.stats["failures"] += 1
            return False
        if status == 201:
            for _ in batch:
                self._buf.popleft()
            self.stats["sent"] += len(batch)
            return True
        if status in (400, 413):  # bad data will never be accepted: drop it
            for _ in batch:
                self._buf.popleft()
            self.stats["rejected"] += len(batch)
            return False
        self.stats["failures"] += 1  # 403/409/429/5xx: keep and retry later
        return False

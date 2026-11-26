"""The gateway decode pipeline: Frame in, DecodedSample out.

Adapted from DriverID_Pipeline (D. Sanghani), MergedDatasetCode/j1939_decode.py
and pipeline/candump.py.

The pipeline is a pure in-process decoder: it never transmits anything, and
it never raises on input. Odd input is skipped and counted (Review Focus 2):
unparseable lines arrive as ``None`` (malformed), 11-bit standard frames and
unknown (PGN, SA) combinations are unwanted, frames from the MITM source
address 0x27 are dropped before any decoding, and a signal whose raw value is
a J1939-71 error / not-available code yields no sample instead of a
fabricated value. The counters are a data-quality control, not
authentication: a CAN source address proves nothing cryptographically.
"""

from dataclasses import dataclass

from secure_telemetry.j1939.candump import Frame
from secure_telemetry.j1939.catalog import Catalog
from secure_telemetry.j1939.decode import MITM_SA, pgn_of, raw_value, sa_of

_STATS_KEYS = (
    "frames",
    "malformed",
    "mitm_dropped",
    "unwanted",
    "not_available",
    "samples",
)


@dataclass(frozen=True)
class DecodedSample:
    """One decoded value for one signal at the frame's timestamp."""

    signal: str
    ts: float
    value: float


class Pipeline:
    """Decode cataloged signals from parsed CAN frames, counting every drop."""

    def __init__(self, catalog: Catalog) -> None:
        self._catalog = catalog
        self.stats: dict[str, int] = {k: 0 for k in _STATS_KEYS}

    def process(self, frame: Frame | None) -> list[DecodedSample]:
        """Decode one frame (or count a ``None`` as malformed); never raises."""
        if frame is None:
            self.stats["malformed"] += 1
            return []
        self.stats["frames"] += 1

        if not frame.extended:
            # 11-bit ids are not J1939 (cluster traffic on the S01 can0 bus).
            self.stats["unwanted"] += 1
            return []
        if sa_of(frame.can_id) == MITM_SA:
            # The attack device's source address is dropped before anything
            # else: no catalog can ever whitelist it.
            self.stats["mitm_dropped"] += 1
            return []

        signals = self._catalog.by_pgn_sa.get(
            (pgn_of(frame.can_id), sa_of(frame.can_id))
        )
        if not signals:
            self.stats["unwanted"] += 1
            return []

        samples: list[DecodedSample] = []
        for sig in signals:
            raw = raw_value(frame.data, sig.start_byte, sig.n_bytes, sig.bits)
            if raw is None:
                self.stats["not_available"] += 1
                continue
            self.stats["samples"] += 1
            samples.append(
                DecodedSample(sig.id, frame.ts, raw * sig.scale + sig.offset)
            )
        return samples

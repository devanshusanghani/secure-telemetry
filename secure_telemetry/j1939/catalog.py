"""Per-asset J1939 signal catalogs (spec 5.2).

Adapted from DriverID_Pipeline (D. Sanghani), MergedDatasetCode/j1939_decode.py
and pipeline/candump.py.

Every signal is pinned to exactly ONE source address: several ECUs may
broadcast the same PGN (the engine at 0x00 and the body controller at 0x31
both send DD1 65276, but only the body controller carries a real fuel level
on the S01 truck), and mixing two ECUs' readings corrupts a channel. SA 0x27
(the MITM device) is never a catalog source.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class SignalDef:
    """One catalog signal: where it lives and how to decode it.

    ``start_byte``/``n_bytes`` address the data bytes (0-based,
    little-endian per J1939-71); ``bits=(lsb_offset, n_bits)`` selects a
    sub-byte field (switch / mode enum) instead of whole bytes;
    ``scale``/``offset`` map the raw value to engineering units;
    ``sensitivity`` is the access-matrix class (operational / health /
    behavioral / business).
    """

    id: str
    spn: int
    pgn: int
    source_sa: int
    start_byte: int
    n_bytes: int
    scale: float
    offset: float
    unit: str
    bits: tuple[int, int] | None = None
    sensitivity: str = "operational"


def _engine_signals(fuel_source_sa: int) -> tuple[SignalDef, ...]:
    """The engine set S1-S5 (spec 5.2); fuel level's source differs per asset."""
    return (
        SignalDef("engine_speed", 190, 61444, 0x00, 3, 2, 0.125, 0.0, "rpm",
                  sensitivity="operational"),
        SignalDef("coolant_temp", 110, 65262, 0x00, 0, 1, 1.0, -40.0, "degC",
                  sensitivity="health"),
        SignalDef("oil_pressure", 100, 65263, 0x00, 3, 1, 4.0, 0.0, "kPa",
                  sensitivity="health"),
        SignalDef("vehicle_speed", 84, 65265, 0x00, 1, 2, 1 / 256, 0.0, "km/h",
                  sensitivity="behavioral"),
        SignalDef("fuel_level", 96, 65276, fuel_source_sa, 1, 1, 0.4, 0.0, "%",
                  sensitivity="business"),
    )


_BRAKE_SIGNALS = (
    SignalDef("brake_pedal", 521, 61441, 0x0B, 1, 1, 0.4, 0.0, "%"),
    SignalDef("abs_active", 563, 61441, 0x0B, 0, 1, 1.0, 0.0, "state",
              bits=(4, 2)),
    SignalDef("front_axle_speed", 904, 65215, 0x0B, 0, 2, 1 / 256, 0.0, "km/h"),
    SignalDef("wheel_speed_fl", 1592, 65134, 0x0B, 0, 2, 1 / 256, 0.0, "km/h"),
)


class Catalog:
    """The decode table for one asset: a set of signals keyed by (PGN, SA)."""

    def __init__(self, signals: tuple[SignalDef, ...]) -> None:
        by_pgn_sa: dict[tuple[int, int], list[SignalDef]] = {}
        for sig in signals:
            by_pgn_sa.setdefault((sig.pgn, sig.source_sa), []).append(sig)
        self._signals = signals
        self._by_pgn_sa = by_pgn_sa

    @property
    def signals(self) -> tuple[SignalDef, ...]:
        """Every signal definition, in catalog order."""
        return self._signals

    @property
    def by_pgn_sa(self) -> dict[tuple[int, int], list[SignalDef]]:
        """(PGN, source address) -> the signals decoded from that combination."""
        return self._by_pgn_sa

    @classmethod
    def for_asset(cls, asset_id: str) -> "Catalog":
        """The catalog for one asset id; KeyError for an unknown asset."""
        if asset_id in ("A-S01",):
            return cls(_engine_signals(fuel_source_sa=0x31))
        if asset_id in ("A-ENG-45", "A-DET-46"):
            return cls(_engine_signals(fuel_source_sa=0x00))
        if asset_id == "A-BRK-51":
            return cls(_BRAKE_SIGNALS)
        raise KeyError(f"unknown asset: {asset_id}")


def signal_ids(asset_id: str) -> frozenset[str]:
    """The signal ids an asset may publish (used by the ingest signal check)."""
    return frozenset(s.id for s in Catalog.for_asset(asset_id).signals)

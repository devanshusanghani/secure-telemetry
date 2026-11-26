"""Unit tests for the gateway decode pipeline (Task 9a): odd-input handling,
tap-compare against the DriverID reference math, the J1939-71 validity rule,
per-signal source-address pinning, and the SA 0x27 (MITM) drop.

The S01 excerpt fixture is the only real-data input: candump-style lines from
the recorded truck drive, including frames injected by the Phase-2 MITM
device at source address 0x27.
"""

from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from secure_telemetry.gateway.pipeline import DecodedSample, Pipeline
from secure_telemetry.j1939.candump import parse_line
from secure_telemetry.j1939.catalog import Catalog
from secure_telemetry.j1939.decode import MITM_SA

pytestmark = pytest.mark.unit

FIXTURE = Path(__file__).resolve().parents[1] / "fixtures" / "s01_excerpt.log"

# Lines exactly as they appear in the fixture.
FIXTURE_LINE_11BIT = " (000.000471)  can1       600   [8]  3E ED C2 F8 3C 3D EC 3F"
FIXTURE_LINE_EXT = " (000.013823)  can1  0CF00400   [8]  30 7D 96 B7 16 00 0F 96"

EEC1_SA0 = 0x0CF00400  # PGN 61444 from the engine


def fixture_frames(path: Path = FIXTURE):
    """Every Frame parsed from the S01 excerpt, in file order."""
    with open(path, encoding="ascii", errors="replace") as fh:
        for line in fh:
            frame = parse_line(line)
            if frame is not None:
                yield frame


def test_odd_lines_skipped() -> None:
    pipeline = Pipeline(Catalog.for_asset("A-S01"))

    # Blank and garbage lines parse to None, never raise.
    assert parse_line("") is None
    assert parse_line("garbage") is None
    # DLC must match the byte count.
    assert parse_line(" (000.1) can1 18F00100 [8]  01 02") is None
    # Bad hex is skipped, not partially decoded.
    assert parse_line(" (000.1) can1 18F00100 [8]  01 02 GG 04 05 06 07 08") is None
    # CRLF line endings are stripped.
    crlf = parse_line(FIXTURE_LINE_11BIT + "\r\n")
    assert crlf is not None
    assert crlf.extended is False
    assert crlf.can_id == 0x600
    assert crlf.data == bytes.fromhex("3E ED C2 F8 3C 3D EC 3F")

    # Nothing above produced a sample; the pipeline counts the reasons.
    for line in ("", "garbage", " (000.1) can1 18F00100 [8]  01 02",
                 " (000.1) can1 18F00100 [8]  01 02 GG 04 05 06 07 08"):
        assert pipeline.process(parse_line(line)) == []
    assert pipeline.process(crlf) == []  # 11-bit cluster frame: not J1939

    assert pipeline.stats["malformed"] == 4
    assert pipeline.stats["unwanted"] == 1
    assert pipeline.stats["frames"] == 1
    assert pipeline.stats["samples"] == 0
    assert pipeline.stats["mitm_dropped"] == 0


def test_parse_line_fuzz() -> None:
    pipeline = Pipeline(Catalog.for_asset("A-S01"))

    @given(st.text())
    @settings(max_examples=500)
    def never_raises(text: str) -> None:
        frame = parse_line(text)
        assert pipeline.process(frame) == []

    never_raises()


def test_tap_compare_engine_speed() -> None:
    """Tap compare (spec 7.1): gateway values equal the DriverID reference
    math (bytes 3-4 little-endian x 0.125) computed here from the raw bytes
    of the first five can1 EEC1 frames in the fixture."""
    pipeline = Pipeline(Catalog.for_asset("A-S01"))

    frames = [
        f
        for f in fixture_frames()
        if f.channel == "can1" and f.can_id == EEC1_SA0
    ][:5]
    assert len(frames) == 5

    samples: list[DecodedSample] = []
    for frame in frames:
        samples.extend(pipeline.process(frame))

    # All five raw values in the excerpt are below the 0xFAFF SLOT maximum
    # (5815, 5817, 5838, 5793, 5742), so each frame must yield one sample.
    expected = [(f.data[3] | (f.data[4] << 8)) * 0.125 for f in frames]
    assert [s.value for s in samples] == expected
    assert all(s.signal == "engine_speed" for s in samples)
    assert [s.ts for s in samples] == [f.ts for f in frames]


def test_validity_rule_no_sample_for_0xff() -> None:
    """A parameter the truck does not broadcast (all 0xFF) yields no sample,
    never a fabricated value."""
    pipeline = Pipeline(Catalog.for_asset("A-S01"))
    frame = parse_line(" (000.5)  can1  0CF00400   [8]  FF FF FF FF FF FF FF FF")
    assert frame is not None
    assert pipeline.process(frame) == []
    assert pipeline.stats["not_available"] == 1
    assert pipeline.stats["samples"] == 0


def test_fuel_level_taken_from_sa_0x31_for_s01() -> None:
    """On S01 the engine (SA 0x00) broadcasts not-available on DD1 65276;
    the A-S01 catalog pins fuel_level to the body controller at 0x31, and
    frames from SA 0x00 on that PGN are counted as unwanted."""
    pipeline = Pipeline(Catalog.for_asset("A-S01"))
    fuel = []
    for frame in fixture_frames():
        for sample in pipeline.process(frame):
            if sample.signal == "fuel_level":
                fuel.append(sample)
    assert fuel, "S01 excerpt must carry fuel_level from SA 0x31"
    assert all(0.0 <= s.value <= 100.0 for s in fuel)

    # Exactly the engine's SA 0x00 frames on PGN 65276, fed alone, are all
    # unwanted for A-S01 and produce nothing.
    sa0_dd1 = [
        f for f in fixture_frames() if f.extended and f.can_id == 0x18FEFC00
    ]
    assert len(sa0_dd1) > 0
    alone = Pipeline(Catalog.for_asset("A-S01"))
    for frame in sa0_dd1:
        assert alone.process(frame) == []
    assert alone.stats["unwanted"] == len(sa0_dd1)
    assert alone.stats["samples"] == 0


def test_mitm_sa_0x27_dropped_and_counted() -> None:
    """Every frame from the MITM device's source address 0x27 is dropped
    before any decoding, counted, and never yields a sample."""
    pipeline = Pipeline(Catalog.for_asset("A-S01"))
    for frame in fixture_frames():
        samples = pipeline.process(frame)
        if frame.extended and frame.can_id & 0xFF == MITM_SA:
            assert samples == []

    assert pipeline.stats["mitm_dropped"] >= 1000
    # Dropped MITM frames are counted apart from the unwanted bucket so a
    # spoofing window is visible in the health stats on its own.
    assert pipeline.stats["mitm_dropped"] <= pipeline.stats["frames"]

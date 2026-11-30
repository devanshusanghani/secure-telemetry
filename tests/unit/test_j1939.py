"""Unit tests for the vendored J1939 primitives: candump parsing, PGN math,
J1939-71 validity, and the per-asset signal catalogs (Task 9a).

Reference behavior is adapted from DriverID_Pipeline (D. Sanghani).
"""

import pytest

from secure_telemetry.j1939.candump import Frame, parse_line
from secure_telemetry.j1939.catalog import Catalog, signal_ids
from secure_telemetry.j1939.decode import pgn_of, raw_value, sa_of

pytestmark = pytest.mark.unit

# A line exactly as it appears in tests/fixtures/s01_excerpt.log (leading
# space, right-aligned 11-bit padding style, uppercase hex, 8 data bytes).
FIXTURE_LINE = " (000.013823)  can1  0CF00400   [8]  30 7D 96 B7 16 00 0F 96"


def test_parse_fixture_line() -> None:
    frame = parse_line(FIXTURE_LINE)
    assert frame == Frame(
        ts=0.013823,
        channel="can1",
        can_id=0x0CF00400,
        extended=True,
        data=bytes.fromhex("30 7D 96 B7 16 00 0F 96"),
    )


def test_parse_candump_L_format() -> None:
    line = "(1744036137.514513) can0 18F11031#0000FFFFFFFFFFFF"
    frame = parse_line(line)
    assert frame is not None
    assert frame.ts == 1744036137.514513
    assert frame.channel == "can0"
    assert frame.can_id == 0x18F11031
    assert frame.extended is True
    assert frame.data == bytes.fromhex("0000FFFFFFFFFFFF")

    # 11-bit id in -L style: 3 hex chars -> not extended.
    short = parse_line("(1.5) can1 600#3EEDC2F83C3DECF3")
    assert short == Frame(
        ts=1.5,
        channel="can1",
        can_id=0x600,
        extended=False,
        data=bytes.fromhex("3EEDC2F83C3DECF3"),
    )

    # Odd-length hex payload is bad hex, not a truncated frame.
    assert parse_line("(1.5) can1 18F11031#000") is None


@pytest.mark.parametrize(
    "can_id, pgn",
    [
        (0x18FEF100, 65265),  # CCVS1, PDU2: PS is part of the PGN
        (0x0CF00400, 61444),  # EEC1, PDU2
        (0x18EAFF00, 59904),  # PDU1 (PF 0xEA < 0xF0): destination not in PGN
        (0x1CEBFF00, 60160),  # TP.DT, PDU1 multi-packet transport
    ],
)
def test_pgn_of_pdu1_and_pdu2(can_id: int, pgn: int) -> None:
    assert pgn_of(can_id) == pgn


def test_sa_of() -> None:
    assert sa_of(0x0CF00400) == 0x00
    assert sa_of(0x0CF00427) == 0x27
    assert sa_of(0x18FEFC31) == 0x31


def test_abs_bitfield_validity() -> None:
    # SPN 563 lives in bits 4..5 of byte 0 of EBC1; a 2-bit field's top two
    # codes (2 = error, 3 = not available) are invalid.
    assert raw_value(b"\x18", 0, 1, (4, 2)) == 1
    assert raw_value(b"\x00", 0, 1, (4, 2)) == 0
    assert raw_value(b"\x20", 0, 1, (4, 2)) is None  # value 2: error
    assert raw_value(b"\x30", 0, 1, (4, 2)) is None  # value 3: not available


def test_validity_rule_no_sample_for_0xff() -> None:
    # Whole-byte fields: raw above the J1939-71 SLOT maximum is not a value.
    assert raw_value(b"\xff", 0, 1, None) is None
    assert raw_value(b"\xff\xff", 0, 2, None) is None
    assert raw_value(b"\xff\xff\xff\xff", 0, 4, None) is None
    # The maxima themselves are valid and must scale (little-endian: data[0]
    # is the low byte, so 0xFAFF arrives as FF FA).
    assert raw_value(b"\xfa", 0, 1, None) == 0xFA
    assert raw_value(b"\xff\xfa", 0, 2, None) == 0xFAFF
    assert raw_value(b"\xff\xff\xff\xfa", 0, 4, None) == 0xFAFFFFFF
    # Out of range of the data is not a value either.
    assert raw_value(b"\x00\x01", 2, 1, None) is None
    assert raw_value(b"\x00\x01", 1, 2, None) is None


def test_catalog_unknown_asset_keyerror() -> None:
    with pytest.raises(KeyError):
        Catalog.for_asset("A-NOPE")
    with pytest.raises(KeyError):
        signal_ids("A-NOPE")


def test_signal_ids_engine_and_brakes() -> None:
    engine = {
        "engine_speed",
        "coolant_temp",
        "oil_pressure",
        "vehicle_speed",
        "fuel_level",
    }
    for asset in ("A-S01", "A-ENG-45", "A-DET-46"):
        assert signal_ids(asset) == frozenset(engine)

    brakes = {"brake_pedal", "abs_active", "front_axle_speed", "wheel_speed_fl"}
    assert signal_ids("A-BRK-51") == frozenset(brakes)

    # One source address per signal: fuel level comes from the body
    # controller 0x31 only on the S01 replay; the live engines own 0x00.
    s01 = Catalog.for_asset("A-S01")
    eng45 = Catalog.for_asset("A-ENG-45")
    fuel_s01 = next(s for s in s01.signals if s.id == "fuel_level")
    fuel_45 = next(s for s in eng45.signals if s.id == "fuel_level")
    assert fuel_s01.source_sa == 0x31
    assert fuel_45.source_sa == 0x00
    assert (65276, 0x31) in s01.by_pgn_sa
    assert (65276, 0x00) not in s01.by_pgn_sa
    assert (65276, 0x00) in eng45.by_pgn_sa

    # The brake catalog groups two signals on EBC1 (61441) from SA 0x0B.
    brk = Catalog.for_asset("A-BRK-51")
    ebc1 = brk.by_pgn_sa[(61441, 0x0B)]
    assert {s.id for s in ebc1} == {"brake_pedal", "abs_active"}


@pytest.mark.parametrize(
    ("can_id", "pgn"),
    [
        (0x19FEF100, 0x1FEF1),  # DP=1 (bit 24): page-1 PGN, must not alias 65265 (CCVS1)
        (0x0DF00400, 0x1F004),  # DP=1: must not alias 61444 (EEC1)
        (0x19EA0027, 0x1EA00),  # DP=1, PDU1 (PS is a destination, not in the PGN)
        (0x1AFEF100, 0x2FEF1),  # EDP=1 (bit 25)
    ],
)
def test_data_page_bits_are_part_of_the_pgn(can_id: int, pgn: int) -> None:
    assert pgn_of(can_id) == pgn


def test_page_one_frame_is_not_decoded_as_a_catalog_signal() -> None:
    """A DP=1 frame with the CCVS1 PF/PS must not fabricate a vehicle_speed sample."""
    from secure_telemetry.gateway.pipeline import Pipeline
    from secure_telemetry.j1939.candump import parse_line
    from secure_telemetry.j1939.catalog import Catalog

    frame = parse_line("(1.0) can1 19FEF100#FF00200000000000")
    assert frame is not None
    assert Pipeline(Catalog.for_asset("A-S01")).process(frame) == []

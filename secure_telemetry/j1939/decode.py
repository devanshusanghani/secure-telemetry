"""J1939 decoding primitives: PGN/SA math and the J1939-71 validity rule.

Adapted from DriverID_Pipeline (D. Sanghani), MergedDatasetCode/j1939_decode.py
and pipeline/candump.py.

VALIDITY (J1939-71 SLOT rule): a raw value above the parameter's valid maximum
is a reserved / error / not-available indicator and MUST NOT be scaled into a
number. Valid raw maxima are 0xFA (1 byte), 0xFAFF (2 bytes), 0xFAFFFFFF
(4 bytes); for an n-bit sub-byte field the top two codes are error /
not-available. This is why a parameter the truck does not broadcast (all
0xFF) yields no sample instead of a fabricated value.

SOURCE ADDRESS: several ECUs may broadcast the same PGN (e.g. the engine at
0x00 and a body controller at 0x31), and the Phase-2 MITM attack device
injects at 0x27. ``MITM_SA`` frames are always dropped; every catalog signal
is pinned to exactly one source address.
"""

MITM_SA = 0x27  # the attack device's source address - never a real ECU

# Highest VALID raw value per whole-byte field width (J1939-71 SLOT rule).
RAW_MAX = {1: 0xFA, 2: 0xFAFF, 4: 0xFAFFFFFF}


def pgn_of(can_id: int) -> int:
    """Parameter Group Number of a 29-bit extended CAN id.

    PDU1 (PDU Format < 0xF0) carries a destination address in the PS byte,
    which is therefore NOT part of the PGN; PDU2 keeps it. The data page (DP,
    bit 24) and extended data page (EDP, bit 25) are PGN bits 16-17 in both
    formats, so a page-1 frame never aliases a page-0 catalog PGN.
    """
    pf = (can_id >> 16) & 0xFF
    ps = (can_id >> 8) & 0xFF
    page = (can_id >> 24) & 0x3  # EDP | DP
    if pf < 0xF0:  # PDU1: PS is a destination address
        return (page << 16) | (pf << 8)
    return (page << 16) | (pf << 8) | ps


def sa_of(can_id: int) -> int:
    """Source address (lowest byte) of a 29-bit extended CAN id."""
    return can_id & 0xFF


def raw_value(
    data: bytes, start: int, n: int, bits: tuple[int, int] | None
) -> int | None:
    """Assemble the raw value of one field, or None if it is not a value.

    ``n`` bytes are read little-endian (J1939-71) from ``data[start]``.
    ``bits=(lsb_offset, n_bits)`` selects a sub-byte field instead of the
    whole bytes. None is returned - never an exception, never a fabricated
    number - when the field lies outside the data, the width has no J1939
    validity maximum, or the raw value is an error / not-available code.
    """
    if start < 0 or n <= 0 or start + n > len(data):
        return None
    raw = sum(data[start + k] << (8 * k) for k in range(n))
    if bits is not None:
        lsb, width = bits
        if lsb < 0 or width <= 0 or lsb + width > 8 * n:
            return None
        raw = (raw >> lsb) & ((1 << width) - 1)
        # top two codes of an n-bit field are 'error' and 'not available'
        if raw >= (1 << width) - 2:
            return None
        return raw
    if raw > RAW_MAX.get(n, -1):
        return None
    return raw

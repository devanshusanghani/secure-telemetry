"""Candump line parsing: Frame values from candump-style log lines.

Adapted from DriverID_Pipeline (D. Sanghani), MergedDatasetCode/j1939_decode.py
and pipeline/candump.py.

Two line shapes are accepted, both with the timestamp in parentheses:

  ``(ts)  chan  ID   [n]  b0 b1 ...``   candump / logged excerpt format
  ``(ts) chan ID#HEXDATA``              candump -L (log) compact format

An ID of 8 hex characters is a 29-bit extended (J1939) ID; anything shorter
is an 11-bit standard ID. ``parse_line`` is total: blank, garbage, bad hex or
a byte count that disagrees with the DLC yields ``None``, never an exception
and never a fabricated frame.
"""

import re
from dataclasses import dataclass

# candump prints decimal timestamps like "(000.003017)" or "(1744036137.514513)".
_TS_RE = re.compile(r"^[0-9]+(?:\.[0-9]+)?$")
_ID_RE = re.compile(r"^[0-9A-Fa-f]{1,8}$")
_DLC_RE = re.compile(r"^\[([0-9]+)\]$")
_BYTE_RE = re.compile(r"^[0-9A-Fa-f]{2}$")
_HEX_RE = re.compile(r"^[0-9A-Fa-f]*$")


@dataclass(frozen=True)
class Frame:
    """One parsed CAN frame (``ts`` may be relative or epoch seconds)."""

    ts: float
    channel: str
    can_id: int
    extended: bool
    data: bytes


def _parse_spaced(tokens: list[str]) -> Frame | None:
    """``(ts) chan ID [n] b0 b1 ...`` — the fixture/candump print format."""
    if len(tokens) < 5:
        return None
    ts_tok, channel, id_tok, dlc_tok = tokens[0], tokens[1], tokens[2], tokens[3]
    data_toks = tokens[4:]

    if not _TS_RE.match(ts_tok.strip("()")) or not _ID_RE.match(id_tok):
        return None
    dlc_match = _DLC_RE.match(dlc_tok)
    if dlc_match is None:
        return None
    dlc = int(dlc_match.group(1))
    if len(data_toks) != dlc or not all(_BYTE_RE.match(t) for t in data_toks):
        return None

    return Frame(
        ts=float(ts_tok.strip("()")),
        channel=channel,
        can_id=int(id_tok, 16),
        extended=len(id_tok) == 8,
        data=bytes(int(t, 16) for t in data_toks),
    )


def _parse_compact(tokens: list[str]) -> Frame | None:
    """``(ts) chan ID#HEXDATA`` — the candump -L compact format."""
    if len(tokens) != 3 or "#" not in tokens[2]:
        return None
    ts_tok, channel = tokens[0], tokens[1]
    id_tok, _, data_tok = tokens[2].partition("#")

    if not _TS_RE.match(ts_tok.strip("()")) or not _ID_RE.match(id_tok):
        return None
    if len(data_tok) % 2 != 0 or not _HEX_RE.match(data_tok):
        return None

    return Frame(
        ts=float(ts_tok.strip("()")),
        channel=channel,
        can_id=int(id_tok, 16),
        extended=len(id_tok) == 8,
        data=bytes.fromhex(data_tok),
    )


def parse_line(line: str) -> Frame | None:
    """Parse one candump-style line into a Frame, or None if it is not one.

    Never raises: anything that does not exactly match a known candump shape
    (blank line, garbage text, bad hex, DLC/byte-count mismatch) is skipped.
    CR/LF endings are stripped first.
    """
    try:
        tokens = line.rstrip("\r\n").split()
        if not tokens:
            return None
        return _parse_compact(tokens) or _parse_spaced(tokens)
    except Exception:  # total function: no input text may raise
        return None

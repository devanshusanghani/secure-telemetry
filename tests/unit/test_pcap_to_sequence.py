"""tools/pcap_to_sequence.py turns a capture + access log into a sequence diagram."""

from __future__ import annotations

import struct
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.unit


def _frame(src_port: int, dst_port: int, flags: int, payload: bytes = b"") -> bytes:
    tcp = struct.pack("!HHIIBBHHH", src_port, dst_port, 1, 1, 5 << 4, flags, 65535, 0, 0) + payload
    total = 20 + len(tcp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total,
        0,
        0,
        64,
        6,
        0,
        bytes([127, 0, 0, 1]),
        bytes([127, 0, 0, 1]),
    )
    eth = b"\x00" * 12 + b"\x08\x00"
    return eth + ip + tcp


def _pcap(frames: list[tuple[float, bytes]]) -> bytes:
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for ts, data in frames:
        out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(data), len(data)) + data
    return out


def test_capture_and_log_become_labeled_diagram(tmp_path: Path) -> None:
    hello = b"\x16\x03\x01\x00\x05" + b"\x01\x00\x00\x01\x00"
    server_hello = b"\x16\x03\x03\x00\x05" + b"\x02\x00\x00\x01\x00"
    app = b"\x17\x03\x03\x00\x20" + b"\x00" * 32
    frames = [
        (100.000, _frame(50000, 9443, 0x02)),
        (100.001, _frame(9443, 50000, 0x12)),
        (100.002, _frame(50000, 9443, 0x18, hello)),
        (100.003, _frame(9443, 50000, 0x18, server_hello + app)),
        (100.010, _frame(50000, 9443, 0x18, app)),
        (100.020, _frame(9443, 50000, 0x18, app)),
        (100.030, _frame(50000, 9443, 0x11)),
    ]
    pcap = tmp_path / "run.pcap"
    pcap.write_bytes(_pcap(frames))
    log = tmp_path / "access.log"
    log.write_text(
        'INFO:     127.0.0.1:50000 - "GET /v1/assets/A-ENG-45/telemetry?signal=engine_speed HTTP/1.1" 403\n'
    )
    out = tmp_path / "out"
    r = subprocess.run(
        [
            sys.executable,
            "tools/pcap_to_sequence.py",
            "--pcap",
            str(pcap),
            "--log",
            str(log),
            "--out",
            str(out),
            "--title",
            "test_acc_dealer_cannot_take_over",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    text = (out / "sequence.puml").read_text()
    assert "@startuml" in text and "test_acc_dealer_cannot_take_over" in text
    assert "API :9443" in text and "client :50000" in text
    assert "ClientHello" in text and "ServerHello" in text
    assert "GET /v1/assets/A-ENG-45/telemetry" in text and "403" in text
    assert "encrypted" in text
    assert "SYN" in text and "FIN" in text

"""Turn a real packet capture + service access log into labeled sequence diagrams.

    sudo tcpdump -i lo -w evidence/raw/run.pcap 'tcp port 8443 or tcp port 9443'
    journalctl -u st-api -u st-ingest -o cat --since -10min > evidence/raw/access.log
    python3 tools/pcap_to_sequence.py --pcap evidence/raw/run.pcap --log evidence/raw/access.log \
        --out evidence/sequence/run1 --title "dealer takeover attempt"

TLS 1.3 encrypts everything after ServerHello, so the capture alone shows only
"encrypted application data". The access log (which never contains bodies,
tokens or keys) says which route and status each connection carried; the two
are joined on the client's TCP port. Output: one PlantUML file with real
timestamps, endpoints, protocol events and outcomes. Raw captures stay under
evidence/raw/ (git-ignored); only the diagram is committed.

Standard library only (daily-server may lack scapy/tshark). Link types:
Ethernet (1), Linux cooked SLL (113) and SLL2 (276), raw IP (101).
"""

from __future__ import annotations

import argparse
import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

ROLES = {8443: "Ingest :8443", 9443: "API :9443"}
TLS_TYPES = {20: "ChangeCipherSpec", 21: "Alert", 22: "Handshake", 23: "encrypted application data"}
HS_TYPES = {1: "ClientHello", 2: "ServerHello"}
LOG_RE = re.compile(
    r"(?P<ip>[0-9.]+):(?P<port>\d+)\D.*?"
    r'"(?P<method>[A-Z]+) (?P<path>\S+) HTTP/[0-9.]+" (?P<status>\d{3})'
)


@dataclass
class Event:
    ts: float
    client_port: int
    server_port: int
    to_server: bool
    label: str


@dataclass
class Conn:
    events: list[Event] = field(default_factory=list)


def _packets(data: bytes):  # yields (ts, linktype, frame)
    magic = struct.unpack("<I", data[:4])[0]
    if magic in (0xA1B2C3D4, 0xA1B23C4D):
        end = "<"
    elif magic in (0xD4C3B2A1, 0x4D3CB2A1):
        end = ">"
    else:
        raise SystemExit("not a classic pcap file (use tcpdump -w, not pcapng)")
    nano = magic in (0xA1B23C4D, 0x4D3CB2A1)
    linktype = struct.unpack(end + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _orig = struct.unpack(end + "IIII", data[off : off + 16])
        off += 16
        yield sec + frac / (1e9 if nano else 1e6), linktype, data[off : off + incl]
        off += incl


def _ip_payload(linktype: int, frame: bytes) -> bytes | None:
    if linktype == 1:
        ethertype, p = struct.unpack("!H", frame[12:14])[0], frame[14:]
        if ethertype == 0x8100:
            ethertype, p = struct.unpack("!H", frame[16:18])[0], frame[18:]
    elif linktype == 113:
        ethertype, p = struct.unpack("!H", frame[14:16])[0], frame[16:]
    elif linktype == 276:
        ethertype, p = struct.unpack("!H", frame[0:2])[0], frame[20:]
    elif linktype == 101:
        return frame
    else:
        return None
    return p if ethertype in (0x0800, 0x86DD) else None


def _tcp(ip: bytes) -> tuple[int, int, int, bytes] | None:
    version = ip[0] >> 4
    if version == 4:
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 6:
            return None
        total = struct.unpack("!H", ip[2:4])[0]
        seg = ip[ihl:total]
    elif version == 6:
        if ip[6] != 6:
            return None
        seg = ip[40 : 40 + struct.unpack("!H", ip[4:6])[0]]
    else:
        return None
    sport, dport = struct.unpack("!HH", seg[:4])
    flags = seg[13]
    return sport, dport, flags, seg[(seg[12] >> 4) * 4 :]


def _tls_labels(payload: bytes) -> list[str]:
    labels, off = [], 0
    while off + 5 <= len(payload) and payload[off] in TLS_TYPES and payload[off + 1] == 3:
        ctype, length = payload[off], struct.unpack("!H", payload[off + 3 : off + 5])[0]
        if ctype == 22 and off + 5 < len(payload):
            labels.append(f"TLS {HS_TYPES.get(payload[off + 5], 'Handshake')}")
        else:
            labels.append(f"TLS {TLS_TYPES[ctype]} ({length} B)")
        off += 5 + length
    if not labels and payload:
        labels.append(f"TCP data ({len(payload)} B, continuation)")
    return labels


def parse(pcap: Path) -> dict[int, Conn]:
    conns: dict[int, Conn] = defaultdict(Conn)
    for ts, linktype, frame in _packets(pcap.read_bytes()):
        ip = _ip_payload(linktype, frame)
        seg = _tcp(ip) if ip else None
        if seg is None:
            continue
        sport, dport, flags, payload = seg
        if dport in ROLES:
            client, server, up = sport, dport, True
        elif sport in ROLES:
            client, server, up = dport, sport, False
        else:
            continue
        labels = []
        if flags & 0x02:
            labels.append("TCP SYN/ACK" if flags & 0x10 else "TCP SYN")
        labels += _tls_labels(payload)
        if flags & 0x01:
            labels.append("TCP FIN")
        if flags & 0x04:
            labels.append("TCP RST")
        for label in labels:
            conns[client].events.append(Event(ts, client, server, up, label))
    return conns


def parse_log(path: Path | None) -> dict[int, str]:
    out: dict[int, str] = {}
    if path is None:
        return out
    for line in path.read_text(errors="replace").splitlines():
        m = LOG_RE.search(line)
        if m:
            route = m["path"].split("?")[0] if "token" in m["path"].lower() else m["path"]
            out[int(m["port"])] = f"{m['method']} {route} -> {m['status']}"
    return out


def render(conns: dict[int, Conn], requests: dict[int, str], title: str) -> str:
    lines = [
        "@startuml",
        f"title {title} (captured traffic)",
        "skinparam monochrome true",
        "autonumber",
        "",
    ]
    servers = sorted({e.server_port for c in conns.values() for e in c.events})
    for port in sorted(conns):
        lines.append(f'participant "client :{port}" as c{port}')
    for s in servers:
        lines.append(f'participant "{ROLES[s]}" as s{s}')
    t0 = min((e.ts for c in conns.values() for e in c.events), default=0.0)
    for port in sorted(conns, key=lambda p: conns[p].events[0].ts):
        c = conns[port]
        for e in c.events:
            a, b = (
                (f"c{port}", f"s{e.server_port}")
                if e.to_server
                else (f"s{e.server_port}", f"c{port}")
            )
            lines.append(f"{a} -> {b} : [+{(e.ts - t0) * 1000:.1f} ms] {e.label}")
        if port in requests:
            lines.append(
                f"note over c{port}, s{c.events[0].server_port} : inside TLS: {requests[port]}"
            )
    lines += ["", "@enduml", ""]
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", type=Path, required=True)
    ap.add_argument("--log", type=Path)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--title", default="Secure Telemetry")
    a = ap.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    text = render(parse(a.pcap), parse_log(a.log), a.title)
    (a.out / "sequence.puml").write_text(text, encoding="utf-8")
    print(f"wrote {a.out / 'sequence.puml'}")


if __name__ == "__main__":
    main()

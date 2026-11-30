"""Cut a small, GPS-free excerpt of a candump log for committed test fixtures.

Keeps: frames whose PGN is in KEEP_PGNS (catalog signals), a few odd frames
(11-bit IDs, transport-protocol frames) so parsers see real oddities, and all
frames from source address 0x27 (the Phase-2 MITM injector) inside the attack
window. Drops vehicle position/direction PGNs. The raw log never enters git.

Usage: python3 tools/trim_fixture.py RAW_LOG OUT [--start S --seconds N]
       [--attack-start S --attack-seconds N]
"""

from __future__ import annotations

import argparse

KEEP_PGNS = {0xF004, 0xFEEE, 0xFEEF, 0xFEF1, 0xFEFC, 0xF001, 0xFEBF, 0xFE6E}
GPS_PGNS = {0xFEF3, 0xFEE8}  # vehicle position, vehicle direction/speed
ODD_PGNS = {0xEB00, 0xEC00, 0xFECA}  # TP.DT, TP.CM, DM1
MITM_SA = 0x27


def pgn_sa(can_id: str) -> tuple[int, int] | None:
    if len(can_id) != 8:
        return None
    v = int(can_id, 16)
    pf, ps = (v >> 16) & 0xFF, (v >> 8) & 0xFF
    return ((v >> 8) & 0x30000) | (pf << 8) | (ps if pf >= 240 else 0), v & 0xFF


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("raw")
    ap.add_argument("out")
    ap.add_argument("--start", type=float, default=0.0)
    ap.add_argument("--seconds", type=float, default=20.0)
    ap.add_argument("--attack-start", type=float, default=2640.0)
    ap.add_argument("--attack-seconds", type=float, default=10.0)
    a = ap.parse_args()
    odd_budget, std_budget = 40, 20
    kept = 0
    with open(a.raw, errors="replace") as src, open(a.out, "w", newline="\n") as dst:
        for line in src:
            parts = line.split()
            if len(parts) < 4:
                continue
            ts = float(parts[0].strip("()"))
            in_base = a.start <= ts < a.start + a.seconds
            in_attack = a.attack_start <= ts < a.attack_start + a.attack_seconds
            if not (in_base or in_attack):
                if ts > a.attack_start + a.attack_seconds:
                    break
                continue
            ps = pgn_sa(parts[2])
            keep = False
            if ps is None:
                if in_base and std_budget > 0:
                    std_budget, keep = std_budget - 1, True
            else:
                pgn, sa = ps
                if pgn in GPS_PGNS:
                    continue
                if sa == MITM_SA:
                    keep = in_attack or (in_base and kept % 50 == 0)
                elif in_base and pgn in KEEP_PGNS:
                    keep = True
                elif in_base and pgn in ODD_PGNS and odd_budget > 0:
                    odd_budget, keep = odd_budget - 1, True
            if keep:
                dst.write(line.rstrip("\r\n") + "\n")
                kept += 1
    print(f"kept {kept} frames -> {a.out}")


if __name__ == "__main__":
    main()

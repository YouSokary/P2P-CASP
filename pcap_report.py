"""Verify wire-level CASP/1 captures (real PCAPs, excluding synthetic application.pcap)."""
import csv
import struct
import sys
from collections import Counter, deque
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
from protocol import NAMES

LINK_SKIP = {0: 4, 1: 14, 101: 0, 12: 0, 113: 16, 276: 20}
ORDERED_TYPES = [NAMES[k] for k in sorted(NAMES)]


def parse_pcap(path):
    data = path.read_bytes()
    if len(data) < 24:
        raise ValueError("file shorter than pcap global header")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
        nano = magic == b"\x4d\x3c\xb2\xa1"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
        nano = magic == b"\xa1\xb2\x3c\x4d"
    else:
        raise ValueError(f"unsupported capture magic {magic.hex()}")

    linktype = struct.unpack(endian + "I", data[20:24])[0] & 0x0FFFFFFF
    if linktype not in LINK_SKIP:
        return None, linktype
    skip = LINK_SKIP[linktype]

    packets = []
    pos = 24
    rec_hdr = struct.Struct(endian + "IIII")
    while pos + 16 <= len(data):
        ts_sec, ts_sub, incl_len, _ = rec_hdr.unpack_from(data, pos)
        pos += 16
        pkt = data[pos:pos + incl_len]
        pos += incl_len
        if len(pkt) < skip + 20:
            continue
        ip = pkt[skip:]
        if (ip[0] >> 4) != 4 or ip[9] != 17:
            continue
        ihl = (ip[0] & 0x0F) * 4
        iplen = struct.unpack("!H", ip[2:4])[0]
        if ihl < 20 or len(ip) < ihl + 8 or iplen < ihl + 8 or iplen > len(ip):
            continue
        sport, dport = struct.unpack("!HH", ip[ihl:ihl + 4])
        casp = ip[ihl + 8:iplen]
        if len(casp) < 10 or casp[:3] != b"\xca\x51\x01":
            continue
        t = ts_sec + ts_sub * (1e-9 if nano else 1e-6)
        packets.append((t, iplen, sport, dport, casp))

    packets.sort(key=lambda x: x[0])
    return packets, linktype


def analyze(path, root):
    parsed, linktype = parse_pcap(path)
    if parsed is None:
        print(f"SKIP {path.relative_to(root)}: unsupported linktype {linktype}")
        return None

    counts = Counter()
    tracker_ports = set()
    for _, _, _, dport, casp in parsed:
        mtype = casp[3]
        counts[NAMES.get(mtype, f"TYPE_{mtype}")] += 1
        if mtype == 1:
            tracker_ports.add(dport)

    runs = [[]]
    saw_data = False
    prev_tseq = {}
    for pkt in parsed:
        _, _, sport, _, casp = pkt
        mtype = casp[3]
        seq = struct.unpack("!H", casp[4:6])[0]
        if (mtype == 1 and seq <= 3 and saw_data) or (
            sport in tracker_ports and prev_tseq.get(sport, 0) > 50 and seq <= 20
        ):
            if runs[-1]:
                runs.append([])
            saw_data = False
            prev_tseq.clear()
        if mtype == 7:
            saw_data = True
        if sport in tracker_ports:
            prev_tseq[sport] = seq
        runs[-1].append(pkt)

    peak_bps = 0
    wire_dups = 0
    for run_pkts in runs:
        for tport in tracker_ports:
            win = deque()
            cur = 0
            for t, iplen, sport, _, _ in run_pkts:
                if sport != tport:
                    continue
                while win and t - win[0][0] >= 1.0:
                    cur -= win.popleft()[1]
                win.append((t, iplen))
                cur += iplen
                if cur * 8 > peak_bps:
                    peak_bps = cur * 8

        seen_tiles = set()
        for _, _, _, dport, casp in run_pkts:
            if casp[3] == 7 and len(casp) >= 12:
                key = (dport, struct.unpack("!H", casp[10:12])[0])
                if key in seen_tiles:
                    wire_dups += 1
                else:
                    seen_tiles.add(key)

    duration = (parsed[-1][0] - parsed[0][0]) if len(parsed) >= 2 else 0.0
    row = {
        "file": str(path.relative_to(root)),
        "packets": len(parsed),
        "duration_s": round(duration, 4),
        "tracker_peak_bps": peak_bps,
        "tracker_le_50kbps": peak_bps <= 50000,
        "wire_duplicate_chunk_data": wire_dups,
    }
    for name in ORDERED_TYPES:
        row[name] = counts.get(name, 0)
    return row


def main():
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python pcap_report.py <dir>")
    root = Path(sys.argv[1])
    pcaps = sorted(p for p in root.rglob("*.pcap") if p.name != "application.pcap")
    if not pcaps:
        raise SystemExit(f"No network pcap files found under {root}")

    rows = []
    for p in pcaps:
        row = analyze(p, root)
        if row is not None:
            rows.append(row)
            print(
                f"{row['file']}: pkts={row['packets']} dur={row['duration_s']}s "
                f"peak={row['tracker_peak_bps']}bps le50k={row['tracker_le_50kbps']} "
                f"dup={row['wire_duplicate_chunk_data']} data={row['CHUNK_DATA']}"
            )

    if not rows:
        raise SystemExit(1)

    fieldnames = [
        "file", "packets", "duration_s", "tracker_peak_bps",
        "tracker_le_50kbps", "wire_duplicate_chunk_data", *ORDERED_TYPES
    ]
    out_csv = root / "pcap_summary.csv"
    with out_csv.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    if not all(r["tracker_le_50kbps"] for r in rows):
        raise SystemExit(1)


if __name__ == "__main__":
    main()

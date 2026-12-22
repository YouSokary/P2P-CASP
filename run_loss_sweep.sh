#!/usr/bin/env bash
# Run a controlled loss-rate sweep (0%, 2%, 5%, 10%, 15% x 5 trials) under Linux tc netem.
set -euo pipefail
cd "$(dirname "$0")"

if [[ ${1:-} != --isolated ]]; then
    exec unshare --net bash "$0" --isolated "${1:-measurements_sweep}"
fi

out="${2:-measurements_sweep}"
rm -rf "$out"
mkdir -p "$out"
ip link set lo up

for pct in 0 2 5 10 15; do
    if [[ $pct -gt 0 ]]; then
        tc qdisc add dev lo root netem loss "${pct}%"
    fi
    PYTHONDONTWRITEBYTECODE=1 python3 -B experiments.py --native --allow-high-loss --timeout 25 --case loss --runs 5 --out "$out/loss_${pct}pct" || true
    if [[ $pct -gt 0 ]]; then
        tc -s qdisc show dev lo > "$out/loss_${pct}pct.tc"
        tc qdisc del dev lo root
    fi
done

PYTHONDONTWRITEBYTECODE=1 python3 -B - "$out" << 'EOF'
import csv
import statistics
import sys
from pathlib import Path

out = Path(sys.argv[1])
all_rows = []
summary_rows = []

for pct in (0, 2, 5, 10, 15):
    raw_path = out / f"loss_{pct}pct" / "raw.csv"
    with raw_path.open() as f:
        rows = list(csv.DictReader(f))
    for r in rows:
        r["loss_pct"] = pct
        all_rows.append(r)

    by_run = {}
    for r in rows:
        by_run.setdefault(r["run"], []).append(r)

    times = [
        max(float(r["completion_time_ms"]) for r in trial)
        for trial in by_run.values()
        if all(r["valid"] == "True" and r["completion_time_ms"] for r in trial)
    ]
    summary_rows.append({
        "loss_pct": pct,
        "runs": len(by_run),
        "valid_runs": len(times),
        "min_ms": round(min(times), 2) if times else "",
        "median_ms": round(statistics.median(times), 2) if times else "",
        "max_ms": round(max(times), 2) if times else "",
        "median_timeouts": round(statistics.median(int(r["timeouts"]) for r in rows), 2),
        "max_duplicates": max(int(r["duplicate_chunk_count"]) for r in rows),
        "median_p2p_ratio": round(statistics.median(float(r["p2p_transfer_ratio"]) for r in rows), 5),
        "median_signaling_overhead": round(statistics.median(float(r["signaling_overhead"]) for r in rows), 5),
        "max_server_peak_bps": max(int(r["server_peak"]) for r in rows),
    })

with (out / "sweep_raw.csv").open("w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
    w.writeheader()
    w.writerows(all_rows)

with (out / "sweep_summary.csv").open("w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(summary_rows[0].keys()))
    w.writeheader()
    w.writerows(summary_rows)

for row in summary_rows:
    print(row)
EOF

"""Summarize each trial by the last surviving client's assembly time."""
import csv
import statistics
import sys
from pathlib import Path

root = Path(sys.argv[1])
rows = []
for path in root.rglob("raw.csv"):
    with path.open() as f:
        rows.extend(csv.DictReader(f))
svg = ['<svg xmlns="http://www.w3.org/2000/svg" width="820" height="360">',
       '<rect width="100%" height="100%" fill="#f5f8fa"/>',
       '<g font-family="Arial" fill="#15324a" font-size="16">',
       '<text x="26" y="38" font-size="22">Last peer to assemble the map · seconds</text>',
       '<text x="26" y="68">Range across runs with median marked in teal</text>']
groups = {}
for r in rows:
    groups.setdefault(r["case"], {}).setdefault(r["run"], []).append(r)
scale = 510/max(5, max(float(r["completion_time_ms"] or 0)/1000 for r in rows))
with (root/"summary.csv").open("w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(["case","passed","runs","min_ms","median_ms","max_ms","peak_bps","min_fast_share","max_duplicates"])
    for j,(name, runs) in enumerate(groups.items()):
        data = [r for trial in runs.values() for r in trial]
        times = [max(float(r["completion_time_ms"]) for r in trial)
                 for trial in runs.values() if all(r["valid"]=="True" for r in trial)]
        passed = sum(all(r["passed"]=="True" for r in trial) for trial in runs.values())
        stats = [min(times), statistics.median(times), max(times)] if times else [""]*3
        writer.writerow([name, passed, len(runs), *stats, max(int(r["server_peak"]) for r in data),
                         min(float(r["fast_share"]) for r in data), max(int(r["duplicate_chunk_count"]) for r in data)])
        if not times:
            continue
        left,mid,right = [145+t*scale/1000 for t in stats]
        y = 110+53*j
        svg.extend([f'<text x="26" y="{y+5}">{name.title()}</text>',
                    f'<path d="M145 {y} H655" stroke="#dae2e8" stroke-width="2"/>',
                    f'<path d="M{left} {y} H{right}" stroke="#476582" stroke-width="7"/>',
                    f'<circle cx="{mid}" cy="{y}" r="7" fill="#008577"/>',
                    f'<text x="680" y="{y+5}">{stats[1]/1000:.3f} s</text>'])
for i in range(0,int(510/scale)+1):
    svg.append(f'<text x="{145+i*scale}" y="325" text-anchor="middle">{i}</text>')
(root/"completion.svg").write_text("\n".join(svg+["</g></svg>"]), encoding="utf-8")

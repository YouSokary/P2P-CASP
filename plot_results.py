"""Generate all five publication-quality Phase 3 evaluation figures from CSV/PCAP data."""
import csv
import json
import statistics
from pathlib import Path

import matplotlib
if __name__ == "__main__":
    matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parent
PLOTS_DIR = ROOT / "plots"

NAVY = "#1D4E89"
TEAL = "#008577"
AMBER = "#D97706"
CORAL = "#C0392B"
SLATE = "#5C6F84"
LIGHT_BG = "#F8FAFC"


def setup_style():
    plt.rcParams.update({
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 11.5,
        "axes.titleweight": "bold",
        "axes.labelsize": 10,
        "axes.edgecolor": "#CBD5E1",
        "axes.facecolor": "#FFFFFF",
        "grid.color": "#E2E8F0",
        "grid.linestyle": "--",
        "grid.linewidth": 0.7,
        "figure.facecolor": "#FFFFFF",
    })


def read_csv_dict(path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def save_fig(fig, stem):
    PLOTS_DIR.mkdir(parents=True, exist_ok=True)
    fig.savefig(PLOTS_DIR / f"{stem}.png", dpi=300, bbox_inches="tight")
    fig.savefig(PLOTS_DIR / f"{stem}.svg", bbox_inches="tight")


def fig1_scenario_completion():
    lin = {r["case"]: r for r in read_csv_dict(ROOT / "measurements_linux" / "summary.csv")}
    win = {r["case"]: r for r in read_csv_dict(ROOT / "measurements" / "summary.csv")}
    cases = ["baseline", "loss", "delay", "churn"]
    labels = ["Baseline\n(LAN)", "Loss\n(5%)", "Asymmetric\nDelay", "Peer\nChurn"]
    x = np.arange(len(cases))
    offset = 0.16

    fig, ax = plt.subplots(figsize=(7.4, 4.0))
    for idx, (label, data, col, dx) in enumerate([
        ("Linux tc netem (WSL2)", lin, NAVY, -offset),
        ("Windows 11 + Npcap", win, TEAL, +offset),
    ]):
        meds = [float(data[c]["median_ms"]) / 1000.0 for c in cases]
        mins = [float(data[c]["min_ms"]) / 1000.0 for c in cases]
        maxs = [float(data[c]["max_ms"]) / 1000.0 for c in cases]
        yerr = [np.array(meds) - np.array(mins), np.array(maxs) - np.array(meds)]
        ax.errorbar(
            x + dx, meds, yerr=yerr, fmt="o", markersize=7, capsize=5,
            elinewidth=2.5, capthick=2.0, color=col, label=label, zorder=4
        )
        for xi, m in zip(x + dx, meds):
            ax.text(xi, m + 0.08 if idx == 0 else m - 0.19, f"{m:.2f}s",
                    ha="center", va="bottom" if idx == 0 else "top", fontsize=8.5, color=col, fontweight="bold")

    ax.axhline(5.0, color=CORAL, linestyle="--", linewidth=1.3, label="Baseline 5.0 s acceptance limit")
    ax.set_xticks(x)
    ax.set_xticklabels(labels)
    ax.set_ylabel("Slowest Client Completion Time (s)")
    ax.set_title("Core Scenario Completion Time: Linux tc netem vs. Windows (5 Runs Each)")
    ax.set_ylim(3.8, 6.2)
    ax.grid(axis="y", zorder=0)
    ax.legend(loc="upper left", frameon=True, framealpha=0.95, fontsize=8.5)
    fig.tight_layout()
    save_fig(fig, "fig1_scenario_completion")
    return fig


def fig2_loss_sweep():
    rows = read_csv_dict(ROOT / "measurements_sweep" / "sweep_summary.csv")
    pcts = [int(r["loss_pct"]) for r in rows]
    mins = [float(r["min_ms"]) / 1000.0 for r in rows]
    meds = [float(r["median_ms"]) / 1000.0 for r in rows]
    maxs = [float(r["max_ms"]) / 1000.0 for r in rows]
    timeouts = [float(r["median_timeouts"]) for r in rows]
    dups = [int(r["max_duplicates"]) for r in rows]
    valid = [f"{r['valid_runs']}/{r['runs']}" for r in rows]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 3.8))

    ax1.fill_between(pcts, mins, maxs, color=NAVY, alpha=0.16, label="Min–Max range")
    ax1.plot(pcts, meds, marker="o", linewidth=2.2, color=NAVY, label="Median completion (valid trials)")
    for xp, ym, vr in zip(pcts, meds, valid):
        ax1.annotate(f"{ym:.2f}s\n({vr})", (xp, ym), textcoords="offset points", xytext=(0, 10),
                     ha="center", fontsize=8, color=NAVY, fontweight="bold")
    ax1.set_title("(a) Completion Time vs. Netem Loss Rate")
    ax1.set_xlabel("Configured Kernel Netem Loss (%)")
    ax1.set_ylabel("Slowest Client Completion Time (s)")
    ax1.set_xticks(pcts)
    ax1.set_ylim(3.8, 9.0)
    ax1.grid(True)
    ax1.legend(loc="upper left", fontsize=8.5)

    ax2.plot(pcts, timeouts, marker="s", linewidth=2.2, color=AMBER, label="Median timeouts per client")
    ax2.plot(pcts, dups, marker="^", linewidth=2.0, linestyle="--", color=TEAL, label="Max duplicate chunks / peer")
    for xp, yt in zip(pcts, timeouts):
        ax2.annotate(f"{yt:.1f}", (xp, yt), textcoords="offset points", xytext=(0, 8),
                     ha="center", fontsize=8.5, color=AMBER, fontweight="bold")
    ax2.set_title("(b) 500 ms Timeout Retries & Duplicates")
    ax2.set_xlabel("Configured Kernel Netem Loss (%)")
    ax2.set_ylabel("Count per Client")
    ax2.set_xticks(pcts)
    ax2.set_ylim(-4, 88)
    ax2.grid(True)
    ax2.legend(loc="upper left", fontsize=8.5)

    fig.suptitle("Linux tc netem Loss-Rate Sensitivity Sweep (0%–15%, 5 Trials per Point)", fontweight="bold", y=1.02)
    fig.tight_layout()
    save_fig(fig, "fig2_loss_sweep")
    return fig


def fig3_delay_peer_share():
    scenarios = [("baseline", "Baseline\n(LAN)"), ("delay", "Asymmetric Delay\n(100ms±20ms on C1,C2)"), ("churn", "Peer Churn\n(Kill C2 at 50%)")]
    tracker_pct, slow_pct, fast_pct = [], [], []
    for case, _ in scenarios:
        rows = read_csv_dict(ROOT / "measurements_linux" / case / "raw.csv")
        t_sum = s_sum = f_sum = tot = 0
        for r in rows:
            src = json.loads(r["sources"])
            t_c = src.get("17000", 0)
            s_c = src.get("17001", 0) + src.get("17002", 0)
            f_c = src.get("17003", 0) + src.get("17004", 0)
            t_sum += t_c
            s_sum += s_c
            f_sum += f_c
            tot += int(r["chunks"])
        tracker_pct.append(100.0 * t_sum / tot)
        slow_pct.append(100.0 * s_sum / tot)
        fast_pct.append(100.0 * f_sum / tot)

    x = np.arange(len(scenarios))
    w = 0.52
    fig, ax = plt.subplots(figsize=(7.2, 4.0))
    b1 = ax.bar(x, tracker_pct, w, label="Tracker (Port 17000)", color=SLATE)
    b2 = ax.bar(x, slow_pct, w, bottom=tracker_pct, label="Clients 1 & 2 (Ports 17001–17002)", color=AMBER)
    b3_bottom = np.array(tracker_pct) + np.array(slow_pct)
    b3 = ax.bar(x, fast_pct, w, bottom=b3_bottom, label="Clients 3 & 4 (Ports 17003–17004)", color=TEAL)

    for i in range(len(x)):
        if tracker_pct[i] > 5:
            ax.text(x[i], tracker_pct[i] / 2, f"{tracker_pct[i]:.1f}%", ha="center", va="center", color="white", fontweight="bold", fontsize=9)
        if slow_pct[i] > 5:
            ax.text(x[i], tracker_pct[i] + slow_pct[i] / 2, f"{slow_pct[i]:.1f}%", ha="center", va="center", color="white", fontweight="bold", fontsize=9)
        else:
            ax.text(x[i], tracker_pct[i] + 1.5, f"{slow_pct[i]:.1f}%", ha="center", va="bottom", color="#92400E", fontweight="bold", fontsize=8.5)
        if fast_pct[i] > 5:
            ax.text(x[i], b3_bottom[i] + fast_pct[i] / 2, f"{fast_pct[i]:.1f}%", ha="center", va="center", color="white", fontweight="bold", fontsize=9)

    ax.set_xticks(x)
    ax.set_xticklabels([s[1] for s in scenarios])
    ax.set_ylabel("Share of Delivered Map Tiles (%)")
    ax.set_ylim(0, 110)
    ax.set_title("Chunk Source Breakdown Across Surviving Peers (Linux tc netem)", pad=28)
    ax.grid(axis="y", zorder=0)
    ax.legend(loc="lower center", bbox_to_anchor=(0.5, 1.01), ncol=3, fontsize=8.2, frameon=True)
    fig.tight_layout()
    save_fig(fig, "fig3_delay_peer_share")
    return fig


def fig4_bandwidth_and_overhead():
    lin_pcap = {r["file"].replace(".pcap", ""): r for r in read_csv_dict(ROOT / "measurements_linux" / "pcap_summary.csv")}
    win_sum = {r["case"]: r for r in read_csv_dict(ROOT / "measurements" / "summary.csv")}
    cases = ["baseline", "loss", "delay", "churn"]
    labels = ["Baseline", "Loss (5%)", "Delay", "Churn"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.4, 3.9))
    x = np.arange(len(cases))
    w = 0.36
    lin_kbps = [int(lin_pcap[c]["tracker_peak_bps"]) / 1000.0 for c in cases]
    win_kbps = [int(win_sum[c]["peak_bps"]) / 1000.0 for c in cases]
    ax1.bar(x - w / 2, lin_kbps, w, label="Linux tcpdump wire peak", color=NAVY)
    ax1.bar(x + w / 2, win_kbps, w, label="Windows app/wire peak", color=TEAL)
    ax1.axhline(50.0, color=CORAL, linestyle="--", linewidth=1.4, label="50.0 kbps spec limit")
    for xi, lv, wv in zip(x, lin_kbps, win_kbps):
        ax1.text(xi - w / 2, lv - 0.55, f"{lv:.2f}", ha="center", va="top", fontsize=7.0, color="white", fontweight="bold")
        ax1.text(xi + w / 2, wv - 0.55, f"{wv:.2f}", ha="center", va="top", fontsize=7.0, color="white", fontweight="bold")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels)
    ax1.set_ylim(44, 51.8)
    ax1.set_ylabel("Peak Tracker Outbound Bitrate (kbps)")
    ax1.set_title("(a) 1-Second Sliding-Window Tracker Peak")
    ax1.grid(axis="y")
    ax1.legend(loc="lower right", fontsize=8)

    # Wire IPv4 byte breakdown for baseline.pcap (5 runs)
    b = lin_pcap["baseline"]
    n_data = int(b["CHUNK_DATA"])
    useful_tile_kb = (n_data * 16) / 1024.0
    data_hdr_hash_kb = (n_data * (88 - 16)) / 1024.0
    bitmap_kb = (int(b["CHUNK_BITMAP"]) * 72) / 1024.0
    req_kb = (int(b["CHUNK_REQ"]) * 72) / 1024.0
    hb_kb = ((int(b["PEER_HEARTBEAT"]) + int(b["HEARTBEAT_ACK"])) * 46) / 1024.0
    ctrl_kb = (int(b["INIT"]) * 46 + int(b["INIT_ACK"]) * 54 + (int(b["MAP_COMPLETE"]) + int(b["ACK"])) * 70) / 1024.0

    cats = [
        "CHUNK_DATA\n(Hash + Hdrs)",
        "CHUNK_BITMAP\n(70 ms)",
        "CHUNK_REQ\n(Pull + Hash)",
        "Heartbeats\n(250/800 ms)",
        "CHUNK_DATA\n(16B Tiles)",
        "INIT / ACK /\nCOMPLETE",
    ]
    vals = [data_hdr_hash_kb, bitmap_kb, req_kb, hb_kb, useful_tile_kb, ctrl_kb]
    cols = [SLATE, AMBER, NAVY, "#7C3AED", TEAL, "#94A3B8"]
    y = np.arange(len(cats))
    ax2.barh(y, vals, color=cols, height=0.6)
    total_kb = sum(vals)
    for yi, v in zip(y, vals):
        ax2.text(v + 5, yi, f"{v:.1f} KiB ({100 * v / total_kb:.1f}%)", va="center", fontsize=8, color="#1E293B", fontweight="bold")
    ax2.set_yticks(y)
    ax2.set_yticklabels(cats, fontsize=8.5)
    ax2.invert_yaxis()
    ax2.set_xlim(0, 535)
    ax2.set_xlabel("Cumulative IPv4 Wire Volume across 5 Baseline Runs (KiB)")
    ax2.set_title("(b) Wire Byte Composition (baseline.pcap)")
    ax2.grid(axis="x")

    fig.suptitle("Tracker Rate-Limit Compliance & Protocol Wire Overhead", fontweight="bold", y=1.02)
    fig.tight_layout()
    save_fig(fig, "fig4_bandwidth_and_overhead")
    return fig


def fig5_rtt_distribution():
    groups = {
        "Baseline\n(All P2P)": [],
        "Loss 5%\n(All P2P)": [],
        "Churn\n(All P2P)": [],
        "Delay:\nFast↔Fast": [],
        "Delay:\nFast↔Slow": [],
        "Delay:\nSlow↔Slow": [],
    }
    for case, gname in [("baseline", "Baseline\n(All P2P)"), ("loss", "Loss 5%\n(All P2P)"), ("churn", "Churn\n(All P2P)")]:
        for r in read_csv_dict(ROOT / "measurements_linux" / case / "raw.csv"):
            rtts = json.loads(r["mean_rtt_per_peer"])
            groups[gname].extend(float(v) for v in rtts.values())

    for r in read_csv_dict(ROOT / "measurements_linux" / "delay" / "raw.csv"):
        me = str(r["port"])
        rtts = json.loads(r["mean_rtt_per_peer"])
        me_slow = me in ("17001", "17002")
        for peer_port, v in rtts.items():
            peer_slow = peer_port in ("17001", "17002")
            if not me_slow and not peer_slow:
                groups["Delay:\nFast↔Fast"].append(float(v))
            elif me_slow and peer_slow:
                groups["Delay:\nSlow↔Slow"].append(float(v))
            else:
                groups["Delay:\nFast↔Slow"].append(float(v))

    names = list(groups.keys())
    meds = [statistics.median(groups[k]) for k in names]
    mins = [min(groups[k]) for k in names]
    maxs = [max(groups[k]) for k in names]
    cols = [NAVY, AMBER, SLATE, TEAL, "#E67E22", CORAL]

    fig, ax = plt.subplots(figsize=(7.8, 3.9))
    x = np.arange(len(names))
    bars = ax.bar(x, meds, width=0.55, color=cols, zorder=3)
    yerr = [np.array(meds) - np.array(mins), np.array(maxs) - np.array(meds)]
    ax.errorbar(x, meds, yerr=yerr, fmt="none", ecolor="#1E293B", elinewidth=1.5, capsize=4, zorder=4)
    ax.set_yscale("log")
    ax.set_ylim(0.08, 450)
    for xi, m, mx in zip(x, meds, maxs):
        ax.text(xi, mx * 1.15, f"{m:.2f} ms", ha="center", va="bottom", fontsize=8.5, fontweight="bold", color="#1E293B")
    ax.set_xticks(x)
    ax.set_xticklabels(names, fontsize=8.5)
    ax.set_ylabel("Mean Peer RTT (ms, log scale)")
    ax.set_title("Measured Peer-to-Peer RTT by Scenario & Path Tier (Linux tc netem)")
    ax.grid(axis="y", which="both", zorder=0)
    fig.tight_layout()
    save_fig(fig, "fig5_rtt_distribution")
    return fig


def main():
    setup_style()
    fig1_scenario_completion()
    fig2_loss_sweep()
    fig3_delay_peer_share()
    fig4_bandwidth_and_overhead()
    fig5_rtt_distribution()
    plt.close("all")
    for p in sorted(PLOTS_DIR.glob("*.png")):
        print("Generated:", p.name, p.stat().st_size, "bytes")


if __name__ == "__main__":
    main()

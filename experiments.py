import argparse
import csv
import json
import multiprocessing as mp
import os
import shutil
import signal
import statistics
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
from phase2 import bind, launch, tile

SCENARIOS = ["baseline", "loss", "delay", "churn"]
CAPTURE_FILTER = "udp and udp[8:2] == 0xca51"


def start_capture(path):
    if os.name == "nt":
        tool = shutil.which("dumpcap") or str(Path(os.environ.get("ProgramFiles", r"C:\Program Files"))/"Wireshark"/"dumpcap.exe")
        cmd = [tool, "-i", r"\Device\NPF_Loopback", "-f", CAPTURE_FILTER, "-P", "-q", "-w", str(path)]
        flags = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        tool = shutil.which("tcpdump")
        cmd = [tool, "-U", "-q", "-i", "lo", "-w", str(path), CAPTURE_FILTER]
        flags = 0
    if not tool or not Path(tool).exists():
        raise RuntimeError("--pcap needs Wireshark dumpcap (Npcap) on Windows or tcpdump on Linux")
    proc = subprocess.Popen(cmd, creationflags=flags, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    time.sleep(1.0)
    if proc.poll() is not None:
        raise RuntimeError("capture failed: " + proc.stderr.read().decode(errors="replace"))
    return proc


def stop_capture(proc):
    time.sleep(0.5)
    proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGINT)
    try:
        proc.wait(10)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def trace(folder):
    # DLT_USER0 records the exact CASP bytes handed to UDP.
    events = []
    for log in folder.glob("*.log"):
        for line in log.read_text().splitlines():
            ns, event, _, _, raw = line.split()
            if event == "TX":
                events.append((int(ns), bytes.fromhex(raw)))
    with (folder/"application.pcap").open("wb") as out:
        out.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 147))
        for ns, raw in sorted(events):
            out.write(struct.pack("<IIII", ns//10**9, ns//1000%10**6, len(raw), len(raw))+raw)


def trial(folder, case, seed, native, pcap=False, loss_rate=0.05, allow_high_loss=False, timeout=13.0):
    folder.mkdir(parents=True)
    cap = start_capture(folder/"network.pcap") if pcap else None
    socks = [bind(port=17000+i if native else 0) for i in range(5)]
    ports = [s.getsockname()[1] for s in socks]
    for sock in socks: sock.close()
    ctx = mp.get_context("spawn")
    stop, ready = ctx.Event(), ctx.Event()
    jobs = []
    killed = False
    try:
        for i, sock in enumerate(socks):
            job = ctx.Process(target=launch, args=(ports[i], ("127.0.0.1", ports[0]), i, folder,
                              "native" if native else case, seed, stop, ready, loss_rate, max(15.0, timeout + 2.0)))
            jobs.append(job)
            job.start()
            if i == 0 and not ready.wait(5):
                raise RuntimeError("tracker startup")
        deadline = time.monotonic()+timeout
        while time.monotonic() < deadline:
            if case == "churn" and not killed and (folder/"2.half").exists():
                jobs[2].kill()
                jobs[2].join()
                killed = True
            if all((folder/f"{i}.done").exists() for i in range(1,5) if i != 2 or not killed):
                break
            time.sleep(.005)
    finally:
        stop.set()
        for job in jobs:
            job.join(2)
            if job.is_alive():
                job.kill()
                job.join()
        for sock in socks:
            sock.close()
        if cap:
            stop_capture(cap)
    trace(folder)
    server = json.loads((folder/"0.json").read_text())
    stats = [json.loads((folder/f"{i}.json").read_text()) for i in range(1,5) if i != 2 or not killed]
    total = fast = 0
    expected = bytes(tile(1, (r//4)*16+c//4)[4*(r%4)+c%4] for r in range(64) for c in range(64))
    for s in stats:
        src = s["sources"]
        n = s["chunks"]-src.get(str(ports[0]), 0)
        total += n
        fast += sum(src.get(str(p),0) for p in ports[3:])
        s["p2p_transfer_ratio"] = round(n/max(1,s["chunks"]), 5)
        s["signaling_overhead"] = round(s["signaling_bytes"]/max(1,s["chunks"]*16), 5)
        s["valid"] = s["accepted"] and (folder/f"{s['label']}.bin").read_bytes() == expected
        for k in ("sources","mean_rtt_per_peer"):
            s[k] = json.dumps(s[k])
    ms = max(s["completion_time_ms"] or 0 for s in stats)
    ratio = fast/max(1,total)
    passed = all(s["valid"] for s in stats) and server["peak_bps"] <= 50000
    dup_ok = True if allow_high_loss else max(s["duplicate_chunk_count"] for s in stats) <= 5
    passed &= {"baseline": ms < 5000, "delay": ratio > .75,
               "loss": dup_ok, "churn": killed}[case]
    print(folder, ms, server["peak_bps"], round(ratio,3), passed, flush=True)
    return [dict(case=case, run=seed, passed=passed, server_peak=server["peak_bps"],
                 fast_share=ratio, **s) for s in stats]


def save(path, rows):
    with path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=rows[0])
        writer.writeheader()
        writer.writerows(rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--case", choices=SCENARIOS, nargs="+", default=SCENARIOS)
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--out", type=Path, default=Path("results"))
    ap.add_argument("--native", action="store_true")
    ap.add_argument("--pcap", action="store_true", help="also save a real loopback capture per trial as network.pcap")
    ap.add_argument("--seed-start", type=int, default=1, help="starting trial seed (default 1)")
    ap.add_argument("--loss-rate", type=float, default=0.05, help="user-space loss probability on Windows (default 0.05)")
    ap.add_argument("--allow-high-loss", action="store_true", help="do not fail trial on duplicate count > 5 during stress sweeps")
    ap.add_argument("--timeout", type=float, default=13.0, help="per-trial deadline in seconds (default 13)")
    args = ap.parse_args()
    rows = []
    for run in range(args.seed_start, args.seed_start + args.runs):
        for case in args.case:
            folder = args.out/f"{case}-{run}"
            rows.extend(trial(folder, case, run, args.native, args.pcap, args.loss_rate, args.allow_high_loss, args.timeout))
            save(args.out/"raw.csv", rows)
    sys.exit(int(not all(r["passed"] for r in rows)))



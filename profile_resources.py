"""Measure per-process CPU% and peak RSS memory across all four scenarios using psutil."""
import csv
import multiprocessing as mp
import shutil
import statistics
import sys
import tempfile
import time
from pathlib import Path

import psutil

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "src"))
from phase2 import bind, launch

SCENARIOS = ["baseline", "loss", "delay", "churn"]


def profile_scenario(case, seed=1):
    folder = Path(tempfile.mkdtemp(prefix=f"prof_{case}_"))
    try:
        socks = [bind(port=0) for _ in range(5)]
        ports = [s.getsockname()[1] for s in socks]
        for s in socks:
            s.close()

        ctx = mp.get_context("spawn")
        stop, ready = ctx.Event(), ctx.Event()
        jobs = []
        pprocs = {}
        cpu_samples = {i: [] for i in range(5)}
        rss_peak = {i: 0 for i in range(5)}
        killed = False
        t0 = time.perf_counter()

        try:
            for i in range(5):
                job = ctx.Process(
                    target=launch,
                    args=(ports[i], ("127.0.0.1", ports[0]), i, folder, case, seed, stop, ready),
                )
                jobs.append(job)
                job.start()
                p = psutil.Process(job.pid)
                p.cpu_percent(interval=None)
                pprocs[i] = p
                if i == 0 and not ready.wait(5):
                    raise RuntimeError("tracker startup timeout")

            deadline = time.monotonic() + 13
            while time.monotonic() < deadline:
                for i, job in enumerate(jobs):
                    if not job.is_alive():
                        continue
                    try:
                        p = pprocs[i]
                        cpu_samples[i].append(p.cpu_percent(interval=None))
                        rss_peak[i] = max(rss_peak[i], p.memory_info().rss)
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                if case == "churn" and not killed and (folder / "2.half").exists():
                    jobs[2].kill()
                    jobs[2].join()
                    killed = True
                if all((folder / f"{i}.done").exists() for i in range(1, 5) if i != 2 or not killed):
                    break
                time.sleep(0.04)
        finally:
            stop.set()
            for job in jobs:
                job.join(2)
                if job.is_alive():
                    job.kill()
                    job.join()

        elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
        total_rss_mib = round(sum(rss_peak.values()) / (1024 * 1024), 2)
        rows = []
        for i in range(5):
            role = "tracker (0)" if i == 0 else f"client ({i})"
            avg_cpu = round(statistics.mean(cpu_samples[i]), 2) if cpu_samples[i] else 0.0
            peak_mib = round(rss_peak[i] / (1024 * 1024), 2)
            rows.append({
                "scenario": case,
                "role": role,
                "avg_cpu_pct": avg_cpu,
                "peak_rss_mib": peak_mib,
                "total_session_rss_mib": total_rss_mib,
                "completion_ms": elapsed_ms,
            })
        return rows
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def main():
    out_csv = ROOT / "measurements" / "resource_profile.csv"
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    all_rows = []
    for case in SCENARIOS:
        rows = profile_scenario(case, seed=1)
        all_rows.extend(rows)
        client_cpus = [r["avg_cpu_pct"] for r in rows if r["role"].startswith("client")]
        print(
            f"{case}: elapsed={rows[0]['completion_ms']}ms "
            f"tracker_cpu={rows[0]['avg_cpu_pct']}% "
            f"mean_client_cpu={round(statistics.mean(client_cpus), 2)}% "
            f"total_rss={rows[0]['total_session_rss_mib']}MiB"
        )
    with out_csv.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
        writer.writeheader()
        writer.writerows(all_rows)
    print(f"Saved {out_csv}")


if __name__ == "__main__":
    main()

#!/usr/bin/env bash
# Run a single controlled experiment in an isolated Linux network namespace
# and store raw outputs (capture.pcap, raw.csv, logs, qdisc.tc) in a directory
# labeled with timestamp and seed (Appendix B).
set -euo pipefail
cd "$(dirname "$0")"

if [[ ${1:-} != --isolated ]]; then
    exec unshare --net bash "$0" --isolated "${1:-baseline}" "${2:-1}"
fi

scenario="${2:-baseline}"
seed="${3:-1}"
ip link set lo up

stamp="$(date +%Y%m%d-%H%M%S)"
outdir="runs/${scenario}-${stamp}-seed${seed}"
mkdir -p "$outdir"

case "$scenario" in
    baseline|churn) ;;
    loss)
        tc qdisc add dev lo root netem loss 5% ;;
    delay)
        tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        tc qdisc add dev lo parent 1:3 handle 30: netem delay 100ms 20ms
        for port in 17001 17002; do
            tc filter add dev lo parent 1: protocol ip prio 1 flower ip_proto udp src_port "$port" flowid 1:3
        done ;;
    *)
        echo "Usage: $0 [baseline|loss|delay|churn] [seed]" >&2
        exit 2 ;;
esac

tcpdump -U -i lo -w "$outdir/capture.pcap" 'udp portrange 17000-17004' &
capture=$!
trap 'kill -INT "$capture" 2>/dev/null || true' EXIT
sleep 1
kill -0 "$capture"

status=0
PYTHONDONTWRITEBYTECODE=1 python3 -B experiments.py --native --case "$scenario" --runs 1 --seed-start "$seed" --out "$outdir" || status=$?

sleep 1
kill -INT "$capture"
wait "$capture" || true
trap - EXIT

if [[ $scenario == loss || $scenario == delay ]]; then
    tc -s qdisc show dev lo > "$outdir/qdisc.tc"
    tc qdisc del dev lo root
fi

exit "$status"

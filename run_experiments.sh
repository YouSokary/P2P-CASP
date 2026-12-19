#!/usr/bin/env bash
# Run in an isolated Linux network namespace so host qdiscs stay untouched.
set -euo pipefail
cd "$(dirname "$0")"
if [[ ${1:-} != --isolated ]]; then
    exec unshare --net bash "$0" --isolated
fi
ip link set lo up
out="linux-$(date +%Y%m%d-%H%M%S)"
mkdir "$out"
failed=0
for scenario in baseline loss delay churn; do
    case "$scenario" in
        loss) tc qdisc add dev lo root netem loss 5% ;;
        delay)
            tc qdisc add dev lo root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
            tc qdisc add dev lo parent 1:3 handle 30: netem delay 100ms 20ms
            for port in 17001 17002; do
                tc filter add dev lo parent 1: protocol ip prio 1 flower ip_proto udp src_port "$port" flowid 1:3
            done ;;
    esac
    tcpdump -U -i lo -w "$out/$scenario.pcap" 'udp portrange 17000-17004' &
    capture=$!
    trap 'kill -INT "$capture" 2>/dev/null || true' EXIT
    sleep 1
    kill -0 "$capture"
    python3 experiments.py --native --case "$scenario" --out "$out/$scenario" || failed=1
    sleep 1
    kill -INT "$capture"
    wait "$capture"
    trap - EXIT
    if [[ $scenario == loss || $scenario == delay ]]; then
        tc -s qdisc show dev lo > "$out/$scenario.tc"
        tc qdisc del dev lo root
    fi
done
python3 report.py "$out"
exit "$failed"

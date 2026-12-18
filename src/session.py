"""Run one CASP/1 participant on a LAN, using the Phase 2 event loop."""
import argparse
import socket
import threading
from pathlib import Path

from phase2 import Node, bind

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("label", type=int, choices=range(5), help="0 tracker, 1-4 clients")
    ap.add_argument("--tracker", default="127.0.0.1")
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=17000)
    ap.add_argument("--map-id", type=int, default=1)
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--out", type=Path, default=Path("session"))
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    if any(args.out.glob(f"{args.label}.*")):
        ap.error("Use a new output directory for each session")
    if not 0 <= args.map_id < 2**32 or not 1 <= args.port <= 65535:
        ap.error("invalid map ID or port")
    tracker = socket.gethostbyname(args.tracker), args.port
    sock = bind(args.bind, 0 if args.label else args.port)
    node = Node(sock, tracker, args.label, args.out, "baseline", 1, args.map_id)
    print("Listening on", sock.getsockname(), "until session timeout or Ctrl+C")
    try:
        node.run(threading.Event(), threading.Event(), args.duration)
    except KeyboardInterrupt:
        pass
    print(node.out.with_suffix(".json").read_text())
    if not (node.accepted if args.label else len(node.confirmed) >= 4):
        raise SystemExit(1)

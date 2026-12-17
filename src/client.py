import argparse
import logging
import socket
import struct
import time
from protocol import encode, decode, INIT, INIT_ACK, DATA, ACK, NAMES, MAX_PAYLOAD

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

def exchange(sock, typ, seq, peer, body, expected):
    packet = encode(typ, seq, peer, body)
    for attempt in range(1, 4):
        logging.info("TX %s seq=%d bytes=%d attempt=%d", NAMES[typ], seq, len(body), attempt)
        sock.send(packet)
        deadline = time.monotonic() + 2
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                kind, number, sender, reply = decode(sock.recv(65535))
            except socket.timeout:
                break
            except ValueError as exc:
                logging.warning("Dropped response: %s", exc)
                continue
            if (kind, number, sender) != (expected, seq, 0):
                continue
            if kind == ACK:
                if reply != struct.pack("!H", seq):
                    continue
            else:
                if len(reply) < 4:
                    continue
                assigned, count = struct.unpack_from("!HH", reply)
                if not assigned or len(reply) != 4 + count * 8:
                    continue
            logging.info("RX %s seq=%d bytes=%d", NAMES[kind], seq, len(reply))
            return reply
    raise TimeoutError(f"No valid {NAMES[expected]} after 3 attempts")


def register(sock, map_id):
    body = struct.pack("!II", sock.getsockname()[1], map_id)
    reply = exchange(sock, INIT, 1, 0, body, INIT_ACK)
    peer, count = struct.unpack_from("!HH", reply)
    endpoints = [(pid, socket.inet_ntoa(ip), port)
                 for pid, ip, port in struct.iter_unpack("!H4sH", reply[4:])]
    logging.info("assigned_peer_id=%d known_peers=%d endpoints=%s", peer, count, endpoints)
    return peer, endpoints


def main():
    ap = argparse.ArgumentParser(description="CASP/1 Phase 1 UDP client")
    ap.add_argument("--server", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=12000)
    ap.add_argument("--listen-port", type=int, default=0)
    ap.add_argument("--map-id", type=int, default=1)
    ap.add_argument("--message", default="hello CASP/1")
    args = ap.parse_args()
    server = (args.server, args.port)

    data = args.message.encode("utf-8")
    if len(data) > MAX_PAYLOAD:
        ap.error(f"message exceeds {MAX_PAYLOAD} UTF-8 bytes")
    if not 0 <= args.map_id <= 0xffffffff:
        ap.error("map ID must be an unsigned 32-bit integer")
    if not 1 <= args.port <= 65535 or not 0 <= args.listen_port <= 65535:
        ap.error("invalid UDP port")
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.bind(("0.0.0.0", args.listen_port))
            sock.connect(server)
            peer, _ = register(sock, args.map_id)
            start = time.perf_counter()
            exchange(sock, DATA, 2, peer, data, ACK)
            elapsed = (time.perf_counter() - start) * 1000
            print(f"SUCCESS peer_id={peer} ack_seq=2 elapsed_ms={elapsed:.3f}")
    except OSError as exc:
        ap.exit(1, f"UDP exchange failed: {exc}\n")


if __name__ == "__main__":
    main()

import argparse
import logging
import socket
import struct

from protocol import encode, decode, INIT, INIT_ACK, DATA, ACK, NAMES, MAX_PAYLOAD

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

def main():
    ap = argparse.ArgumentParser(description="CASP/1 Phase 1 UDP server")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=12000)
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((args.host, args.port))
    print(sock.getsockname()[1], flush=True)  # readiness signal for run_baseline.py
    peers = {}
    next_peer_id = 1
    logging.info("CASP/1 server listening on %s:%d", args.host, sock.getsockname()[1])

    while True:
        try:
            raw, addr = sock.recvfrom(65535)
        except ConnectionResetError:
            continue
        try:
            typ, seq, claimed_id, payload = decode(raw)
        except ValueError as exc:
            logging.warning("DROP from %s: %s", addr, exc)
            continue
        logging.info("RX type=%s seq=%d peer=%d bytes=%d from=%s",
                     NAMES.get(typ, str(typ)), seq, claimed_id, len(payload), addr)

        if typ == INIT:
            if claimed_id != 0 or len(payload) != 8:
                logging.warning("invalid INIT payload from %s", addr)
                continue
            listen_port, map_id = struct.unpack("!II", payload)
            if not 1 <= listen_port <= 65535:
                logging.warning("Invalid listening port from %s", addr)
                continue
            if addr in peers:
                peer_id = peers[addr][0]
            else:
                if next_peer_id > 65535:
                    logging.warning("Peer ID space exhausted")
                    continue
                peer_id = next_peer_id
                next_peer_id += 1
            peers[addr] = (peer_id, listen_port, map_id)
            entries = []
            for endpoint, (other_id, port, other_map) in peers.items():
                if endpoint != addr and other_map == map_id:
                    entries.append(struct.pack("!H4sH", other_id,
                                               socket.inet_aton(endpoint[0]), port))
                    if len(entries) == (MAX_PAYLOAD - 4) // 8:
                        break
            reply = struct.pack("!HH", peer_id, len(entries)) + b"".join(entries)
            sock.sendto(encode(INIT_ACK, seq, 0, reply), addr)
            logging.info("TX INIT_ACK seq=%d assigned_peer=%d known=%d map=%d to=%s",
                         seq, peer_id, len(entries), map_id, addr)

        elif typ == DATA:
            if addr not in peers or peers[addr][0] != claimed_id:
                logging.warning("Unregistered DATA from %s", addr)
                continue
            try:
                payload.decode("utf-8")
            except UnicodeDecodeError:
                logging.warning("Invalid UTF-8 DATA from %s", addr)
                continue
            sock.sendto(encode(ACK, seq, 0, struct.pack("!H", seq)), addr)
            logging.info("TX ACK seq=%d to=%s", seq, addr)
        else:
            logging.info("message type %s is reserved for later phases",
                         NAMES.get(typ, typ))

if __name__ == "__main__":
    main()
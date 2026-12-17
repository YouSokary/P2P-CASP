"""Local Phase 1 integration test. Run with python run_baseline.py."""
import socket
import subprocess
import sys
from contextlib import ExitStack
from pathlib import Path

SRC = Path(__file__).resolve().parent / "src"
sys.path.insert(0, str(SRC))
from client import exchange, register
from protocol import ACK, DATA, MAX_PAYLOAD, encode


def main():
    server = subprocess.Popen([sys.executable, str(SRC / "server.py"), "--port", "0"],
                              stdout=subprocess.PIPE, text=True)
    try:
        port = int(server.stdout.readline())
        with ExitStack() as stack:
            peers = []
            clients = []
            for index in range(4):
                sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                sock.connect(("127.0.0.1", port))
                pid, known = register(sock, 1)
                if known != peers or pid in [p[0] for p in peers]:
                    raise RuntimeError("Incorrect peer list or duplicate ID")
                peers.append((pid, *sock.getsockname()))
                clients.append((sock, pid))

            for (sock, pid), body in zip(clients, [b"", b"hello", "مرحبا".encode(), b"x"*MAX_PAYLOAD]):
                exchange(sock, DATA, 2, pid, body, ACK)

            sock, pid = clients[0]
            sock.send(b"short")
            sock.send(encode(DATA, 3, pid, b"x") + b"x"*3000)
            sock.send(encode(DATA, 3, clients[1][1], b"wrong peer"))
            sock.settimeout(0.2)
            try:
                sock.recv(65535)
            except socket.timeout:
                pass
            else:
                raise RuntimeError("Server accepted invalid packet")
            if register(sock, 1) != (pid, peers[1:]):
                raise RuntimeError("Repeated INIT changed registration")
            if register(sock, 2) != (pid, []):
                raise RuntimeError("Map isolation failed")
            exchange(sock, DATA, 4, pid, b"still running", ACK)
            subprocess.run([sys.executable, str(SRC / "client.py"), "--port", str(port)],
                           check=True, timeout=15)
        print("PASS: four live UDP peers, registration, DATA/ACK, invalid packets and CLI")
    finally:
        server.terminate()
        server.wait(timeout=5)
        server.stdout.close()


if __name__ == "__main__":
    main()

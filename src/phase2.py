"""CASP/1 tracker and peer event loops for one map session."""
import hashlib
import heapq
import json
import random
import select
import socket
import struct
import time
from collections import deque, defaultdict
from pathlib import Path

from protocol import (encode, decode, INIT, INIT_ACK, PEER_HEARTBEAT, HEARTBEAT_ACK,
                      CHUNK_BITMAP, CHUNK_REQ, CHUNK_DATA, MAP_COMPLETE, ACK, NAMES)

clock = time.perf_counter  # sub-microsecond on Windows; monotonic is 15.6 ms there
pack = struct.pack
unpack = struct.unpack
sha = lambda b: hashlib.sha256(b).digest()
N = 256
SERVER_BUDGET = 6150  # bytes per sliding 1 s window incl. 28 B IPv4+UDP = 49.2 kbps, one-packet margin under 50 kbps


def tile(seed, i):
    return sha(pack("!IH", seed, i))[:16]


def bind(host="127.0.0.1", port=0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.setblocking(False)
    return sock


class Node:
    def __init__(self, sock, tracker, label, folder, scenario, seed, map_id=1, loss_rate=0.05):
        self.sock, self.tracker, self.label = sock, tracker, label
        self.out = Path(folder) / str(label)
        self.log = self.out.with_suffix(".log").open("w", buffering=65536)
        self.scenario, self.rng = scenario, random.Random(seed*10 + label)
        self.loss_rate = loss_rate
        self.map_id = map_id
        self.hashes = [sha(tile(map_id, i)) for i in range(N)]
        self.root = sha(b"".join(self.hashes))
        self.pid = self.seq = 0
        self.links = {}
        self.seen = {}
        self.rtt, self.loss = {}, defaultdict(float)
        self.samples = defaultdict(list)
        self.probes = {}
        self.queue = []
        self.history = deque()
        self.used = self.peak = self.signal = 0
        self.next_ping = self.next_update = self.next_init = 0
        self.next_seed = self.index = 0
        self.ids = {}
        self.confirmed = set()
        self.chunks, self.pending, self.maps = {}, {}, {}
        self.avoid = {}
        self.sources = defaultdict(int)
        self.dups = self.timeouts = self.bits = 0
        self.finished = self.accepted = None

    def record(self, event, addr, packet):
        self.log.write(f"{time.time_ns()} {event} {addr[0]} {addr[1]} {packet.hex()}\n")

    def send(self, addr, kind, body):
        self.seq += 1
        packet = encode(kind, self.seq, self.pid, body)
        if self.scenario == "loss" and self.rng.random() < self.loss_rate:
            self.record("DROP", addr, packet)
            return
        delay = self.rng.uniform(.08, .12) if self.scenario == "delay" and self.label in (1, 2) else 0
        heapq.heappush(self.queue, (clock()+delay, self.seq, addr, packet))

    def flush(self):
        while self.queue and self.queue[0][0] <= clock():
            _, _, addr, packet = self.queue[0]
            size = len(packet)+28
            if not self.label:
                while self.history and clock()-self.history[0][0] >= 1:
                    self.used -= self.history.popleft()[1]
                if self.used + size > SERVER_BUDGET:
                    return
            heapq.heappop(self.queue)
            try:
                self.sock.sendto(packet, addr)
            except (BlockingIOError, ConnectionResetError):
                continue
            if not self.label:
                self.history.append((clock(), size))
                self.used += size
                self.peak = max(self.peak, self.used)
            if packet[3] in (PEER_HEARTBEAT, HEARTBEAT_ACK, CHUNK_BITMAP):
                self.signal += len(packet)
            self.record("TX", addr, packet)

    def ping(self, now):
        for token, (addr, sent) in list(self.probes.items()):
            if now-sent >= .5:
                self.loss[addr] = .8*self.loss[addr]+.2
                del self.probes[token]
        if now >= self.next_ping:
            self.next_ping = now + (.25 if self.label else .8)
            for addr in self.links:
                token = pack("!Q", time.monotonic_ns()+self.seq)
                self.probes[token] = addr, now
                self.send(addr, PEER_HEARTBEAT, token)

    def receive(self, addr, raw, now):
        kind, _, pid, body = decode(raw)
        if not self.label and kind == INIT and pid == 0:
            port, mid = unpack("!II", body)
            if mid != self.map_id or port != addr[1] or not port:
                return
            if addr not in self.links and len(self.links) >= 4:
                return
            if addr not in self.ids:
                if len(self.ids) >= 65535:
                    return
                self.ids[addr] = len(self.ids)+1
            self.links[addr] = self.ids[addr]
            self.seen[addr] = now
            self.roster(addr)
            return
        if self.label and addr == self.tracker and pid == 0:
            if kind == INIT_ACK:
                me, count = unpack("!HH", body[:4])
                if not me or count > 3 or len(body) != 4+8*count:
                    return
                self.pid = me
                for k, ip, port in struct.iter_unpack("!H4sH", body[4:]):
                    if k and k != me and port:
                        endpoint = (socket.inet_ntoa(ip), port)
                        self.links[endpoint] = k
                        self.seen.setdefault(endpoint, now)
            elif kind == ACK and self.finished and body == self.root:
                self.accepted = True
            elif kind == CHUNK_DATA and self.pid:
                self.store(addr, body, now)
            elif kind == PEER_HEARTBEAT and len(body) == 8:
                self.send(addr, HEARTBEAT_ACK, body)
            return
        if not self.label and addr not in self.links and self.ids.get(addr) == pid:
            self.links[addr] = pid
        if self.links.get(addr) != pid:
            return
        self.seen[addr] = now
        if kind == PEER_HEARTBEAT and len(body) == 8:
            self.send(addr, HEARTBEAT_ACK, body)
        elif kind == HEARTBEAT_ACK and body in self.probes and self.probes[body][0] == addr:
            sample = now-self.probes.pop(body)[1]
            self.samples[addr].append(sample)
            self.rtt[addr] = .8*self.rtt.get(addr, sample)+.2*sample
            self.loss[addr] *= .8
        elif kind == CHUNK_BITMAP and len(body) == 34:
            gen = unpack("!H", body[:2])[0]
            if addr not in self.maps or 0 < (gen-self.maps[addr][0]) % 65536 < 32768:
                self.maps[addr] = gen, int.from_bytes(body[2:], "little")
        elif not self.label and kind == MAP_COMPLETE and body == self.root:
            self.confirmed.add(pid)
            self.send(addr, ACK, body)
        elif self.label and kind == CHUNK_REQ and len(body) == 34:
            i = unpack("!H", body[:2])[0]
            if i in self.chunks and self.hashes[i] == body[2:]:
                self.send(addr, CHUNK_DATA, body+self.chunks[i])
        elif self.label and kind == CHUNK_DATA:
            self.store(addr, body, now)

    def roster(self, addr):
        entries = [pack("!H4sH", pid, socket.inet_aton(ip), port)
                   for (ip, port), pid in self.links.items() if (ip, port) != addr]
        self.send(addr, INIT_ACK, pack("!HH", self.links[addr], len(entries))+b"".join(entries))

    def score(self, addr):
        return self.rtt.get(addr, .25)*(1+4*self.loss[addr])

    def server(self, now):
        if now >= self.next_update:
            self.next_update = now+.8
            for addr in self.links:
                self.roster(addr)
        if not self.next_seed and len(self.links) == 4:
            self.next_seed = now+.23
            self.next_ping = 0
        if not self.next_seed or now < self.next_seed or not self.links or self.queue:
            return
        if self.index < N:
            i = self.index
            self.index += 1
        else:
            union = 0
            for _, bits in self.maps.values():
                union |= bits
            missing = [i for i in range(N) if not union >> i & 1 and now >= self.avoid.get(i, 0)]
            if not missing:
                self.next_seed = now+.08
                return
            i = missing[0]
        self.avoid[i] = now+.55
        # Balance bootstrap traffic across the responsive tier.
        best = min(map(self.score, self.links))
        pool = [a for a in self.links if self.score(a) <= best+.025]
        dest = pool[i % len(pool)]
        self.send(dest, CHUNK_DATA, pack("!H", i)+self.hashes[i]+tile(self.map_id, i))
        self.next_seed = max(now, self.next_seed+.011)

    def store(self, addr, body, now):
        if len(body) != 50:
            return
        i = unpack("!H", body[:2])[0]
        if i >= N or body[2:34] != self.hashes[i] or sha(body[34:]) != self.hashes[i]:
            return
        if i in self.chunks:
            self.dups += 1
            return
        self.pending.pop(i, None)
        self.chunks[i] = body[34:]
        self.bits |= 1 << i
        self.sources[addr[1]] += 1
        if len(self.chunks) == 128:
            self.out.with_suffix(".half").touch()
        if len(self.chunks) == N:
            manifest = sha(b"".join(sha(self.chunks[j]) for j in range(N)))
            if manifest != self.root:
                raise RuntimeError("manifest mismatch")
            self.finished = now
            self.next_init = 0
            grid = b"".join(self.chunks[16*(r//4)+c][4*(r%4):4*(r%4)+4]
                            for r in range(64) for c in range(16))
            self.out.with_suffix(".bin").write_bytes(grid)

    def client(self, now):
        if not self.pid:
            if now >= self.next_init:
                self.send(self.tracker, INIT, pack("!II", self.sock.getsockname()[1], self.map_id))
                self.next_init = now+.3
            return
        if now >= self.next_update:
            self.next_update = now+.07
            body = pack("!H", len(self.chunks))+self.bits.to_bytes(32, "little")
            for a in [self.tracker, *self.links]:
                self.send(a, CHUNK_BITMAP, body)
        if self.finished:
            if not self.accepted and now >= self.next_init:
                self.send(self.tracker, MAP_COMPLETE, self.root)
                self.next_init = now+.35
            return
        for i, (a, deadline) in list(self.pending.items()):
            if now >= deadline or a not in self.links:
                del self.pending[i]
                self.timeouts += 1
                self.loss[a] = .8*self.loss[a]+.2
                self.avoid[i] = a
        available = 0
        for _, bits in self.maps.values():
            available |= bits
        todo = available & ~self.bits
        while todo and len(self.pending) < 32:
            bit = todo & -todo
            todo ^= bit
            i = bit.bit_length()-1
            if i in self.pending:
                continue
            choices = [a for a, (_, bits) in self.maps.items() if bits & bit]
            a = min(choices, key=lambda x: (x == self.avoid.get(i), self.score(x)))
            self.pending[i] = a, now+.5
            self.send(a, CHUNK_REQ, pack("!H", i)+self.hashes[i])

    def report(self):
        result = dict(label=self.label, port=self.sock.getsockname()[1], chunks=len(self.chunks),
                      completion_time_ms=round((self.finished-self.start)*1000, 2) if self.finished else None,
                      sources=dict(self.sources), duplicate_chunk_count=self.dups, timeouts=self.timeouts,
                      signaling_bytes=self.signal, peak_bps=self.peak*8, confirmed=sorted(self.confirmed),
                      accepted=bool(self.accepted), mean_rtt_per_peer={
                          a[1]: round(1000*sum(v)/len(v), 3) for a,v in self.samples.items()})
        self.out.with_suffix(".json").write_text(json.dumps(result))

    def run(self, stop, ready, duration=15):
        ready.set()
        self.start = clock()
        try:
            while not stop.is_set() and clock()-self.start < duration:
                now = clock()
                for a in list(self.links):
                    if now-self.seen[a] > .85:
                        del self.links[a]
                        self.maps.pop(a, None)
                self.ping(now)
                (self.client if self.label else self.server)(now)
                self.flush()
                if self.accepted and not self.out.with_suffix(".done").exists():
                    self.out.with_suffix(".done").touch()
                if select.select([self.sock], [], [], .003)[0]:
                    for _ in range(64):
                        try:
                            raw, addr = self.sock.recvfrom(65535)
                        except (BlockingIOError, ConnectionResetError):
                            break
                        self.record("RX", addr, raw)
                        try:
                            self.receive(addr, raw, clock())
                        except (ValueError, struct.error):
                            continue
        finally:
            self.report()
            self.log.close()
            self.sock.close()


def launch(sock, tracker, label, folder, scenario, seed, stop, ready, loss_rate=0.05, duration=15):
    Node(bind(port=sock), tracker, label, folder, scenario, seed, loss_rate=loss_rate).run(stop, ready, duration=duration)



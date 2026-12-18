import sys
import unittest
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent/"src"))
from phase2 import Node, bind, tile, pack, CHUNK_DATA, CHUNK_BITMAP, MAP_COMPLETE, encode


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        sock = bind()
        self.addCleanup(sock.close)
        self.addr = ("127.0.0.1", 39999)
        self.node = Node(sock, ("127.0.0.1", 40000), 1, folder.name, "baseline", 1)
        self.node.links[self.addr] = 2
        self.addCleanup(self.node.log.close)

    def deliver(self, kind, body):
        self.node.receive(self.addr, encode(kind, 1, 2, body), 1)

    def test_integrity_order_and_duplicates(self):
        for i in [255, 0, 255]:
            body = pack("!H", i)+self.node.hashes[i]
            self.deliver(CHUNK_DATA, body+bytes(16))
            self.deliver(CHUNK_DATA, body+tile(1, i))
        self.assertEqual(self.node.chunks, {i:tile(1,i) for i in (0,255)})
        self.assertEqual(self.node.dups, 1)

    def test_wrap_and_stale(self):
        for gen in (65535, 0, 65534):
            self.deliver(CHUNK_BITMAP, pack("!H", gen)+bytes(32))
        self.assertEqual(self.node.maps[self.addr][0], 0)

    def test_wrong_completion(self):
        self.node.label = 0
        self.deliver(MAP_COMPLETE, bytes(32))
        self.assertFalse(self.node.confirmed)
        self.deliver(MAP_COMPLETE, self.node.root)
        self.assertEqual(self.node.confirmed, {2})

    def test_retry_alternate(self):
        n = self.node
        n.pid = 1
        other = ("127.0.0.1", 39998)
        n.links[other] = 3
        n.maps = {a:(1,1) for a in n.links}
        n.rtt = {self.addr:.001, other:.1}
        n.client(1)
        self.assertEqual(n.pending[0], (self.addr, 1.5))
        n.client(1.5)
        self.assertEqual(n.pending[0], (other, 2.0))


if __name__ == "__main__":
    unittest.main()

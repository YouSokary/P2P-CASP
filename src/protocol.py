import struct

MAGIC = 0xCA51
VERSION = 1
HEADER = struct.Struct("!HBBHHH")
MAX_PAYLOAD = 1200

INIT = 1
INIT_ACK = 2
PEER_HEARTBEAT = 3
HEARTBEAT_ACK = 4
PEER_PING = PEER_HEARTBEAT
PING_ACK = HEARTBEAT_ACK  # backward-compatible aliases
CHUNK_BITMAP = 5
CHUNK_REQ = 6
CHUNK_DATA = 7
MAP_COMPLETE = 8
ERROR = 9
DATA = 10
ACK = 11

NAMES = {
    INIT: "INIT", INIT_ACK: "INIT_ACK", PEER_HEARTBEAT: "PEER_HEARTBEAT",
    HEARTBEAT_ACK: "HEARTBEAT_ACK", CHUNK_BITMAP: "CHUNK_BITMAP",
    CHUNK_REQ: "CHUNK_REQ", CHUNK_DATA: "CHUNK_DATA",
    MAP_COMPLETE: "MAP_COMPLETE", ERROR: "ERROR", DATA: "DATA", ACK: "ACK",
}

def encode(msg_type, seq, peer_id, payload=b""):
    if msg_type not in NAMES or not 0 <= peer_id <= 65535:
        raise ValueError("invalid message type or peer ID")
    if len(payload) > MAX_PAYLOAD:
        raise ValueError(f"payload exceeds {MAX_PAYLOAD} bytes")
    return HEADER.pack(MAGIC, VERSION, msg_type, seq & 0xffff,
                       peer_id, len(payload)) + payload

def decode(datagram):
    if len(datagram) < HEADER.size:
        raise ValueError("datagram shorter than CASP header")
    magic, version, msg_type, seq, peer_id, length = HEADER.unpack(
        datagram[:HEADER.size])
    if magic != MAGIC:
        raise ValueError("wrong protocol identifier")
    if version != VERSION:
        raise ValueError("unsupported protocol version")
    if msg_type not in NAMES:
        raise ValueError("unknown message type")
    payload = datagram[HEADER.size:]
    if length != len(payload):
        raise ValueError("payload length mismatch")
    if length > MAX_PAYLOAD:
        raise ValueError("payload too large")
    return msg_type, seq, peer_id, payload

"""Wire formats and counters shared by the standalone UDP test tools."""

import json
import os
import socket
import struct
from dataclasses import asdict

# The namespace must route test packets through TUN, not its own loopback.
TEST_TARGET = "192.0.2.1"  # TEST-NET-1, mapped to loopback by the test relay
ECHO_HEADER = struct.Struct("!4sIQI")  # magic, sequence, send time (ns), flow ID
ECHO_MAGIC = b"RTP1"
STUN_HEADER = struct.Struct("!HHI12s")
STUN_COOKIE = 0x2112A442
SO_RXQ_OVFL = getattr(socket, "SO_RXQ_OVFL", 40)  # Linux


def stun_request(token):
    return STUN_HEADER.pack(0x0001, 0, STUN_COOKIE, token)


def stun_reply_token(data):
    if len(data) < STUN_HEADER.size:
        return None
    kind, length, cookie, token = STUN_HEADER.unpack_from(data)
    if (kind != 0x0101 or cookie != STUN_COOKIE or length % 4
            or length != len(data) - STUN_HEADER.size):
        return None
    return token


def build_header(host, port):
    """Unfragmented SOCKS5 UDP header with an IPv4 destination."""
    return b"\x00\x00\x00\x01" + socket.inet_pton(socket.AF_INET, host) + struct.pack("!H", port)


def parse_socks5_addr(data, off):
    """Return (host, port, payload offset), or None for incomplete/bad data."""
    if off >= len(data):
        return None
    atyp = data[off]
    off += 1
    if atyp == 3:
        if off >= len(data):
            return None
        size = data[off]
        off += 1
    elif atyp in (1, 4):
        size = 4 if atyp == 1 else 16
    else:
        return None
    end = off + size
    if end + 2 > len(data):
        return None
    if atyp == 3:
        host = data[off:end].decode(errors="replace")
    else:
        host = socket.inet_ntop(socket.AF_INET if atyp == 1 else socket.AF_INET6, data[off:end])
    return host, struct.unpack_from("!H", data, end)[0], end + 2


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("control connection closed")
        buf += chunk
    return buf


def rxq_mark(ancdata, previous):
    """Latest cumulative kernel drop count on this socket."""
    for level, kind, data in ancdata:
        if level == socket.SOL_SOCKET and kind == SO_RXQ_OVFL:
            return struct.unpack_from("I", data)[0]
    return previous


def write_stats(path, stats):
    if path:
        tmp = path + ".tmp"
        with open(tmp, "w") as f:
            json.dump(asdict(stats), f)
        os.replace(tmp, path)

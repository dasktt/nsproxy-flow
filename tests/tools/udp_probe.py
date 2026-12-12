#!/usr/bin/env python3
"""Measure UDP delivery, ordering and round-trip time with echo or STUN requests."""

import argparse
import json
import os
import select
import socket
import sys
import time

if __package__:
    from . import udp_common as udp
else:
    import udp_common as udp


def socks5_udp_associate(host, port):
    """Return (tcp_socket, relay_udp_addr)."""
    tcp = socket.create_connection((host, port), timeout=5)
    tcp.sendall(b"\x05\x01\x00")
    reply = udp.recv_exact(tcp, 2)
    if reply != b"\x05\x00":
        raise RuntimeError(f"greeting failed: {reply!r}")
    tcp.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
    head = udp.recv_exact(tcp, 4)
    if head[0] != 5 or head[1] != 0:
        raise RuntimeError(f"associate failed: {head!r}")
    if head[3] == 3:
        rest = udp.recv_exact(tcp, 1)
        rest += udp.recv_exact(tcp, rest[0] + 2)
    elif head[3] in (1, 4):
        rest = udp.recv_exact(tcp, 6 if head[3] == 1 else 18)
    else:
        raise RuntimeError(f"unknown SOCKS5 address type: {head[3]}")
    addr, port, _ = udp.parse_socks5_addr(head + rest, 3)
    relay = (host if addr in ("0.0.0.0", "::") else addr, port)
    print(f"relay {relay[0]}:{relay[1]}", file=sys.stderr, flush=True)
    return tcp, relay


def pct(sorted_values, p):
    if not sorted_values:
        return 0.0
    idx = min(len(sorted_values) - 1, int(round((p / 100.0) * (len(sorted_values) - 1))))
    return sorted_values[idx]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--target", required=True, help="IPv4 address of the echo or STUN server")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--count", type=int, default=500)
    ap.add_argument("--pps", type=float, default=500.0)
    ap.add_argument("--size", type=int, default=1200)
    ap.add_argument("--burst", type=int, default=0,
                    help="send this many datagrams back-to-back")
    ap.add_argument("--burst-interval-ms", type=float, default=20.0)
    ap.add_argument("--timeout", type=float, default=3.0,
                    help="seconds to wait for echoes after sending")
    ap.add_argument("--socks5", default="", help="host:port of a SOCKS5 proxy")
    ap.add_argument("--mode", choices=["echo", "stun"], default="echo",
                    help="numbered echo payloads (default) or STUN Binding requests")
    ap.add_argument("--rcvbuf", type=int, default=4 * 1024 * 1024)
    ap.add_argument("--flow-id", type=int,
                    help="tag payloads (default: random 32-bit ID per run)")
    args = ap.parse_args()

    if args.count <= 0 or args.burst < 0:
        ap.error("--count must be positive and --burst non-negative")
    if args.flow_id is None:
        args.flow_id = int.from_bytes(os.urandom(4), "big")
    if not 0 <= args.flow_id <= 0xffffffff:
        ap.error("--flow-id must fit in an unsigned 32-bit integer")
    if args.size < udp.ECHO_HEADER.size:
        ap.error("--size is smaller than the test header")

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
    except OSError:
        pass

    tcp = None
    dest = (args.target, args.port)
    prefix = b""
    if args.socks5:
        host, port = args.socks5.rsplit(":", 1)
        tcp, dest = socks5_udp_associate(host, int(port))
        prefix = udp.build_header(args.target, args.port)
    sock.connect(dest)

    payload_tail = b"x" * (args.size - udp.ECHO_HEADER.size)
    next_send = time.monotonic()
    sent_at = {}
    send_errors = 0
    transactions = {}
    seen = set()
    dup = 0
    ooo = 0
    foreign = 0
    max_seq = 0
    rtts = []
    t_start = time.monotonic()
    sock.setblocking(False)

    def handle(data):
        """Parse one received datagram, update loss/order/RTT counters."""
        nonlocal dup, ooo, foreign, max_seq
        if prefix:
            if not data.startswith(b"\x00\x00\x00"):
                return
            parsed = udp.parse_socks5_addr(data, 3)
            if not parsed:
                return
            host, port, off = parsed
            if (host, port) != (args.target, args.port):
                return
            data = data[off:]
        if args.mode == "stun":
            seq = transactions.get(udp.stun_reply_token(data))
            if seq is None:
                return
        else:
            if not data.startswith(udp.ECHO_MAGIC) or len(data) != args.size:
                return
            _, seq, timestamp, flow_id = udp.ECHO_HEADER.unpack_from(data)
            if flow_id != args.flow_id:
                foreign += 1
                return
            if sent_at.get(seq) != timestamp or data[udp.ECHO_HEADER.size:] != payload_tail:
                return
        if seq in seen:
            dup += 1
            return
        rtts.append((time.monotonic_ns() - sent_at[seq]) / 1e6)
        seen.add(seq)
        if seq < max_seq:
            ooo += 1
        else:
            max_seq = seq

    def drain():
        """Consume everything already queued on the socket."""
        while True:
            try:
                data = sock.recv(65535)
            except OSError:
                break
            handle(data)

    def wait_until(deadline):
        """Wait for the next send slot, processing replies as they arrive."""
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return
            readable, _, _ = select.select([sock], [], [], remaining)
            if not readable:
                return
            drain()

    def emit(seq):
        nonlocal send_errors
        if args.mode == "stun":
            txid = os.urandom(12)
            pkt = udp.stun_request(txid)
            timestamp = time.monotonic_ns()
        else:
            timestamp = time.monotonic_ns()
            pkt = udp.ECHO_HEADER.pack(udp.ECHO_MAGIC, seq, timestamp, args.flow_id) + payload_tail
        try:
            sock.send(prefix + pkt)
        except OSError:
            send_errors += 1
        else:
            sent_at[seq] = timestamp
            if args.mode == "stun":
                transactions[txid] = seq
        # receive while sending, otherwise the RTT would include the time a
        # reply spent queued in the client's own socket buffer
        drain()

    if args.burst:
        interval = args.burst_interval_ms / 1000.0
        seq = 1
        while seq <= args.count:
            for _ in range(args.burst):
                if seq > args.count:
                    break
                emit(seq)
                seq += 1
            next_send += interval
            wait_until(next_send)
    else:
        interval = 1.0 / args.pps if args.pps > 0 else 0.0
        for seq in range(1, args.count + 1):
            emit(seq)
            next_send += interval
            wait_until(next_send)

    deadline = time.monotonic() + args.timeout
    while len(seen) < len(sent_at):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        readable, _, _ = select.select([sock], [], [], remaining)
        if not readable:
            break
        drain()
    drain()

    if tcp:
        tcp.close()

    rtts.sort()
    missing = [s for s in sent_at if s not in seen]
    result = {
        "sent": len(sent_at),
        "recv": len(seen),
        "lost": len(missing),
        "missing_count": len(missing),
        "missing_min": missing[0] if missing else None,
        "missing_max": missing[-1] if missing else None,
        "missing_head": missing[:20],
        "lost_pct": round(100.0 * len(missing) / len(sent_at), 3) if sent_at else None,
        "dup": dup,
        "ooo": ooo,
        "foreign": foreign,
        "send_errors": send_errors,
        "first_seq": min(seen) if seen else None,
        "last_seq": max(seen) if seen else None,
        "elapsed_s": round(time.monotonic() - t_start, 3),
        "rtt_ms": {
            "min": round(rtts[0], 3) if rtts else None,
            "avg": round(sum(rtts) / len(rtts), 3) if rtts else None,
            "p50": round(pct(rtts, 50), 3) if rtts else None,
            "p99": round(pct(rtts, 99), 3) if rtts else None,
            "max": round(rtts[-1], 3) if rtts else None,
        },
    }
    print("RESULT " + json.dumps(result), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())

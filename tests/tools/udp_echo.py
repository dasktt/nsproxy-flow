#!/usr/bin/env python3
"""Echo UDP datagrams and count duplicates, reordering and kernel drops."""

import argparse
import select
import signal
import socket
import time
from dataclasses import dataclass
from typing import Optional

if __package__:
    from . import udp_common as udp
else:
    import udp_common as udp


@dataclass
class Stats:
    rx_pkts: int = 0
    rx_bytes: int = 0
    tx_pkts: int = 0
    tx_bytes: int = 0
    ooo: int = 0
    dup: int = 0
    bad: int = 0
    first_seq: Optional[int] = None
    last_seq: Optional[int] = None
    kdrop: int = 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--stats-file", default="")
    ap.add_argument("--idle-timeout", type=float, default=30.0)
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    except OSError:
        pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, udp.SO_RXQ_OVFL, 1)
    except OSError:
        pass
    sock.bind((args.bind, args.port))

    stats = Stats()
    seen = set()
    max_seq = {}
    stop = False

    def on_signal(signum, frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    print(f"echo bound on {args.bind}:{sock.getsockname()[1]}", flush=True)

    last_activity = time.monotonic()
    last_stats = 0.0
    while not stop:
        now = time.monotonic()
        if now - last_activity > args.idle_timeout:
            break
        readable, _, _ = select.select([sock], [], [], 0.2)
        if not readable:
            if now - last_stats > 0.5:
                udp.write_stats(args.stats_file, stats)
                last_stats = now
            continue

        data, ancdata, _, addr = sock.recvmsg(65535, socket.CMSG_SPACE(4))
        last_activity = time.monotonic()
        stats.rx_pkts += 1
        stats.rx_bytes += len(data)

        stats.kdrop = udp.rxq_mark(ancdata, stats.kdrop)

        if len(data) >= udp.ECHO_HEADER.size and data.startswith(udp.ECHO_MAGIC):
            _, seq, _, flow_id = udp.ECHO_HEADER.unpack_from(data)
            if stats.first_seq is None:
                stats.first_seq = seq
            stats.last_seq = seq
            if (flow_id, seq) in seen:
                stats.dup += 1
            else:
                seen.add((flow_id, seq))
                if seq < max_seq.get(flow_id, -1):
                    stats.ooo += 1
                else:
                    max_seq[flow_id] = seq
        else:
            stats.bad += 1

        sock.sendto(data, addr)
        stats.tx_pkts += 1
        stats.tx_bytes += len(data)

        if time.monotonic() - last_stats > 0.5:
            udp.write_stats(args.stats_file, stats)
            last_stats = time.monotonic()

    udp.write_stats(args.stats_file, stats)
    sock.close()


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""SOCKS5 UDP test relay with controllable delays, drops and restarts."""

import argparse
import select
import signal
import socket
import struct
import time
from dataclasses import dataclass

if __package__:
    from . import udp_common as udp
else:
    import udp_common as udp

STATS_INTERVAL = 0.5


@dataclass
class Stats:
    assoc: int = 0
    rx_pkts: int = 0
    rx_bytes: int = 0
    fwd_pkts: int = 0
    fwd_bytes: int = 0
    fwd_err: int = 0
    back_pkts: int = 0
    back_bytes: int = 0
    back_kdrop: int = 0
    max_reply_batch: int = 0
    bad: int = 0
    kdrop: int = 0
    rx_delay_events: int = 0


@dataclass
class Forward:
    client: tuple
    kdrop_mark: int = 0


@dataclass
class ControlConn:
    sock: socket.socket
    buf: bytes = b""
    phase: str = "greeting"
    reply_at: float = 0.0

    def receive(self, delay, stats):
        """Buffer partial SOCKS5 messages until UDP ASSOCIATE is complete."""
        chunk = self.sock.recv(4096)
        if not chunk:
            raise ConnectionError("control connection closed")
        if self.phase == "udp":
            return
        self.buf += chunk
        if self.phase == "greeting":
            if len(self.buf) < 2:
                return
            if self.buf[0] != 5:
                raise ConnectionError("not SOCKS5")
            end = 2 + self.buf[1]
            if len(self.buf) < end:
                return
            if 0 not in self.buf[2:end]:
                self.sock.sendall(b"\x05\xff")
                raise ConnectionError("no supported authentication method")
            self.sock.sendall(b"\x05\x00")
            self.buf = self.buf[end:]
            self.phase = "request"

        if not udp.parse_socks5_addr(self.buf, 3):
            return
        if self.buf[:2] != b"\x05\x03":
            self.sock.sendall(b"\x05\x07\x00\x01" + bytes(6))
            raise ConnectionError("expected UDP ASSOCIATE")
        self.buf = b""
        self.phase = "udp"
        self.reply_at = time.monotonic() + delay
        stats.assoc += 1


def datagrams(sock, limit):
    """Drain a bounded batch so other sockets also get a turn."""
    for _ in range(limit):
        try:
            data, ancdata, _, addr = sock.recvmsg(65535, socket.CMSG_SPACE(4))
        except BlockingIOError:
            break
        yield data, ancdata, addr


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--echo-port", type=int,
                    help=f"only accept {udp.TEST_TARGET}:PORT and relay to loopback")
    ap.add_argument("--stats-file", default="")
    ap.add_argument("--read-delay-ms", type=float, default=0.0)
    ap.add_argument("--reply-delay-ms", type=float, default=0.0,
                    help="collect target replies for this long, then send a burst")
    ap.add_argument("--drop-every", type=int, default=0)
    ap.add_argument("--assoc-delay-ms", type=float, default=0.0)
    ap.add_argument("--kill-assoc-after-ms", type=float, default=0.0,
                    help="drop the association once, as a relay restart would")
    ap.add_argument("--kill-after-rx", type=int, default=0,
                    help="drop the association after N datagrams, deterministic")
    ap.add_argument("--rcvbuf", type=int, default=0)
    ap.add_argument("--sndbuf", type=int, default=0)
    args = ap.parse_args()

    stats = Stats()

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.bind, args.port))
    listener.listen(16)
    listener.setblocking(False)

    conns = {}  # TCP socket -> ControlConn
    targets = {}  # (client endpoint, host, port) -> UDP socket
    forwards = {}  # UDP socket -> Forward
    dead_socks = []  # black-holed relay sockets, kept open on purpose

    stop = False

    def on_signal(signum, frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    def make_udp_socket():
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, udp.SO_RXQ_OVFL, 1)
        except OSError:
            pass
        if args.rcvbuf:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
        if args.sndbuf:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, args.sndbuf)
        s.setblocking(False)
        return s

    relay_udp = make_udp_socket()
    relay_udp.bind((args.bind, 0))
    relay_port = relay_udp.getsockname()[1]
    kdrop_mark = 0

    print(f"relay control on {args.bind}:{listener.getsockname()[1]}, udp on {relay_port}",
          flush=True)

    last_stats = 0.0
    drop_counter = 0
    started = time.monotonic()
    killed = False
    replies = []
    release_at = None

    def send_reply(packet, client, size):
        try:
            relay_udp.sendto(packet, client)
            stats.back_pkts += 1
            stats.back_bytes += size
        except OSError:
            stats.fwd_err += 1

    while not stop:
        timeout = 0.05
        if release_at is not None:
            timeout = max(0, min(timeout, release_at - time.monotonic()))
        readable, _, _ = select.select([listener, relay_udp, *conns, *forwards], [], [], timeout)

        for s in readable:
            if s is listener:
                cs, _ = listener.accept()
                cs.setblocking(False)
                conns[cs] = ControlConn(cs)
                continue

            if s is relay_udp:
                if args.read_delay_ms > 0:
                    time.sleep(args.read_delay_ms / 1000.0)
                    stats.rx_delay_events += 1
                for data, ancdata, client in datagrams(relay_udp, 256):
                    stats.rx_pkts += 1
                    stats.rx_bytes += len(data)
                    mark = udp.rxq_mark(ancdata, kdrop_mark)
                    stats.kdrop += (mark - kdrop_mark) & 0xffffffff
                    kdrop_mark = mark

                    parsed = udp.parse_socks5_addr(data, 3)
                    if not parsed or data[:3] != b"\x00\x00\x00":
                        stats.bad += 1
                        continue
                    host, port, off = parsed
                    if args.echo_port is not None:
                        if (host, port) != (udp.TEST_TARGET, args.echo_port):
                            stats.bad += 1
                            continue
                        host = "127.0.0.1"
                    payload = data[off:]

                    # Preserve reply ownership for concurrent clients of one target.
                    key = (client, host, port)
                    if key not in targets:
                        targets[key] = make_udp_socket()
                        forwards[targets[key]] = Forward(client)

                    drop_counter += 1
                    if args.drop_every and drop_counter % args.drop_every == 0:
                        continue
                    try:
                        targets[key].sendto(payload, (host, port))
                        stats.fwd_pkts += 1
                        stats.fwd_bytes += len(payload)
                    except OSError:
                        stats.fwd_err += 1
                continue

            if s in forwards:
                fwd = forwards[s]
                for payload, ancdata, src in datagrams(s, 4096):
                    if args.echo_port is not None:
                        if src != ("127.0.0.1", args.echo_port):
                            stats.bad += 1
                            continue
                        src = (udp.TEST_TARGET, args.echo_port)
                    mark = udp.rxq_mark(ancdata, fwd.kdrop_mark)
                    stats.back_kdrop += (mark - fwd.kdrop_mark) & 0xffffffff
                    fwd.kdrop_mark = mark
                    reply = (udp.build_header(*src) + payload, fwd.client, len(payload))
                    if args.reply_delay_ms <= 0:
                        send_reply(*reply)
                        continue
                    # Keep forwarding requests while holding replies. Sleeping
                    # here stalls the entire relay, not just the return path.
                    if release_at is None:
                        release_at = time.monotonic() + args.reply_delay_ms / 1000
                    replies.append(reply)
                continue

            try:
                conns[s].receive(args.assoc_delay_ms / 1000, stats)
            except OSError:
                del conns[s]
                s.close()

        now = time.monotonic()
        if release_at is not None and (now >= release_at or len(replies) >= 4096):
            stats.max_reply_batch = max(stats.max_reply_batch, len(replies))
            for reply in replies:
                send_reply(*reply)
            replies.clear()
            release_at = None

        # Send each UDP ASSOCIATE reply once, after any configured delay.
        for c in list(conns.values()):
            if c.reply_at and now >= c.reply_at:
                try:
                    c.sock.sendall(
                        b"\x05\x00\x00\x01"
                        + socket.inet_pton(socket.AF_INET, args.bind)
                        + struct.pack("!H", relay_port)
                    )
                except OSError:
                    del conns[c.sock]
                    c.sock.close()
                c.reply_at = 0.0

        kill_due = (
            args.kill_assoc_after_ms > 0
            and now - started >= args.kill_assoc_after_ms / 1000.0
        ) or (
            args.kill_after_rx > 0 and stats.rx_pkts >= args.kill_after_rx
        )
        if kill_due and not killed:
            # Restart on a different UDP port.
            killed = True
            for sock in (*conns, *forwards):
                sock.close()
            conns.clear()
            targets.clear()
            forwards.clear()
            replies.clear()
            release_at = None
            # Silently discard packets on the old port to avoid ICMP errors.
            dead_socks.append(relay_udp)
            relay_udp = make_udp_socket()
            kdrop_mark = 0
            relay_udp.bind((args.bind, 0))
            relay_port = relay_udp.getsockname()[1]
            print(f"relay restarted, udp on {relay_port}", flush=True)

        if now - last_stats > STATS_INTERVAL:
            udp.write_stats(args.stats_file, stats)
            last_stats = now

    udp.write_stats(args.stats_file, stats)


if __name__ == "__main__":
    main()

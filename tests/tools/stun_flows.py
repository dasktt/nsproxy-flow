#!/usr/bin/env python3
"""Match STUN replies to the originating socket across three concurrent flows."""

import argparse
import json
import os
import select
import socket
import time
from contextlib import ExitStack

if __package__:
    from . import udp_common as udp
else:
    import udp_common as udp


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, help="STUN server IPv4 address")
    parser.add_argument("--port", type=int, default=3478)
    parser.add_argument("--rounds", type=int, default=10, help="requests per socket")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or args.rounds < 1:
        parser.error("port must be 1–65535 and rounds must be positive")

    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                   for _ in range(3)]
        for sock in sockets:
            sock.connect((args.target, args.port))

        pending = {}
        received = [0] * len(sockets)
        foreign = 0
        for _ in range(args.rounds):
            for sock in sockets:
                token = os.urandom(12)
                pending[token] = sock
                sock.send(udp.stun_request(token))
            if args.rounds > 1:
                time.sleep(0.1)

        deadline = time.monotonic() + 5
        while pending:
            ready, _, _ = select.select(sockets, [], [], max(0, deadline - time.monotonic()))
            if not ready:
                break
            for sock in ready:
                token = udp.stun_reply_token(sock.recv(65535))
                if token not in pending:
                    continue
                if pending.pop(token) is sock:
                    received[sockets.index(sock)] += 1
                else:
                    foreign += 1

        print("RESULT " + json.dumps(dict(received=received, foreign=foreign,
                                          missing=len(pending))))


if __name__ == "__main__":
    main()

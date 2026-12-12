#!/usr/bin/env python3
"""Sample network namespace counters and IPv4 UDP receive gaps."""

import argparse
import os
from pathlib import Path
import subprocess
import time


def find_net(pid):
    if pid is None:
        result = subprocess.run(["pgrep", "-u", str(os.getuid()), "-x", "nsproxy-flow"],
                                stdout=subprocess.PIPE, text=True, check=False)
        pids = result.stdout.split()
        if len(pids) != 1:
            raise ValueError(f"found {len(pids)} nsproxy-flow processes; "
                             "start one or specify --pid PID")
        pid = int(pids[0])
    parent = Path("/proc") / str(pid)
    if (parent.stat().st_uid != os.getuid()
            or (parent / "comm").read_text().strip() not in ("nsproxy", "nsproxy-flow")):
        raise ValueError("expected your nsproxy parent PID")
    children = (parent / "task" / str(pid) / "children").read_text().split()
    for child in children:
        proc = parent.parent / child
        if (proc / "ns/net").stat().st_ino != (parent / "ns/net").stat().st_ino:
            return proc / "net"
    raise ValueError("no child network namespace; start the application first")


def sample(net):
    # InDatagrams counts successful reads, not arrivals at the SOCKS relay.
    rows = [line.split()[1:] for line in (net / "snmp").read_text().splitlines()
            if line.startswith("Udp:")]
    if len(rows) != 2:
        raise ValueError("no IPv4 UDP counters")
    udp = dict(zip(rows[0], map(int, rows[1])))
    packets = sum(int(row.split()[2]) for row in (net / "dev").read_text().splitlines()[2:]
                  if row.split()[0] != "lo:")
    return (packets, udp["InDatagrams"], udp["OutDatagrams"], udp["InErrors"],
            udp["RcvbufErrors"], udp["NoPorts"])


def pipewire_deltas(lines, previous):
    """Only numeric node IDs and ERR counters, never output node names."""
    delta = None
    for line in lines:
        fields = line.split(None, 9)
        if (len(fields) >= 9 and fields[0] == b"R" and fields[1].isdigit()
                and fields[8].isdigit()):
            node, errors = int(fields[1]), int(fields[8])
            if node in previous:
                delta = (delta or 0) + max(0, errors - previous[node])
            previous[node] = errors
    return delta


def watch(net, seconds, pw):
    previous = sample(net)
    last_poll = time.monotonic()
    last_active = [last_poll, last_poll]
    nodes = {}
    pending = b""
    for _ in range(seconds):
        baseline = previous
        deadline = last_poll + 1
        gaps = [0, 0]
        poll_gap = 0
        while last_poll < deadline:
            time.sleep(min(0.01, deadline - last_poll))
            current = sample(net)
            now = time.monotonic()
            poll_gap = max(poll_gap, now - last_poll)
            for i in range(2):
                gaps[i] = max(gaps[i], now - last_active[i])
                if current[i] != previous[i]:
                    last_active[i] = now
            previous, last_poll = current, now
        counts = [end - start for start, end in zip(baseline, previous)]
        if min(counts) < 0:
            raise ValueError("counters reset; restart the monitor")
        pw_delta = None
        if pw and pw.poll() is None:
            pending += pw.stdout.read() or b""
            *lines, pending = pending.split(b"\n")
            pw_delta = pipewire_deltas(lines, nodes)
        print(time.strftime("%T"), "ip=%d rx=%d tx=%d err=%d buf=%d noport=%d" % tuple(counts),
              f"ip-gap={gaps[0]*1000:.0f} rx-gap={gaps[1]*1000:.0f} "
              f"poll={poll_gap*1000:.0f} pw-err={pw_delta if pw_delta is not None else '-'}",
              flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pid", type=int, help="proxy parent PID (default: auto-detect)")
    parser.add_argument("--seconds", type=int, default=30)
    parser.add_argument("--pipewire", action="store_true",
                        help="also sample system-wide PipeWire errors with pw-top")
    args = parser.parse_args()
    if args.seconds <= 0:
        parser.error("--seconds must be positive")
    pw = None
    try:
        net = find_net(args.pid)
        if args.pipewire:
            pw = subprocess.Popen(["stdbuf", "-oL", "pw-top", "-b"],
                                  stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            os.set_blocking(pw.stdout.fileno(), False)
        watch(net, args.seconds, pw)
    except KeyboardInterrupt:
        pass
    except (OSError, ValueError) as exc:
        parser.exit(1, f"stream_watch: {exc}\n")
    finally:
        if pw:
            if pw.poll() is None:
                pw.terminate()
            pw.wait()
            pw.stdout.close()


if __name__ == "__main__":
    main()

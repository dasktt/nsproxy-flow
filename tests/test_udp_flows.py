"""SOCKS5 UDP forwarding, flow isolation, queueing and recovery."""

import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
from contextlib import ExitStack

import pytest

from .conftest import NSPROXY_PATH, managed_proc
from .tools.udp_common import TEST_TARGET, build_header, recv_exact

TOOLS = "tests/tools"
GATEWAY = "100.64.1.1"  # NSPROXY_GATEWAY_IP in src/lwipopts.h
STATS_RE = re.compile(r"(\w[\w-]*)=(\d+)")


def read_json(path):
    # Harness waits for both servers to write their final counters and exit.
    with open(path) as f:
        return json.load(f)


def parse_udpstats(stderr):
    """Extract the final '[udpstats] final ...' counters into a dict."""
    for line in stderr.splitlines():
        if "[udpstats] final" in line:
            stats = {k: int(v) for k, v in STATS_RE.findall(line)}
            outcomes = ("proxy-tx", "proxy-tx-drop", "q-drop", "q-discard")
            assert stats["app-rx"] == sum(stats[key] for key in outcomes), stats
            return stats
    raise AssertionError(f"missing final UDP counters:\n{stderr}")


def parse_result(stdout):
    for line in stdout.splitlines():
        if line.startswith("RESULT "):
            return json.loads(line[len("RESULT "):])
    raise AssertionError(f"no RESULT line in client output:\n{stdout}")


class Harness(ExitStack):
    def __init__(self, tmp_path, relay_args=()):
        super().__init__()
        self.echo_stats = str(tmp_path / "echo.json")
        self.relay_stats = str(tmp_path / "relay.json")
        self.relay_args = list(relay_args)

    def start(self, tool, stats_file, *args):
        # Let each server bind its own ephemeral port. A UDP probe cannot
        # reserve a TCP control port, and releasing it introduces a race.
        cmd = [sys.executable, f"{TOOLS}/{tool}", "--port", "0",
               "--stats-file", stats_file, *args]
        proc = self.enter_context(subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True))
        self.enter_context(managed_proc(proc))
        if not select.select([proc.stdout], [], [], 3)[0]:
            raise TimeoutError(f"{tool} did not report its port")
        line = proc.stdout.readline()
        match = re.search(r" on [\d.]+:(\d+)", line)
        if not match:
            raise RuntimeError(f"{tool} failed to start: {line}")
        return int(match[1])

    def __enter__(self):
        try:
            self.echo_port = self.start("udp_echo.py", self.echo_stats)
            self.relay_port = self.start(
                "socks5_udp_relay.py", self.relay_stats,
                "--echo-port", str(self.echo_port), "--rcvbuf", "4194304", *self.relay_args,
            )
        except BaseException:
            self.close()
            raise
        return self

    def flood_args(self, count=400, pps=400, size=1200, timeout=2.0, *, dns=False):
        host, port = (GATEWAY, 53) if dns else (TEST_TARGET, self.echo_port)
        return [
            sys.executable, f"{TOOLS}/udp_probe.py",
            "--target", host, "--port", str(port),
            "--count", str(count), "--pps", str(pps),
            "--size", str(size), "--timeout", str(timeout),
        ]

    def flood(self, runner, *, dns=False, **kwargs):
        args = ["-p", str(self.relay_port)]
        if dns:
            args += ["-d", f"udp://{TEST_TARGET}:{self.echo_port}"]
        stdout, stderr = run_nsproxy(runner, args + self.flood_args(dns=dns, **kwargs))
        return parse_result(stdout), parse_udpstats(stderr)

    def baseline_args(self, **kwargs):
        return self.flood_args(**kwargs) + ["--socks5", f"127.0.0.1:{self.relay_port}"]


def run_nsproxy(nsproxy_runner, args):
    with managed_proc(nsproxy_runner(["-v"] + args)) as proc:
        stdout, stderr = proc.communicate(timeout=20)
    assert proc.returncode == 0, stderr.decode(errors="replace")
    return stdout.decode(errors="replace"), stderr.decode(errors="replace")


@pytest.mark.parametrize("mode", ["echo", "stun"])
def test_unmatched_reply_is_not_delivery(mode):
    """Unsent sequences, corruption and mismatched STUN IDs must not hide loss."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as peer:
        peer.bind(("127.0.0.1", 0))
        peer.settimeout(3)
        cmd = [
            sys.executable, f"{TOOLS}/udp_probe.py", "--mode", mode,
            "--target", "127.0.0.1", "--port", str(peer.getsockname()[1]),
            "--count", "2", "--pps", "20", "--timeout", "0.3",
        ]
        with managed_proc(subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True)) as proc:
            first, client = peer.recvfrom(2048)
            if mode == "echo":
                peer.sendto(first[:4] + struct.pack("!I", 999) + first[8:], client)
                peer.sendto(first[:-1] + b"!", client)
            else:
                # Only the last byte of the 96-bit transaction ID differs.
                peer.sendto(b"\x01\x01" + first[2:-1] + bytes([first[-1] ^ 1]), client)
            second, _ = peer.recvfrom(2048)
            peer.sendto(second if mode == "echo" else b"\x01\x01" + second[2:], client)
            stdout, _ = proc.communicate(timeout=3)
        assert proc.returncode == 0
        result = parse_result(stdout)
        assert result["sent"] == 2 and result["recv"] == 1, result
        assert result["lost"] == result["missing_count"] == 1, result
        assert result["missing_head"] == [1], result


@pytest.mark.parametrize("size", [200, 1200])
def test_udp_relay_steady(nsproxy_runner, tmp_path, size):
    """Deliver a steady stream in order, without loss or duplication."""
    with Harness(tmp_path) as h:
        result, stats = h.flood(nsproxy_runner, size=size)

    relay = read_json(h.relay_stats)
    echo = read_json(h.echo_stats)
    assert result["sent"] == 400
    assert result["lost"] == 0, result
    assert result["ooo"] == 0, result
    assert result["dup"] == 0, result
    assert result["rtt_ms"]["p99"] < 200, result
    assert relay["assoc"] == 1, relay
    assert relay["rx_pkts"] == 400, relay
    assert relay["fwd_pkts"] == 400, relay
    assert relay["kdrop"] == 0, relay
    assert echo["rx_pkts"] == 400, echo
    assert echo["kdrop"] == 0, echo
    assert stats["q-drop"] == 0, stats
    assert stats["proxy-tx-eagain"] == 0, stats
    assert stats["kdrop"] == 0, stats


def test_udp_1000pps_load(nsproxy_runner, tmp_path):
    """Check delivery and round-trip latency at 1,000 datagrams per second."""
    with Harness(tmp_path) as h:
        result, stats = h.flood(nsproxy_runner, count=3000, pps=1000, timeout=5)

    echo = read_json(h.echo_stats)
    assert result["sent"] == 3000
    assert result["lost"] == 0, result
    assert result["ooo"] == 0, result
    assert result["rtt_ms"]["p99"] < 200, result
    assert stats["q-drop"] == 0, stats
    assert stats["proxy-tx-eagain"] == 0, stats
    assert stats["kdrop"] == 0, stats
    assert echo["rx_pkts"] == 3000, echo


def test_udp_socks5_direct_baseline(tmp_path):
    """Validate the relay and echo server independently of nsproxy-flow."""
    with Harness(tmp_path) as h:
        out = subprocess.run(h.baseline_args(), capture_output=True, text=True, timeout=20)
        assert out.returncode == 0, out.stderr
        result = parse_result(out.stdout)

    relay = read_json(h.relay_stats)
    echo = read_json(h.echo_stats)
    assert result["sent"] == 400
    assert result["lost"] == 0, result
    assert result["ooo"] == 0, result
    assert relay["fwd_pkts"] == 400, relay
    assert echo["rx_pkts"] == 400, echo


@pytest.mark.parametrize("size", [20, 1200])
def test_udp_assoc_pending_burst(nsproxy_runner, tmp_path, size):
    """Queue 150 datagrams during a delayed handshake and drain them in order."""
    with Harness(tmp_path, relay_args=["--assoc-delay-ms", "700"]) as h:
        result, stats = h.flood(nsproxy_runner, count=150, size=size, timeout=3)

    echo = read_json(h.echo_stats)
    assert result["sent"] == 150
    assert result["lost"] == 0, result
    assert result["ooo"] == 0, result
    assert stats["app-rx"] == 150, stats
    assert stats["proxy-tx"] == 150, stats
    assert stats["q-drop"] == 0, stats
    assert stats["q-depth-max"] >= 100, stats
    assert echo["rx_pkts"] == 150, echo
    assert echo["rx_bytes"] == 150 * size, echo
    assert echo["dup"] == echo["ooo"] == 0, echo


def test_udp_oversize_preserves_flow(nsproxy_runner, tmp_path):
    """A legal IPv4 payload can exceed 65507 bytes after SOCKS encapsulation."""
    client = """
import socket
import sys

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.connect((sys.argv[1], int(sys.argv[2])))
    packets = [bytes([i]) * size for i, size in enumerate((20, 200, 1200, 65500, 4096))]
    for data in packets:
        sock.send(data)
    for i in (0, 1, 2, 4):
        assert sock.recv(65535) == packets[i]
"""
    with Harness(tmp_path, relay_args=["--assoc-delay-ms", "700"]) as h:
        _, stderr = run_nsproxy(nsproxy_runner, [
            "-p", str(h.relay_port), sys.executable, "-c", client,
            TEST_TARGET, str(h.echo_port),
        ])
    stats = parse_udpstats(stderr)
    assert stats["app-rx"] == stats["q-depth-max"] == 5, stats
    assert stats["proxy-tx-err"] == stats["proxy-tx-drop"] == 1, stats
    assert stats["q-discard"] == stats["q-drop"] == 0, stats
    assert stats["proxy-tx"] == stats["proxy-rx"] == 4, stats
    assert read_json(h.relay_stats)["rx_pkts"] == 4


def test_udp_queue_teardown(nsproxy_runner, tmp_path):
    """Exit before ASSOCIATE completes: overflow and teardown are distinct."""
    with Harness(tmp_path, relay_args=["--assoc-delay-ms", "3000"]) as h:
        result, stats = h.flood(nsproxy_runner, count=280, pps=800, timeout=0.1)
    assert result["sent"] == 280
    assert stats["app-rx"] == 280 and stats["proxy-tx"] == 0, stats
    assert stats["q-depth-max"] == stats["q-discard"] == 256, stats
    assert stats["q-drop"] == 24, stats


@pytest.mark.skipif(
    os.environ.get("NSPROXY_FAULT_TEST") != "1",
    reason="set NSPROXY_FAULT_TEST=1 for local strace fault injection",
)
@pytest.mark.parametrize("call,error,when", [
    ("sendmsg", "EAGAIN", "4"),
    ("sendmsg", "ENOBUFS", "4"),
    ("sendmsg", "ENOBUFS", "4+"),
    ("sendmsg", "EMSGSIZE", "4"),
    ("sendmsg", "ECONNREFUSED", "4"),
    ("writev", "EAGAIN", "4"),
])
def test_udp_partial_flush(tmp_path, call, error, when):
    """Fail send #4 (or all sends from #4), with no later client writes."""
    with Harness(tmp_path, relay_args=["--assoc-delay-ms", "700"]) as h:
        # Trace the parent only: the child passes its TUN fd via sendmsg.
        out = subprocess.run(
            [
                "strace", "-qq", "-o", os.devnull, "-e", f"trace={call}",
                "-e", f"raw={call}", "-e", f"inject={call}:error={error}:when={when}",
                NSPROXY_PATH, "-v", "-p", str(h.relay_port),
            ] + h.flood_args(count=12, pps=200, timeout=2),
            capture_output=True, text=True, timeout=10,
        )
    assert out.returncode == 0, out.stderr
    stats = parse_udpstats(out.stderr)
    result = parse_result(out.stdout)
    assert stats["app-rx"] == stats["q-depth-max"] == 12, stats
    assert stats["q-drop"] == 0, stats
    assert stats["proxy-tx"] + stats["proxy-tx-drop"] + stats["q-discard"] == 12, stats
    assert read_json(h.relay_stats)["rx_pkts"] == stats["proxy-tx"]
    assert result["dup"] == result["ooo"] == 0, result
    if error == "ECONNREFUSED":
        assert stats["proxy-tx-err"] == 1, stats
        assert stats["proxy-tx"] == 3 and stats["q-discard"] == 9, stats
        return
    assert stats["q-discard"] == 0, stats
    if call == "writev":
        assert stats["proxy-rx"] == stats["lwip-tx"] == 12, stats
        assert stats["tun-drop"] == result["lost"] == 1, stats
        assert result["missing_head"] == [4], result
    elif when == "4+":
        assert stats["proxy-tx-err"] == 18 and stats["proxy-tx-drop"] == 9, stats
        assert result["missing_head"] == list(range(4, 13)), result
    elif error == "EMSGSIZE":
        assert stats["proxy-tx-err"] == stats["proxy-tx-drop"] == 1, stats
        assert result["missing_head"] == [4], result
    else:
        counter = "proxy-tx-eagain" if error == "EAGAIN" else "proxy-tx-err"
        assert stats[counter] == 1, stats
        assert stats["proxy-tx"] == result["recv"] == 12, result


def test_udp_reply_burst(nsproxy_runner, tmp_path):
    """Release 250 replies in a single batch and verify the kernel buffer size."""
    with Harness(tmp_path, relay_args=["--reply-delay-ms", "1000"]) as h:
        args = h.flood_args(count=250, pps=500, size=1200, timeout=3.0)
        stdout, stderr = run_nsproxy(
            nsproxy_runner,
            ["-v", "-p", str(h.relay_port)] + args,
        )
        result = parse_result(stdout)
        stats = parse_udpstats(stderr)

    assert result["sent"] == 250
    relay = read_json(h.relay_stats)
    assert relay["max_reply_batch"] == relay["back_pkts"] == 250, relay
    assert result["lost"] == 0, result
    assert result["ooo"] == 0, result
    assert stats["proxy-rx"] == 250, stats
    assert stats["kdrop"] == 0, stats
    # Compare against what this host grants, not a fixed sysctl minimum.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
        expected = probe.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    granted = [int(m) for m in re.findall(r"UDP socket buffers rcvbuf=(\d+)", stderr)]
    assert granted, stderr
    assert max(granted) == expected, granted


@pytest.mark.parametrize("dns", [False, True], ids=["udp", "dns_redirection"])
def test_udp_survives_relay_restart(nsproxy_runner, tmp_path, dns):
    """Reconnect to the new relay port without losing the flow destination.

    In the DNS case, the client addresses the namespace gateway at
    100.64.1.1:53. The reconnected flow must still target the resolver
    selected by -d, not the gateway.
    """
    with Harness(tmp_path, relay_args=["--kill-after-rx", "120"]) as h:
        result, stats = h.flood(nsproxy_runner, pps=100, size=200, timeout=7, dns=dns)

    assert read_json(h.relay_stats)["assoc"] == 2
    assert result["sent"] == 400
    assert result["last_seq"] == 400, result
    # In-flight replies may be lost at restart, but later packets must arrive.
    assert result["missing_max"] is None or result["missing_max"] <= 140, result
    assert result["recv"] >= 260, result
    assert result["ooo"] == 0, result
    assert stats["app-rx"] == 400, stats
    assert stats["q-drop"] == 0, stats
    assert stats["q-depth-max"] >= 50, stats
    assert stats["proxy-tx"] == 400, stats


def test_udp_loss_is_attributed_to_relay(nsproxy_runner, tmp_path):
    """Match missing sequences to deliberate drops at the relay."""
    with Harness(tmp_path, relay_args=["--drop-every", "20"]) as h:
        result, stats = h.flood(nsproxy_runner)

    relay = read_json(h.relay_stats)
    echo = read_json(h.echo_stats)
    assert result["sent"] == 400 and result["lost"] == 20, result
    assert result["missing_head"] == list(range(20, 401, 20)), result
    assert relay["fwd_pkts"] == echo["rx_pkts"] == echo["tx_pkts"] == 380
    assert relay["back_pkts"] == stats["proxy-rx"] == stats["lwip-tx"] == 380
    assert relay["kdrop"] == relay["back_kdrop"] == stats["kdrop"] == 0
    assert stats["tun-drop"] == stats["udp-bad"] == 0, stats
    assert stats["app-rx"] == 400, stats
    assert stats["proxy-tx"] == 400, stats
    assert stats["q-drop"] == 0, stats
    assert stats["proxy-tx-eagain"] == 0, stats
    assert relay["rx_pkts"] == 400, relay


@pytest.mark.parametrize("fail_one", [False, True])
def test_udp_association_isolation(nsproxy_runner, fail_one):
    """Model a relay that remembers a single client endpoint per association.

    Hold replies until all three sockets have sent. A shared association
    then gives all three replies to the last sender, even with zero drops.
    """
    header = build_header(TEST_TARGET, 3478)
    with ExitStack() as stack:
        listener = stack.enter_context(socket.socket())
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        proc = stack.enter_context(managed_proc(nsproxy_runner([
            "-v", "-p", str(listener.getsockname()[1]), sys.executable,
            f"{TOOLS}/stun_flows.py", "--target", TEST_TARGET, "--rounds", "1",
        ])))
        endpoints = {}
        replies = []
        failed = False
        deadline = time.monotonic() + 4
        while len(replies) < 3:
            ready, _, _ = select.select([listener, *endpoints], [], [],
                                        max(0, deadline - time.monotonic()))
            assert ready, "timed out waiting for all three UDP flows"
            for sock in ready:
                if sock is listener:
                    control = stack.enter_context(listener.accept()[0])
                    control.settimeout(2)
                    assert recv_exact(control, 3) == b"\x05\x01\x00"
                    control.sendall(b"\x05\x00")
                    assert recv_exact(control, 10) == b"\x05\x03\x00\x01" + bytes(6)
                    if fail_one and not failed and len(endpoints) == 1:
                        control.close()  # only this handshake must restart
                        failed = True
                        continue
                    udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                    udp.bind(("127.0.0.1", 0))
                    endpoints[udp] = None
                    control.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01"
                                    + struct.pack("!H", udp.getsockname()[1]))
                else:
                    packet, endpoints[sock] = sock.recvfrom(1024)
                    assert packet.startswith(header + b"\x00\x01")
                    replies.append((sock, header + b"\x01\x01" + packet[len(header) + 2:]))

        # A bad header, truncated address and fragment must not consume
        # the pending STUN reply or tear down its flow.
        sock, reply = replies[0]
        for bad in (reply[:2], reply[:5], b"\0\0\1" + reply[3:]):
            sock.sendto(bad, endpoints[sock])
        for sock, reply in replies:
            sock.sendto(reply, endpoints[sock])
        stdout, stderr = proc.communicate(timeout=7)
        assert proc.returncode == 0, stderr
        stats = parse_udpstats(stderr.decode())
        assert stats["udp-bad"] == 3, stats
        assert stats["app-rx"] == stats["proxy-tx"] == stats["proxy-rx"] == 3, stats
        assert parse_result(stdout.decode()) == dict(received=[1, 1, 1], foreign=0, missing=0)
        assert len(endpoints) == 3 and failed == fail_one


def test_relay_does_not_mix_flows(tmp_path):
    """Keep replies separate when two clients reuse the same sequence numbers."""
    with Harness(tmp_path, relay_args=["--reply-delay-ms", "500"]) as h:
        cmd = h.baseline_args(count=200, pps=50, timeout=3)
        procs = []
        for _ in range(2):
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            procs.append(h.enter_context(managed_proc(proc)))
        results = []
        for proc in procs:
            stdout, stderr = proc.communicate(timeout=20)
            assert proc.returncode == 0, stderr
            results.append(parse_result(stdout))

    relay = read_json(h.relay_stats)
    for result in results:
        assert result["sent"] == 200, result
        assert result["recv"] == 200, result
        assert result["lost"] == 0, result
        assert result["dup"] == 0, result
        assert result["ooo"] == 0, result
        assert result["foreign"] == 0, result
    assert relay["rx_pkts"] == 400, relay
    assert relay["fwd_pkts"] == 400, relay
    echo = read_json(h.echo_stats)
    assert echo["dup"] == echo["ooo"] == echo["bad"] == 0, echo


def test_udp_relay_returns_counters(nsproxy_runner, tmp_path):
    """Delay reads to exercise kernel drop reporting on the relay socket."""
    with Harness(
        tmp_path,
        relay_args=["--read-delay-ms", "250", "--rcvbuf", "65536"],
    ) as h:
        result, stats = h.flood(nsproxy_runner, count=600, pps=600)

    relay = read_json(h.relay_stats)
    assert result["sent"] == 600
    if result["lost"] == 0:
        pytest.skip("relay drained fast enough, no kernel drop observed")
    # Check that the relay observed kernel drops, not that they explain
    # every missing reply (the last drop count may never be delivered).
    assert stats["proxy-tx"] == 600, stats
    assert stats["q-drop"] == 0, stats
    assert relay["kdrop"] > 0, relay


def resolve_endpoint(name, value):
    """Resolve once so both paths use the same IPv4 endpoint."""
    host, _, port = value.partition(":")
    if not host or not re.fullmatch(r"[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        pytest.fail(f"{name} must be HOST:PORT (IPv4 or hostname, port 1–65535)")
    return socket.gethostbyname(host), port


@pytest.fixture(scope="module")
def stun_endpoints():
    proxy = os.getenv("NSPROXY_TEST_SOCKS5")
    server = os.getenv("NSPROXY_TEST_STUN")
    if not proxy and not server:
        pytest.skip("set NSPROXY_TEST_SOCKS5 and NSPROXY_TEST_STUN for integration tests")
    if not proxy or not server:
        pytest.fail("both NSPROXY_TEST_SOCKS5 and NSPROXY_TEST_STUN are required")
    return (resolve_endpoint("NSPROXY_TEST_SOCKS5", proxy),
            resolve_endpoint("NSPROXY_TEST_STUN", server))


def test_stun_parallel(nsproxy_runner, stun_endpoints):
    """Check reply ownership across three sockets using the configured relay."""
    (proxy, port), (server, stun_port) = stun_endpoints
    stdout, _ = run_nsproxy(nsproxy_runner, [
        "-s", proxy, "-p", port, sys.executable, f"{TOOLS}/stun_flows.py",
        "--target", server, "--port", stun_port, "--rounds", "10",
    ])
    result = parse_result(stdout)
    print("parallel STUN:", result)
    assert result["foreign"] == 0 and min(result["received"]) >= 9, result


def test_stun_comparison(nsproxy_runner, stun_endpoints):
    """Compare nsproxy-flow with a native SOCKS5 client on the same relay."""
    (proxy, port), (server, stun_port) = stun_endpoints
    base = [
        sys.executable, f"{TOOLS}/udp_probe.py", "--mode", "stun",
        "--target", server, "--port", stun_port,
        "--count", "100", "--pps", "50", "--timeout", "4",
    ]
    stdout, stderr = run_nsproxy(nsproxy_runner, ["-s", proxy, "-p", port] + base)
    via_nsproxy = parse_result(stdout)
    stats = parse_udpstats(stderr)

    out = subprocess.run(
        base + ["--socks5", f"{proxy}:{port}"],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert out.returncode == 0, out.stderr
    direct = parse_result(out.stdout)

    print("nsproxy-flow:", via_nsproxy)
    print("native SOCKS5:", direct)
    print("UDP counters:", stats)

    for result, name in ((via_nsproxy, "nsproxy-flow"), (direct, "native SOCKS5")):
        assert result["sent"] == 100, (name, result)
        assert result["send_errors"] == 0, (name, result)
        assert result["recv"] >= 90, (name, result)
        assert result["ooo"] == 0, (name, result)
    assert via_nsproxy["lost"] <= direct["lost"] + 5, (via_nsproxy, direct)

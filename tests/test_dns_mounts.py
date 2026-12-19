"""Resolver configuration and DNS forwarding across mount namespaces."""

import os
import select
import shutil
import socket
import struct
import subprocess
import sys

import pytest

from .conftest import NSPROXY_PATH, managed_proc
from .tools.udp_common import recv_exact


FILES = ("/etc/resolv.conf", "/etc/nsswitch.conf")
LOOKUP = """
import os
import socket
import sys
from pathlib import Path

tmp = os.stat("/tmp")
assert (tmp.st_dev, tmp.st_ino) == tuple(map(int, sys.argv[1:]))
assert not Path("/var/run/nscd/socket").is_socket()
for name, content in (("/etc/resolv.conf", "nameserver 100.64.1.1"),
                      ("/etc/nsswitch.conf", "hosts: files dns")):
    assert Path(name).read_text().strip() == content
    assert os.stat(name).st_nlink > 0
    assert os.statvfs(name).f_flag & os.ST_RDONLY
print(socket.gethostbyname("lookup.test."))
"""


def answer(query):
    # One A record for lookup.test. Ignore any optional EDNS records.
    question = b"\x06lookup\x04test\x00\x00\x01\x00\x01"
    assert query[12:].startswith(question)
    header = query[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0)
    record = struct.pack("!HHHIH4s", 0xc00c, 1, 1, 60, 4, socket.inet_aton("192.0.2.42"))
    return header + question + record


def respond(dns, tcp):
    if tcp:
        with dns.accept()[0] as conn:
            conn.settimeout(3)
            size = int.from_bytes(recv_exact(conn, 2), "big")
            reply = answer(recv_exact(conn, size))
            conn.sendall(len(reply).to_bytes(2, "big") + reply)
    else:
        query, addr = dns.recvfrom(4096)
        dns.sendto(answer(query), addr)


@pytest.mark.parametrize("protocol", ["tcp", "udp"])
@pytest.mark.parametrize("nested", [False, True], ids=["plain", "bubblewrap"])
def test_redirected_lookup(nsproxy_runner, protocol, nested):
    cmd = []
    if nested:
        if not shutil.which("bwrap"):
            pytest.skip("bubblewrap not installed")
        cmd = ["bwrap", "--ro-bind", "/", "/", "--tmpfs", "/etc"]
        for name in FILES:
            cmd.extend(["--ro-bind", name, name])

    tmp = os.stat("/tmp")
    cmd.extend([sys.executable, "-c", LOOKUP, str(tmp.st_dev), str(tmp.st_ino)])
    tcp = protocol == "tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as dns:
        dns.bind(("127.0.0.1", 0))
        dns.settimeout(3)
        if tcp:
            dns.listen()
        target = f"{protocol}://127.0.0.1:{dns.getsockname()[1]}"
        with managed_proc(nsproxy_runner(["-D", "-d", target, *cmd])) as proc:
            # An early exit (e.g. failed bind mount) closes stdout.
            ready, _, _ = select.select([dns, proc.stdout], [], [], 5)
            assert ready, "timed out waiting for the local DNS query"
            if dns in ready:
                respond(dns, tcp)
            stdout, stderr = proc.communicate(timeout=3)
    assert proc.returncode == 0, stderr
    assert dns in ready, "lookup bypassed the local DNS server"
    assert stdout.strip() == b"192.0.2.42"


def test_dns_off_preserves_host_files(nsproxy_runner):
    script = "import os, sys\nfor p in sys.argv[1:]: print(os.stat(p).st_dev, os.stat(p).st_ino)"
    args = ["-D", "-d", "off", sys.executable, "-c", script]
    expected = []
    for path in (*FILES, "/var/run/nscd/socket"):
        if os.path.exists(path):
            st = os.stat(path)
            args.append(path)
            expected.append(f"{st.st_dev} {st.st_ino}")
    with managed_proc(nsproxy_runner(args)) as proc:
        stdout, stderr = proc.communicate(timeout=3)
    assert proc.returncode == 0, stderr
    assert stdout.decode().splitlines() == expected


@pytest.mark.skipif(not shutil.which("bwrap"), reason="bubblewrap not installed")
def test_late_nscd_socket(tmp_path):
    # Two names for an initially empty test directory. The second one lets
    # us simulate a daemon starting outside nsproxy after mount setup.
    script = """
import socket
from pathlib import Path
with socket.socket(socket.AF_UNIX) as sock:
    sock.bind("/var/test/socket")
    assert Path("/var/test/socket").is_socket()
    assert not Path("/var/run/nscd/socket").exists()
"""
    subprocess.run([
        "bwrap", "--ro-bind", "/", "/", "--bind", "/proc", "/proc",
        "--dev-bind", "/dev", "/dev", "--tmpfs", "/var",
        "--bind", str(tmp_path), "/var/run/nscd",
        "--bind", str(tmp_path), "/var/test",
        "--", NSPROXY_PATH, "-D", sys.executable, "-c", script,
    ], check=True, timeout=5)


@pytest.mark.skipif(os.environ.get("NSPROXY_FAULT_TEST") != "1",
                    reason="set NSPROXY_FAULT_TEST=1 for local strace fault injection")
def test_dns_tmpfs_denied():
    # Allow MS_PRIVATE, then deny all further mounts, including SSH if present.
    proc = subprocess.run([
        "strace", "-f", "-qq", "-o", os.devnull, "-e", "trace=mount",
        "-e", "inject=mount:error=EPERM:when=2+", NSPROXY_PATH, "-D",
        sys.executable, "-c", "print('unexpected exec')",
    ], capture_output=True, timeout=5)
    assert proc.returncode == 1, proc.stderr
    assert b"mount private tmpfs for DNS" in proc.stderr
    assert not proc.stdout

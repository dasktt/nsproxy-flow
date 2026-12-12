"""Network namespace counter and sampling tests."""

from .tools import stream_watch


def test_namespace_counters(tmp_path):
    (tmp_path / "snmp").write_text(
        "Ip: InReceives\nIp: 123\n"
        "Udp: InDatagrams NoPorts InErrors OutDatagrams RcvbufErrors SndbufErrors\n"
        "Udp: 98 3 2 17 1 0\n"
    )
    (tmp_path / "dev").write_text(
        "header\ncolumns\nlo: 6000 60 0 0\ntun0: 120000 120 0 0\n"
    )
    assert stream_watch.sample(tmp_path) == (120, 98, 17, 2, 1, 3)


def test_pipewire_baselines_and_resets():
    previous = {}
    rows = [b"S ID QUANT RATE WAIT BUSY W/Q B/Q ERR FORMAT NAME",
            b"R 42 512 48000 4us 2us 0,00 0,00 7 F32LE label",
            b"R 88 0 0 0 0 ??? ??? 2"]
    assert stream_watch.pipewire_deltas(rows, previous) is None
    assert previous == {42: 7, 88: 2}
    assert stream_watch.pipewire_deltas(rows, previous) == 0
    assert stream_watch.pipewire_deltas([b"R 42 0 0 0 0 ? ? 9",
                                         b"R 88 0 0 0 0 ? ? 0"], previous) == 2


def test_application_receive_pause(monkeypatch, capsys):
    # IP packets keep arriving while the client stops reading for 250 ms.
    clock = 0.0

    def advance(delay):
        nonlocal clock
        clock += delay

    monkeypatch.setattr(stream_watch.time, "monotonic", lambda: clock)
    monkeypatch.setattr(stream_watch.time, "sleep", advance)

    def counters(net):
        n = round(clock * 100)
        return (n, 90 if 90 <= n < 115 else n, n, 0, 0, 0)

    monkeypatch.setattr(stream_watch, "sample", counters)
    stream_watch.watch(None, 2, None)
    first, second = capsys.readouterr().out.splitlines()
    assert "ip=100 rx=90" in first
    assert "ip=100 rx=110" in second
    assert "ip-gap=10 rx-gap=250 poll=10 pw-err=-" in second

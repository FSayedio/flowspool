"""Runs the real flowspool-probe on hand-written captures.

Skipped when the probe has not been built (see probe/Makefile), or set
FLOWSPOOL_PROBE to its path.
"""

from __future__ import annotations

import ipaddress
import json
import os
import struct
import subprocess

import pcapgen
import pytest
from conftest import probe_path

from flowspool.snapshot import check_snapshot

PROBE = probe_path()
if PROBE is None and os.environ.get("FLOWSPOOL_REQUIRE_PROBE"):
    raise RuntimeError("FLOWSPOOL_REQUIRE_PROBE is set but flowspool-probe was not found")
pytestmark = pytest.mark.skipif(PROBE is None, reason="flowspool-probe is not built")

T0 = pcapgen.T0


def run_probe(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        [str(PROBE), *args], capture_output=True, text=True, timeout=60, check=check
    )


@pytest.fixture(scope="module")
def capture(tmp_path_factory):
    path = tmp_path_factory.mktemp("cap") / "standard.pcap"
    return pcapgen.standard_capture().write(path)


@pytest.fixture(scope="module")
def snapshots(capture):
    result = run_probe("-r", str(capture), "-u", "15")
    return [check_snapshot(json.loads(line)) for line in result.stdout.splitlines()]


def by_port(snapshot, port):
    matches = [f for f in snapshot["flows"] if port in (f["client"]["port"], f["server"]["port"])]
    return matches[0] if matches else None


def expected_bytes(client_port: int) -> tuple[int, int]:
    """Frame bytes each way for the flow using client_port, counted from the capture."""
    up = down = 0
    for _, frame in pcapgen.standard_capture().packets:
        ip = frame[14:]
        header = (ip[0] & 0x0F) * 4
        sport, dport = struct.unpack("!HH", ip[header : header + 4])
        if sport == client_port:
            up += len(frame)
        elif dport == client_port:
            down += len(frame)
    return up, down


def test_snapshot_times_fall_on_interval_boundaries(snapshots):
    times = [s["time"] - T0 for s in snapshots]
    assert times == [10, 20, 30, 40, 50, 60, 70]
    for snapshot in snapshots:
        assert snapshot["interval"] == 10
        assert snapshot["source"]["bytes"] == "frame"
        assert snapshot["source"]["labeler"].startswith("nDPI ")


def test_ages_are_time_minus_start(snapshots):
    for snapshot in snapshots:
        for flow in snapshot["flows"]:
            assert flow["age"] == pytest.approx(snapshot["time"] - flow["start"], abs=0.002)


def test_dns_flow(snapshots):
    flow = by_port(snapshots[0], 51000)
    assert flow["app"] == "DNS"
    assert flow["domain"] == "www.example"
    assert flow["client"] == {"ip": pcapgen.CLIENT, "port": 51000}
    assert flow["server"] == {"ip": pcapgen.RESOLVER, "port": 53}
    assert flow["transport"] == "udp"
    assert (flow["bytes_up"], flow["bytes_down"]) == expected_bytes(51000)
    assert flow["start"] == pytest.approx(T0 + 1.0)
    assert not flow["client_guessed"]


def test_tls_flow_counts_and_closes(snapshots):
    first = by_port(snapshots[0], 51001)
    assert first["app"] == "TLS"
    assert first["domain"] == "www.example"
    assert first["packets_up"] == 3 and first["packets_down"] == 2
    assert not first["ended"]
    # Ended by FIN both ways at T0+25, so reported as ended in the T0+30 snapshot.
    last = by_port(snapshots[2], 51001)
    assert last["ended"]
    assert (last["bytes_up"], last["bytes_down"]) == expected_bytes(51001)
    assert by_port(snapshots[3], 51001) is None


def test_counts_never_go_down(snapshots):
    seen: dict[str, tuple[int, int]] = {}
    for snapshot in snapshots:
        for flow in snapshot["flows"]:
            before = seen.get(flow["id"], (0, 0))
            assert flow["bytes_up"] >= before[0] and flow["bytes_down"] >= before[1]
            seen[flow["id"]] = (flow["bytes_up"], flow["bytes_down"])


def test_http_flow(snapshots):
    flow = by_port(snapshots[0], 51002)
    assert flow["app"] == "HTTP"
    assert flow["domain"] == "shop.example"
    assert (flow["bytes_up"], flow["bytes_down"]) == expected_bytes(51002)


def test_flow_seen_from_middle_is_turned_round(snapshots):
    flow = by_port(snapshots[0], 52000)
    assert flow["client_guessed"]
    assert flow["client"] == {"ip": pcapgen.CLIENT, "port": 52000}
    assert flow["server"] == {"ip": pcapgen.MID_SERVER, "port": 443}
    up, down = expected_bytes(52000)
    assert (flow["bytes_up"], flow["bytes_down"]) == (up, down)


def test_refused_connection_ends_at_once(snapshots):
    flow = by_port(snapshots[0], 51003)
    assert flow["ended"]
    assert by_port(snapshots[1], 51003) is None


def test_idle_udp_flow_ends_after_timeout(snapshots):
    # Last packet at T0+5 with a 15 s UDP timeout: still listed at T0+20, ended at T0+30.
    assert not by_port(snapshots[1], 53000)["ended"]
    assert by_port(snapshots[2], 53000)["ended"]
    assert by_port(snapshots[3], 53000) is None


def test_ended_flows_appear_once(snapshots):
    ended = [f["id"] for s in snapshots for f in s["flows"] if f["ended"]]
    assert len(ended) == len(set(ended))


def test_quiet_interval_still_has_a_snapshot(snapshots):
    assert snapshots[4]["stats"]["packets"] == 0
    assert len(snapshots[4]["flows"]) == 2


def test_output_is_only_snapshots_even_when_ndpi_prints(capture):
    # With LGPL-only components nDPI prints notices on stdout at start-up; the
    # probe must keep them out of the snapshot stream.
    result = run_probe("-r", str(capture), "-L", "lgpl")
    for line in result.stdout.splitlines():
        check_snapshot(json.loads(line))


def test_long_idle_gap_is_skipped(tmp_path):
    cap = pcapgen.Capture()
    cap.add(T0 + 1, pcapgen.udp_frame(pcapgen.CLIENT, 50000, pcapgen.RESOLVER, 53, b"\0" * 12))
    cap.add(T0 + 86400 * 30, pcapgen.udp_frame(pcapgen.CLIENT, 50001, pcapgen.RESOLVER, 53, b"\0"))
    result = run_probe("-r", str(cap.write(tmp_path / "gap.pcap")))
    assert len(result.stdout.splitlines()) < 20


def test_ipv6_and_unusual_bytes_in_names(tmp_path):
    """IPv6 addresses print normally; a name with invalid UTF-8 still yields valid JSON."""
    src = ipaddress.IPv6Address("2001:db8::10").packed
    dst = ipaddress.IPv6Address("2001:db8::1").packed
    name = b'\x04ab\xff"\x07example\x00'  # label "ab<0xff>"" then "example"
    query = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + name + b"\x00\x01\x00\x01"
    udp = struct.pack("!HHHH", 50000, 53, 8 + len(query), 0) + query
    ip6 = struct.pack("!IHBB", 0x60000000, len(udp), 17, 64) + src + dst + udp
    frame = b"\x02\x00\x00\x00\x00\x02\x02\x00\x00\x00\x00\x01\x86\xdd" + ip6
    cap = pcapgen.Capture()
    cap.add(T0 + 1, frame)
    result = run_probe("-r", str(cap.write(tmp_path / "v6.pcap")))
    snapshot = check_snapshot(json.loads(result.stdout.splitlines()[0]))
    flow = snapshot["flows"][0]
    assert flow["client"] == {"ip": "2001:db8::10", "port": 50000}
    assert flow["server"]["port"] == 53


def test_version_and_usage():
    assert "nDPI" in run_probe("-V").stdout
    assert run_probe(check=False).returncode == 2
    assert run_probe("-i", "x", "-r", "y", check=False).returncode == 2
    bad = run_probe("-r", "x", "-n", "0", check=False)
    assert bad.returncode == 1 and "interval" in bad.stderr


def test_unreadable_file(tmp_path):
    result = run_probe("-r", str(tmp_path / "absent.pcap"), check=False)
    assert result.returncode == 1
    assert "cannot read" in result.stderr

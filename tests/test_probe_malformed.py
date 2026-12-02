"""The probe against malformed captures: it must never crash or read outside a
packet, whatever the input. Run it with the sanitizer build to catch memory
errors (CI does):

    make -C probe sanitize
    FLOWSPOOL_PROBE=probe/flowspool-probe-sanitize pytest tests/test_probe_malformed.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pcapgen
import pytest
from conftest import probe_path

from flowspool.snapshot import check_snapshot

PROBE = probe_path()
if PROBE is None and os.environ.get("FLOWSPOOL_REQUIRE_PROBE"):
    raise RuntimeError("FLOWSPOOL_REQUIRE_PROBE is set but flowspool-probe was not found")
pytestmark = pytest.mark.skipif(PROBE is None, reason="flowspool-probe is not built")

SANITIZER_REPORTS = ("ERROR: AddressSanitizer", "runtime error:", "ERROR: LeakSanitizer")
# Files that end early or break libpcap's limits: the probe reports an error.
READ_ERRORS = {"ends_mid_packet", "ends_in_record_header", "capture_length_over_limit"}


def run(*args: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.setdefault(
        "ASAN_OPTIONS", "halt_on_error=1:detect_leaks=" + ("1" if sys.platform == "linux" else "0")
    )
    env.setdefault("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
    return subprocess.run([str(PROBE), *args], capture_output=True, text=True, env=env, timeout=120)


def snapshots(result: subprocess.CompletedProcess) -> list[dict]:
    return [check_snapshot(json.loads(line)) for line in result.stdout.splitlines()]


@pytest.fixture(scope="module")
def captures(tmp_path_factory):
    return pcapgen.malformed_captures(tmp_path_factory.mktemp("malformed"))


@pytest.fixture(scope="module")
def results(captures):
    return {name: run("-r", str(path), "-u", "15") for name, path in captures.items()}


def test_every_capture_is_covered(captures):
    assert len(captures) >= 15


@pytest.mark.parametrize("name", [
    "truncated_frames", "truncated_capture_length", "zero_length", "oversized_wire_length",
    "bad_ip_lengths", "ipv6_extension_headers", "fragments", "vlan_tags", "raw_ip",
    "null_loopback", "linux_sll", "linux_sll2", "random_bytes", "ends_in_record_header",
    "ends_mid_packet", "capture_length_over_limit", "long_names",
])  # fmt: skip
def test_survives(results, name):
    result = results[name]
    for report in SANITIZER_REPORTS:
        assert report not in result.stderr, result.stderr[-3000:]
    expected = 1 if name in READ_ERRORS else 0
    assert result.returncode == expected, result.stderr[-2000:]
    snapshots(result)  # every line that was printed is a valid snapshot


def flows_of(result) -> list[dict]:
    return [f for s in snapshots(result) for f in s["flows"]]


def test_truncated_file_still_reports_what_was_read(results):
    # Fix: a capture that ends partway through a packet used to lose its last
    # snapshot; now the snapshot comes first and the error after it.
    result = results["ends_mid_packet"]
    assert "error reading" in result.stderr
    assert {f["server"]["port"] for f in flows_of(result)} == {53, 443, 80}


def test_too_many_ipv6_extension_headers_are_skipped(results):
    # Fix: a chain longer than the probe follows used to become a flow labelled
    # with an extension-header number ("ip:60"); now it is not tied to a flow.
    transports = {f["transport"] for f in flows_of(results["ipv6_extension_headers"])}
    assert "ip:60" not in transports and "ip:0" not in transports


def test_valid_ipv6_extension_chain_is_followed(results):
    flows = flows_of(results["ipv6_extension_headers"])
    syn = [f for f in flows if f["server"]["port"] == 443 and f["transport"] == "tcp"]
    assert syn and syn[0]["client"] == {"ip": pcapgen.V6_CLIENT, "port": 50001}
    assert syn[0]["client_guessed"] is False
    assert any(f["server"]["port"] == 444 for f in flows)  # first fragment


def test_fragments(results):
    flows = flows_of(results["fragments"])
    assert any(f["server"]["port"] == 53 for f in flows)  # the first fragment has ports
    # Later fragments carry no ports and are not tied to any flow.
    assert all(f["transport"] in ("udp", "tcp") for f in flows)


def test_vlan_tags_are_followed(results):
    domains = {f["domain"] for f in flows_of(results["vlan_tags"])}
    assert {"vlan.example", "qinq.example"} <= domains


def test_other_link_types(results):
    for name in ("raw_ip", "null_loopback", "linux_sll", "linux_sll2"):
        assert any(f["server"]["port"] == 53 for f in flows_of(results[name])), name


def test_long_names_stay_within_bounds(results):
    # Hardening: the probe copies at most 255 bytes of a name, whatever nDPI
    # hands back. nDPI itself keeps server names shorter than that today.
    flows = flows_of(results["long_names"])
    assert any(f["domain"] for f in flows)
    assert all(len(f["domain"].encode()) <= 255 for f in flows)


def test_wire_length_is_counted_as_reported(results):
    flow = flows_of(results["oversized_wire_length"])[-1]
    assert flow["bytes_up"] == 2 * 0xFFFFFFFF  # 64-bit counters do not wrap


def test_flow_table_never_exceeds_max_flows(tmp_path):
    result = run("-r", str(pcapgen.many_flows(tmp_path / "many.pcap", 500)), "-m", "100")
    assert result.returncode == 0
    snaps = snapshots(result)
    assert all(len(s["flows"]) <= 100 and s["stats"]["flows"] <= 100 for s in snaps)
    assert sum(s["stats"]["untracked"] for s in snaps) == 400

"""On Linux, the probe gives up every capability once its capture is open, and
`flowspool serve` once the probe is running.

Needs root (to open a live capture) and Linux; skipped elsewhere. CI runs it
with sudo and sets FLOWSPOOL_REQUIRE_ROOT_TESTS and FLOWSPOOL_REQUIRE_PROBE, so
there a missing probe or missing root fails instead of skipping.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest
from conftest import probe_path

PROBE = probe_path()
LINUX_ROOT = sys.platform == "linux" and os.geteuid() == 0
if os.environ.get("FLOWSPOOL_REQUIRE_ROOT_TESTS") and not LINUX_ROOT:
    raise RuntimeError("FLOWSPOOL_REQUIRE_ROOT_TESTS is set but this is not root on Linux")
if os.environ.get("FLOWSPOOL_REQUIRE_PROBE") and PROBE is None:
    raise RuntimeError("FLOWSPOOL_REQUIRE_PROBE is set but flowspool-probe was not found")
pytestmark = pytest.mark.skipif(not LINUX_ROOT, reason="needs Linux and root")


def status_fields(pid: int) -> dict[str, str]:
    with open(f"/proc/{pid}/status") as status:
        return dict(line.rstrip("\n").split(":\t", 1) for line in status if ":\t" in line)


@pytest.mark.skipif(PROBE is None, reason="flowspool-probe is not built")
def test_capabilities_dropped_after_opening_the_capture():
    process = subprocess.Popen([str(PROBE), "-i", "lo"], stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, text=True)  # fmt: skip
    try:
        time.sleep(1.5)
        assert process.poll() is None, process.stderr.read()
        fields = status_fields(process.pid)
        for key in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            assert int(fields[key], 16) == 0, f"{key} = {fields[key]}"
        assert fields["NoNewPrivs"].strip() == "1"
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_serve_drops_capabilities_once_the_probe_runs(short_dir, fake_probe, snapshot_lines):
    lines_file = short_dir / "lines.jsonl"
    lines_file.write_bytes(snapshot_lines[0])
    conf = short_dir / "f.conf"
    conf.write_text(
        f"[capture]\ninterface = lo\n[paths]\nprobe = {fake_probe}\nrun_dir = {short_dir / 'run'}\n"
    )
    env = dict(os.environ, FAKE_PROBE_LINES=str(lines_file), FAKE_PROBE_HOLD="1")
    serve = subprocess.Popen([sys.executable, "-m", "flowspool", "serve", "--config", str(conf)],
                             env=env, stderr=subprocess.PIPE, text=True)  # fmt: skip
    try:
        time.sleep(2)
        assert serve.poll() is None, serve.stderr.read()
        fields = status_fields(serve.pid)
        for key in ("CapPrm", "CapEff", "CapAmb"):
            assert int(fields[key], 16) == 0, f"{key} = {fields[key]}"
    finally:
        serve.terminate()
        serve.wait(timeout=10)

from __future__ import annotations

import os
import shutil
import stat
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
DATA = Path(__file__).parent / "data"
sys.path.insert(0, str(Path(__file__).parent))


def probe_path() -> Path | None:
    """The built flowspool-probe, if there is one."""
    configured = os.environ.get("FLOWSPOOL_PROBE")
    candidate = Path(configured) if configured else ROOT / "probe" / "flowspool-probe"
    return candidate if candidate.is_file() and os.access(candidate, os.X_OK) else None


@pytest.fixture
def snapshot_lines() -> list[bytes]:
    return (DATA / "snapshots_v1.jsonl").read_bytes().splitlines(keepends=True)


@pytest.fixture
def short_dir():
    """A temporary folder with a short path: UNIX socket paths are limited to ~100 bytes."""
    path = Path(tempfile.mkdtemp(prefix="fs", dir="/tmp"))
    yield path
    shutil.rmtree(path, ignore_errors=True)


FAKE_PROBE = """#!{python}
# Stands in for flowspool-probe: prints the lines of a file, then holds or exits.
import os, sys, time
for line in open(os.environ["FAKE_PROBE_LINES"], "rb"):
    sys.stdout.buffer.write(line)
    sys.stdout.flush()
    time.sleep(float(os.environ.get("FAKE_PROBE_DELAY", "0")))
if os.environ.get("FAKE_PROBE_HOLD"):
    time.sleep(3600)
sys.exit(int(os.environ.get("FAKE_PROBE_EXIT", "3")))
"""


@pytest.fixture
def fake_probe(short_dir: Path) -> Path:
    path = short_dir / "fake-probe"
    path.write_text(FAKE_PROBE.format(python=sys.executable))
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path

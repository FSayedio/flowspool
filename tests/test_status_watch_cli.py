import asyncio
import io
import json
import threading
import time
from pathlib import Path

import pytest

from flowspool import __version__
from flowspool.cli import main
from flowspool.config import Config
from flowspool.server import SnapshotServer
from flowspool.status import report, service_state
from flowspool.watch import human_bytes, summary_line, watch

ROOT = Path(__file__).resolve().parent.parent

ACTIVE = (
    "ActiveState=active\nSubState=running\n"
    "ActiveEnterTimestamp=Thu 2026-01-01 00:00:00 UTC\nExecMainStatus=0\nMainPID=42\n"
)
FAILED = "ActiveState=failed\nSubState=failed\nActiveEnterTimestamp=\nExecMainStatus=1\nMainPID=0\n"


def _status_file(run_dir: Path, latest_time: float) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "status.json").write_text(
        json.dumps(
            {
                "viewers": 2,
                "latest": {
                    "time": latest_time,
                    "flows": 7,
                    "packets": 90,
                    "dropped": 0,
                    "labeler": "nDPI 6.0.0",
                },
            }  # fmt: skip
        )
    )


def test_service_state_parses_systemctl():
    assert service_state(lambda command: ACTIVE)["MainPID"] == "42"


def test_service_state_without_systemctl():
    def missing(command):
        raise FileNotFoundError

    assert service_state(missing)["ActiveState"].startswith("unknown")


def test_status_healthy(tmp_path):
    config = Config(interface="eth0", run_dir=str(tmp_path))
    _status_file(tmp_path, latest_time=1000.0)
    lines, code = report(config, runner=lambda c: ACTIVE, now=1005.0)
    assert code == 0
    text = "\n".join(lines)
    assert "service      active (running)" in text
    assert "7 flows, 90 packets, 0 dropped" in text
    assert "viewers      2" in text
    assert "nDPI 6.0.0" in text


def test_status_stale_snapshot_is_unhealthy(tmp_path):
    config = Config(interface="eth0", run_dir=str(tmp_path))
    _status_file(tmp_path, latest_time=1000.0)
    lines, code = report(config, runner=lambda c: ACTIVE, now=1100.0)
    assert code == 1
    assert "100 s ago" in "\n".join(lines)


def test_status_failed_service(tmp_path):
    config = Config(interface="eth0", run_dir=str(tmp_path))
    lines, code = report(config, runner=lambda c: FAILED, now=0)
    assert code == 1
    text = "\n".join(lines)
    assert "last exit    status 1" in text
    assert "no status yet" in text


def test_human_bytes():
    assert human_bytes(512) == "512 B"
    assert human_bytes(2048) == "2.0 KB"
    assert human_bytes(5 * 1024**3) == "5.0 GB"


def test_summary_line(snapshot_lines):
    line = summary_line(snapshot_lines[0])
    assert "2 flows (1 ended)" in line
    assert "TLS 42.0 KB" in line


def test_watch_reads_from_server(short_dir, snapshot_lines):
    """watch() connects to a real server running in another thread."""
    ready = threading.Event()
    done = threading.Event()

    def run_server():
        async def scenario():
            server = SnapshotServer(short_dir / "s.sock")
            await server.start()
            server.publish(snapshot_lines[0])
            ready.set()
            await asyncio.sleep(0.3)
            server.publish(snapshot_lines[1])
            while not done.is_set():
                await asyncio.sleep(0.05)
            await server.close()

        asyncio.run(scenario())

    thread = threading.Thread(target=run_server)
    thread.start()
    try:
        assert ready.wait(5)
        out = io.StringIO()
        assert watch(short_dir / "s.sock", count=2, summary=False, out=out) == 0
        assert out.getvalue().encode() == b"".join(snapshot_lines)
    finally:
        done.set()
        thread.join(5)


def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_cli_check_config_ok(capsys):
    assert main(["check-config", "--config", str(ROOT / "config/flowspool.conf.example")]) == 0
    assert "OK (interface eth0" in capsys.readouterr().out


def test_cli_check_config_bad(tmp_path, capsys):
    bad = tmp_path / "bad.conf"
    bad.write_text("[capture]\ninterface = eth0\nspeed = fast\n")
    assert main(["check-config", "--config", str(bad)]) == 2
    assert "unknown setting 'speed'" in capsys.readouterr().err


def test_cli_watch_without_service(short_dir, capsys):
    assert main(["watch", "--socket", str(short_dir / "absent.sock")]) == 1
    assert "Is the service running?" in capsys.readouterr().err


def test_cli_status_prints_report(tmp_path, capsys, monkeypatch):
    conf = tmp_path / "f.conf"
    conf.write_text(f"[capture]\ninterface = eth0\n[paths]\nrun_dir = {tmp_path}\n")
    _status_file(tmp_path, latest_time=time.time())
    monkeypatch.setattr("flowspool.status.run_command", lambda command: ACTIVE)
    assert main(["status", "--config", str(conf)]) == 0
    assert "7 flows" in capsys.readouterr().out

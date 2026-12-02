"""The setup script's checks and dry run, and the systemd unit, without a VM."""

from __future__ import annotations

import configparser
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SETUP = ROOT / "scripts" / "setup.sh"


def os_release(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "os-release"
    path.write_text(text)
    return path


def run_setup(*args: str, release: Path | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if release is not None:
        env["FLOWSPOOL_OS_RELEASE"] = str(release)
    return subprocess.run(
        ["sh", str(SETUP), *args], capture_output=True, text=True, env=env, timeout=60
    )


DEBIAN_13 = 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nID=debian\nVERSION_ID="13"\n'


def test_dry_run_lists_every_step_and_changes_nothing(tmp_path):
    result = run_setup("--dry-run", release=os_release(tmp_path, DEBIAN_13))
    assert result.returncode == 0, result.stderr
    out = result.stdout
    headings = [
        "1. Packages", "2. nDPI 6.0", "3. flowspool-probe", "4. flowspool in",
        "5. flowspool user", "6. Configuration", "8. Gateway mode", "9. Service",
    ]  # fmt: skip
    for heading in headings:
        assert heading in out
    assert "Dry run finished; nothing was changed." in out
    # Every command is shown, none is run.
    assert "\n+ " not in out
    assert "would check the archive's SHA-256" in out or "already built" in out


def test_dry_run_with_capture_user(tmp_path):
    user = os.environ.get("USER") or "root"
    result = run_setup("--dry-run", "--capture-user", user, release=os_release(tmp_path, DEBIAN_13))
    assert result.returncode == 0, result.stderr
    assert f"7. Snapshot and capture permission for {user}" in result.stdout


@pytest.mark.parametrize(
    ("text", "shown"),
    [
        ('ID=ubuntu\nVERSION_ID="24.04"\n', "ubuntu 24.04"),
        ('ID=debian\nVERSION_ID="12"\n', "debian 12"),
        ("ID=fedora\n", "fedora"),
    ],
)
def test_refuses_other_systems(tmp_path, text, shown):
    result = run_setup("--dry-run", release=os_release(tmp_path, text))
    assert result.returncode == 1
    assert shown in result.stderr
    assert "not Debian 13. Nothing was changed." in result.stderr
    assert "== 1." not in result.stdout


def test_refuses_without_os_release(tmp_path):
    result = run_setup("--dry-run", release=tmp_path / "missing")
    assert result.returncode == 1
    assert "only on Debian 13" in result.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="runs as root")
def test_real_run_needs_root(tmp_path):
    result = run_setup(release=os_release(tmp_path, DEBIAN_13))
    assert result.returncode == 1
    assert "run as root" in result.stderr


def test_unknown_option():
    result = run_setup("--frobnicate")
    assert result.returncode == 2
    assert "unknown option" in result.stderr


def test_help():
    result = run_setup("--help")
    assert result.returncode == 0
    assert "--dry-run" in result.stdout


def _unit() -> configparser.ConfigParser:
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str  # keep the case of systemd keys
    parser.read(ROOT / "systemd" / "flowspool.service")
    return parser


def test_service_has_only_capture_capability():
    service = _unit()["Service"]
    assert service["AmbientCapabilities"] == "CAP_NET_RAW"
    assert service["CapabilityBoundingSet"] == "CAP_NET_RAW"
    assert service["NoNewPrivileges"] == "yes"
    assert service["User"] == "flowspool"
    assert service["ProtectSystem"] == "strict"


def test_service_paths_match_setup_script():
    service = _unit()["Service"]
    script = SETUP.read_text()
    assert "PREFIX=/opt/flowspool" in script
    assert service["ExecStart"] == "/opt/flowspool/venv/bin/flowspool serve"
    assert service["RuntimeDirectory"] == "flowspool"  # /run/flowspool, the config default


def test_gateway_service_runs_up_and_down():
    parser = configparser.ConfigParser(interpolation=None, strict=True)
    parser.optionxform = str
    parser.read(ROOT / "systemd" / "flowspool-gateway.service")
    service = parser["Service"]
    assert service["ExecStartPre"] == "/opt/flowspool/venv/bin/flowspool gateway up"
    assert service["ExecStopPost"] == "/opt/flowspool/venv/bin/flowspool gateway down"
    assert "/run/flowspool-gateway/dnsmasq.conf" in service["ExecStart"]
    assert parser["Unit"]["Before"] == "flowspool.service"

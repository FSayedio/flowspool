"""The Mac lab script's options and its refusal to run anywhere but macOS.

The steps themselves change the Mac (with the user's confirmation), so they
are checked with --dry-run on a real Mac, not here.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "mac-lab.sh"


def run(*args: str, uname: str | None = None) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    if uname is not None:
        env["MAC_LAB_UNAME"] = uname
    return subprocess.run(
        ["sh", str(SCRIPT), *args], capture_output=True, text=True, env=env, timeout=60
    )


def test_help():
    result = run("--help")
    assert result.returncode == 0
    for option in ("--dry-run", "--no-router", "--undo", "--adapter"):
        assert option in result.stdout


def test_refuses_off_macos():
    result = run("--dry-run", uname="Linux")
    assert result.returncode == 1
    assert "runs on macOS only" in result.stderr
    assert "== 1." not in result.stdout


def test_unknown_option():
    result = run("--frobnicate")
    assert result.returncode == 2
    assert "unknown option" in result.stderr


def test_adapter_needs_a_name():
    result = run("--adapter")
    assert result.returncode == 2
    assert "needs a name" in result.stderr


def test_socket_vmnet_release_is_pinned():
    text = SCRIPT.read_text()
    assert "SOCKET_VMNET_TAG=v1.2.2" in text
    assert "SOCKET_VMNET_COMMIT=7160c755b3c298f02d8d5d1f1290c4d69a6f26fd" in text

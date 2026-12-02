"""`flowspool status`: is the service running and are snapshots arriving?"""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable
from pathlib import Path

from flowspool.config import Config

SERVICE = "flowspool.service"
_PROPERTIES = ("ActiveState", "SubState", "ActiveEnterTimestamp", "ExecMainStatus", "MainPID")

Runner = Callable[[list[str]], str]


def run_command(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    return result.stdout


def service_state(runner: Runner | None = None, service: str = SERVICE) -> dict[str, str]:
    """Read a service's state from systemd, or report it as unknown."""
    runner = runner or run_command
    command = ["systemctl", "show", service, "--property=" + ",".join(_PROPERTIES)]
    try:
        output = runner(command)
    except FileNotFoundError:
        return {"ActiveState": "unknown (systemctl not found)"}
    state: dict[str, str] = {}
    for line in output.splitlines():
        key, _, value = line.partition("=")
        if key in _PROPERTIES:
            state[key] = value
    return state or {"ActiveState": "unknown"}


def read_status_file(path: Path) -> tuple[dict | None, str | None]:
    try:
        return json.loads(path.read_text(encoding="utf-8")), None
    except FileNotFoundError:
        return None, "no status yet (is the service running?)"
    except PermissionError:
        return None, "cannot read the status file: is this user in the flowspool group?"
    except (OSError, ValueError) as error:
        return None, f"cannot read the status file: {error}"


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}" + ("" if number == 1 else "s")


def _ago(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 120:
        return f"{seconds:.0f} s ago"
    if seconds < 7200:
        return f"{seconds / 60:.0f} min ago"
    return f"{seconds / 3600:.1f} h ago"


def gateway_report(
    config: Config, runner: Runner | None, now: float, run_dir: Path
) -> tuple[list[str], bool]:
    """The gateway lines of the status, and whether the gateway is healthy."""
    from flowspool.gateway import count_leases

    if not config.gateway_enabled:
        return ["gateway      off"], True
    state = service_state(runner, "flowspool-gateway.service")
    active = state.get("ActiveState", "unknown")
    lines = [f"gateway      {active}, {config.gateway_lan} {config.gateway_address}"]
    devices = count_leases(run_dir / "leases", now)
    if devices is None:
        lines.append("devices      unknown (lease file not readable)")
    else:
        lines.append(f"devices      {_count(devices, 'device')} with an address")
    gateway_state, _ = read_status_file(run_dir / "state.json")
    check = (gateway_state or {}).get("dhcp_check")
    if check:
        other = check.get("other_server")
        result = f"another DHCP server at {other}" if other else "no other DHCP server"
        lines.append(f"dhcp check   {result}, {_ago(now - float(check['time']))}")
    return lines, active == "active"


def report(
    config: Config,
    runner: Runner | None = None,
    now: float | None = None,
    gateway_dir: Path | None = None,
) -> tuple[list[str], int]:
    """Return the status lines and the exit code (0 healthy, 1 not)."""
    now = time.time() if now is None else now
    state = service_state(runner)
    active = state.get("ActiveState", "unknown")
    sub = f" ({state['SubState']})" if state.get("SubState") else ""
    lines = [f"service      {active}{sub}"]
    if state.get("ActiveEnterTimestamp"):
        lines.append(f"since        {state['ActiveEnterTimestamp']}")
    if active != "active" and state.get("ExecMainStatus") not in (None, "", "0"):
        lines.append(f"last exit    status {state['ExecMainStatus']}")
    lines.append(f"interface    {config.interface}")
    lines.append(f"interval     {config.snapshot_interval:g} s")
    lines.append(f"socket       {config.socket_path}")

    status, problem = read_status_file(config.status_path)
    fresh = False
    if problem:
        lines.append(f"snapshots    {problem}")
    else:
        assert status is not None
        latest = status.get("latest")
        lines.append(f"viewers      {status.get('viewers', 0)}")
        if latest:
            age = now - float(latest["time"])
            fresh = age <= 2 * config.snapshot_interval
            dropped = latest.get("dropped") or 0
            lines.append(
                f"latest       {_ago(age)}: {_count(latest['flows'], 'flow')}, "
                f"{_count(latest.get('packets') or 0, 'packet')}, {dropped} dropped"
            )
            lines.append(f"labeler      {latest.get('labeler', '')}")
        else:
            lines.append("latest       none yet")
    from flowspool.gateway import RUN_DIR

    gateway_lines, gateway_ok = gateway_report(config, runner, now, gateway_dir or RUN_DIR)
    lines.extend(gateway_lines)
    healthy = active == "active" and fresh and gateway_ok
    return lines, 0 if healthy else 1

"""Reads and checks flow snapshot lines (see SNAPSHOT-FORMAT.md)."""

from __future__ import annotations

import json
from dataclasses import dataclass

FORMAT = "flowsnap"
VERSION = 1


class SnapshotError(ValueError):
    """A line is not a valid version 1 flow snapshot."""


_NUMBER = (int, float)

_TOP = {"format": str, "version": int, "time": _NUMBER, "interval": _NUMBER,
        "source": dict, "flows": list}  # fmt: skip
_SOURCE = {"engine": str, "engine_version": str, "labeler": str, "bytes": str}
_FLOW = {"id": str, "start": _NUMBER, "age": _NUMBER, "transport": str, "client": dict,
         "server": dict, "app": str, "domain": str, "bytes_up": int, "bytes_down": int,
         "ended": bool}  # fmt: skip
_BYTE_UNITS = ("frame", "ip", "payload")


def _is(value: object, kind: type | tuple[type, ...]) -> bool:
    # bool is a subclass of int in Python; never accept it as a number.
    if isinstance(value, bool) and kind is not bool:
        return False
    return isinstance(value, kind)


def _require(obj: dict, fields: dict, where: str) -> None:
    for name, kind in fields.items():
        if name not in obj:
            raise SnapshotError(f"{where}: missing '{name}'")
        if not _is(obj[name], kind):
            raise SnapshotError(f"{where}: '{name}' has the wrong type")


def _check_endpoint(value: dict, where: str) -> None:
    _require(value, {"ip": str, "port": int}, where)
    if not 0 <= value["port"] <= 65535:
        raise SnapshotError(f"{where}: port out of range")


def check_snapshot(snapshot: object) -> dict:
    """Return the snapshot if it follows version 1 of the format; raise otherwise."""
    if not isinstance(snapshot, dict):
        raise SnapshotError("a snapshot must be a JSON object")
    if snapshot.get("format") != FORMAT:
        raise SnapshotError(f"not a flow snapshot (format is {snapshot.get('format')!r})")
    version = snapshot.get("version")
    if _is(version, int) and version > VERSION:
        raise SnapshotError(f"snapshot format version {version} is newer than this program reads")
    _require(snapshot, _TOP, "snapshot")
    if snapshot["version"] != VERSION:
        raise SnapshotError(f"unsupported snapshot format version {snapshot['version']}")
    _require(snapshot["source"], _SOURCE, "source")
    if snapshot["source"]["bytes"] not in _BYTE_UNITS:
        raise SnapshotError("source: 'bytes' must be frame, ip or payload")
    for index, flow in enumerate(snapshot["flows"]):
        where = f"flow {index}"
        if not isinstance(flow, dict):
            raise SnapshotError(f"{where}: must be an object")
        _require(flow, _FLOW, where)
        _check_endpoint(flow["client"], f"{where} client")
        _check_endpoint(flow["server"], f"{where} server")
        if flow["bytes_up"] < 0 or flow["bytes_down"] < 0:
            raise SnapshotError(f"{where}: negative byte count")
    return snapshot


def parse_line(line: str | bytes) -> dict:
    """Parse and check one snapshot line."""
    try:
        snapshot = json.loads(line)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise SnapshotError(f"not valid JSON: {error}") from None
    return check_snapshot(snapshot)


@dataclass(frozen=True)
class Summary:
    """The few facts about a snapshot that `status` and `watch --summary` show."""

    time: float
    flows: int
    ended: int
    packets: int | None
    dropped: int | None
    labeler: str
    interface: str
    top_apps: tuple[tuple[str, int], ...]

    def as_dict(self) -> dict:
        return {
            "time": self.time,
            "flows": self.flows,
            "ended": self.ended,
            "packets": self.packets,
            "dropped": self.dropped,
            "labeler": self.labeler,
            "interface": self.interface,
            "top_apps": [list(item) for item in self.top_apps],
        }


def summarize(snapshot: dict, top: int = 5) -> Summary:
    """Count flows and add up bytes per application."""
    by_app: dict[str, int] = {}
    ended = 0
    for flow in snapshot["flows"]:
        app = flow["app"] or "(unlabelled)"
        by_app[app] = by_app.get(app, 0) + flow["bytes_up"] + flow["bytes_down"]
        ended += flow["ended"]
    ranked = sorted(by_app.items(), key=lambda item: (-item[1], item[0]))[:top]
    stats = snapshot.get("stats") if isinstance(snapshot.get("stats"), dict) else {}
    return Summary(
        time=float(snapshot["time"]),
        flows=len(snapshot["flows"]),
        ended=ended,
        packets=stats.get("packets"),
        dropped=stats.get("dropped"),
        labeler=snapshot["source"]["labeler"],
        interface=str(snapshot["source"].get("interface", "")),
        top_apps=tuple(ranked),
    )

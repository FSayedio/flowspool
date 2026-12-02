"""Connects to the snapshot socket and prints what arrives."""

from __future__ import annotations

import socket
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import TextIO

from flowspool.snapshot import parse_line, summarize


def read_lines(path: Path) -> Iterator[bytes]:
    """Yield snapshot lines from the socket until the server closes it."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.connect(str(path))
        pending = b""
        while True:
            chunk = connection.recv(1 << 20)
            if not chunk:
                return
            pending += chunk
            while b"\n" in pending:
                line, pending = pending.split(b"\n", 1)
                if line:
                    yield line + b"\n"


def human_bytes(count: int) -> str:
    value = float(count)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    raise AssertionError


def summary_line(line: bytes) -> str:
    summary = summarize(parse_line(line), top=3)
    clock = time.strftime("%H:%M:%S", time.localtime(summary.time))
    apps = ", ".join(f"{app} {human_bytes(count)}" for app, count in summary.top_apps) or "-"
    dropped = f", {summary.dropped} dropped" if summary.dropped else ""
    flows = f"{summary.flows} flow" + ("" if summary.flows == 1 else "s")
    return f"{clock}  {flows} ({summary.ended} ended{dropped})  top: {apps}"


def watch(path: Path, count: int | None, summary: bool, out: TextIO = sys.stdout) -> int:
    for shown, line in enumerate(read_lines(path), start=1):
        if summary:
            out.write(summary_line(line) + "\n")
        else:
            out.write(line.decode("utf-8"))
        out.flush()
        if count is not None and shown >= count:
            break
    return 0

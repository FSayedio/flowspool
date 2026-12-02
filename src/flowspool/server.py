"""Runs flowspool-probe and serves its snapshots on a UNIX socket.

Each viewer that connects receives the latest snapshot at once, then every new
one. A short status file beside the socket lets `flowspool status` report on
the service without connecting.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import signal
import sys
import time
from pathlib import Path

from flowspool import __version__
from flowspool.config import Config
from flowspool.privileges import drop_all_capabilities
from flowspool.snapshot import SnapshotError, parse_line, summarize

LINE_LIMIT = 64 * 1024 * 1024
# A viewer that falls this far behind is disconnected rather than buffered.
CLIENT_BUFFER_LIMIT = 16 * 1024 * 1024


class ProbeFailed(RuntimeError):
    """flowspool-probe could not start, stopped, or wrote something invalid."""


def _log(message: str) -> None:
    print(f"flowspool: {message}", file=sys.stderr, flush=True)


class SnapshotServer:
    def __init__(self, socket_path: Path, status_path: Path | None = None) -> None:
        self.socket_path = socket_path
        self.status_path = status_path
        self.latest: bytes | None = None
        self.clients: set[asyncio.StreamWriter] = set()
        self.started = time.time()
        self.snapshots = 0
        self.probe_pid: int | None = None
        self._server: asyncio.base_events.Server | None = None

    async def start(self) -> None:
        with contextlib.suppress(FileNotFoundError):
            self.socket_path.unlink()
        self._server = await asyncio.start_unix_server(self._on_connect, path=str(self.socket_path))
        os.chmod(self.socket_path, 0o660)
        self._write_status(None)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
        for writer in list(self.clients):
            writer.close()
        self.clients.clear()
        with contextlib.suppress(FileNotFoundError):
            self.socket_path.unlink()

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.clients.add(writer)
        if self.latest is not None:
            writer.write(self.latest)
        try:
            # Viewers send nothing; wait until they hang up.
            while await reader.read(4096):
                pass
        except (ConnectionError, OSError):
            pass
        finally:
            self.clients.discard(writer)
            writer.close()

    def publish(self, line: bytes) -> None:
        """Check a snapshot line and pass it to every connected viewer."""
        snapshot = parse_line(line)
        if not line.endswith(b"\n"):
            line += b"\n"
        self.latest = line
        self.snapshots += 1
        for writer in list(self.clients):
            transport = writer.transport
            if transport.is_closing() or transport.get_write_buffer_size() > CLIENT_BUFFER_LIMIT:
                self.clients.discard(writer)
                writer.close()
                continue
            writer.write(line)
        self._write_status(snapshot)

    def _write_status(self, snapshot: dict | None) -> None:
        if self.status_path is None:
            return
        status = {
            "engine_version": __version__,
            "started": self.started,
            "probe_pid": self.probe_pid,
            "snapshots": self.snapshots,
            "viewers": len(self.clients),
            "latest": summarize(snapshot).as_dict() if snapshot is not None else None,
            "latest_bytes": len(self.latest) if self.latest else 0,
        }
        temporary = self.status_path.with_suffix(".tmp")
        temporary.write_text(json.dumps(status) + "\n", encoding="utf-8")
        os.chmod(temporary, 0o640)
        os.replace(temporary, self.status_path)


async def run_probe(
    command: list[str], server: SnapshotServer, drop_capabilities: bool = False
) -> None:
    """Start the probe and publish its lines until it stops.

    With drop_capabilities, this process gives up its capabilities once the
    probe has started (the service does this; tests leave it off).
    """
    try:
        process = await asyncio.create_subprocess_exec(
            *command, stdout=asyncio.subprocess.PIPE, stderr=None, limit=LINE_LIMIT
        )
    except OSError as error:
        raise ProbeFailed(f"cannot start {command[0]}: {error.strerror}") from None
    server.probe_pid = process.pid
    if drop_capabilities:
        # The probe has what it needs; this process never starts another one.
        drop_all_capabilities()
    assert process.stdout is not None
    try:
        while True:
            try:
                line = await process.stdout.readline()
            except ValueError:
                raise ProbeFailed("the probe wrote a line longer than the limit") from None
            if not line:
                break
            try:
                server.publish(line)
            except SnapshotError as error:
                raise ProbeFailed(f"the probe wrote an invalid snapshot: {error}") from None
        code = await process.wait()
        raise ProbeFailed(f"the probe stopped (exit status {code})")
    finally:
        if process.returncode is None:
            process.terminate()
            try:
                await asyncio.wait_for(process.wait(), timeout=5)
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()


async def serve(config: Config, drop_capabilities: bool = False) -> int:
    """Run until stopped by a signal (exit 0) or until the probe fails (exit 1)."""
    Path(config.run_dir).mkdir(parents=True, exist_ok=True)
    server = SnapshotServer(config.socket_path, config.status_path)
    await server.start()
    _log(f"serving snapshots on {config.socket_path} for interface {config.interface}")

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for signo in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signo, stop.set)

    probe = asyncio.create_task(
        run_probe(config.probe_command(__version__), server, drop_capabilities)
    )
    stopper = asyncio.create_task(stop.wait())
    try:
        await asyncio.wait({probe, stopper}, return_when=asyncio.FIRST_COMPLETED)
        if probe.done():
            try:
                probe.result()
            except ProbeFailed as error:
                _log(str(error))
                return 1
            return 1
        _log("stopping")
        return 0
    finally:
        for task in (probe, stopper):
            task.cancel()
        with contextlib.suppress(asyncio.CancelledError, ProbeFailed):
            await probe
        await server.close()

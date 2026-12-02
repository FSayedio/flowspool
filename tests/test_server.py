import asyncio
import json
import os
import signal

import pytest

from flowspool.config import Config
from flowspool.server import ProbeFailed, SnapshotServer, run_probe, serve
from flowspool.snapshot import SnapshotError


async def _read_line(reader: asyncio.StreamReader) -> bytes:
    return await asyncio.wait_for(reader.readline(), timeout=5)


def test_viewer_gets_latest_then_new(short_dir, snapshot_lines):
    async def scenario():
        server = SnapshotServer(short_dir / "s.sock", short_dir / "status.json")
        await server.start()
        assert oct((short_dir / "s.sock").stat().st_mode & 0o777) == "0o660"
        server.publish(snapshot_lines[0])

        reader, writer = await asyncio.open_unix_connection(str(short_dir / "s.sock"))
        assert await _read_line(reader) == snapshot_lines[0]
        await asyncio.sleep(0.05)  # let the server register the viewer
        server.publish(snapshot_lines[1])
        assert await _read_line(reader) == snapshot_lines[1]

        status = json.loads((short_dir / "status.json").read_text())
        assert status["snapshots"] == 2
        assert status["viewers"] == 1
        assert status["latest"]["flows"] == 1

        writer.close()
        await server.close()
        assert not (short_dir / "s.sock").exists()

    asyncio.run(scenario())


def test_several_viewers(short_dir, snapshot_lines):
    async def scenario():
        server = SnapshotServer(short_dir / "s.sock")
        await server.start()
        viewers = [await asyncio.open_unix_connection(str(short_dir / "s.sock")) for _ in range(3)]
        await asyncio.sleep(0.05)
        server.publish(snapshot_lines[0])
        for reader, _ in viewers:
            assert await _read_line(reader) == snapshot_lines[0]
        for _, writer in viewers:
            writer.close()
        await server.close()

    asyncio.run(scenario())


def test_invalid_line_is_rejected(short_dir):
    async def scenario():
        server = SnapshotServer(short_dir / "s.sock")
        await server.start()
        with pytest.raises(SnapshotError):
            server.publish(b'{"format": "other"}\n')
        assert server.latest is None
        await server.close()

    asyncio.run(scenario())


def test_stale_socket_is_replaced(short_dir):
    (short_dir / "s.sock").write_text("left over")

    async def scenario():
        server = SnapshotServer(short_dir / "s.sock")
        await server.start()
        await server.close()

    asyncio.run(scenario())


def test_probe_lines_are_published(short_dir, fake_probe, snapshot_lines, monkeypatch):
    monkeypatch.setenv("FAKE_PROBE_LINES", str(short_dir.parent / "unused"))
    lines_file = short_dir / "lines.jsonl"
    lines_file.write_bytes(b"".join(snapshot_lines))
    monkeypatch.setenv("FAKE_PROBE_LINES", str(lines_file))

    async def scenario():
        server = SnapshotServer(short_dir / "s.sock")
        await server.start()
        with pytest.raises(ProbeFailed, match="exit status 3"):
            await run_probe([str(fake_probe)], server)
        assert server.snapshots == 2
        assert server.latest == snapshot_lines[1]
        await server.close()

    asyncio.run(scenario())


def test_probe_writing_garbage_fails(short_dir, fake_probe, monkeypatch):
    lines_file = short_dir / "lines.jsonl"
    lines_file.write_text("this is not a snapshot\n")
    monkeypatch.setenv("FAKE_PROBE_LINES", str(lines_file))

    async def scenario():
        server = SnapshotServer(short_dir / "s.sock")
        await server.start()
        with pytest.raises(ProbeFailed, match="invalid snapshot"):
            await run_probe([str(fake_probe)], server)
        await server.close()

    asyncio.run(scenario())


def test_missing_probe_fails(short_dir):
    async def scenario():
        server = SnapshotServer(short_dir / "s.sock")
        await server.start()
        with pytest.raises(ProbeFailed, match="cannot start"):
            await run_probe([str(short_dir / "no-such-probe")], server)
        await server.close()

    asyncio.run(scenario())


def _config(short_dir, fake_probe) -> Config:
    return Config(interface="eth0", probe=str(fake_probe), run_dir=str(short_dir / "run"))


def test_serve_exits_1_when_probe_stops(short_dir, fake_probe, snapshot_lines, monkeypatch):
    lines_file = short_dir / "lines.jsonl"
    lines_file.write_bytes(b"".join(snapshot_lines))
    monkeypatch.setenv("FAKE_PROBE_LINES", str(lines_file))
    config = _config(short_dir, fake_probe)
    assert asyncio.run(serve(config)) == 1
    assert not config.socket_path.exists()
    status = json.loads(config.status_path.read_text())
    assert status["snapshots"] == 2


def test_serve_stops_cleanly_on_sigterm(short_dir, fake_probe, snapshot_lines, monkeypatch):
    lines_file = short_dir / "lines.jsonl"
    lines_file.write_bytes(snapshot_lines[0])
    monkeypatch.setenv("FAKE_PROBE_LINES", str(lines_file))
    monkeypatch.setenv("FAKE_PROBE_HOLD", "1")
    config = _config(short_dir, fake_probe)

    async def scenario():
        task = asyncio.create_task(serve(config))
        for _ in range(100):
            if config.status_path.exists() and json.loads(config.status_path.read_text())["latest"]:
                break
            await asyncio.sleep(0.05)
        reader, writer = await asyncio.open_unix_connection(str(config.socket_path))
        assert await _read_line(reader) == snapshot_lines[0]
        writer.close()
        os.kill(os.getpid(), signal.SIGTERM)
        return await asyncio.wait_for(task, timeout=10)

    assert asyncio.run(scenario()) == 0
    assert not config.socket_path.exists()

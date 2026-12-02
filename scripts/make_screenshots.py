"""Draw the README's pictures: docs/screenshots/watch.svg, status.svg and lab.svg.

No real traffic of anyone's own is used. The demo traffic is a timeline merged
from nDPI's public sample captures (tests/cfgs/default/pcap at nDPI tag 6.0),
as flowreel's screenshots are, as if one phone used all those apps in turn.
The captures are downloaded to a temporary folder, checked against fixed
SHA-256 sums, and never stored in the repository. The pictures are drawn from
the output of the real flowspool-probe and the real flowspool code; only the
clock is fixed, and the window chrome is drawn here.

    python scripts/make_screenshots.py            # needs the probe built (probe/Makefile)
"""

from __future__ import annotations

import hashlib
import html
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from flowspool import __version__  # noqa: E402
from flowspool.config import Config  # noqa: E402
from flowspool.snapshot import summarize  # noqa: E402
from flowspool.status import report  # noqa: E402
from flowspool.watch import summary_line  # noqa: E402

BASE = "https://raw.githubusercontent.com/ntop/nDPI/6.0/tests/cfgs/default/pcap/"
# (file, seconds after the start of the demo, SHA-256)
SAMPLES = [
    ("instagram.pcap", 0, "9e328337113dbf369fe6735a648913ee1bce6d74a826e06a0a14459b05ac51a8"),
    ("whatsapp.pcap", 6, "212a217d7465244e214a75fb445db4294b0aa0cdcf343a563aecb305313c9f4d"),
    ("youtube_quic.pcap", 14, "981cc6ec734427cd1cf5cd889bb0905d12d58663e6e7f1d230d69afb5b80b733"),
    ("spotify_tcp.pcap", 20, "88f38c7ffadd30ba7edacadc154c046c3321a20ad162887215304a8db6a2c4b1"),
    ("netflix.pcap", 26, "6aa1d0572fc5beb8efc4cf425d5a3878526a5800e948f343e1b218d482153ccd"),
    ("telegram.pcap", 38, "3f297801ef2f9c7da93de4ad069702206210c5170575104fb881381a406cbf5a"),
    ("reddit.pcap", 46, "99a9a9c073ce47dd01e64c1e42dde997cfc41a6f49e1a64f76e8aea3083b8cac"),
    ("snapchat.pcap", 54, "74fde24965d3eceae84a3723a38bf1962e8827d6febcf88937619ca144a1ebee"),
]
START = 1767276120.0  # 2026-01-01 14:02:00 UTC: the demo's clock
CLOCK_OFFSET = 0
GAP_LIMIT = 3.0  # quiet stretches inside a sample longer than this...
GAP_SHOWN = 0.5  # ...are shortened to this, so years-old samples fit in a minute

OUT = ROOT / "docs" / "screenshots"

# Colours, the same as flowreel's screenshots.
BG = "#1b1b1a"
TEXT = "#d3d1c7"
DIM = "#7a7974"
FAINT = "#5f5e5a"
BLUE = "#85b7eb"
GREEN = "#5dcaa5"
YELLOW = "#fac775"
ORANGE = "#f0997b"
WHITE = "#ffffff"
MONO = "SFMono-Regular,Menlo,Consolas,'DejaVu Sans Mono',monospace"
SANS = "-apple-system,Segoe UI,Helvetica,Arial,sans-serif"
CHAR = 7.8
LINE = 19.0


# --- Captures ------------------------------------------------------------------


def fetch(name: str, digest: str, cache: Path) -> Path:
    path = cache / name
    if not path.exists():
        with urllib.request.urlopen(BASE + name, timeout=60) as response:  # noqa: S310
            path.write_bytes(response.read())
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest and actual != digest:
        raise SystemExit(f"{name}: SHA-256 is {actual}, expected {digest}")
    return path


def read_pcap(path: Path) -> list[tuple[float, bytes, int]]:
    """Packets of a classic pcap file with Ethernet frames: (time, data, wire length)."""
    data = path.read_bytes()
    magic = data[:4]
    formats = {
        b"\xd4\xc3\xb2\xa1": ("<", 1e6),
        b"\xa1\xb2\xc3\xd4": (">", 1e6),
        b"\x4d\x3c\xb2\xa1": ("<", 1e9),
        b"\xa1\xb2\x3c\x4d": (">", 1e9),
    }
    if magic not in formats:
        raise SystemExit(f"{path.name}: not a classic pcap file")
    endian, scale = formats[magic]
    if struct.unpack(endian + "I", data[20:24])[0] != 1:
        raise SystemExit(f"{path.name}: not Ethernet")
    packets = []
    offset = 24
    while offset + 16 <= len(data):
        seconds, fraction, caplen, length = struct.unpack(
            endian + "IIII", data[offset : offset + 16]
        )
        frame = data[offset + 16 : offset + 16 + caplen]
        packets.append((seconds + fraction / scale, frame, length))
        offset += 16 + caplen
    return packets


def merged_capture(cache: Path) -> Path:
    """One timeline: each sample starts at its offset, with long quiet stretches shortened."""
    timeline: list[tuple[float, bytes, int]] = []
    for name, offset, digest in SAMPLES:
        packets = sorted(read_pcap(fetch(name, digest, cache)), key=lambda p: p[0])
        clock = START + offset
        previous = packets[0][0]
        for when, frame, length in packets:
            gap = when - previous
            clock += GAP_SHOWN if gap > GAP_LIMIT else max(gap, 0.0)
            previous = when
            timeline.append((clock, frame, length))
    timeline.sort(key=lambda p: p[0])
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for when, frame, length in timeline:
        seconds = int(when)
        out.append(struct.pack("<IIII", seconds, int((when - seconds) * 1e6), len(frame), length))
        out.append(frame)
    path = cache / "demo.pcap"
    path.write_bytes(b"".join(out))
    return path


def snapshots(capture: Path) -> list[dict]:
    probe = os.environ.get("FLOWSPOOL_PROBE", str(ROOT / "probe" / "flowspool-probe"))
    result = subprocess.run(
        [probe, "-r", str(capture), "-E", __version__],
        capture_output=True, text=True, check=True,
    )  # fmt: skip
    return [json.loads(line) for line in result.stdout.splitlines()]


def clock(when: float) -> str:
    seconds = int(when + CLOCK_OFFSET) % 86400
    return f"{seconds // 3600:02d}:{seconds // 60 % 60:02d}:{seconds % 60:02d}"


# --- Drawing ---------------------------------------------------------------------

Span = tuple[str, str, bool]  # text, colour, bold


def text_line(spans: list[Span], x: float, y: float, extra: str = "") -> str:
    parts = []
    column = 0
    for text, colour, bold in spans:
        if text.strip():
            # Place each piece by its column, without leading or trailing spaces,
            # so renderers that collapse spaces still line everything up.
            lead = len(text) - len(text.lstrip())
            weight = ' font-weight="bold"' if bold else ""
            parts.append(
                f'<text x="{x + (column + lead) * CHAR:.1f}" y="{y:.1f}" fill="{colour}"{weight}>'
                f"{html.escape(text.strip())}</text>"
            )
        column += len(text)
    return f"<g{extra}>{''.join(parts)}</g>"


def window(title: str, rows: list[list[Span]], animate: list[float] | None = None,
           cycle: float = 0.0) -> str:  # fmt: skip
    columns = max(sum(len(text) for text, _, _ in row) for row in rows)
    width = int(columns * CHAR + 40)
    height = int(len(rows) * LINE + 62)
    style = ""
    if animate:
        rules = []
        for index, start in enumerate(animate):
            appear = start / cycle * 100
            rules.append(
                f"@keyframes l{index}{{0%,{max(appear - 0.01, 0):.2f}%{{opacity:0}}"
                f"{appear:.2f}%,97%{{opacity:1}}100%{{opacity:0}}}}"
                f".l{index}{{animation:l{index} {cycle:.1f}s infinite;opacity:0}}"
            )
        style = f"<style>{''.join(rules)}</style>"
    body = []
    for index, row in enumerate(rows):
        extra = f' class="l{index}"' if animate else ""
        body.append(text_line(row, 20, 56 + index * LINE, extra))
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}">{style}'
        f'<rect width="100%" height="100%" rx="10" fill="{BG}"/>'
        f'<circle cx="20" cy="20" r="6" fill="#ff5f57"/><circle cx="40" cy="20" r="6" '
        f'fill="#febc2e"/><circle cx="60" cy="20" r="6" fill="#28c840"/>'
        f'<text x="{width / 2:.0f}" y="24" fill="{DIM}" font-family="{SANS}" font-size="12" '
        f'text-anchor="middle">{html.escape(title)}</text>'
        f'<g font-family="{MONO}" font-size="13" xml:space="preserve">{"".join(body)}</g></svg>\n'
    )


def prompt(command: str) -> list[Span]:
    return [("$ ", FAINT, False), (command, WHITE, True)]


SUMMARY = re.compile(r"^(\S+)  (\d+ flows?) \((.*?)\)  top: (.*)$")


def summary_spans(line: str) -> list[Span]:
    match = SUMMARY.match(line)
    if not match:
        return [(line, TEXT, False)]
    when, flows, ended, apps = match.groups()
    spans: list[Span] = [(when, BLUE, True), ("  ", TEXT, False), (flows, WHITE, False),
                         (f" ({ended})", DIM, False), ("  top: ", FAINT, False)]  # fmt: skip
    for index, item in enumerate(apps.split(", ")):
        rest, _, unit = item.rpartition(" ")  # "TLS.YouTube 174.3 KB"
        name, _, number = rest.rpartition(" ")
        if index:
            spans.append((", ", FAINT, False))
        spans += [(name, GREEN, False), (" ", TEXT, False), (f"{number} {unit}", YELLOW, False)]
    return spans


def watch_picture(snaps: list[dict]) -> str:
    rows = [prompt("flowspool watch --summary")]
    for snapshot in snaps:
        line = summary_line(json.dumps(snapshot).encode())
        line = clock(snapshot["time"]) + line[8:]
        rows.append(summary_spans(line))
    times = [0.2] + [1.2 + index * 0.9 for index in range(len(rows) - 1)]
    cycle = times[-1] + 5.0
    return window("flowspool watch --summary  (inside the VM)", rows, times, cycle)


def status_picture(snaps: list[dict]) -> str:
    busiest = max(snaps, key=lambda s: len(s["flows"]))
    config = Config(interface="lima0", gateway_enabled=True, gateway_lan="lima0",
                    gateway_uplink="eth0")  # fmt: skip
    now = busiest["time"] + 3
    with tempfile.TemporaryDirectory() as folder:
        run_dir = Path(folder) / "run"
        gateway_dir = Path(folder) / "gateway"
        run_dir.mkdir()
        gateway_dir.mkdir()
        config = Config(**{**config.__dict__, "run_dir": str(run_dir)})
        (run_dir / "status.json").write_text(json.dumps(
            {"viewers": 1, "latest": summarize(busiest).as_dict()}
        ))  # fmt: skip
        (gateway_dir / "leases").write_text(
            f"{int(now) + 40000} 02:00:00:00:00:0a 10.42.0.123 phone *\n"
            f"{int(now) + 30000} 02:00:00:00:00:0b 10.42.0.147 tablet *\n"
        )
        (gateway_dir / "state.json").write_text(
            json.dumps({"dhcp_check": {"time": now - 125, "other_server": None}})
        )
        systemd = (
            "ActiveState=active\nSubState=running\n"
            "ActiveEnterTimestamp=Thu 2026-01-01 14:01:52 UTC\nExecMainStatus=0\n"
        )
        lines, _ = report(config, runner=lambda command: systemd, now=now, gateway_dir=gateway_dir)
        # Show the real location, not this temporary folder.
        lines = [line.replace(str(run_dir), "/run/flowspool") for line in lines]
    rows = [prompt("flowspool status")]
    for line in lines:
        label, value = line[:13], line[13:]
        colour = TEXT
        if value.startswith("active"):
            rows.append([(label, DIM, False), ("active", GREEN, True), (value[6:], TEXT, False)])
            continue
        if label.startswith("latest") or label.startswith("devices"):
            colour = YELLOW
        rows.append([(label, DIM, False), (value, colour, False)])
    return window("flowspool status", rows)


def box(x: float, y: float, w: float, h: float, title: str, lines: list[str],
        colour: str = BLUE) -> str:  # fmt: skip
    parts = [f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="#242423" '
             f'stroke="{colour}" stroke-width="1.5"/>',
             f'<text x="{x + w / 2}" y="{y + 24}" fill="{WHITE}" font-weight="bold" '
             f'text-anchor="middle">{html.escape(title)}</text>']  # fmt: skip
    for index, line in enumerate(lines):
        parts.append(
            f'<text x="{x + w / 2}" y="{y + 44 + index * 17}" fill="{DIM}" font-size="12" '
            f'text-anchor="middle">{html.escape(line)}</text>'
        )
    return "".join(parts)


def arrow(x1: float, y1: float, x2: float, y2: float, label: str = "", colour: str = FAINT) -> str:
    mid = (x1 + x2) / 2
    text = (
        f'<text x="{mid}" y="{min(y1, y2) - 8}" fill="{DIM}" font-size="11" '
        f'text-anchor="middle">{html.escape(label)}</text>'
        if label
        else ""
    )
    return (
        f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{colour}" stroke-width="1.5" '
        f'marker-end="url(#head)"/>{text}'
    )


def lab_picture() -> str:
    width, height = 980, 300
    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="{SANS}" font-size="13">',
        f'<defs><marker id="head" markerWidth="8" markerHeight="8" refX="7" refY="4" '
        f'orient="auto"><path d="M0,0 L8,4 L0,8 z" fill="{FAINT}"/></marker></defs>',
        f'<rect width="100%" height="100%" rx="10" fill="{BG}"/>',
        f'<text x="{width / 2}" y="30" fill="{DIM}" font-size="12" text-anchor="middle">'
        "The Mac lab: the VM is the gateway for the test router's devices</text>",
        box(20, 70, 130, 90, "Phone", ["on the router's", "Wi-Fi"], GREEN),
        arrow(150, 115, 200, 115, "Wi-Fi"),
        box(200, 70, 150, 90, "Test router", ["DHCP off", "(access point)"]),
        arrow(350, 115, 400, 115, "cable"),
        box(400, 60, 400, 180, "Mac", [], FAINT),
        box(420, 100, 110, 80, "USB Ethernet", ["IP off on", "the Mac"]),
        arrow(530, 140, 570, 140, "bridge"),
        box(
            570,
            90,
            210,
            130,
            "VM: flowspool",
            [
                "lima0 10.42.0.1",
                "hands out addresses",
                "watches every flow",
                "eth0 to the internet",
            ],
            GREEN,
        ),  # fmt: skip
        arrow(800, 155, 850, 155),
        box(850, 120, 110, 70, "Internet", ["via the Mac's", "Wi-Fi"]),
        f'<text x="675" y="270" fill="{YELLOW}" font-size="12" text-anchor="middle">'
        "flowspool watch · flowspool status · a viewer such as flowlens</text>",
        arrow(675, 222, 675, 254),
        "</svg>\n",
    ]
    return "".join(parts)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="flowspool-screenshots-") as folder:
        snaps = snapshots(merged_capture(Path(folder)))
    snaps = [s for s in snaps if s["flows"]][:8]
    (OUT / "watch.svg").write_text(watch_picture(snaps))
    (OUT / "status.svg").write_text(status_picture(snaps))
    (OUT / "lab.svg").write_text(lab_picture())
    for name in ("watch.svg", "status.svg", "lab.svg"):
        print(f"wrote docs/screenshots/{name} ({(OUT / name).stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())

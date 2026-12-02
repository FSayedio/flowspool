"""Gateway mode: make this machine the gateway for devices on a second interface.

`up` and `down` are run by flowspool-gateway.service as root. Devices on the
LAN interface get an address and DNS from dnsmasq, and their traffic is
forwarded to the uplink with address translation. Nothing is filtered, blocked
or rewritten. See DECISIONS.md ("Gateway mode") for each step and why.

Everything that touches the system goes through a `System` object, so the
order of steps, and the undoing of them, can be tested without root.
"""

from __future__ import annotations

import json
import os
import random
import shutil
import socket
import struct
import subprocess
import time
from dataclasses import dataclass
from ipaddress import IPv4Address
from pathlib import Path

from flowspool.config import Config

RUN_DIR = Path("/run/flowspool-gateway")
NETWORKD_FILE = Path("/run/systemd/network/05-flowspool-lan.network")
FORWARD_FILE = Path("/proc/sys/net/ipv4/ip_forward")
NFT_TABLE = "flowspool_gateway"
UPSTREAM_RESOLV = "/run/systemd/resolve/resolv.conf"


class GatewayError(RuntimeError):
    """Gateway mode cannot start, or a step failed."""


# ---------------------------------------------------------------------------
# Generated files


def dnsmasq_conf(config: Config, run_dir: Path = RUN_DIR) -> str:
    interface = config.gateway_interface
    first, last = config.gateway_range
    return "\n".join(
        [
            "# Written by flowspool gateway up; regenerated each time the gateway starts.",
            f"interface={config.gateway_lan}",
            "bind-interfaces",
            f"dhcp-range={first},{last},{config.gateway_lease_time}",
            f"dhcp-option=option:router,{interface.ip}",
            f"dhcp-option=option:dns-server,{interface.ip}",
            "dhcp-authoritative",
            f"dhcp-leasefile={run_dir / 'leases'}",
            f"pid-file={run_dir / 'dnsmasq.pid'}",
            f"resolv-file={UPSTREAM_RESOLV}",
            "no-hosts",
            "domain-needed",
            "bogus-priv",
            "",
        ]
    )


def nft_ruleset(config: Config) -> str:
    network = config.gateway_interface.network
    return "\n".join(
        [
            f"table ip {NFT_TABLE} {{",
            "  chain postrouting {",
            "    type nat hook postrouting priority srcnat;",
            f'    ip saddr {network} oifname "{config.gateway_uplink}" masquerade',
            "  }",
            "}",
            "",
        ]
    )


def networkd_file(config: Config) -> str:
    return "\n".join(
        [
            "# Written by flowspool gateway up: systemd-networkd leaves the gateway's",
            "# LAN interface alone while the gateway runs. Removed by gateway down.",
            "[Match]",
            f"Name={config.gateway_lan}",
            "",
            "[Link]",
            "Unmanaged=yes",
            "",
        ]
    )


# ---------------------------------------------------------------------------
# Checking for another DHCP server (RFC 2131)

DHCP_MAGIC = b"\x63\x82\x53\x63"


def build_discover(mac: bytes, xid: int) -> bytes:
    """A DHCPDISCOVER asking for a broadcast reply, as a BOOTP payload."""
    header = struct.pack(
        "!BBBBIHH4s4s4s4s16s64s128s",
        1, 1, 6, 0, xid, 0, 0x8000,
        b"\0" * 4, b"\0" * 4, b"\0" * 4, b"\0" * 4,
        mac.ljust(16, b"\0"), b"\0" * 64, b"\0" * 128,
    )  # fmt: skip
    options = DHCP_MAGIC + bytes([53, 1, 1, 55, 3, 1, 3, 6, 255])
    return (header + options).ljust(300, b"\0")


def parse_offer(payload: bytes, xid: int) -> str | None:
    """The offering server's address if payload is a DHCPOFFER for xid, else None."""
    if len(payload) < 240 or payload[0] != 2 or payload[236:240] != DHCP_MAGIC:
        return None
    if struct.unpack("!I", payload[4:8])[0] != xid:
        return None
    message_type = None
    server = None
    index = 240
    while index < len(payload):
        code = payload[index]
        if code == 255:
            break
        if code == 0:
            index += 1
            continue
        if index + 1 >= len(payload):
            break
        length = payload[index + 1]
        value = payload[index + 2 : index + 2 + length]
        if code == 53 and length == 1:
            message_type = value[0]
        elif code == 54 and length == 4:
            server = str(IPv4Address(value))
        index += 2 + length
    if message_type != 2:
        return None
    return server or str(IPv4Address(payload[20:24]))  # siaddr


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def discover_frame(mac: bytes, xid: int) -> bytes:
    """An Ethernet broadcast frame carrying the DHCPDISCOVER from 0.0.0.0."""
    bootp = build_discover(mac, xid)
    udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bootp
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0, b"\0" * 4, b"\xff" * 4
    )
    ip = ip[:10] + struct.pack("!H", _checksum(ip)) + ip[12:]
    return b"\xff" * 6 + mac + b"\x08\x00" + ip + udp


def offer_in_frame(frame: bytes, xid: int) -> str | None:
    """Find a DHCPOFFER for xid in an Ethernet frame, if there is one."""
    if len(frame) < 14 + 20 + 8 or frame[12:14] != b"\x08\x00":
        return None
    ip = frame[14:]
    header = (ip[0] & 0x0F) * 4
    if ip[9] != 17 or len(ip) < header + 8:
        return None
    dport = struct.unpack("!H", ip[header + 2 : header + 4])[0]
    if dport != 68:
        return None
    return parse_offer(ip[header + 8 :], xid)


def probe_dhcp(interface: str, mac: bytes, timeout: float = 3.0) -> str | None:
    """Ask for an address on interface; return the first server that offers one.

    Uses a packet socket (Linux, root), so it works on an interface without an
    address and sends from 0.0.0.0, as a real DHCP client does.
    """
    xid = random.getrandbits(32)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800)) as sock:
        sock.bind((interface, 0))
        sock.settimeout(0.2)
        sock.send(discover_frame(mac, xid))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                frame = sock.recv(2048)
            except TimeoutError:
                continue
            server = offer_in_frame(frame, xid)
            if server:
                return server
    return None


# ---------------------------------------------------------------------------
# The system, behind one object so tests can replace it


class System:
    """The real system. Tests use a fake with the same methods."""

    def run(self, command: list[str]) -> tuple[int, str]:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
        return result.returncode, (result.stdout + result.stderr).strip()

    def exists(self, path: Path) -> bool:
        return path.exists()

    def read(self, path: Path) -> str:
        return path.read_text(encoding="utf-8")

    def write(self, path: Path, text: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def remove(self, path: Path) -> None:
        path.unlink(missing_ok=True)

    def which(self, program: str) -> str | None:
        return shutil.which(program, path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")

    def mac_address(self, interface: str) -> bytes:
        text = Path(f"/sys/class/net/{interface}/address").read_text().strip()
        return bytes.fromhex(text.replace(":", ""))

    def probe_dhcp(self, interface: str, mac: bytes) -> str | None:
        return probe_dhcp(interface, mac)


@dataclass
class Gateway:
    config: Config
    system: System
    run_dir: Path = RUN_DIR

    @property
    def state_path(self) -> Path:
        return self.run_dir / "state.json"

    # -- helpers ------------------------------------------------------------

    def _run(self, command: list[str], what: str) -> str:
        code, output = self.system.run(command)
        if code != 0:
            raise GatewayError(f"{what} failed: {' '.join(command)}: {output or f'exit {code}'}")
        return output

    def _load_state(self) -> dict:
        try:
            return json.loads(self.system.read(self.state_path))
        except (FileNotFoundError, ValueError):
            return {}

    def _save_state(self, state: dict) -> None:
        self.system.write(self.state_path, json.dumps(state) + "\n")

    def _service_active(self, name: str) -> bool:
        code, _ = self.system.run(["systemctl", "is-active", "--quiet", name])
        return code == 0

    # -- check --------------------------------------------------------------

    def check(self) -> str | None:
        """Return the address of another DHCP server on the LAN interface, or None."""
        mac = self.system.mac_address(self.config.gateway_lan)
        return self.system.probe_dhcp(self.config.gateway_lan, mac)

    # -- up and down ---------------------------------------------------------

    def up(self) -> list[str]:
        """Turn the gateway on. On any failure, undo what was done and raise."""
        config = self.config
        done: list[str] = []
        state: dict = {"started": time.time()}
        self._save_state(state)
        try:
            for interface in (config.gateway_lan, config.gateway_uplink):
                if not self.system.exists(Path(f"/sys/class/net/{interface}")):
                    raise GatewayError(f"there is no interface named {interface}")
            for program in ("dnsmasq", "nft", "ip"):
                if not self.system.which(program):
                    raise GatewayError(f"{program} is not installed (run scripts/setup.sh)")

            # 1. Another DHCP server on that cable means it is the wrong network.
            other = self.check()
            state["dhcp_check"] = {"time": time.time(), "other_server": other}
            self._save_state(state)
            if other:
                raise GatewayError(
                    f"another DHCP server ({other}) answers on {config.gateway_lan}. "
                    "This cable is on a network that already hands out addresses; "
                    "gateway mode will not start there."
                )
            done.append("no other DHCP server answers")

            # 2. Stop the machine asking for an address on the LAN side.
            if self._service_active("NetworkManager"):
                _, managed = self.system.run(
                    ["nmcli", "-g", "GENERAL.STATE", "device", "show", config.gateway_lan]
                )
                if "unmanaged" not in managed:
                    raise GatewayError(
                        f"NetworkManager manages {config.gateway_lan}; gateway mode supports "
                        "systemd-networkd or an unmanaged interface"
                    )
            if self._service_active("systemd-networkd"):
                self.system.write(NETWORKD_FILE, networkd_file(config))
                state["networkd_file"] = True
                self._save_state(state)
                self._run(["networkctl", "reload"], "reloading systemd-networkd")
                done.append(f"systemd-networkd leaves {config.gateway_lan} alone")

            # 3. The LAN side's address, with no gateway on it.
            address = str(config.gateway_interface)
            self._run(["ip", "link", "set", config.gateway_lan, "up"], "bringing the interface up")
            self._run(
                ["ip", "-4", "address", "flush", "dev", config.gateway_lan], "clearing addresses"
            )
            state["address"] = address
            self._save_state(state)
            self._run(
                ["ip", "address", "replace", address, "dev", config.gateway_lan],
                "setting the address",
            )
            done.append(f"{config.gateway_lan} has address {address}")

            # 4. Forwarding, on only while the gateway runs.
            state["forward_before"] = self.system.read(FORWARD_FILE).strip()
            self._save_state(state)
            self.system.write(FORWARD_FILE, "1\n")
            done.append("IPv4 forwarding is on")

            # 5. Address translation towards the uplink, in a table of its own.
            nft_path = self.run_dir / "nat.nft"
            self.system.write(nft_path, nft_ruleset(config))
            self.system.run(["nft", "delete", "table", "ip", NFT_TABLE])  # left over? ignore
            state["nft"] = True
            self._save_state(state)
            self._run(["nft", "-f", str(nft_path)], "adding address translation")
            done.append(f"address translation to {config.gateway_uplink}")

            # 6. dnsmasq's settings; the service starts dnsmasq next.
            self.system.write(self.run_dir / "dnsmasq.conf", dnsmasq_conf(config, self.run_dir))
            first, last = config.gateway_range
            done.append(f"dnsmasq will hand out {first} to {last}")
        except Exception:
            self.down()
            raise
        return done

    def down(self) -> list[str]:
        """Turn the gateway off. Safe to run at any point, even after a partial up."""
        config = self.config
        state = self._load_state()
        done: list[str] = []
        self.system.run(["nft", "delete", "table", "ip", NFT_TABLE])
        done.append("address translation removed")
        before = state.get("forward_before")
        if before is not None:
            self.system.write(FORWARD_FILE, f"{before}\n")
            done.append(f"IPv4 forwarding set back to {before}")
        address = state.get("address") or str(config.gateway_interface)
        self.system.run(["ip", "address", "del", address, "dev", config.gateway_lan])
        done.append(f"address {address} removed")
        if state.get("networkd_file") or self.system.exists(NETWORKD_FILE):
            self.system.remove(NETWORKD_FILE)
            self.system.run(["networkctl", "reload"])
            done.append(f"systemd-networkd manages {config.gateway_lan} again")
        self.system.remove(self.state_path)
        return done


def count_leases(path: Path, now: float | None = None) -> int | None:
    """Devices holding an address, from dnsmasq's lease file; None if unreadable."""
    now = time.time() if now is None else now
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    count = 0
    for line in lines:
        fields = line.split()
        if fields and fields[0].isdigit() and (int(fields[0]) == 0 or int(fields[0]) > now):
            count += 1
    return count

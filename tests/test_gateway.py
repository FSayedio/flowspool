"""Gateway mode without root or a VM: settings, generated files, the DHCP check's
packets, and the order and undoing of `up` and `down` against a fake system.

All addresses are from RFC 5737 (documentation ranges).
"""

from __future__ import annotations

import json
import struct
from pathlib import Path

import pytest

from flowspool import gateway
from flowspool.cli import main
from flowspool.config import ConfigError, parse_config
from flowspool.status import report

GATEWAY_CONF = """
[capture]
interface = lan0
[gateway]
enabled = true
lan_interface = lan0
uplink_interface = wan0
address = 192.0.2.1/24
dhcp_range = 192.0.2.100-192.0.2.199
lease_time = 1h
"""


@pytest.fixture
def config():
    return parse_config(GATEWAY_CONF)


# --- settings ---------------------------------------------------------------


def test_gateway_settings(config):
    assert config.gateway_enabled
    assert str(config.gateway_interface) == "192.0.2.1/24"
    assert [str(a) for a in config.gateway_range] == ["192.0.2.100", "192.0.2.199"]


def test_defaults_are_valid_when_off():
    config = parse_config("[capture]\ninterface = eth0\n")
    assert not config.gateway_enabled
    assert config.gateway_address == "10.42.0.1/24"


@pytest.mark.parametrize(
    ("change", "message"),
    [
        (("lan_interface = lan0", ""), "lan_interface is required"),
        (("uplink_interface = wan0", "uplink_interface = lan0"), "must differ"),
        (("interface = lan0\n[gateway]", "interface = eth9\n[gateway]"), "must be lan0"),
        (("192.0.2.1/24", "8.8.8.1/24"), "private range"),
        (("192.0.2.1/24", "192.0.2.0/24"), "not usable"),
        (("192.0.2.1/24", "2001:db8::1/64"), "IPv4"),
        (("192.0.2.1/24", "192.0.2.1/31"), "/30 or larger"),
        (("192.0.2.100-192.0.2.199", "192.0.2.1-192.0.2.50"), "must not include"),
        (("192.0.2.100-192.0.2.199", "192.0.2.199-192.0.2.100"), "run upwards"),
        (("192.0.2.100-192.0.2.199", "192.0.2.100-198.51.100.9"), "run upwards"),
        (("192.0.2.100-192.0.2.199", "lots"), "must look like"),
        (("lease_time = 1h", "lease_time = 1m"), "at least 2 minutes"),
        (("lease_time = 1h", "lease_time = soon"), "such as 12h"),
        (("lan_interface = lan0", "lan_interface = lan 0"), "not an interface name"),
    ],
)
def test_gateway_mistakes(change, message):
    old, new = change
    with pytest.raises(ConfigError, match=message):
        parse_config(GATEWAY_CONF.replace(old, new, 1))


# --- generated files ----------------------------------------------------------


def test_dnsmasq_conf(config):
    text = gateway.dnsmasq_conf(config, Path("/run/x"))
    lines = text.splitlines()
    for expected in (
        "interface=lan0",
        "bind-interfaces",
        "dhcp-range=192.0.2.100,192.0.2.199,1h",
        "dhcp-option=option:router,192.0.2.1",
        "dhcp-option=option:dns-server,192.0.2.1",
        "dhcp-authoritative",
        "dhcp-leasefile=/run/x/leases",
        "resolv-file=/run/systemd/resolve/resolv.conf",
        "no-hosts",
    ):
        assert expected in lines
    assert not any(line.startswith("log-queries") for line in lines)


def test_nft_ruleset_only_translates(config):
    text = gateway.nft_ruleset(config)
    assert 'ip saddr 192.0.2.0/24 oifname "wan0" masquerade' in text
    assert "table ip flowspool_gateway" in text
    for word in ("drop", "reject", "filter", "forward"):
        assert word not in text


def test_networkd_file(config):
    text = gateway.networkd_file(config)
    assert "Name=lan0" in text and "Unmanaged=yes" in text


# --- DHCP check packets (RFC 2131) -------------------------------------------

MAC = bytes.fromhex("020000000001")


def test_discover_packet():
    packet = gateway.build_discover(MAC, 0x01020304)
    assert len(packet) == 300
    assert packet[0] == 1 and packet[1] == 1 and packet[2] == 6
    assert struct.unpack("!I", packet[4:8])[0] == 0x01020304
    assert struct.unpack("!H", packet[10:12])[0] == 0x8000  # broadcast reply
    assert packet[28:34] == MAC
    assert packet[236:240] == gateway.DHCP_MAGIC
    assert packet[240:243] == bytes([53, 1, 1])  # DHCPDISCOVER


def test_discover_frame_has_valid_ip_header():
    frame = gateway.discover_frame(MAC, 7)
    assert frame[:6] == b"\xff" * 6 and frame[6:12] == MAC
    ip = frame[14:34]
    assert ip[12:16] == b"\0\0\0\0" and ip[16:20] == b"\xff\xff\xff\xff"
    assert gateway._checksum(ip) == 0  # a correct header sums to zero


def offer(xid: int, server: str = "192.0.2.254", message_type: int = 2) -> bytes:
    header = bytearray(gateway.build_discover(MAC, xid)[:236])
    header[0] = 2  # reply
    options = gateway.DHCP_MAGIC + bytes([53, 1, message_type, 54, 4])
    options += bytes(int(part) for part in server.split(".")) + b"\xff"
    return bytes(header) + options


def test_parse_offer():
    assert gateway.parse_offer(offer(9), 9) == "192.0.2.254"
    assert gateway.parse_offer(offer(9), 10) is None  # someone else's
    assert gateway.parse_offer(offer(9, message_type=5), 9) is None  # an ACK, not an offer
    assert gateway.parse_offer(b"short", 9) is None


def test_offer_in_frame():
    payload = offer(5)
    udp = struct.pack("!HHHH", 67, 68, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                     bytes([192, 0, 2, 254]), b"\xff" * 4)  # fmt: skip
    frame = b"\xff" * 6 + MAC + b"\x08\x00" + ip + udp
    assert gateway.offer_in_frame(frame, 5) == "192.0.2.254"
    other_port = frame[:36] + struct.pack("!H", 69) + frame[38:]
    assert gateway.offer_in_frame(other_port, 5) is None


# --- up and down against a fake system ---------------------------------------


class FakeSystem:
    def __init__(self, other_server=None, failing=None, active=("systemd-networkd",)):
        self.commands: list[list[str]] = []
        self.files: dict[Path, str] = {gateway.FORWARD_FILE: "0\n"}
        self.other_server = other_server
        self.failing = failing or ()
        self.active = set(active)
        self.interfaces = {"lan0", "wan0"}

    def run(self, command):
        self.commands.append(command)
        if command[:3] == ["systemctl", "is-active", "--quiet"]:
            return (0 if command[3] in self.active else 3), ""
        if command[:2] == ["nmcli", "-g"]:
            return 0, "100 (connected)"
        if " ".join(command) in self.failing:
            return 1, "simulated failure"
        return 0, ""

    def exists(self, path):
        if str(path).startswith("/sys/class/net/"):
            return Path(path).name in self.interfaces
        return Path(path) in self.files

    def read(self, path):
        if Path(path) not in self.files:
            raise FileNotFoundError(path)
        return self.files[Path(path)]

    def write(self, path, text):
        self.files[Path(path)] = text

    def remove(self, path):
        self.files.pop(Path(path), None)

    def which(self, program):
        return f"/usr/sbin/{program}"

    def mac_address(self, interface):
        return MAC

    def probe_dhcp(self, interface, mac):
        return self.other_server

    def changing_commands(self):
        return [c for c in self.commands if c[0] in ("ip", "nft", "networkctl")]


def test_up_then_down_leaves_nothing(config, tmp_path):
    system = FakeSystem()
    gw = gateway.Gateway(config, system, run_dir=tmp_path)
    steps = gw.up()
    assert steps[0] == "no other DHCP server answers"
    assert system.files[gateway.FORWARD_FILE] == "1\n"
    assert "Unmanaged=yes" in system.files[gateway.NETWORKD_FILE]
    assert "interface=lan0" in system.files[tmp_path / "dnsmasq.conf"]
    order = [" ".join(c) for c in system.changing_commands()]
    assert order == [
        "networkctl reload",
        "ip link set lan0 up",
        "ip -4 address flush dev lan0",
        "ip address replace 192.0.2.1/24 dev lan0",
        "nft delete table ip flowspool_gateway",
        f"nft -f {tmp_path / 'nat.nft'}",
    ]
    state = json.loads(system.files[tmp_path / "state.json"])
    assert state["forward_before"] == "0" and state["dhcp_check"]["other_server"] is None

    system.commands.clear()
    gw.down()
    assert system.files[gateway.FORWARD_FILE] == "0\n"
    assert gateway.NETWORKD_FILE not in system.files
    assert (tmp_path / "state.json") not in system.files
    assert [" ".join(c) for c in system.changing_commands()] == [
        "nft delete table ip flowspool_gateway",
        "ip address del 192.0.2.1/24 dev lan0",
        "networkctl reload",
    ]


def test_another_dhcp_server_stops_everything(config, tmp_path):
    system = FakeSystem(other_server="192.0.2.254")
    with pytest.raises(gateway.GatewayError, match=r"another DHCP server \(192.0.2.254\)"):
        gateway.Gateway(config, system, run_dir=tmp_path).up()
    assert system.files[gateway.FORWARD_FILE] == "0\n"
    assert not any(c[:3] == ["ip", "address", "replace"] for c in system.commands)
    assert gateway.NETWORKD_FILE not in system.files


def test_failure_part_way_is_undone(config, tmp_path):
    system = FakeSystem(failing={f"nft -f {tmp_path / 'nat.nft'}"})
    with pytest.raises(gateway.GatewayError, match="adding address translation failed"):
        gateway.Gateway(config, system, run_dir=tmp_path).up()
    assert system.files[gateway.FORWARD_FILE] == "0\n"  # forwarding back off
    assert gateway.NETWORKD_FILE not in system.files
    assert ["ip", "address", "del", "192.0.2.1/24", "dev", "lan0"] in system.commands


def test_missing_interface(config, tmp_path):
    system = FakeSystem()
    system.interfaces = {"wan0"}
    with pytest.raises(gateway.GatewayError, match="no interface named lan0"):
        gateway.Gateway(config, system, run_dir=tmp_path).up()


def test_networkmanager_is_refused(config, tmp_path):
    system = FakeSystem(active=("NetworkManager",))
    with pytest.raises(gateway.GatewayError, match="NetworkManager manages lan0"):
        gateway.Gateway(config, system, run_dir=tmp_path).up()


def test_unmanaged_interface_skips_networkd(config, tmp_path):
    system = FakeSystem(active=())
    gateway.Gateway(config, system, run_dir=tmp_path).up()
    assert gateway.NETWORKD_FILE not in system.files
    assert ["networkctl", "reload"] not in system.commands


def test_down_without_up_is_safe(config, tmp_path):
    system = FakeSystem()
    gateway.Gateway(config, system, run_dir=tmp_path).down()
    assert system.files[gateway.FORWARD_FILE] == "0\n"


# --- leases and status ---------------------------------------------------------


def test_count_leases(tmp_path):
    leases = tmp_path / "leases"
    leases.write_text(
        "2000 02:00:00:00:00:0a 192.0.2.100 phone *\n"
        "500 02:00:00:00:00:0b 192.0.2.101 old *\n"
        "0 02:00:00:00:00:0c 192.0.2.102 forever *\n"
    )
    assert gateway.count_leases(leases, now=1000) == 2
    assert gateway.count_leases(tmp_path / "absent", now=1000) is None


def test_status_shows_gateway(config, tmp_path):
    (tmp_path / "leases").write_text("2000 02:00:00:00:00:0a 192.0.2.100 phone *\n")
    (tmp_path / "state.json").write_text(
        json.dumps({"dhcp_check": {"time": 990, "other_server": None}})
    )
    active = "ActiveState=active\nSubState=running\n"
    lines, _ = report(config, runner=lambda command: active, now=1000, gateway_dir=tmp_path)
    text = "\n".join(lines)
    assert "gateway      active, lan0 192.0.2.1/24" in text
    assert "devices      1 device with an address" in text
    assert "no other DHCP server, 10 s ago" in text


def test_status_gateway_off():
    config = parse_config("[capture]\ninterface = eth0\n")
    lines, _ = report(config, runner=lambda command: "", now=0, gateway_dir=Path("/nonexistent"))
    assert "gateway      off" in lines


# --- command line ---------------------------------------------------------------


def test_cli_render_and_is_enabled(tmp_path):
    conf = tmp_path / "f.conf"
    conf.write_text(GATEWAY_CONF)
    assert main(["gateway", "render", str(tmp_path / "out"), "--config", str(conf)]) == 0
    assert (tmp_path / "out" / "dnsmasq.conf").exists()
    assert (tmp_path / "out" / "nat.nft").exists()
    assert main(["gateway", "is-enabled", "--config", str(conf)]) == 0
    off = tmp_path / "off.conf"
    off.write_text("[capture]\ninterface = eth0\n")
    assert main(["gateway", "is-enabled", "--config", str(off)]) == 1


@pytest.mark.skipif(__import__("os").geteuid() == 0, reason="runs as root")
def test_cli_up_needs_root(tmp_path, capsys):
    conf = tmp_path / "f.conf"
    conf.write_text(GATEWAY_CONF)
    assert main(["gateway", "up", "--config", str(conf)]) == 1
    assert "must run as root" in capsys.readouterr().err

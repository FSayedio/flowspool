"""Reads and checks the configuration file."""

from __future__ import annotations

import configparser
import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

DEFAULT_PATH = Path("/etc/flowspool/flowspool.conf")
DEFAULT_PROBE = "/opt/flowspool/bin/flowspool-probe"
DEFAULT_RUN_DIR = "/run/flowspool"

LICENCES = ("not-for-profit", "lgpl")


class ConfigError(ValueError):
    """The configuration file is missing, unreadable or has a mistake."""


@dataclass(frozen=True)
class Config:
    interface: str
    snapshot_interval: float = 10.0
    max_flows: int = 100_000
    tcp_idle: float = 300.0
    udp_idle: float = 120.0
    other_idle: float = 30.0
    ndpi_licence: str = "not-for-profit"
    probe: str = DEFAULT_PROBE
    run_dir: str = DEFAULT_RUN_DIR
    gateway_enabled: bool = False
    gateway_lan: str = ""
    gateway_uplink: str = ""
    gateway_address: str = "10.42.0.1/24"
    gateway_dhcp_range: str = "10.42.0.100-10.42.0.199"
    gateway_lease_time: str = "12h"

    @property
    def gateway_interface(self) -> ipaddress.IPv4Interface:
        """The gateway's own address with its network, such as 10.42.0.1/24."""
        return ipaddress.IPv4Interface(self.gateway_address)

    @property
    def gateway_range(self) -> tuple[ipaddress.IPv4Address, ipaddress.IPv4Address]:
        first, last = self.gateway_dhcp_range.split("-")
        return ipaddress.IPv4Address(first.strip()), ipaddress.IPv4Address(last.strip())

    @property
    def socket_path(self) -> Path:
        return Path(self.run_dir) / "snapshots.sock"

    @property
    def status_path(self) -> Path:
        return Path(self.run_dir) / "status.json"

    def probe_command(self, engine_version: str) -> list[str]:
        """The command line that starts flowspool-probe with these settings."""
        return [
            self.probe,
            "-i", self.interface,
            "-n", _number(self.snapshot_interval),
            "-t", _number(self.tcp_idle),
            "-u", _number(self.udp_idle),
            "-o", _number(self.other_idle),
            "-m", str(self.max_flows),
            "-L", self.ndpi_licence,
            "-E", engine_version,
        ]  # fmt: skip


def _number(value: float) -> str:
    return str(int(value)) if float(value).is_integer() else repr(value)


# section -> key -> (field name, kind)
_SCHEMA: dict[str, dict[str, tuple[str, str]]] = {
    "capture": {
        "interface": ("interface", "text"),
        "snapshot_interval": ("snapshot_interval", "seconds"),
    },
    "flows": {
        "max_flows": ("max_flows", "count"),
        "tcp_idle": ("tcp_idle", "seconds"),
        "udp_idle": ("udp_idle", "seconds"),
        "other_idle": ("other_idle", "seconds"),
    },
    "ndpi": {
        "licence": ("ndpi_licence", "licence"),
    },
    "paths": {
        "probe": ("probe", "text"),
        "run_dir": ("run_dir", "text"),
    },
    "gateway": {
        "enabled": ("gateway_enabled", "boolean"),
        "lan_interface": ("gateway_lan", "interface"),
        "uplink_interface": ("gateway_uplink", "interface"),
        "address": ("gateway_address", "text"),
        "dhcp_range": ("gateway_dhcp_range", "text"),
        "lease_time": ("gateway_lease_time", "lease"),
    },
}

_INTERFACE_NAME = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
_LEASE_TIME = re.compile(r"^(\d+)([mhd]?)$")


def _convert(kind: str, where: str, raw: str) -> object:
    value = raw.strip()
    if kind == "text":
        if not value:
            raise ConfigError(f"{where} is empty")
        return value
    if kind == "seconds":
        try:
            number = float(value)
        except ValueError:
            raise ConfigError(f"{where} must be a number of seconds, not {raw!r}") from None
        if not 0 < number <= 86400:
            raise ConfigError(f"{where} must be above 0 and at most 86400 seconds, not {raw!r}")
        return number
    if kind == "count":
        try:
            number = int(value)
        except ValueError:
            raise ConfigError(f"{where} must be a whole number, not {raw!r}") from None
        if number < 1:
            raise ConfigError(f"{where} must be at least 1, not {raw!r}")
        return number
    if kind == "licence":
        if value not in LICENCES:
            raise ConfigError(f"{where} must be one of {', '.join(LICENCES)}, not {raw!r}")
        return value
    if kind == "interface":
        if not _INTERFACE_NAME.match(value):
            raise ConfigError(f"{where} is not an interface name: {raw!r}")
        return value
    if kind == "lease":
        match = _LEASE_TIME.match(value)
        if not match:
            raise ConfigError(f"{where} must be a number with m, h or d (such as 12h), not {raw!r}")
        seconds = int(match.group(1)) * {"": 1, "m": 60, "h": 3600, "d": 86400}[match.group(2)]
        if seconds < 120:
            raise ConfigError(f"{where} must be at least 2 minutes (dnsmasq's minimum)")
        return value
    if kind == "boolean":
        lowered = value.lower()
        if lowered in ("true", "yes", "on", "1"):
            return True
        if lowered in ("false", "no", "off", "0"):
            return False
        raise ConfigError(f"{where} must be true or false, not {raw!r}")
    raise AssertionError(kind)


def parse_config(text: str, source: str = "configuration") -> Config:
    """Parse configuration text; raise ConfigError naming the setting at fault."""
    parser = configparser.ConfigParser(interpolation=None, default_section="__no_defaults__")
    try:
        parser.read_string(text, source=source)
    except configparser.Error as error:
        raise ConfigError(f"{source}: {error}") from None

    values: dict[str, object] = {}
    for section in parser.sections():
        if section not in _SCHEMA:
            known = ", ".join(f"[{name}]" for name in _SCHEMA)
            raise ConfigError(f"{source}: unknown section [{section}] (known: {known})")
        for key, raw in parser.items(section):
            if key not in _SCHEMA[section]:
                known = ", ".join(_SCHEMA[section])
                raise ConfigError(
                    f"{source}: unknown setting '{key}' in [{section}] (known: {known})"
                )
            field_name, kind = _SCHEMA[section][key]
            values[field_name] = _convert(kind, f"{source}: [{section}] {key}", raw)

    if "interface" not in values:
        raise ConfigError(f"{source}: [capture] interface is required")
    config = Config(**values)  # type: ignore[arg-type]
    _check_gateway(config, source)
    return config


def _check_gateway(config: Config, source: str) -> None:
    """Check the gateway settings fit together. Only an enabled gateway must be complete."""
    where = f"{source}: [gateway]"
    try:
        interface = ipaddress.ip_interface(config.gateway_address)
    except ValueError:
        raise ConfigError(
            f"{where} address must look like 10.42.0.1/24, not {config.gateway_address!r}"
        ) from None
    if interface.version != 4:
        raise ConfigError(f"{where} address must be IPv4")
    network = interface.network
    if network.prefixlen > 30:
        raise ConfigError(f"{where} address needs a network of /30 or larger")
    if interface.ip in (network.network_address, network.broadcast_address):
        raise ConfigError(f"{where} address {interface.ip} is not usable on {network}")
    if not network.is_private or interface.ip.is_loopback or interface.ip.is_link_local:
        raise ConfigError(f"{where} address must be in a private range (RFC 1918), not {network}")
    parts = config.gateway_dhcp_range.split("-")
    try:
        if len(parts) != 2:
            raise ValueError
        first, last = (ipaddress.IPv4Address(part.strip()) for part in parts)
    except ValueError:
        raise ConfigError(
            f"{where} dhcp_range must look like 10.42.0.100-10.42.0.199, "
            f"not {config.gateway_dhcp_range!r}"
        ) from None
    usable = (network.network_address, network.broadcast_address)
    if (
        first > last
        or first not in network
        or last not in network
        or first in usable
        or last in usable
    ):
        raise ConfigError(f"{where} dhcp_range must run upwards inside {network}")
    if first <= interface.ip <= last:
        raise ConfigError(f"{where} dhcp_range must not include the address {interface.ip}")

    if not config.gateway_enabled:
        return
    for key, value in (
        ("lan_interface", config.gateway_lan),
        ("uplink_interface", config.gateway_uplink),
    ):
        if not value:
            raise ConfigError(f"{where} {key} is required when enabled = true")
    if config.gateway_lan == config.gateway_uplink:
        raise ConfigError(f"{where} lan_interface and uplink_interface must differ")
    if config.interface != config.gateway_lan:
        raise ConfigError(
            f"{source}: [capture] interface must be {config.gateway_lan} (the gateway's "
            f"lan_interface), so snapshots show each device's own address"
        )


def load_config(path: Path = DEFAULT_PATH) -> Config:
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        raise ConfigError(f"{path}: file not found") from None
    except OSError as error:
        raise ConfigError(f"{path}: cannot read: {error.strerror}") from None
    return parse_config(text, source=str(path))

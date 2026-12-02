from pathlib import Path

import pytest

from flowspool.config import Config, ConfigError, load_config, parse_config

ROOT = Path(__file__).resolve().parent.parent


def test_example_file_parses():
    config = load_config(ROOT / "config" / "flowspool.conf.example")
    assert config == Config(interface="eth0")


def test_minimal_file_uses_defaults():
    config = parse_config("[capture]\ninterface = enp0s1\n")
    assert config.interface == "enp0s1"
    assert config.snapshot_interval == 10
    assert config.tcp_idle == 300
    assert config.ndpi_licence == "not-for-profit"
    assert str(config.socket_path) == "/run/flowspool/snapshots.sock"


def test_all_settings():
    config = parse_config(
        """
[capture]
interface = eth1
snapshot_interval = 5
[flows]
max_flows = 10
tcp_idle = 60
udp_idle = 30.5
other_idle = 10
[ndpi]
licence = lgpl
[paths]
probe = /tmp/probe
run_dir = /tmp/run
[gateway]
enabled = no
"""
    )
    assert config.probe_command("9.9") == [
        "/tmp/probe", "-i", "eth1", "-n", "5", "-t", "60", "-u", "30.5", "-o", "10",
        "-m", "10", "-L", "lgpl", "-E", "9.9",
    ]  # fmt: skip
    assert str(config.status_path) == "/tmp/run/status.json"


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("", "interface is required"),
        ("[capture]\n", "interface is required"),
        ("[capture]\ninterface = \n", "interface is empty"),
        ("[capture]\ninterface = eth0\n[nonsense]\n", "unknown section"),
        ("[capture]\ninterface = eth0\ncolour = red\n", "unknown setting 'colour'"),
        ("[capture]\ninterface = eth0\nsnapshot_interval = soon\n", "number of seconds"),
        ("[capture]\ninterface = eth0\nsnapshot_interval = 0\n", "above 0"),
        ("[capture]\ninterface = eth0\n[flows]\nmax_flows = 1.5\n", "whole number"),
        ("[capture]\ninterface = eth0\n[ndpi]\nlicence = free\n", "not-for-profit, lgpl"),
        ("[capture]\ninterface = eth0\n[gateway]\nenabled = maybe\n", "true or false"),
        ("[capture]\ninterface = eth0\n[gateway]\nenabled = true\n", "lan_interface is required"),
        ("interface = eth0\n", "flowspool.conf"),
    ],
)
def test_mistakes_are_reported(text, message):
    with pytest.raises(ConfigError, match=message):
        parse_config(text, source="flowspool.conf")


def test_missing_file(tmp_path):
    with pytest.raises(ConfigError, match="file not found"):
        load_config(tmp_path / "absent.conf")

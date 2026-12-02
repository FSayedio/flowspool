"""Command line entry point."""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from flowspool import __version__
from flowspool.config import DEFAULT_PATH, ConfigError, load_config


def _cmd_serve(args: argparse.Namespace) -> int:
    from flowspool.server import serve

    config = load_config(args.config)
    return asyncio.run(serve(config, drop_capabilities=True))


def _cmd_watch(args: argparse.Namespace) -> int:
    from flowspool.watch import watch

    socket_path = args.socket
    if socket_path is None:
        socket_path = load_config(args.config).socket_path
    try:
        return watch(socket_path, args.count, args.summary)
    except FileNotFoundError:
        print(f"flowspool: no socket at {socket_path}. Is the service running?", file=sys.stderr)
    except PermissionError:
        print(
            f"flowspool: cannot open {socket_path}: is this user in the flowspool group?",
            file=sys.stderr,
        )
    except ConnectionRefusedError:
        print(f"flowspool: nothing is serving on {socket_path}", file=sys.stderr)
    return 1


def _cmd_status(args: argparse.Namespace) -> int:
    from flowspool.status import report

    lines, code = report(load_config(args.config))
    print("\n".join(lines))
    return code


def _cmd_check_config(args: argparse.Namespace) -> int:
    config = load_config(args.config)
    print(f"{args.config}: OK (interface {config.interface}, every {config.snapshot_interval:g} s)")
    return 0


def _cmd_gateway(args: argparse.Namespace) -> int:
    import os

    from flowspool import gateway

    config = load_config(args.config)
    if args.action == "is-enabled":
        return 0 if config.gateway_enabled else 1
    if args.action == "render":
        out = Path(args.directory)
        out.mkdir(parents=True, exist_ok=True)
        (out / "dnsmasq.conf").write_text(gateway.dnsmasq_conf(config, out))
        (out / "nat.nft").write_text(gateway.nft_ruleset(config))
        (out / "05-flowspool-lan.network").write_text(gateway.networkd_file(config))
        print(f"wrote dnsmasq.conf, nat.nft and 05-flowspool-lan.network to {out}")
        return 0
    if not config.gateway_lan:
        print("flowspool: [gateway] lan_interface is not set", file=sys.stderr)
        return 2
    if os.geteuid() != 0:
        print(f"flowspool: 'gateway {args.action}' must run as root", file=sys.stderr)
        return 1
    if args.action == "up" and not config.gateway_enabled:
        print("flowspool: [gateway] enabled is false", file=sys.stderr)
        return 1
    gw = gateway.Gateway(config, gateway.System())
    try:
        if args.action == "check":
            other = gw.check()
            if other:
                print(f"another DHCP server ({other}) answers on {config.gateway_lan}")
                return 1
            if gateway.RUN_DIR.joinpath("state.json").exists():
                print(
                    f"no other DHCP server answers on {config.gateway_lan} (this machine's own "
                    "gateway is running; the check cannot see its own server)"
                )
            else:
                print(f"no DHCP server answers on {config.gateway_lan}: gateway mode can start")
            return 0
        steps = gw.up() if args.action == "up" else gw.down()
    except gateway.GatewayError as error:
        print(f"flowspool: gateway {args.action}: {error}", file=sys.stderr)
        return 1
    for step in steps:
        print(f"gateway {args.action}: {step}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="flowspool",
        description="Track live network flows and write a snapshot of them at intervals.",
    )
    parser.add_argument("--version", action="version", version=f"flowspool {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    def add(name: str, help_text: str) -> argparse.ArgumentParser:
        sub = commands.add_parser(name, help=help_text, description=help_text)
        sub.add_argument(
            "--config", type=Path, default=DEFAULT_PATH, help=f"default: {DEFAULT_PATH}"
        )
        return sub

    add("status", "show whether the service is running and snapshots are arriving").set_defaults(
        run=_cmd_status
    )

    watch = add("watch", "print snapshot lines as they arrive")
    watch.add_argument("--socket", type=Path, help="socket to read (default: from the config)")
    watch.add_argument("-n", "--count", type=int, help="stop after this many snapshots")
    watch.add_argument(
        "--summary", action="store_true", help="one short line per snapshot instead of JSON"
    )
    watch.set_defaults(run=_cmd_watch)

    add("check-config", "check the configuration file").set_defaults(run=_cmd_check_config)

    gw = add("gateway", "gateway mode for a second interface (see DECISIONS.md)")
    gw.add_argument(
        "action",
        choices=["check", "up", "down", "render", "is-enabled"],
        help="check: is another DHCP server on the LAN side? up/down: used by the "
        "flowspool-gateway service; render: write the generated files to a folder; "
        "is-enabled: exit 0 if enabled",
    )
    gw.add_argument("directory", nargs="?", default=".", help="for render: where to write")
    gw.set_defaults(run=_cmd_gateway)
    add("serve", "run the engine (started by the service)").set_defaults(run=_cmd_serve)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.run(args)
    except ConfigError as error:
        print(f"flowspool: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0

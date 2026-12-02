# flowspool

[![CI](https://github.com/FSayedio/flowspool/actions/workflows/ci.yml/badge.svg)](https://github.com/FSayedio/flowspool/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/FSayedio/flowspool/blob/main/LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)

**Watch the flows crossing a network interface, live: every 10 seconds, each
flow's age, endpoints, application and bytes, as one line of JSON.**

flowspool runs on a Debian 13 machine or VM. It labels each flow with
[nDPI](https://github.com/ntop/nDPI), ntop's open source traffic
classification library, and serves a snapshot of all of them every 10 seconds
for a viewer to show. With its optional gateway mode, the machine becomes the
gateway for the devices behind a test router, so you can see what your phone,
TV or laptop is talking to, app by app. It records nothing to disk.

It is the live companion to [flowreel](https://github.com/FSayedio/flowreel),
which replays capture files.

![flowspool watch printing a summary line every 10 seconds](https://raw.githubusercontent.com/FSayedio/flowspool/main/docs/screenshots/watch.svg)

## What it does

- **Does:** track every flow on one interface; label it with nDPI 6.0
  (such as `TLS.YouTube`, `QUIC.Instagram` or `DNS`) and note the server name;
  count bytes each way; serve a snapshot every 10 seconds on a local socket;
  optionally act as the gateway for devices on a second interface.
- **Sees only** traffic that passes through the machine it runs on: its own,
  or, in gateway mode, that of the devices it is the gateway for. Content is
  encrypted almost everywhere, so you see which app and site, and how much,
  not what is inside.

## What you need

| To... | You need |
| --- | --- |
| run flowspool | a Debian 13 machine or VM (arm64 or amd64) with internet access during setup, 1 GB of memory and about 1.5 GB of disk |
| watch other devices | a second network interface, cabled to a router with its DHCP switched off (so it acts as an access point), and a device to watch, such as a phone |
| do it all on a Mac | an Apple silicon Mac with [Homebrew](https://brew.sh), and a USB-C Ethernet adapter or hub: run **`scripts/mac-lab.sh`** ([guide](docs/mac-lab.md)) |

## Setting up

### On a Mac: one script

On an Apple silicon Mac, one script sets up the whole lab: Lima, the USB
Ethernet adapter, the bridge, a Debian 13 VM, flowspool inside it and gateway
mode. Plug the adapter in and cable it to the router first.

```bash
git clone https://github.com/FSayedio/flowspool.git
cd flowspool
scripts/mac-lab.sh --dry-run     # shows every step; changes nothing
scripts/mac-lab.sh               # asks before each change to the Mac
```

![The Mac lab: a phone on a test router, bridged through the Mac into the flowspool VM](https://raw.githubusercontent.com/FSayedio/flowspool/main/docs/screenshots/lab.svg)

`scripts/mac-lab.sh --no-router` sets up just the VM, and `--undo` removes it
all again. [docs/mac-lab.md](docs/mac-lab.md) explains every step. After the
script, the commands under "3. Watch" work inside the VM
(`limactl shell flowspool`).

### On a Debian 13 machine

These steps run on the Debian 13 machine itself (the Mac script runs them
inside its VM for you).

#### 1. Install

```bash
git clone https://github.com/FSayedio/flowspool.git
cd flowspool
sudo scripts/setup.sh --dry-run    # shows every step; changes nothing
sudo scripts/setup.sh              # takes a few minutes the first time
```

The setup script installs the packages it needs, builds nDPI 6.0 from its
official release (checked against a fixed SHA-256), installs flowspool under
`/opt/flowspool`, and starts the `flowspool` service on the interface the
default route uses. It runs only on Debian 13 and is safe to run again; run it
again after updating the code.

#### 2. Let your user read snapshots (and capture)

```bash
sudo scripts/setup.sh --capture-user "$USER"
```

This adds your user to two groups. Log out and in again (or open a new SSH
session) for them to take effect:

- `flowspool`: read snapshots and run `flowspool watch` and `flowspool status`
  without `sudo`;
- `wireshark`: capture packets with Wireshark's `dumpcap`, which a viewer can
  use to save a capture of what it shows. Debian's `wireshark-common` package
  limits `dumpcap` to this group and gives it capture rights instead of full
  root. This installs about 140 MB of packages.

#### 3. Watch

```bash
flowspool status            # is it running, and are snapshots arriving?
flowspool watch --summary   # one short line per snapshot; Ctrl-C to stop
flowspool watch             # the full JSON, for a viewer or for jq
```

![flowspool status with gateway mode on](https://raw.githubusercontent.com/FSayedio/flowspool/main/docs/screenshots/status.svg)

At this point flowspool sees the machine's own traffic. To see other devices,
continue with gateway mode.

#### 4. Optional: watch other devices (gateway mode)

Cable the second interface to the test router. Make sure the router's own DHCP is switched off. Then edit
`/etc/flowspool/flowspool.conf`:

```ini
[capture]
interface = lima0          # the same as lan_interface

[gateway]
enabled = true
lan_interface = lima0      # faces the router
uplink_interface = eth0    # faces the internet
```

and run:

```bash
flowspool check-config
sudo flowspool gateway check      # is another DHCP server on that cable? It must say no.
sudo scripts/setup.sh             # installs dnsmasq-base and nftables, starts the gateway
sudo systemctl restart flowspool  # watch the new interface
```

Now join a phone to the router's Wi-Fi. It gets an address from flowspool's
machine (10.42.0.100 to 10.42.0.199 by default) and can browse as normal, and
its flows appear in `flowspool watch --summary`. If an app hides behind a VPN
or iCloud Private Relay on the phone, its traffic shows as that tunnel only.

To turn gateway mode off, set `enabled = false` and run
`sudo scripts/setup.sh` again. The machine's network goes back exactly as it
was.

## Commands

| Command | Purpose |
| --- | --- |
| `flowspool status` | service state, interface, latest snapshot, viewers, and gateway state |
| `flowspool watch` | print snapshot lines as they arrive (`--summary` for one short line each, `-n 3` to stop after three) |
| `flowspool check-config` | check the configuration file |
| `flowspool gateway check` | is another DHCP server answering on the gateway's LAN side? (root) |
| `flowspool gateway render DIR` | write the files gateway mode would use, to look at them |
| `flowspool serve` | run the engine (the service does this) |

`flowspool status` exits with 0 when everything is running and a snapshot
arrived within two intervals, and 1 otherwise, so scripts can use it.

## Snapshots

Every 10 seconds the service publishes one line of JSON listing every flow it
is tracking, plus the flows that ended in the last 10 seconds. Shortened, and
spread over several lines here:

```json
{"format": "flowsnap", "version": 1, "time": 1767225610.0, "interval": 10.0,
 "source": {"engine": "flowspool", "engine_version": "0.1.0", "labeler": "nDPI 6.0.0",
            "interface": "eth0", "bytes": "frame"},
 "stats": {"flows": 2, "packets": 61, "dropped": 0},
 "flows": [{"id": "1", "start": 1767225600.2, "age": 9.8, "transport": "tcp",
            "client": {"ip": "192.0.2.10", "port": 51001},
            "server": {"ip": "198.51.100.20", "port": 443},
            "app": "TLS", "domain": "www.example",
            "bytes_up": 3000, "bytes_down": 40000, "ended": false}]}
```

| Field | Meaning |
| --- | --- |
| `age` | seconds since the flow's first packet |
| `client`, `server` | the side that started the flow, and the side it contacted |
| `transport` | `tcp`, `udp`, `icmp`, `icmpv6` |
| `app` | nDPI's label: the carrying protocol, then the application |
| `domain` | the server name from DNS, TLS, QUIC or HTTP |
| `bytes_up`, `bytes_down` | bytes sent by the client and by the server so far, counted as whole frames, as ndpiReader counts them |
| `ended` | the flow ended during the last interval |

Snapshots are served on the UNIX socket `/run/flowspool/snapshots.sock`
(readable by the `flowspool` group). A program that connects receives the
latest snapshot at once, then each new one; `flowspool watch | viewer -`
works too. The full contract, which any viewer can rely on, is in
[SNAPSHOT-FORMAT.md](SNAPSHOT-FORMAT.md).

## Configuration

`/etc/flowspool/flowspool.conf` (the setup script writes it from
[the example](config/flowspool.conf.example) and never overwrites it):

| Setting | Default | Meaning |
| --- | --- | --- |
| `[capture] interface` | the default route's interface | the interface to watch |
| `[capture] snapshot_interval` | `10` | seconds between snapshots |
| `[flows] max_flows` | `100000` | most flows tracked at once |
| `[flows] tcp_idle` | `300` | seconds without a packet before a TCP flow counts as ended |
| `[flows] udp_idle` | `120` | the same for UDP |
| `[flows] other_idle` | `30` | the same for ICMP and other protocols |
| `[ndpi] licence` | `not-for-profit` | which nDPI components to use (below) |
| `[gateway] enabled` | `false` | gateway mode |
| `[gateway] lan_interface`, `uplink_interface` | none | the interface facing the devices, and the one facing the internet |
| `[gateway] address` | `10.42.0.1/24` | this machine's address on the LAN side |
| `[gateway] dhcp_range` | `10.42.0.100-10.42.0.199` | addresses handed to devices |
| `[gateway] lease_time` | `12h` | how long a device keeps its address before renewing |

After a change: `flowspool check-config && sudo systemctl restart flowspool`
(and `sudo scripts/setup.sh` if you turned gateway mode on or off).

**The nDPI licence setting.** nDPI 6.0 loads some of its components only for
not-for-profit use, among them TLS, QUIC, DNS and DHCP detection. flowspool
uses them by default. If you use flowspool to earn money, directly or
indirectly, set `licence = lgpl` (those protocols then go unlabelled) or obtain
a licence from ntop. See nDPI's
[README.license.md](https://github.com/ntop/nDPI/blob/6.0/README.license.md).

## Gateway mode in detail

When gateway mode starts, it:

1. **checks that no other DHCP server answers on the LAN side**, and refuses to
   start if one does, so it never hands out a second set of addresses on a
   network that already has a DHCP server, such as a home network;
2. stops the machine itself asking for an address on that interface;
3. gives the interface its address (10.42.0.1/24 by default), with no gateway,
   so the machine's own internet stays on the uplink;
4. turns on IPv4 forwarding while it runs;
5. adds address translation towards the uplink, in a table of its own;
6. starts dnsmasq on that interface only, handing out addresses and answering
   DNS (forwarded upstream, not logged).

Stopping it reverses every step, and nothing is kept on disk. It is IPv4 only,
and traffic between two devices on the router (a phone casting to a TV, say)
stays inside the router and is not seen. The design, and how it was tested, is
in [DECISIONS.md](DECISIONS.md).

## The setup script

- Runs only on Debian 13, and only as root (except `--dry-run`).
- Safe to run again: each step checks first and skips what is up to date.
- Installs into `/opt/flowspool` (nDPI, the probe, a Python virtual
  environment), `/etc/flowspool/flowspool.conf`,
  `/etc/systemd/system/flowspool.service` (and `flowspool-gateway.service` in
  gateway mode) and `/usr/local/bin/flowspool`, and creates the `flowspool`
  system user. Build files and the package cache are removed at the end.
- Options: `--dry-run`, `--capture-user NAME`, `--no-service` (for containers
  without systemd), `--help`.
- On a Mac, `scripts/mac-lab.sh` runs it inside the VM for you.

To remove flowspool:

```bash
sudo systemctl disable --now flowspool flowspool-gateway
sudo rm -rf /opt/flowspool /etc/flowspool /usr/local/bin/flowspool \
  /etc/systemd/system/flowspool.service /etc/systemd/system/flowspool-gateway.service
sudo systemctl daemon-reload
sudo deluser --system flowspool
```

## How it works

```text
interface ──▶ flowspool-probe ──stdout──▶ flowspool serve ──socket──▶ viewers
             (libpcap + nDPI,            (checks each line,
              flow table, one             serves the latest
              line per interval)          to each viewer)
```

- `flowspool-probe` is a small C program. It keeps its own flow table, hands
  each flow's first packets to nDPI until nDPI has labelled it, counts every
  packet, and prints a snapshot every interval. It can also read a capture file
  (`-r file.pcap`), with the snapshot clock following packet times.
- `flowspool serve` (Python, standard library only) starts the probe, checks
  every line against the format, and serves it. The service runs as the
  `flowspool` user with packet capture as its only privilege.
- A TCP flow ends at FIN in both directions or RST; any flow ends after its
  idle timeout. A flow already open when flowspool starts is aged from the
  first packet seen, and its client and server are worked out from the ports
  (`client_guessed` in the snapshot).

Byte counts and labels match `ndpiReader -C` from the same nDPI version (checked
on real captures, flow by flow), so flowreel and flowspool agree on the same
traffic.

## Status and limitations

- Version 0.1.0: one interface, plus optional gateway mode. Tested on
  Debian 13 arm64 with a test router and a phone, and in CI on Linux and macOS
  with Python 3.10 and 3.13.
- A flow already open when flowspool starts may stay unlabelled, because nDPI
  needs a flow's first packets.
- Labels depend on the nDPI version and change between releases; each
  snapshot names its labeler.
- Gateway mode is IPv4 only.
- The service runs on Linux only. The probe also builds on macOS (against
  Homebrew's nDPI) for development and tests.

## Traffic and privacy

Network traffic contains personal data. flowspool keeps flows in memory only,
but snapshots still contain addresses and the names of sites, so treat them
with care, and only watch devices and networks you own or are allowed to.
This repository contains no real traffic: test data uses addresses reserved
for documentation and `.example` names, and test captures are written packet
by packet by `tests/pcapgen.py`. The screenshots are drawn by
`scripts/make_screenshots.py` from nDPI's public sample captures, downloaded
when the script runs and never stored here. Please do not attach snapshots or captures of
your own traffic to issues.

## Development

```bash
git clone https://github.com/FSayedio/flowspool.git
cd flowspool
python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"
make -C probe NDPI_PREFIX="$(brew --prefix ndpi)"   # macOS; on Linux, point it at nDPI 6.0
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/pytest
```

`make -C probe sanitize` builds `flowspool-probe-sanitize` with AddressSanitizer
and UndefinedBehaviorSanitizer; point `FLOWSPOOL_PROBE` at it to run the probe
tests, including `tests/test_probe_malformed.py`, under the sanitizers (CI does
this on Linux). The probe tests are skipped if the probe has not been built. Gateway mode is
tested with a fake system, so no root or VM is needed. Design decisions, their
reasons and their sources are recorded in [DECISIONS.md](DECISIONS.md).

## Credits

Classification is done entirely by [nDPI](https://github.com/ntop/nDPI) from
[ntop](https://www.ntop.org/). flowspool is an independent project and is not
affiliated with ntop. Gateway mode uses
[dnsmasq](https://thekelleys.org.uk/dnsmasq/doc.html) and nftables; the Mac lab
uses [Lima](https://lima-vm.io/) and its
[socket_vmnet](https://github.com/lima-vm/socket_vmnet) helper.

## License

[MIT](https://github.com/FSayedio/flowspool/blob/main/LICENSE), copyright 2026
Farhan Sayed.

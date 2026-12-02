# Decisions

A short record of design decisions, the reason for each, and a public source for
any fact a decision relies on. Entries are based on public documentation, on
measurements described in the entry, or on general engineering practice.

## 2026-12-03: A live engine that writes snapshots, not recordings

flowspool tracks the flows passing an interface and writes a snapshot of them
every 10 seconds. It does not write packets to disk. Showing the snapshots is
left to a separate viewer (flowlens, planned), so the snapshot format is the
contract between the two (see `SNAPSHOT-FORMAT.md`).

- Why: a live view needs correct ages, labels and byte counts while flows are
  still open, which a rotate-then-classify recorder cannot give. Keeping the
  viewer separate lets either side be replaced.
- Scope: observe, classify, report.

## 2026-12-03: Development VM defined in a Lima file

The development VM is `vm/flowspool.yaml`, a [Lima](https://lima-vm.io/)
definition: Debian 13 arm64 from Debian's official `genericcloud` image, Apple's
Virtualization.framework (`vmType: vz`), 2 CPUs, 1 GiB memory, 4 GiB disk
(about 1.4 GB used after setup, the rest left for captures; chosen as the
smallest size that leaves useful room).
`scripts/vm.sh create` builds it with one command, and `scripts/vm.sh deploy`
copies the checkout into it (without local build output or capture files).

- Why Lima: driven entirely from the command line, installs without
  administrator rights (Homebrew, about 50 MB), and sets up the user and SSH
  automatically with cloud-init. UTM can be scripted with AppleScript, but needs
  its GUI app running, macOS automation permission, and a hand-built cloud-init
  disk.
- Choices in the file: nothing from the Mac is shared into the VM
  (`mounts: []`); none of the VM's ports are forwarded to the Mac, because Lima
  otherwise forwards guest listeners such as systemd-resolved's ports 5353 and
  5355 to the Mac's localhost; Lima's container runtime is turned off, which
  saves a large download.
- Later, for the USB Ethernet adapter: Lima can bridge a VM onto a Mac interface
  only through its `socket_vmnet` helper, which has to be installed as root with
  a sudoers entry. That needs an administrator password, so it will be proposed
  separately when the hardware arrives. UTM can bridge without such a helper and
  remains the fallback.
- Sources: Lima's Debian 13 template (`templates/_images/debian-13.yaml` in
  https://github.com/lima-vm/lima, v2.3.0); Lima network documentation,
  https://lima-vm.io/docs/config/network/managed/macos/ (socket_vmnet,
  sudoers) and https://lima-vm.io/docs/config/network/vznat/.

## 2026-12-03: Bridging the USB Ethernet adapter into the VM

The test router's network reaches the VM as a second interface, `lima0`,
bridged to the Mac's USB Ethernet adapter through Lima's `socket_vmnet`
helper (v1.2.2, built from its signed release tag and installed as root in
`/opt/socket_vmnet`, as Lima's documentation requires).

- Lima's `networks.yaml` on the Mac defines a single socket_vmnet network,
  `router`, in bridged mode on the adapter. Lima's other example networks were
  removed, so the sudoers file that `limactl sudoers` generates allows only
  three commands: creating Lima's run folder, starting socket_vmnet bridged to
  that one adapter, and stopping it by its process-ID file.
- The Mac itself takes no part in that network: both USB Ethernet services
  have IPv4 switched off and IPv6 set to link-local only, and Wi-Fi is first in
  the service order. Once the VM hands out addresses, the Mac therefore cannot
  pick one up and route its own traffic through the VM. These are the Mac
  equivalent of a high interface metric and no gateway on Windows, and the
  user made them.
- In the VM, `lima0` has no address and no gateway until gateway mode gives it
  one, so the VM's own internet stays on `eth0`.
- Checked: listening on `lima0` for 90 seconds while a phone joined the
  router's Wi-Fi showed address requests from two devices and traffic from
  five, all from `0.0.0.0`. The router (DHCP off, cabled from its WAN port)
  therefore passes its clients' traffic straight to the VM, as an access point
  does, and the WAN port is the right one for this router.
- The adapter's name on the Mac depends on the USB-C port it is plugged into,
  so it stays in the same port; a different name means editing `networks.yaml`
  and regenerating the sudoers file.
- Sources: Lima managed networks documentation,
  https://lima-vm.io/docs/config/network/managed/macos/; socket_vmnet,
  https://github.com/lima-vm/socket_vmnet (Apache-2.0).

## 2026-12-03: One script sets up the Mac lab, asking before each change

`scripts/mac-lab.sh` does on the Mac everything the lab needs, in order:
installs Lima, finds the USB Ethernet adapter, keeps the Mac's own traffic off
it, installs socket_vmnet, writes Lima's network settings and permission file,
creates the VM, installs flowspool in it and turns gateway mode on. `--undo`
removes it all.

- Why: the user asked for the steps done by hand on 2026-12-03 to become one
  command for others.
- This script changes the Mac, unlike everything else in the project, which
  runs inside the VM. Each change to the Mac (IP settings of the adapter, the
  service order, `/opt/socket_vmnet`, `/etc/sudoers.d/lima`, Lima's
  `networks.yaml`) is explained and asked about before it is made, unless
  `--yes` is given, and `--dry-run` shows every step without changing anything.
  The sudoers file is shown before it is installed.
- Each step checks first, so the script is safe to run again; on the Mac where
  the lab was first built by hand it found every Mac step already done.
- socket_vmnet is pinned to its v1.2.2 release, and the script stops if the
  checked-out source is not that release's commit
  (`7160c755b3c298f02d8d5d1f1290c4d69a6f26fd`, whose tag signature GitHub
  reports as valid).
- Tests cover its options and its refusal to run anywhere but macOS; the steps
  themselves are checked with `--dry-run` and a real run on a Mac.

## 2026-12-03: flowspool itself runs on any Debian 13 machine

Nothing in the setup script, the service or the program depends on Lima. The
VM file and `scripts/vm.sh` are a convenience for development on a Mac.

- Why: the same steps should work in a VMware, UTM or VirtualBox VM, on a cloud
  server, or on real hardware, on arm64 or amd64.
- Source: Debian 13 ships the packages flowspool needs for both architectures
  (https://packages.debian.org/trixie/libpcap-dev,
  https://packages.debian.org/trixie/wireshark-common).

## 2026-12-03: A small C program on nDPI's C API does the flow tracking

`flowspool-probe` is a small C program. It captures packets with libpcap, keeps
its own flow table, passes each flow's packets to nDPI until nDPI has finished
classifying it, counts every packet, and every 10 seconds prints one snapshot
line to standard output.

Three approaches were compared:

| | nDPId | Own program on nDPI's C API (chosen) | In-memory ring of capture files re-read by ndpiReader |
| --- | --- | --- | --- |
| Ages | correct | correct | wrong beyond the ring's length |
| Labels | correct | correct | lost for flows that began before the ring |
| Byte counts every 10 s | no: running counts only arrive in `update` events, timed by the idle timeout (180 s for TCP by default) | yes | only bytes still in the ring |
| CPU | low | low | high: each packet is processed several times |
| Install on Debian 13 | build from source, needs nDPI 5.0 or newer | build from source, with nDPI 6.0 | Debian packages only |

- Why: it is the only approach that gives correct byte counts every 10 seconds
  without changing someone else's program. It writes the snapshot format
  directly, and it counts bytes the same way as ndpiReader, so flowspool's
  numbers match flowreel's for the same traffic.
- Cost: flowspool contains some C. It is kept small: everything that is not
  packet handling (configuration, the socket, status, setup) is Python.
- nDPId would be reconsidered if it gained an update interval separate from its
  idle timeout.
- Sources: nDPId README, https://github.com/utoni/nDPId (requires libnDPI 5.0
  or newer; event types); `is_flow_update_required()` in `nDPId.c` on its main
  branch (update timing tied to idle time); `ndpid.conf.example` (default
  `tcp-max-idle-time` 180 s, and `fully_encrypted_heuristic = enable`); nDPI's
  `ndpiReader -m` resets all flows at each interval (`ndpiReader.c`, nDPI 4.2,
  around line 3371).

## 2026-12-03: nDPI 6.0, built from source, linked dynamically

The setup script downloads nDPI's 6.0 release archive, checks its SHA-256
(`21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9`), builds it,
and installs it under `/opt/flowspool/ndpi`. `flowspool-probe` links to that copy
dynamically. Debian's own nDPI package is left alone.

- Why not Debian's nDPI 4.2: it is from 2022 and knows about 280 protocols
  against about 490 in 6.0 (counted with `ndpiReader -a 0` on 4.2 and
  `ndpiReader -H` on 6.0). Its C API also differs from 6.0's
  (`ndpi_init_detection_module` takes `ndpi_init_prefs` in 4.2 and a
  `struct ndpi_global_context *` in 6.0), so the program targets one version.
- Measured on nDPI's `instagram.pcap` sample: of 37 flows, 28 had the same label
  in 4.2 and 6.0, and 9 differed. In 5 flows to Facebook-owned addresses, 4.2
  labelled `TLS.Facebook` or `HTTP.Facebook` from the address alone, while 6.0
  gave plain `TLS` or `HTTP` and reported the address owner separately. In 4 DNS
  lookups, 4.2 gave `DNS.Instagram` from the name looked up, while 6.0 gave
  `DNS`. The capture is from 2015, so it cannot show 6.0's gains on newer
  services. Because label shapes change between versions, each snapshot names
  its labeler and version.
- Dynamic linking: nDPI is LGPL-3.0, and linking dynamically keeps flowspool's
  own code under MIT without extra obligations.
- Building nDPI may need more memory than the VM's 1 GiB. If it does, the
  memory is raised for the build only.
- Sources: nDPI releases, https://github.com/ntop/nDPI/releases (6.0, 2026-08-28);
  `src/include/ndpi_api.h` at tag 6.0 and in Debian's 4.2-2.1 source; nDPI licence (LGPL-3.0) in the same
  repository; the sample capture `tests/cfgs/default/pcap/instagram.pcap` at
  tag 6.0.

## 2026-12-03: nDPI's licence setting: not-for-profit by default, configurable

nDPI 6.0 asks the program, when it starts, under which licence it is used, and
loads only the matching components. flowspool passes "not-for-profit" by
default, which is also ndpiReader's default. `[ndpi] licence = lgpl` in the
configuration file selects the LGPL-only components instead.

- Why: with LGPL-only components, nDPI 6.0 does not load its (D)TLS, DHCP,
  QUIC and DNS components (it says so when starting), so most of today's
  traffic would be unlabelled.
- What it means for users: under nDPI's terms, the not-for-profit setting may
  be used only where nDPI earns no money, directly or indirectly. Anyone using
  flowspool for profit must switch to `lgpl` or obtain a licence from ntop. The
  README and the example configuration say this.
- Sources: nDPI's `README.license.md` and `enum ndpi_license_type` in
  `ndpi_typedefs.h`, both at tag 6.0; `license_type` default in
  `example/ndpiReader.c` at tag 6.0.

## 2026-12-03: The probe's standard output carries snapshots only

The probe writes snapshots to a private copy of its standard output and points
standard output itself at standard error before starting nDPI.

- Why: nDPI prints some start-up notices with `printf` (for example the
  components it did not load). On standard output they would break the
  snapshot stream. A test runs the probe in the mode that prints them and
  checks that every output line is a valid snapshot.

## 2026-12-03: Offline mode follows packet time

`flowspool-probe -r FILE` reads a capture file instead of an interface. The
snapshot clock follows packet times, so the same file always gives the same
snapshots, which is what the tests rely on.

- A stretch with no packets and no flows left is skipped instead of being
  printed as empty snapshots. nDPI's own `instagram.pcap` sample has packets
  years apart, and without this the probe printed one empty snapshot for every
  10 seconds in between.
- At the end of the file, flows still being classified get nDPI's best guess,
  as ndpiReader does, so the last snapshot's labels match ndpiReader's.

## 2026-12-03: Checked against ndpiReader on real captures

The probe and `ndpiReader -C` (both nDPI 6.0) were run on four captures of the
developer's own traffic, two of a video site and two of a photo-sharing app.
The captures are not in the repository and are not published.

- Result: 208 flows in all. Every flow had the same total bytes in both
  (about 80 MB altogether), and every flow had the same label once the probe
  gave unfinished flows nDPI's best guess at the end of the file (see above).
  Before that change, 2 of 208 differed: flows still open at the end of the
  file, which ndpiReader labelled from the port (`HTTP_Proxy`) and the probe
  left unlabelled.

## 2026-12-03: Bytes are counted as whole frames, as ndpiReader does

`bytes_up` and `bytes_down` add up the length of every captured frame
(libpcap's `len`, link-layer header included). Snapshots say so with
`"bytes": "frame"`.

- Why: ndpiReader's `c_to_s_bytes` and `s_to_c_bytes` are counted the same way,
  so a flow shows the same totals in flowspool and in flowreel.
- Source: `example/reader_util.c` at nDPI tag 6.0, where each packet adds
  `rawsize` (`header->len`) to `src2dst_bytes` or `dst2src_bytes`.

## 2026-12-03: Three optional nDPI heuristics stay off

At start-up the probe sets nDPI's `fully_encrypted_heuristic`, `tls`
`dpi.heuristics` and `openvpn` `dpi.heuristics` to disabled, and the
configuration file does not offer them. Snapshots carry no risk fields.

- Why: they are off by default in nDPI 6.0, and nDPI's documentation says
  some false positives are expected when they are on. Setting them explicitly
  keeps the labels the same if a later release changes the default.
- Source: `doc/configuration_parameters.rst` at nDPI tag 6.0.

## 2026-12-03: Flow table rules

- A flow is identified by transport and the two address and port pairs, in
  either direction.
- Client and server: the sender of a TCP SYN without ACK is the client (or the
  receiver of a SYN-ACK, when that is the first packet seen). Otherwise the
  first sender seen is the client, unless only the other side uses a
  well-known port (1 to 1023). TCP flows whose beginning was not seen, and
  flows the port rule turned round, are marked `client_guessed`. This matches
  flowreel's direction fix. UDP flows whose first sender is kept are not
  marked, because for UDP the first sender is the usual meaning of client.
- A TCP flow ends after FIN in both directions or an RST. Any flow ends when
  idle: 300 s for TCP, 120 s for UDP, 30 s for ICMP and other protocols. An
  ended flow is reported once with `ended: true`, then dropped.
- At most 100,000 flows are tracked (configurable). Packets of new flows beyond
  that are counted in `stats.untracked`.
- Why these timeouts: the UDP and ICMP values are Linux connection tracking's
  defaults for UDP streams and ICMP. For TCP, Linux keeps established
  connections for 5 days, which is far too long for a live view; 300 s keeps
  quiet keep-alive connections listed without filling the table.
- Source: Linux kernel documentation, nf_conntrack sysctl
  (https://docs.kernel.org/networking/nf_conntrack-sysctl.html):
  `nf_conntrack_udp_timeout_stream` 120, `nf_conntrack_icmp_timeout` 30,
  `nf_conntrack_tcp_timeout_established` 432000.

## 2026-12-03: JSON Lines snapshots, one snapshot per line

Each snapshot is one JSON object on one line. Every line carries the format
name and version, the time and interval, what produced it, and the flows. The
full description is in `SNAPSHOT-FORMAT.md`, written so it can be shared with
flowlens unchanged.

- Why one snapshot per line: a viewer can start at any line and never sees half
  a snapshot. JSON is in every language's standard library, including Python's.
- Why it is not tied to nDPI: labels are free text with the labeler named
  beside them, and the byte unit is stated. A Zeek script could produce the same
  lines. Suricata could only fill in ended flows without a plugin, because it
  logs flows only when they end.
- Sources: JSON Lines, https://jsonlines.org/; Zeek `ConnPolling`,
  https://github.com/zeek/zeek/blob/master/scripts/base/protocols/conn/polling.zeek;
  Suricata eve flow records,
  https://github.com/OISF/suricata/blob/main/doc/userguide/output/eve/eve-json-format.rst
  and https://redmine.openinfosecfoundation.org/issues/2301.

## 2026-12-03: The C program prints, Python serves

`flowspool serve` starts `flowspool-probe`, reads its snapshot lines, checks
each one, and passes it to every viewer connected to the UNIX socket
`/run/flowspool/snapshots.sock`. A viewer receives the latest snapshot as soon
as it connects. If the probe stops, `flowspool serve` exits with an error and
systemd restarts the service.

- Why: the C program stays small and only handles packets. The socket, checking
  and fan-out are Python and can be tested without packets or privileges.
- The socket belongs to the `flowspool` group with mode 0660, so members of that
  group can read snapshots without root. `/run` is in memory, so nothing is
  written to disk.
- `flowspool watch` connects to the socket and prints the lines, for debugging
  or for piping into a viewer.

## 2026-12-03: A systemd service with one capability

`flowspool.service` runs `flowspool serve` as the system user `flowspool` with
only `CAP_NET_RAW` (packet capture), passed as an ambient capability so the
probe it starts has it too. It also uses `NoNewPrivileges`,
`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, and
`RuntimeDirectory=flowspool` for the socket.

- Why: capturing needs `CAP_NET_RAW` and nothing else; everything else about
  the service can be locked down.
- Sources: systemd.exec manual,
  https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
  (`AmbientCapabilities`, `CapabilityBoundingSet`, `NoNewPrivileges`,
  `RuntimeDirectory`); packet(7), https://man7.org/linux/man-pages/man7/packet.7.html
  (packet sockets need `CAP_NET_RAW`).

## 2026-12-03: An INI configuration file

`/etc/flowspool/flowspool.conf`, read with Python's `configparser`:

```ini
[capture]
interface = eth0
snapshot_interval = 10

[flows]
max_flows = 100000
tcp_idle = 300
udp_idle = 120
other_idle = 30

[ndpi]
licence = not-for-profit

[paths]
probe = /opt/flowspool/bin/flowspool-probe
run_dir = /run/flowspool

[gateway]
enabled = false
```

Only `interface` is required. `[paths]` is there for tests and unusual
installs; the example file leaves it out. Unknown sections and settings are
reported as mistakes rather than ignored, so a misspelt setting is noticed.
The `[gateway]` settings are described under "Gateway mode" below; with
`enabled = true` they must be complete and consistent.

- Why INI: `configparser` is in the standard library on every supported Python.
  `tomllib` would need Python 3.11, and flowspool supports 3.10 like flowreel.
- The setup script installs an example file only if none exists, and never
  overwrites an existing one. `flowspool check-config` reports mistakes with the
  line they are on.

## 2026-12-03: An idempotent setup script, Debian 13 only

`scripts/setup.sh` is the only shell program. Run as root on Debian 13, it:

1. refuses to run unless `/etc/os-release` says `ID=debian` and `VERSION_ID="13"`;
2. installs build and run dependencies with apt (`adduser`, `build-essential`,
   `autoconf`, `automake`, `libtool`, `pkg-config`, `libpcap-dev`,
   `python3-venv`, `curl`, `ca-certificates`);
3. downloads, checks and builds nDPI 6.0 into `/opt/flowspool/ndpi`, skipping
   this if that version is already there (with less than 2 GB of memory it
   builds with one job);
4. builds `flowspool-probe` and installs it to `/opt/flowspool/bin`, skipping
   this if its source has not changed;
5. creates a Python virtual environment in `/opt/flowspool/venv`, installs
   flowspool into it if its source changed, and links
   `/usr/local/bin/flowspool` to it;
6. creates the `flowspool` system user and group if missing;
7. installs the example configuration if none exists, with the interface set
   to the one the default route uses;
8. (with `--capture-user`) sets up the viewer's capture permission;
9. (when `[gateway] enabled = true`) installs `dnsmasq-base` and `nftables`
   and starts `flowspool-gateway.service`; when it is false, stops and removes
   that service if it was installed;
10. installs and enables `flowspool.service`, and restarts it only if
    something it uses changed.

Builds happen in `/var/tmp/flowspool-build`, not in the checkout, so the
checkout never fills with files owned by root. At the end the script removes
that folder and, if it installed packages, apt's package cache, so a small
disk keeps its space for captures. What was built is recorded under
`/opt/flowspool`, so later runs do not rebuild because the folder is gone.

Options: `--dry-run` prints each step it would take and changes nothing.
`--capture-user NAME` sets up the viewer's capture permission (see "Viewers
capture with dumpcap") and adds NAME to the `flowspool` group. `--no-service`
skips the services, for containers without systemd.

- Why idempotent: running it again after an update or a failure must be safe
  and should change only what is out of date. Each step checks first.
- Why a virtual environment and not pipx or pip: pipx installs for one user,
  not for a system service, and Debian marks its system Python as externally
  managed, so `pip install` into it is refused.
- Source: PEP 668, https://peps.python.org/pep-0668/ (externally managed
  environments).

## 2026-12-03: Viewers capture with dumpcap, through Debian's own setting

For flowlens's `-log` option, the setup script (with `--capture-user NAME`)
answers yes to Debian's `wireshark-common/install-setuid` question, installs
`wireshark-common`, and adds NAME to the `wireshark` group. The viewer can then
run `dumpcap -i IFACE -F pcap -w NAME.pcap` as that user, without sudo.

- Why: `dumpcap` is a program that only captures. Debian's package makes it
  runnable only by root and the `wireshark` group and gives it the capture
  capabilities instead of full root, and reapplies this on every upgrade.
  Giving tcpdump a capability by hand would add nothing to install, but an
  upgrade of the tcpdump package replaces the file and with it the capability,
  so it would need an apt hook to put it back.
- Cost: 26 packages, about 140 MB installed, mostly `libwireshark18`.
- Source: `debian/wireshark-common.postinst` in Debian's wireshark
  4.4.19-0+deb13u1 (`setcap cap_net_raw,cap_net_admin=eip`, group `wireshark`),
  https://sources.debian.org/src/wireshark/.

## 2026-12-03: `flowspool status`

Prints, without root:

- whether `flowspool.service` is active, since when, and its last exit status
  (from `systemctl show`);
- the configured interface and snapshot interval;
- the time and size of the latest snapshot (number of flows, packets, drops),
  read from the socket;
- the probe's nDPI version and the number of connected viewers.

It exits with status 0 if the service is active and a snapshot arrived within
two intervals, and 1 otherwise, so it can be used in scripts.

## 2026-12-03: Gateway mode, off by default (milestone 2)

Gateway mode turns the VM into the gateway for the devices behind the test
router. Devices get an address from the VM, and the VM forwards their traffic
to the internet through its uplink. flowspool watches the LAN side, so
snapshots show each device's own address.

```
phone ─Wi-Fi─ router (DHCP off, access point) ─ USB adapter ─ Mac ─bridge─ lima0 │ VM │ eth0 ─ internet
                                                   10.42.0.100–199   ◀── DHCP, DNS ──┘    └── address translation
```

### Settings

```ini
[gateway]
enabled = false            # off by default
lan_interface = lima0      # faces the devices
uplink_interface = eth0    # faces the internet
address = 10.42.0.1/24     # the VM's address on the LAN side
dhcp_range = 10.42.0.100-10.42.0.199
lease_time = 12h
```

- `[capture] interface` must equal `lan_interface` when gateway mode is on;
  `flowspool check-config` says so otherwise. On the uplink side every device
  would appear under the VM's own address.
- `address` and `dhcp_range` must be in one private block, the range must be
  inside the address's network and must not contain the address, and the two
  interfaces must differ. Mistakes are reported with the setting at fault.
- Why 10.42.0.0/24: it must not clash with any network the Mac or VM already
  uses. Home routers and VM software (Lima's own networks among them) mostly
  use 192.168.0.0/16, so a 10.x network keeps clear of them.
- Tests and documentation examples keep using 192.0.2.0/24 (RFC 5737).

### What turning it on does, inside the VM only

One service, `flowspool-gateway.service`, runs as root. Starting it runs
`flowspool gateway up`, then dnsmasq in the foreground; stopping it runs
`flowspool gateway down`. `up` takes these steps, in order, and stops at the
first that fails, undoing what it did:

1. **Refuse if another DHCP server answers on the LAN side.** It sends one DHCP
   discover on `lan_interface` and waits 3 seconds. Any offer means the cable
   is on a network that already has a DHCP server (for example a home network),
   and handing out a second set of addresses there would break it. This is the
   one check that protects other people's networks, so it cannot be turned off.
2. **Stop the VM itself asking for an address on the LAN side.** Lima's
   cloud-init configuration runs a DHCP client on `lima0` with route priority
   100, ahead of `eth0`'s 200. Once the VM serves addresses there, the VM could
   take one from itself and move its own default route to `lima0`. `up` writes
   `/run/systemd/network/05-flowspool-lan.network` with `Unmanaged=yes` for
   `lan_interface` and reloads systemd-networkd, so networkd leaves that
   interface alone. The file is in `/run`, so it disappears at shutdown and
   leaves cloud-init's own files untouched. If NetworkManager manages the
   interface instead, `up` refuses with a clear message (not supported in
   milestone 2); on a machine where nothing manages it, this step is skipped.
3. **Give the LAN side its address:** `ip link set lima0 up` and
   `ip address replace 10.42.0.1/24 dev lima0`. No gateway is set on it, so the
   VM's own internet stays on `eth0`.
4. **Turn on IPv4 forwarding** by writing `/proc/sys/net/ipv4/ip_forward`, after
   saving its previous value in `/run/flowspool-gateway/`. This replaces the
   earlier idea of a file in `/etc/sysctl.d/`: forwarding is on only while the
   service runs, and nothing persists.
5. **Add address translation** with one nftables table of its own:
   ```
   table ip flowspool_gateway {
     chain postrouting {
       type nat hook postrouting priority srcnat;
       ip saddr 10.42.0.0/24 oifname "eth0" masquerade
     }
   }
   ```
   The table holds only this chain, and forwarded traffic passes as the kernel
   forwards it by default. Debian's own `nftables.service` is not
   enabled, because its start-up file begins by clearing every table.
6. **Write dnsmasq's configuration** to `/run/flowspool-gateway/dnsmasq.conf`:
   ```
   interface=lima0
   bind-interfaces
   dhcp-range=10.42.0.100,10.42.0.199,12h
   dhcp-option=option:router,10.42.0.1
   dhcp-option=option:dns-server,10.42.0.1
   dhcp-authoritative
   dhcp-leasefile=/run/flowspool-gateway/leases
   resolv-file=/run/systemd/resolve/resolv.conf
   ```
   `bind-interfaces` makes dnsmasq listen on the LAN address only, so it
   leaves systemd-resolved's own DNS listener alone. It forwards DNS questions
   to the VM's real upstream servers (systemd-resolved's list, not its local
   stub). Query logging stays off; flowspool already learns server names from
   the traffic itself.

`down` reverses steps 6 to 2: dnsmasq stops, the nftables table is deleted,
forwarding is set back to its saved value, the address is removed, and the
networkd file is deleted and networkd reloaded. Afterwards the VM's network is
as it was before `up`.

- IPv6: not offered. Devices get IPv4 only, and nothing routes IPv6, so they
  fall back to IPv4.
- `flowspool.service` starts after `flowspool-gateway.service` when both are
  enabled, so the probe captures on an interface that is already up.

### Setup and status

- `[gateway] enabled = true` plus another `sudo scripts/setup.sh` installs
  `dnsmasq-base` (the program only, without Debian's system-wide dnsmasq
  service) and `nftables` (the `nft` tool only), installs and starts
  `flowspool-gateway.service`. `enabled = false` plus `setup.sh` stops it
  (which runs `down`), disables it and removes the unit. Both stay idempotent.
- `flowspool status` gains a gateway section: on or off, the LAN address,
  the number of devices with an address (from the lease file), and the result
  of the last DHCP-server check.
- `flowspool gateway check` runs step 1 on its own and reports, so the cabling
  can be tested before anything is changed.

### Testing without a VM

- **Settings:** parsing and every validation rule, with documentation
  addresses.
- **Generated files:** dnsmasq configuration and nftables table produced from
  settings and compared with expected files; in the Debian CI container,
  `dnsmasq --test` and `nft -c -f` check them for real (the container gets the
  `NET_ADMIN` capability for `nft -c`).
- **Up and down:** run with a fake command runner that records each command,
  checking the order, that a failure at any step undoes the earlier ones, and
  that `down` after `up` leaves nothing behind.
- **DHCP-server check:** the discover packet is built and offers are parsed by
  plain functions, tested with hand-written packets (RFC 2131 format); only the
  socket part needs the VM.
- **Service file:** `systemd-analyze verify`.

### Test in the VM, with the router

1. `flowspool gateway check` reports no other DHCP server.
2. Turn gateway mode on; a phone joining the router's Wi-Fi gets an address
   in 10.42.0.100–199 and can browse.
3. `flowspool watch --summary` shows the phone's flows, labelled.
4. The VM's own internet and the Mac's internet stay up throughout.
5. Turn gateway mode off; `ip address`, `nft list ruleset` and
   `net.ipv4.ip_forward` are as they were before.

### Built and checked, 2026-12-03

Built as designed, with these changes found while testing in the VM:

- `flowspool-gateway.service` runs with `Group=flowspool`. systemd resets the
  run folder's owner before each command a service runs, so the group could
  not be set from `gateway up`; with the service's group set, the folder is
  `root:flowspool` and `flowspool status` reads the lease file without root.
- `RuntimeDirectoryPreserve=restart` keeps the lease list across restarts; it
  is still cleared when the gateway stops, so the device count starts again
  from zero and devices reappear as they renew (at most half the lease time).
- dnsmasq also gets `no-hosts` (the VM's own host names are not served to
  devices), `domain-needed` and `bogus-priv` (plain names and private reverse
  lookups are not sent upstream), and `pid-file` in the run folder.
- The DHCP check cannot see this machine's own dnsmasq, because frames the VM
  sends do not come back to it; `gateway check` says so when the gateway is
  running. It has not yet been tried against a second, real DHCP server (for
  example by briefly switching the router's own DHCP on).

Results in the development VM, with the test router and a phone:

- The check found no other DHCP server; `gateway up` ran all six steps; the
  VM's own default route stayed on `eth0` and its internet kept working.
- The phone, rejoining the router's Wi-Fi, was given an address in the DHCP range and could
  browse. One snapshot listed 94 of its flows, labelled by nDPI (for example
  `QUIC.FbookReelStory`, `TLS.Facebook`, `TLS.FacebookMessenger`,
  `TLS.GoogleServices`, DNS), with no dropped packets.
- Turning gateway mode off restored the address list, routes, forwarding (0)
  and networkd files exactly; the only difference from the earlier record was
  Lima's own `ip nat` table, which existed before but could not be listed until
  `nft` was installed. Turning it on again brought the phone back without it
  reconnecting. A second setup run changed nothing.

### Known limits

- Traffic between two devices on the router (phone to TV, for example) stays
  inside the router and is not seen.
- Devices lose internet whenever the VM or the Mac is stopped, by design.
- Two layers of address translation (the VM, then Lima's own NAT), which
  ordinary browsing and apps handle.
- Throughput is limited by the path through the Mac and the VM; fine for a
  few test devices.

Sources:
- dnsmasq manual, https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html
  (`interface`, `bind-interfaces`, `dhcp-range`, `dhcp-option`,
  `dhcp-authoritative`, `dhcp-leasefile`, `resolv-file`).
- systemd.network manual,
  https://www.freedesktop.org/software/systemd/man/latest/systemd.network.html
  (`Unmanaged=`; files in `/run/systemd/network` and lexical ordering).
- Linux kernel IP sysctl documentation,
  https://docs.kernel.org/networking/ip-sysctl.html (`ip_forward`).
- nftables wiki, NAT,
  https://wiki.nftables.org/wiki-nftables/index.php/Performing_Network_Address_Translation_(NAT).
- RFC 2131 (DHCP), https://www.rfc-editor.org/rfc/rfc2131; RFC 1918 (private
  addresses), https://www.rfc-editor.org/rfc/rfc1918; RFC 5737
  (documentation addresses).
- Observed in the VM: Lima's `/etc/netplan/50-cloud-init.yaml` enables
  `dhcp4` on `lima0` with `route-metric: 100` and on `eth0` with 200;
  systemd-networkd and systemd-resolved are active; Debian 13 offers
  `dnsmasq-base` 2.91 and `nftables` 1.1.3.

## 2026-12-03: Testing without a VM

Every part is tested on a Mac or a CI runner:

- **Python** (config, snapshot checking, socket fan-out, status, command line):
  pytest. The socket tests use a real UNIX socket in a temporary folder and a
  fake probe, a short Python script that prints hand-written snapshot lines.
  `flowspool status` is tested with a fake `systemctl`.
- **The probe**: it has an offline mode, `-r file.pcap`, in which the snapshot
  clock follows packet times, so output is repeatable. Test captures are made
  by `tests/pcapgen.py`, which writes packets by hand: a DNS lookup, a TLS
  ClientHello with a server name, an HTTP request, a flow seen from its middle,
  an idle timeout and a TCP close. All addresses are from RFC 5737 and all
  names end in `.example`. Tests check ages, byte counts, client and server,
  ended flows and labels.
- **The setup script**: ShellCheck; dry-run tests with a fake `os-release` (it
  must refuse non-Debian systems and list its steps); and a CI job that runs it
  for real, twice, in a `debian:trixie` container with `--no-service`. The
  second run must change nothing.
- **The service file**: `systemd-analyze verify` on the Linux runner.
- **Gateway mode**: the dnsmasq, sysctl and nftables files are generated by
  Python functions and compared with expected files; the container job checks
  the nftables file with `nft -c -f`.
- CI runs on Linux and macOS with Python 3.10 and 3.13. The probe is built
  against Homebrew's nDPI 6.0 on macOS and against nDPI 6.0 built from the
  pinned archive (cached) on Linux.
- Source for the reserved values in test data: RFC 5737 (documentation IPv4
  ranges) and RFC 2606 (the `.example` name).

## 2026-12-03: Milestone 1

One interface, no gateway mode: the probe, `flowspool serve`, `watch`,
`status` and `check-config`, the service, the configuration file, the setup
script, tests, lint and CI.

- Known limit: in the development VM, milestone 1 sees only the VM's own
  traffic, because the VM sees only traffic that passes through it. Traffic
  from other devices needs gateway mode and the second interface.
- Known limit: a flow already open when flowspool starts has its `start` and
  `age` counted from the first packet flowspool saw, and may stay unlabelled,
  because nDPI needs a flow's first packets.

## 2026-12-03: Milestone 2

Gateway mode (see above), with the bridged USB Ethernet adapter in the
development VM. A phone on the test router gets its address from the VM, and
flowspool shows its flows live.

## 2026-12-03: Review of the probe, which parses untrusted packets

`flowspool-probe` reads packets from the network, so every byte it parses is
untrusted. It was reviewed and tested for that.

How:

- Built with `-Wall -Wextra -Werror` (clang on macOS, gcc 14 on Debian 13) and
  with AddressSanitizer and UndefinedBehaviorSanitizer (`make -C probe
  sanitize`); LeakSanitizer is on as well on Linux.
- `tests/pcapgen.py` writes malformed captures: every prefix of five ordinary
  packets, frames whose capture length is shorter than their wire length,
  zero-length records, wire lengths of 4 GB, IPv4 header lengths 0 to 15 words
  and impossible total lengths, IPv6 extension-header chains (valid, too long,
  and with lengths past the end), IPv4 and IPv6 fragments, one, two and five
  VLAN tags and a tag cut short, raw IP, BSD loopback and Linux "cooked"
  captures cut short, 600 frames of seeded random bytes, 253-character names,
  and files that end inside a record header or inside a packet.
  `tests/test_probe_malformed.py` runs the probe on each and fails on any
  sanitizer report, unexpected exit status or invalid output line.
- Every place the probe indexes into packet data or copies a name was read.

Findings:

| Severity | Finding | Fix |
| --- | --- | --- |
| Medium | The probe kept `CAP_NET_RAW` for its whole run, so a bug in packet parsing would have run with capture privilege. | It drops every capability and sets no-new-privileges right after opening the capture (Linux). Tested as root. |
| Low | `flowspool serve` kept `CAP_NET_RAW` for its whole run, although it needs it only to start the probe. It parses only the probe's checked output. | It drops every capability once the probe has started. Tested as root. |
| Low | A capture file that ends partway through a packet lost its last snapshot. | The last snapshot is printed, then the read error, with exit status 1. Tested. |
| Low | An IPv6 packet with more than 8 extension headers became a flow labelled with an extension-header number. | Such packets are not tied to a flow. Tested. |
| Hardening | Copying the server name relied on nDPI ending its string. | At most 255 bytes are copied, whatever nDPI returns. Tested with long names (nDPI shortens them itself today). |

No out-of-bounds read was found: every index into packet data is preceded by a
length check (Ethernet 14 bytes and 4 per VLAN tag, the other link types'
headers, IPv4 20 bytes and its stated header length, IPv6 40 bytes and 8 per
extension header with a re-check after skipping it, TCP 14 bytes, UDP 4). The
flow table cannot grow past `max_flows`: new flows are refused, and counted as
untracked, once it is full (tested with 500 flows and a limit of 100). No
sanitizer report was seen on macOS or Linux.

- Not covered: nDPI itself is not built with the sanitizers, so a fault inside
  nDPI's own parsing would not be caught by these tests.
- Both sanitizer runs, the malformed inputs and the capability tests run in CI
  on every push.

## 2026-12-03: Screenshots drawn from nDPI's public samples

`docs/screenshots/watch.svg` (animated), `status.svg` and `lab.svg` are drawn
by `scripts/make_screenshots.py`, in the same terminal style and colours as
flowreel's screenshots.

- The demo traffic is a timeline merged from eight of nDPI's public sample
  captures (Instagram, WhatsApp, YouTube over QUIC, Spotify, Netflix, Telegram,
  Reddit, Snapchat; `tests/cfgs/default/pcap` at nDPI tag 6.0), as if one phone
  used them in turn. Long quiet stretches inside a sample are shortened so the
  samples fit in one minute. The captures are downloaded when the script runs,
  checked against fixed SHA-256 sums, and never stored in the repository;
  flowreel's screenshots use the same kind of source.
- The pictures show the output of the real probe and the real `summary_line`
  and `flowspool status` code. Only the clock, the service's start time, the
  lease file (two devices with documentation-style hardware addresses) and the
  socket path shown are fixed by the script, so no local detail ends up in a
  picture.
- SVG, not GIF: sharp at any size, a few kilobytes, and GitHub shows its CSS
  animation in a README. The watch picture shows each snapshot line in turn
  and loops.

## 2026-12-03: No real traffic in the repository

Capture files, flow files and snapshot logs are ignored by git from the first
commit. Test data is written by hand.

- Why: traffic contains personal data.
- Source for reserved values: RFC 5737 and RFC 2606.

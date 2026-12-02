# A test-router lab on a Mac

This guide sets up flowspool on an Apple silicon Mac so you can watch a phone's
traffic live:

```
phone ─Wi-Fi─ test router (DHCP off) ─cable─ USB Ethernet ─ Mac ─bridge─ VM (flowspool) ─ internet
```

flowspool runs in a small Debian 13 VM. The VM is cabled, through the Mac's USB
Ethernet adapter, to a spare router with its DHCP switched off. The VM hands
out addresses to the router's Wi-Fi devices and forwards their traffic, so it
sees every flow they make. The Mac's own internet stays on Wi-Fi throughout.

## The quick way: one script

Get the code, plug the adapter in and cable it to the router (see "What you
need" below), then:

```bash
brew install git                       # if git is missing
git clone https://github.com/FSayedio/flowspool.git
cd flowspool
scripts/mac-lab.sh --dry-run           # shows every step; changes nothing
scripts/mac-lab.sh                     # does it all
```

The script does steps 1 to 6 below, in order. It finds the USB Ethernet adapter
by itself (or pass `--adapter en6`), skips whatever is already done, and **asks
before each change to the Mac**, saying what it is about to do. Those changes
(turning IP off on the adapter, installing the bridging helper, installing
Lima's permission file) ask for your administrator password. It takes about
five minutes the first time. At the end, join a phone to the router's Wi-Fi.

| Option | Effect |
| --- | --- |
| `--dry-run` | show every step without changing anything |
| `--no-router` | just the VM, watching its own traffic (skips the adapter, the helper and gateway mode) |
| `--adapter en6` | use this adapter instead of finding it |
| `--yes` | do not ask before each change |
| `--undo` | remove the lab from the Mac (asks before each removal) |

Run it again at any time, for example after updating the code: it checks each
step and only does what is missing.

The rest of this guide explains what the script does, step by step, for anyone
who wants to do it by hand or understand it.

## What you need

- An Apple silicon Mac with [Homebrew](https://brew.sh) and the Xcode Command
  Line Tools (`xcode-select --install`).
- A USB-C Ethernet adapter, or a USB-C hub with an Ethernet port. macOS
  supports the common Realtek chips without a driver.
- A spare router you can reconfigure, with its **DHCP server switched off**.
  Many routers have an "Access Point" or "Bridge" mode that does this.
- An Ethernet cable, and a phone (or any Wi-Fi device) to watch.
- About 2 GB of free disk on the Mac (Lima, the Debian image and the VM).

## 1. Install Lima and get the code

```bash
brew install lima
git clone https://github.com/FSayedio/flowspool.git
cd flowspool
```

[Lima](https://lima-vm.io/) runs Linux VMs from a file, with Apple's own
Virtualization framework. The VM is defined in `vm/flowspool.yaml`: Debian 13,
2 CPUs, 1 GB of memory, a 4 GB disk, nothing shared from the Mac and no ports
forwarded.

## 2. Plug in the adapter and keep the Mac off that network

1. Plug the adapter into the Mac, and cable it to the router. Use a LAN port,
   or the WAN port if the router is in Access Point mode (in that mode they
   behave the same; step 7 shows whether it works).
2. Find the adapter's name on the Mac:
   ```bash
   networksetup -listallhardwareports
   ```
   Look for **"USB 10/100/1000 LAN"** (the name macOS gives any USB Ethernet
   adapter) and note its device, such as `en6`. The name depends on which
   USB-C port you use, so **keep the adapter in the same port from now on**.
3. Stop the Mac from using that network itself. The VM will hand out
   addresses there, and without this the Mac could take one and send its own
   internet traffic through the VM. Replace the service name if yours differs
   (`networksetup -listnetworkserviceorder` lists them):
   ```bash
   sudo networksetup -setv4off "USB 10/100/1000 LAN"
   sudo networksetup -setv6LinkLocal "USB 10/100/1000 LAN"
   ```
   and put Wi-Fi first in **System Settings → Network → ⋯ → Set Service
   Order…**. This is the Mac's equivalent of giving an adapter a very high
   metric and no gateway on Windows.

   The adapter now shows "Not connected" in System Settings. That only means
   it has no address; the cable is live. You can confirm with
   `ifconfig en6 | grep status` (`active`).

## 3. Install Lima's bridging helper (socket_vmnet)

To bridge the VM onto the adapter, Lima needs its helper
[socket_vmnet](https://github.com/lima-vm/socket_vmnet), installed as root
where only root can change it. Lima's documentation asks for it to be built
from source; Homebrew's copy is not supported for this.

```bash
git clone https://github.com/lima-vm/socket_vmnet /tmp/socket_vmnet
cd /tmp/socket_vmnet
git checkout v1.2.2       # or the latest release
make
sudo make PREFIX=/opt/socket_vmnet install.bin
sudo chown -R root:wheel /opt/socket_vmnet
cd -
```

This copies two programs into `/opt/socket_vmnet/bin`. Nothing runs yet.

## 4. Tell Lima about the adapter

Lima's network settings live in `~/.lima/_config/networks.yaml` (Lima creates
it with examples the first time it runs). Replace its `networks:` section with
a single bridged network called `router`, using your adapter's name from
step 2:

```yaml
networks:
  user-v2:
    mode: user-v2
    gateway: 192.168.104.1
    netmask: 255.255.255.0
  router:
    mode: bridged
    interface: en6
```

Keeping only this one network matters: Lima's permission file (next) allows
`sudo` for every network listed, so with one network it allows exactly one
thing.

Generate the permission file, read it, then install it:

```bash
limactl sudoers > /tmp/etc_sudoers.d_lima
cat /tmp/etc_sudoers.d_lima          # three commands: make Lima's run folder,
                                     # start socket_vmnet bridged to en6, stop it
sudo install -o root -g wheel -m 0444 /tmp/etc_sudoers.d_lima /private/etc/sudoers.d/lima
limactl sudoers --check
```

From now on Lima starts and stops the bridge by itself, without asking for a
password.

## 5. Create the VM and install flowspool

```bash
scripts/vm.sh create      # or: scripts/vm.sh create-basic, without the router bridge
scripts/vm.sh deploy      # copies this checkout into the VM
scripts/vm.sh shell sh -c 'sudo sh ~/flowspool/scripts/setup.sh --capture-user "$(id -un)"'
```

The first `create` downloads Debian's cloud image (about 340 MB, once). Setup
then builds nDPI and takes about three minutes.

Inside the VM, `eth0` is its internet connection and `lima0` is the bridge to
the router.

## 6. Turn on gateway mode

Open a shell in the VM, check that nothing else hands out addresses on the
router's network, and turn gateway mode on:

```bash
limactl shell --reconnect flowspool      # --reconnect picks up the new groups
sudo flowspool gateway check             # must say no DHCP server answers
sudoedit /etc/flowspool/flowspool.conf
```

In the file, set:

```ini
[capture]
interface = lima0

[gateway]
enabled = true
lan_interface = lima0
uplink_interface = eth0
```

Then:

```bash
flowspool check-config
sudo sh ~/flowspool/scripts/setup.sh
sudo systemctl restart flowspool
flowspool status
```

`flowspool status` should show the service and the gateway as active.

## 7. Watch your phone

Join the phone to the router's Wi-Fi (turn Wi-Fi off and on if it was already
connected). It gets an address in 10.42.0.100–199 and can browse. In the VM:

```bash
flowspool watch --summary
```

Open a few apps on the phone and watch them appear, labelled by nDPI.

## Everyday use

```bash
limactl shell flowspool       # open a shell in the VM
limactl stop flowspool        # stop the VM (phones on the router lose internet)
limactl start flowspool       # start it again; flowspool and the gateway start by themselves
```

To turn gateway mode off, set `enabled = false` in
`/etc/flowspool/flowspool.conf` and run `sudo sh ~/flowspool/scripts/setup.sh`.
To update flowspool, run `scripts/vm.sh deploy` on the Mac and the setup script
again in the VM.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| `limactl start` fails to start socket_vmnet | The adapter is not plugged in, or its name changed (another USB-C port). Check `networksetup -listallhardwareports`, update `networks.yaml`, and repeat the sudoers part of step 4. |
| The phone connects but gets no address | `flowspool status` in the VM: is the gateway active? Is the router's DHCP off and is it in Access Point mode? Try the cable in a LAN port. |
| `gateway check` finds another DHCP server | The cable is on a network with its own DHCP server (perhaps the router's DHCP is still on, or it is your home network). Gateway mode will not start there, by design. |
| The Mac's internet goes through the VM | The adapter still has IPv4 on (step 2), or Wi-Fi is not first in the service order. |
| `flowspool watch` says permission denied | Your user is not in the `flowspool` group yet: run the setup script with `--capture-user`, then `limactl shell --reconnect flowspool`. |
| An app shows only as one tunnel | A VPN or iCloud Private Relay on the phone; turn it off to see per-app detail. |

## Undoing everything on the Mac

`scripts/mac-lab.sh --undo` does this, asking before each removal. By hand:

```bash
limactl delete --force flowspool
sudo rm /private/etc/sudoers.d/lima
sudo rm -rf /opt/socket_vmnet
sudo networksetup -setdhcp "USB 10/100/1000 LAN"
sudo networksetup -setv6automatic "USB 10/100/1000 LAN"
brew uninstall lima
```

Lima keeps its downloaded images in `~/Library/Caches/lima` and its settings
in `~/.lima`; remove those folders too if you want nothing left.

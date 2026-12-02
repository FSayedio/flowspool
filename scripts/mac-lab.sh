#!/bin/sh
# Set up the flowspool test-router lab on an Apple silicon Mac, in one go:
# Lima, the USB Ethernet adapter, Lima's bridging helper, the VM, flowspool
# inside it, and gateway mode. See docs/mac-lab.md for what each step does.
#
#   scripts/mac-lab.sh --dry-run          show every step; change nothing
#   scripts/mac-lab.sh                    set everything up (asks before each change to the Mac)
#   scripts/mac-lab.sh --no-router        just the VM, watching its own traffic
#   scripts/mac-lab.sh --undo             remove the lab from this Mac
#
# Safe to run again: each step checks first and skips what is already done.

set -eu

LIMA_VM=flowspool
SOCKET_VMNET_TAG=v1.2.2
SOCKET_VMNET_COMMIT=7160c755b3c298f02d8d5d1f1290c4d69a6f26fd
SOCKET_VMNET_DIR=/opt/socket_vmnet
SUDOERS_FILE=/private/etc/sudoers.d/lima
NETWORKS_FILE="$HOME/.lima/_config/networks.yaml"
ADAPTER_PORT="USB 10/100/1000 LAN"

REPO=$(cd "$(dirname "$0")/.." && pwd)
DRY_RUN=0
YES=0
ROUTER=1
UNDO=0
ADAPTER=

usage() {
    sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'
    echo
    echo "Options: --dry-run, --no-router, --adapter enN (default: found automatically),"
    echo "         --yes (do not ask before each change), --undo, --help"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --no-router) ROUTER=0 ;;
        --yes) YES=1 ;;
        --undo) UNDO=1 ;;
        --adapter)
            [ $# -ge 2 ] || { echo "mac-lab: --adapter needs a name such as en6" >&2; exit 2; }
            ADAPTER=$2
            shift
            ;;
        -h | --help) usage; exit 0 ;;
        *) echo "mac-lab: unknown option '$1'" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }
fail() { printf 'mac-lab: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# Run a command, or only show it in a dry run.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        say "would run: $*"
    else
        say "+ $*"
        "$@"
    fi
}

# Ask before a change to the Mac. Dry runs and --yes do not ask.
confirm() {
    [ "$DRY_RUN" -eq 1 ] && return 0
    [ "$YES" -eq 1 ] && return 0
    printf '%s [y/N] ' "$1"
    read -r answer </dev/tty || answer=
    case "$answer" in
        y | Y | yes | YES) return 0 ;;
        *) say "Skipped. Nothing was changed for this step; run the script again when ready."; exit 1 ;;
    esac
}

# --- Checks -----------------------------------------------------------------

check_mac() {
    [ "${MAC_LAB_UNAME:-$(uname -s)}" = Darwin ] || fail "this script runs on macOS only. On Debian 13, use scripts/setup.sh."
    [ "$(uname -m)" = arm64 ] || say "note: not an Apple silicon Mac; the VM file is written for one."
    have brew || fail "Homebrew is needed: see https://brew.sh"
    xcode-select -p >/dev/null 2>&1 || fail "the Xcode Command Line Tools are needed: run xcode-select --install"
    say "macOS found. Code: $REPO"
    [ "$DRY_RUN" -eq 1 ] && say "Dry run: nothing will be changed."
    return 0
}

# --- Finding the adapter and its network service ------------------------------

# Devices (en5, en6, ...) of USB Ethernet adapters.
usb_adapters() {
    networksetup -listallhardwareports | awk -v port="Hardware Port: $ADAPTER_PORT" '
        $0 == port { found = 1; next }
        found && /^Device:/ { print $2; found = 0 }'
}

link_up() {
    ifconfig "$1" 2>/dev/null | grep -q "status: active"
}

# The network service name (as in System Settings) for a device.
service_for_device() {
    networksetup -listnetworkserviceorder | awk -v dev="Device: $1)" '
        /^\([0-9*]+\) / { name = $0; sub(/^\([0-9*]+\) /, "", name) }
        index($0, dev) { print name; exit }'
}

# The service whose hardware is Wi-Fi.
wifi_service() {
    networksetup -listnetworkserviceorder | awk '
        /^\([0-9*]+\) / { name = $0; sub(/^\([0-9*]+\) /, "", name) }
        /Hardware Port: Wi-Fi,/ { print name; exit }'
}

# True if the service for this device still has an IPv4 configuration.
ipv4_on() {
    for key in $(printf 'list Setup:/Network/Service/[^/]+/Interface\n' | scutil | awk '{print $4}'); do
        device=$(printf 'show %s\n' "$key" | scutil | awk -F' : ' '/DeviceName/ {print $2}')
        if [ "$device" = "$1" ]; then
            id=$(printf '%s' "$key" | cut -d/ -f4)
            printf 'show Setup:/Network/Service/%s/IPv4\n' "$id" | scutil | grep -q ConfigMethod
            return
        fi
    done
    return 1
}

find_adapter() {
    step "Finding the USB Ethernet adapter"
    if [ -n "$ADAPTER" ]; then
        usb_adapters | grep -qx "$ADAPTER" || fail "$ADAPTER is not a USB Ethernet adapter on this Mac"
    else
        candidates=
        for device in $(usb_adapters); do
            link_up "$device" && candidates="$candidates $device"
        done
        # shellcheck disable=SC2086 # one word per device
        set -- $candidates
        if [ $# -eq 0 ]; then
            fail "no USB Ethernet adapter with a live cable. Plug it in, cable it to the router, and run this again."
        elif [ $# -gt 1 ]; then
            fail "several USB Ethernet adapters have a live cable ($*). Pick one with --adapter."
        fi
        ADAPTER=$1
    fi
    link_up "$ADAPTER" || fail "$ADAPTER has no live cable: check it is cabled to the router"
    SERVICE=$(service_for_device "$ADAPTER")
    [ -n "$SERVICE" ] || fail "cannot find the network service for $ADAPTER"
    say "adapter: $ADAPTER (\"$SERVICE\"), cable connected"
    say "keep it in this USB-C port: in another port it may get a different name"
}

# --- 1. Lima ----------------------------------------------------------------

install_lima() {
    step "1. Lima"
    if have limactl; then
        say "installed ($(limactl --version))"
    else
        run brew install lima
    fi
}

# --- 2. Keep the Mac itself off the router's network -------------------------

isolate_adapter() {
    step "2. Keep the Mac's own traffic off the adapter"
    if ipv4_on "$ADAPTER"; then
        say "\"$SERVICE\" can still take an address. Once the VM hands out addresses on that"
        say "network, the Mac could take one and send its own internet traffic through the VM."
        confirm "Turn off IPv4 (and limit IPv6 to link-local) on \"$SERVICE\"? Asks for your password."
        run sudo networksetup -setv4off "$SERVICE"
        run sudo networksetup -setv6LinkLocal "$SERVICE"
    else
        say "IPv4 is already off on \"$SERVICE\""
    fi
    wifi=$(wifi_service)
    first=$(networksetup -listnetworkserviceorder | sed -n 's/^(1) //p')
    if [ -z "$wifi" ] || [ "$first" = "$wifi" ]; then
        say "service order: ${first:-unknown} is first"
    else
        say "\"$first\" is ahead of \"$wifi\" in the service order."
        confirm "Move \"$wifi\" to the top of the service order? Asks for your password."
        rest=$(networksetup -listallnetworkservices | sed '1d; s/^\*//' | grep -vx "$wifi")
        # One argument per service name; names may contain spaces.
        old_ifs=$IFS
        IFS='
'
        # shellcheck disable=SC2086
        run sudo networksetup -ordernetworkservices "$wifi" $rest
        IFS=$old_ifs
    fi
}

# --- 3. socket_vmnet, Lima's bridging helper ----------------------------------

install_socket_vmnet() {
    step "3. Lima's bridging helper (socket_vmnet $SOCKET_VMNET_TAG)"
    binary="$SOCKET_VMNET_DIR/bin/socket_vmnet"
    if [ -x "$binary" ] && [ "$(stat -f %Su "$binary")" = root ] &&
        [ "$("$binary" --version 2>/dev/null)" = "$SOCKET_VMNET_TAG" ]; then
        say "installed in $SOCKET_VMNET_DIR, owned by root"
        return
    fi
    build=$(mktemp -d "${TMPDIR:-/tmp}/socket_vmnet.XXXXXX")
    run git clone -q https://github.com/lima-vm/socket_vmnet "$build/src"
    run git -C "$build/src" -c advice.detachedHead=false checkout -q "$SOCKET_VMNET_TAG"
    if [ "$DRY_RUN" -eq 0 ]; then
        commit=$(git -C "$build/src" rev-parse HEAD)
        [ "$commit" = "$SOCKET_VMNET_COMMIT" ] ||
            fail "socket_vmnet $SOCKET_VMNET_TAG is commit $commit, expected $SOCKET_VMNET_COMMIT. Stopping."
        say "source matches the expected release commit"
    fi
    run make -s -C "$build/src"
    say "This installs two programs into $SOCKET_VMNET_DIR/bin, owned by root, which Lima"
    say "uses to bridge the VM onto the adapter. It does not start anything."
    confirm "Install socket_vmnet into $SOCKET_VMNET_DIR? Asks for your password."
    run sudo make -s -C "$build/src" PREFIX="$SOCKET_VMNET_DIR" install.bin
    run sudo chown -R root:wheel "$SOCKET_VMNET_DIR"
    [ "$DRY_RUN" -eq 1 ] || rm -rf "$build"
}

# --- 4. Lima's network settings and permission file --------------------------

networks_yaml() {
    cat <<EOF
# Lima network settings for the flowspool lab (written by scripts/mac-lab.sh).
# Only one socket_vmnet network is defined, so the sudoers file that
# 'limactl sudoers' generates allows exactly one thing: socket_vmnet bridged
# to the USB Ethernet adapter.
paths:
  socketVMNet: "$SOCKET_VMNET_DIR/bin/socket_vmnet"
  varRun: /private/var/run/lima
  sudoers: $SUDOERS_FILE
group: admin
networks:
  user-v2:
    mode: user-v2
    gateway: 192.168.104.1
    netmask: 255.255.255.0
  router:
    mode: bridged
    interface: $ADAPTER
EOF
}

# The settings in a networks.yaml, without comments, for comparing.
settings_of() {
    grep -v '^[[:space:]]*#' | grep -v '^[[:space:]]*$' | tr -d '"'
}

configure_lima_network() {
    step "4. Lima's bridge to $ADAPTER"
    wanted=$(networks_yaml)
    if [ -f "$NETWORKS_FILE" ] &&
        [ "$(settings_of <"$NETWORKS_FILE")" = "$(printf '%s\n' "$wanted" | settings_of)" ]; then
        say "$NETWORKS_FILE is up to date"
    else
        if [ -f "$NETWORKS_FILE" ]; then
            backup="$NETWORKS_FILE.before-flowspool"
            [ -f "$backup" ] || run cp "$NETWORKS_FILE" "$backup"
        fi
        if [ "$DRY_RUN" -eq 1 ]; then
            say "would write $NETWORKS_FILE with one bridged network, 'router', on $ADAPTER"
        else
            mkdir -p "$(dirname "$NETWORKS_FILE")"
            printf '%s\n' "$wanted" >"$NETWORKS_FILE"
            say "wrote $NETWORKS_FILE (one bridged network, 'router', on $ADAPTER)"
        fi
    fi

    generated=$(mktemp "${TMPDIR:-/tmp}/lima-sudoers.XXXXXX")
    if [ "$DRY_RUN" -eq 1 ] &&
        [ "$(settings_of <"$NETWORKS_FILE" 2>/dev/null)" != "$(printf '%s\n' "$wanted" | settings_of)" ]; then
        say "would generate Lima's sudoers file for $ADAPTER, show it, and install it as $SUDOERS_FILE"
        rm -f "$generated"
        return
    fi
    limactl sudoers >"$generated"
    if [ -f "$SUDOERS_FILE" ] && cmp -s "$generated" "$SUDOERS_FILE"; then
        say "$SUDOERS_FILE is up to date"
        rm -f "$generated"
        return
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        say "would show Lima's new sudoers file and install it as $SUDOERS_FILE"
        rm -f "$generated"
        return
    fi
    visudo -cf "$generated" >/dev/null || fail "the generated sudoers file did not pass visudo's check"
    say "Lima's permission file lets members of the admin group run, without a password,"
    say "only these commands (start and stop the bridge to $ADAPTER):"
    sed 's/^/    /' "$generated"
    confirm "Install it as $SUDOERS_FILE? Asks for your password."
    run sudo install -o root -g wheel -m 0444 "$generated" "$SUDOERS_FILE"
    rm -f "$generated"
    limactl sudoers --check >/dev/null 2>&1 && say "sudoers check passed"
}

# --- 5. The VM and flowspool inside it ----------------------------------------

vm_exists() {
    limactl list -q 2>/dev/null | grep -qx "$LIMA_VM"
}

vm() {
    limactl shell "$LIMA_VM" "$@"
}

create_vm() {
    step "5. The VM"
    if vm_exists; then
        if [ "$(limactl list --format '{{.Status}}' "$LIMA_VM")" = Running ]; then
            say "running"
        else
            run limactl start --tty=false "$LIMA_VM"
        fi
    elif [ "$ROUTER" -eq 1 ]; then
        run "$REPO/scripts/vm.sh" create
    else
        run "$REPO/scripts/vm.sh" create-basic
    fi
}

install_flowspool() {
    step "6. flowspool inside the VM"
    run "$REPO/scripts/vm.sh" deploy
    # shellcheck disable=SC2016 # expanded inside the VM
    run limactl shell "$LIMA_VM" sh -c 'sudo sh ~/flowspool/scripts/setup.sh --capture-user "$(id -un)"'
}

# --- 7. Gateway mode ----------------------------------------------------------

enable_gateway() {
    step "7. Gateway mode"
    if vm_exists && vm flowspool gateway is-enabled >/dev/null 2>&1; then
        say "already on"
        return
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        say "would check that no other DHCP server answers on lima0, turn gateway mode on in"
        say "/etc/flowspool/flowspool.conf inside the VM, run setup again and restart flowspool"
        return
    fi
    say "checking that no other DHCP server answers on the router's network..."
    if ! vm sudo flowspool gateway check; then
        fail "another DHCP server answers there (is the router's DHCP still on?). Gateway mode was not turned on."
    fi
    # shellcheck disable=SC2016 # runs inside the VM
    run limactl shell "$LIMA_VM" sudo sh -c '
        f=/etc/flowspool/flowspool.conf
        sed -i "s/^interface = .*/interface = lima0/; s/^enabled = .*/enabled = true/" "$f"
        for pair in lan_interface=lima0 uplink_interface=eth0; do
            key=${pair%%=*}; value=${pair#*=}
            if grep -q "^$key = " "$f"; then sed -i "s/^$key = .*/$key = $value/" "$f"
            elif grep -q "^# $key = " "$f"; then sed -i "s/^# $key = .*/$key = $value/" "$f"
            else sed -i "/^enabled = /a $key = $value" "$f"; fi
        done'
    vm flowspool check-config
    # shellcheck disable=SC2016
    run limactl shell "$LIMA_VM" sh -c 'sudo sh ~/flowspool/scripts/setup.sh'
    run limactl shell "$LIMA_VM" sudo systemctl restart flowspool
}

# --- Undo ---------------------------------------------------------------------

undo() {
    step "Removing the flowspool lab from this Mac"
    if vm_exists; then
        confirm "Delete the '$LIMA_VM' VM and everything in it?"
        run limactl delete --force "$LIMA_VM"
    fi
    if [ -f "$SUDOERS_FILE" ]; then
        confirm "Remove Lima's permission file $SUDOERS_FILE? Asks for your password."
        run sudo rm -f "$SUDOERS_FILE"
    fi
    if [ -d "$SOCKET_VMNET_DIR" ]; then
        confirm "Remove socket_vmnet from $SOCKET_VMNET_DIR? Asks for your password."
        run sudo rm -rf "$SOCKET_VMNET_DIR"
    fi
    if [ -f "$NETWORKS_FILE.before-flowspool" ]; then
        run mv "$NETWORKS_FILE.before-flowspool" "$NETWORKS_FILE"
    fi
    for device in $(usb_adapters); do
        service=$(service_for_device "$device")
        [ -n "$service" ] || continue
        if ! ipv4_on "$device"; then
            confirm "Turn IPv4 back on (automatic) for \"$service\"? Asks for your password."
            run sudo networksetup -setdhcp "$service"
            run sudo networksetup -setv6automatic "$service"
        fi
    done
    say "Lima itself stays installed; remove it with: brew uninstall lima"
}

# --- Main ---------------------------------------------------------------------

check_mac
if [ "$UNDO" -eq 1 ]; then
    undo
    exit 0
fi
install_lima
if [ "$ROUTER" -eq 1 ]; then
    find_adapter
    isolate_adapter
    install_socket_vmnet
    configure_lima_network
fi
create_vm
install_flowspool
[ "$ROUTER" -eq 1 ] && enable_gateway

step "Done"
if [ "$DRY_RUN" -eq 1 ]; then
    say "Dry run finished; nothing was changed."
elif [ "$ROUTER" -eq 1 ]; then
    say "Join a phone to the router's Wi-Fi, then watch its traffic with:"
    say "  limactl shell --reconnect $LIMA_VM flowspool watch --summary"
else
    say "Watch the VM's own traffic with:"
    say "  limactl shell --reconnect $LIMA_VM flowspool watch --summary"
fi

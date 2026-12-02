#!/bin/sh
# Install or update flowspool on Debian 13. Safe to run again: each step checks
# first and only changes what is missing or out of date.
#
#   sudo scripts/setup.sh --dry-run        show what would be done
#   sudo scripts/setup.sh                  install or update
#   sudo scripts/setup.sh --capture-user NAME
#                                          also let NAME read snapshots and
#                                          capture with dumpcap
#
# See DECISIONS.md ("An idempotent setup script") for what each step does and why.

set -eu

NDPI_VERSION=6.0
NDPI_SHA256=21fc40cab5505942c0b21d9bbaf73e9adf8162ddfe782e4cd072cab855a2eda9
NDPI_URL="https://github.com/ntop/nDPI/archive/refs/tags/${NDPI_VERSION}.tar.gz"

PREFIX=/opt/flowspool
CONFIG_DIR=/etc/flowspool
UNIT_PATH=/etc/systemd/system/flowspool.service
GATEWAY_UNIT_PATH=/etc/systemd/system/flowspool-gateway.service
BUILD_DIR=/var/tmp/flowspool-build
PACKAGES="adduser build-essential autoconf automake libtool pkg-config libpcap-dev python3-venv curl ca-certificates"

# For tests only: read another os-release file.
OS_RELEASE=${FLOWSPOOL_OS_RELEASE:-/etc/os-release}

REPO=$(cd "$(dirname "$0")/.." && pwd)
DRY_RUN=0
CAPTURE_USER=
WITH_SERVICE=1
CHANGED=0
APT_USED=0

usage() {
    sed -n '2,11p' "$0" | sed 's/^# \{0,1\}//'
    echo
    echo "Options: --dry-run, --capture-user NAME, --no-service (for containers), --help"
}

while [ $# -gt 0 ]; do
    case "$1" in
        --dry-run) DRY_RUN=1 ;;
        --no-service) WITH_SERVICE=0 ;;
        --capture-user)
            [ $# -ge 2 ] || { echo "setup: --capture-user needs a user name" >&2; exit 2; }
            CAPTURE_USER=$2
            shift
            ;;
        -h | --help) usage; exit 0 ;;
        *) echo "setup: unknown option '$1'" >&2; usage >&2; exit 2 ;;
    esac
    shift
done

say() { printf '%s\n' "$*"; }
step() { printf '\n== %s\n' "$*"; }

# Run a command, or only show it in a dry run.
run() {
    if [ "$DRY_RUN" -eq 1 ]; then
        say "would run: $*"
    else
        say "+ $*"
        "$@"
    fi
}

have() { command -v "$1" >/dev/null 2>&1; }

# --- Refuse anything but Debian 13 ------------------------------------------

check_system() {
    if [ ! -r "$OS_RELEASE" ]; then
        say "setup: cannot read $OS_RELEASE; flowspool's setup runs only on Debian 13." >&2
        exit 1
    fi
    # shellcheck source=/dev/null # os-release is read, not part of this script
    os_id=$(. "$OS_RELEASE" && printf '%s' "${ID:-}")
    # shellcheck source=/dev/null
    os_version=$(. "$OS_RELEASE" && printf '%s' "${VERSION_ID:-}")
    if [ "$os_id" != debian ] || [ "$os_version" != 13 ]; then
        say "setup: this is '${os_id:-unknown} ${os_version:-}', not Debian 13. Nothing was changed." >&2
        exit 1
    fi
    if [ "$DRY_RUN" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
        say "setup: run as root, for example: sudo $0" >&2
        exit 1
    fi
    say "Debian 13 found. Code: $REPO"
    [ "$DRY_RUN" -eq 1 ] && say "Dry run: nothing will be changed."
    return 0
}

installed() {
    have dpkg-query && dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep -q "install ok installed"
}

sha256_of() {
    if have sha256sum; then
        sha256sum "$@" | awk '{print $1}'
    else
        shasum -a 256 "$@" | awk '{print $1}'
    fi
}

# --- 1. Packages ------------------------------------------------------------

install_packages() {
    step "1. Packages"
    missing=
    for package in $PACKAGES; do
        installed "$package" || missing="$missing $package"
    done
    if [ -z "$missing" ]; then
        say "all present"
        return
    fi
    run apt-get update
    # shellcheck disable=SC2086 # one word per package
    run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $missing
    APT_USED=1
}

# --- 2. nDPI ----------------------------------------------------------------

install_ndpi() {
    step "2. nDPI $NDPI_VERSION in $PREFIX/ndpi"
    marker="$PREFIX/ndpi/.flowspool-ndpi"
    if [ -f "$marker" ] && [ "$(cat "$marker")" = "$NDPI_VERSION $NDPI_SHA256" ]; then
        say "already built"
        return
    fi
    jobs=1
    if [ -r /proc/meminfo ]; then
        memory_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo)
        if [ "$memory_kb" -ge 1800000 ] && have nproc; then
            jobs=$(nproc)
        else
            say "less than 2 GB of memory: building with one job, which is slow but safe"
        fi
    fi
    archive="$BUILD_DIR/ndpi-$NDPI_VERSION.tar.gz"
    run mkdir -p "$BUILD_DIR"
    run curl -fsSL --retry 3 -o "$archive" "$NDPI_URL"
    if [ "$DRY_RUN" -eq 0 ]; then
        actual=$(sha256_of "$archive")
        if [ "$actual" != "$NDPI_SHA256" ]; then
            say "setup: nDPI archive checksum is $actual, expected $NDPI_SHA256. Stopping." >&2
            exit 1
        fi
        say "checksum OK"
    else
        say "would check the archive's SHA-256 is $NDPI_SHA256"
    fi
    source_dir="$BUILD_DIR/nDPI-$NDPI_VERSION"
    run rm -rf "$source_dir"
    run tar -xzf "$archive" -C "$BUILD_DIR"
    run sh -c "cd '$source_dir' && ./autogen.sh && ./configure --prefix='$PREFIX/ndpi' --with-only-libndpi"
    run make -C "$source_dir" -j "$jobs"
    run make -C "$source_dir" install
    if [ "$DRY_RUN" -eq 0 ]; then
        printf '%s %s\n' "$NDPI_VERSION" "$NDPI_SHA256" >"$marker"
    fi
    CHANGED=1
}

# --- 3. flowspool-probe -----------------------------------------------------

install_probe() {
    step "3. flowspool-probe in $PREFIX/bin"
    want=$(cat "$REPO/probe/flowspool-probe.c" "$REPO/probe/Makefile" | sha256_of -)
    want="$want $NDPI_VERSION"
    marker="$PREFIX/bin/.flowspool-probe-source"
    if [ -x "$PREFIX/bin/flowspool-probe" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = "$want" ]; then
        say "up to date"
        return
    fi
    # Build in a copy so the checkout is not filled with files owned by root.
    run rm -rf "$BUILD_DIR/probe"
    run mkdir -p "$BUILD_DIR/probe"
    run cp "$REPO/probe/flowspool-probe.c" "$REPO/probe/Makefile" "$BUILD_DIR/probe/"
    run make -C "$BUILD_DIR/probe" NDPI_PREFIX="$PREFIX/ndpi"
    run make -C "$BUILD_DIR/probe" install PREFIX="$PREFIX"
    if [ "$DRY_RUN" -eq 0 ]; then
        printf '%s\n' "$want" >"$marker"
    fi
    CHANGED=1
}

# --- 4. Python package ------------------------------------------------------

install_python() {
    step "4. flowspool in $PREFIX/venv"
    want=$(find "$REPO/src" "$REPO/pyproject.toml" -type f \( -name '*.py' -o -name '*.toml' \) \
        | LC_ALL=C sort | xargs cat | sha256_of -)
    marker="$PREFIX/venv/.flowspool-source"
    if [ -x "$PREFIX/venv/bin/flowspool" ] && [ -f "$marker" ] && [ "$(cat "$marker")" = "$want" ]; then
        say "up to date"
    else
        [ -x "$PREFIX/venv/bin/python" ] || run python3 -m venv "$PREFIX/venv"
        # Install from a copy, so pip leaves no build files in the checkout.
        run rm -rf "$BUILD_DIR/python"
        run mkdir -p "$BUILD_DIR/python"
        run cp -R "$REPO/src" "$REPO/pyproject.toml" "$REPO/README.md" "$REPO/LICENSE" \
            "$BUILD_DIR/python/"
        run "$PREFIX/venv/bin/pip" install --quiet --disable-pip-version-check "$BUILD_DIR/python"
        if [ "$DRY_RUN" -eq 0 ]; then
            printf '%s\n' "$want" >"$marker"
        fi
        CHANGED=1
    fi
    if [ "$(readlink /usr/local/bin/flowspool 2>/dev/null || true)" != "$PREFIX/venv/bin/flowspool" ]; then
        run ln -sf "$PREFIX/venv/bin/flowspool" /usr/local/bin/flowspool
    fi
}

# --- 5. User and group ------------------------------------------------------

create_user() {
    step "5. flowspool user and group"
    if have getent && getent group flowspool >/dev/null; then
        say "group exists"
    else
        run addgroup --system flowspool
    fi
    if id flowspool >/dev/null 2>&1; then
        say "user exists"
    else
        run adduser --system --ingroup flowspool --no-create-home --home /nonexistent \
            --shell /usr/sbin/nologin flowspool
    fi
}

# --- 6. Configuration -------------------------------------------------------

install_config() {
    step "6. Configuration in $CONFIG_DIR"
    if [ -f "$CONFIG_DIR/flowspool.conf" ]; then
        say "kept existing $CONFIG_DIR/flowspool.conf"
        return
    fi
    interface=
    if have ip; then
        interface=$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") {print $(i + 1); exit}}')
    fi
    interface=${interface:-eth0}
    say "interface: $interface (the one the default route uses)"
    run mkdir -p "$CONFIG_DIR"
    if [ "$DRY_RUN" -eq 1 ]; then
        say "would write $CONFIG_DIR/flowspool.conf from config/flowspool.conf.example"
    else
        sed "s/^interface = .*/interface = $interface/" "$REPO/config/flowspool.conf.example" \
            >"$CONFIG_DIR/flowspool.conf"
        chmod 0644 "$CONFIG_DIR/flowspool.conf"
        say "wrote $CONFIG_DIR/flowspool.conf"
    fi
    CHANGED=1
}

# --- 7. Capture permission for a viewer (optional) --------------------------

setup_capture_user() {
    [ -n "$CAPTURE_USER" ] || return 0
    step "7. Snapshot and capture permission for $CAPTURE_USER"
    if ! id "$CAPTURE_USER" >/dev/null 2>&1; then
        say "setup: no user named '$CAPTURE_USER'" >&2
        exit 1
    fi
    if installed wireshark-common && [ "$(stat -c %G /usr/bin/dumpcap 2>/dev/null)" = wireshark ]; then
        say "dumpcap already limited to the wireshark group"
    else
        if [ "$DRY_RUN" -eq 1 ]; then
            say "would answer yes to wireshark-common/install-setuid"
        else
            say "+ answer yes to wireshark-common/install-setuid"
            echo "wireshark-common wireshark-common/install-setuid boolean true" | debconf-set-selections
        fi
        if installed wireshark-common; then
            run env DEBIAN_FRONTEND=noninteractive dpkg-reconfigure wireshark-common
        else
            run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends wireshark-common
            APT_USED=1
        fi
    fi
    for group in flowspool wireshark; do
        if id -nG "$CAPTURE_USER" | tr ' ' '\n' | grep -qx "$group"; then
            say "$CAPTURE_USER is in $group"
        else
            run adduser "$CAPTURE_USER" "$group"
            say "$CAPTURE_USER must log in again for this to take effect"
        fi
    done
}

# --- 8. Gateway mode (optional) ---------------------------------------------

gateway_enabled() {
    [ -x "$PREFIX/venv/bin/flowspool" ] && [ -f "$CONFIG_DIR/flowspool.conf" ] &&
        "$PREFIX/venv/bin/flowspool" gateway is-enabled --config "$CONFIG_DIR/flowspool.conf"
}

setup_gateway() {
    if gateway_enabled; then
        step "8. Gateway mode (enabled in $CONFIG_DIR/flowspool.conf)"
        missing=
        for package in dnsmasq-base nftables; do
            installed "$package" || missing="$missing $package"
        done
        if [ -n "$missing" ]; then
            run apt-get update
            # shellcheck disable=SC2086 # one word per package
            run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $missing
            APT_USED=1
        else
            say "dnsmasq-base and nftables present"
        fi
        [ "$WITH_SERVICE" -eq 1 ] || { say "service skipped (--no-service)"; return; }
        gateway_changed=$CHANGED
        if [ -f "$GATEWAY_UNIT_PATH" ] && cmp -s "$REPO/systemd/flowspool-gateway.service" "$GATEWAY_UNIT_PATH"; then
            say "unit file up to date"
        else
            run install -m 0644 "$REPO/systemd/flowspool-gateway.service" "$GATEWAY_UNIT_PATH"
            run systemctl daemon-reload
            gateway_changed=1
        fi
        if [ "$DRY_RUN" -eq 0 ] && systemctl is-enabled --quiet flowspool-gateway 2>/dev/null; then
            say "enabled"
        else
            run systemctl enable flowspool-gateway
        fi
        if [ "$gateway_changed" -eq 1 ]; then
            run systemctl restart flowspool-gateway
        elif [ "$DRY_RUN" -eq 0 ] && systemctl is-active --quiet flowspool-gateway; then
            say "running, nothing changed"
        else
            run systemctl start flowspool-gateway
        fi
    else
        step "8. Gateway mode (off)"
        if [ -f "$GATEWAY_UNIT_PATH" ] && [ "$WITH_SERVICE" -eq 1 ]; then
            # Stopping runs 'flowspool gateway down', which puts the network back.
            run systemctl disable --now flowspool-gateway
            run rm -f "$GATEWAY_UNIT_PATH"
            run systemctl daemon-reload
        else
            say "nothing to do"
        fi
    fi
}

# --- Clean up -------------------------------------------------------------

# Small disks (the development VM has 4 GB) need the space for captures more
# than they need build leftovers. What was built is recorded under /opt, so a
# later run does not rebuild just because these are gone.
clean_up() {
    step "Cleaning up"
    cleaned=0
    if [ -d "$BUILD_DIR" ]; then
        run rm -rf "$BUILD_DIR"
        cleaned=1
    fi
    if [ "$APT_USED" -eq 1 ]; then
        run apt-get clean
        cleaned=1
    fi
    [ "$cleaned" -eq 1 ] || say "nothing to clean"
}

# --- 8. Service -------------------------------------------------------------

install_service() {
    if [ "$WITH_SERVICE" -eq 0 ]; then
        step "9. Service (skipped: --no-service)"
        return
    fi
    step "9. Service"
    if [ -f "$UNIT_PATH" ] && cmp -s "$REPO/systemd/flowspool.service" "$UNIT_PATH"; then
        say "unit file up to date"
    else
        run install -m 0644 "$REPO/systemd/flowspool.service" "$UNIT_PATH"
        run systemctl daemon-reload
        CHANGED=1
    fi
    if [ "$DRY_RUN" -eq 0 ] && systemctl is-enabled --quiet flowspool 2>/dev/null; then
        say "enabled"
    else
        run systemctl enable flowspool
    fi
    if [ "$CHANGED" -eq 1 ]; then
        run systemctl restart flowspool
    elif [ "$DRY_RUN" -eq 0 ] && systemctl is-active --quiet flowspool; then
        say "running, nothing changed"
    else
        run systemctl start flowspool
    fi
}

check_system
install_packages
install_ndpi
install_probe
install_python
create_user
install_config
setup_capture_user
setup_gateway
clean_up
install_service

step "Done"
if [ "$DRY_RUN" -eq 1 ]; then
    say "Dry run finished; nothing was changed."
elif [ "$WITH_SERVICE" -eq 1 ]; then
    say "Check it with: flowspool status"
fi

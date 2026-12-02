#!/bin/sh
# Manage the flowspool development VM with Lima (macOS host).
# Usage: scripts/vm.sh create|create-basic|start|stop|delete|shell|status|deploy
#   create        with the bridge to a test router (see docs/mac-lab.md)
#   create-basic  without it: the VM sees only its own traffic
#   deploy  copy this checkout into the VM at ~/flowspool (without local build
#           output), ready for:
#           scripts/vm.sh shell sh -c 'sudo sh ~/flowspool/scripts/setup.sh'
set -eu

NAME=flowspool
HERE=$(cd "$(dirname "$0")/.." && pwd)
DEFINITION="$HERE/vm/flowspool.yaml"

case "${1:-}" in
  create) limactl start --tty=false --name="$NAME" "$DEFINITION" ;;
  create-basic) limactl start --tty=false --name="$NAME" --set '.networks = []' "$DEFINITION" ;;
  start)  limactl start --tty=false "$NAME" ;;
  stop)   limactl stop "$NAME" ;;
  delete) limactl delete --force "$NAME" ;;
  shell)  shift; limactl shell "$NAME" "$@" ;;
  status) limactl list "$NAME" ;;
  deploy)
    COPYFILE_DISABLE=1 tar --no-xattrs -C "$HERE" \
      --exclude .git --exclude .venv --exclude .pytest_cache --exclude .ruff_cache \
      --exclude __pycache__ --exclude '*.egg-info' --exclude '*.dSYM' \
      --exclude probe/flowspool-probe --exclude probe/flowspool-probe-sanitize \
      --exclude '*.pcap' --exclude '*.pcapng' -cf - . |
      limactl shell "$NAME" sh -c 'rm -rf ~/flowspool && mkdir -p ~/flowspool && tar -C ~/flowspool -xf -'
    echo "Copied to ~/flowspool in the VM."
    ;;
  *)
    echo "usage: $0 create|create-basic|start|stop|delete|shell|status|deploy" >&2
    exit 2
    ;;
esac

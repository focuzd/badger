#!/bin/bash

if [[ $EUID -ne 0 ]]; then
    echo "Err: run the script as root." >&2
    exit 1
fi

set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

make -C "$root_dir"
if [[ -n "${SUDO_USER:-}" ]]; then
    chown "$SUDO_USER:$(id -gn "$SUDO_USER")" \
        "$root_dir/xdp_filter.o" "$root_dir/ctl" "$root_dir/detector"
fi

if ! ip -n victim link show dev veth-vic &>/dev/null; then
    echo "Err: network namespace 'victim' or device 'veth-vic' not found. Run scripts/lab_up.sh first." >&2
    exit 1
fi

ip -n victim link set dev veth-vic xdpgeneric off 2>/dev/null || true
ip -n victim link set dev veth-vic xdpgeneric obj "$root_dir/xdp_filter.o" sec xdp
echo "done"

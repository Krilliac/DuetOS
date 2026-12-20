#!/usr/bin/env bash
#
# gdb-port-pick.sh - choose the host TCP port for the COM2 GDB stub.
#
# One picker for tools/qemu/run.sh and the smoke harnesses that call it, so
# "the caller pinned this port" and "a harness suggested this port" cannot be
# confused (DP-24). Prints the chosen port on stdout.
#
# USAGE:
#   gdb-port-pick.sh BIND                  # any free ephemeral port on BIND
#   gdb-port-pick.sh BIND PORT pinned      # PORT, or exit 2 if it is not bindable
#   gdb-port-pick.sh BIND PORT hint        # PORT if bindable, else a free ephemeral port
#
#   BIND  IPv4 literal the QEMU tcp chardev will listen on (run.sh validates it).
#   PORT  1..65535.
#
# A pinned port is one the user set explicitly (DUETOS_GDB_PORT): honour it or
# fail loudly. A hint is a preference (run.sh's default 1234, or a harness's
# pre-picked DUETOS_GDB_PORT_HINT): a harness picks it before run.sh rebuilds
# the smoke ISO, and something else can take it during that build, so a busy
# hint falls back instead of failing the run.
#
# The probe binds and releases the port, so there is still a short window
# between this check and QEMU's own bind. QEMU then fails to start with a bind
# error; this script cannot close that window, only keep it short.
#
# EXIT: 0 port printed; 2 pinned port busy, bad arguments, or no port bindable
#       on BIND; 3 python3 missing (callers skip the probe and keep their port).
set -euo pipefail

usage() {
    echo "usage: gdb-port-pick.sh BIND [PORT pinned|hint]" >&2
    exit 2
}

[[ $# -eq 1 || $# -eq 3 ]] || usage
bind_addr="$1"
port="${2:-}"
mode="${3:-}"
if [[ -n "${port}" ]]; then
    [[ "${mode}" == "pinned" || "${mode}" == "hint" ]] || usage
    if [[ ! "${port}" =~ ^[0-9]{1,5}$ ]] || ((10#${port} < 1 || 10#${port} > 65535)); then
        echo "[gdb-port-pick] error: port ${port} is not in 1..65535" >&2
        exit 2
    fi
    port=$((10#${port}))
fi

if ! command -v python3 > /dev/null 2>&1; then
    echo "[gdb-port-pick] python3 not found; cannot probe ${bind_addr}" >&2
    exit 3
fi

# Bind BIND:PORT (PORT 0 = kernel-chosen ephemeral) and print the bound port,
# or print nothing when the bind fails. `|| true` keeps a failed bind from
# tripping `set -e`; callers decide by stdout content.
probe() {
    python3 - "${bind_addr}" "$1" 2> /dev/null << 'PY' || true
import socket, sys
s = socket.socket()
try:
    s.bind((sys.argv[1], int(sys.argv[2])))
    print(s.getsockname()[1])
finally:
    s.close()
PY
}

if [[ -n "${port}" ]]; then
    got="$(probe "${port}")"
    if [[ "${got}" == "${port}" ]]; then
        echo "${port}"
        exit 0
    fi
    if [[ "${mode}" == "pinned" ]]; then
        echo "[gdb-port-pick] error: ${bind_addr}:${port} is not bindable (port in use, or the address is not on this host)" >&2
        exit 2
    fi
fi

got="$(probe 0)"
if [[ -z "${got}" ]]; then
    echo "[gdb-port-pick] error: cannot bind any port on DUETOS_GDB_BIND=${bind_addr} (address not on this host?)" >&2
    exit 2
fi
if [[ -n "${port}" ]]; then
    echo "[gdb-port-pick] GDB port ${port} busy, falling back to ${got}" >&2
fi
echo "${got}"

#!/usr/bin/env bash
# bt-uart-smoke.sh -- manual QEMU smoke for an image built with
# -DDUETOS_BTUART_COM2_AUTOSTART=ON -DDUETOS_GDB_SERVER=OFF.
# Attaches a BlueZ btvirt virtual controller on COM2 (QEMU chardev socket)
# and asserts that the UART H:4 link completes HCI_Reset + Read_Local_Version
# and that bt_host receives a real Command Complete (Read_BD_ADDR) over UART.
#
# Usage: tools/qemu/bt-uart-smoke.sh <iso-image> [timeout-seconds]
# Env:   BTVIRT (default btvirt), BTVIRT_ARGS (default --server),
#        BTVIRT_SOCK (default /tmp/bt-server-bredrle), QEMU (default
#        qemu-system-x86_64), QEMU_BOOT_ARGS (default "-cdrom <iso-image>"),
#        LOG (default /tmp/duetos-bt-uart.log)
# Note:  Manual smoke (requires BlueZ emulator tool `btvirt`, not in base CI).
#        Pass NO_BTVIRT=1 to verify the 2 s bring-up timeout + quiet park path.
# Analyse: tools/test/boot-log-analyze.sh "$LOG"
set -euo pipefail
IMG="${1:?usage: $0 <iso-image> [timeout]}"
TIMEOUT="${2:-60}"
BTVIRT="${BTVIRT:-btvirt}"
BTVIRT_ARGS="${BTVIRT_ARGS:---server}"
SOCK="${BTVIRT_SOCK:-/tmp/bt-server-bredrle}"
QEMU="${QEMU:-qemu-system-x86_64}"
QEMU_BOOT_ARGS="${QEMU_BOOT_ARGS:--cdrom $IMG}"
LOG="${LOG:-/tmp/duetos-bt-uart.log}"
NO_BTVIRT="${NO_BTVIRT:-0}"

rm -f "$LOG"
if [ "$NO_BTVIRT" = "1" ]; then
    # shellcheck disable=SC2086
    timeout "$TIMEOUT" "$QEMU" -m 1G -display none -no-reboot $QEMU_BOOT_ARGS \
        -serial "file:$LOG" -serial null || true
    grep -qE "drivers/serial/bt-uart.*controller did not answer bring-up in time" "$LOG" || {
        echo "FAIL: expected bring-up timeout warning with no controller on COM2"
        exit 1
    }
    echo "PASS: UART HCI bring-up timed out and parked cleanly (log: $LOG)"
    exit 0
fi

# shellcheck disable=SC2086
"$BTVIRT" $BTVIRT_ARGS >/tmp/duetos-btvirt.log 2>&1 &
BTVIRT_PID=$!
trap 'kill "$BTVIRT_PID" 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do [ -S "$SOCK" ] && break; sleep 0.1; done
[ -S "$SOCK" ] || { echo "btvirt socket $SOCK did not appear (see /tmp/duetos-btvirt.log)"; exit 2; }

# shellcheck disable=SC2086
timeout "$TIMEOUT" "$QEMU" -m 1G -display none -no-reboot $QEMU_BOOT_ARGS \
    -serial "file:$LOG" -chardev "socket,id=bthci,path=$SOCK" -serial chardev:bthci || true

grep -qE "drivers/serial/bt-uart.*controller ready" "$LOG" || {
    echo "FAIL: UART HCI link never became ready"
    exit 1
}
grep -qE "net/bluetooth/host.*controller BD_ADDR read over transport.*btuart" "$LOG" || {
    echo "FAIL: no Command Complete reached bt_host over UART"
    exit 1
}
if grep -qE "net/bluetooth/host.*HCI command lost or refused" "$LOG"; then
    echo "FAIL: host commands lost over UART"
    exit 1
fi
echo "PASS: UART HCI controller attached and answering the host stack (log: $LOG)"

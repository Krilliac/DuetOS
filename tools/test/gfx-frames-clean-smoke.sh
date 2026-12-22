#!/usr/bin/env bash
#
# gfx-frames-clean-smoke.sh — runtime proof of the content-diff frame
# elision (kernel/drivers/video/framebuffer.cpp).
#
# WHAT IT PROVES
#   On an idle autologin desktop (boot=desktop autologin=1 motion=off
#   theme=classic):
#     1. The content diff elides a recompose that changes nothing (without it
#        an idle desktop flickers, #286). The ui-ticker composes only when
#        something changed, so the smoke asks: `gfx recompose 8` composes 8
#        times back to back; they must compose, land `clean`, never `full`.
#     2. The desktop is not frozen (#288): over the idle window the ui-ticker
#        pass counter climbs AND at least one frame is composed -- the window is
#        over a minute long, so the top-strip clock alone must redraw.
#     3. An idle desktop composes at most about once a second: no more composes
#        than ticker passes (or than seconds elapsed), and no full frame.
#   What it cannot see: a ticker that composes on EVERY pass instead of only on
#   changed ones. Under TCG the CPU readout differs on nearly every pass, so the
#   two look the same from the counters.
#
# HOW
#   Boots a single-entry smoke ISO (motion=off stops the animated wallpaper;
#   theme=classic has no live CPU/FPS/task readouts -- the default theme's
#   change while 8 composes run under TCG, so none of them is unchanged; no PE
#   smokes) under QEMU with `-vga virtio` (the virtio-gpu backend whose
#   host round-trip the elision removes), COM1 on a bidirectional unix socket.
#   After the bringup-complete marker it drives the kernel serial shell with
#   `gfx recompose 8` and two `gfx stats`. Both are ungated because COM1 is
#   never an admin line (bare `gfx` is RequireAdmin-gated).
#
# USAGE
#   tools/test/gfx-frames-clean-smoke.sh
#
# ENV
#   DUETOS_PRESET     build preset (default x86_64-debug; the boot uses autologin=1,
#                     which release kernels will not honour)
#   DUETOS_IDLE_SECS  idle window between the two gfx reads (default 65, minimum 65)
#   DUETOS_BOOT_TIMEOUT  max secs to wait for bringup-complete (default 480: the
#                     debug kernel under TCG on a loaded host takes minutes)
#   DUETOS_OVMF_CODE / DUETOS_OVMF_VARS  OVMF firmware overrides
#
# EXIT 0 = all three proven. Non-zero otherwise, with one FAIL line per failure
# mode; the serial log path is printed for triage with boot-log-analyze.sh.

set -euo pipefail
readonly SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"

PRESET="${DUETOS_PRESET:-x86_64-debug}"
BUILD_DIR="${REPO_ROOT}/build/${PRESET}"
KERNEL_ELF="${BUILD_DIR}/kernel/duetos-kernel.elf"
IDLE_SECS="${DUETOS_IDLE_SECS:-65}"
BOOT_TIMEOUT="${DUETOS_BOOT_TIMEOUT:-480}"
OVMF_CODE="${DUETOS_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}"
OVMF_VARS_TEMPLATE="${DUETOS_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}"

STAGE="${BUILD_DIR}/gfx-clean-iso-stage"
SMOKE_ISO="${BUILD_DIR}/duetos-gfx-clean.iso"
SERIAL_SOCK="${BUILD_DIR}/gfx-clean-serial.sock"
MON_SOCK="${BUILD_DIR}/gfx-clean-mon.sock"
SERIAL_LOG="${BUILD_DIR}/gfx-clean.serial.log"
OVMF_VARS_COPY="${BUILD_DIR}/gfx-clean-ovmf-vars.fd"
NVME_IMAGE="${BUILD_DIR}/gfx-clean-nvme0.img"
SATA_IMAGE="${BUILD_DIR}/gfx-clean-sata0.img"

# Shorter than a minute, a quiet desktop may legitimately compose nothing.
(( IDLE_SECS >= 65 )) || { echo "error: DUETOS_IDLE_SECS must be at least 65" >&2; exit 1; }
[[ -f "${KERNEL_ELF}" ]] || { echo "error: kernel not built: ${KERNEL_ELF}" >&2; exit 1; }
command -v grub-mkrescue >/dev/null || { echo "error: grub-mkrescue missing" >&2; exit 1; }

# Single-entry smoke ISO — same cmdline shape run.sh's smoke path uses.
rm -rf "${STAGE}"; mkdir -p "${STAGE}/boot/grub"
cp "${KERNEL_ELF}" "${STAGE}/boot/duetos-kernel.elf"
cat > "${STAGE}/boot/grub/grub.cfg" <<'EOF'
set timeout=0
set default=0
menuentry "DuetOS — gfx-clean idle desktop" {
    multiboot2 /boot/duetos-kernel.elf boot=desktop smoke=none autologin=1 motion=off theme=classic
    # GRUB 2.12 EFI heap headroom before boot; see boot/grub/grub.cfg.
    set duetos_heap_pad="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"; for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do set duetos_heap_pad="${duetos_heap_pad}${duetos_heap_pad}"; done; unset duetos_heap_pad; unset duetos_heap_i
    boot
}
EOF
grub-mkrescue --compress=xz -o "${SMOKE_ISO}" "${STAGE}" >/dev/null 2>&1
[[ -f "${SMOKE_ISO}" ]] || { echo "error: smoke ISO build failed" >&2; exit 1; }

cp "${OVMF_VARS_TEMPLATE}" "${OVMF_VARS_COPY}"
python3 "${SCRIPT_DIR}/../qemu/make-gpt-image.py" "${NVME_IMAGE}"
python3 "${SCRIPT_DIR}/../qemu/make-gpt-image.py" "${SATA_IMAGE}"
rm -f "${SERIAL_SOCK}" "${MON_SOCK}" "${SERIAL_LOG}"

qemu-system-x86_64 \
    -drive "if=pflash,format=raw,readonly=on,file=${OVMF_CODE}" \
    -drive "if=pflash,format=raw,file=${OVMF_VARS_COPY}" \
    -machine q35 -cpu max -m 512M \
    -vga virtio \
    -display none \
    -chardev "socket,id=com1,path=${SERIAL_SOCK},server=on,wait=off" \
    -serial chardev:com1 \
    -monitor "unix:${MON_SOCK},server,nowait" \
    -no-reboot -no-shutdown \
    -drive "file=${NVME_IMAGE},if=none,id=nvme0,format=raw" \
    -device "nvme,serial=cafebabe,drive=nvme0" \
    -device "ahci,id=ahci1" \
    -drive "file=${SATA_IMAGE},if=none,id=sata0,format=raw" \
    -device "ide-hd,bus=ahci1.0,drive=sata0" \
    -net none \
    -cdrom "${SMOKE_ISO}" -boot d &
QEMU_PID=$!
trap 'kill "${QEMU_PID}" 2>/dev/null || true; rm -f "${SERIAL_SOCK}" "${MON_SOCK}"' EXIT

RC=0
python3 - "$SERIAL_SOCK" "$SERIAL_LOG" "$BOOT_TIMEOUT" "$IDLE_SECS" <<'PY' || RC=$?
import socket, sys, time, re, threading

sock_path, log_path, boot_to, idle = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
for _ in range(240):
    try:
        s.connect(sock_path); break
    except (FileNotFoundError, ConnectionRefusedError):
        time.sleep(0.25)
else:
    print("FAIL: never connected to COM1 socket"); sys.exit(2)

buf = bytearray()
lock = threading.Lock()
stop = False
logf = open(log_path, "wb")

def reader():
    while not stop:
        try:
            d = s.recv(4096)
        except OSError:
            break
        if not d:
            break
        with lock:
            buf.extend(d)
        logf.write(d); logf.flush()

t = threading.Thread(target=reader, daemon=True); t.start()

def text():
    with lock:
        return bytes(buf).decode("utf-8", "replace")

def wait_for(substr, timeout):
    end = time.time() + timeout
    while time.time() < end:
        if substr in text():
            return True
        time.sleep(0.5)
    return False

# --- verdict begin
# Pure function of the measured numbers; test-gfx-clean-smoke-contract.py runs it.
def verdict(burst, re_composed, re_clean, re_full, idle, elapsed, passes, composed, full):
    fails = []
    # `gfx recompose`: nothing changed between these composes.
    if re_composed < burst:
        fails.append("compositor did not compose on demand (%d of %d) -- frozen (#288)" % (re_composed, burst))
    # Not all: the first compose repairs the pixels under the pointer, and the
    # clock minute may turn inside the burst.
    if re_full > 0 or re_clean < burst - 2:
        fails.append("content diff is not eliding unchanged recomposes (clean=%d full=%d of %d) -- "
                     "the idle desktop would flicker (#286)" % (re_clean, re_full, burst))
    # Idle window.
    if passes < idle // 4:
        fails.append("ui-ticker stopped or stalled: %d passes in %d s (#288)" % (passes, idle))
    if composed < 1:
        fails.append("desktop frozen: nothing composed in a window that holds a clock-minute change (#288)")
    if composed > passes + 1:
        fails.append("needless redraws: %d composes for %d ui-ticker passes" % (composed, passes))
    if composed > int(elapsed) + 2:
        fails.append("idle desktop composes more than about once a second: %d in %.0f s" % (composed, elapsed))
    if full > 0:
        fails.append("%d full frame(s) on an idle desktop" % full)
    return fails
# --- verdict end

# 1. Bringup must complete (compositor online).
if not wait_for("bringup-complete", boot_to):
    print("FAIL: 'bringup-complete' never appeared within %ds" % boot_to)
    sys.exit(3)
# Let autologin land + the desktop run a few ui-ticker passes.
time.sleep(8)

STATS = re.compile(r"frames composed:\s+(\d+)\s.*?\(clean=(\d+)\s+partial=(\d+)\s+full=(\d+)\)"
                   r".*?ui-ticker passes:\s+(\d+)\s", re.S)
RECOMPOSE = re.compile(r"recompose: composed=(\d+) clean=(\d+) partial=(\d+) full=(\d+)\s")
BURST = 8
# Kernel log records are written whole, but can land in the middle of a shell
# reply (even between two digits): "[wall-clock] [t=...] ...newline".
LOG_RECORD = re.compile(r"(?:\[\d{4}-\d\d-\d\dT[^\]\n]*\] )?\[t[=~]\d[^\n]*\n")
# kernel/core/boot_bringup.cpp. At the login screen COM1 types into the login
# form, so no command reaches the shell and nothing would answer.
LOGIN_GATE = "[boot] login gate up"

def command(line, pattern, tag):
    """Send one COM1 command; return the pattern's integers. A reply can still be
    lost among other serial writes, so send it again if it does not parse."""
    for _ in range(3):
        with lock:
            mark = len(buf)
        s.sendall(b"\n")
        time.sleep(0.4)
        s.sendall(line.encode("ascii") + b"\n")
        end = time.time() + 20
        while time.time() < end:
            with lock:
                chunk = bytes(buf[mark:]).decode("utf-8", "replace")
            if LOGIN_GATE in text():
                print("FAIL: `%s` cannot run: the guest is at the login screen "
                      "(autologin=1 not honoured; release kernels refuse it)" % line)
                sys.exit(4)
            m = pattern.search(LOG_RECORD.sub("", chunk))
            if m:
                return [int(g) for g in m.groups()]
            time.sleep(0.5)
    print("FAIL: `%s` output not parsed (%s)" % (line, tag))
    print("---- last 1500 chars on COM1 ----")
    print(text()[-1500:])
    sys.exit(4)

re_comp, re_clean, re_part, re_full = command("gfx recompose %d" % BURST, RECOMPOSE, "recompose")
print("recompose x%d: composed=%d clean=%d partial=%d full=%d" % (BURST, re_comp, re_clean, re_part, re_full))

start = time.time()
comp1, clean1, part1, full1, pass1 = command("gfx stats", STATS, "t0")
print("t0: composed=%d clean=%d partial=%d full=%d passes=%d" % (comp1, clean1, part1, full1, pass1))
time.sleep(idle)
comp2, clean2, part2, full2, pass2 = command("gfx stats", STATS, "t1")
elapsed = time.time() - start
print("t1: composed=%d clean=%d partial=%d full=%d passes=%d" % (comp2, clean2, part2, full2, pass2))
print("delta over %.0fs idle: composed +%d  clean +%d  partial +%d  full +%d  ui-ticker passes +%d"
      % (elapsed, comp2 - comp1, clean2 - clean1, part2 - part1, full2 - full1, pass2 - pass1))

stop = True
fails = verdict(BURST, re_comp, re_clean, re_full, idle, elapsed, pass2 - pass1, comp2 - comp1, full2 - full1)
for msg in fails:
    print("FAIL: " + msg)
if not fails:
    print("PASS: unchanged recomposes are elided, the ui-ticker and compositor are alive, "
          "and the idle desktop redraws at most once a second")
sys.exit(5 if fails else 0)
PY
echo "[gfx-clean] serial log: ${SERIAL_LOG}"
exit $RC

#!/usr/bin/env bash
# tools/test/usb-tablet-smoke.sh
#
# Prove an absolute USB pointer (QEMU usb-tablet; the console of every VM
# viewer, and touch / pen digitizers that report like it) puts the cursor
# where it points:
#
#   1. boot tools/qemu/run.sh with a usb-tablet on qemu-xhci;
#   2. for several points send one absolute position over QMP, take a
#      screenshot, move away, take another; the pixels that changed around the
#      expected point are the cursor, and their top-left corner is its tip;
#   3. fail when any tip is more than 2 pixels from the point, on either axis.
#
# When positions were added to the cursor as if they were movements, the
# cursor sat in the bottom-right corner after the first report.
#
# Usage:   tools/test/usb-tablet-smoke.sh
# Env:     DUETOS_PRESET        build preset to boot (default x86_64-debug)
#          TABLET_BOOT_TIMEOUT  secs until the desktop or sign-in screen (default 240)
#          TABLET_QMP           host:port of a running guest's QMP to measure instead
#          TABLET_LOG           guest log path (default: mktemp)
#          PYTHON               Python 3 to use (default python3)
# Exit:    0 PASS, 1 FAIL, 2 setup problem.
# Quick analysis:
#   grep -nE 'HID mouse report layout|usb-hid' "$TABLET_LOG"

set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export DUETOS_PRESET="${DUETOS_PRESET:-x86_64-debug}" DUETOS_QMP=1
PY="${PYTHON:-$(command -v python3)}" || {
    echo "[usb-tablet-smoke] error: python3 not found" >&2
    exit 2
}
DUETOS_QMP_RESOLVED_SOCK=""
if [[ -z "${TABLET_QMP:-}" ]]; then
    ISO="${REPO_ROOT}/build/${DUETOS_PRESET}/duetos.iso"
    if [[ ! -f "${ISO}" ]]; then
        echo "[usb-tablet-smoke] error: no ISO at ${ISO}; build preset ${DUETOS_PRESET} first" >&2
        exit 2
    fi
    source "${REPO_ROOT}/tools/qemu/qmp-env.sh"
    duetos_resolve_qmp_sock "${REPO_ROOT}"
    export TABLET_LOG="${TABLET_LOG:-$(mktemp "${TMPDIR:-/tmp}/usb-tablet-XXXX.log")}"
fi

exec "${PY}" - "${REPO_ROOT}/tools/qemu/run.sh" "${DUETOS_QMP_RESOLVED_SOCK}" <<'PY'
import json, os, re, signal, socket, subprocess, sys, tempfile, time

run_sh, qmp_path = sys.argv[1:3]
remote = os.environ.get("TABLET_QMP", "")
boot_timeout = int(os.environ.get("TABLET_BOOT_TIMEOUT", "240"))
TOLERANCE = 2
POINTS = ((0.20, 0.55), (0.45, 0.80), (0.62, 0.30), (0.33, 0.42))
AWAY = (0.05, 0.93)


def say(text):
    print(f"[usb-tablet-smoke] {text}", flush=True)


def fail(text):
    say(f"FAIL: {text}")
    sys.exit(1)


class Qmp:
    def __init__(self):
        if remote:
            host, port = remote.rsplit(":", 1)
            self.sock = socket.create_connection((host, int(port)), timeout=20)
        else:
            self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.sock.settimeout(20)
            self.sock.connect(qmp_path)
        self.file = self.sock.makefile("rwb", buffering=0)
        self.file.readline()
        self.run("qmp_capabilities")

    def run(self, command, **arguments):
        self.file.write((json.dumps({"execute": command, "arguments": arguments}) + "\n").encode())
        while True:
            reply = json.loads(self.file.readline())
            if "error" in reply:
                fail(f"QMP {command}: {reply['error']}")
            if "return" in reply:
                return reply["return"]

    def point(self, x, y):
        self.run("input-send-event", events=[
            {"type": "abs", "data": {"axis": axis, "value": round(value * 32767)}} for axis, value in (("x", x), ("y", y))])


def screenshot(qmp, path):
    qmp.run("screendump", filename=path)
    data = open(path, "rb").read()
    header = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s", data)
    if header is None:
        fail("screendump is not a PPM picture")
    return int(header.group(1)), int(header.group(2)), data[header.end():]


def cursor_tip(width, height, there, gone, x, y):
    """Top-left corner of what differs within 40 pixels of (x, y), or None."""
    changed = [(col, row)
               for row in range(max(0, y - 40), min(height, y + 40))
               for col in range(max(0, x - 40), min(width, x + 40))
               if there[(row * width + col) * 3:][:3] != gone[(row * width + col) * 3:][:3]]
    return (min(c for c, _ in changed), min(r for _, r in changed)) if changed else None


guest = None
try:
    if not remote:
        log_path = os.environ["TABLET_LOG"]
        with open(log_path, "wb") as log:
            guest = subprocess.Popen([run_sh, "-device", "usb-tablet,bus=xhci.0"], stdout=log, stderr=subprocess.STDOUT,
                                     env=dict(os.environ, DUETOS_TIMEOUT=str(boot_timeout + 120)), start_new_session=True)
        end = time.monotonic() + boot_timeout
        while b"ui-ticker spawned" not in open(log_path, "rb").read():
            if guest.poll() is not None or time.monotonic() > end:
                fail(f"the desktop did not come up, log: {log_path}")
            time.sleep(1)
        time.sleep(15)  # let the first screen settle
    qmp = Qmp()
    with tempfile.TemporaryDirectory() as scratch:
        picture = os.path.join(scratch, "screen.ppm")
        for px, py in POINTS:
            tip = None
            for _ in range(3):  # a clock tick may redraw something near the point
                qmp.point(px, py)
                time.sleep(0.6)
                width, height, there = screenshot(qmp, picture)
                qmp.point(*AWAY)
                time.sleep(0.6)
                gone = screenshot(qmp, picture)[2]
                x, y = round(px * (width - 1)), round(py * (height - 1))
                tip = cursor_tip(width, height, there, gone, x, y)
                if tip and abs(tip[0] - x) <= TOLERANCE and abs(tip[1] - y) <= TOLERANCE:
                    break
            else:
                fail(f"pointed at ({x},{y}) on {width}x{height}, cursor tip at {tip}")
            say(f"pointed at ({x},{y}), cursor tip at {tip}")
    say("PASS")
finally:
    if guest is not None and guest.poll() is None:
        os.killpg(guest.pid, signal.SIGTERM)
        time.sleep(1)
        if guest.poll() is None:
            os.killpg(guest.pid, signal.SIGKILL)
PY

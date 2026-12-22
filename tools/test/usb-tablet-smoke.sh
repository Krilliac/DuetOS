#!/usr/bin/env bash
# tools/test/usb-tablet-smoke.sh
#
# Prove an absolute USB pointer (QEMU usb-tablet; the console of every VM
# viewer, and touch / pen digitizers that report like it) puts the cursor
# where it points:
#
#   1. boot tools/qemu/run.sh with a usb-tablet on qemu-xhci;
#   2. for several points send one absolute position over QMP and look at the
#      screen until the pointer's sprite is within 2 pixels of the point;
#   3. leave the pointer at the last point for some seconds, in which the
#      screen repaints by itself: it has to stay in every picture.
#
# When positions were added to the cursor as if they were movements, the
# cursor sat in the bottom-right corner after the first report. When the
# sign-in screen repainted without the pointer, it was gone until the mouse
# moved again (CI, 2026-12-22).
#
# A person sees a pointer that hangs for seconds, so one that comes late fails
# too: a lost wake-up that the next tick makes up for looks like that.
#
# On a failure the script says what the guest did (crashed, stood still, the
# pointer came late, never came, never left, was not drawn) and keeps the
# picture taken at the point and one taken after the pointer was sent away,
# next to the log.
#
# Usage:   tools/test/usb-tablet-smoke.sh
# Env:     DUETOS_PRESET        build preset to boot (default x86_64-debug)
#          TABLET_BOOT_TIMEOUT  secs until the desktop or sign-in screen (default 240)
#          TABLET_SETTLE        secs for the first screen to settle (default 15)
#          TABLET_COME_TIMEOUT  secs for the pointer to reach a point (default 2;
#                               raise it on a slow host without KVM)
#          TABLET_STAY          secs the pointer has to stay at the last point (default 8)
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

exec "${PY}" - "${REPO_ROOT}" "${DUETOS_QMP_RESOLVED_SOCK}" <<'PY'
import json, os, signal, socket, subprocess, sys, tempfile, time
from pathlib import Path

root, qmp_path = Path(sys.argv[1]), sys.argv[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(root / "tools/test"))
from pointer_pictures import Picture, find_pointer, panic_lines, pointer_near, sprites, verdict

remote = os.environ.get("TABLET_QMP", "")
boot_timeout = int(os.environ.get("TABLET_BOOT_TIMEOUT", "240"))
settle = float(os.environ.get("TABLET_SETTLE", "15"))
come_timeout = float(os.environ.get("TABLET_COME_TIMEOUT", "2"))
stay = float(os.environ.get("TABLET_STAY", "8"))
LATE = 5  # secs a failure waits for a pointer that is only late
TOLERANCE = 2
POINTS = ((0.20, 0.55), (0.45, 0.80), (0.62, 0.30), (0.33, 0.42))
AWAY = (0.05, 0.93)
SHAPES = sprites(root / "kernel/drivers/video/cursor.cpp")
log_path = None if remote else Path(os.environ["TABLET_LOG"])


def say(text):
    print(f"[usb-tablet-smoke] {text}", flush=True)


class Fail(Exception):
    pass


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
            line = self.file.readline()
            if not line:
                raise Fail(f"QMP {command}: QEMU closed the connection")
            reply = json.loads(line)
            if "error" in reply:
                raise Fail(f"QMP {command}: {reply['error']}")
            if "return" in reply:
                return reply["return"]

    def point(self, place):
        self.run("input-send-event", events=[
            {"type": "abs", "data": {"axis": axis, "value": round(value * 32767)}} for axis, value in zip("xy", place)])


def screenshot(qmp, scratch):
    path = os.path.join(scratch, "screen.ppm")
    qmp.run("screendump", filename=path)
    return Picture.from_ppm(Path(path).read_bytes())


def look(qmp, scratch, place, seconds):
    """Pictures until the pointer is at `place`, or for `seconds`: (its tip or None, the pixel, the last picture)."""
    end = time.monotonic() + seconds
    while True:
        late = time.monotonic() > end
        picture = screenshot(qmp, scratch)
        x, y = round(place[0] * (picture.width - 1)), round(place[1] * (picture.height - 1))
        tip = pointer_near(picture, SHAPES, x, y, TOLERANCE)
        if tip or late:
            return tip, (x, y), picture
        time.sleep(0.1)


def explain(qmp, scratch, what, place, pixel, picture, since):
    """Raise Fail with what the guest did since the pointer was due at `place`, and keep both pictures."""
    size, began = (log_path.stat().st_size if log_path else 0), time.monotonic()
    late = time.monotonic() - since if look(qmp, scratch, place, LATE)[0] else None
    qmp.point(AWAY)
    time.sleep(3)
    after = screenshot(qmp, scratch)
    keep = str(log_path.with_suffix("")) if log_path else os.path.join(tempfile.mkdtemp(prefix="usb-tablet-"), "screen")
    for name, shown in (("there", picture), ("away", after)):
        Path(f"{keep}-{name}.png").write_bytes(shown.png())
    said = verdict(pixel, find_pointer(picture, SHAPES), find_pointer(after, SHAPES),
                   panics=panic_lines(log_path.read_bytes()) if log_path else [],
                   run_state=qmp.run("query-status")["status"],
                   log_growth=log_path.stat().st_size - size if log_path else None, seconds=time.monotonic() - began, late=late)
    raise Fail(f"{what} ({pixel[0]},{pixel[1]}) on {picture.width}x{picture.height}: {said}; pictures: {keep}-there.png, {keep}-away.png")


guest = None
status = 1
try:
    if not remote:
        with open(log_path, "wb") as log:
            guest = subprocess.Popen([str(root / "tools/qemu/run.sh"), "-device", "usb-tablet,bus=xhci.0"], stdout=log,
                                     stderr=subprocess.STDOUT, env=dict(os.environ, DUETOS_TIMEOUT=str(boot_timeout + 120)),
                                     start_new_session=True)
        end = time.monotonic() + boot_timeout
        while b"ui-ticker spawned" not in log_path.read_bytes():
            if guest.poll() is not None or time.monotonic() > end:
                raise Fail("the desktop did not come up")
            time.sleep(1)
        time.sleep(settle)  # let the first screen settle
    qmp = Qmp()
    with tempfile.TemporaryDirectory() as scratch:
        for place in POINTS:
            # From elsewhere every time, so an old picture of the pointer cannot pass.
            began = time.monotonic()
            qmp.point(AWAY)
            tip, pixel, picture = look(qmp, scratch, AWAY, come_timeout)
            if tip is None:
                explain(qmp, scratch, "away from the points, at", AWAY, pixel, picture, began)
            began = time.monotonic()
            qmp.point(place)
            tip, pixel, picture = look(qmp, scratch, place, come_timeout)
            if tip is None:
                explain(qmp, scratch, "pointed at", place, pixel, picture, began)
            say(f"pointed at ({pixel[0]},{pixel[1]}), cursor tip at {tip} within {time.monotonic() - began:.1f}s")
        end, seen = time.monotonic() + stay, 0
        while time.monotonic() < end:
            # One more look within a second: a desktop repaint takes the pointer off for its own duration.
            began = time.monotonic()
            tip, pixel, picture = look(qmp, scratch, POINTS[-1], 1)
            if tip is None:
                explain(qmp, scratch, f"after {seen} pictures nobody moved the pointer from", POINTS[-1], pixel, picture, began)
            seen += 1
            time.sleep(0.2)
        say(f"the pointer stayed there in {seen} pictures over {stay:.0f}s")
    say("PASS")
    status = 0
except (Fail, OSError, ValueError) as error:
    say(f"FAIL: {error or type(error).__name__}")
    if log_path and log_path.exists():
        log = log_path.read_bytes()
        for line in (panic_lines(log) or log.splitlines()[-5:])[:5]:
            print("    " + line.decode("utf-8", "replace")[:200])
        say(f"log: {log_path}")
finally:
    if guest is not None and guest.poll() is None:
        os.killpg(guest.pid, signal.SIGTERM)
        time.sleep(1)
        if guest.poll() is None:
            os.killpg(guest.pid, signal.SIGKILL)
sys.exit(status)
PY

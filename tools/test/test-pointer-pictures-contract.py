#!/usr/bin/env python3
"""usb-tablet-smoke.sh finds the pointer and says what the guest did when it is missing.

Checked by behaviour, without QEMU: the finder reads pictures painted from the
kernel's own sprites, and the real script runs against a stand-in guest that
answers QMP and draws the screen, once as it should and once per fault.
"""

from __future__ import annotations

import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / "tools/test"))
from pointer_pictures import Picture, find_pointer, panic_lines, pointer_near, sprites, verdict  # noqa: E402

CURSOR = ROOT / "kernel/drivers/video/cursor.cpp"
W, H = 160, 100


def screen(shape: list[list[int]] | None, x: int, y: int, *, outline: bytes = b"\0\0\0", fill: bytes = b"\xff" * 3,
           seed: int = 1) -> Picture:
    """A noisy picture, flat in its left half, with the sprite painted the way DrawAt does."""
    noise = random.Random(seed)
    pixels = bytearray(b"".join(b"\x10\x18\x20" if i % W < W // 2 else noise.randbytes(3) for i in range(W * H)))
    for dy, row in enumerate(shape or []):
        for dx, kind in enumerate(row):
            if kind:
                at = ((y + dy) * W + x + dx) * 3
                pixels[at:at + 3] = {1: outline, 2: fill}.get(kind, b"\x55\x66\x77")
    return Picture(W, H, bytes(pixels))


class Finder(unittest.TestCase):
    shapes = sprites(CURSOR)

    def test_every_shape_is_found_everywhere(self) -> None:
        self.assertGreaterEqual(len(self.shapes), 8)
        for name, shape in self.shapes.items():
            last = (W - len(shape[0]), H - len(shape))
            for place in ((0, 0), last, (last[0], 0), (0, last[1]), (37, 41), (W // 2 - 5, 50)):
                with self.subTest(shape=name, place=place):
                    picture = screen(shape, *place, outline=b"\x01\x02\x03", fill=b"\x90\x80\x70")
                    self.assertEqual(find_pointer(picture, self.shapes), place)
                    self.assertEqual(pointer_near(picture, self.shapes, place[0] + 2, place[1] - 2, 2), place)
                    self.assertIsNone(pointer_near(picture, self.shapes, place[0] + 3, place[1], 2))

    def test_no_pointer_is_not_found(self) -> None:
        for picture in (screen(None, 0, 0), Picture(W, H, bytes(W * H * 3)), Picture(1, 1, b"abc")):
            self.assertIsNone(find_pointer(picture, self.shapes))
        arrow = self.shapes["Arrow"]
        broken = [row[:] for row in arrow]
        broken[10][0] = 2  # one pixel of the outline is missing
        self.assertIsNone(find_pointer(screen(broken, 30, 30), self.shapes))
        self.assertIsNone(find_pointer(screen(arrow, 30, 30, outline=b"\x10\x18\x20", fill=b"\x10\x18\x20"), self.shapes))

    def test_pictures_are_read_and_kept_whole(self) -> None:
        picture = screen(None, 0, 0)
        self.assertEqual(Picture.from_ppm(b"P6\n160 100\n255\n" + picture.pixels).pixels, picture.pixels)
        for bad in (b"", b"P5\n1 1\n255\nabc", b"P6\n160 100\n255\n" + picture.pixels[:-1], b"P6\n0 0\n255\n"):
            self.assertRaises(ValueError, Picture.from_ppm, bad)
        png = picture.png()
        self.assertEqual(struct.unpack(">II", png[16:24]), (W, H))
        size = struct.unpack(">I", png[33:37])[0]
        lines = zlib.decompress(png[41:41 + size])
        self.assertEqual(b"".join(lines[i + 1:i + 1 + W * 3] for i in range(0, len(lines), W * 3 + 1)), picture.pixels)


class Verdict(unittest.TestCase):
    def say(self, first, last, **facts) -> str:
        return verdict((50, 60), first, last, **{"panics": [], "run_state": "running", "log_growth": 7, "seconds": 3.0, **facts})

    def test_each_fault_has_its_own_words(self) -> None:
        self.assertIn("never came, it stayed at (5, 90)", self.say((5, 90), (5, 90)))
        self.assertIn("never left (50, 61)", self.say((50, 61), (50, 61)))
        self.assertIn("was not on the screen; sent away it was drawn at (5, 90)", self.say(None, (5, 90)))
        self.assertIn("no pointer on the screen", self.say(None, None))
        self.assertIn("7 bytes of log", self.say(None, None))
        self.assertIn("was at (1, 1), then at (5, 90)", self.say((1, 1), (5, 90)))
        self.assertIn("stands still", self.say((50, 60), (50, 60), log_growth=0))
        self.assertEqual("the pointer was there only after 3.1 s", self.say((5, 90), (5, 90), late=3.14))
        self.assertNotIn("log", self.say(None, None, log_growth=None))
        self.assertIn("QEMU says 'shutdown'", self.say(None, None, run_state="shutdown"))
        self.assertEqual("the guest crashed: ** PANIC here", self.say(None, None, panics=panic_lines(b"ok\n** PANIC here\r\nx")))


# Stands in for run.sh: the log, QMP, and a screen with a pointer. FAULT says what goes wrong.
FAKE_GUEST = r'''#!/usr/bin/env python3
import json, os, socket, sys, threading, time
sys.path.insert(0, os.environ["REAL_TOOLS"])
from pathlib import Path
from pointer_pictures import sprites
fault, W, H = os.environ["FAULT"], 400, 300
arrow = sprites(Path(os.environ["REAL_CURSOR"]))["Arrow"]
server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
server.bind(os.environ["DUETOS_QMP_SOCK"])
server.listen(1)
os.write(1, b"[bringup-tail] ui-ticker spawned\n")
peer = server.accept()[0].makefile("rwb", buffering=0)
peer.write(b'{"QMP": {}}\n')
where, moved, moves, still, late = [0, 0], time.monotonic(), 0, False, None

def ticks():
    while not still:
        os.write(1, b"tick\n")
        time.sleep(0.2)
threading.Thread(target=ticks, daemon=True).start()

while True:
    request = json.loads(peer.readline())
    result, command = {}, request["execute"]
    if command == "input-send-event":
        moves += 1
        to = [round(e["data"]["value"] / 32767 * (n - 1)) for e, n in zip(request["arguments"]["events"], (W, H))]
        if fault == "frozen" and moves > 3:
            still = True
        elif fault == "crash" and moves > 3:
            os.write(1, b"** PANIC: out of cheese\n")
        elif fault == "slow" and moves == 4:
            late = (to, time.monotonic() + 3)  # a lost wake-up that a slow timer makes up for
        elif not (fault == "stuck" and moves > 3):
            where, moved, late = to, time.monotonic(), None
    elif command == "screendump":
        if late and time.monotonic() >= late[1]:
            where, late = late[0], None
        pixels = bytearray(b"\x10\x18\x20" * (W * H))
        # "vanish": a repaint one second after the last move takes the pointer off.
        if not (fault == "vanish" and time.monotonic() - moved > 1):
            for dy, row in enumerate(arrow):
                for dx, kind in enumerate(row):
                    at = ((where[1] + dy) * W + where[0] + dx) * 3
                    if kind in (1, 2) and where[0] + dx < W and where[1] + dy < H:
                        pixels[at:at + 3] = b"\0\0\0" if kind == 1 else b"\xff\xff\xff"
        Path(request["arguments"]["filename"]).write_bytes(b"P6\n%d %d\n255\n" % (W, H) + pixels)
    elif command == "query-status":
        result = {"status": "running"}
    peer.write((json.dumps({"return": result}) + "\n").encode())
'''


def run_smoke(case: tuple[str, str | None]) -> tuple[int, str, list[bytes]]:
    """Exit status, output and kept pictures of the real script against the stand-in. A limit of None is the default."""
    fault, limit = case
    settings = {k: v for k, v in os.environ.items() if not k.startswith("TABLET_")}
    if limit:
        settings["TABLET_COME_TIMEOUT"] = limit
    with tempfile.TemporaryDirectory(prefix="pointer-") as tmp:
        tree = Path(tmp)
        for folder in ("tools/test", "tools/qemu", "kernel/drivers/video", "build/x86_64-debug", "tmp"):
            (tree / folder).mkdir(parents=True)
        for file in ("tools/test/usb-tablet-smoke.sh", "tools/test/pointer_pictures.py", "tools/qemu/qmp-env.sh",
                     "kernel/drivers/video/cursor.cpp"):
            shutil.copy(ROOT / file, tree / file)
        (tree / "build/x86_64-debug/duetos.iso").write_bytes(b"not booted")
        run_sh = tree / "tools/qemu/run.sh"
        run_sh.write_text(FAKE_GUEST, encoding="utf-8")
        run_sh.chmod(0o755)
        done = subprocess.run(
            ["bash", str(tree / "tools/test/usb-tablet-smoke.sh")],
            env={**settings, "TMPDIR": str(tree / "tmp"), "DUETOS_PRESET": "x86_64-debug", "TABLET_SETTLE": "0",
                 "TABLET_STAY": "3", "FAULT": fault, "REAL_TOOLS": str(ROOT / "tools/test"),
                 "REAL_CURSOR": str(CURSOR), "DUETOS_QMP_SOCK": str(tree / "qmp.sock"), "PYTHONDONTWRITEBYTECODE": "1"},
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=90, check=False)
        return done.returncode, done.stdout.decode("utf-8", "replace"), [p.read_bytes() for p in (tree / "tmp").glob("*.png")]


class Script(unittest.TestCase):
    def test_the_script_names_the_fault_and_keeps_both_pictures(self) -> None:
        cases = {
            ("none", "1"): (0, "PASS"),
            ("vanish", "1"): (1, "nobody moved the pointer from"),
            ("stuck", "1"): (1, "the pointer never came, it stayed at"),
            ("frozen", "1"): (1, "the guest stands still"),
            ("crash", "1"): (1, "the guest crashed: ** PANIC: out of cheese"),
            ("slow", None): (1, "the pointer was there only after 3."),
            ("slow", "10"): (0, "PASS"),
        }
        with ThreadPoolExecutor(len(cases)) as pool:
            got = dict(zip(cases, pool.map(run_smoke, cases)))
        for case, (expected, words) in cases.items():
            with self.subTest(case=case):
                status, output, pictures = got[case]
                self.assertIn(words, output)
                self.assertNotIn("Traceback", output)
                self.assertEqual(status, expected, output)
                self.assertEqual(len(pictures), 2 if expected else 0, output)
                self.assertTrue(all(p.startswith(b"\x89PNG\r\n\x1a\n") for p in pictures))


if __name__ == "__main__":
    unittest.main()

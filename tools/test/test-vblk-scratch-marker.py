#!/usr/bin/env python3
"""The virtio-blk boot self-test writes only to a disk made for it.

tools/qemu/make-scratch-disk.sh marks such a disk in sector 0 and the kernel
looks for the same bytes. If the two ever differ, the self-test silently falls
back to reading only, so this runs the script and compares its output with the
kernel's constant. It also checks that the launchers attach a marked disk and
that an image which already exists is never touched.
"""

from __future__ import annotations

import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from qemu_run_harness import ROOT, launch

SCRIPT = ROOT / "tools/qemu/make-scratch-disk.sh"
KERNEL = (ROOT / "kernel/drivers/storage/scratch_disk.h").read_text(encoding="utf-8")


def kernel_marker() -> bytes:
    match = re.search(r'constexpr char kScratchDiskMarker\[\]\s*=\s*"([^"\\]+)";', KERNEL)
    if match is None:
        raise AssertionError("scratch_disk.h has no kScratchDiskMarker")
    return match.group(1).encode("ascii") + b"\0"


def assert_scratch_disk(test: unittest.TestCase, image: Path) -> None:
    with image.open("rb") as f:
        sector0 = f.read(512)
    marker = kernel_marker()
    test.assertEqual(sector0, marker + b"\0" * (512 - len(marker)))
    # The self-test's lanes reach past sector 1072.
    test.assertEqual(image.stat().st_size, 16 * 1024 * 1024)


class ScratchMarker(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = Path(tempfile.mkdtemp(prefix="duetos-scratch-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)

    def make(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(["bash", str(SCRIPT), *args], capture_output=True, text=True, timeout=60)

    def test_new_image_carries_the_kernels_marker(self) -> None:
        image = self.dir / "new disk.img"
        proc = self.make(str(image))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        assert_scratch_disk(self, image)
        self.assertEqual([p.name for p in self.dir.iterdir()], [image.name])

    def test_existing_image_is_left_alone(self) -> None:
        image = self.dir / "other.img"
        image.write_bytes(b"\0" * 4096)
        proc = self.make(str(image))
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(image.read_bytes(), b"\0" * 4096)

    def test_wrong_arguments_are_refused(self) -> None:
        self.assertEqual(self.make().returncode, 2)
        self.assertEqual(self.make("a", "b").returncode, 2)

    def test_run_sh_attaches_a_marked_disk(self) -> None:
        result = launch(self, ["@ISO"])
        self.assertEqual(result.proc.returncode, 0, result.proc.stderr)
        assert result.argv is not None
        self.assertIn("virtio-blk-pci,drive=vblk0,disable-legacy=on", result.argv)
        drives = [a for a in result.argv if ",id=vblk0," in a]
        self.assertEqual(len(drives), 1)
        path = re.match(r"file=([^,]+),", drives[0])
        assert path is not None
        assert_scratch_disk(self, Path(path.group(1)))

    def test_iommu_smoke_makes_its_disk_with_the_script(self) -> None:
        text = (ROOT / "tools/test/iommu-smoke.sh").read_text(encoding="utf-8")
        name = re.search(r'-drive "file=\$\{DISK_DIR\}/([\w.-]+),if=none,id=vblkdisk,', text)
        assert name is not None
        self.assertIn(f'make-scratch-disk.sh" "${{DISK_DIR}}/{name.group(1)}"', text)


if __name__ == "__main__":
    unittest.main()

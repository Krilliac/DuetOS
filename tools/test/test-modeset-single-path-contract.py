#!/usr/bin/env python3
"""Contract: a runtime resolution change has one way in, and it lays the desktop out.

WHY
    Changing the framebuffer geometry is three things that must happen together:
    program the device and re-bind the framebuffer under the GPU domain lock
    (DisplaySetModeDetailed), drop the old-sized compose buffers, and move the
    windows so each one stays reachable (DesktopRelayoutAfterModeChange). The
    shell's `vbe W H` used to call VbeSetMode + FramebufferRebind itself: no
    CompositorLock, no relayout, the old compose shadow kept, and the modeset
    cache not told, so a later `domain restart framebuffer` bound 1920x1080 over
    a 1024x768 scanout. A window at the right edge was simply gone.

    video::DesktopSetResolution (widget.cpp) is the one function that does all
    of it. This test keeps the lower-level calls from growing a second caller.

CHECKS (call sites, comments stripped)
    - VbeSetMode: only its definition and the modeset backend;
    - FramebufferRebind / FramebufferRebindExternal: only the framebuffer
      driver, the modeset coordinator and the virtio-gpu restart re-bind;
    - DisplaySetMode / DisplaySetModeDetailed: only the coordinator itself,
      DesktopSetResolution, and the opt-in GPU driver-domain stress rig;
    - DesktopSetResolution calls DisplaySetModeDetailed and then
      DesktopRelayoutAfterModeChange, and has at least the Settings and shell
      callers (a scan that finds none proves nothing).
"""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

VBE_SET_MODE_OK = {
    "kernel/drivers/gpu/bochs_vbe.cpp",  # the definition
    "kernel/drivers/gpu/bochs_vbe.h",
    "kernel/drivers/gpu/modeset.cpp",  # KernelBochsBackend::SetMode
}
REBIND_OK = {
    "kernel/drivers/video/framebuffer.cpp",
    "kernel/drivers/video/framebuffer.h",
    "kernel/drivers/gpu/modeset.cpp",
    "kernel/drivers/gpu/gpu.cpp",  # drivers/gpu restart: same geometry, new backing
    "kernel/drivers/gpu/svga2.cpp",  # the coordinator's SVGA II backend, and bring-up at the same geometry
}
SET_MODE_OK = {
    "kernel/drivers/gpu/modeset.cpp",
    "kernel/drivers/gpu/modeset.h",
    "kernel/drivers/video/widget.cpp",  # DesktopSetResolution
    # Boot self-test (a refused call) and the stress rig a boot flag arms; neither is a user path.
    "kernel/drivers/gpu/gpu_domain_selftest.cpp",
}


def strip_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.S)
    return re.sub(r"//[^\n]*", "", text)


def callers(pattern: str) -> dict[str, int]:
    """Kernel files with a call matching `pattern` outside comments -> number of calls."""
    files = subprocess.run(
        ["git", "-C", str(ROOT), "grep", "-lE", pattern, "--", "kernel"],
        capture_output=True, text=True, check=False,
    ).stdout.split()
    out: dict[str, int] = {}
    for rel in files:
        n = len(re.findall(pattern, strip_comments((ROOT / rel).read_text(encoding="utf-8"))))
        if n:
            out[rel] = n
    return out


class ModesetSinglePathContract(unittest.TestCase):
    def test_vbe_set_mode_has_one_caller(self) -> None:
        found = callers(r"\bVbeSetMode\(")
        self.assertIn("kernel/drivers/gpu/modeset.cpp", found, "scan found nothing")
        self.assertEqual(set(found) - VBE_SET_MODE_OK, set(), "VbeSetMode called outside the modeset backend")

    def test_framebuffer_rebind_callers(self) -> None:
        found = callers(r"\bFramebufferRebind(External)?\(")
        self.assertIn("kernel/drivers/gpu/modeset.cpp", found, "scan found nothing")
        self.assertEqual(set(found) - REBIND_OK, set(), "framebuffer re-bound outside the modeset coordinator")

    def test_display_set_mode_callers(self) -> None:
        found = callers(r"\bDisplaySetMode(Detailed)?\(")
        self.assertIn("kernel/drivers/video/widget.cpp", found, "DesktopSetResolution does not call the coordinator")
        self.assertEqual(set(found) - SET_MODE_OK, set(),
                         "resolution changed without DesktopSetResolution (no window relayout)")

    def test_desktop_set_display_mode_relayouts_and_is_used(self) -> None:
        src = strip_comments((ROOT / "kernel/drivers/video/widget.cpp").read_text(encoding="utf-8"))
        m = re.search(r"\ngpu::DisplaySetModeResult DesktopSetResolution\(.*?\n}\n", src, flags=re.S)
        self.assertIsNotNone(m, "DesktopSetResolution not found in widget.cpp")
        body = m.group(0)
        set_at = body.find("DisplaySetModeDetailed(")
        relayout_at = body.find("DesktopRelayoutAfterModeChange(")
        self.assertTrue(0 <= set_at < relayout_at, "relayout must follow the mode change")
        users = callers(r"\bDesktopSetResolution\(")
        for rel in ("kernel/apps/settings_display.cpp", "kernel/shell/shell_display.cpp"):
            self.assertIn(rel, users, f"{rel} does not change the mode through DesktopSetResolution")
        # Settings: apply, auto-revert, saved-mode restore.
        self.assertGreaterEqual(users.get("kernel/apps/settings_display.cpp", 0), 3)


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)

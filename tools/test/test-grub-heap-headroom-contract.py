#!/usr/bin/env python3
"""Contract: every DuetOS GRUB menu entry reserves heap headroom before `boot`.

WHY
    GRUB 2.12 x86_64-efi grows its heap through BootServices->AllocatePages.
    The multiboot2 `boot` path calls ExitBootServices (OVMF then clears
    SystemTable->BootServices) and only afterwards allocates the relocator's
    scratch arrays. With no free heap block big enough, GRUB calls through the
    NULL pointer and OVMF reports #UD at RIP ~0x2129 before the kernel runs.
    A release-asserts kernel 2 MiB larger than main hit it on 10 of 10 local
    boots (2026-12-14). boot/grub/grub.cfg defines `duetos_heap_headroom`,
    which builds and frees a 1 MiB string after `multiboot2`; the generated
    grub.cfgs in tools/ inline the same line. A new generator or menu entry
    that drops it brings the firmware #UD back, so this test pins it. Installed
    disks boot the grub.cfg that kernel/fs/boot_slot.cpp generates, not the
    ISO one, so that generator is pinned here too.

CHECKS
    - kernel/fs/boot_slot.cpp's generator literals (function + entry tail)
      match the canonical text, every menuentry closes through the entry
      tail, and it is the only kernel generator;
    - boot/grub/grub.cfg defines the function with the tested lines, and
      the line after every `multiboot2 /boot/duetos-kernel.elf` calls it;
    - in every other file that emits such a line (tools/), the next line is
      the comment and the line after that is the pad line, with `\\$` in
      unquoted shell heredocs so GRUB, not bash, expands the variable.

VIDEO MODE
    The same function also sets `gfxpayload`. GRUB's `multiboot2` command
    copies the kernel's Multiboot2 framebuffer request (boot.S, 1024x768x32)
    into `gfxpayload`, replacing anything set earlier, and `boot` sets that
    mode; so the default mode list only takes effect when it is assigned
    after `multiboot2`, which is where this function runs. Pinned here:
    the function sets the list before the pad line (the pad must be the
    last thing freed), `gfxmode` is assigned exactly once per file with the
    same list, and no `gfxpayload` assignment exists outside the function
    (one before `multiboot2` would be dead). What GRUB ends up with, for
    the ISO file and for the real generator's output, is compared by
    tests/host/test_grub_video_mode.cpp. The list keeps GRUB's own tail
    ("1024x768x32,1024x768,auto") so a BIOS machine without 32-bpp VBE
    modes still gets a framebuffer instead of GRUB's ";text" default.
"""

from __future__ import annotations

import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GRUB_CFG = ROOT / "boot" / "grub" / "grub.cfg"
PAD_RE = re.compile(
    r'set duetos_heap_pad="(?:0123456789abcdef){4}"; '
    r"for duetos_heap_i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; "
    r'do set duetos_heap_pad="\\?\$\{duetos_heap_pad\}\\?\$\{duetos_heap_pad\}"; done; '
    r"unset duetos_heap_pad; unset duetos_heap_i"
)
# Default video modes, best first. The tail is what `multiboot2` itself puts
# in gfxpayload for the boot.S request ("%dx%dx%d,%dx%d,auto"); without it a
# PC BIOS whose VBE has none of the 32-bpp modes gets GRUB's ";text" default
# and the kernel has no framebuffer.
GRUB_TAG_TAIL = "1024x768x32,1024x768,auto"
VIDEO_MODES = "1280x800x32,1280x720x32," + GRUB_TAG_TAIL
FUNC_BODY_RE = r"function duetos_heap_headroom \{\n    set gfxpayload=" + re.escape(VIDEO_MODES) + r"\n    " + PAD_RE.pattern + r"\n\}"
# Safe Mode and Hardware Probe (boot/grub/grub.cfg only) keep the conservative
# request: on a PC BIOS, GRUB sets a named mode without asking the monitor.
# Same shape, so the pad is still the last statement before `boot`.
SAFE_FUNC = "duetos_heap_headroom_safe_video"
SAFE_FUNC_BODY_RE = r"function " + SAFE_FUNC + r" \{\n    set gfxpayload=" + re.escape(GRUB_TAG_TAIL) + r"\n    " + PAD_RE.pattern + r"\n\}"
RECOVERY_ARG_RE = re.compile(r" (hw-safe=1|duetos-hw-probe=1)\b")
BOOT_SLOT = ROOT / "kernel" / "fs" / "boot_slot.cpp"
_C_ESCAPES = {"n": "\n", '"': '"', "\\": "\\"}


def c_literal(src: str, name: str) -> str:
    """Value of `constexpr const char <name>[] = ".." "..";` (adjacent literals joined)."""
    m = re.search(name + r'\[\]\s*=\s*((?:\s*"(?:[^"\\\n]|\\.)*")+)\s*;', src)
    if m is None:
        raise AssertionError(f"{name} not found in {BOOT_SLOT.relative_to(ROOT)}")
    raw = "".join(re.findall(r'"((?:[^"\\\n]|\\.)*)"', m.group(1)))
    return re.sub(r"\\(.)", lambda e: _C_ESCAPES[e.group(1)], raw)


MB_LINE = re.compile(r"^\s*multiboot2 /boot/duetos-kernel\.elf\b")
# Files that only grep for, or patch, an existing multiboot2 line.
NOT_GENERATORS = {
    "tools/test/removable-media-image-contract.sh",
    "tools/test/test-live-os-ux-security-contract.py",
    "tools/test/test-grub-heap-headroom-contract.py",
}


def generator_files() -> list[str]:
    out = subprocess.run(
        ["git", "-C", str(ROOT), "grep", "-l", "multiboot2 /boot/duetos-kernel.elf", "--", "tools"],
        capture_output=True, text=True, check=True,
    ).stdout.split()
    return [f for f in out if f not in NOT_GENERATORS]


class GrubHeapHeadroomContract(unittest.TestCase):
    def test_canonical_grub_cfg(self) -> None:
        text = GRUB_CFG.read_text(encoding="utf-8")
        self.assertRegex(text, FUNC_BODY_RE)
        lines = text.splitlines()
        entries = [i for i, line in enumerate(lines) if MB_LINE.match(line)]
        self.assertGreater(len(entries), 0)
        self.assertRegex(text, SAFE_FUNC_BODY_RE)
        recovery = 0
        for i in entries:
            is_recovery = RECOVERY_ARG_RE.search(lines[i]) is not None
            recovery += is_recovery
            want = SAFE_FUNC if is_recovery else "duetos_heap_headroom"
            self.assertEqual(lines[i + 1].strip(), want, f"grub.cfg:{i + 1}")
            self.assertEqual(lines[i + 2].strip(), "boot", f"grub.cfg:{i + 2}")
        self.assertEqual(recovery, 2, "Safe Mode and Hardware Probe")

    def test_generated_grub_cfgs(self) -> None:
        files = generator_files()
        self.assertGreater(len(files), 10, "generator scan matched almost nothing")
        for rel in files:
            lines = (ROOT / rel).read_text(encoding="utf-8").splitlines()
            hits = [i for i, line in enumerate(lines) if "multiboot2 /boot/duetos-kernel.elf" in line]
            self.assertGreater(len(hits), 0, rel)
            for i in hits:
                where = f"{rel}:{i + 1}"
                self.assertIn("GRUB 2.12 EFI heap headroom", lines[i + 1], where)
                pad = lines[i + 2]
                self.assertRegex(pad, PAD_RE, where)
                if rel.endswith(".sh"):
                    unquoted = self._heredoc_unquoted(lines, i)
                    self.assertEqual("\\${" in pad, unquoted, f"{where}: heredoc quoting vs \\$ escape")

    @staticmethod
    def _generator_body(src: str) -> str:
        start = src.index("u64 GrubCfgGenerateWithRoot(")
        end = src.index("\n}\n", start)
        return src[start:end]

    def test_kernel_slot_generator(self) -> None:
        src = BOOT_SLOT.read_text(encoding="utf-8")
        func = c_literal(src, "kGrubHeapHeadroomFn")
        self.assertRegex(func, r"\A" + FUNC_BODY_RE + r"\n\Z")
        self.assertEqual(c_literal(src, "kGrubEntryTail"), "\n    duetos_heap_headroom\n    boot\n}\n")
        body = self._generator_body(src)
        self.assertNotIn("    boot\\n", body, "a generated menuentry ends without duetos_heap_headroom")
        self.assertGreaterEqual(body.count("kGrubEntryTail);"), 2, "slot and legacy entries must use the tail")
        self.assertIn("kGrubHeapHeadroomFn);", body, "generator never emits the function definition")
        self.assertIn("kGrubVideoSetup);", body, "generator never emits the video setup")

    @staticmethod
    def _assignments(text: str, name: str) -> list[str]:
        """Values of every `set <name>=` statement outside comments."""
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        return re.findall(r"\bset " + name + r"=(\S+)", code)

    def test_video_modes_assigned_once_and_after_multiboot(self) -> None:
        src = BOOT_SLOT.read_text(encoding="utf-8")
        files = {
            "boot/grub/grub.cfg": GRUB_CFG.read_text(encoding="utf-8"),
            "kGrubVideoSetup + kGrubHeapHeadroomFn": c_literal(src, "kGrubVideoSetup") + c_literal(src, "kGrubHeapHeadroomFn"),
        }
        for where, text in files.items():
            # A second gfxmode line would make the first one dead text.
            self.assertEqual(self._assignments(text, "gfxmode"), [VIDEO_MODES], where)
            # The only gfxpayload assignments are the ones inside the functions
            # (the recovery variant exists in grub.cfg only).
            want_payload = [VIDEO_MODES, GRUB_TAG_TAIL] if where == "boot/grub/grub.cfg" else [VIDEO_MODES]
            self.assertEqual(self._assignments(text, "gfxpayload"), want_payload, where)
            self.assertRegex(text, FUNC_BODY_RE, where)
        self.assertNotIn("gfxpayload", c_literal(src, "kGrubVideoSetup"))

    def test_kernel_has_one_grub_cfg_generator(self) -> None:
        out = subprocess.run(
            ["git", "-C", str(ROOT), "grep", "-lE", r'"[[:space:]]*multiboot2 (/boot/|")', "--", "kernel"],
            capture_output=True, text=True, check=False,
        ).stdout.split()
        self.assertEqual(set(out), {"kernel/fs/boot_slot.cpp"},
                         "a new kernel grub.cfg generator must reuse kGrubEntryTail and be added to this contract")

    @staticmethod
    def _heredoc_unquoted(lines: list[str], i: int) -> bool:
        for j in range(i, max(-1, i - 60), -1):
            m = re.search(r"<<-?\s*(['\"]?)(\w+)\1", lines[j])
            if m:
                return not m.group(1)
        raise AssertionError(f"no heredoc found above line {i + 1}")


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)

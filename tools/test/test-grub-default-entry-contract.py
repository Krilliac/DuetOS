#!/usr/bin/env python3
"""Contract: the ISO's default GRUB entry boots through the login gate.

WHY
    boot/grub/grub.cfg is the menu of every ISO the build stages, release
    media included. Until 2026-12 its `set default=` named entry 11,
    "Desktop Duet (autologin)", so letting the 10 s menu time out booted
    `autologin=1` and skipped the login gate (triage A-S6). The default must
    be an entry without `autologin=1`; harnesses that want a composed
    desktop ask for one explicitly (run.sh sidecars, DUETOS_AUTOLOGIN=1,
    screenshot-theme.sh's own `set default=`, screenshot.sh's
    DUETOS_GRUB_ENTRY).

    screenshot.sh reaches an entry by sending down-arrows. GRUB opens the
    menu with the highlight on the default entry, so the down-arrows only
    form an absolute index after a Home key; without it, moving the default
    silently retargets every DUETOS_GRUB_ENTRY capture.

The menu parse below is a deliberate subset: top-level `set default=` and
`menuentry` blocks with one `multiboot2` line, which is all grub.cfg uses.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
GRUB_CFG = ROOT / "boot" / "grub" / "grub.cfg"
RUN_SH = ROOT / "tools" / "qemu" / "run.sh"
SCREENSHOT_SH = ROOT / "tools" / "qemu" / "screenshot.sh"

# Cmdline words that turn a boot into an unattended harness run rather than
# an interactive boot. None of them may appear on the default entry.
HARNESS_WORDS = ("autologin=1", "pentest=", "smoke=", "stress=", "gui-fuzz", "netsmoke=")

# Entries the screenshot docs (wiki/tooling/QEMU-Smoke.md, screenshot.sh)
# pin by index as the autologin variants.
PINNED_AUTOLOGIN_ENTRIES = (5, 6, 10, 11)


def parse_menu(text: str) -> tuple[str, list[dict[str, str]]]:
    defaults = re.findall(r"^set\s+default\s*=\s*(\S+)\s*$", text, flags=re.MULTILINE)
    if len(defaults) != 1:
        raise AssertionError(f"grub.cfg must have exactly one top-level `set default=`, found {defaults}")
    entries: list[dict[str, str]] = []
    pattern = re.compile(
        r'^menuentry\s+(?:--id\s+(\S+)\s+)?"([^"]*)"\s*\{(.*?)^\}',
        flags=re.MULTILINE | re.DOTALL,
    )
    for match in pattern.finditer(text):
        kernel_lines = re.findall(r"^\s*multiboot2\s+(.*)$", match.group(3), flags=re.MULTILINE)
        if len(kernel_lines) != 1:
            raise AssertionError(f"menuentry {match.group(2)!r} must have one multiboot2 line")
        entries.append({"id": match.group(1) or "", "title": match.group(2), "cmdline": kernel_lines[0]})
    if not entries:
        raise AssertionError("grub.cfg has no menuentry blocks")
    return defaults[0], entries


def resolve_default(default: str, entries: list[dict[str, str]]) -> dict[str, str]:
    value = default.strip('"')
    if value.isdigit():
        index = int(value)
        if index >= len(entries):
            raise AssertionError(f"set default={index} but grub.cfg has {len(entries)} entries")
        return entries[index]
    for entry in entries:
        if entry["id"] == value or entry["title"] == value:
            return entry
    raise AssertionError(f"set default={value} names no menuentry")


class GrubDefaultEntryContract(unittest.TestCase):
    def setUp(self) -> None:
        self.default, self.entries = parse_menu(GRUB_CFG.read_text(encoding="utf-8"))

    def test_default_entry_requires_login(self) -> None:
        entry = resolve_default(self.default, self.entries)
        words = entry["cmdline"].split()
        for word in HARNESS_WORDS:
            hits = [w for w in words if w.startswith(word)]
            self.assertEqual(hits, [], f"default entry {entry['title']!r} carries harness word {word!r}")
        self.assertTrue(
            "boot=desktop" in words or "boot=tty" in words,
            f"default entry {entry['title']!r} is not an interactive desktop/tty boot",
        )

    def test_pinned_autologin_entries_still_autologin(self) -> None:
        for index in PINNED_AUTOLOGIN_ENTRIES:
            entry = self.entries[index]
            self.assertIn("autologin=1", entry["cmdline"].split(), f"entry {index} {entry['title']!r}")
            self.assertIn("(autologin)", entry["title"], f"entry {index} title")

    def test_every_entry_says_it_is_install_media(self) -> None:
        # `install` treats a boot without this word as one from an installed
        # disk and then refuses to replace any DuetOS (kernel/fs/installer.cpp).
        for index, entry in enumerate(self.entries):
            self.assertIn("install-media=1", entry["cmdline"].split(), f"entry {index} {entry['title']!r}")

    def test_iso_volume_id_is_the_one_install_refuses(self) -> None:
        plan = (ROOT / "kernel" / "fs" / "installer_plan.h").read_text(encoding="utf-8")
        build = (ROOT / "kernel" / "CMakeLists.txt").read_text(encoding="utf-8")
        wanted = re.findall(r'kInstallMediaVolumeId\[\]\s*=\s*"([^"]+)"', plan)
        self.assertEqual(len(wanted), 1, "installer_plan.h must define kInstallMediaVolumeId once")
        self.assertEqual(re.findall(r"-volid\s+(\S+)", build), wanted, "duetos.iso volume id")

    def test_parser_rejects_the_old_autologin_default(self) -> None:
        # Guard against the check going vacuous: the pre-2026-12 menu
        # (default=11) must fail the same predicate the live menu passes.
        old = GRUB_CFG.read_text(encoding="utf-8")
        old = re.sub(r"^set\s+default\s*=.*$", "set default=11", old, flags=re.MULTILINE)
        default, entries = parse_menu(old)
        self.assertIn("autologin=1", resolve_default(default, entries)["cmdline"].split())


def extract_grub_nav_driver(script: str) -> str:
    """Return the monitor-driving Python heredoc screenshot.sh runs for GRUB_NAV."""
    match = re.search(
        r"python3 - <<'PY' \"\$\{MON_SOCK\}\" \"\$\{GRUB_NAV\}\"\n(.*?)^PY$",
        script,
        flags=re.MULTILINE | re.DOTALL,
    )
    if match is None:
        raise AssertionError("screenshot.sh has no GRUB_NAV monitor heredoc")
    return match.group(1)


class HarnessSelectionContract(unittest.TestCase):
    """Behavioural checks: run the harness code with stubbed tools and watch what it does."""

    @unittest.skipUnless(os.name == "posix" and shutil.which("bash"), "needs a POSIX bash")
    def test_run_sh_autologin_knob_builds_autologin_sidecar(self) -> None:
        # Run the real run.sh with DUETOS_AUTOLOGIN=1. A stub grub-mkrescue
        # copies the staged grub.cfg out and builds no ISO, so run.sh stops
        # right after the sidecar step (before disk images or QEMU).
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_dir = tmp_path / "bin"
            build_dir = tmp_path / "build"
            capture = tmp_path / "sidecar-grub.cfg"
            bin_dir.mkdir()
            (build_dir / "kernel").mkdir(parents=True)
            (build_dir / "kernel" / "duetos-kernel.elf").write_bytes(b"\x7fELF")
            stubs = {
                "qemu-system-x86_64": "#!/bin/sh\nexit 0\n",
                "grub-mkrescue": '#!/bin/sh\nfor a; do last="$a"; done\ncp "$last/boot/grub/grub.cfg" "$CAPTURE"\n',
            }
            for name, body in stubs.items():
                stub = bin_dir / name
                stub.write_text(body, encoding="utf-8")
                stub.chmod(0o755)
            env = {k: v for k, v in os.environ.items() if not k.startswith("DUETOS_")}
            env.update(
                PATH=f"{bin_dir}{os.pathsep}{env.get('PATH', '')}",
                CAPTURE=str(capture),
                DUETOS_BUILD_DIR=str(build_dir),
                DUETOS_LEGACY="1",
                DUETOS_AUTOLOGIN="1",
            )
            result = subprocess.run(
                ["bash", str(RUN_SH)], env=env, capture_output=True, text=True, timeout=60, check=False
            )
            self.assertTrue(capture.exists(), f"run.sh built no sidecar; stderr:\n{result.stderr[-2000:]}")
            default, entries = parse_menu(capture.read_text(encoding="utf-8"))
            words = resolve_default(default, entries)["cmdline"].split()
            self.assertIn("boot=desktop", words)
            self.assertIn("autologin=1", words)

    @unittest.skipUnless(hasattr(socket, "AF_UNIX") and os.name == "posix", "needs AF_UNIX sockets")
    def test_screenshot_grub_navigation_is_absolute(self) -> None:
        # Run screenshot.sh's own monitor driver against a fake QEMU monitor
        # and check the key sequence: Home first, then N downs, then Enter.
        driver = extract_grub_nav_driver(SCREENSHOT_SH.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as tmp:
            sock_path = str(Path(tmp) / "mon.sock")
            server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            server.bind(sock_path)
            server.listen(1)
            received = bytearray()

            def serve() -> None:
                conn, _ = server.accept()
                with conn:
                    while chunk := conn.recv(4096):
                        received.extend(chunk)

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            subprocess.run(
                [sys.executable, "-c", driver, sock_path, "2"], check=True, timeout=30, capture_output=True
            )
            thread.join(timeout=10)
            server.close()
        commands = received.decode().split()
        keys = [commands[i + 1] for i, word in enumerate(commands) if word == "sendkey"]
        self.assertEqual(keys, ["home", "down", "down", "ret"])


if __name__ == "__main__":
    unittest.main()

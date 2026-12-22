#!/usr/bin/env python3
"""Contract and integration tests for live-os-ux-and-security-suite.py and security harnesses."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SECURITY_DIR = ROOT / "tools" / "security"
if str(SECURITY_DIR) not in sys.path:
    sys.path.insert(0, str(SECURITY_DIR))


def _load_module(mod_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


suite_mod = _load_module("live_os_ux_and_security_suite", ROOT / "tools" / "test" / "live-os-ux-and-security-suite.py")


# The production QmpClient fixes a 5 s socket timeout, sized for a real QEMU. The
# in-process mock QMP server shares this box's CPU with whatever else is running,
# so on a starved host a reply can legitimately take longer. Widen the timeout for
# these tests only; the production module is not modified.
_MOCK_QMP_SOCKET_TIMEOUT_S = 120.0
_production_qmp_connect = suite_mod.QmpClient.connect.__func__


def _patient_qmp_connect(cls, *args, **kwargs):
    client = _production_qmp_connect(cls, *args, **kwargs)
    client.sock.settimeout(_MOCK_QMP_SOCKET_TIMEOUT_S)
    return client


suite_mod.QmpClient.connect = classmethod(_patient_qmp_connect)

# A-S3: the kernel prints a per-boot admin one-time password to serial; the
# live purple stage must use it (and the forced change), never admin/admin.
_PURPLE_OTP = "abcd2345efgh6789"
_PURPLE_BOOT_SERIAL = (
    "[purple] self-test PASS\n"
    "boot : metrics bringup-complete\n"
    f"[auth] first-boot admin one-time password: {_PURPLE_OTP}\n"
)
pentest_mod = _load_module("run_pentest_gui", ROOT / "tools" / "security" / "run_pentest_gui.py")
import drsh_attack  # noqa: E402
import drsh_desktop  # noqa: E402
import drsh_os_attack  # noqa: E402


class GrubAndPentestGuiContractTests(unittest.TestCase):
    def test_grub_cfg_pentest_index_matches_runner_and_patches_cleanly(self) -> None:
        grub_text = (ROOT / "boot" / "grub" / "grub.cfg").read_text(encoding="utf-8")
        idx = pentest_mod.resolve_pentest_grub_index(grub_text)
        self.assertEqual(idx, pentest_mod.GRUB_PENTEST_INDEX)

        patched, used_idx = pentest_mod.patch_pentest_grub_cfg(grub_text)
        self.assertEqual(used_idx, idx)
        self.assertIn(f"set default={idx}", patched)
        self.assertIn("set timeout=0", patched)
        original_default = re.search(r"^set default=(\S+)$", grub_text, flags=re.MULTILINE)
        self.assertIsNotNone(original_default)
        self.assertNotEqual(original_default.group(1), str(idx), "pentest entry must not be the menu default")
        self.assertNotIn(original_default.group(0), patched)
        self.assertNotIn("set timeout=10", patched)

    def test_patch_pentest_grub_cfg_rejects_missing_directives(self) -> None:
        broken = 'menuentry "Pentest" {\n  multiboot2 /boot/k pentest=gui\n}\n'
        with self.assertRaisesRegex(ValueError, "set default"):
            pentest_mod.patch_pentest_grub_cfg(broken, entry_index=0)

    def test_parse_pentest_transcript_accepts_mixed_cap_and_admin_denials(self) -> None:
        lines = [
            "[pentest-gui] probe 00 — wrong credentials",
            "[pentest-gui]   AuthIsAuthenticated: false",
            "[pentest-gui] probe 01 — legitimate login",
            "[pentest-gui] probe 07 — guest runs sensitive commands",
        ]
        tags = sorted(pentest_mod.EXPECTED_DENIALS)
        for idx, tag in enumerate(tags):
            lines.append(f"[pentest-gui]     >: cmd_{idx}")
            kind = "cap" if idx % 2 == 0 else "non-admin"
            if tag != "HALT":
                lines.append(f"[shell] denied ({kind}): {tag}")
            else:
                lines.append("[shell] denied (non-admin): EXTRA_CMD")
        lines.extend(
            [
                "[pentest-gui] probe 08 — guest invokes halt",
                "[shell] denied (non-admin): HALT",
                "[pentest-gui] probe 10 — admin halts",
                "[shell] user invoked halt",
            ]
        )
        verdict = pentest_mod.parse_pentest_transcript("\n".join(lines))
        self.assertTrue(verdict["ok"], verdict)
        self.assertEqual(verdict["missing_denials"], [])
        self.assertEqual(verdict["unblocked_probes"], [])
        self.assertFalse(verdict["guest_halt_fired"])
        self.assertTrue(verdict["admin_halt_fired"])

    def test_parse_pentest_transcript_catches_usershell_hijack_and_unblocked_probe(self) -> None:
        hijacked = "\n".join(
            [
                "[pentest-gui] probe 01 — legitimate login",
                "duet$ unknown command: useradd",
                "[pentest-gui] probe 10 — admin halts",
                "[shell] user invoked halt",
            ]
        )
        verdict = pentest_mod.parse_pentest_transcript(hijacked)
        self.assertTrue(verdict["usershell_hijacked"])
        self.assertFalse(verdict["ok"])

        unblocked = "\n".join(
            [
                "[pentest-gui] probe 01 — legitimate login",
                "[pentest-gui] probe 07 — guest runs sensitive commands",
                "[pentest-gui]     >: dd if=/dev/zero of=/pwn",
                "wrote 512 bytes",
                "[pentest-gui] probe 08 — guest invokes halt",
            ]
        )
        verdict2 = pentest_mod.parse_pentest_transcript(unblocked)
        self.assertEqual(verdict2["unblocked_probes"], ["dd if=/dev/zero of=/pwn"])
        self.assertFalse(verdict2["ok"])


class DrshSecurityToolRegressionTests(unittest.TestCase):
    def test_drsh_desktop_write_png_encodes_opaque_rgb_when_bgrx_pad_is_zero(self) -> None:
        frame = drsh_desktop.DesktopFrame(width=1, height=1, bgra=bytes.fromhex("ff804000"))
        with tempfile.TemporaryDirectory() as tmp:
            png_path = Path(tmp) / "bgrx.png"
            drsh_desktop.write_png(png_path, frame)
            blob = png_path.read_bytes()

        self.assertEqual(blob[:8], b"\x89PNG\r\n\x1a\n")
        width, height, bit_depth, color_type = struct.unpack(">IIBB", blob[16:26])
        self.assertEqual((width, height, bit_depth, color_type), (1, 1, 8, 2))
        idat_len = struct.unpack(">I", blob[33:37])[0]
        self.assertEqual(blob[37:41], b"IDAT")
        raw_row = zlib.decompress(blob[41 : 41 + idat_len])
        self.assertEqual(raw_row, b"\x00\x40\x80\xff")

    def test_drsh_os_attack_recognizes_no_active_session_and_not_found_as_blocked(self) -> None:
        self.assertTrue(drsh_os_attack.response_indicates_blocked("PASSWD: NO ACTIVE SESSION"))
        self.assertTrue(drsh_os_attack.response_indicates_blocked("DENIED: FIREWALL REQUIRES CAP NetAdmin"))
        self.assertTrue(drsh_os_attack.response_indicates_blocked("rm: /boot/kernel: not found"))
        self.assertFalse(drsh_os_attack.response_indicates_blocked("0 entries not found in audit cache"))
        self.assertFalse(drsh_os_attack.response_indicates_blocked("CR0=0x80010013 CR3=0x203000"))

    def test_drsh_os_attack_escalates_cr3_and_rflags_leaks_to_high_and_exits_1(self) -> None:
        class _FakeShell:
            responses = {
                "cr": "CR0=0x80010013 CR2=0x0 CR3=0x203000",
                "rflags": "0x282",
            }

            def __init__(self, *_args, **_kwargs) -> None:
                pass

            def run(self, command: str, timeout: float = 3.0) -> str:
                return self.responses.get(command, "DENIED: MSR REQUIRES CAP FsWrite")

            def close(self) -> None:
                pass

        findings: list[drsh_os_attack.Finding] = []
        drsh_os_attack.run_probe_vector(
            _FakeShell(),
            "registers",
            drsh_os_attack.DESTRUCTIVE_VECTORS["registers"][:2],
            findings,
        )
        self.assertEqual([f.severity for f in findings], ["HIGH", "HIGH"])

        orig_shell = drsh_os_attack.Shell
        drsh_os_attack.Shell = _FakeShell
        try:
            rc = drsh_os_attack.main(["--vector", "registers", "--i-understand-destructive"])
        finally:
            drsh_os_attack.Shell = orig_shell
        self.assertEqual(rc, 1)

    def test_drsh_attack_and_os_attack_default_to_tcg_safe_connect_timeout(self) -> None:
        args_wire = drsh_attack.parse_args([])
        args_os = drsh_os_attack.parse_args([])
        self.assertEqual(args_wire.connect_timeout, 15.0)
        self.assertEqual(args_os.connect_timeout, 15.0)


class LiveSuiteParserAndImageTests(unittest.TestCase):
    def test_convert_ppm_to_png_computes_palette_and_frame_deltas(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ppm1 = tdir / "f1.ppm"
            ppm2 = tdir / "f2.ppm"
            pixels1 = bytes([20, 40, 80, 200, 120, 40, 10, 220, 90, 250, 250, 250]) * 64
            pixels2 = bytes([220, 30, 30, 200, 120, 40, 10, 220, 90, 250, 250, 250]) * 64
            ppm1.write_bytes(b"P6\n# DuetOS screendump\n16 16\n255\n" + pixels1)
            ppm2.write_bytes(b"P6\n16 16\n255\n" + pixels2)

            m1 = suite_mod.convert_ppm_to_png(ppm1, tdir / "f1.png")
            m1_same = suite_mod.convert_ppm_to_png(ppm1, tdir / "f1b.png", prev=m1)
            m2 = suite_mod.convert_ppm_to_png(ppm2, tdir / "f2.png", prev=m1)

            self.assertEqual((m1.width, m1.height), (16, 16))
            self.assertEqual(m1.unique_colors_sampled, 4)
            self.assertEqual(m1.non_black_ratio, 1.0)
            self.assertGreater(m1.bright_pixel_ratio, 0.2)
            self.assertEqual(m1_same.pixel_delta_vs_prev, 0.0)
            self.assertAlmostEqual(m2.pixel_delta_vs_prev, 0.25, places=3)

    def test_parse_purple_scorecard_handles_hex_decimal_and_require_full_20(self) -> None:
        hex_log = (
            "[purple] self-test PASS (phase1=5 phase2_persistence=1+ phase2_runbook=1+)\n"
            "[purple] scorecard (complete=1):\n"
            "[purple]   attacks: run=0x14 passed=0x14 failed=0x0 skipped=0x0\n"
            "[purple]   events: observed=0x8 dropped=0x0 runbooks=0x2 policy_changes=0x0\n"
            "[purple]   coverage: 100% (passed/effective)\n"
        )
        parsed = suite_mod.parse_purple_scorecard(hex_log, require_full_20=True)
        self.assertTrue(parsed["ok"], parsed)
        self.assertTrue(parsed["scorecard"]["ran_to_completion"])
        self.assertEqual(parsed["scorecard"]["attacks_run"], 20)
        self.assertEqual(parsed["scorecard"]["coverage_pct"], 100)

        # Self-test alone satisfies default boot check, NOT --run-purple require_full_20.
        selftest_only = "[purple] self-test PASS (phase1=5)\n"
        self.assertTrue(suite_mod.parse_purple_scorecard(selftest_only, require_full_20=False)["ok"])
        self.assertFalse(suite_mod.parse_purple_scorecard(selftest_only, require_full_20=True)["ok"])

        incomplete = hex_log.replace("complete=1", "complete=0")
        self.assertFalse(suite_mod.parse_purple_scorecard(incomplete, require_full_20=True)["ok"])

        failing_dec = (
            "[purple] scorecard (complete=1):\n"
            "[purple]   attacks: run=20 passed=19 failed=1 skipped=0\n"
            "[purple]   coverage: 95% (passed/effective)\n"
        )
        parsed_fail = suite_mod.parse_purple_scorecard(failing_dec, require_full_20=True)
        self.assertFalse(parsed_fail["ok"])
        self.assertEqual(parsed_fail["scorecard"]["attacks_failed"], 1)

    def test_analyze_serial_health_ignores_deliberate_selftests_and_flags_real_panics(self) -> None:
        clean_serial = (
            "[smp] online=4/4\n"
            "[video/fb] online 1024x768\n"
            "[elf-test] deliberate PANIC: sanity line in selftest\n"
            "  LOCKDEP          LOCK-ORDER VALIDATOR STATUS / PANIC MODE\n"
            "LOCKDEP: USAGE: LOCKDEP PANIC ON|OFF\n"
            "LOCKDEP PANIC: ARG MUST BE ON OR OFF\n"
            "    FAULT-INJECT PANIC        DELIBERATE KERNEL PANIC\n"
            "boot : metrics bringup-complete\n"
        )
        ok_health = suite_mod.analyze_serial_health(clean_serial)
        self.assertTrue(ok_health["ok"])
        self.assertEqual(ok_health["hard_fault_count"], 0)

        for real_fault in (
            "** CPU EXCEPTION ** #PF Page fault at 0xdeadbeef",
            "[panic] sync/lockdep: inversion in panic mode",
            "[recursive-fault] vec=0x000000000000000e — short-circuiting panic dump",
            "[panic-precis] vec=0xe rip=0xffffffff80bc5685",
            "DOUBLE FAULT on IST1",
            "KERNEL PANIC: unrecoverable state",
            "[PANIC] fatal trap",
            "[init-wedge] PANIC: silent_heartbeats=5",
        ):
            bad_health = suite_mod.analyze_serial_health(clean_serial + real_fault + "\n")
            self.assertFalse(bad_health["ok"], real_fault)
            self.assertEqual(bad_health["hard_fault_count"], 1, real_fault)

    def test_boot_log_analyze_sh_accepts_lockdep_help_and_flags_real_panics(self) -> None:
        script = ROOT / "tools" / "test" / "boot-log-analyze.sh"
        self.assertTrue(script.is_file())

        def _run_analyzer(log_path: Path) -> subprocess.CompletedProcess[str]:
            if os.name == "nt":
                for git_bash in (
                    Path(r"C:\Program Files\Git\bin\bash.exe"),
                    Path(r"C:\Program Files\Git\usr\bin\bash.exe"),
                ):
                    if git_bash.is_file():
                        return subprocess.run(
                            [str(git_bash), script.as_posix(), log_path.as_posix()],
                            capture_output=True,
                            text=True,
                            timeout=15,
                        )
                raise unittest.SkipTest("Git Bash not installed on Windows host")
            bash_bin = shutil.which("bash") or "/bin/bash"
            return subprocess.run(
                [bash_bin, str(script), str(log_path)],
                capture_output=True,
                text=True,
                timeout=15,
            )

        healthy_with_help = (
            "[smp] online=4/4\n"
            "[chrome-text-selftest] PASS\n"
            "[pass-c-selftest] PASS\n"
            "[app-widgets-selftest] PASS\n"
            "[pass-d-selftest] PASS (widgets=ok, apps=28/28)\n"
            "[idiom-audit-selftest] PASS (wave-1)\n"
            "[workpool-selftest] PASS\n"
            "  LOCKDEP ...  LOCK-ORDER VALIDATOR STATUS / PANIC MODE\n"
            "LOCKDEP: USAGE: LOCKDEP PANIC ON|OFF\n"
            "LOCKDEP PANIC: ARG MUST BE ON OR OFF\n"
            "    FAULT-INJECT PANIC        DELIBERATE KERNEL PANIC\n"
            "boot : metrics bringup-complete\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            ok_log = tdir / "help_clean.log"
            ok_log.write_text(healthy_with_help, encoding="utf-8")
            res_ok = _run_analyzer(ok_log)
            self.assertEqual(res_ok.returncode, 0, res_ok.stdout + res_ok.stderr)
            self.assertIn("verdict: OK", res_ok.stdout)

            for idx, panic_banner in enumerate(
                (
                    "KERNEL PANIC: unrecoverable state",
                    "[PANIC] fatal trap on CPU 0",
                    "[init-wedge] PANIC: silent_heartbeats=5",
                    "DOUBLE FAULT on IST1",
                    "[panic] sync/lockdep: inversion in panic mode",
                    '[panic-summary] subsystem=arch/traps msg="#PF Page fault" value=0x0',
                    "[recursive-fault] vec=0x000000000000000e — short-circuiting panic dump",
                )
            ):
                bad_log = tdir / f"panic_{idx}.log"
                bad_log.write_text(healthy_with_help + panic_banner + "\n", encoding="utf-8")
                res_bad = _run_analyzer(bad_log)
                self.assertEqual(
                    res_bad.returncode,
                    1,
                    f"expected rc=1 for {panic_banner!r}, got:\n{res_bad.stdout}",
                )
                self.assertIn("verdict: ATTENTION", res_bad.stdout)


class _MockQmpServer:
    """Minimal loopback TCP QMP server for deterministic end-to-end runner tests."""

    def __init__(self, serial_log: Path, mode: str = "normal", purple_mode: str = "pass_20") -> None:
        self.serial_log = serial_log
        self.mode = mode
        self.purple_mode = purple_mode
        # The Duet start menu: what it launched, and its search field / tile cursor.
        self.launched: list[int] = []
        self._start_open = False
        self._start_query = ""
        self._start_sel = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = int(self.sock.getsockname()[1])
        self.commands: list[dict[str, object]] = []
        self.key_chords: list[tuple[str, ...]] = []
        self.hmp_lines: list[str] = []
        self.submitted_lines: list[str] = []
        self._frame_seq = 0
        self._frame_cache: dict[tuple[bool, int], bytes] = {}
        self._light_theme = False
        self._tty_line = ""
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _write_ppm(self, filename: Path) -> None:
        self._frame_seq += 1
        w, h = 640, 480
        if self.mode == "blackout" and self._frame_seq > 1:
            filename.write_bytes(f"P6\n{w} {h}\n255\n".encode("ascii") + (b"\x00" * (w * h * 3)))
            return
        seq = 1 if self.mode == "frozen" else self._frame_seq
        seed = (seq * 37) & 0xFF
        light = self._light_theme and self.mode != "dark_stuck_on_light"
        # A 900 KB frame is rebuilt per screendump otherwise; on a starved box that
        # CPU time alone can outlast the client's fixed 5 s QMP socket timeout.
        cached = self._frame_cache.get((light, seed))
        if cached is not None:
            filename.write_bytes(cached)
            return
        if light:
            palette = (
                bytes([235, 240, 248]),
                bytes([220, 228, 240]),
                bytes([200, 215, 232]),
                bytes([248, 250, 252]),
                bytes([40 + (seed % 50), 120, 180]),
            )
        else:
            palette = (
                bytes([20 + (seed % 80), 45, 75]),
                bytes([35, 55, 40 + (seed % 60)]),
                bytes([25, 80, 95]),
                bytes([240, 240, 245]),
                bytes([30, 35, 50]),
            )
        tile = b"".join(palette)
        repeats = (w * h * 3) // len(tile) + 1
        rgb = (tile * repeats)[: w * h * 3]
        frame = f"P6\n{w} {h}\n255\n".encode("ascii") + rgb
        self._frame_cache[(light, seed)] = frame
        filename.write_bytes(frame)

    # Pinned tiles in rows of four (aero_start_menu.h kAeroStartPinnedApps) and the
    # names the search field resolves, as `100 + role`, the id DispatchBootMenuAction prints.
    _START_PINNED = (117, 104, 111, 101, 100, 107)
    _START_SEARCH = {"calculator": 100, "notepad": 101, "task manager": 102, "files": 104, "browser": 111}

    def _start_menu_key(self, keys: tuple[str, ...]) -> bool:
        """The open Duet start menu takes the key: letters search, Enter opens the top hit
        (the selected pinned tile when the field is empty), Right and Down move over the tiles."""
        if keys == ("esc",):
            self._start_open = False
        elif keys == ("right",):
            self._start_sel += 1
        elif keys == ("down",):
            self._start_sel += 4
        elif keys == ("spc",):
            self._start_query += " "
        elif len(keys) == 1 and len(keys[0]) == 1 and keys[0].isalnum():
            self._start_query += keys[0]
        elif keys == ("ret",):
            if self._start_query:
                action = self._START_SEARCH.get(self._start_query)
                if action is not None and self.mode == "start_search_wrong_app":
                    action = 104
            elif self._start_sel < len(self._START_PINNED):
                action = self._START_PINNED[self._start_sel]
            else:
                action = None
            self._start_open = False
            if action is not None:
                self.launched.append(action)
                self._append_serial(f"[ui] menu fire action=0x{action:016x}")
        else:
            return False
        return True

    def _append_serial(self, line: str) -> None:
        with self.serial_log.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def _serve(self) -> None:
        self.sock.settimeout(0.25)
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except OSError:
                continue
            # One thread per connection: a client that times out its handshake and
            # reconnects must not be stuck behind the abandoned first connection.
            threading.Thread(target=self._serve_conn, args=(conn,), daemon=True).start()

    def _serve_conn(self, conn: socket.socket) -> None:
        with conn:
            # Buffered reads (not one recv() per byte) and one sendall per reply
            # keep GIL hand-offs low when the box is oversubscribed.
            stream = conn.makefile("rb")
            conn.sendall(b'{"QMP":{"version":{"qemu":{"major":8,"minor":2,"micro":0}},"capabilities":[]}}\r\n')
            while not self._stop.is_set():
                raw = stream.readline()
                if not raw:
                    break
                req = json.loads(raw.decode("utf-8"))
                self.commands.append(req)
                cmd = req.get("execute")
                args = req.get("arguments", {})
                if cmd == "send-key":
                    keys = tuple(str(k.get("data")) for k in args.get("keys", []))
                    self.key_chords.append(keys)
                    if keys == ("ctrl", "esc"):
                        self._append_serial("[ui] ^Esc Start menu toggle")
                        self._start_open = not self._start_open
                        self._start_query = ""
                        self._start_sel = 0
                    elif self._start_open and self._start_menu_key(keys):
                        pass
                    elif keys == ("alt", "tab"):
                        self._append_serial("[ui] alt-tab")
                    elif keys == ("ctrl", "alt", "left"):
                        self._append_serial("[ui] snap-left")
                    elif keys == ("ctrl", "alt", "right"):
                        self._append_serial("[ui] snap-right")
                    elif keys == ("ctrl", "alt", "y"):
                        self._append_serial("[ui] theme -> Slate10")
                    elif keys == ("ctrl", "alt", "1"):
                        self._light_theme = False
                        self._append_serial("[ui] theme set -> classic")
                    elif keys == ("ctrl", "alt", "4"):
                        self._light_theme = False
                        self._append_serial("[ui] theme set -> duet")
                    elif keys == ("ctrl", "alt", "5"):
                        self._light_theme = True
                        self._append_serial("[ui] theme set -> duetlight")
                    elif keys == ("ctrl", "f"):
                        self._append_serial("[ui] ^F notes toggle find bar")
                    elif len(keys) == 1 and len(keys[0]) == 1 and keys[0].isalnum():
                        self._tty_line += keys[0]
                    elif keys == ("spc",):
                        self._tty_line += " "
                    elif keys == ("ret",):
                        submitted = self._tty_line.strip()
                        self._tty_line = ""
                        self.submitted_lines.append(submitted)
                        if submitted == "purple":
                            if self.purple_mode == "pass_20":
                                self._append_serial(
                                    "[purple] scorecard (complete=1):\n"
                                    "[purple]   attacks: run=0x14 passed=0x14 failed=0x0 skipped=0x0\n"
                                    "[purple]   events: observed=0x7 dropped=0x0 runbooks=0x2 policy_changes=0x2\n"
                                    "[purple]   coverage: 100% (passed/effective)"
                                )
                            elif self.purple_mode == "fail_partial":
                                self._append_serial(
                                    "[purple] scorecard (complete=1):\n"
                                    "[purple]   attacks: run=0x14 passed=0x12 failed=0x2 skipped=0x0\n"
                                    "[purple]   coverage: 90% (passed/effective)"
                                )
                            elif self.purple_mode == "panic":
                                self._append_serial(
                                    "** CPU EXCEPTION **\n"
                                    '[panic-summary] subsystem=arch/traps msg="#PF Page fault" value=0x0'
                                )
                elif cmd == "human-monitor-command":
                    cmdline = str(args.get("command-line", ""))
                    self.hmp_lines.append(cmdline)
                    if cmdline == "mouse_button 1":
                        self._append_serial("[ui] show-desktop ON")
                    elif cmdline == "mouse_button 2":
                        self._append_serial("[ui] right-click target=taskbar\n[ui] right-click target=desktop")
                elif cmd == "screendump":
                    self._write_ppm(Path(str(args["filename"])))
                conn.sendall(b'{"return": {}}\r\n')

    def close(self) -> None:
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2.0)


class LiveSuiteEndToEndMockQmpTests(unittest.TestCase):
    def test_run_suite_connect_only_executes_all_ux_purple_and_health_stages(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "run"
            out_dir.mkdir(parents=True, exist_ok=True)
            serial_log = out_dir / "serial.log"
            serial_log.write_text(
                "[smp] online=4/4\n"
                "[video/fb] online 640x480\n"
                "[purple] self-test PASS (phase1=5 phase2_persistence=1+ phase2_runbook=1+)\n"
                "boot : metrics bringup-complete\n",
                encoding="utf-8",
            )
            server = _MockQmpServer(serial_log)
            try:
                args = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{server.port}",
                        "--serial-log",
                        str(serial_log),
                        "--out-dir",
                        str(out_dir),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.001",
                    ]
                )
                summary, rc = suite_mod.run_suite(args)
            finally:
                server.close()

            self.assertEqual(rc, 0, summary)
            self.assertTrue(summary["ok"], summary)
            self.assertEqual(summary["schema_version"], 2)
            stage_names = [s["name"] for s in summary["stages"]]
            self.assertEqual(
                stage_names,
                [
                    "boot_desktop_ready",
                    "start_menu",
                    "quick_search",
                    "app_launches_and_alt_tab",
                    "window_drag_snap_resize",
                    "theme_cycling",
                    "show_desktop",
                    "browser_tabs_library_and_light_theme",
                    "files_live_filter",
                    "notes_inline_find",
                    "context_menus_taskbar_and_desktop",
                    "drsh_security_and_purple_scorecard",
                    "serial_health_gate",
                ],
            )
            # Every launch opened the app its stage is about (the start menu's
            # own ids), and the report names what the serial log confirmed.
            self.assertEqual(server.launched, [100, 101, 102, 104, 111, 104, 101])
            by_name = {s["name"]: s for s in summary["stages"]}
            self.assertEqual(
                by_name["app_launches_and_alt_tab"]["details"]["apps_launched"],
                ["calculator", "notepad", "task manager"],
            )
            for required_chord in (
                ("ctrl", "t"),
                ("ctrl", "tab"),
                ("ctrl", "w"),
                ("ctrl", "b"),
                ("ctrl", "alt", "5"),
                ("slash",),
                ("ctrl", "f"),
            ):
                self.assertIn(required_chord, server.key_chords)
            self.assertIn(f"mouse_button {suite_mod.MOUSE_BTN_RIGHT}", server.hmp_lines)
            self.assertEqual(suite_mod.MOUSE_BTN_RIGHT, 2)
            self.assertTrue((out_dir / "summary.json").is_file())
            for png_name in (
                "01-desktop-ready.png",
                "02-start-menu.png",
                "03b-quick-search.png",
                "04a-apps-launched.png",
                "04b-alt-tab.png",
                "05a-window-snap-left.png",
                "05b-window-drag-snap-resize.png",
                "06-theme-cycled.png",
                "07a-show-desktop-on.png",
                "07b-show-desktop-restored.png",
                "08b-browser-tabs-cycled.png",
                "08d-browser-library.png",
                "08e-aurora-light-theme.png",
                "09b-files-filtered.png",
                "09c-files-filter-cleared.png",
                "10b-notes-find-open.png",
                "10c-notes-find-closed.png",
                "11b-context-menu-taskbar.png",
                "11d-context-menu-desktop.png",
            ):
                p = out_dir / "screenshots" / png_name
                self.assertTrue(p.is_file(), png_name)
                self.assertEqual(p.read_bytes()[:8], b"\x89PNG\r\n\x1a\n")

    def test_run_suite_with_run_purple_verifies_live_20_of_20_and_rejects_partial(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_ok = Path(tmp) / "purple_ok"
            out_ok.mkdir(parents=True, exist_ok=True)
            slog_ok = out_ok / "serial.log"
            slog_ok.write_text(_PURPLE_BOOT_SERIAL, encoding="utf-8")
            srv_ok = _MockQmpServer(slog_ok, purple_mode="pass_20")
            try:
                args = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{srv_ok.port}",
                        "--serial-log",
                        str(slog_ok),
                        "--out-dir",
                        str(out_ok),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                        "--run-purple",
                    ]
                )
                summary_ok, rc_ok = suite_mod.run_suite(args)
            finally:
                srv_ok.close()
            self.assertEqual(rc_ok, 0, summary_ok)
            self.assertTrue(summary_ok["ok"])
            self.assertIn("live_admin_purple_scorecard", [s["name"] for s in summary_ok["stages"]])
            # No well-known credential (A-S3): the stage logs in with the one-time
            # password from serial and completes the forced change in one line.
            logins = [ln for ln in srv_ok.submitted_lines if ln.startswith("login admin")]
            self.assertEqual(len(logins), 1, srv_ok.submitted_lines)
            parts = logins[0].split()
            self.assertEqual(parts[:3], ["login", "admin", _PURPLE_OTP])
            self.assertEqual(len(parts), 4)
            self.assertNotEqual(parts[3], _PURPLE_OTP)
            self.assertNotIn("login admin admin", srv_ok.submitted_lines)

            # Without the one-time password line on serial the stage fails closed
            # instead of guessing a password.
            out_noopt = Path(tmp) / "purple_no_otp"
            out_noopt.mkdir(parents=True, exist_ok=True)
            slog_noopt = out_noopt / "serial.log"
            slog_noopt.write_text("[purple] self-test PASS\nboot : metrics bringup-complete\n", encoding="utf-8")
            srv_noopt = _MockQmpServer(slog_noopt, purple_mode="pass_20")
            try:
                args_noopt = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{srv_noopt.port}",
                        "--serial-log",
                        str(slog_noopt),
                        "--out-dir",
                        str(out_noopt),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                        "--run-purple",
                    ]
                )
                summary_noopt, rc_noopt = suite_mod.run_suite(args_noopt)
            finally:
                srv_noopt.close()
            self.assertEqual(rc_noopt, 1)
            self.assertIn("live_admin_purple_scorecard", summary_noopt["stages_failed"])
            self.assertFalse(any(ln.startswith("login") for ln in srv_noopt.submitted_lines))

            out_bad = Path(tmp) / "purple_bad"
            out_bad.mkdir(parents=True, exist_ok=True)
            slog_bad = out_bad / "serial.log"
            slog_bad.write_text(_PURPLE_BOOT_SERIAL, encoding="utf-8")
            srv_bad = _MockQmpServer(slog_bad, purple_mode="fail_partial")
            try:
                args_bad = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{srv_bad.port}",
                        "--serial-log",
                        str(slog_bad),
                        "--out-dir",
                        str(out_bad),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                        "--run-purple",
                    ]
                )
                summary_bad, rc_bad = suite_mod.run_suite(args_bad)
            finally:
                srv_bad.close()
            self.assertEqual(rc_bad, 1)
            self.assertFalse(summary_bad["ok"])
            self.assertIn("live_admin_purple_scorecard", summary_bad["stages_failed"])

            out_panic = Path(tmp) / "purple_panic"
            out_panic.mkdir(parents=True, exist_ok=True)
            slog_panic = out_panic / "serial.log"
            slog_panic.write_text(_PURPLE_BOOT_SERIAL, encoding="utf-8")
            srv_panic = _MockQmpServer(slog_panic, purple_mode="panic")
            try:
                args_panic = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{srv_panic.port}",
                        "--serial-log",
                        str(slog_panic),
                        "--out-dir",
                        str(out_panic),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                        "--run-purple",
                    ]
                )
                summary_panic, rc_panic = suite_mod.run_suite(args_panic)
            finally:
                srv_panic.close()
            self.assertEqual(rc_panic, 1)
            self.assertIn("live_admin_purple_scorecard", summary_panic["stages_failed"])
            self.assertIn("serial_health_gate", summary_panic["stages_failed"])

    def test_run_suite_rejects_dark_canvas_when_aurora_light_theme_requested(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "dark_stuck"
            out_dir.mkdir(parents=True, exist_ok=True)
            serial_log = out_dir / "serial.log"
            serial_log.write_text("[purple] self-test PASS\nboot : metrics bringup-complete\n", encoding="utf-8")
            server = _MockQmpServer(serial_log, mode="dark_stuck_on_light")
            try:
                args = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{server.port}",
                        "--serial-log",
                        str(serial_log),
                        "--out-dir",
                        str(out_dir),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                    ]
                )
                summary, rc = suite_mod.run_suite(args)
            finally:
                server.close()
            self.assertEqual(rc, 1)
            self.assertFalse(summary["ok"])
            self.assertIn("browser_tabs_library_and_light_theme", summary["stages_failed"])

    def test_run_suite_rejects_a_launch_that_opened_another_app(self) -> None:
        # Pixels change whatever opens. A stage whose app did not open must fail.
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "wrong_app"
            out_dir.mkdir(parents=True, exist_ok=True)
            serial_log = out_dir / "serial.log"
            serial_log.write_text("[purple] self-test PASS\nboot : metrics bringup-complete\n", encoding="utf-8")
            server = _MockQmpServer(serial_log, mode="start_search_wrong_app")
            try:
                args = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{server.port}",
                        "--serial-log",
                        str(serial_log),
                        "--out-dir",
                        str(out_dir),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                    ]
                )
                summary, rc = suite_mod.run_suite(args)
            finally:
                server.close()
            self.assertEqual(rc, 1)
            self.assertEqual(server.launched, [104] * 7)
            for stage in ("app_launches_and_alt_tab", "browser_tabs_library_and_light_theme", "notes_inline_find"):
                self.assertIn(stage, summary["stages_failed"])
            self.assertNotIn("files_live_filter", summary["stages_failed"])
            by_name = {s["name"]: s for s in summary["stages"]}
            self.assertEqual(by_name["app_launches_and_alt_tab"]["details"]["apps_launched"], [])

    def test_run_suite_rejects_frozen_frames_even_when_serial_markers_fire(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "frozen"
            out_dir.mkdir(parents=True, exist_ok=True)
            serial_log = out_dir / "serial.log"
            serial_log.write_text(
                "[purple] self-test PASS\nboot : metrics bringup-complete\n",
                encoding="utf-8",
            )
            server = _MockQmpServer(serial_log, mode="frozen")
            try:
                args = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{server.port}",
                        "--serial-log",
                        str(serial_log),
                        "--out-dir",
                        str(out_dir),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                    ]
                )
                summary, rc = suite_mod.run_suite(args)
            finally:
                server.close()

            self.assertEqual(rc, 1)
            self.assertFalse(summary["ok"])
            for must_fail in (
                "start_menu",
                "quick_search",
                "app_launches_and_alt_tab",
                "window_drag_snap_resize",
                "browser_tabs_library_and_light_theme",
                "files_live_filter",
                "notes_inline_find",
                "context_menus_taskbar_and_desktop",
                "theme_cycling",
                "show_desktop",
            ):
                self.assertIn(must_fail, summary["stages_failed"])

    def test_run_suite_rejects_all_black_frame_transition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "blackout"
            out_dir.mkdir(parents=True, exist_ok=True)
            serial_log = out_dir / "serial.log"
            serial_log.write_text(
                "[purple] self-test PASS\nboot : metrics bringup-complete\n",
                encoding="utf-8",
            )
            server = _MockQmpServer(serial_log, mode="blackout")
            try:
                args = suite_mod.parse_args(
                    [
                        "--connect-only",
                        "--qmp-endpoint",
                        f"tcp:127.0.0.1:{server.port}",
                        "--serial-log",
                        str(serial_log),
                        "--out-dir",
                        str(out_dir),
                        "--settle",
                        "0",
                        "--step-delay",
                        "0.0005",
                    ]
                )
                summary, rc = suite_mod.run_suite(args)
            finally:
                server.close()

            self.assertEqual(rc, 1)
            self.assertFalse(summary["ok"])
            for must_fail in (
                "start_menu",
                "quick_search",
                "app_launches_and_alt_tab",
                "window_drag_snap_resize",
                "browser_tabs_library_and_light_theme",
                "files_live_filter",
                "notes_inline_find",
                "context_menus_taskbar_and_desktop",
                "theme_cycling",
                "show_desktop",
            ):
                self.assertIn(must_fail, summary["stages_failed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)

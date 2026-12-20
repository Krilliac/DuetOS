#!/usr/bin/env python3
"""Contract: the desktop input readers tag Remote events and the secure
attention chord refuses them (lane L07-user-isolation).

WHY
    The host tests drive the pure helpers (SecureAttentionChordAllowed, the
    drsh Remote tagging) and the boot self-test drives DesktopInputLine, but
    none of them would notice a revert of the reader wiring: deleting the
    DesktopInputLine in KbdReaderTask / MouseReaderTask, or the Remote check in
    the Ctrl+Alt+K branch, would leave every other check green while a drsh
    desktop client again acts as the local console.
    K1  KbdReaderTask builds a DesktopInputLine from ev.source and drops the
        event when the bind failed.
    K2  MouseReaderTask builds a DesktopInputLine from p.source and drops the
        packet when the bind failed.
    K3  The Ctrl+Alt+K branch checks SecureAttentionChordAllowed(ev.source)
        and DesktopInputChannel() before it calls AuthLogout.
    K4  MouseReaderTask takes its packets through AcquireArbitratedPacket
        (button state per input line), records each delivery, and feeds the
        widget table and the per-app pointer handlers only through the guarded
        route_to_apps path. The behaviour is in tests/host/
        test_pointer_line_guard.cpp; this pins that the reader uses it.
    K5  The gate's focus setters, LoginSwitchUser and LoginLock refuse a
        non-Local input line.
    K6  Deferred dialog / drag-and-drop callbacks are drained only through the
        helpers that bind the Remote line, and the drivers refuse a Remote
        item on the Local line.
    K7  Only Local input stamps the idle auto-lock clock.

USAGE
    python3 tools/test/test-l07-desktop-input-wiring-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SRC = (ROOT / "kernel" / "core" / "boot_tasks.cpp").read_text(encoding="utf-8")


class DesktopInputWiring(unittest.TestCase):
    def test_kbd_reader_binds_line(self) -> None:
        m = re.search(
            r"DesktopInputLine\s+\w+\(\s*ev\.source\s*==\s*duetos::drivers::input::InputSource::Remote\s*\);\s*"
            r"if\s*\(\s*!\w+\.ok\(\)\s*\)\s*continue;",
            SRC,
        )
        self.assertIsNotNone(m, "KbdReaderTask lost its DesktopInputLine(ev.source) + ok() drop")

    def test_mouse_reader_binds_line(self) -> None:
        m = re.search(
            r"DesktopInputLine\s+\w+\(\s*p\.source\s*==\s*duetos::drivers::input::InputSource::Remote\s*\);\s*"
            r"if\s*\(\s*!\w+\.ok\(\)\s*\)\s*\{(?:\s*//[^\n]*\n)*\s*if\s*\(cancel_packet\)\s*"
            r"line_deferred\.valid\s*=\s*false;\s*continue;\s*\}",
            SRC,
        )
        self.assertIsNotNone(
            m, "MouseReaderTask lost its DesktopInputLine(p.source) + ok() drop (or the deferred-packet drop)"
        )

    def test_mouse_reader_arbitrates_button_state_per_line(self) -> None:
        reader = SRC[SRC.index("\nvoid MouseReaderTask(void*)") :]
        reader = reader[: reader.index("\nvoid WinTimerTickerTask(void*)")]
        # Every packet comes through the arbiter; nothing reads the ring directly.
        self.assertEqual(reader.count("AcquireArbitratedPacket("), 1)
        self.assertEqual(reader.count("AcquireCoalescedPacket(pending)"), 1)
        self.assertNotIn("Ps2MouseReadPacket", reader)
        acquire = reader.index("AcquireArbitratedPacket(")
        bind = reader.index("DesktopInputLine input_line(")
        deliver = reader.index("line_arbiter.desktop.Deliver(p.source, p.buttons);")
        edge = reader.index("const bool release_edge = !left_down && prev_left;")
        self.assertLess(acquire, bind)
        self.assertLess(bind, deliver)
        self.assertLess(deliver, edge)
        # The display-mode skip drops the packet waiting behind a cancel packet too.
        tty = reader[reader.index("DisplayMode::Tty") : deliver]
        self.assertRegex(tty, r"if\s*\(cancel_packet\)\s*line_deferred\.valid\s*=\s*false;\s*continue;")
        # The widget table and the app handlers are fed only inside route_to_apps.
        lam = reader[reader.index("auto route_to_apps = [&]") :]
        lam = lam[: lam.index("\n        };\n")]
        outside = reader.replace(lam, "")
        self.assertEqual(lam.count("MouseInput(cx, cy, raw_mask);"), 18)
        self.assertEqual(lam.count("WidgetRouteMouse(cx, cy, eff_mask)"), 1)
        # (DbgMouseInput(cx, cy, true) is a press-edge call with no held state.)
        self.assertFalse("MouseInput(cx, cy, p.buttons" in outside, "an app handler is fed outside route_to_apps")
        self.assertEqual(len(re.findall(r"\w+MouseInput\(cx, cy,", outside)), 1)
        self.assertNotIn("WidgetRouteMouse(", re.sub(r"//[^\n]*", "", outside))
        # Two guarded call sites: the cancel packet, and the normal path.
        self.assertEqual(outside.count("route_to_apps("), 2)
        self.assertRegex(
            outside,
            r"if\s*\(cancel_packet\s*&&\s*line_arbiter\.apps\.Held\(\)\)\s*\{\s*route_to_apps\(0, 0\);\s*"
            r"line_arbiter\.apps\.Deliver\(duetos::drivers::input::InputSource::Remote, 0\);",
        )
        self.assertRegex(
            outside,
            r"if\s*\(!apps_served\s*&&\s*!line_arbiter\.apps\.NeedsCancel\(p\.source\)\)\s*\{\s*"
            r"route_to_apps\(p\.buttons, buttons_eff\);\s*line_arbiter\.apps\.Deliver\(p\.source, p\.buttons\);",
        )
        # The cancel is delivered after the gate branch returned.
        gate = outside.index("duetos::core::LoginFocusUsername();")
        self.assertLess(gate, outside.index("if (cancel_packet && line_arbiter.apps.Held())"))
        # Trailing-motion coalescing stays on the dispatched packet's line.
        self.assertIn("tail.source = current.source;", SRC)

    def test_deferred_callbacks_run_on_their_line(self) -> None:
        for name, probe in (("DialogDrainResolved", "DialogPendingNeedsRemoteLine"),
                            ("DndDrainResolved", "DndPendingNeedsRemoteLine")):
            # Only the binding helper calls the driver drain.
            self.assertEqual(SRC.count(f"duetos::drivers::video::{name}()"), 2, name)
            self.assertRegex(
                SRC,
                rf"if\s*\(duetos::drivers::video::{probe}\(\)\s*&&\s*"
                r"duetos::core::DesktopInputChannel\(\)\s*==\s*duetos::core::AuthChannel::Local\)\s*\{\s*"
                r"duetos::core::DesktopInputLine remote_line\(true\);\s*"
                rf"return remote_line\.ok\(\)\s*&&\s*duetos::drivers::video::{name}\(\);",
            )
        video = ROOT / "kernel" / "drivers" / "video"
        dialog = (video / "dialog.cpp").read_text(encoding="utf-8")
        self.assertIn("if (g_pending.remote && !on_remote_line)\n            return false;", dialog)
        self.assertEqual(dialog.count("NoteInputLine();"), 3)  # key, char, click
        self.assertEqual(dialog.count("g_state.remote = CalledFromRemoteLine();"), 2)  # both Open calls
        self.assertIn("g_pending.remote = g_state.remote;", dialog)
        dnd = (video / "dnd.cpp").read_text(encoding="utf-8")
        self.assertIn("if (g_pending_drop.remote && !on_remote_line)\n            return false;", dnd)

    def test_only_local_input_stamps_idle_clock(self) -> None:
        inp = ROOT / "kernel" / "drivers" / "input"
        for rel, var in (("ps2kbd.cpp", "ev"), ("ps2mouse.cpp", "p")):
            src = (inp / rel).read_text(encoding="utf-8")
            self.assertEqual(src.count("InputActivityStamp();"), 1, rel)
            self.assertRegex(
                src,
                rf"if\s*\({var}\.source\s*==\s*InputSource::Local\)\s*\{{\s*duetos::core::InputActivityStamp\(\);",
                rel,
            )

    def test_secure_attention_refuses_remote(self) -> None:
        start = SRC.index("(ev.code == 'k' || ev.code == 'K'))")
        logout = SRC.index("duetos::core::AuthLogout();", start)
        guard = SRC[start:logout]
        self.assertIn("SecureAttentionChordAllowed(ev.source)", guard)
        self.assertIn("DesktopInputChannel() != duetos::core::AuthChannel::Local", guard)
        self.assertIn("continue;", guard)

    def test_gate_never_mints_remote_session(self) -> None:
        login = (ROOT / "kernel" / "security" / "login.cpp").read_text(encoding="utf-8")
        self.assertNotIn("kChannelRemote", login)
        self.assertNotIn("GateInputChannel", login)
        self.assertNotIn("AuthLoginOn(g_login.username, g_login.password, AuthChannel::Remote", login)
        feed = login[login.index("\nbool LoginFeedKey(u16 code)"):]
        feed = feed[: feed.index("\n}\n")]
        self.assertIn("DesktopInputChannel() == AuthChannel::Remote", feed)
        self.assertLess(feed.index("return true;"), feed.index("FeedKeyImpl(code)"))
        lock = login[login.index("\nvoid LoginLock()"):]
        lock = lock[: lock.index("g_login.locked")]
        self.assertIn("DesktopInputChannel() != AuthChannel::Local", lock)

    def test_gate_refuses_remote_focus_and_switch_user(self) -> None:
        login = (ROOT / "kernel" / "security" / "login.cpp").read_text(encoding="utf-8")
        for sig in ("\nvoid LoginFocusUsername()", "\nvoid LoginFocusPassword()"):
            body = login[login.index(sig) :]
            body = body[: body.index("\n}\n")]
            guard = body.index("if (DesktopInputChannel() != AuthChannel::Local)\n        return;")
            self.assertLess(guard, body.index("g_login.focus ="), sig)
        switch = login[login.index("\nvoid LoginSwitchUser()") :]
        switch = switch[: switch.index("\n}\n")]
        guard = switch.index("if (DesktopInputChannel() != AuthChannel::Local)")
        self.assertLess(guard, switch.index("LoginDesktopLogout("))
        self.assertLess(guard, switch.index("g_login.locked"))
        # The focus setters are the only gate entry the mouse reader has
        # besides LoginFeedKey (which drops Remote itself).
        reader = SRC[SRC.index("\nvoid MouseReaderTask(void*)") :]
        reader = reader[: reader.index("\nvoid WinTimerTickerTask(void*)")]
        calls = set(re.findall(r"duetos::core::(Login\w+)\(", reader))
        self.assertEqual(
            calls,
            {"LoginIsActive", "LoginCurrentMode", "LoginHitTestSignInButton", "LoginFeedKey",
             "LoginHitTestPasswordField", "LoginFocusPassword", "LoginHitTestUsernameField", "LoginFocusUsername"},
        )


if __name__ == "__main__":
    unittest.main()

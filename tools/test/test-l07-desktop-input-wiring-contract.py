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
            r"if\s*\(\s*!\w+\.ok\(\)\s*\)\s*continue;",
            SRC,
        )
        self.assertIsNotNone(m, "MouseReaderTask lost its DesktopInputLine(p.source) + ok() drop")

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


if __name__ == "__main__":
    unittest.main()

#!/usr/bin/env python3
"""Contract between tools/test/duet-term-live-smoke.sh and the code it proves.

The live smoke needs a booted desktop and an emulated keyboard, so it is run
by hand (wiki/tooling/Native-Apps.md). This static check runs everywhere and
pins the two things that would let the live smoke rot unnoticed:

  1. Every serial marker the harness waits for is still printed by the source
     that owns it. A renamed marker would otherwise turn into a timeout that
     reads like a product failure.
  2. The Ctrl+C chord in KbdReaderTask leaves a focused ring-3 window's key
     on the routing path: the ring-3 marker is written after the chord's last
     `continue`, so that path cannot end in one. (The chord once had an empty
     ring-3 branch followed by an unconditional `continue`, which dropped the
     key for every ring-3 window.)
"""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HARNESS = ROOT / "tools/test/duet-term-live-smoke.sh"
DUET_TERM = ROOT / "userland/native-apps/duet-term/duet-term.c"
BOOT_TASKS = ROOT / "kernel/core/boot_tasks.cpp"

RING3_CTRL_C_MARKER = "[ui] ^C -> ring-3 window"


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


class DuetTermLiveSmokeContract(unittest.TestCase):
    def test_harness_waits_for_markers_the_terminal_prints(self) -> None:
        harness = read(HARNESS)
        client = read(DUET_TERM)
        # (what the harness waits for, the format string that prints it)
        pairs = [
            ('wait_for "[duet-term] ready cols=" ', '"[duet-term] ready cols=%d'),
            ('wait_for "[duet-term] first frame " ', '"[duet-term] first frame %d'),
            ('wait_for "[duet-term] shell prompt on screen" ', '"[duet-term] shell prompt on screen'),
            ('wait_for "[duet-term] exit (shell exited)" ', '"[duet-term] exit (%s)\\n"'),
        ]
        for waited, printed in pairs:
            self.assertIn(waited, harness, "the harness no longer waits for: " + waited)
            self.assertIn(printed, client, "duet-term.c no longer prints: " + printed)
        self.assertIn('shut_down(t, "shell exited", 0)', client)

    def test_harness_has_the_ctrl_c_step(self) -> None:
        harness = read(HARNESS)
        self.assertIn('ps2_chord "ctrl-c"', harness)
        self.assertIn('wait_for "' + RING3_CTRL_C_MARKER + '" ', harness)
        # The pending line goes in without Enter, before the chord.
        self.assertLess(harness.index('ps2_type_raw "abc"'), harness.index('ps2_chord "ctrl-c"'))

    def test_ctrl_c_chord_does_not_drop_the_key_for_a_ring3_window(self) -> None:
        source = read(BOOT_TASKS)
        start = source.index("const bool ring3_focused")
        end = source.index("// Ctrl+Shift+V", start)
        chord = source[start:end]
        self.assertIn("if (!ring3_focused)", chord)
        self.assertIn(RING3_CTRL_C_MARKER, chord, "the ring-3 path of the Ctrl+C chord lost its marker")
        self.assertGreater(
            chord.index(RING3_CTRL_C_MARKER),
            chord.rindex("continue;"),
            "a `continue` follows the ring-3 path of the Ctrl+C chord: the key would be dropped",
        )


if __name__ == "__main__":
    unittest.main()

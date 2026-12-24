#!/usr/bin/env python3
"""Every launcher that a person at the desktop can use names the desktop's turn.

What it does: finds each Spawn{Pe,Elf}* call in the shell, the desktop apps and
the menus, and requires a prepare step that puts Process::desktop_turn on the
new program (kernel/proc/desktop_turn.h). A launcher without it starts a
program that no user switch ends (OD-30).
Why a source check: a forgotten argument compiles, and the program then simply
runs on. The behaviour itself is tests/host/test_desktop_turn.cpp.

Usage: python3 tools/test/test-desktop-turn-launch-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
KERNEL = ROOT / "kernel"

# Prepare steps that set the turn. ShellPreparePipeChild runs UserLaunchPrepareChild.
PREPARES = ("&duetos::core::UserLaunchPrepareChild", "&duetos::core::DesktopTurnPrepareChild", "&ShellPreparePipeChild")
# The package tool: the shell waits for it, and ending it half way breaks an installation.
EXEMPT = {("kernel/shell/shell_pkg_tool.cpp", "&PreparePkgTool")}
CALL = re.compile(r"\bSpawn(?:Pe|Elf)[A-Za-z0-9]*\(")


def code_only(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r'"(?:\\.|[^"\\\n])*"', '""', text)
    return re.sub(r"//[^\n]*", "", text)


def calls(text: str) -> list[str]:
    found = []
    for match in CALL.finditer(text):
        depth = 0
        for at in range(match.end() - 1, len(text)):
            depth += {"(": 1, ")": -1}.get(text[at], 0)
            if depth == 0:
                found.append(re.sub(r"\s+", " ", text[match.start() : at + 1]))
                break
    return found


def sources() -> list[Path]:
    files = [KERNEL / "core/menu_dispatch.cpp", KERNEL / "core/boot_tasks.cpp"]
    for folder in ("shell", "apps", "drivers/video"):
        files += sorted((KERNEL / folder).rglob("*.cpp"))
    return files


class DesktopTurnLaunchTests(unittest.TestCase):
    def test_every_launcher_names_the_turn(self) -> None:
        seen = 0
        for path in sources():
            rel = path.relative_to(ROOT).as_posix()
            for call in calls(code_only(path.read_text(encoding="utf-8", errors="replace"))):
                seen += 1
                if any((rel, step) in EXEMPT and step in call for step in ("&PreparePkgTool",)):
                    continue
                self.assertTrue(any(step in call for step in PREPARES), f"{rel}: no desktop turn: {call}")
        self.assertGreaterEqual(seen, 15)  # the check found the launchers

    def test_the_contexts_carry_it(self) -> None:
        desktop = (KERNEL / "apps/desktop_launch.h").read_text(encoding="utf-8")
        shell = (KERNEL / "shell/shell_exec.cpp").read_text(encoding="utf-8")
        for text in (desktop, shell[shell.index("void ShellUserLaunchInit(") :]):
            turn = text.index("const u64 turn =")
            self.assertLess(turn, text.index("SessionUser("))  # read before the account's name
            self.assertIn("launch->desktop_turn = turn;", text)
        pipe = shell[shell.index("bool ShellPreparePipeChild(") :]
        self.assertIn("UserLaunchPrepareChild(child, &ctx->launch)", pipe[: pipe.index("\n}")])

    def test_boot_opens_the_turn_once_before_the_gate(self) -> None:
        boot = (KERNEL / "core/boot_bringup.cpp").read_text(encoding="utf-8")
        self.assertEqual(boot.count("DesktopTurnOpen();"), 1)
        opened = boot.index("DesktopTurnOpen();")
        self.assertLess(boot.index("duetos::core::ShellInit();"), opened)  # /etc/profile ran as turn 0
        self.assertLess(opened, boot.index("duetos::core::LoginStart(mode);"))
        self.assertLess(opened, boot.index("AuthMarkAutologinDesktop();"))
        main = (KERNEL / "core/main.cpp").read_text(encoding="utf-8")
        self.assertEqual(main.count("DesktopTurnWorkerStart();"), 1)


if __name__ == "__main__":
    unittest.main()

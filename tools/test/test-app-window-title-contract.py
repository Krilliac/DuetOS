#!/usr/bin/env python3
"""Contract: an app's window carries the name the launcher lists it under.

WHY
    The Quick Launcher and the start menu list each built-in app by a title
    from kQuickLaunchBuiltInApps, and list every open or minimized window by
    its window title. When the two differ, one program shows up twice under
    two names: with Notes open, typing "note" offered "Notes - App" and right
    under it "Notepad - Minimized", and choosing "Notes" opened a window
    titled "Notepad" (UX review of lane fx-toolbar-launcher, 2026-12-22).

    The window titles are string literals at the WindowRegister calls in
    kernel/core/boot_bringup.cpp, far from the catalog, so nothing but this
    test keeps the two in step.

CHECKS
    - every OpenRoleApp row of kQuickLaunchBuiltInApps names a ThemeRole by
      its index;
    - the window registered for that role (WindowRegister directly followed
      by ThemeRegisterWindow(Role::X, ...)) has exactly the row's title;
    - all eighteen roles are compared (a scan that matches nothing proves
      nothing).
"""

from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
THEME_H = ROOT / "kernel/drivers/video/theme.h"
CATALOG_H = ROOT / "kernel/drivers/video/quick_launcher_index.h"
BRINGUP = ROOT / "kernel/core/boot_bringup.cpp"


def theme_roles() -> dict[int, str]:
    text = THEME_H.read_text(encoding="utf-8")
    body = re.search(r"enum class ThemeRole[^{]*\{(.*?)\};", text, re.S)
    assert body, "enum class ThemeRole not found in theme.h"
    roles = {}
    for name, value in re.findall(r"^\s*(\w+)\s*=\s*(\d+)\s*,", body.group(1), re.M):
        if name != "kCount":
            roles[int(value)] = name
    return roles


def catalog_titles() -> dict[int, str]:
    text = CATALOG_H.read_text(encoding="utf-8")
    table = re.search(r"kQuickLaunchBuiltInApps\[\]\s*=\s*\{(.*?)\n\};", text, re.S)
    assert table, "kQuickLaunchBuiltInApps not found"
    rows = re.findall(
        r'\{\s*"([^"]+)"\s*,\s*"[^"]*"\s*,\s*"[^"]*"\s*,\s*QuickLaunchCommand::OpenRoleApp\s*,\s*(\d+)U\s*,',
        table.group(1),
    )
    return {int(target): title for title, target in rows}


def window_titles() -> dict[str, str]:
    text = BRINGUP.read_text(encoding="utf-8")
    pairs = re.findall(
        r'WindowRegister\(\s*\w+\s*,\s*"([^"]+)"\s*\)\s*;\s*'
        r"(?:duetos::drivers::video::)?ThemeRegisterWindow\(\s*Role::(\w+)\s*,",
        text,
    )
    return {role: title for title, role in pairs}


class AppWindowTitleContract(unittest.TestCase):
    def test_window_title_is_the_catalog_title(self) -> None:
        roles = theme_roles()
        catalog = catalog_titles()
        windows = window_titles()
        self.assertEqual(len(roles), 18, roles)

        compared = 0
        for index, role in sorted(roles.items()):
            self.assertIn(index, catalog, f"no launcher row opens role {role}")
            self.assertIn(role, windows, f"no window is registered for role {role}")
            self.assertEqual(
                windows[role],
                catalog[index],
                f"role {role}: the window is titled {windows[role]!r}, "
                f"the launcher lists the app as {catalog[index]!r}",
            )
            compared += 1
        self.assertEqual(compared, 18)


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)

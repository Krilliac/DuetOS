#!/usr/bin/env python3
"""Contract: every desktop app that keeps file content is scrubbed on a user switch.

An app under kernel/apps/ that reads files itself (FAT32, ramfs, tmpfs) or is
handed file bytes (a Load / Show function taking bytes) must have a row in
kDesktopScrubHooks (kernel/security/login.cpp) and in the names
LoginDesktopScrubSelfTest pins, or be listed in NO_CONTENT below with the
reason why nothing of a file stays in it.

Usage: python3 tools/test/test-app-scrub-hook-contract.py
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
APPS = ROOT / "kernel" / "apps"
LOGIN = ROOT / "kernel" / "security" / "login.cpp"

READS_FILES = re.compile(
    r"\b(Fat32ReadFile|Fat32ReadAt|Fat32ReadFileStream|RamfsCopyFileBytes|TmpFsReadCopy|TmpFsRead|DuetFsRead\w*)\s*\("
)
TAKES_BYTES = re.compile(r"^bool \w+Load(?:File|Bytes)\s*\(", re.M)

# Files that belong to an app with a differently named row.
PART_OF = {"notes_persist": "notes", "files_job": "files"}

# App source (stem) -> why it needs no row.
NO_CONTENT = {
    "screenshot": "writes pictures; what it reads back is only checked",
    "trash": "helpers of Files; copies through buffers it frees before returning",
    "user_scope": "path and backup helpers; copies through buffers it frees before returning",
}


def strip_comments(src: str) -> str:
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", src, flags=re.S)


def app_of(path: Path) -> str:
    return PART_OF.get(path.stem, path.stem)


def content_apps(sources: dict[str, str]) -> set[str]:
    """App name -> keeps file content, from {app: source without comments}."""
    return {app for app, src in sources.items() if READS_FILES.search(src) or TAKES_BYTES.search(src)}


def scrub_rows(login: str) -> set[str]:
    table = re.search(r"kDesktopScrubHooks\[\] = \{(.*?)\n\};", login, re.S)
    return set(re.findall(r'\{"([\w-]+)",\s*&', table.group(1))) if table else set()


def missing_rows(sources: dict[str, str], login: str) -> set[str]:
    return content_apps(sources) - scrub_rows(login) - NO_CONTENT.keys()


class AppScrubHookContract(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.sources: dict[str, str] = {}
        for path in sorted(APPS.glob("*.cpp")):
            app = app_of(path)
            cls.sources[app] = cls.sources.get(app, "") + strip_comments(path.read_text(encoding="utf-8"))
        cls.login = strip_comments(LOGIN.read_text(encoding="utf-8"))

    def test_the_scan_sees_the_known_apps(self) -> None:
        # A scan that finds nothing would pass everything below.
        self.assertLessEqual({"notes", "files", "hexview", "imageview", "browser"}, content_apps(self.sources))

    def test_every_content_app_has_a_row(self) -> None:
        self.assertEqual(missing_rows(self.sources, self.login), set())

    def test_the_boot_self_test_pins_the_same_rows(self) -> None:
        required = re.search(r"kRequired\[\] = \{(.*?)\};", self.login, re.S)
        self.assertIsNotNone(required)
        self.assertEqual(set(re.findall(r'"([\w-]+)"', required.group(1))), scrub_rows(self.login))

    def test_a_missing_row_is_reported(self) -> None:
        for app in ("hexview", "imageview", "files"):
            cut = re.sub(r'\{"' + app + r'",\s*&[\w:]+\},', "", self.login)
            self.assertNotEqual(cut, self.login)
            self.assertEqual(missing_rows(self.sources, cut), {app})
        new_app = {**self.sources, "newviewer": "void F() { fat::Fat32ReadFile(v, &e, buf, n); }"}
        self.assertEqual(missing_rows(new_app, self.login), {"newviewer"})

    def test_exemptions_are_not_stale(self) -> None:
        self.assertLessEqual(NO_CONTENT.keys(), content_apps(self.sources))


if __name__ == "__main__":
    unittest.main()

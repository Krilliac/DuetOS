#!/usr/bin/env python3
"""A boot with no smoke profile must still print one [boot-report].

The smoke profiles emit the report right before their completion sentinel.
On the plain path nothing did, so a normal boot had no per-phase timing and
no desktop-ready time. The report must be emitted exactly once: the strict
boot verdict rejects a second one, so the plain-path call is guarded on the
profile being None.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def code(path: str) -> str:
    """Source with comments removed and whitespace collapsed."""
    text = (ROOT / path).read_text(encoding="utf-8")
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    return re.sub(r"\s+", " ", text)


class BootReportOnNormalBoot(unittest.TestCase):
    def test_plain_boot_emits_the_report_once(self):
        main = code("kernel/core/main.cpp")
        guarded = re.search(
            r"SmokeProfileSleepAndExit\(\);.*?"
            r"if \((?:duetos::test::)?SmokeProfileGet\(\) == (?:duetos::test::)?SmokeProfile::None\) "
            r"\{ (?:duetos::)?diag::BootReportEmit\(\); \}",
            main,
        )
        self.assertIsNotNone(guarded, "no guarded BootReportEmit() after SmokeProfileSleepAndExit()")
        self.assertEqual(main.count("BootReportEmit();"), 1)

    def test_first_desktop_compose_is_marked_and_reported(self):
        self.assertIn("BootMarkFirstCompose();", code("kernel/core/boot_bringup.cpp"))
        self.assertIn('"[boot-report] first_compose_ms="', code("kernel/diag/boot_observe.cpp"))


if __name__ == "__main__":
    unittest.main()

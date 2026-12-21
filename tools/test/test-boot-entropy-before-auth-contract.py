#!/usr/bin/env python3
"""The first-boot password is drawn after the jitter entropy source has run.

On a CPU without RDRAND/RDSEED nothing has seeded the pool when AuthInit
draws the one-time admin password, so it came from a TSC-only seed. The
health-tested TSC-jitter collector (a no-op once the pool is seeded) has to
run first. The later call, ahead of the deferred secret seals, stays: it is
harmless and covers a boot path that never reaches the desktop bring-up.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]


def function_body(path: str, signature: str) -> str:
    """Comment-free text of one top-level function."""
    text = (ROOT / path).read_text(encoding="utf-8")
    text = re.sub(r"//[^\n]*", "", text)
    start = text.index("\n" + signature)
    end = text.index("\n}\n", start)
    return text[start:end]


class EntropyBeforeAuth(unittest.TestCase):
    def test_jitter_is_collected_before_the_accounts_are_seeded(self):
        body = function_body("kernel/core/boot_bringup.cpp", "void BootBringupDesktop(")
        self.assertIn("AuthInit();", body)
        self.assertIn("RandomCollectJitter();", body, "no jitter collection in the phase that runs AuthInit")
        self.assertLess(body.index("RandomCollectJitter();"), body.index("AuthInit();"))

    def test_the_pre_seal_collection_stays(self):
        body = function_body("kernel/core/boot_bringup.cpp", "void BootBringupDevices(")
        self.assertIn("RandomCollectJitter();", body)


if __name__ == "__main__":
    unittest.main()

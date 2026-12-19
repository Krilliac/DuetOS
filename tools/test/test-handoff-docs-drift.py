#!/usr/bin/env python3
"""Contract: superseded handoff / spec documents carry their status and stay archived.

Pins the 2026-12 doc-drift fixes:
  * no session handoff or session-prompt file lives at the repo root;
  * archived handoffs open with a '> **Status' banner inside their first 5 lines;
  * the duet-pkg spec is archived under docs/archive/ with a status header
    (owner decision 18), is a historical doc rather than an opening prompt,
    and nothing tracked points at its old docs/ path;
  * every relative markdown link to an archived doc resolves;
  * the boot-regression handoff announces RESOLVED at the top and no longer has
    an 'Open failure 1' heading;
  * the Firewall page describes g_firewall_lock rather than claiming the firewall
    has no lock;
  * nothing tracked still points at the old root paths;
  * the ctest-boot-smoke.sh usage error is documented as what it is (exit 1,
    a FAIL), not as an exit-2 SKIP that scrolls past like a pass.

Usage: python3 tools/test/test-handoff-docs-drift.py
"""

import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ARCHIVED_HANDOFF = REPO / "docs" / "handoff-host-app-compat-2026-07-28.md"
BOOT_HANDOFF = REPO / "docs" / "handoff-boot-regression-2026-08-03.md"
PKG_SPEC = REPO / "docs" / "archive" / "duet-pkg-spec.md"
PKG_SPEC_REL = "docs/archive/duet-pkg-spec.md"
OLD_PKG_SPEC_REL = "docs/duet-pkg-spec.md"
BOOT_SMOKE = REPO / "tools" / "test" / "ctest-boot-smoke.sh"
FIREWALL = REPO / "wiki" / "networking" / "Firewall-Roadmap.md"
OLD_ROOT_FILES = ("HANDOFF.md", "DUETOS_PKG_IMPLEMENTATION.md")


def head(path, n=5):
    return path.read_text(encoding="utf-8").split("\n")[:n]


class HandoffDocsDrift(unittest.TestCase):
    def test_no_loose_handoff_at_repo_root(self):
        for name in OLD_ROOT_FILES:
            self.assertFalse((REPO / name).exists(),
                             f"{name} must not live at the repo root; archive it under docs/ with a status banner")

    def test_archived_handoff_has_status_banner(self):
        self.assertTrue(ARCHIVED_HANDOFF.is_file())
        banner = [ln for ln in head(ARCHIVED_HANDOFF) if ln.startswith("> **Status")]
        self.assertTrue(banner, "archived handoff needs a '> **Status' banner in its first 5 lines")
        self.assertIn("SUPERSEDED", "\n".join(head(ARCHIVED_HANDOFF, 8)))

    def test_boot_regression_handoff_announces_resolved(self):
        text = BOOT_HANDOFF.read_text(encoding="utf-8")
        top = "\n".join(head(BOOT_HANDOFF))
        self.assertIn("> **Status", top)
        self.assertIn("RESOLVED", top)
        self.assertIsNone(re.search(r"^## Open failure 1", text, re.M),
                          "the AP overflow is fixed; do not head a section 'Open failure 1'")
        self.assertIsNone(re.search(r"^## Where CI stands$", text, re.M))

    def test_pkg_spec_is_archived_with_status_header(self):
        self.assertTrue(PKG_SPEC.is_file(), f"{PKG_SPEC_REL} must exist (owner decision 18)")
        self.assertFalse((REPO / OLD_PKG_SPEC_REL).exists(),
                         f"{OLD_PKG_SPEC_REL} must move to {PKG_SPEC_REL}")
        banner = [ln for ln in head(PKG_SPEC) if ln.startswith("> **Status")]
        self.assertTrue(banner, "archived pkg spec needs a '> **Status' header in its first 5 lines")
        self.assertIn("ARCHIVED", banner[0])

    def test_no_tracked_reference_to_old_pkg_spec_path(self):
        out = subprocess.run(
            ["git", "grep", "-nF", OLD_PKG_SPEC_REL, "--", ".",
             ":!tools/test/test-handoff-docs-drift.py"],
            cwd=REPO, capture_output=True, text=True, errors="replace")
        self.assertIn(out.returncode, (0, 1), out.stderr)
        self.assertEqual(out.stdout.strip(), "",
                         f"references to {OLD_PKG_SPEC_REL}; point them at {PKG_SPEC_REL}")

    def test_links_to_archived_docs_resolve(self):
        archived = {PKG_SPEC.name, ARCHIVED_HANDOFF.name, BOOT_HANDOFF.name}
        link = re.compile(r"\]\(([^)#\s]+)(?:#[^)]*)?\)")
        broken = []
        for md in sorted((REPO / "wiki").rglob("*.md")) + sorted((REPO / "docs").rglob("*.md")):
            text = md.read_text(encoding="utf-8", errors="replace")
            for m in link.finditer(text):
                target = m.group(1)
                if "://" in target or Path(target).name not in archived:
                    continue
                if not (md.parent / target).resolve().is_file():
                    broken.append(f"{md.relative_to(REPO).as_posix()}: {target}")
        self.assertEqual(broken, [], "broken links to archived docs:\n" + "\n".join(broken))

    def test_pkg_spec_is_historical_not_a_prompt(self):
        text = PKG_SPEC.read_text(encoding="utf-8")
        self.assertIn("historical", "\n".join(head(PKG_SPEC, 3)).lower())
        self.assertNotIn("Paste this verbatim", text)
        self.assertNotIn("Opening Prompt", text)
        self.assertNotIn("authoritative implementation spec", text)
        self.assertIsNone(re.search(r"^Implement strictly in order", text, re.M))

    def test_firewall_page_describes_the_lock(self):
        text = re.sub(r"\s+", " ", FIREWALL.read_text(encoding="utf-8"))
        self.assertIn("g_firewall_lock", text)
        self.assertNotIn("rarity of concurrent", text)
        self.assertNotIn("prerequisite for a userland", text)

    def test_no_tracked_reference_to_old_root_paths(self):
        out = subprocess.run(
            ["git", "grep", "-nE", r"(^|[^A-Za-z0-9_/-])(HANDOFF\.md|DUETOS_PKG_IMPLEMENTATION)", "--",
             ".", ":!PARALLEL_WORK.md", ":!docs/aurora-theme", ":!tools/test/test-handoff-docs-drift.py"],
            cwd=REPO, capture_output=True, text=True, errors="replace")
        self.assertIn(out.returncode, (0, 1), out.stderr)
        # backlog-2026-12-19.md is a dated snapshot of main at f2cd14315: its
        # rows quote the root paths as they were then (the archive moves are
        # its own root-handoff-stale / pkg-impl-doc-stale items).
        allowed = ("docs/handoff-host-app-compat-2026-07-28.md", PKG_SPEC_REL,
                   "wiki/tooling/Duet-Pkg.md", ".claude/skills/",
                   "docs/handoff/backlog-2026-12-19.md")
        stale = [ln for ln in out.stdout.split("\n") if ln and not ln.startswith(allowed)]
        self.assertEqual(stale, [], "stale references to the old root paths: " + "\n".join(stale))

    def test_boot_smoke_usage_error_is_a_failure(self):
        out = subprocess.run(["bash", str(BOOT_SMOKE)], cwd=REPO, capture_output=True,
                             text=True, errors="replace",
                             env={**os.environ, "DUETOS_BOOT_SMOKE_REQUIRED": "0"})
        self.assertEqual(out.returncode, 1, "ctest-boot-smoke.sh with no argument must exit 1 (FAIL)")
        self.assertIn("usage:", out.stderr)

    def test_no_doc_claims_boot_smoke_usage_exits_2(self):
        # The usage error exits 1. Docs that call it an exit-2 skip which
        # "scrolls past like a pass" are stale (the archived 2026-07-28
        # handoff keeps its historical wording plus a correction note).
        out = subprocess.run(
            ["git", "grep", "-niE",
             r"scrolls past (like|looking like) a pass|usage error also exits 2|"
             r"argument exits 2|usage line and exits 2|exits 2 on a usage line",
             "--", ".", ":!tools/test/test-handoff-docs-drift.py",
             ":!docs/handoff-host-app-compat-2026-07-28.md"],
            cwd=REPO, capture_output=True, text=True, errors="replace")
        self.assertIn(out.returncode, (0, 1), out.stderr)
        self.assertEqual(out.stdout.strip(), "",
                         "stale exit-2 usage claims for ctest-boot-smoke.sh:\n" + out.stdout)


if __name__ == "__main__":
    unittest.main()

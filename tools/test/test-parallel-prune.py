#!/usr/bin/env python3
"""Contract: claims_guard.py prune-done retires old [DONE] coordinator entries safely.

Only consistently-DONE blocks whose Status is a well-formed `COMPLETED @ <UTC>`
older than the cutoff are removed. ACTIVE, malformed, non-claim `### ` and
recent blocks, plus the header, survive byte-identical, and the normal claim lifecycle still works
on a coordinator pruned down to its header.

Usage: python3 tools/test/test-parallel-prune.py
"""
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
GUARD = REPO / "tools" / "parallel" / "claims_guard.py"
HEAD = ("# Parallel Work Coordinator\n\nAuto-managed by tools/parallel/claim.sh and release.sh "
        "\u2014 do not edit by hand.\n\n## Active Sessions\n\n")
NOW = "2027-01-01T00:00:00Z"


def entry(state, name, status):
    return (f"### [{state}] {name}\n- **Session**: `s-{name}`\n- **Branch**: `claude/{name}`\n"
            f"- **Files**: `scope/{name}/*`\n- **Description**: d\n"
            f"- **Claimed**: 2020-01-01T00:00:00Z\n- **Status**: {status}\n\n")


FIXTURE = (HEAD
           + entry("DONE", "old-a", "COMPLETED @ 2020-01-02T00:00:00Z")
           + entry("ACTIVE", "live", "IN PROGRESS")
           + entry("DONE", "old-b", "COMPLETED @ 2020-02-02T00:00:00Z")
           + entry("DONE", "recent", "COMPLETED @ 2026-12-30T00:00:00Z")
           + entry("DONE", "weird", "COMPLETED @ not-a-date"))


def guard(*args):
    return subprocess.run([sys.executable, str(GUARD), *args], capture_output=True, text=True)


class PruneDoneTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.file = self.dir / "PARALLEL_WORK.md"
        self.write(FIXTURE)

    def tearDown(self):
        shutil.rmtree(self.dir)

    def write(self, text):
        self.file.write_text(text, encoding="utf-8", newline="")

    def read(self):
        return self.file.read_text(encoding="utf-8")

    def prune(self, days="30"):
        return guard("prune-done", "--file", str(self.file), "--older-than-days", days, "--now", NOW)

    def test_prunes_only_old_consistent_done(self):
        before = guard("status", "--file", str(self.file))
        r = self.prune()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "2")
        text = self.read()
        # Kept blocks and the header survive byte-identical, in order.
        self.assertEqual(text, HEAD
                         + entry("ACTIVE", "live", "IN PROGRESS")
                         + entry("DONE", "recent", "COMPLETED @ 2026-12-30T00:00:00Z")
                         + entry("DONE", "weird", "COMPLETED @ not-a-date"))
        after = guard("status", "--file", str(self.file))
        self.assertEqual(before.returncode, after.returncode)
        self.assertIn("live", after.stdout + after.stderr)

    def test_idempotent(self):
        self.assertEqual(self.prune().returncode, 0)
        snapshot = self.file.read_bytes()
        r = self.prune()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "0")
        self.assertEqual(self.file.read_bytes(), snapshot)

    def test_unrelated_active_overlap_does_not_block_prune(self):
        live2 = entry("ACTIVE", "live2", "IN PROGRESS").replace("scope/live2/*", "scope/live/x")
        self.write(FIXTURE + live2)
        before = guard("status", "--file", str(self.file))
        r = self.prune()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "2")
        text = self.read()
        self.assertIn("### [ACTIVE] live\n", text)
        self.assertIn("### [ACTIVE] live2\n", text)
        self.assertNotIn("old-a", text)
        after = guard("status", "--file", str(self.file))
        self.assertEqual(before.returncode, after.returncode)

    def test_malformed_block_after_old_done_survives_byte_identical(self):
        # A hand-edited `### ` block is a separate block (the parse_document
        # model), never the tail of the DONE block above it.
        malformed = ("### [WIP] hand-edited\n- **Session**: `s-wip`\n"
                     "- **Files**: `scope/wip/*`\n- **Status**: IN PROGRESS\n\n")
        live = entry("ACTIVE", "live", "IN PROGRESS")
        self.write(HEAD + entry("DONE", "old", "COMPLETED @ 2020-01-02T00:00:00Z") + malformed + live)
        r = self.prune()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "1")
        self.assertEqual(self.read(), HEAD + malformed + live)

    def test_non_claim_heading_after_old_done_survives(self):
        notes = "### Notes\nhand-written text\n\n"
        self.write(HEAD + entry("DONE", "old", "COMPLETED @ 2020-01-02T00:00:00Z") + notes)
        r = self.prune()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "1")
        self.assertEqual(self.read(), HEAD + notes)

    def test_refuses_when_a_hidden_claim_would_vanish(self):
        # parse_document splits on a lone CR; the byte-preserving prune split
        # does not, so the `hidden` claim sits inside the old block's Session
        # line and the old Status below it belongs to `hidden` for the parser.
        # The guard must refuse rather than drop `hidden` with the old block.
        hidden = ("### [DONE] old\n- **Session**: `s-old`\r### [DONE] hidden\n"
                  "- **Status**: COMPLETED @ 2020-01-02T00:00:00Z\n\n")
        self.write(HEAD + hidden)
        r = self.prune()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing", r.stderr)
        self.assertEqual(self.file.read_bytes(), (HEAD + hidden).encode("utf-8"))

    def test_refuses_when_a_hidden_malformed_header_would_vanish(self):
        # Same lone-CR shape, but the hidden header is malformed, so it is an
        # issue rather than a claim; losing it must also be refused.
        hidden = ("### [DONE] old\n- **Session**: `s-old`\u2028### [WIP] hand-edited\n"
                  "- **Status**: COMPLETED @ 2020-01-02T00:00:00Z\n\n")
        self.write(HEAD + hidden)
        r = self.prune()
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("refusing", r.stderr)
        self.assertEqual(self.file.read_bytes(), (HEAD + hidden).encode("utf-8"))

    def test_negative_days_rejected_and_file_untouched(self):
        r = self.prune("-1")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("--older-than-days must be >= 0", r.stderr)
        self.assertEqual(self.read(), FIXTURE)

    def test_claim_round_trip_after_prune_to_empty(self):
        self.write(HEAD + entry("DONE", "old-a", "COMPLETED @ 2020-01-02T00:00:00Z"))
        f = str(self.file)
        r = self.prune()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.strip(), "1")
        self.assertTrue(self.read().startswith(HEAD))
        self.assertEqual(guard("status", "--file", f).returncode, 0)
        chk = guard("check-claim", "--file", f, "--subsystem", "fresh", "--scopes", "scope/fresh/*")
        self.assertEqual(chk.returncode, 0, chk.stderr)
        app = guard("append-claim", "--file", f, "--subsystem", "fresh", "--scopes", chk.stdout.strip(),
                    "--session", "s", "--branch", "claude/fresh", "--description", "d", "--timestamp", NOW)
        self.assertEqual(app.returncode, 0, app.stderr)
        self.assertEqual(guard("status", "--file", f).returncode, 0)
        comp = guard("complete-claim", "--file", f, "--subsystem", "fresh", "--timestamp", NOW,
                     "--branch", "claude/fresh")
        self.assertEqual(comp.returncode, 0, comp.stderr)
        self.assertIn("### [DONE] fresh", self.read())


if __name__ == "__main__":
    unittest.main()

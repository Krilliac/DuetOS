#!/usr/bin/env python3
"""run-contract-tests.py gives the same verdicts with one job and with several.

Runs a copy of the runner on a folder of fake tests: verdicts and exit status for
--jobs 1 and --jobs 4, the second chance alone for a test that fails next to
others and none for a test that ran alone, and that several jobs really run at
the same time.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

RUNNER = Path(__file__).resolve().parent / "run-contract-tests.py"

# Fails while another copy of itself or test-crowd-b runs: only a run alone passes.
CROWD = '''import pathlib, sys, time
here = pathlib.Path(__file__).resolve().parent
mark = here / (pathlib.Path(__file__).stem + ".running")
mark.touch()
try:
    deadline = time.monotonic() + SECONDS
    while time.monotonic() < deadline:
        if len(list(here.glob("*.running"))) > 1:
            time.sleep(0.5)
            print("not alone")
            sys.exit(EXIT)
        time.sleep(0.02)
finally:
    mark.unlink()
'''

# Fails on its first run only, whether or not anything runs next to it.
FIRST_RUN = '''import pathlib, sys
mark = pathlib.Path(__file__).resolve().parent / "ran-before"
if not mark.exists():
    mark.touch()
    sys.exit(3)
'''


class RunnerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(tempfile.mkdtemp(prefix="runner-"))
        self.addCleanup(shutil.rmtree, self.root)
        self.dir = self.root / "tools" / "test"
        self.dir.mkdir(parents=True)
        shutil.copy(RUNNER, self.dir)

    def fake(self, name: str, body: str) -> None:
        (self.dir / f"test-{name}.py").write_text(body, encoding="utf-8")

    def run_all(self, *options: str) -> tuple[int, str, dict[str, dict]]:
        jsonl = self.root / "out.jsonl"
        done = subprocess.run([sys.executable, str(self.dir / RUNNER.name), "--jsonl", str(jsonl), *options],
                              capture_output=True, text=True, timeout=120)
        self.assertNotIn("Traceback (most recent call last)", done.stderr)
        self.assertTrue(jsonl.exists(), done.stderr)
        rows = [json.loads(line) for line in jsonl.read_text(encoding="utf-8").splitlines()]
        return done.returncode, done.stdout, {row["test"]: row for row in rows}

    def test_same_verdicts_and_exit_status_with_one_and_with_four_jobs(self) -> None:
        for n in range(6):
            self.fake(f"good-{n}", "print('fine')\n")
        self.fake("bad", "import sys\nprint('the reason')\nsys.exit(3)\n")
        self.fake("hangs", "import time\ntime.sleep(60)\n")
        seen = []
        for jobs in ("1", "4"):
            code, out, rows = self.run_all("--jobs", jobs, "--timeout", "3")
            self.assertEqual(code, 1)
            self.assertRegex(out, r"(?m)^TOTAL=8 PASS=6 FAIL=1 TIMEOUT=1 ")
            self.assertIn("### FAIL rc=3 test-bad.py", out)
            self.assertIn("the reason", out)
            self.assertNotIn("NOTE", out)
            seen.append({name: (row["status"], row["returncode"], row["tail"]) for name, row in rows.items()})
            self.assertEqual(list(rows), sorted(rows))
        self.assertEqual(seen[0], seen[1])
        code, out, _ = self.run_all("--jobs", "4", "--pattern", "good")
        self.assertEqual(code, 0)
        self.assertRegex(out, r"(?m)^TOTAL=6 PASS=6 FAIL=0 TIMEOUT=0 ")

    def test_a_test_that_fails_only_next_to_others_is_named(self) -> None:
        self.fake("crowd-a", CROWD.replace("SECONDS", "3").replace("EXIT", "1"))
        self.fake("crowd-b", CROWD.replace("SECONDS", "3").replace("EXIT", "0"))
        code, out, rows = self.run_all("--jobs", "2")
        self.assertEqual(code, 0, out)
        self.assertRegex(out, r"(?m)^NOTE: test-crowd-a\.py failed next to other tests and passed alone")
        self.assertIn("not alone", out)
        self.assertEqual(rows["test-crowd-a.py"]["status"], "PASS")

    def test_one_selected_test_gets_no_second_chance(self) -> None:
        self.fake("good", "print('fine')\n")
        for options in ([], ["--jobs", "4"], ["--jobs", "1"]):
            with self.subTest(options=options):
                (self.dir / "ran-before").unlink(missing_ok=True)
                self.fake("first-run", FIRST_RUN)
                code, out, rows = self.run_all("--pattern", "first-run", *options)
                self.assertEqual(code, 1, out)
                self.assertRegex(out, r"(?m)^TOTAL=1 PASS=0 FAIL=1 TIMEOUT=0 ")
                self.assertNotIn("NOTE", out)
                self.assertEqual(rows["test-first-run.py"]["returncode"], 3)

    def test_several_jobs_take_less_time_than_the_sum(self) -> None:
        for n in range(4):
            self.fake(f"slow-{n}", "import time\ntime.sleep(1.5)\n")
        _, out, _ = self.run_all("--jobs", "4")
        times = re.search(r"WALL=([\d.]+)s SUM=([\d.]+)s", out)
        self.assertIsNotNone(times, out)
        self.assertGreaterEqual(float(times[2]), 6.0)
        self.assertLess(float(times[1]), float(times[2]) * 0.8)

    def test_only_whole_test_skip_output_is_a_skip(self) -> None:
        self.fake("skipped", "print('SKIP: needs a POSIX bash')\n")
        self.fake("embedded", "print('fixture says SKIP: optional case')\n")
        self.fake("partial", "print('SKIP: optional case')\nprint('remaining checks PASS')\n")
        self.fake("failed", "import sys\nprint('SKIP: unavailable')\nsys.exit(2)\n")
        for jobs in ("1", "4"):
            with self.subTest(jobs=jobs):
                code, out, rows = self.run_all("--jobs", jobs)
                self.assertEqual(code, 1, out)
                self.assertEqual(rows["test-skipped.py"]["status"], "SKIP")
                self.assertEqual(rows["test-skipped.py"]["returncode"], 0)
                self.assertEqual(rows["test-skipped.py"]["tail"], "SKIP: needs a POSIX bash")
                self.assertEqual(rows["test-embedded.py"]["status"], "PASS")
                self.assertEqual(rows["test-partial.py"]["status"], "PASS")
                self.assertEqual(rows["test-failed.py"]["status"], "FAIL")
                self.assertRegex(out, r"(?m)^TOTAL=4 PASS=2 FAIL=1 TIMEOUT=0 SKIP=1 ")
                self.assertIn("### SKIP rc=0 test-skipped.py", out)
                self.assertIn("needs a POSIX bash", out)

    def test_all_skipped_selection_succeeds_with_zero_passes(self) -> None:
        self.fake("skip-a", "print('SKIP: unavailable tool')\n")
        self.fake("skip-b", "print('SKIP: unavailable host')\n")
        for jobs in ("1", "4"):
            with self.subTest(jobs=jobs):
                code, out, rows = self.run_all("--jobs", jobs)
                self.assertEqual(code, 0, out)
                self.assertRegex(out, r"(?m)^TOTAL=2 PASS=0 FAIL=0 TIMEOUT=0 SKIP=2 ")
                self.assertEqual({row["status"] for row in rows.values()}, {"SKIP"})

    def test_skip_detection_preserves_output_stream_boundaries(self) -> None:
        self.fake("stdout-skip", "import sys\nsys.stdout.write('SKIP: unavailable environment')\n"
                  "sys.stderr.write('ordinary diagnostic')\n")
        self.fake("stderr-skip", "import sys\nsys.stdout.write('ordinary diagnostic')\n"
                  "sys.stderr.write('SKIP: unavailable environment')\n")
        self.fake("both-skip", "import sys\nsys.stdout.write('SKIP: unavailable environment')\n"
                  "sys.stderr.write('SKIP: unavailable tool')\n")
        for jobs in ("1", "4"):
            with self.subTest(jobs=jobs):
                code, out, rows = self.run_all("--jobs", jobs)
                self.assertEqual(code, 0, out)
                self.assertEqual(rows["test-stdout-skip.py"]["status"], "PASS")
                self.assertEqual(rows["test-stderr-skip.py"]["status"], "PASS")
                self.assertEqual(rows["test-both-skip.py"]["status"], "SKIP")
                self.assertEqual(rows["test-both-skip.py"]["tail"],
                                 "SKIP: unavailable environment\nSKIP: unavailable tool")
                self.assertRegex(out, r"(?m)^TOTAL=3 PASS=2 FAIL=0 TIMEOUT=0 SKIP=1 ")

    def test_a_skipped_test_is_not_retried(self) -> None:
        self.fake("good", "print('PASS')\n")
        self.fake("skipped", "import pathlib\np = pathlib.Path(__file__).with_suffix('.count')\n"
                  "p.write_text(p.read_text() + 'x' if p.exists() else 'x')\n"
                  "print('SKIP: unavailable environment')\n")
        code, out, rows = self.run_all("--jobs", "4")
        self.assertEqual(code, 0, out)
        self.assertEqual(rows["test-skipped.py"]["status"], "SKIP")
        self.assertEqual((self.dir / "test-skipped.count").read_text(), "x")

    def test_a_skipped_retry_preserves_the_initial_failure(self) -> None:
        for initial_status in ("FAIL", "TIMEOUT"):
            with self.subTest(initial_status=initial_status):
                marker = self.dir / "retry-marker"
                marker.unlink(missing_ok=True)
                self.fake("good", "print('PASS')\n")
                first = "print('initial failure')\nsys.exit(7)" if initial_status == "FAIL" else "time.sleep(60)"
                self.fake("retry", "import pathlib, sys, time\n"
                          "mark = pathlib.Path(__file__).parent / 'retry-marker'\n"
                          "if mark.exists():\n    print('SKIP: retry environment unavailable')\n    sys.exit(0)\n"
                          "mark.touch()\n" + first + "\n")
                code, out, rows = self.run_all("--jobs", "4", "--timeout", "1")
                self.assertEqual(code, 1, out)
                self.assertEqual(rows["test-retry.py"]["status"], initial_status)
                self.assertIn("retry environment unavailable", out)
                self.assertEqual(rows["test-retry.py"]["returncode"], 7 if initial_status == "FAIL" else None)


if __name__ == "__main__":
    sys.exit(unittest.main())

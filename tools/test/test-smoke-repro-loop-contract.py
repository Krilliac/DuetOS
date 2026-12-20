#!/usr/bin/env python3
"""Contract: tools/test/smoke-repro-loop.sh exit codes and kept-log behaviour.

Copies the script into a temp tree with a stub tools/test/profile-boot-smoke.sh
(rc from $STUB_RC, writes build/<preset>/smoke-<profile>.log) and checks:
  rc 2 (SKIP)                -> exit 3, no kept log, under both --until modes
  rc 1 --until fail          -> exit 0, <profile>-fail.log kept
  rc 1 --until pass          -> exit 1, no kept log
  rc 0 --until pass          -> exit 0, <profile>-pass.log kept
  rc 0 --until fail          -> exit 1, no kept log
  a stale kept log from an earlier run is removed when the wanted outcome is not seen

Run: python3 tools/test/test-smoke-repro-loop-contract.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools' / 'test' / 'smoke-repro-loop.sh'

STUB = """#!/usr/bin/env bash
mkdir -p "$2"
echo "serial output for $1" > "$2/smoke-$1.log"
echo "stub stdout"
exit "${STUB_RC:-0}"
"""

# (stub rc, --until, expected exit, kept log expected)
MATRIX = [
    (2, 'fail', 3, False),
    (2, 'pass', 3, False),
    (1, 'fail', 0, True),
    (1, 'pass', 1, False),
    (0, 'pass', 0, True),
    (0, 'fail', 1, False),
]


def main():
    bash = shutil.which('bash')
    if not bash:
        print('SKIP: bash not found')
        return 0
    errs = []
    for rc, until, want_exit, want_kept in MATRIX:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / 'tools' / 'test').mkdir(parents=True)
            shutil.copy(SCRIPT, tmp / 'tools' / 'test' / 'smoke-repro-loop.sh')
            (tmp / 'tools' / 'test' / 'smoke-repro-loop.sh').chmod(0o755)
            stub = tmp / 'tools' / 'test' / 'profile-boot-smoke.sh'
            stub.write_bytes(STUB.encode())
            stub.chmod(0o755)
            logs = tmp / 'logs'
            logs.mkdir()
            kept = logs / f'bringup-{until}.log'
            kept.write_text('stale from an earlier run\n')
            env = dict(os.environ, STUB_RC=str(rc), DUETOS_LOG_DIR=str(logs))
            p = subprocess.run(
                [bash, str(tmp / 'tools' / 'test' / 'smoke-repro-loop.sh'), '--until', until, 'bringup', '2'],
                env=env, capture_output=True, text=True, timeout=60)
            label = f'stub rc {rc} --until {until}'
            if p.returncode != want_exit:
                errs.append(f'{label}: exit {p.returncode}, want {want_exit}')
            exists = kept.exists()
            if exists != want_kept:
                errs.append(f'{label}: kept log exists={exists}, want {want_kept}')
            elif exists and 'serial output' not in kept.read_text():
                errs.append(f'{label}: kept log is the stale file, not this run')
    for e in errs:
        print('FAIL:', e)
    print('PASS' if not errs else f'{len(errs)} violation(s)')
    return 1 if errs else 0


if __name__ == '__main__':
    sys.exit(main())

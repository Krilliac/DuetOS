#!/usr/bin/env python3
"""Contract: `tools/dev/check-local.sh --ctest` runs the hosted unit tests, not the QEMU smokes.

The hosted unit tests are the standalone tests/host CMake project (CI job `host-tests`,
tree build/host-tests). A preset tree such as build/x86_64-debug registers only the QEMU
smokes, so `cd build/<preset> && ctest` boots the kernel instead of running them.

Copies check-local.sh into a temp tree, puts stub cmake/ctest/clang-18/clang++-18 first on
PATH (each logs its cwd and argv), runs `--ctest` with every other step disabled, and checks:
  - cmake configures `-S tests/host -B build/host-tests` with clang-18 pinned;
  - cmake builds build/host-tests and never the preset tree (no kernel build);
  - ctest runs with `--test-dir build/host-tests` from the repo root, never inside build/<preset>.

Run: python3 tools/test/test-check-local-ctest-contract.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / 'tools' / 'dev' / 'check-local.sh'

STUB = """#!/usr/bin/env bash
printf '%s|%s|%s\\n' "$(basename "$0")" "$PWD" "$*" >> "$STUB_LOG"
exit 0
"""


def main():
    bash = shutil.which('bash')
    if not bash:
        print('SKIP: bash not found')
        return 0
    errs = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        tree = tmp / 'tree'
        (tree / 'tools' / 'dev').mkdir(parents=True)
        (tree / 'tests' / 'host').mkdir(parents=True)
        (tree / 'build' / 'x86_64-debug').mkdir(parents=True)
        shutil.copy(SCRIPT, tree / 'tools' / 'dev' / 'check-local.sh')
        stubs = tmp / 'stubs'
        stubs.mkdir()
        for name in ('cmake', 'ctest', 'clang-18', 'clang++-18'):
            stub = stubs / name
            stub.write_bytes(STUB.encode())
            stub.chmod(0o755)
        log = tmp / 'calls.log'
        log.write_text('')
        env = dict(os.environ, PATH=f'{stubs}{os.pathsep}{os.environ.get("PATH", "")}', STUB_LOG=str(log))
        p = subprocess.run(
            [bash, str(tree / 'tools' / 'dev' / 'check-local.sh'), '--no-doctor', '--no-wiki', '--no-format',
             '--no-rust', '--no-configure', '--ctest'],
            env=env, capture_output=True, text=True, timeout=120)
        if p.returncode != 0:
            errs.append(f'check-local.sh --ctest exited {p.returncode}: {p.stderr.strip()[-300:]}')
        calls = [line.split('|', 2) for line in log.read_text().splitlines() if line.count('|') >= 2]
        cmake = [args for tool, _, args in calls if tool == 'cmake']
        ctest = [(cwd, args) for tool, cwd, args in calls if tool == 'ctest']
        if not any('-S tests/host' in a and '-B build/host-tests' in a for a in cmake):
            errs.append(f'no `cmake -S tests/host -B build/host-tests` configure; cmake calls: {cmake}')
        if not any('-DCMAKE_C_COMPILER=clang-18' in a and '-DCMAKE_CXX_COMPILER=clang++-18' in a for a in cmake):
            errs.append('hosted-test configure does not pin clang-18 although clang-18 is on PATH')
        if not any(a.startswith('--build build/host-tests') for a in cmake):
            errs.append(f'no `cmake --build build/host-tests`; cmake calls: {cmake}')
        if any('build/x86_64-debug' in a for a in cmake):
            errs.append('--ctest builds the preset tree (the hosted tests do not need a kernel build)')
        if not ctest:
            errs.append('ctest was never invoked')
        for cwd, args in ctest:
            if '--test-dir build/host-tests' not in args:
                errs.append(f'ctest invoked without --test-dir build/host-tests: {args!r} (cwd {cwd})')
            if Path(cwd).name == 'x86_64-debug':
                errs.append('ctest ran inside the preset tree (that runs the QEMU smokes)')
    for e in errs:
        print('FAIL:', e)
    print('PASS' if not errs else f'{len(errs)} violation(s)')
    return 1 if errs else 0


if __name__ == '__main__':
    sys.exit(main())

#!/usr/bin/env python3
"""Contract: agent-guidance docs must not drift from the build, toolchain and CI.

CLAUDE.md / AGENTS.md / README.md / .claude skills are copied verbatim by agents.
Each check_* function below pins one drift class; main() runs them all and exits 1
listing every violation.

Run: python3 tools/test/test-agent-guidance-drift-contract.py
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def read(p):
    return (ROOT / p).read_text(encoding='utf-8', errors='replace')


def configure_presets():
    return {p['name'] for p in json.loads(read('CMakePresets.json'))['configurePresets']}


def check_claude_build(errs):
    t = read('CLAUDE.md')
    for s in ('build/duetos.img', '--headless', 'to be fleshed out', 'cd build && ctest',
              'find kernel drivers subsystems', 'Until the build system exists'):
        if s in t:
            errs.append(f'CLAUDE.md contains dead spelling {s!r}')
    presets = configure_presets()
    for tok in re.findall(r'--preset\s+([A-Za-z0-9_.-]+)', t):
        if tok not in presets:
            errs.append(f'CLAUDE.md names unknown preset {tok!r}')
    for tok in re.findall(r'build/(x86_64-[A-Za-z0-9-]+|aarch64-[A-Za-z0-9-]+)/', t):
        if tok not in presets:
            errs.append(f'CLAUDE.md names build tree of unknown preset {tok!r}')
    for tok in set(re.findall(r'(tools/[\w/.-]+\.(?:sh|py))', t)):
        if not (ROOT / tok).is_file():
            errs.append(f'CLAUDE.md names missing script {tok}')

# Append-only logs record history; they are never rewritten to satisfy a claims check.
APPEND_ONLY_LOGS = {'History.md', 'Design-Decisions.md'}

# `ctest` run from a preset tree (or the bare build/ root) runs the QEMU smokes registered by
# the root CMakeLists.txt, not the hosted unit tests, which are the standalone tests/host project.
CTEST_IN_TREE_RE = re.compile(r"""cd\s+['"]?(build(?:/[^\s'"&;)]*)?)['"]?\s*&&\s*ctest\b""")
CTEST_PATH_RE = re.compile(r'build/[^\s`\'"]+/ctest(?![-\w.])')
# One name for the hosted-test tree: build/host-tests, as in CI and tests/host/CMakeLists.txt.
HOST_TREE_RE = re.compile(r'(?:-B|--test-dir|--build)\s+build/host(?![-\w])')


def guidance_files():
    files = [ROOT / n for n in ('CLAUDE.md', 'AGENTS.md', 'README.md')]
    files += [p for p in sorted((ROOT / 'wiki').rglob('*.md')) if p.name not in APPEND_ONLY_LOGS]
    files += sorted((ROOT / '.claude/skills').glob('*/SKILL.md'))
    files += sorted((ROOT / 'tools/dev').glob('*.sh'))
    return files


def check_hosted_test_commands(errs):
    for path in guidance_files():
        rel = path.relative_to(ROOT).as_posix()
        for no, line in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
            for m in CTEST_IN_TREE_RE.finditer(line):
                if m.group(1) != 'build/host-tests':
                    errs.append(f'{rel}:{no}: runs ctest in {m.group(1)!r} (a preset tree runs the QEMU smokes; '
                                'hosted tests are `ctest --test-dir build/host-tests`)')
            if CTEST_PATH_RE.search(line):
                errs.append(f'{rel}:{no}: names a build/<tree>/ctest hosted-test command')
            if HOST_TREE_RE.search(line):
                errs.append(f'{rel}:{no}: hosted-test tree is build/host; use build/host-tests (CI name)')
CFI_RE = re.compile(r'\bCFI\b|control-flow integrity', re.IGNORECASE)
CFI_QUALIFIER_RE = re.compile(
    r'planned|\boff\b|groundwork|-fcf-protection=none|not (?:yet )?enabled', re.IGNORECASE)
CLAIMS_ON_RE = re.compile(
    r'\|\s*On\b(?![-\w])|\ball on\b|\b(?:is|are) on\b|\benabled\b|\benforced\b', re.IGNORECASE)
HARDENING_SUMMARY_RE = re.compile(
    r'\|\s*Hardening\s*\||\*\*Memory trust:\*\*|^\s*- \*\*Security\*\*:')


def check_security_claims(errs):
    cfi_off = '-fcf-protection=none' in read('cmake/toolchains/x86_64-kernel.cmake')
    files = [p for p in sorted((ROOT / 'wiki').rglob('*.md')) if p.name not in APPEND_ONLY_LOGS]
    files += [ROOT / n for n in ('README.md', 'CLAUDE.md', 'AGENTS.md')]
    for path in files:
        rel = path.relative_to(ROOT).as_posix()
        for no, line in enumerate(path.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
            if cfi_off:
                if re.match(r'^\|\s*CFI\b[^|]*\|\s*On\b', line):
                    errs.append(f'{rel}:{no}: CFI table row says On but the kernel builds with -fcf-protection=none')
                elif (CFI_RE.search(line) and (CLAIMS_ON_RE.search(line) or HARDENING_SUMMARY_RE.search(line))
                      and not CFI_QUALIFIER_RE.search(line)):
                    errs.append(f'{rel}:{no}: CFI presented as active without a planned/off qualifier')
            if re.match(r'^\|\s*KASLR\s*\|\s*On\s*\|', line) and 'UEFI' not in line:
                errs.append(f'{rel}:{no}: KASLR row says On without saying it is UEFI-loader only')
            if (re.search(r'\bKASLR\b', line) and HARDENING_SUMMARY_RE.search(line) and 'UEFI' not in line):
                errs.append(f'{rel}:{no}: hardening summary names KASLR without saying it is UEFI-loader only')
    uefi = read('boot/uefi/main.cpp')
    if 'ExitBootServices(' in uefi and 'SwitchCr3AndJumpToKernel(' in uefi:
        for n in ('CLAUDE.md', 'README.md', 'wiki/getting-started/Getting-Started.md'):
            t = read(n)
            for s in ('does not yet load its segments', 'then halts', 'does not yet hand off'):
                if s in t:
                    errs.append(f'{n}: stale UEFI-loader claim {s!r}')


def check_readme_status(errs):
    t = read('README.md')
    if 'synchronous BSD-socket subset is REAL' not in read('wiki/reference/Win32-Surface-Status.md'):
        return
    for s in ('INVALID_SOCKET', 'kernel net stack is a skeleton', 'returns `WM_QUIT`',
              'CLASS_E_CLASSNOTAVAILABLE', '~1100 exports'):
        if s in t:
            errs.append(f'README.md contains stale claim {s!r} (contradicted by Win32-Surface-Status)')


OWNED_SKILLS = ('duetos-build-and-env', 'duetos-boot-smoke-and-qemu', 'duetos-testing-and-validation',
                'duetos-ci-and-release', 'duetos-net-driver-campaign', 'duetos-debugging-playbook')


def check_ci_skill(errs):
    yml = read('.github/workflows/build.yml')
    jobs_block = yml.split('\njobs:', 1)[1]
    skill = read('.claude/skills/duetos-ci-and-release/SKILL.md')
    for job in re.findall(r'^  ([a-z0-9-]+):\s*$', jobs_block, re.M):
        if job not in skill:
            errs.append(f'ci skill is missing build.yml job {job!r}')
    m = re.search(r'^  qemu-smoke:\s*$(.*?)(?=^  [a-z0-9-]+:\s*$)', jobs_block, re.M | re.S)
    prof = re.search(r'^        profile:\s*$(.*?)^        cpus:', m.group(1), re.M | re.S) if m else None
    if not prof:
        errs.append('could not parse qemu-smoke profiles from build.yml')
    else:
        for p in re.findall(r'^\s+- ([\w-]+)\s*$', prof.group(1), re.M):
            if p not in skill:
                errs.append(f'ci skill is missing qemu-smoke profile {p!r}')
    for s in ('vCPU)', 'codex/**'):
        if s not in skill:
            errs.append(f'ci skill is missing {s!r}')
    nfuzz = len(list((ROOT / 'tests/fuzz').glob('fuzz_*.cpp')))
    for name in OWNED_SKILLS:
        t = read(f'.claude/skills/{name}/SKILL.md')
        for n in re.findall(r'(\d+) (?:fuzz )?(?:targets|harnesses)|harnesses \((\d+)\)', t):
            n = n[0] or n[1]
            if int(n) != nfuzz:
                errs.append(f'{name}: says {n} fuzz targets/harnesses, tests/fuzz has {nfuzz}')


# Phrases that tell an agent to run something under WSL. WSL is not a supported host; such
# guidance may only live under a "Legacy" heading. Case-insensitive: skills write "INSIDE WSL" too.
WSL_GUIDANCE_RE = re.compile(
    r'\binside wsl\b|\bwsl\.exe\b|\bgit bash or wsl\b|\bwsl\s*[/+]\s*(?:linux|qemu)\b|\bwsl clang'
    r'|\b(?:in|under|from) wsl\b', re.IGNORECASE)


def check_no_personal_paths(errs):
    files = subprocess.run(['git', 'ls-files', 'tools', '.claude', 'docs/usability', 'CLAUDE.md', 'AGENTS.md'],
                           cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    self_rel = Path(__file__).resolve().relative_to(ROOT).as_posix()
    needles = ('na' + 'tew', '/mnt/c/' + 'Users', '~/source/' + 'DuetOS')
    for f in files:
        if f == self_rel or not (ROOT / f).is_file():
            continue
        text = read(f)
        for no, line in enumerate(text.splitlines(), 1):
            for n in needles:
                if n in line:
                    errs.append(f'{f}:{no}: personal path {n!r}')
    for skill in [p for p in guidance_files() if p.suffix == '.md']:
        heading = ''
        in_fence = False
        for no, line in enumerate(skill.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
            if line.lstrip().startswith('```'):
                in_fence = not in_fence
            elif not in_fence and line.startswith('#'):
                heading = line
            if WSL_GUIDANCE_RE.search(line) and 'Legacy' not in heading:
                errs.append(f'{skill.relative_to(ROOT).as_posix()}:{no}: WSL guidance outside a Legacy heading')


CHECKS = [check_claude_build, check_hosted_test_commands, check_security_claims, check_readme_status,
          check_ci_skill, check_no_personal_paths]


def main():
    errs = []
    for fn in CHECKS:
        fn(errs)
    for e in errs:
        print('FAIL:', e)
    print('PASS' if not errs else f'{len(errs)} violation(s)')
    sys.exit(1 if errs else 0)


if __name__ == '__main__':
    main()

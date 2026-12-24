#!/usr/bin/env python3
"""PE-compat smoke verdict contract.

Every mingw-built battery smoke (userland/apps/build-smokes.sh APPS map)
must derive its "[ring3-<name>] PASS|FAIL" verdict from counted checks via
userland/apps/smoke_common.h (SmokeExpect + SmokeFinish). Guards against the
old shape where a step printed FAIL/STUB (or "PASS (returned)") and the
process still printed PASS and exited 0.

Usage: python3 tools/test/test-smoke-verdict-contract.py [--strict] [repo-root]
Exit 0 = contract holds, 1 = violations listed on stderr.
(--strict is accepted for ctest; the contract is always enforced.)
"""
import pathlib
import re
import sys

args = [a for a in sys.argv[1:] if not a.startswith("--")]
ROOT = pathlib.Path(args[0]).resolve() if args else pathlib.Path(__file__).resolve().parents[2]
APPS_DIR = ROOT / "userland" / "apps"
BUILD_SMOKES = APPS_DIR / "build-smokes.sh"
RING3_SMOKE = ROOT / "kernel" / "proc" / "ring3_smoke.cpp"
WIKI = ROOT / "wiki" / "reference" / "Smoke-Test-Suite.md"

# app -> why its verdict is not SmokeFinish-derived. Keep narrow.
EXEMPT = {
    "stackguard_smoke": "dies at the stack guard by design; PE_COMPAT row expects_verdict=false",
    "mini_browser": "conditional 'PASS outcome=data|neterr' verdict pinned by the smoke=browser gate",
    "browser_pe": "conditional 'PASS outcome=data|neterr|mixed' verdict pinned by the smoke=browser gate",
}
# app -> why its SmokeFinish label is not a PE_COMPAT battery row.
# These are spawned outside kPeCompatBattery and report through their exit code
# (SmokeExit) plus a "[tag] RESULT PASS|FAIL" line pinned by profile gates.
NON_BATTERY = {
    "dll_trim_smoke": "spawned with arguments by kernel/proc/lat_bench.cpp (lat-bench=1), not by the "
    "battery; tools/qemu/lat-bench.sh fails unless every one of its programs prints PASS",
    "tls_pe": "spawned in the PeHello block of ring3_smoke.cpp (no PE_COMPAT row, no pe-tls profile); "
              "graded by the pe-hello scenario requiring '[tls_pe] RESULT PASS' (checked below)",
    "seh_pe": "spawned in the PeHello block of ring3_smoke.cpp (no PE_COMPAT row, no pe-seh profile); "
              "graded by the pe-hello scenario requiring '[seh_pe] RESULT PASS' (checked below)",
    "sync_smoke": "spawned in the PeHello block of ring3_smoke.cpp (no PE_COMPAT row); its "
                  "'[sync_smoke] RESULT FAIL' does not match '] FAIL', so the pe-hello scenario in "
                  "profile-boot-smoke.sh must require '[sync_smoke] RESULT PASS' (checked below)",
    "psapi_smoke": "GAP: built by build-smokes.sh but never spawned from kernel/, so no gate runs it; "
                   "recorded as a GAP in Smoke-Test-Suite.md (checked below)",
    "gui_basics": "GAP: interactive (runs until its window is closed), so the boot battery cannot run it and "
                  "no gate does; opened by hand from Files, recorded in Smoke-Test-Suite.md",
}

RING3_LITERAL = re.compile(r'"\[ring3-')
OUT_CALL = re.compile(r"\b(?:Smoke)?Out\(")
TRIVIAL_EXPECT = re.compile(r"SmokeExpect\(\s*(?:1|TRUE)\s*,")
FINISH = re.compile(r'Smoke(?:Finish|Verdict)\("([^"]+)"\)')
SKIP = re.compile(r'SmokeSkip\("([^"]+)"')


def out_fail_literals(body):
    """Every string literal containing FAIL anywhere inside a SmokeOut(...)/Out(...)
    argument list (balanced parens, so ternaries and comma operands are covered).
    A FAIL printed that way is uncounted: the row would still report PASS."""
    found = []
    for m in OUT_CALL.finditer(body):
        i, depth = m.end(), 1
        while i < len(body) and depth:
            c = body[i]
            if c in "\"'":
                j = i + 1
                while j < len(body) and body[j] != c:
                    j += 2 if body[j] == "\\" else 1
                if c == '"' and "FAIL" in body[i + 1:j]:
                    found.append(body[i + 1:j])
                i = j
            elif c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
            i += 1
    return found


def self_test():
    """Mutation-style negative cases: the scanner must flag the uncounted
    ternary (the original bug shape) and must not flag SmokeFail operands."""
    nl = "\\r\\n"
    bad = [
        'SmokeOut(h != NULL ? "PASS' + nl + '" : "FAIL' + nl + '");',
        'Out(ok ? " = PASS' + nl + '" : " = FAIL' + nl + '");',
        'SmokeOut("x FAIL' + nl + '");',
        'SmokeOut(f(a, (b)) ? "ok" : "FAIL/STUB");',
    ]
    good = [
        'SmokeOut(tag), SmokeFail(" FAIL' + nl + '");',
        'SmokeExpect(h != NULL, "PASS' + nl + '", "FAIL' + nl + '");',
        'SmokeOut("[x] step = "); SmokeExpect(ok, "PASS' + nl + '", "FAIL' + nl + '");',
    ]
    errs = []
    for t in bad:
        if not out_fail_literals(t):
            errs.append(f"contract self-test: scanner missed an uncounted FAIL: {t}")
    for t in good:
        if out_fail_literals(t):
            errs.append(f"contract self-test: scanner false positive: {t}")
    return errs


def battery_apps():
    text = BUILD_SMOKES.read_text(encoding="utf-8", errors="replace")
    block = text.split("declare -A APPS=(", 1)[1].split("\n)", 1)[0]
    return sorted(set(re.findall(r"^\s*\[([a-z0-9_]+)\]=", block, re.M)))


def main():
    errors = self_test()
    if not (APPS_DIR / "smoke_common.h").exists():
        errors.append("userland/apps/smoke_common.h does not exist")
    ring3 = RING3_SMOKE.read_text(encoding="utf-8", errors="replace")
    labels = set(re.findall(r'PE_COMPAT(?:_DISK)?\(\s*"(ring3-[a-z0-9-]+)"', ring3))
    if not labels:
        errors.append("no PE_COMPAT labels parsed from kernel/proc/ring3_smoke.cpp")

    for src in sorted(APPS_DIR.glob("*/*.c")):
        if "FAIL/STUB" in src.read_text(encoding="utf-8", errors="replace"):
            errors.append(f"{src.relative_to(ROOT)}: 'FAIL/STUB' soft-fail; use SmokeExpect(..., \"FAIL\\r\\n\")")

    for app in battery_apps():
        if app in EXEMPT:
            continue
        srcs = sorted((APPS_DIR / app).glob("*.c"))
        if not srcs:
            errors.append(f"{app}: listed in build-smokes.sh but has no .c source")
            continue
        for src in srcs:
            rel = src.relative_to(ROOT)
            body = src.read_text(encoding="utf-8", errors="replace")
            if '#include "smoke_common.h"' not in body:
                errors.append(f"{rel}: does not include smoke_common.h")
            if RING3_LITERAL.search(body):
                errors.append(f'{rel}: hard-coded "[ring3-" literal; the verdict comes only from SmokeFinish()')
            if "PASS (returned)" in body:
                errors.append(f"{rel}: 'PASS (returned)' pseudo-pass; assert a post-condition or print '= returned'")
            for lit in out_fail_literals(body):
                errors.append(f"{rel}: FAIL printed outside SmokeFail/SmokeExpect/SmokeAbort (uncounted): {lit!r}")
            if TRIVIAL_EXPECT.search(body):
                errors.append(f"{rel}: SmokeExpect with a constant-true condition")
            if re.search(r"\bExitProcess\(", body):
                errors.append(f"{rel}: ExitProcess outside SmokeFinish bypasses the counted verdict")
            finishes = FINISH.findall(body)
            if app in NON_BATTERY:
                if "SmokeExit()" not in body:
                    errors.append(f"{rel}: non-battery smoke must end through SmokeExit() (exit code from the counter)")
                continue
            if not finishes:
                errors.append(f"{rel}: no SmokeFinish()/SmokeVerdict() call; the row never reports a verdict")
            if len(set(finishes)) > 1:
                errors.append(f"{rel}: SmokeFinish()/SmokeVerdict() labels differ: {sorted(set(finishes))}")
            for label in SKIP.findall(body):
                if label not in finishes:
                    errors.append(f"{rel}: SmokeSkip label {label!r} differs from the SmokeFinish label")
            for label in finishes:
                if label not in labels and app not in NON_BATTERY:
                    errors.append(f"{rel}: SmokeFinish label {label!r} is not a PE_COMPAT row in ring3_smoke.cpp")

    # Fixtures built outside the APPS map (clang-msvc, hand-declared imports,
    # no <windows.h>) cannot include smoke_common.h, but they may still print
    # a "[ring3-...] PASS" verdict. Each must also be able to print FAIL
    # (a "FAIL literal), otherwise its PASS is unconditional.
    apps = set(battery_apps())
    for src in sorted(APPS_DIR.glob("*/*.c")):
        if src.parent.name in apps or src.parent.name in EXEMPT:
            continue
        body = src.read_text(encoding="utf-8", errors="replace")
        if re.search(r'\[ring3-[a-z0-9-]+\] PASS', body) and not re.search(r'FAIL', body):
            errors.append(f"{src.relative_to(ROOT)}: prints a [ring3-*] PASS verdict but has no FAIL path (unconditional PASS)")

    # Doc rule: the 'Adding a New Smoke' recipe must describe the real wiring.
    wiki = WIKI.read_text(encoding="utf-8", errors="replace") if WIKI.exists() else ""
    for m in re.finditer(r"userland/apps/CMakeLists\.txt", wiki):
        before = wiki[max(0, m.start() - 20):m.start()]
        if not before.endswith("There is no `"):
            errors.append("Smoke-Test-Suite.md names userland/apps/CMakeLists.txt as if it exists")
    for needed in ("build-smokes.sh", "kPeCompatBattery", "expected=", "SmokeFinish", "SmokeExpect"):
        if needed not in wiki:
            errors.append(f"Smoke-Test-Suite.md does not mention {needed!r}")

    # Gate rule: the boot drivers must forbid a failed battery row.
    for drv in ("tools/test/bochs-smoke.sh", "tools/test/ctest-boot-smoke.sh"):
        text = (ROOT / drv).read_text(encoding="utf-8", errors="replace")
        if "[pe-compat-smoke] fail name=" not in text:
            errors.append(f"{drv}: '[pe-compat-smoke] fail name=' is not a forbidden pattern")

    # NON_BATTERY reasons must stay true: sync_smoke is gate-visible through the
    # pe-hello scenario, psapi_smoke is a documented GAP while nothing spawns it.
    profile = (ROOT / "tools/test/profile-boot-smoke.sh").read_text(encoding="utf-8", errors="replace")
    if '"[sync_smoke] RESULT PASS"' not in profile:
        errors.append("profile-boot-smoke.sh: pe-hello scenario does not require '[sync_smoke] RESULT PASS'")
    for tag, spawn in (("tls_pe", "ring3-tls-pe"), ("seh_pe", "ring3-seh-pe")):
        if f'"[{tag}] RESULT PASS"' not in profile:
            errors.append(f"profile-boot-smoke.sh: pe-hello scenario does not require '[{tag}] RESULT PASS'")
        if f'"{spawn}"' not in ring3:
            errors.append(f"ring3_smoke.cpp no longer spawns {spawn}; the NON_BATTERY reason is stale")
    if "SyncSmoke" not in ring3:
        errors.append("ring3_smoke.cpp no longer spawns sync_smoke; the NON_BATTERY reason is stale")
    spawned_psapi = any("psapi_smoke" in p.read_text(encoding="utf-8", errors="replace")
                        for p in (ROOT / "kernel").rglob("*.cpp"))
    if spawned_psapi:
        errors.append("psapi_smoke is now referenced by kernel/: drop its NON_BATTERY GAP exemption and gate it")
    elif not re.search(r"`psapi_smoke`[^\n]*GAP", wiki):
        errors.append("Smoke-Test-Suite.md does not record psapi_smoke as a GAP (never spawned)")

    for e in errors:
        print(f"VIOLATION: {e}", file=sys.stderr)
    if errors:
        print(f"smoke-verdict-contract: {len(errors)} violation(s)", file=sys.stderr)
        return 1
    print("smoke-verdict-contract: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())

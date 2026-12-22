#!/usr/bin/env bash
#
# Launcher-agnostic DuetOS boot-log triage.
#
# Every DuetOS post-mortem keys off the COM1 serial transcript, not
# how the VM was launched. This consolidates the grep battery a
# debugging session re-types by hand — the CLAUDE.md "Fix Anything
# You Surface" regression scan, phase timings, self-test PASS/FAIL,
# lockdep inversion pairs, stress/loadtest summary, and the
# hypervisor/SMP banner — into one report that runs on ANY captured
# log: QEMU stdout, VMware/VirtualBox serial-to-file, a real-
# hardware UART capture, whatever.
#
# Usage:
#   tools/test/boot-log-analyze.sh [--strict-warnings] [logfile]
# --strict-warnings also fails on any [W], [E] or [C] line that no regex in
# boot-log-warn-allowlist.txt (next to this script) explains; use it on a
# boot that should be healthy, not on a fault-injection run.
# With no arg it picks the newest of:
#   /tmp/duetos-*.log  build/*/stress-*.log  build/*/*.log
#
# Exit status: 0 if the boot reached a completion sentinel AND no
# non-deliberate failure was found; 1 otherwise. So it doubles as a
# CI / scripted gate, not just a human report.
#
# Reusable rig (CLAUDE.md "Reusable Tooling"). It pairs with the
# launcher-specific rigs (tools/qemu/cpu-probe.sh,
# tools/qemu/smp-loadtest-compare.sh) — those PRODUCE a log on
# QEMU; this CONSUMES one from anywhere.

set -u

strict_warnings=0
if [ "${1:-}" = "--strict-warnings" ]; then
    strict_warnings=1
    shift
fi
WARN_ALLOWLIST="$(dirname "${BASH_SOURCE[0]}")/boot-log-warn-allowlist.txt"

LOG="${1:-}"
if [ -z "$LOG" ]; then
    LOG=$(ls -t /tmp/duetos-*.log build/*/stress-*.log build/*/*.log 2>/dev/null | head -1)
fi
if [ -z "$LOG" ] || [ ! -f "$LOG" ]; then
    echo "usage: $0 [logfile]   (no DuetOS serial log found to auto-pick)" >&2
    exit 2
fi

# Serial captures interleave ANSI + the odd multi-CPU byte; -a keeps
# grep treating them as text.
g() { grep -aE "$@" "$LOG"; }
# grep -c always prints a count (0 if none) on stdout; it exits 1
# on zero matches, so do NOT chain `|| echo 0` (that would emit a
# second "0" and corrupt the integer).
gc() { grep -acE "$@" "$LOG" 2>/dev/null; true; }
hr() { printf '%s\n' "------------------------------------------------------------"; }

rc=0

hr
echo "DuetOS boot-log analysis: $LOG"
echo "  size=$(wc -c < "$LOG") bytes   lines=$(wc -l < "$LOG")"
# Hypervisor / accelerator / SMP banner.
accel=$(g 'qemu accel=' | tail -1 | sed 's/.*accel=//')
hyp=$(g -i 'hypervisor.*(detected|vendor|kind)|HypervisorName|under (KVM|TCG|VMware|VirtualBox)' | tail -1)
cpus=$(grep -aoE 'cpus=0x0*[0-9a-f]+' "$LOG" | tail -1)
# Authoritative SMP count: the single-write "[smp] online=N/M"
# sentinel (arch/x86_64/smp.cpp). The per-AP smp.ap_online prints
# interleave under concurrent multi-CPU serial and are NOT a
# reliable count.
smp=$(grep -aoE '\[smp\] online=[0-9]+/[0-9]+' "$LOG" | tail -1)
echo "  accel=${accel:-n/a}  acpi_${cpus:-cpus=?}  ${smp:-[smp] online=?/? (sentinel absent)}"
[ -n "$hyp" ] && echo "  $hyp"
# Build-flavor banner (core/boot_bringup.cpp): " +selftests" is printed iff
# the image was built with DUETOS_BOOT_SELFTESTS (on in debug presets and
# release-audit, off in release / release-asserts). Without it the boot
# self-tests and the umbrella sentinels keyed on them (Pass C, Pass D,
# idiom-audit wave-1) are compiled out, so their absence is expected. A log
# with no banner (truncated capture, foreign log) keeps the strict
# expectation: only a positive "this flavor has no self-tests" relaxes it.
flavor=$(g '\[boot\] DuetOS build flavor:' | tail -1 | sed 's/.*build flavor: *//' | tr -d '\r')
selftests_built=1
if [ -n "$flavor" ] && ! printf '%s' "$flavor" | grep -qE '(^| )\+selftests( |$)'; then
    selftests_built=0
fi
echo "  flavor=${flavor:-? (banner absent)}  boot-selftests=$([ "$selftests_built" -eq 1 ] && echo expected || echo compiled-out)"

hr
echo "COMPLETION"
done_boot=0
# Unanchored like its neighbours: on the shared COM1 another writer's
# fragment can be glued in front of a sentinel.
for s in 'boot : metrics bringup-complete' '\[smoke\] profile=.* complete' '\[stress\] done' 'phase=smp complete'; do
    n=$(gc "$s")
    [ "$n" -gt 0 ] && { echo "  reached: $s  (x$n)"; done_boot=1; }
done
last_t=$(grep -aoE '\[t=[0-9]+\.[0-9]+ms\]' "$LOG" | tail -1)
echo "  last guest timestamp: ${last_t:-<none emitted>}"
if [ "$done_boot" -eq 0 ]; then
    echo "  !! no completion sentinel — boot did not finish (timeout / hang / early fault)"
    rc=1
fi

hr
echo "HEALTH (CLAUDE.md regression scan)"
# Hard failures — never deliberate.
# Includes `recursive-panic` (lowercase): the panic guard emits
# `[recursive-panic] subsys: msg — short-circuiting` when a panic
# fires while another panic is already in progress. The original
# uppercase PANIC banner may have been truncated by the recursive-
# panic halt, so catching only `PANIC` misses these. Observed
# 2026-05-22 in sweep-3 (stack canary corruption during boot-tail
# kheartbeat task creation) — the sweep summary's panic column
# said 0 because the grep was case-sensitive PANIC.
# Also catches the post-fix shape (2026-05-22) where the original
# panic banner finally streams completely now that the dump path
# no longer recurses into the guard page: `[panic-summary]`,
# `** CPU EXCEPTION **`, `#UD Invalid opcode` / `#GP General
# protection` / `#PF Page fault` trap messages, and the
# `[panic] CPU halted` post-dump marker. Without these patterns
# the analyzer silently passed a boot whose `#UD` on an idle
# task dumped a full crash record but never tripped a regression
# signal.
hard_pat='KERNEL PANIC|\[PANIC\]|PANIC:|PANIC!|DOUBLE FAULT|TRIPLE|kernel oops|task-kill|#GP at|#PF at|#UD at|unhandled exception|triple fault|recursive-panic|\[recursive-fault\]|canary corrupted|\[panic-precis\]|\[panic-summary\]|\[panic\] |\*\* CPU EXCEPTION \*\*|#UD Invalid opcode|#GP General protection|#PF Page fault'
hard_skip='selftest|self-test|deliberately|injected|expected|sanity line|LOCK-ORDER VALIDATOR STATUS / PANIC MODE|LOCKDEP(:| PANIC:) (USAGE:|ARG MUST BE)|FAULT-INJECT PANIC[[:space:]]+DELIBERATE'
hard=$(g "$hard_pat" \
       | grep -avE "$hard_skip" | head -5)
hardn=$(g "$hard_pat" \
        | grep -acvE "$hard_skip" 2>/dev/null)
if [ "$hardn" -gt 0 ]; then
    echo "  !! $hardn hard fault line(s):"
    echo "$hard" | sed 's/^/     /'
    rc=1
else
    echo "  no panic / triple-fault / oops / task-kill / recursive-panic"
fi
# Error-level lines, minus the known-deliberate self-test scaffolding.
# elf-loader PT_LOAD line is the unwind-guard self-test's deliberate OOM
# injection (always preceded by the `loader.elf_oom` probe fire and
# followed by `[elf-test] unwind-guard PASS`) — production behaviour
# stays ERROR, but the regression scan shouldn't flag the test path.
# `arch/smp : AP never signalled online, giving up` is the documented
# graceful fallback path under QEMU TCG — an AP's 200ms WaitForApOnline
# window can flake under host load and the kernel correctly continues
# with the APs that did come up. The `[smp] online=N/M` sentinel fires
# unconditionally with the real `N`, so determinism is preserved.
errn_skip='selftest\.fault-react|error-level sanity line|net/wireless/(fourway|wdev|eapol)|security/module : start: init failed.*selftest|init : callback failed.*init\.cpp:163|elf-loader : PT_LOAD segment mapping failed mid-load|arch/smp : AP never signalled online, giving up'
errn=$(g '\[E\] ' | grep -acvE "$errn_skip" 2>/dev/null)
echo "  non-deliberate [E] lines: ${errn}"
if [ "$errn" -gt 0 ]; then
    g '\[E\] ' | grep -avE "$errn_skip" | head -4 | sed 's/^/     /'
fi

hr
echo "PHASE TIMINGS"
g 'phase=.* complete' | grep -aoE 'phase=[a-z]+ complete[^[:cntrl:]]*' | tail -20 | sed 's/^/  /'
[ -n "$(g 'phase=.* complete' | head -1)" ] || echo "  (none — TTY/profile boot or pre-phase exit)"

hr
echo "SELF-TESTS"
ok=$(gc 'self-test OK|selftest\] PASS|self-test passed')
skip=$(gc 'self-test SKIP|self-test: .*skip')
failn=$(g 'self-test FAIL|self-test FAILED|selftest.*FAIL' \
        | grep -acvE 'net/wireless/(fourway|wdev|eapol)|deliberately|injected|negative' 2>/dev/null)
echo "  OK=${ok}  SKIP=${skip}  non-deliberate FAIL=${failn}"
if [ "$failn" -gt 0 ]; then
    g 'self-test FAIL|self-test FAILED|selftest.*FAIL' \
      | grep -avE 'net/wireless/(fourway|wdev|eapol)|deliberately|injected|negative' | head -5 | sed 's/^/  !! /'
    rc=1
fi
if grep -aqF '[duet-pkg]' "$LOG"; then
    dp_pass=$(gc '\[duet-pkg-selftest\] PASS \(sha256 vectors \+ streaming parity \+ pin verify \+ tamper reject \+ file verify \+ local install\)')
    echo "  duet-pkg-selftest (full pinned verify + local install)=${dp_pass}"
    if [ "$dp_pass" -eq 0 ]; then
        echo "  !! [duet-pkg] ran without full [duet-pkg-selftest] PASS (file verify + local install)"
        rc=1
    fi
fi
if grep -aqF '[netd-probe]' "$LOG"; then
    np_nb=$(gc '\[netd-probe\] PASS \(nonblocking-accept\)')
    echo "  netd-probe (nonblocking-accept)=${np_nb}"
    if [ "$np_nb" -eq 0 ]; then
        echo "  !! [netd-probe] ran without [netd-probe] PASS (nonblocking-accept)"
        rc=1
    fi
fi

hr
echo "PE-COMPAT SMOKE (ring3 battery aggregator)"
# kernel/proc/ring3_smoke.cpp's "pe-compat-report" watchdog emits ONE
# structural summary once every spawned battery row has reported its
# standardized "[<label>] PASS|FAIL" verdict or died trying:
#   [pe-compat-smoke] passed=N failed=M skipped=K
# followed by one "fail name=<label> why=reported|no-verdict" detail
# line per failure. failed>0 is a regression gate; an absent summary
# is advisory only (TTY boots / boots that never start ring3 smoke).
pec_sum=$(g '\[pe-compat-smoke\] passed=' | tail -1)
if [ -n "$pec_sum" ]; then
    echo "  ${pec_sum#*] }"
    pec_failed=$(printf '%s' "$pec_sum" | grep -oE 'failed=[0-9]+' | cut -d= -f2)
    if [ "${pec_failed:-0}" -gt 0 ]; then
        echo "  !! $pec_failed battery PE(s) failed:"
        g '\[pe-compat-smoke\] fail name=' | head -10 | sed 's/^/     /'
        rc=1
    fi
else
    echo "  (no [pe-compat-smoke] summary — ring3 smoke battery not run this boot)"
fi

hr
echo "TACTILITY (chrome tactility Pass A)"
# The chrome-tactility plan added four PASS sentinels: per-effect
# self-tests for blend + shadow + theme-tactility-matrix, plus the
# umbrella line that fires only when all three sub-tests passed.
# Any associated probe fire is a regression even if everything else
# in this section looks green.
tact_blend=$(gc '\[blend-selftest\] PASS')
tact_shadow=$(gc '\[shadow-selftest\] PASS')
tact_matrix=$(gc '\[theme-selftest\] tactility-matrix PASS')
tact_umbrella=$(gc '\[tactility-selftest\] PASS')
tact_probes=$(gc 'blend-range-oob|shadow-atlas-invalid|tactility-theme-mismatch')
echo "  blend=${tact_blend}  shadow=${tact_shadow}  theme-matrix=${tact_matrix}  umbrella=${tact_umbrella}"
echo "  probe fires=${tact_probes}"
if [ "$tact_probes" -gt 0 ]; then
    g 'blend-range-oob|shadow-atlas-invalid|tactility-theme-mismatch' | head -3 | sed 's/^/  !! /'
    rc=1
fi
# Umbrella requires all three sub-tests; if any sub PASS is zero but
# umbrella > 0, that's a wiring bug in the bringup aggregator.
if [ "$tact_umbrella" -gt 0 ] && { [ "$tact_blend" -eq 0 ] || [ "$tact_shadow" -eq 0 ] || [ "$tact_matrix" -eq 0 ]; }; then
    echo "  !! umbrella PASS without all sub-tests (bringup aggregator wiring bug)"
    rc=1
fi

hr
echo "PASS B (first-impression moments)"
# Pass B added three PASS sentinels (splash, wallpaper-motion,
# login-gui) and one umbrella that the login bringup emits only
# when all three sub-tests passed.  Probe fires in the 0xB3-0xB9
# range are Pass B regression signals even if the sentinel counts
# look clean.
pb_splash=$(gc '\[splash-selftest\] PASS')
pb_wpm=$(gc '\[wallpaper-motion-selftest\] PASS')
pb_lg=$(gc '\[login-gui-selftest\] PASS')
pb_umbrella=$(gc '\[pass-b-selftest\] PASS')
pb_probes=$(gc 'ProbeFire.*kBootSelftestFail.*0xB[3-9]')
echo "  splash=${pb_splash}  wallpaper-motion=${pb_wpm}  login-gui=${pb_lg}  umbrella=${pb_umbrella}"
echo "  probe fires=${pb_probes}"
if [ "$pb_probes" -gt 0 ]; then
    g 'ProbeFire.*kBootSelftestFail.*0xB[3-9]' | head -3 | sed 's/^/  !! /'
    rc=1
fi
# Umbrella requires all three sub-tests; if any sub PASS is zero but
# umbrella > 0, that's a wiring bug in the bringup aggregator.
if [ "$pb_umbrella" -gt 0 ] && { [ "$pb_splash" -eq 0 ] || [ "$pb_wpm" -eq 0 ] || [ "$pb_lg" -eq 0 ]; }; then
    echo "  !! umbrella PASS without all sub-tests (bringup aggregator wiring bug)"
    rc=1
fi
# Lock screen reuses the login-gui paint path — no separate selftest.

hr
echo "PASS C (typography hierarchy)"
# Pass C wires the chrome-text dispatch on top of the TTF font cache:
# `[boot] chrome font (Liberation Sans) loaded + registered` plus a
# Bold-weight load (which may legitimately fail and degrade to
# Regular — non-fatal), the chrome-text-selftest PASS, and the
# umbrella `[pass-c-selftest] PASS` line emitted only when the
# chrome-text sub-test passed.
pc_chrome_text=$(gc '\[chrome-text-selftest\] PASS')
pc_chrome_text_fail=$(gc '\[chrome-text-selftest\] FAIL')
pc_umbrella=$(gc '\[pass-c-selftest\] PASS')
pc_bold_loaded=$(gc 'chrome font bold .* loaded \+ registered')
pc_bold_failed=$(gc 'chrome font bold load FAILED')
echo "  chrome-text=${pc_chrome_text}  umbrella=${pc_umbrella}"
if [ "$pc_umbrella" -eq 0 ] && [ "$selftests_built" -eq 0 ]; then
    echo "  (umbrella not expected: build flavor has no +selftests)"
elif [ "$pc_umbrella" -eq 0 ]; then
    echo "  !! [pass-c-selftest] PASS missing (boot may have failed before umbrella, OR Pass C not wired)"
    rc=1
fi
if [ "$pc_chrome_text_fail" -gt 0 ]; then
    g '\[chrome-text-selftest\] FAIL' | head -1 | sed 's/^/  !! chrome-text-selftest FAIL: /'
    rc=1
elif [ "$pc_chrome_text" -eq 0 ]; then
    echo "  (chrome-text-selftest neither PASS nor FAIL detected — advisory only)"
fi
# Bold-font load is advisory: the ChromeText dispatch degrades cleanly
# to Regular weight when Bold is unavailable. Surface the state but do
# NOT fail the gate on it.
if [ "$pc_bold_loaded" -gt 0 ]; then
    echo "  chrome-font-bold: loaded"
elif [ "$pc_bold_failed" -gt 0 ]; then
    echo "  chrome-font-bold: FAILED — Bold weight degraded to Regular (non-fatal advisory)"
else
    echo "  chrome-font-bold: not detected"
fi
# Umbrella requires the chrome-text sub-test; if sub PASS is zero but
# umbrella > 0, that's a wiring bug in the bringup aggregator.
if [ "$pc_umbrella" -gt 0 ] && [ "$pc_chrome_text" -eq 0 ]; then
    echo "  !! umbrella PASS without chrome-text sub-test (bringup aggregator wiring bug)"
    rc=1
fi

hr
echo "PASS D (app widgets)"
# Pass D ships the app_widgets library + 28 per-app migrations. The
# library self-test (`[app-widgets-selftest] PASS`) is the gate; the
# per-app self-tests are counted via the standard `[<app>-selftest]
# PASS` convention but are already aggregated into the SELF-TESTS
# section above (OK / SKIP / FAIL columns). The umbrella line
# `[pass-d-selftest] PASS (widgets=ok, apps=N/M)` fires only when
# the library AND every per-app self-test passed.
pd_widgets=$(gc '\[app-widgets-selftest\] PASS')
pd_widgets_fail=$(gc '\[app-widgets-selftest\] FAIL')
pd_umbrella=$(gc '\[pass-d-selftest\] PASS')
echo "  app-widgets=${pd_widgets}  umbrella=${pd_umbrella}"
if [ "$pd_umbrella" -eq 0 ] && [ "$selftests_built" -eq 0 ]; then
    echo "  (umbrella not expected: build flavor has no +selftests)"
elif [ "$pd_umbrella" -eq 0 ]; then
    echo "  !! [pass-d-selftest] PASS missing (boot may have failed before umbrella, OR Pass D not wired)"
    rc=1
fi
if [ "$pd_widgets_fail" -gt 0 ]; then
    g '\[app-widgets-selftest\] FAIL' | head -1 | sed 's/^/  !! app-widgets-selftest FAIL: /'
    rc=1
elif [ "$pd_widgets" -eq 0 ]; then
    echo "  (app-widgets-selftest neither PASS nor FAIL detected — advisory only)"
fi
# Umbrella requires the widget library sub-test; if sub PASS is zero
# but umbrella > 0, that's a wiring bug in the bringup aggregator.
if [ "$pd_umbrella" -gt 0 ] && [ "$pd_widgets" -eq 0 ]; then
    echo "  !! umbrella PASS without app-widgets sub-test (bringup aggregator wiring bug)"
    rc=1
fi

hr
echo "IDIOM AUDIT (kernel/util wave-1)"
# The idiom-audit phase-1 wave-1 PR (kernel/util Result migration) emits
# one gate sentinel from ResultSelfTest()'s PASS path. Its presence proves
# the migrated kernel/util code is still on the live boot path; its absence
# means either ResultSelfTest() regressed or the boot died before it ran.
ia_wave1=$(gc '\[idiom-audit-selftest\] PASS \(wave-1\)')
echo "  wave-1=${ia_wave1}"
if [ "$ia_wave1" -eq 0 ] && [ "$selftests_built" -eq 0 ]; then
    echo "  (sentinel not expected: build flavor has no +selftests)"
elif [ "$ia_wave1" -eq 0 ]; then
    echo "  !! [idiom-audit-selftest] PASS (wave-1) sentinel missing (ResultSelfTest regressed OR boot died before it)"
    rc=1
fi

wp_pass=$(gc '\[workpool-selftest\] PASS')
if [ "$wp_pass" -eq 0 ] && [ "$selftests_built" -eq 0 ]; then
    echo "  (workpool sentinel not expected: build flavor has no +selftests)"
elif [ "$wp_pass" -eq 0 ]; then
    echo "  !! [workpool-selftest] PASS sentinel missing (WorkPoolSelfTest regressed OR boot died before it)"
    rc=1
fi

hr
echo "LOCKDEP"
ANALYZE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
invn=$(gc 'lockdep : inversion detected')
if [ "$invn" -gt 0 ]; then
    echo "  $invn inversion warning(s); distinct ordered (newly-acquired already-held) pairs:"
    bash "${ANALYZE_DIR}/lockdep-pairs.sh" --list "$LOG" | sed 's/^/    /'
else
    echo "  no inversions recorded"
fi

hr
echo "LOCKDEP GATE (same parser + allowlist as CI)"
if ! bash "${ANALYZE_DIR}/lockdep-pairs.sh" --check "$LOG"; then
    echo "  !! lockdep gate failed (inversion / kind-cross / class collision outside tools/test/lockdep-allowlist.txt)"
    rc=1
fi

hr
echo "KPATH (code path execution ledger)"
# KPath emits one structured sentinel at smoke completion:
#   [kpath] visited=N/M (P%) cats=site:a/b syscall:c/d vector:e/f initcall:g/h probe=i fix=j
# Parse the line and surface visited% + per-category visited counts.
# When the line is absent the ledger never reached EmitBootSummary —
# either smoke completion didn't fire (boot hung earlier) or KPath
# init was skipped. Either case is an advisory; the hard-fault and
# completion gates above already cover the underlying problem.
kpath_line=$(grep -aoE '\[kpath\] visited=[0-9]+/[0-9]+[^[:cntrl:]]*' "$LOG" | tail -1)
if [ -n "$kpath_line" ]; then
    echo "  ${kpath_line}"
    # No floor on the overall visited%: 512 of its denominator is the
    # whole syscall (256) and vector (256) table, of which a boot touches
    # a few dozen at most, so the figure tracks the profile, not health.
    # A bringup boot (no ring 3) sits at 19% (e.g. 130/664 with
    # syscall:13/256 vector:13/256) in every bringup log checked from
    # 2026-12-06 on; ring3 / pe-winapi reach 29-30%. A fixed "< 20%" alarm
    # therefore fired on every healthy bringup boot. Per-site regressions
    # are the job of tools/test/kpath-coverage.sh against a baseline TSV.
    # The one count with a known-correct value on every profile is the
    # initcall view: every registered initcall runs on every boot
    # (CLAUDE.md "Every initcall must run"; a failing initcall halts its
    # phase, core/init.h), so a shortfall at smoke completion is real.
    # Advisory only, like the rest of this section.
    ic=$(echo "$kpath_line" | grep -aoE 'initcall:[0-9]+/[0-9]+' | head -1)
    if [ -n "$ic" ]; then
        ic_ran=${ic#initcall:}
        ic_ran=${ic_ran%/*}
        ic_total=${ic#*/}
        if [ "$ic_ran" -lt "$ic_total" ]; then
            echo "  !! kpath: only ${ic_ran}/${ic_total} registered initcalls ran (a phase stopped early, or this is a mid-boot panic summary)"
        fi
    fi
else
    echo "  (no [kpath] sentinel — ledger did not emit summary)"
fi

hr
echo "STRESS / LOADTEST (if present)"
if g -q '\[stress\] (start|arming)|LOADTEST:'; then
    g '\[stress\] (arming|start|pre|done)|LOADTEST:|workers spawned:|elapsed ticks:|iterations:|ctx switches:|idle ticks:|window complete' \
      | grep -aoE '\[stress\][^[:cntrl:]]*|LOADTEST:[^[:cntrl:]]*|(workers spawned|elapsed ticks|iterations|ctx switches|idle ticks):[ ]*[0-9]+' \
      | tail -16 | sed 's/^/  /'
    g -q '\[stress\] done' || { echo "  !! stress driver did not emit [stress] done (window unfinished — timeout / hang)"; rc=1; }
else
    echo "  (no stress/loadtest run in this log)"
fi

if [ "$strict_warnings" -eq 1 ]; then
    hr
    echo "WARNINGS, ERRORS, CRITICAL (strict)"
    if [ ! -r "$WARN_ALLOWLIST" ]; then
        echo "  !! allow list unreadable: $WARN_ALLOWLIST"
        rc=1
    else
        # Comment and blank lines of the list are not patterns: an empty
        # pattern would match, and so excuse, every line. The [E] filter above
        # (errn_skip) covers self-test scaffolding and is not applied here.
        unexplained=$(sed 's/\x1b\[[0-9;]*m//g' "$LOG" | grep -a '\[[WEC]\] ' \
                      | grep -avE -f <(grep -vE '^[[:space:]]*(#|$)' "$WARN_ALLOWLIST"))
        if [ -n "$unexplained" ]; then
            echo "  !! unexplained [W]/[E]/[C] line(s):"
            printf '%s\n' "$unexplained" | head -20 | sed 's/^/     /'
            rc=1
        else
            echo "  none beyond the allow list"
        fi
    fi
fi

hr
echo "verdict: $([ "$rc" -eq 0 ] && echo 'OK — completed, no non-deliberate failure' || echo 'ATTENTION — see !! lines above')"
exit "$rc"

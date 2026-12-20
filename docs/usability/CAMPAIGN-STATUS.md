# DuetOS Usability Campaign — Status & Resume Point

**Campaign ran 2026-06-07 → 2026-06-08. Status last reviewed 2026-12-19
against `main`.** The campaign's work is on `main`; there is no campaign branch
to resume from. The campaign spec and plan were deleted from `main` on
2026-06-11 once the work had landed (commit `5fb552e32`); they are still in git
history. The durable record is:

- `docs/usability/rubric.md` — grading bar (peer-OS bar + Win32 fidelity).
- `docs/usability/findings.md` — **authoritative per-finding status**. If this
  page or the evaluation report disagrees with it, `findings.md` wins.
- `docs/usability/2026-06-07-evaluation.md` — synthesis report and re-run
  commands (§6).

## Phases (all complete)

| Phase | Status | Artifact |
|-------|--------|----------|
| T-1 Bring-up | done | golden baseline (`docs/usability/baseline/`), `boot-log-analyze` rc=0 |
| E-2 Research rubric | done | `docs/usability/rubric.md` |
| T-3/T-4 Chaos + explore drivers | done | `tools/test/drivers/` (chaos-gui/pe/syscall, chaos-shot-probe, explore-app, explore-settings) |
| T-5 Orchestrator | done | `tools/test/usability-campaign.sh` (+ `DUETOS_SMP` pass-through) |
| E-6 Exploration | done | 24 apps, 266 screenshots (`docs/usability/screenshots/`), F-010..F-042; quarantined apps re-graded after the F-002 fix |
| E-7 Chaos/stress | done | solo + maxchaos + extreme (SMP8) + loop; surfaced F-040 and F-050 |
| E-8 Fixes (2026-06-07) | done | 11 fixed/extended, 4 filed (+ the F-019 date sub-part), F-011 corrected |
| Backlog pass (2026-06-08) | done | every filed and open finding implemented or closed by verification |
| E-9 Synthesis | done | evaluation report + wiki sync |

## Headline

The OS core is robust: no triple-fault or state corruption across ~30
exploration boots and SMP8 combined chaos, and OOM is graceful. The one real
crash (F-050) was intermittent, load-induced and caught by the trap-recursion
guard; it was fixed in the 2026-06-08 backlog pass. E-8 landed 11
fixes/extensions and the backlog pass cleared the rest; each app "flaw"
narrated a deeper defect.

## Final finding status

- **Fixed / extended in code:** F-001, F-002, F-010, F-012, F-013, F-014, F-015,
  F-016, F-017, F-018, F-019, F-020, F-021, F-022, F-023, F-024, F-025, F-026,
  F-027, F-028, F-029, F-030, F-031, F-032, F-034, F-035, F-036, F-037, F-041,
  F-050, F-051.
- **Resolved without its own code change:** F-003 (symptom of F-002), F-033 and
  F-042 (verified working).
- **Not a bug:** F-011 (misread; disproving it surfaced F-051).
- **F-050 (timer-IRQ preemption livelock) — fixed 2026-06-08:** nesting-defer
  in `kernel/arch/x86_64/traps.cpp` behind the runtime kill-switch
  `g_timer_nest_defer_enabled`. The defer path fires under load with 0 recursion
  panics across the soak. The bug was ~1/4 intermittent, so the soak cannot prove
  its absolute absence; the recursion guard still bounds any residual to a clean
  panic.
- **F-040 — closed 2026-12-20 (misattributed):** its only evidence,
  `selftest-42` stuck 0x65 ticks, is the soft-lockup self-test's deliberate
  sentinel, which is printed on every self-test boot. It is not a hung-task
  report, and neither detector can panic. The BSOD in that run has no recorded
  cause. The re-check (3 `chaos resource` rounds plus a calendar session) was
  clean; details in `findings.md`.

**Net: 0 open findings within the campaign scope.**
That covers the 24 graded apps only — it is not a claim that the desktop UX is
complete (next section).

## Not yet evaluated

Surfaces that landed after the campaign were never graded against the rubric:
accessibility / screen reader, i18n / locale, IME input, the on-screen keyboard,
the quick launcher / command palette, and multi-user session switching. They
are listed with code locators in `docs/usability/findings.md` → "Not yet
evaluated" (no F-ids until a grading pass produces evidence). The Win32/NT
fidelity of the PE surface was also out of scope (evaluation §2).

## How to resume

1. Work from current `main` (or a session branch rebased on it).
2. Install the live-boot toolbox per `wiki/tooling/Dev-Host-Setup.md`.
3. Build: `cmake --preset x86_64-debug`, then
   `cmake --build build/x86_64-debug --parallel "$(nproc)"`.
4. Probe this host's VM capacity with
   `bash tools/test/usability-campaign.sh capacity` (MAX_VMS=6 was the campaign
   host's result), then use the re-run commands in
   `docs/usability/2026-06-07-evaluation.md` §6. Triage every boot with
   `tools/test/boot-log-analyze.sh` (rc=0 = healthy).
5. Read this page, then `findings.md`, then the evaluation report.
6. Before committing edits to these docs, run `tools/test/check-doc-paths.sh`
   (exit 0 required).

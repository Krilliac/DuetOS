# DuetOS Usability & Robustness Campaign — Evaluation

**Date:** 2026-06-07 (status reconciled with `findings.md` after the 2026-06-08
backlog pass; last reviewed 2026-12-19) · **Campaign branch (historical):**
`claude/usability-campaign` — its work is on `main`. · **Campaign rig:** Ryzen
7840HS (WSL2) + QEMU/OVMF (TCG), `x86_64-debug`, MAX_VMS=6.

Grading bar: `docs/usability/rubric.md`. Evidence ledger:
`docs/usability/findings.md`. Status/resume point:
`docs/usability/CAMPAIGN-STATUS.md`. Screenshots:
`docs/usability/screenshots/<app>/`. (The campaign spec and plan were deleted
from `main` on 2026-06-11 once the work had landed, commit `5fb552e32`; they are
still in git history.)

> **Status authority.** `findings.md` is the authoritative per-finding status.
> Where this report and `findings.md` disagree, `findings.md` wins and this
> report is the bug. Rows below were transcribed from it, not re-verified.

This document is the Phase-5 synthesis: what the campaign graded, what it fixed,
extended, filed, and the verdict against peer OSes.

> **Update 2026-06-08 — backlog fully implemented.** The original campaign fixed
> the high-value findings and *filed* the rest (items needing a subsystem that
> didn't exist + the long tail of Low cosmetics). A follow-up pass then
> **implemented the entire remaining backlog** — including the four filed
> "needs-a-subsystem" items, which turned out to be achievable:
> - **F-029 resolution selector** — REAL runtime modeset via virtio-gpu scanout
>   re-setup + 10s revert-timeout (the display is virtio-gpu, not the std-vga the
>   filing assumed; the tree already had a virtio-gpu driver). Verified:
>   screendump dims actually changed 1024×768→1280×720, coherent desktop, auto-revert works.
> - **F-030 master volume** — software gain stage in the audio backend + level
>   bar + `SESSION.CFG` persist.
> - **F-010 calculator decimals** — fixed-point (×10⁶, no FPU) engine; `1/4=0.25`.
> - **F-050 timer livelock** — the nesting-defer fix, shipped behind a runtime
>   kill-switch (`g_timer_nest_defer_enabled`), defer path exercised 7–14× per run.
>
> Plus every Low/Medium item: F-012, F-013, F-014, F-015, F-017, F-019(date),
> F-020, F-021, F-023, F-027, F-031, F-033, F-035, F-036, F-037, F-041, F-042,
> F-051, F-001. **Net: 0 open findings remain except F-040** (open watch-item:
> intermittent hung-task, likely the F-050 root; closed 2026-12-20 as
> misattributed, see `findings.md`). F-033/F-042 were resolved by
> verification; all others by code (F-036 was a real prompt-leak fix, not a
> symptom of F-002). All 18 follow-up commits boot **green together** (rc=0,
> 233 self-tests OK, 0 non-deliberate failures). §1–§3 and §5 below are
> reconciled to this post-backlog state; the original 2026-06-07 dispositions
> survive only as labelled history in §3.

---

## 1. Headline

- **The DuetOS core is robust.** Across ~30 exploration boots, four chaos
  vectors (gui/pe/syscall/resource) run solo + combined, SMP8 extreme load, and
  a memory-pressure sweep, the OS **never triple-faulted and never corrupted
  state** (apart from the two intermittent panics recorded as F-040 and F-050,
  sessions ended with `boot-log-analyze` rc=0 and 233 self-tests OK; OOM at
  65 GiB was graceful). The one root-caused crash (F-050) is intermittent, load-induced,
  and **caught by the trap-recursion guard as a controlled panic** — bounded
  blast radius, no data safety risk. It was root-caused on 2026-06-07 and fixed
  on 2026-06-08 (timer-IRQ nesting-defer in `kernel/arch/x86_64/traps.cpp`,
  kill-switch `g_timer_nest_defer_enabled`); because the bug is intermittent the
  soak proves the defer path fires under load with 0 recursion panics, not its
  absolute absence. F-040 stays an open (watch) item (closed 2026-12-20 as
  misattributed, see `findings.md`).
- **Every app "flaw" narrated a deeper, real defect** rather than a cosmetic
  nit — a kernel net-stack counter bug (F-034), a font-signedness bug (F-016), a
  WM focus-mode bug (F-032), a hit-test dead-zone (F-028), a missing subsystem
  accessor (F-024). Fixing the app surfaced the system bug behind it.
- **Original pass (2026-06-07): 11 findings fixed/extended, 4 filed (+ the F-019
  date sub-part), 1 corrected as a misread. 2026-06-08 follow-up: every filed and
  open finding implemented or closed by verification** — see §3 and
  `findings.md`. Fixes were held to the cited rubric bar.

---

## 2. Per-surface grades (against `rubric.md`)

Grade key: **meets** / **partial** / **missing** / **broken** (native apps).
A criterion graded `meets` is a coverage tick; `partial`/`missing`/`broken`
produced a finding. Grades reflect the post-backlog state on `main` (2026-06-08
follow-up included), transcribed from `findings.md`.

| Surface | Grade | Notes (post-backlog) |
|---------|-------|----------------------|
| **calculator** | meets | Decimal display correct (F-011 was a misread). Fixed-point decimal engine (×10⁶, no FPU) with a `.` key — `1/4 = 0.25` (F-010); CE distinct from C (F-012); long values clipped with a `>` overflow marker (F-051); divide-by-zero → `ERR` covered by the self-test (F-013). |
| **notes** | meets | Editor + FAT32 persist. Unsaved-changes dialog legible with Discard/Cancel labels (F-014); filename + dirty marker in the status bar (F-015). |
| **calendar** | meets | Today highlighted, grid aligned, prev/next, today-button, add-event modal. |
| **clock** | meets | Live time, uptime panel. |
| **charmap** | meets (1 font) | Latin-1 glyphs render (F-016); Unicode name shown for the selected glyph (F-017). No font selector — the system ships a single 8×8 font, so a selector would have nothing to select. |
| **files** | meets | Subdir descent + parent-ascent + back/forward + type-ahead (F-018, F-019). Date column visible in CI since the image builder stamps deterministic FAT timestamps. Multi-select/rename remain coverage gaps. |
| **trash** | meets | Restore (F4 / right-click), permanent delete (Del+Y), Empty (F5+Y), all backed by the real FAT32 `/TRASH/` directory (F-020). |
| **hexview** | meets | Dual-pane hex+ASCII; `O` open-by-path dialog and `G` go-to-offset, hex or decimal (F-021). |
| **imageview** | meets | Decodes PNG/JPEG/BMP/TGA, fits to chrome. |
| **settings/display** | meets | Runtime resolution selector (virtio-gpu scanout re-setup) with a 10 s revert-timeout (F-029). Wallpaper picker out of scope. |
| **settings/sound** | meets | Software master-volume gain stage, level bar, ±5% steps, mute, persisted to `SESSION.CFG` (F-030). Audible output unverified (no HDA on the host). |
| **settings (nav)** | meets | Tab-strip clicks switch panels (F-028). NTP toggle wired to the real NTP client, mouse button-swap, both persisted (F-031). |
| **sysmon** | meets | Live CPU sparkline + numeric readout (F-022); per-core breakdown via `SchedStatsReadCpu` (F-023). |
| **taskman** | meets | **Per-process MEM column + clickable column-header sort with asc/desc indicator** (F-024, F-025). |
| **devicemgr** | meets | NAME + STATUS + DRIVER columns (F-026, class-inferred); collapsible per-class tree (F-027). |
| **terminal** | meets | Live shell mirror. Prompt-leak echo fixed — a separate root from F-002, in `ShellRedrawAfterLogLine` (F-036); Ctrl+C cancels the line and is advertised (F-037). |
| **browser** | meets | HTTP fetch/render; address bar auto-focuses on open (F-032); taskbar button verified present, no code change (F-033). |
| **netstatus** | meets | Bound interfaces + IP/gateway/DNS/DHCP (F-034); full header row fits — narrower counters + 720 px window (F-035). |
| **firewall** | meets | Enable/disable + rule list + add/remove. |
| **help / about / notify_center / gfxdemo / logview** | meets | Real windows (quarantine cleared post-F-002). Help scrollbar + arrow/page/wheel scroll (F-041); notify dismiss verified (F-042). |
| **WM observability** | meets | `[win] create` / `[win] destroy` sentinels for every window, so the chaos-pe spawn/teardown tally works (F-001). |

### Win32 / NT fidelity (PE surface)

**No Win32-Surface-Status rows changed this campaign.** All fixes — the E-8
phase and the 2026-06-08 follow-up — were in native DuetOS kernel apps and kernel
subsystems (WM focus/sentinels, net stack, mm/sched accessors, FAT32, fonts,
audio gain, virtio-gpu scanout, timer-IRQ preemption) — none touched the PE/NT
thunk surface. The rubric's candidate divergence table (`GetEnvironmentVariableW`,
`atoi`, `_CxxThrowException`, etc.) remains **unverified-against-live** and stays
as candidate divergences to confirm in a dedicated PE-fidelity pass. The embedded
smokes that would exercise them sit behind an `if (!emulator)` gate in
`kernel/proc/ring3_smoke.cpp`, so QEMU CI never runs them.

---

## 3. What was fixed / extended / filed / corrected

### Fixed (root-caused, signal re-verified, screenshot-confirmed)

| Finding | Surface | Root cause | Commit |
|---------|---------|-----------|--------|
| F-002 | keyboard | VBox auto-repeat suppressor ran on every host → dropped fast same-key bursts. Gated to VBox. | `58cef239` |
| F-016 | charmap | `Font8x8Lookup(char)` signed-char → bytes 0x80–0xFF negative → all Latin-1 fell to notdef. Read as `u8` + 96-entry Latin-1 table. | `45fba86c` |
| F-034 | netstatus | `g_interface_count` set once from `NicCount()` (0 at init); async bind never bumped it. Bind now advances the count. | `693a083f` |
| F-018 | files | `FilesFeedChar` dispatched bare letters to view-switch shortcuts before type-ahead. Letters now drive a prefix type-ahead; view-switches stay on toolbar; destructive → Delete/F5. | `fcddc4d5` |
| F-024 | taskman | No per-process memory surfaced. Added `mm::AddressSpaceUserPageCount` → `SchedTaskInfo.mapped_pages` → MEM column. | `5149bac7` |
| F-025 | taskman | Sort was S-key only. Added clickable column headers + asc/desc indicator. | `5149bac7` |
| F-028 | settings | 2px hit-test dead-zone at top of tab strip + test-driver cursor-init offset (-6,-10). Both fixed. | `8876128d` |
| F-032 | browser | Opened in `Mode::View` so keys hit single-letter shortcuts, not the URL field. Focus URL on open from both launch paths. | `1b149e9d` |

### Extended to the rubric bar

| Finding | Surface | Extension | Commit |
|---------|---------|-----------|--------|
| F-022 | sysmon | Live CPU% sparkline + numeric readout (its namesake feature). | `d360c415` |
| F-019 | files | Subdir descent + parent-ascent + `[`/`]` history + date column (visible in CI since the 2026-06-08 `make-gpt-image.py` timestamp fix). | `9521061f` |
| F-026 | devicemgr | NAME (vendor+subclass) + STATUS (OK/no-driver) + DRIVER (class-inferred). | `79b3f707` |

### Filed on 2026-06-07 — all implemented in the 2026-06-08 follow-up

| Finding | Why it was filed (2026-06-07) | Resolution (2026-06-08) |
|---------|-------------------------------|-------------------------|
| F-050 | timer-IRQ preemption livelock; risky timer-path change, no reproducer | **fixed** — a timer IRQ at `IrqNestDepth() > 1` sets need-resched and skips `Schedule()`; kill-switch `g_timer_nest_defer_enabled` (`kernel/arch/x86_64/traps.cpp`) |
| F-029 | assumed no runtime GPU mode-set path (the display is actually virtio-gpu) | **fixed** — `VirtioGpuResetScanout` + `FramebufferRebindExternal` + 10 s revert-timeout |
| F-030 | audio backend was a v0 fixed mixer with no gain stage | **fixed** — software master gain in the `WritePcm*` producer paths + `SESSION.CFG` persist |
| F-010 | calculator engine was end-to-end signed `i64` | **fixed** — fixed-point (×10⁶) engine with overflow-guarded mul/div |
| F-019 (date sub-part) | CI FAT image stamped zero timestamps | **fixed** — `tools/qemu/make-gpt-image.py` stamps deterministic FAT timestamps |

### Corrected

- **F-011** — reclassified **not-a-bug** (misread). The calculator's large green
  display *is* decimal (`calc-digits.png`: `987654321`); the grader mistook the
  deliberate hex/bin/oct preview band. Disproving it surfaced **F-051** (Low;
  fixed 2026-06-08 — display clipped with a `>` overflow marker).

### Open on 2026-06-07 — closed in the 2026-06-08 follow-up

All of these are closed; root cause and evidence for each live in `findings.md`.

- **Fixed by code:** F-001, F-012, F-013 (divide-by-zero self-test arm), F-014,
  F-015, F-017, F-020, F-021, F-023, F-027, F-031, F-035, F-036 (prompt-leak in
  `ShellRedrawAfterLogLine` — *not* the F-002 root), F-037, F-041, F-051.
- **Closed by verification (no code change):** F-033, F-042.
- **Remaining:** only F-040, an open (watch) item — intermittent hung-task under
  load, likely the F-050 root; tracked in `CAMPAIGN-STATUS.md`. (Closed
  2026-12-20 as misattributed: its evidence line is the soft-lockup self-test's
  sentinel. See `findings.md`.)

---

## 4. Coverage map

- **24 desktop apps** explored, **266 baseline screenshots** + per-fix
  verification captures (`docs/usability/screenshots/`).
- **Every app** has ≥1 screenshot set and a grade against every applicable
  rubric criterion. No app was silently skipped.
- **Chaos:** 4 vectors × solo + combined (maxchaos) + extreme (SMP8) + loop
  (to 2 dry rounds) + host-side fuzz + mem/SMP sweeps.
- **Coverage gaps (honest):** interaction-dependent criteria that the generic
  explore driver can't drive (multi-select, rename, kill-process confirm,
  apply+persist round-trips) remain partially unverified — recorded as a
  coverage gap, not graded pass/fail. The new `EXPLORE_KEYS` driver knob (this
  campaign) closes part of this by allowing app-specific key sequences +
  intermediate `shot` captures.

---

## 5. Comparison verdict vs peer OSes

- **vs SerenityOS / Haiku (native desktop bar):** DuetOS now meets the
  *navigation* bar these set for a file manager — subdirectory descent, parent
  ascent, back/forward, and type-ahead (F-018/F-019) — which were the biggest
  gaps. taskman reaches the Haiku ProcessController / Windows Task Manager bar
  for *observability* (live per-process CPU% + memory + column sort), though
  admin actions (kill-priority, etc.) lag. Settings reaches the discoverability
  bar (tab clicks work) and, since the 2026-06-08 follow-up, apply + persist for
  display (resolution with revert-timeout) and sound (master volume).
- **vs Windows/Win32 (fidelity):** unchanged this campaign — the PE thunk
  surface wasn't touched. The candidate-divergence list stands as the backlog
  for a dedicated fidelity pass.
- **Robustness vs all three:** DuetOS's *core* robustness under combined chaos
  + SMP8 (no triple-fault, graceful OOM, guard-bounded panic) is the campaign's
  strongest result — the failures found were app-surface and recoverable, not
  kernel-fatal.

---

## 6. Re-run instructions

All commands run from the repository root on a Linux dev host with the
live-boot toolbox installed (QEMU/OVMF/GRUB/xorriso/mtools — see
`wiki/tooling/Dev-Host-Setup.md`):

```bash
# configure + build
cmake --preset x86_64-debug
cmake --build build/x86_64-debug --parallel "$(nproc)"

# capacity probe (re-run per host; MAX_VMS=6 was the campaign host's result)
bash tools/test/usability-campaign.sh capacity

# explore one app (icon or startmenu launch; EXPLORE_KEYS drives interaction)
EXPLORE_APP=taskman EXPLORE_LAUNCH=startmenu EXPLORE_KEYS="shot,s,shot" \
  EXPLORE_SHOT_DIR="$PWD/build/x86_64-debug/shots" \
  bash tools/test/desktop-qmp-session.sh dev tools/test/drivers/explore-app-driver.py

# verdict (rc=0 = healthy)
bash tools/test/boot-log-analyze.sh build/x86_64-debug/sess-dev.serial.log; echo "rc=$?"

# chaos (solo / combined / extreme)
bash tools/test/usability-campaign.sh chaos    syscall 75
bash tools/test/usability-campaign.sh maxchaos 90
bash tools/test/usability-campaign.sh extreme  120
```

**Screenshot tip:** write shots under `build/` (persistent), not `/tmp` — the
campaign's WSL2 host cleared `/tmp` on idle shutdown and lost captures. Convert
PPM → PNG with `pnmtopng` before committing to `docs/usability/screenshots/`.

---

## 7. Committed tooling (reusable)

- `tools/test/usability-campaign.sh` — orchestrator (capacity / explore / chaos
  / maxchaos / extreme), scales to MAX_VMS.
- `tools/test/drivers/explore-app-driver.py` — per-app exploration; `EXPLORE_KEYS`
  (this campaign) drives app-specific key sequences + `shot` tokens for
  intermediate captures.
- `tools/test/drivers/explore-settings-driver.py` — settings tab/panel driver
  (cursor-init fixed this campaign).
- `tools/test/drivers/chaos-{gui,pe,syscall}-driver.py`, `chaos-shot-probe.py` —
  chaos vectors.
- `tools/test/check-doc-paths.sh` — fails if a `docs/usability/*.md` page names a
  repo path that does not exist or a host-specific checkout path; run it before
  committing edits to these docs.

---

*End of evaluation. Authoritative per-finding status: `docs/usability/findings.md`.
Campaign status, F-040 (closed 2026-12-20) and the not-yet-evaluated surfaces:
`docs/usability/CAMPAIGN-STATUS.md`.*

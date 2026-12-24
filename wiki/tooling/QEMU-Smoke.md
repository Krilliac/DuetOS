# QEMU Smoke Tests

> **Audience:** All contributors
>
> **Execution context:** Host (QEMU child process + serial log on stdout)
>
> **Maturity:** Stable — profile matrix; isa-debug-exit + serial spinlock

## Overview

`tools/qemu/run.sh` is the canonical interactive launcher. The verdict-bearing
"did it boot?" gate is `tools/test/ctest-boot-smoke.sh`: it launches QEMU
through `run.sh`, captures the serial log, and requires the complete sentinel
set with no forbidden signatures. Release CI runs that gate in required mode,
where missing prerequisites and timeouts fail instead of skipping, then runs
the release binary's `bringup` profile through GRUB + Multiboot2 as a second
required check.

```bash
DUETOS_TIMEOUT=30 tools/qemu/run.sh build/x86_64-debug/duetos.iso
```

## Profile Matrix

The smoke harness was redesigned from a monolithic single-job into
**per-profile parallel jobs** — one job per kernel smoke profile:
`bringup`, `ring3`, `pe-hello`, `pe-winapi`, `pe-threads`, `pe-winkill`,
`linux`, `browser` and `cancellation-smp` at 4 vCPUs, plus `bringup` and
`cancellation-smp` at 2. Each job is isolated from the others and reports
its result through a structural sentinel (`[smoke] profile=<name>
complete`) on the serial log so CI can grep the stream and assert
pass/fail.

`tools/test/verify-boot-verdict.py` matches that sentinel as a whole
line, so every CI-grepped serial line must be written atomically: wrap
a multi-call `SerialWrite` chain in one `arch::SerialLineGuard`. The
completion sentinel also starts with `\n` inside its guard, so a partial
line left by some other unguarded writer cannot prefix it. A sentinel
that shares its line with other output fails as `malformed_completion`
rather than `missing_completion` (pinned by
`tools/test/test-serial-sentinel-line-atomicity-contract.py`).

A script that reads the log **while the guest runs** sees lines that are still
being written: COM1 is slow, and one kernel line is many writes. Waiting for a
fixed string is safe; taking a value out of a line, or deciding by what a line
lacks, is not until its newline is there. Shell scripts use `finished_line` and
`finished_lines` from `tools/test/guest-log.sh`, Python ones match up to the
`\n` (pinned by `tools/test/test-guest-log-reading-contract.py`, which runs the
real scripts against a guest that stops inside the line).

The profile jobs boot the hybrid ISO through GRUB + Multiboot2; none
exercises the experimental direct `BOOTX64.EFI` loader. The separate
`duetos-uefi-smoke` test boots `BOOTX64.EFI` under OVMF and checks every
loader phase and the kernel's `entry_uefi` handoff; it is optional, not a
required gate.

The CTest entry point is:

```bash
tools/test/ctest-boot-smoke.sh build/x86_64-debug   # ctest -R duetos-boot-smoke
```

That comprehensive boot (`boot=desktop autologin=1 pe-smokes=1`, no smoke
profile) has **no completion sentinel** and never calls `TestExit`, so QEMU
always runs for the whole inner `DUETOS_TIMEOUT` (default 600 s) and the log is
graded after it exits. Reaching the timeout is the normal end of a passing run;
it becomes an environment skip only when a signature is still missing. On a
KVM host every expected signature is present about 30 s in (Node1,
x86_64-debug KASAN+UBSAN, 2026-12-15), so a shorter `DUETOS_TIMEOUT` (60 s or
more) is fine for a quick local check; the full window is also a soak for late
forbidden signatures.

The winkill guard reads the scheduler's exit line instead of forbidding a
fixed substring. Every ring-3 exit, a clean `ExitProcess` included, is logged as
`[sched] finalizing task cancellation ... name="ring3-winkill" reason=<KillReason>`;
only `reason=ExplicitExit` passes, and any other reason (or a
`[ring3] pe reject` line) fails the smoke.
`tools/test/test-boot-smoke-winkill-guard-contract.py` pins the guard against
`KillReasonName` and the kernel's line format.

## Key Knobs

- `DUETOS_TIMEOUT=N` — overall timeout in seconds.
- `DUETOS_SETTLE=N` — extra seconds to wait after the boot completes
  before snapshotting the framebuffer (used by
  `tools/qemu/screenshot-theme.sh`).
- `DUETOS_BOOT_WAIT_SECS=N` — `screenshot.sh` polling budget for the
  boot marker (default 600). Bump under TCG-only hosts where the
  ~9:1 wall:guest ratio pushes the marker past that.
- `DUETOS_BOOT_MARKER="..."` — override the boot-complete marker
  `screenshot.sh` greps for (default `bringup-complete`). The
  default fires once every subsystem including the compositor has
  composed, well before the post-bringup PE smoke spawns settle.
- `DUETOS_GRUB_ENTRY=N` — `screenshot.sh` navigates the GRUB
  menu to entry N before booting (Home, then N down-arrows: GRUB
  opens the menu on the default entry, so N is absolute only after
  Home). Use the `(autologin)` entries (5/6 for Classic/Slate10,
  10/11 for Amber/Duet) to skip the login gate and capture the
  composed desktop.
- `DUETOS_AUTOLOGIN=1` — `run.sh` boots a sidecar ISO with
  `boot=desktop autologin=1` and no other arguments. Plain `run.sh`
  boots the canonical ISO's default entry, entry 9, which is the
  login-gated Duet desktop (the default never carries `autologin=1`;
  `tools/test/test-grub-default-entry-contract.py`).

- `DUETOS_QMP=0` — disable the QMP control socket (default on). When
  on, `run.sh` exposes `build/<preset>/qmp.sock`; query it without
  disturbing the serial log or a live GDB session via
  `tools/qemu/qmp.sh status | screenshot <out.ppm> | quit`.
- `--vfio <BDF>` / `DUETOS_VFIO=<BDF>[,<BDF>...]` — attach one or more real
  host PCI devices bound to `vfio-pci` (Route A hardware testing; native Linux
  with KVM + IOMMU only). `DUETOS_VFIO_ALLOW_STORAGE=1` opts in to passing a
  disposable mass-storage controller. See
  [Hardware Passthrough](Hardware-Passthrough.md).
- `DUETOS_BOOT_STALL=<phase>|smoke-tail` — debug injection: `run.sh`
  bakes `boot-stall=<value>`. A `<phase>` value (`earlycon physmem
  paging heap idt apic time percpubsp sched smp drivers vfs userland`)
  wedges that `core::Phase`'s `BootPhaseEnter` — demonstrates ladder
  localisation (the log stops at `[boot] phase=<phase> begin`).
  `smoke-tail` is the watchdog proof: it deterministically exercises
  the structured STUCK → `TestExit` → harness-decode path (see the
  watchdog GAP below for why a `<phase>` value cannot prove it under
  a smoke profile).

See the script header for the full env-var list.

## Cancellation SMP oracle

The `cancellation-smp` profile is the deterministic runtime gate for the
process termination tombstone and cancellation-safe residual IPC unwind. It
runs only after SMP and Userland bring-up, admits process-backed ring-0 test
workers, and races these exact boundaries:

- process kill against additional Task publication;
- KMutex owner release against waiter cancellation;
- IOCP finite timeout against waiter cancellation;
- message-port handle close against waiter cancellation;
- process kill against a reader that waits for a key (`stdin-kill`).

Every control gate and recovery wait is bounded. The profile fails closed on a
missing unwind, unexpected linearization, leaked Process/KObject reference, or
wrong online-CPU count. A passing run ends with the exact marker
`[cancel-smp] PASS cpus=N cases=5` before the ordinary profile-complete marker.

Run both supported SMP verdict legs from the Linux build host:

```bash
DUETOS_EXPECTED_CPUS=2 DUETOS_SMP=2,sockets=1,cores=2,threads=1 \
  tools/test/profile-boot-smoke.sh cancellation-smp build/x86_64-debug

DUETOS_EXPECTED_CPUS=4 DUETOS_SMP=4,sockets=1,cores=2,threads=2 \
  tools/test/profile-boot-smoke.sh cancellation-smp build/x86_64-debug
```

## Domain-fault profile

`domain-fault` proves fault containment end to end: the synthetic
`selftest.inject` driver domain takes a kernel #GP inside its
extable-bound region, the trap dispatcher resumes it at the fixup label,
and the heartbeat dumps and restarts the domain. It needs a kernel built
with `-DDUETOS_INJECT_DOMAIN_FAULT=ON` in its own build dir; for this
profile only, the script boots the image in the build dir it is given
(other profiles keep `run.sh`'s `build/${DUETOS_PRESET}` default unless
`DUETOS_BUILD_DIR` is set):

```bash
cmake --preset x86_64-debug -B build/x86_64-debug-inject -DDUETOS_INJECT_DOMAIN_FAULT=ON
cmake --build build/x86_64-debug-inject --parallel "$(nproc)"
DUETOS_EXPECTED_CPUS=4 tools/test/profile-boot-smoke.sh domain-fault build/x86_64-debug-inject
```

Required: `[extable] recovered kernel trap vec=`, `=== DUETOS DOMAIN DUMP
BEGIN ===` and `[inject-domain] PASS (fixup + dump + heartbeat restart)`.
On an unflagged kernel the profile prints `[inject-domain] FAIL (kernel
built without DUETOS_INJECT_DOMAIN_FAULT)` and the smoke fails. The
injected fault's Error-level `selftest.inject : internal-invariant` log
line is expected; `[health] ESCALATE:` stays forbidden. Loop it with
`DUETOS_PRESET=x86_64-debug-inject tools/test/smoke-repro-loop.sh --until fail domain-fault 10`. See
[Kernel Modularization](../security/Kernel-Modularization.md).

## Hardware-passthrough profile (`hw-passthrough`)

`hw-passthrough` is a host-only alias in `tools/test/profile-boot-smoke.sh`
that boots the kernel's `bringup` profile with the host PCI devices listed in
`DUETOS_VFIO` attached via `vfio-pci`. It verifies the strict boot verdict,
refuses devices whose `vendor:device` collides with QEMU's emulated PCI
models (exit `1`), asserts each passed-through device's
`vid=0x000000000000<vvvv>(...) did=0x000000000000<dddd>` enumeration line plus
optional `;`-separated `DUETOS_HW_EXPECT` lines, and records matches in
`build/<preset>/smoke-hw-passthrough.devices`. Without `DUETOS_VFIO` or on a
misconfigured host it exits `2` (`SKIP`). Never included in CI; see
[Hardware Passthrough](Hardware-Passthrough.md).

## Emulator boot speed

Under QEMU TCG (no `/dev/kvm`) the wall:guest ratio is ~9:1, so a
30 s guest boot becomes ~5 min wall. The kernel takes two steps to
prioritise interactive use on emulators:

- The raw-serial `[tick-irq]` wedge-detection heartbeat in
  `kernel/arch/x86_64/timer.cpp` fires every 5 s (a release boot:
  once at 5 s, then every 60 s; see [Boot](../kernel/Boot.md)) instead of every
  1 s. Serial is the dominant slow path; the kheartbeat scheduler
  thread already provides the higher-resolution stats view.
- `boot=desktop` under an emulator skips the Ring3 / PE smoke
  spawns by default. The smokes are regression coverage that CI
  invokes explicitly via `smoke=<profile>`; the interactive
  desktop user pays minutes for tests they didn't ask for. Pass
  `pe-smokes=1` on the cmdline to re-enable them (CLI debug /
  regression workflow).

## Boot Observability

`kernel/diag/boot_observe.{h,cpp}` instruments the single
`core::RunPhase` choke point so every boot emits an ordered, parseable
phase ladder and, just before the smoke sentinel, a machine-readable
report. This replaces the old `diag::BootProgress` RDTSC-cycle markers
(deleted) and lets the harness localise a failure to a phase instead
of grepping a fragile multi-line signature list.

### Serial line ABI (stable; harness greps these)

```
[boot] phase=<name> begin
[boot] phase=<name> complete t=<ms> dur=<Nms|Nms(tsc)|Ncyc(pre-clock)|unknown>
[boot] phase=<name> FAIL ec=<hexbyte> err=<hex>
[boot] phase=<name> STUCK ec=<hexbyte> (init-wedge: no serial progress)
[boot-report] begin
[boot-report] phase=<name> dur_ms=<n|unknown>     (one per entered phase)
[boot-report] slow_step=<name> ms=<n>             (the ten slowest, longest first)
[boot-report] selftests pass=<n> fail=<n>
[boot-report] first_compose_ms=<n>             (from the first phase; omitted if unknown)
[boot-report] total_ms=<n|unknown>
[boot-report] result=pass|fail
[boot-report] end
```

A smoke profile prints the report just before its completion sentinel; a
boot with no profile prints it once, after "All subsystems online".

`total_ms` and `first_compose_ms` are both measured from the first phase's
TSC stamp, and the report converts pre-clock phase spans with the calibrated
TSC rate; all of them are `unknown` or omitted when there is no rate.

A `slow_step` is either an initcall (timed by `core::RunPhase`) or an
imperative bring-up step opened by `diag::BootStepMark` in
`kernel/core/boot_bringup.cpp`. A marked step ends at the next mark, the next
phase boundary or the report.

`fail` combines initcall-registry failures with `ProbeId::kBootSelftestFail` fires (including any out-of-band void `DUETOS_BOOT_SELFTEST(...)` or Pass-D umbrella failure), and `result=fail` emits whenever `fail > 0`.

`dur` carries one of four shapes:

  - `dur=<N>ms` — ms-clock was online at both endpoints (HPET / TSC
    clocksource registered). Highest fidelity.
  - `dur=<N>ms(tsc)` — ms-clock was online at finalize but NOT at
    enter; converted via the calibrated TSC cycle delta. Same
    accuracy on real hardware; less reliable under hypervisor TSC
    virtualisation.
  - `dur=<N>cyc(pre-clock)` — neither endpoint had a registered
    monotonic clocksource; phases run before `Phase::Time`
    (`TimekeeperInit`) finalise into this shape, with `<N>` the raw
    TSC cycle delta. Convert to ms post-hoc by dividing by the
    boot's calibrated `g_tsc_freq_hz`.
  - `dur=unknown` — neither HPET nor TSC was sampleable; rare,
    indicates a serious bring-up regression.

`t=0` lines are pre-`Phase::Time` finalisations (`time::MonotonicNs()`
returns 0 until `TimekeeperInit` registers HPET / TSC). A phase is
"active" from its `begin` until the next phase's `begin`; the last
phase is finalised by the report. The fix-journal / translator
structured summaries are emitted immediately above the report and
stay independently greppable.

### Hierarchical exit codes

`arch::TestExit(b)` makes QEMU exit `(b<<1)|1`; `b` stays ≤ 0x7F.
Top nibble = class, low nibble = `core::Phase` ordinal (0..12).
`profile-boot-smoke.sh` decodes `b=(rc-1)>>1` and prints a
phase-named message instead of timing out the full wall budget.

| Class | byte `b`   | QEMU exit     | Meaning                          |
|-------|------------|---------------|----------------------------------|
| Pass  | `0x10`     | `0x21` (33)   | smoke sentinel reached           |
| Hung  | `0x20\|ord`| `0x41`..`0x59`| watchdog: phase exceeded budget  |
| Fail  | `0x40\|ord`| `0x81`..`0x99`| a `RunPhase` callback returned Err |
| Panic | `0x70\|ord`| `0xE1`..`0xF9`| kernel panic (incl. boot selftest) |

Hung / Fail / Panic only `TestExit` under a smoke profile (a panic on a
machine without `isa-debug-exit` then ends as any other: watchdog
countdown, key wait); bare-metal
/ interactive boots keep BSoD-and-halt and the existing init-wedge
escalation.

### Hang watchdog

There is **no separate wall-clock budget** — the RunPhase boundaries
are too coarse and emulation-speed-dependent (the Sched→Smp span is
most of a boot), so a per-phase budget false-fires under TCG. Instead
the structured exit rides the **existing** init-wedge detector in
`kernel/arch/x86_64/timer.cpp`, which uses an environment-independent
*no-serial-progress* heuristic (~15 s of silent heartbeats while the
timer IRQ keeps firing). When that detector concludes the boot is
wedged it calls `diag::BootWatchdogOnWedge()`, which attributes the
wedge to the active phase, emits the `STUCK` line, and — under a
smoke profile — `TestExit`s with the HungInPhase code. No second
watchdog, no false positives on a chatty-but-slow phase.

**GAP:** the byte-delta init-wedge detector only fires on *total*
serial silence (every other thread quiet) with the timer IRQ still
firing — the signature of an early single-thread deadlock before the
scheduler brings up background log threads. It is correct for that
real shape but is, by construction, not reproducible by a simple
injected stall once the scheduler is running (soft-lockup / fix-
journal threads keep serial chatty). A `<phase>`-valued stall also
can't prove it: a smoke profile `TestExit`s before the post-`sti`
phases (`smp`/`userland`), and `sched` is entered with interrupts
still masked.

So the `smoke-tail` injection proves the genuinely-new surface
deterministically — the `STUCK` line, the `EncodeExit` byte,
`arch::TestExit`, and the harness decode — by calling
`diag::BootWatchdogOnWedge()` directly. The *trigger* (the existing
byte-delta detector calling that function at its existing fire
point) is one reviewed line, not new code, and is covered by the
detector's own probe.

```bash
DUETOS_BOOT_STALL=smoke-tail DUETOS_TIMEOUT=300 \
  tools/test/profile-boot-smoke.sh bringup build/x86_64-debug
# → [boot] phase=<last> STUCK ec=0x2? (init-wedge: no serial progress)
#   harness: BOOT PHASE FAILURE (qemu_rc=..., decoded=hung phase=...);
#   exit 1
```

## isa-debug-exit + Serial Spinlock

The smoke harness uses QEMU's `isa-debug-exit` device — a write to a
specific I/O port lets the kernel exit QEMU with a chosen exit code
(see the hierarchical scheme above). Combined with a serial-output
spinlock for ordered prints, this gives deterministic, phase-attributed
pass/fail outcomes from in-kernel tests.

## Hosted Unit Tests

The hosted unit tests under `tests/host/` are a standalone CMake
project: `ctest --test-dir build/host-tests --output-on-failure` after
the configure in [Build System > Hosted Tests](Build-System.md#hosted-tests).
These do not require QEMU. `ctest` in a preset tree runs the QEMU
smokes on this page instead.

## Gfx clean-frame smoke

`tools/test/gfx-frames-clean-smoke.sh` boots the debug kernel on an idle
autologin desktop (`motion=off theme=classic`) under TCG and proves three
things over COM1:

- `gfx recompose 8` composes on demand and the content diff elides the
  unchanged composes (at least 6 of 8 `clean`, none `full`). The ui-ticker
  composes only when something changed, so it cannot be waited for.
- Over a 65 s idle window the `ui-ticker passes` counter climbs and at least
  one frame is composed (the top-strip clock minute turns inside it).
- No more composes than ticker passes or than about one a second, and no full
  frame.

It does not tell a ticker that composes on every pass from one that composes on
changed passes: under TCG the CPU readout differs on nearly every pass.
Exit 5 is a failed verdict (one `FAIL:` line per failure mode), 4 is a command
whose output never parsed or a guest sitting at the login screen (COM1 then
types into the login form; the script reads the `[boot] login gate up` line),
3 is `bringup-complete` never appearing. CI runs it as the `gfx-clean-smoke`
job in `build.yml` (needs `build-debug`: the smoke boots with autologin=1,
which release kernels will not honour) and uploads `gfx-clean.serial.log` on
failure. The rolling channels wait for it (`publish-rolling` and the download
snapshot before it), since it passed in ten main runs in a row. `gfx stats` and `gfx recompose` are ungated because COM1 is never an
admin line; bare `gfx` stays admin-only. Kernel log records can land in the
middle of a reply, so the script cuts them out before it matches.
`tools/test/test-gfx-clean-smoke-contract.py` pins the gates, runs the script's
verdict against each failure mode and runs its driver against a fake COM1
(login screen, replies cut in two).

## Screenshot Capture

`tools/qemu/screenshot.sh` and `tools/qemu/screenshot-theme.sh` boot
DuetOS, wait `DUETOS_SETTLE` seconds, snapshot the framebuffer to
PNG. Used to capture `docs/screenshots/`.

A plain `screenshot.sh` (no `DUETOS_GRUB_ENTRY`, `DUETOS_DEMO` or
`DUETOS_EXTRA_CMDLINE`) boots the ISO's default entry, which is
login-gated, so the PNG shows the **login panel**, not a composed
desktop. Pass `DUETOS_GRUB_ENTRY=11` (Duet, autologin) or another
`(autologin)` entry to capture the desktop.

The screenshot monitor socket lives under `XDG_RUNTIME_DIR` (or `/tmp`) rather
than the build tree, so capture works when the checkout is on WSL drvfs/v9fs or
another filesystem that cannot host Unix sockets. Set
`DUETOS_SCREENSHOT_MONITOR_SOCK` only when an explicit alternate native socket
path is required. If ImageMagick is unavailable, both scripts use the shared
stdlib-only `tools/qemu/ppm-to-png.py` converter.

`screenshot-theme.sh` takes an **absolute** GRUB menu-entry index into
`boot/grub/grub.cfg` (counting `menuentry` blocks from 0) and pins it
as the default in a one-shot sidecar ISO, so no keystroke navigation is
needed.

**Every app window registers hidden** — it is a launcher, not a running
task — so a plain desktop boot photographs an empty desktop with no
window chrome at all. `demo-windows=1` raises a representative set
(Calculator, Notepad, Task Manager, Files, Kernel Log, Clock, GFX Demo)
at boot. GFX Demo is raised last on purpose: it only renders pixels
while it is the active window, and paints a static "idle card"
otherwise.

The two Duet-family screenshots are captured from the
`duetos-demo-windows-duet` entry, which carries that flag:

```bash
# 06-desktop-duet.png — the README hero
DUETOS_SETTLE=22 tools/qemu/screenshot-theme.sh 20 docs/screenshots/06-desktop-duet.png

# 09-duet-pixel-render.png — same desktop, later in the GFX demo's
# auto mode cycle, so it lands on a different pixel renderer
DUETOS_SETTLE=45 tools/qemu/screenshot-theme.sh 20 docs/screenshots/09-duet-pixel-render.png
```

Re-derive the index with `grep -n '^menuentry' boot/grub/grub.cfg` if
entries are ever inserted rather than appended.

## PE-Compat Smoke Battery

The surface-coverage PE zoo (~135 Win32 smoke executables under
`userland/apps/`) is enumerated in a single spawn table,
`kPeCompatBattery` in `kernel/proc/ring3_smoke.cpp`. One row both
spawns the PE and registers it with the verdict aggregator, so adding
a smoke PE is a single edit — there is no separate expected-set
whitelist to forget.

Every battery PE self-reports **one** standardized verdict line on
stdout (its per-API PASS/FAIL chatter is unaffected):

```
[<spawn-label>] PASS
[<spawn-label>] FAIL <reason>
```

PE stdout reaches COM1 through `SYS_WRITE(fd=1)`, and the verdict
scanner taps that write path in the kernel — so the verdict cannot be
lost to log-level filtering. A `pe-compat-report` watchdog task waits
until every spawned row has reported or its process died, then emits
the structural summary plus one detail line per failure:

```
[pe-compat-smoke] passed=N failed=M skipped=K
[pe-compat-smoke] fail name=<label> why=reported|no-verdict
```

- **passed** — rows whose PE printed `[label] PASS`.
- **failed** — explicit FAIL lines, spawn failures, and PEs that died
  or timed out without a verdict (`why=no-verdict` catches crashes
  that would otherwise look like silence).
- **skipped** — rows gated off this boot (emulator / profile / blob
  not built) plus the no-verdict-by-design images (the PE32
  recognition trio).

Gating: the surface zoo runs bare-metal only (`PeCompatGate::BareMetal`);
under QEMU CI the always-on rows still exercise the aggregator
end-to-end. PEs with long screenshot-settle sleeps
(`windowed_hello`, `dx_demo_window`) emit their verdict *before* the
sleep so the watchdog does not stall on them.

`tools/test/ctest-boot-smoke.sh` is the release gate (`release.yml`) and a
local CTest; pull-request CI does not run it. It also requires the
`[pe-compat-smoke] passed=` summary and fails on `failed>0`. PR CI runs
`profile-boot-smoke.sh`, which fails on `] FAIL` but does not check the
`[pe-compat-smoke]` summary, so a row that never reports is caught only by
the release gate or `boot-log-analyze.sh`.

`tools/test/boot-log-analyze.sh` parses the summary and exits
non-zero when `failed > 0`, listing the failing labels; an absent
summary (a boot that never starts the ring3 smoke) is advisory only.

## Code Path Coverage

At smoke-profile completion the kernel emits one structured
sentinel that `tools/test/boot-log-analyze.sh` parses:

```
[kpath] visited=412/1023 (40%) cats=site:5/5 syscall:23/256 vector:14/256 initcall:48/48 probe=12 fix=3
```

Plus `KERNEL.KPATH.TSV` on the FAT32 root volume. The offline
diff tool `tools/test/kpath-coverage.sh` compares a baseline TSV
against a current TSV and reports newly-visited and newly-cold
sites:

```
tools/test/kpath-coverage.sh known-good.tsv build/x86_64-release/KERNEL.KPATH.TSV
```

Returns nonzero on regression (any newly-cold site, or visited%
drop past the configured threshold — default 5pp). Slot into CI
alongside `boot-log-analyze.sh`. Full details:
[Code Path Ledger](../kernel/Code-Path-Ledger.md).

## Related Pages

- [Build System](Build-System.md)
- [Hardware Passthrough](Hardware-Passthrough.md)
- [Debugging](Debugging.md)
- [Logging and Tracing](../kernel/Logging-And-Tracing.md)
- [Code Path Ledger](../kernel/Code-Path-Ledger.md)
- [Boot Path](../kernel/Boot.md)

# Kernel Timekeeping

> **Audience:** Kernel hackers, driver authors
>
> **Execution context:** Kernel — IRQ-safe reads, task-context writes
>
> **Maturity:** v0 — HPET monotonic + CMOS wall-clock; TSC opportunistic;
> timezone editor active

## Overview

Time on DuetOS is layered exactly once. Every caller — scheduler tick, log
timestamper, file mtime, `KEvent` timed wait — funnels through one of three
APIs ([`kernel/time/`](../../kernel/time/)):

```
Wall clock + monotonic + tick count
                |
        kernel/time/timekeeper.{h,cpp}   <-- high-level read APIs
                |
        kernel/time/clocksource.{h,cpp}  <-- pluggable monotonic backend
                |
        HPET (primary) | TSC (calibrated) | tick (watchdog fallback)
```

TSC rate fallback chain (`TimekeeperInit`): bounded HPET calibration, CPUID
0x15/0x16, the VMware/KVM hypervisor leaf, the ACPI PM timer, and finally
the **timer bring-up's measured rate** (late): on a box with no HPET, no PM
timer and no CPUID/hypervisor rate, `TimekeeperInit` leaves no clocksource
and `MonotonicNs()` reads 0 until `time::TimekeeperAdoptLateTscRate` runs
right after `time::TimerInit` with the rate `arch::TimerInit` measured
against PIT channel 2 (only a rate from a completed bounded HPET / PM / PIT
window counts: `arch::TimerCalibSourceIsMeasured`). The clock starts at 0 ns
there, so nothing could have observed a larger value. Before that call
(the boot window up to the timer bring-up) `MonotonicNs()` is 0 and waits are
bounded by `SpinDeadline`. A TSC read below its origin (a lagging AP, or an AP
after S3) reads the base instead of wrapping.

The clocksource layer abstracts the underlying hardware so the rest of the
kernel never sees an HPET MMIO register or a `rdtsc`. The tick subsystem
([`tick.h`](../../kernel/time/tick.h)) is a separate counter advanced by
the timer IRQ — it is the scheduler's heartbeat, not a precise time.

## Why three layers

| Layer | What it answers | Granularity | Source |
|-------|-----------------|-------------|--------|
| `tick.h` — `TickCount()` | "how many scheduler ticks since boot" | scheduler tick (default 1 ms) | timer IRQ tail |
| `clocksource.h` — `Clocksource::Read()` | "monotonic counter, fixed cadence" | ~10 ns (HPET) / ~0.3 ns (TSC) | HPET MMIO / `rdtsc` |
| `timekeeper.h` — `MonotonicNs()` etc. | "nanoseconds since boot / since epoch" | derived from clocksource | snapshot of above |

The clocksource API is what lets us swap HPET for TSC opportunistically once
the calibration phase decides TSC is invariant on this CPU.

## Clocksource Selection

[`clocksource.h`](../../kernel/time/clocksource.h) ranks available sources at
boot and picks the best:

1. **HPET** — primary. Required for SMP determinism; one global counter that
   every CPU sees identically.
2. **TSC** — calibrated against HPET at boot. Promoted to primary only when
   CPUID reports invariant TSC (`CPUID.80000007:EDX[8]`) and the calibration
   delta is within tolerance. See
   [`timekeeper::TscCalibrated()`](../../kernel/time/timekeeper.h).
3. **No source** — if neither HPET nor a TSC rate is available, no
   clocksource is registered and `MonotonicNs()` returns 0 (logged as a
   WARN). Busy-waits stay bounded through `SpinDeadline`'s TSC backstop.
4. **tick** (rating 50) — registered only by the runtime watchdog below,
   never at boot.

`ClocksourceRefreshCurrent()` re-selects the best monotonic source and
publishes it under the `g_current_lock` seqlock. `ClocksourceSelfTest()` is
wired into the boot self-test: register / find / select-best over two
synthetic providers, which it removes again afterwards (left registered, the
rating-1000 fake would win the next re-selection).

### Runtime HPET watchdog

Boot calibration proves the HPET counts once. The watchdog keeps checking
([`clock_watchdog.h`](../../kernel/time/clock_watchdog.h),
`TimekeeperWatchdogInstall`, registered from `CyclicInstall`). It is a
Lock-level cyclic that runs once a second in the timer-IRQ tail, and only
while the HPET is the current source. The reference is min(tick elapsed,
TSC elapsed). Two consecutive windows of at least 250 ms in which the HPET
advanced less than 1/16 of the reference count as **Stalled**. A value
below the previous sample counts as **Backwards**, which is fatal at once.

Either verdict demotes the HPET. It is marked non-monotonic, the **tick**
clocksource is registered and selected, and probe `kTscCalibrationFailed`
fires with value `(3 << 8) | status` (reference 3 = runtime watchdog,
status `ReferenceStalled` or `ReferenceBackwards`). The TSC never takes
over at run time. The HPET is current only when boot judged the TSC unfit
(an invariant TSC with a known rate outranks it), and a TSC that is not
invariant and synchronized can run behind the CPU that would set its
origin. `ReadTsc() - g_tsc_boot` would then underflow into a huge forward
jump.

**No step back.** `MonotonicNs()` publishes a high-water mark of the time
it has returned, `g_mono_high_water`. It is updated by CAS at a 1 ms
granularity, so there is at most one CAS per step system-wide, not one per
read. Every value returned is below mark + 1 ms. The replacement source
starts at max(mark + 1 ms, last watchdog sample). On the Backwards path,
readers may have seen up to a second more than the sample. That start is
recorded as a floor. Only a read of the demoted source is clamped to it:
a reader that loaded the HPET pointer before the switch and finished after
it. Steady-state reads are never clamped, because clamping to the mark would
turn one forward glitch into a clock frozen at the glitch. The HPET counter
read itself is tear-safe: hi-lo-hi 32-bit reads, retried if the high half
moved.

## Timekeeper API

The [`timekeeper.h`](../../kernel/time/timekeeper.h) header is the surface
every caller should touch:

```cpp
u64 ns = timekeeper::MonotonicNs();        // nanoseconds since boot
u64 ns = timekeeper::BoottimeNs();         // MonotonicNs() + S3 sleep (CLOCK_BOOTTIME)
u64 off = timekeeper::BoottimeOffsetNs();  // the S3 sleep total
u64 ft = timekeeper::RealtimeFiletime();   // Windows FILETIME (1601 epoch)
BrokenDown t = timekeeper::RealtimeBrokenDown();
u64 tsc = timekeeper::ReadTsc();           // raw rdtsc (use TscToNanos to convert)
u64 ns = timekeeper::TscToNanos(tsc);
bool ok = timekeeper::TscCalibrated();     // was TSC promoted?
```

- `MonotonicNs` never goes backward. It is what the scheduler bills off,
  what `KEvent` deadlines are computed against, and what every "duration"
  log line measures.
- `RealtimeFiletime` is the format the Win32 ABI expects; the timekeeper
  samples the CMOS RTC on every call (whole seconds) and converts it. Only
  klog's wall-clock prefix uses a once-at-boot RTC anchor plus elapsed time.
- `RealtimeBrokenDown` is the same realtime in Y/M/D/H/M/S form for the UI
  (clock app, file modtime display).
- `RealtimeUnixFloored` is the wall clock for TRUST decisions (x509 validity
  windows in `BrowserCertVerify`, OCSP / CRL freshness in
  `tls_revocation_net.cpp`): the RTC as Unix seconds, never earlier than
  `kRealtimeFloorUnix` in [`time/realtime_floor.h`](../../kernel/time/realtime_floor.h)
  (a rolled-back or unreadable RTC reads as the floor; a one-shot WARN marks
  the clamp). The same header holds the pure helpers behind the SNTP policy:
  `NtpSecondsToUnix` era-pivots the 32-bit NTP seconds on the floor (so the
  2036 rollover converts and a forged "years ago" reply becomes a far-future
  value), and `NtpStepAllowed` is the only gate between an SNTP reply and the
  RTC (nothing below the floor; at most 48 h from a plausible RTC). Release
  checklist: bump `kRealtimeFloorUnix` (never backwards, cut date minus about
  90 days) and the `static_assert` in `tests/host/test_realtime_floor.cpp`.

## Wall Clock Baseline

The CMOS RTC ([`arch::Rtc*`](../../kernel/arch/x86_64/rtc.cpp)) is the
wall-clock source: `RealtimeFiletime` / `RealtimeBrokenDown` sample it per
call, and klog anchors it once at boot (`WallClockInit`). Monotonic time is
independent of it:

- A user changing the system time via the settings app writes the RTC
  (`RtcWrite`); monotonic time does not move.
- Timezone is a presentation-layer adjustment ([`timezone.h`](../../kernel/time/timezone.h)),
  not a stored-time adjustment. Internally everything is UTC.

This is the same split as Linux's `CLOCK_REALTIME` vs `CLOCK_MONOTONIC`:
the RTC keeps counting through S3, so `GetSystemTimeAsFileTime` is right
after a resume, while monotonic time continues where it stopped.

## Timezone

[`timezone.h`](../../kernel/time/timezone.h) keeps a signed UTC offset in
minutes plus a DST step toggle. It is editable via the settings app
([`kernel/apps/settings_datetime.cpp`](../../kernel/apps/settings_datetime.cpp))
and via the shell command `time set tz <offset>`. The kernel logs and
RTC writes always use UTC; only the user-facing clock app applies the
offset.

`TimezoneSelfTest()` is wired into the boot self-test and validates a few
known cities round-trip (UTC ↔ EST ↔ JST). A failure here usually means a
broken DST step calculation.

## Tick Subsystem

[`tick.h`](../../kernel/time/tick.h) is a single `u64` counter advanced by
the timer IRQ. It is intentionally separate from the clocksource layer —
the scheduler decides what cadence it wants (default 1 ms on QEMU, can
move to 100 Hz on slow hardware), and the tick counter is whatever the
scheduler chose.

Use `TickCount()` for:
- Scheduler internals (slice expiry, runqueue rotation)
- Soft-lockup detector (100 ticks ≈ 1 s on default cadence — see
  [Diagnostics](Diagnostics.md))
- Coarse-grained `sleep(ms)` where the caller already knows the cadence

Do **not** use `TickCount()` for:
- Wall-clock display
- Anything that needs sub-millisecond precision
- Anything where the cadence might change between boots

`TickSelfTest()` validates monotonicity and IRQ-rate sanity (tick rate
within 10% of programmed HPET cadence).

## Threading and Locking

- All read APIs are IRQ-safe. They read a seqlock-protected snapshot and
  retry if a writer (rare — boot baseline write, timezone change) was in
  flight.
- The clocksource backend's read is hardware-defined: HPET is an aligned
  MMIO load; `rdtsc` is one instruction. No locks on the fast path; the
  high-water mark adds one shared, read-mostly load per `MonotonicNs()`,
  plus a load of the source's `monotonic` flag (the demoted-source test).
- The clocksource registry (`g_registry`, `g_registry_count`) is guarded by
  an irqsave spinlock, `g_registry_lock`. Registration happens at boot and
  from the watchdog's IRQ-context cyclic on any CPU. Lock order:
  `g_registry_lock`, then the `g_current_lock` seqlock writer.
  `ClocksourceCurrent()` takes only the seqlock read side. Registered
  providers are never freed.
- `Tick` is a single `u64` advanced by the timer IRQ on the boot CPU. SMP
  AP CPUs read it too; the IRQ owner is always the BSP in v0.
- The CMOS RTC's 0x70 / 0x71 index/data pair is one shared index register.
  `rtc.cpp` holds an irqsave leaf spinlock (`g_cmos_lock`) across every
  index+data transaction, and across `RtcWrite`'s whole SET-bit sequence
  so two writers never restore each other's frozen Status-B (deep-pass
  B14, `test_rtc_cmos_lock_w3u_a5`). Never taken from NMI context.
- `SYS_ST_TO_FT` (`DoStToFt`) and `SYS_FT_TO_ST` (`DoFtToSt`) convert
  `SYSTEMTIME` through the Julian day number (`util::JulianDayFromYmd` /
  `util::YmdFromJulianDay`): every date in MSDN's documented 1601-30827 range
  is exact and a day past its month's length (Feb 29 only in leap years) or
  past 30827-12-31 is rejected (deep-pass B29 / B35, `test_time_systemtime_w3u_a5`,
  `test_w4_6_software_gaps`).

## Known Limits / GAPs

- **No CLOCK_REALTIME drift correction.** `RealtimeFiletime` samples the
  CMOS RTC on every call, so wall time follows the RTC, but the kernel
  applies no skew or NTP discipline. Acceptable for v0 (no NTP yet);
  revisit when networking gets a time client.
- **CLOCK_BOOTTIME counts S3 sleep at 1 s grain.** `BoottimeNs()` is
  `MonotonicNs()` plus `BoottimeOffsetNs()`, the S3 sleep total.
  `PowerSuspendToRam` calls `TimekeeperSuspend` (samples the RTC) before the
  SLP_TYP write and `TimekeeperResume` adds the RTC delta once
  (`BoottimeSleepDeltaNs`; the RTC set backwards while asleep adds 0).
  GAP: the RTC counts whole seconds, so each cycle is accurate to +/- 1 s and
  a DST or manual RTC step while asleep skews it. S0ix adds nothing: the
  clocksources keep counting through it (unlike Linux s2idle). Pinned by
  `test_timekeeper_boottime_l21a`.
- **Win32 tick counts include S3 sleep; 64-bit QPC does not.** Windows
  counts time asleep in GetTickCount* and in QueryPerformanceCounter
  (Microsoft Learn, "Acquiring high-resolution time stamps"). `DoPerfCounter`
  (`SYS_PERF_COUNTER`: GetTickCount, GetTickCount64, the 32-bit QPC shim,
  NtQueryPerformanceCounter) returns the scheduler tick plus
  `NsToTicks(BoottimeOffsetNs())`, saturating (pinned by
  `test_win32_perf_counter_boottime_l21a`). GAP: 64-bit kernel32
  `QueryPerformanceCounter` reads `SYS_NOW_NS` = `MonotonicNs`, which leaves S3
  sleep out, unlike Windows; revisit by adding `BoottimeOffsetNs` to that path.
  The KUSER_SHARED_DATA `TickCountQuad` and `InterruptTime` seeded at PE load
  (`Win32KuserSharedDataPopulate`) include the S3 sleep total (pinned by
  `test_win32_kusd_boottime_l21a`). Linux `sysinfo(2).uptime` and
  `/proc/uptime` include it too (`BoottimeNowNs`, pinned by
  `test_linux_time_sig_w3ubh`).
- **CLOCK_BOOTTIME POSIX timers.** `timer_create(CLOCK_BOOTTIME)` keeps its
  own kind (`kLinuxTimerClockBoottime`); deadlines live on the monotonic axis
  and a `TIMER_ABSTIME` value has `BoottimeOffsetNs()` subtracted
  (`LinuxTimerAbsBoottimeToMono`, pinned by `test_linux_time_sig_w3ubh`).
  GAP: a BOOTTIME timer still pending across an S3 sleep is not pulled
  earlier by that sleep, so it fires late by it.
- **vDSO MONOTONIC across S3.** The vvar page converts the TSC at
  `arch::TimerTscFrequencyHz()`, calibrated separately from the kernel
  clocksource, so the two axes drift apart by their ppm difference over
  uptime. `PowerSuspendToRam` records the last vvar MONOTONIC reading after
  the `cli` (`mm::VvarSuspendSample`) and `VvarResumeRebase` continues from
  the larger of it and `MonotonicNs()`, so vDSO `CLOCK_MONOTONIC` never steps
  back across S3 (pinned by `test_vvar_resume_l21a`).
- **S3 sleep time is not counted in MonotonicNs.** S3 restarts the HPET counter and the
  TSC; `arch::HpetResume` (from `ResumePlatform`) re-arms the counter and
  calls `time::TimekeeperResume`, which rebases the HPET and TSC
  clocksources to continue just above every value `MonotonicNs()` handed
  out before the sleep (high-water mark + one step, the demotion floor,
  the watchdog's last sample) and re-primes the runtime HPET watchdog.
  Before that (deep-pass U15) the clock stepped back to ~0 on an HPET
  clocksource (and the watchdog then demoted the HPET to the tick clock)
  or jumped ~584 years ahead on a TSC one. Pinned by `test_timekeeper_s3_resume{,_tsc}_w3u_a5`
  and `test_s3_resume_mmio`; live by `tools/test/s3-cycle-smoke.sh`.
- **Per-CPU TSC offsets** are not yet read from MSR_TSC_ADJUST. SMP TSC
  reads are HPET-routed until that calibration slice lands.
- **TSC promotion is opportunistic.** The default boot uses HPET; TSC
  takes over only when the CPUID + calibration gate passes. The HPET
  path stays as a long-term safety net.

## Related Pages

- [Boot Path](Boot.md) — when timekeeping comes online
- [Scheduler](Scheduler.md) — consumer of `TickCount()`
- [Diagnostics](Diagnostics.md) — soft-lockup and heartbeat both
  consume `MonotonicNs()`
- [Logging and Tracing](Logging-And-Tracing.md) — log timestamps
- [Syscalls](Syscalls.md) — `SYS_TIME_*` family wraps `timekeeper::*`

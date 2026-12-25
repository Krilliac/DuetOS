# Power Management

> **Audience:** Driver authors, ACPI consumers, anyone wiring an
> operator-facing shutdown / reboot
>
> **Execution context:** Kernel — boot-time inventory + terminal
> shutdown/reboot path
>
> **Maturity:** v0 — power snapshot, live ACPI battery / AC / lid
> readings and shutdown/reboot wired; S3 refused on real PCs

## Overview

DuetOS power management splits across two thin trees:

- [`kernel/drivers/power/`](../../kernel/drivers/power/) — the
  power snapshot (AC state, battery, lid, thermal, chassis type from
  SMBIOS).
- [`kernel/power/`](../../kernel/power/) — terminal control paths:
  `KernelReboot()` and `KernelHalt()`.

The driver side builds the snapshot at boot and re-samples it on each
read. The kernel side is what's called when the user chooses
"shutdown" or presses the power button.

Battery percentage, AC and lid state are read live through ACPI
(`_BST`/`_BIF`/`_PSR`/`_LID` and the EC) where the firmware provides
them. Suspend-to-RAM has its own limits, below.

## File Layout

| File | Purpose |
|------|---------|
| [`drivers/power/power.h`](../../kernel/drivers/power/power.h) / `.cpp` | Power snapshot: AC, battery, lid, thermal, chassis type |
| [`power/reboot.h`](../../kernel/power/reboot.h) / `reboot.cpp` | `KernelReboot()` + `KernelHalt()` — terminal paths |
| [`power/shutdown.h`](../../kernel/power/shutdown.h) / `shutdown.cpp` | Phase-ordered shutdown hooks, `PowerShutdownPrepare`, `PowerFlushStorage` |
| [`power/shutdown_hooks.cpp`](../../kernel/power/shutdown_hooks.cpp) | The platform's hooks: session restore, klog persist, block flush, NVMe CC.SHN, AHCI standby |
| [`power/suspend_vetoes.cpp`](../../kernel/power/suspend_vetoes.cpp) | S3-only vetoes for controllers with no suspend participant |

## Power Snapshot

`PowerInit()` runs once during boot. The snapshot comes from three
sources:

1. **SMBIOS** — [`arch::Smbios*`](../../kernel/arch/x86_64/smbios.cpp)
   provides the chassis type ID. The driver maps it to a
   user-facing string (`Desktop` / `Laptop` / `Server` / `Other`)
   and sets the `is_laptop` flag if chassis ∈ {Notebook, Hand Held,
   Sub Notebook, Portable}.
2. **CPU temperature** — `arch::ThermalRead()`. Two vendor paths: Intel
   `IA32_THERM_STATUS` / `IA32_PACKAGE_THERM_STATUS` for current vs
   target temperature deltas plus the throttle flag, and AMD Zen via
   the SMN aperture (see [CPU Temperature](#cpu-temperature) below).
   `PowerSnapshot` carries explicit `cpu_temp_valid` /
   `package_temp_valid` / `tj_max_valid` flags — 0 C is a legal
   reading, so a zero-sentinel could not express "no sensor".
3. **ACPI** — `AcpiReadBattery`, `AcpiReadAcOnline` and `AcpiReadLid`
   fill in battery, AC and lid data at init and on each read.

Reading and sampling are separate. `PowerSnapshotRead()` copies the last
published snapshot under `g_power_lock` and is what the taskbar and the tray
flyout call while composing; it never evaluates AML. `PowerSnapshotRefresh()`
and `PowerPolicyEvaluate()` take a full sample (EC port I/O on a laptop) and
publish it: `env-monitor` does so once per pass (about every 2 s, or on a
power event) and the shell commands `power` and `hwmon` do so on request.
`PowerRefreshCount()` counts the samples; `power` prints it as `SAMPLES`. If ACPI power methods
(`_BST`/`_PSR`/`_LID`) were unavailable at `PowerInit()` (latching
`backend_is_stub = true`), `SampleAndEvaluate()` performs a rate-limited
periodic EC + ACPI re-probe (every 5 seconds or 16 polls) and transitions
`backend_is_stub` to `false` once live AML answers. Public accessors:

```cpp
PowerSnapshot    power::PowerSnapshotRead();
PolicyEvaluation power::PowerPolicyEvaluate();
```

Consumers: the taskbar, the tray flyout, the environment monitor and
the shell.

## Laptop Power Events

Battery, charger, lid and control-method power button events come in as ACPI
device `Notify()` calls or embedded-controller queries. env-monitor collects
them (`kernel/env/power_actions.cpp`), takes one fresh sample and acts on what
changed. The decisions are a pure table, `drivers/power/power_events.h`.

| Event | Device | Action |
|---|---|---|
| Battery reaches 20 % / 7 % on battery | `PNP0C0A` | Notification, once per level |
| Charger plugged in or pulled | `ACPI0003` | Notification |
| Lid closed | `PNP0C0D` | Lock the session, display off |
| Lid opened, or any input | `PNP0C0D` | Display on |
| Power button, `Notify(0x80)` | `PNP0C0C` | Orderly shutdown, as the fixed button |
| Power button during a sleep transition, or up to 3 s after it | both buttons | Nothing: the press woke the machine |

- The device is classified by `_HID`, then `_CID`. A battery warning that
  comes up before the desktop is on screen waits for it.
- Firmware may send Notify storms: one event per device kind and second is
  accepted. State always comes from a sample, so the 2 s poll covers the rest.
- Firmware without a readable charger state (`_PSR`): a battery that reports
  "discharging" counts as on battery, so the two warnings still come.
- A critical battery does not shut the machine down.
- Both power buttons end in `PowerButtonPressed` (`env/power_actions.cpp`),
  which calls `core::KernelHalt()`: the shutdown hooks run as for the menus
  and the shell. It asks for no session; whoever can reach the button may
  use it. Some firmware sends `Notify(0x80)` instead of `0x02` for the press
  that wakes the machine, so a suspend participant marks the transition and
  `PowerButtonIsRequest` drops presses until 3 s after env-monitor's first
  pass that follows it (after S3 that pass can be seconds after the resume
  hooks ran). A press that was already waiting when the sleep ended is
  dropped too. It prints `[env/sci] power button press belongs to a wake -> ignored`.
- Without a login session (lab `autologin=1`) a closed lid only darkens the
  display, like the idle lock.
- `tools/test/acpi-battery-smoke.sh` runs all of this in QEMU with an SSDT
  from `tools/test/gen-power-ssdt.py`. Not proven on a real laptop.
- `GetSystemPowerStatus` in kernel32 still returns fixed values.

## Hardware Watchdog

The chipset watchdog (`watchdog=1`) has its own page:
[Hardware Watchdog](Watchdog.md). It is stopped by the last shutdown hook and
before S3 / S0ix, and started again on resume.

## Terminal Paths: Reboot and Halt

[`power/reboot.h`](../../kernel/power/reboot.h) declares two
`[[noreturn]]` functions. They are the **only** way out of the kernel
once boot finishes: the shell `reboot` / `shutdown` commands, the
Start-menu and Settings Restart / Shut Down entries and the ACPI power
button all call them. `tools/test/test-power-shutdown-wiring-contract.py`
fails if any other `.cpp`, `.h` or `.inc` under `kernel/` calls
`acpi::AcpiReset` / `acpi::AcpiShutdown`, writes the chipset reset port
`0xCF9`, pulses the 8042 reset (`0x64` <- `0xFE`), writes a QEMU soft-off
port (`0x604`, `0xB004`, `0x4004`), or triple-faults through `lidt` +
`int3` / `ud2`. `kernel/acpi/` and `kernel/diag/bsod.cpp` (the panic path,
which must not run mutex-taking flush hooks) are the only exceptions.

### Shutdown preparation (storage flush)

Both functions first call `power::PowerShutdownPrepare(kind)`, which runs
the hooks registered with `PowerShutdownRegister(name, phase, hook)` in
phase order, then registration order within a phase:

| Phase | Hook (`PowerShutdownInit`) | Job |
|---|---|---|
| `Filesystem` | `session-restore` | `SessionRestoreSave()` (was a per-menu-entry call) |
| `Filesystem` | `registry-save` | `RegistryHiveSave()`: writes registry changes the lazy writer has not saved yet to `/REGISTRY.HIV` |
| `Filesystem` | `quota-save` | `QuotaPolicyFlush()`: writes the quota limits and usage to `/QUOTA.DAT` |
| `Filesystem` | `klog-persist` | `KlogPersistFlush()`, retried while another writer holds it |
| `BlockFlush` | `block-flush` | `BlockDeviceFlush` on every live whole device (partitions and RAM disks skipped) |
| `ControllerOff` | `fat32-clean` | `Fat32FreezeForShutdown`: every writable FAT32 volume is made durable, marked clean and turned read-only ([FAT32](../filesystem/FAT32.md#crash-consistency-durable-ordering)). In this phase, not `Filesystem`, because S3 runs that one too |
| `ControllerOff` | `nvme-shn` | `NvmeShutdownPrepare`: takes the controllers offline, drains in-flight I/O (2 s), writes CC.SHN=01b and waits for CSTS.SHST=10b |
| `ControllerOff` | `ahci-standby` | `AhciShutdownPrepare`: per online port, FLUSH CACHE EXT, then STANDBY IMMEDIATE on power-off only, then the port engine stops |

Rules:

- **One-shot.** A second or concurrent caller runs nothing; a concurrent
  one waits until the first caller's hooks have finished, so a second
  CPU cannot reset the chipset mid-flush.
- **Skipped under panic or with interrupts off.** The hooks take
  sleeping mutexes and wait on device completions; on those paths
  `[shutdown] prepare skipped panic` / `... irqs-off` is printed and the
  reset goes ahead unflushed. A skip does not consume the latch.
- The NVMe wait budget is the 5 s floor (`NvmeShutdownBudgetMs`; RTD3E is
  not cached yet), bounded by HPET with a pause-count fallback.
- The shell `halt` command runs the same preparation before parking the
  CPU. GAP: the APs keep running tasks with storage offline; revisit
  with an SMP stop-all IPI.

Serial sentinels (one line each): `[shutdown] prepare kind=reboot|poweroff`,
`[shutdown] block-flush flushed=F failed=X unsupported=U`,
`[nvme] shutdown-notify ctrl=N shst=2`,
`[ahci] shutdown quiesce ports=P flushed=F standby=S`,
`[tpm] shutdown clear rc=0` (only with a TPM),
`[shutdown] prepare done hooks=N`. `tools/test/shutdown-flush-smoke.sh`
presses the ACPI power button over QMP and requires them, in that order,
before the S5 write. Host test: `tests/host/test_power_shutdown.cpp`.

### `KernelReboot()`

The reboot path tries four strategies, in order, until one succeeds:

1. **ACPI reset register**. If the FADT's RESET_REG block is populated
   and the FADT flags say it's usable, write the configured byte, if the
   register is an I/O port. A memory-mapped RESET_REG is not written; the
   next method is tried.
2. **PCH reset port `0xCF9`**. Write `0x06` (full reset / hard reset).
   Works on most Intel chipsets even when ACPI's RESET_REG is absent.
3. **8042 keyboard controller**. Pulse pin 0xFE (system reset) on the
   keyboard controller — the historical x86 reset path.
4. **Triple-fault**. Load a null IDTR and `int3`. The CPU faults; the
   processor cannot deliver a vector with a null IDT, so it triple-faults
   and the platform resets.

Each strategy is wrapped in a small busy-wait window so the firmware
has a chance to act before the next strategy tries. The triple-fault
is the last-resort fallback — it always works, but cleaner paths are
preferred because they let the firmware execute its own reset
choreography.

### `KernelHalt()`

The halt path aims for ACPI S5 (soft-off) and falls back to parking
the calling CPU:

1. **ACPI S5 via AML**. The `_S5_` package (decoded by
   [`acpi::AmlReadS5`](../../kernel/acpi/aml.h)) gives the `SLP_TYPa`
   and `SLP_TYPb` values; the driver writes them to PM1a/PM1b control
   port with `SLP_EN` set.
2. **QEMU ports**. If the firmware doesn't expose `_S5_`, fall back to
   QEMU's `0x604`/`0xB004`/`0x4004` shutdown ports — useful in CI.
3. **HLT-park**. If neither worked, `cli` and `hlt` in a loop. Only the
   calling CPU parks. GAP: other CPUs keep running with storage already
   offline, because there is no stop-all IPI on this path.

Panic does not use `KernelHalt()`. It parks with `arch::Halt` and runs
no shutdown hooks; see
[Runtime Recovery](../security/Runtime-Recovery.md) for the panic flow.

## Operator Surface

The shell exposes:

- `reboot` — calls `KernelReboot()`.
- `shutdown` — calls `KernelHalt()` (the name aligns with Unix-side
  expectations; the ACPI literature would call this S5).
- `halt` — runs the shutdown preparation, then parks the calling CPU.

`reboot`, `shutdown` and `poweroff`, the start menu's Restart and Shut
down, and the same buttons in Settings work for whoever is signed in at
the machine, admin or not (`AuthLineMayPower`). A COM1 or drsh line needs an
administrator session of its own, and `halt` always needs an administrator.
There is no power capability to elevate.

## Threading and Locking

- `PowerInit()` runs single-threaded during boot.
- Each snapshot read takes `g_power_lock` and re-samples.
- Reboot / halt are terminal. No teardown ordering races to worry
  about, but the implementations explicitly mask interrupts before
  the final write so an IRQ doesn't trample the reset sequence
  mid-flight.

## Safe MSR access

Every MSR read on this page goes through
[`arch::ReadMsrSafe`](../../kernel/arch/x86_64/msr_safe.h), an
extable-guarded `rdmsr` mirroring the pre-existing `WriteMsrSafe`
template. A `#GP` from an MSR the part does not implement is redirected
to a fixup that returns `false` with the destination untouched.

Why it matters here: before it existed, a bad `rdmsr` was
unrecoverable, so every consumer on this page defended with a static
"recognised vendor AND not under a hypervisor" gate. That gate was a
prediction, and it was wrong in both directions — it suppressed
frequency telemetry on hypervisors that do expose the counters, and it
was the reason an AMD dev box reported no CPU temperature at all. The
consumers now ASK the hardware and report exactly what came back.

A `false` return means **unsupported**, deliberately a different fact
from a successful read of `0`. Each consumer caches its probe result: a
declined probe costs a trap plus one `[extable] recovered kernel trap`
line, which is diagnostic once and a flood if repeated.

`MsrSafeSelfTest()` gates both extable rows plus a live read of
`IA32_APIC_BASE`. Registration happens in the boot extable block, and
the three sensor probes now run after it.

## CPU Temperature

Intel and AMD do not put the sensor in the same place, so
`arch/x86_64/thermal.{h,cpp}` carries two paths and reports which one
answered in `ThermalReading::source`.

- **Intel** — MSRs. `IA32_THERM_STATUS` (0x19C) bits 22:16 are the
  distance below TJMax; `MSR_TEMPERATURE_TARGET` (0x1A2) supplies
  TJMax, with `tj_max_valid` distinguishing a measured limit from the
  100 C architectural fallback. `IA32_PACKAGE_THERM_STATUS` (0x1B1) is
  the package figure.
- **AMD** — **not an MSR.** Zen reports core temperature through the
  System Management Network: `THM_TCON_CUR_TMP` at SMN address
  `0x00059800`, reached by writing the address to PCI config `0x60` and
  reading `0x64` on device `0:0.0`. Bits 31:21 are an 11-bit count at
  0.125 C/LSB; bit 19 selects the -49..206 C range. The decoded figure
  is Tctl.
- **Family gate** — 17h / 19h / 1Ah only. Pre-Zen AMD parts have a
  thermal register at a different PCI function with a different layout,
  so an unrecognised family reports **unsupported** rather than
  decoding into a confident wrong number.
- **Cross-vendor safety** — the SMN index write is refused unless the
  host bridge answers vendor `0x1022`. On an Intel MCH that offset is a
  DRAM-configuration register, so we never touch it. The index/data
  pair is a two-step non-atomic sequence and takes its own spinlock
  (lockdep class `smn`, ordered above `pci-config`).
- **Decode testing** — the arithmetic lives in the freestanding
  [`cpu_sensor_math.h`](../../kernel/arch/x86_64/cpu_sensor_math.h) and
  is covered by `tests/host/test_cpu_sensor_math.cpp`. This split is
  load-bearing: QEMU models no SMN aperture, so a boot can only prove
  the plumbing does not fault — it can never prove the decode. The
  arithmetic is where a wrong shift silently turns 61 C into 488 C.

**Validation status:** the AMD path is implemented but **not validated
on hardware**. A bare-metal boot on a Zen part would print
`[thermal] source=amd-smn core=<n>C`; under QEMU the correct output is
`[thermal] source=none temp=unsupported`.

## Thermal Throttle Probe

The thermal throttle state is part of `PowerSnapshot`
(`thermal_throttle_hit`). The runtime checker
([Diagnostics](../kernel/Diagnostics.md)) does **not** currently sample
it post-boot — adding a periodic thermal poll to the heartbeat is a
small, well-bounded next step once the operator surface needs it.

## RAPL Power Telemetry (read-only)

`kernel/arch/x86_64/rapl.{h,cpp}` reads the RAPL (Running Average Power
Limit) energy + power-info MSRs and decodes them into joules / watts /
the TDP envelope. It is **read-only** — it never writes a RAPL MSR.
Raising a power limit (`MSR_PKG_POWER_LIMIT`) without adequate cooling
can overheat the package, so per the
[Hardware-Safety contract](../security/Hardware-Safety.md) RAPL is
read-only telemetry by default; a future limit-*setting* surface must
sit behind a kernel capability + an explicit cooling-aware tune mode.

- **Intel** (architectural since Sandy Bridge): `MSR_RAPL_POWER_UNIT`
  (0x606) for the unit exponents, `MSR_PKG_POWER_INFO` (0x614) for the
  TDP / min / max envelope, `MSR_PKG_ENERGY_STATUS` (0x611) and
  `MSR_DRAM_ENERGY_STATUS` (0x619) for cumulative energy.
- **AMD** (family 17h+): `MSR_AMD_RAPL_PWR_UNIT` (0xC0010299) +
  `MSR_AMD_PKG_ENERGY_STAT` (0xC001029B); no `PKG_POWER_INFO`, so TDP
  reads "unknown".
- **Gating** mirrors the thermal probe exactly: reads issue when
  `CpuHas(kCpuFeatMsr)` AND the vendor is recognised, through
  `ReadMsrSafe`. Presence is then decided by `POWER_UNIT` answering
  something other than 0 or all-ones, which was always the right test.
  There is no "bail under any hypervisor" gate any more — one that
  exposes RAPL yields real numbers, one that does not yields
  `valid=false`.
- **Surface:** `RaplRead()` (one-shot), `RaplSamplePackagePowerMw(ms)`
  (busy-waits a window for a live spot reading), `RaplProbe()` (boot
  one-liner), and `RaplSelfTest()` (pure-math unit-decode test, gates
  CI). The `hwmon` shell command shows the package energy / TDP / live
  draw alongside thermal + battery.

## CPU Frequency Telemetry

`kernel/arch/x86_64/cpufreq.{h,cpp}` reads the architectural
frequency-reporting MSRs and decodes them to MHz. The read half is
unconditional; the *control* half is default-inert and described in the
next section.

- **Intel:** `MSR_PLATFORM_INFO` (0xCE) for the base + max-efficiency
  ratios, `IA32_PERF_STATUS` (0x198) for the current operating ratio,
  `IA32_MPERF`/`IA32_APERF` (0xE7/0xE8) for the effective frequency under
  load (`base * dAPERF / dMPERF`). The reference clock is taken as
  100 MHz (Nehalem+/Zen BCLK).
- **AMD (family 17h+):** `MSR_PSTATE_DEF` (0xC0010064 + n) carries
  FID/DID per P-state; `CoreCOF = FID / DID * 200 MHz`. P0 is the base
  frequency and the lowest enabled state is the max-efficiency point.
  `MSR_PSTATE_STATUS` (0xC0010063) names the live state, which is how
  `current_mhz` is obtained on AMD — `IA32_PERF_STATUS` is Intel-only.
  Zen-family-gated for the same reason as the thermal path.
- **APERF/MPERF** additionally require the CPUID advertisement (Intel
  leaf 6 ECX bit 0, AMD `0x80000007` EDX bit 10 `EffFreqRO`) as well as
  a successful read. Without that, QEMU TCG answering 0 for unknown
  MSRs would let us claim counters frozen at zero.
- **Gating**: `CpuHas(kCpuFeatMsr)` && recognised vendor, then per-MSR
  probing through `ReadMsrSafe`. No hypervisor gate.
- **Honesty**: `CpuFreqReading` splits `valid` into `current_valid`,
  `ratios_valid` and `counters_valid`, because a part can publish its
  static base ratio while declining a live operating point. An
  unsupported reading returns entirely empty, so a caller that only
  checks `valid` cannot pick a plausible zero out of the record.
  `TelemetryCpuInfo` propagates `current_mhz_valid` / `base_mhz_valid`
  rather than collapsing them.
- **Surface:** `CpuFreqRead()`, `CpuFreqSampleEffectiveMhz(ms)`,
  `CpuFreqProbe()` (boot one-liner), `CpuFreqSelfTest()` (pure-math
  ratio→MHz + Zen P-state + effective-freq test plus the
  unsupported-vs-zero invariant, gates CI). Shown by `hwmon`.

## CPU P-state Control (default-inert, operator-unlocked)

Landed 2026-07-29. Until then cpufreq was read-only because
[Hardware-Safety](../security/Hardware-Safety.md) forbade writing
`IA32_PERF_CTL` / HWP at all; the project owner approved P-state
*selection* on 2026-07-29 and that row was amended in the same commit.
**Voltage did not open and is not planned to.**

**Three gates, all required before a single MSR is written:**

1. **Tune mode.** `cpufreq=tune` on the boot cmdline. Off by default —
   without it `CpuFreqSetTarget` returns `TuneModeOff` before reading
   anything, so a normal boot leaves no trace on the hardware.
   `CpuFreqTuneEnable()` is called once from `BootBringupKernelServices`
   and logs `[cpufreq] tune=enabled`.
2. **Capability.** `kCapPowerTune` (`kernel/proc/process.h`). The only
   caller is the shell's `cpufreq set`, which takes it through the
   normal `RequireCap` / elevation-broker path. `arch` has no view of
   the process model, so the cap check is the *caller's* obligation and
   is documented as such on `CpuFreqSetTarget`.
3. **Platform-advertised window.** The request is admitted only if it
   lies inside a window read out of this part's own registers on this
   call. Out-of-window is **refused, not clamped** — clamping would
   apply a number nobody chose with no error to notice
   (`cpu_sensor_math::RatioAdmit`).

**Mechanisms**, preferred in this order:

- **Intel HWP** (`IA32_HWP_REQUEST`, 0x774) when `CPUID.06H:EAX[7]` says
  HWP exists *and* `IA32_PM_ENABLE` bit 0 says firmware already turned
  it on. Window from `IA32_HWP_CAPABILITIES` (0x771) lowest..highest.
  Sets min == max == desired to pin the point; `CpuFreqSetTarget`
  preserves firmware's EPP while `CpuFreqSetTargetWithEpp` sets a
  clamped `0..255` EPP hint (`cpu_sensor_math::HwpClampEpp`, tested in
  `tests/host/test_cpufreq_epp.cpp`), preserving the activity window and
  package-control bit. Note the unit here is an abstract *performance*
  value, not architecturally a bus ratio — it is 1:1 with the ratio on
  every shipping part, but `cpufreq` labels it as such rather than
  rendering it as MHz.
- **SMP Broadcast.** Both `CpuFreqSetTarget` and
  `CpuFreqSetTargetWithEpp` broadcast across every online CPU via
  `cpu::IpiCallEach` (`wait=true`) so per-core P-state and HWP domains
  update system-wide rather than only on the calling core.
- **Intel legacy** (`IA32_PERF_CTL`, 0x199) otherwise. Window floor is
  `IA32_PLATFORM_INFO` bits 47:40 (max-efficiency ratio), ceiling is
  `MSR_TURBO_RATIO_LIMIT` (0x1AD) bits 7:0 where the part exposes it,
  else the max non-turbo ratio — never a guessed headroom.
  Read-modify-write preserves bit 32 (IDA/turbo disengage).
- **AMD** (`MSR_PSTATE_CTL`, 0xC0010062) selects an **index** into the
  platform's own `MSR_PSTATE_DEF` table. A lower index is a higher
  frequency. Only indices the platform actually enabled are admitted —
  window membership alone is not enough, since the table can have holes.
  Offered only while CPPC is off: with it on, the part ignores the index.
  So `cpufreq=tune` reports no control on a Zen part where firmware or
  `cpufreq=auto` turned CPPC on (since 2026-12-21; before, it wrote an index
  that did nothing). To find out, the boot-time probe reads the CPPC
  registers on such a part whatever the switches say.

**What is never written:** `MSR_PSTATE_DEF` itself (its `CpuVid` field
would couple a voltage to the ratio — the whole reason AMD control is
index selection), the OC mailbox `0x150`, RAPL power limits, and
PROCHOT / thermal-throttle bits. The tune path also never *enables* HWP:
`IA32_PM_ENABLE` bit 0 is write-once until reset and switching the
platform into hardware-managed P-states is a larger commitment than
setting one operating point. Only the separate switch below does that.

**Safety of the write itself.** Every write goes through
`WriteMsrSafe`, so a `#GP` on a part that declines the MSR is a
recovered fault and a `WriteFailed` status rather than a dead box. Every
write is then read back from the same register and compared; a
disagreement is `NotVerified`, not silence.

**No guest reach.** No syscall exposes any of this, so no Win32 or Linux
thunk can request a frequency change regardless of the caps the guest
holds. That is deliberate on two counts: an unattended thermal load, and
the fact that a workload able to modulate the clock has a
cross-isolation signalling channel and a Hertzbleed-class timing
amplifier.

**Surface:** `CpuFreqControlRead()` (window + mechanism + current +
`epp_supported`/`current_epp`, safe on any boot),
`CpuFreqSetTarget(value)`, `CpuFreqSetTargetWithEpp(value, epp)`,
`CpuFreqTuneEnabled()`, `CpuFreqSetStatusName()`. Operator command:
`cpufreq` shows the window (and EPP when HWP is active), `cpufreq set
<n> [epp]` applies across all online CPUs and then reports a 200 ms
APERF/MPERF *delivered* frequency, which is a different claim from "the
request register holds what we wrote."

### Autonomous policy (`cpufreq=auto`)

A second boot switch, independent of `cpufreq=tune` and off by default.
The hardware picks the frequency; the kernel sets only how it weighs
energy against performance (`kernel/arch/x86_64/cpufreq_policy.h`, wired
in `cpufreq_ctl.cpp`).

- **Which parts:** Intel with HWP *and* its preference field
  (`CPUID.06H:EAX[7]` and `[10]`), AMD with CPPC in MSRs
  (`CPUID 0x80000008 EBX[27]`). Anything else reports `unsupported` once
  and is left alone.
- **What is written:** `IA32_PM_ENABLE` / `IA32_HWP_REQUEST`, or
  `CPPC_ENABLE` (0xC00102B1) / `CPPC_REQ` (0xC00102B3). Of the request only
  bits 31:24 change, except when an AMD request still holds its reset value:
  a maximum of 0 would pin the core at its slowest, so the part's own window
  from `CPPC_CAP1` goes in, with desired 0 (hardware chooses). Never a fixed
  ratio, never a voltage. The enables last until the next reset, so what can
  be checked is checked first.
- **Preference:** 0x00 for the performance bias, 0x80 balanced, 0xC0 power
  save. It follows `sched::SchedPowerBias()`, which the environment monitor
  derives from AC, battery, heat and form factor.
- **When:** `CpuFreqAutoPoll` runs on the environment monitor's tick. It
  writes on every online CPU at the first tick, on a policy change, when the
  number of online CPUs changes, and when the registers no longer hold the
  setting (S3 resets them; an AMD request whose maximum is back at 0 counts,
  whatever its preference byte says); otherwise it only reads. A successful `cpufreq
  set` stops it for the rest of the boot.
- **Boot log:** `[cpufreq] auto mechanism=<hwp|cppc|none> result=<...>
  preference=<n> cpus=<n>`. The bare `cpufreq` command shows the same state
  on any boot, without the switch, reads only.
- **Proof:** `tests/host/test_cpufreq_policy.cpp` runs the logic against
  recorded CPUID / MSR tables and logs every access. No real part has run it.

**Thermal & battery policy:** [`drivers/power/thermal_battery_policy.h`](../../kernel/drivers/power/thermal_battery_policy.h)
evaluates `ThermalBand` (`Normal`/`Warm`/`Hot`/`Critical`) and
`BatteryBand` (`Healthy`/`Low`/`Critical`, suppressed on AC online /
charging to eliminate alert flapping) with explicit exit hysteresis,
updated on `PowerInit()`, `PowerSnapshotRefresh()`, and
`PowerPolicyEvaluate()`, and registered under fault domain
`drivers/power` (`PowerShutdown` + `PowerInit`). Covered by
`tests/host/test_thermal_battery_policy.cpp`.

**Boot log:** `[cpufreq] ... control=<hwp|perf_ctl|amd_pstate|none>
window=<lo>..<hi> tune=<on|off>` on every boot;
`[cpufreq] set mechanism=… old=… new=…` at WARN on each transition.

## Known Limits / GAPs

- **RAPL is read-only.** Energy / power / TDP readout only; setting a
  power limit is deliberately not implemented (Hardware-Safety
  pre-landing row "RAPL power-limit raise").
- **CPU P-state control is silicon-unverified.** The gating, the
  admission math and the read path are proven (host tests + boot
  self-test + clean boot under TCG and KVM). The *write* path is not:
  QEMU answers none of the frequency MSRs under either accelerator, so
  no boot has ever executed a `wrmsr` to `IA32_PERF_CTL` /
  `IA32_HWP_REQUEST` / `MSR_PSTATE_CTL`, and QEMU models no real
  P-states, so even a write that returned without faulting would prove
  nothing about delivered frequency. First-boot-on-real-hardware should
  check `cpufreq` reports a plausible window, then `cpufreq set` and
  confirm the reported APERF/MPERF *delivered* MHz moved.
- **HWP and CPPC stay as firmware left them by default.** Only
  `cpufreq=auto` turns them on. On a tune boot without it, control falls
  back to legacy `IA32_PERF_CTL` (and `CpuFreqSetTargetWithEpp` refuses with
  `Unsupported`).
- **`cpufreq=auto` and the deep idle states are silicon-unverified.** QEMU
  offers neither. The first bare-metal run should compare package watts
  (`hwmon`) at idle with and without `idle=c1`, and effective MHz plus watts
  under one load with and without `cpufreq=auto`.
- **AMD idles in C1.** Its deeper states are entered through the ACPI `_CST`
  I/O port, which is not evaluated. Intel stops at core C6; package C8 and
  deeper are not asked for. See [Scheduler](../kernel/Scheduler.md#idle-wait).
- **RAPL is still read-only.** Raising a power limit is a separate,
  unapproved surface — the P-state slice did not open it.
- **No EC region writes / thermtrip overrides.** ACPI `_BST`/`_BIF`/`_PSR`/`_LID`
  and EC reads are live via `acpi_power.cpp` and `ec.cpp`, and periodic
  `PowerSnapshotRefresh()` evaluates thermal + battery hysteresis bands;
  without ACPI power AML (e.g. QEMU) there are no battery readings.
- **S3 suspend/resume: core landed, gated.** The wake trampoline, the
  CPU architectural save/restore, the FACS waking-vector handshake and
  the per-driver Suspend/Resume + veto contract are in tree (see
  "Suspend-to-RAM (S3)" below). Every real PC still refuses S3 today,
  because display, xHCI, HD Audio, SDHCI, USB4, IOMMU and TPM have no
  restore path and veto it. Storage, supported NICs and SMP no longer
  block it. S4 is not modelled at all.
- **ACPI events.** The ACPI SCI wakes the environment monitor: a
  power-button press shuts the machine down, and EC `_Qxx` events drive
  lid, AC and battery handling, with a periodic poll as backup.
- **AMD thermal is unvalidated on hardware.** QEMU emulates no SMN
  aperture, so only the decode math and the "reports unsupported"
  behaviour are proven. See the validation note above.
- **AMD reports Tctl, not Tdie.** First/second-generation Threadripper
  and the X-suffix Ryzen 1000/2000 parts bias Tctl above Tdie by a
  fixed +10..+27 C; the bias table is keyed off the brand string and is
  not carried.
- **AMD has no package temperature and no junction limit** on this
  path — the SMN register carries neither, and per-CCD sensors sit at
  family-dependent addresses. Both report unsupported/unknown, never 0.

## Wave 23 Thermal/RAPL, Backlight & S3 Breadth

- Extended 2016–2026 CPU thermal/MSR telemetry (`kernel/arch/x86_64/thermal.{h,cpp}`), ACPI power/wakeup (`acpi_power.{h,cpp}`, `acpi_wakeup.{h,cpp}`), panel backlight (`backlight.{h,cpp}`), and IOMMU-aware S3 suspend/resume hardening (`suspend.{h,cpp}`; verified via host tests `test_hda_thermal_wave23` and `test_iommu_hw_wave23`; physical bare-metal S3 remains unverified).

## Related Pages

- [ACPI](../kernel/ACPI.md) — the parsing layer this driver consumes
- [Runtime Recovery](../security/Runtime-Recovery.md) — terminal halt
  on panic
- [Capabilities](../security/Capabilities.md) — the capability model
- [Driver Overview](Driver-Overview.md) — how this driver fits the
  family
- [Diagnostics](../kernel/Diagnostics.md) — thermal as a runtime signal
- [Roadmap](../reference/Roadmap.md) — suspend / resume

## Suspend-to-RAM (S3)

Landed 2026-07-29. Three pieces:

| Piece | File | Job |
|---|---|---|
| ACPI plumbing | `kernel/acpi/acpi.cpp`, `aml.cpp` | `FacsAddress`, `AcpiSetWakingVector`, `AcpiSleepTypeFor`, `AcpiSleepWriteControl`, generic `AmlReadSleepPackage` |
| Wake trampoline + context | `kernel/arch/x86_64/acpi_wakeup.{S,cpp,h}` | real -> protected -> long mode blob at physical `0x9000`; `AcpiSuspendEnter` / `AcpiWakeResume64` save/restore pair |
| Orchestration | `kernel/power/suspend.{h,cpp}` | participant + veto registry, refusal outcomes, self-test |

### The refusal contract

`PowerSuspendToRam` returns a `SuspendOutcome`; only `Cycled` means the
machine slept. The other five each name a distinct reason
(`no-acpi-s3-package`, `no-waking-vector`, `device-refused`,
`multiple-cpus-online`, `platform-declined`). Nothing collapses into a
falsy value: `SLP_TYP == 0` is a legal encoding, so "firmware declares
no `\_S3`" is carried by a bool return, never by a zero.

Drivers opt in with `PowerSuspendRegister(name, prepare, resume)` or
opt out with `PowerSuspendVeto(name, reason, scope)`. `scope` is
`VetoScope::AllModes` (the default; blocks S3 and S0ix) or
`VetoScope::S3Only` (a controller that loses its state in S3 but keeps it
in S0ix, where the device stays powered). `PowerSuspendLastRefuser()`
names whoever refused the last attempt, and the UI Sleep notice shows it
("This computer can't sleep right now. Refused by: xhci").

Drivers register from their own tasks (the boot thread, the i2c-hid task,
the heartbeat for the watchdog, env-monitor for the power button), so
`PowerSuspendRegister` is lock-free: a compare-exchange on the slot's name
claims it, and the count the suspend path reads covers only filled slots.
Two registrations at the same moment both land (`test_suspend_register_race`,
which CI's thread-sanitizer run covers).

Before any participant prepares, S3 and S0ix run the storage flush
(`PowerFlushStorage`: the shutdown `Filesystem` and `BlockFlush` hooks,
never `ControllerOff`), printing `[power] storage flush hooks=N`. The NVMe
prepare also sends a normal-shutdown notification (`[nvme] suspend-notify
ctrl=N shst=2`) and the AHCI prepare flushes each port's write cache
(`[ahci] suspend-flush ports=P flushed=F`); a failure of either refuses
the suspend and rolls the driver back. `s3-cycle-smoke.sh` (`s3test=smp`)
requires both lines before `[suspend] entering S3`, and
`test-power-shutdown-wiring-contract.py` pins that the notify / flush
comes before CC.EN is cleared and before the AHCI engines stop.
Today:

| Driver | Status |
|---|---|
| serial (16550) | participant — `SerialInit` on resume |
| PS/2 keyboard and mouse | one participant — `Ps2InputSuspend` keeps keyboard commands back, `Ps2InputResume` re-runs the 8042 bring-up (keyboard, then mouse) and re-routes both IOAPIC pins |
| block storage (NVMe / AHCI) | participants — `NvmeSuspendPrepare`/`Resume` (with BAR0 restore if PCI reset cleared it) and `AhciSuspendPrepare`/`Resume`, zero-`MapMmio` re-init with busy-I/O refusal rollback |
| NIC (e1000/e1000e, PCnet, virtio-net) | participant — `NetSuspendPrepare`/`Resume` zero-`MapMmio` ring/controller re-init. Any other online NIC, such as RTL8125, refuses the suspend |
| xHCI (PCI 0C/03/30) | S3-only veto — no save / re-init of the command, event and transfer rings |
| HD Audio (PCI 04/03) | S3-only veto — no CORB/RIRB, stream or codec restore |
| display (PCI 03/xx, incl. virtio-gpu) | S3-only veto — no mode-set or framebuffer restore |
| virtio-blk (1AF4:1001 / 1042) | S3-only veto — no virtqueue re-init |
| SDHCI (PCI 08/05) | S3-only veto — no host controller / card re-init; the SD block device would be dead after wake |
| USB4 NHI (PCI 0C/03/40) | S3-only veto — no NHI ring / router restore |
| IOMMU (when detected) | S3-only veto — no remapping register save/restore |
| TPM (when started) | S3-only veto — no `TPM2_Shutdown(STATE)` is sent, so firmware runs `Startup(CLEAR)` on wake and resets the PCRs that sealed secrets depend on (CVE-2018-6622 class) |

The vetoes come from `PowerSuspendVetoUnmanagedDevices()` (a PCI class scan
through `ClassifyUnmanagedSuspendDevice`, plus the IOMMU and TPM checks), which
`kmain` calls after the boot-time live S3 self-tests (`s3test=`), so those
tests still exercise the storage and NIC participants. Each prints
`[suspend] S3 veto: <name>`. GAP: drop a row when its driver registers a
real participant.

The class scan is a **denylist**: it vetoes the drivers known to keep
state with no restore path. Controllers DuetOS has no driver for (EHCI,
UHCI, OHCI) hold no kernel state and are not listed. A new driver that
binds a PCI class missing from the classifier and registers nothing is
still read as consent. Today every real machine has a display adapter,
which vetoes S3 on its own. GAP: switch the scan to default-deny (veto any
enumerated function that no participant claims and no allowlist covers)
before the display veto is lifted.

The veto table holds 16 entries. A veto that does not fit is not dropped
silently: `PowerSuspendVeto` latches an overflow that refuses S3 (and
S0ix, when the dropped veto was `AllModes`), naming
`veto-table-overflow`.

`s3test=veto` makes `kmain` attempt one S3 right after the scan and print
`[suspend-selftest] post-veto outcome=<outcome> refuser=<name>`.
`tools/test/s3-veto-smoke.sh` boots QEMU (which always has xHCI and a
display adapter) with it and requires `device-refused`, a named refuser,
one veto line each for `xhci` and `display`, and no `[suspend] entering S3`. The clock needs no participant: `HpetResume` calls
`time::TimekeeperResume`, which rebases the clocksources above the
monotonic high-water mark, and wall time reads the CMOS RTC on every call.

### UI Sleep: S3 or S0ix

Every UI Sleep entry (quick launcher, control center, Start menu) calls
`SleepFromUi()` in `kernel/core/boot_tasks.cpp`, which runs
`PowerSuspendSystem()`: S3 when the platform has `\_S3` and a FACS waking
vector, S0ix Modern Standby when the FADT advertises
`LOW_POWER_S0_IDLE_CAPABLE` and S3 is not available. With neither, the
dispatcher still runs the S3 gate, so the notification shows the precise
refusal (`device-refused`, `no-acpi-s3-package`, `no-waking-vector`),
never a blanket one. A refusal is never turned into a fallback to the
other mode. S0ix honours only `AllModes` vetoes, so on an S0ix platform the
S3-only rows above do not block Sleep. Host test:
`tests/host/test_power_suspend_gating.cpp`.

S0ix wake attribution: the kernel deep-idle hook reports only causes it
observed and that were armed (`S0ixCompleteIdleWake`). It decodes EC `_Qxx`
events (lid, hotkey, AC, battery, thermal), the PM1 fixed-feature **power
button** (not a HW-reduced-ACPI or control-method one, see the GAP below) and
the **RTC alarm** (`S0ixDecodeWakeCause`). A scheduler tick or any other
interrupt is not a cause, so the hook re-idles inside a 1 s window
(`SpinDeadline`, TSC-bounded) and reports no cause only when the window ends
(one spurious wake for `RunCycle`). While the hook holds the SCI wake
capture (`AcpiSciBeginWakeCapture` .. `EndWakeCapture`, when the power
button is armed) a PWRBTN press is a wake, not a shutdown request:
`AcpiSciRouteFixedEvents` sends it to the wake latch instead of
`SciPending::power_button`. A press in the microseconds between hook calls
still reaches env-monitor as a shutdown request. RTC wake = the idle budget
as an alarm: `PowerEnterS0ix` arms the CMOS alarm
(`arch::RtcAlarmArmAfterSeconds`, whole seconds, under 24 h) when
`kS0ixWakeRtc` is armed and `idle_budget_ms >= 1000`, and disarms it after the
cycle; attribution reads PM1 RTC_STS (RTC_EN armed during capture) and polls
the CMOS Status-C alarm flag, because QEMU ich9 sets RTC_STS only on a wake
from S3 while real chipsets set it in S0. A cycle with no wake now lasts
about (`max_spurious_wakes` + 1) x 1 s when no idle budget is set. With a
budget (`PowerEnterS0ix` publishes it via `S0ixSetDeepIdleBudgetMs`) one hook
call covers all of it (`S0ixDeepIdleWindowNs`): the budget itself, or, with
RTC wake armed and a budget of at least 1 s, the alarm's whole seconds plus
250 ms of slack, so the CMOS alarm lands inside the call however long the
budget is. Before, fixed 1 s windows used up the 16 spurious retries at about
17 s and a longer budget's RTC wake was never attributed (pinned by
`test_s0ix_wake_attr_l21a` `TestLongBudgetRtcWakeAttributed`). A sub-second
budget is not rounded up to 1 s. With RTC wake armed, a cycle that times out
can run up to about 1.25 s past a fractional-second budget.
GAP: the LAPIC tick still wakes MWAIT every 10 ms (re-idled, not tickless).
GAP: PM1 fixed-feature power button and RTC only; HW-reduced ACPI and control-method (FADT PWR_BUTTON) power buttons are not attributed -- revisit with PNP0C0C Notify(0x80) routing. On those platforms `AcpiSciInit` leaves the SCI inactive, so `AcpiSciBeginWakeCapture` does nothing. Such a press is not recorded as the wake cause, but it no longer shuts the machine down: see `PowerButtonPressed` under [Laptop Power Events](#laptop-power-events).
RTC wake is attributed only when `PowerEnterS0ix` really armed the alarm (`S0ixSetDeepIdleRtcAlarmArmed`): alarm registers left over from an earlier cycle set the CMOS AF flag too, and must not read as a wake. S3 (`PowerSuspendToRam`) brackets its sleep with the same capture and `AcpiSciEndWakeCapture` acks a PWRBTN_STS still latched, so the press that wakes S3 is the wake cause and not a shutdown request. A press captured as a wake prints `[env/sci] PWRBTN_STS wake` (a shutdown-bound press still prints `latched`).
There is no QEMU S0ix path (the q35 FADT lacks `LOW_POWER_S0_IDLE_CAPABLE`),
so this is covered by host tests (`test_s0ix_wake_attr_l21a`,
`test_rtc_alarm_l21a`) and the boot self-tests. Known race: AML SystemIO
operation regions over ports 0x70/0x71 bypass the CMOS lock (deep-pass
w3u-a5), so an AML write can corrupt an alarm programming.

### Proving it

`tools/test/s3-cycle-smoke.sh` defaults to `S3_CMDLINE=s3test=smp` (post-SMP,
post-storage/NIC live cycle; override with `S3_CMDLINE=s3test=1` for the early
UP pre-device window), sets `DUETOS_ALLOW_REBOOT=1` and `DUETOS_LEGACY=1`,
waits for `[suspend] entering S3`, confirms QEMU's run-state is `suspended`,
delivers a QMP `system_wakeup` (`tools/qemu/qmp.sh wakeup`), then requires
`[suspend] resumed from S3`, `[smp/s3] resumed APs=N/N` (for `s3test=smp`),
continued post-resume output, and zero fault signatures afterwards. CI runs it
as a `build.yml` `tool-smokes` leg against the debug artifact.

Two QEMU-specific notes, both learned the hard way:

- **`-no-reboot` breaks S3.** Waking goes THROUGH a platform reset, so
  `-no-reboot` turns a healthy resume into a shutdown before the guest
  executes an instruction. `DUETOS_ALLOW_REBOOT=1` drops the flag.
- **SeaBIOS resumes, OVMF does not.** Under `DUETOS_LEGACY=1` the
  firmware re-enters the waking vector and the cycle completes. Under
  OVMF the trampoline's first real-mode breadcrumb never appears, so
  the firmware is not honouring the vector. UEFI S3 resume is therefore
  unproven.

### Known limits

- `ResumePlatform` restores BSP `XCR0` via `FpuInitAp()` before re-enabling
  timer preemption and re-programs LAPIC / IOAPIC / HPET via `LapicResume` /
  `IoApicResume` / `HpetResume` without calling `mm::MapMmio`, reusing the
  boot-time MMIO pointers across S3 cycles (pinned by
  `tests/host/test_s3_resume_mmio.cpp`). `HpetResume` then calls
  `time::TimekeeperResume` (also with no HPET) so `MonotonicNs()` continues
  across the sleep instead of restarting with the counter / TSC (see
  [Time](../kernel/Time.md)). `AcpiWakeResume64` boots via
  `BootPml4Phys()` and restores `CTX_CR3`/`CTX_SS`/`CTX_RSP` before the
  far-return CS reload so post-SMP low-map lockdown remains safe.
- SMP AP park/quiesce and INIT-SIPI-SIPI resume (`SmpPrepareApsForSuspend` /
  `SmpResumeApsAfterS3`) landed in Wave 15 and are verified live under QEMU
  SeaBIOS (`s3test=smp`, 3/3 APs resumed, 4/4 CPUs online).
- OVMF UEFI S3 resume and physical-silicon S0ix remain unverified on real hardware. Wave 24 added a strictly read-only UEFI ACPI/FACS + low-memory wake-page probe (`boot/uefi/main.cpp` `[uefi/s3]`), pure 32-vs-64-bit waking-vector mutual-exclusion planning (`acpi_wakeup.{h,cpp}`), freestanding `S0ixStateMachine` (`kernel/power/s0ix_state.{h,cpp}` with Intel/AMD LPS0 `_DSM` UUID codecs, MWAIT hint planning, wake-source masks, and per-device veto rollback), and storm-protected ACPI EC `_Qxx` routing (`ec.{h,cpp}`, `acpi_power.{h,cpp}`, verified in `test_power_s0ix_uefi_s3_wave24`).

# Hardware Watchdog

> **Audience:** Kernel and driver authors, operators of unattended machines
>
> **Execution context:** Kernel — heartbeat thread (start), `khungtask` and the timer interrupt (reloads), panic path and debugger stop (hold)
>
> **Maturity:** Opt-in (`watchdog=1`). Proven on QEMU's ICH9 TCO and i6300ESB only; no real PC has run it

## Overview

`kernel/drivers/watchdog/` drives a chipset timer that resets a machine which
stopped working, so that GRUB's A/B counter can fall back to the old boot
slot. It is off unless the boot command line has `watchdog=1`; without the
option the driver does not even look for the device.

| Timer | Found by | Notes |
|---|---|---|
| i6300ESB | PCI `8086:25AB` | QEMU `-device i6300esb`; wins when both exist |
| ICH9 TCO | ICH9 LPC bridge (`8086:2912`, `2914`, `2916`-`2919`) at `00:1f.0`, class `06.01` only | QEMU q35; needs the board to allow clearing `NO_REBOOT` |

Files: `chipset_watchdog.h` (register sequences and the reload rule, pure,
host-tested), `watchdog.{h,cpp}` (discovery, state, who reloads).

## When the machine is reset

The heartbeat thread starts the timer when it starts, before its first sleep.
The timer resets the machine 64 s after its last reload.

`khungtask` reports every 500 scheduler ticks (`WatchdogPet`). While its last
report is at most 1500 ticks old, the timer interrupt of any CPU reloads the
timer, once per 16 ticks (`WatchdogTick`). Both sides of that rule count in
ticks, so it holds on a machine whose ticks come late.

| What stopped | Reset after |
|---|---|
| No CPU takes interrupts any more | 64 s |
| Interrupts go on, no task runs | `khungtask`'s report becomes 1500 ticks old (15 s at the nominal rate), then 64 s |
| The kernel panicked, also because it noticed a hang itself (NMI watchdog, soft lockup) | 64 s after the dump is written and the panic screen is drawn (its last line says so) |
| The kernel panicked and `panic_wait=gdb` is set | never on the TCO; an i6300ESB after 34 minutes |
| The heartbeat thread is stuck in a block read | not at all: the machine works, the hung-task detector reports it |

- The heartbeat does not report. It reads block devices, and a wedged USB
  stick that holds one of those reads for ever must not reset a machine that
  works.
- A panic holds the timer from its first step (`PanicWaitPeersHalt`) so the
  dump is not cut short, and every ending of the panic path calls
  `WatchdogPanicDone`, which starts one full countdown. That includes the
  endings that cut the dump short: a CPU fault inside it, a double fault, a
  wild RIP, a hardware NMI (`test_panic_endings`).
- Only the CPU that owns the panic (`PanicOwnedByThisCpu`) can end the hold. A
  second CPU that panics or faults meanwhile halts without starting the
  countdown under the first one's dump.
- `watchdog:max_reload_gap_ms` (kstat, `/proc/kstat`) is the longest time
  between two reloads since boot. A hold by a debugger is not a gap. A soak
  reads it to see how close a working machine came to the 64 s.

## Shutdown, sleep, debugger

- Stopped by the last shutdown hook and before S3 / S0ix; started again on
  resume. The sleep hooks are registered before the timer is first started.
- Held during a GDB stop. The i6300ESB has no off switch a stopped machine may
  use (its enable bit is in PCI config space, whose lock a stopped CPU may
  hold), so its hold is the longest countdown, 34 minutes. Every pause holds
  again, and the GDB stop loop pauses about once a second while it waits.
- A panic or a GDB stop may come between any two register accesses of a start,
  a stop or a reload. The state word says "busy" from before the first write
  of a start to after the last write of a stop, a pause holds the timer in
  every state but "off", and a start that a pause interrupted is done again,
  also when `khungtask` has ended the pause meanwhile (`test_chipset_watchdog`
  stops after every single access).
- The i6300ESB is not started while its registers read all ones (BAR not
  decoded after S3), because its enable bit would stick in PCI config space.
- The TCO's I/O base and the address of its `NO_REBOOT` register come from the
  LPC bridge's config space. They are believed only when PMBASE is where the
  FADT puts the PM1a event block and the root complex block lies in
  `0xFED00000`-`0xFEDFFFFF`, which is never RAM (`test_watchdog_map_tco`).

## Serial lines and tests

- `[watchdog] armed ich9-tco timeout=64s`, `[watchdog] off: <reason>`,
  `[watchdog] disarmed`.
- `tools/test/watchdog-smoke.sh [hang|panic|spin|off|control|load] [tco|i6300esb]`:
  `hang` stops every CPU with the lockup detectors switched off, `panic`
  panics, `spin` stops one CPU's interrupts with the detectors left on (one
  CPU; with a PMU the NMI watchdog panics first). Each must end in a reset.
  `control` and `load` must not. `panic` boots a disk with a crash-dump
  partition (`DUETOS_NVME_CRASHDUMP=1`) and wants the dump on it before the
  countdown starts; everywhere else but in `spin` a panic is a FAIL.
- `DUETOS_BOOTSLOT_HANG=1 tools/test/bootslot-grubenv-smoke.sh` proves the
  fallback to the old slot.
- Host: `test_chipset_watchdog`, `test_watchdog_map_tco`, `test_hung_task_watch`.

## Known limits

- GAP: a hang before the heartbeat thread starts is not covered.
- GAP: Intel chipsets after ICH9 and AMD's SP5100 TCO are not supported.
- GAP: a panic whose dump never ends keeps the TCO halted for good (an
  i6300ESB resets after 34 minutes).
- GAP: nothing restores the i6300ESB's BAR after S3, so there this timer stays
  off after the first sleep.
- GAP: SMI handlers of real firmware that reload the TCO are not switched off
  (the driver writes nothing outside the watchdog's own registers).
- No real PC has run it, and there has been no soak. Turn it on for A/B update
  boots only after one; see the [Roadmap](../reference/Roadmap.md).

Register writes are limited as described in
[Hardware Safety](../security/Hardware-Safety.md); the decisions and what they
rule out are in [Design Decisions](../reference/Design-Decisions.md).

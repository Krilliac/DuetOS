# Logging and Tracing

> **Audience:** Kernel hackers, driver authors, debuggers
>
> **Execution context:** Kernel — `klog` takes no lock (IRQ-safe to call; concurrent lines may interleave)
>
> **Maturity:** v0 stable

## Overview

`klog` is the kernel-wide logging facility. It is intentionally
**not** `printf` — log lines are tagged with severity, subsystem, and
an optional value; sinks fan out to the serial console, an in-RAM ring
buffer, and (when graphics are up) the kernel-log window.

`SerialWrite` is the early-bringup primitive used before `klog` is
online. It writes a raw byte sequence to COM1 and is safe to call from
panic handlers.

## Key APIs

```cpp
// kernel/log/klog.h
KLOG_INFO("subsys", "message");
KLOG_INFO_V("mm", "value", value);
KLOG_WARN("subsys", "message");
KLOG_WARN_S("pe", "missing DLL", "name", dll_name);
KLOG_ERROR("subsys", "message");
KLOG_TRACE("subsys", "message");

// kernel/arch/x86_64/serial.h (raw bringup)
duetos::arch::SerialWrite("[boot] ...");
```

There is no `printf`-style formatting. Each line carries the monotonic
timestamp. The kernel shell changes the runtime filter with `loglevel`
(severity threshold) and `logarea` (per-area on / off).

Text that a program, a disk or the network chose (a DLL name, a path, a task
name) must not be able to end its record and start a forged one. The value of
`KLOG_*_S` is cleaned on every sink: non-ASCII and control bytes print as `?`,
a double quote as a single one. In a direct serial line, write such text with
`arch::SerialWriteUntrusted`, which follows the same rule, and never with
`SerialWrite`. Not every older direct line does so yet (see the
[Roadmap](../reference/Roadmap.md)).

The ring takes no lock. Concurrent writers on several CPUs can interleave
or overwrite a line; an SMP-safe ring is future work (`klog.h`).

## Sinks

- **Serial sink (COM1)** — primary output during QEMU smoke and
  bringup. Color codes are emitted as ANSI when the host terminal
  supports them.
  COM1 input is interrupt-driven: ISA IRQ 4 (vector 0x24) moves the bytes into
  a 1 KiB ring and wakes the `serial-input` task (`arch::SerialRxStart`,
  [`serial_input.cpp`](../../kernel/core/serial_input.cpp)). The task looks
  for itself once a second, and polls every tick if interrupts are lost or
  could not be routed. Without a UART the task is not started. `SerialInit`
  re-arms the interrupt after S3. `tools/test/serial-paste-smoke.py` pastes 200
  characters and measures the echo (`SERIAL_AFTER_S3=1`: after a resume); it
  fails when a receive interrupt is reported lost or the echo is as slow as a poll.
  A kernel prompt takes COM1 over with `arch::SerialRxCaptureBegin` / `End`;
  until it gives it back the task gets no bytes.
- **Ring buffer sink** — fixed-size in-RAM ring with no lock. Crash dump
  prints the last N entries inline. The cleanroom-trace surface reads
  the ring without bumping reader cursors so the boot survey is
  non-destructive.
- **Window sink** — once the compositor is up, a Kernel Log window
  (rendered through `kernel/apps/`) tails the ring into a window.
- **Text mirror** (`core::SetLogMirror`) — one optional hook, called from
  `EmitTeeLine` with the same assembled record as the tee and the line
  sink (no timestamp, no colour, trailing newline, at most 383 bytes),
  after the runtime level/area filter and the serial write, with no level
  floor of its own. It runs in whatever context logged (task, IRQ, NMI,
  panic) with arbitrary locks held, so the callee may only copy into its
  own bounded buffer. Today the virtio-console klog mirror is the only
  user (see [Virtio](../drivers/Virtio.md)).

## Log Persistence

Once the FAT32 root volume is probed, the early-boot tmpfs file sink is
replaced by a disk-backed sink
([`kernel/log/klog_persist.h`](../../kernel/log/klog_persist.h)). It
appends every Info+ line to `KERNEL.LOG` on the FAT32 root so a boot's
log survives a reboot for post-mortem inspection.

- **Install** — `KlogPersistInstall()` runs once after the FAT32 probe.
  It truncates `KERNEL.LOG`, installs the file sink, and replays the
  current log ring through it so pre-install Info+ history is captured.
  Returns false (no-op) if no FAT32 volume is mounted. Idempotent.
- **Flush** — `KlogPersistFlush()` drains the 4 KiB scratch to disk; it
  is called on the 1 Hz UI tick so a long-uptime log reflects the ring
  within roughly a second. Safe to call when the sink isn't installed.
- **Drain worker** — when the pending ring fills past its high-water mark or
  drops a line, the producer rings a doorbell. A timer callback looks at it
  every 2 ticks and wakes the `klog-drain` task, which otherwise sleeps. A
  producer never wakes the task itself: it may hold the scheduler's own lock.
- **Cross-boot retention** — on install, `KERNEL.LOG` ages to
  `KERNEL.0`, the existing `KERNEL.<i>` archive chain shifts down one
  slot, and the oldest is dropped. A bounded number of past boots
  (depth 4 currently) are kept on disk.
- **Mid-boot rotation** — when `KERNEL.LOG` would grow past 256 KiB on
  the next flush, the same chain shift runs in-place, so a long-running
  boot doesn't grow the on-disk log unbounded.

`KlogPersistSelfTest()` writes a marker, flushes, reads back the tail of
`KERNEL.LOG`, and asserts the marker is present; it prints PASS / FAIL /
SKIP to COM1 (SKIP when FAT32 isn't mounted).

## Trace Scopes

`KLOG_TRACE_SCOPE(subsys, name)` declares a scope object that logs
function entry and exit with timing at Trace level. `subsys` and `name`
must be static strings. It compiles to nothing when trace logging is
compiled out. Use `loglevel` to turn trace output on and `logarea` to
narrow it.

## STUB / GAP Markers

Stub-marker convention from `CLAUDE.md`:

- `// STUB:` — handler returns a constant / does nothing /
  returns -ENOSYS / returns the wrong target. Real callers WILL
  behave incorrectly.
- `// GAP: <missing> -- <revisit>` — handler is correct on the v0
  happy path but a documented edge case is unimplemented.

The grep audit baseline is:

```bash
git grep -nE "// (STUB|GAP):"
```

`docs/sync-wiki.sh` counts these into the Home.md statistics block.

## Crash Dump

The crash dump path lives in `kernel/diag/`. Triggered on any
unhandled exception, it:

- Dumps GPRs with symbol resolution (`addr2sym`-style).
- Decodes register bits (CR0, CR4, EFER, RFLAGS).
- Symbolizes RIP, RSP, RBP, CR2 against the embedded kernel symbol
  table.
- Tags VA regions (cr2/rsp/rbp/rip vs known mm regions).
- Prints peer-CPU NMI snapshots once SMP lands.
- Prints per-CPU held-locks.
- Prints the last N klog ring entries inline.
- Walks page tables for `cr2` and `rip`.
- Snapshots Architectural LBR if CPU supports it.
- Records per-task syscall trail and per-process VM info.

It also emits a structurally-valid Windows minidump (`.dmp`,
`MDMP`-magic, `CONTEXT_X64` + `ThreadList` + `ModuleList` +
`MemoryList` + `ExceptionStream` + `SystemInfo`) byte-by-byte over
QEMU's debugcon (port `0xE9` → `${BUILD_DIR}/duetos.dmp` on the
host). Loadable in Visual Studio / WinDbg / VSCode-cppvsdbg / Python
`minidump` library / Mozilla `minidump-stackwalk`. The same bytes are
written to the DuetOS crash-dump GPT partition on NVMe or AHCI when
one exists; real-hardware verification of that write is on the
[Roadmap](../reference/Roadmap.md#crash-dump-persistence--real-hardware-verification).

An unhandled ring-3 fault emits the same dump from the faulting CPU
while every other CPU keeps running, so the static dump buffer is
owned through a lock-free emit claim: a second CPU that crashes while
a dump is in progress logs `[minidump] another dump is in progress;
this dump skipped` and goes on reaping its task. Only a real kernel
panic (peers NMI-halted) takes the buffer over. The module list is
copied from the process's DLL ledger with one try-lock
(`ProcessTrySnapshotDllImagesForPanic`, never a spin); when a sibling
thread's `LoadLibrary` holds the ledger the dump logs `[minidump]
module list omitted: DLL ledger busy` and carries an empty module
list. Each build owns its write cursor, so the buffer cannot be
overrun even by a build that bypassed the claim.

A ring-3 program chooses its own RSP and RIP, so a dump of a ring-3
frame (`CS.RPL == 3`) never copies supervisor memory: the stack and
code windows read as zeros when they point into the kernel, and the
`[task-kill]` path's `user-fault-rip` line reads its bytes through
`CopyFromUser`. Kernel-mode dumps are unchanged.

The shell `lastdump` reads the buffer back only through
`ReadLastMinidump`, which copies the bytes under the same emit claim
(IRQs off for the copy) and answers "busy" while a dump is being built
or persisted; nothing outside `minidump.cpp` ever holds a pointer into
the buffer. Every build, the boot self-tests included, clears the
"last dump" length first, so `lastdump` never reports a self-test's
synthetic bytes as a crash. A ring-3 dump only try-locks the disk
(trap context, IRQs off): when the device is busy the persist line
reads `[minidump] disk persist SKIPPED (NVMe busy)` (or AHCI), and the
boot `disk-persist self-test` prints `SKIP (... busy)`, not FAIL. The dump
goes to the disk that has the DuetOS crash-dump partition, NVMe before AHCI;
where no disk has one the line reads `SKIPPED (no DuetOS crash-dump
partition)`, as in every QEMU run without `DUETOS_NVME_CRASHDUMP=1`.

The event-trace (`tracer dump`) and PMU sample (`perf dump`) rings
read every slot under a per-slot ticket sequence lock (odd while a
writer fills it, even = that ticket published): a snapshot returns a
record only if its slot held the expected ticket before and after the
copy. A slot still being written, already overwritten by a newer lap,
or rewritten mid-copy is skipped, never returned as a record stitched
from two events. A writer that finds its slot mid-write by another
writer a lap away drops its own record instead of waiting (it still
counts in the ring total), since both writers can run in NMI context.

A PMU sample is 80 bytes: RIP, tick, CPU, pid, caller count and up to
6 frame-pointer return addresses captured in the NMI handler. The
writer stores and the reader loads every field word by word with
relaxed atomics between the two sequence checks, so a copy can never
pair one sample's RIP with another sample's CPU, pid or callers.
`perf dump` prints `cpu=` and `pid=` per sample and the first caller
after `<-`.
`tracer reset` / the event-trace domain restart (`EventTraceReset`) and
the perf domain restart (`PerfReset`) are safe while writers run: the
ticket counter never rewinds and no sequence value is reused. A reset
moves a per-ring base up to the counter; counters and snapshots only
see tickets claimed after it, so a writer that claimed a ticket before
the reset and publishes after it is simply invisible, and the slot it
used stays claimable.

## Code Path Coverage

For "did this code path execute?" rather than "what did it log?",
see the [Code Path Ledger](Code-Path-Ledger.md). The `KPATH(...)`
macro is a peer of `KBP_PROBE(...)` — both record execution at a
named site, but KPath also auto-enrolls every syscall / IDT
vector / initcall / probe / fix-journal record and emits a single
structured sentinel that CI greps (`[kpath] visited=N/M ...`).

## Related Pages

- [Code Path Ledger](Code-Path-Ledger.md) — KPath ledger, the
  global "what fired this boot?" surface.
- [Debugging](../tooling/Debugging.md) — `addr2sym`, `disasm-at.sh`,
  `decode-panic.sh`
- [QEMU Smoke Tests](../tooling/QEMU-Smoke.md)
- [Boot Path](Boot.md)

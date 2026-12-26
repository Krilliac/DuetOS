# Diagnostics

> **Audience:** Kernel hackers, SREs, anyone debugging a live boot
>
> **Execution context:** Kernel — most APIs are IRQ-safe; a few self-tests
> run from process context during boot
>
> **Maturity:** v0 stable — 33 passive + 12 active modules; UBSAN is a build option

## Overview

DuetOS keeps its diagnostic surface in two trees:

- [`kernel/diag/`](../../kernel/diag/) — the **passive** surface: log rings,
  detectors, decoders, persistence. These watch the kernel without changing
  control flow.
- [`kernel/debug/`](../../kernel/debug/) — the **active** surface: software
  and hardware breakpoints, disassembler, watchpoints, tripwires, hot-patch.
  These can halt or modify a running kernel.

A separate, smaller [`kernel/test/`](../../kernel/test/) directory hosts
the boot smoke profile dispatcher. See [QEMU Smoke](../tooling/QEMU-Smoke.md)
for how those profiles are driven from the harness.

The contract every module follows:

- A clean boot is **quiet** at default log levels. The only marks a clean
  boot leaves are `[<subsys>-selftest] PASS (...)` lines on stdout if the
  self-test chose to emit them.
- A regression boot leaves a `WARN` sentinel plus a probe fire plus
  DEBUG-gated detail, all behind the kernel's log-level system. See
  [Logging and Tracing](Logging-And-Tracing.md) for log-level
  configuration.

## Diagnostic Modules — Passive

| Module | Header | What it does | Self-test |
|--------|--------|--------------|-----------|
| `kdbg` | [`kdbg.h`](../../kernel/diag/kdbg.h) | Per-channel debug enable (32 named channels). `KDBG_PRINTF(ch, …)` only fires if the channel is on. | none |
| `gdb_server` | [`gdb_server.h`](../../kernel/diag/gdb_server.h) | GDB remote serial protocol server (g, m, M, s, c, ?, X, Z/z, vCont, qRcmd). | `GdbServerSelfTest()` |
| `gdb_monitor` | [`gdb_monitor.h`](../../kernel/diag/gdb_monitor.h) | DuetOS-aware `monitor` (`qRcmd`) surface: `duet ps/caps/threads/handles/vm/mods/win/win32/reg/probe/kdbg/watch/trip/dump`. Read-only introspection + kernel-owned debug-facility control; reached via `monitor duet …` from stock gdb or `tools/debug/duetos-gdb-monitor.py`. | `GdbMonitorSelfTest()` → `[gdb-monitor-selftest] PASS` |
| `recovery` | [`recovery.h`](../../kernel/diag/recovery.h) | Runtime recovery taxonomy (classes A–F) + `RetryWithBackoff<Fn>` template. | none |
| `minidump` | [`minidump.h`](../../kernel/diag/minidump.h) | Emits Windows-format `.dmp` over debugcon port 0xE9 and persists it to the DuetOS crash-dump partition (NVMe/AHCI). One dump at a time through a lock-free emit claim (a ring-3 crash on a second CPU mid-dump is skipped); each build owns its write cursor; the module list comes from the try-lock DLL-ledger snapshot. Read back only by copy under the same claim (`ReadLastMinidump`, Busy while a dump runs); self-tests clear the last-dump length. | `MinidumpSelfTest()`, `DiskPersistSelfTest()` |
| `leak_detector` | [`leak_detector.h`](../../kernel/diag/leak_detector.h) | Aggregates per-subsystem resource counters; fires `kLeakAttributable` on process exit if any pinned. | none (read-only of existing counters) |
| `soft_lockup` | [`soft_lockup.h`](../../kernel/diag/soft_lockup.h) | Single-task CPU hog detector (100 ticks ≈ 1 s default). | `SoftLockupSelfTest()` |
| `stress_driver` | [`stress_driver.h`](../../kernel/diag/stress_driver.h) | Boot-time stress harness driven by `stress=` cmdline (`cpu`, `mem`, `mix`, `spin`, or `sched` for the scheduler benchmark `bench sched` also runs). | none |
| `ubsan` | [`ubsan.h`](../../kernel/diag/ubsan.h) | Sanitizer runtime — 21 handler classes (overflow, shift, OOB, alignment, float-cast-overflow, missing-return, vla-bound, implicit-conversion, nullability-arg/return, …) covering `-fsanitize=undefined,nullability,float-divide-by-zero` and (under `x86_64-debug-san`) the `integer` family. Each incident emits one `[W] diag/ubsan : <kind>` klog line carrying the failing class as the ring-entry message (so the BSOD recent-log tail shows the actual UB class, not a generic placeholder). `type-mismatch` additionally emits one deduped `[ubsan]   tm-detail …` line per call site decoding the access kind (load/store/…), the failing pointer, the required alignment, and which fault it is (`null-deref` / `misaligned` / `obj-too-small`) — the source line alone is misleading when the UB is a misaligned wide access whose attributed line is a plain scalar op. ON in `x86_64-debug`; the in-tree KASAN-equivalent (`DUETOS_KASAN`) is the co-equal ASan stand-in (real `-fsanitize=address`/`kernel-address` is infeasible on the freestanding target). | `UbsanSelfTest()` |
| `fault_react` | [`fault_react.h`](../../kernel/diag/fault_react.h) | Self-defensive fault dispatcher (`FaultKind` × `FaultSeverity` → `FaultReaction`). Trap-safe deferred drain: one lock-free `TrapMailbox` per domain (`diag/trap_mailbox.h`), so a trap on one CPU never tears a record the heartbeat drain reads on another; a replaced or colliding post counts in `FaultReactPendingOverwriteCount`. Each dispatch feeds the selfthink `FaultReact` causal channel. | `FaultReactSelfTest()` |
| `fix_journal` | [`fix_journal.h`](../../kernel/diag/fix_journal.h) | Record-and-defer for STUB/GAP hits at runtime — 1024×128B ring. Macros `FIX_NOTE_STUB()` / `FIX_NOTE_GAP()`. | `FixJournalSelfTest()` |
| `fix_journal_persist` | [`fix_journal_persist.h`](../../kernel/diag/fix_journal_persist.h) | Tier-2/3 persistence to FAT32 `/KERNEL.FIX` and NVMe reserved LBAs. | `FixJournalPersistSelfTest()` |
| `kpath` | [`kpath.h`](../../kernel/diag/kpath.h) | Code path execution ledger. Linker-section sites + auto-enrolled syscall / vector / initcall / probe / fix-journal views. `KPATH(category, name)` macro. Emits `[kpath] visited=N/M ...` sentinel at smoke completion and on panic. See [Code Path Ledger](Code-Path-Ledger.md). | `KPathSelfTest()` |
| `kpath_persist` | [`kpath_persist.h`](../../kernel/diag/kpath_persist.h) | Tier-2 persistence to FAT32 `KERNEL.KPATH.TSV`. Consumed by `tools/test/kpath-coverage.sh` for cross-boot coverage diff. | none (verified via `KPathSelfTest`) |
| `perf_profile` | [`perf_profile.h`](../../kernel/diag/perf_profile.h) | PMU sample ring (1024 × 80 B, per-slot ticket sequence lock), fed by the NMI watchdog's counter-0 overflow (`PerfRecord`): each sample holds the interrupted RIP, the CPU, the owning pid (0 for kernel threads) and up to 6 frame-pointer return addresses walked in the NMI, bounded to the interrupted task's kernel stack and kernel `.text` so the walk cannot fault (ring-3 samples and samples on IST / IRQ stacks carry only the RIP). Each heartbeat forwards the samples taken since the last beat (`PerfSnapshotSince` + `profiler::ProfilerIngestPerfSamples`, frames = [rip, callers...]) into the callstack profiler's default session, which drives the per-beat `[kheartbeat] perf` line (silent without perfmon, e.g. QEMU TCG). | `PerfProfileSelfTest()` |
| `event_trace` | [`event_trace.h`](../../kernel/diag/event_trace.h) | Lock-free per-CPU event ring (4096 × 32 B, per-slot ticket sequence lock: a snapshot never returns a stale-lap or torn record). 8 canonical event kinds. | `EventTraceSelfTest()` |
| `heartbeat` | [`heartbeat.h`](../../kernel/diag/heartbeat.h) | Stats thread (`kheartbeat`). Calls `RuntimeCheckerTick`. (RCU ticks come from the scheduler; the periodic fix-journal flush from the `boot_tasks.cpp` ticker.) `task_wakes_delta` / `task_wakes_top` give the wake-ups per task since the last 5 s beat, busiest sixteen first ([`wake_rate.h`](../../kernel/diag/wake_rate.h)): on an idle machine each one is a poller. | none |
| `hexdump` | [`hexdump.h`](../../kernel/diag/hexdump.h) | Memory/instruction dump helpers; `DumpHexRegionSafe` survives page-faults via extable. `DumpUserInstructionBytes` is the ring-3 form: it reads through `CopyFromUser`, so a RIP aimed at kernel memory prints `<unreadable: not user memory>`. | `HexdumpSelfTest()` |
| `log_names` | [`log_names.h`](../../kernel/diag/log_names.h) | Symbolic resolvers (`SyscallName`, `PciVendorName`, `IdtVectorName`, `LinuxSignalName`, `NtStatusName`, …). | none (pure tables) |
| `cleanroom_trace` | [`cleanroom_trace.h`](../../kernel/diag/cleanroom_trace.h) | Dual-region trace: sticky 256-entry boot + rolling 4096-entry tail. | none |
| `crprobe` | [`crprobe.h`](../../kernel/diag/crprobe.h) | Cleanroom-trace exercise — fake Wi-Fi backend asks for an unsatisfiable firmware blob. Borrows a free Wi-Fi iface (`WifiRegisterBackendIfFree`) and hands it back (`WifiUnregisterBackend`); it never displaces a real backend. | `CrProbeRun()` |
| `boot_observe` | [`boot_observe.h`](../../kernel/diag/boot_observe.h) | Early-boot RDTSC markers, pre-HPET, plus the init-wedge watchdog. Emits `[boot] tag +δ tsc=…` to COM1. | none |
| `bsod` | [`bsod.h`](../../kernel/diag/bsod.h) | Fullscreen panic UI ("Blue Screen of Death"). `BsodRender` paints and returns, after the serial/minidump dump; `BsodWaitForKey`, the very last step of a panic, polls for the key that resets the machine: one that is pressed after the screen has been up for two seconds ([`panic_key.h`](../../kernel/diag/panic_key.h)), not one from before it or one that is still held. Between the two come the exit code of a smoke run, `panic_wait=gdb` and the chipset watchdog's countdown. Title strip, subsystem + message + value, symbolised faulting RIP, register snapshot. | none |
| `hung_task` | [`hung_task.h`](../../kernel/diag/hung_task.h) | Blocked-task detector (complement to `soft_lockup`): scans tasks stuck in `TaskState::Blocked`, warns once per TID when it crosses the threshold. Skips stdin waits and endless `KMultiWait` waits on latches only (an exit, or nothing). No kill-on-hang escalation in v0. | `HungTaskSelfTest()` |
| `kstat` | [`kstat.h`](../../kernel/diag/kstat.h) | Unified kernel-statistics registry — flat table of named typed counters/gauges (`module:name`) walked through one read interface (illumos `kstat(9F)` pattern). Boot-only registration. | `KstatSelfTest()` |
| `panic_wait` | [`panic_wait.h`](../../kernel/diag/panic_wait.h) | "Wait for debugger" gate that `Panic` / `PanicWithValue` consult when `panic_wait=gdb` is on cmdline — emits a sentinel + INT3 so an attached GDB stub catches the panic state. A kernel with its own stub (`DUETOS_GDB_SERVER`) waits there for a debugger and takes no key; the screen says so. When the debugger continues, or without a stub, the panic goes on to the wait for the key. A kernel CPU exception does not consult it. | none |
| `tlb_history` | [`tlb_history.h`](../../kernel/diag/tlb_history.h) | 64-entry circular ring of recent TLB-shootdown IPI broadcasts (source CPU/RIP, target AS, VA range, tick). Lock-free single-writer-per-CPU; read out at panic. | none |
| `fma/ereport` | [`fma/ereport.h`](../../kernel/diag/fma/ereport.h) | Fault-management error-report ring — fixed BSS, wrapping slot index. Each slot is a `TrapMailbox` carrying its ticket, so `EreportWalk` hands callbacks only complete events (a slot mid-write or reused by a later lap is skipped). Subsystems `EreportPost` hardware/error events for the FMA diagnosis engine to correlate. | none |
| `fma/diagnose` | [`fma/diagnose.h`](../../kernel/diag/fma/diagnose.h) | FMA diagnosis engine — reads the ereport ring, applies correlation rules (ECC, …), appends `Suspect` records. Builds an audit trail; does not itself remediate. | `FmaSelfTest()` |
| `diag_decode` | [`diag_decode.h`](../../kernel/diag/diag_decode.h) | CR/RFLAGS/page-walk decoders + `ClassifyVa()` region tagger. | `VaRegionSelfTest()` |
| `debugcon` | [`debugcon.h`](../../kernel/diag/debugcon.h) | Binary writer to port 0xE9 (QEMU debugcon). | none |
| `runtime_checker` | [`runtime_checker.h`](../../kernel/diag/runtime_checker.h) | Invariant scanner (issue types: `enum HealthIssue`). Periodic from heartbeat; whole scans are serialised by `g_scan_lock` (the heartbeat try-locks and skips a beat while a forced scan from `health` / attack-sim / autonomic runs). Fires probes on heap corruption, CR drift, stack overflow, fs-write storm, IRQ-nesting runaway (`IrqNestMax()` vs `kIrqNestingCeiling`). The boot-sector check (LBA 0/1 hash baseline plus blockguard rules, `BootSectorModified`) covers whole-disk persistent handles only: partition views and RAM-backed disks (`BlockDeviceIsRamBacked`, e.g. the exFAT self-test disk "ramexfat" whose FAT sits at LBA 1) are skipped, because a volatile disk has nothing for a bootkit to persist into and a scan landing between a self-test disk's creation and its first write would report a phantom bootkit. The attack-sim "Bootkit LBA 0 write" scenario targets the first non-partition, non-RAM disk and is reported skipped when there is none. | `RuntimeCheckerInit()` captures baseline |
| `resmon` | [`resmon.h`](../../kernel/diag/resmon.h) | One-call CPU + memory + box utilisation roll-up (`ResmonSample()`). Single source of truth for the derived percentages (`cpu_busy_pct`, `phys_used_pct`, `heap_used_pct`) so `top` / `free` / `loadavg` and any future telemetry sink agree on the arithmetic. Lock-free, any context. Surfaced by the `resmon` shell command. | none (read-only of existing counters) |

## Diagnostic Modules — Active

| Module | Header | What it does | Self-test |
|--------|--------|--------------|-----------|
| `breakpoints` | [`breakpoints.h`](../../kernel/debug/breakpoints.h) | Software INT3 + hardware DR0–DR3. `BpInstallSoftware`, `BpInstallHardware`, trap handlers. v0: kernel-mode, .text only, single-CPU. | `BpSelfTest()` |
| `bp_syscall` | [`bp_syscall.h`](../../kernel/debug/bp_syscall.h) | Syscall router for breakpoint install/remove (`SYS_BP_INSTALL=38`, `SYS_BP_REMOVE=39`). Cap-gated `kCapDebug`. | none |
| `disasm` | [`disasm.h`](../../kernel/debug/disasm.h) | x86_64 disassembler. Covers MOV, LEA, ALU, JMP/JCC, CALL, RET, SYSCALL, NOP, HLT, INT3/INT. Gaps: SIMD, string ops, x87, far jumps. | `disasm::SelfTest()` |
| `extable` | [`extable.h`](../../kernel/debug/extable.h) | Exception table — `(rip_start, rip_end, fixup_rip, domain_id)` tuples for "this fault is recoverable, jump here." 32-entry cap. Rows are registered by init code and published with a release store; lookups are lock-free and stateless, so any number of CPUs can fault at once. | `ExtableSelfTest()` |
| `extable_bind` | [`extable_bind.h`](../../kernel/debug/extable_bind.h) | Macros wrapping extable registration with a name + domain. | none |
| `hot_patch` | [`hot_patch.h`](../../kernel/debug/hot_patch.h) | Live function patching — 5-byte `JMP rel32` overlay on a `patchable_function_entry` NOP. | `HotPatchSelfTest()` |
| `inspect` | [`inspect.h`](../../kernel/debug/inspect.h) | Reverse-engineering helpers — `inspect syscalls`, `inspect opcodes`, `inspect arm on|off` from the shell. | none |
| `probes` | [`probes.h`](../../kernel/debug/probes.h) | Static probe table (`kProbeTable`). `KBP_PROBE(id, ...)` fires named breakpoint targets. | `ProbeInit()` resets counters |
| `syscall_scan` | [`syscall_scan.h`](../../kernel/debug/syscall_scan.h) | Idiom scanner for `syscall`/`int 0x80`/`int 0x2E`/`sysenter` byte sequences. Recovers preceding `mov eax, imm32`. | none |
| `tripwire` | [`tripwire.h`](../../kernel/debug/tripwire.h) | Named software watchpoints — CRC-32 snapshot + on-demand verify. 16 regions, actions Log / LogEach / Panic. | `TripwireSelfTest()` |
| `watch` | [`watch.h`](../../kernel/debug/watch.h) | Named hardware watchpoints — DR0–DR3 write guards. 4 concurrent, actions LogOnce / LogEachHit / Panic. | `WatchSelfTest()` |
| `dr` | [`dr.h`](../../kernel/debug/dr.h) | Debug-register accessors and DR6/DR7 bit packers. Inline only. | n/a |

## The Probe Table

Static probes are the lowest-friction way to halt a debugger at a known
moment of interest. Defined in [`probes.h`](../../kernel/debug/probes.h) +
[`probes.cpp`](../../kernel/debug/probes.cpp), they have:

- An ID (`ProbeId::kFoo`) chosen so a `git grep kFoo` finds the firing site
- A name (`"diag.foo"`) the shell uses
- A default `ProbeArm` — `Disarmed` or `ArmedLog` (writes a one-liner +
  bumps a counter). `ArmedSuspend` is a reserved enum value only:
  `ProbeSetArm` refuses it (a static probe is a plain call site with no
  trap frame to park the task from), the shell's `probe arm <name>
  --suspend` reports it unsupported and leaves the state unchanged, and a
  `static_assert` keeps it out of the default table. To stop on a probe
  hit, arm it and set `b duetos::debug::ProbeFire` in GDB.

Each probe's default arm is its row in `kProbeTable`
([`probes.cpp`](../../kernel/debug/probes.cpp)): high-signal, low-rate
probes are `ArmedLog`; medium / high frequency ones are `Disarmed` (turn
them on for a session).

Macro shorthand at firing sites:

```cpp
KBP_PROBE(kHeapAllocFail);
KBP_PROBE_V(kFixJournaled, detector_enum_value);
```

When adding a new probe, follow the
[CLAUDE.md probe contract](../../CLAUDE.md#diagnostic-logging--keep-it-gate-it-probe-it):
one row each in the enum + table, default arm chosen so a clean run stays
silent, pair with a `KLOG_WARN` sentinel where useful.

## The Fix Journal

The fix journal is DuetOS's structured TODO list emitted *by the running
kernel*. When code reaches a `STUB` / `GAP` / "unknown syscall" /
"unmapped thunk" site, it calls `FixJournalRecord(detector, info)` (or
the `FIX_NOTE_STUB` / `FIX_NOTE_GAP` macros) and the call is logged into
a 1024-entry ring with caller RIP, a 128-byte detail blob, and a hit
count.

The persistence layer
([`fix_journal_persist.h`](../../kernel/diag/fix_journal_persist.h)) drains
the in-memory ring to disk via two tiers:

- **Tier 2 — FAT32**: `/KERNEL.FIX` rotates once per boot, keeping 4 older files. Operators
  read this from another OS to see what the previous boot stubbed out.
- **Tier 3 — NVMe reserved LBAs**: a fixed range outside any filesystem,
  for the panic-write path when FAT32 isn't safe.

See the [Fix Journal](../security/Fix-Journal.md) page for the operator
workflow.

## Recovery Taxonomy

[`recovery.h`](../../kernel/diag/recovery.h) defines six classes:

| Class | Severity | Action |
|-------|----------|--------|
| A | catastrophic | halt — `core::Panic` |
| B | driver fault | restart the driver via its `FaultDomain` (see [Driver Domains](../security/Driver-Domains.md)) |
| C | process fault | kill the process, log a structured event |
| D | retry | use `RetryWithBackoff<Fn>` — bounded number of attempts |
| E | reject | refuse the operation, log + return error |
| F | object reset | the owning subsystem resets the bad object; there is no shared API |

Subsystems pick their class at the call-site that raises the fault.
[`FaultReactSetPolicy()`](../../kernel/diag/fault_react.h) overrides the
reaction of one fault domain. `FaultReactDispatch()` then applies a
kernel-owned floor that may only make the result stronger. Operators
cannot set that floor.

## Boot Self-Test Orchestration

Self-tests are called through `DUETOS_BOOT_SELFTEST(...)` in
[`kernel/core/boot_bringup.cpp`](../../kernel/core/boot_bringup.cpp).
`DUETOS_BOOT_SELFTEST_CI(...)` tests run only with `selftests=full` on
the kernel command line. A self-test that passes is silent by default;
emit a one-liner explicitly via `arch::SerialWrite` if you want CI to
grep for proof of pass. A self-test that fails fires
`kBootSelftestFail` with an integer encoding the sub-check that tripped.

If you add a new module under `kernel/diag/` or `kernel/debug/`, add its
self-test call there, next to its neighbours.

## Threading and Locking

- **Diag ring writers** (kdbg, event_trace, cleanroom_trace,
  fix_journal) use lock-free or per-CPU rings. IRQ-safe. The event_trace
  and perf_profile rings guard each slot with a ticket sequence word (odd
  while written, 2*ticket+2 published): a writer claims the slot by CAS
  only from an older published ticket and otherwise drops its record
  (never waits; NMI-safe); a reader copies a slot only if the sequence
  names the expected ticket before and after the copy. Records parked
  from trap / NMI context for a later task-context drain (fix_journal,
  fault_react, fma/ereport slots) go through `diag/trap_mailbox.h`: a
  per-slot sequence lock where a post never waits (a colliding post is
  dropped and counted) and a drain accepts only an untorn copy and
  claims it with one CAS.
- **Debug primitives** (breakpoints, watchpoints) modify global state
  (the IDT and DR registers); they take a spinlock with IRQs masked.
- **Software-breakpoint reinsert.** A hit restores the original byte,
  sets RFLAGS.TF and takes one of eight reinsert slots owned by the
  context that will take the step (its task id; the CPU id only before
  the scheduler has a current task). The #DB after the original
  instruction consumes only its owner's newest slot, re-patches 0xCC
  while a breakpoint is still registered there (a `z0` / `bp del` in
  between leaves no stray int3), clears TF and frees the slot. So a
  foreign BS #DB, a second task hitting another breakpoint before the
  first one's step (IRQ preemption after `iretq`, or another CPU), and
  nested hits on one task each keep their own re-arm, and no path
  resumes one byte into an instruction. The step is the breakpoint
  subsystem's to claim unless a debugger asked for it too: the GDB stop
  loop reports its resume decision through `debug::BpNoteDebuggerResume`
  (bounded try-lock), and a step-over (`z0`, `vCont;s`, stop, `Z0`, `c`)
  then gets its T05 from `gdb::HandleDebugException` after the
  re-patch. A breakpoint is removed with a WARN when it fires inside the
  breakpoint handler path itself (recursion, per-CPU depth) or when
  every reinsert slot is busy; either way the trap resumes on the
  original instruction. That recursion exit, and the `bp step` session
  the single-step #DB consumes, run under `g_lock` (the recursion exit
  re-uses the hold when its own CPU's outer handler owns it). Process
  runtime teardown calls `debug::BpRemoveAllForOwner(pid)`, so hardware
  watches a process armed through `SYS_BP_INSTALL` never outlive it.
- **GDB server** runs from process context. It enters a busy-wait stop
  loop when the attached debugger halts the kernel (for example on a
  `b duetos::debug::ProbeFire` breakpoint) so the rest of the CPU is
  quiescent while a remote operator pokes registers. A trapping CPU
  captures its registers privately and publishes them to the session
  only after it owns the stop generation; a CPU that loses that claim
  resumes its trap frame untouched. `monitor duet reg` is refused inside
  the stop loop (the registry lookup takes a spinlock a frozen peer may
  hold).
- **Hot-patch** modifies executable text. There is no stop-the-world
  step: install and revert return `SmpUnsupported` once more than one CPU
  is online (GAP: IPI rendezvous).

## Machine Check (#MC) Decode

DuetOS has two MCA touch points. The **passive** path is
`runtime_checker`'s periodic bank scan, which clears + reports
*corrected* errors that accumulate silently in `MCi_STATUS` without
ever raising an exception. The **active** path is
[`kernel/arch/x86_64/machine_check.cpp`](../../kernel/arch/x86_64/machine_check.cpp):
when an *uncorrected* error raises a real `#MC` (vector 18), the trap
dispatcher routes the frame to `arch::MachineCheckReport` *before* the
generic register dump. `#MC` is special-cased in `TrapResponseFor` to
`Panic` regardless of ring — a bad DIMM / cache parity / bus error
taken while ring 3 was current is a system-level event, never an
`IsolateTask` or user-SEH delivery.

The decode reads `IA32_MCG_CAP` / `MCG_STATUS` and walks every
`VAL`-set `MCi_STATUS` bank, printing the decoded flags
(`UC`/`EN`/`PCC`/`ADDRV`/…), the MCA error class (TLB / cache / bus /
memory-controller / internal), and `MCi_ADDR` / `MCi_MISC` when valid.
It returns a recoverability verdict:

| Verdict | Condition | Meaning |
|---------|-----------|---------|
| `NoError` | no bank `VAL` | spurious / software-raised / firmware-injected #MC |
| `ContextCorrupt` | a bank has `PCC=1` | processor state gone — unrecoverable |
| `ContextLost` | `MCG_STATUS.RIPV=0` | cannot resume the interrupted flow — unrecoverable |
| `RestartableInfo` | `RIPV=1`, no `PCC` | restartable in principle (see GAP below) |

Runtime-exercisable via `fault-inject mce` (or `FaultClass::MachineCheck`)
— a software `int $18` leaves the banks clean, so the path proves it
routes → decodes → halts without itself triple-faulting on the IST2
machine-check stack. See [Fault Injection](Fault-Injection.md).

## Hardware Telemetry Query Surface

`kernel/diag/telemetry.h` is the single place a UI (Task Manager's
Performance view, a future telemetry sink) asks *"what is this machine
and what is it doing"*. It **adds no counters** — every field is a read
over state another subsystem already owns.

| Sampler | Returns | Sources |
|---|---|---|
| `TelemetryCpuSample()` | identity, topology, per-core lifetime ticks | `sched::SchedStatsReadCpu`, `cpu::TopologyForCpu`, `arch::CpuInfoGet`, `arch::CpuFreqRead` |
| `TelemetryCpuUsageSample(TelemetryCpuWindow&)` | per-core + aggregate busy % | the above, differenced over a caller-owned window |
| `TelemetryMemorySample()` | total/used/free, kernel heap, per-DIMM | `mm::TotalFrames`/`FreeFramesCount`, `mm::KernelHeapStatsRead`, `arch::SmbiosGet` |
| `TelemetryNetSample()` | NIC inventory, kind, link, byte counters | `drivers::net::Nic*`, `net::InterfaceCountersRead` |
| `TelemetryGraphicsSample()` | compositor + Vulkan ICD activity | `RenderStatsRead`, `GraphicsStatsRead` |
| `TelemetryBoardSample()` | board / firmware identity | `arch::SmbiosGet` (Types 0/1/2/3) |

Percentage arithmetic lives in the freestanding
`kernel/diag/telemetry_math.h` and is covered by
`tests/host/test_telemetry_cpu.cpp`.

### The honesty contract

Every field that can be unavailable is gated by a `*_valid` /
`*_present` flag. **False means "no data", never "zero".** A pane that
renders 0% for a quantity it cannot measure is indistinguishable from a
real idle reading, so callers must render the unavailable state:

- `modules_available == false` → no SMBIOS at all. Distinct from
  `modules_available && module_count == 0` (SMBIOS present, no Type 17).
- A NIC enumerated but not stack-bound has `stack_bound == false` and
  carries **no** counters — "present but not carrying traffic" is not
  the same fact as "zero bytes", and `count == 0` (no adapter at all) is
  a third distinct state.
- `freq_valid == false` when the frequency MSRs do not answer (common
  under hypervisors).
- `TelemetryCpuUsage::valid == false` on the first sample against a
  fresh window — one reading of a monotonic counter carries no rate.
  It stays false for the first ~250 ms of that window's life, until a
  measurement interval long enough to carry a rate has accumulated (see
  below). A pane must render its unavailable state for that opening
  quarter-second rather than a fabricated 0%.

### Why the window has a minimum length

A sample taken over a window shorter than `kTelemetryMinWindowTicks`
(25 ticks — 250 ms at the 100 Hz scheduler tick) is refused, and the
last figure computed over a window that *did* qualify is returned in its
place.

This is not smoothing, it is a correctness floor. Tick counters advance
at 100 Hz, so a caller polling faster than that — Task Manager samples
once per **paint** — differences two readings taken 0 or 1 ticks apart.
With `dt ∈ {0, 1}`, `(dt - di) / dt` can only ever evaluate to 0% or
100%: the figure is quantised into uselessness long before it is
inaccurate. The Performance rail read "CPU 0% / Core 0 0%" beside an
aggregate graph showing 59% for exactly this reason — the aggregate sums
deltas across CPUs, so it usually found at least one non-zero `dt`,
while each individual core's tile did not.

Critically, a refused sample **must not consume `prev_total` /
`prev_idle`**. Advancing the baseline on every call is what prevented
the window from ever growing past one tick in the first place; the
minimum-length check alone would not have fixed it. `TelemetrySelfTest`
pins this: a poll landing inside the minimum window must leave
`prev_total[0]` unchanged and must decline to report.

### Why the window is caller-owned

`TelemetryCpuWindow` is held by the caller, not by the module. Two
consumers polling at different cadences (a 1 Hz graph and an on-demand
shell command) sharing one global window would consume each other's
deltas and both read wrong.

### Why there is no `gpu_busy_pct`

DuetOS cannot currently measure GPU engine busy, so the struct does not
pretend to: Intel exposes no RC6-residency or `RING_TIMESTAMP` read in
this tree, NVIDIA only an identity register, and AMD's `mmGRBM_STATUS`
`GUI_ACTIVE` bit is read **once at probe** — a single sample of a
level-triggered bit is not a duty cycle. Virtual adapters
(`bochs_vbe`, `virtio_gpu`) have no engine at all, so the correct answer
there is *not applicable*, never `0%`. What is real is compositor and
Vulkan ICD activity, and those fields are named for what they measure.
Turning the AMD bit into a real percentage needs a periodic sampler.

### Wiring

`TelemetrySelfTest()` runs on the boot path from `kernel/core/main.cpp`,
**after** `SmpStartAps` + `TopologyAssignClusters`. Before those,
`SmpCpuIdLimit()` is 1 and `TopologyForCpu()` has no `core_group`, so
the sampler reports a single core on a 4-way box and the self-test only
validates the uniprocessor path. It emits one `[telemetry] cpuN …` row
per logical CPU plus a `[telemetry-selftest] PASS` sentinel; the rows
differing per CPU is the live proof the accounting is genuinely per-CPU
rather than one shared slot.

## Known Limits / GAPs

- **No #MC recovery path.** Even when the bank decode returns
  `RestartableInfo` (`RIPV=1`, no `PCC` — restartable in principle),
  the dispatcher still halts: DuetOS v0 has no page-poison / SRAR
  recovery (no per-frame poison list, no kill-just-the-poisoned-page
  handler). Conservative contract — data integrity over liveness.
  Revisit when `mm` grows a poison list.
- **UBSAN is chosen at build time** with `DUETOS_ENABLE_UBSAN`: on in
  `x86_64-debug`, off in `x86_64-release`. There is no command-line
  switch.
- **No GPU engine-busy source.** `TelemetryGraphics` carries no
  utilisation percentage — see the section above. Closing this needs a
  periodic sampler over AMD `mmGRBM_STATUS` bit 31 (the only busy
  register already mapped), plus new register work for Intel
  (RC6 residency) and NVIDIA (`NV_PGRAPH_STATUS`). None of it is
  verifiable under QEMU, which models no GPU.
- **CPU frequency and temperature depend on the hardware answering.**
  `arch::ThermalRead` tries the Intel MSRs, then AMD SMN, then ACPI
  thermal zones. MSRs are read with `ReadMsrSafe`.
  `TelemetryCpuInfo::freq_valid` is true only when the frequency MSRs
  answer, so many hypervisors report false.
- **Telemetry NIC↔interface correlation is positional.** The driver
  `NicInfo[i]` registry and the stack's `Interface[i]` table are matched
  by index, which holds today because both cap at 4 slots. A future
  driver that binds a non-matching interface index would mis-attribute
  counters; the real fix is an explicit binding field on `NicInfo`.
- **`blake2b.cpp` / `argon2id.cpp` `RotR64` shift-exponent UB
  (fixed).** Under the max-diagnostics debug build the auth/hash
  path tripped `[ubsan] shift-out-of-bounds at blake2b.cpp:38`
  thousands of times per boot: `RotR64` wrote `x << (64 - n)`,
  which is `x << 64` UB when an inlined/folded specialisation
  reaches `n == 0`. Both definitions now mask the shift amount
  (`x >> (n & 63)) | (x << ((64u - n) & 63)`) — bit-identical for
  every rotation the callers use (16/24/32/63), well-defined at
  `n == 0`, so the check can never trip there. Blake2b/Argon2id
  KAT self-tests still PASS, confirming no crypto regression.
- **`blake2b.cpp` type-mismatch on the auth path (open).** Running
  `su` / any password verify trips `[ubsan] type-mismatch at
  blake2b.cpp` with `tm-detail … fault=misaligned need-align=0x10
  ty='u64'` on an 8-aligned **stack** address. The sched stack setup
  is ABI-correct (16-aligned, padding quad → RSP%16==8 at entry), so
  the 8-byte skew is introduced somewhere on the serial-input-task →
  shell → `AuthLogin` → Argon2id → Blake2b asm/trampoline chain.
  Diagnostic-only (x86 tolerates the access); needs its own slice to
  trace the offending frame — a kernel-wide stack-ABI change is too
  risky to land blind.
- **PMU profile stacks are kernel-only.** Ring-3 samples and samples
  taken on an IST / IRQ stack carry only the RIP (GAP in
  `nmi_watchdog.cpp`). `NmiWatchdogInit` programs only the local PMU
  and LAPIC, so today only the CPU that armed it (the BSP at boot)
  takes samples; the `cpu=` field is ready for per-CPU arming (GAP).
  QEMU TCG has no perfmon, so CI covers the attribution with host tests,
  a contract and the boot self-test only.
  The default profiler session registers no symbols, so its folded
  output shows raw addresses; `perf dump` symbolises the RIP and the
  first caller.
- **Software-breakpoint stepping is in place.** While one context steps
  over a breakpoint the original byte is in the text, so another context
  passing that address meanwhile is not trapped. Software breakpoints
  exist only while one CPU is online: `BpInstallSoftware` refuses with
  more than one CPU online, `BpRetireSoftwareForSmp` restores every INT3
  before the first AP's INIT-SIPI (a breakpoint set at the pre-AP
  `DUETOS_GDB_DEMO` stop is retired with a WARN; GDB `z0` for it replies
  OK), and `PokeByte` panics if reached with peers online. Use hardware
  breakpoints (DR0-3) on SMP; a GDB `Z0` with peers online arms one.
  A GDB step of a frozen peer that has its own reinsert
  pending is claimed by that reinsert (GAP in `gdb_server.cpp`). A slot
  left pending because a debugger cleared TF by writing RFLAGS stays
  busy; with all eight busy, newly hit breakpoints are auto-removed.
- **GDB server is stop-only**, no step/cont over SMP. The
  `monitor` (`qRcmd`) `duet …` surface is likewise stop-only —
  commands dispatch from inside the stop loop, so the target must
  be stopped (a breakpoint, Ctrl-C, or the `DUETOS_GDB_DEMO`
  int3), exactly like stock-gdb `monitor`. Reply is a single
  packet, hard-truncated with a `[truncated]` sentinel;
  `O`-packet streaming is deferred.
- **Hot-patch single-target.** No staged rollouts; an apply patches every
  matching `patchable_function_entry` at once.
- **Init-wedge detector arms once the timer IRQ is firing**
  ([`boot_observe.cpp:271`](../../kernel/diag/boot_observe.cpp)). A wedge
  strictly *before* the timer is up (≈`Phase::Apic`) stays owned by the
  triple-fault domain + early-console path — there is no periodic
  context to observe a pre-timer hang from. Revisit only if a pre-timer
  hang ever needs a structured code.

## Related Pages

- [Self-Thinking and Introspection](Self-Thinking.md) — the
  cross-subsystem `SelfPortrait` + causal-chain ring that consumes
  every primitive on this page
- [Logging and Tracing](Logging-And-Tracing.md) — KLOG levels, sinks
- [Debugger](../tooling/Debugger.md) — the kdbg shell command + GDB
  attach workflow
- [Debugging](../tooling/Debugging.md) — operator-facing intro
- [Fix Journal](../security/Fix-Journal.md) — operator workflow for
  STUB/GAP audit
- [QEMU Smoke](../tooling/QEMU-Smoke.md) — boot smoke profiles
- [Runtime Recovery Strategy](../security/Runtime-Recovery.md) — class
  A–F taxonomy applied to security events

# ABI Translation Layer

> **Audience:** ABI implementors, kernel hackers extending Win32 / Linux
> coverage
>
> **Execution context:** Kernel — runs in the syscall dispatch hot path
>
> **Maturity:** v0 — native-gap and NT→Linux fills wired

## Overview

The translation layer is a thin module that **bridges** the Win32 and
Linux subsystems through the native DuetOS syscall surface. It lives
at [`kernel/subsystems/translation/`](../../kernel/subsystems/translation/).

Its job:

- `NativeGapFill()` handles four native syscall numbers the core
  dispatcher does not: clock, random, Win32 alloc and Win32 free.
- `NtTranslateToLinux()` serves `SYS_NT_INVOKE`: 18 NT calls, each
  translated by hand (table below). The legacy `int 0x2E` gate is not
  wired (vector 0x2E stays a DPL0 IRQ14 gate, see Design-Decisions "IDT
  vector 0x2E stays DPL0").
- `TranslatorBootSummaryEmit()` prints one summary line. Only the
  smoke-profile code calls it, and no CI check reads it.

The layer is intentionally **not** a general-purpose ABI converter.
Every translation it performs is hand-written, with an explicit
argument shuffle and an explicit error-space mapping. There is no
data-driven "table of shapes."

## Why a Translation Layer at All

The [Subsystem Isolation](../kernel/Subsystem-Isolation.md) rule says
"no subsystem-to-subsystem coupling" — Win32 cannot call Linux, Linux
cannot call Win32. The translation layer is the **only** code that
spans both. It exists because some NT calls are close enough to a
Linux primitive to reuse it, and a few native numbers are cheaper to
synthesise here than to give a dispatcher of their own.

## Public Surface

```cpp
namespace translation {

// Handle a native syscall number the core dispatcher did not.
Result NativeGapFill(arch::TrapFrame*);

// Translate an NT syscall trap frame and return an NTSTATUS.
Result NtTranslateToLinux(arch::TrapFrame*);

// Syscall name lookup.
const char* LinuxName(u64 nr);
const char* NtName(u64 nr);

// Emit one line of translation stats.
void TranslatorBootSummaryEmit();

}
```

## Argument Shape Translation

Each cross-ABI call carries three shape concerns:

1. **Argument register layout.** Linux uses the System V AMD64 ABI
   (RDI, RSI, RDX, R10, R8, R9). NT x64 uses RCX, RDX, R8, R9 plus the
   stack. The native syscall ABI uses RDI, RSI, RDX, R10, R8, R9 (deliberately
   chosen to match Linux on the syscall edge — see
   [Syscall ABI](../specifications/Syscall-ABI.md)). Translating from NT
   means a register shuffle.
2. **Argument types.** Path arguments need UTF-16 ↔ UTF-8 in some
   cases. Handle arguments need translating from NT `HANDLE` to native
   handle table indices.
3. **Return-space mapping.** Native returns `Result<T, ErrorCode>`
   (packed into RAX). Linux returns positive value or negative errno.
   NT returns `NTSTATUS` (top-bit-set = error). Mapping rules live in
   `error.h`; the translator picks the right direction.

The NT calls routed today:

| NT call | Target |
|---------|--------|
| `NtClose` | Linux close |
| `NtYieldExecution` | Linux sched_yield |
| `NtDelayExecution` | Linux nanosleep |
| `NtQueryPerformanceCounter` | Linux clock_gettime |
| `NtGetCurrentProcessorNumber` | always 0 |
| `NtFlushBuffersFile` | Linux fsync |
| `NtGetTickCount` | monotonic time in ms |
| `NtQuerySystemTime` | native wall clock |
| `NtSetInformationThread` | native |
| `NtQueryDefaultLocale` / `NtSetDefaultLocale` | native; the setter needs `kCapFsWrite` (one value for the whole system), else `STATUS_ACCESS_DENIED` |
| `NtQueryDefaultUILanguage` / `NtSetDefaultUILanguage` | native; setter gated the same way |
| `NtFlushInstructionCache` | success (x86 caches are coherent) |
| `NtAlertThread` / `NtTestAlert` | native |
| `NtTerminateThread` | Linux exit |
| `NtTerminateProcess` | native |

## Miss Sampling

Every translated call logs one line (`[nt-translate] ...` for NT).
Only misses are sampled, per syscall number: the first 3, then hits
4, 8, 16, 32, and so on.

## Coverage Reporter

`TranslatorBootSummaryEmit()` (`translate.cpp`) prints one line:

```
[smoke] translate_summary native_calls=<hex> native_total_c=... nt_calls=... nt_miss_total=...
```

It is called from `kernel/test/smoke_profile.cpp` only, and no CI
check reads it. The shell command `translate` (no argument) lists the
native hit counters only.

## Threading and Locking

- The translation calls themselves are **stateless**. They read the
  caller's trap frame, perform the shuffle, and call into the target
  ABI's dispatcher. Concurrent translations on different CPUs are
  independent.
- The coverage counters (`OverheadTally`, the native `HitTable`, the
  miss totals) are updated lock-free with relaxed `__atomic` builtins:
  `calls` / `cycles_total` / the totals are atomic adds, `cycles_max`
  is a CAS-max, and the `u32` hit / suppressed slots are saturating
  CAS increments that pin at `0xFFFFFFFF`. Before wave 3 (B58) they
  were plain `++` and lost updates when CPUs raced. Readers take
  relaxed loads, so a dump can show `calls` one ahead of
  `cycles_total`; each value is still exact.
- The miss-sample logger takes one atomic add per syscall number; the
  returned count is distinct per caller, so exactly one racing caller
  emits each sampled hit (first 3, then powers of two). The dump's
  "reported" watermark only moves forwards.

## Capability / Privilege Surface

The translation layer holds **no** capability of its own. It only
reshapes a trap frame and hands it to the target ABI's dispatcher,
which then enters the cap-gated native syscall path. A Linux or NT
call that lacks the required `kCap*` is refused at the native gate
exactly as a native caller would be — translation cannot widen the
caller's authority. See [Capabilities](../security/Capabilities.md)
and [Subsystem Isolation](../kernel/Subsystem-Isolation.md).

## Known Limits / GAPs

- **`NtTranslateToLinux` covers only the 18 calls above.** Any other
  number returns `STATUS_NOT_IMPLEMENTED`.
- **`NtTestAlert`** returns `STATUS_ALERTED`, `STATUS_USER_APC` or
  `STATUS_SUCCESS`.
- **`NtTerminateThread` / `NtTerminateProcess` serve only the
  caller.** `NtTerminateThread(NULL | NtCurrentThread())` ends the
  calling thread; `NtTerminateProcess(NtCurrentProcess())` ends the
  whole process. Any other handle returns `STATUS_NOT_IMPLEMENTED`
  without touching the caller (before wave 3, B47, a foreign thread
  handle ran the caller's own exit). Real handle-based termination
  stays on native `SYS_THREAD_TERMINATE` / `SYS_PROCESS_TERMINATE`,
  which own the handle table and the `kCapDebug` gate. `// GAP:`
  markers pin both.
- **Wall-clock time.** `NtQuerySystemTime` and an absolute
  (positive) `NtDelayExecution` deadline use `time::RealtimeFiletime()`,
  the same source as `SYS_GETTIME_FT`; relative waits stay on the
  monotonic scheduler tick. Before wave 3 (B48) both used
  ns-since-boot, so the reported date was in 1601 and a deadline one
  second away slept for centuries. Limits (`// GAP:`): the wall clock
  is the 1 s-resolution CMOS RTC sample, and a later clock step does
  not re-arm a deadline that is already sleeping. With no readable
  RTC an absolute wait returns `STATUS_UNSUCCESSFUL`.
- **fork() / execve() / clone3()** are intentionally not translated.
  The native ABI does not yet have a process-fork primitive (see
  [Process Model](../kernel/Process-Model.md)) and translation can't
  invent one.
- **No SECCOMP-style filter integration.** Translation runs *before*
  the syscall dispatch; SECCOMP-equivalent gating would need to apply
  after the translation completes.

## Related Pages

- [Subsystem Isolation](../kernel/Subsystem-Isolation.md) — the
  isolation rule the translation layer is the lone exception to
- [Linux ABI](Linux-ABI.md) — the consumer on one side
- [Win32 PE Subsystem](Win32-PE-Subsystem.md) — the consumer on the
  other
- [Syscall ABI](../specifications/Syscall-ABI.md) — native register
  layout
- [Process Model](../kernel/Process-Model.md) — thread creation,
  clone() story

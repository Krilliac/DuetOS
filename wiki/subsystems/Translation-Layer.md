# ABI Translation Layer

> **Audience:** ABI implementors, kernel hackers extending Win32 / Linux
> coverage
>
> **Execution context:** Kernel — runs in the syscall dispatch hot path
>
> **Maturity:** v0 — native-gap and NT→Linux fills wired; per-call
> coverage reporter active

## Overview

The translation layer is a thin module that **bridges** the Win32 and
Linux subsystems through the native DuetOS syscall surface. It lives
at [`kernel/subsystems/translation/`](../../kernel/subsystems/translation/).

Its job:

- When the native syscall surface is missing a primitive the Linux ABI
  needs (e.g. an older Linux flavour or a syscall that has no native
  equivalent), `NativeGapFill()` synthesises the right return-shape
  from neighbouring primitives. The Linux caller sees a successful
  result; the native ABI table did not have to grow a row.
- When NT thunks reach the kernel (the legacy `int 0x2E` gate is not
  wired: vector 0x2E stays a DPL0 IRQ14 gate, see Design-Decisions "IDT
  vector 0x2E stays DPL0"), `NtTranslateToLinux()` is available as a future bridge for
  paths where the NT shape is close enough to a Linux shape that
  routing through Linux is cheaper than building a dedicated native
  implementation.
- A boot-time **coverage reporter** emits one line summarising how
  many of the in-table Linux + NT syscalls have been observed during
  this boot, with a sample of misses. CI grepss for this.

The layer is intentionally **not** a general-purpose ABI converter.
Every translation it performs is hand-written, with an explicit
argument shuffle and an explicit error-space mapping. There is no
data-driven "table of shapes."

## Why a Translation Layer at All

The [Subsystem Isolation](../kernel/Subsystem-Isolation.md) rule says
"no subsystem-to-subsystem coupling" — Win32 cannot call Linux, Linux
cannot call Win32. The translation layer is the **only** code that
spans both. It exists because:

- Some Linux primitives (`io_uring`, `pidfd_*`, `splice`) have no NT
  analogue worth modelling. When a PE calls them through a compat
  shim, the layer fills the gap.
- The native syscall surface tries to stay small. When growing it
  would mean two near-duplicate calls (native `SYS_FOO` + Linux
  `__NR_foo` with one trivial shape difference), the translation
  layer lets the native side stay generic and the Linux side adapt.

The discipline that keeps the layer from becoming a junk drawer is the
**coverage reporter**: every translation is logged sample-rate-limited,
and a translation that never fires within a boot is a candidate for
removal at the next audit.

## Public Surface

```cpp
namespace translation {

// Fill in a native syscall that returned -ENOSYS by synthesising the
// result from neighbouring primitives. Called from the native dispatch
// path when a row maps to nothing concrete.
void NativeGapFill(TrapFrame*);

// Translate an NT syscall trap frame to a Linux primitive. The Linux
// dispatch path then runs the request and writes the result back
// using NT errno mapping.
void NtTranslateToLinux(TrapFrame*);

// Name lookup — used by the coverage reporter and by kdbg.
const char* LinuxName(u64 nr);
const char* NtName(u64 nr);

// CI hook — emit one line per boot with translation stats.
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

Example — Linux `clone()` with `CLONE_THREAD|CLONE_VM` is routed to
the native thread-create syscall:

```text
Linux clone():
   rdi = flags    (CLONE_VM | CLONE_THREAD | CLONE_SIGHAND | ...)
   rsi = child_stack
   rdx = parent_tid_ptr
   r10 = child_tid_ptr
   r8  = tls

Native SYS_THREAD_CREATE:
   rdi = entry_rip       (must derive from caller's RIP + child_stack tail)
   rsi = stack_top       (= child_stack)
   rdx = tls_base        (= tls)
   r10 = thread_id_out   (-> *parent_tid_ptr on success)

Return:
   parent: thread id (positive)
   child:  0
```

The errno-space mapping for the same example: native returns
`Ok{tid}` or `Err{ErrorCode::OutOfMemory}` → `NoMemory` translates to
Linux `-ENOMEM` (-12).

## Miss Sampling

A naive log-on-every-miss approach drowns the serial console as soon
as a high-throughput Linux app hits an unmapped syscall. The translation
layer rate-limits its `[translate]` log lines using power-of-two
sampling:

- First **3** misses on a given syscall number — always logged.
- Subsequent misses — logged at hits 4, 8, 16, 32, 64, 128, …

The full miss count is exposed in the boot summary:

```
[translate] native_calls=18234 nt_calls=84 misses=12 (samples: linux:329 nt:0x18)
```

CI greps for `[translate] native_calls=` and asserts the miss count is
zero on a clean boot.

## Coverage Reporter

`TranslatorBootSummaryEmit()` is wired into the late-boot phase. It
walks the per-syscall counters and prints one summary line. The
counters are also queryable from the shell — `translate stats` —
returning per-call hit counts.

Use cases:

- Find Linux syscalls that the smoke profile never exercises. If a
  call site claims to support `__NR_renameat2` but the counter is
  zero across every smoke profile, the support is unverified and
  belongs on the audit list.
- Find NT syscalls that translation has decided to route through
  Linux. A new NT slice may want to claim those for direct native
  implementation.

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

- **`NtTranslateToLinux` is wired** via `SYS_NT_INVOKE` in
  `kernel/syscall/syscall.cpp`; six NT calls in the auto-generated
  `nt_syscall_table_generated.h` currently route through it. The
  bridge is opt-in per NT-syscall row, not a wholesale rerouting
  of the NT dispatch — additional NT shapes flip onto the path
  when the per-call argument shuffle is worth less code than a
  dedicated native handler.
- **Locale and thread-info classes** are not exposed through
  translation — they are NT-only concepts with no Linux analogue
  worth bridging. `// GAP:` markers in `translate.cpp` (e.g. the
  thread-info classes near `translate.cpp:600`) pin the specific
  calls.
- **Alertable waits** — `NtTestAlert` (`translate.cpp:691`) returns
  `STATUS_SUCCESS` because there is no alertable-wait state machine
  yet, so there is nothing to drain. Once alertable waits land it
  must consume the alert flag and run any queued user-APC. `// GAP:`
  marker pins it.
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

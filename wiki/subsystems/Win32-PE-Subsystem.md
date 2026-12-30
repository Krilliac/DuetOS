# Win32 PE Subsystem

> **Audience:** PE/Win32 devs, kernel hackers
>
> **Execution context:** Userland (PE process) -> int 0x80 -> kernel
>
> **Maturity:** Real third-party MSVC PEs run end-to-end

## Overview

DuetOS executes Windows PE binaries as a **first-class native ABI**.
The bytes of an MSVC-built `.exe` are mapped into a fresh address
space, relocated, IAT-patched against preloaded DuetOS userland DLLs,
and entered at the PE `EntryPoint`. The PE issues calls to the Win32
DLLs which marshal to `int 0x80` and trap into the kernel. No VM, no
emulator, no host OS underneath.

## The Layering

```
Windows PE applications
        |  imports
Win32 translator DLLs       userland/libs/   (counts: wiki/Home.md)
        |  int 0x80
Native DuetOS kernel
        |
Kernel-mode drivers (PCIe, NVMe, AHCI, USB, NIC, GPU, audio, input)
```

The Win32 DLLs are **translators**, not parallel subsystems. There is
one TCP stack in the kernel, one compositor, one VFS, one registry —
each reachable from two entry ABIs (native + Win32). See
[Subsystem Isolation](../kernel/Subsystem-Isolation.md).

## Live Verification

A boot with `smoke=pe-winkill` or `pe-smokes=1` on the kernel command
line, or a bare-metal boot, prints these lines on the serial log. The
default QEMU desktop boot does not.

```
Windows Kill 1.1.4 | Windows Kill Library 3.1.3
Not enough argument. Use -h for help.
```

That is `windows-kill.exe` — a real third-party 80 KB MSVC PE with 100
imports across 12 DLLs (SEH + TLS + resources) — printing through our
PE loader, our userland DLLs (the launch maps the ones the program needs, see
[What One Launch Costs](../kernel/Loader.md#what-one-launch-costs)), our
scheduler, and our syscalls.

## End-to-end Call Flow Example: `ws2_32!send`

```
PE .text:  call [__imp_send]
   -> ws2_32!send                     (translator DLL: userland/libs/ws2_32/)
   -> Win32 calling convention -> SYS_SOCKET_OP marshal
   -> int 0x80
   -> kernel syscall dispatch          kernel/syscall/syscall.cpp
   -> net stack send path              kernel/net/
   -> e1000 TX ring programming        kernel/drivers/net/e1000/
   -> packet on wire
```

The same kernel send backend is used by native sockets and Win32
sockets.

## Components

| Layer | Path | Notes |
|-------|------|-------|
| PE loader (stage 1+2) | `kernel/loader/pe_loader.cpp` | DOS + NT + PE32+ headers, sections, DIR64 reloc, IAT walk |
| EAT parser | `kernel/loader/pe_exports.cpp` | `IMAGE_EXPORT_DIRECTORY`, binary-search lookup |
| DLL loader | `kernel/loader/dll_loader.cpp` | Maps a DLL into a process, applies relocs, parses EAT |
| NT syscall dispatch | `kernel/subsystems/win32/nt_dispatch.cpp`, `nt_syscall_entry.S` | NT-call entry, routes to the generated table. GAP: not wired; vector 0x2E stays a DPL0 gate (Design-Decisions "IDT vector 0x2E stays DPL0") |
| Translator DLLs | `userland/libs/{kernel32,ntdll,user32,gdi32,...}` | Preloaded from `kPreloadTable` / `kPreloadTablePe32` (`kernel/proc/spawn.cpp`); counts in Project Statistics in [Home](../Home.md) |
| Flat-stubs page (legacy) | `kernel/subsystems/win32/thunks.cpp` | Fallback for anything not yet ported to a real DLL |

### Retiring the legacy thunk page

New Win32 APIs belong in the user-mode translator DLLs. The x64 PE
loader resolves those Export Address Tables before consulting the
legacy thunk table, so retirement is a row-removal operation once the
real DLL implementation is proven.

Each retirement wave is fail-closed:

1. an X-macro manifest names the APIs that require real DLL exports;
2. the kernel32 build verifies the linked AMD64 PE32+ EAT entries are
   present, non-forwarded, mapped, and executable before embedding;
3. spawn verifies the complete preload set satisfies the manifest;
4. direct kernel32/kernelbase imports and API-set contracts for a
   retired name must bind the exact verified kernel32 provider; the
   loader refuses a miss instead of using the API-set any-name
   heuristic, a miss logger, or a regenerated legacy row; and
5. a compile-time scan rejects any manifest name restored to
   `thunks_table.inc`.

The first wave moved `CreateThread`, `ExitThread`,
`FreeLibraryAndExitThread`, and `GetExitCodeThread`. It also fixed the
old `FreeLibraryAndExitThread` alias, which consumed the module handle
in RCX as the exit code instead of the second argument in RDX.
The second wave moved `GetCurrentProcess`, `GetCurrentThread`,
`GetCurrentProcessId`, `GetCurrentThreadId`, `GetLastError`, and
`SetLastError`. Direct kernelbase imports and API-set aliases of these
retired names converge on the verified kernel32 provider; they cannot
fall through to their former fixed-offset thunk entries.
The third wave moved `InterlockedExchangeAdd`, `InterlockedAnd`,
`InterlockedOr`, and `InterlockedXor`. A mixed-provider fixture binds
them through kernelbase and the interlocked API-set contract, validates
returned-old and final values, and joins two contending add workers.
The underscored vcruntime intrinsic, 64-bit variants, and fixed
bytecode layout remain deliberately unchanged.
The fourth wave moved `QueryPerformanceCounter`,
`QueryPerformanceFrequency`, `GetTickCount`, and `GetTickCount64`.
Kernelbase plus the profile and sysinfo API-set contracts converge on
the verified kernel32 timing implementations. The old and upgraded
QPC/QPF byte spans remain fixed, and the shared `GetTickCount` span
stays live for `winmm!timeGetTime`.
The fifth wave moved `InterlockedIncrement`, `InterlockedDecrement`,
`InterlockedExchange`, and `InterlockedCompareExchange`. Direct
kernelbase imports use its real forwarders, while the interlocked
API-set route is forced through the fail-closed kernel32 provider.
The underscored vcruntime consumers keep all four shared byte spans
live, as do the separate 64-bit and PE32 implementations.
The sixth wave moved `TlsAlloc`, `TlsFree`, `TlsGetValue`, and
`TlsSetValue`. Direct kernelbase imports use its real forwarders, while
the processthreads API-set route converges on verified kernel32.
`FlsAlloc`, `FlsFree`, `FlsGetValue`, and `FlsSetValue` keep the four
fixed byte spans live. The real path now clears LastError on
`TlsGetValue`, serializes allocation/free across CPUs, and tags
per-thread values with slot generations so a recycled index cannot
reveal stale data from an earlier lifetime.
PE32 uses its separate i386 companion DLL and unresolved-import
gateway, so it is intentionally outside this x64 retirement policy.
The full list of retired names is
`kernel/subsystems/win32/thunk_retirement_wave1.inc`.
For PE32+, a kernel32/kernelbase/API-set ordinal import may bind a real
preloaded EAT ordinal, but an ordinal miss is fatal: `#<ordinal>` has no
trustworthy name for either the manifest or the legacy table and must
not become a success-returning generic miss thunk.

The fixed mapping cannot disappear yet: a naturally returning Win32
thread still enters `ThreadExitTramp` at offset `0x8A6`, and unresolved
imports still use diagnostic gateways. Dead per-API byte ranges are
left in place until a separate offset-compaction wave can prove every
live absolute gateway.

The emulator-safe regression coverage is split by workload:
`smoke=pe-threads` runs the natural-return and explicit-exit thread PEs,
requires the thread and bitwise-atomic imports to log `via-dll`, and
checks the corrected combined free-and-exit argument contract. Its
`thread3_smoke` PE also suspends a live worker, round-trips the integer
context only after the task is off-CPU, resumes it, and verifies that an
exited context stays quiescent after local-row close/reuse. A retained
`SYS_THREAD_OPEN` foreign handle must reject the reaped TID, and closing
that handle must allow clean numeric-slot reuse without inheriting the
prior TID.
`smoke=pe-winapi` asserts the twenty-two wave-2-6 identity, error,
atomic, timing, and TLS contracts and requires their `via-dll` bindings.
Its `thunk_alias_smoke` PE deliberately splits those twenty-two imports
across kernel32, kernelbase, and five API-set descriptors. It validates
atomic returned-old/final values, a joined 131,072-operation contention
total, the 1 GHz QPC contract, monotonic counters, and consistent
progressing 32/64-bit ticks. It also requires exact `BOOL == TRUE` and
guards Win64's callee-saved RBX around QPF, catching the old
two-byte-early entry's silent register corruption. Provider
convergence and semantics are therefore both covered by the emulator
gate.

The TLS portion requires initial-null plus LastError clearing, exact
64-bit per-thread round trips, joined worker isolation, rejection of
indices 64 and `0xFFFFFFFF`, valid free, and double-free failure. A
free/reallocate worker proves generation invalidation, while two
barrier-synchronized workers hold simultaneous allocations and must
receive distinct slots. The older `tls_smoke` now makes every subcheck
contribute to a terminal nonzero failure instead of printing
unconditional PASS.

The core interlocked portion checks increment/decrement new-value
returns, exchange and compare-exchange old-value returns, CAS hit and
miss behavior, a neighboring 32-bit canary, an exact two-worker
increment total, and a single CAS winner. Carry/borrow boundary values
check the width canary immediately, while an independent start event
and per-worker CAS observations keep the winner oracle from depending
on another primitive under test. The older compatibility-zoo
`interlock_smoke` now exits nonzero on any failed subcheck instead of
printing an unconditional final PASS.

### NT syscall handlers (25 `*_syscall.cpp` TUs)

Each TU owns one resource family; the kernel routes each `SYS_*`
through the relevant TU. One subsystem per file (CLAUDE.md rule). The
main ones:

| TU | Resource family |
|----|-----------------|
| `file_syscall.cpp` | File create/read/write/seek/close, attributes |
| `dir_syscall.cpp` | Directory enumeration |
| `heap_syscall.cpp` | Per-process heap arena (`SYS_HEAP_*`) |
| `thread_syscall.cpp` | Thread create/exit/suspend/resume |
| `mutex_syscall.cpp` | Kernel mutex objects |
| `event_syscall.cpp` | Kernel event objects |
| `semaphore_syscall.cpp` | Kernel semaphore objects |
| `iocp_syscall.cpp` | I/O completion ports (KObject `IocpPort` + `kobj_handles`) |
| `job_syscall.cpp` | Job objects |
| `pipe_syscall.cpp` | Anonymous pipes |
| `named_pipe_syscall.cpp` | Named pipes |
| `named_kobj_syscall.cpp` | Named kernel objects (open-by-name) |
| `tls_syscall.cpp` | Thread-local storage slots |
| `spawn_syscall.cpp` | Process spawn |
| `window_syscall.cpp` | Window/message surface (`SYS_WIN_*`) |
| `apc_syscall.cpp` | Asynchronous procedure calls |
| `waitaddr_syscall.cpp` | `WaitOnAddress` / `WakeByAddress` futex shape |
| `token_syscall.cpp` | Token / privilege facade (probe-satisfying, see below) |
| `vmap_syscall.cpp` | User virtual-memory mapping |

Supporting handlers in the same directory: `proc_env.cpp` (per-process
environment / command-line page the CRT reads at startup),
`section.cpp` (section / memory-mapped-file objects), and
`registry.cpp` + `registry_hive.cpp` (the registry tree —
see [Win32 Registry](Win32-Registry.md)).

### SEH unwind model

Structured Exception Handling is load-bearing — `windows-kill.exe`
and other real MSVC PEs install SEH frames. The dispatcher lives in
`kernel/subsystems/win32/seh_dispatch.cpp` with the unwind trampoline
in `seh_unwind.S`: a faulting PE thread's trap is converted into an
`EXCEPTION_RECORD`, the registered `__C_specific_handler` /
language-specific handlers are walked, and control is unwound to the
selected handler frame (or the process is killed if none claims it).
This is what lets a PE's `__try`/`__except` actually catch a fault
raised inside our syscall path.

### NT coverage figure

`kernel/subsystems/win32/nt_coverage.cpp` prints a boot-log
scoreboard from the generated tables in
`nt_syscall_table_generated.h`: **63 / 292 bedrock NT calls**
(present on every Windows XP→Win11 build) are wired to a DuetOS
syscall, against a **489-entry full table** of every NT syscall
known on the target Windows version. See
[`Win32-Surface-Status` §11](../reference/Win32-Surface-Status.md).

## Per-process Bringup

When a PE spawns:

1. PE bytes validated; `PeReport` summarises every directory.
2. New `mm::AddressSpace` allocated.
3. **Preload set:** the built-in DLLs of `kPreloadTable` (32-bit:
   `kPreloadTablePe32`) marked essential, plus those the EXE and the DLLs
   mapped so far import or forward to, on every machine
   (`dll-preload=full` maps all of them). See
   [Load Time](Win32-DLLs.md#load-time).
   On-demand `LoadLibraryA/W/Ex` and `FreeLibrary` run via
   `SYS_DLL_LIFECYCLE` (`233`) + `SYS_DLL_LOAD_FROM_PATH` (`205`) with
   ring-3 `DllMain` (`DLL_PROCESS_ATTACH`/`DETACH`), refcounting,
   `FALSE` rollback + `DllUnload` unmapping, and static-TLS pinning
   serialized in userland by recursive `g_loader_cs`.
4. PE sections mapped with characteristic-driven flags (W^X enforced).
5. DIR64 base relocations applied.
6. Imports walked: each `(dll, name)` resolved against the preloaded
   set's EATs, IAT slots patched. Forwarders chase recursively
   (name-form + ordinal-form `Dll.#N`). By-ordinal IAT entries
   resolve against preloaded EATs.
7. Process + thread state created, heap bootstrapped.
8. First user thread enters at `ImageBase + AddressOfEntryPoint`.

Per-process cost: ~96 frames for the preloaded DLL set.

## What Works Today

- **Freestanding Win32 PEs** (no CRT, direct `int 0x80`) — since
  Phase 1.
- **MSVC console PEs with CRT**: threads, mutexes, events, atomics,
  printf, file I/O, registry queries — since Phase 4 / 5.
- **`windows-kill.exe`** (real shipped third-party Windows binary) —
  since the end of Phase 3.
- **`unity_engine.exe`** (real Unity 2022 LTS standalone launcher)
  ran end-to-end during Phase 5 — 72 imports across KERNEL32.dll
  + UnityPlayer.dll resolved cleanly, CRT bootstrap walked
  PEB + PEB_LDR_DATA (set up by the PE loader's TEB scaffolding),
  `UnityMain2` returned through the catch-all NO-OP, process
  exited `rc=0` with no #PF or task-kill. The binary itself
  was vendored at that time but has since been removed
  (no-vendored-binaries policy, commit ceaf972) — the loader
  fixes it forced through stay in tree and the same
  invocation works against a binary the operator drops into
  FAT32 `/lib/` at boot.
- **Windowed Win32 PEs** (`windowed_hello`) — since Phase 6. It
  starts by itself only on bare metal; under QEMU start it from the
  shell with `peexec /bin/windowed_hello.exe` (administrator only).
- **Live Internet** (DNS + TCP to a real Internet host) — Phase 6.

See [History](../getting-started/History.md) for the full evolution.

## What Doesn't Work (Yet)

- **Cross-process COM**: DCOM, cross-process apartments, OBJREF
  marshalling.
- **Real file pickers** (`IFileOpenDialog::Show` returns `S_FALSE`).
- **GPU-executed rendering** (D3D and Vulkan run on the CPU). D3D9 has no
  app shaders, depth test or texture sampling; D3D geometry and compute
  shaders never run. See [DirectX](DirectX.md).
- **Common controls** (ListView, TreeView, Toolbar, Rebar), **selecting an
  outline font face**, **multi-threaded message queues**.
- **Menus and scroll-bar calls in 32-bit programs** (`user32_32` has no
  `SetScrollInfo`).

Per-export status is in
[Win32 Surface Status](../reference/Win32-Surface-Status.md).

## Threading & Locking Model

A PE process runs as ordinary DuetOS user threads on the per-CPU
scheduler — there is no Win32-private scheduler. Each process supports up to
24 concurrent Win32 threads (`Process::kWin32ThreadCap = 24`, handles
`0x400..0x417`), and `SYS_THREAD_CREATE` accepts `dwStackSize` as its third
argument (`rdx`) for per-thread guarded reserve sizing. Both 64-bit PE32+ and
WoW64 32-bit PE32 processes can spawn threads via `CreateThread`: PE32 threads
receive a `TEB32` page (`fs:[0]`), 32-bit TLS slot array, `__stdcall` initial
stack frame, a per-thread RX `CS=0x3B` exit trampoline
(`kPerThreadExitStub32Off`), and `EnterUserMode32` entry. Win32 sync
primitives map to kernel objects: `mutex_syscall.cpp`,
`event_syscall.cpp`, `semaphore_syscall.cpp`, and the
`waitaddr_syscall.cpp` futex shape back `WaitForSingleObject` /
`SetEvent` / `WaitOnAddress`. User-mode critical sections and
SRW locks spin-CAS in the DLL and fall back to `SYS_YIELD`;
InitOnce waiters park through `WaitOnAddress`.
The NT syscall handlers run in kernel/process context behind the
`int 0x80` trap; they take the same kernel locks as the native
ABI (one VFS lock, one registry lock, one window-manager lock) —
the Win32 front-end adds no parallel locking.

## Capability / Privilege Surface

A PE binary has exactly the effective capabilities in its locked
Process authority snapshot — durable caps plus unexpired broker
leases, bounded by its monotonic ceiling. Nothing the Win32 ABI shape
implies grants authority. Every effect crosses a cap-gated syscall: a write needs
`kCapFsWrite` (`SYS_FILE_WRITE`), a spawn needs `kCapSpawnThread`
(`SYS_THREAD_CREATE`), and so on. The token / privilege handler
(`token_syscall.cpp`) and the Win32 privilege APIs above it
(`NtAdjustPrivilegesToken`, `SeDebugPrivilege`, integrity levels,
ACLs) remain cosmetic except for the mapped
`NtAdjustPrivilegesToken` path: mapped privilege enablement may request
a bounded broker lease, disablement clears live authority (not for
SeBackup / SeRestore, which are flags beside the file capabilities), and
`SE_PRIVILEGE_REMOVED` permanently lowers the Process ceiling. Kernel
capability helpers and syscall gates remain the only authority. See
[`security/Capabilities.md`](../security/Capabilities.md) and
[Subsystem Isolation](../kernel/Subsystem-Isolation.md).

> The reviewable signal: could a malicious PE use a Win32 path to
> do something a native DuetOS process with the same caps could
> not? If yes, the gate is wrong, not the workload.

**Heap free-list hardening & coalescing.** The Win32 user-heap arena is
guest-writable, so its in-band `next` pointers are attacker-controlled.
`Win32HeapAllocOnBinding` (`subsystems/win32/heap.cpp`) validates
every `cur`/`prev` block link against `[base_va, heap_end - header)` and
8-byte alignment before dereferencing — the same bound `…FreeOnBinding`
already used — and `PeekU64`/`PokeU64` reject any access that would cross
a page boundary, so a forged link can no longer spill an 8-byte read/
write into the adjacent kernel direct-map frame. (Security audit SEC-005,
CWE-787, 2026-06-07.) The default heap arena is capped at 80 MiB
(`kWin32MaxDefaultHeapPages = 20480`, `[0x50000000, 0x55000000)`), enforces
strictly ascending non-overlapping free-list links, coalesces adjacent
unquarantined (`!IsQuarantined`) blocks on `HeapFree` and arena growth, and
grows `HeapReAlloc` in place without copying when an adjacent unquarantined
free block satisfies the requested size.

**Handle-band teardown & thread-handle lifecycle.** Every declared
`kWin32*Base` / `kJobHandleBase` handle band must be closed in `DoFileClose`
(`kernel/subsystems/win32/file_syscall.cpp`) and reclaimed in
`ProcessRelease` (`kernel/proc/process.cpp`, or explicitly exempted) —
enforced by `tools/test/check-handle-bands.py` (12/12 bands). Local
(`0x400`) and foreign thread-handle rows serialize on `win32_thread_lock`,
store immutable non-reused TIDs (no raw `Task*`), carry per-row ABA
generations plus a completion bit for `STILL_ACTIVE` (259) exits, and
`KMutexAbandonOwnedByTask` wakes contenders with `WAIT_ABANDONED` on task
death. See [Process Model](../kernel/Process-Model.md#exit-time-reclamation).

## Related Pages

- [PE Loader](PE-Loader.md)
- [Win32 DLLs](Win32-DLLs.md)
- [DirectX v0 Path](DirectX.md)
- [Compositor and Window Manager](Compositor.md)
- [Linux ABI](Linux-ABI.md)
- [Subsystem Isolation](../kernel/Subsystem-Isolation.md)
- [Win32 Thunks Compat Note](../advanced/Win32-Thunks-Compat-Note.md)

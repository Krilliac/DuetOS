# DuetOS — history

This document is the narrative of how DuetOS got to where it is today.
It's written for someone who's just landed in the repo and wants to know
**why** each subsystem looks the way it does before reading the code.

For day-to-day architectural reference, see [`Architecture-Overview.md`](Architecture-Overview.md).

---

## Phase 0 — a kernel that could tell you what a CPU was doing

DuetOS began as an experiment in live CPU instrumentation. The earliest
commits brought up a minimal x86_64 kernel — Multiboot2 handoff, GDT/IDT,
serial console on COM1, a PIT-calibrated LAPIC timer — with one specific
purpose: to boot on commodity hardware and **dump everything the CPU was
doing** so we could reason about it.

The `inspect` subsystem (`kernel/debug/inspect.h`) is the direct descendant
of that original goal. Its subcommands still read like an RE toolkit:

- `inspect syscalls <path>` — scan an executable, find every
  `syscall` / `int 0x80` / `int 0x2E` / `sysenter` site, recover the
  preceding `mov eax, imm32`, and cross-reference the numbers against the
  NT / Linux / native syscall tables.
- `inspect opcodes <path>` — first-byte opcode histogram + instruction-
  class counters over a file's executable sections.
- `inspect arm` — latch the next spawn so we scan whatever gets loaded
  next.

That tooling was how we first understood what Windows binaries actually
call at the instruction level.

---

## Phase 1 — ring 3, native ABI, first PE load

With a kernel that could observe itself, the next step was to run
userland. A round-robin preemptive scheduler, per-CPU data, per-process
address spaces, W^X + SMEP/SMAP, `int 0x80` as the syscall gate. The
native ABI: `SYS_EXIT`, `SYS_WRITE`, `SYS_YIELD`, `SYS_GETPID`.

Then PE executables. The first PE loader took a freestanding `.exe`
produced by `clang --target=x86_64-pc-windows-msvc` + `lld-link` (no CRT,
no imports), parsed the DOS stub + NT headers + section table, mapped
each section into a fresh `AddressSpace` with the flags encoded in the
PE characteristics, and entered ring 3 at `ImageBase +
AddressOfEntryPoint`. A hand-written `hello.exe` printed via `SYS_WRITE`
and exited with `SYS_EXIT(42)`.

That slice proved the concept. The loader did not yet handle imports,
relocations, TLS, or anything a real Windows program needs.

---

## Phase 2 — PeReport: measuring the gap before closing it

Instead of charging at the next obstacle, we built a diagnostic. `PeReport`
is the function that runs before the loader even tries to map sections:
it walks every data directory in the PE, prints the section table, lists
every imported DLL and every imported function, counts base-relocation
blocks, counts TLS callbacks. It is called for every PE spawn —
including ones the loader will reject.

We then pointed it at `windows-kill.exe`: a real 80 KiB MSVC console
utility with 8 sections, 100 imports across 12 DLLs, SEH, TLS, and a
resource directory. The report told us exactly what "run Windows
binaries natively" would require:

- 12 user-mode DLLs (`kernel32`, `ntdll`, `advapi32`, `msvcp140`,
  `vcruntime140`, `ucrtbase`, 7 `api-ms-win-crt-*` apisets, `dbghelp`).
- ~80 distinct functions imported.
- Base relocations.
- TLS callback dispatch.
- SEH + unwind tables (`.pdata` + `.xdata`, `__C_specific_handler`).

That single log line — `[ring3] pe reject name="ring3-winkill"
reason=ImportsPresent` — with a 40-line preceding diagnostic, was the
project's forcing function for the next two stages.

---

## Phase 3 — hand-assembled Win32: the stubs page

Rather than ship 12 userland DLLs up front, the first Win32 subsystem
was a single page of hand-assembled trampolines mapped into every
Win32-imports process. Each imported `{dll, func}` pair resolved to a
6–30 byte stub that translated the Win32 x64 calling convention
(rcx/rdx/r8/r9) into our native `int 0x80` ABI (rdi/rsi/rdx/r10).

Examples from that period:

- `ExitProcess(code=rcx)` → `mov rdi, rcx; xor eax, eax; int 0x80; ud2`
  (9 bytes).
- `GetCurrentProcessId()` → `mov eax, 8; int 0x80; ret` (8 bytes).
- `memcpy`, `strlen`, `strcmp` — hand-written pure-assembly loops.

Over the course of many rounds this grew to ~122 `{dll, func}` entries
across 14 DLL names. Along the way the kernel grew the syscalls those
stubs needed: `SYS_HEAP_ALLOC` / `SYS_HEAP_FREE`, `SYS_MUTEX_*`,
`SYS_EVENT_*`, `SYS_TLS_*`, `SYS_FILE_*`, `SYS_THREAD_CREATE`.

The milestone for this phase: **`windows-kill.exe` ran end-to-end**.
A real MSVC-built Windows PE — imported, relocations applied, IAT
patched against the stubs page, entered at its CRT entry, parsed its
(missing) arguments, called `WriteFile` to print `Windows Kill 1.1.4 |
Windows Kill Library 3.1.3 Not enough argument. Use -h for help.`, and
exited cleanly. No VM, no emulation shell. Bits as shipped, running on
our scheduler, calling our syscalls, writing to our serial console.

---

## Phase 4 — real DLLs, real EATs

The stubs page worked, but was architecturally a shim. Real Windows
programs call `GetProcAddress(hmod, "RegQueryValueW")`. They expect a
DLL to be a **real PE** in the process's address space, with an
exportable EAT that `GetProcAddress` walks. Without that, anything
beyond statically-linked imports stopped at the stubs table.

The current phase rebuilt the Win32 subsystem around real DLLs:

1. **EAT parser** (`kernel/core/pe_exports.{h,cpp}`). Given a PE file
   buffer, validates `IMAGE_EXPORT_DIRECTORY` and exposes a tight
   iteration + lookup API. Forwarder exports detected and reported.
2. **DLL loader** (`kernel/core/dll_loader.{h,cpp}`). Maps a DLL PE
   into a process's `AddressSpace`, applies base relocations, parses
   the EAT.
3. **Per-process DLL table** (`Process::dll_images[]`). Registered by
   `ProcessRegisterDllImage` on load; walked by
   `ProcessResolveDllExport` at resolution time.
4. **`SYS_DLL_PROC_ADDRESS` syscall**. `GetProcAddress` in the shipped
   `kernel32.dll` trampolines into it; the kernel looks up the export
   by (HMODULE, name) against the per-process table.
5. **Forwarder chasing**. `CustomAddFwd = customdll.CustomAdd`-style
   forwarders get resolved recursively across the preloaded set at
   IAT-patch time.
6. **The retirement wave**. Every row in the flat stubs table that
   could be replaced with userland C code got replaced. By the close
   of Phase 4 the preload set shipped 29 userland DLLs (`kernel32`,
   `ntdll`, `ucrtbase`, `user32`, `gdi32`, `kernelbase`, plus
   `msvcrt`, `msvcp140`, `vcruntime140`, `dbghelp`, `advapi32`,
   `shell32`, `shlwapi`, `ole32`, `oleaut32`, `winmm`, `bcrypt`,
   `psapi`, `crypt32`, `comctl32`, `comdlg32`, `version`, `setupapi`,
   `iphlpapi`, `userenv`, `wtsapi32`, `dwmapi`, `uxtheme`, `secur32`,
   `ws2_32`, `wininet`, `winhttp`, `d3d9`/`11`/`12`, `dxgi`)
   totalling ~760 exports. Phase 5 and beyond grew the surface to 45
   production DLLs / ~1100 exports — see
   [`Win32-Surface-Status`](../reference/Win32-Surface-Status.md) for
   the live inventory.

At that time every Win32-imports process preloaded the full set, at ~96
frames per process. Since 2026-12 a launch maps only what it needs
([Load Time](../subsystems/Win32-DLLs.md#load-time)).

---

## Phase 5 — real implementations behind the surface

Having the surface is the prerequisite for making the surface do
something useful. The current focus is replacing "return NULL /
E_NOTIMPL / ERROR_NOT_SUPPORTED" stubs with real implementations wired
to kernel backends:

- **Registry** — `advapi32.dll` holds a hand-curated static tree with
  `HKLM\Software\Microsoft\Windows NT\CurrentVersion` (ProductName,
  CurrentVersion, CurrentBuild, EditionID, …), `HKCU\Volatile
  Environment`, `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet
  Settings`. `RegOpenKeyEx` / `RegQueryValueEx` walk it with real
  case-insensitive matching, REG_SZ / REG_DWORD support, size-only
  queries, ERROR_MORE_DATA on short buffer.
- **File I/O** — `ucrtbase.dll`'s `fopen` / `fread` / `fseek` / `ftell`
  / `fgets` / `fgetc` / `fclose` wrap a `FILE*` struct around a real
  kernel handle (0x100..0x10F) and route through `SYS_FILE_OPEN /
  READ / SEEK / CLOSE`. `stdin` / `stdout` / `stderr` are preallocated
  with synthetic handles that `fwrite` / `fputs` route to `SYS_WRITE(fd=1)`.
- **`printf` family** — `vsnprintf` + `sprintf` + `snprintf` + `printf`
  + `fprintf` with `%d/%i/%u/%x/%X/%p/%s/%c/%%` + width + 0-pad +
  `l/ll/z` modifiers. Real formatting, 1 KiB stack buffer, truncates
  silently at that ceiling.
- **Environment variables** — 17-entry static block (`PATH`, `TEMP`,
  `USERNAME`, `COMPUTERNAME`, `SYSTEMROOT`, `WINDIR`, …). `getenv` is
  case-insensitive per Win32 convention.
- **`GetSystemTimeAsFileTime` / `QueryPerformanceCounter` /
  `GetTickCount{64}`** — HPET-backed, 100 Hz LAPIC timer, real
  monotonic clock.
- **Heap** — `malloc` / `free` / `HeapAlloc` / `HeapFree` / `HeapSize`
  / `HeapReAlloc` all back to `SYS_HEAP_*`, which is a real first-fit
  allocator with O(1) free-prepend on a 64 KiB per-process arena.
- **Atomics** — full `Interlocked*` surface (32-bit and 64-bit) via
  `__atomic_*` intrinsics that compile to single `lock xadd` / `lock
  cmpxchg` / `xchg` instructions.
- **Critical sections + SRW locks + InitOnce** — real spin-CAS on the
  caller's lock word with `SYS_YIELD` on contention.

Verification is live. An end-to-end fixture (`userland/apps/reg_fopen_test/`)
opens `HKLM\Software\Microsoft\Windows NT\CurrentVersion`, queries
`ProductName`, gets back `"DuetOS"`, opens `/bin/hello.exe` via
`fopen`, reads two bytes via `fread`, confirms `"MZ"`, and prints every
step via `printf` with `%s`/`%u`/`%02x` formatting. Boot log:

```
[reg-fopen-test] ProductName="DuetOS" (type=1, size=7)
[reg-fopen-test] /bin/hello.exe first two bytes: 0x4d 0x5a
[reg-fopen-test] all checks passed
```

---

## Phase 6 — windowed Win32 + live network

The "What doesn't work" list from the end of Phase 5 has shrunk. As of
2026-04-25:

- **Win32 windowing is live.** `windowed_hello` boots, paints with
  `Rectangle` / `Ellipse` / `DrawTextW` / `FillRect`, dispatches
  `WM_PAINT` / `WM_TIMER` / `WM_LBUTTONDOWN` through a user-registered
  WndProc, round-trips `SendMessage`, queries focus / styles / sys
  palette, and exits cleanly. The compositor renders into a virtio-gpu
  scanout (kernel framebuffer) and the present hook flushes per
  compose.
- **Networking is live.** Intel e1000 wired NIC + USB CDC-ECM + USB
  RNDIS drivers, full TCP/UDP/IP/ARP stack, DHCP client, DNS
  resolver. DuetOS reaches Google over a real connection. RNDIS now
  delivers every `RNDIS_PACKET_MSG` per bulk transfer (was: only the
  first).
- **PE loader stage 2 closed several gaps.** Forwarders chase
  through the per-process DLL table for both name-form and ordinal-
  form (`Dll.#N`) entries; by-ordinal IAT entries resolve against
  preloaded EATs; `PeExportLookupName` is binary-search.

For context on how far we actually are: Wine has been working for ~30
years and runs ~70–80% of Windows games. ReactOS has been working for
~25 years and runs perhaps 50% of Win32 programs. DuetOS is still
~1–2% of either by application coverage, but the surface that an
arbitrary windowed Win32 app touches at boot now actually runs
end-to-end on every commit.

What works today:
- Freestanding Win32 PEs (no CRT, direct int 0x80) — since Phase 1.
- MSVC console PEs with CRT, threads, mutexes, events, atomics,
  printf, file I/O, registry queries — since Phase 4 / 5.
- `windows-kill.exe` (a real shipped third-party Windows binary) —
  since the end of Phase 3.
- Windowed Win32 PEs (`windowed_hello` end-to-end on every boot) —
  Phase 6.
- Live Internet (DNS + TCP to a real Internet host) — Phase 6.

What still doesn't work:
- Cross-process COM/RPC, monikers, structured storage, and real native file-dialog UI.
- DirectX rendering (D3D9/11/12 DLLs are real COM-vtable shapes but
  the underlying device returns E_FAIL on real submits).
- Modal dialogs, menus, common controls, scroll bars, outline fonts,
  multi-threaded message queues.
- Most of `winsock2`'s asynchronous surface (the synchronous BSD-
  socket subset works).
- Arbitrary file writes through the FS write paths (read paths are
  live; write is the next FS slice).

Each of those is its own multi-slice track. The DLL surface is the
scaffolding for making them possible; this phase is replacing the
documented-error sentinels with real implementations one
subsystem at a time.

---

## Phase 6.5 — SMP scheduler online (2026-05-06)

Until this slice, the kernel ran every task on the BSP — APs came up
through `INIT-SIPI-SIPI`, enabled their LAPICs, and halted on
`cli; hlt`. Six small commits closed the loop:

1. **Lock-passing across `ContextSwitch`.** `Schedule()` now holds
   `g_sched_lock` across the stack swap, with the source CPU writing
   the lock pointer + saved IRQ flags into its `cpu::PerCpu`'s
   `ctxsw_lock_to_release` slot; the resumed code drains the slot and
   releases on the new stack. Mirrors Linux's
   `prepare_task_switch` / `finish_task_switch`.
2. **Per-CPU runqueue data layout.** The four runqueue head/tail
   pointers (Normal+Idle bands) moved into `cpu::PerCpu`; every Task
   carries `last_cpu` for cache-affinity wake routing.
3. **Per-AP GDT + TSS + IST stacks.** Each AP allocates its own GDT
   clone, TSS body, and three 4 KiB IST stacks (#DF / #MC / #NMI) so
   critical traps on an AP don't race the BSP's static slots.
4. **Reschedule-IPI vector.** `arch::SmpSendReschedIpi(cpu_id)`
   delivers vector `0xF8` to a peer CPU; the handler sets
   `need_resched` and the dispatcher's post-EOI check fires
   `Schedule()` before iretq. Wake-to-run latency drops from ~10 ms
   (next tick) to microseconds.
5. **AP scheduler join.** `ApEntryFromTrampoline` hands off to
   `sched::SchedEnterOnAp`, which spawns the AP's `idle-apN`, mints
   a non-runnable boot sentinel, arms the AP's LAPIC timer, and drops
   into a sti+hlt idle loop. The first timer IRQ on the AP fires
   `Schedule()`; from then on the AP runs whatever tasks land on its
   runqueue via `last_cpu` routing.
6. **Work-stealing.** When a CPU's local runqueue is empty,
   `StealNormalFromPeer` walks peer CPUs round-robin and lifts one
   Normal-band task. Stolen tasks have their `last_cpu` updated to
   the stealer.

The remaining limitation is lock granularity — every per-CPU
runqueue is still serialised through one global `g_sched_lock`. The
data structures are per-CPU; the lock is not. Splitting per-CPU is a
tractable follow-up when profiles show contention.

Locality awareness landed immediately afterward: each CPU is now
decoded into a `cpu::Topology` row at boot (CPUID 0x1F / 0x0B /
leaf-4 fallback + ACPI SRAT) and assigned a `cluster_id`. The
work-stealing path scans same-cluster peers first and falls back
to cross-cluster only when the local cluster has no work. UMA
single-package boxes collapse to one cluster and behave identically
to the pre-clustering scheduler.

See [`Scheduler`](../kernel/Scheduler.md),
[`CPU Topology`](../kernel/CPU-Topology.md),
[`SMP-AP-Bringup-Scope`](../advanced/SMP-AP-Bringup-Scope.md), and
the 2026-05-06 entries in
[`Design-Decisions`](../reference/Design-Decisions.md) for the
rationale.

## Phase 6.6 — Roadmap audit + Win32 fillers (2026-05-10)

A two-day audit pass against
[`reference/Roadmap.md`](../reference/Roadmap.md) closed ten
imported-TODO rows. Five rows landed real code; five were
documentation flushes for work that had already shipped piecemeal
and never had its row deleted.

**Code shipped this phase:**

- **Track 1 (windowing)** — `kernel/core/main.cpp` kbd-reader
  now posts `WM_KEYUP` / `WM_SYSKEYUP` to the focused PE on
  release edges (T1-03 closed). Re-audit confirmed the row's
  other claimed residuals (`SetCapture` and
  `SetForegroundWindow`) had already shipped earlier — the
  mouse-routing block honours `WindowGetCapture()`,
  `SetForegroundWindow` plumbs through `WindowRaise` to set
  `g_active_window`.
- **Track 11 (kernel infrastructure)** — `userland/libs/kernel32`
  and `userland/libs/winmm` ship per-process polling-thread
  timer surfaces (T11-04 closed). `CreateWaitableTimer` /
  `SetWaitableTimer` / `WaitForSingleObject` round-trip
  through a 16-slot table + lazily-spawned 10 ms service
  thread that fires `SetEvent` when due. `timeSetEvent`
  mirrors the same pattern for multimedia callbacks.
- **Track 3 (networking)** — new `kSockOpGetLease = 13` op on
  `SYS_SOCKET_OP` snapshots the kernel's DHCP lease into a
  40-byte user buffer. `iphlpapi!GetAdaptersInfo` now emits
  a two-record chain (eth0 from the lease + loopback);
  `ws2_32!getaddrinfo` resolves IP literals + "localhost"
  locally and falls through a 16-slot LRU cache + the
  kernel resolver for everything else (T3-02 + T3-03 closed).

**Closed retroactively (work shipped earlier, row never deleted):**

- **Track 1** — T1-04 chrome interactions (title-bar drag,
  click min/max-restore/close, double-click toggle, Alt+F4,
  snap shortcuts).
- **Track 4** — T4-01 D3D11/DXGI swap-chain present, T4-02
  Vulkan ICD v0, T4-04 AMD/NVIDIA/Intel GPU probe + clean
  software-fallback.
- **Track 10** — T10-01 GitHub Actions CI, T10-02
  `x86_64-kasan` preset, T10-03 `x86_64-release-lto` preset.

**Second pass (same day) — Track 13 + 14 closures:**

- **Track 13** — T13-01 Win32-Surface-Status audit (summary
  count refresh + waitable-timer status flips +
  kernel32 / winmm narrative refresh) and T13-02
  Roadmap-population discipline (the audit-driven session
  itself satisfies the row).
- **Track 14** — T14-01 PE stress fixture
  (`userland/apps/pe_stress/pe_stress.c`, five worker threads
  beating heap / mutex / event / file / registry for 2 s,
  embedded into the boot smoke corpus).

**Third pass (same day) — Track 6 + 11 closures:**

- **Track 11** — T11-05 ACPI S5 shutdown (KernelHalt now wires
  through the existing AML `\_S5_` extractor +
  `acpi::AcpiShutdown` PM1A/PM1B writer; QEMU shutdown ports
  are the second-tier fallback).
- **Track 6** — T6-04 cross-process named-object namespace:
  new `kernel/ipc/named_kobjects.{h,cpp}` (32-slot LRU table)
  + `kernel/subsystems/win32/named_kobj_syscall.{h,cpp}` +
  `SYS_NAMED_KOBJ_OPEN_OR_CREATE = 185`. Userland kernel32's
  `Create{Mutex,Event,Semaphore}{A,W}` and `Open*` consult
  the kernel-resident table when a name is provided.

**Fifth pass (same day) — Track 3 + 14 closures (loopback):**

- **Track 3** — T3-01 socket loopback round-trip:
  `kernel/net/socket.cpp` short-circuits `connect()` for 127/8
  destinations, allocates two kernel pipe pool slots (one per
  direction, reusing the Linux pipe pool), pairs the connector
  with a freshly-allocated accepted socket. New non-blocking
  `SocketAcceptLoopback` probe lets `accept()` service loopback
  + on-wire arrivals from a unified poll loop. Send/recv on a
  paired socket route through `PipeWrite` / `PipeRead`; the pipe
  pool's waitqueue + EPIPE/EOF semantics carry full TCP-shaped
  blocking for free.
- **Track 14** — T14-03 network loopback test fixture:
  `userland/apps/net_loopback_smoke/net_loopback_smoke.c`
  exchanges 16 KiB of deterministic pseudo-random bytes through
  loopback and verifies a per-byte folded checksum.

**Fourth pass (same day) — Track 11 IPC pipes:**

- **Track 11** — T11-02 anonymous cross-process pipes: the
  Linux subsystem's pipe pool (16 slots × 4 KiB ring +
  waitqueue + EPIPE/EOF semantics) is now reachable from
  Win32 too. New `FsBackingKind::Pipe` variant +
  `pipe_pool_idx` / `pipe_is_write_end` fields on
  `Win32FileHandle`; new `SYS_WIN32_CREATE_PIPE = 186`
  syscall (handler in `kernel/subsystems/win32/pipe_syscall.cpp`).
  `userland/libs/kernel32/kernel32.c::CreatePipe` routes
  through the kernel pool; legacy in-process ring stays as
  the kernel-OOM fallback. `ReadForProcess` /
  `WriteForProcess` / `CloseForProcess` dispatch the new
  kind to the existing Linux pipe pool helpers — single
  definition, two subsystems.

Closing tally for the day: **19 imported-TODO rows closed** —
T1-03, T1-04, T3-01, T3-02, T3-03, T4-01, T4-02, T4-04, T6-04,
T10-01, T10-02, T10-03, T11-02, T11-04, T11-05, T13-01, T13-02,
T14-01, T14-03. Ten with new code (T1-03 WM_KEYUP, T11-04
waitable + mm timers, T3-02 + T3-03 networking, T11-05
KernelHalt wiring, T6-04 named-kobj namespace, T11-02 cross-
process pipes, T14-01 PE stress, T3-01 + T14-03 socket loopback
+ test fixture); nine with documentation flushes.

Tracks 1, 3, 11, and 14 are fully closed.

After five passes the remaining open imported-TODO rows are:
T4-03 (Intel iGPU command ring), T5-01..04 (memory manager
polish), T6-01..03 (PE TLS / SEH / CreateProcess), T7-03/T7-04
(overlapped I/O + NTFS write), T8-01/T8-02 (MLFQ aging +
cross-thread APC), T10-04 (host ctest harness extension),
T12-03 (winmm waveOut over HDA), T13-03 (per-syscall arg/return
docs).

## Phase 6.7 — Tier-0 daily-driver: disk installer + Method-form `_S5_` (2026-05-10)

A focused pass against `wiki/reference/Daily-Driver-Readiness.md`'s
Tier-0 gaps.

- **Disk installer orchestration shipped** — new `install <handle>
  INSTALL` shell command (`kernel/fs/installer.{h,cpp}`,
  `kernel/shell/shell_storage.cpp::CmdInstall`) lays down a fresh
  3-partition GPT (ESP / system / crash-dump), formats ESP +
  system as FAT32, seeds `/esp/boot/grub/grub.cfg` with a
  chainload stub + `/system/boot/.duetos-installed` sentinel, and
  mounts the new partitions at `/esp` + `/system`. Crash-dump
  partition uses `kDuetCrashDumpTypeGuid` so the existing
  `GptFindCrashDumpRegion` path picks it up next boot. UUID-v4
  GUIDs throughout. Admin + literal `INSTALL` confirmation +
  100 MiB minimum-disk gate. Bootloader-bytes copy
  (`BOOTX64.EFI` + `duetos-kernel.elf` onto the freshly-formatted
  ESP) remains a follow-on slice — embedding the running kernel
  into ramfs is the classic two-stage bootstrap problem.
- **Method-form `_S5_` decode shipped** — `AmlReadS5` now accepts
  both the classic `Name(_S5_, Package(...))` form (UEFI / QEMU)
  AND the `Method(_S5_) { Return(Package(...)) }` form used by
  some consumer firmware. The walker reads the method's
  PkgLength, skips NameString + MethodFlags, and scans (bounded
  16-byte span) for the `Return(Package(...))` byte sequence.
  Closes the gap for chipsets that pre-evaluate `_PTS` / `_GTS`
  but define `_S5_` as a method body.

What's still open in Tier 0: bootloader-bytes copy on the
installer; writable native FS; NTFS write; system updater;
full AML method interpreter (`_PTS` / `_GTS` runtime evaluation).
See [`Daily-Driver-Readiness`](../reference/Daily-Driver-Readiness.md)
for the live drilldown.

## Phase 6.8 — Installer UEFI-loader copy + layout self-test (2026-05-10)

A second cut against the same Tier-0 row.

- **`BOOTX64.EFI` embedded into the kernel image** via a new
  custom command in `kernel/CMakeLists.txt` (depends on the
  `${DUETOS_UEFI_EFI}` artifact set by `boot/uefi/`). Top-level
  CMake reordered so `boot/uefi` processes before `kernel`,
  exposing the cache var to the kernel embed step. New ramfs
  accessors `RamfsBootX64EfiBytes()` / `RamfsBootX64EfiSize()`.
- **Installer now stamps `BOOTX64.EFI` into `/EFI/BOOT/`** on the
  freshly-formatted ESP — the canonical UEFI fall-back removable-
  media path. Combined with the existing `grub.cfg` stub, the ESP
  now has a complete loader skeleton; the only piece still
  pending is `duetos-kernel.elf` on the system partition.
- **`PlanLayout` factored out** of `Install` as a pure-math
  helper. New `InstallerSelfTest` runs at every boot
  (`100 MiB / 1 GiB / 1 TiB / undersized refused`) and surfaced
  a real off-by-some bug in the original `kMinInstallSectors`
  constant. Replaced the hard-coded number with a
  computed expression (`kEspSectors + kMinSystemSectors +
  kCrashDumpSectors + kGptOverheadSectors`) so the layout floor
  tracks the partition sizing constants automatically.

## Phase 6.9 — Installer DuetFS option + DuetFS audit (2026-05-10)

A correction pass + an installer extension.

- **Audit-driven correction.** The Daily-Driver-Readiness Tier-0
  row claimed "DuetFS read-only". In fact DuetFS ships with the
  full write surface (`duetfs_write_at` / `duetfs_create_path`
  / `duetfs_unlink_path` / `duetfs_truncate` / `duetfs_link` /
  `duetfs_create_symlink`), a journal, AES-XTS sector
  encryption, Argon2id KDF, LZ4 compression, snapshots, and
  CRC-checked blocks; auto-mounted at `/duetfs` (RAM-backed)
  on every boot and at `/disks/duetfsN` for on-disk volumes.
  Refreshed the row to describe what's actually shipped.
- **Installer `--duetfs` flag.** New `kDuetFsTypeGuid` GPT
  partition-type GUID lands in `kernel/fs/gpt.h`. `Install` now
  takes a `use_duetfs_system` parameter; when set, the system
  partition is formatted with `duetfs_mkfs` (cookied through
  `MakeBlockHandleDevice`), typed `kDuetFsTypeGuid`, and mounted
  at `/system` via `FsType::DuetFs`. Default behaviour
  (`install <handle> INSTALL`) is unchanged: FAT32 system
  partition, `kSystemTypeGuid` (Microsoft Basic Data),
  interoperable with Windows / Linux fdisk. Operators wanting
  a journalled, encryption-capable native FS pass
  `install <handle> INSTALL --duetfs`.

## Phase 6.10 — Installer kernel-ELF embed via `.incbin` (2026-05-10)

Closes the easy half of the kernel-ELF residual; documents the
hard half.

- **Opt-in `.incbin` blob.** New CMake option
  `DUETOS_INSTALLER_KERNEL_EMBED` (default OFF) drives
  `tools/build/gen-kernel-blob.sh` which emits a tiny
  `kernel_elf_blob.S` that .incbins the stage-1 kernel ELF.
  `.incbin` is processed by the assembler in constant time, so
  embedding ~10 MiB doesn't blow up compile time the way a
  constexpr-array literal would. Stage 1 carries a separate
  always-empty stub blob so its references resolve. New ramfs
  accessors `RamfsKernelElfBytes()` / `RamfsKernelElfSize()`
  expose the bytes; `WriteSystemSentinel` writes
  `/system/boot/duetos-kernel.elf` whenever the size is non-zero.
  When the option is OFF (default) the blob is a 0-byte stub and
  the installer prints a one-line note pointing at out-of-band
  staging.
- **Cost trade.** With ON: kernel binary ~10 MiB → ~21 MiB; ISO
  ~18 MiB → ~28 MiB. Runtime cost: the larger image consumes
  the entire 0..16 MiB DMA zone and trips the `mm/zone` boot
  self-test. Closing that needs a linker-script change to place
  the blob at a higher physical region (32 MiB+). Until then the
  option is "image-correct, doesn't self-boot" — useful for
  "build the installer ISO once on machine A, run it to install
  onto machine B" but not for live-iterating on the embed path
  itself. Documented in
  [`Build-System`](../tooling/Build-System.md) §"Optional Knobs".

---

## Phase 6.11 — Win32 named pipes (2026-05-11)

Companion to the anonymous cross-process pipes that landed under
T11-02: Win32 PEs can now use `CreateNamedPipeA/W` +
`CreateFileW("\\.\pipe\NAME")` end-to-end, on top of the existing
kernel pipe pool.

- **What landed.**
  - **Kernel registry.** `kernel/ipc/named_pipes.{h,cpp}` — a
    16-slot table mapping `NAME` → `(pool_idx, server_is_writer,
    client_connected)` under a spinlock. `NamedPipeRegisterServer`
    is the server-create hook; `NamedPipeConnectClient` is the
    client-open hook; `NamedPipeOnServerClose` releases the
    orphan opposite-end refcount if no client connected before
    server close, preventing a 4 KiB ring-buffer leak.
  - **Syscalls.** `SYS_NAMED_PIPE_CREATE = 202` (server) and
    `SYS_NAMED_PIPE_OPEN = 203` (client) ship in
    `kernel/syscall/syscall.h` + the dispatch table in
    `syscall.cpp`. Handlers live in
    `kernel/subsystems/win32/named_pipe_syscall.cpp`.
  - **Handle table.** `Process::Win32FileHandle` carries a new
    `named_pipe_registry_slot` field (i8, -1 = anonymous /
    client). `kernel/fs/file_route.cpp::CloseForProcess` consults
    it on `FsBackingKind::Pipe` closes to call
    `NamedPipeOnServerClose` for the server-side handle.
  - **Userland.** `userland/libs/kernel32/kernel32.c` adds
    `CreateNamedPipeA`, `CreateNamedPipeW`, `ConnectNamedPipe`,
    `DisconnectNamedPipe`, `WaitNamedPipeA`, and `WaitNamedPipeW`.
    `CreateFileW` recognises the `\\.\pipe\` (or `//./pipe/`
    after slash normalisation) prefix and dispatches
    `SYS_NAMED_PIPE_OPEN` instead of `SYS_FILE_OPEN`.
  - **Boot self-test.** `NamedPipeSelfTest` exercises register +
    duplicate-reject + connect + miss + orphan cleanup against
    the live pipe pool. Wired through `DUETOS_BOOT_SELFTEST` in
    `kernel/core/main.cpp` alongside `NamedKObjectSelfTest`.
- **What's still GAP.**
  - `PIPE_ACCESS_DUPLEX` is rejected at the syscall layer
    (needs two pool slots). Documented in
    [`Win32-Surface-Status`](../reference/Win32-Surface-Status.md)
    §kernel32.dll.
  - `PIPE_TYPE_MESSAGE` framing — message boundaries unsupported;
    reads behave as `PIPE_TYPE_BYTE`.
  - Overlapped `ConnectNamedPipe` — v0 returns synchronously
    with success. Workloads that depend on the server-blocks-
    until-client-connects synchronisation hit a sub-GAP.
  - Multi-instance pipes (`nMaxInstances > 1`) — each name
    occupies exactly one pool slot.
  - Security descriptors / ACLs / `Global\` vs `Local\` namespace
    prefixes — bare names only.

## Phase 6.12 — WinInet real HTTP transport + browser_pe (2026-05-13)

The wininet.dll thunks used to return a fixed `"HTTP/1.1 200 OK"` /
`"DuetOS hello"` body for any `InternetOpenUrl` + `InternetReadFile`
sequence. Browsers and other WinInet-using PEs would always see the
canned response — useful for verifying ABI shape, useless for
verifying anything else.

This slice replaces the canned response with real HTTP/1.1 GET
transport over the kernel socket pool (`SYS_SOCKET_OP`, the same path
ws2_32 already uses), and ships a WinInet-based browser_pe smoke that
exercises the new path end-to-end.

- **What landed.**
  - **wininet.dll transport.** `userland/libs/wininet/wininet.c` —
    new freestanding handle pool (8 slots × 256 B host + 1 KiB
    path + 1 KiB extra headers + 4 KiB rxbuf). `InternetOpenA/W`,
    `InternetConnectA/W`, `HttpOpenRequestA/W`, `HttpSendRequestA/W`,
    `HttpAddRequestHeadersA/W`, `InternetOpenUrlA/W`,
    `InternetReadFile`, `InternetReadFileExA/W`, `InternetCloseHandle`,
    and `InternetQueryDataAvailable` now drive the same kernel
    socket pool ws2_32 uses (DNS via `kSockOpResolveA`, then
    socket / connect / sendto / recvfrom).
  - **Handle encoding.** `0x4000 | (kind << 8) | slot` — fits in
    16 bits, never collides with `NULL` or `INVALID_HANDLE_VALUE`,
    decodes with a single kind / slot tag check.
  - **Header parsing.** `HttpQueryInfoA/W` now answers real queries:
    `STATUS_CODE`, `STATUS_TEXT`, `RAW_HEADERS`,
    `RAW_HEADERS_CRLF`, `CONTENT_TYPE`, `CONTENT_LENGTH`,
    `LOCATION`, `SERVER`, `VERSION` — and their `FLAG_NUMBER`
    variants for the numeric ones.
  - **Graceful CI fallback.** If DNS / connect / send / first recv
    fails (e.g. on a host with no outbound networking), the slot
    transparently switches to a fixed `"HTTP/1.1 200 OK"` /
    `"DuetOS hello"` body. ABI-shape smokes still pass; live boots
    on QEMU SLIRP (or bare metal) see real Google responses.
  - **browser_pe smoke.** `userland/apps/browser_pe/browser_pe.c` —
    a real WinInet client that does three GETs (root / example.com /
    404 path), prints status + content-type + content-length +
    Location (on redirect) + first body line for each. Wired into
    `ring3_smoke.cpp` alongside `mini_browser` and reachable via
    the shell as `kind=browser2` / `kind=wininet`.
- **What's still GAP.**
  - **HTTPS / TLS.** `InternetOpenUrl` against an `https://` URL
    parses the scheme and reports port 443, but the slot
    short-circuits to the canned body — no TLS handshake yet.
  - **Async I/O.** `INTERNET_FLAG_ASYNC` / `InternetSetStatusCallback`
    are still STUB. Synchronous flow only.
  - **Auto-redirects.** v0 honours `INTERNET_FLAG_NO_AUTO_REDIRECT`
    implicitly — 3xx responses surface to the caller. Auto-follow
    is a follow-up.
  - **Persistent connections.** Each request opens and closes its
    own socket; `Connection: close` is hardcoded. HTTP/1.1
    keep-alive needs request multiplexing in the handle pool.

## Phase 6.13 — 32-bit PE (i386) loader recognition + Layer 2/3 plumbing (2026-05-13)

Until now the PE loader rejected anything that wasn't
`Machine=0x8664` (AMD64) + `Magic=0x20B` (PE32+). That makes every
real-world 32-bit Windows browser binary (NetSurf 3.11 ships only
x86, lynx/links/dillo are 32-bit by default) load-time invisible —
PeReport can't even walk its imports because the validator fails at
byte 18 of the FileHeader.

This slice lands Layers 1, 2 and 3 of a four-layer plan for proper
WoW64-style 32-bit PE support. With Layers 1-3 in, the kernel
**recognises** PE32 (the validator parses the i386 optional-header
layout, the data-directory array, and per-section table correctly);
it has the **arch-level mechanics** (32-bit user code/data
descriptors in the GDT, EnterUserMode32 entry path, 32-bit syscall
register remap in the int 0x80 handler) ready to use; and it
**cleanly rejects** execution with a typed status until Layer 4
(the i386 DLL set port) and Layer 5 (pointer marshalling across all
syscalls) land.

- **What landed (Layer 1 — loader recognition).**
  - `kernel/loader/exec_meta_rust/src/lib.rs` accepts
    `PE_MACHINE_I386 = 0x014C` alongside `PE_MACHINE_AMD64 = 0x8664`,
    and branches the optional-header parser on
    `OptHdrMagic == 0x10B` (PE32) vs `0x20B` (PE32+). PE32 stores
    ImageBase as `u32` at offset 28 (because BaseOfData occupies
    offsets 24..27 in that variant) and the four
    stack/heap-reserve/commit slots are `u32` instead of `u64`,
    shifting the data-directory array from offset 112 (PE32+) to 96
    (PE32). `DuetosPeImage` grows three new fields — `is_pe32`,
    `data_dir_offset`, `number_of_rva_and_sizes` — so the C++ side
    never re-derives the layout.
  - `kernel/loader/dll_loader.cpp` + `pe_exports.cpp` accept both
    Machine values so the DLL loader can also walk the EAT of a
    PE32-imported file diagnostically.
  - New `PeStatus::Pe32ExecutionNotReady` enumerator. The loader
    re-classifies the otherwise-Ok PE32 path as this status so
    `FixJournalRecord` + the boot-log warning (`[W] loader/pe : PE
    rejected status="Pe32ExecutionNotReady"`) make the reject
    reason visible.
- **What landed (Layer 2 — 32-bit user mode mechanics).**
  - The GDT grows from 7 to 9 entries. Slot 7 is a 32-bit user
    code descriptor (flags=0xC -> G=1 L=0 D=1, access=0xFA -> P
    DPL=3 S R/Exec); slot 8 is the matching 32-bit user data
    descriptor. Selector constants:
    `kUserCode32Selector = 0x3B`, `kUserData32Selector = 0x43`.
  - `EnterUserMode32(user_rip, user_rsp)` in
    `kernel/arch/x86_64/usermode.S` builds an iretq frame with the
    32-bit selectors so the ring-3 transition lands in long
    compatibility mode and instructions decode as 32-bit. No
    swapgs / GSBASE-MSR setup — 32-bit PEs reach the TEB through
    FS, not GS.
  - Per-AP GDT bundles are extended uniformly so all CPUs see the
    same 9-entry GDT.
- **What landed (Layer 3 — 32-bit syscall ABI).**
  - `isr_common` (kernel/arch/x86_64/exceptions.S) detects 32-bit
    callers by `CS == 0x3B` in the trap frame and remaps the Linux
    i386 syscall register convention into the 64-bit slots the C++
    dispatcher expects:
    `(eax,ebx,ecx,edx,esi,edi,ebp) -> (rax,rdi,rsi,rdx,r10,r8,r9)`.
    Source-stable order: every source slot is snapshotted into
    kernel scratch (r11..r15) before any target slot is written.
    Pointer args zero-extend automatically — every 32-bit register
    write in compat mode zeros the upper 32 bits of the matching
    64-bit register.
  - 64-bit callers skip the remap via a `cmp+jne` fast path. Zero
    overhead delta on the PE32+ smokes.
- **Live verification.**
  - `userland/apps/pe32_smoke/pe32_smoke.c` — a 6 KiB PE32 (i386)
    built with i686-w64-mingw32-gcc. Wired into the ring3 smoke
    profile so every boot prints the explicit reject status line.
- **What's still GAP (Layers 4 + 5).**
  - **Layer 4 — i386 DLL set port.** All 44 userland DLLs are
    PE32+ today; a 32-bit PE can't import from them. Each DLL
    needs to be recompiled as PE32 (i386), the syscall trampolines
    in `userland/libs/ws2_32/ws2_32.c` and
    `userland/libs/wininet/wininet.c` need 32-bit asm variants
    (`int $0x80` with eax/ebx/.../edi instead of rdi/rsi/r10/r8/r9),
    and the kernel needs to map the matching set based on each
    process's bitness. Realistic scope: ~10 hours.
  - **Layer 5 — pointer marshalling.** Every syscall that takes
    user pointers needs to be reviewed for the "32-bit caller
    passes a 4-byte pointer in the low 32 of the register" case.
    Most syscalls already work because of the auto-zero-extension
    in Layer 3's remap; the audit catches the corner cases
    (sockaddr structs, WriteFile/ReadFile buffer descriptors, etc.).
  - **PE32 ImageBase / stack VA**: the loader currently doesn't
    pin the mapping to the low 4 GiB. Layer 4 lands the bitness-
    aware ImageBase allocator and stack VA picker.

## Phase 6.14 — PE32 (i386) execution end-to-end (2026-05-13)

Companion to Phase 6.13: the same session lifted the
`Pe32ExecutionNotReady` gate and pushed Layers 4 + the integration
glue across the finish line. `pe32_smoke.exe` now boots ring 3 in
32-bit compat mode, calls `GetStdHandle`, `WriteConsoleA`,
`GetCurrentProcessId`, and `ExitProcess` through its post-reloc IAT,
and exits cleanly. Each call is an indirect jump through an IAT slot
the kernel loader patched at load time to point at the matching
export in our `kernel32_32.dll` (a 2 KiB i386 companion to the
existing PE32+ kernel32.dll).

Live verification on every ring3 boot now includes the line
`[pe32] hello from compat mode` printed by ring-3 32-bit code via
the full Win32 -> int 0x80 -> kernel -> serial chain.

- **What landed.**
  - **`kernel32_32.dll` (i386).** New userland DLL under
    `userland/libs/kernel32_32/`. Exports `ExitProcess`,
    `TerminateProcess`, `GetCurrentProcessId`, `GetCurrentThreadId`,
    `GetCurrentProcess`, `GetCurrentThread`, `GetLastError`,
    `SetLastError`, `GetStdHandle`, `WriteFile`, `WriteConsoleA`.
    Built with `clang --target=i686-pc-windows-msvc` + `lld-link
    /machine:x86`. Output filename is `kernel32.dll` (not
    `kernel32_32.dll`) so the PE Export Directory's Name field
    reads `kernel32.dll` — the string the PE32 importer's
    case-insensitive resolver compares against.
  - **Per-bitness preload set.** `SpawnPeFile` probes the PE bytes
    via the new `PeIsPe32` helper, then picks between the existing
    44-DLL PE32+ preload list and a fresh PE32 list (currently just
    `kernel32_32.dll`). PE32 processes get the i386 DLL mapped in
    the low 4 GiB and visible to `ResolveImports` at IAT walk time.
  - **`dll_loader.cpp` + `pe_exports.cpp` PE32-aware.** Both
    branches the optional-header layout on `OptHdrMagic` —
    `ImageBase` reads as `u32` at offset 28 for PE32 vs `u64` at
    offset 24 for PE32+; data-directory array sits at offset 96
    (PE32) vs 112 (PE32+). `DllHeaders` + `PeHeaderShape` grow
    `is_pe32` + `data_dir_offset` so the EAT walker / reloc applier
    pick the right offsets.
  - **`pe_loader::ReadDataDir` bitness-aware.** Was hardcoded to
    PE32+ offsets (108 / 112) — the silent bug that caused PE32
    relocs to walk an empty data directory. Now reads
    `h.number_of_rva_and_sizes` + `h.data_dir_offset` from the
    per-`PeHeaders` fields the Rust validator pre-populates.
  - **`pe_loader::ResolveImports` PE32-aware.** Branches its IAT
    slot-size and ordinal-bit reads on `h.is_pe32`: 4-byte slots
    with the ordinal flag at bit 31 for PE32, 8-byte slots with
    the flag at bit 63 for PE32+. The IAT-slot patch writes 4
    bytes for PE32, 8 for PE32+. The `Win32ThunksLookupKind`
    catch-all is skipped for PE32 (the 64-bit thunks page isn't
    mapped in PE32 ASs); imports that don't resolve via the
    i386 preload set still get the IAT entry pointed at the
    catch-all VA for diagnostic visibility.
  - **`pe_loader::ApplyRelocations` HIGHLOW.** Accepts
    `IMAGE_REL_BASED_HIGHLOW` (type=3, 4-byte patch) alongside
    `IMAGE_REL_BASED_DIR64` (type=10, 8-byte). PE32 images use
    HIGHLOW exclusively. `dll_loader::ApplyDllRelocs` got the same
    treatment.
  - **`Process::user_is_pe32`** + **`Ring3UserEntry` branch.** A
    PE32 process spawns through `arch::EnterUserMode32` (CS=0x3B,
    SS=0x43, long-compatibility mode) instead of
    `EnterUserModeWithGs`. The kernel's `isr_common` detects the
    bitness from CS in the trap frame and routes the syscall arg
    remap accordingly.
  - **`isr_common` syscall un-remap.** After `TrapDispatch`
    returns, the trap frame's rdi (slot 72) and rsi (slot 80)
    slots are restored from the target r10 (slot 40) and r8 (slot
    56) — the remap path planted user's original rsi/rdi there as
    a side effect, and the C++ syscall handlers don't write back
    to those arg slots. Without this restore, `iretq` would pop
    the remapped arg1/arg2 values back into user's edi/esi, and
    `kernel32_32!WriteFile`'s `*lpWritten = bytes_written` store
    would `#PF` at the bogus pointer. The visible failure mode
    that motivated this fix was `ring3-pe32-smoke #PF` at the
    `mov %ecx,(%esi)` in WriteFile.
- **What's still GAP.**
  - **Layer 4 surface is tiny.** 11 kernel32 exports cover
    pe32_smoke's print-and-exit flow. NetSurf's 13 imported DLLs
    span ~450 functions. Each follow-up slice ports a chunk of
    that surface as a PE32 DLL (msvcrt_32, ntdll_32, user32_32,
    gdi32_32, ws2_32_32, wininet_32, etc.).
  - **No 32-bit Win32 thunks page.** PE32 callers whose imports
    don't resolve via the i386 preload set get the IAT slot
    pointed at the 64-bit catch-all VA, which isn't mapped in
    PE32 ASs. The page-fault is visible as a clear "task-kill" so
    the missing export shows up immediately, but a real PE32
    workload needs the catch-all to be 32-bit code at a low VA.
  - **No 32-bit TEB.** The 32-bit Windows TEB has a different
    layout from x64's, and is reached via FS, not GS. PE32s that
    deref `fs:[0x18]` (TEB self-pointer) or `fs:[0x30]` (PEB)
    fault. Lands with the 32-bit TEB setup slice.
  - **No 32-bit `__chkstk`.** PE32s built with MSVC use
    `__chkstk` to probe the stack a page at a time. Not in our
    msvcrt_32 yet.

## Phase 6.15 — i386 DLL set: 13-DLL PE32 surface (2026-05-14)

Layer 4 of 32-bit PE support delivered. The PE32 preload set is
now **13 i386 stub DLLs** mirroring the imports of a real-world
Win32 PE32 (NetSurf 3.11's import set was the audit reference).
The `pe32_rich` smoke exercises one or two functions from each
DLL — every call goes through the via-DLL IAT path the kernel
loader patches at spawn time.

- **What landed (new userland DLLs, all PE32 / i386).**
  - `userland/libs/kernel32_32/` — ~40 exports (built up
    in Phase 6.14, expanded in this slice with `GetModuleHandleA/W`,
    `GetProcAddress`, `LoadLibraryA/W`, `FreeLibrary`,
    `GetProcessHeap`, `HeapAlloc/Free/Size/ReAlloc`,
    `GetCommandLineA/W`, `GetStartupInfoA/W`, `GetFileType`,
    `Sleep`, `GetTickCount`, the full `InitializeCriticalSection`
    family, `IsDebuggerPresent`, the `Interlocked*` quartet,
    `GetVersion`, `CloseHandle`, `SetUnhandledExceptionFilter`).
  - `userland/libs/msvcrt_32/` — ~50 exports: memcpy / memmove /
    memset / memcmp; strlen / strcmp / strncmp / strcpy / strncpy
    / strcat / strchr / strrchr / strstr / _stricmp / _strnicmp;
    CRT startup (_errno, _amsg_exit, _assert, exit, _exit, abort,
    _initterm, _initterm_e, __set_app_type, __setusermatherr,
    _iob, __p__commode / _fmode / _acmdln, __getmainargs,
    __initenv); a minimal bump-allocator malloc / free / calloc /
    realloc; stubbed fopen / fread / fwrite; puts (forwards to
    SYS_WRITE); atoi / atol.
  - `userland/libs/user32_32/` — ~60 exports: window lifecycle
    (CreateWindowEx, Destroy / Show / UpdateWindow), full message
    loop (Peek / Get / Translate / Dispatch / Post / SendMessage,
    DefWindowProc, PostQuitMessage), class registration
    (RegisterClass[Ex][AW], UnregisterClass), resource loaders
    (LoadIcon / Cursor / etc.), MessageBoxA/W returning IDOK,
    GetDC / ReleaseDC, clipboard / caret / paint / cursor / focus
    stubs, GetSystemMetrics with sensible defaults.
  - `userland/libs/gdi32_32/` — ~45 exports: Create{Bitmap,
    CompatibleBitmap, CompatibleDC, Pen, SolidBrush, BrushIndirect,
    Font{A,W,IndirectA,IndirectW}}, Delete{DC,Object},
    SelectObject, GetStockObject, drawing primitives, pixel ops,
    SetBkColor / TextColor / BkMode / TextAlign / MapMode,
    GetObject{A,W}, CreateDIB{Section,itmap}, GetDIBits.
  - `userland/libs/advapi32_32/` — 24 exports: Registry stubs
    (RegOpen/Enum/Close/QueryValue), the full CryptoAPI v0
    (Crypt{Acquire,Release}Context, CryptCreateHash,
    CryptHashData, CryptGetHashParam, CryptGenRandom,
    CryptSignHashW, etc.), Event log stubs, and
    SystemFunction036 (RtlGenRandom) returning an LCG sequence.
  - `userland/libs/comctl32_32/` — 5 exports: ImageList_Create /
    Destroy / AddMasked, InitCommonControlsEx, PropertySheetA.
  - `userland/libs/comdlg32_32/` — 1 export: ChooseFontA.
  - `userland/libs/crypt32_32/` — 10 exports: Cert{Close,Open,
    OpenSystem}Store, CertDuplicateCertificateContext,
    CertEnumCertificatesInStore, CertFindCertificateInStore,
    CertFreeCertificateContext, CertGet{Certificate,Enhanced,
    Intended}KeyUsage / Property.
  - `userland/libs/iphlpapi_32/` — 4 exports: GetAdaptersAddresses,
    GetBestRoute2, GetUnicastIpAddressTable, FreeMibTable.
  - `userland/libs/shell32_32/` — 2 exports: CommandLineToArgvW
    (returns `argv = ["a.exe"]`), SHGetFolderPathA.
  - `userland/libs/shlwapi_32/` — 1 export: PathAppendA (real
    impl — walks the path string and appends with a `\` separator).
  - `userland/libs/ws2_32_32/` — ~40 exports: full Winsock
    surface backed by **real syscalls** to the kernel socket
    pool. socket / bind / listen / connect / accept / send / recv
    / sendto / recvfrom / shutdown / closesocket / select /
    inet_addr / inet_ntoa / gethostname / gethostbyname; the
    network-order helpers (htons / ntohs / htonl / ntohl) are
    real bit-swap implementations; WSA*Event surface stubbed.
  - `userland/libs/bcrypt_32/` — 1 export: BCryptGenRandom
    (LCG entropy).
- **Build infrastructure.**
  - `tools/build/build-stub-32-dll.sh` — generic builder that
    takes `(dll_name, base_va, symbol)` and produces a PE32 DLL
    via `clang --target=i686-pc-windows-msvc + lld-link
    /machine:x86 /def:<dll>_32.def`. The .def's `LIBRARY <name>.dll`
    directive plus the `/out:` basename being `<name>.dll` sets
    the PE Export Directory's Name field correctly for the i386
    importer's case-insensitive resolver.
  - `duetos_embed_32bit_stub_dll` CMake macro — one-line entry
    per new DLL.
- **Live verification.**
  - `userland/apps/pe32_rich/pe32_rich.c` — PE32 test that
    imports one or two functions from each preloaded i386 DLL.
    The boot transcript on every ring3 smoke run records:
    ```
    [pe32-rich] starting
    [pe32-rich] kernel32 ok
    [pe32-rich] msvcrt ok
    [pe32-rich] user32 ok
    [pe32-rich] gdi32 ok
    [pe32-rich] advapi32 ok
    [pe32-rich] comctl32 ok
    [pe32-rich] comdlg32 ok
    [pe32-rich] crypt32 ok
    [pe32-rich] iphlpapi ok
    [pe32-rich] shell32 ok
    [pe32-rich] shlwapi ok
    [pe32-rich] ws2_32 ok (htons real)
    [pe32-rich] bcrypt ok
    [pe32-rich] timer + module ok
    [pe32-rich] all 13 DLLs exercised — exit rc=0x42
    [proc] destroy pid=9 name="ring3-pe32-rich"
    ```
    Every line above the destroy is a real Win32 API call going
    through the IAT into one of our i386 stubs and back. The
    `htons` "real" tag confirms a byte-swap of 0x1234 → 0x3412,
    proving the 32-bit syscall remap + the i386 calling convention
    round-trip cleanly.
- **Memory budget bump.**
  `kernel/mm/address_space.h::kMaxUserVmRegionsPerAs` raised from
  1024 to 8192. Real-world PE32 images (e.g. NetSurf 3.11 at
  ~20 MiB) need ~5000+ pages just for sections + the 13-DLL
  preload set. The per-AS region-table cost goes from ~24 KiB
  to ~192 KiB — well within budget.

## Phase 6.16 — PE32 graceful-degradation surface (2026-05-14)

Three more pieces of the PE32 path. With Phase 6.15 the happy path
worked end-to-end; this slice takes the common failure modes from
"#PF at the first unstubbed call" to "process exits cleanly with a
readable signature."

- **32-bit Win32 thunks page** (`kernel/subsystems/win32/thunks.{h,
  cpp}`, `kernel/loader/pe_loader.cpp`).
  - New per-PE32-process R-X page mapped at
    `kWin32Thunks32Va = 0x60100000`. Distinct from the PE32+ thunks
    page at 0x60000000 (whose bytes are x86_64 instructions —
    decoding them in compat mode would trap immediately).
  - Single stub today at offset 0: `SYS_EXIT(0xDEAD0042)`. Any
    PE32 call to an unresolved Win32 import lands here and the
    process destroys cleanly with the sentinel exit code.
  - `ResolveImports`'s catch-all branch detects `h.is_pe32` and
    routes unresolved imports to this stub instead of the 64-bit
    catch-all VA (which isn't mapped for PE32 processes).
  - Verified live: `userland/apps/pe32_miss/pe32_miss.c` calls
    `user32!SetWindowsHookExA` (deliberately not stubbed), the
    indirect call routes through the new thunk, the process exits
    with rc=`0xDEAD0042`, boot continues.
- **32-bit TEB + FSBASE** (`kernel/loader/pe_loader.cpp`,
  `kernel/arch/x86_64/usermode.{S,h}`, `kernel/proc/ring3_smoke.cpp`).
  - PeLoad's step4b TEB allocator branches on `h.is_pe32` and
    writes the i386 NT_TIB layout:
    ```
    fs:[0x00] ExceptionList = 0xFFFFFFFF   (no SEH handler)
    fs:[0x04] StackBase     = kV0StackTop
    fs:[0x08] StackLimit    = kV0StackVa
    fs:[0x18] Self          = TEB VA (u32)
    fs:[0x30] PEB           = TEB VA (placeholder)
    ```
  - `EnterUserMode32` grows a third arg `user_fs_base` and issues
    `wrmsr MSR_FS_BASE` (`0xC0000100`). The user's compat-mode
    `mov eax, fs:[0x18]` then computes the linear address as
    `(FSBASE + 0x18) = TEB + 0x18`, landing on the Self slot
    rather than at linear 0x18.
  - Boot log: `step4b teb mapped va=0x70000000 (pe32 fs-base)`.
- **MSVC `__chkstk` / `_alloca_probe` / `_chkstk`** in `msvcrt_32`.
  - Three `__declspec(naked)` entry points all using the same
    body: `popl %ecx; subl %eax, %esp; pushl %ecx; ret`.
  - MSVC emits a call to one of these in any function prologue
    whose locals exceed a page, or that uses `_alloca`. On Windows
    they walk pages from current ESP downward, committing each as
    it goes; on DuetOS the entire stack is mapped up front so the
    routine is functionally an ESP adjustment + return-addr
    handoff. Real probing isn't needed — what matters is that the
    MSVC-emitted call doesn't fault.

The three existing PE32 fixtures plus the new pe32_miss all pass
cleanly on every ring3 boot:

```
[pe-load] step4b teb mapped va=0x70000000 (pe32 fs-base)  ← x3
[proc] destroy pid=8 name="ring3-pe32-smoke"
[pe32-rich] all 13 DLLs exercised — exit rc=0x42
[proc] destroy pid=9 name="ring3-pe32-rich"
[proc] destroy pid=10 name="ring3-pe32-miss"  ← unresolved import handled
[smoke] profile=ring3 complete
```

The pe32_miss `[proc] destroy` confirms an UNRESOLVED PE32 import
now degrades to a clean exit (`rc=0xDEAD0042`) instead of the #PF
that the same call previously produced. Combined with the 13-DLL
preload set from Phase 6.15, the PE32 surface now has both branches
of the via-DLL resolver (hit + miss) handled cleanly.

What's still GAP:

- **No per-import-name diagnostic** in the 32-bit thunk. All
  unresolved imports exit with the same sentinel. A future slice
  could emit per-slot stubs that log the IAT slot VA (decoded by
  the kernel's StagedMissAppend table back to the function name)
  before exiting.
- **No PEB structure.** PE32 reads of `fs:[0x30]` get the TEB VA
  back; dereferencing that produces zeros, which is fine for "did
  this read succeed" checks but not for code that walks
  PEB-relative fields (`fs:[0x30] + 0x18` = ImageBaseAddress,
  `+0x0C` = Ldr, etc.). A proper PEB lands with the registry +
  module-table slice.
- **`__chkstk` doesn't actually probe.** Acceptable on a kernel
  that maps the whole stack up front; a real MSVC PE32 with a
  16+ MiB stack reservation would still fault when its first
  spill writes past the mapped range. Stack-grow-on-fault is a
  separate slice.
- **File I/O still stubbed.** `msvcrt_32`'s `fopen` / `fread` /
  `fwrite` / `fclose` return failure. The VFS-aware PE32 spawn
  slice lands these the same time the 64-bit set gets its FS
  routing.

## Phase 6.17 — x64 SEH: kernel fault → user exception dispatch (2026-05-16)

Slices 1-2 had built the x64 unwinder (capture / `.pdata` lookup /
`RtlVirtualUnwind`) but a CPU fault in a Win32 PE still just
task-killed it. Phase 6.17 closes the loop: a ring-3 #DE/#UD/#GP/#PF
in a PE that has our ntdll mapped is no longer terminated on sight.
`kernel/subsystems/win32/seh_dispatch.cpp` builds a Microsoft
`EXCEPTION_RECORD` + `CONTEXT` (with a valid seeded FXSAVE image) on
the faulting thread's own user stack and rewrites the trap frame to
resume at `ntdll!KiUserExceptionDispatcher` — the same shape Windows
uses. ntdll's new `ntdll_dispatch.c` is the user-mode engine: it runs
the Vectored Exception Handler chain first, then the frame-based
`__C_specific_handler` → `RtlUnwindEx` → `RtlRestoreContext` walk;
`NtContinue` and `NtRaiseException` became real, and
`RtlLookupFunctionEntry` went cross-module (`SYS_MODULE_BASE_BY_VA`)
so a stack that crosses the EXE↔kernel32↔ntdll boundary resolves
every frame.

Two things shaped the slice:

- **The high-risk part is the trap-path rewrite**, so it fails safe:
  if ntdll isn't mapped, the user stack can't be written, or the same
  instruction keeps re-faulting into a wedged dispatcher, the kernel
  falls back to the original task-kill. A per-task backstop
  (`SchedSehDeliveryAllowed`) bounds a dispatcher that faults on
  itself; a genuinely unhandled exception terminates in *user* mode
  via the dispatcher's no-handler path, not by spinning the kernel.

- **mingw-w64 GCC has no MSVC `__try`/`__except` in C** (only the
  degenerate `__try1` macros), so the literal `__try` acceptance
  couldn't be smoke-tested under the existing toolchain. The
  frame-based engine ships exported and correct-by-construction for
  real MSVC-toolchain PEs (Chrome's vcruntime); the `seh_pe` smoke
  proves the *identical* kernel→user delivery + `RtlRestoreContext`
  machinery via a Vectored Exception Handler that catches a null
  write and a divide-by-zero, edits the CONTEXT, and continues —
  repeatably.

- **The `__try` smoke gap was then closed in the same effort.**
  `userland/apps/seh_try_pe` is compiled with
  `clang --target=x86_64-pc-windows-msvc -fasync-exceptions` (the
  flag that makes clang emit `.pdata`/`.xdata` + the
  `__C_specific_handler` personality over hardware faults) and
  linked by `lld-link` against our *own* `kernel32.lib` /
  `ntdll.lib` import libraries — no MSVC SDK, no CRT. It exercises
  the real frame-based path (`__C_specific_handler` scope-table
  walk → `RtlUnwindEx` → `RtlRestoreContext`): a null-write #PF and
  a divide-by-zero #DE caught by `__except` with the right
  `_exception_code()`, a `__finally` that runs while `RtlUnwindEx`
  walks out to the handler frame, and a repeatable case — all PASS.
  The clang `-fasync-exceptions` requirement was the catch: without
  it clang silently elides `__try` over faults and emits no unwind
  data. C++ EH (`__CxxFrameHandler*`) is still a separate slice.

## Phase 6.18 — Win32 synchronization + api-set host resolution (2026-05-16)

The first concrete Win10-API-breadth slice toward real Chrome. V8
and Chrome's thread pools are built on `WaitOnAddress` + condition
variables; DuetOS had SRW locks but no condition variables, no
`WaitOnAddress`, and the explicit `InitOnce` form was a no-op
thunk. This slice put a real futex underneath all of it: the
kernel gained `SYS_WAIT_ON_ADDRESS` / `SYS_WAKE_BY_ADDRESS`
(`kernel/subsystems/win32/waitaddr_syscall.cpp`) — address-hashed
wait queues where a bucket collision is at worst a spurious
wakeup, never a lost one (the wake side wakes the whole bucket and
each waiter re-checks its own word). Userland `kernel32` got real
`WaitOnAddress` / `WakeByAddress*`, the condition-variable family
(sequence-counter algorithm: the sleeper samples the sequence
under the lock before releasing, so a wake in the gap returns
immediately), and a real `InitOnceBeginInitialize` /
`InitOnceComplete` state machine.

The interesting blocker was binding. mingw's `-lsynchronization`
(and Chrome) import these not from `kernel32.dll` but from the
API-set contract `api-ms-win-core-synch-l1-2-0.dll`, which the
loader had no way to resolve — there is no such DLL. The fix is
the api-set host resolver in `pe_loader.cpp`: an `api-ms-win-*` /
`ext-ms-win-*` import is a *name contract*, so the function is
resolved by name against whichever preloaded base DLL (kernel32 /
kernelbase / ntdll / …) actually exports it. That single change
unblocks the whole modern synch contract surface for Chrome, not
just these functions — the boot log now shows
`[pe-resolve] via-apiset api-ms-win-core-synch-l1-2-0.dll!WaitOnAddress`.

Two build-robustness lessons landed alongside: clang's `-O1`/`-O2`
optimizer + `-fasync-exceptions` wedges *nondeterministically* on
`seh_try_pe.c` (one clang PID spinning 99% CPU for minutes in SEH
codegen — sometimes a fresh process is unlucky, sometimes not), so
that build dropped to `-O0` (deterministic, fast, same SEH output)
with a timeout+retry guard. Verified by `userland/apps/sync_smoke`
(`smoke=pe-hello`): a cross-thread `CONDITION_VARIABLE` +
`CRITICAL_SECTION` producer/consumer, a `WaitOnAddress` /
`WakeByAddressSingle` handshake, and the two-call `InitOnce` all
PASS, with zero SEH or browser regression.

## Phase 6.19 — Chrome tactility (Pass A): blend math, soft shadows, per-theme intensity (2026-05-24)

Pass A of the four-pass UX initiative. Until this slice, every window
border, shadow, hover lift, and focus glow was a flat opaque rect or
a fixed-width integer fill. Pass A made the compositor *physically
aware*: a window casts a soft gaussian-falloff shadow, a focused
window glows, a hovered chrome element lifts.

What landed (23 of 28 plan tasks, merged via PR #338):

- **`BlendRgba` / `BlendFill` math.** Porter-Duff `src-over` with
  alpha, skip-if-zero-alpha fast path, 8 × vectorisable iterations per
  fill call. Used by every chrome paint path below.
- **Atlas-based 9-slice soft shadow.** A 32 × 32 grey-level atlas
  baked at startup (one quadrant, 4 corner tiles + 4 edge tiles at
  `ATLAS_CORNER = 8 px`). `ShadowPaint9Slice` expands it to any window
  size in nine-slice fashion, compositing the shadow colour below the
  window surface without copying the framebuffer.
- **Seven new `Theme` fields:** `chrome_shadow_color`,
  `chrome_shadow_opacity`, `chrome_hover_lift_alpha`,
  `chrome_press_deepen_alpha`, `chrome_focus_glow_color`,
  `chrome_focus_glow_opacity`, `tactility_enabled`. Per-theme intensity
  matrix (HighContrast opts out entirely; Classic uses subdued values).
- **Runtime override:** `tactility=on|off|auto` on the kernel cmdline
  (mirrors the per-theme matrix for accessibility overrides).
- **Chrome paint integration** on windows, modals, snap previews,
  taskbar tabs + strip, menu panels, and the
  `WindowPaintFocusGlow` helper.
- **HighContrast invariant verified:** `tools/test/hc-invariant-check.sh`
  confirms the auto-vs-override pixel diff (324 px) is below the
  inter-boot noise floor (333 px) — tactility motion leaves
  HighContrast bit-for-bit identical to pre-spec.
- **Test infrastructure:** `tools/test/tactility-screenshot-matrix.sh`,
  `tools/test/hc-invariant-check.sh`, `tools/test/boot-determinism-sweep.sh`.
  Analyzer extended with a TACTILITY section (`blend=N shadow=N …`).

See [`Compositor`](../subsystems/Compositor.md#chrome-tactility-pass-a)
for the subsystem reference and
[`Roadmap`](../reference/Roadmap.md#chrome-tactility-pass-a--residual-polish--pass-a-verification)
for the deferred residuals.

## Phase 6.20 — First-impression moments (Pass B): splash, wallpaper motion, login GUI (2026-05-24)

Pass B of the four-pass UX initiative. Until this slice, the boot
sequence was invisible: the framebuffer showed a flat fill before
login, and the login screen was a bare credential form with no visual
relationship to the desktop. Pass B makes the four moments before any
app opens — boot, login, lock, desktop — feel like one continuous,
characterful surface.

What landed (all 25 plan tasks):

- **Boot splash** (`kernel/drivers/video/splash.{h,cpp}`). Full-screen
  wallpaper pattern paints immediately after `FramebufferInit()`. A
  phase ticker line at bottom-left snaps on each `SplashAdvancePhase()`
  call. Arcs rotate ±5° over 60 s; the pulse glow breathes on an 8 s
  sine; topo curves drift 1 px/s. `SplashDismiss()` clears the ticker
  rect and exits cleanly into the login path.
- **Animated wallpaper** (`kernel/drivers/video/wallpaper.{h,cpp}` +
  `WallpaperTick`). Three independent motion paths — arc rotation,
  pulse glow (alpha), topo drift — each computed from a shared
  `g_motion_ticks` counter advanced by the compositor tick scheduler at
  ≤ 15 FPS. Surgical dirty-rect declarations so Pass A's frame-elision
  continues to elide static chrome regions.
- **Login GUI redesign** (`kernel/drivers/video/login.{h,cpp}`).
  The same wallpaper backdrop (unchanged from splash) is the floor.
  A 84 px display-weight clock top-centre uses HPET. An atlas-shadow
  corner card bottom-right holds avatar (48 px arc placeholder),
  username + role label, a Pass A focus-glow password field, and a
  sign-in button. `LoginRefreshClock` + `WallpaperTick` fire on every
  minute boundary.
- **Lock screen** — the login screen is the lock screen with
  session-aware state; no new code path required.
- **Per-theme motion intensity** (`Theme::motion_intensity`). Five
  values: `Full` (Duet, Amber, Slate10), `Subdued` (Classic),
  `None` (HighContrast). The `motion=on|off|auto` cmdline override
  pairs with the per-theme matrix (same pattern as `tactility=`).
- **Self-tests:** `SplashSelfTest`, `WallpaperMotionSelfTest`,
  `LoginGuiSelfTest`, and the umbrella `PassBSelfTest`. Boot-log
  analyzer extended with a PASS B section (`splash=N wallpaper-motion=N
  login-gui=N umbrella=N`).
- **Test infrastructure:** `tools/test/pass-b-soak.sh`,
  `tools/test/tactility-screenshot-matrix.sh --splash --login --lock
  --wallpaper` (extended Task 22).

Verified on QEMU (2026-05-24): all PASS B sentinels fire, analyzer
reports clean, soak shows zero errors / zero real lockups / zero missed
ticks, no Pass A regressions.

See [`Compositor`](../subsystems/Compositor.md#first-impression-moments-pass-b)
for the subsystem reference and
[`Roadmap`](../reference/Roadmap.md#chrome-tactility-pass-b--residual-polish--pass-b-verification)
for the deferred residuals (VBox visual verification + screenshot
matrix, same pattern as the Pass A residuals).

## Phase 6.21 — Autonomic neural policy: a shielded online learner drives kernel policy (2026-06-11)

The autonomic engine's hand-written *decide* step gained a learned brain.
A fixed-point MLP (no FPU — Q16 activations, Q12 `int16` weights) sits behind
the `PolicyDecide` seam and, in **Live** mode, **drives the actuators while
adapting online** from the system's own delayed feedback: a three-factor
reward-modulated Hebbian update credit-assigns each Improved/Worsened outcome
to the synapses of the action that fired. Every learning knob doubles as a
**stability shield** — bounded step, weight clamp, decay toward the imitation
prior, ε-greedy exploration, and a per-action circuit breaker — all behind a
single **removable** safety envelope with a **master-off** for measuring the
raw policy. The action surface gained a one-shot scheduler **rebalance**
actuator, and the learner surfaces the rules it has **learned to avoid** as
reviewable `fix_journal` proposals (DD#016: data, never a code mutation; a
master-off **firehose** captures experiments-in-progress). Shell:
`autonomic mode|shields|weights|proposals`.

Closed the 4-slice arc (design spec
`2026-06-10-autonomic-neural-policy-design.md` (not retained in tree; the design is summarised in [Autonomic Policy](../kernel/Autonomic-Policy.md));
subsystem page [`Autonomic-Policy`](../kernel/Autonomic-Policy.md)). Verified
on QEMU under `autonomic=live`: all boot self-tests PASS
(`[neural-policy]`, `[policy-shield]`, `[autonomic]`, `autonomic-feedback`,
`[sched-activebalance-selftest]`), boot-log-analyze clean (242 self-tests,
zero non-deliberate failures); host tests pin the learning dynamics
(reward moves weights, clamp/decay hold, breaker trips, exploration bounded,
proposal scan) under ASan+UBSan.

## Phase 6.22 — Roadmap-clear batch: IOCP unification, TCP SACK+ECN, NLS residuals, USB-net fuzz, A/B slots, PE-compat verdicts (2026-06-12)

Six parallel slices that each closed a standing roadmap section in one
day. (1) **IOCP** — the legacy `iocp_job` table is gone; all four
`SysIocp*` syscalls ride the KObject `IocpPort`, and `SYS_IOCP_POST`
(213) backs `PostQueuedCompletionStatus`. (2) **TCP** — RFC 6675
sender-side SACK (FreeBSD-style scoreboard, `kernel/net/tcp_sack.*`)
plus the RFC 3168 ECN data plane (ECT(0)/CE/ECE/CWR); classic ECN is
now complete end-to-end. (3) **Win32 NLS residuals** — CURRENCYFMT
honored, `GetCurrencyFormatW` exists, `LCMapStringW` SORTKEY,
`shlwapi!wnsprintf`/`StrToIntEx`; hosted NLS test grew 37→101
assertions. (4) **USB-net fuzz** — CDC-ECM + RNDIS harnesses; found and
fixed a real u32-wrap heap-OOB write in the RNDIS rx deframer.
(5) **A/B kernel slots** — installer stages the embedded kernel into
the inactive slot with read-back validation and regenerates a
dual-menuentry grub.cfg from slot state. (6) **PE-compat battery** —
all ~135 smoke PEs standardized on `[<label>] PASS|FAIL` verdict lines;
a kernel aggregator taps `SYS_WRITE(fd=1)` and emits
`[pe-compat-smoke] passed=N failed=M skipped=K`, which
`boot-log-analyze.sh` now gates on. Verified: clean WSL build, ctest
green, fuzzers multi-million execs clean, bringup + ring3 profile boots
PASS with the aggregator observed live.

## Phase 6.23 — Capability authority becomes race-safe and non-launderable (2026-07-26)

Capability state moved from an unlocked spawn-only bitset to a
Process-owned authority boundary: durable caps, generation-tagged
temporary broker leases, and a monotonic grant ceiling are serialized
under `Process::cap_lock`. Effective snapshots lazily expire overdue
leases, and clockless systems refuse elevation rather than creating an
unenforceable deadline. Win32 token disable/remove now translate into
reversible live-bit clearing or permanent ceiling reduction, with
IncreaseBasePriority mapped to the dedicated scheduler-priority cap.
All native/Linux/Win32 spawn paths require the exact read+spawn pair;
leases may authorize spawn but are never inherited as durable child
authority. A hosted static gate prevents direct capability-storage
access and spawn-mask drift.

## Phase 6.24 — First fail-closed Win32 thunk-retirement wave (2026-07-26)

Four x64 kernel32 imports now bind exclusively to real user-mode DLL
exports: `CreateThread`, `ExitThread`, `FreeLibraryAndExitThread`, and
`GetExitCodeThread`. Their legacy lookup rows are gone. A shared
manifest drives compile-time row exclusion, post-link AMD64 PE32+ EAT
verification, spawn-time preload verification, loader fail-closed
behavior, and a fix-journal guard that cannot resurrect the rows.

The wave also corrected `FreeLibraryAndExitThread`: its old
`ExitThread` alias interpreted RCX (the module handle) as the exit code,
but the real two-argument export passes RDX correctly. The
`syscall_stress` PE uses distinct handle and code values and verifies
the recorded child exit code. The focused `smoke=pe-threads` QEMU
profile runs four thread-focused PEs and gates all four `via-dll`
bindings in CI. `GetExitCodeThread` now returns FALSE for
an invalid handle or null output pointer instead of manufacturing
STILL_ACTIVE success.

This retires public API fallbacks, not the entire mapping. The live
`ThreadExitTramp` still handles natural returns from Win32 thread
procedures, and diagnostic unresolved-import gateways remain. PE32 is
also unchanged: it uses the i386 companion DLL and its own clean-exit
unresolved gateway.

## Phase 6.25 — Identity/error Win32 thunk-retirement wave (2026-07-26)

The fail-closed x64 manifest grew from four to ten kernel32 imports.
`GetCurrentProcess`, `GetCurrentThread`, `GetCurrentProcessId`,
`GetCurrentThreadId`, `GetLastError`, and `SetLastError` now bind only
to verified real-DLL exports; their legacy kernel32 rows and the
corresponding kernelbase aliases are gone. Direct kernelbase imports
and API-set aliases converge on the verified kernel32 provider.

The `hello_winapi` PE asserts the process/thread pseudo-handles, nonzero
IDs, and the last-error round trip. The `smoke=pe-winapi`
QEMU and Bochs gates require all six wave-2 imports to log `via-dll`.
A dedicated mixed-provider PE splits those imports across kernel32,
kernelbase, and process-thread/error-handling API-set descriptors so
the alias convergence path is exercised at boot rather than only by
hosted policy tests. Its worker also proves a shared process ID,
distinct thread IDs, and thread-local LastError isolation.
PE32 remains unchanged on its separate i386 DLL and unresolved-import
path.

## Phase 6.26 — Atomic Win32 thunk-retirement wave (2026-07-26)

The fail-closed x64 manifest grew from ten to fourteen imports.
`InterlockedExchangeAdd`, `InterlockedAnd`, `InterlockedOr`, and
`InterlockedXor` now bind only to the verified user-mode kernel32
implementations. Their public kernel32 thunk rows are gone, while the
fixed byte spans remain until the separate compaction audit. The
`vcruntime140!_InterlockedExchangeAdd` intrinsic still uses its shared
legacy bytecode and was intentionally preserved. The documented
kernel32 thunk-table surface drops from 403 to 399 rows.

The mixed-provider PE now imports `InterlockedExchangeAdd` through
kernelbase and the bitwise operations through
`api-ms-win-core-interlocked-l1-1-0.dll`. It checks every returned old
value and final value, then joins two workers that perform 131,072
contended additions and requires the exact final total. QEMU and Bochs
gate the provider-convergence logs as well as both semantic PASS lines.
The 64-bit atomic variants, underscored vcruntime intrinsics, and PE32
path remain unchanged.

## Phase 6.27 — Timing Win32 thunk-retirement wave (2026-07-26)

The fail-closed x64 manifest grew from fourteen to eighteen imports.
`QueryPerformanceCounter`, `QueryPerformanceFrequency`, `GetTickCount`,
and `GetTickCount64` now bind only to verified user-mode kernel32
implementations. The documented kernel32 thunk-table surface drops
from 399 to 395 rows. Retirement also corrects the legacy QPF metadata:
its instruction boundary is `0x2C2`, not the prior interior offset
`0x2C0`, which decoded as `add ebx,eax` before falling through and
silently violated Win64's callee-saved-register contract.

The mixed-provider PE imports `GetTickCount` through kernelbase,
`GetTickCount64` through the sysinfo API-set, and QPC/QPF through the
profile API-set. It requires the exact 1 GHz frequency, monotonic QPC,
tick progression across a bounded sleep, and consistent 32/64-bit
tick readings. An RBX guard and exact `BOOL == TRUE` check prove both
legacy QPF/QPC ABI defects are absent. QEMU and Bochs gate the semantic
and provider-routing sentinels. No bytecode moved: both QPC/QPF
generations remain fixed, and `kOffGetTickCount` remains live for
`winmm!timeGetTime`. The
distinct ntdll performance-counter gateway and PE32 timing path are
unchanged.

## Phase 6.28 — Core interlocked Win32 thunk-retirement wave (2026-07-26)

The fail-closed x64 manifest grew from eighteen to twenty-two imports.
`InterlockedIncrement`, `InterlockedDecrement`, `InterlockedExchange`,
and `InterlockedCompareExchange` now bind through verified real
kernel32 code. Eight legacy rows are gone—four kernel32 and four
kernelbase—dropping their documented surfaces from 395 to 391 and 40
to 36 rows.

The mixed-provider PE splits increment/decrement through the
interlocked API set and exchange/compare-exchange through real
kernelbase forwarders. It gates new-value and old-value returns, CAS
hit and miss behavior, immediate carry/borrow boundary canaries, an
exact 131,072 contended-increment total, and a single two-worker CAS
winner. An independent start event and separate observed-result slots
make the winner verdict independent of any other interlocked primitive.
Direct kernel32, kernelbase-forwarder, and fail-closed API-set routing
are all required by QEMU and Bochs.

The four fixed byte spans remain live for
`vcruntime140!_Interlocked*` compiler-intrinsic imports; every 64-bit
variant and PE32 path is unchanged. The older `interlock_smoke`
compatibility test also now reports a terminal failure and nonzero
exit code if any subcheck fails instead of printing unconditional
PASS.

## Phase 6.29 — TLS Win32 thunk-retirement and SMP hardening (2026-07-26)

The fail-closed x64 manifest grew from twenty-two to twenty-six imports.
`TlsAlloc`, `TlsFree`, `TlsGetValue`, and `TlsSetValue` now bind through
verified real kernel32 code. Eight legacy rows are gone—four kernel32
and four kernelbase—dropping their documented surfaces from 391 to 387
and 36 to 32 rows.

The mixed-provider PE allocates/frees through the processthreads API
set and gets/sets through real kernelbase forwarders. It gates
initial-null behavior with LastError clearing, exact 64-bit round
trips, cross-thread isolation, out-of-range rejection, valid free, and
double-free failure. A held-slot two-worker test proves concurrent
allocations remain distinct, and a free/reallocate worker proves stale
per-thread values cannot cross slot generations.

The kernel TLS allocator now uses a per-process spinlock rather than
CPU-local interrupt masking, and every slot lifetime has a generation
stamped onto per-task values. The four fixed byte spans remain live for
the `Fls*` aliases and are pinned by exact compile-time table checks.
PE32 remains on its independent DLL path. `tls_smoke` also now exits
nonzero if any semantic subcheck fails.

## Phase 6.30 — a PE32 window on the screen (2026-07-28)

The 32-bit ladder's standing milestone had been "a 32-bit game exe runs
on DuetOS": the image cleared CRT startup and reached its own code. What
it then did was settle into a quiet loop and never fault. The cause was
not a wait the guest was stuck in — it was `user32_32` and `gdi32_32`
lying. Every export in both files returned a constant, and between them
they issued **zero syscalls**. `RegisterClassA` threw away the
`lpfnWndProc` it was handed and returned a fake atom, `CreateWindowExA`
returned NULL, `GetMessageA` returned 0 forever. An application that got
that far created no window, received no message, and spun quietly.

That is worse than a missing import. A missing import lands on the
unresolved-import sentinel and leaves a `[win32-32miss]` line naming the
RVA; a present-but-lying export leaves silence.

Both DLLs are real surfaces now, driving the same ~40 `SYS_WIN_*` /
`SYS_GDI_*` handlers the 64-bit siblings have used since the windowing
v1 slice — no kernel work was needed, only the port. Three things were
i386-specific and each would have corrupted memory silently: `MSG` is 28
bytes here against the kernel's 32-byte wire struct (a pass-through
scribbles past the caller's struct); `WNDCLASSEX` shifts every field by
4 relative to `WNDCLASS` on i386, where on x86_64 the two shapes happen
to coincide; and `FillRect` is a USER32 export in Windows, not GDI32, so
homing it only in `gdi32_32` sent a real importer to the NO-OP
catch-all.

The proof is a live boot, not a compile. `userland/apps/pe32_window/`
registers a class, creates a window, and runs post → peek → dispatch →
WndProc → paint → quit against the compositor, asserting 22 conditions
along the way — including a canary immediately after its `MSG` that the
32-byte wire write would clobber. It runs on every ring3 boot as the
`ring3-pe32-window` battery row, and the boot log now carries
`[win] create handle=... title="DuetOS PE32"` from a 32-bit PE.

## Phase 6.31 - off-the-shelf Windows executables run (2026-07-28)

The first binaries DuetOS runs that nobody wrote for DuetOS. A stock
`hello.c` compiled with MSVC (`cl /MT`) reaches `main()`, prints through
the CRT's own stdio, and exits 0; `C:\Windows\System32\clip.exe`
starts, runs and returns an exit code instead of faulting.

The 2026-07-28 session note (corpus table, the nine bugs the lanes found) is
archived at [docs/handoff-host-app-compat-2026-07-28.md](../../docs/handoff-host-app-compat-2026-07-28.md).

What stood in the way was not import coverage. A 12-line program with
**100%** of its imports resolved failed exactly like a 2.4 MB
`vulkaninfo.exe`: `VirtualProtect` returned FALSE for any address that
was not part of a `VirtualAlloc` region, and the loaded image is not.
MSVC's UCRT brackets each write to its cached Win32 thunk table with
`VirtualProtect(PAGE_READWRITE)` / `(PAGE_READONLY)` and checks both, so
the failure walked all the way up - `try_get_function_slow` ->
`__acrt_initialize_winapi_thunks` -> `__acrt_initialize` ->
`__scrt_initialize_crt` - and the CRT aborted before `main()`. One
missing fallback path was stopping every MSVC-linked binary on the
system.

Finding it needed two diagnostics first. A ring-3 `int 0x29` was being
reported as `STATUS_ACCESS_VIOLATION` at a RIP inside the CRT, which
looks like a loader bug; decoding it as `__fastfail` turned that into
`FATAL_APP_EXIT` and pointed at CRT init rather than at the loader. And
the `/GS` security cookie had never been seeded for any ASLR'd image -
`SeedSecurityCookie` bounds-checked a link-time VA read from the raw
file against the already-relocated `image_base`, so the check failed for
every non-zero ASLR delta and the seed was silently skipped.

The measurement rig landed with the fix, because "which app should we
try next" was guesswork before it.
`tools/test/pe-compat-survey.py` parses any host binary's import
directory and diffs it against DuetOS's live export surface - the
userland DLL `.def`s and `dllexport`s **and** the kernel thunk table,
which is where `GetProcAddress` and `RaiseException` actually live and
omitting which under-reported 64-bit coverage badly.
`tools/test/pe-corpus-run.sh` then boots a whole corpus and grades each
one onto a rung (LOADFAIL / NOSPAWN / FASTFAIL / FAULT / EXIT-rc /
CLEAN), so a slice's effect is measured against a fixed corpus instead
of one hand-run boot.

The survey's other finding is the next rung: the Unity launchers on this
machine (`BattleBit.exe`, `Black Ice.exe`, `Cult Of The Lamb.exe`) sit
at 98.5% coverage with exactly one unresolved import each -
`UnityPlayer.dll!UnityMain`. Loading a DLL that ships beside the .exe,
rather than one embedded in the kernel image, is what stands between
DuetOS and a real game.

## Phase 6.32 - a PE reads its own resources (2026-07-28)

`LoadStringW` was the single highest-demand missing i386 import: 282 of
the 3121 32-bit PEs in `C:\Windows\SysWOW64` want it, 82 of them
`.exe`s. It was missing because faking it is worse than lacking it - and
on the x86_64 side we had in fact faked it. `user32!LoadStringW` returned
a fixed `"DuetOS"` placeholder for **every** id, so an app's window
caption, its menu labels and its error messages all came back as the same
six characters. `FindResource`, `LoadResource`, `LockResource` and
`SizeofResource` were worse still: they resolved to the kernel thunk
page's pinned-zero rows and returned NULL to everything.

The fix needed no kernel change, and that is the interesting part. The PE
loader already maps the entire image into the guest's own address space
before ring-3 entry - `MapHeaders` puts `SizeOfHeaders` at `ImageBase`,
`MapSection` maps every section including `.rsrc`. So the resource tree
is reachable from a userland DLL with pointer arithmetic on pages the
guest already owns. A `SYS_RESOURCE_*` family would have added kernel
attack surface to read memory the guest can read anyway, and would have
put an attacker-controlled tree walk inside the kernel.

Because every byte of that tree comes from a guest binary, the walker is
written to fail closed: one bounds gate that all reads pass through, a
mapped-extent test computed exactly the way `MapSection` computes it, and
three flat loops instead of recursion so a self-referential subdirectory
pointer cannot cycle. Two negative controls - delete a gate, watch the
malformed-input tests turn red - confirmed the tests were not vacuous.

The live proof is a PE32 fixture whose `.rsrc` is laid out by `windres`
rather than by DuetOS, because a test that checks a parser against bytes
the test itself wrote cannot catch a wrong assumption about what a real
toolchain emits. It reads string ids 15 and 16 - which live in
*different* `RT_STRING` bundles - so an off-by-one in either half of the
`(id / 16) + 1` bundling formula returns the wrong string rather than
nothing.

Two things were deliberately not built. Icons, cursors and bitmaps are
parseable but the compositor has no icon concept and no off-screen
surface to put a decoded DIB in. Accelerators are parseable but
`WM_KEYDOWN` delivers a DuetOS `KeyCode` as `wParam`, not a Win32
virtual-key code, so every `FVIRTKEY` entry in an `RT_ACCELERATOR` table
would mis-compare - a defect in the `WM_KEYDOWN` contract that this slice
surfaced and that stands on its own. Both are recorded with their
specific prerequisite rather than shipped as decoders with nothing to
decode into.
### 2026-07-29 — an app can ship its own DLLs

That rung is climbed. `kernel/loader/sxs_dll.cpp` resolves an import
miss against the directory the `.exe` was read from: it reads the DLL
off the volume, passes it through the same security guard a disk-sourced
`.exe` gets, maps it, and binds the import — recursively, so a
side-by-side DLL's own side-by-side dependencies resolve too.

The measurement that motivated it now reads differently. With the real
26 MiB `UnityPlayer.dll` staged beside it, `BattleBit.exe` resolves all
67 imports:

```
[sxs] loaded name="/UNITYPLA.DLL" base=0x180006000 size=0x19e0000
[pe-resolve] via-dll UnityPlayer.dll!UnityMain -> 0x18055af10
[ring3] pe spawn name="BATTLEB.EXE" pid=0x8 entry=0x143001260
```

It does not run a game — `UnityPlayer.dll` itself measures 68.6%
coverage with 163 unresolved imports and three DLLs that do not exist
here (`hid`, `imm32`, `opengl32`). But the launcher gets past its
entry point and into MSVC CRT startup, and the thing that stops it is
no longer an import at all: it overruns the fixed 64 KiB ring-3 stack
and is killed on a `#PF` 0x930 bytes below `stack_va`. The blocker moved
from the loader to the process model, which is progress of a different
kind. (Closed the next day — see below.)

### 2026-07-29 — the stack stops being the ceiling

The blocker the side-by-side slice handed over is closed. The ring-3
main-thread stack is no longer a fixed 64 KiB: `PeLoad` reads the
image's own `SizeOfStackReserve` / `SizeOfStackCommit`, clamps both,
reserves the address space, and commits only the top two pages. The
ring-3 `#PF` handler commits one more page each time the thread walks
into the page below the committed edge — decided BEFORE the
task-isolation policy and before Win32 SEH delivery, because a growable
fault is not an error.

Per-spawn cost went DOWN while the ceiling went up 16x: 64 KiB
committed unconditionally became 8 KiB committed with 1 MiB reserved.
Across the 138-row PE-compat battery that is ~7.7 MiB of frames that no
longer get allocated at spawn.

The safety net it replaced is still there and is still fatal. A fault in
the guard region below the reservation is never grown into; the kernel
names it (`*** RING-3 STACK OVERFLOW ***`), fires a probe, and delivers
`STATUS_STACK_OVERFLOW` — committing the guard region once, as Windows
does, so the thread's `__except` has somewhere to run. Both halves are
live battery rows: `ring3-stackgrow-smoke` walks 512 KiB and passes;
`ring3-stackguard-smoke` recurses until it dies, by design.

`BattleBit.exe` gets measurably further — through `FlsAlloc`,
`InitializeCriticalSectionEx` and `LCMapStringEx` in the CRT — and then
exits with status 0. The blocker moved again, and it moved somewhere
quieter: the process now exits cleanly instead of crashing. (Where it
moved *to* was misread at the time — see the correction below.)

### 2026-07-29 — a miss you cannot name is worth less than no miss

The previous entry recorded `BattleBit.exe` as stopping on
`api-ms-win-appmodel-runtime-l1-1-2`, an API-set contract we do not
ship. That was wrong, and the reason it was wrong is instructive.

The other half of the same symptom was a line the loader could not
explain: `[win32-miss] slot=0x1436b192b called fn="<unmapped>"`. That
address is outside the image and not even 8-byte aligned, so it was
never a real IAT slot. The miss-logger trampoline decoded its caller's
call site in hand-assembled bytes, recognised exactly one instruction
shape, and validated it with a single byte compare — one byte of
entropy on a diagnostic whose entire job is to be trustworthy. It was
reporting a confident guess.

The decode now lives in the kernel, where it can read the call site
through the checked user-copy path, recognise both shapes MSVC emits
for an IAT-bound call (`FF 15 disp32`, and `E8 rel32` into a
`[48] FF 25` jump thunk — in both the 6- and 7-byte thunk widths, the
wide one being what real MSVC output uses), validate every step
including pointer alignment, and say *why* a decode failed instead of
inventing an address. The same boot now reads:

```
[win32-miss] fn="UnityMain" slot=0x140edb210 called-from=0x140ed11f2 in-module=0x140ed0000
```

which is verifiable against `objdump`: BattleBit's one import thunk
sits at `.text+0` as `48 ff 25 09 a2 00 00`, targeting `0x14000b210`.

With the miss named, the real chain fell out immediately. The image
guard flags `UnityPlayer.dll` for importing injection-family APIs,
prompts for allow/deny, and default-denies when an unattended boot does
not answer. `UnityMain` therefore binds to the catch-all no-op,
`main` calls it, gets 0, and returns 0. The api-set probe happens
*after* that decision — it is the UCRT's exit path asking whether it is
a packaged app — and answering NULL is the correct Windows behaviour,
not a shortfall.

The blocker was never the loader. It was a security prompt with nobody
to answer it, hidden behind a diagnostic that guessed.

### 2026-07-29 — the desktop stops being a Windows tribute act

The Aurora shell had been "nearly there" for several sessions, and the
reason it kept being nearly there is that `tools/qemu/screenshot.sh`
silently ignored `DUETOS_EXTRA_CMDLINE`. Every screenshot taken to prove
the redesign was a capture of **Classic**. Once the tool was fixed, the
first honest side-by-side against the design bundle produced a delta
list that no longer matched anyone's assumptions — the parts everybody
had been re-checking (gradient, ring motif, hex texture, icon tiles, the
floating island) were already right, and the parts nobody had looked at
were wrong.

Four of them, now closed:

- The desktop was showing nine Windows-shaped icons in a tall column —
  Computer, Trash, Browser, Help, Terminal, Calculator, Notepad,
  Settings, Device Mgr — where the design puts four DuetOS-native
  launchers in a 2×2 block: **Task Manager, Kernel Log, Inspect,
  Files**. Two of the nine ("Computer" and "Trash") opened the same
  window, and all nine were already in the Start menu. The desktop now
  says what this system is for rather than what another system's
  desktop looks like.
- The taskbar island had a logo, a stats readout, a tray and a clock,
  and nothing in between. It now carries the **search pill** and the
  **pinned app row** the design puts there, with the indicator pill
  under each button doing the work: focused, running, or — for a pinned
  launcher that isn't open — deliberately nothing.
- A **clock/date gadget** now floats at the right edge. Its dial has no
  second hand, because the compositor cannot honestly claim to update
  one.
- The wallpaper read as an overall teal-green field. The cause was
  taking the design's blob percentages literally when they are measured
  against a layer that is `inset:-10%` and stops at `transparent 70%` —
  so every blob was too big and sat too far from its edge, and an
  earlier attempt to compensate by running the peak alphas hot had made
  the wash broader still. Corrected geometry, literal alphas.

The lesson worth keeping is the first paragraph's, not the last four
bullets': for three sessions the tooling was answering a different
question than the one being asked, and every conclusion drawn on top of
it was confidently wrong.

### 2026-07-29 — the first physical-state register DuetOS is allowed to write

Every prior sensor slice ended the same way: read the MSR, decode it,
report it, and refuse to write anything back. `wiki/security/Hardware-Safety.md`
made that a rule rather than a habit — row 89 said cpufreq "never writes
`IA32_PERF_CTL`/HWP/voltage" — and a previous power lane correctly
declined to implement P-state control because of it.

The project owner approved P-state *selection* on 2026-07-29, so DuetOS
now drives CPU frequency: Intel HWP (`IA32_HWP_REQUEST`) where firmware
already enabled it, legacy `IA32_PERF_CTL` otherwise, and AMD
`MSR_PSTATE_CTL` index select. Row 89 was amended in the same commit,
because a safety rule that contradicts the tree is worse than either
alone — the next session cannot tell which one is authoritative.

What did **not** loosen is the more interesting half. Voltage is still
untouchable, and the AMD path is index selection specifically so that no
`(ratio, voltage)` pair is ever synthesised: `MSR_PSTATE_DEF` carries
`CpuVid`, so composing one means choosing a voltage, which is the
Plundervolt surface. RAPL limits, PROCHOT and thermal-throttle bits are
where they were. And there is **no syscall** — a guest PE or ELF cannot
request a frequency change at all, because a workload that can modulate
the clock has both a cross-isolation signalling channel and a
Hertzbleed-class timing amplifier. The containment there is the absence
of a path, not a check on one.

Three gates guard the write: a `cpufreq=tune` boot cmdline (off by
default), `kCapPowerTune` on the caller, and membership of a window read
from the part's own registers on the same call. Out-of-window requests
are *refused, not clamped* — a silent clamp applies a number nobody
chose to real silicon with no error to notice.

The honest footnote: this is silicon-unverified. QEMU answers none of
the frequency MSRs under TCG or KVM, so no boot has ever executed the
`wrmsr`, and QEMU models no real P-states, so even a write that returned
without faulting would prove nothing about delivered frequency. The
gating, the admission math and the read path are proven on the host and
at boot; the write waits for real hardware, where `cpufreq set`'s
APERF/MPERF sample is the thing that will actually settle it.

### Win32 assembly manifests (2026-07-30)

The last Tier 1 backlog item: parsing the XML assembly manifests that
Win32 PEs embed as RT_MANIFEST resources. The spawn path now extracts
the manifest from the raw PE's resource directory and parses it for
requested execution level (asInvoker/highestAvailable/requireAdministrator),
DPI awareness, long-path awareness, and SxS dependency names. The result
is stored on `Process::manifest` and consulted by Win32 thunks.
`kernel/loader/manifest.h` defines `ManifestInfo`; `manifest.cpp`
implements both the PE resource extraction and the XML scan.

### 2026-09-20 — removable bare-metal control path reaches the network boundary

DuetOS gained an exact-identity RTL8125 v0 driver for the current Node target,
retry-safe PCI/DMA teardown, a regular-file-only removable-media builder, and
stack-owned static IPv4 boot configuration. A direct `/30` link can now be
described as audited boot policy (`net.static`, `net.static-iface`, optional
gateway/DNS) rather than hard-coded in the NIC driver. DHCP, static, and
driver-supplied state stay distinguishable through the kernel UI and fixed
network-info ABI, and DRSH can use the configured interface once an operator
explicitly enables its external listener.

The remaining physical gate is firmware trust: the generated GRUB EFI binary
is unsigned, while the Node has Secure Boot enabled. No internal disk was
partitioned and no reboot is safe until an operator deliberately permits the
unsigned test loader or a reviewed signing chain lands.

### 2026-12-03 — Win32 heap coalescing, 24-thread scaling, and PE32 `CreateThread`

Win32 memory and threading scaled past their early v0 limits in a paired slice.
On the heap side, `kernel/subsystems/win32/heap.{h,cpp}` raised the default
heap cap from 64 MiB to 80 MiB (`kWin32MaxDefaultHeapPages = 20480`), enforced
strictly ascending non-overlapping free-list invariants, added bidirectional
coalescing of unquarantined blocks in `HeapFreeLocked` and
`TryGrowDefaultHeapLocked`, and added zero-copy in-place growth in
`HeapReallocLocked`. On the threading side, `Process::kWin32ThreadCap` rose from
8 to 24, `SYS_THREAD_CREATE` gained its 3rd argument (`dwStackSize` in `rdx`)
across the kernel, IDL, and all x64/i386 DLL callers, and WoW64 PE32
`CreateThread` went live with a per-thread `CS=0x3B` exit trampoline,
`TEB32` (`fs:[0]`), 32-bit TLS slots, and `kernel32_32` `GetExitCodeThread` /
`ExitThread` exports.

### 2026-12-03 — Runtime `LoadLibrary`/`FreeLibrary` lifecycle, multi-ABI shell pipes, nested-IRQ log rate-limit, and zero-baseline syscall contracts

Four Wave 2 slices landed together:
- **Runtime DLL lifecycle (`SYS_DLL_LIFECYCLE = 233`):** `LoadLibrary*`,
  `FreeLibrary`, `GetModuleHandleEx*`, and `DisableThreadLibraryCalls` now run
  lock-free ring-3 TLS callbacks and `DllMain` (`DLL_PROCESS_ATTACH`/`DETACH`)
  under userland recursive `g_loader_cs`, with `PendingAttach`/`Attached`/`Unloading`
  states, nested SxS dependency tracking, `DllMain == FALSE` rollback +
  `DllUnload` unmapping (`AddressSpaceUnmapUserPage`), `PeRollbackRuntimeDllTls`,
  and static-TLS pinning.
- **Multi-ABI shell `|` pipelines:** Both `kernel/shell/` (`kInputMax = 256`,
  `kScriptLineMax = 64`) and `userland/shell/shell.c` now execute 2..8 stage `|`
  pipelines across builtins, Linux ELFs, Native ELFs, and Win32 PEs via
  `SysProcessSpawnEx` (`kProcessSpawnFlagOutProcess`,
  `kProcessSpawnFlagLeastPriv`, `/bin/*` ramfs exposure) and `userland/libc`
  inherited stdio (`SYS_GET_INHERITED_STD`), keeping strict Rule-5 subsystem
  isolation.
- **Nested-IRQ log rate-limit & zero-baseline syscall contracts:** `DrainIrqTailResched`
  (`kernel/arch/x86_64/traps.cpp`) rate-limits nested-IRQ deferral debug logs,
  and `tools/test/check-syscall-arg-contracts.py` retired its `BASELINE` to `{}`
  with 0 findings across all 540 inline-asm sites.

### 2026-12-04 — Wave 3: FS-watch Rule-5 isolation, WoW64 PE32 parity, DuetFS 128 MiB CRC table, and C++ EH rethrow / fiber revert

Four parallel slices landed together, retiring 7 `// STUB:` markers (43 → 36):
- **Kernel FS-watch pub/sub bus & `SetFileInformationByHandle`:** Extracted
  kernel-owned `kernel/fs/fs_watch.{h,cpp}` so `file_route.cpp`, Linux
  `inotify`/`fanotify`, and Win32 `dir_syscall` publish and subscribe through
  one lock-free-callback kernel bus with zero Linux↔Win32 coupling (guarded by
  `tools/test/test-fs-watch-isolation.py` and `tests/host/test_fs_watch.cpp`).
  Wired `SetFileInformationByHandle` (`FileAllocationInfo`/`FileEndOfFileInfo`)
  onto `SYS_FILE_TRUNCATE (232)` (forwarded in `kernelbase.def`) and added
  `FileAttributeTagInfo` to `GetFileInformationByHandleEx`.
- **WoW64 PE32 parity:** Wired `advapi32_32` `RegCreateKey*`/`RegDeleteKey*`
  onto `SYS_REGISTRY (130)`, added real spinlock-guarded PE32 environment APIs
  (`kernel32_32_env.c` / `kernel32_32_envtable.h`), and implemented real
  `__stdcall` 32-bit COM class registration & `InprocServer32` fallback in
  `ole32_32` (`ole32_32_clsreg.h`), verified via `tests/host/test_wow64_parity.cpp`
  and `pe32_smoke`.
- **DuetFS 128 MiB multi-block CRC table:** Replaced the single-block 4 MiB CRC
  table cap with checked `DiskLayout::for_total_blocks` (`1..=32` CRC blocks, up
  to `32,768` blocks = `128 MiB`, bit-identical `<= 4 MiB` v9 compatibility),
  heap-backed dirty-masked `CrcTable`, and hosted Rust tests (`34` DuetFS tests)
  wired into `tools/dev/cargo-host-test.sh`.
- **MSVC x64 C++ EH `throw;` & real Win32 fibers:** Added per-thread
  active-catch tracking (`userland/libs/vcruntime140/cxx_rethrow.h`, FH3 + FH4)
  for nested/cross-function `throw;` and throw-from-catch (8/8 `cxxeh_pe` live
  subtests + `tests/host/test_cxxeh_rethrow.cpp`), plus real
  `ConvertFiberToThread` / `IsThreadAFiber` via `sched::CurrentTaskFiberRevert`
  and `SYS_FIBER_DELETE (~0ULL)` (fixing slot-0 clobbering in
  `CurrentTaskFiberConvert` plus two pre-existing kernel bugs in `sched.cpp`:
  initializing `Task::active_fiber = kFiberNone` across all task creation sites
  and reserving 32-byte Win64 shadow space in `CurrentTaskFiberCreate`).

### 2026-12-04 — Wave 4: DuetFS CoW writes, TCP AccECN (RFC 9768), GDI curves/WidenPath, and DestroyCursor / msvcrt CRT

Four parallel slices landed together, retiring 5 `// STUB:` markers (36 → 31):
- **DuetFS journaled Copy-on-Write:** Replaced in-place file-data and
  snapshot-pinned directory overwrites (`ops.rs`, `ops_dir.rs`, `fs.rs`) with
  a 3-phase journaled CoW pipeline (`<= MAX_INLINE_EXTENTS`, `<= MAX_JOURNAL_OPS`,
  clean rollback on error), fixed `snapshot::create` CRC-entry-0 sync, and grew
  hosted `duetfs` coverage to 45 Rust tests (`cow_tests.rs`).
- **TCP Accurate ECN (RFC 9768):** Added freestanding `kernel/net/tcp_accecn.h`,
  threaded 2-bit IPv4 ECN codepoints from `stack.cpp`, wired the `AE` TCP flag,
  Table 2 handshake with classic RFC 3168 ECN fallback, Kind 172/174 AccECN
  options in `parsers_rust` (50 tests) + `tcp_segment.cpp`, `[net/tcp-selftest]`
  AccECN checks, and `tests/host/test_tcp_accecn.cpp`.
- **GDI curves, `FlattenPath`, and `WidenPath`:** Added pure-integer/fixed-point
  `userland/libs/gdi32/gdi32_path_geom.h` (CORDIC arcs, adaptive de Casteljau
  Bezier flattening, miter/bevel stroke-ribbon widening), wired
  `PolyBezier`/`PolyBezierTo`/`Arc`/`ArcTo` + pen-width tracking in `gdi32.c`
  (retiring `WidenPath` `// STUB:`), `tests/host/test_gdi32_path_geom.cpp`, and
  live `gdi_smoke` probes.
- **Real `DestroyCursor` & `msvcrt.dll` CRT:** Added owner-checked
  `CursorUnregisterCustom` over `SYS_GDI_CREATE_CURSOR_RGBA (224)` destroy mode
  in `user32` + `user32_32` (retiring `user32_32_dlg.c` `// STUB:`), plus real
  recursive `_lock`/`_unlock` and 24-byte MSVC x64 `std::exception`
  vtable/ctors/dtor/`what()` in `msvcrt.dll` (`msvcrt_exc.h`, retiring 3
  `thunks_table.inc` `// STUB:` rows, pinned by `tests/host/test_crt_cursor.cpp`).

### Wave 5 — DuetFS indirect extents, TLS 1.3, Linux `prctl` security controls, and USB HID rumble / FFB (2026-12-04)

- **DuetFS indirect extents:** Carved `Node::indirect_extent_block` (offset 168,
  bit-identical with v3..v9) for 4 KiB CRC-checked `DEXT` indirect extent blocks
  (510 indirect + 8 inline = 518 extents/file) with full CoW/journal/snapshot/`fsck`
  support and automatic reclamation on shrink `<= 8` (`indirect_tests.rs`, 59/59
  `duetfs` Rust tests).
- **TLS 1.3 (RFC 8446) client protocol:** Added `kernel/net/tls13.{h,cpp}`,
  `no_std` Rust parsers in `kernel/net/tls_rust/` (`duetos_tls13_*`, 80/80 tests,
  `fuzz_tls` selectors 5–9), X25519 + HKDF-SHA-256 key schedule, RSA-PSS +
  ECDSA-P256 `CertificateVerify`, RFC 8446 §4.1.3 downgrade protection, and
  automatic TLS 1.3 / TLS 1.2 negotiation in `TlsSocketHandshake`
  (`[net/tls-selftest] PASS (rfc8446 tls13)`, `tests/host/test_tls13.cpp`).
- **Kernel-authoritative Linux `prctl` security controls:** Retired all 5
  `syscall_misc.cpp` `prctl` `// STUB:` markers (`PR_CAPBSET_READ`/`DROP`,
  `PR_SET_SECUREBITS`, `PR_SET_NO_NEW_PRIVS`, `PR_CAP_AMBIENT`) via
  `linux_caps.h`, monotonic `Process::no_new_privs` + `BrokerRequestElevation`
  `CeilingDenied` enforcement, and `ProcessCapsDropMask` ceiling narrowing
  (`tests/host/test_linux_prctl_caps.cpp`).
- **USB HID Interrupt-OUT & Gamepad Rumble / FFB:** Added xHCI Interrupt-OUT +
  EP0 `SET_REPORT` fallback, `hid_gamepad` descriptor-driven/Xbox 360 rumble
  encoder & out-of-lock dispatch sinks, `kCapInput`-gated `SYS_GAMEPAD_RUMBLE`
  (`234`), real `XInputSetState` in `xinput1_4`/`xinput1_3` (retiring 2 STUBs),
  and `dinput8` `IDirectInputEffect` force-feedback (retiring 3 GAPs;
  `tests/host/test_hid_rumble_ffb.cpp`, `xinput_smoke`).

### Wave 6 — DuetFS separate dirents & multi-block dirs, TLS 1.2 ECDHE + compressed EC, MLFQ behavioral aging, and Win32 RegNotify/Caret/DIB 5-6-5 (2026-12-04)

- **DuetFS separate dirent table & multi-block directories:** Added CRC-checked
  `DDIR` named dirent blocks (56 × 72-byte slots per 4 KiB block across inline
  + indirect extents = up to 29,008 entries/dir) decoupling hard-link names
  from `Node::name`, POSIX `rename` / `duetfs_rename`, transparent CoW upgrade
  of legacy `[u32]` dirs, and full `fsck`/snapshot/journal coverage
  (`dirent_tests.rs`, 76/76 `duetfs` Rust tests), closing all remaining DuetFS
  roadmap follow-ups.
- **Compressed EC points & TLS 1.2 ECDHE (X25519):** Added SEC1 `0x02`/`0x03`
  compressed P-256 / P-384 decompression in `kernel/net/ec.cpp` (retiring
  `ec.cpp:415` GAP) and full TLS 1.2 `0xC02B` (ECDHE-ECDSA) + `0xC02F`
  (ECDHE-RSA) over X25519 with Rust `duetos_tls_parse_server_key_exchange`
  (87/87 `tls_rust` tests, `fuzz_tls` selectors 10–11, `test_tls12_ecdhe.cpp`),
  retiring `tls.cpp:615` GAP and unblocking ECDSA-leaf TLS 1.2 servers.
- **Scheduler `T8-01-followon` MLFQ behavioral aging & decay:** Added
  `kernel/sched/mlfq_policy.h` + `sched.cpp` wiring for CPU-bound decay
  (`kBandDemoteTicks = {2, 4, 6, 0}`), yield non-gaming, voluntary-wake
  interactive boost, and bounded O(1) per-CPU starvation aging
  (`[mlfq-aging-selftest] PASS`, `tests/host/test_mlfq_aging.cpp`).
- **Win32 RegNotifyChangeKeyValue, CaretBlinkTime & GDI DIB 5-6-5:** Added
  kernel-backed `SYS_REGISTRY` `kOpNotifyChangeKey = 12` (async `KEvent` + sync
  wait, subtree/filter matcher `registry_watch.h`, process-exit & close-handle
  teardown, retiring `advapi32.c:797` STUB), `SYS_WIN_CARET` ops 5–6 synced
  across 64-bit `user32` & 32-bit `user32_32` (retiring `user32_32_misc.c:473`
  STUB), and 16bpp `BI_BITFIELDS` R5-G6-B5 DIB unpack/pack across `gdi_dib`,
  `gdi32`, and `gdi32_32` (retiring `gdi_dib.cpp:96` GAP; `test_win32_wave6.cpp`).

### Wave 7 — TLS 1.3 HRR & PSK Resumption, PE32 i386 SEH3/SEH4, Scoped NTFS Write (T7-04), and Mutex Priority Inheritance (2026-12-04)

- **TLS 1.3 HelloRetryRequest & PSK Resumption:** Implemented RFC 8446 §4.1.4/§4.4.1
  HRR handling (synthetic `message_hash` transcript update, `cookie` extension echo,
  duplicate-HRR rejection) and `NewSessionTicket` (§4.6.1) + 4-slot origin-keyed
  session cache (`pre_shared_key` + `psk_dhe_ke` + PSK binder + full-handshake fallback),
  Rust parser coverage (`tls_rust` 93/93 tests), `fuzz_tls` selectors 5/12/13, and
  `tests/host/test_tls13.cpp` + `[tls-socket-selftest] PASS`.
- **PE32 (i386/WoW64) SEH3 / SEH4 & Hardware Fault Dispatch:** Built 32-bit kernel
  trap delivery (`ExceptionRecord32` / `Context32` on `CS=0x3B`) -> `ntdll_32`
  (`KiUserExceptionDispatcher`, `RtlRaiseException`, `NtRaiseException`,
  `NtContinue`/`ZwContinue`, `RtlUnwind`, `RtlCaptureContext`), real `vcruntime140_32`
  & `msvcrt_32` SEH3 (`_except_handler3`) + XOR-cookie SEH4 (`_except_handler4_common`)
  frame/scope/unwind walkers (retiring 2 CRT `// STUB:` markers), and `kernel32_32!RaiseException`
  verified by `userland/apps/pe32_seh` in `smoke=ring3` and `tests/host/test_pe32_seh.cpp`.
- **T7-04 Ownership-Gated Scoped NTFS Write:** Strictly enforced `kDuetOsVolumeSerial` +
  writable block device (`ErrorCode::PermissionDenied` on foreign partitions) across
  `NtfsCreateFile`, `NtfsWriteFile`, `NtfsTruncateFile`, `NtfsDeleteFile`, `NtfsRename`,
  `$Bitmap` cluster allocation/rollback, `$I30` `INDX` spill, `$LogFile` `RCRD`/`DLOG`
  commits, and `FsBackingKind::Ntfs` Win32/VFS routing + directory snapshots
  (`[ntfs-selftest] PASS`, `[fs/route-ntfs-selftest] PASS`, `tests/host/test_ntfs_write.cpp`).
- **Scheduler Bounded Priority Inheritance:** Implemented transitive PI boosting
  (capped at `kPiMaxChainDepth = 8` with cycle detection) on `sched::Mutex`, per-mutex
  multi-holder recomputation, MLFQ runqueue promotion and decay suppression while boosted
  (`kernel/sched/pi_policy.h`, `sched.cpp`; retires `sched.cpp:644` `// GAP:`,
  `[sched-pi-selftest] PASS`, `tests/host/test_sched_pi.cpp`).
- **SMP Serial In-Progress Slot Fix:** Masked local interrupts (`Cli()` via
  `EnterSerialCritical()` / `LeaveSerialCritical()`) before updating per-CPU
  `g_serial_in_progress_per_cpu` and acquiring `g_serial_lock` in
  `kernel/arch/x86_64/serial.cpp`, closing the SMP preemption/migration window that could
  trigger `[spinlock] SELF-DEADLOCK`.

### Wave 8 — exFAT multi-sector dirents & multi-cluster root, FIPS 180-4 SHA-512 + X.509 RSA-PSS/SHA-512, ACPI 64-bit FADT & >1 GiB AML MMIO, and JS RegExp `'u'`/`'y'` (2026-12-04)

- **exFAT Multi-Sector Dirent Sets & Multi-Cluster Root Directory:** Retired
  `exfat.cpp:892` and `exfat.cpp:946` `// GAP:` markers; added `RootDirCursor`
  and `NextFileDirentSet` with Brent cycle detection across the full root FAT
  chain (up to `kMaxRootDirClusters = 1024`), expanded `DirEntry::name` to 256
  bytes (up to 255-char / 19-slot dirent sets), added slot-granular multi-sector /
  cross-cluster RMW in `PatchStreamSize` & `PlantDirentSet` plus automatic root
  `GrowChain` with rollback on failure (`exfat_selftest.cpp` Phases 8–9,
  `tests/host/test_exfat_multisector.cpp`).
- **FIPS 180-4 SHA-512 & X.509 SHA-512 / RSA-PSS SHA-384/512:** Added
  `kernel/crypto/sha512.{h,cpp}` (`[sha512-selftest] PASS (fips180-4 kats + streaming)`),
  `RsaVerifyPkcs1v15Sha512`, `RsaPssSha384Verify`, `RsaPssSha512Verify`, weak RSA
  key checks, strict RFC 5280 inner TBS == outer `signatureAlgorithm` equality in
  `x509::Parse`, and `CertSigAlgo::{RsaWithSha512,EcdsaWithSha512,RsaPssWithSha384,RsaPssWithSha512}`
  with OpenSSL-verified fixtures (`X509VerifySelfTest`, `tests/host/test_sha512_x509.cpp`).
- **ACPI 64-bit `X_FIRMWARE_CTRL` / `X_DSDT` & `aml_eval` >1 GiB `SystemMemory` MMIO:**
  Retired `acpi.cpp:924` and `aml_eval.cpp:254` `// GAP:` markers; added
  `kernel/acpi/acpi_fadt_resolve.h` (`ResolveFadtPointers` per ACPI 6.5 §5.2.9,
  `AmlPlanSystemMemoryAccess`, and 16-slot LRU `AmlMmioPageCache`), 32-slot cached
  `AcpiTryMapPhys` for >=1 GiB FACS/DSDT tables, and `MePspGuard`-enforced,
  page-straddle-safe `SystemMemory` OpRegion reads/writes (`AcpiUnderflowSelfTest`,
  `AmlEvalSelfTest`, `tests/host/test_acpi_wave7.cpp`).
- **JS RegExp `'y'` (Sticky) & `'u'` (Unicode) Flags + Bounded UTF-8 Matching:**
  Retired `regexp.cpp:887` `// GAP:`; added duplicate-flag rejection, strict `'y'`
  anchoring (`anchor == startAt`), `ReOp::CodePoint`, bounded `ReUnicodeRange` (256
  cap) + `kReMaxParseDepth = 64`, strict RFC 3629 UTF-8 decoding, `\u{H...}` +
  surrogate-pair combining + strict `'u'` identity-escape checks, `.sticky` /
  `.unicode` / `.dotAll` / canonical `.flags` (`"gimsuy"`), `lastIndex` sync across
  `exec`/`test`/`String.{match,replace,split,search}`, boot checks 70b–70f in
  `selftest.cpp`, and `tests/host/test_js_regexp_uy.cpp`.

### Wave 9 — exFAT subdirectories + VFS, RFC 8032 Ed25519 + X.509, RFC 6265bis cookies/HTTP trailers/drsh, and Linux wait/mq/copy_file_range + x87/SSE decode (2026-12-05)

- **exFAT Subdirectory Recursion & Multi-Component VFS (`exfat.{h,cpp}`, `mount.cpp`):**
  Generalized `DirCursor`/`DirSpec` across arbitrary FAT-chained and contiguous
  `NoFatChain=1` subdirectories (Brent cycle detection, `kMaxSubdirDepth = 32`);
  added `ExfatFindByPath`, `ExfatListDir`, and ownership-gated `ExfatMkdir`,
  `ExfatCreateAtPath`, `ExfatAppendAtPath`, `ExfatTruncateAtPath` (with parent
  Stream-Extension size/checksum updates and `NoFatChain` FAT materialization on
  growth); wired multi-component lookup into VFS `ExfatLookup` (`exfat_selftest.cpp`
  Phase 10, `tests/host/test_exfat_subdirs.cpp`).
- **RFC 8032 PureEd25519 & X.509 `id-Ed25519` (`ed25519.{h,cpp}`, `x509.{h,cpp}`,
  `x509_verify.{h,cpp}`, `boot_bringup.cpp`):** Added zero-allocation freestanding
  Ed25519 verification over Wave 8's SHA-512 with strict canonical/non-malleable
  encoding checks (`S < L`, `y < p`, small-order pubkey rejection, `[ed25519-selftest]
  PASS`), RFC 8410 `id-Ed25519` (`1.3.101.112`) absent-parameter enforcement, and
  OpenSSL-verified Ed25519 / cross-family X.509 chain tests (`tests/host/test_ed25519_x509.cpp`).
- **RFC 6265bis Cookie Security, HTTP/1.1 Trailers & `drsh_desktop` ResizeAck
  (`cookies.{h,cpp}`, `http.{h,cpp}`, `drsh_desktop.cpp`):** Added built-in Public-Suffix
  List (`eTLD+1`), IP-literal `Domain=` rejection, `__Secure-`/`__Host-` name prefixes,
  `SameSite=Strict/Lax/None` enforcement, bounded RFC 9110 §6.5.1 chunked trailer parsing
  (filtering forbidden framing/cookie/auth trailers), and client-side `kSubResizeAck`
  viewport negotiation retiring `FIX_NOTE_GAP` (`tests/host/test_net_cookies_http_wave9.cpp`).
- **Linux Fault-Safe `wait4`/`waitid` + `WNOWAIT`, Per-MQD `mq_notify`, Same-OFD
  `copy_file_range` & x87 `#MF` / SSE `#XM` Decode (`process.{h,cpp}`, `syscall_stub.cpp`,
  `msg_queues.cpp`, `extra_syscalls.cpp`, `fp_fault_decode.h`, `traps.cpp`):** Added
  in-flight `Reaping` claim/commit/abort so `EFAULT` on `wait4`/`waitid` never drops child
  exit status plus `WNOWAIT` support; added per-MQD `mq_notify` tracking & close/exit
  cleanup; unlocked safe same-OFD overlapping `copy_file_range`; and added guarded
  x87 FSW/FCW & SSE MXCSR decoding to exact Windows `STATUS_FLOAT_*` NTSTATUS codes
  (`tests/host/test_linux_fp_wave9.cpp`).

### Wave 10 — Direct UEFI + KASLR (T5-03), Win32 IOCP/FLS/APC, Ownership-Gated ext4 Write + HTree, & IPv6 Dual-Stack / RBAC Persistence (2026-12-05)

- **Direct UEFI Loader Phase B.2–B.3 + 2 MiB KASLR (`boot/uefi/*`, `boot.S`, `kaslr.{h,cpp}`, `frame_allocator.{h,cpp}`, `boot_bringup.{h,cpp}`, `uefi-smoke.sh`):**
  Closes `T5-03`, the final software-implementable imported-TODO row: scans UEFI `GetMemoryMap`, picks a 2 MiB-aligned 64 MiB-window KASLR slide (`RDRAND`/TSC), loads `PT_LOAD` segments, captures GOP + ACPI RSDP into versioned `DuetosBootInfo`, exits boot services, enters `entry_uefi` in `boot.S`, updates `KaslrGetKernelSlide()` and frame reservations, and verifies end-to-end boot under OVMF (`tests/host/test_uefi_kaslr.cpp`).
- **Win32 IOCP Handle Ref-Counting, FLS Callbacks, & User-APC / `NtTestAlert` (`kobject.{h,cpp}`, `handle_table.cpp`, `iocp_syscall.{h,cpp}`, `file_syscall.cpp`, `fiber_syscall.{h,cpp}`, `apc_syscall.{h,cpp}`, `translate.cpp`, `sched.{h,cpp}`, `kernel32*`, `kernel32_32*`, `ntdll_facades.c`):**
  Tracks `KObject::handle_count` separately from lookup pins so `IocpClose` fires only on last handle close; invokes `PFLS_CALLBACK_FUNCTION` cleanly in ring 3 on `FlsFree`, `DeleteFiber`, `ConvertFiberToThread`, and `ExitThread`; retires `FIX_NOTE_GAP` in `NtDoTestAlert` with per-task alert flags + `NtAlertThread`; and adds 32-bit `QueueUserAPC`, `SleepEx`, and alertable `WaitForSingleObjectEx` (`WAIT_IO_COMPLETION`) (`tests/host/test_win32_iocp_fls_apc.cpp`).
- **ext4 HTree Completion + Ownership-Gated Scoped Write (`ext4.{h,cpp}`, `ext4_bounds.h`, `ext4_rust/*`, `mount.cpp`, `ext4_selftest.cpp`):**
  Fixes collision-chain traversal in `FindInHtreeDir` via Rust `duetos_ext4_parse_dx_{root,node,entry}`, removes the stale `mount.cpp` HTree GAP, enforces strict DuetOS-ownership/journal-free gating (foreign ext4 stays read-only with `PermissionDenied`), and implements rollback-safe `Ext4CreateFile`, `Ext4WriteFile`, `Ext4Mkdir`, and `Ext4TruncateFile` (`tests/host/test_ext4_write_htree.cpp`).
- **IPv6 Dual-Stack Sockets, RBAC Sealed Persistence & Wave 9 Polish (`stack.h`, `ipv6.cpp`, `socket.{h,cpp}`, `syscall.cpp`, `syscall_socket.cpp`, `rbac.{h,cpp}`, `exfat.{h,cpp}`, `http.cpp`, `msg_queues.cpp`, `linux/syscall.cpp`):**
  Adds bounded IPv6 extension-header validation (`Ipv6ParseExtensionHeaders`), real `AF_INET6` sockets across Win32 (`23`) & Linux (`10`) with `::1` loopback, `::ffff:a.b.c.d` dual-stack, and wire IPv6 UDP; retires `FIX_NOTE_GAP` in `RbacInit` via `/system/secrets/rbac.duet` sealed persistence; and closes Wave 9 polish (`GrowChain` `out_first_added`, root snapshot refresh on error, `ExfatIsValidPathChar`, HTTP mid-trailer EOF `BadChunk`, and `mq_notify` fd-generation + `execve` clear) (`tests/host/test_ipv6_rbac_wave10.cpp`).

### Wave 11 — `vmap` Free-List, Abandoned `KMutex`, Per-OFD Locks, exFAT Foreign-RO/Upcase, DuetFS Probe Fix, PE/PE32/GDI ROP2, & Disasm/FirewallV6/RBAC SMP (2026-12-05)

- **Kernel `vmap` Free-List, Abandoned `KMutex`, Per-OFD Locks, Cross-CPU Slab Drain & kheap Coalescing (`process.{h,cpp}`, `vmap_syscall.{h,cpp}`, `fiber_syscall.cpp`, `kmutex.{h,cpp}`, `sched.{h,cpp}`, `slab.{h,cpp}`, `kheap.{h,cpp}`, `boot/uefi/main.cpp`, `boot_bringup.cpp`):**
  Adds a coalescing VA free-range list on `Process` reclaiming `VirtualFree(MEM_RELEASE)`, `DeleteFiber`, and task-exit fiber stack frames; wires `KMutexAbandonOwnedByTask` for task-death `WAIT_ABANDONED` handoff; synchronizes all Linux OFD offsets through `ProcessLinuxFdOffsetGet`/`Set`/`Advance`; implements cross-CPU `SlabCacheDrainAllMagazines` and hardened `kheap` coalescing; and gates raw `kaslr_slide` hex prints on COM1 to debug builds (`tests/host/test_vmap_mutex_ofd_wave11.cpp`).
- **exFAT Foreign-RO & Up-case Table, DuetFS Fast Probe, VFS 255-Char Components, Writable `/scratch` Ramfs, Atomic Installer & Non-Resident NTFS (`exfat*`, `duetfs*`, `mount.{h,cpp}`, `vfs.{h,cpp}`, `ramfs.{h,cpp}`, `files.cpp`, `installer.{h,cpp}`, `ntfs_selftest.cpp`):**
  Adds `ExfatMountForeignReadOnly` / `VfsMountForeignExfatReadOnly` plus compressed on-disk Up-case Table (`0x82`) Unicode folding; fixes the DuetFS emulator probe wedge via zero-alloc block-0 superblock probing + 4 KiB page-aligned DMA bounce buffer (retiring `FIX_NOTE_GAP`); lifts VFS path components to 255 bytes; wires writable `/scratch` ramfs unlink in Files app (retiring `FIX_NOTE_GAP`); switches installer updates to stage-first atomic replacement; and adds multi-run non-resident `$DATA` verification to `ntfs_selftest.cpp` (`tests/host/test_fs_wave11.cpp`).
- **PE/DLL Loader Residuals, PE32 (`*_32`) Depth, FLS Polish & Window-DC ROP2 (`pe_loader*`, `pe_delay_import.h`, `manifest.*`, `sxs_dll.*`, `dll_loader.h`, `syscall.cpp`, `gdi_objects.cpp`, `userland/libs/{kernel32,kernel32_32,msvcrt_32,user32_32,vcruntime140}/*`):**
  Adds VC6 abs-VA delay-load normalization + `rvaHmod` caching, TEB32 `DeallocationStack`/live `StackLimit`, SxS manifest `version`/`publicKeyToken`/`arch` + refcounted LRU eviction + `~N` tilde disambiguation, `DLL_THREAD_ATTACH`/`DETACH` dispatch, CFG/XFG guard checks, thread-safe console input ring, looping/thread-wide FLS drains, real PE32 `VirtualQuery`/`FormatMessage` `%1`/float `%f/%e/%g`/`cbWndExtra > 4`, and full 16-op ROP2 on window-DC `PatBlt`/`Ellipse` (`tests/host/test_pe_loader_pe32_gdi_wave11.cpp`).
- **Disassembler SSE/SSE3/AVX, `NtSetInformationThread`, IPv6 CIDR Firewall & RBAC SMP (`disasm.{h,cpp}`, `translate.cpp`, `firewall.{h,cpp}`, `rbac.{h,cpp}`):**
  Decodes SSE integer-SIMD, SSE3 dup moves, and 2/3-byte VEX AVX (retiring `FIX_NOTE_GAP`); implements real validated `NtSetInformationThread` classes (retiring `FIX_NOTE_GAP` — leaving 0 software `FIX_NOTE_GAP` markers kernel-wide); adds explicit `FwAddRuleV6` 128-bit CIDR firewall rules; and serializes RBAC tables under `g_rbac_lock` with real-TU persistence tamper coverage (`tests/host/test_disasm_ntthread_fwv6_wave11.cpp`).

### Wave 12 — Web JS Runtime, CSS/HTML Layout Depth, Browser Shell Phase 2–3 + ImageView JPEG, & P-521/X.509/OCSP/CRL/TLS 1.3 Depth (2026-12-05)

- **Web Engine JS Runtime Fidelity (`kernel/web/js/*`):**
  Adds catchable `TypeError`/`RangeError`, ES2023 string-to-number coercion across arithmetic/inc/dec, ASI before postfix `++`/`--`, `Symbol.toPrimitive`, an iterative arena-backed dynamic VM call-frame stack (up to 512 call depth / 8,192 frames), and lookahead/lookbehind/backreferences/`\p{...}` RegExp up to 16 MiB (`tests/host/test_web_js_wave12.cpp`).
- **Web Engine CSS & HTML Layout Depth (`kernel/web/{css*,html*,dom*,layout*,display_list.h}`):**
  Implements Flexbox `order`/`align-content`/`baseline`/`margin: auto`, `position: static|relative|absolute|fixed|sticky`, `z-index` stacking contexts, `overflow` clipping, `float`/`clear`, CSS Grid (`px`/`%`/`fr`/`repeat`/`gap`), HTML tables, block-in-inline decoration splitting, per-edge borders, `<template>` inertness, and table foster-parenting (`tests/host/test_web_layout_wave12.cpp`).
- **Browser Shell Phase 2–3, ImageView JPEG Wiring & Files `/scratch` Snapshot (`kernel/apps/{browser*,imageview*,files.cpp}`, `kernel/web/{js_dom*,priv_binding*,jpeg*}`):**
  Wires freestanding JPEG decoding into ImageView; adds per-tab independent `JsDomContext` + `TabRuntime` state, 16×16 live favicon decoding (ICO/PNG/BMP/JPEG), `DockSurface` drag/snap hysteresis + reflow, structured `PrivExecArgv` validation, fail-closed SPKI pin config + secret-store-backed `RemoteLlm` with `VolatileZero`, and SMP-safe `RamfsSnapshotWritableDir` routing for `/scratch` in Files app (`tests/host/test_apps_browser_wave12.cpp`).
- **Crypto & TLS Depth (`kernel/crypto/*`, `kernel/net/{ec.*,tls13.*,tls_rust/*,x509_verify.*}`):**
  Adds NIST P-521 (`secp521r1`) Mersenne-prime ECDSA-SHA512 verification, X.509 `directoryName` SAN, critical EKU & `NameConstraints` (DNS/IP/directoryName) enforcement, freestanding CRL & OCSP BasicResponse revocation + TLS 1.3 OCSP stapling, TLS 1.3 client cert auth (mTLS) + RFC 8446 §7.1 PSK/0-RTT early-data key schedule & anti-replay filter, and constant-time crypto hygiene (`tests/host/test_crypto_tls_wave12.cpp`).

### Wave 13 — AddressSpace Lifetime Contracts, Vulkan/SPIR-V Depth, Audio HDA/Capture/Mixer, & VirtIO/ACPI/S3 + Browser Polish (2026-12-05)

- **AddressSpace Remaining Lifetime Contracts (`address_space.{h,cpp}`, `section.{h,cpp}`, `process.cpp`, `sched.{h,cpp}`, `syscall_clone.cpp`, `dbg_core.cpp`, `service_bootstrap_activation.cpp`, `loader/*`):**
  Audits and classifies every `AddressSpaceLookupUserFrame` caller (replacing O(N²) `dbg_core.cpp` scans with `AddressSpaceCopyUserRegionPageByIndex` and `service_bootstrap_activation.cpp` TOCTOU with atomic `AddressSpaceUnmapUserPageIfFrame`, leaving mutation-locked `image_patch.h` as the sole kernel caller); hardens Win32 Section `active_views` / sticky W^X propagation / process handle+view state transitions; and adds `ScopedProcessRuntimeAccess` + bounded `SchedQuiesceForkSiblings` sibling quiescence (`kEAGAIN` fail-closed on timeout) + `AddressSpaceForkMutationLocked` for coherent multi-threaded `fork()` (`tests/host/test_as_lifetime_wave13.cpp`).
- **Vulkan Rasterizer & SPIR-V Depth (`kernel/subsystems/graphics/graphics_vk*`):**
  Replaces the scanout-only depth surface with keyed per-render-target 16-bit Z-buffers (`VkDestroyImage` / `VkReapByOwner` / `DepthSurfaceFreeAll` cleanup); extends rasterization, clear, blit, copy, and readback across formats `0..7` (BGRA8, RGBA8, R8, RG8, R16, RGBA32F, RGB8, BGR8); upgrades SPIR-V compute `vkCmdDispatch` to lock-step multi-invocation workgroups with real `OpControlBarrier` / `OpMemoryBarrier` / `Workgroup` shared memory and real memory-backed `OpAtomic*` (including `CompareExchange`) plus heap-bounded `ExecContext` arenas; and adds 2×2-quad computed finite-difference derivatives (`OpDPdx`/`OpDPdy`/`OpFwidth` Fine/Coarse) (`tests/host/test_vulkan_spirv_wave13.cpp`).
- **Audio HDA Position Buffer, Capture Ring & Multi-Producer / Userland Mixing (`kernel/drivers/audio/hda*`, `kernel/subsystems/audio/audio_backend*`, `kernel/syscall/audio_syscall*`, `syscall.{h,cpp}`, `abi/native_syscalls.json`, `userland/libs/{common/duet_audio_mix.h,xaudio2_8,mmdevapi,winmm,winmm_32,dsound}`):**
  Adds HDA DMA Position Buffer (`DPLBASE`/`DPUBASE`) tracking with `SD_LPIB` fallback, wires `StreamDirection::Input` + `FindFirstInputPath` / `ConfigureInputPath` into a kernel capture DMA ring (`SYS_AUDIO_READ = 235` and `SYS_AUDIO_DEVICE_INFO` ops `4..9`), routes `SYS_AUDIO_WRITE` through per-PID LRU-evicting mixer cursors (`WritePcmForOwner` + `ReleaseProducersForOwner` on `ProcessDestroy`), and implements freestanding fixed-point DSP mixing/resampling/gain/matrix & capture across `xaudio2_8`, `mmdevapi`, `winmm`/`winmm_32`, and `dsound` (`tests/host/test_audio_wave13.cpp`).
- **VirtIO Class Drivers & Surprise-Removal, S3 Storage/NIC Quiesce, ACPI ECDT/`_CRS`/GPE/OpRegion, & Browser Polish (`kernel/drivers/virtio/*`, `kernel/acpi/*`, `kernel/env/environment.cpp`, `kernel/power/suspend*`, `kernel/drivers/storage/{nvme,ahci}*`, `kernel/drivers/net/{net,pcnet}*`, `boot_bringup.cpp`, `browser.cpp`):**
  Adds `virtio-console` multiport (`VIRTIO_CONSOLE_F_MULTIPORT` controlq + 8-port routing), `virtio-scsi` (`kScsi`) and `virtio-vsock` (`kSocket`) class drivers, and `0xFFFF`/`0xFFFFFFFF` PCI/MMIO surprise-removal detach safety across all VirtIO classes; replaces `block-storage`/`net` S3 vetoes with zero-alloc/zero-`MapMmio` `PowerSuspendRegister` prepare/resume hooks (`Nvme`/`Ahci`/`Net`); adds Rust-verified `ECDT` + `_CRS` EC port discovery, selective namespace-guided GPE enable arming (`_Qxx`/`_Lxx`/`_Exx`), and computed AML `OperationRegion` offset/length expression evaluation; and hardens `browser.cpp` `SchedCreate` failure handling + `BrowserRenderSelfTest` early-fail `DestroyTabRuntime` cleanup (`tests/host/test_virtio_acpi_wave13.cpp`).

### Wave 14 — DuetFS `root=duetfs` Pivot, Stage-6 `VfsNode*` Roots, Per-Volume FAT32 Locks, Signed `DUPK` A/B Updater, & SMP Paging Lock (2026-12-05)

- **DuetFS Off-Stack Self-Test & `root=duetfs` Boot Pivot (`kernel/fs/duetfs.{h,cpp}`, `kernel/fs/duetfs/src/*`, `kernel/core/boot_bringup.cpp`):**
  Moves `DuetFsSelfTest` large scratch buffers to `KMalloc` across 6 `noinline` phases plus heap-backed Rust `BlockBuf`/`BitmapAllocator` (removing the emulator/debug skip guard); adds `DiskMountRegistry`, `DuetFsMountDiskVolumes`, `ResolveRootPivotTarget`, and `SeedBootRootLayout`; wires the `root=duetfs` cmdline root pivot into `boot_bringup.cpp` (verified under QEMU SMP=4/4; `tests/host/test_duetfs_root_wave14.cpp`).
- **Stage-6 Per-Process Non-Ramfs `VfsNode*` Roots (`kernel/fs/{vfs,mount,file_route,dir_snapshot}*`, `kernel/proc/{process,spawn}*`, `kernel/subsystems/linux/*`, `kernel/syscall/syscall.cpp`):**
  Implements `ProcessSetVfsRoot`, `VfsResolveFromNode`, `VfsResolveForProcess`, `VfsMapPathFromNode`, `VfsMapPathForProcess`, and `VfsPivotGlobalRoot` with strict jail and symlink containment while preserving fail-closed `backend_path` and private `RamVol` hiding (`tests/host/test_vfs_stage6_wave14.cpp`).
- **Per-Volume FAT32 Lock Granularity (`kernel/fs/fat32*`, `kernel/sync/lockdep.{h,cpp}`):**
  Replaces the global `g_fat32_mutex` and shared `g_scratch[4096]` with per-volume `VolumeLockState` (`kLockClassFat32Mount`, per-volume `io_scratch`, per-volume `fat_cache`, volume-scoped `PathCache`, per-volume `alloc_rover`, and `VolumeSlotGuard` unmount draining; `tests/host/test_fat32_concurrency_wave14.cpp`).
- **Signed `DUPK` v1 A/B System Updater & Installer `--duetfs` Staging (`kernel/fs/{updater,boot_slot,installer}.{h,cpp}`, `kernel/shell/shell_{bootslot,storage,dispatch}.cpp`):**
  Adds `DUPK` v1 packages authenticated with domain-separated SHA-256 commitments + RFC 8032 Ed25519 signatures, anti-rollback epoch persistence (`epoch=`/`pending_epoch=`), `GrubCfgGenerateWithRoot`, fail-closed stage-first inactive-slot replacement, `update` shell command, and `--duetfs` `/etc/installed` + `StageBootArtifacts` (`tests/host/test_updater_wave14.cpp`).
- **SMP Paging Lock Fix (`kernel/mm/{paging,frame_allocator}.cpp`, `kernel/sync/lockdep.{h,cpp}`):**
  Serializes kernel page-table walks/allocations and the MMIO cursor under `g_paging_lock` (`kLockClassPaging`) and guards `FrameAllocatorRegisterKernelPt` with `g_frame_lock`, resolving concurrent AP bring-up `#PF` races under `root=duetfs`.

### Wave 15 — Async Winsock IOCP & Cross-Process Futex, Win32 Thunks/NLS, SMP S3 / SLIT NUMA / VT-d Fault-IRQ, & Apps/UX Polish (2026-12-05)

- **Track 1 — Kernel-Direct Async Winsock, IOCP & Cross-Process `WaitOnAddress` (`kernel/net/{tcp,socket}.{h,cpp}`, `kernel/subsystems/win32/{sock_iocp,iocp_syscall,waitaddr_syscall}.*`, `kernel/mm/address_space.{h,cpp}`, `kernel/syscall/syscall.cpp`, `kernel/proc/process.cpp`, `userland/libs/{kernel32/kernel32_io.c,ws2_32/ws2_32.c}`, `tests/host/test_win32_iocp_futex_wave15.cpp`):**
  Closes wire-TCP `SocketPollEvents` probes (`BacklogCount`, `RecvPendingBytes`, `SendFreeBytes`, hardened `PeerClosed`); adds kernel-direct socket `KEvent` and IOCP readiness signaling (`SockIocpTryDispatch`, `SockIocpDetachProcess`, `WSASend@93`) retiring 10 ms `WSAWaitForMultipleEvents` polling; and keys `WaitOnAddress`/`WakeByAddress` on physical frame + page offset via `AddressSpaceLookupUserFutexPage` so cross-process shared-section futex wakes work cleanly across address spaces.
- **Track 2 — Win32 Thunk Comparators, PSAPI Image Path, DST Locale, Console Wakeup, & User32 Bitmaps/HKL (`kernel/subsystems/win32/{thunks*,custom.*}.*`, `userland/libs/{kernel32/kernel32_{psapi,locale,console}.c,user32/user32.c}`, `tests/host/test_win32_thunks_nls_wave15.cpp`):**
  Implements real x86_64 ASCII case-folding and bounded comparators (`kOffStricmp`, `kOffStrnicmp`, `kOffWcsicmp`, `kOffWcsnicmp`) in the Win32 thunks page; adds `kOpQueryProcessImagePath` (`11`) for cross-process PSAPI queries; implements full Windows DST transition-date evaluation in `kernel32_locale.c`; adds `VkToScanCode` and `CONSOLE_READCONSOLE_CONTROL` (`dwCtrlWakeupMask`) support in `kernel32_console.c`; and expands `user32.c` `LoadImage`/`LoadBitmap` (`LR_DEFAULTSIZE`, `LR_SHARED`, `.bmp` `LR_LOADFROMFILE`) and per-thread `HKL` tracking.
- **Track 3 — SMP ACPI S3 Park/Resume, ACPI `SLIT` NUMA Balancer, VT-d Fault-IRQ `0x58`, Scoped Guard Self-Test, & `F-040` Hardening (`kernel/acpi/{slit,acpi}.*`, `kernel/cpu/topology.*`, `kernel/sched/sched.cpp`, `kernel/arch/x86_64/{smp,acpi_wakeup,traps}.*`, `kernel/power/suspend.cpp`, `kernel/drivers/{iommu/vtd*,storage/nvme.cpp}`, `kernel/security/guard.cpp`, `kernel/diag/hung_task.cpp`, `kernel/core/{main,boot_bringup}.cpp`, `tools/test/s3-cycle-smoke.sh`, `tests/host/test_smp_s3_numa_iommu_wave15.cpp`):**
  Adds ACPI `SLIT` distance-matrix parsing (`SlitSelfTest`) feeding `cpu::TopologyDistance` and distance-weighted scheduler load balancing; implements full SMP S3 AP park/quiesce and INIT-SIPI-SIPI resume (`SmpPrepareApsForSuspend`, `SmpApEnterS3ParkLoop`, `SmpResumeApsAfterS3`, `ReprimeIdleTaskForS3Resume`), fixes S3 wakeup `XCR0` restore (`arch::FpuInitAp`), post-lockdown `AcpiWakeResume64` stack/CR3 reload, AP `scheduler_ready`-before-`online` publication ordering, and NVMe BAR0 restore — verified live in QEMU SeaBIOS with `s3test=smp` (`3/3` APs resumed, `4/4` CPUs online, NVMe/AHCI/Net restored, zero lockdep warnings) and `s3test=1`; arms VT-d `FECTL`/`FEADDR`/`FEDATA` fault-IRQ on reserved vector `0x58` (`VtdFaultIrqSelfTest`, live `iommu-smoke.sh`); scopes `GuardSelfTest` without flipping global guard mode; and hardens `F-040` saturation tolerance in `hung_task.cpp`.
- **Track 4 — Device Manager VirtIO + Gated `Eject`, Tactility Pass A Soak Alignment & Wiki Reconciliation (`kernel/apps/devicemgr.cpp`, `tools/test/tactility-soak.sh`, `wiki/drivers/Power-Management.md`, `wiki/reference/{Daily-Driver-Readiness,Roadmap}.md`, `wiki/getting-started/History.md`, `tests/host/test_apps_ux_wave15.cpp`):**
  Expands `devicemgr.cpp` PCI classification (`0x1AF4` / `0x6900`) across all 10 VirtIO device IDs/subclasses (`virtio-net`, `virtio-blk`, `virtio-console`, `virtio-gpu`, `virtio-scsi`, `virtio-vsock`, `virtio-balloon`, `virtio-rng`, `virtio-input`, `virtio-snd`) and adds an admin-gated `Eject` toolbar button + `E` hotkey (`AuthIsAdmin` capability gate, system-critical/root-volume/mounted-volume/busy-device precheck, `VirtioPciDetachDevice` detach, UI status bar & klog output, and `DeviceMgrSelfTest` coverage); aligns `tools/test/tactility-soak.sh` to the `theme=duet` canonical default with `DUETOS_EXTRA_CMDLINE` theme overrides and per-sentinel Pass A assertions (`[blend-selftest]`/`[shadow-selftest]`/`[theme-selftest]`/`[tactility-selftest]`, verified live 4/4 with 0 probe fires); and reconciles `Daily-Driver-Readiness.md`, `Roadmap.md`, `Power-Management.md`, and `History.md` against Waves 9–15 (`tests/host/test_apps_ux_wave15.cpp`).

### Wave 17 — Duet Aero Studio Shell & Compositor Redesign (`duetaero` / `duetaerolight`, 2026-12-06)

- **Track 1 — `duetaero` / `duetaerolight` Themes, `ShellStyleConfig`, & O(1) Pre-blurred Aurora Backdrop (`kernel/drivers/video/{theme,blend_math,backdrop_blur,shadow,wallpaper_aurora}.*`, `tests/host/test_aero_glass_theme_wave17.cpp`):**
  Appends `ThemeId::DuetAero` (`10`) and `ThemeId::DuetAeroLight` (`11`) cleanly (`ThemeId::kCount = 12`, keeping `ThemeId::Duet` = `3` boot default and themes `0..9` unchanged); introduces `ShellStyleConfig`, `AeroGlassTokens`, triple-ABI accent tokens (`DUET`/`PE64`/`ELF`), contiguous O(1) pre-blurred Aurora wallpaper surface caching (`AuroraWallpaperHasPreblurred`, `AuroraWallpaperBlitPreblurredGlass`), 1px top specular highlights, and expanded active/inactive Aero shadow profiles.
- **Track 2 — Hover Snap 6-Grid, 2px Top ABI Bar, Cross-ABI Titlebar Tab-Stacking, & `Win+T` Dynamic BSP + 4 Virtual Workspaces (`kernel/drivers/video/{titlebar_buttons,snap_zone_core,window_tabs,bsp_tiling,alt_tab_hud*}.*`, `tests/host/test_chrome_snap_bsp_wave17.cpp`):**
  Adds the Maximize-hover 6-layout Snap Grid selector (`50/50`, `66/33`, quadrants, Full), 2px top ABI accent bar, `[+]` / drag-merge Cross-ABI titlebar tab-stacking across DUET/PE64/ELF windows, header-only recursive Binary Space Partition auto-tiling (`Win+T`) and 4 virtual workspaces (`Win+1..4`), and Aero `Alt+Tab` card tokens.
- **Track 3 — Concept D `36px` Circular Aero Start Orb, `44px` Grounded Taskbar, Two-Column Aero Start Menu, & `26px` Cobalt Top Strip (`kernel/drivers/video/{taskbar_start,taskbar,start_menu_apps,aero_start_menu,top_strip}.*`, `tests/host/test_taskbar_orb_topstrip_wave17.cpp`):**
  Renders the Concept D `36px` circular radiant Start Orb (`#5EEAD4 -> #0EA5E9 -> #1D4ED8`) with halo and inset gloss inside the grounded `44px` glass taskbar (`Left` / `Centered` alignment toggle, glowing ABI underlines, live hover thumbnail preview cards, Show Desktop sliver), the two-column Aero-Fluent Start Menu with ABI filter chips, and the toggleable `26px` Cobalt Studio Top Utility & Global Menu Strip (`File`/`Edit`/`View`/`Window`/`Help`, workspace pills, `Float`/`BSP` toggle, CPU/RAM/VT-d/WG0 telemetry).
- **Track 4 — Universal Command Palette (`Alt+Space`), Unified Control Center w/ Per-PID HDA Mixer + S3, `Win+\`` Quake Shell, `Space` Quick Look, & Aero Display Settings (`kernel/drivers/video/{quick_launcher*,tray_flyout*,volume_flyout*,quake_shell*}.*`, `kernel/subsystems/audio/audio_backend.*`, `kernel/apps/{files,terminal,settings_display}.*`, `tests/host/test_palette_cc_quake_ql_wave17.cpp`):**
  Upgrades Quick Launcher into a `600px` Universal Command Palette with checked zero-UB inline 64-bit arithmetic evaluation, `/duetfs` paths, and `>` shell commands; unifies `tray_flyout` + `volume_flyout` into the Control Center card with Guard/WireGuard/VT-d/BSP/Aero toggles, backlight brightness slider, Per-PID HDA mixer streams, and S3 Sleep trigger; adds the `Win+\`` slide-down Quake Shell, `Space` Quick Look preview inspector in Files, and scrollable Duet Aero Studio settings below DPMS controls.

### Wave 18 — B2-followup Steps 3b/4 SMP Scheduler Split, AMD-Vi + CET + Guard Matrix, QUIC/HTTP3/mDNS/DoH, & NVMe Multi-NS + Software RAID (2026-12-06)

- **Track 1 — B2-followup Steps 3b & 4 SMP Scheduler Lock-Splitting, Per-CPU Event Trace, & SMP Sync Stress (`kernel/sched/{sched_b2_policy.h,sched.{h,cpp}}`, `kernel/diag/{event_trace,smp_sync_stress}.{h,cpp}`, `kernel/core/{boot_bringup,main}.cpp`, `tests/host/test_sched_b2_steps3b4_wave18.cpp`):**
  Completes Steps 3b–4 of `B2-followup`: 2-deep LIFO context-switch lock handoff (`PerCpuPushCtxswLock`/`PerCpuPopCtxswLock`) with IF masked on inner releases and dynamic fresh/resumed task lockdep held-set reconciliation (`StripTrailingLockClasses`, `BuildFreshTaskLockdepHeld`/`BuildResumedTaskLockdepHeld`); converts cross-CPU `StealNormalFromPeer` and `BalancePullOnce` to non-blocking `SpinLockTryGuard` with `PeerTryBudget`; adds `SchedSetPercpuFastpath`/`SchedPercpuFastpathStats`/`SchedB2Steps3b4SelfTest`; upgrades `event_trace` to `kEventMaxCpus` (`32`) per-CPU lockless rings + K-way tick-sorted merge; and adds `SmpSyncStressSelfTest` exercising `RwLock`, `SeqLock`, `SpinLockTryGuard`, and `ipc::MessageRing` across online CPUs.
- **Track 2 — AMD-Vi IOMMU, Intel CET Token Priming + `#CP` Decode, & Per-Image Exploit Guard Matrix (`kernel/drivers/iommu/{amdvi_regs.h,amdvi.{h,cpp},iommu.cpp}`, `kernel/arch/x86_64/{cet.{h,cpp},traps.cpp}`, `kernel/security/{guard_mitigations.h,guard.{h,cpp}}`, `tests/host/test_security_amdvi_cet_wave18.cpp`):**
  Implements AMD-Vi MMIO/EFR register decode, 256-bit DTE builder, 3/4-level I/O identity paging + IVMD ranges, and 4 KiB Command/Event rings (`AmdViInit`/`AmdViPagingInit`/`AmdViProgramAndEnable`/`AmdViSelfTest`) wired into `iommu.cpp`; adds CET supervisor shadow-stack token priming (`CetSeedSupervisorTokenStack`), vector 21 `#CP` mnemonic decoding (`CetDecodeControlProtectionFault`), and `CetSelfTest`; and implements the per-image exploit mitigation policy matrix (`ImageMitigationTable`, `DYNAMIC_BASE`/`NX_COMPAT`/`GUARD_CF`/CET/W+X evaluation in `GuardCheckImageMitigations`).
- **Track 3 — QUIC v1 / HTTP/3, mDNS `.local`, & DNS-over-HTTPS RFC 8484 (`kernel/net/{quic,mdns,doh,net_adv_selftest}.{h,cpp}`, `tests/host/test_net_quic_doh_mdns_wave18.cpp`):**
  Adds freestanding zero-heap RFC 9000/9001 QUIC v1 varint, Long/Short header, Appendix A.3 PN decode, frames, Transport Parameters, Initial HKDF-SHA-256 + AES-128-GCM + AES-128-ECB HP, RFC 9114 HTTP/3 frames + RFC 9204 QPACK static table; RFC 6762 mDNS codec + 16-hop pointer-loop guard + `duetos.local` `MdnsResponder`; RFC 8484 DoH GET/POST client over `HttpTransport`; and `NetAdvSelfTest` verified against RFC 9001 Appendix A.1/A.2 KATs.
- **Track 4 — NVMe Multi-Namespace (`CNS=0x02`) & Software RAID-0/1/Linear (`kernel/drivers/storage/{nvme_ns.h,nvme.{h,cpp},raid.{h,cpp}}`, `tests/host/test_storage_nvme_raid_wave18.cpp`):**
  Adds active NVMe namespace enumeration via Identify `CNS=0x02` (`nvme0n1`..`nvme0n8`) with `[1]` fallback and per-NS Read/Write/Flush/Discard routing while preserving S3 zero-`KMalloc`/`MapMmio` invariants; and implements software RAID-0/1/Linear (`md0`..`md3`) with CRC32-verified `DuetRaidSuperblock`, mirror failover, online rebuild, and `RaidSelfTest`.

### Wave 19 — SMB2/SMB3 Client, Bluetooth Upper Stack, Storage/USB Hotplug + UAC + Pad Battery, & ConsoleMux/OSK/PNG Unification (2026-12-06)

- **Track 1 — SMB2/SMB3 VFS Client & NTLMv2 Auth (`kernel/net/{smb2_auth,smb2}.{h,cpp}`, `kernel/fs/{mount,vfs}.{h,cpp}`, `tests/host/test_smb2_client_wave19.cpp`):**
  Implements freestanding RFC 1320 MD4, RFC 1321 MD5, RFC 2104/2202 HMAC-MD5, MS-NLMP NTLMv2 + SPNEGO with RAII `ScopeWipe`; implements NetBIOS session framing, 64-byte SMB2 header/bounds validation, `0x0202`–`0x0311` dialect negotiation + SHA-512 preauth integrity hash chaining, 12 SMB2 commands, `kSmb2MaxMounts=4` mount table, VFS `FsType::Smb2` / `VfsBackend::Smb2` CRUD/readdir integration, in-memory loopback server, and `Smb2SelfTest`.
- **Track 2 — Bluetooth L2CAP / RFCOMM / GATT / A2DP Stack (`kernel/net/bluetooth/{l2cap,rfcomm,gatt,a2dp,bt_stack_selftest}.{h,cpp}`, `kernel/net/bluetooth/hid.{h,cpp}`, `kernel/drivers/usb/btusb.{h,cpp}`, `tests/host/test_bt_l2cap_gatt_a2dp_wave19.cpp`):**
  Adds L2CAP B-frame/K-frame + signaling + `BtL2capGlobalMux()`, TS 07.10 RFCOMM with poly-`0xE0` FCS + PN/MSC, ATT/GATT server/client with Battery Service (`0x180F`/`0x2A19`) and HOGP (`0x1812` auto-binding `BtHidRegisterLeKeyboard`), AVDTP v1.3 + SBC header/CRC-8 frame encoder and bounded SEP PCM ring, inline `BtHidAttachToL2capMux` preserving standalone `hid.cpp` host links, `btusb` ACL/LE scan+connect helpers, and `BtUpperStackSelfTest`.
- **Track 3 — AHCI/NVMe/xHCI Live Hotplug + USB Audio Class + HID Gamepad Battery (`kernel/drivers/usb/{usb_audio.{h,cpp},xhci*,usb*,usb_class_desc*}`, `kernel/drivers/storage/{block,ahci,nvme}.{h,cpp}`, `kernel/subsystems/audio/audio_backend.{h,cpp}`, `kernel/drivers/input/hid_gamepad.{h,cpp}`, `kernel/subsystems/win32/input_syscall.{h,cpp}`, `userland/libs/xinput1_{3,4}/*`, `tests/host/test_hotplug_usb_audio_wave19.cpp`):**
  Adds `BlockDeviceUnregister`/`BlockDeviceReattach` (`kBlockMaxDevices=64`), `AhciHandlePortDetach`/`AhciReattachPort`/`AhciHotplugPoll`, `NvmeHandleDetach`/`NvmeReattach`/`NvmeHotplugPoll` (plus static scratch in `NvmeSelfTest`), `XhciPortDetach`/`XhciPortReattach`/`XhciHotplugPoll` with boot-CSC priming and `HotplugRecoverySelfTest`; implements UAC 1.0/2.0 descriptor parsing, Feature Unit + bounded S16 PCM ring (`UsbAudioSelfTest`) and `AudioOutputBackend::Hda`/`UsbAudio` fallback in `audio_backend`; and extracts HID `0x06`/`0x20` Battery Strength (`GamepadUpdateBattery`/`GamepadGetBattery`) across `GamepadStateWireV2` (`48` B alongside intact `44` B `GamepadStateWire`), `xinput1_4.dll`, and `xinput1_3.dll`.
- **Track 4 — ConsoleMux / Multi-Session Terminal / On-Screen Keyboard / ImageView Full PNG (`kernel/drivers/video/{console_mux,console,osk}.{h,cpp}`, `kernel/shell/shell.{h,cpp}`, `kernel/apps/{terminal,imageview}.{h,cpp}`, `kernel/drivers/video/widget.cpp`, `kernel/core/{boot_tasks,boot_bringup}.cpp`, `tests/host/test_terminal_osk_imageview_wave19.cpp`):**
  Extracts `ConsoleMux` (`kMaxMuxSessions=8`) per-session output/edit/history buffers and wires `ShellActiveSession`/`ShellSwitchSession`/`ShellExecuteInSession` and 4-session `Terminal` tab/channel switching with `ConsoleSelfTest` + `ShellSelfTest`; adds docked 4-layer On-Screen Keyboard (`OskPaint`/`OskHandleMouse`/`OskSelfTest` leaving OSK hidden after selftest); and unifies `ImageView`'s PNG path onto `kernel/web/png.h` (`duetos::web::PngDecode` + RGBA8888 alpha compositing for Adam7 interlaced, palette+`tRNS`, and grayscale PNGs).

### Wave 20 — 16-Track Max-Fanout Multi-Wave Subsystems (2026-12-06)

- **Track 1 — ONC-RPC v2 / XDR + NFSv3 VFS Client (`kernel/net/nfs.{h,cpp}`, `kernel/fs/{mount,vfs}.{h,cpp}`, `tests/host/test_nfs_client_wave20.cpp`):** Freestanding RFC 4506 XDR, RFC 5531 ONC-RPC v2 Record Marking + `AUTH_NONE`/`AUTH_SYS`, MOUNT v3 (`MNT`/`UMNT`), NFSv3 (`NULL`/`GETATTR`/`LOOKUP`/`READ`/`WRITE`/`CREATE`/`REMOVE`/`READDIRPLUS`), bounded mount registry (`kNfsMaxMounts=4`), VFS `FsType::Nfs3`/`VfsBackend::Nfs3`/`VfsMountNfsExport` integration, synthetic loopback server, and `NfsSelfTest`.
- **Track 2 — Per-Volume / Per-UID Disk Quotas (`kernel/fs/quota.{h,cpp}`, `tests/host/test_disk_quotas_wave20.cpp`):** Fixed-capacity soft/hard block & inode quota accounting (`kQuotaMaxVolumes=16`, `kQuotaMaxEntries=128`), grace deadline tracking, atomic fail-closed `QuotaCheckAlloc`/`QuotaCharge`/`QuotaRelease`/`QuotaTransferUid` (`ENOSPC`/`EDQUOT`), and `QuotaSelfTest`.
- **Track 3 — TPM 2.0 CRB Transport & Sealed Envelopes (`kernel/drivers/tpm/tpm_crb.{h,cpp}`, `tests/host/test_tpm_crb_wave20.cpp`):** ACPI `TPM2` start-method table parser, CRB locality/Idle/Ready/Start/Cancel/error-reset state machine (fail-closed `NoDevice` on `0xFFFFFFFF`/`0x00000000`), 24-PCR SHA-256 bank + `TPM2_Quote` verifier, HMAC-SHA256 Encrypt-then-MAC sealed envelope codec, and `TpmCrbSelfTest`.
- **Track 4 — KCFI, KASAN 8:1 Shadow, & Atomic Live-Patch Ledger (`kernel/security/kcfi.{h,cpp}`, `kernel/core/livepatch.{h,cpp}`, `tests/host/test_kcfi_livepatch_wave20.cpp`):** KCFI target-hash registry (`Enforce`/`Audit`/`Disabled`), 8:1 KASAN shadow window with partial 1..7 tail checks & redzone/UAF tags, atomic live-patch staging/quiescence/rel32/KCFI + multi-patch rollback ledger, and `KcfiLivePatchSelfTest`.
- **Track 5 — RT Scheduler Policy & Hierarchical cgroup v2 (`kernel/sched/rt_policy.{h,cpp}`, `kernel/proc/cgroup.{h,cpp}`, `tests/host/test_rt_cgroup_wave20.cpp`):** O(1) `1..99` `SCHED_FIFO`/`SCHED_RR` priority bitmap + bandwidth throttling and hierarchical cgroup v2 `pids.max`/`memory.high`/`.max`/`cpu.weight`/`.max` + LCA PID migration (`RtCgroupSelfTest`).
- **Track 6 — Process Checkpoint Codec & Callstack Sampling Profiler (`kernel/proc/checkpoint.{h,cpp}`, `kernel/diag/profiler.{h,cpp}`, `tests/host/test_checkpoint_profiler_wave20.cpp`):** CRC32-verified `"DKCP"` process checkpoint/restore codec (regs/VMAs/FDs/mem chunks) and multi-frame callstack sampling profiler with symbol lookup, hotspot folding, and report formatter (`CheckpointProfilerSelfTest`).
- **Track 7 — Win32 Controls & Multi-Thread Message Queues (`kernel/subsystems/win32/win32_controls.{h,cpp}`, `tests/host/test_win32_controls_wave20.cpp`):** Menubar/accelerator tree, modal dialog Tab/radio/EndDialog state machine, overflow-safe scrollbar thumb/drag geometry, and priority-ordered `ThreadQueueRouter` with `AttachThreadInput` (`Win32ControlsSelfTest`).
- **Track 8 — Fixed-Point Direct2D & DirectWrite Engine (`kernel/subsystems/graphics/d2d_dwrite.{h,cpp}`, `tests/host/test_d2d_dwrite_wave20.cpp`):** Zero-float 16.16 fixed-point Bezier path flattening, clip stack, solid/linear-gradient SrcOver scanline fill & Wu/SDF stroke rasterizer, plus DirectWrite word-wrap/alignment/kerning/hit-testing (`D2dDwriteSelfTest`).
- **Track 9 — Precision Touchpad Multitouch & Palm Rejection (`kernel/drivers/input/touchpad.{h,cpp}`, `tests/host/test_touchpad_gestures_wave20.cpp`):** Pure-integer HID Usage Page `0x0D` PTP 5-contact decoder, confidence/area/edge palm rejection, 1F pointer+tap, 2F scroll/pinch disambiguation, and 3F/4F directional swipes (`TouchpadSelfTest`).
- **Track 10 — UVC 1.1/1.5, USB Printer Class `0x07`, & IPP v1.1/2.0 (`kernel/drivers/usb/{uvc,usb_printer}.{h,cpp}`, `kernel/net/ipp.{h,cpp}`, `tests/host/test_uvc_printer_ipp_wave20.cpp`):** UVC VC/VS descriptor + probe/commit + payload header parser, IEEE 1284 Device ID + port status/job queue, and RFC 8010/8011 IPP binary codec (`UvcPrinterIppSelfTest`).
- **Track 11 — SDHCI v3/v4 + USB4 Connection Manager (`kernel/drivers/storage/sdhci.{h,cpp}`, `kernel/drivers/usb/usb4.{h,cpp}`, `tests/host/test_sdhci_usb4_wave20.cpp`):** SD/SDHC/SDXC init/CSD/ADMA2 state machine and USB4 route-string/DROM/HopID PCIe+DP+USB3 tunnel & hot-unplug manager (`SdhciUsb4SelfTest`).
- **Track 12 — Intel VT-x / AMD-V & 4-Level EPT/NPT Hypervisor Core (`kernel/virt/{vmx_svm,ept_npt}.{h,cpp}`, `tests/host/test_hypervisor_vmx_svm_wave20.cpp`):** Portable freestanding VMCS/VMCB validation, VM-exit/`#VMEXIT` decoders, and 4-level 4K/2M EPT/NPT mapper with W^X + A/D tracking (`HypervisorSelfTest`).
- **Track 13 — AArch64 Core (`kernel/arch/aarch64/{gicv3,mmu_arm64,timer_arm64}.{h,cpp}`, `kernel/CMakeLists.txt`, `tests/host/test_aarch64_core_wave20.cpp`):** Portable GICv3 Distributor/Redistributor + `ICC_SGI1R_EL1`, VMSAv8-64 4-level 4 KiB MMU with W^X enforcement, and ARMv8 Generic Timer 128-bit tick/ns contracts (`Aarch64CoreSelfTest`).
- **Track 14 — POSIX PTY Master/Slave Subsystem (`kernel/drivers/tty/pty.{h,cpp}`, `tests/host/test_pty_terminal_wave20.cpp`):** 16-pair `/dev/pts/<id>` pool, `PtyTermios` (`ICANON`/`ECHO`/`ISIG`/`ICRNL`/`ONLCR`), `TIOCSWINSZ`/`SIGWINCH`, and `ConsoleMux` bridge (`PtySelfTest`).
- **Track 15 — I18N Locale Catalog, IME, & Screen Reader (`kernel/i18n/locale_table.{h,cpp}`, `kernel/drivers/input/ime.{h,cpp}`, `kernel/accessibility/screen_reader.{h,cpp}`, `tests/host/test_i18n_ime_a11y_wave20.cpp`):** 5-locale UTF-8 catalog with BCP-47 fallback, dead-key + Romaji-to-Kana IME with candidate list, and 64-node AT-SPI accessibility tree + narrator queue (`I18nImeA11ySelfTest`).
- **Track 16 — Multi-User Session Switch, `duet-pkg`, & RDP Codec (`kernel/security/session_switch.{h,cpp}`, `kernel/fs/pkg_index.{h,cpp}`, `kernel/net/rdp_proto.{h,cpp}`, `tests/host/test_multiuser_pkg_rdp_wave20.cpp`):** Per-session capability/credential isolation, HMAC-verified package index + SemVer topological solver, and RDP X.224/MCS + RLE tile/input PDU codec (`MultiuserPkgRdpSelfTest`).

### Wave 21 — Wiring & Depth Across 16 Max-Fanout Kernel Tracks (2026-12-06)

- **Track 1 — Live UDP/TCP NFSv3 Socket Transport & Portmapper v2 (`kernel/net/nfs_transport.{h,cpp}`, `tests/fuzz/fuzz_nfs.cpp`, `tests/host/test_nfs_transport_wave21.cpp`):** Wires RFC 5531 TCP Record Marking (`NfsTcpFramer`), Portmapper v2 `PMAPPROC_GETPORT` (`RFC 1833`), bounded XID-correlated retransmit `NfsSocketSession` + `MakeKernelNfsNetOps()`, `fuzz_nfs` (21 seeds across 16 selectors), and `NfsTransportSelfTest` (`[nfs-transport-selftest] PASS`).
- **Track 2 — VFS Quota Chokepoint Bridge & CLI Reporter (`kernel/fs/quota_bridge.{h,cpp}`, `kernel/fs/vfs.cpp`, `tests/host/test_quota_bridge_wave21.cpp`):** Wires two-phase `QuotaPreWrite`/`QuotaCommitWrite`/`QuotaAbortWrite` into `VfsWriteNode` (`vfs.cpp`), mount-to-volume bindings, and formatted quota CLI tables (`QuotaBridgeSelfTest`).
- **Track 3 — ACPI `TPM2` CRB Auto-Probe & AES-256-GCM FDE Unseal Engine (`kernel/drivers/tpm/tpm_crb_fde.{h,cpp}`, `tests/host/test_tpm_crb_fde_wave21.cpp`):** Wires `TpmCrbProbeFromAcpiTable`, fail-closed `0xFF`/`0x00` responder detection, `DFDE` v1 header codec, NIST SP 800-38D AES-256-GCM + AAD/anti-rollback epoch & PCR policy `FdeProvisionRootKey`/`FdeEvaluateAndUnlock`, and `TpmCrbFdeSelfTest`.
- **Track 4 — Signed ELF64 `.kpatch` Bundle Verifier, Relocator, & KCFI Commit (`kernel/core/livepatch_elf.{h,cpp}`, `tests/host/test_livepatch_elf_wave21.cpp`):** Wires domain-separated RFC 8032 Ed25519 + SHA-256 `.kpatch` verification, W^X `.text.patch` ELF64 `ET_REL` relocator (`R_X86_64_PC32`/`PLT32`/`64`), KCFI + quiescence transaction rollback, and `LivepatchElfSelfTest`.
- **Track 5 — `/sys/fs/cgroup` v2 Pseudo-FS & Linux RT Sched Adapter (`kernel/proc/cgroup_fs.{h,cpp}`, `tests/host/test_cgroup_fs_wave21.cpp`):** Implements 12 cgroup v2 control files over `CgroupTable` + `SliceWriter`, strict path containment, and `SCHED_FIFO`/`SCHED_RR` Linux syscall adapter (`CgroupFsInit`/`CgroupFsSelfTest`).
- **Track 6 — Folded Flamegraph / Top-K / Heartbeat Perf Reporter & A/B Checkpoint I/O (`kernel/diag/perf_report.{h,cpp}`, `kernel/diag/heartbeat.cpp`, `kernel/proc/checkpoint_io.{h,cpp}`, `tests/host/test_checkpoint_perf_wave21.cpp`):** Adds root-to-leaf folded flamegraph formatter, integer top-K hotspot table, sample-gated `[kheartbeat] perf ...` emission, A/B slot CRC32-verified VFS checkpoint staging/rollback, and `CheckpointPerfCliSelfTest`.
- **Track 7 — Win32 `user32` Controls Kernel Dispatch & Process Cleanup (`kernel/subsystems/win32/controls_dispatch.{h,cpp}`, `kernel/proc/process.cpp`, `tests/host/test_controls_dispatch_wave21.cpp`):** Adds spinlock-guarded generation-tagged menu/dialog/scrollbar/thread-queue kernel dispatch with strict same-PID isolation, process-exit reaping (`ControlsCleanupProcess`), and `ControlsDispatchSelfTest`.
- **Track 8 — Per-RT Vulkan Depth Pool, Multi-Format Image Conversion, & D2D Command-List Bridge (`kernel/subsystems/graphics/{vk_depth_rt,d2d_bridge}.{h,cpp}`, `tests/host/test_d2d_vk_depth_wave21.cpp`):** Adds inline D16/D24 + external depth pools for all 8 `VkCompareOp` modes, overflow-checked multi-format conversion, validated `D2dCommandList` + blit bridge, and `D2dVkDepthSelfTest`.
- **Track 9 — HID Precision Touchpad Descriptor/Bit Decoder & Compositor Gestures (`kernel/drivers/input/touchpad_hid.{h,cpp}`, `tests/fuzz/fuzz_touchpad.cpp`, `tests/host/test_touchpad_hid_wave21.cpp`):** Parses HID Usage Page `0x0D` TouchPad descriptors dynamically, decodes non-byte-aligned PTP contacts, translates 1F–4F gestures to compositor actions, adds `fuzz_touchpad` (9 seeds) and `TouchpadHidSelfTest`.
- **Track 10 — Multi-Job IPP/USB Print Spooler & UVC Frame-Buffer Ring (`kernel/net/print_spooler.{h,cpp}`, `tests/fuzz/fuzz_ipp.cpp`, `tests/host/test_print_spooler_wave21.cpp`):** Implements 16-job / 4-printer RFC 8010/8011 IPP spooling + `SOFT_RESET` recovery, 4-slot UVC frame staging ring, `fuzz_ipp` (17 seeds), and `PrintSpoolerSelfTest`.
- **Track 11 — SDHCI Block Adapter & PCIe USB4 NHI Bridge (`kernel/drivers/storage/sdhci_blk.{h,cpp}`, `kernel/drivers/usb/usb4_pci.{h,cpp}`, `tests/host/test_sdhci_usb4_bus_wave21.cpp`):** Bridges `SdhciController` + ADMA2 + WP/eject handling to `BlockOps` and enumerates PCIe `0x0C/0x03/0x40` USB4 NHI rings (`usb4-nhi` telemetry, `SdhciUsb4BusSelfTest`).
- **Track 12 — `/dev/kvm`-Style VMM Device & Flat Guest Boot Harness (`kernel/virt/vmm_device.{h,cpp}`, `tests/host/test_vmm_device_wave21.cpp`):** Adds ABA-safe VM/vCPU lifecycle, W^X 4 KiB EPT/NPT memory slot manager, VMCS/VMCB validation, flat x86-64 guest execution + MMIO/EPT fault exits, and `VmmDeviceSelfTest`.
- **Track 13 — AArch64 Platform PL011, PSCI v1.0 / SMCCC, & Exception Dispatch (`kernel/arch/aarch64/{pl011_uart,psci_virt,exc_dispatch}.{h,cpp}`, `tests/host/test_aarch64_platform_wave21.cpp`):** Implements freestanding PL011 FIFO/IRQ/MMIO UART, SMCCCv1.2/PSCI v1.0 secondary CPU bring-up, synchronous/IRQ/FIQ exception vector routing, and `Aarch64PlatformSelfTest`.
- **Track 14 — `/dev/ptmx` + `/dev/pts/<N>` Bridge & ConsoleMux Terminal Connector (`kernel/drivers/tty/devpts.{h,cpp}`, `tests/host/test_devpts_wave21.cpp`):** Adds generation-tagged FD/ioctl bridge (`TIOCGPTN`/`TIOCSPTLCK`/`TIOCGWINSZ`/`TIOCSWINSZ`/`TCGETS`/`TCSETS`/`FIONREAD`), strict path parser, `ConsoleMux` terminal lifecycle, and `DevPtsSelfTest`.
- **Track 15 — A11y Compositor Bridge, Per-Session IME Router, & Locale Switcher (`kernel/accessibility/a11y_compositor.{h,cpp}`, `kernel/i18n/ime_input_bridge.{h,cpp}`, `tests/host/test_i18n_a11y_bridge_wave21.cpp`):** Connects AT-SPI tree + narration draining to compositor window lifecycle and localized labels, per-session IME overlay routing, Settings locale synchronization, and `I18nA11yBridgeSelfTest`.
- **Track 16 — Authenticated RDP Tile-Delta Server & Transactional `duet-pkg` Manager (`kernel/net/rdp_server.{h,cpp}`, `kernel/fs/pkg_manager.{h,cpp}`, `tests/fuzz/fuzz_rdp.cpp`, `tests/host/test_multiuser_pkg_rdp_srv_wave21.cpp`):** Adds fail-closed session/cap-gated RDP X.224/MCS server with dirty-tile encoder, SHA-256-verified rollback-safe `PkgDatabase`, `fuzz_rdp` (17 seeds), and `MultiuserPkgRdpSrvSelfTest`.

### Wave 22 — Ring-3 Syscall Wiring, Daily-Driver Hardening, & SMP/xAPIC Fixes (2026-12-07)

- **Track 1 — `sched/reaper` Atomic Dying-Slot Drain + xAPIC ICR Hardening (`kernel/sched/{sched_b2_policy.h,sched.{h,cpp}}`, `kernel/arch/x86_64/lapic.cpp`, `kernel/cpu/ipi_call.cpp`, `kernel/core/main.cpp`, `tests/host/test_sched_reaper_race_wave22.cpp`):** Closes the intermittent `ReaperMain` `0xDEDEDEDE` race by draining `PerCpu::ctxsw_dying_task_to_zombie`, setting `Task::zombie_queued`, pushing onto `g_zombies`, and waking `g_reaper_wq` atomically inside `SchedFinishTaskSwitch` while `g_sched_lock` and `IF=0` remain continuously held; adds `DyingSlotPublish`/`Drain`/`ReaperTeardown` policy helpers and post-SMP `SchedReaperRaceSelfTest` (`[sched-reaper-race-selftest] PASS`); and masks local IRQs across xAPIC MMIO `ICR_HIGH`/`ICR_LOW` writes in `LapicSendIcr` (plus `SpinForCompletion` re-nudge in `ipi_call.cpp`), eliminating an IRQ-induced `ICR_HIGH` clobber that could misroute `0xFA` TLB-reclaim IPIs during `FreeKernelStack`.
- **Track 2 — Sealed Account Persistence Across Boots (`kernel/security/auth.{h,cpp}`, `tests/host/test_auth_persist_wave22.cpp`):** Wires ChaCha20-Poly1305 + Argon2id `/system/secrets/auth.duet` persistence into `AuthInit`, `AuthAddUser`, `AuthDeleteUser`, `AuthSetRole`, `AuthChangePassword`, and lazy migration, with custom persistence backends, fail-closed tamper/wrong-key rejection, and `AuthPersistSelfTest` (`[auth-persist-selftest] PASS`).
- **Track 3 — Live IME & Accessibility Compositor Hooks (`kernel/i18n/live_ui_hooks.{h,cpp}`, `kernel/drivers/input/hid_keyboard.cpp`, `kernel/drivers/video/widget.cpp`, `kernel/core/boot_tasks.cpp`, `tests/host/test_ime_a11y_live_hooks_wave22.cpp`):** Connects live PS/2 + xHCI keyboard input to per-session IME preedit/candidate routing, wires widget focus/window lifecycle into `A11yCompositorBridge` narration draining (gating PC-speaker audio cues until post-selftest), and adds `ImeA11yLiveHooksSelfTest` (`[ime-a11y-hooks-selftest] PASS`).
- **Track 4 — Linux `/dev/ptmx` + `/dev/pts/<N>` Syscall Bridge (`kernel/subsystems/linux/{devpts_linux.{h,cpp},syscall_file.cpp,syscall_io.cpp,syscall_misc.cpp}`, `tests/host/test_linux_devpts_wave22.cpp`):** Binds Linux `openat`/`read`/`write`/`ioctl` (`TIOCGPTN`/`TIOCSPTLCK`/`TIOCGWINSZ`/`TIOCSWINSZ`/`TCGETS`/`TCSETS`/`FIONREAD`)/`stat`/`getdents64`/`dup`/`close` onto `kernel/drivers/tty/devpts` with `DevPtsLinuxSelfTest` (`[devpts-linux-selftest] PASS`).
- **Track 5 — Linux `/sys/fs/cgroup` v2 & RT Scheduler Syscalls (`kernel/subsystems/linux/{cgroup_linux.{h,cpp},syscall_sched.cpp,syscall_file.cpp,syscall_io.cpp,syscall_fs_mut.cpp}`, `tests/host/test_linux_cgroup_rt_wave22.cpp`):** Routes Linux `/sys/fs/cgroup` pseudo-FS ops (`open`/`read`/`write`/`mkdir`/`rmdir`/`stat`/`getdents64`) into `cgroup_fs` and wires `sched_setscheduler`/`sched_getscheduler`/`sched_setparam`/`sched_getparam`/`sched_get_priority_{min,max}`/`sched_rr_get_interval` to `SCHED_FIFO`/`SCHED_RR` (`[cgroup-linux-selftest] PASS`).
- **Track 6 — Win32 Controls Syscall (`SYS_WIN_CONTROLS_DISPATCH = 236`) & `user32`/`comctl32` Thunks (`kernel/subsystems/win32/controls_syscall.{h,cpp}`, `userland/libs/{user32/user32.c,comctl32/comctl32.c}`, `tests/host/test_win32_controls_syscall_wave22.cpp`):** Exposes `ControlsDispatchRegistry` across ring 3 (`SYS_WIN_CONTROLS_DISPATCH = 236`, ops 1..22) for menubars, accelerators, modal dialogs, scrollbars, and `AttachThreadInput` (`[controls-syscall-selftest] PASS`).
- **Track 7 — Direct2D / DirectWrite Syscall (`SYS_D2D_CALL = 237`) & `d2d1`/`dwrite` COM Vtables (`kernel/subsystems/graphics/d2d_syscall.{h,cpp}`, `userland/libs/{d2d1/d2d1.c,dwrite/dwrite.c}`, `tests/host/test_d2d_dwrite_syscall_wave22.cpp`):** Exposes bounded Direct2D/DirectWrite drawing, clip/brush/path ops, text layout, and hit-testing via `SYS_D2D_CALL = 237` backed by `d2d1.dll` and `dwrite.dll` COM vtables (`[d2d-syscall-selftest] PASS`).
- **Track 8 — Checkpoint/Restore (`SYS_CHECKPOINT_OP = 238`) & Live-Patch (`SYS_LIVEPATCH_OP = 239`) Syscalls (`kernel/core/sys_checkpoint_livepatch.{h,cpp}`, `kernel/shell/shell_live_update.cpp`, `tests/host/test_checkpoint_livepatch_syscall_wave22.cpp`):** Exposes cap-gated checkpoint snapshot save/restore/list/verify/remove and signed `.kpatch` verify/stage/commit/revert over syscalls `238`/`239` and the `live-update` shell surface (`[chkpt-livepatch-sys-selftest] PASS`).
- **Track 9 — Transactional `PkgVfsStore`, CRC-32 `installed.db`, & `pkg`/`rdp` Shell Ops (`kernel/fs/pkg_vfs_store.{h,cpp}`, `kernel/shell/shell_pkg_rdp.{h,cpp}`, `kernel/core/boot_bringup.cpp`, `tests/host/test_pkg_rdp_ops_wave22.cpp`):** Wires `PkgDatabase` and `RdpServerSession` onto a RamVol-backed `/var/pkg/{stage,db,installed.db}` transactional store with CRC-32 persistence, rollback on digest mismatch, interactive `pkg`/`rdp` shell commands, and post-`RamVolInit` `PkgRdpOpsSelfTest` (`[pkg-rdp-ops-selftest] PASS`).
- **Track 10 — IPv6 Wire NDP/TCP/UDP Demux & HTTP/1.1 Trailer Hardening (`kernel/net/{ipv6_wire.{h,cpp},ipv6.cpp,http.{h,cpp}}`, `kernel/shell/shell_network.cpp`, `tests/host/test_net_ipv6_http_wave22.cpp`):** Adds IPv6 link-local EUI-64 + RFC 4861 Neighbor Discovery (NS/NA cache with §7.2.5 unknown-NA discard, wired into `Ipv6HandleIncoming`), RFC 8200 extension header & TCP/UDP pseudo-header wire demux, HTTP/1.1 chunked trailer validation & redirect/NUL hardening, `ipv6`/`ndp`/`nfs`/`print` shell commands, and `NetIpv6WireSelfTest` (`[net-ipv6-wire-selftest] PASS`).
- **Track 11 — Desktop Apps Localization, PTY Terminal & Userland Shell (`kernel/apps/{terminal.{h,cpp},notes.cpp,settings_display.cpp,devicemgr.cpp}`, `userland/shell/shell.c`, `tests/host/test_apps_i18n_terminal_wave22.cpp`):** Integrates `i18n::LookupString` localization across desktop apps, wires `Terminal` tabs onto DevPts PTY master handles with duplicate-ownership protection, refines display/device-manager UIs, and adds CRLF/CSI-escape/UTF-8 line editing plus shell builtins in `userland/shell/shell.c`.
- **Track 12 — VFS Path Limits, `Files` Safe Ramfs Delete, & NTFS Self-Test Depth (`kernel/fs/{path_limits.h,vfs.h,ntfs_selftest.cpp}`, `kernel/apps/files.cpp`, `tests/host/test_vfs_files_ntfs_wave22.cpp`):** Centralizes VFS path/component bounds in `path_limits.h`, hardens `Files` ramfs delete with protected-root refusal + canary/suspicious-extension blocking (and pre-clock sound-cue muting in `FilesSelfTest`), and expands NTFS self-test coverage.
- **Track 13 — Win32 IOCP / APC / Fiber Depth (`kernel/subsystems/win32/{iocp_syscall.{h,cpp},apc_syscall.cpp,fiber_syscall.cpp}`, `kernel/proc/process.{h,cpp}`, `userland/libs/kernel32/{kernel32.c,kernel32_fiber.c,kernel32_sync.c}`, `tests/host/test_win32_iocp_apc_wave22.cpp`):** Adds IOCP handle-duplication & bounded drain helpers, alertable `WaitForMultipleObjectsEx`/`SleepEx` APC delivery hardening, and multi-round FLS/fiber teardown synchronization across ring 0 and `kernel32.dll`.
- **Track 14 — PE32 32-Bit Residuals & Wide CRT Formatting (`userland/libs/{kernel32_32/kernel32_32*.c,user32_32/user32_32.c,msvcrt_32/msvcrt_32_wide.c}`, `tests/host/test_pe32_residuals_wave22.cpp`):** Closes remaining 32-bit WoW64 `kernel32_32`, `user32_32`, and `msvcrt_32` wide-char/float formatting gaps.
- **Track 15 — Web Engine JS & Layout Fidelity (`kernel/web/{js/{convert,interp,parser}.cpp,layout.cpp}`, `tests/host/test_web_js_layout_wave22.cpp`):** Deepens JS conversion/expression/interpreter semantics and CSS block/flex/grid/table layout edge cases.
- **Track 16 — Four New libFuzzer Harnesses (`tests/fuzz/{fuzz_kpatch,fuzz_sdhci,fuzz_usb4,fuzz_vmm}.cpp`, `tests/fuzz/seeds/gen_*_seeds.py`, `tests/fuzz/Makefile`, `tools/test/fuzz-all.sh`, `tests/host/test_driver_fuzz_contracts_wave22.cpp`):** Expands the libFuzzer suite from 42 to **46** targets covering signed `.kpatch` ELF64 bundles, SDHCI, USB4 NHI/DROM, and `/dev/kvm`-style VMM inputs.

## How to read the rest of the tree

- `CLAUDE.md` — the authoritative project context, coding standards,
  and anti-bloat guidelines.
- [Architecture Overview](Architecture-Overview.md) — the layering model,
  how a Win32 call travels from the PE's `call qword [iat]` to a kernel
  syscall.
- `kernel/loader/pe_loader.cpp` — PE spawn path with diagnostic
  PeReport.
- `kernel/loader/pe_exports.cpp` — EAT parser.
- `kernel/loader/dll_loader.cpp` — DLL loader and via-DLL resolver.
- `userland/libs/*/` — the userland DLL sources.
- [`reference/Roadmap`](../reference/Roadmap.md) — pending and
  deferred work items grouped by subsystem.


### Wave 23 — Bare-Metal Hardware Readiness, 2016–2026 x86_64 Support, & Software Depth (2026-12-07)

- **Track 1 — AMD `amd::Bringup` P0 Safety Gate, GFX11/GFX12 IP Discovery & >4 GiB GPU Hardening (`kernel/drivers/gpu/{amd_gpu,amd_ip_discovery,gpu,nvidia_gpu}.{h,cpp}`, `kernel/drivers/video/framebuffer.{h,cpp}`, `tests/host/test_gpu_safety_wave23.cpp`):** Fail-closes `amd::Bringup` (`ErrorCode::Unsupported`, zero `mmCP_RB0_*` register writes, zero DMA allocations) on `Gfx11` (RDNA 3), `Gfx12` (RDNA 4 incl. RX 9060 XT / RX 9070), `PreGfx9`, `Unknown`, and `SafeMode`, preserving the UEFI GOP framebuffer fallback; adds read-only 4 KiB window map/unmap IP Discovery parsing (`ProbeIpDiscovery`), >4 GiB BAR0 size hardening, and `nvidia::Probe` MMIO bounds hardening.
- **Track 2 — Bootable UEFI USB Profiles, `BootSafetyPolicy` & Bare-Metal Recon (`kernel/core/{boot_safety_policy.h,boot_cmdline.*,boot_bringup.cpp}`, `boot/{grub/grub.cfg,uefi/{boot_info.h,main.cpp}}`, `tools/image/{build-removable-media.sh,make-usb-profiles.sh}`, `tools/hw-recon/duetos-baremetal-recon.sh`, `tests/host/test_gop_cmdline_wave23.cpp`, `tools/test/removable-media-image-contract.sh`):** Adds `hw-safe=1`, `nomodeset`/`nomodeset=1`, `no-disk-write`/`no-disk-write=1`, `duetos-hw-probe=1`, and `iommu=off|passthrough|strict` parsing with GRUB safe/probe entries, turnkey regular-file image profile builder (`duetos-{node,main,generic,probe}.img`), `[hw-probe]` structured serial summary, and `no-disk-write` fail-closed guards across `block`, `nvme`, `ahci`, `virtio_blk`, `sdhci_blk`, `fat32`, `fat32_selftest`, `duetfs` root-seed, `klog_persist`, `minidump`, and `screenshot`.
- **Track 3 — 2016–2026 CPUID, ACPI/Timer/Topology & PCIe/SMBus/I2C (`kernel/arch/x86_64/{cpu_info,timer,acpi_wakeup}.{h,cpp}`, `kernel/acpi/{acpi,acpi_power}.{h,cpp}`, `kernel/cpu/topology.{h,cpp}`, `kernel/drivers/pci/{pci,smbus_i2c}.{h,cpp}`, `tests/host/test_cpu_pci_hw_wave23.cpp`):** Extends CPUID microarchitecture/feature decoding (Hybrid P/E, AVX-512/AMX/AVX10, Zen 1–5), PCIe ECAM/capability/Resizable-BAR handling, and read-only Intel i801 / AMD PIIX4 SMBus & DesignWare I2C controller probing (`SmbusI2cProbe`, `SmbusI2cSelfTest`).
- **Track 4 — 2016–2026 Wired NICs (`kernel/drivers/net/{intel_wired.{h,cpp},nic_ids.h,rtl8125.{h,cpp},rtl8125_contract.h,net.{h,cpp}}`, `tests/host/test_nic_hw_wave23.cpp`):** Adds `intel_wired` (`I219`, `igb` I210/I211/I350, `igc` I225/I226 2.5GbE contracts and MMIO bring-up/quiesce/health-poll) alongside expanded `nic_ids` and `rtl8125` hardware coverage (unverified on physical silicon pending bare-metal boot).
- **Track 5 — Storage: NVMe 1.2–2.0 Quirks & AHCI/SDHCI (`kernel/drivers/storage/{nvme_quirks.h,nvme.{h,cpp},nvme_ns.h,ahci.{h,cpp},sdhci.{h,cpp},sdhci_blk.{h,cpp}}`, `kernel/drivers/virtio/virtio_blk.cpp`, `tests/host/test_storage_hw_wave23.cpp`):** Adds `NvmeQuirkTable` (`DisableApst`, `NoSanitize`, `CapQueueDepth`, `DisableHmb`, `ForcePmActive`), `NvmeSetNoDiskWrite`/`AhciSetNoDiskWrite`, SMART/health/deadline handling, and controller robustness.
- **Track 6 — USB xHCI 1.0–1.2 Quirks & PTP Touchpad (`kernel/drivers/usb/{xhci_quirks.h,xhci*.{h,cpp}}`, `kernel/drivers/input/touchpad_ptp.{h,cpp}`, `tests/host/test_xhci_hw_wave23.cpp`):** Adds `XhciControllerFamily` quirk table (Intel port routing, AMD port power stabilize, Renesas reset delay), composite HID descriptor hardening, and I2C-HID/USB PTP contact & gesture transport (`TouchpadPtpSelfTest`).
- **Track 7 — IOMMU Policy Modes (`off|passthrough|strict`), GOP Unity Region & S3 Depth (`kernel/drivers/iommu/{iommu,dmar,ivrs,vtd,vtd_paging,amdvi}.{h,cpp}`, `kernel/power/suspend.{h,cpp}`, `tests/host/test_iommu_hw_wave23.cpp`):** Adds `IommuPolicyMode` (`Off`/`Passthrough`/`Strict`), critical UEFI GOP framebuffer unity registration (`IommuRegisterCriticalUnityRegion`), DMAR/IVRS/VT-d/AMD-Vi depth, and ACPI S3 suspend/resume hardening.
- **Track 8 — HDA Codec Quirks & CPU Thermal/RAPL (`kernel/drivers/audio/{hda_codec_quirks.h,hda.{h,cpp},hda_jack*.{h,cpp}}`, `kernel/arch/x86_64/thermal.{h,cpp}`, `kernel/drivers/power/backlight.{h,cpp}`, `tests/host/test_hda_thermal_wave23.cpp`):** Adds `hda_codec_quirks` (Realtek/Conexant/GPU HDMI EAPD, HP-amp, VREF, D0, pin-unmute, and jack-sense auto-switch flags) plus thermal/RAPL/backlight hardening.
- **Track 9 — GPU Telemetry & Signed Firmware Staging (`kernel/drivers/gpu/{gpu_telemetry,amd_cp_ucode,amd_gfx_fw,nvidia_gsp_fw,intel_gsc_fw}.{h,cpp}`, `tests/host/test_gpu_fw_telemetry_wave23.cpp`):** Extends read-only Zen 4/5 & GPU thermal/clock/power telemetry contracts and signed GPU firmware staging validation.
- **Track 10 — SMBus/I2C, TPM 2.0 Vendor Quirks & Intel/AMD NPU Probes (`kernel/drivers/pci/smbus_i2c.{h,cpp}`, `kernel/drivers/tpm/tpm.{h,cpp}`, `kernel/drivers/npu/npu.{h,cpp}`, `tests/host/test_chipset_tpm_npu_wave23.cpp`):** Adds `TpmVendorFamily` (`AMD`, `INTC`, `IFX`, `NTC`, `STM`, `SWTP`) classification and fail-closed read-only PCI discovery for Intel Meteor/Arrow/Lunar/Panther Lake & AMD XDNA NPUs (`NpuCheckWorkloadGate`).
- **Track 11 — IPv6 SLAAC/TCP Wire & HTTP/1.1 Connection Pool/Cache (`kernel/net/{ipv6.{h,cpp},ipv6_wire.{h,cpp},http.{h,cpp},http_pool.{h,cpp},tcp*.{h,cpp}}`, `tests/host/test_net_ipv6_http_wave23.cpp`):** Wires IPv6 SLAAC/wire TCP self-tests (`Ipv6TcpSelfTest`) and HTTP/1.1 persistent connection pooling + RFC 7234 response caching (`HttpConnectionPool`, `HttpPoolSelfTest`).
- **Track 12 — FL-03/04/05 W^X Stateless Shell PTY & Terminal (`userland/shell/shell.c`, `kernel/apps/terminal.{h,cpp}`, `kernel/subsystems/linux/{cgroup_linux.{h,cpp},syscall_io.cpp}`, `tests/host/test_shell_pty_fl03_fl05_wave23.cpp`):** Refactors `userland/shell/shell.c` to eliminate static mutable globals (`g_active_shell_session` removed, single `R+X` `PT_LOAD` verified) and support `--pts <N>` / `DUET_PTS` PTY slave attachment alongside terminal/cgroup fixes.
- **Track 13 — Win32 `GetQueuedCompletionStatusEx` & PE32 Overlapped Parity (`kernel/ipc/iocp.{h,cpp}`, `kernel/subsystems/win32/iocp_syscall.{h,cpp}`, `userland/libs/{ntdll/ntdll_facades.c,kernel32/kernel32_io.c,kernel32_32/{kernel32_32.def,kernel32_32_misc.c},kernelbase/kernelbase.def,common/duet32_gdi_abi.h}`, `tools/build/build-{kernel32,ntdll}-dll.sh`, `tests/host/test_win32_gqcsex_wave23.cpp`):** Wires `NtRemoveIoCompletionEx`, exports `GetQueuedCompletionStatusEx` in `kernel32.dll` and forwards `GetQueuedCompletionStatus*` in `kernelbase.def`, and implements PE32 `GetQueuedCompletionStatusEx`, `GetOverlappedResult`, and `GetOverlappedResultEx` in `kernel32_32`.
- **Track 14 — USB UAS, Bluetooth UART H4/H5 & Class Drivers (`kernel/drivers/usb/{uas.h,btusb.{h,cpp},msc_scsi.{h,cpp},usb_audio.{h,cpp},usb_printer.{h,cpp},uvc.{h,cpp}}`, `kernel/net/bluetooth/btuart.{h,cpp}`, `tests/host/test_usb_storage_bt_wave23.cpp`):** Adds USB Attached SCSI (`uas.h` IU & Pipe Usage 0x24 codec) and Bluetooth UART HCI H4 / Three-Wire H5 framing (`BtUartSelfTest`) alongside USB audio/printer/UVC/SCSI depth.
- **Track 15 — Intel iGPU Gen9–Xe2 Display / Forcewake / GGTT / Power (`kernel/drivers/gpu/{intel_display,intel_forcewake,intel_ggtt,intel_gpu,intel_gpu_cmds}.{h,cpp}`, `tests/host/test_intel_igpu_power_wave23.cpp`):** Extends Gen9–Xe2 / Meteor/Arrow/Lunar Lake forcewake, GGTT, display, and power-well contracts.
- **Track 16 — Coordinator Integration, Portability & Hosted/Static Verification:** Integrated `BootSafetyPolicy`, `SmbusI2c`, `TouchpadPtp`, `BtUart`, `HttpPool`, and `[hw-probe]` in `kernel/core/boot_bringup.cpp`; fixed MSVC `/W4 /WX` portability in `duet32_gdi_abi.h`, `klog_pending_ring.h`, `kernel/util/string.{h,cpp}`, and `tests/fuzz/host_shim/*`; updated stale IDL/bijection (`236` rows), virtio-net-restart, and PE32 overlapped contracts. Real bare-metal validation on Node1 (`Ryzen 7 255` + `RX 9060 XT` + `RTL8125`), Main (`Ryzen 9 9900X3D` + `RTX 5070 Ti`), and commodity x86_64 hardware remains pending physical hardware boot.

### Wave 24 — FL-06 Contract Reconciliation, MSVC `/W4 /WX` Parity, Turnkey USB Profile Verification, & Hardware/Software Depth (2026-12-07)

- **Tracks 1–2 — FL-06 Contract Reconciliation (`tools/test/test-*-contract.py`, `tests/host/test_linux_cgroup_rt_wave22.cpp`):** Reconciled all 14 stale pre-existing contract scripts without weakening invariants (pinning wrapper delegation + extracted helper enforcement across AddressSpace write-lease/reclaim, AP bootstrap stack, `dbg_core` scan, FAT32 empty-write/watchdog, TLB shootdown LIFO, handle reservation/replace, Linux child claim/commit/abort & FD async/transaction pools, service bootstrap activation/live, and renaming a test-only `.sandbox_denials` struct field); `run-contract-tests.py` rose from `128/142` to **`143/143 PASS`** (including new `test-usb-profiles-contract.py`).
- **Tracks 3–4 — Windows MSVC `/W4 /WX` Host Parity & Web/JS Depth (`xhci_{internal.h,xfer,ring,event}`, `pipe_pool`, `kmessage_port`, `rcu.h`, `canary`, `auth`, `persistence`, `random`, `gui_send_service`, `pe_loader`, `duet_math_ieee754.h`, `kernel/web/{stack_guard.h,js/*,layout*}`, `tests/host/test_web_depth_wave24.cpp`):** Ported GCC/Clang atomics, builtins, inline asm, and narrowing warnings across all 23 previously unbuilt Wave <=22 host targets + un-gated `fat32_lfn_mkdir` and `vulkan_spirv_wave13`, lifting MSVC CTest from `319/319` (`289` exes) to **`356/356`** (`326` exes, 0 warnings); also fixed a real pre-existing MSVC no-op spinlock bug in `xhci_internal.h` (`XhciSpinLockGuard`) and added ES2022/2023 JS builtins (`at`/`flat`/`flatMap`/`findLast`/`fromEntries`/`hasOwn`/`is`), iterative DOM/inline walks, `position: sticky` clamping, table `rowspan`, `nowrap`/`justify`, and flex clip sync.
- **Track 5 — Turnkey Regular-File USB Profiles & Bare-Metal Recon (`tools/image/make-usb-profiles.sh`, `tools/hw-recon/duetos-baremetal-recon.sh`, `tools/test/{usb-profiles-smoke.sh,test-usb-profiles-contract.py}`):** Hardened strict regular-file-only device/symlink/FIFO guards, fixed 6 log-classification bugs in `duetos-baremetal-recon.sh`, and verified all four regular-file profiles (`build/usb-profiles/duetos-{probe,node,main,generic}.img`) statically and via temp-copy OVMF QEMU boot + `--log-image` DUETLOGS recon (`fatal=0, errors=0`).
- **Tracks 6–8 — GPU & Display Hardware Prep (`amd_ip_discovery.h`, `amd_gpu*`, `nvidia_gsp_rpc.{h,cpp}`, `nvidia_gpu*`, `intel_guc.{h,cpp}`, `display_connector.{h,cpp}`, `intel_gpu*`, `intel_display*`, `modeset*`, `test_{amd_ip_pm4_sdma,nvidia_gsp_rpc,intel_guc_modeset}_wave24.cpp`):** Added overflow-checked AMD IP Discovery GC/SDMA/DCN/PSP offset resolution + PM4/SDMA v5/v6 ring encoders (keeping `amd::Bringup` strictly fail-closed on GFX11/GFX12), OpenRM-aligned NVIDIA multi-page wrapping `cmdq`/`msgq` + WPR2/Radix-3/LibOS + 8 typed RPC codecs (observation-only on real hardware), and Intel Gen12+/Xe2 `XY_FAST_COPY_BLT`/GuC CTB/ADS/LRC + DPCD CR+EQ link training, Pipe/HDMI timing/AVI InfoFrame, and 4-connector HPD failover.
- **Tracks 9–10 — IOMMU `intremap`/Domains & UEFI S3/S0ix Power (`kernel/drivers/iommu/{iommu,vtd,vtd_paging,amdvi}.{h,cpp}`, `boot/uefi/main.cpp`, `kernel/arch/x86_64/acpi_wakeup.{h,cpp}`, `kernel/power/{suspend,s0ix_state}.{h,cpp}`, `kernel/acpi/{acpi_power,ec}.{h,cpp}`, `test_{iommu_intremap_domains,power_s0ix_uefi_s3}_wave24.cpp`):** Added unified per-device DMA isolation domains with RMRR/IVMD unity-pinning/unmap refusal + VT-d and AMD-Vi interrupt-remapping table managers and remappable MSI/IOAPIC encoders; added read-only UEFI FACS/low-page S3 probe, 32-vs-64-bit waking-vector planner, `S0ixStateMachine` (`_DSM` LPS0 + MWAIT + wake mask + veto rollback), and storm-protected ACPI EC `_Qxx` routing.
- **Tracks 11–12 — Wi-Fi DMA + WPA3-SAE & Bluetooth 4.2–5.4 Depth (`iwlwifi_{rings,upload}.{h,cpp}`, `kernel/net/wireless/{eapol,wpa3_sae}.{h,cpp}`, `kernel/net/bluetooth/{l2cap,hid,a2dp}.{h,cpp}`, `test_{wifi_dma_wpa3_sae,bt_l2cap_hid_a2dp}_wave24.cpp`):** Added multi-TB scatter-gather TFD builder, Legacy32 + Modern64 RBD completion drain, DMA FW chunk staging, freestanding WPA3-SAE Dragonfly (NIST P-256 H&P + RFC 9380 H2E + Anti-Clogging + RFC 4493 AES-128-CMAC EAPOL AKM `00-0F-AC:8`), L2CAP LE Credit-Based segmentation/reassembly & ERTM CRC-16 sliding window, Classic HID dual-channel Control/Interrupt + NKRO/mouse/gamepad decoders, and AVDTP v1.3 (`GET_ALL_CAPABILITIES`/`RECONFIGURE`/`DELAYREPORT`/AAC) + RTP/SBC jitter pacer.
- **Tracks 13–16 — Vulkan/D3D11/OpenGL32, HDMI/UAC2 Audio, & Win32/Linux/x86_64/Sched Depth (`graphics_vk*`, `userland/libs/{dx_raster.h,d3d11,opengl32,advapi32,kernel32_32,msvcrt_32,user32_32}`, `hda_hdmi.{h,cpp}`, `usb_audio.{h,cpp}`, `sched_b2_policy.h`, `spi_flash.{h,cpp}`, `cpu_sensor_math.h`, `cgroup_linux.{h,cpp}`, `pidfd_splice.cpp`, `test_{vulkan_varying_tex,d3d11_opengl32,hda_hdmi_uac2,win32_linux_sched_hw}_wave24.cpp`):** Added Vulkan perspective-correct varying interpolation, multi-set UBO reads, nearest/bilinear 2D texture sampling & `RGBA8_SRGB`/`RGB565` formats; D3D11 real DSV + COM refcounting + top-left quad fill rule + OpenGL32 perspective UV/textures/separate blend; HDA HDMI/DP ELD v2 + DIP InfoFrame + PCM resampler/downmixer + UAC 2.0 `CS_SAM_FREQ_CONTROL`/Q8.8 volume/isoch pacer; Win32 ETW/RRF_NOEXPAND/SIDs/Latin-1 NLS/multi-monitor table; Linux cgroup v2 `memory.events`/`pids.events`/`io.max` & splice validation; read-only ICH9 RCBA SPIBAR + AMD Zen `Tctl->Tdie` offset table; and hybrid Intel P/E + AMD X3D V-Cache scheduler placement policy. All Wave 24 hardware-prep paths are verified in hosted CTests and QEMU/OVMF (`TCG`) only — physical bare-metal silicon boots remain `[HW-GATED]`.

### Deep pass wave 2 (2026-12-12)

- **Sealing slice 4 — durable sealed auth store (`kernel/security/seal_{key,store,boot,console}.{h,cpp}`, `kernel/fs/system_volume.cpp`, `tests/host/test_seal_{key,lookup,boot}_s4.cpp`, `tests/host/test_auth_sealed_s4.cpp`, `tools/test/seal-passphrase-smoke.sh`):** Accounts persist across boots on the install-recorded system volume (`AUTH.DUE`), sealed under a per-install root key (`SEALKEY.DAT`: TPM PolicyPCR, or a boot passphrase on TPM-less machines) with a TPM NV rollback counter. The design is fail-closed (RAM-only, never the public-key store). Seal files are read through a strict tri-state root lookup, and an operator re-provision (`sealkey=reprovision` + REPROVISION on the local keyboard) is the only way to start over.
### Fleet 2026-12-19 (L18)

- **First real removable-media path -- SDHCI on PCI (`kernel/drivers/storage/sdhci_pci.{h,cpp}`, `sdhci.cpp`, `tests/host/test_sdhci_pci.cpp`, `tools/test/sdhci-pci-smoke.sh`):** SD host controllers (class 08h/05h) bind to the block layer as `sdN` through a bounce-only DMA window with a shadow ADMA2 table, under their own IOMMU domain. The first run against QEMU's `sdhci-pci` + `sd-card` (the driver had only seen its synthetic card) found CMD6 sent without Data Present, which left the card in its sending-data state; CMD6 is now a 64-byte PIO data command whose switch status is honoured.

### GPU / display lane (2026-12-20)

- **virtio-gpu multi-head and hot-plug** — first live producer for the display-connector topology: one connector per scanout, the host's display event polled on the ui-ticker, per-head `GET_EDID`, secondary heads mirror the primary, Settings -> Display lists the heads (`kernel/drivers/gpu/virtio_gpu_heads.{h,cpp}`).
- **GPU driver restart is serialised** — one bounded, recursive drivers/gpu domain lock covers restart, flush, DPMS, modeset and record readers; DPMS is replayed after a restart or modeset.
- **`vkWaitForFences` waits** — timeout and wait-any honoured, `VK_TIMEOUT` reaches the application. **Apple gmux MMIO backlight** implemented (host-tested).

### Fleet 2026-12-20 (L15)

- **USB sticks reachable (L15, 2026-12-20, `kernel/drivers/usb/{msc_bot,msc_usb}.{h,cpp}`, `tests/host/test_usb_msc_bot.cpp`, `tools/test/usb-msc-smoke.sh`):** USB mass storage over Bulk-Only Transport registers `usbmscN` block devices, so GPT / FAT32 and the shell see USB sticks and disks; detach and xHCI restart unregister them.

### Fleet 2026-12-21 (L16)

- **xHCI isochronous transfers, USB Audio playback drain, Bluetooth SCO isoch, and Realtek epatch v1 download (`xhci_isoch.cpp`, `xhci_isoch_encode.h`, `usb_audio_isoch.{h,cpp}`, `sco.{h,cpp}`, `btusb.{h,cpp}`, `btusb_rtl.{h,cpp}`, `tools/test/usb-audio-isoch-smoke.sh`):** Added unified IN+OUT xHCI isochronous endpoints with orphan Transfer Event filtering, wired the 3 x 10 ms USB Audio playback drain task behind an honest `UsbAudioHasActiveOutput()` gate (proven live on QEMU `-device usb-audio`), added Bluetooth SCO isochronous RX/TX transport with async alt selection, and added Realtek epatch v1 synchronous RAM-patch download with lock-free unrelated-detach fast path.

### Fleet 2026-12-21 (L13b)

- **Rust HCI event parser adoption, transport-agnostic `bt_host` + H:4 UART attach, BT security hardening (`db:s17:00`, `gm:s28:00`), and 802.11 CCMP-128 data plane (`kernel/net/hci_rust/`, `kernel/crypto/aes_ccm.{h,cpp}`, `kernel/net/wireless/{ext_iv.h,ccmp.{h,cpp},wnetif.{h,cpp}}`, `kernel/net/bluetooth/{hci_transport.h,acl_ingress.h,bt_host.{h,cpp},btuart_link.{h,cpp},hid.{h,cpp},le_conn.cpp,smp.cpp}`, `kernel/drivers/serial/bt_uart16550.{h,cpp}`, `tools/test/test-hci-rust-adoption-contract.py`):** Ported `hci_rust` to transport-stripped 2-byte HCI events and wired all 6 exports into `hci.cpp` + `bt_host.cpp`; added NIST SP 800-38C AES-CCM, IEEE 802.11-2020 12.5.3 CCMP-128 (default WPA2/WPA3 data plane alongside GCMP-128), and `WNetifCipherFromSuite`; decoupled `bt_host` via `BtHciTransport` + `BtHostDetach` with shared PB START+CONT ACL reassembly and legacy 16550 H:4 UART attach (`bt uart`); and closed `db:s17:00` (adapter-generation HID auth wipe on detach/reattach) and `gm:s28:00` (fail-closed LE encryption drop / failed key refresh teardown).

### Fleet 2026-12-21 (c-pe32-cxx)

- **32-bit programs catch C++ exceptions** (`userland/libs/common/duet_cxx_frame32.h`, `userland/libs/vcruntime140_32/`, `userland/apps/pe32_cxxeh/`, `tests/host/test_pe32_cxx_frame.cpp`) -- `__CxxFrameHandler3` for i386 with destructor unwinding, rethrow and nested catches; the fs:[0] dispatcher no longer stops at 64 frames and suits the C++ runtime linked into /MT programs.

### Fleet 2026-12-23 (c-msi)

- **Simple `.msi` packages install and uninstall** (`userland/libs/msi/`, `msiexec.exe`, `tests/host/test_msi_installer.cpp`): files, registry values and shortcuts of a package without custom actions, and an uninstall that never takes a failed lookup for "not there". See [Windows Installer](../subsystems/Windows-Installer.md).

### Fleet 2026-12-21 (b1-high-memory)

- **All RAM is usable, and caches give memory back** — RAM above 1 GiB has its own kernel map and holds user pages and the page cache (MEM-02); `mm/reclaim` drops unused DLL copies, clean file pages and the old wallpaper before a program is refused memory (MEM-07).

### Fleet 2026-12-24 (owner-choices)

- **A user's programs end with the user's turn at the desktop** (`kernel/proc/desktop_turn.{h,cpp}`, `kernel/core/desktop_logout.{h,cpp}`, `tests/host/test_desktop_turn.cpp`) -- LOG OUT or another account's sign-in at the local console closes them: WM_CLOSE first, the process kill after 5 seconds. A lock keeps them. See [Auth and Login](../security/Auth-and-Login.md#programs-at-a-user-switch).

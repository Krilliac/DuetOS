# PE Loader

> **Audience:** Kernel hackers, PE/Win32 devs, security folks
>
> **Execution context:** Kernel — process context during spawn
>
> **Maturity:** Stage 2 — real-world MSVC PEs load and run

## Overview

The PE loader takes a PE32+ image (validated DOS + NT headers, section
table, data directories) and produces a runnable user process. Stage 2
closed the gaps that prevented real third-party Windows binaries from
loading: forwarder chasing (name-form and ordinal-form), by-ordinal IAT
resolution, binary-search EAT lookup.

## Files

- `kernel/loader/pe_loader.cpp` — main load path
- `kernel/loader/pe_exports.cpp` — `IMAGE_EXPORT_DIRECTORY` parser,
  binary-search export lookup
- `kernel/loader/dll_loader.cpp` — DLL load + per-process DLL table
  (IAT walker + forwarder chase live in this TU and `pe_loader.cpp`)
- `kernel/loader/sxs_dll.cpp` — side-by-side DLL loading (DLLs read off
  a volume rather than embedded in the kernel image)

## Where a DLL Can Come From

Four sources, consulted in this order by `SpawnPeFile` before `PeLoad`
walks the IAT. Every one of them ends up in the SAME `preloaded_dlls`
array, so the import binder has one code path regardless of origin.

| Source | Trust | Gated? | Selection |
|---|---|---|---|
| Preload table (`spawn.cpp`) | kernel image | no — part of the TCB | `kPreloadTable` (32-bit: `kPreloadTablePe32`): essential rows, plus those an import or forwarder needs ([Load Time](Win32-DLLs.md#load-time)) |
| ramfs `/lib/*.dll` | kernel image | no — part of the TCB | every `*.dll` in the directory that is not a row of the table |
| FAT32 `/LIB/*.dll` on volume 0 | operator-curated disk | **yes** | every `*.dll` in the directory |
| The image's OWN directory | guest-writable disk | **yes** | driven by the import table |

The last row is **side-by-side loading** — how essentially all real
software ships. `SpawnPeFile` takes an on-disk origin (volume + path),
derives the directory once, and records it on the `Process`
(`sxs_volume` / `sxs_mount_incarnation` / `sxs_dir`). Both the load-time
import binder and the runtime `SYS_DLL_LOAD_FROM_PATH` (`LoadLibraryW`) read
those fields, so there is a single search path per process rather than a
bind-time and a run-time answer that can disagree. The search and the file
cache stay on that one mount: another disk in the same volume slot has no DLLs
for this process.

Runtime loading is coordinated by `SYS_DLL_LIFECYCLE` (`233`) and
`SYS_DLL_LOAD_FROM_PATH` (`205`) under userland recursive `g_loader_cs`:
the kernel maps the image, patches its IAT against the process's existing
DLL set, records static-TLS pinning and dependency edges (an imported DLL that
forwards exports also keeps the DLLs it forwards to), and publishes
`PendingAttach` rows without holding `dll_load_lock` or `dll_image_lock`
across ring-3 execution. Ring-3 `LoadLibrary*` then invokes TLS
`DLL_PROCESS_ATTACH` callbacks and `DllMain` lock-free, committing on
`TRUE` or rolling back (`DllUnload` + `PeRollbackRuntimeDllTls`) on `FALSE`;
`FreeLibrary` decrements refcounts, runs `DLL_PROCESS_DETACH`, and unmaps
unpinned modules via `DllUnload`. `PeSetupRuntimeDllTls` commits the
main-thread block, maps the calling thread's block and backfills every live
thread, and only then publishes the slot; any failure before the publish
(including one live thread whose block cannot be mapped) unwinds the
unpublished slot through `UnwindRuntimeTlsSlotBlocks` and fails the load, so
a thread created concurrently can never snapshot a descriptor that is then
rolled back, and a retry reuses the slot cleanly. Runtime static-TLS install
and rollback run inside a `TlsLayoutChangeScope`, the busy half of a
`{gen, busy}` layout gate (`proc/tls_layout_gate.h`) guarded by
`static_tls_lock`. While a scope is live no Win32 thread can commit its TLS
build: `DoThreadCreate` (`SetupPerThreadTlsCommitted`) snapshots `gen` with the
gate idle, builds its TEB / TLS array / blocks / trampoline, and records the
commit (the row generation) only if `gen` is unchanged; otherwise it unmaps the
build and rebuilds. The loader therefore fixes up exactly the threads that
committed before its change, plus published threads, and a thread still being
created picks up the final layout itself. The model test
`tests/host/test_tls_layout_gate.cpp` enumerates every interleaving of one
loader against two creators. Remaining GAP (`pe_loader.cpp`): a caller's
rollback after a successful setup (SxS bind failure, image-table full, a
`FALSE` `DllMain` batch) cannot retract TLS callbacks already baked into the
start trampoline of a thread that committed after the publish. PE32 processes
never install a runtime static-TLS slot, so their thread path is ungated. The `customdll2.dll` fixture imports
`kernel32!GetTickCount` and exercises attach/detach/`FALSE`-rollback;
`module_smoke` calls that import through a dynamically resolved export, so a
mapped-but-unbound DLL faults instead of printing the `runtime-dll-iat PASS`
oracle. In the strict QEMU profile the fixture is marked non-essential and
the generic `/lib` fallback excludes all curated-table entries, forcing
`LoadLibraryW` through the runtime map/bind/publish path. The profile
requires both `[dll-load] runtime-map PASS` and the imported-call oracle, so
the preloaded fast path cannot satisfy this test by accident.

Resolution is **import-name driven**, not speculative: only DLLs the
image (or one of its dependencies) actually names are read, so pointing
the loader at a game folder does not drag the folder in. It is also
recursive — a side-by-side DLL's own side-by-side dependencies resolve
— under two hard bounds:

- `kSxsMaxDepth = 6` — the .exe is depth 0.
- `kSxsMaxLoads = 48` per spawn, independent of depth, so a *wide*
  hostile import table is bounded as well as a deep one.

Cycles terminate for free: a name already present in the resolution set
is never read again, and the set is checked before every disk access.

**A built-in DLL comes before a file of its name.** An import of a name in the
preload table is not looked for in the program's folder, whether the EXE or a
DLL beside it imports it, and `/LIB` cannot replace a built-in DLL either; the
built-in one is mapped once the folder was searched
(`BuiltinDllComesFirst` in `dll_preload_policy.h`). `LoadLibrary` of a bare
name follows the same rule. The exceptions:

- `steam_api64.dll` / `steam_api.dll`: the file wins unless `steam_shim=1`;
- an import by alias (`xaudio2_9redist.dll`, `d3dcompiler_43.dll`): a file of
  that name wins, and the DLL that stands in for it is the fallback.
  `LoadLibrary` of an alias returns the stand-in;
- `LoadLibrary` of a path with a folder in it: the file is meant.

### Security contract

A DLL read off a FAT32 volume is guest-writable and executes inside the
process's address space with the process's authority — the same
exposure a disk-sourced `.exe` has. Both disk sources therefore pass
`security::Gate` with `ImageKind::WindowsPE`, exactly as `PeLoad` gates
the `.exe`. Blobs compiled into the kernel image and files under the
trusted ramfs root are part of the TCB and are deliberately not
re-gated (a guard scan per preloaded DLL on every spawn would be pure
cost).

This is observable. Booting `BattleBit.exe` with its real
`UnityPlayer.dll` staged beside it, with the autonomic engine having
escalated the guard to Enforce, produces:

```
[guard] WARN kind=pe name="/UNITYPLA.DLL" findings=0x1
[guard]   - PE_SUSPICIOUS: 2+ injection-family APIs
[guard] prompt timeout: default-deny
[sxs] security guard blocked path="/UNITYPLA.DLL"
```

Everything else fails closed too: the advertised file size is bounded
before any allocation, a short read is refused rather than handed to the
PE parser, the reference-counted byte cache (LRU eviction of unreferenced
entries) has both a slot count (`kCacheSlots = 128`) and a total budget
(`SxsCacheBudgetBytes`: five eighths of what the kernel heap may reach, 80 to
320 MiB), of which one process may use 48 files and four fifths of the bytes
(`kSxsProcessFiles`, `SxsProcessBytes`: 64 MiB on a machine with up to 512 MiB
of memory, 80 MiB from 640 MiB on, 256 MiB from 2 GiB on), so that a program
that loads all it can leaves room for the others,
and a path join that would truncate declines the load instead.

Who holds a cached file (v-cve-win32): each loaded image holds one
reference, and whoever retires the image gives it back, exactly once:
`DllUnload` on every way out (FreeLibrary, a DllMain that refuses, a
failed runtime load), process teardown for the images still registered
(`ProcessReleaseDllImages`), and the spawner for images it mapped but
never registered. Before this nothing gave a reference back, so after 48
different DLL paths every further side-by-side load failed until reboot.
A cached copy is served only while it still is the file on the volume.
It is named by mount, directory slot and slot generation, never by path or
write time (the FAT32 driver does not update write times). Each lookup asks
the directory first: a create, delete or rename gives a new generation. A
write in place or a truncate does not, so the driver reports every change of
a file under the volume's lock (`Fat32RegisterFileChangedHook`, see
[FAT32](../filesystem/FAT32.md)) and the copy is retired before the writer
returns: freed when unused, otherwise found by nobody and freed by its last
holder, whose program goes on with the bytes it has mapped. A change while a
DLL is being read makes the load read it again (four times, then it is
refused); a change of size between the lookup and the read counts as one, so
the first part of a longer file never passes for the whole. GAP: several processes together can still fill the cache. Host
tests: `sxs_cache_fat32` (real FAT32 driver), `sxs_cache_refs`,
`runtime_dll_lifecycle`.

API-set contract names (`api-ms-win-*` / `ext-ms-win-*`) are never taken
to disk. No filesystem, here or on Windows, has a file by those names.

### Short-name fallback

`tools/qemu/make-gpt-image.py` writes 8.3 short names only, so an import
naming `UnityPlayer.dll` will not match a directory entry literally. The
resolver retries against the truncated uppercase form
(`UNITYPLA.DLL`), then against the VFAT forms `UNITYP~1.DLL` to
`UNITYP~4.DLL`. A short name can belong to another file with the same
stem, so a file found this way is used only if the DLL name in its export
directory matches (a file without an export directory is accepted).

## Load Sequence

1. **`PeReport`** (non-streaming / non-emulator spawns): walks every data
   directory, prints section table, lists every imported DLL and function,
   counts base-relocation blocks, counts TLS callbacks. Runs before
   `PeValidate` on those spawns, including images that will be rejected —
   this is the diagnostic that drove the loader's evolution.
2. **Validate**: DOS magic `MZ`, e_lfanew bounds, NT magic `PE\0\0`,
   PE32+ (`0x8664`) or PE32 (`0x014C`) optional-header size and machine.
   A non-empty COM descriptor (data directory 14 with both RVA and size
   non-zero, the CLR header of a managed .NET image) is refused, on the
   executable path only, as `PeStatus::ManagedClrImage`, checked before the
   import/TLS classification so it wins over the `mscoree` import such
   images carry. Only `PeValidate`/`PeStreamValidate` callers see it: spawn
   prints `[ring3] pe reject ... reason=ManagedClrImage` plus a "managed
   .NET image ... no CLR is hosted" line, and the shell `PEEXEC` paths print
   `PEEXEC: NOT A VALID PE: ManagedClrImage`.
3. **Address space**: allocate `mm::AddressSpace`, mirror kernel half.
4. **Preload set**: map the built-in DLLs marked essential and those the
   program needs, and register them in the per-process DLL table
   (`Process::dll_images[]`). `kPreloadTable` lists them, for 32-bit
   programs `kPreloadTablePe32`. The same on every machine;
   `dll-preload=full` maps the whole table. See
   [Load Time](Win32-DLLs.md#load-time). DLL and export counts are in
   Project Statistics in [Home](../Home.md).
   Per-DLL status lives in
   [`Win32-Surface-Status`](../reference/Win32-Surface-Status.md).
5. **Map sections**: each PE section mapped at `ImageBase + VA` with
   flags from `Characteristics` (`MEM_EXECUTE`, `MEM_WRITE`,
   `MEM_READ`). W^X is enforced — a write+execute section is mapped
   writable and non-executable.
6. **Apply relocations**: `IMAGE_REL_BASED_DIR64` (PE32+) and
   `IMAGE_REL_BASED_HIGHLOW` (PE32) entries are applied; `ABSOLUTE` is padding;
   any other type rejects the image. Every block header goes through one
   classifier, `ClassifyPeRelocBlock` in `kernel/loader/pe_reloc_block.h`. The
   two file-bytes walkers (pe_loader `ApplyRelocations`, dll_loader
   `ApplyRelocations`) run the shared `PeWalkRelocBlocks` loop;
   `ApplyRelocationsFromMappedAs` and `ReportRelocs` call the classifier from
   their own loops. An all-zero header ends the list even when
   `DataDirectory[5].Size` covers trailing zero padding. A block is rejected
   when it is under 8 bytes, has an odd size, or overruns the directory, so
   the streaming and in-memory paths accept exactly the same images
   (host test `pe_reloc_block`).
7. **Walk imports**: for each `(dll_name, func_name | ordinal)`:
   - Look up `dll_name` in the per-process DLL table.
   - Resolve the export by name (binary search) or by ordinal
     (direct EAT index).
   - **If the export is a forwarder** (`Dll.Func` or `Dll.#N`),
     recurse through the per-process DLL table. Bounded depth.
   - Patch the IAT slot with the absolute VA of the resolved entry.
   - Limits (`loader/pe_import_limits.h`, shared with the image guard): 128
     DLLs and 16384 functions from one DLL (the rest stay unbound), and 65536
     functions in one table (more fails the load).
8. **Bootstrap heap + main thread**. The main thread's stack is a
   demand-grown reservation sized from the Optional Header — see
   [Ring-3 Stacks](#ring-3-stacks).
9. **Entry**: schedule first user task at
   `ImageBase + AddressOfEntryPoint`.

## Forwarder Chasing

A forwarder export looks like `kernel32.GetProcAddress` or
`kernelbase.#0042`. The IAT-patch step resolves it recursively against
the preloaded set. Both name-form and ordinal-form are supported.
Bounded depth prevents pathological loops.

This was a stage-2 closer — without it, `kernelbase` (44 forwarders to
`kernel32`) couldn't be mapped.

### Lookup budget (v-cve-win32)

The depth limit (4) bounds how long one chain is, not how many chains are
tried: several loaded images may carry one export module name (the name
is in the file, not taken from the file name), and a forwarder that fails
moves on to the next of them at every level. With N such images one
import cost about N^5 export lookups. One top-level lookup now also has
a budget of `4 * images + 64` export-table lookups (`ForwarderBudget` in
`pe_loader.cpp`), shared by all levels, and the any-name fallback asks
each module name once and shares one budget for its whole walk. A search
that runs out resolves nothing and logs `[pe-resolve] export search cut off`:
one WARN per boot, the import names at debug level.

One lookup is bounded too. It is a binary search of the name table; an entry
whose RVA points nowhere is skipped, 64 per lookup at most, and then the name
counts as not found (`PeExportLookupName`). Before, one bad entry made every
lookup read the whole table, up to 65536 names, under `dll_image_lock`. Host
tests: `pe_forwarder_budget`, `pe_export_damaged_names`.

## By-ordinal IAT Resolution

PE imports can reference an export by ordinal rather than name:
`IMAGE_IMPORT_BY_NAME` vs `IMAGE_ORDINAL_FLAG`. The loader handles
both — by-ordinal lookups index directly into the preloaded EAT.

Stage 2 closer; before this, MSVC binaries that import by ordinal
would fail at the IAT-patch step.

## EAT Binary Search

`PeExportLookupName` is binary-search (the EAT's name-pointer table is
sorted lexicographically). For DLLs with hundreds of exports
(`kernel32` has 155, `ntdll` has 114) this matters at spawn time.

## Stub Markers

Anywhere the loader takes a "good enough for v0" shortcut is marked
with `// STUB:` or `// GAP:`. See
[Logging and Tracing](../kernel/Logging-And-Tracing.md) for the
convention.

## Naming an Unresolved Import at Call Time

An import the loader cannot resolve is bound to the shared miss-logger
thunk in the Win32 stubs page: called as a function it returns 0, and
emits one line naming what was called and from where.

```
[win32-miss] fn="UnityMain" slot=0x140edb210 called-from=0x140ed11f2 in-module=0x140ed0000
```

The thunk itself does nothing but pass its own return address to
`SYS_WIN32_MISS_LOG`. **The decode from that return address back to an
IAT slot lives in the kernel**, not in the stub page's hand-assembled
bytes, so it can read the call site through `mm::CopyFromUser`, validate
each step, and report a failure instead of guessing. Recognised shapes:

| Call site (ends at return address) | IAT slot |
|---|---|
| `[48] FF 15 disp32` — `call qword [rip+disp32]` | `ret + disp32` |
| `E8 rel32` — `call rel32` into a jump thunk | decode the thunk (below) |

| Import thunk | IAT slot |
|---|---|
| `48 FF 25 rel32` (7 bytes — what real MSVC output uses) | `thunk + 7 + rel32` |
| `FF 25 rel32` (6 bytes) | `thunk + 6 + rel32` |

A decoded slot must be 8-byte aligned or it is discarded — an
unaligned result is not an IAT slot whatever the opcodes said.

When no shape matches, the line carries `undecoded="<reason>"` and
**no** slot address. That is deliberate: some shapes are genuinely
unrecoverable from a return address alone (a tail `jmp` through the
IAT leaves the caller's caller's return address on the stack;
`call rax` leaves no displacement to read). Reporting them as
unrecoverable is worth more than a plausible wrong address — a wrong
one previously sent an investigation to an unrelated subsystem. See
Design-Decisions, "an unresolved-import miss is decoded in the kernel,
and never guessed".

A decoded slot that is absent from the process's staged-miss table is
also called out explicitly rather than collapsing into `<unmapped>`;
the usual cause is a slot belonging to a DLL (only the EXE's own imports
are kept), or a list that overflowed (`Process::kWin32IatMissCap`, 128).

The list belongs to one load: `SpawnPeCommon` allocates a
`PeIatMissTable`, passes it to `PeLoad` / `PeLoadStream` and hands it to
the new process with `PeLoadDrainIatMisses(proc, table)`. It used to be a
global that two spawns running at once shared without a lock (mixed
entries, and a possible write one entry past it). DLL binding passes no
list. Host test: `pe_iat_miss_owner`.

## API-Set Contracts

`api-ms-win-*` and `ext-ms-win-*` names are contracts, not files — no
such DLL exists on Windows either. `kernel/loader/apiset_static.cpp`
rewrites them to the host DLL that really exports the functions, on
both the import-binding path and the runtime `LoadLibrary` path.

A contract that is **not** in the table returns NULL, and says so:

```
[dll-load] api-set contract has no host (returning NULL, as Windows does) name="api-ms-win-appmodel-runtime-l1-1-2"
```

That is the correct answer rather than a shortfall — callers probe
contracts precisely so they can run on Windows builds that predate
them. A contract is added to the table only when we ship a host that
actually exports its functions; see Design-Decisions, "an api-set
contract with no host returns NULL, not a fabricated mapping".

Each row is a full contract head that ends in its level tag `-l<N>`
(for example `api-ms-win-core-com-l1 -> ole32.dll`). The lookup folds
ASCII case, drops `.dll` and at most two trailing `-<digits>` groups,
then binary-searches the head, so a bare area head such as the old
`api-ms-win-core-com` row could never match a real import. Host:
`tests/host/test_apiset_static.cpp` (table shape, every row reachable
under `.dll` / upper-case / versioned names, lookups checked against a
linear oracle). Boot: `ApiSetSelfTest`.

## Ring-3 Stacks

The main thread's ring-3 stack is a **demand-grown reservation**, laid
out and clamped by `core::UserStackPlan`
(`kernel/proc/user_stack.h`) from the image's own Optional Header:

| Field | Source | Clamp |
|-------|--------|-------|
| reservation size | `SizeOfStackReserve` (offset 72; u32 for PE32, u64 for PE32+) | `[64 KiB, 4 MiB]` |
| initial commit | `SizeOfStackCommit` (offset 76 / 80) | `[2, 16]` pages |

The layout grows downward from `core::kUserStackTopVa` (0x7FFE0000,
immediately below `KUSER_SHARED_DATA`):

```
guard_lo        reserve_lo         commit_lo            top
   |                 |                  |                |
   [  guard region ][ reserved, uncommitted ][ committed ]
    4 pages, fatal    grows a page per #PF     mapped at load
```

`PeLoad` commits only `[commit_lo, top)`. Everything below is address
space until the thread touches it. The ring-3 `#PF` path in
`kernel/arch/x86_64/traps.cpp` calls `core::UserStackServiceFault`
BEFORE the `IsolateTask` policy and before Win32 SEH delivery, because
a growable fault is not an error.

**The growth condition is deliberately narrow.** All four must hold:

1. the fault is not-present (a protection fault on a committed stack
   page is a real error);
2. `reserve_lo <= cr2 < commit_lo`;
3. `commit_lo - cr2 <= 4096` — the fault names the page *immediately*
   below the committed edge. A fault that skips uncommitted pages is a
   wild pointer, not a stack probe;
4. `reserve_lo <= rsp <= top` — the faulting thread is the one running
   on this stack.

Anything else falls through to the existing behaviour untouched. The
tempting phrasing of (4) is "the access is below rsp", and it is
**wrong**: only `push`/`call` fault below rsp; a prologue that has
already done `sub rsp, N` writes at `[rsp + k]`, so cr2 is at or above
rsp. Condition (4) as written is also what makes the whole path
lock-free — every other thread runs on the thread-stack arena at
0x68000000, far below `reserve_lo`, so no other thread can ever
satisfy it and the main thread is the sole writer of `commit_lo`.

**The guard region stays fatal.** A fault in `[guard_lo, reserve_lo)`
returns `Guard`, never `Grow`: the kernel emits
`[W] mm/ustack : *** RING-3 STACK OVERFLOW ***`, fires the
`mm.user_stack_guard_hit` probe, and delivers `STATUS_STACK_OVERFLOW`
(0xC00000FD) rather than a generic access violation. As Windows does,
the guard region is committed *once* at that moment so the thread's
`__except` handler has somewhere to run — it is a one-shot, the
overflowing recursion still dies, and a second runaway walks below
`guard_lo` into unmapped space and takes the ordinary task-kill. Four
pages, because a single page ran out inside
`KiUserExceptionDispatcher` and the second fault killed the thread
before the exception could be reported.

Exception delivery can itself be the thing that needs a page:
`Win32DeliverException` writes the `EXCEPTION_RECORD` + `CONTEXT` onto
the faulting thread's own user stack via `mm::CopyToUser`, which
pre-checks accessibility and returns false rather than faulting. It
therefore calls `core::UserStackCommitRange` first.

Proofs: `tests/host/test_user_stack.cpp` (classifier, exhaustive),
`userland/apps/stackgrow_smoke` (live growth past 512 KiB, battery row
`ring3-stackgrow-smoke`), and `userland/apps/stackguard_smoke` (live
guard hit; battery row `ring3-stackguard-smoke`, `expects_verdict =
false` because it dies by design).

## Known Limits / GAPs

- **GAP: managed (.NET) images are refused, not run.** Directory 14 is
  only checked on the executable-validation path (`PeValidate` /
  `PeStreamValidate`, via `ClassifyPeDataDirs(..., reject_managed=true)`).
  Every other helper (`PeResolveImportsForLoadedImage`, `PeEnumImportDlls`,
  TLS setup, `PeIsPe32` and friends) deliberately keeps the native
  classification, and `DllLoad` does not check directory 14 either, so a
  mixed-mode (C++/CLI) DLL keeps native mapping and import-binding behavior
  on the `LoadLibrary`, side-by-side and preload paths: unresolved CLR
  imports hit generic miss handling returning `0` (logging `[win32-miss]`,
  which may show `<unnamed>` for runtime-loaded DLLs) or fail during
  load/init — neither a dedicated CLR diagnostic nor a fault is guaranteed.
  The check is only "RVA and size both non-zero"; a
  directory 14 with a zero field, or an image declaring fewer than 15
  directories, is treated as native. No CLR is hosted (see Roadmap: .NET /
  CLR hosting).
- **Secondary thread stacks** grow on demand inside their reservation,
  with guard pages and an unmapped gap between slots.
- **Exceptions.** A fault is delivered to `ntdll`; the process is killed
  only when no handler takes it or `ntdll` is not mapped.
- **A 32-bit `LoadLibrary` only finds DLLs that are already mapped.**
  `kernel32_32` answers it with `GetModuleHandle`, so it neither loads a file
  nor runs `DllMain`. `CoCreateInstance` in `ole32_32` does reach
  `SYS_DLL_LOAD_FROM_PATH`, which maps and binds the DLL and does not call its
  `DllMain`: the caller has to, and `ole32_32` does not.
- **Side-by-side DLL bytes stay while an image uses them.** `DllImage`
  borrows its `file` pointer and the parsed export table points into that
  buffer, so each image holds one reference on the cached copy. `DllUnload`,
  a failed spawn or process teardown drops it. An unused copy stays as a
  warm hit until the cache needs room or memory reclaim takes it.
- **TLS callbacks on DETACH**: `DLL_PROCESS_ATTACH` and
  `DLL_THREAD_ATTACH` are both delivered for the executable's TLS callback
  array (see
  [TLS](#tls-static-data-and-callbacks) below). No module's TLS callbacks
  run for `DLL_THREAD_DETACH` (thread exit calls only `DllMain`), and the
  executable's callbacks do not run for `DLL_PROCESS_DETACH`. DLL callbacks
  do run `DLL_PROCESS_DETACH` on `FreeLibrary` and load rollback. A CRT that
  frees per-thread state in its detach callback leaks it.
- **VC6-form delay-load descriptors** (`dlattrRva` clear, fields are
  absolute VAs rather than RVAs) are skipped rather than bound. No
  linker since VC7 emits that form.
- **Delay-load unload** (`__FUnloadDelayLoadedDLL2`) is not supported;
  the descriptor's `rvaHmod` slot is left at zero because eager
  binding means the image's helper never populates it.
- **Bound imports**: the `IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT` directory
  is silently ignored. Bound imports are an optimisation that
  embeds resolved addresses for a specific DLL build; safe to skip
  because the eager-import walk re-resolves them, but the loader
  does not validate that the bound timestamps still match.
- **Subsystem field**: the optional header `Subsystem` field
  (`IMAGE_SUBSYSTEM_WINDOWS_GUI` / `_CUI` / `_NATIVE`) is not
  inspected. Both GUI and console binaries are loaded identically;
  `user32`/`kernel32` thunks decide their own behaviour. Native
  subsystem PEs (`smss.exe`-class) are out of scope for v0.
- **`IMAGE_DLLCHARACTERISTICS_NX_COMPAT` bit**: not consulted —
  W^X is enforced unconditionally for every PE regardless of the
  bit. This is stricter than Windows; PEs that incorrectly omit
  the bit still get NX. Recorded for the audit trail, not as a
  fix target.
- **CFG (Control Flow Guard)**: `__security_cookie` is seeded
  (`SeedSecurityCookie` at `pe_loader.cpp:773`) but the
  `GuardCFFunctionTable` is not loaded — indirect calls land
  without CFG validation.
- **Resource section**: mapped read-only but not interpreted — the
  resource APIs (`FindResource`, `LoadIcon`, etc.) walk the section
  themselves. The spawn path extracts `RT_MANIFEST` (type 24) from
  the raw PE file before mapping and parses it for execution level,
  DPI awareness, long-path awareness, and SxS dependency names
  (`kernel/loader/manifest.h` + `manifest.cpp`).
- **PEB / PEB_LDR_DATA**: the loader populates a minimal v0
  scaffolding inside the TEB page (`pe_loader.cpp` step 4b for
  PE32+) — `gs:[0x60]` -> PEB at TEB+0x100, `PEB.Ldr` at
  PEB+0x20 -> PEB_LDR_DATA at TEB+0x200 with `Length=0x58`,
  `Initialized=1`, and three circular-empty
  `LIST_ENTRY` heads. This is what every loader-walking
  helper stamped by MSVC actually reads (the Unity launcher's
  `mov gs:0x60, %rax; mov 0x20(%rax), %rcx; cmp ebx, 0x8(%rcx)`
  pattern faulted at cr2=0x20 / 0x08 before this landed).
  Real `ImageBaseAddress`, `ProcessParameters`, and the loaded-
  module list itself are NOT populated — anything that iterates
  the list immediately wraps back to the head, the documented
  "no DLLs loaded" state. Adding a non-empty module list is a
  follow-on when a PE that needs `GetModuleHandle` walks for
  itself surfaces.

See [History](../getting-started/History.md) Phases 4-6 for the loader's
evolution.

## Related Pages

- [Win32 PE Subsystem](Win32-PE-Subsystem.md)
- [Win32 DLLs](Win32-DLLs.md)
- [Win32 Surface Status](../reference/Win32-Surface-Status.md#vcruntime140dll--330-loc) — `vcruntime140` FH3 / compressed FH4 C++ EH personality (`__CxxFrameHandler3`, `__CxxFrameHandler4`)
- [Memory Management](../kernel/Memory-Management.md) — `AddressSpace`
- [Process Model](../kernel/Process-Model.md)
- [W^X / NX Enforcement](../security/WX-Enforcement.md)

## TLS: static data and callbacks

`IMAGE_DIRECTORY_ENTRY_TLS` (directory 9) is fully handled by
`SetupStaticTls` in `kernel/loader/pe_loader.cpp`. Per process:

1. The `.tls` template (`StartAddressOfRawData .. EndAddressOfRawData`)
   plus `SizeOfZeroFill` zero bytes is copied into a fresh block at
   `0x72000000`, capped at 64 pages.
2. A slot-array page at `0x71000000` gets `slot[0]` = that block, and
   `TEB.ThreadLocalStoragePointer` (`gs:[0x58]`) points at the array —
   which is exactly what compiler-emitted `__declspec(thread)` access
   dereferences.
3. `AddressOfIndex` is written with 0 (single module). The VA is
   bounds-checked against the image extent first, so a hostile TLS
   directory cannot aim that four-byte write at the image's own R-X
   `.text`, the TEB, or the proc-env page.
4. If `AddressOfCallBacks` is a non-empty NULL-terminated array (capped
   at 16 entries), an R-X page at `0x73000000` is filled with a
   generated trampoline that calls each callback with the Win64 ABI
   (`rcx=image_base, rdx=DLL_PROCESS_ATTACH, r8=0`) and then jumps to
   the real entry point. `PeLoadResult::entry_va` becomes the
   trampoline, so the callbacks run **in ring 3, in the target
   process** — the kernel never calls a guest function pointer.

`SYS_THREAD_CREATE` (`kernel/subsystems/win32/thread_syscall.cpp`)
replicates the template per thread and generates the same shape of
trampoline with `rdx=DLL_THREAD_ATTACH`.

**Evidence:** `userland/apps/tls_pe/tls_pe.c`, spawned as
`ring3-tls-pe` under the `pe-hello` smoke profile. It asserts the
callback ran before the entry point, the template survived the copy,
a worker thread got its own block, `DLL_THREAD_ATTACH` was delivered,
and the two threads' blocks are independent — printing
`[tls_pe] RESULT PASS`.

## Delay-load imports

`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT` (directory 13) is bound
**eagerly at load**, by `ResolveDelayImports` in
`kernel/loader/pe_loader.cpp`. The descriptor walk itself lives in
`kernel/loader/pe_delay_import.h` — a pure, allocation-free header so
it can be driven from a hosted test and from the PE fuzzer.

A delay-load call site is `call [__imp_Foo]` through a slot in the
image's delay IAT, structurally identical to a static import. What
differs is who fills the slot: normally the linker seeds it with the
address of its own `__tailMerge` stub, and the first call goes through
the image's statically-linked `__delayLoadHelper2`. DuetOS fills the
slot first, through the **same** resolution ladder a static import
uses (`BindImportSymbol`), so the helper never runs. See
[Design-Decisions](../reference/Design-Decisions.md) for why eager
binding was chosen over making the helper path work.

Failure policy deliberately differs from the static path:

| Condition | Static imports | Delay imports |
|---|---|---|
| Table / descriptor out of bounds, name unterminated, IAT slot outside the image | fail the load | fail the load |
| Symbol unresolvable (fail-closed gate refused it) | fail the load | skip the slot, leave the linker's thunk |

Skipping returns the image to exactly the state its linker built, which
is what Windows does too — a delay-loaded DLL that is never called must
not stop the image loading. Every skip is logged as
`[pe-delay] refused <dll>!<fn>`, and misses that reach a catch-all are
staged into the same `[win32-miss]` slot-name table and fix-journal that
static imports use.

**Evidence:** `userland/apps/delayload_pe/delayload_pe.c`, spawned as
`ring3-delayload-pe` under the `pe-hello` smoke profile. It is linked
with `lld-link /delayload:user32.dll` and supplies its own
`__delayLoadHelper2` as a **tripwire** rather than a resolver, so a
loader that failed to bind is caught instead of being papered over. It
asserts that the delay IAT slot points outside the image before the
first call, that the delay-loaded calls return user32's real values,
and that the helper was never invoked — printing
`[delayload_pe] RESULT PASS`.

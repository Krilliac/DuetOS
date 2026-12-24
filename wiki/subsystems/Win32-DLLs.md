# Win32 Translator DLLs

> **Audience:** PE/Win32 devs, DLL authors
>
> **Execution context:** Userland — DLLs run in the target process's user-mode context
>
> **Maturity:** the preload set is `kPreloadTable` (32-bit:
> `kPreloadTablePe32`) in `kernel/proc/spawn.cpp`; counts are in Project
> Statistics in [Home](../Home.md). Under emulation a non-essential entry
> loads only if the exe or a DLL beside it imports it

## Overview

The Win32 user-mode DLLs in `userland/libs/` are **translators** that
adapt the Win32 ABI shape to DuetOS's native `int 0x80` syscall ABI.
They are *not* parallel subsystems — there is one TCP stack in the
kernel, one VFS, one registry, one window manager. The DLLs marshal
Win32 calls into syscalls and trust the kernel's return.

## DLL Inventory

The full list is `kPreloadTable` in `kernel/proc/spawn.cpp`. The core
groups:

| Group | DLLs |
|-------|------|
| Foundation | `ntdll`, `kernel32`, `kernelbase`, `advapi32`, `msvcrt`, `vcruntime140`, `msvcp140`, `ucrtbase`, `dbghelp` |
| Windowing / GDI / theming | `user32`, `gdi32`, `comctl32`, `comdlg32`, `dwmapi`, `uxtheme` |
| Path / shell / version | `shlwapi`, `shell32`, `ole32`, `oleaut32`, `version`, `setupapi`, `userenv`, `wtsapi32`, `psapi` |
| Networking | `ws2_32`, `iphlpapi`, `wininet`, `winhttp`, `crypt32`, `secur32` |
| Crypto / RNG | `bcrypt` |
| Multimedia | `winmm`, `dsound`, `xaudio2_8`, `xinput1_4` |
| DirectX surface | `d3d9`, `d3d11`, `d3d12`, `dxgi`, `d2d1`, `dwrite`, `dinput8`, `ddraw`, `d3dcompiler` |
| Vulkan | `vulkan-1` |

DLL and export counts are in Project Statistics in [Home](../Home.md).
The table also holds 2 `customdll*` test fixtures used by the dev-time
export-resolver smoke. For per-DLL drilldown and per-method REAL / GAP /
STUB / MISSING status, see
[`Win32-Surface-Status`](../reference/Win32-Surface-Status.md).

### PE32 (32-bit) variants

32-bit (`i386`) builds live under `_32`-suffixed directories so a
PE32 import table resolves against a matching PE32 image. The kernel
preloads them from `kPreloadTablePe32`.

## Load Time

Every Win32-imports PE process preloads the curated set at spawn on
real hardware. The PE loader maps each DLL into the new process's
`AddressSpace`, applies relocations, and registers the DLL with the
per-process DLL table.

Under `arch::IsEmulator()` an entry marked `essential=false` loads
only when the .exe imports it (`ShouldPreloadCuratedEntryBeforeSxs`,
`kernel/proc/spawn.h`). Each skipped entry saves a page alloc, PE
parse and export walk. On real hardware everything preloads.

This is a deliberate v0 simplification. Lazy
(`LoadLibrary`-on-demand) loading would save frames for small PEs
but complicates the spawn path; the emulator skip-list is the only
trim today.

## Real Implementations Behind the Surface

The DLLs are not flat stubs. Real implementations land per slice:

- **Registry** (`advapi32`): the `Reg*` calls drive the kernel-owned
  registry through `SYS_REGISTRY`; it is writable and persistent. See
  [Win32 Registry](Win32-Registry.md).
- **File I/O** (`ucrtbase`): `fopen` / `fread` / `fseek` / `ftell` /
  `fgets` / `fgetc` / `fclose` wrap a `FILE*` around a real kernel
  handle and route through `SYS_FILE_*`.
- **`printf` family** (`ucrtbase`): real `vsnprintf` + variants with
  `%d/%i/%u/%x/%X/%p/%s/%c/%%` + width + 0-pad + `l/ll/z` modifiers.
- **Environment variables** (`kernel32`): a writable 16-slot
  per-process table seeded with defaults (`kernel32_env.c`).
- **Time** (`kernel32`): `GetSystemTimeAsFileTime`,
  `QueryPerformanceCounter`, `GetTickCount{64}` — HPET-backed,
  100 Hz LAPIC timer.
- **Heap** (`kernel32`, `ucrtbase`): `malloc` / `free` / `HeapAlloc` /
  `HeapFree` reach the kernel heap, a first-fit allocator with an
  address-ordered, coalescing free list that grows to 80 MiB per
  process.
- **Atomics** (`kernel32`): full `Interlocked*` (32-bit and 64-bit)
  via `__atomic_*` intrinsics that compile to single `lock xadd` /
  `lock cmpxchg` / `xchg`.
- **Critical sections + SRW + InitOnce**: real spin-CAS on the
  caller's lock word with `SYS_YIELD` on contention.
- **LastError** (`kernel32`): `GetLastError` / `SetLastError` use a
  scheduler `Task` slot so Win32 threads in the same process keep
  independent error state until the full writable TEB lands.
- **COM runtime** (`ole32`, `oleaut32`): per-thread
  `CoInitializeEx` state, process-local class-factory registration,
  built-in FileOpenDialog / FileSaveDialog / StdComponentCategoriesMgr
  factories, `REGDB_E_CLASSNOTREG` for unknown CLSIDs, and real
  `CoTaskMem*` / BSTR helpers.
- **C++ runtime** (`msvcp140`): the `std::_X*` throw helpers raise real C++
  exceptions through `vcruntime140!_CxxThrowException` (MSVC EH metadata
  built in the DLL, so `catch (const std::exception&)` in a PE matches and
  `what()` works), `std::exception_ptr` (`__ExceptionPtr*`), `std::_Lockit`,
  the `_Mtx_*` / `_Cnd_*` / `_Thrd_*` C threads layer over
  `SYS_WAIT_ON_ADDRESS` / `SYS_WAKE_BY_ADDRESS`,
  and narrow `cout` / `cerr` / `clog` / `cin`. Locale facets remain
  classic-locale shims. Per-export status:
  [Win32 Surface Status](../reference/Win32-Surface-Status.md); the PE-side
  proof is `userland/apps/msvcp_pe` (`[msvcp] RESULT PASS`).

## Threading & Locking Model

Every Win32 DLL runs in the **target PE process's user-mode
context** — there is no kernel context here. Critical sections,
SRW locks, and `InitOnce` are real spin-CAS on the caller's lock
word, yielding via `SYS_YIELD` on contention; they never enter an
IRQ-disabled region. Per-thread state (`GetLastError`, COM
apartment) is kept in a scheduler `Task` slot or a per-thread
block, so concurrent Win32 threads in one process keep
independent error/apartment state. Shared mutable state across
threads goes through a kernel object (`SYS_MUTEX_*`,
`SYS_EVENT_*`, …), never a DLL-private global.

## Capability / Privilege Surface

These DLLs hold **no privilege of their own**. A PE binary reaches
the kernel only through cap-gated syscalls — a write goes through
`SYS_FILE_WRITE` (`kCapFsWrite`), a thread spawn through
`SYS_THREAD_CREATE` (`kCapSpawnThread`), and so on. Any Win32
privilege surface a DLL exposes (`SeDebugPrivilege`, integrity levels,
ACL APIs) is cosmetic except for mapped `AdjustTokenPrivileges`
requests. Those requests route through the kernel token syscall, where
enablement may obtain a bounded broker lease, disablement clears live
authority, and removal lowers the Process capability ceiling
permanently. DLL state itself grants nothing; locked kernel Process
capability helpers are the sole authority over what a guest binary can
do. See
[`security/Capabilities.md`](../security/Capabilities.md) and
[Subsystem Isolation](../kernel/Subsystem-Isolation.md).

## Known Limits / GAPs / STUBs

Source markers are part of the inventory:
`git grep -nE "(STUB|GAP):" -- userland/libs`. The per-method REAL /
GAP / STUB / MISSING breakdown is in
[`Win32-Surface-Status`](../reference/Win32-Surface-Status.md); consult
it before assuming a named export is real. Page-level limits:

- The curated set preloads at spawn; the emulator trim is the only
  skip.
- No full writable TEB yet; `GetLastError` uses a scheduler slot.
- Win32 privilege APIs are facades (see above); they do not gate.
- Wave 22 wired ring-3 syscalls across `user32`/`comctl32`
  (`SYS_WIN_CONTROLS_DISPATCH = 236`, `[controls-syscall-selftest] PASS`),
  `d2d1`/`dwrite` (`SYS_D2D_CALL = 237`, `[d2d-syscall-selftest] PASS`),
  `kernel32` IOCP/APC/FLS paths (`test_win32_iocp_apc_wave22`), and
  PE32 32-bit `kernel32_32`/`user32_32`/`msvcrt_32_wide` residuals
  (`test_pe32_residuals_wave22`).

## DLL Authoring Conventions

- Every userland DLL is **freestanding**. It does not include kernel
  headers and does not assume kernel internals. It issues syscalls
  and trusts the return.
- A function whose v0 implementation is not real is marked with
  `// STUB:` (see [Logging and Tracing > STUB / GAP markers](../kernel/Logging-And-Tracing.md)).
- A function that's correct on its happy path but missing a documented
  edge case is marked with `// GAP: <missing> -- <revisit>`.
- See [Subsystem Isolation](../kernel/Subsystem-Isolation.md) for the
  six rules every DLL must respect.

## Adding a New DLL

1. Create `userland/libs/<name>/<name>.c`.
2. Add `tools/build/build-<name>-dll.sh` or a `duetos_stub_dll` entry,
   and embed the DLL in `kernel/CMakeLists.txt`.
3. Add a row to `kPreloadTable` (and `kPreloadTablePe32` for 32-bit) in
   `kernel/proc/spawn.cpp`.
4. Add to the DLL inventory in [Win32 PE Subsystem](Win32-PE-Subsystem.md)
   and refresh `docs/sync-wiki.sh` output.

<!-- AUTO:dll_list -->
*95 DLLs preloaded into every Win32 PE process.*

| DLL | Exports (approx) | Path |
|-----|------------------|------|
| `advapi32_32` | 99 | `userland/libs/advapi32_32/` |
| `advapi32` | 154 | `userland/libs/advapi32/` |
| `avrt` | 5 | `userland/libs/avrt/` |
| `bcrypt_32` | 1 | `userland/libs/bcrypt_32/` |
| `bcryptprimitives` | 1 | `userland/libs/bcryptprimitives/` |
| `bcrypt` | 13 | `userland/libs/bcrypt/` |
| `comctl32_32` | 5 | `userland/libs/comctl32_32/` |
| `comctl32` | 58 | `userland/libs/comctl32/` |
| `comdlg32_32` | 1 | `userland/libs/comdlg32_32/` |
| `comdlg32` | 19 | `userland/libs/comdlg32/` |
| `comtest` | 2 | `userland/libs/comtest/` |
| `crypt32_32` | 10 | `userland/libs/crypt32_32/` |
| `crypt32` | 49 | `userland/libs/crypt32/` |
| `customdll2` | 4 | `userland/libs/customdll2/` |
| `customdll` | 3 | `userland/libs/customdll/` |
| `d2d1` | 1 | `userland/libs/d2d1/` |
| `d3d11` | 5 | `userland/libs/d3d11/` |
| `d3d12` | 5 | `userland/libs/d3d12/` |
| `d3d9` | 3 | `userland/libs/d3d9/` |
| `d3dcompiler_47` | 4 | `userland/libs/d3dcompiler_47/` |
| `d3dcompiler` | 0 | `userland/libs/d3dcompiler/` |
| `dbghelp` | 36 | `userland/libs/dbghelp/` |
| `ddraw` | 4 | `userland/libs/ddraw/` |
| `dinput8` | 1 | `userland/libs/dinput8/` |
| `dnsapi` | 11 | `userland/libs/dnsapi/` |
| `dsound` | 5 | `userland/libs/dsound/` |
| `dwmapi` | 25 | `userland/libs/dwmapi/` |
| `dwrite` | 1 | `userland/libs/dwrite/` |
| `dxgi` | 6 | `userland/libs/dxgi/` |
| `faultrep` | 3 | `userland/libs/faultrep/` |
| `gdi32_32` | 80 | `userland/libs/gdi32_32/` |
| `gdi32` | 127 | `userland/libs/gdi32/` |
| `gdiplus` | 51 | `userland/libs/gdiplus/` |
| `hid` | 26 | `userland/libs/hid/` |
| `imm32_32` | 20 | `userland/libs/imm32_32/` |
| `imm32` | 31 | `userland/libs/imm32/` |
| `iphlpapi_32` | 4 | `userland/libs/iphlpapi_32/` |
| `iphlpapi` | 57 | `userland/libs/iphlpapi/` |
| `kernel32_32` | 255 | `userland/libs/kernel32_32/` |
| `kernel32` | 628 | `userland/libs/kernel32/` |
| `kernelbase` | 0 | `userland/libs/kernelbase/` |
| `mmdevapi` | 3 | `userland/libs/mmdevapi/` |
| `mpr` | 17 | `userland/libs/mpr/` |
| `msimg32` | 5 | `userland/libs/msimg32/` |
| `msi` | 1 | `userland/libs/msi/` |
| `msvcp140` | 203 | `userland/libs/msvcp140/` |
| `msvcrt_32` | 152 | `userland/libs/msvcrt_32/` |
| `msvcrt` | 213 | `userland/libs/msvcrt/` |
| `ntdll_32` | 83 | `userland/libs/ntdll_32/` |
| `ntdll` | 621 | `userland/libs/ntdll/` |
| `ole32_32` | 28 | `userland/libs/ole32_32/` |
| `ole32` | 53 | `userland/libs/ole32/` |
| `oleaut32` | 14 | `userland/libs/oleaut32/` |
| `opengl32_32` | 88 | `userland/libs/opengl32_32/` |
| `opengl32` | 111 | `userland/libs/opengl32/` |
| `powrprof` | 13 | `userland/libs/powrprof/` |
| `psapi` | 45 | `userland/libs/psapi/` |
| `riched32` | 2 | `userland/libs/riched32/` |
| `rpcrt4_32` | 14 | `userland/libs/rpcrt4_32/` |
| `rpcrt4` | 35 | `userland/libs/rpcrt4/` |
| `secur32` | 34 | `userland/libs/secur32/` |
| `setupapi` | 45 | `userland/libs/setupapi/` |
| `shcore` | 6 | `userland/libs/shcore/` |
| `shell32_32` | 4 | `userland/libs/shell32_32/` |
| `shell32` | 33 | `userland/libs/shell32/` |
| `shlwapi_32` | 1 | `userland/libs/shlwapi_32/` |
| `shlwapi` | 48 | `userland/libs/shlwapi/` |
| `steam_api_32` | 135 | `userland/libs/steam_api_32/` |
| `steam_api` | 135 | `userland/libs/steam_api/` |
| `sxslib` | 2 | `userland/libs/sxslib/` |
| `ucrtbase_32` | 240 | `userland/libs/ucrtbase_32/` |
| `ucrtbase` | 390 | `userland/libs/ucrtbase/` |
| `uiautomationcore` | 12 | `userland/libs/uiautomationcore/` |
| `user32_32` | 180 | `userland/libs/user32_32/` |
| `user32` | 389 | `userland/libs/user32/` |
| `userenv` | 27 | `userland/libs/userenv/` |
| `uxtheme` | 41 | `userland/libs/uxtheme/` |
| `vcruntime140_1` | 0 | `userland/libs/vcruntime140_1/` |
| `vcruntime140_32` | 27 | `userland/libs/vcruntime140_32/` |
| `vcruntime140` | 44 | `userland/libs/vcruntime140/` |
| `version_32` | 10 | `userland/libs/version_32/` |
| `version` | 16 | `userland/libs/version/` |
| `vulkan_1` | 0 | `userland/libs/vulkan_1/` |
| `winhttp` | 35 | `userland/libs/winhttp/` |
| `wininet_32` | 19 | `userland/libs/wininet_32/` |
| `wininet` | 55 | `userland/libs/wininet/` |
| `winmm_32` | 20 | `userland/libs/winmm_32/` |
| `winmm` | 34 | `userland/libs/winmm/` |
| `wldap32` | 16 | `userland/libs/wldap32/` |
| `ws2_32_32` | 41 | `userland/libs/ws2_32_32/` |
| `ws2_32` | 70 | `userland/libs/ws2_32/` |
| `wtsapi32` | 20 | `userland/libs/wtsapi32/` |
| `xaudio2_8` | 3 | `userland/libs/xaudio2_8/` |
| `xinput1_3` | 11 | `userland/libs/xinput1_3/` |
| `xinput1_4` | 6 | `userland/libs/xinput1_4/` |
<!-- /AUTO:dll_list -->

_Inventory above is auto-synced from `userland/libs/<dll>/` by
`docs/sync-wiki.sh sync`._

## Related Pages

- [Win32 PE Subsystem](Win32-PE-Subsystem.md)
- [PE Loader](PE-Loader.md)
- [Subsystem Isolation](../kernel/Subsystem-Isolation.md)
- [Win32 Thunks Compat Note](../advanced/Win32-Thunks-Compat-Note.md)

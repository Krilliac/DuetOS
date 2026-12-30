# Smoke Test Suite

> **Audience:** QA, contributors adding ABI coverage, anyone investigating
> a regression in a specific Win32 surface
>
> **Execution context:** Userland — PEs running on the target kernel
>
> **Maturity:** v0 active — 130+ smoke binaries; profile dispatcher live

## Overview

[`userland/apps/`](../../userland/apps/) hosts ~130 small Windows PE
smoke tests. Each one exercises one slice of the Win32 ABI surface —
file I/O, threading, GDI, DirectX, network sockets, registry, locale,
crypto, etc. The smokes share three properties:

- **One topic per binary.** A smoke test exercises a single subsystem,
  prints one `[<topic>_smoke] <step> = PASS…` or `= FAIL…` line per check
  and exits with code 0 only if every check passed.
- **Verdicts are counted, not printed.** Each check goes through
  `SmokeExpect()` / `SmokeFail()` in
  [`userland/apps/smoke_common.h`](../../userland/apps/smoke_common.h), which
  counts failures. `SmokeFinish("ring3-<name>")` then prints exactly one
  `[ring3-<name>] PASS` or `[ring3-<name>] FAIL` line (a single console
  write) and exits 0 or 1. A smoke whose checks cannot run on this boot calls
  `SmokeSkip("ring3-<name>", reason)`: `[ring3-<name>] SKIP reason`, counted
  as skipped, never as passed. A smoke can no longer print PASS above a failed
  step; `tools/test/test-smoke-verdict-contract.py` enforces this.
- **Gating.** The PE-compat battery aggregator
  (`kPeCompatBattery` in `kernel/proc/ring3_smoke.cpp`) consumes that line
  and prints `[pe-compat-smoke] passed=N failed=M`. `tools/test/boot-log-analyze.sh`
  fails on `failed>0`, and `ctest-boot-smoke.sh` / `bochs-smoke.sh` forbid
  both `] FAIL` and `[pe-compat-smoke] fail name=` (a row that reported
  FAIL or never printed a verdict). `ctest-boot-smoke.sh` also requires the
  `[pe-compat-smoke] passed=` summary line and fails on `failed>0`. It is
  the release gate (`release.yml`) and a local CTest; pull-request CI does
  not run it. PR CI runs `profile-boot-smoke.sh`, which fails on `] FAIL`
  but does not check the summary, so a row that never reports is caught
  only by the release gate or `boot-log-analyze.sh`.
- **No internal deps.** Smokes don't link against each other; each
  binary stands alone.

These binaries are how DuetOS proves that a Win32 ABI surface actually
works end-to-end against a live PE rather than against a unit test of
the kernel side.

The boot dispatcher
([`kernel/test/smoke_profile.cpp`](../../kernel/test/smoke_profile.cpp))
picks which smoke (or set of smokes) to run for a given profile. The
profiles are documented at [QEMU Smoke](../tooling/QEMU-Smoke.md); this
page is the per-test inventory.

## How to Run

Battery smokes are embedded in the kernel image and spawned by the PE-compat
battery. Where a build stages one on the FAT32 volume, it can also be run from
the shell in an administrator session (`exec` is the ELF loader):

```
peexec /APPS/console_smoke.exe
```

From CI, the boot dispatcher launches the smoke that matches the
profile selected by the `smoke=` cmdline. The kernel is Multiboot2 only,
so `qemu -kernel` does not boot it. Run a profile with its verdict:

```
tools/test/profile-boot-smoke.sh <profile> build/x86_64-debug
```

where `<profile>` is one of these (the cmdline token is in the second
column):

| `<profile>` | cmdline | Spawns |
|---|---|---|
| `pe-hello` | `smoke=pe-hello` | `hello_pe.exe` |
| `pe-winapi` | `smoke=pe-winapi` | `hello_winapi.exe` |
| `pe-winkill` | `smoke=pe-winkill` | `windows_kill.exe` |
| `linux` | `smoke=linux` | the Linux smoke |
| `browser` | `smoke=browser` | `browser_pe.exe` + `mini_browser.exe` |
| `cancellation-smp` | `smoke=cancellation-smp` | the five SMP cancellation cases |
| `bringup` | `smoke=bringup` | nothing (boots to desktop) |
| `ring3` | `smoke=ring3` | `ring3-smoke-A/B/sandbox` and the ring-3 fixtures the script names |
| `pe-threads` | `smoke=pe-threads` | the thread, wait and syscall-stress PEs |
| `domain-fault` | `smoke=domain-fault` | no program; injects a kernel fault into a test domain (needs a `DUETOS_INJECT_DOMAIN_FAULT=ON` build) |
| `hw-passthrough` | `smoke=bringup` | nothing; host-only profile that needs `DUETOS_VFIO` devices |

To boot without the verdict (`hw-passthrough` is not a kernel token; use
`bringup`):

```
DUETOS_SMOKE_PROFILE=<profile> tools/qemu/run.sh build/x86_64-debug/duetos.iso
```

`smoke=browser` is the emulator-friendly path for the two browser PEs (they
otherwise only run on bare metal via the `!emulator` zoo). The focused CI gate
requires both PE launches and both completion markers, proving the WinInet and
raw-WinSock API/ABI path. Each completion marker carries its outcome:
`[ring3-browser-pe] PASS outcome=data|neterr|mixed data=N neterr=M` and
`[ring3-mini-browser] PASS outcome=data|neterr ...`. `data` means the fetch
returned an HTTP response (status line, text body, no fabricated placeholder);
`neterr` means it failed with a network error code (WinInet 12002/12007/12029/
12030/12031/12152, Winsock DNS 11001-11004 or connect/transfer codes such as
WSAENETDOWN, WSAETIMEDOUT, WSAECONNREFUSED, WSAECONNRESET). Any other result
prints `FAIL` and the gate (which requires the `PASS outcome=` form) fails.
The profile stays green without egress, so it
does not prove Internet reachability or a particular public site's status code. Invoke it locally with
`DUETOS_SMOKE_PROFILE=browser tools/qemu/run.sh`.

Profile boots end with `[smoke] profile=<name> complete`. The default boot
smoke (`tools/test/ctest-boot-smoke.sh`, `boot=desktop pe-smokes=1`) has no
completion sentinel: it requires every line in its `expected=(` list and
forbids `PANIC`, `triple fault`, any `] FAIL` and any
`[pe-compat-smoke] fail name=`; it also requires the
`[pe-compat-smoke] passed=` summary and fails on `failed>0` (a hung Always
row therefore fails the gate).

GAP: `accel_test` (`userland/apps/accel_test/hello.c`) reports
`[odbg] accel_test: FAIL` through `OutputDebugStringA`, which no gate reads,
and it is spawned only when `!emulator` (`ring3_smoke.cpp`), so QEMU CI never
sees it. Needs a SmokeOut verdict plus a gated spawn.

## Smoke Catalogue by Surface

The table groups smokes by the surface they exercise so you can find
the closest existing smoke before adding a new one.

### Core Win32 — Console, CRT, Paths, Environment

| Smoke | What it checks |
|-------|----------------|
| `console_smoke`, `console2_smoke`, `console3_smoke` | `GetStdHandle`, `WriteConsole`, console code page, console-mode flags |
| `conio_smoke` | `_getch` / `_putch` / `_kbhit` |
| `crt_smoke` | CRT init, atexit, exit codes, `_set_app_type` |
| `env_smoke`, `enviro_smoke` | `GetEnvironmentVariable`, `_environ`, `SetEnvironmentVariable` |
| `paths_smoke`, `paths2_smoke` | path canonicalisation, `GetFullPathName` |
| `drive_smoke`, `vol_smoke` | `GetLogicalDrives`, `GetVolumeInformation` |
| `stdio_smoke`, `stream_smoke` | `fopen/fread/fwrite`, FILE* lifecycle |
| `string_smoke`, `wstr_smoke`, `wstr2_smoke`, `utf16_smoke`, `mbcs_smoke` | string + wstring ops + UTF-16 ↔ MBCS |
| `codepage_smoke`, `intl_smoke`, `nls_smoke`, `locale_smoke`, `locale2_smoke` | code page selection, NLS lookups, locale info |
| `datetime_smoke` | `GetSystemTime`, `GetLocalTime`, `FileTimeToSystemTime` |
| `mathlib_smoke` | float math |
| `fpcontrol_smoke` | `_clearfp` reports the sticky INEXACT flag, `_statusfp` is clean afterwards (`_controlfp_s`: `answers_smoke`) |
| `signal_smoke` | `signal()` handler install + raise |
| `sleep_smoke`, `time_smoke`, `timer_smoke` | `Sleep`, `GetTickCount`, multimedia timers |
| `perf_smoke` | `QueryPerformanceCounter`, `QueryPerformanceFrequency` |
| `sysinfo_smoke` | `GetSystemInfo`, OS version, processor count |

### Memory, Heaps, Handles

| Smoke | What it checks |
|-------|----------------|
| `mem_smoke`, `mem2_smoke` | `VirtualAlloc`, `VirtualProtect`, `VirtualFree` |
| `advmem_smoke` | `GlobalAlloc(GMEM_MOVEABLE)` + `GlobalLock` / `GlobalSize` / `GlobalUnlock` (last-unlock contract) / `GlobalFree`, `LocalAlloc` / `LocalSize`, `IsBadWritePtr` on a stack variable |
| `heap_smoke`, `heap3_smoke` | `HeapCreate`, `HeapAlloc`, `HeapFree`, `HeapValidate` |
| `handle_smoke`, `handle2_smoke` | `DuplicateHandle`, `CloseHandle`, handle lifetime |
| `module_smoke` | `LoadLibrary`, `GetProcAddress`, `FreeLibrary` |

### Threads, Sync, IPC

| Smoke | What it checks |
|-------|----------------|
| `thread2_smoke`, `thread3_smoke`, `thread_stress` | `CreateThread`, `WaitForSingleObject`, thread-exit, stress |
| `wait_smoke` (PE64), `pe32_wait` (PE32) | `WaitForMultipleObjects(Ex)`: wait-any / wait-all, consumption, abandoned mutex, close during the wait, APC alert, and that an INFINITE wait uses no CPU. Shared checks in `wait_smoke/wait_tests.h` |
| `gl_thread_smoke` (PE64), `pe32_gl_thread` (PE32) | OpenGL contexts and threads, in the `ring3` profile: a thread ends with a context current and others take it in turn, a context in use elsewhere is refused, and a thread that draws and one that makes display lists wait for each other. Shared checks in `gl_thread_smoke/gl_thread_tests.h` |
| `tls_smoke` | TLS slot allocation + thread-local fetch |
| `fiber_smoke` | `CreateFiber`, `SwitchToFiber` |
| `critsec_smoke` | `EnterCriticalSection`, `LeaveCriticalSection` |
| `interlock_smoke` | `InterlockedIncrement`, `InterlockedExchange`, `InterlockedCompareExchange` |
| `iocp_overlapped_smoke`, `iocp2_smoke` | `CreateIoCompletionPort`, `GetQueuedCompletionStatus`, overlapped I/O |
| `ipc_smoke`, `pipe_smoke` | anonymous + named pipes |
| `answers_smoke` | calls that once reported success with the output buffer unwritten; a mapped view reaches its file whoever closes the file handle; `DuplicateHandle` on a pipe that another thread reads |
| `msg_smoke`, `wndmsg_smoke` | `PostMessage`, `GetMessage`, `DispatchMessage` |
| `nt_smoke`, `ntdll_smoke` | `Nt*` direct-syscall paths |
| `jobobj_smoke` | `CreateJobObject`, job assignment |

### Processes

| Smoke | What it checks |
|-------|----------------|
| `process_smoke`, `proc2_smoke`, `proc3_smoke` | `CreateProcess`, `OpenProcess`, `GetExitCodeProcess`; `proc3_smoke` also runs in the `pe-hello` profile: wait, exit code, resume and terminate through the handles of `CreateProcess`, and that a PE32 child (`pe32_exit`) that leaves a `waveOut` stream open still ends |
| `debug_smoke`, `debug2_smoke` | `DebugActiveProcess`, `WaitForDebugEvent`, debug event loop |
| `psapi_smoke` | `EnumProcessModules`, `GetModuleFileNameEx` (GAP: built by `build-smokes.sh` but never spawned from `kernel/`, so no gate runs it; its exit code is unchecked) |
| `gui_basics` | First `WM_PAINT`, `FillRect` / `BitBlt`, accelerators, clipboard, `TaskDialog`, popup menu, monitor rectangles (GAP: interactive, so no gate runs it; open it from Files, its exit code reports the counted checks when the window is closed) |
| `dbghelp_smoke` | `MiniDumpWriteDump`, `SymGetLineFromAddr` |
| `profile_smoke` | sample-based profiler hooks |
| `trace_smoke` | ETW-style trace surface |
| `power_smoke` | `SetThreadExecutionState` |
| `prio_smoke` | thread / process priority + affinity |
| `wow64_smoke` | WoW64 redirection stubs (NOPs on a 64-bit target) |
| `services_smoke`, `svc_ctrl_smoke` | service control manager surface |

### Filesystem

| Smoke | What it checks |
|-------|----------------|
| `fs_smoke`, `fs2_smoke`, `fs3_smoke` | `CreateFile`, `ReadFile`, `WriteFile`, `SetFilePointer`; a file mapping saves after its file handle was closed |
| `find_smoke` | `FindFirstFile`, `FindNextFile`, `FindClose` |

### GDI, User, Windows

| Smoke | What it checks |
|-------|----------------|
| `gdi_smoke`, `gdiplus_smoke` | `BitBlt`, `Rectangle`, `TextOutW`, GDI+ flat APIs |
| `windowclass_smoke`, `wndmsg_smoke` | `RegisterClassEx`, WndProc dispatch |
| `disp_smoke`, `multimon_smoke` | `EnumDisplayDevices`, monitor enumeration |
| `key_smoke` | keyboard event injection |
| `atom_smoke` | global atom table |
| `clipboard_smoke` | `OpenClipboard(NULL)`, `EmptyClipboard`, no format left, then a `CF_UNICODETEXT` round trip, the synthesized `CF_TEXT`, two formats, `CloseClipboard`. Waits up to 60 s for the sign-in (the kernel refuses the clipboard behind the login gate), then reports SKIP |
| `scrap_smoke` | cursor round-trip, `BlockInput(FALSE)` |
| `accel_smoke` | `CreateAcceleratorTableW`, `CopyAcceleratorTableW` (count and entries), `DestroyAcceleratorTable`; `accel_test` covers translation |
| `dde_smoke` | DDE messaging (legacy) |
| `shell_smoke` | `ShellExecute`, `SHGetSpecialFolderPath` |
| `dwm_smoke` | `DwmGetWindowAttribute`, composition stubs |
| `uxtheme_smoke` | theme API |

### DirectX / Multimedia

| Smoke | What it checks |
|-------|----------------|
| `d2d1_smoke` | Direct2D factory + render target; draws on a 640x480 window and reads the pixels back |
| `d3d9_smoke` | D3D9 device + clear + present |
| `d3d11_smoke` | D3D11 device + immediate context + clear + present |
| `d3d12_smoke` | D3D12 device + command queue + present |
| `ddraw_smoke` | DirectDraw surface enumeration |
| `dinput8_smoke` | DirectInput8 device enumeration |
| `dsound_smoke` | DirectSound enumeration + buffer create |
| `dwrite_smoke` | DirectWrite factory + text format |
| `dxgi_smoke` | `CreateDXGIFactory` / `CreateDXGIFactory1` return S_OK and a non-NULL factory that releases cleanly (adapter enumeration and swap chains are not exercised) |
| `xaudio2_smoke` | XAudio2 device + voice |
| `xinput_smoke` | XInput controller poll |

### Network

| Smoke | What it checks |
|-------|----------------|
| `net_loopback_smoke` | local TCP loopback round-trip (16 KiB, per-byte checksum) |
| `network2_smoke` | socket options (`SO_REUSEADDR` set/get), byte-order helpers, `inet_addr` / `inet_ntoa`, `ioctlsocket` |
| `dns_smoke` | `gethostname`, `getaddrinfo` / `freeaddrinfo` |
| `iphlpapi_smoke` | `GetAdaptersInfo`, `GetIpAddrTable`, `GetTcpTable`, `GetNetworkParams` |
| `sock_opt_smoke` | `SO_KEEPALIVE` and `TCP_NODELAY` set/get round trips (PASS); `SO_RCVBUF`, `SO_SNDBUF` report `ACCEPTED-IGNORED` (GAP: option not mapped) |
| `select_smoke` | `select` on a fresh socket, `WSACreateEvent` / `WSACloseEvent` |
| `asyn_smoke` | waitable timers, timer-queue timers and registered waits, with their callbacks (also in `pe-threads`) |
| `winsock_ext_smoke` | `WSA*Event`, `WSAGetLastError`, `WSAAsyncSelect` over loopback, `WSAAddressToStringA` |
| `winhttp_smoke` | `WinHttpOpen`, `WinHttpConnect`, `WinHttpSendRequest` |
| `wininet_smoke` | `InternetOpen`, `InternetReadFile` |

### Registry, Security, Identity

| Smoke | What it checks |
|-------|----------------|
| `registry_smoke`, `reg2_smoke`, `reg3_smoke`, `reg_fopen_test` | `RegOpenKeyEx`, `RegQueryValueEx`, `RegSetValueEx` |
| `token_smoke` | `OpenProcessToken`, `GetTokenInformation`; file access stays with SeBackup / SeRestore off, on again, and after disable-all |
| `security_smoke` | SID / ACL surface |
| `crypto_smoke` | `CryptAcquireContext`, `CryptGenRandom` |
| `rng_smoke` | `BCryptGenRandom` |
| `userenv_smoke`, `wts_smoke` | user profile / WTS surface |
| `eventlog_smoke` | `ReportEvent` |
| `wmi_smoke` | WMI query surface |
| `setupapi_smoke` | device installation surface |
| `version_smoke` | `GetVersion`, `VerifyVersionInfo`, the errors of `GetFileVersionInfoSize` |
| `xml_smoke` | XML lite |
| `winerr_smoke` | `GetLastError`, `FormatMessage` |

### COM and Custom DLLs

| Smoke | What it checks |
|-------|----------------|
| `com_smoke`, `com2_smoke` | `CoInitializeEx`, `CoCreateInstance` |
| `customdll_test` | a hand-written sample DLL exercising the DLL loader |
| `resource_smoke` | `LoadResource`, `LockResource` — the NEGATIVE path only (this image carries no `.rsrc`, so every lookup must miss cleanly) |
| `rsrc_pe` | the POSITIVE path: a PE32 image with a real `windres`-built `.rsrc`, reading four `LoadStringW` ids across three string bundles plus a named and an integer `RT_RCDATA`. Gated `Always`, so QEMU CI runs it. See [`PE Resources`](../subsystems/PE-Resources.md) |

### Synthetic Stress / Composite

| Smoke | What it checks |
|-------|----------------|
| `synxtest` | freestanding Linux-ABI ELF: per-syscall pass/fail tags |
| `synfs` | Linux-ABI ELF: FS-mutation syscalls with fs caps |
| `synet` | Linux-ABI ELF: socket-family syscalls with `kCapNet` |
| `synfull` | Linux-ABI ELF: every spec syscall with zero args, rc per call |
| `synproc` | Linux-ABI ELF: process, signal and memory behaviour, one `[synproc] <name> PASS` line per probe (the `linux` profile requires all of them) |
| `syscall_stress` | high-rate syscall loop |
| `pe_stress` | rapid PE load / unload |

### Hello / Demo

| Smoke | What it checks |
|-------|----------------|
| `hello_pe` | smallest non-trivial PE: WriteConsole + ExitProcess |
| `hello_winapi` | WinMain + minimal window + message pump |
| `windowed_hello` | `WM_PAINT` with GDI primitives, `WM_TIMER`, registered WndProc |
| `dx_demo`, `dx_demo_window` | DirectX device + window cycle |
| `mini_browser` | composite HTTP + UI demo (uses winhttp + windowing) |
| `windows_kill` | real-world MSVC PE (~80 KB, 100 imports across 12 DLLs, SEH + TLS + resources) |

### virtio-gpu display smokes (own ISO, `-vga virtio`)

These build a single-entry ISO around the built kernel with their own
cmdline and boot QEMU with a virtio display device (the default boot
smoke uses Bochs VBE, which never reaches the virtio-gpu driver). Run by
hand or from a lane; they are not part of `ctest-boot-smoke.sh`.

| Script | Proves |
|---|---|
| `tools/test/gpu-restart-stress-smoke.sh` | cmdline `gpu-restart-stress=1`: 16 `drivers/gpu` domain restarts while one task flushes under `CompositorLock` and another switches mode and DPMS. Expects `[gpu-domain-selftest] PASS (... DPMS replayed ...)` and `[gpu-restart-stress] PASS ... scanout=virtio`; fails on `controlq poisoned`, a panic, or a FAIL / SKIP line. |
| `tools/test/virtio-gpu-multihead-smoke.sh` | `-device virtio-vga,max_outputs=2`: expects `[display] heads=2 connected=1 primary=virtio-0`. A headless QEMU enables one output, so the second head's connect / mirror path is host-tested only. |
| `tools/test/svga2-smoke.sh` | `-vga vmware` with `gpu-restart-stress=1`: the VMware SVGA II driver comes up and the host reads its command FIFO (`first-update=done`), a mode switch goes through it, and `[gpu-restart-stress] PASS ... scanout=svga2`. |
| `tools/test/high-memory-smoke.sh` | cmdline `high-memory-probe=<MiB>` on 512 MiB, 1, 4, 4 with `kpti=on`, and 8 GiB: the desktop comes up, the RAM total is within 5 % of `-m`, and the probe commits, reads back and returns up to 1.5 GiB of user pages. |
| `tools/test/reclaim-smoke.sh` | cmdline `reclaim-probe=1` on 512 MiB: with 24 MiB of page cache, one unused 2 MiB DLL copy, `kreclaim` paused and at most 32 KiB free, a PE program still starts. The probe fails if more was free (`free-before-launch`), if the launch freed nothing (`freed-by-launch`), or if the DLL copy of an ended program still counts as used (`unused-dll-bytes`). It does not test the thread. |

## Adding a New Smoke

There is no `userland/apps/CMakeLists.txt`. Smokes are compiled by
`userland/apps/build-smokes.sh`, embedded into the kernel image as generated
headers by `kernel/CMakeLists.txt`, spawned from the `kPeCompatBattery` table
in `kernel/proc/ring3_smoke.cpp`, and graded by `tools/test/ctest-boot-smoke.sh`.
A smoke that misses a step is silently never built, never run or never graded.

1. **Source.** Create `userland/apps/<name>_smoke/<name>_smoke.c`: C,
   freestanding, no CRT, `#include "smoke_common.h"` and
   `void __cdecl mainCRTStartup(void)` (there is no `main` / `WinMain`).
   Print each step's name with `SmokeOut("[<name>_smoke] <step> = ")` and
   then `SmokeExpect(cond, "PASS\r\n", "FAIL\r\n")`. Use `SmokeFail(text)`
   for if/else failure branches and `SmokeAbort(label, reason)` when setup
   fails and the rest cannot run. End with `SmokeFinish("ring3-<name>-smoke")`.
   Never print PASS for a step you did not check: an API that returns nothing
   prints `= returned`, or asserts an observable post-condition. Join worker
   threads before `SmokeFinish`. An export that is a documented STUB is
   asserted against its stub return and the step text ends `(stub-contract)`,
   so implementing the export flips the check deliberately.
2. **Build.** Add `[<name>_smoke]="-lkernel32 ..."` to the `APPS` table in
   `userland/apps/build-smokes.sh`, one row per line. The kernel build
   compiles a program again when its source, a header it includes or the
   script changes; a row without a source stops the configure step.
3. **Embed.** In `kernel/CMakeLists.txt` add
   `duetos_embed_smoke_pe(<name>_smoke kBin<Name>SmokeBytes)` next to the
   `accel_smoke` line (it generates `generated_<name>_smoke_pe.h`), and
   `#include "generated_<name>_smoke_pe.h"` in `kernel/proc/ring3_smoke.cpp`.
   Without `x86_64-w64-mingw32-gcc` the header is an empty stub and the spawn
   is skipped, so such a host does not prove the smoke runs.
4. **Register.** Add a `PE_COMPAT("ring3-<name>-smoke", kBin<Name>SmokeBytes,
   <gate>, true)` row to `kPeCompatBattery`. The gate column decides where it
   runs: `Always` (QEMU CI and bare metal), `BareMetal` (hardware only; most
   rows) or `ProfileNone` (screenshot boots). The label must equal the
   `SmokeFinish` label.
5. **Grade.** Only `Always` rows can appear in a QEMU boot, so only they get
   a `[ring3-<name>-smoke] PASS` entry in the `expected=(` list of
   `tools/test/ctest-boot-smoke.sh`. A `BareMetal` row is graded by
   `tools/test/boot-log-analyze.sh` (`[pe-compat-smoke] passed=N failed=M`;
   `why=no-verdict` means the row printed no verdict). A profile-gated row
   also goes into `tools/test/profile-boot-smoke.sh` / `bochs-smoke.sh`.
6. **Prove it.** Run `python3 tools/test/test-smoke-verdict-contract.py .`,
   then invert one `SmokeExpect` condition and confirm the boot log shows
   `[ring3-<name>-smoke] FAIL` and the gate turns red; revert it.
7. Add a catalogue row below.

A standalone fixture that is not built by `build-smokes.sh` (for example
`accel_test`, `thunk_alias_smoke`, `sxs_test`) has its own
`tools/build/build-<name>.sh`, a `duetos_embed_blob(...)` call and a spawn in
`kernel/proc/ring3_smoke.cpp`, and must itself print its verdict only on a
counted all-pass path.

`tools/build/build-sxs-fixture.sh` builds two pairs that are staged on the disk
image instead of embedded: `SXSTEST.EXE` + `SXSLIB.DLL` (load-time import) and
`SXSHOST.EXE` + `SXSPLUG.DLL` (`LoadLibrary` of a plugin that needs a built-in
DLL the launch left out). Their rows are `ring3-sxs` and `ring3-sxs-plugin`.
`run.sh` also stages copies of the plugin in `SXSMANY`, which `SXSHOST.EXE`
loads and frees in turn: one more than the kernel's file cache has slots
(the script reads `kCacheSlots` from `kernel/loader/sxs_dll.cpp`).
Both DLLs import the built-in `oleaut32`, and a decoy `OLEAUT32.DLL` lies in the
same folder: the rows fail when it is bound.

A new boot profile (not a new smoke) is a different change: add the
`SmokeProfile` value and its token to `kernel/test/smoke_profile.cpp`
(`SmokeProfileShouldSpawn` decides what runs) and its signature list to
`tools/test/profile-boot-smoke.sh`.

Keep the smoke focused: one binary, one topic. If you find yourself adding
"while we're at it, let's also exercise X," split into a second binary.

## Boot-Smoke Profiles

The boot dispatcher's profiles are an orthogonal axis to the per-binary
catalogue:

- `None` — full boot to desktop; on bare metal this runs the whole
  PE-compat battery (it is the broadest coverage, not "nothing extra")
- `Bringup` — run the bring-up suite (no app spawn)
- `Ring3` — spawn the ring-3 verification harness
- `PeHello` / `PeWinapi` / `PeWinkill` — single named PE smoke
- `PeThreads` — `thread_stress`, `thread2_smoke`, `thread3_smoke`,
  `wait_smoke`, `pe32_wait` and the
  syscall-stress rows
- `Linux` — Linux ABI verification harness
- `Browser` — `browser_pe` + `mini_browser` (`PASS outcome=` gate)
- `CancellationSmp` — the five SMP cancellation cases

See [QEMU Smoke](../tooling/QEMU-Smoke.md) for the profile contract
and what each profile asserts at boot exit.

### Expensive self-tests are opt-in (`selftests=full`)

The heavy asymmetric-crypto boot self-tests — `RsaSelfTest`,
`X509SelfTest`, `X509VerifySelfTest` (RSA-4096 + ECDSA P-256/P-384, and
the ECDSA `EcSelfTest` it calls), `TlsSelfTest`, `TlsSocketSelfTest`, and
`PasswordHashSelfTest` (Argon2id) — cost **~200 s under QEMU TCG**. That
blew the budget in both directions: it made an interactive boot crawl
*and* ate the entire CI smoke timeout.

They are therefore **OFF by default everywhere** — the normal interactive
boot AND the CI `bringup` smoke gate — and run only behind an explicit
kernel-cmdline opt-in:

```
multiboot2 /boot/duetos-kernel.elf ... selftests=full
```

Wired via `g_expensive_selftests` + the `DUETOS_BOOT_SELFTEST_CI` macro in
`kernel/core/boot_bringup.cpp`. Deliberately **not** triggered by the
`smoke=` profile token, so the smoke gate stays fast. The smoke harness
(`tools/test/ctest-boot-smoke.sh`) asserts no crypto sentinels, so
skipping them under smoke breaks no CI check. Result: the `bringup` smoke
reaches `boot : metrics bringup-complete` in ~45 s of guest time instead
of ~520 s. A full on-target verification run passes `selftests=full` —
e.g. `DUETOS_EXTRA_CMDLINE="selftests=full" tools/qemu/run.sh`, or with
the bringup profile via `DUETOS_EXTRA_CMDLINE="selftests=full"
tools/test/profile-boot-smoke.sh bringup build/x86_64-debug`.

**Where the per-PR crypto coverage actually lives: hosted ctest.** The
heavy crypto verification is pure computation over embedded byte
fixtures, so booting a whole kernel under TCG to run it is the wrong
tool. The same production crypto TUs are compiled and run **natively**
as `tests/host/test_ec.cpp` (ECDSA P-256/P-384) and
`tests/host/test_x509_verify.cpp` (RSA-4096 + ECDSA + 8-root chain
verify), driving the kernel's own `EcSelfTest()` / `X509VerifySelfTest()`
with host shims (`tests/host/crypto_host_shims.h`). They run in ~13 s
total in the existing `host-tests` CI job on **every** PR — no QEMU, no
TCG penalty. The `selftests=full` boot path is the on-target counterpart
for when you want to exercise the same code in the real kernel.

### Opt-in fault probes with their own verdict (`va_probe=top-page`)

Some checks can only be shown by a fault, and the strict boot verdict
(`tools/test/verify-boot-verdict.py`) fails on any `[task-kill]`, `#PF ...`
or CPU-exception line. Those probes are opt-in by cmdline and graded by a
dedicated script:

- `tools/test/top-page-syscall-smoke.sh` boots the `bringup` profile with
  `va_probe=top-page`. Before the profile sentinel the kernel runs three
  legs (`kernel/arch/x86_64/va_ceiling_probe.cpp`): the ring-3 ELF
  `userland/apps/top_page_probe` checks the user VA ceiling through Linux
  `mmap`/`mremap`, runs a `syscall` that ends exactly at the ceiling
  (`[smoke] top-page-syscall OK`) and then falls through to
  `0x7FFFFFFFF000` once (one expected ring-3 #PF kill); the Linux SYSCALL
  stub and shared IDT (`isr_common` / `int 0x80`) return gates each meet
  an injected `frame->rip = 2^47` (SIGSEGV `SI_KERNEL` to a ring-3
  handler, and a cancelled native task). `tools/test/top-page-verdict.py` drops only the
  announced kill record (task `top-page-probe`, `#PF`,
  rip = cr2 = `0x7ffffffff000`), runs the unchanged strict verifier on the
  rest, and requires every leg's evidence line. CI: the `tool-smokes`
  matrix; `tools/test/test-top-page-verdict-contract.py` pins the
  tolerance and the strings it keys on.
- The KPTI bad-iret probe (`kpti_probe=bad-iret`, see
  [KPTI](../security/KPTI.md)) is the older probe of this kind; no smoke
  script runs it yet.

### Kernel vector section stress (`simd_probe=1`)

`tools/test/kernel-simd-smoke.sh` boots the `bringup` profile with
`simd_probe=1`. For 2 s every CPU runs a ring-3 task that keeps a pattern in
xmm/ymm0-15 and a kernel task that blends in vector sections while it keeps
a pattern of its own (`kernel/arch/x86_64/kernel_simd_probe.cpp`). Any changed
register or wrong pixel fails the run. The probe also prints the throughput
of the compositor's row loops. `DUETOS_CPU=qemu64 DUETOS_SIMD_LEVEL=sse2`
covers the FXSAVE and SSE2 path. CI: the `tool-smokes` matrix.

## Known Limits / GAPs

- **Most battery rows are `BareMetal`.** Their counted verdicts gate only
  bare-metal boots (`boot-log-analyze.sh` pe-compat section); under QEMU CI
  only the `Always` rows and the smoke-profile rows run. A strengthened
  assertion can therefore be red on hardware without showing in CI.
- **ELF smokes are few.** `hello-native`, `nat-calc` and `synxtest` are
  gated ELFs and the `linux` profile runs the Linux harness, but there is no
  per-syscall-family ELF battery comparable to the PE one.
- **No randomised inputs.** Every smoke is deterministic. Fuzzing
  surfaces are tracked separately under
  [Attack Simulation](../security/Attack-Simulation.md).
- **No flaky-test detection.** A smoke that occasionally fails is
  treated as fully failing. Adding flake-rate accounting belongs in
  the CI layer.
- **Smoke count grows fast.** The line between "useful coverage" and
  "redundant ABI tour" gets blurry past ~150 binaries. Audit + prune
  is a Roadmap item.

## Exploit Guard self-test gate

`tools/test/guard-exploit-selftest-smoke.sh <build-dir>` (ctest `duetos-guard-exploit-selftest-smoke`, SKIP
without qemu or the ISO) boots the debug kernel and requires the Security Guard boot self-test line with the
Exploit Guard legs (hash-keyed rule survives rename, `CfgTargetTable`) and no
`[guard-mitigation-selftest] FAIL`.

## Related Pages

- [QEMU Smoke](../tooling/QEMU-Smoke.md) — boot dispatcher + profiles
- [Testing](../advanced/Testing.md) — full test pyramid (unit, kernel
  self-test, smoke)
- [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md)
- [Win32 Surface Status](Win32-Surface-Status.md) — per-export
  REAL/STUB/MISSING; smokes mostly exercise REAL surface
- [Win32 DLLs](../subsystems/Win32-DLLs.md) — what each smoke links against

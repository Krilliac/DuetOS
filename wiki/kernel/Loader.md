# Image Loaders

> **Audience:** Kernel hackers, ABI implementors
>
> **Execution context:** Kernel — task context (loader runs on behalf of
> a process being constructed)
>
> **Maturity:** PE/COFF loader v0 stable; ELF loader segment-loading
> active (self-tested); DLL loader active; firmware loader active

## Overview

DuetOS loads four distinct kinds of binary out of the same
[`kernel/loader/`](../../kernel/loader/) tree:

1. **PE/COFF** — Windows executables (`.exe`) and DLLs. Documented in
   detail at [PE Loader](../subsystems/PE-Loader.md).
2. **ELF64** — native DuetOS executables and userland native apps.
   Documented here.
3. **DLL** — Windows dynamic libraries (PE/COFF with the DLL bit set);
   parsed as PE, then bound through the DLL loader's name → export
   resolver.
4. **Firmware** — opaque binary blobs handed to a device driver
   (iwlwifi ucode, Intel GSC, AMDGPU firmware, etc.). Loaded through
   a separate path so file-layout assumptions can't bleed.

The loaders do not share one interface; each header declares its own.
None of them executes code on its own. The PE, ELF and DLL loaders parse
the image and map it into an `AddressSpace` the caller passes in; the
firmware loader returns a blob.

## File Layout

| File | Purpose |
|------|---------|
| [`pe_loader.h`](../../kernel/loader/pe_loader.h) / `.cpp` | Windows PE/COFF — see [PE Loader](../subsystems/PE-Loader.md) |
| [`pe_exports.h`](../../kernel/loader/pe_exports.h) | PE export table walker (used by both DLL resolution and runtime `GetProcAddress` thunks) |
| [`elf_loader.h`](../../kernel/loader/elf_loader.h) / `.cpp` | ELF64 validate + PT_LOAD segment load into an `AddressSpace` (`ElfLoad`) |
| [`dll_loader.h`](../../kernel/loader/dll_loader.h) / `.cpp` | DLL loader + export resolver |
| [`dll_base_picker.h`](../../kernel/loader/dll_base_picker.h) | Pure choice of a DLL load base (host-tested) |
| `dll_place.cpp` | `DllLoadAtFreeBase` -- picker + address-space query + `DllLoad` |
| `dll_loader_selftest.cpp` | KAT-style boot test of name + ordinal resolution |
| [`firmware_loader.h`](../../kernel/loader/firmware_loader.h) / `.cpp` | Firmware blob loader + trace ring |
| [`firmware_package.h`](../../kernel/loader/firmware_package.h) / `.cpp` | Firmware package format parser |
| [`compat_shim.h`](../../kernel/loader/compat_shim.h) / `.cpp` | Per-image compat policy flags read from a `.duetcompat` sidecar (e.g. "ignore debugger checks") |
| [`apiset_static.h`](../../kernel/loader/apiset_static.h) / `.cpp` | Static API-set schema (`api-ms-win-*` virtual DLL → host DLL redirection) for PE import resolution |
| [`image_patch.h`](../../kernel/loader/image_patch.h) | Bounds-checked helpers the loaders use to write relocations and thunks into mapped image pages |
| [`exec_meta_rust/`](../../kernel/loader/exec_meta_rust/) | Rust crate — common image header decoders (see [Rust Subsystems](../tooling/Rust-Subsystems.md)) |

## ELF64 Loader

`elf_loader.h` answers structural questions about an ELF64 image:

```cpp
ElfStatus ElfValidate(const u8* file, u64 file_len);
u64       ElfEntry(const u8* file);
void      ElfProgramHeaderInfo(const u8* file, u64* phoff_out, u16* phnum_out, u16* phentsize_out);
```

Beyond the structural queries above, the loader **loads**:

```cpp
ElfLoadResult ElfLoad(const u8* file, u64 file_len, mm::AddressSpace* as);
ElfLoadResult ElfLoadEx(const u8* file, u64 file_len, mm::AddressSpace* as, const ElfLoadOptions& opts);
```

`ElfLoad` ([`elf_loader.cpp`](../../kernel/loader/elf_loader.cpp))
walks each PT_LOAD segment, allocates one frame per 4 KiB page, copies
the file slice in (zero-padding the `memsz - filesz` tail), and installs
the mapping into `as` with R/W/X flags derived from `p_flags`. It also
maps the requested number of stack pages below `0x7FFFF000` (API default
1; the spawn paths pick the count from the frame budget, up to 128 for
Linux images) and returns the entry RIP, stack VA, and stack top in
`ElfLoadResult`. The stack does not grow.

Allocation is fully unwound on failure: an internal
`LoaderUnwindGuard` ([`elf_loader.cpp`](../../kernel/loader/elf_loader.cpp))
tracks every page mapped during the call and rolls them back via
`AddressSpaceUnmapUserPage` on any early return (invalid ELF, OOM), so a
partial load leaks no frames.

The tracker is **heap-backed and sized per-image**, matching the PE
loader's guard. PE gets its page count free from `SizeOfImage`; ELF has
no equivalent header field, so `ElfLoad` does one counting pre-walk over
the PT_LOAD extents (applying the same 256 MiB per-segment span bound, so
a hostile `p_memsz` can't inflate the allocation) and `Init()`s the
tracker to that count plus slack, under a hard 262144-page ceiling. A page
that several segments share counts once. `ElfAdmit` refuses
an image as `TooLarge` when that count plus the stack is above
`ElfLoadOptions::frame_budget` (not set: `kFrameBudgetTrusted`, the most any
address space may own), or when the segments add up to more than 262144 pages
with shared pages counted each time, because every segment is walked page by
page. Both `execve` paths pass `AddressSpaceNewImageBudget` and ask before they
give up the old image, so the caller gets an error and goes on running.
`Track()` fails closed (`if (count >= cap) return;`) so a softened assert
can never turn into an out-of-bounds write. The previous fixed
`u64 vas[1024]` made **4 MiB the hard image-size limit**: the always-on
`KASSERT` halted the kernel on the 1025th page, reachable from
`SYS_EXECVE` with any on-disk ELF and from any legitimate >4 MiB static
binary.

`AddressSpaceMapUserPage` returns `void` and has three *silent, non-fatal*
refusal paths (frame budget exhausted, region-table grow OOM, page-table
walker OOM). None of them takes ownership of the frame the caller passed
in, so the loader **probes the leaf PTE** (`AddressSpaceProbePteRaw`,
O(1)) after every map: present means the AS took the frame and the VA is
tracked; absent means the map was refused, so the loader `FreeFrame`s it
and fails the load rather than leaking one frame per refused page and
handing back a half-mapped image.

`ElfLoaderUnwindSelfTest`
([`elf_loader.cpp`](../../kernel/loader/elf_loader.cpp)) covers both
properties: case 1 drives a synthetic load with the test-only OOM
injection (`FrameAllocatorSetFailAfter`) and asserts the unwind left no
user page mapped and no frame missing; case 2 declares a 5 MiB `p_memsz`
(1280 pages, past the old 1024 tracker) against a 64-frame budget and
asserts the load fails cleanly, without a panic, with frames still
balanced.

"No frame missing" is measured with task-scoped frame accounting
(`FrameAllocatorTaskAccountingBegin` / `End` in
[`frame_allocator.h`](../../kernel/mm/frame_allocator.h)): every frame the
test's own task took from the allocator in the window must be back, and
a global `FreeFramesCount` drop larger than what other tasks and IRQ
handlers allocated in that window also fails. Both are hard panics on
any CPU count. A bare `FreeFramesCount` diff is not a valid oracle once
the scheduler runs, even on one CPU: another task can allocate while the
test is switched out (CI #503 lost one 1024x768 surface, 0x300 frames,
that way). A drop fully covered by foreign allocations logs a WARN and
fires the `loader.elf_unwind_smp_noise` probe.

The global check is only sound because the counts and the free-count
samples agree: each public `Allocate*` / `Free*` call charges its frames
while it still holds the frame-allocator lock, in the same critical
section that changes the free count, and `Begin` / `End` drain the
per-CPU pools and take the before/after samples (`free_frames_begin` /
`free_frames_end`) under that lock too. An earlier version charged after
the unlock, and the unlock re-enables interrupts, so a pending timer tick
could switch the allocating task out between the count drop and the
charge; the test then saw an uncharged drop and panicked a leak-free
boot.

`ElfLoad` is the segment-mapping path the
[process spawn](Process-Model.md#process-spawn) entry points
(`SpawnElfFile` / `SpawnElfLinux`) build on; the structural validators
also back the `readelf` / `exec` shell tools.

### Service package ELF staging

`ElfLoadImagePrepare` (`elf_load_image.h/.cpp`) is the non-publishing adapter
between an authenticated immutable executable object and the loader contracts
used by execd. It reuses `ElfValidate` and `ElfForEachPtLoad`; it does not carry
a second ELF header parser. The caller supplies the exact hash from a separately
authenticated package authority, a nonzero memory-object identity, frame hooks,
and bounded metadata/plan storage. The adapter:

1. hashes the stable source extent and compares it with that external authority;
2. preflights every PT_LOAD for checked file/VA bounds, the 256 MiB per-segment
   ceiling, user-canonical range, W^X, and an executable entry point;
3. stages segment bytes and zero-filled tails through `LoadImage`, including
   deterministic shared-page protection merging;
4. seals the image and exposes its normal `LoadPlan` bytes; and
5. releases every acquired frame on any post-initialization failure.

The adapter is compiled and structurally tested
(`tests/host/test_elf_load_image.cpp`, `add_host_test(elf_load_image)`).
The generated package has `ActivationReady = true`: the process-publication
adapter (via `CommitLifecyclePublication` in the scheduler's first-Task gate)
and endpoint-readiness adapter (via the `MARK_READY` syscall op in each
service binary's post-init path) are wired to truthful gates. The boot-time
activation loop (`ServiceBootstrapLiveActivateAllV1`) activates each service
in topological order, polling for dependency readiness between tiers.

## DLL Loader

`dll_loader.h` is the PE loader's companion for resolved imports and
explicit `LoadLibrary` calls:

```cpp
struct DllImage { /* file, base_va, exports, ref_count, ... */ };

DllLoadResult DllLoad(const u8* file, u64 file_len, mm::AddressSpace* as, u64 aslr_delta);
bool DllUnload(mm::AddressSpace* as, const DllImage& img);
u64  DllResolveExport(const DllImage& dll, const char* name);   // 0 = not found
u64  DllResolveOrdinal(const DllImage& dll, u32 ordinal);
```

Resolution paths:

1. **Implicit imports** — PE loader walks the `IMAGE_DIRECTORY_ENTRY_IMPORT`
   on load, asks the DLL loader to resolve each name against the named
   DLL's export table. Misses fire `kWin32StubMiss` and route through
   the [thunk table](../subsystems/Win32-DLLs.md) for known stubs.
2. **Explicit imports** — `GetProcAddress` thunks call back into the
   kernel at runtime. Export lookup is uncached. Forwarder chains are
   followed up to 4 hops (`kMaxForwarderDepth`); deeper chains fail.

The DLL loader does **not** synthesise a fake DLL for missing names —
that's the job of the Win32 thunk table. The loader either resolves to
a real export in a real DLL, or returns 0 and lets the PE loader decide
how loud to be.

`dll_loader_selftest.cpp` runs at boot: load a known DLL, resolve a
known export by name and by ordinal, assert the addresses match. A
failure here is a clear "imports are broken" signal long before any PE
binary is in flight.

## What One Launch Costs

`SpawnPeFile` does each step once per launch:

- **Map only what is needed.** `proc/dll_preload_policy.h` splits the built-in
  DLLs into an essential set, always mapped, and the rest, mapped when the EXE or
  a DLL it pulls in imports or forwards to them. This applies on every machine.
  A program can still `LoadLibrary` a DLL that was left out, and the run-time
  path follows the imports of what it loads with the same code
  (`MapNeededBuiltinDlls`). `dll-preload=full` on the kernel command line maps
  everything, for comparison.
- **Bind once.** Every import slot is resolved in one pass, after the whole DLL
  set is mapped. `PeParseExports` keeps the header shape and a name hash, so a
  lookup does not parse the DLL again.
- **Hash once.** A streamed EXE is hashed while its sections are mapped
  (`MapStreamThenAdmit`). The Guard, the deny rules and the Exploit Guard rules
  judge that digest before the process is published, and a refusal drops the
  mapping. The digest of an image inside the kernel's own read-only data is
  kept; nothing that comes from a volume is.
- **Stay quiet.** A normal launch writes under 1 KiB to the serial port. The
  per-DLL and per-import lines (`loader/loader_trace.h`) print under a smoke
  profile, which matches them, or with `launch-trace=1`. Failures always print.

Each launch ends with one `[launch]` line: total and per-phase microseconds,
DLLs, bound slots, missed and total lookups, bytes read and hashed, and serial
bytes. Slots, misses, lookups and serial bytes are kernel-wide counters, so work
on another CPU in the same window is included.
`tools/qemu/lat-bench.sh` measures and checks it (see
[Testing](../advanced/Testing.md)). Lab kernels accept `launch-delay=<phase>`,
which adds 1 ms to one phase, and `launch-slots=1|2` prints a digest or a dump of
every bound slot.

## Firmware Loader

Firmware is a different beast: opaque blobs from a vendor that drivers
hand the device. The loader exists to enforce three things:

- **Source policy** — `FwSetSourcePolicy()` chooses between the open
  (`/lib/firmware/duetos/open/`) and vendor (`/lib/firmware/`) namespaces.
  Both resolve only through the trusted ramfs root (`RamfsTrustedRoot()`),
  i.e. files baked into the kernel image at build time
  (`DUETOS_FIRMWARE_STAGING_DIR` → `tools/build/gen-firmware-ramfs.py`);
  no disk volume is consulted. See
  [Wireless Firmware](../drivers/Wireless-Firmware.md).
- **Trust basis** — a `DUETFWPK` package always has its SHA-256 payload
  digest checked, and its `FWSG` signature is verified against
  `kFwTrustRoots` (the dev root in Debug only; the
  `DUETOS_FW_TRUST_ROOT_HEADER` production root, or nothing, otherwise).
  Signatures are **required** unless `DUETOS_FW_REQUIRE_SIGNATURE=0` (the
  Debug default; a non-Debug configure with it OFF prints a CMake warning,
  and a TU built without the define requires them). `FwBlob::verified`
  means provenance: it is true only for a package whose signature
  verified against a trust root. An unsigned package that a
  `DUETOS_FW_REQUIRE_SIGNATURE=0` build lets load comes back with
  `verified = false` and the hit line reads `(duetfw package, UNSIGNED:
  DUETOS_FW_REQUIRE_SIGNATURE=0)`; a signed one reads `(duetfw package,
  signature verified)` (text from `HitProvenanceText`, pinned by
  `test_fw_blob_provenance_w3s8`). The SHA-256 digest alone proves only that the
  envelope is self-consistent, so it never sets the flag
  (`tests/host/test_fw_blob_provenance_w3s8.cpp`). A raw (non-package)
  blob is **trusted by the image**: the loader refuses any runtime-created
  (mutable) ramfs node, so a raw blob can only be image-baked; it is
  returned with `verified = false` and logged as `(raw, trusted by image)`.
  Every refused package logs a `[W] core/fw-loader ... REFUSED` line with
  the reason (no trusted root / unsigned / bad signature / lab opt-in).
- **Trace ring** — every firmware load (request, hit, miss) leaves a
  one-liner in the firmware trace ring, readable with the shell
  `fwtrace` command. The cleanroom-trace exercise in
  [`kernel/diag/crprobe.cpp`](../../kernel/diag/crprobe.cpp) deliberately
  asks for a missing blob to keep the miss path warm.
- **Package format** — `firmware_package.h` parses one header envelope
  around a single firmware payload. `FwPackageLooksLike` detects the
  envelope and `FwPackageHasFlag` reads its flags.

```cpp
core::Result<FwBlob> FwLoad(const FwLoadRequest& req);  // vendor, basename, size bounds
void FwRelease(const FwBlob& blob);
void FwSetSourcePolicy(FwSourcePolicy policy);
u32  FwTraceCount();
bool FwTraceRead(u32 index, FwTraceEntry* out);          // 0 = oldest
```

## Compat Shims

`compat_shim.h` holds the per-process compat policy the loader reads from
a sidecar file next to the image. It accepts three keys; no key changes
the stack or heap size.

- `ignore_debugger_present` — `IsDebuggerPresent` returns 0.
- `ignore_etw` — `EventWrite*` / `EventRegister*` become no-ops that
  return `ERROR_SUCCESS`.
- `fake_ok_stack_guarantee` — `SetThreadStackGuarantee` returns TRUE.

```cpp
bool ApplySidecar(Process* proc, const fs::RamfsNode* root, const char* program_name);
bool ApplyBuffer(Process* proc, const u8* buf, u64 buf_len); // same parser, from memory
bool ShouldIgnoreDebugger(const Process* proc);
bool ShouldIgnoreEtw(const Process* proc);
bool ShouldFakeOkStackGuarantee(const Process* proc);
```

The sidecar (`<program>.duetcompat` next to the PE) is one `key=value`
per line. Keys and boolean values (`1`/`true`/`yes`/`on`,
`0`/`false`/`no`/`off`) match ASCII case-insensitively and must match a
whole key; LF and CRLF line endings both work. Blank, whitespace-only
and `#` comment lines (indented or not) count as nothing; only a
`key=value` line with an unknown key raises `keys-unknown` in the
"sidecar applied" log line. A program name whose sidecar name
(`<program>.duetcompat` + NUL) does not fit 96 bytes gets no sidecar.
Host: `tests/host/test_compat_shim.cpp` (parser bounds, key matching,
counting, `JoinSuffix`, `PackBits`, under ASan). Boot: `compat::SelfTest`.

## PE Exports Helper

`pe_exports.h` is the shared walker over a PE's `IMAGE_DIRECTORY_ENTRY_EXPORT`:

```cpp
PeExportStatus PeParseExports(const u8* file, u64 file_len, PeExports& out);
bool PeExportLookupName(const PeExports& exp, const char* name, PeExport& out);
bool PeExportLookupOrdinal(const PeExports& exp, u32 ordinal, PeExport& out);
```

Both `DllResolveExport` and the runtime `GetProcAddress` thunk are thin
wrappers over it. Keeping the walker in one place means
forward-style hint validation and ordinal-vs-name resolution differ
in exactly one TU.

## Capability Gates

Image loading itself is not user-facing — the spawn path is. The
loader assumes the caller has already passed the syscall gate
(`kCapFsRead` and `kCapSpawnThread` to spawn a process; `kCapFsRead`
alone for `SYS_DLL_LOAD_FROM_PATH`) and concerns itself only with the
bytes.

Two loader-facing syscalls reach this surface from user mode:
`SYS_DLL_LOAD_FROM_PATH` (205) loads a built-in DLL by name, or a DLL
beside the program by relative path, together with the DLLs it needs
(`/lib/<name>` means the built-in one only, here and in
`SYS_DLL_BASE_BY_NAME`, 172), and
`SYS_COMPAT_QUERY` (206) exposes the per-image compat / API-set policy state
to a caller. See [Syscalls](Syscalls.md).

## How a DLL gets its address

Every loader that maps a DLL into a process (the curated preload and the
`/lib` auto-preload in `proc/spawn.cpp`, the side-by-side loader, and the
runtime `LoadLibrary` syscall) goes through `core::DllLoadAtFreeBase`. It
asks `loader::PickDllBase` for a base and then calls `DllLoad` there.

| Image | Where it goes |
|-------|---------------|
| `DYNAMICBASE` | 32 random rolls above the origin: 4 KiB steps within 1 MiB for curated and `/lib` DLLs, 64 KiB steps within 64 MiB for side-by-side DLLs |
| `DYNAMICBASE`, all rolls collide | 64 KiB steps from a random slot between the origin and `0x20000000` (or origin + 256 MiB for an origin higher up), wrapping; then on upwards through user space |
| no `DYNAMICBASE` | the preferred base, or nothing |

The origin is the preferred base. If the image does not fit between it and the
next keep-out range (below), the origin is the end of that range instead, so a
DLL linked at `0x30000000` or `0x6xxxxxxx` still gets a random base (from
`0x80000000`) and not the first one past the range. ImageBase 0 counts as
`0x10000`: the first 64 KiB are never used, and without `DYNAMICBASE` such a
DLL is refused. An image whose headers the PE parser cannot read is not mapped.

A base is never below the preferred one (the relocation delta is unsigned),
never in the Win32 subsystem block `[0x50000000, 0x80000000)`, and below
4 GiB for PE32. It is clear of the EXE image, of every DLL already loaded and
of anything else mapped or reserved in the address space
(`mm::AddressSpaceUserOccupantEnd`: owned pages, borrowed section views,
reservations, file VMAs). Relocatable images also stay out of
`[0x20000000, 0x50000000)` (automatic mappings, then `VirtualAlloc`) and out
of the 64-bit `VirtualAlloc` arena, so that a later allocation is not handed
pages a DLL already holds.

With no base, runtime `LoadLibrary` returns NULL with
`ERROR_NOT_ENOUGH_MEMORY` (8) and logs
`[dll-load] DllLoad FAIL status=MapFailed reason=no free base` (the
side-by-side path logs `no room in the address space`). A DLL that was found
but is malformed or of the wrong bitness gives `ERROR_BAD_EXE_FORMAT` (193)
on both paths.

## Threading and Locking

- The loader is **per-image stateless**: every call takes the image's
  bytes and a fresh `AddressSpace` to populate. No global mutable state.
- The firmware trace ring is a plain unsynchronized buffer, written from
  driver bring-up only.
- DLL image cache is per-process, kept in the process's `LoadedDlls`
  table.

## Known Limits / GAPs

- **Huge images.** A DLL whose `SizeOfImage` is above 65534 pages (just
  under 256 MiB) gets no base: the address-space query cannot vet a longer
  range.
- **Fixed-base DLLs and `VirtualAlloc` reserves.** A DLL without
  `DYNAMICBASE` may sit in a mapping arena. A `MEM_RESERVE` region with no
  committed page is not visible to the address space, so it is not seen.
- **Fixed v0 stack VA.** `ElfLoad` places the stack below a fixed
  low-canonical top (`0x7FFFF000`) rather than in a per-process stack
  arena; stacks do not grow.
- **Static TLS** works for the EXE, spawn-time DLLs and runtime-loaded
  64-bit DLLs, including attach callbacks; some detach callbacks never run
  (see [PE Loader](../subsystems/PE-Loader.md)). Runtime-loaded DLLs in a PE32
  process get no static TLS slot.
- **No relocation streaming.** Whole-image relocation runs in one pass
  before the image is handed back. Lazy relocation is not planned.

## Related Pages

- [PE Loader](../subsystems/PE-Loader.md) — PE/COFF detail
- [Win32 DLLs](../subsystems/Win32-DLLs.md) — what the loader resolves
  imports against
- [Win32 Surface Status](../reference/Win32-Surface-Status.md) — per-export
  REAL / STUB / MISSING inventory
- [Wireless Firmware](../drivers/Wireless-Firmware.md) — firmware loader
  consumer
- [Rust Subsystems](../tooling/Rust-Subsystems.md) — `exec_meta_rust`
  crate
- [Memory Management](Memory-Management.md) — where loaders place their
  segments

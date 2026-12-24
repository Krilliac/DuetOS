# Memory Management

> **Audience:** Kernel hackers, driver authors
>
> **Execution context:** Kernel — single CPU at boot, all CPUs after `SmpStartAps`
>
> **Maturity:** v0 stable; allocators SMP-safe (frame/kheap reentrant spinlock, slab per-cache mutex or irqsave spinlock). Slab caches have per-CPU magazines; the per-CPU frame pool still runs under `g_frame_lock`.

## Overview

Memory management on DuetOS is structured as four cooperating layers:

```
[ application VAs ]                     ring 3
       |
[ per-process AddressSpace ]            kernel/mm/address_space.{h,cpp}
       |
[ Managed paging API ]                  kernel/mm/paging.{h,cpp}
       |
[ Physical frame allocator ]            kernel/mm/frame_allocator.{h,cpp}
       |
[ Multiboot2 memory map ]               kernel/mm/multiboot2.{h,cpp}
```

The kernel heap (`KMalloc` / `KFree`) starts with 16 MiB from the frame
allocator, grows on demand and gives memory back. It is addressed through
the higher-half direct map.

## Physical Frame Allocator

Bitmap-backed, one bit per 4 KiB frame.

- Default-init = "used"; only `Available` regions from the Multiboot2 map
  are flipped to "free".
- The low 1 MiB stays reserved (real-mode IVT, BDA, EBDA, legacy video,
  SMI handlers).
- Reserved at init: kernel image (`_kernel_start_phys`..`_kernel_end_phys`),
  the bitmap itself, the Multiboot2 info struct, and frame 0 (aliases the
  `kNullFrame` sentinel).
- `AllocateFrame` is a hint-rewinding linear scan; `FreeFrame` rewinds the
  hint to the lowest freed frame.
- `AllocateContiguousFrames(count)` for the heap and any future caller
  that needs N consecutive frames.

### What total and free mean

| Counter | Meaning |
|---------|---------|
| `TotalFrames()` | RAM the allocator manages, holes in the address space left out |
| `FreeFramesCount()` | the part of it an allocation can get right now |
| `InstalledFrames()` | all RAM fitted, reachable or not. For showing the user only, never a budget |
| `LowTotalFrames()`, `LowFreeFramesCount()` | the same two figures for the first 1 GiB |

`total - free` is therefore always memory in use, and `free / total` a true
pressure figure. On a 4 GiB machine the total is about 4 MiB below the fitted
figure of 4091 MiB: only whole 2 MiB pieces of RAM above 1 GiB are used.
`SystemMemoryStatsRead()` (`kheap.h`) is the byte-level view built on the same
three counters. Host test: `test_mm_ram_accounting`, which runs the real
allocator on fake 512 MiB to 8 GiB maps through `tests/host/mm_host_world.h`.

Highest usable address ignores reserved MMIO (otherwise QEMU q35's
1 TiB pflash region would balloon the bitmap to 32 MiB).

The allocator gained `AllocateFrameInRange(PhysAddr max_phys)` for zone-clamped
allocations (a bitmap search that clamps the highest frame considered to
`max_phys >> kPageSizeLog2`, capped at `g_alloc_ceiling_frames`) and
`FreeFramesInRange(PhysAddr max_phys)` (a bitmap counter of free frames
strictly below `max_phys`; frames above `g_alloc_ceiling_frames` are never
marked free, so it counts only frames that can be allocated). `kernel/mm/zone.cpp`'s `AllocateZoneFrame` picks
the ceiling per zone (`kZoneDmaCeiling` = 16 MiB for `Zone::Dma`,
`kZoneDma32Ceiling` = 4 GiB for `Zone::Dma32`, no ceiling for `Zone::Normal`)
and routes through this API.

### Page fills and the frame lock

Every frame is zeroed before a caller sees it and poisoned with `0xDE` when it
is freed. Neither 4 KiB fill runs under `g_frame_lock`:

- **Allocate:** take the frame and charge it under the lock, drop the lock,
  zero it. The frame is already marked used, so nobody else can reach it.
- **Free:** check the whole run under the lock (reserved ranges, live page
  tables, already free, parked in any CPU's pool, being freed by someone else),
  note it in `g_freeing_runs`, drop the lock, poison it, then take the lock
  again, remove the note and give the run back. A refused free panics before a
  byte is written. The note is what catches a second free that arrives during
  the fill: by the time the fill ends the frame could otherwise have a new
  owner. With all 32 notes in use, a free does its fill under the lock.

Frames the machine-check path tagged as failing (`IsFramePoisoned`) are neither
written to nor returned, for single frames and for runs. Contiguous runs are
not zeroed on allocation, except `count == 1`.

One alloc / free pair on a release-lab VM (WHPX, 2026-12-21, 20,000 pairs per
sample, 6 samples each) went from 634-784 / 685-866 cycles to 175-223 /
393-566, fills included. Host test: `test_mm_frame_fill`.

### Memory zones and `Zone::Dma` on x86_64

On standard x86_64 builds, the kernel image extends well past the 16 MiB
legacy-ISA DMA ceiling (measured 2026-12-15 at commit `511e5017f`):

- **`x86_64-debug`**: `_kernel_end_phys = 0x06E65000` (~110 MiB, `.bss` ~52.7 MB)
- **`x86_64-release`**: `_kernel_end_phys = 0x04059000` (~64 MiB, `.bss` ~44 MB)

Because the kernel image covers the entire `0..16 MiB` window, `Zone::Dma`
normally has **0 free frames** on this layout. No driver requests `Zone::Dma`
(drivers either request `Zone::Dma32` / `Zone::Normal` or call
`AllocateFrame` / `AllocateContiguousFrames` directly). At boot, `ZoneSelfTest`
logs the `Zone::Dma` free-frame count once at `DEBUG` (`boot: Zone::Dma
(<16 MiB) free frames`). Both `ZoneSelfTest` and `DmaSelfTest` gate on
`FreeFramesInRange(kZoneDmaCeiling) == 0` before attempting any `Zone::Dma`
allocation: when `Zone::Dma` is empty, both emit an explicit `self-test SKIP`
citing the kernel image coverage with no `Zone::Dma` `WARN` (never a
misleading `WARN`), while keeping allocation, stats, and ceiling checks mandatory for `Zone::Dma32`
(`< 4 GiB`), `Zone::Normal`, and `Zone::Mmio` (and for `Zone::Dma` whenever a
smaller layout leaves frames free below 16 MiB; if frames are free below 16 MiB
but no 8 KiB contiguous run exists, `DmaSelfTest` emits an explicit `SKIP`
reporting the free-frame count; pinned by host test `test_mm_zone_w4`). The
32 MiB floor on `.kernel_elf_blob` in `kernel/arch/x86_64/linker.ld` floats the
optional embedded installer blob cleanly above `.bss` inside the 1 GiB direct
map and keeps its reservation disjoint from `_kernel_start_phys.._kernel_end_phys`.

## Higher-half Kernel + Direct Map

The kernel runs at `0xFFFFFFFF80000000` (the canonical higher half).
The first 1 GiB of physical RAM is aliased through that base via 2 MiB
PS pages — the **direct map**. `PhysToVirt` / `VirtToPhys` convert
within that window and the high map below, and panic on anything else.

```
0xFFFFFFFF80000000 .. 0xFFFFFFFFC0000000   higher-half direct map (1 GiB)
0xFFFFFFFFC0000000 .. 0xFFFFFFFFE0000000   kernel MMIO arena (512 MiB)
0xFFFF888000000000 + P                     high map: RAM at P >= 1 GiB (up to 512 GiB)
```

### Low and high memory

The first 1 GiB is **low** memory, all RAM above it is **high** memory.
`PagingMapHighMemory()` (`kernel/mm/paging.cpp`, layout in `mm/high_map.h`)
maps high RAM in `PML4[273]`, writable and never executable, with 1 GiB pages
if the CPU has them and 2 MiB pages if not. It runs before the first address
space exists, because each one copies the kernel half of the PML4. Only 2 MiB
pieces that are RAM throughout are mapped, so device memory never gets a
cacheable alias. `PhysToVirt` / `VirtToPhys` pick the right map; an address in
neither panics.

| Entry point | Returns |
|---|---|
| `AllocateUserFrame()` | high first, then low, but never the last 1/16 of low memory |
| every other allocator call | low only |

User pages (program images, stacks, `mmap`, `VirtualAlloc`, Win32 heaps, shared
memory) and cached file pages use `AllocateUserFrame()`. Page tables, kernel
stacks, the kernel heap and DMA buffers stay low, so a device with 32-bit
addresses never sees a high frame. `TryVirtToPhys` answers only for low memory:
the block layer uses it to decide between direct DMA and its bounce buffer, so
a disk read into a high page is copied once.

Sharer counts (`mm/page_ref`) sit in 128 KiB heap chunks, one per 128 MiB of
physical memory, allocated when a frame in that range is first shared.

Proof: host tests `test_mm_high_alias` and `test_mm_high_frames`;
`tools/test/high-memory-smoke.sh` can boot 512 MiB to 8 GiB, commits up to
1.5 GiB over eight address spaces, reads it back and checks that every frame
returns. Only its 2 GiB leg has been run on this code (2026-12-24, TCG): no boot
has yet used frames above 4 GiB, 1 GiB leaves or KPTI with the high map.

## Memory reclaim

`kernel/mm/reclaim.{h,cpp}` keeps a list of caches that can give memory back.
`main.cpp` registers them in this order:

| Cache | Gives back | Keeps |
|---|---|---|
| wallpaper | the backdrop of a theme that is no longer shown | the one on the screen |
| DLL cache | file copies no image uses, oldest first | copies whose DLL is loaded in a process |
| page cache | clean pages mapped nowhere | dirty, mapped or in writeback |

After them, empty kernel heap memory returns to the frame allocator. Reclaim
runs at three points:

- The `kreclaim` thread checks once a second, or every 250 ms while less than
  1/8 of low memory is free. When free memory, low or total, is under 1/12 of
  low memory it reclaims until 1/8 is free.
- `AllocateUserFrame()` reclaims before it reports that no frame is left. This
  covers user commit, `mmap` and page-cache fills.
- Page-table allocation, DLL loads and program loads (`KMallocReclaim`) do the
  same.

An allocation that reclaims goes on, cache after cache, until it can have what
it asked for or no cache gives anything more. Bytes freed into the kernel heap
do not count for a caller that needs a frame: only a heap run that is empty as a
whole turns into frames.

An image holds one reference on the cached file copy of a side-by-side DLL.
`DllUnload`, a failed spawn or process teardown (`ProcessReleaseDllImages`)
drops it.

Reclaim does nothing in a context that may not sleep (interrupt, spinlock held,
critical section). `ReclaimFreedBytes()` counts what it has freed; each run logs
its share at debug level. Proof: host tests `test_mm_reclaim` and
`test_runtime_dll_lifecycle`. `tools/test/reclaim-smoke.sh` pauses the thread,
leaves 32 KiB free on a 512 MiB machine and starts a program, which must make the
caches give memory back itself.

## Managed Paging API

`MapPage` / `UnmapPage` / `MapMmio` walk the boot PML4 (adopted by
reading CR3 — no PML4 swap). Fresh PT pages come from the frame
allocator and are addressed through the direct map. EFER.NXE is
enabled, so `kPageNoExecute` (`PTE bit 63`) is honoured — the basis for
W^X.

`MapMmio` always sets `kPageCacheDisable` (PCD); `kKernelData` does not
(cacheable RAM is the default; opting out is the special case).

The MMIO arena is a bump allocator and never reclaims VA. Code that maps
the same firmware-fixed window more than once (MSI-X tables, virtio
capability regions, anything a driver restart or PCI rescan re-runs) uses
`mm::MapMmioShared`. It returns an existing covering `kKernelMmio`
mapping from a 128-slot table (`kernel/mm/mmio_map_cache.h`) and
allocates only on first use; lookup, bump and map run under the paging
lock, so two first-time callers never double-map. A full table still maps
(unrecorded, logged once). Shared VAs stay mapped for the whole boot:
`UnmapMmio` refuses a range that overlaps one and logs a WARN.

Every driver init path that a fault-domain restart re-runs maps its BAR
this way: AHCI ABAR, NVMe BAR0, the NIC BARs (behind the bounded BDF/BAR
cache in `net.cpp`), HDA/audio BAR0, GPU BAR0, virtio-gpu capability
windows, the SDHCI slot window and the linear framebuffer
(`FramebufferInit` / `FramebufferRebind`; a reused framebuffer window
keeps the PAT type the last bind programmed). Paths that run once per boot
(xHCI BAR0 in `UsbInit`, ECAM, IOMMU register files, TPM, MEI/PSP/NPU,
LAPIC/IOAPIC/HPET) and probes that unmap straight away (AMD BAR5/VRAM-tail
probes, SMBus/I2C, the TPM event log) stay on `MapMmio`; the latter still
spend VA per call, since `UnmapMmio` frees page tables only.

The write-combining type of the framebuffer comes from PAT slot 6, and
`IA32_PAT` is per-CPU. `FramebufferEnableWriteCombining` programs the online
CPUs and publishes the value (`arch/x86_64/pat.h`); an AP loads it in the
`StartingPat` hotplug step and the boot CPU reloads it on S3 resume. The boot
self-test `[pat-selftest]` compares the MSR on every CPU.

Proof: `tools/test/mmio-restart-smoke.sh` boots with
`mmio-restart-probe=1` (`kernel/security/mmio_restart_probe.cpp`), which
restarts each BAR-owning driver domain and prints
`[mmio-restart-probe] domain=<name> restart=ok grown=<hex> first=<hex> leak=no` per
domain; growth on two restarts in a row is a leak and fails the smoke.

`MapPage` and `UnmapPage` do not split 2 MiB PS pages.
`ProtectKernelImage` and the boot-stack guard do split the direct-map
pages they need.

## Kernel Heap

First-fit + coalescing freelist over segments: runs of contiguous frames
used through the direct map.

- **Growth.** Boot takes 16 MiB (`kKernelHeapInitialBytes`). When nothing
  fits, `KMalloc` adds a segment of 8 MiB (`kKernelHeapStepBytes`) or the
  size of the request if that is larger. If no such run of frames is free it
  tries 256 KiB, then the exact size.
- **Limit.** `KernelHeapLimitBytes()`: a quarter of usable RAM, at least
  128 MiB (`kKernelHeapMinLimitBytes`). Past it `KMalloc` returns null.
  "Heap percent used" everywhere means used bytes of this limit, not of the
  memory held now.
- **Shrinking.** A grown segment that becomes one free chunk goes back to
  the frame allocator, except for one spare of at most 8 MiB.
  `KernelHeapDrainBins` (memory pressure) releases the spare too. The boot
  segment stays. A single live allocation pins its whole segment.
- **Locking.** Frames are taken and returned with `g_kheap_lock` dropped.
  The new size is counted against the limit first, so CPUs growing at once
  cannot pass it together. Lock order: slab cache, heap, frame allocator.
- **Pointer check.** One bit per direct-map page says whether the heap owns
  it, so `KFree` rejects a foreign pointer in O(1). A 32-byte header at the
  start of each segment keeps chunks of neighbouring segments from merging.
- Host test with the real frame allocator: `test_mm_kheap_growth`.

Chunks:

- `ChunkHeader` is 32 bytes (`size`, `magic`, `next`, `caller_rip`),
  `alignas(16)`. Payload alignment is 16 bytes; a 16-byte trailer canary
  follows every payload.
- A live chunk keeps `next == nullptr` (KFree's slab-route discriminator
  reads it; see `kernel/mm/kmalloc_route.h`).
- Free + coalesce: insert in address order, merge with both neighbours
  if physically adjacent.
- Size-class bins: freed chunks of the 12 smallest sizes (payloads
  16–192 B) park in exact-size LIFO bins (depth 8) outside the
  freelist. KMalloc tries the matching bin first and drains every bin
  back into the freelist once before declaring the pool exhausted. An
  empty freelist is therefore not an exhausted heap: only `bytes == 0`
  or an uninitialised heap (`g_limit_bytes == 0`) bail early (deep-pass
  A-B24; host test `test_mm_kheap_bins_w3ua2`).
- `KFree` checks for a pointer outside the pool and for a chunk header
  with size below minimum / above pool, which catches double-free and
  wild pointers. An outside-pool pointer panics in debug builds; release
  builds log it and ignore the free.

KMalloc/KFree are **IRQ-safe** (T5-04, 2026-05-10): every entry
brackets the freelist + bin mutations with a `KheapIrqOff` RAII
that disables interrupts and restores `IF` only if it was set on
entry. **SMP-safe (landed):** the frame allocator and kheap now
take a reentrant `sync::SpinLock` (`g_frame_lock` / `g_kheap_lock`)
at every public entry via `SpinLockRecursiveGuard` — `cli`/`sti`
alone gave zero cross-CPU exclusion, so concurrent
`AllocateFrame`/`KMalloc` from APs could double-allocate or corrupt
the freelist. The guard is irqsave (subsumes the old
`FramePoolIrqOff`/`KheapIrqOff`) and reentrant (the public
entries legitimately call one another, e.g.
`AllocateContiguousFrames`→`AllocateFrame`, without splitting
each into a `*Locked` worker). Slab is SMP-safe through its per-cache
lock. Slab caches have per-CPU magazines. The per-CPU frame pool exists
but still runs under `g_frame_lock`, so it does not reduce lock
contention yet. Still open too: buddy coalescing in the frame allocator, and
per-CPU scaling for `KMalloc` above 512 B (still `g_kheap_lock`).

### Allocator family — context contract

| Allocator | Function | IRQ-safe | SMP-safe | Sleeps |
|-----------|----------|----------|----------|--------|
| Frame allocator | `AllocateFrame` / `FreeFrame` | yes (irqsave guard) | yes (`g_frame_lock`, reentrant) | no |
| Kernel heap | `KMalloc` / `KFree` | yes (irqsave guard; ≤512 B routes to irq-safe slabs) | yes (`g_kheap_lock`, reentrant) | no |
| Slab cache, irq-safe (`SlabCacheCreateIrqSafe`) | `SlabAlloc` / `SlabFree` | yes | yes (irqsave spinlock) | no |
| Slab cache, default | `SlabAlloc` / `SlabFree` | no — process context only | yes (per-cache `sched::Mutex`) | may sleep on the cache mutex |
| Kernel stacks | `AllocateKernelStack` / `FreeKernelStack` | no — caller must be in process context | yes (`g_kstack_lock`) | no |

The frame allocator, `KMalloc` and irq-safe slab caches are safe to call
from timer IRQ, IPI handler, panic path and syscall fast path. Default
slab caches are not. A kernel stack is 32 pages (128 KiB); its page
mapping runs outside `g_kstack_lock`, and the allocator is documented as
process-context only.

**Zero-init pattern**: every kernel struct that embeds sync primitives
(`SpinLock`, `Mutex`, etc.) must be `memset(0)` before first use. The
allocator returns potentially-dirty memory; primitives expect zeroed
storage to be unlocked. See [`Coding-Standards`](../tooling/Coding-Standards.md).

## DMA-coherent allocation

`mm::AllocDmaCoherent(bytes, zone)` returns zone-clamped contiguous
frames with a cached direct-map alias on x86_64. PCIe is HW-coherent so
no UC remap or cache flush is needed; `DmaSync*` are mfence/lfence on
x86. On AArch64 the sync calls do per-line cache maintenance plus a
barrier (`dma.cpp`). Boot self-test asserts MMIO reject,
zero-byte reject, per-zone alloc, ceiling, write/read round-trip, and
reuse-after-free. First consumer: iwlwifi TFD/RBD rings (4 × 32 KiB TX
+ 1 × 2 KiB RX in `kZoneDma32`).

## Per-process Address Spaces

`mm::AddressSpace` owns a per-process PML4 with the kernel's higher
half mirrored in. CR3 is reloaded on context switch when the next
task's address space differs from the current one. Userland mappings
live in the low half; kernel mappings live in the high half and stay
identical across every address space.

`SYS_VM_ALLOCATE` on the caller's own address space needs no capability
for data pages; an executable protection needs `kCapJitCode`, and a
foreign process needs `kCapDebug`. It reserves the whole range
(`AddressSpaceReserveUserRange`) before mapping and returns
`kStatusConflictingAddresses` if the range overlaps something already
there, so a guest cannot drive a present-PTE `PanicAs` by allocating at a
mapped hint address. On a mid-loop failure it releases the reservation,
which unwinds the pages already mapped. (Security audit SEC-003,
CWE-617/459, 2026-06-07.)

Giving a reservation back never fails because of a kernel write lease
(`AddressSpaceAcquireWriteLease`: a syscall pins the user pages it will store
its result to). Leases on reserved ranges are ordinary, since every thread stack
is a reservation. If one overlaps the range, `AddressSpaceReleaseUserReservation`
marks the row `closing` and returns true at once: the token is dead, the range
takes no new page, reservation or lease, the leased pages and their frames stay,
and the last overlapping lease finishes the release. It does not wait, because
its caller can be the reaper. A lease dropped where the task cannot sleep leaves
the rest to the next reservation, exec or the destruction of the address space.
Host test: `test_as_reservation_lease`.

A process owns the only lasting reference on its address space; a truncate of a
mapped file and a debugger read hold one for a moment. Process exit first calls
`AddressSpaceBeginLastRelease`: no new short references are handed out, and if
one exists the reaper puts this exit aside and retries it every tick, because the
holder may be suspended inside the kernel and the one reaper serves every process
(see [Process Model](Process-Model.md)). `AddressSpaceReleaseAsLastOwner` then
drops the owner's reference and returns once the page tables are gone. Only after
that does exit release section and memfd frames whose exact unmap was refused.
An aborted process creation has no reaper to hold up and waits in
`AddressSpaceReleaseAsLastOwner` itself. Either wait logs a warning with the
reference count and fires the probe `mm.as_release_stalled` after one second, then
every 30 seconds. Host test: `test_exit_as_shared_ref`.

## File Page Cache

`kernel/mm/page_cache.{h,cpp}` (index in `page_cache_core.h`) caches the
pages of file-backed user mappings: one frame per (file, page), shared by
every mapping of the file, written back by msync / munmap / the last
release. Backends (Linux mmap: FAT32, RamVol, DuetFS) supply read / write /
destroy callbacks; write(2) and truncate paths call
`PageCacheNoteFileWrite` / `PageCacheNoteFileTruncate` after the backend
change so cached pages stay coherent.

- **Fill vs write (A-B7).** A miss reads the page with no lock held. The
  fill registers a `PendingFill` record (on its stack, linked into the
  file under the cache lock) for the read; a write or truncate note that
  touches that page marks it stale, and the fill drops its possibly-old
  copy and reads again (at most `kFillAttempts` = 8). Writes to other
  pages never force a re-read. A fill that keeps losing is never cached:
  a MAP_PRIVATE fault gets a private copy, a MAP_SHARED fault fails
  (SIGBUS).
- **Synchronous flush (A-B23).** A flush that meets another writeback of
  the same file in flight waits for it (one tick per round, at most
  `kInFlightWaitRounds` = 10 s) and collects again; pages the other
  writeback failed are dirty again and get written by this flush, so
  msync never reports success for data still in flight. Past the bound
  it reports EIO.
- **Failed final writeback** keeps the data (retained files, bounded
  retries and backlog; A-B9) — see the header comment in
  `page_cache.cpp`.
- **Truncate -> SIGBUS (A-B22 / L11).** `PageCacheFile` tracks subscribed
  mapping owners (`PageCacheSubscribeMapping` / `PageCacheUnsubscribeMapping`)
  and an atomic shrink epoch (`truncate_seq`). When `PageCacheNoteFileTruncate`
  shrinks a file, it zeroes and cleans bytes past the new end, bumps
  `truncate_seq`, retains live subscribed `AddressSpace`s via
  `AddressSpaceTryRetain` under `CacheLock`, releases `CacheLock` (strictly
  preserving `as->mutation_lock -> CacheLock` lock order), and invokes
  `AddressSpaceRevokeTruncatedFilePages` via decoupled `PageCacheMappingCallbacks`.
  `AddressSpaceRevokeTruncatedFilePages` unmaps all `MAP_SHARED` and un-broken
  `MAP_PRIVATE` pages wholly past the new EOF with TLB shootdown and direct
  `PageRefRelease` (no dirty note), preserving write-leased pages and
  already-COW-broken `MAP_PRIVATE` copies; `PageCacheNoteFileTruncate` then
  reclaims newly-idle past-EOF slots in batches against the live size.
  `AddressSpaceResolveUserFault` captures `truncate_seq` via
  `PageCacheGetPageWithSeq` and retries if it moved before mapping, closing
  the fault-vs-truncate TOCTOU so subsequent past-EOF touches fault and
  deliver `SIGBUS` (`BUS_ADRERR`).

Host tests: `test_mm_page_cache_w3ua2`, `test_mm_page_cache_retain_w2h`,
`test_mm_page_cache_coherence_wave26`, `test_page_cache_truncate_sigbus_l11`.

## Kernel Stack Guard Pages

Every task has an unmapped low-edge guard page on its kernel stack.
Stack overflow into the guard takes a `#PF` instead of silently
clobbering the next allocation. The boot stack additionally uses a
high-VMA alias so the early CR3 swap to a per-process PML4 doesn't
unmap the active stack mid-call.

## User-Mode Thread Stacks and Guard Gaps

Secondary threads created via Win32 `CreateThread` (`DoThreadCreate` in
`kernel/subsystems/win32/thread_syscall.cpp`) carve disjoint demand-grown
slots inside `[0x68000000, 0x6FFFC000)` managed by `core::UserStackArena`
(`kernel/proc/user_stack.h`, hosted in `Process::thread_stack_arena`).
Each slot owns its own `core::UserStackRange` attached to the scheduler
`Task` via `SchedPrepareOwnedUserStack`:

- **Inter-slot unmapped gap (`kUserStackSlotGapPages = 4`, 16 KiB):**
  Sits permanently unreserved and unmapped at `[slot_lo, guard_lo)`
  below every slot's SEH guard window (plus 16 KiB reserved unmapped
  below the main TEB at `0x70000000`). Even after a one-shot guard fault
  sets `guard_taken = true` and maps `[guard_lo, reserve_lo)` for user
  SEH recovery, overflowing further below `guard_lo` returns
  `UserStackFault::NotStack` instead of touching an adjacent sibling
  thread's stack.
- **Clamped reserve sizing & slot reclamation:**
  `UserStackPlanThreadReserveBytes` clamps requested reserve sizes into
  `[kUserStackReserveMin, kUserStackReserveMax]` (`64 KiB`–`4 MiB`,
  defaulting `0` to `64 KiB`; `SYS_THREAD_CREATE` keeps 2-arg ABI
  compatibility by passing `0`). On thread exit,
  `ProcessPublishWin32ThreadExit` marks the slot `Reclaimable`, and
  `UserStackArena` probes `AddressSpaceReserveUserRange` before reuse so
  asynchronous `ReaperMain` teardowns are never collided with or leaked.
- **PE32 threads** enter through the compat (`CS=0x3B`) thread path with
  their own TEB32 and guarded stack.

## User Pointer Bounds Validation (PE32 vs 64-bit)

`mm::IsUserAddressRange` (`kernel/mm/paging.cpp`, backed by
`kernel/mm/uaccess_bounds.h`) gates `CopyFromUser`, `CopyToUser`,
`ProbeUserWriteRange`, `CopyUserCString*`, and `CopyUserString16*`
using `CurrentProcess()->user_is_pe32` (when `cpu::BspInstalled()` is
true, preserving `PagingSelfTest` before BSP per-CPU init):

- **64-bit native processes:** User ceiling `mm::kUserVaMax` =
  `0x00007FFFFFFFEFFF` (exclusive top `kUserVaTopExclusive` =
  `0x00007FFFFFFFF000`, Linux `TASK_SIZE_MAX`). The last canonical page
  `0x7FFFFFFFF000..0x7FFFFFFFFFFF` is never mappable: an instruction
  ending at 2^47 (`syscall` at `0x7FFFFFFFFFFE`, `int 0x80`, `int3`, a
  single-step trap) would leave a non-canonical return RIP, and `iretq`
  would raise #GP at CPL0 after `swapgs`. `MapOwnedUserPage` (the
  chokepoint that `AddressSpaceMapUserPage` and the reservation-token
  variant wrap) refuses that page without panicking; the file-fault
  resolver maps through its locked body only inside file VMAs, which are
  bounded by `kUserVaTopExclusive` when they are registered. Linux `mmap`
  `MAP_FIXED` there returns `-ENOMEM` and `mremap` onto it `-EINVAL`. The
  boot self-test `[mm/as] user-va-ceiling self-test OK` covers only the
  chokepoint (refusal, no PTE left, the page below still maps); the
  syscall paths are covered at run time by the opt-in
  `tools/test/top-page-syscall-smoke.sh` (`va_probe=top-page`, see
  below). The hardware
  boundary `kUserCanonicalTopExclusive` (2^47) is kept only for
  "is this in the user half at all" sanity checks;
  `tools/test/test-user-va-ceiling-contract.py` rejects a re-introduced
  literal copy of either limit.
- **Ring-3 return gate (defence in depth):** every trap-frame return to
  ring 3 (the SYSCALL entry `syscall_entry.S`, NT `nt_syscall_entry.S`,
  `isr_common`) checks `frame->rip` bits 63..47
  before `swapgs` (`mm::IsCanonicalUserReturnRip`). A bad RIP goes to
  `UserReturnNonCanonicalRip` (`arch/x86_64/traps.cpp`): SIGSEGV with
  `SI_KERNEL` for a Linux process when its handler lands at a canonical
  RIP, otherwise the task is cancelled; `iretq` never sees the bad RIP.
  No unprivileged frame writer can reach it today (sigaction handlers,
  sigreturn, `SYS_THREAD_SET_CONTEXT`, fiber switch and exec entry all
  validate first; the kernel debugger's `BpWriteRegs` refuses a RIP or
  RSP outside the canonical user half with `BpError::InvalidAddress`).
  The slow path is exercised by fault injection instead: with
  `va_probe=top-page` on the cmdline, `arch/x86_64/va_ceiling_probe.cpp`
  enters both live ring-3 return gates — the Linux SYSCALL stub
  (`linux_syscall_return_gate` in `subsystems/linux/syscall_entry.S`) and
  the shared IDT/native `int 0x80` return gate (`isr_user_return_gate` in
  `arch/x86_64/exceptions.S`) — with `frame->rip = 2^47`. The Linux leg
  must reach its SIGSEGV handler in ring 3 (`si_code = SI_KERNEL`,
  `uc_mcontext.rip = 2^47`); the native leg has no handler and must be
  cancelled (`reason=UserFault`). The same run
  puts a `syscall` in the last two bytes below the ceiling: the CPU's
  return RIP is `0x7FFFFFFFF000`, canonical, and the fall-through is an
  ordinary ring-3 #PF. The first-entry paths in `usermode.S` (`EnterUserMode*`)
  have no RIP gate; their callers pass loader- or syscall-validated
  entry points (`SYS_THREAD_CREATE` checks `IsUserAddressRangeForMode`,
  the ELF/PE loaders bound images by `kUserVaTopExclusive`).
- **PE32 compat processes (`CS=0x3B`):** Strict 32-bit limit
  `0x00000000FFFFFFFF` (`mm::kPe32UserMax`) with overflow-safe
  `addr + (len - 1)` checking.
- **Syscall boundary checks:** `SYS_PROCESS_VM_QUERY`, `SYS_VM_ALLOCATE`,
  `SYS_VM_FREE`, `SYS_VM_PROTECT`, and `SYS_SECTION_MAP` enforce
  `UserMaxAddressForMode(target->user_is_pe32)`. Compat
  `SYS_THREAD_SET_CONTEXT` preserves `CS=0x3B`/`SS=0x43`, validates
  `Rip`/`Rsp` against the target's mode limit, and zero-extends compat
  GPRs, matching `exceptions.S` 32-bit trap-entry register scrubbing.

## AddressSpace Region Table & Lifetime

Each `mm::AddressSpace` separates long-running VM operations from bounded
structural table updates with a two-level lock hierarchy (`kernel/mm/address_space.{h,cpp}`):

- **Transaction lock (`mutation_lock`, `sched::Mutex`):** serializes task-context
  map, unmap, protect, and fork mutations so a same-VA mutation cannot overtake an
  in-flight TLB shootdown or frame retirement.
- **Structural lock (`regions_lock`, IRQ-safe `sync::SpinLock`):** protects only
  bounded scans, swap-with-last compaction, `region_count` updates, and PTE commits.
  Page-table frame allocation, frame copying, cross-subsystem calls, and shootdown
  waits run outside it, so spinlock-holding readers (such as the breakpoint byte
  resolver) take only the bounded spinlock and never sleep.
- **Shootdown-before-free & table pruning:** empty user-half PT/PD/PDPT paths are
  pruned during the structural commit, and leaf/table frames are freed only after
  confirmed per-target IPI completion across `active_cpu_mask` (with migration
  pinned during mask snapshot; no timeout-based reuse of an owned frame).
- **Audited lookup callers & fork:** `dbg_core.cpp` uses O(1)
  `AddressSpaceCopyUserRegionPageByIndex`, `service_bootstrap_activation.cpp` uses
  atomic `AddressSpaceUnmapUserPageIfFrame`, `elf_loader.cpp`/`pe_loader.cpp` assert
  `AddressSpaceIsExclusivePrePublication`, and cross-AS read/write runs through a
  bounded transaction-copy API (keeping caller user-copy outside the AS transaction).
  Multi-threaded `fork()` serializes `vm_transaction_lock`,
  `parent->as->mutation_lock`, and bounded `SchedQuiesceForkSiblings` (`kEAGAIN`
  fail-closed on timeout) around `AddressSpaceForkMutationLocked`. Pinned by
  `tests/host/test_as_lifetime_wave13.cpp`.

## User-Copy Prewalk vs Page-Table Reclaim

After the bounds check, `CopyFromUser`, `CopyToUser` and
`ProbeUserWriteRange` walk the active page tables for every 4 KiB page
of the range (`uwalk::UserRangeAccessible`, `kernel/mm/user_pte_walk.h`,
kernel platform `ActiveUserTables` in `paging.cpp`). The walk takes no
lock, while the AddressSpace unmap paths prune empty PT/PD/PDPT frames
and free them. Freeing is safe because of a read-side rule:

- **Reclaimer:** a pruned table frame is freed only after a confirmed
  shootdown (`ConfirmedUserTlbShootdown` / `ConfirmedUserTlbFlushAll`)
  has IPI'd every CPU in `as->active_cpu_mask` and waited for each ack.
  A full fence sits between the entry clears and the mask sample, so a
  CPU that activates the AS concurrently is either IPI'd or already sees
  the cleared entries.
- **Walker:** CR3 and all four entries of one page are read inside a
  single IRQ-masked window (pushfq/cli ... sti only if IF was set), so
  the IPI, and the free behind it, cannot land mid-walk on any CPU, and
  no preemption can interleave a reclaimer on the walker's own CPU. Each
  entry is read once with a relaxed atomic load. The mask is per page,
  so IRQ latency is one walk, not one copy. A page reclaimed between two
  pages reads as unmapped on the next page's walk.
- **Fail closed:** a PS (huge) entry under a user VA returns "not
  accessible" instead of panicking (user address spaces map only 4 KiB
  leaves; the boot direct map is the only huge mapping in the low half).

Before 2026-12-13 the walk ran at the caller's IF level, so any copy
issued with IF=1 (a blocking syscall after it re-enabled interrupts, or
a kernel thread copying into a user AS) could dereference a freed and
reused table frame through the direct map and panic. Host regression:
`test_w3sa2_user_pte_walk` (a modelled IPI delivered at the first
IRQ-enabled point; removing the mask makes it walk a freed frame).

## Leak Detection

A unified leak detector lives at
[`kernel/diag/leak_detector.h`](../../kernel/diag/leak_detector.h). It
folds the existing per-subsystem accounting (heap caller-RIP tracker,
frame allocator counters, kstack high-water, address-space refcount,
IPC handle table, Win32 fixed-size handle tables, GDI alive flags,
socket pool, scheduler `ticks_run`, GPU resource tables) into one
operator-facing surface with two trigger points:

- **Shell command — `leakcheck`** (also `leakcheck class <name>` and
  `leakcheck pid <n>`). Cheap; no allocation, no blocking. See the
  [Shell Commands](../reference/Shell-Commands.md) reference for the
  full subcommand grid.
- **Process-exit attribution.** `LeakDetectorReportProcessExit()` is
  invoked from `TeardownProcessRuntimeResources()` when the last task of
  the process exits. If any per-process resource (kobject handles, Win32
  handle slots, ticks over budget, future GPU residue) is still live
  then, the detector emits one `KLOG_WARN` line and
  fires the `kLeakAttributable` probe (`diag.leak_attributable`,
  `ProbeArm::ArmedLog` by default) so an attached GDB can break at
  the moment the leak is first observed. Clean exits stay silent.

The detector is purely read-only — every counter comes from an
existing accessor. No new tracking is added inside hot allocator
paths.

GPU classes (`kGpuContext`, `kGpuSurface`, `kGpuCmdBuffer`,
`kGpuMemory`) read through
[`kernel/drivers/gpu/gpu_leak.h`](../../kernel/drivers/gpu/gpu_leak.h),
a stable contract backed by the per-class resource tables in
[`kernel/drivers/gpu/gpu_resources.h`](../../kernel/drivers/gpu/gpu_resources.h).
Drivers register / release resources against those tables;
the leak accessors are thin passthroughs over the snapshot side,
and the per-process exit hook walks them to evict orphans owned
by an exiting PID. virtio-gpu's scanout backing is the first
real registrant (kernel-owned). Vendor GPU bring-ups (Intel /
AMD / NVIDIA) wire into the same tables once their command-ring
slices land.

## Known Limits / GAPs

- **IRQ-safe `KMalloc` / `KFree` shipped** — every allocator-
  family mutation runs under `KheapIrqOff` / `FramePoolIrqOff` /
  the slab cache's `IrqOff`, which save and restore the local
  CPU's IFLAGS. The frame allocator and kheap are still single-lock;
  a per-CPU split is the next layer once a profile demands it.
- **No 2 MiB / 1 GiB PS support for new mappings** — straightforward
  add when the framebuffer driver demands it.
- **Slab allocator landed** — `kernel/mm/slab.{h,cpp}`. Each
  `SlabCache` hands out fixed-size objects from 16 KiB slabs
  carved out of the kheap, with a per-cache intrusive freelist
  and freed-object poison. Boot self-test runs in
  `Phase::Sched`. Two slow-path lock modes: the default sleeping
  `sched::Mutex`, and an irqsave-spinlock mode
  (`SlabCacheCreateIrqSafe`) for caches that must stay legal in
  IRQ context.
- **Empty slabs go back to the heap under memory pressure.**
  `SlabCacheTrim` drains the magazines, finds the slabs whose every
  object is on the freelist, unlinks them under the cache lock, checks
  their freed-object poison and returns them with `KFree`, keeping one
  spare per cache. `KernelHeapDrainBins` (called by memory
  reclaim) trims the eight `kmalloc-N` caches. Normal alloc / free never
  looks for empty slabs. Host test: `test_mm_slab_trim`.
- **Automatic KMalloc→slab routing landed (2026-06-10)** —
  `KMalloc` calls ≤512 B route through eight `kmalloc-N` irq-safe
  caches (32, 64, 96, 128, 192, 256, 384 and 512 bytes) ahead of the
  kheap freelist; >512 B
  and slab-OOM fall through to the classic path. Discrimination
  on free is a 16 B route header vs the kheap `ChunkHeader::next
  == nullptr` live-chunk invariant (now static_assert-pinned) —
  see `kernel/mm/kmalloc_route.h` and the 2026-06-10
  Design-Decisions entry. Stats: `mm:kmalloc_routed_live_bytes`
  / `_cached_bytes`; `heap leaks` attribution covers >512 B
  only. Boot gate: `[kmalloc-route-selftest] PASS`. See the
  [Roadmap](../reference/Roadmap.md) for the deferred real
  KASAN work.
- **No swap and no compaction.** Reclaim drops what can be rebuilt (see
  Memory reclaim). It does not write dirty pages back to free them, and it
  never takes a page a process has mapped.
- **Truncate past-EOF revocation preserves COW-broken `MAP_PRIVATE` copies and
  defers write-leased pages until lease release.** `PageCacheNoteFileTruncate`
  revokes all `kPageUserFileBacked` (`MAP_SHARED` and un-broken `MAP_PRIVATE`)
  pages wholly past the new EOF so subsequent user touches raise `SIGBUS`
  (`BUS_ADRERR`). Already-COW-broken `MAP_PRIVATE` pages clear
  `kPageUserFileBacked` and stay intact (even across subsequent `fork()`,
  matching Linux); pages under an active kernel write lease latch
  `deferred_truncate_revoke` and are revoked when
  `AddressSpaceReleaseWriteLease` releases the lease (any late store past EOF
  is discarded at writeback, A-B22).
- **Ring-3 return-gate slow path is runtime-tested only by an opt-in
  probe, covering both live gates (`linux_syscall_entry` and `isr_common`).**
  The canonical RIP check in every return path runs on every return (its
  fast path), but `UserReturnNonCanonicalRip` runs only when a frame
  writer produces a non-canonical RIP, and none can today.
  `va_probe=top-page` (`tools/test/top-page-syscall-smoke.sh`, CI
  `tool-smokes`) injects one on both live ring-3 return gates
  (`linux_syscall_return_gate` and `isr_user_return_gate`); the unwired
  DPL0 NT stub (`nt_syscall_entry.S`) is covered statically only
  (`tools/test/test-user-va-ceiling-contract.py`, the predicate host test
  `test_uaccess_pe32_bounds`). The probe is not part of the default boot,
  because its top-page leg ends in a deliberate `[task-kill]` that only
  `tools/test/top-page-verdict.py` tolerates. Revisit with an NT leg if
  `nt_syscall_entry.S` is ever wired to a user-callable vector.
- **Overflow-free physical range & SRAT bounds (`gm:s27:01`).**
  `FrameCountCeil(x) = (x >> 12) + ((x & 0xFFF) != 0 ? 1 : 0)` plus checked
  `length == 0` / `length > (~0ULL - base)` guards and bitmap-ceiling clamping
  prevent `u64` wraparound across `ReserveRange`, `ComputeHighestUsableAddr`,
  `FindBitmapHome`, `FreeAvailableMmapEntry`, and
  `FrameAllocatorBuildNumaRanges` (pinned by `test_dp_frame_allocator_wrap` and
  `multiboot2_rust` unit tests).
- **DMA device detach drains in-flight map/unmap operations (`gm:s27:00`).**
  `kernel/mm/dma.cpp` tracks per-slot `g_dma_slot_in_flight` and monotonic
  `g_dma_slot_gen` under `g_dma_registry_lock`. `DmaDeviceDetach` marks
  `detaching = true` and waits for `in_flight == 0` before calling
  `ops->detach` or releasing/reusing the slot; any racing `DmaMapRange` rolls
  back via `ops->unmap` (or triggers slot quarantine if rollback fails, pinned
  by `test_dp_dma_detach_race`).
- **`mm::CopyToUser` & `mm::ProbeUserWriteRange` honour `kPageUserCow`
  (`FL-mm-copytouser-cow`).** `kernel/mm/user_pte_walk.h` classifies leaf PTEs
  as `Denied` / `Ready` / `NeedsCow` (`kPteWritable | kPteUserCow`).
  `mm::CopyToUser` validates the full destination range first (all-or-nothing
  rejection of genuinely read-only tail pages) and pre-resolves `NeedsCow`
  pages via `UserPageFaultTryResolve` before `_copy_user_to`, preventing false
  `-EFAULT` on untouched post-fork CoW stack/BSS pages (pinned by
  `test_dp_copytouser_cow` and `lx-vfork` in the `linux` smoke profile).
- **A Linux process gets no SIGSEGV for a plain ring-3 #PF.** Only the
  return-RIP gate (SI_KERNEL) and the file-mapping SIGBUS path call
  `LinuxSignalForceFault`; any other ring-3 #PF kills the task, so a
  Linux program cannot catch a fall-through at the ceiling. That is why
  the top-page probe's last leg is an expected kill, not a handled
  signal.

## Related Pages

- [Boot Path](Boot.md) — when each MM layer comes online
- [Scheduler](Scheduler.md) — owns `Task` structs and per-task stacks
- [Process Model](Process-Model.md) — wraps `AddressSpace` per process
- [Subsystem Isolation](Subsystem-Isolation.md) — why subsystems must go
  through `mm::*` rather than touching tables directly
- [W^X / NX Enforcement](../security/WX-Enforcement.md)

# DuetOS Roadmap — pending and deferred work

> **Audience:** Maintainers, contributors picking the next slice
>
> **Maturity:** Living document; edit when an item lands or a new gap is found

This page consolidates every multi-session work item that is **not
yet in tree**. Each entry names the surface that owns the gap and
the residual that remains, so a contributor can pick one without
re-deriving the field.

**Policy:** when a roadmap item lands, **delete its entry here in
the same commit that delivers the code**, record the landing in
[`Design-Decisions`](Design-Decisions.md), and update the owning
subsystem wiki page. Landed work does **not** live on this page —
if you find a "shipped / landed / DONE" paragraph here, it is
cleanup debt: move the residual up and delete the rest.

---

## Kernel / runtime

### B2-followup — split `g_sched_lock` per-CPU

- **Bridge + Steps 3–4 LANDED (2026-06-10 .. Wave 18):** Per-CPU runqueue locks (`g_runq_locks`), 2-deep LIFO context-switch lock handoff (`PerCpuPushCtxswLock`/`Pop`, `sched_b2_policy.h`) for eligible local preempt/yield switches (`[g_sched_lock, g_runq_locks[cpu]]`), dynamic fresh/resumed task lockdep held-set seeding/stripping (`StripTrailingLockClasses`, `BuildFreshTaskLockdepHeld`), `SpinLockTryGuard` + `PeerTryBudget` peer stealing/balancing, `SchedSetPercpuFastpath`/`SchedB2Steps3b4SelfTest`, `kEventMaxCpus` (`32`) per-CPU lockless `event_trace` rings with K-way tick-sorted merge, and `SmpSyncStressSelfTest` are live and verified across host ASan/UBSan/TSan and SMP QEMU boots.
- **Scope complete for current SMP scale;** blocking primitives intentionally retain the 1-deep `g_sched_lock` handoff (`EvaluateLocalFastpath` excludes blocking/park/no-requeue transitions) to preserve the SMP no-gap wakeup/park invariant.
- **Cascading items status (after Steps 3–4):**
  - ~~Index lockdep / event-trace / soft-lockup per-CPU arrays by current-CPU ID~~ (**LANDED Waves 16–18:** per-CPU `SpinHeldStack`, `kEventMaxCpus` lockless event-trace rings, per-CPU soft-lockup state).
  - ~~SMP-stress versions of RwLock + SeqLock + SpinLockTryGuard + IPC MessageRing self-tests~~ (**LANDED Wave 18:** `SmpSyncStressSelfTest`).
  - Buddy coalescing + per-CPU lock-free allocator fast paths
    (frame warm-pool / slab magazine) — correctness is already
    in place under one global allocator lock; this is the
    scalability follow-on.
  - Move LAPIC-divider + tick-frequency programming out of
    `arch::TimerInit` into `time::TimerConfigure(hz)` once an
    ARM64 / generic-timer backend justifies the abstraction.
  - (MLFQ priority bands no longer block on the lock-drop — the
    per-CPU runqueue *structure* is enough; tracked as
    T8-01-followon.)

### Lockdep held-set — watch for a residual false inversion

- **Landed:** the held-class stack is now per-task (swapped at the
  context-switch boundary) for sleeping `sched::Mutex` classes and
  per-CPU for spinlock classes, plus the WITNESS-style
  `LockKind { Spin, Sleep, Irq }` acquire-time taxonomy
  (`LOCKDEP_ASSERT_HELD`). The compositor↔fat32 sleeping-mutex false
  inversion is gone. (History in git; the design constraints — no
  `Task*` threaded through every hook, restore after the fresh-AP
  guard — are documented in `kernel/sched/sched.cpp`.)
- **Blocks on:** a workload that produces a false inversion the
  per-CPU + per-task pair doesn't already absorb. None observed
  since 2026-05-22.

### Topology — cluster-scoped IPI fan-out

- **Residual:** the *cluster-scoped* fan-out (one ICR write to
  the CPUs of one scheduler cluster, not all peers) needs x2APIC
  *logical* destination mode (LDR/cluster addressing) on top of
  the physical-mode x2APIC already in tree.
- **Blocks on:** profile evidence that a per-cluster (not
  all-peer) fan-out is workload-justified — reschedule is
  single-target, shootdown is kernel-AS-broadcast or
  per-AS-targeted, never per-cluster. Pre-emptive build avoided.
  (Clustering v0, NUMA frame allocator, wake/periodic balance,
  SMT + hybrid P/E bias, hard affinity, MWAIT idle, single-ICR
  broadcast, and x2APIC enablement all landed — see
  [CPU Topology](../kernel/CPU-Topology.md) /
  [Scheduler](../kernel/Scheduler.md).)

### AddressSpace region table — synchronise reads against the swap-with-last compaction

- **Historical finding (audit R1-14, fixed in this audit):** `AddressSpace::regions_lock` was
  acquired in exactly ONE place — `AddressSpaceMapUserPage`
  (`mm/address_space.cpp:396`). `AddressSpaceUnmapUserPage`,
  `AddressSpaceClearUserMappings`, `AddressSpaceFork`,
  `AddressSpaceLookupUserFrame` and `AddressSpaceRelease` all
  read or mutate `regions[]` / `region_count` with no
  synchronisation at all. Two threads in the SAME address space
  reach these concurrently — Win32 processes are genuinely
  multithreaded (`kWin32ThreadCap == 8`) and Linux `clone` shares
  the AS — so this is reachable, not theoretical.
- **Why it corrupts rather than merely races:**
  `UnmapUserPageByIndex` compacts the table by SWAP-WITH-LAST
  (`regions[idx] = regions[last]; --region_count`). A concurrent
  `AddressSpaceLookupUserFrame` scanning upward can therefore miss
  a live entry that was just moved *behind* its cursor, or observe
  a half-copied row. The failure mode is "a mapped page reports as
  unmapped", which the loaders treat as "safe to map here".
- **The naive fix is WRONG, and this is the part the finding does
  not capture.** `regions_lock` is a SLEEPING lock — `RwLock` is
  built on `sched::MutexLock` + `sched::CondvarWait`
  (`sync/rwlock.cpp:81`). But `AddressSpaceLookupUserFrame` has a
  caller that runs holding a SPINLOCK:
  `debug/breakpoints.cpp:848 ResolveStoppedUserByte(...)` is
  annotated `/* MUST hold g_lock */`, and `g_lock` is a
  `sync::SpinLock` (`breakpoints.cpp:105`). Adding a shared
  acquire to the read path would sleep while holding a spinlock —
  a worse defect than the race being fixed.
- **Shape a real fix has to take.** Separate the table's
  STRUCTURAL integrity from the long operations around it: a short
  IRQ-safe spinlock covering only the scan / swap / count update,
  with allocation/free, page copying, cross-subsystem calls, and TLB
  shootdown waits kept outside it. Bounded page-table edits belong
  inside the structural commit; allocating their intermediate tables
  does not.
- **Implemented on the audit branch:** each AS now has a task-context
  `sched::Mutex` transaction lock above the existing structural
  `sync::SpinLock`. Map operations inspect under the spinlock, prepare
  region-table storage and up to three page-table frames outside it,
  then commit the PTE and ledger atomically under it. Unmap/protect
  detach or rewrite under the spinlock, drop it, then complete the TLB
  shootdown and frame retirement while the mutex prevents a same-VA
  mutation from overtaking them. User-AS reclamation snapshots the active
  CPU mask while migration is pinned, walks the sparse ready-CPU set, and
  waits for confirmed per-target IPI completion; there is no timeout-based
  reuse of an owned frame. Empty user-half table paths are pruned during the
  structural commit, and leaf/table frames are released only after every
  targeted peer acknowledges invalidation. Fork snapshots one row/PTE at a
  time and performs frame allocation/copying outside the spinlock. Readers,
  including the breakpoint resolver, still take only the bounded spinlock
  and never sleep.
- **Process/cross-AS lifetime slice implemented on the audit branch:**
  Win32 process-handle slots now have an IRQ-safe owner lock. Lookup takes a
  target reference before dropping that lock; close and final drain detach
  rows under it and release afterward. Every VM/query/terminate/info/section
  consumer holds the transient reference through the operation. Cross-AS
  read/write uses a bounded address-space transaction-copy API, so PTE
  resolution, permission validation, and direct-map access cannot race
  unmap/protect/remap; caller user-copy runs outside the AS transaction. The
  scheduler reaper now removes task lookup visibility before dropping its
  Process/AS references, and public borrowed PID/TID lookups are replaced by
  retained, existence-only, or scheduler-owned by-ID operations. Owner Jobs
  drain at the last-task boundary, and SpawnEx installs inherited stdio before
  the child Task becomes runnable.
- **Remaining lifetime contracts (LANDED in Wave 13):** every
  `AddressSpaceLookupUserFrame` caller is now audited and classified (`dbg_core.cpp`
  migrated to O(1) `AddressSpaceCopyUserRegionPageByIndex`, `service_bootstrap_activation.cpp`
  migrated to atomic `AddressSpaceUnmapUserPageIfFrame`, `elf_loader.cpp`/`pe_loader.cpp`
  verified pre-publication via `AddressSpaceIsExclusivePrePublication`, leaving
  `image_patch.h` under `ImagePatchMutationGuard` as the sole kernel caller); Win32 Section
  `active_views`, sticky `kPageUserEverWritable` propagation, and `Process` handle/view state
  transitions are hardened (`section.{h,cpp}`, `process.cpp`); and multi-threaded `fork()`
  serializes `vm_transaction_lock`, `parent->as->mutation_lock`, and bounded
  `SchedQuiesceForkSiblings` (`kEAGAIN` fail-closed on timeout) around
  `AddressSpaceForkMutationLocked`.
- **Verification boundary (Wave 13):** Clang-18 ASan+UBSan, MSVC `/W4 /WX`,
  allocation-failure injection, concurrent map/protect/unmap + Section pin/close stress,
  and live QEMU `selftests=full` all pass (`tests/host/test_as_lifetime_wave13.cpp`). Only
  physical multi-socket bare-metal testing remains out of scope without hardware.
- **Historical blocker:** deciding between those two, since it changes an
  mm-core invariant. Not attempted as a drive-by: `address_space.cpp`
  is the highest-blast-radius file in the tree and a partial fix here
  (locking writers only, leaving the spinlock-holding reader
  unsynchronised) would buy very little while looking like a
  resolution.

### AdaptiveMutex — scheduler-owned compatibility surface

- **Resolved on the audit branch:** `AdaptiveMutex` retains its public API but
  delegates acquire, try-acquire, release, FIFO enrollment, and direct handoff
  to `sched::Mutex`. The raw `Task*` owner and the split owner-check/wait-queue
  enrollment are gone, so scheduler lifetime accounting covers every holder
  and a peer unlock cannot overtake waiter publication.
- **Compatibility contract:** the current implementation deliberately does not
  spin. A small publication spinlock protects only the race-free diagnostic
  snapshot used by `AdaptiveMutexIsHeld`; it is not a second ownership source
  and cannot be used to guard protected data.
- **Verification:** the deterministic self-test waits until the contender is
  observably blocked before allowing the owner to release, then requires FIFO
  handoff and successor release. Source/format and structural checks are
  complete; delete this section after the final strict multi-vCPU boot gate.


### PS/2 scan-code ring — SMP single-producer/single-consumer invariant

- **Landed:** ring overflow now drops the incoming (newest) scan code
  instead of advancing the task-owned `g_ring_tail` from IRQ context.
  The IRQ writes only `g_ring_head`; readers write only `g_ring_tail`,
  so the ring no longer has two unsynchronised writers on SMP.
- **Trade-off:** under overflow, a new byte may be lost instead of the
  oldest queued byte. This is intentional: preserving cursor ownership
  is more important than the previous overflow preference, and either
  policy loses input once the consumer is too slow.
- **Residual:** the raw API remains single-reader, and the blocking
  reader still uses the existing `Cli()` check-then-block handoff.


### Cooperative cancellation of blocked user waits — core path landed

- **Landed:** scheduler result-bearing cancellable WaitQueue, mutex, and
  condvar APIs opt a suspended call stack into cross-queue detach under
  `g_sched_lock`. A killer only publishes intent and makes the Task ready;
  the resumed Task receives `Cancelled` and unwinds its own references and
  locks before the outer syscall/trap boundary finalizes it. Condvar
  cancellation re-acquires the companion mutex on every return path.
- **Integrated:** KEvent, KSemaphore, KMailbox, KWaitable wait-any, and the
  GUI message wait use the cancellable APIs and preserve cancellation as a
  distinct result through their user-visible adapters. Hostile structural
  contracts guard dequeue ownership, unwind ordering, timeout accounting,
  and the rule that a foreign CPU never destroys a suspended kernel stack.
- **Process-wide kill is linearized with spawn:** each Process now owns a
  monotonic Task-publication tombstone, separate from lifecycle. PID and
  retained-Process kill close it under `g_sched_lock` before their exact
  task scan; first and additional Task publication check it under that same
  lock and fully roll back on rejection. Individual-TID kill does not close
  the Process, and lifecycle remains Published until last-Task reap.
- **Residual:** ordinary kernel-only/non-result-bearing waits remain
  intentionally non-cancellable because their callers cannot report and
  safely unwind interruption. Each additional user-visible blocking API
  must migrate deliberately or await its natural producer. Runtime SMP
  kill-versus-wake and kill-versus-spawn stress is still required beyond
  the structural contracts and exact object compilation gates.


### Real KASAN

- **Landed (Wave 20 — shadow-byte contract):** freestanding 8:1 `KasanShadowWindow` (`kernel/security/kcfi.{h,cpp}`, partial 1..7 tail access checks, redzone/UAF/quarantine tags `0xFA..0xFE`, `[kcfi-livepatch-selftest] PASS`, `tests/host/test_kcfi_livepatch_wave20.cpp`) alongside slab freed-object poison and KMalloc→slab routing (`kernel/mm/kmalloc_route.h`).
- **Residual:** kernel-wide shadow-memory virtual mapping and compiler-plugin (`-fsanitize=kernel-address`) instrumentation.

### Re-check F-040 hung-task soft-panic under saturation

- **F-050 (timer-IRQ preemption livelock) landed 2026-06-08** — the fix,
  kill-switch (`g_timer_nest_defer_enabled`), and verification are recorded
  in `wiki/reference/Design-Decisions.md` and `docs/usability/findings.md`;
  not repeated here.
- **Still open:** re-check **F-040** (intermittent hung-task soft-panic,
  `selftest-42` stuck under the same `resource`-vector load that triggered
  F-050). Both are saturation-induced scheduler-progress failures and likely
  share a root; confirm whether the F-050 nesting-defer also clears F-040, or
  whether F-040 needs its own fix. Evidence: `docs/usability/findings.md` F-040
  row (calendar run-1 serial).

### Usability campaign — app gaps that need a real subsystem (2026-06-07)

These E-8 findings each cite a concrete rubric bar the app does
not meet, but closing the gap needs a kernel/driver subsystem that does
not exist yet — so they are **filed**, not patched (a fake slider /
read-only "selector" would be worse than the honest read-only panel).

(F-029 — Settings ▸ Display runtime resolution selector — **landed
2026-06-08**: a real virtio-gpu modeset path + revert-timeout. See
`wiki/drivers/Graphics-Drivers.md` ("Runtime modeset") and
`wiki/reference/Design-Decisions.md`.)

- **Evidence:** `docs/usability/findings.md` rows F-019 /
  F-030; campaign screenshots under `docs/usability/screenshots/`.

### Linux CVE audit — invariants to honour before the surface lands

Each must be honoured **when the matching surface lands**, not
retrofitted after. See
[`Linux-CVE-Audit`](../security/Linux-CVE-Audit.md) for the
verdict matrix. (Classes E, M, N, O, CC, FF, GG, II-scaffolding
landed.)

- **Class D — COW / `fork()`.** Dirty-bit clear-and-fault must be
  atomic w.r.t. any region-shrink primitive (`madvise(DONTNEED)`).
  Mirror Linux's `FOLL_WRITE` gate in the v0 design.
- **Class C — zero-copy sendmsg / IPsec.** Every externally-backed
  skb fragment carries an ownership marker; every in-place
  transform refuses to operate on a marked fragment. Bake into
  the network-stack ABI from day one.
- **Class B — user-facing crypto API.** An AF_ALG-equivalent must
  refuse src/dst aliasing on user scatterlists for any op that
  doesn't byte-copy the full output.
- **Class I — Bluetooth upper stack.** L2CAP / RFCOMM / SDP
  parser invariants per class C (Wave 19 L2CAP/RFCOMM/GATT/A2DP bounds
  and standalone-link safety checked; keep enforcing on any future SDP/HW
  extensions).
- **Class L — IPv6 reassembly.** Every fragment length/offset
  comparison uses `len > end - off` form (never `end - len`).
- **Class K — FS write paths.** Re-audit when ext4 write / NTFS
  directory parsing / any write-remount path lands.
- **Class V — programmable kernel filters.** Do **not** adopt an
  unprivileged-JIT BPF-equivalent; gate any programmable filter
  behind a capability or a formally-verified interpreter.
- **Class W — GPU command submission.** Interpose a kernel
  translation step producing a verified-shape submission the user
  cannot edit post-validation, before any user-mode GPU
  command-buffer surface.
- ~~**Class II follow-up (apply the KASLR slide).**~~ **LANDED (Wave 10, T5-03):**
  both Multiboot2 and the direct UEFI loader (`BOOTX64.EFI`) select a
  2 MiB-aligned 64 MiB-window KASLR slide, apply it at boot, update
  `KaslrGetKernelSlide()`, and verify under OVMF (`tools/test/uefi-smoke.sh`,
  `tests/host/test_uefi_kaslr.cpp`).
- **When to revisit:** every time a high-impact public
  Linux/Windows kernel CVE drops, walk the audit doc and update
  verdicts before the next slice lands in the affected area.

### Intel CET enable

- **Phase 1+2 groundwork LANDED (`cet.{h,cpp}`, `traps.cpp`, Wave 18):** `CetProbe` + `CetComputeEnablePlan` + `CetEnable` MSR helpers, supervisor shadow-stack token priming (`CetSeedSupervisorTokenStack`), vector 21 `#CP` mnemonic decoding (`CetDecodeControlProtectionFault`), and `CetSelfTest` are live.
- **Remaining enablement:** allocate per-task shadow-stack pages,
  re-compile kernel with `-fcf-protection=branch` + per-IDT-vector
  `ENDBR64` prologues, and flip CR4.CET on verified hardware.

### FAT32 — intra-volume I/O lock-drop (residual)

- **Per-volume lock granularity — LANDED (Wave 14, `259cfadd`).**
  The global `g_fat32_mutex` and single shared `g_scratch[4096]` are
  gone: `kernel/fs/fat32.{h,cpp}` now uses per-volume
  `VolumeLockState` (per-volume `sched::Mutex` with lockdep class
  `kLockClassFat32Mount`, per-volume `io_scratch`, per-volume
  `fat_cache`, volume-scoped `PathCache`, per-volume `alloc_rover`,
  and `VolumeSlotGuard` unmount draining, verified by
  `tests/host/test_fat32_concurrency_wave14.cpp`), alongside the
  lock-free seqlock `PathCacheGetSeqlock` fast path and Wave 7
  bounded Priority Inheritance on `sched::Mutex`.
- **Residual:** concurrent operations on *distinct* FAT32 volumes now
  proceed in parallel; dropping a single volume's mutex around its
  own slow `BlockDeviceRead` remains deferred until a single-volume
  write-heavy profile shows contention beyond the seqlock path cache.

### ~~Stage 6 — per-process namespace roots~~ — LANDED (Wave 14)

- **Landed (`259cfadd`):** `ProcessSetVfsRoot`, `VfsResolveFromNode`,
  `VfsResolveForProcess`, `VfsMapPathFromNode`, `VfsMapPathForProcess`,
  and `VfsPivotGlobalRoot` support non-ramfs `VfsNode*` per-process
  roots with strict jail and symlink containment across `mount`,
  `vfs`, `file_route`, `dir_snapshot`, `syscall`, `linux`, and `spawn`
  (`tests/host/test_vfs_stage6_wave14.cpp`). No open residual.

### Stage 7+ — writable / native FS / NTFS read

In rough priority:

1. **Native DuetOS FS** — journalled, ext-like, done in Rust.
   Partly landed (DuetFS v3) — see **DuetFS follow-ups** below.
2. **NTFS read-only** — required by the Windows-PE pillar to load
   a `.exe` from a real NTFS partition. (NTFS metadata walker +
   read path landed, including VFS integration: `VfsResolve` on an
   NTFS mount surfaces an `Ntfs`-tagged `VfsNode` that the shell
   read path streams via `NtfsReadMftRecord` → `NtfsResolveData` →
   `NtfsReadFile`; ext4 read-only landed identically — see
   `Ext4Lookup` / `NtfsLookup` in `kernel/fs/mount.cpp` and the
   `[ext4-selftest]` / `[ntfs-selftest]` "VFS resolve verified"
   boot gates. Both walk **multi-component** paths (`/sub/file`):
   ext4 via `Ext4FindInDir`, NTFS via `NtfsFindInDir` over each
   record's `$I30` index. ext4 supports 32-bit/64-bit multi-block
   GDTs, block-straddling inodes, depth>0 extent trees (strictly
   decreasing depth, unwritten-extent zero-fill, capped at
   `kMaxExtentDepth=16`), classic ext2/3 direct+indirect block maps,
   htree (`EXT4_INDEX_FL`) `dx_root`/`dx_node` lookups, and
   `Ext4ReadSymlink`. NTFS supports `$INDEX_ALLOCATION` B-tree VCN
   descent (cycle-guarded, self-VCN checked, run-straddling INDX
   reads, resident & non-resident `$BITMAP` gating) and multi-run +
   sparse streaming `$DATA` reads of arbitrary size. **Residual:**
   automatic VFS-level symlink/reparse-point traversal and NTFS
   compressed/encrypted `$DATA` streams remain out of scope.
   NTFS *write* is a separate item — **T7-04** below.)

### Crash-dump persistence — real-hardware verification

- **Residual:** an unforced panic on an installed laptop is the
  last step to graduate this from "shipped" to "lived through it
  once." The encode + transport layers (QEMU debugcon + in-RAM
  minidump + NVMe/AHCI reserved-region + installer
  `kDuetCrashDumpTypeGuid` partition) are all in tree.
- **Safety invariant (landed):** the disk-persist path writes ONLY
  into a DuetOS-owned `kDuetCrashDumpTypeGuid` partition, discovered
  via `GptFindCrashDumpRegion` and bounds-checked by
  `GptCrashDumpRegionSane`. There is **no** "tail of namespace"
  fallback — on a disk DuetOS didn't partition (a real machine's SSD
  with Windows/Linux installed) a crash dump is NOT written to disk
  (the serial/debugcon copy still emits). `DiskPersistSelfTest` SKIPs
  (rather than writing) when no owned reservation exists, so the
  real-HW verification above requires booting the **installer** first
  to lay the crash-dump partition; until then disk persistence is
  intentionally inert.

---

## Drivers

### Audio — real-hardware audible validation

- **Residual:** real-hardware audible/capture validation (no HW in CI —
  QEMU smoke proves the routed-codec DMA path:
  `[audio-selftest] DMA LPIB advanced (routed, audible path)`).
  (Wave 13 added HDA `DPLBASE`/`DPUBASE` position buffer with `SD_LPIB`
  fallback, HDA `StreamDirection::Input` capture ring + `SYS_AUDIO_READ` 235,
  per-PID LRU-evicting multi-producer mixer routing on `SYS_AUDIO_WRITE`,
  and freestanding DSP format/rate/matrix/capture mixing in `xaudio2_8`,
  `mmdevapi`, `winmm`/`winmm_32`, and `dsound`.)
- **Owner:** `kernel/drivers/audio/`,
  `kernel/subsystems/audio/`.

### Wireless — real-hardware verification

- **Residual / blocks on:** real-hardware verification cycles;
  firmware-package signing root / key IDs; per-vendor MSI/MSI-X
  IRQ wiring; iwlwifi TFD descriptor build / doorbell / per-RBD
  data buffers; installer integration for the offline Wi-Fi
  firmware kit (`tools/firmware/prepare-wifi-firmware.py` output
  staged from install media before the network picker opens).
  The AR9271/AR7010 `ath9k_htc` open-firmware scaffold is in tree
  (`kernel/drivers/net/ath9k_htc{,_fw,_upload}.{h,cpp}`) but
  needs a physical dongle — open firmware exists for no on-board
  commodity Wi-Fi chip. (Data-decode + control tier + crypto +
  4-way handshake + per-vendor upload + ring scaffolds + regdb
  US/EU/JP + 802.11d Country-IE intersector all landed; 17
  self-tests pass.)
- **Unlocks:** Network flyout SSID picker, Settings → Network →
  Wi-Fi tab, captive-portal handler.
- **Owner:** `kernel/drivers/net/wireless/`, `kernel/net/wireless/`.

### iwlwifi — live-silicon TX / RX

- **Residual:** PCIe MSI-X negotiation (IVAR LUT writes at
  `CSR_MSIX_IVAR_AD_REG = 0x2890`, route every cause to vec 0 for
  single-vector start); per-TFD `iwl_pcie_txq_build_tfd` (legacy
  format: 20 TBs, `__le16 hi_n_len` packed, `HBUS_TARG_WRPTR =
  0x460` doorbell); RX queue init via `FH_RSCSR_*` (`0xBC0`,
  `0xBC4`, `0xBC8` — note write-ptr must be multiple of 8);
  `iwl_rx_packet` cmd dispatch on `REPLY_RX_MPDU_CMD` →
  wdev::OnDataRx. ALIVE handler in MSI-X "other" vector.
- **Reference:** `drivers/net/wireless/intel/iwlwifi/pcie/{tx,rx,trans}.c`
  in Linux. Start with legacy gen1 (7000/8000/9000) — gen2's BC
  table + dynamic scheduler is a separate slice.
- **Owner:** `kernel/drivers/net/iwlwifi_rings.cpp` (598 lines),
  `kernel/drivers/net/iwlwifi.cpp`.

### ath9k_htc — HTC service negotiation

- **Residual:** post-firmware-upload HTC state machine. Wait for
  `HTC_MSG_READY_ID` on `USB_REG_IN_PIPE`, send
  `HTC_MSG_CONFIG_PIPE_ID`, then `HTC_MSG_CONNECT_SERVICE_ID` for
  `WMI_CONTROL_SVC` / `WMI_BEACON_SVC` / `WMI_MGMT_SVC`. Surface
  `WmiSend(cmd_id, buf)` to wdev. `WMI_INIT_CMDID` →
  `WMI_SET_CHANNEL_CMDID` → `WMI_START_RECV_CMDID` lights up the
  scan path.
- **Reference:** `drivers/net/wireless/ath/ath9k/{htc_hst,hif_usb}.c`.
- **Owner:** `kernel/drivers/net/ath9k_htc.cpp` (301 lines).

### USB mouse — high-DPI real-hardware verification

- **Residual:** plug in a high-DPI USB mouse and verify the
  device-supplied HID Report descriptor produces the expected
  12/16-bit X/Y layout, button mask, wheel, and AC-Pan fields on
  real interrupt-IN reports. (Descriptor-driven decoding +
  injector + synthetic self-tests landed.)
- **Owner:** `kernel/drivers/usb/`.

### Intel iGPU command submission (GGTT batch + 2D BLT)

- **Today:** the RCS ring at MMIO 0x2000 is programmed and the boot
  self-test verifies `MI_STORE_DWORD_IMM` read-back. Everything
  graphics-accelerated still falls back to a software rasterizer.
- **Plan (research landed 2026-05-29 — see
  [`GPU-Implementation-Notes` §Intel](GPU-Implementation-Notes.md)):**
  five slices, in order —
  1. **Forcewake + GT-init** — hold RENDER+GT domains (Gen9 set/ack
     `0xA278`/`0x0D84` + `0xA188`/`0x130044`) with the Gen9–11
     fallback-ack erratum, RC6 off, un-stop the ring via
     `RING_MI_MODE`.
  2. **GGTT manager** — encode 64-bit PTEs (`phys | present`, LM=0),
     write through the BAR0 GTTMMADR upper-half alias, scratch-fill
     all slots, allocate GPU-VA above the GMADR aperture.
  3. **Batch submission + breadcrumb** — `MI_BATCH_BUFFER_START`
     (full 48-bit lo/hi addr) from a GGTT batch, `wmb` before the
     `RING_TAIL` doorbell, PIPE_CONTROL post-sync seqno + poll.
  4. **2D BLT → GDI accel (the T4-03 win)** — `XY_COLOR_BLT`
     (ROP `0xF0` fill) + `XY_SRC_COPY_BLT` (ROP `0xCC` copy) on the
     BCS ring; wire GDI `FillRect`/`BitBlt` to it.
  5. **Display detect/modeset** (independent) — GMBUS EDID read +
     `SDEISR`/`GEN11_DE_HPD_ISR` connector detect + primary-plane
     reprogram (keep firmware timings; defer PLL math).
- **Verification ceiling:** QEMU has no Intel-iGPU model, so the
  encoders (PTE / MI_* / BLT command builders) are pinned by boot
  self-tests asserting exact DWORDs (run + PASS under QEMU), but the
  MMIO submission paths are gated and **unverified on silicon** — they
  need a Gen9 NUC (Skylake/Kaby-Lake, no Optimus) + serial UART. The
  non-destructive proof ladder is in the notes page.
- **Blocks:** GPU-accelerated GDI paint (Track 4 → T4-03), DirectX
  real-device backends, multi-monitor mode-set.
- **Owner:** `kernel/drivers/gpu/intel_gpu.{h,cpp}` + a new GGTT/BLT unit.

### Brightness — per-vendor register backlight

- **Residual:** per-vendor *register* backlight (Intel/AMD PWM,
  vendor WMI / native ACPI Fn-key scancodes) for laptops that do
  brightness outside ACPI `_BCM`. (ACPI `_BCL`/`_BQC`/`_BCM` path,
  EC driver, freestanding `BacklightController`, Settings -> Display
  interactive brightness UI, `Ctrl+Alt+F5`/`F6` hotkeys, and
  `brightness` shell command all landed.)

### Source-tree GAP markers

Live edge-case index — the v0 happy path skips these:

- `kernel/drivers/net/iwlwifi_rings.cpp` — legacy <7000-series
  RBD format; real MSI-X interrupt-driven dispatch (TX-completion
  polling + periodic-poll wiring landed).
- `kernel/mm/dma.cpp` — ARM64 port (`dsb ishst` + per-line
  `dc cvac`).
- `kernel/subsystems/translation/translate.cpp` — `rseq`
  (restartable sequences).

Re-derive the full inventory with `git grep -nE "// (STUB|GAP):"` and `git grep -n "FIX_NOTE_GAP"`
(**0** `[SW-NOW]` software `FIX_NOTE_GAP`s remain kernel-wide; only 4 `[HW-GATED]` markers
remain in `kernel/drivers/net/iwlwifi_rings.cpp:145`, `kernel/drivers/net/iwlwifi_upload.cpp:145`,
and `kernel/drivers/npu/npu.cpp:50,66`).

---

## Hardware safety

> The governing contract — *default to inert; mutate persistent /
> physical hardware state only on positive DuetOS ownership + explicit
> operator action* — lives in
> [`security/Hardware-Safety`](../security/Hardware-Safety.md). That page
> carries the full **pre-landing precondition table**: the safety gate
> each unimplemented risky controller (UEFI NVRAM, SPI flash, GPU
> VBIOS/fan/clock, NIC EEPROM, voltage/RAPL/thermal MSRs, Wi-Fi TX power,
> secure-erase, …) **must ship in the same slice** that implements it.
> The items below are the *active* safety work; everything else is the
> "don't build the writer without its gate" rule enforced at review.

### IOMMU — AMD-Vi enable + DMAR fault-IRQ handler (residual)

- **Landed 2026-06-06:** Intel VT-d is now **enforcing by default**
  (`DUETOS_IOMMU_ENABLE` defaults ON). It builds a full identity map
  (IOVA==phys, 0..512 GiB) + programs GCMD.TE when a DMAR is present;
  every existing driver's physical-address DMA keeps working while a
  rogue device is confined. No-ops without a DMAR; `iommu=off` cmdline
  escape hatch; verified under `DUETOS_IOMMU_DEVICE=1 tools/qemu/run.sh`
  (translation ENABLED, all device I/O works, 0 faults).
- **Residual:** (1) **AMD-Vi driver landed (Wave 18, unverified on real AMD silicon):** `kernel/drivers/iommu/amdvi.{h,cpp}` and `amdvi_regs.h` implement MMIO/EFR decode, 256-bit DTEs, 3/4-level identity paging + IVMD ranges, 4 KiB command/event rings, and `AmdViSelfTest` wired into `IommuInit`/`IommuEnableAtBoot` (`iommu.cpp`); bare-metal AMD boot remains pending hardware access. (2) **DMAR fault reporting & MSI IRQ `0x58` landed (Wave 15).** (3) Interrupt remapping is live on both vendors for IOAPIC pins (VT-d through the DRHD-scoped IOAPIC hook, AMD through the IVRS special-device IRT). MSI/MSI-X still go unremapped (PciMsixRouteSimple does not call IommuAllocIntrRemapEntry), so VT-d keeps GCMD.CFI. (4) Per-device domains landed (DP-20) for AHCI, NVMe, e1000, Intel wired (igb/igc/I219), rtl8125, pcnet, HDA and the virtio drivers. The legacy identity domain remains for xHCI (0C/03), GPU/display (03/xx) and Wi-Fi (02/80) until those drivers attach per device (delete each case from `IommuLegacyIdentityCandidate` when its driver converts). Under QEMU < 10.2.0 AMD isolation blocks DMA but no AMD fault event is logged (QEMU limit); iommu-smoke.sh accepts the probe's BLOCKED verdict there with a GAP line and needs PASS again once CI runs QEMU >= 10.2.0.
- **Precondition for every new bus-master driver:** map only
  driver-owned buffers into device address space; validate descriptor
  targets. (Hardware-Safety pre-landing row "DMA without IOMMU".)

### Storage surprise-removal — re-attach recovery (residual)

- **Landed 2026-06-06:** runtime surprise-removal *detection* for both
  block drivers. A SATA/NVMe device unplugged or hard-link-dropped while
  running is detected via the all-ones MMIO-decode sentinel (`kMmioGone`),
  SATA `PxSSTS.DET` loss, or NVMe `CSTS.CFS`, and latched offline so I/O
  fails fast instead of spinning the full per-command timeout against
  absent hardware. The hot poll loops (`IssueSlot0`, `SubmitAndWait`) bail
  in microseconds; idle devices are swept by `AhciHealthPoll` /
  `NvmeHealthPoll` from the `kheartbeat` beat (next to `VtdFaultPoll`);
  each loss leaves a `KLOG_WARN` + `kStorageDeviceGone` probe +
  `StorageError` ereport. Predicate self-tests (`[ahci/nvme-selftest] PASS
  (surprise-removal predicate)`) run unconditionally. Full rationale:
  [`security/Hardware-Safety` → Runtime hardware faults](../security/Hardware-Safety.md#runtime-hardware-faults--device-disappears-or-misbehaves-at-runtime).
- **Landed (Wave 19):** `BlockDeviceUnregister`/`BlockDeviceReattach`
  (`kBlockMaxDevices=64` with per-slot generation bumps and guard/partition
  invalidation) plus live detach/re-attach/hotplug-poll recovery across
  AHCI (`AhciHandlePortDetach`/`AhciReattachPort`/`AhciHotplugPoll`),
  NVMe (`NvmeHandleDetach`/`NvmeReattach`/`NvmeHotplugPoll`), and xHCI
  (`XhciPortDetach`/`XhciPortReattach`/`XhciHotplugPoll`, verified by
  `HotplugRecoverySelfTest` and `tests/host/test_hotplug_usb_audio_wave19.cpp`).
- **Residual:** (1) Wired NIC (`e1000`/`pcnet`/`rtl8125`) re-attach
  recovery (detection + 1 Hz `NetHealthPoll` landed in
  `tests/host/test_surprise_removal.cpp`); (2) a **PCIe hot-plug IRQ**
  (Downstream Port Containment / PME) to replace periodic polling; and
  (3) physical-hardware cable pull/insert soak validation.

### Ownership write-chokepoint — populate the registry + flip to Deny

- **Landed 2026-06-06:** the mechanism. `DiskRegionIsOwned(handle, lba,
  count)` + an owned-region registry (`BlockOwnedRegionAdd`) + an
  owned-write enforcement mode (`BlockOwnedWriteSetMode`
  Off/Advisory/Deny) live at the `BlockDeviceWrite` boundary: under Deny a
  write not fully contained in a registered owned region is refused. The
  single property that supersedes the per-call-site ownership checks.
  `BlockOwnedRegionSelfTest` proves containment / straddle / wrong-handle
  / wildcard + a RAM-disk allowed/denied write pair. **Default mode is
  Off** — no behaviour change yet.
- **Registration pass landed 2026-06-06 (boot writers):** RAM scratch
  devices auto-own on create; the FAT32 system volume's partition
  registers at `Fat32Probe` adoption. `BlockOwnedRegionAdd` resolves a
  partition handle down to its parent disk + LBA offset and owns the
  region in BOTH terms (the chokepoint runs at the FS-facing handle AND
  again when `PartitionBlockWrite` re-enters on the parent). An
  `ownedwrite=advisory|deny` cmdline opt-in drives enforcement. **Verified
  at boot: zero writes fall outside an owned region under both Advisory
  and Deny** — the registry fully covers the boot write set, so Deny does
  not break the boot.
- **Registration complete for all legitimate writers:** RAM scratch
  devices auto-own on create; adopted FAT32 (`Fat32Probe`), adopted
  exFAT (`ExfatProbe`), disk-backed DuetFS volumes (`DuetFsBoot` after
  v9 owner-GUID verification), sane `kDuetCrashDumpTypeGuid` crash-dump
  partitions (`GptProbe`), and the disk installer target + ESP / system
  / crash-dump partitions (`installer::Install`, after operator
  `INSTALL` confirmation and layout validation) all register via
  `BlockOwnedRegionAdd`. `BlockDeviceDiscard` also routes through the
  chokepoint, and `DiskRegionIsOwned` / `OwnedWriteRegistry` use
  overflow-safe bounds pinned by `tests/host/test_owned_write_registry.cpp`.
- **Residual:** runtime soak under `ownedwrite=advisory` across steady-state
  app/FS workloads → then flip the default to Advisory and finally Deny.

### Wi-Fi regulatory + TX-power clamp (before live TX lands)

- **Residual:** the wireless stack has no TX-power programming yet (safe
  by absence). When live silicon TX lands (see *Drivers → iwlwifi /
  ath9k_htc*), TX power must be clamped to the lesser of the regulatory
  limit and the EEPROM-calibrated max, defaulting to the most-restrictive
  ("world") domain until a country is set — exceeding limits overheats
  the PA/PHY and is illegal. See
  [`drivers/Wireless-Regulatory`](../drivers/Wireless-Regulatory.md) and
  the Hardware-Safety "Wi-Fi TX power" row. **Precondition, not a
  standalone slice** — it ships with the TX path.

---

## Win32 / NT subsystem

### DirectX real device backends

- **Still gated:** HLSL bytecode execution (the `d3dcompiler.dll`
  frontend emits a DXBC-shaped blob the draw path ignores; a
  DXBC->SPIR-V transpiler would feed the now-live in-kernel
  SPIR-V interpreter — see [Vulkan ICD](../subsystems/Vulkan-ICD.md)),
  texture sampling, geometry/hull/domain/compute shaders,
  multi-stream input, Z-buffer, D3D9 fixed-function lighting,
  real GPU command-ring submission.
- **Blocks on:** per-vendor GPU drivers landing real
  command-ring submission; DXBC→SPIR-V transpile for app HLSL.
  (The **D3D11→Vulkan thunk v0 landed 2026-06-10**:
  HARDWARE/UNKNOWN/REFERENCE swap chains use a kernel `VkImage`
  back buffer; Clear/Draw record real VkOps via `SYS_VK_CALL`
  and replay through the kernel ICD's rasterizer into the image
  backing — `dx_raster.h` no longer runs on that path; boot gate
  `[vk-selftest] PASS (image-backed clear+draw)`. Remaining on
  the thunk: bind a SPIR-V passthrough pipeline so draws run the
  in-kernel interpreter (needs the paint-target refactor in
  `graphics_vk_shaderraster.cpp`); D3D12 reuses `dx_vk.h` as a
  follow-on. D3D9/11/12 COM vtables + shared software rasterizer
  + DXGI swap-chain present into compositor windows landed; the
  software back end remains for WARP/SOFTWARE + fallback.)

### Windowing — modal dialogs, common controls

- **Landed (Waves 20–22 — kernel controls + ring-3 syscall + DLL thunks):** `kernel/subsystems/win32/win32_controls.{h,cpp}` lands freestanding menubar/accelerator trees (`WinMenuBar`), modal dialog Tab/radio/EndDialog state machine (`ModalDialogState`), scrollbar thumb/drag math (`ScrollBarInfo`), and multi-thread message queue routing + `AttachThreadInput` (`ThreadQueueRouter`, `[win32-controls-selftest] PASS`, `tests/host/test_win32_controls_wave20.cpp`), extended in Wave 21 with `kernel/subsystems/win32/controls_dispatch.{h,cpp}` (`ControlsDispatchRegistry`, PID-isolated menus/dialogs/scrollbars/thread queues, `ControlsCleanupProcess` reap in `process.cpp`, `[controls-dispatch-selftest] PASS`), and wired end-to-end across ring 3 in Wave 22 via `SYS_WIN_CONTROLS_DISPATCH = 236` (`kernel/subsystems/win32/controls_syscall.{h,cpp}`, `userland/libs/user32/user32.c`, `userland/libs/comctl32/comctl32.c`, `[controls-syscall-selftest] PASS`, `tests/host/test_win32_controls_syscall_wave22.cpp`).
- **Residual:** expand common-control visual rendering richness and `TPM_LEFTBUTTON`/`TPM_RIGHTBUTTON` activation filtering. See [`Compositor`](../subsystems/Compositor.md) §"Popup Menus" for live state.

### TCP BBR congestion control

- **Deferred indefinitely.** CUBIC (RFC 9438) is the default CA
  (integer-only `kernel/net/tcp_cubic.cpp`, `max(cubic, reno)` floor,
  `Tcb.cubic.enabled` kill switch). BBR needs a pacer + delivery-rate
  estimator + 4-state machine (~2000 LoC) on top — no workload justifies
  it yet.

### Open-firmware adoption (per Wireless / GPU)

- See [Open Firmware Landscape 2026](../drivers/Open-Firmware-Landscape-2026.md)
  for the full decision matrix. Concrete next slices:
  - **Wire ath9k_htc HTC service negotiation against
    `qca/open-ath9k-htc-firmware` builds** — first physical-
    hardware Wi-Fi target with zero closed firmware.
  - **`.duetfw` package signing root** — Ed25519 offline HSM
    project root + yearly intermediate; signer-key-ID format as
    SHA-256 truncated to 16 B (Sigstore convention).
  - **Quarterly firmware-landscape refresh** — rotate
    `Open-Firmware-Landscape-2026.md` every quarter; key items
    to recheck: Nexmon supported chips, openwifi releases, any
    Realtek open-firmware emergence (currently zero).

---

## End-user features

### .NET / CLR hosting — deferred, owner-acknowledged (2026-07-29)

Running managed (.NET) executables is **explicitly deferred**, not forgotten.
The project owner marked it "todo later" on 2026-07-29 while prioritising the
native download-and-run path.

Why it is a different class of work from the rest of the Win32 backlog: a
managed PE's entry point is a stub that hands control to a runtime. Supporting
it is not a DLL surface to fill in but a **runtime to host** — metadata and IL
parsing, a JIT or interpreter, a garbage collector, and the CLR's own threading
and exception models layered on top of the SEH work already landed. Every other
open Win32 item (console, fibers, D3D9, DirectWrite; COM and SxS manifests
have landed) is
bounded by "implement these functions"; this one is bounded by "implement
another language runtime", and is a multi-session project of its own.

Nothing else in the backlog depends on it, so deferring costs no ordering.
A managed binary today should fail with a clear diagnostic naming the CLR
header rather than a confusing loader error -- worth checking that it does.


### ~~DECISION: should `theme=duet` become the boot default?~~ — SETTLED

**`theme=duet` is the boot default.** `boot/grub/grub.cfg` sets `set default=9`
(`boot=desktop theme=duet`, login-gated; entry 11 is its `autologin=1` twin), and `kernel/drivers/video/theme.cpp:1287`
initializes `constinit ThemeId g_current = ThemeId::Duet;`. Flat Classic and
other themes remain selectable via `theme=` cmdline, `Ctrl+Alt+Y`, or Settings.



### Aurora desktop-shell residuals (updated 2026-07-30)

The four fidelity deltas from the first valid `theme=duet` comparison have
landed -- desktop icon set, taskbar search pill + pinned app row, the
clock/date gadget, and the wallpaper glow geometry. See
`wiki/subsystems/Compositor.md` for what shipped.

Closed on 2026-07-30: the scheduler owns a 1 Hz sample ring shared by
the desktop gadget column and the taskbar stats pill. The gadget column
now paints the kernel stats and ABI-peers panels beneath the clock, the
kernel panel includes the FPS figure, and the taskbar pill includes the
README §10 CPU sparkline. The compositor reads the ring without taking
`g_sched_lock`.

What is still open:

1. **The pinned row is five buttons, not the design's nine.** Deliberate --
   see Design-Decisions "Pinned taskbar launchers are scaled by island
   budget, not transcribed from the 1920 canvas".


### Run a real 32-bit application — PE32 game executable (failure ladder)

The standing target for the "run real Windows apps" pillar is a
representative **32-bit PE32** (`pei-i386`) GUI game, ~4.8 MB on disk /
9.4 MB image, Windows-GUI subsystem, importing KERNEL32, USER32, GDI32,
ADVAPI32, COMCTL32, SHELL32, IMM32, WININET, WSOCK32, WINMM, **OPENGL32**
(this build renders via OpenGL, not D3D), plus bundled third-party
DLLs (`fmod.dll` audio, an image codec, a video codec). Its data lives
in large bundled archive files (multi-GB).

**Landed (2026-06-17):** large-exe support (dynamic peexec read buffer +
heap-backed loader unwind guard — see Design-Decisions); the exe reads,
maps all sections, resolves imports, spawns, and **executes in 32-bit
ring 3** (`mode=pe32`). The **`[win32-32miss]` instrumentation**
(`SYS_EXIT` handler logs the caller's return address on the
unresolved-import sentinel `0xDEAD0042`) turns each fatal import into a
named RVA. The static-MSVC-CRT startup cluster is now covered in
`kernel32_32` (OutputDebugStringA, GetVersionExA, Tls\*, locale/codepage,
HeapCreate/Destroy, GetEnvironmentVariableA, GetModuleFileNameA,
VirtualQuery, FlushInstructionCache) and a **`GetModuleHandleA`
wrong-syscall bug** (was calling SYS_WIN_SET_CURSOR) was fixed. The exe
now **clears CRT startup entirely and runs into its own application
code** without faulting. **Milestone: a 32-bit game exe runs on DuetOS.**

The remaining rungs, in order (each the proven attempt→trace-exact-
fault→fix→re-run loop, `tools/test/run-exe.sh` + `peexec=`, using the
`[win32-32miss] ret=` line → `i686-w64-mingw32-objdump -d
--start-address` to name the import):

1. **Post-CRT application init.** The exe clears CRT startup and reaches
   its own code; the climb from there is import coverage plus the
   surfaces those imports need to be real. This is the long middle.

   **Landed (2026-07-28): the USER32 rung.** The quiet loop was
   `user32_32` lying — every export in `userland/libs/user32_32/` and
   `userland/libs/gdi32_32/` returned a constant and neither file
   issued a single syscall. Both are real surfaces now, on the same
   ~40 `SYS_WIN_*` / `SYS_GDI_*` handlers (58..100, 65-68/74-76) the
   64-bit siblings use: class registration storing a live WNDPROC,
   window create/destroy/show/move, the full pump (Get / Peek / Post /
   Dispatch / Send / PostQuitMessage), per-window long slots,
   invalidate + BeginPaint/EndPaint, rects and metrics from the
   compositor, focus/activation, key state, cursor, capture, timers,
   clipboard, and the fill / rect / ellipse / line / text / pixel
   primitives. `user32_32` split into `user32_32.c` + `user32_32_misc.c`;
   the shared i386 syscall trampolines and the HDC / brush / pen
   encodings moved to `userland/libs/common/`. See Win32-Surface-Status
   §11b for the full inventory and the three i386-specific traps
   (28-byte MSG, divergent WNDCLASSEX offsets, USER32-homed FillRect).

   Proved live, not by compile: `userland/apps/pe32_window/` registers
   a class, creates a window, and drives post → peek → dispatch →
   WndProc → paint → quit, asserting 22 conditions including a canary
   immediately after its 28-byte MSG. It is an `Always` row in the
   PE-compat battery (`ring3-pe32-window`), so every ring3 boot
   exercises it.

   ~~`msvcrt_32` stdio (`fopen`/`fread`) and `gdi32_32` off-screen
   bitmap / blit / DIB STUBs~~ **LANDED:**
   `msvcrt_32` replaced its 64 KiB `.bss` bump allocator with
   `SYS_HEAP_ALLOC`/`FREE`/`REALLOC` and rebased stdio (`fopen`,
   `fclose`, `fread`, `fwrite`, `fseek`, `ftell`, `rewind`, `fgets`,
   `fputs`, `fgetc`, `fputc`, `fflush`, `feof`, `ferror`) onto
   `SYS_FILE_*` (converting negative relative seeks to `SEEK_SET` and
   chunking around the 4 KiB kernel stage). `gdi32_32` wired MemDCs,
   bitmaps, `CreateDIBSection`, `CreateDIBitmap`, `SetDIBits`,
   `GetDIBits`, `BitBlt`, `StretchBlt`, and `CreateFont*` onto the
   kernel off-screen GDI/DIB syscalls (`106..123`, `214`, `215`, `225`)
   and `SYS_VIRTUAL_*` (`199`, `200`). All six previously-open
   `gdi32_32` stubs (`Arc`, `GetPixel` on MemDCs, `SetTextAlign`,
   `SetMapMode`, `GetObjectA/W`, and `CreateRectRgnIndirect`, plus
   `GetTextAlign`, `GetMapMode`, `CreateRectRgn`, `GetRgnBox`) also
   landed via `userland/libs/common/duet_gdi32_32_helpers.h` and are
   exercised live by `pe32_window.exe` and `test_gdi32_32_parity`.
   ~~Icon and cursor resources~~ **LANDED 2026-07-29:**
   `SYS_GDI_CREATE_CURSOR_RGBA` (216) takes RGBA image bits + hotspot;
   `duet_res_pick_icon` / `duet_res_decode_icon` in `pe_resources.h`
   walk `RT_GROUP_ICON` -> `RT_ICON`, decode BIH + bottom-up DIB + AND-mask
   -> BGRA; `LoadIconA/W`, `LoadCursorA/W`, `LoadImageA/W` are REAL on
   both bitnesses; `icon_smoke` PE fixture in the ring3 battery.

2. **Large bundled-data staging + FAT large volume.** The exe reads
   multi-GB archive files. Staging needs a much larger disk image than
   the 16 MiB `make-gpt-image.py` default, exercising the FAT32
   large-volume + write paths. NOTE: the run-exe.sh staging-image boot
   currently trips the screenshot / trash / fix-journal-persist
   disk-write self-tests and a wild-LBA FAT read (the known transient
   emulated-block flake) — triage those here, where the FAT image work
   is.
3. **OpenGL.** `OPENGL32` is a NO-OP stub; the renderer needs a real
   GL implementation (GL 1.x fixed-function → the in-kernel Vulkan ICD,
   or a software GL). The big rendering-subsystem expansion.
4. **WSOCK32 / WININET** (realm/login networking) and **FMOD** audio —
   later rungs once it renders.

### Win32 handle lifecycle — teardown + close-dispatch gaps (audited 2026-07-26)

A read-only audit of the PE loader and Win32 handle lifecycle found one
root shape with several symptoms: the handle **bands** are declared
across `kernel/proc/process.h` and the per-type pool modules, but the
two functions that must enumerate them all — `DoFileClose`
(`kernel/subsystems/win32/file_syscall.cpp`) and `ProcessRelease`
(`kernel/proc/process.cpp`) — each carry a hand-maintained list that has
drifted behind the set. Verified against the code, not inferred.

Ranked, with the security one first:

1. **(FIXED 2026-07-28)** Section handles are now released at process
   teardown - `ProcessRelease` walks the section pool (`process.cpp`
   ~758 / ~877). The sandbox-reachable pool-exhaustion path this
   described is closed.
2. **(FIXED 2026-07-29)** `DoFileClose` now has a `kJobHandleBase`
   arm that routes job-handle close to `SysJobClose`. Constants
   exported from `job_syscall.h`.
3. **Fixed 2026-07-27 — local thread handles (0x400 band) now have
   stable identity and lifecycle.** `DoFileClose` has the missing
   local-thread arm, and slot claim, identity/exit publication, wait
   polling, and close/reuse are serialized by the per-process
   `win32_thread_lock` instead of local-CPU `cli`. Local and foreign
   thread-handle rows record the scheduler's immutable, non-reused TID
   rather than retaining a raw, non-owning `Task*`; operations resolve
   that ID through the scheduler's locked task-lifetime boundary.
   Reaping can therefore never leave a dereferenceable stale task
   pointer in either public handle table. This also fixes the
   optimized SMP failure where
   `SYS_THREAD_WAIT` retained `STILL_ACTIVE` after a peer CPU had
   exited and been reaped. User tasks use a prepared pre-publication
   initializer: their TID and per-thread GS/TLS metadata are complete
   before the scheduler can run them, and closing the returned handle
   before the first timeslice no longer suppresses entry. An internal
   row generation prevents creator-cleanup ABA. A separate completion
   bit also makes an actual thread exit code of `STILL_ACTIVE` (259)
   waitable. The mixed-provider PE fixture covers
   close-before-first-run, runs twelve create/wait/exit-code/close
   cycles against the eight-slot table, and checks the 259-valued exit
   case.
   **Still queued:** `TerminateThread` cancellation is not yet a full
   asynchronous unwind contract. A target blocked on a wait queue
   remains kill-requested until its normal producer wakes it, and an
   in-flight asynchronous syscall has no general cancellation hook
   that unwinds its subsystem-owned reservations. Add cancellable
   wait/async-syscall cleanup before treating forced termination as
   immediate or resource-complete.
4. **(FIXED 2026-07-29)** `ProcessRelease` now calls
   `ProcessDropOwnedProcessHandles(p)` early in the teardown
   sequence, releasing any retained process handles before the AS
   goes away. Idempotent with the sched-reaper call.
5. **(FIXED Wave 11)** `KMutexAbandonOwnedByTask` now force-releases
   mutexes held by a dying task and wakes contenders with `WAIT_ABANDONED`
   (`kernel/ipc/kmutex.{h,cpp}`, `kernel/sched/sched.{h,cpp}`, pinned by
   `tests/host/test_vmap_mutex_ofd_wave11.cpp`).
6. **(FIXED 2026-07-29)** `SpawnPeFile` Win32HeapInit error path now
   calls `ProcessRelease(proc)` instead of `AddressSpaceRelease(as)`,
   matching the ownership transfer at `ProcessCreate`.

**(DONE 2026-07-29)** `tools/test/check-handle-bands.py` is the
property-test companion to the hand-fixes above: it greps every
declared `kWin32*Base` / `kJobHandleBase` constant and verifies each
appears in both `DoFileClose` and `ProcessRelease` (or is in a
documented exempt list). Currently 12/12 pass. Add future bands to
this check.

Closed: PE32 user-range audit landed (`kernel/mm/uaccess_bounds.h`,
`kernel/mm/paging.cpp`, `kernel/syscall/syscall.cpp`,
`kernel/arch/x86_64/exceptions.S`). `mm::IsUserAddressRange` (covering
`CopyFromUser`, `CopyToUser`, `ProbeUserWriteRange`, `CopyUserCString*`,
`CopyUserString16*`), `SYS_VM_*`, and `SYS_SECTION_MAP` now clamp
`user_is_pe32` processes to `0x00000000FFFFFFFF` without breaking early-boot
`PagingSelfTest` or 64-bit user pointers; `SYS_THREAD_SET_CONTEXT`
preserves `CS=0x3B`/`SS=0x43`, bounds-checks `Rip`/`Rsp`, and masks
compat GPRs; and `exceptions.S` zero-extends compat trap-entry GPR slots.
Host regression: `test_uaccess_pe32_bounds`.

The focused `thread3_smoke` regression now opens a live worker by TID
through `SYS_THREAD_OPEN`, exercises suspend/context/resume through the
foreign-handle row, then proves exit/reaping rejects the retained stale
handle and that closing it permits a clean numeric-slot reuse.

A local KVM-backed x86_64-debug validation run also exposed an older
socket IRQ-state livelock before any PE fixture launched: `SocketAlloc`
executed a raw `sti` inside the `int 0x80` trap, so the timer repeatedly
entered at nesting depth two and the debug defer log could starve the
instruction after `sti`.

**Landed 2026-07-27:** `kernel/net/socket.cpp` is off raw `Cli`/`Sti`
entirely — one file-local `sync::SpinLock` guards the pool and the
stats, and `SpinLockRelease` restores the caller's saved RFLAGS instead
of unconditionally re-enabling. That is the IRQ-save lock contract, and
it also closes the cross-CPU use-after-free on a released socket's UDP
RX ring.

**Landed 2026-07-31:** socket operations now take a transient lifetime pin
before sleeping or entering TCP/pipe code. Last-handle and owner teardown
mark the entry closing and defer resource release until pins drain; stream,
datagram, and poll paths snapshot mutable endpoint state under the pool lock.
Raw `SocketGet` access has been removed from syscall handlers. Runtime build,
boot, and concurrent socket validation remain outstanding for this slice.

**Landed (TCB, ARP, socket & lockdep hardening):** `kernel/net/` now has zero
raw `arch::Cli`/`arch::Sti` calls (`tools/test/test-net-tcp-irqsave-contract.py`):
`tcp.cpp`, `tcp_timer.cpp`, `tcp_segment.cpp`, and `tcp_selftest.cpp` all
serialize on `g_tcb_lock`, `socket.cpp` drops raw `Cli`/`Sti` around
`WaitQueueBlockTimeout` and keeps `g_sock_lock` non-nested above `g_tcb_lock`,
`stack.cpp` retires the legacy internal-pointer `ArpLookup` overload in favor of
copy-out under `g_arp_lock`, and `g_sock_lock` / `g_tcb_lock` /
`g_interface_lock` / `g_arp_lock` carry ordered `LockKind::Spin` lockdep classes
(`kLockClassNetSocket`..`kLockClassNetArp`). Hardware-IRQ nesting depth
(`HardIrqNestDepth()` in `kernel/arch/x86_64/traps.cpp`) already separates
hardware IRQs from syscall/exception frames.

### ~~General syscall argument-contract checker~~ — LANDED (Wave 2)

- `tools/test/check-syscall-arg-contracts.py` validates syscall register
  argument contracts across all inline-asm call sites with `BASELINE = {}`
  (0 findings) and runs as CTest `win32_syscall_arg_contracts` alongside
  `win32_syscall_numbers`, `iphlpapi_socket_abi`, and `vulkan_vk_abi`.

### Chrome tactility (Pass A) - residual

23 of 28 plan tasks landed (blend math, 9-slice soft shadow, 7 Theme
fields, per-theme intensity matrix). QEMU GUI verification passes;
`boot-log-analyze.sh` reports the TACTILITY line every GUI boot. Note
that `DUETOS_SMOKE_PROFILE` sidecar ISOs in `tools/qemu/run.sh`
intentionally omit the GRUB `gfxmode=1024x768x32` / `gfxpayload=keep`
preamble (so `[blend-selftest]` prints `SKIP (framebuffer not available)`
on minimal serial smoke profiles), whereas the canonical ISO (`boot/grub/grub.cfg`
default entry 9, `theme=duet`, login-gated; run.sh `DUETOS_AUTOLOGIN=1` boots the same theme with `autologin=1`) and `DUETOS_EXTRA_CMDLINE` sidecars
include GRUB gfxmode setup and emit `[blend-selftest] PASS` +
`[tactility-selftest] PASS`. Wave 15 aligned `tools/test/tactility-soak.sh`
to the `theme=duet` default, wired `DUETOS_EXTRA_CMDLINE` theme overrides,
and replaced its aggregate PASS count with per-sentinel Pass A assertions.

**Residual: VBox boot verification only.** LAPIC / GS-base differences
from QEMU have caught real bugs before (see the `vbox-bringup-pr266`
notes). Everything else in this pass is landed and documented in
[`Compositor`](../subsystems/Compositor.md).

### Chrome tactility (Pass B) - residual

Landed and verified; `boot-log-analyze.sh` reports the PASS B line
(splash / wallpaper-motion / login-gui / umbrella) every boot.

**Residual: none known.** Retained only as a pointer - the subsystem
detail lives in [`Compositor`](../subsystems/Compositor.md).

### Chrome typography (Pass C) - residual

All 21 planned tasks landed, plus 5 settings sub-panel migrations.
`chrome-text-selftest` PASSes every boot.

**Residual: none known.** Proportional metrics for list CONTENT landed
2026-07-29 (`app_widgets/app_text.{h,cpp}` plus the Files / Task Manager
column-model refactor); `[app-text-selftest]` PASSes every boot.

### App widgets (Pass D) - residual

The widget library landed (`app_button`, `app_label`, `app_panel`,
`app_divider`, `app_list_row`, `app_toolbar`, `app_input`,
`app_scrollbar`) plus 28 per-app migrations. `[app-widgets-selftest]` and
`[pass-d-selftest] PASS (widgets=ok, apps=28/28)` fire every boot (the
umbrella evaluates `AppWidgetsSelfTestPassed()` and all 28 app
`*SelfTestPassed()` getters after all app self-tests finish, emitting
`FAIL` and `kBootSelftestFail` if any fails).
Aurora (2026-07-28) added `app_palette` on top, so interiors now theme
from one owner.

**Residuals:** the Task Manager Performance resource rail is wired and
boot-clean but has never been photographed - the demo-windows profile
opens Task Manager on the Processes tab and the headless QMP harness
could not drive a tab switch, so its per-core tiles are compile- and
boot-verified only. ABI pills, per-row dots and the Files quick-access
rail landed 2026-07-29. Files shows an ABI badge only where the image
bytes are already resident (ramfs); FAT32 rows deliberately show none
rather than inherit the launch path's extension guess. See
[`AppWidgets`](../subsystems/AppWidgets.md).

### RBAC + elevation broker — v1 follow-ups

- **v1 — Argon2id with lazy migration (done; hosted CTest added).** Blake2b primitive
  (RFC 7693) and Argon2id (RFC 9106) back `PasswordHashRecordV2` (72 bytes,
  algorithm-tagged with `(memory_kib, time_cost, parallelism)` params alongside
  legacy PBKDF2 rows, hardened with strict parallelism/time/overflow bounds
  and lazy migration on `AuthVerify`). Verified via `tests/host/test_auth_argon2_v2.cpp`.
  See [`RBAC-and-Elevation`](../security/RBAC-and-Elevation.md#argon2id-rollout).
- **v1 — Persistence (Auth landed in sealing slice 4; RBAC residual).**
  The account table is durable on an installed system: `AUTH.DUE` on the
  install-recorded system FAT32 volume, sealed (ChaCha20-Poly1305) under a
  key derived from the per-install root key in `SEALKEY.DAT` (TPM PolicyPCR
  seal, or an Argon2id boot passphrase on TPM-less machines), with a TPM NV
  rollback counter. See [Sealing](../security/Sealing.md). Not
  `/system/secrets/`: that RamVol path is only the RAM-only store of a
  machine without an installed system volume. Remaining: `RbacInit` still
  persists `/system/secrets/rbac.duet` (RamVol) under the in-kernel constant
  `kRbacDefaultBootSealKey`. Move it under the install root key next to
  `AUTH.DUE` in a later sealing slice.
- **v1 — First-boot installer flow.** Replace the per-boot random
  admin one-time password (deep-pass A-S3; printed to COM1 only, never
  to the console) with a userland
  install wizard launched by init when the system volume has no sealed store yet (no `AUTH.DUE`).
  Blocks on the persistence work above.
- **v1 — Secure Attention Key.** Reserve Ctrl+Alt+Del at the
  PS/2 driver level → kernel-drawn full-screen broker prompt, so
  a paranoid user can force a known-good prompt. The v0 modal is
  drawn under the compositor lock but doesn't pre-empt a focused
  full-screen surface. (v0 broker + role table + grace cache +
  CLI/GUI prompt + `NtAdjustPrivilegesToken` facade routing
  landed.)

### Device Manager — AHCI/NVMe/xHCI live hot-unplug

- **Landed (Waves 13, 15, & 19):** all VirtIO class drivers (`rng`, `blk`,
  `net`, multiport `console`, `balloon`, `input`, `scsi`, `vsock`, `gpu`)
  carry real queue setup + I/O + `0xFFFF`/`0xFFFFFFFF` surprise-removal
  detach (`VirtioPciDetachDevice`, Wave 13). Wave 15 Track 4 expanded
  `kernel/apps/devicemgr.cpp` to classify all 10 VirtIO PCI device IDs /
  subclasses (`virtio-net`, `virtio-blk`, `virtio-console`, `virtio-gpu`,
  `virtio-scsi`, `virtio-vsock`, `virtio-balloon`, `virtio-rng`,
  `virtio-input`, `virtio-snd`) and added the admin-gated `Eject` toolbar
  button / `E` hotkey (`AuthIsAdmin` capability gate, root/mount/busy/
  system-critical precheck, `VirtioPciDetachDevice` wiring, UI status bar
  & klog feedback, and `DeviceMgrSelfTest` + `tests/host/test_apps_ux_wave15.cpp`).
  Wave 19 added `BlockDeviceUnregister`/`BlockDeviceReattach` (`kBlockMaxDevices=64`)
  and live detach/re-attach/hotplug-poll recovery across AHCI
  (`AhciHandlePortDetach`/`AhciReattachPort`/`AhciHotplugPoll`), NVMe
  (`NvmeHandleDetach`/`NvmeReattach`/`NvmeHotplugPoll`), and xHCI
  (`XhciPortDetach`/`XhciPortReattach`/`XhciHotplugPoll`), verified by
  `HotplugRecoverySelfTest` and `tests/host/test_hotplug_usb_audio_wave19.cpp`.
- **Residual:** real-hardware physical drive/USB cable pull & insert soak validation.

### Browser — wire the HTTP keep-alive pool and response cache (US13)

`kernel/net/http_pool.{h,cpp}` is correct and has been host-tested since
w3u-d5, but only its boot self-test calls it; the browser's FetchUrl calls
`HttpRequest` directly. Decisions needed first: a cache key or purge that
covers the auth session and Cookie (the jar clears on su/login, the cache
must too); leaf SPKI attribution for priv-origin pinning on cache hits and
reused connections; moving TlsState lifetime into `HttpClose`; and a lock
for the shared pool/cache state.

### Network Status — real RF scan

- **Residual:** a real wireless backend (per the Wireless row)
  so the SSID list reflects an actual RF scan rather than the
  empty placeholder. (Per-interface DHCP state, static/DHCP source
  reporting, iface table, rx/tx counters, firewall-drop column,
  routing/DNS section, and Wi-Fi-scan section UI landed.)

### Terminal emulator (windowed userland shell)

- **Today (Waves 19–22):** `ConsoleMux` (`kMaxMuxSessions=8`, `console_mux.{h,cpp}`)
  gives `Shell` isolated per-session channels (`ShellActiveSession`/
  `ShellSwitchSession`/`ShellExecuteInSession`), `Terminal` hosts up to
  `4` interactive sessions/tabs (Wave 19), `kernel/drivers/tty/pty.{h,cpp}`
  adds POSIX PTY master/slave pairs (`/dev/pts/<id>`, `PtyTermios` `ICANON`/`ECHO`/
  `ISIG`/`ICRNL`/`ONLCR`, `TIOCSWINSZ`/`SIGWINCH`, and `ConsoleMux` bridge;
  `[pty-selftest] PASS`, Wave 20), Wave 21 adds `/dev/ptmx` + `/dev/pts/<N>`
  generation-tagged FD/ioctl bridging (`kernel/drivers/tty/devpts.{h,cpp}`,
  `[devpts-selftest] PASS`), and Wave 22 wires Linux `openat`/`read`/`write`/`ioctl`/
  `stat`/`getdents64`/`dup`/`close` syscalls onto `devpts` (`kernel/subsystems/linux/devpts_linux.{h,cpp}`,
  `[devpts-linux-selftest] PASS`, `tests/host/test_linux_devpts_wave22.cpp`) plus PTY tab
  integration in `kernel/apps/terminal.{h,cpp}` and CRLF/CSI/UTF-8 line-editing
  improvements in `userland/shell/shell.c`
  (`tests/host/test_apps_i18n_terminal_wave22.cpp`).
- **Remaining (`Owner: userland/shell/`):** full interactive VT100/xterm ring-3 graphical terminal client.

### PNG / JPEG / PDF / video viewers

- **Today:** BMP, TGA, PNG (unified onto full `duetos::web::PngDecode` in
  `kernel/web/png.{h,cpp}` with 7-pass Adam7 interlace, palette+`tRNS`,
  grayscale+alpha, 1..16-bit depths, and RGBA8888 alpha compositing in
  Wave 19; `[png-selftest] PASS`), and JPEG (`kernel/web/jpeg.{h,cpp}`,
  wired into `kernel/apps/imageview.cpp` in Wave 12) all decode and
  display; HDA audio output + capture (Wave 13) and UAC 1.0/2.0 USB audio
  (Wave 19) are live.
- **Residual:** PDF and video container/codec viewers remain out of scope for v0.

### IME / non-Latin input

- **Landed (Waves 20–22 — engine + overlay bridge + live keyboard hooks):** `kernel/drivers/input/ime.{h,cpp}` implements `DirectAscii`, `DeadKeyLatin`, and `RomajiKana` preedit + bounded candidate selection (`[i18n-ime-a11y-selftest] PASS`, Wave 20), Wave 21 adds per-session `ImeInputBridge` focus/overlay routing (`kernel/i18n/ime_input_bridge.{h,cpp}`, `[i18n-a11y-bridge-selftest] PASS`), and Wave 22 wires live PS/2 + xHCI keyboard events and compositor candidate overlay geometry via `kernel/i18n/live_ui_hooks.{h,cpp}`, `kernel/drivers/input/hid_keyboard.cpp`, and `kernel/core/boot_tasks.cpp` (`[ime-a11y-hooks-selftest] PASS`, `tests/host/test_ime_a11y_live_hooks_wave22.cpp`).
- **Residual:** rich CJK/Hangul dictionary tables and ring-3 IME candidate window rendering.

### Locale / language switching

- **Landed (Waves 20–22 — string catalog + live switcher + app migration):** `kernel/i18n/locale_table.{h,cpp}` provides a 5-locale (`en-US`/`es-ES`/`fr-FR`/`de-DE`/`ja-JP`) UTF-8 string catalog with BCP-47 fallback and per-session overrides (Wave 20), Wave 21 adds `ApplySettingsLocaleSelection` syncing per-session IME mode + `A11yCompositorBridge` localized label refresh (`kernel/i18n/ime_input_bridge.{h,cpp}`), and Wave 22 migrates core desktop apps (`notes.cpp`, `settings_display.cpp`, `devicemgr.cpp`, `terminal.cpp`, `tests/host/test_apps_i18n_terminal_wave22.cpp`) onto `i18n::LookupString`.
- **Residual:** migrate remaining niche/utility app strings and add full RTL shaping.

### Disk installer — real-hardware boot verification

- **Residual:** boot an installed disk on real UEFI hardware.
  The orchestration layer (`install <handle> INSTALL [--duetfs]`
  → GPT with ESP / system / crash-dump partitions, FAT32 or
  DuetFS system partition, GRUB stub, real `BOOTX64.EFI` stamped
  to the spec-mandated removable path, opt-in kernel-ELF embed
  via `DUETOS_INSTALLER_KERNEL_EMBED`) is all in tree and the
  layout math runs a boot self-test every boot.

### System updater — production signing ops & bare-metal A/B soak (residual)

- **Landed (Wave 14, `259cfadd`):** signed `DUPK` v1 Ed25519 + SHA-256
  A/B system updater (`kernel/fs/updater.{h,cpp}`), anti-rollback epoch
  persistence (`kernel/fs/boot_slot.{h,cpp}`), fail-closed stage-first
  inactive-slot replacement, and the `update` shell command
  (`tests/host/test_updater_wave14.cpp`).
- **Residual:** offline HSM signing root / key-rotation ops, remote
  package fetch integration, and real-hardware A/B reboot + rollback soak.

### Accessibility — screen reader + on-screen keyboard

- **Landed:** Magnifier, docked 4-layer On-Screen Keyboard (`kernel/drivers/video/osk.{h,cpp}`, `[osk-selftest] PASS`, Wave 19), AT-SPI-equivalent 64-node accessibility tree + screen-reader narrator queue (`kernel/accessibility/screen_reader.{h,cpp}`, `[i18n-ime-a11y-selftest] PASS`, Wave 20), Wave 21 `A11yCompositorBridge` (`kernel/accessibility/a11y_compositor.{h,cpp}`, `[i18n-a11y-bridge-selftest] PASS`), and Wave 22 live widget/window focus hooks + audio-cue narration draining (`kernel/i18n/live_ui_hooks.{h,cpp}`, `kernel/drivers/video/widget.cpp`, `[ime-a11y-hooks-selftest] PASS`, `tests/host/test_ime_a11y_live_hooks_wave22.cpp`).
- **Residual:** spoken phoneme/TTS synthesis engine over HDA/USB audio beyond tone cues.

---

## Third-party runtimes — approved plan (2026-12-12)

The approved order for running real third-party software beyond the
single-binary case. How ELF and PE apps run **today**, and what each runtime
needs, is explained on [Running Third-Party Software](../getting-started/Running-Third-Party-Software.md);
the entries below are the work to close each gap. Every "Today" claim cites
the file that proves it. Acceptance is always a boot-smoke or host test that
**fails against the tree before the work** — a runtime that merely compiles is
not done.

### Linux dynamic runtime — musl loader, `/usr` layout, CPython (then glibc)

- **Status:** musl half landed (staged, not shipped); CPython and glibc absent.
- **Today:** `PT_INTERP` loading, the musl/glibc fallback tables and the
  libc syscall surface are in the tree (`kernel/proc/spawn.cpp`,
  `kernel/loader/elf_loader.cpp`). `tools/build/build-linux-dyn-test.sh`
  stages musl 1.2.4 (`/lib/ld-musl-x86_64.so.1`, `/etc/ld-musl-x86_64.path`,
  the MIT notice) plus a dynamic `dyn_main` that `dlopen`s
  `/usr/lib/libdynplugin.so`, and `tools/test/linux-dyn-smoke.sh` boots it
  to `[linux-dyn] RESULT PASS`. Package and licence notes:
  `third_party/musl/README.md`. The image does not carry musl by default;
  the tree is staged on the FAT32 root ([Linux ABI](../subsystems/Linux-ABI.md),
  "Dynamic linking").
- **Scope (remaining):** (1) image-builder and mount-table support for a
  shipped `/usr` tree (DuetFS root layout; `tools/build/`); (2) CPython
  built against musl, running a script that uses `os`, `threading`, `socket`
  and the `ctypes`-free stdlib; (3) only then ship glibc (`ld.so.cache`,
  locale and NSS data, and the `/proc`/`/sys` surface it probes).
- **Acceptance:** a boot smoke that runs `python3 -c "import sys, json,
  threading; print(...)"` and greps a PASS line; a host test pinning the
  loader fallback tables (`kMuslLdFallbacks` / `kGlibcLdFallbacks`).
- **Depends on:** image-builder and mount-table support for the `/usr` tree
  (`tools/build/`); file routing itself is already process-root aware.
- **Blocks:** native compilers (below), PyTorch, any Linux userland.

### Real `msvcp140`

- **Status:** concurrency, the `_X*` throwers, `__ExceptionPtr*`, `_Lockit` and
  narrow cout/cin are real; locale, fstream and `std::system_error` are not.
- **Today:** `userland/libs/msvcp140/` (`msvcp140.c` + `msvcp140_throw.c`, built
  by `tools/build/build-msvcp140-dll.sh`) provides real `_Mtx_*` / `_Cnd_*` /
  `_Thrd_*` primitives over `SYS_WAIT_ON_ADDRESS` / `SYS_WAKE_BY_ADDRESS` /
  `SYS_THREAD_CREATE`; the `std::_X*` helpers raise real C++ exceptions through
  vcruntime140's `_CxxThrowException`; `__ExceptionPtr*` and `std::_Lockit` are
  real; narrow `cout` / `cerr` / `clog` / `cin` with decimal number extraction.
  Pinned by the `msvcp_pe` test PE in the pe-winapi smoke. Still shims
  (each carries a `// STUB:` / `// GAP:` marker): `std::locale` and facet data,
  `std::system_error` / `error_category` (`_Throw_C_error` throws
  `runtime_error`), `fstream`, `wcin`, hex/octal and exponent number parsing,
  `notify_all_at_thread_exit`, and `regex_error` message text.
- **Scope:** real `std::locale` / `facet` / `codecvt` / `ctype` classic-locale
  data; `basic_ios` / `fstream` over `kernel32` file APIs; `std::string`
  out-of-line members MSVC code imports; `std::system_error` with
  `generic_category` / `system_category`; `<filesystem>` and `<regex>` error
  plumbing; `wcin` and the remaining `ios_base` basefield formatting.
- **Acceptance:** a PE built with MSVC (or clang-cl) that uses `try/catch` on
  `std::out_of_range`, `std::locale("")`, `std::ifstream` and `std::regex`
  runs in the smoke harness and prints PASS; the matching rows in
  Win32-Surface-Status flip from STUB to REAL.
- **Depends on:** SEH/unwind (landed); nothing else.

### Registry beyond 32 slots, and `msi.dll` for real installers

- **Status:** deliberately small v0; no MSI at all.
- **Today:** runtime writes land in a **32-slot** sidecar pool; paths are
  capped at 128 chars, names at 64, payload at 256 bytes; a full pool fails the write
  with `STATUS_INSUFFICIENT_RESOURCES` (`SidecarAlloc` returns null); app-created
  keys share a 64-slot pool with a 16-key per-process, per-boot share
  (`kDynKeysPerProcess`)
  ([Win32 Registry](../subsystems/Win32-Registry.md); implementation
  `kernel/subsystems/win32/registry.cpp`, `registry_hive.cpp`, reached through
  `userland/libs/advapi32/advapi32.c`). There is no `msi` directory under
  `userland/libs/` and no `msiexec`.
- **Scope:** (1) replace the fixed pool with a growable keyed store (hash by
  full path, per-key value lists, bounded by a per-process and a global byte
  quota) with a full store still failing the write
  (never losing a value); raise
  the 256-byte payload cap (installers write long `REG_MULTI_SZ` / blobs);
  keep the persisted hive format versioned; the quota owner should be durable
  (per user, persisted in the `k|` record) so it survives reboots; (2) `msi.dll` +
  `msiexec.exe` implementing the installer-visible `MsiOpenDatabase`,
  `MsiInstallProduct`, `MsiEnumProducts` family over a table/cabinet reader,
  with file writes going through `SYS_FILE_WRITE` (cap-gated, per the
  subsystem-isolation rules).
- **Acceptance:** a host test inserting >1000 keys then reading all back and
  surviving a hive save/load; a boot smoke that installs a small `.msi`
  fixture and finds its files and `Uninstall` registry key.
- **Depends on:** registry rework before `msi.dll`; the
  [RBAC + elevation broker](#rbac--elevation-broker--v1-follow-ups) for
  per-machine installs.

### Native Linux gcc / clang on DuetOS (self-hosting)

- **Status:** not started; gated on the Linux dynamic runtime.
- **Today:** the OS is cross-built from a host; nothing in-tree compiles on
  DuetOS. Static binaries run (per-boot `synfull`-class self-tests,
  [Linux ABI](../subsystems/Linux-ABI.md) "What Will Run").
- **Scope:** run a musl-hosted `gcc` or `clang` + `binutils` + `make`
  (and `sh`) on the guest, first compiling a one-file C program, then
  rebuilding the compiler's own test program, then a DuetOS userland tool.
  Exercises `fork`/`execve` chains, pipes, many small files, `mmap` of
  large objects and long-lived processes — the load that exposes VFS
  and memory-manager bugs.
- **Acceptance:** in-guest `cc hello.c -o hello && ./hello` prints PASS in a
  boot smoke; an in-guest build of a small multi-file project matches a
  host-built checksum.
- **Depends on:** Linux dynamic runtime (musl, `/usr`), mount-aware
  routing is already in place. A sustained-FS-write soak (many small
  files, long-lived writers) is part of this item's scope, not a separate
  entry.

### .NET through the Win32 path

- **Status:** deferred, owner-acknowledged; see
  [.NET / CLR hosting](#net--clr-hosting--deferred-owner-acknowledged-2026-07-29).
  That section holds the scope and rationale; it is **not duplicated here**.
- **What this plan adds:** the route is the **Win32/PE path** (hosting the
  Windows CLR or a compatible runtime as PE DLLs over the existing NT
  surface), not a Linux `dotnet` host. It therefore depends on the
  `msvcp140` item above (the CLR is C++) and the registry item (the CLR reads
  `HKLM\SOFTWARE\Microsoft\.NET*`). COM (LANDED 2026-07-29) and SxS manifests
  (LANDED 2026-07-30) are no longer dependencies; see the Win32 backlog.
- **Open check carried from that section:** a managed PE should fail with a
  diagnostic naming the CLR header. A search of `kernel/loader/*.cpp` and
  `kernel/subsystems/win32/*.cpp` for a COM-descriptor / CLR check found
  none — **UNVERIFIED** at runtime; add the check and a test when this is
  picked up.

### GPU compute — real GPU driver, Vulkan compute, then PyTorch Vulkan

- **Status:** no hardware compute path exists.
- **Today:** the Vulkan ICD is **CPU-side**: `vkCmdDispatch` runs the SPIR-V
  interpreter on the CPU (`kernel/subsystems/graphics/graphics_vk.cpp`,
  `ShaderDispatchCompute`) and the ICD "does not route through the Intel ring"
  (the older line 96 of [Vulkan ICD](../subsystems/Vulkan-ICD.md) is stale on
  this; see [Graphics Drivers](../drivers/Graphics-Drivers.md) "Known limits").
  Intel iGPU submission is a NOOP/`MI_STORE_DWORD` self-test, unverified on
  silicon (the *Intel iGPU command submission* entry above). AMD and NVIDIA
  have encoders and RPC framing (PM4/SDMA encoders, GPUVM PTE encoding, GSP
  multi-page cmdq/msgq with typed RPC codecs) but hardware submission is
  fail-closed or observation-only (`kernel/drivers/gpu/amd_gpu*.cpp`, `nvidia_gsp_*.cpp`); there is **no GPU
  command queue exposed to userland**.
- **Scope, in order:** (1) one real driver reaching verified batch execution
  (Intel Gen9 per the existing entry, or AMD GFX9+), with a kernel GPU
  virtual-memory/ownership model and fences; (2) a userland submission
  interface, cap-gated, with per-process GPU address spaces and the IOMMU in
  front of DMA (see the IOMMU entries); (3) the Vulkan ICD retargeted from the
  CPU interpreter to that queue for compute (SPIR-V → device ISA, or a vendor
  compiler); (4) a Linux/musl CPython plus PyTorch built with its Vulkan
  backend (`USE_VULKAN`), running a tensor add and a small matmul.
- **CUDA is explicitly out of scope.** CUDA needs NVIDIA's proprietary
  kernel driver (`nvidia.ko` / the closed `libcuda` stack) and their
  userspace; there is no open implementation to host, and DuetOS cannot
  load a Linux kernel module. NVIDIA GPUs are reachable only through the
  Vulkan path once an open NVIDIA driver (GSP) exists.
- **Acceptance:** a GPU-resident compute shader writes a checksum buffer that
  the CPU reads back and compares against the CPU interpreter result; then the
  PyTorch tensor smoke prints PASS on hardware (QEMU has no Intel/AMD GPU
  model, so this needs the real-hardware bench named in the Intel entry).
- **Depends on:** Linux dynamic runtime + CPython; IOMMU; the Intel/AMD driver
  entries.

---

## Rust subsystems

The Rust bring-up checklist is **closed out** — thirteen
production crates are live with C++ callers. Future Rust work
happens only through the two channels documented in
[`Rust-Subsystems`](../tooling/Rust-Subsystems.md): existing
crates growing to cover their successor surface, or a new
crate landing **with** its first real C++ caller. Not triggers:
"memory safety is cool" / "a library exists in Rust". The
crate-authoring rules also live in that page.

### DuetFS follow-ups

DuetFS v3..v9 ships per-block CRCs (multi-block up to 32 CRC blocks =
128 MiB / 32,768 blocks via `DiskLayout::for_total_blocks`, with bit-identical
`<= 4 MiB` compatibility, dirty-block journal staging, and hosted Rust tests),
journaled Copy-on-Write file-data and snapshot-pinned directory writes,
single-level indirect extent blocks (`Node::indirect_extent_block`, 4 KiB
`DEXT` block holding up to 510 additional extents -> 518 total extents per
file/directory, full CoW/journal/snapshot/CRC/`fsck` coverage, and automatic
reclamation when shrinking `<= 8` extents), separate named dirent blocks
(`DDIR` magic, 56 × 72-byte named slots per 4 KiB block across inline +
indirect directory extents up to 29,008 entries/dir, decoupling hard-link
names from `Node::name`, POSIX `rename`, and transparent CoW upgrade of
legacy `[u32]` directory blocks; 76/76 hosted `duetfs` Rust tests), sym/hard
links, fsck, on-disk auto-mount, userland syscall surface, auto-symlink
resolution, and `mkfs.duetfs`.
All planned DuetFS v3..v9 follow-ups have landed, and Wave 14 (`259cfadd`)
moved `DuetFsSelfTest` off-stack (removing the emulator/debug skip),
added `DiskMountRegistry` + `DuetFsMountDiskVolumes`, and wired
`root=duetfs` boot-root pivoting (`ResolveRootPivotTarget` +
`SeedBootRootLayout` + `VfsPivotGlobalRoot`, verified in QEMU SMP=4/4;
`tests/host/test_duetfs_root_wave14.cpp`). (A future B-tree directory
index is only warranted if real workloads exceed linear multi-block scan
latency; a direct GRUB DuetFS reader would remove the ESP kernel stage.)

(AES-XTS + Argon2 KDF encryption tier in `crypto.rs`, LZ4
compression in `compress.rs`, and snapshots in `snapshot.rs`
all landed.)

---

## Imported backlog — remaining rows

The "Full Project TODO" import (2026-05-09) is closed except the
rows below; everything else landed and is recorded in
[`Design-Decisions`](Design-Decisions.md) /
[`Win32-Surface-Status`](Win32-Surface-Status.md). Syscall numbers
are ABI — do not reuse retired numbers.

| ID | Scope | Pri | Task | Acceptance |
| --- | --- | --- | --- | --- |
| T4-03 | gfx | P2 | Intel iGPU Gen9+/Xe driver basics: GTT setup, command ring, 2D blitter acceleration (PCI probe + register peek + software fallback landed). | BitBlt-heavy paths use the Intel blitter instead of software fills. |
| T5-03 | mm | complete — 2026-12-05 | Direct UEFI loader Phase B.2–B.3 + 2 MiB-aligned 64 MiB-window KASLR (`boot/uefi/boot_info.h`, `boot/uefi/main.cpp`, `kernel/arch/x86_64/boot.S`, `kaslr.{h,cpp}`, `frame_allocator.{h,cpp}`): `PT_LOAD` segment load, `GetMemoryMap` scan, `RDRAND`/TSC 32-slot KASLR slide, GOP + ACPI RSDP capture into versioned `DuetosBootInfo`, retry-safe `ExitBootServices`, CR3 + `entry_uefi` handoff, `KaslrGetKernelSlide()` update, OVMF boot smoke (`tools/test/uefi-smoke.sh`), and `tests/host/test_uefi_kaslr.cpp`. | `tools/test/uefi-smoke.sh` PASS under OVMF + `test_uefi_kaslr` PASS. |
| T6-05 | win32 | complete — 2026-12-04 | MSVC x64 C++ EH captures the caller's complete aligned `CONTEXT`, validates bounded PE unwind metadata, restores GPR/XMM state, binds by-value and reference catches from HandlerType metadata, decodes compressed FH4 metadata in `__CxxFrameHandler4` (`fh4_decode.h` + `pe_unwind_bounds.h`), defers catch execution to `TARGET_UNWIND` so crossed-frame destructors run first, and supports `throw;` rethrow plus throwing a new exception from inside a catch funclet across both FH3 and FH4 via the per-thread active-catch stack (`userland/libs/vcruntime140/cxx_rethrow.h`, pinned by `tests/host/test_cxxeh_rethrow.cpp`). Remaining incremental extensions are non-trivial copy-ctor catch objects and ESTypeList. | `cxxeh_pe` prints all eight subtest PASS markers (`int-catch`, `class-ref-catch`, `destructor-unwind`, `catch-all`, `nested-rethrow`, `cross-function-rethrow`, `throw-from-catch`, `rethrow-caught-in-catch`), `[cxxeh] RESULT PASS`, and exits 0. |
| T7-04 | fs | complete — 2026-12-04 | Ownership-gated scoped NTFS write (`kernel/fs/ntfs_write.cpp`, `ntfs.h`, `ntfs_internal.h`, `ntfs_rust`, `file_route.cpp`, `dir_snapshot.cpp`): strictly enforces `kDuetOsVolumeSerial` + writable block device (`ErrorCode::PermissionDenied` on foreign partitions); implements create, write, resident↔non-resident `$DATA` promote/demote, past-EOF gap zero-fill, truncate, delete, rename, `$Bitmap` cluster/MFT allocation with rollback on error, `$I30` `$INDEX_ROOT`→`$INDEX_ALLOCATION` INDX spill, bounded `$LogFile` `RCRD`/`DLOG` commit journal, and `FsBackingKind::Ntfs` VFS/Win32 routing + directory snapshots. Compression, encryption, ADS, and USN replay remain out of scope. | `[ntfs-selftest] PASS` + `[fs/route-ntfs-selftest] PASS` + `tests/host/test_ntfs_write.cpp` PASS. |
| T8-01-followon | sched | complete — 2026-12-04 | 4 MLFQ bands from `win32_priority_class` plus behavioural aging/decay (`kernel/sched/mlfq_policy.h` + `sched.cpp`): sustained CPU burn demotes across bands (`kBandDemoteTicks = {2, 4, 6, 0}`), `SchedYield` does not reset decay, voluntary sleep/block wakes restore `base_band`, and bounded per-CPU aging sweeps (`kAgePromoteTicks = 25`) promote starved demoted tasks step-by-step back toward `base_band` while preserving `kLowBandEscapeValve` and immediate runtime `SetPriorityClass` sync. | `[mlfq-aging-selftest] PASS (decay + interactive-boost + starvation-aging)` at boot + `tests/host/test_mlfq_aging.cpp` PASS. |

---

## Tier-1/2 follow-ups (next-slice integration points)

The kernel-side primitive is in tree for each; what's missing is
the per-call wiring.

### ~~VirtIO — console multiport (residual)~~ — LANDED (Wave 13)

- `virtio-console` multiport (`VIRTIO_CONSOLE_F_MULTIPORT`, controlq queues 2/3,
  8-port table), `virtio-scsi` (`VirtioClass::kScsi`), `virtio-vsock`
  (`VirtioClass::kSocket`), and `0xFFFF`/`0xFFFFFFFF` surprise-removal PCI/MMIO
  detach safety across all VirtIO classes all landed in Wave 13.

---

## Testing / fuzzing

> **CI wiring landed.** `.github/workflows/build.yml` now has a
> `fuzz` job (sibling of `check-rust`/`build-debug`) that runs
> `FUZZ_SECONDS=90 tools/test/fuzz-all.sh` on every push/PR,
> uploading `build/art/**` (each failing harness's input plus its
> sanitizer log) on failure. The optional cron
> long-run (`FUZZ_SECONDS=900` + persisted corpus cache) remains
> a future follow-up, not a blocker.

### Fuzz harness — next parser targets (residual)

Untrusted-input byte parsers still **without** a harness, in
rough bug-probability order (hand-written C++ bit/TLV parsers
first — that is where every memory-safety bug found so far
lived; the Rust-backed parsers held up). All follow the
established `tests/fuzz/` pattern (host harness + `host_shim/`
stubs + a `seeds/gen_*_seeds.py`); the codec/cert ones are pure
`bytes → struct` and need *less* shimming than the FS probes.

<!-- AML interpreter bullet retired 2026-06-06: fuzz_aml harness
     (tests/fuzz/fuzz_aml.cpp) + seeds/gen_aml_seeds.py landed, and
     the recursive TermList walker was then PORTED to the memory-safe
     no_std duetos_aml Rust crate (kernel/acpi/aml_rust/) — aml.cpp is
     now a thin FFI caller (namespace storage + accessors + the offset
     slicers AmlMethodBody/AmlNameValue/AmlReadS5). fuzz_aml drives the
     real integrated path and serves the fuzz input as the DSDT via
     self-defined AcpiMapTable/DsdtAddress accessors. Found + fixed a
     1-byte heap-OOB read in the original C++ ReadNameString — an
     under-length PkgLength underflowed pkg_end - name_off; the Rust
     port carries the guard at all four package sites. Verified
     byte-for-byte equivalent to the C++ walker on QEMU's DSDT (275
     entries / 81 methods / 42 devices / 15 scopes / 7 opregions, both
     builds) and fuzzes ≈ 50k execs/s clean (4.5M runs). The firmware
     ACPI *tables* (RSDP / header / MADT / FADT / MCFG / HPET / SRAT)
     got fuzz_acpi in the same series (driving the duetos_acpi Rust
     crate directly, ≈ 440k/s clean). Both auto-picked up by
     tools/test/fuzz-all.sh. -->
<!-- CDC-ECM + RNDIS bullet retired 2026-06-12: fuzz_cdcecm +
  fuzz_rndis harnesses (host_shim/usbnet_stubs.cpp +
  seeds/gen_{cdcecm,rndis}_seeds.py) landed and found + fixed a
  real u32-wrap heap-OOB write in the rndis.cpp rx deframer.
  Both run multi-million execs clean and are auto-picked up by
  tools/test/fuzz-all.sh. (The class-descriptor +
  HID-report-descriptor walkers under usb_class_desc.cpp +
  hid_descriptor.cpp were already fuzzed via the Rust-backed
  harnesses landed 2026-05-26.)
  Retired bullets — seeded + fuzzed 2026-05-26:
  X.509 (seeds/gen_x509_seeds.py — openssl-subprocess + embedded
  RSA-2048 reference cert + 128-byte truncation seed; fuzz_x509
  ≈ 244k runs/s + 551 new units added past the format gate);
  EDID + CEA-861 (seeds/gen_{edid,cea861}_seeds.py + host_shim/
  edid_stubs.cpp ConsoleWrite no-op stub; fuzz_edid ≈ 407k/s,
  fuzz_cea861 ≈ 511k/s); USB class-descriptor + HID report-
  descriptor (fuzz_usbclass + fuzz_usbhid via the
  usbclass/usbhid Rust rlib + panic=abort staticlib pattern;
  fuzz_usbclass ≈ 1.05M/s, fuzz_usbhid ≈ 639k/s — both clean);
  TLS records/handshake (fuzz_tls + seeds/gen_tls_seeds.py —
  five parsers (TlsPeekRecord / TlsPeekHandshake /
  TlsParseServerHello / TlsParseCertificateLeaf /
  TlsParseServerHelloDone) dispatched by a 1-byte selector;
  6 seeds covering each entry point at ≈ 982k runs/s clean);
  Image decoders (fuzz_bmp / fuzz_tga / fuzz_jpeg / fuzz_png
  harnesses + seeds + duetos_img_meta Rust shim were already
  in tree from prior slices — bullet was stale).
-->
<!-- Disassembler bullet retired 2026-05-26: fuzz_disasm harness
     + host_shim/disasm_stubs.cpp + seeds/gen_disasm_seeds.py
     landed; fuzz_disasm runs ≈ 50k execs/s clean on the canonical
     five-family seed corpus (prologue / ALU / control / SIMD /
     unknown-as-db). Auto-picked up by tools/test/fuzz-all.sh via
     the established seeds/gen_<name>_seeds.py convention. -->


**Blocks on:** nothing — independent slices, one parser each,
same recipe. Pick the top unstruck bullet, land harness +
(any) fix, strike the bullet in the same commit.

---

## How to graduate an item

When a roadmap item lands:

1. **Delete its entry from this page** in the same commit.
2. Add a [`Design-Decisions`](Design-Decisions.md) entry (one
   per non-trivial commit).
3. Update [`History`](../getting-started/History.md) if the
   landing changes a project-level milestone.
4. Update the owning subsystem wiki page's "Known Limits".

If an item is wrong-sized for a single commit, write a slice plan
into the relevant subsystem page and keep a one-line index
pointer here — **not** a landed-work paragraph.

## Program backlog — ordered (2026-07-28)

The standing work queue, in priority order. Items are ordered by **how much
real software or hardware each unlocks per unit of work**, not by how
interesting they are. Detailed sections for several already exist elsewhere
in this file; this is the running order, not a replacement for them.

Convention: `[dep: N]` means item N should land first. **PROOF** names the
artefact that decides whether it actually works — without one an item is not
done, it is merely written.

### Tier 1 — Win32 compatibility (the first pillar)

1. ~~**SEH + C++ exception handling.**~~ **LANDED (T6-05, Waves 3/7/9).**
   Acceptance met: `cxxeh_pe` passes 8/8 subtests across FH3 + compressed FH4
   (including nested/cross-function `throw;` rethrow, Wave 3) and prints
   `[cxxeh] RESULT PASS` in `smoke=pe-hello`; PE32 i386 SEH3/SEH4 passes
   `pe32_seh` in `smoke=ring3` (Wave 7); x87 `#MF`/SSE `#XM` decode exact
   `STATUS_FLOAT_*` (Wave 9). Remaining incremental extensions: non-trivial
   copy-ctor catch objects and `ESTypeList`.
2. ~~**`.rsrc` (PE resource) parser.**~~ **LANDED 2026-07-28.** The
   walker, `FindResource*` / `LoadResource` / `LockResource` /
   `SizeofResource` / `FreeResource` / `EnumResource*` and a real
   `LoadStringW` ship on both bitnesses; `user32!LoadStringW` went from
   282 32-bit SysWOW64 binaries wanting it (82 counting `.exe` only) to
   0. See [`wiki/subsystems/PE-Resources.md`](../subsystems/PE-Resources.md).
   Two consumers were deliberately NOT built, because each needs a sink
   that does not exist — building the decoder first would be dead code:
   - ~~**Icons / cursors / bitmaps**~~ **LANDED 2026-07-29.** `LoadIcon`,
     `LoadCursor`, `LoadImage` are REAL on both bitnesses.
     `SYS_GDI_CREATE_CURSOR_RGBA` (224) takes RGBA pixels + hotspot.
     `duet_res_decode_icon` walks RT_GROUP_ICON -> RT_ICON, decodes
     BIH + bottom-up DIB (32/24/8/4/1bpp) + AND-mask -> BGRA.
     `icon_smoke` PE fixture in the ring3 battery.
   - ~~**Accelerators**~~ **LANDED 2026-07-29.** `LoadAcceleratorsA/W`
     parse `RT_ACCELERATOR` from the PE's `.rsrc` section.
     `TranslateAcceleratorA/W` match VK + modifier state and post
     `WM_COMMAND`. `KeyCode` -> Win32 VK translation table in
     `kernel/subsystems/win32/keycode_vk.h`. `accel_test` PE fixture
     in the ring3 battery.
3. ~~**Side-by-side DLL loading.**~~ **LANDED 2026-07-29.** `Process::sxs_dir`
   tracks the exe directory; `SYS_DLL_LOAD_FROM_PATH` falls through to a
   side-by-side resolver; recursive import resolution + security guard
   scanning of disk-loaded DLLs shipped. BattleBit.exe + UnityPlayer.dll
   (26 MiB, 67 imports) loads and runs. See
   [`PE-Loader.md`](../subsystems/PE-Loader.md).
4. ~~**Dialog manager.**~~ **LANDED 2026-07-29.** Template-driven
   `DialogBoxIndirectParamA/W`, `CreateDialogIndirectParamA/W`, modal loop
   with `EndDialog`, `IsDialogMessage`, `GetDlgItem`, `SetDlgItemTextA/W`,
   `GetDlgItemTextA/W`, `SendDlgItemMessageA/W`, `CheckDlgButton`,
   `IsDlgButtonChecked`. `dialog_smoke` PE fixture in the ring3 battery.
5. ~~**Real COM.**~~ **LANDED 2026-07-29.** Registry-backed CLSID→DLL
   resolution, `CoInitializeEx`, `CoCreateInstance`, `CoRegisterClassObject`,
   `IUnknown`/`QueryInterface`, in-proc servers, apartment model. See
   [`Win32-Surface-Status.md`](Win32-Surface-Status.md#ole32dll).
6. ~~**Delay-load imports.**~~ **LANDED 2026-07-29.** The premise was
   wrong twice over: `__delayLoadHelper2` is linked INTO the image by
   `delayimp.lib`, not provided by the OS, and routing through it would
   have gone through `GetProcAddress`, which deliberately reports a miss
   for no-op thunks. The loader binds directory 13 eagerly through the
   static-import ladder instead — see
   [`PE-Loader.md`](../subsystems/PE-Loader.md#delay-load-imports).
7. ~~**PE TLS callbacks.**~~ **ALREADY LANDED** (T6-01, predates this
   backlog). `SetupStaticTls` copies the `.tls` template, wires
   `TEB.ThreadLocalStoragePointer` and `_tls_index`, and runs
   `AddressOfCallBacks` in ring 3 via a generated trampoline on both
   process and thread attach. Remaining gap is DETACH — see
   [`PE-Loader.md`](../subsystems/PE-Loader.md#tls-static-data-and-callbacks).
8. ~~**SxS / assembly manifests.**~~ **LANDED 2026-07-30.** RT_MANIFEST
   resource parser (`ParseManifestFromPe`), execution level / DPI awareness /
   SxS dependency extraction. Wired into `Process::manifest` at spawn.
9. ~~**Console completeness.**~~ **LANDED 2026-07-29.** Real
   `GetStdHandle`, `WriteConsoleA/W`, `ReadConsoleA/W`,
   `GetConsoleMode`/`SetConsoleMode`, `GetConsoleScreenBufferInfo`,
   `SetConsoleCursorPosition`, `FillConsoleOutputCharacter`,
   `SetConsoleTextAttribute`.
10. ~~**Fibers.**~~ **LANDED 2026-07-29.** Real `ConvertThreadToFiber`,
    `CreateFiber`, `SwitchToFiber`, `DeleteFiber`, `GetFiberData`,
    `GetCurrentFiber`, FLS (`FlsAlloc`/`FlsFree`/`FlsGetValue`/`FlsSetValue`)
    with per-fiber storage + generation counters. `fiber_smoke` PE
    fixture in the ring3 battery.
11. **.NET spike.** [dep: 3, 5 — both cleared] **DEFERRED** by owner
    (2026-07-29) — see the ".NET / CLR hosting" section above. Do NOT
    write a CLR. Determine whether CoreCLR can be hosted as a guest PE.
    **PROOF:** a managed hello-world runs, or a written account of the
    exact blocker.

### Tier 2 — graphics and media

12. ~~**Off-screen surfaces.**~~ **LANDED 2026-07-29.** The premise was
    wrong: memory DCs, compatible bitmaps and BitBlt already existed. What
    was missing was pixel-DATA transfer (`SYS_GDI_SET_DIBITS` /
    `_GET_DIBITS`, 214 / 215) and, more seriously, ownership --- surfaces
    had no owner, no per-process bound, and were never reclaimed at exit.
    Remaining GDI DIB gaps are listed in
    [`Win32-Surface-Status.md`](Win32-Surface-Status.md#gdi32dll).
13. **GDI completeness.** [dep: 12] Paths landed earlier (per-DC
    recorder: Begin/End/Close/Stroke/Fill/StrokeAndFill/Abort/GetPath/
    PathToRegion); regions (exact `CombineRgn` rect-list algebra +
    the clip-selection family) and transfer modes (`SetROP2` via
    `SYS_GDI_SET_ROP2`) landed 2026-08-05. Raster ops completed the
    same day: all 16 `R2_*` codes now apply per-pixel on memory DCs
    through `Rop2Apply`
    (`kernel/subsystems/win32/gdi_surface_math.h`), honoured by the
    line, rect-fill, rect-outline, `PatBlt` and ellipse paths and
    host-tested code-by-code in `tests/host/test_gdi32_rop2.cpp`.
    Scan-line interior fill also landed: `FillPath` /
    `StrokeAndFillPath` scan-convert the recorded path and emit
    horizontal spans, with ALTERNATE (even-odd) and WINDING
    (nonzero) rules, in `userland/libs/gdi32/gdi32_fill.h`
    (host-tested by `tests/host/test_gdi32_fill.cpp`). Curve path
    recording (`PolyBezier`/`PolyBezierTo`/`Arc`/`ArcTo` recording
    `PT_BEZIERTO`), adaptive de Casteljau `FlattenPath`, and
    pen-width-tracked stroke-ribbon `WidenPath` landed in
    `userland/libs/gdi32/gdi32_path_geom.h` (host-tested by
    `tests/host/test_gdi32_path_geom.cpp`, live in `gdi_smoke`).
    Residue:
    - Window-DC ROP2 now supports all 16 `R2_*` codes on `PatBlt`/`Ellipse`
      (Wave 11, `test_pe_loader_pe32_gdi_wave11.cpp`); other display-list
      window-DC primitives still carry colour without a general ROP2 channel.
    - Clip enforcement for outlines, lines and text is whole-shape
      / whole-run bounding-box reject rather than per-pixel; a
      partially clipped segment draws in full. `FillRect` is the
      exception and does clip per-piece.
    - Fixed pools bound the surface: `GDI_PATH_SLOTS` open paths,
      `GDI_PATH_MAX_PTS` points, `GDI_RGN_SLOTS` regions and
      `GDI_RGN_MAX_RECTS` rects each, with exhaustion surfacing as
      a failed call and an over-cap `CombineRgn` collapsing to the
      bounding box.
15. **D3D9.** Large back catalogue; simpler than 11/12.
16. **D3D11 completeness** and **D3D12** beyond the current thunk layer.
17. **DirectWrite / Direct2D** — freestanding fixed-point 2D Bezier/polygon/gradient/clip software rasterizer + DirectWrite shaping/line-break/hit-testing core landed (`kernel/subsystems/graphics/d2d_dwrite.{h,cpp}`, `[d2d-dwrite-selftest] PASS`, Wave 20), extended in Wave 21 with `D2dCommandList` + blit bridge and per-RT Vulkan depth pool / multi-format conversion (`kernel/subsystems/graphics/{d2d_bridge,vk_depth_rt}.{h,cpp}`, `[d2d-vk-depth-selftest] PASS`), and wired across ring 3 in Wave 22 via `SYS_D2D_CALL = 237` (`kernel/subsystems/graphics/d2d_syscall.{h,cpp}`, `userland/libs/d2d1/d2d1.c`, `userland/libs/dwrite/dwrite.c`, `[d2d-syscall-selftest] PASS`, `tests/host/test_d2d_dwrite_syscall_wave22.cpp`); outline TrueType glyph rasterization and GPU-accelerated D2D layers remain follow-on. [dep: 13]
18. **Vulkan ICD completeness (HW/real-GPU gap)** — per-RT 16-bit depth,
    multi-format 0..7 raster/clear/copy/blit, SPIR-V compute workgroup
    barriers/atomics, and 2×2-quad derivatives landed in Wave 13; real GPU
    command-ring submission remains hardware-gated.
19. **Hardware video decode.**
20. ~~**XAudio2 / WASAPI real mixing.**~~ **LANDED (Wave 13):** freestanding
    `duet_audio_mix.h` DSP mixing/resampling/gain/matrix + capture wired
    across `xaudio2_8`, `mmdevapi`, `winmm`/`winmm_32`, and `dsound`.
21. **Audio depth (HW/USB/HDMI)** — HDA capture, DMA posbuf, and per-PID
    multi-producer software mixing landed in Wave 13; UAC 1.0/2.0
    descriptor/PCM ring (`usb_audio.{h,cpp}`) and `AudioOutputBackend::UsbAudio`
    with HDA fallback landed in Wave 19 (`[usb-audio-selftest] PASS`);
    HDMI/DP audio and physical USB-audio validation remain pending.
22. **DirectInput / XInput** bound to real HID devices. **The
    XInput half is REAL end-to-end as of 2026-08-05.** The
    `hid_gamepad` driver is wired through xHCI — descriptor parse
    claims non-boot HID interfaces as gamepad candidates,
    Report-descriptor layout extraction binds confirmed
    Gamepad/Joystick devices into the 4-slot XInput-shaped state
    table, and the poll task injects interrupt-IN reports;
    `SYS_GAMEPAD_STATE` (230) copies a fixed 44-byte wire snapshot
    out under a static `kCapInput` gate; `xinput1_4.dll` maps that
    wire to `XINPUT_STATE` / `XINPUT_CAPABILITIES`. Covered by
    `tests/host/test_hid_gamepad.cpp`, the gamepad arm of
    `XhciDescriptorSelfTest` at boot, and the `xinput_smoke` PE
    fixture in the ring-3 battery. Remaining:
    - ~~**Rumble.**~~ **LANDED (Wave 5):** xHCI Interrupt-OUT (`kEpTypeInterruptOut = 3`)
      plus EP0 HID `SET_REPORT` fallback (`XhciSendHidOutputReport`),
      `hid_gamepad` descriptor-driven/Xbox360 rumble report encoder and
      lock-free-dispatch rumble sinks (`GamepadBindRumbleSink` /
      `GamepadSetRumble`), cap-gated `SYS_GAMEPAD_RUMBLE` (`234`, `kCapInput`),
      and real `XInputSetState` in `xinput1_4.dll` and `xinput1_3.dll` (with
      `XInputEnable` mute-latch zeroing). Covered by `tests/host/test_hid_rumble_ffb.cpp`,
      `GamepadSelfTest`, and `xinput_smoke`.
    - ~~**Battery plumbing.**~~ **LANDED (Wave 19):** `hid_gamepad`
      extracts HID `0x06`/`0x20` Battery Strength (`GamepadUpdateBattery`/
      `GamepadGetBattery`), plumbed via `GamepadStateWireV2` (`48` B, keeping
      the `44` B `GamepadStateWire` ABI intact) into `xinput1_4.dll` and
      `xinput1_3.dll` (`XInputGetBatteryInformation`, `tests/host/test_hotplug_usb_audio_wave19.cpp`).
    - ~~**`XInputGetKeystroke` and `XInputEnable`**~~ **LANDED:**
      real `XInputEnable` mute latch (zeroes gamepad state and active rumble
      while preserving connection/`dwPacketNumber`) and `VK_PAD_*`
      edge-detected ring queue (incl. `XUSER_INDEX_ANY`) in
      `userland/libs/common/duet_xinput.h` + `xinput1_4.c`, verified
      by `test_win32_srw_and_xinput`, `test_hid_rumble_ffb`, and `xinput_smoke`.
    - ~~**DirectInput8 force-feedback effects.**~~ **LANDED (Wave 5):**
      `dinput8.dll` implements `CreateEffect`, `EnumEffects`, `GetEffectInfo`,
      `GetForceFeedbackState`, `SendForceFeedbackCommand`, and a 13-slot
      `IDirectInputEffect` COM object backed by a 16-slot per-device effect
      pool dispatching constant/ramp/periodic force scaling through
      `SYS_GAMEPAD_RUMBLE` (`234`). Covered by `tests/host/test_hid_rumble_ffb.cpp`.

### Tier 3 — hardware needed to be a daily driver

23. **Power management.** The S3 core LANDED 2026-07-29: real-mode wake
    trampoline at physical 0x9000 (`arch/x86_64/acpi_wakeup.{S,cpp}`),
    CPU architectural save/restore across the power loss, the FACS
    waking-vector handshake, generic `\_Sx` sleep-package decode, and
    the per-driver Suspend/Resume + veto contract in
    `kernel/power/suspend.{h,cpp}`. A full cycle is proven under QEMU +
    SeaBIOS by `tools/test/s3-cycle-smoke.sh`, and `ResumePlatform`
    re-programs LAPIC / IOAPIC / HPET via `LapicResume` / `IoApicResume` /
    `HpetResume` without re-calling `mm::MapMmio` (pinned by
    `tests/host/test_s3_resume_mmio.cpp`). What remains:
    - ~~NVMe / AHCI / NIC S3 quiesce + re-init~~ **LANDED (Wave 13):**
      `NvmeSuspendPrepare/Resume` (with BAR0 restore on PCI reset in Wave 15),
      `AhciSuspendPrepare/Resume`, and `NetSuspendPrepare/Resume` registered
      via `PowerSuspendRegister` with zero-`MapMmio` re-init and reverse-order
      rollback on busy I/O refusal.
    - ~~SMP AP park/resume~~ **LANDED (Wave 15):** `SmpPrepareApsForSuspend` /
      `SmpApEnterS3ParkLoop` / `SmpResumeApsAfterS3` park and rejoin all APs
      over INIT-SIPI-SIPI (`ReprimeIdleTaskForS3Resume`), `ResumePlatform`
      restores BSP `XCR0` via `FpuInitAp()`, and `AcpiWakeResume64` switches
      to `CTX_CR3`/`CTX_SS`/`CTX_RSP` before CS reload; proven live under
      QEMU + SeaBIOS (`tools/test/s3-cycle-smoke.sh`, `s3test=smp`, 3/3 APs
      resumed, 4/4 CPUs online).
    - OVMF never re-enters the waking vector (SeaBIOS does), so UEFI S3
      resume is unproven.
    - S0ix is untouched.
24. **CPU frequency scaling — idle governors & silicon proof.** [PARTIAL —
    P-state selection (2026-07-29), clamped HWP EPP (`0..255`), and
    `IpiCallEach` SMP broadcast LANDED] Reading, system-wide P-state
    selection, and optional clamped EPP (`CpuFreqSetTargetWithEpp`,
    preserving firmware EPP when omitted; `tests/host/test_cpufreq_epp.cpp`)
    are all in tree behind `cpufreq=tune` + `kCapPowerTune` +
    platform-advertised bounds. What remains:
    - **Enabling HWP where firmware left it off.** `IA32_PM_ENABLE`
      bit 0 is write-once until reset and stays untouched by default.
    - **Idle governors / C-state selection.** Untouched; idle stays at
      firmware default.
    - **Hardware validation.** QEMU answers none of these MSRs under
      TCG or KVM, so the write path has never executed. It needs a
      real-silicon first boot.
25. ~~**`ReadMsrSafe`.**~~ LANDED. Extable-guarded `rdmsr` beside the
    existing `wrmsr` template; every MSR consumer now probes instead of
    predicting, and the static vendor+hypervisor gates are gone from
    thermal, cpufreq and RAPL.
26. ~~**Thermal + battery policy.**~~ LANDED. Freestanding hysteresis
    evaluator (`kernel/drivers/power/thermal_battery_policy.h`,
    AC-gated battery bands, TjMax-relative thermal bands + throttle
    escalation, `tests/host/test_thermal_battery_policy.cpp`) wired into
    `PowerInit` / `PowerSnapshotRead` / `PowerPolicyEvaluate` under the
    `drivers/power` fault domain.
27. ~~**TPM 2.0 — seal / unseal.**~~ LANDED (kernel tier).
    The TIS/FIFO transport, presence detection, ACPI TPM2 interface
    check, PCR extend + read, hardware RNG, and permanent refusal of the
    identity half (EK export, AIKs, quote signing) are joined by full
    big-endian wire marshalling (`TPM2_CreatePrimary` / `Create` /
    `Load` / `Unseal` / `StartAuthSession` / `PolicyPCR` /
    `PolicyGetDigest`), software PCR policy digest calculation
    (`tpm_seal.h`), and `TpmSeal` / `TpmUnseal` in `tpm.cpp` (with
    `kObjUserWithAuth` cleared so password auth cannot bypass PCR
    policy). See [`TPM`](../security/TPM.md) and
    `tests/host/test_tpm_seal_marshal.cpp`. When a future guest-facing
    seal syscall lands it must be cap-gated and derive key material
    per-application, salted per install, so two applications cannot
    correlate on a shared identifier even locally.
28. **Full-disk encryption.** [dep: 27's seal/unseal — kernel + CRB policy tier landed]
    Key sealed to PCR state (`kernel/drivers/tpm/tpm_crb_fde.{h,cpp}` AES-256-GCM + anti-rollback epoch + ACPI `TPM2` CRB auto-probe, `[tpm-crb-fde-selftest] PASS`, `test_tpm_crb_fde_wave21`, Wave 21); block-layer FDE volume integration remains follow-on.
29. ~~**Measured boot as a LOCAL tripwire.**~~ LANDED. PCR 10/11 carry
    the kernel identity and command line; the composite over PCR 0-7,
    10 and 11 is read back from the chip and compared against a
    baseline pinned with `tpm.baseline=`. A mismatch warns and never
    refuses to boot — refusing would be the lock-out behaviour the
    design set out to avoid. Detection only: nothing signs a PCR set
    and nothing sends one anywhere. The isolated sealed baseline
    (TPMBASE.DAT, `tpm.baseline=seal`/`require`) is anchored to TPM NV
    counter 0x018D0E02, which narrows rollback and catches deletion;
    remaining `// GAP:` (tpm_measure.h) — `seal` after deleting the store
    re-provisions without owner authorisation (rollback narrowed, not
    closed), and nothing has run against a physical TPM/swtpm.
30. **Secure Boot chain verification.**
31. ~~**Bluetooth (HCI + L2CAP/RFCOMM/GATT/A2DP + UART H4/H5).**~~ **LANDED (Waves 19 & 23):** HCI parser + `btusb` ACL/LE scan+connect transport + L2CAP B/K-frame mux + TS 07.10 RFCOMM + ATT/GATT Battery (`0x180F`) / HOGP (`0x1812` LE HID binding) + AVDTP v1.3 / SBC A2DP (`kernel/net/bluetooth/`, `[bt-upper-selftest] PASS`, `test_bt_l2cap_gatt_a2dp_wave19`), plus Wave 23 HCI UART H4 / Three-Wire H5 framing + vendor baud negotiation (`btuart.{h,cpp}`, `BtUartSelfTest`, `test_usb_storage_bt_wave23`); physical HW radio pairing remains HW-gated.
32. **Precision touchpad HID & PTP transport** — freestanding HID Usage Page `0x0D` PTP 5-contact decoder, palm rejection, 1F/2F/3F/4F gestures (`kernel/drivers/input/touchpad.{h,cpp}`, `[touchpad-selftest] PASS`, Wave 20), Wave 21 dynamic PTP descriptor parser, bit-aligned report decoder, compositor gesture translator, multi-device manager, and `fuzz_touchpad` (`touchpad_hid.{h,cpp}`), plus Wave 23 `touchpad_ptp.{h,cpp}` (`TouchpadPtpSelfTest` wired in `boot_bringup.cpp`) and `smbus_i2c.{h,cpp}` controller probing landed; physical I2C/USB PTP hardware binding remains HW-gated.
33. **UVC camera & USB Printer / IPP** — UVC 1.1/1.5 VC/VS + probe/commit + payload parser (`uvc.{h,cpp}`), USB Printer Class `0x07` IEEE 1284 (`usb_printer.{h,cpp}`), RFC 8010/8011 IPP codec (`ipp.{h,cpp}`, `[uvc-printer-ipp-selftest] PASS`, Wave 20), and Wave 21 16-job IPP/USB print spooler + 4-slot UVC frame ring + `fuzz_ipp` (`kernel/net/print_spooler.{h,cpp}`, `[print-spooler-selftest] PASS`) landed; live USB isochronous/bulk hardware transfer remains HW-gated.
34. **Multi-monitor + hotplug**, per-head modeset.
35. **SD/MMC, Thunderbolt/USB4 & Intel/Realtek Wired NICs** — SDHCI v3/v4 state machine + ADMA2 (`sdhci.{h,cpp}`) and USB4 Connection Manager route-string/DROM/HopID tunnel planner (`usb4.{h,cpp}`, `[sdhci-usb4-selftest] PASS`, Wave 20), Wave 21 `SdhciBlockDevice` `BlockOps` adapter (`sdhci_blk.{h,cpp}`) and PCIe `0x0C/0x03/0x40` USB4 NHI discovery/telemetry bridge (`usb4_pci.{h,cpp}`, `[sdhci-usb4-bus-selftest] PASS`), plus Wave 23 Intel `i219`/`igb`/`igc` (I210/I211/I350/I225/I226) wired NIC contracts & driver (`kernel/drivers/net/intel_wired.{h,cpp}`, `test_nic_hw_wave23`), USB Attached SCSI (`uas.h`), AMD/Intel/Infineon/Nuvoton/STM TPM quirks, and Intel/AMD NPU read-only PCI discovery (`npu.{h,cpp}`) landed host-verified; bare-metal silicon bring-up and fingerprint/sensors remain HW-gated.
36. **Real GPU engine-busy sampling.** AMD `mmGRBM_STATUS` bit 31 is already
    mapped but read ONCE at probe — a single read of a level-triggered bit
    is not a duty cycle; it needs a periodic sampler. Intel: RC6 residency
    or RING head/tail. NVIDIA: `NV_PGRAPH_STATUS`. Virtual adapters must
    report NOT APPLICABLE, never 0%. **PROOF:** unvalidatable in QEMU —
    needs a bare-metal boot.

### Tier 4 — storage and filesystems

37. ~~**Native journaling FS** with checksums; **COW snapshots**.~~ **LANDED (DuetFS Waves 3–14):** multi-block CRC table (128 MiB), journaled CoW writes, `DEXT` indirect extents, `DDIR` multi-block dirs, AES-XTS + Argon2id, LZ4, snapshots, and `root=duetfs` boot pivot.
38. ~~**ext4 write**~~ **LANDED (Wave 10):** HTree (`DX_ROOT`/`dx_node`) lookup completion + VFS parity (`mount.cpp`) and ownership-gated scoped ext4 write (`Ext4CreateFile`, `Ext4WriteFile`, `Ext4Mkdir`, `Ext4TruncateFile` in `ext4.{h,cpp}`, `ext4_rust/`) for DuetOS-owned journal-free volumes; foreign/journaled/64-bit ext4 partitions remain strictly read-only (`ErrorCode::PermissionDenied`), matching Wave 7's T7-04 NTFS policy.
39. ~~**exFAT subdirectory recursion, Up-case Table & foreign RO mount**~~ **LANDED (Waves 8–11):** multi-cluster file & root-directory cluster-chain growth, multi-sector/cross-cluster dirent sets up to 255-char names, recursive nested subdirectories (`ExfatFindByPath`/`ExfatListDir`/`ExfatMkdir`/`Exfat{Create,Append,Truncate}AtPath`), multi-component VFS `ExfatLookup`, compressed on-disk Up-case Table (`0x82`) Unicode collation, and `ExfatMountForeignReadOnly` / `VfsMountForeignExfatReadOnly` (Wave 11).
40. ~~**TRIM/discard**, **NVMe namespace management**, **software RAID**.~~ **LANDED (Waves 11–18):** AHCI/NVMe/BlockOps TRIM/discard (`BlkDiscard`, NVMe Dataset Management), active multi-namespace NVMe enumeration (`CNS=0x02`, `nvme0n1..n8`, `nvme_ns.h`), and software RAID-0/1/Linear (`md0..md3`, CRC32 `DuetRaidSuperblock`, failover & rebuild, `raid.{h,cpp}`, `test_storage_nvme_raid_wave18.cpp`) live.
41. ~~**File-change notification** (`ReadDirectoryChangesW` / inotify).~~ **LANDED (Wave 3):** kernel-owned `kernel/fs/fs_watch.{h,cpp}` pub/sub bus wired to `file_route.cpp`, Linux `inotify`/`fanotify`, and Win32 `ReadDirectoryChangesW` (`test_fs_watch.cpp`).
42. **Memory-mapped file completeness.**
43. ~~**SMB client**~~ **LANDED (Wave 19):** SMB2/SMB3 VFS client (`smb2.{h,cpp}`, `smb2_auth.{h,cpp}`, RFC 1320 MD4 / HMAC-MD5 / NTLMv2 + SPNEGO, dialects `0x0202`–`0x0311` w/ SHA-512 preauth hash, `FsType::Smb2` / `VfsBackend::Smb2` mount/CRUD/readdir, loopback verification in `[smb2-selftest] PASS` and `tests/host/test_smb2_client_wave19.cpp`).
44. ~~**Disk quotas**, **NFS client**.~~ **LANDED (Waves 20–21):** per-volume/per-UID soft+hard block/inode quotas (`kernel/fs/quota.{h,cpp}`, `[quota-selftest] PASS`) + Wave 21 two-phase VFS write chokepoints (`kernel/fs/quota_bridge.{h,cpp}`, `VfsWriteNode` in `vfs.cpp`, `[quota-bridge-selftest] PASS`) and ONC-RPC v2 / XDR + MOUNT v3 + NFSv3 client + `FsType::Nfs3`/`VfsBackend::Nfs3` VFS mount/CRUD/readdir integration (`kernel/net/nfs.{h,cpp}`, `kernel/fs/{mount,vfs}.{h,cpp}`, `[nfs-selftest] PASS`) + Wave 21 live UDP/TCP socket transport, Portmapper v2 & RFC 5531 TCP Record Marking (`kernel/net/nfs_transport.{h,cpp}`, `[nfs-transport-selftest] PASS`, `fuzz_nfs`); physical server integration tests remain network-lab follow-ons.

### Tier 5 — networking

45. ~~**TLS 1.3**~~ **LANDED (Wave 5):** RFC 8446 client protocol in
    `kernel/net/tls13.{h,cpp}` (`TLS_AES_128_GCM_SHA256`, X25519 key share,
    HKDF-SHA-256 key schedule, encrypted record layer, RSA-PSS-SHA256 +
    ECDSA-P256-SHA256 `CertificateVerify`, RFC 8446 §4.1.3 downgrade sentinel
    abort, and automatic TLS 1.2 RSA fallback in `TlsSocketHandshake`) backed
    by `no_std` Rust parsers in `kernel/net/tls_rust/` (`duetos_tls13_*`,
    80/80 Rust tests, extended `fuzz_tls` selectors 5–9). Verified via
    `tests/host/test_tls13.cpp` (RFC 8448 vectors + loopback handshake) and
    `[net/tls-selftest] PASS (rfc8446 tls13)` + `[tls-socket-selftest] PASS`.
    Wave 7 added HelloRetryRequest (RFC 8446 §4.1.4/§4.4.1 transcript
    replacement, cookie echo, duplicate-HRR rejection) and PSK session
    resumption (`NewSessionTicket` §4.6.1, `pre_shared_key` + binder +
    full-handshake fallback). Wave 12 (`cf212fa6`) added TLS 1.3 client
    certificate auth (`CertificateRequest` / mTLS), RFC 8446 §7.1 PSK/0-RTT
    early-data key schedule & anti-replay filter, freestanding CRL + OCSP
    BasicResponse revocation & TLS 1.3 OCSP stapling, and NIST P-521
    (`secp521r1`) ECDSA-SHA512 (`tests/host/test_crypto_tls_wave12.cpp`).
46. ~~**IPv6 dual-stack & HTTP/1.1 connection pooling.**~~ **LANDED (Waves 10, 22 & 23 — sockets, extension headers, wire NDP, SLAAC/TCP & HTTP pool/cache):** Real `AF_INET6` sockets (Linux `10`, Win32 `23`, `sockaddr_in6`), `::1` loopback UDP/TCP, dual-stack `::ffff:a.b.c.d` + `IPV6_V6ONLY`, wire IPv6 UDP TX/RX, bounded RFC 8200 extension header parsing (`Ipv6ParseExtensionHeaders`), Wave 22 link-local EUI-64 + RFC 4861 NS/NA Neighbor Cache + wire IPv6 TCP/UDP demux + HTTP/1.1 chunked trailer/redirect hardening, plus Wave 23 IPv6 SLAAC/TCP self-test wiring (`kernel/net/ipv6.h`, `Ipv6TcpSelfTest`) and `HttpConnectionPool` keep-alive + RFC 7234 response cache (`kernel/net/http_pool.{h,cpp}`, `HttpPoolSelfTest`, `tests/host/test_net_ipv6_http_wave23.cpp`) landed; MLD multicast and IPv6 fragment reassembly remain deferred.
47. **Firewall / packet filter**, **NAT + bridging**.
48. ~~**WireGuard**, **QUIC / HTTP3**, **DNS-over-HTTPS**, **mDNS**.~~ **LANDED (Waves 16–18):** WireGuard (`Noise_IKpsk2`, ChaCha20-Poly1305/BLAKE2s/X25519, `wireguard.{h,cpp}`), QUIC v1 + HTTP/3 + QPACK static table (`quic.{h,cpp}`), mDNS `.local` responder + pointer-loop guard (`mdns.{h,cpp}`), and DoH RFC 8484 GET/POST (`doh.{h,cpp}`, `NetAdvSelfTest`, `test_net_quic_doh_mdns_wave18.cpp`) live.
49. **Wi-Fi depth** — WPA3, roaming, iwlwifi.

### Tier 6 — kernel hardening and quality

50. ~~**WaitQueue detach primitive.**~~ **LANDED:** cancellable `WaitQueue`/
    mutex/condvar detach, `AddressSpace` transaction/spinlock hardening
    (Wave 13), and PS/2 ring SPSC invariant all landed.
51. ~~**Root-cause the intermittent `sync/spinlock` self-deadlock.**~~
    **LANDED (Waves 7 & 14):** Wave 7 masked local IRQs around
    `g_serial_in_progress_per_cpu` + `g_serial_lock` (`serial.cpp`), and
    Wave 14 serialized kernel page-table walks/allocs under `g_paging_lock`
    (`kLockClassPaging`, `paging.cpp`).
52. **CET / shadow stacks** (Wave 18 supervisor token priming + `#CP` decoder + per-image Exploit Guard Matrix landed; CR4.CET enable awaits `-fcf-protection=branch`), **per-entry IBRS**, **KCFI** (Wave 20 freestanding `KcfiRegistry` + `KasanShadowWindow` in `kernel/security/kcfi.{h,cpp}`, `[kcfi-livepatch-selftest] PASS`; compiler `-fsanitize=kcfi` build flag awaits clang toolchain enablement).
53. **NUMA awareness** (SRAT frame allocator + Wave 15 ACPI `SLIT` distance
    matrix & distance-weighted scheduler load balancer landed; huge pages and
    memory compression remain).
54. ~~**io_uring-style async I/O.**~~ **LANDED (Wave 16):** SQ/CQ ring engine (`kernel/fs/io_uring.{h,cpp}`, `test_iouring_b2_wave16.cpp`).
55. **Real-time scheduling class & cgroup-style resource limits** — Wave 20 freestanding `SCHED_FIFO`/`SCHED_RR` (`1..99`) O(1) bitmap + RT bandwidth throttle (`kernel/sched/rt_policy.{h,cpp}`) and hierarchical cgroup v2 controller (`kernel/proc/cgroup.{h,cpp}`, `[rt-cgroup-selftest] PASS`), Wave 21 `/sys/fs/cgroup` v2 control-file engine (`kernel/proc/cgroup_fs.{h,cpp}`, `[cgroup-fs-selftest] PASS`), and Wave 22 Linux `/sys/fs/cgroup` syscall bridge + `sched_setscheduler`/`sched_getscheduler`/`sched_setparam`/`sched_getparam`/`sched_get_priority_{min,max}`/`sched_rr_get_interval` (`kernel/subsystems/linux/{cgroup_linux.{h,cpp},syscall_sched.cpp}`, `[cgroup-linux-selftest] PASS`, `tests/host/test_linux_cgroup_rt_wave22.cpp`) landed; `CLONE_THREAD` now charges `pids.max` and cgroup `getdents64` lists the extended control files (w3u-a12). Full RT runqueue preemption inside `sched.cpp`, scheduler/mm/IO enforcement of `cpu.max`/`memory.max`/`io.max`, and `cgroup.subtree_control` delegation remain follow-on (GAP-marked).
56. **Checkpoint / restore** — Wave 20 deterministic CRC32 binary image codec (`kernel/proc/checkpoint.{h,cpp}`), Wave 21 A/B-slot CRC32-verified VFS stream controller (`kernel/proc/checkpoint_io.{h,cpp}`), and Wave 22 `SYS_CHECKPOINT_OP = 238` syscall & `CheckpointSessionRegistry` (`kernel/core/sys_checkpoint_livepatch.{h,cpp}`, `[chkpt-livepatch-sys-selftest] PASS`, `tests/host/test_checkpoint_livepatch_syscall_wave22.cpp`) landed; live multi-thread process freeze/rehydrate remains follow-on.
57. **Kernel live patching** — Wave 20 atomic staging/quiescence/rel32/KCFI + rollback ledger (`kernel/core/livepatch.{h,cpp}`), Wave 21 signed Ed25519+SHA-256 ELF64 `.kpatch` relocator (`kernel/core/livepatch_elf.{h,cpp}`), and Wave 22 `SYS_LIVEPATCH_OP = 239` cap-gated syscall + `live-update` shell integration (`kernel/core/sys_checkpoint_livepatch.{h,cpp}`, `kernel/shell/shell_live_update.cpp`, `[chkpt-livepatch-sys-selftest] PASS`, `fuzz_kpatch`) landed.
58. **Crash reporting with symbolisation; sampling profiler** — Wave 20 multi-frame callstack sampling profiler + hotspot fold/report formatter (`kernel/diag/profiler.{h,cpp}`, `[checkpoint-profiler-selftest] PASS`) + Wave 21 folded flamegraph/top-K/heartbeat perf reporter (`kernel/diag/perf_report.{h,cpp}`, `heartbeat.cpp`, `[checkpoint-perf-selftest] PASS`) landed alongside `perf_profile.{h,cpp}`; the PMU NMI sampling hook is live (`kernel/arch/x86_64/nmi_watchdog.cpp` calls `diag::PerfRecord` on every counter-0 overflow it owns, f71c68bc); the heartbeat forwards the PMU samples taken since the last beat into the profiler's default session (`PerfSnapshotSince` + `BridgePmuSamplesToProfiler`), so the `[kheartbeat] perf` line reports real samples where perfmon exists.

### Tier 7 — the differentiator

59. ~~**PE/ELF interop as a first-class feature.**~~ **LANDED (core + interactive `|` pipelines):**
    `SpawnAttachPipeStdio` (`kernel/proc/spawn.{h,cpp}`) and redirected
    `fd 0..2` pipe dispatch in Linux `syscall_{io,file}.cpp` plus
    `userland/libc` `SYS_GET_INHERITED_STD` connect Linux ELF64, Native ELF64,
    and Windows PE64 processes directly through DuetOS's single kernel `KPipe`
    with strict subsystem isolation (zero Win32↔Linux cross-calls).
    Multi-stage (`2..8`) interactive `|` ELF↔PE pipelines run in both
    `kernel/shell/` and `userland/shell/shell.c` via `SysProcessSpawnEx`
    (`kProcessSpawnFlagOutProcess`, `kProcessSpawnFlagLeastPriv`, `/bin/*`
    ramfs exposure of `interop_*`). Verified live (`5172 B` / `5171 B`
    cross-ABI ring, 0 leaked handles/fds) via `userland/apps/interop_elf_pe/`,
    `smoke=linux`, and `test_pe_elf_interop_contract` (including 3-stage
    concurrent `ELF->PE->ELF` / `PE->ELF->PE` and `EPIPE` cascade).
60. **Hypervisor & AArch64 core** — Waves 20–21 land freestanding Intel VT-x VMCS + AMD-V VMCB validation/exit decoding + 4-level EPT/NPT mapper (`kernel/virt/{vmx_svm,ept_npt}.{h,cpp}`, `[hypervisor-selftest] PASS`), `/dev/kvm`-style `VmmManager` + flat x86-64 guest execution (`kernel/virt/vmm_device.{h,cpp}`, `[vmm-device-selftest] PASS`), AArch64 GICv3/VMSAv8-64 MMU/Generic Timer (`kernel/arch/aarch64/{gicv3,mmu_arm64,timer_arm64}.{h,cpp}`, `[aarch64-core-selftest] PASS`), and Wave 21 PL011 UART, PSCI v1.0 / SMCCC virt SMP & exception/IRQ dispatch (`kernel/arch/aarch64/{pl011_uart,psci_virt,exc_dispatch}.{h,cpp}`, `[aarch64-platform-selftest] PASS`); live `VMXON`/`VMRUN` ring-0 execution and ARM64 boot bring-up remain follow-ons. [dep: 23]
61. **Package manager / multi-user / remote desktop / accessibility / i18n** — Waves 20–22 land multi-user session switching (`session_switch.{h,cpp}`), `duet-pkg` HMAC-verified index + transactional SHA-256 package DB + RamVol-backed `PkgVfsStore` + CRC-32 `/var/pkg/installed.db` + `pkg`/`rdp` shell commands (`pkg_index.{h,cpp}`, `pkg_manager.{h,cpp}`, `pkg_vfs_store.{h,cpp}`, `shell_pkg_rdp.{h,cpp}`, `[pkg-rdp-ops-selftest] PASS`), authenticated fail-closed RDP server (`rdp_proto.{h,cpp}`, `rdp_server.{h,cpp}`, `fuzz_rdp`), AT-SPI screen reader + compositor bridge + live widget/keyboard hooks (`screen_reader.{h,cpp}`, `a11y_compositor.{h,cpp}`, `live_ui_hooks.{h,cpp}`, `[ime-a11y-hooks-selftest] PASS`), IME + overlay router, and 5-locale catalog + localized desktop apps; live network RDP transport and external package repo fetch remain follow-on.

### Standing rules for this backlog

- An item is done when its **PROOF** artefact runs, not when it compiles.
- Anything returning a constant carries `// STUB:`; real-but-limited carries
  `// GAP: <what> - <when>`. A present-but-lying export is worse than a
  missing one — `LoadStringW` is deliberately unexported for exactly this
  reason.
- Prefer extending an existing subsystem over adding one.
- Re-run `tools/test/pe-compat-survey.py` after Tier 1 items: it measures
  which real binaries each change actually unblocked, turning "what next"
  into a measurement instead of a guess.

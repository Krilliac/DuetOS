# Deep pass 2026-12-10 ledger

A whole-OS review of `main` at c29fe4ab, run after PR #488 landed.

**Method.**
- Codex ran each of five slices (A-E) through three lenses: security, bugs, and unwired code.
- The models were gpt-6.2-sol and gpt-6.2-astra at ultra effort. The four runs the cyber content filter refused were rerun on gpt-daybreak-blue-latest.
- Codex output is a draft. Claude reviewer agents then checked every finding against the code.
- Security findings were checked by Opus, bugs and unwired findings by Sonnet. This was static reading only.

**Slices.**
- A: core kernel, mm, sched, syscall, security and boot.
- B: subsystems and filesystems.
- C: drivers.
- D: net, crypto and web.
- E: userland, apps and shell.

The detailed per-finding write-ups are kept outside the repo, because most of them describe security bugs that are not fixed yet. This file records counts, decisions and status only.

Status values follow `waves-3-25-failure-ledger.md`: OPEN, FIXED, VERIFIED, DEFERRED, GAP.

## Triage totals

These are approximate. Counts are confirmed + plausible.

| Slice | Security | Bugs + unwired |
|---|---|---|
| A | 16 + 2 (1 high) | 59 + 6 (2 high) |
| B | 28 + 2 (5 high) | 63 + 8 (5 high) |
| C | 27 + 1 (4 high) | 55 + 9 (1 high) |
| D | 18 + 3 (1 critical, 2 high) | 55 + 5 (4 high) |
| E | 23 + 2 (2 high) | 50 + 35 (9 high) |

## Fixed on claude/duetos-deep-pass-fixes

| ID | Finding | Commit | Evidence |
|---|---|---|---|
| DP-01 | An unprivileged `syscall` on the top user page panicked the kernel (non-canonical RIP on iretq) | 34fbca44 | New contract tests are RED on c29fe4ab; smoke rows pass |
| DP-02 | Native socket syscalls took a raw global index with no owner check; DNS answers crossed processes; SCM_RIGHTS could land in a recycled slot; the memfd resize race | c8adc5dc | Host tests RED 20/15/6, GREEN under ASan and TSan |
| DP-03 | Critical: JS DOM `this` type confusion through `.call` | 0a34b279 | test_web_js_host_kind RED (ASan SEGV), GREEN; js-dom-selftest 56/56 |
| DP-04 | SPIR-V heap overflow (`n*4u` wrap) and type-recursion stack overflow; no per-owner shader quota; racy kill flag | b31cc624 | fuzz_spirv crashes the old code, 99k runs clean on the new |
| DP-05 | NVMe completions not matched by CID and timeouts never aborted; AHCI slot-0 reuse after an error; panic writers read past the journal; a ring-3 dump skipped the NVMe locks on every CPU | 5b346c4a | Host tests RED 21/23, GREEN |
| DP-06 | Review cycle 1: S3 resume took sleeping locks at IF=0; a ring-3 dump could block at IF=0; the `g_buf` race | 0f3b080b | Host tests RED 12/5/7, GREEN; re-review PASS |
| DP-07 | Pre-existing flake: the cap-gate lazy-expiry lease self-test raced a TCG vCPU stall | 5f27617f | Host RED with a 1.5 ms stall; bringup-4cpu 6/6 |
| DP-08 | Pre-existing flake and hazard: virtio-blk failed a write after 6 s while the descriptor still pointed at the caller's buffer (C-B3) | 0a2a6b49 | A QMP write throttle reproduces the failure on the old build and passes on the new |
| DP-09 | TSan: the SPIR-V counter race; host-test include generators failed silently; a smoke gdb port clash | e5abbc59 | TSan 467/467 |
| DP-10 | NVMe suspend-rollback lock bypass was global and hotplug could detach mid-resume | 5cce1076 | Bypass keyed on the resuming CPU and closed before `online`; HandleDetachController / NvmeReadSmartLog compiled verbatim in test_storage_nvme_cid_timeout_deep |
| DP-13 | JS bump arena never freed per-call temporaries (~3,000 calls exhausted 256 KiB) | b1a8951e | Per-call arena scopes; 21/21 web/js host tests under ASan, also with release poison on; GAP: loops/top-level/super/CallFunction re-entry unscoped |
| DP-19b/c | virtio-blk stayed down after a quiesce; polling busy-waited under req_lock | 5cce1076 | VirtioBlkTryReinit after a 1 s cool-down; yield-then-sleep polling; ClaimSlot/QuiesceDevice/TryReinit compiled verbatim in test_virtio_blk_dp19 |

## Follow-ups found during the fixes (OPEN)

| ID | Area | Item |
|---|---|---|
| DP-19 (a, d, e) | virtio | Remaining from the review of 0a2a6b49: (a) no host seam for QuiesceDevice ordering beyond the verbatim test; (d) the self-test join budget of 90 s does not cover 16 sequential requests at 7 s; (e) check Design-Decisions no longer describes the quarantine. (b) and (c) fixed in 5cce1076 |
| DP-11 | nvme | A TryOnly timeout during a ring-3 dump quiesces a live disk when admin.lock is busy |
| DP-12 | diag | AccessLastMinidump reads g_buf without the claim; gdb and self-test dumps can FAIL when the device is busy |
| DP-14 | graphics | Concurrent executions of the same module share Program I/O heaps; D2D per-owner quota (B-S24) deferred because test_d2d_dwrite_syscall_wave22 fills all slots with one pid |
| DP-15 | linux | memfd seals: F_ADD_SEALS/F_GET_SEALS now return -EINVAL; real enforcement is GAP |
| DP-16 | net | Native winsock is end-to-end on bare metal only; QEMU smoke skips DNS |
| DP-17 | virtio | C-B4: wrong sector units when blk_size is 4096 |
| DP-18 | tests | No ring-3 runtime probe of the return-RIP gate, because any `[task-kill]` line fails the boot verdict |
| DP-24 | tests | e5abbc59 picks the gdb port before run.sh builds the ISO, and a pinned port collision now exits 2 instead of falling back. Better in practice; CI is unchanged |
| DP-25 | boot | bringup-4cpu panicked once with "runaway trap recursion" at "[boot] Detecting NICs", before xHCI init (trapped RIPs: Sti, Sha256ProcessBlock, ServiceManagerSelfTest, ProbeE1000State, mm/dma ZeroBuffer). Seen 1 of 6 runs on lane w3c-4 builds (the 5 later runs passed); not investigated |
| BS48 / SO_KEEPALIVE (w3d-h1) | net | DEFERRED (design decision in eed0f491): no Nagle coalescing (RFC 9293 3.7.4 SHLD-7) and no sender-side silly-window avoidance (3.8.6.2.1 MUST-38) in `DrainSendBuffer`; both named in the tcp_segment.cpp GAP and the TCP-State-Machine Known limits, and land together. GAP: `tcp::SetKeepAlive` has no caller because SO_KEEPALIVE is not plumbed (Linux DoSetsockopt accepts and drops it; ws2_32 setsockopt ignores every option, SYS_SOCKET_OP has no option op); marked in tcp.cpp. fu-net: sock_opt_smoke now prints ACCEPTED-IGNORED instead of a PASS that could not fail |
| w3a-h10 follow-ups (fu-vm) | Review IMPORTANTs on f4ed6b21. FIXED: untracked SYS_VM_FREE page loop capped at kNtVmMaxRangeBytes (1 GiB, shared with SYS_VM_ALLOCATE; untracked SYS_VM_PROTECT too) and unaligned base covers every touched page; foreign SYS_VM_PROTECT on a JIT region requires the caller's kCapJitCode; PeSetupRuntimeDllTls publishes the TLS slot last (pre-publish failures unwind via UnwindRuntimeTlsSlotBlocks); host tests test_fuvm_nt_vm_syscalls (verbatim SYS_VM_* case bodies) + test_fuvm_vmap_foreign_jit + runtime_dll_lifecycle publish-order probe, each RED-proven. VERIFIED: commit item (5) "untracked SYS_VM_PROTECT allows RW->RX" was overstated: AddressSpaceProtectUserPage refuses RW->RX and RW->RO->RX via the sticky ever-writable bit (host test + hello_winapi [nt-vm] boot probe). OPEN (GAP in pe_loader.cpp): callers' post-setup rollbacks (SxS bind, image-table full, FALSE DllMain batch) can still leave a creating thread with a rolled-back TLS descriptor; OPEN (widened by publish-last, Mythos review): a thread that snapshots tls_modules before the publish and is not live at the backfill scan never gets the slot; OPEN (policy): never-writable pages may be allocated/protected executable without kCapJitCode; FIXED (cl-sec row): untracked SYS_VM_PROTECT with base unaligned and size 0 re-protected the page holding base; VERIFIED NOT A HOLE (cl-sec row): SYS_PROCESS_VM_WRITE cannot fill a never-writable foreign RX page. Gates: kernel 0 warnings (clang-18), touched host tests 4/4 under ASan+UBSan, 26/26 related contract scripts, bringup:4 + pe-winapi pass. |
| cl-sec (security leftovers) | security | (1) FIXED: untracked SYS_VM_PROTECT refuses size 0 with STATUS_INVALID_PARAMETER before the page-cover rounding (tracked path already did); test_fuvm_nt_vm_syscalls TestProtectUntrackedZeroSizeRefused, RED on HEAD. (2) VERIFIED NOT A HOLE: SYS_PROCESS_VM_WRITE -> CrossAsTransfer -> AddressSpaceWriteUserMemory refuses a PTE without hardware W unless it carries kPageUserCow, and the COW state machine never puts kPageUserCow on an executable PTE; new test_clsec_vm_write_rx (verbatim CrossAsTransfer + user-copy transaction, real cow.h) pins it, RED under a mutation that drops the W check. (3) FIXED (DP-20, Mythos): DmaUnmapRange returned the IOMMU backend's error unchanged, so a backend NotFound made FreeDmaCoherent free frames the device could still reach; a failed hardware unmap is now never NotFound (IoError), the range stays stuck; test_dma_device_domains TestBackendNotFoundUnmapStillLeaks, RED on HEAD. (4) FIXED (DP-20): Strict refusing a non-unity-only default domain returned success even under DUETOS_IOMMU_REQUIRE; IommuApplyStrictDefaultDomainVerdict returns BadState there so boot panics in boot/iommu; new test_clsec_iommu_strict_require, RED under a mutation restoring the old Ok. (5) FIXED: "[iommu] legacy-identity devices=" was printed before the per-device rows, gluing the first row onto it and hiding it from iommu-smoke.sh's line-anchored class gate; summary now printed after the rows, and the strict gate requires the summary on its own line with n == row count, with qemu-xhci added to the strict device set so one row is always checked (RED: HEAD kernel + new gate fails on the glued line; GREEN intel and amd strict, devices=1). (6a) FIXED (fu-reg, Mythos): a DoCreateKey rollback that freed every claimed key did not re-save, though a save by another thread in the window had persisted them; the rollback now always re-saves, kept keys also signal watchers; fureg tests TestCreateRollbackFreedKeysResavesHive (RED on HEAD) and the kept-keys test now asserting the save and the watcher signal. (6b) FIXED (fu-reg, Mythos): the per-process key quota was bypassed by spawning children; it is charged to the creator's spawn-tree ResourceDomain (pid fallback), TestKeyQuotaChargedToSpawnTree RED on HEAD. OPEN (GAP at kDynKeysPerProcess, unchanged): the quota is per boot (hive-restored keys carry no owner). Also: iommu-smoke.sh's default serial log moved from the shared /tmp/iommu-smoke.log to build/<preset>/iommu-smoke-<vendor>.log. Gates (WSL clang-18 snapshot of HEAD 32c740c7 + lane files, uncommitted): kernel x86_64-debug 0 warning/error lines; host configure 0 warnings; 5 touched host tests pass under ASan+UBSan (RED on HEAD/mutation: all 5 fail), 44/44 related host tests (registry/dma/iommu/vtd/amdvi/fuvm/syscall); 15/15 contract scripts reading the touched files; wiki nav/quality OK; clang-format-18 0 violations on 11 files; QEMU 4 vCPU bringup + pe-winapi strict verdict pass (boot-log-analyze OK); iommu-smoke strict intel + amd rc=0 (one amd run at DUETOS_TIMEOUT=90 FAILED: guest still in self-tests at t=57 s under host load, no driver domains yet; passed at 180 s, ENV/load, not code). |
| w3s-a1 (S1 user VA ceiling) | mm | FIXED-ALREADY in 34fbca44, re-verified at HEAD (ceiling 0x7FFFFFFFF000, MapOwnedUserPage refusal, Linux mmap MAP_FIXED -ENOMEM, frame->rip gate in all four ring-3 return stubs, every unprivileged RIP writer validates). This lane: Memory-Management.md ceiling, return gate and Known Limit. OPEN: no runtime Linux top-page smoke (`[smoke] top-page-syscall OK`); UserReturnNonCanonicalRip slow path never runs (boot probe like kpti_bad_iret_probe wanted); dbg_core.cpp RegsWrite is unwired and BpWriteRegs copies rip with no canonical check; wiki text overclaims (self-test does not cover mmap, chokepoint is MapOwnedUserPage, fork RIP reason); no Design-Decisions entry for the ceiling |
| w3s-a2 (S2 user-copy prewalk vs table reclaim) | mm | FIXED: the lockless user-copy prewalk (uwalk::UserRangeAccessible, new kernel/mm/user_pte_walk.h) reads CR3 and all four entries per page inside one IRQ-masked window with single relaxed atomic loads, PS entries fail closed; ConfirmedUserTlbShootdown / FlushAll fence SEQ_CST before sampling active_cpu_mask. test_w3sa2_user_pte_walk (RED without the mask). OPEN: header/wiki claim "an IPI cannot run while IF=0" is wrong (ipi_call ServiceOwnMailboxIfSafe runs callbacks under cli; real invariant: nothing in the masked window may call IpiCall* or drain the mailbox); writers still plain stores (PruneEmptyTablePathLocked pd/pdpt clears, borrowed leaf clear, WalkToPteIn installs); fences untested; no on-target SMP read-vs-munmap stress; tlb_ipi_ready-false peers rule is comment-only; stale DD entries name PagePresentAndUser |
| w3s-a3 (S10 munmap vs mseal vs io_uring ring) | linux | FIXED: DoMunmap takes ScopedProcessRuntimeAccess, checks mseal first, then tears down io_uring ring mappings (IoUringUnmapRange) and releases pages in the same VM transaction; the dispatcher pre-check is gone; munmap(addr, 0) is -EINVAL. test_linux_munmap_uring_seal_w3s + test-linux-mmap-vm-receipt-contract. OPEN: mmap side (IoUringTryMmap MAP_FIXED before DoMmap) runs outside the transaction with no seal check; IoUringUnmapRange skips `publishing` entries; MAP_FIXED/MREMAP_FIXED over a live ring leaves a stale map-table entry (unverified); munmap len 0 comment cites mmap(2) wrongly and the -EINVAL change is on no wiki page; LinuxMunmap has no caller; no two-thread race test |
| w3s-b3 (S5 S6 S21 S27 memfd / SCM_RIGHTS) | linux | S5 S6 S21 S27 FIXED-ALREADY in c8adc5dc (re-verified). FIXED here: memfd_create stored MFD_* bits as O_* status flags (MFD_CLOEXEC read back O_WRONLY; fd is now O_RDWR), unknown flags accepted, names over 31 chars refused (Linux 249), new memfd started at 4096 bytes (now 0); MFD_HUGETLB / MFD_NOEXEC_SEAL / MFD_EXEC are -EINVAL (GAP); F_ADD_SEALS comment is a GAP marker. test_linux_memfd_create_w3sb3. OPEN: the O_RDWR root fix (DoMemfdCreate) has no failing test; memfd_create(NULL) returns a memfd, Linux -EFAULT (no GAP marker); size-0 start makes a one-page MAP_SHARED map invisible to read/fstat while larger maps grow st_size (Linux never grows on mmap); ftruncate grow while mapped refused unmarked; MFD_HUGETLB errno and MFD_* constants unverified against a header; no S5 QEMU stress |
| w3s-c1 (S7 HID Report Count) | usb/input | FIXED-ALREADY in 603203d7 + f1d2c252, re-verified at HEAD: Rust hid_rust cap_report_count (4096) in both passes + add_input_bits u64 limit; hid_gamepad.cpp clamps at assignment with u64 field bits. Touchpad and Bluetooth HID parsers checked bounded (not bugs). No files changed; tests fail on revert (hid_report_count_cap, Rust usbhid 3/7). OPEN: hid_gamepad.cpp axis paths (:951, :987) narrow report_size to u8 with no <= 32 guard (Report Size 256 records a zero-width axis; ExtractFieldValue behaviour untraced); Rust usbhid unit tests apparently not in CI (only tools/dev/check-local.sh) |

## Design decisions (Nathan, 2026-12-10), not yet implemented

| ID | Decision |
|---|---|
| DP-20 | IOMMU "Strict" still identity-maps 512 GiB for every device. Fix: real per-device domains for every DMA driver. PARTIAL (wave 2, dp20-core, uncommitted): Strict default domain is unity-only, mm/dma per-device API (DmaDeviceAttach / AllocDmaCoherent(dev) / DmaMapRange / DmaRangeIsMapped) backed by isolated domains, block per-device bounce, virtio transport attach + ACCESS_PLATFORM, DMA fault ring + IommuFaultPoll (AMD events now drained at runtime), DMAR device scopes, VT-d IOAPIC RTE hook, CAP.ND-bounded round-robin DIDs with quarantine, torn-free AMD DTE writes. Remaining legacy-identity rows: xHCI (0C/03) and GPU/display (03/xx) plus Wi-Fi (02/80); AHCI / NVMe / e1000 / HDA / virtio class drivers convert in the dp20 driver lanes; QEMU Strict smoke (tools/test/iommu-smoke.sh IOMMU_STRICT=1) not yet run. dp20-fix (Mythos review FAIL, 3 BLOCKING + 14 IMPORTANT): AMD map/unmap/assign now report a failed IOTLB flush (FIXED); DmaMapRange rolls a failed map back with an unmap and keeps the range stuck + frames leaked when that fails too, NvmeDmaAlloc and AllocDmaCoherent(dev) free only on NotFound (FIXED); DmaUnmapRange answers Busy for a range mid-map/unmap, DmaDeviceAttach answers Busy during a detach, DmaRangeIsMapped is bounded (FIXED); block bounce slot leased under its lock and retired when its device leaves mid-I/O (FIXED); virtio without ACCESS_PLATFORM refused under Strict, probe bail-out releases a slot it created, park unpublishes dma_device atomically (FIXED); fault ring single consumer enforced (try-lock), AHCI fault probe polls without the port lock, LRU source eviction with suppressed sources pinned + 8 lines/poll budget + registry count in the storm test (FIXED); legacy identity narrowed to (class, vendor) pairs a DuetOS driver binds (PARTIAL: still keyed on device-reported IDs; GAP in iommu.h until xHCI/GPU/Wi-Fi attach per device); AMD bring-up enabled the command buffer with IommuEn off, which QEMU never runs (program FAILED / translation off), now enabled together and disabled again if the invalidation fails; AMD Strict smoke after the fix: translation ENABLED, 8 per-device domains, fault probe blocks the write (isolated=1 unchanged=1) but reports fault=0 because QEMU 8.2.2 logs no amdvi_page_fault event for it (trace-verified), so the AMD smoke stays red (OPEN, QEMU limit; AMD fault path host-tested only); gates on the real tree overlay: kernel 0 warnings, host 593/594 (include_tracked = other lanes' untracked headers), bringup:4 pass, intel Strict + fault probe PASS, intel-noplat refuses binds; three host tests (ahci slot0, nvme cid, virtio-blk dp19) and test_virtio_balloon_inflight need the unapplied stubs from the dp20-fix report (now APPLIED by dp20-fix2). dp20-fix2: the four test stubs applied (host tests on a HEAD 1754d1fa + DP-20-only snapshot: 35/35 iommu/dma/nvme/ahci/virtio pass; full suite 571/574, the 3 non-passes are include_tracked (snapshot has no .git), virtio_net_restart (load flake, 5/5 alone) and tls_revocation (300 s ctest cap, passes alone in 312 s), none DP-20); AMD fault=0 root cause verified in QEMU source: amd-iommu before v10.2.0 returns from amdvi_page_walk on an all-zero PTE without amdvi_page_fault, so the probe now prints BLOCKED (write stopped, no event) and iommu-smoke.sh accepts it only for AMD on QEMU < 10.2.0 with a GAP line (AMD Strict smoke rc=0); NOFAULT now also requires the frame to be written (intel and amd passthrough controls show unchanged=0); Strict whose default domain is not unity-only now refuses strict isolation instead of only logging; DmaUnmapRange/DmaDeviceDetach on an isolated device with no ops table fail closed (stuck/quarantine) with a RED-proven host test |
| DP-21 | No KPTI on Meltdown-affected CPUs. Fix: implement KPTI, with PCID where available |
| DP-22 | Browser privileged-origin pins are hardcoded. Fix: load them from a signed config file |
| DP-23 | Dormant services report ready. Fix: a separate DORMANT state |

## Remaining confirmed findings (OPEN)

All other confirmed and plausible findings are OPEN.

**High severity still open:**
- core: HPET self-test leaves TSC calibration spinning (boot hang); page-cache release drops dirty pages on a writeback error; exit_group stops only the caller.
- fs and boot slot: DuetFS 64-bit offsets narrowed to 32 bits; DuetFS inode allocation race; renameat2 EXCHANGE is destructive; the boot-slot record is never loaded.
- gpt: the installer calls VirtToPhys on a stack buffer.
- Win32 crypto: RtlGenRandom and CryptGenRandom are predictable.
- shell and Task Manager: Task Manager PID/TID confusion; the shell script buffer overflow; `!!` recursion.
- apps: Trash copy of files over 64 KiB; the Files app trash path.
- TCP: FIN sent before sndbuf drains; MSS plus timestamp overflow; 127.x listener on the NIC; pre-accept FIN leak.
- graphics and media: Intel GPU dangling `g_intel_info`; D3D/DirectSound GetDesc/GetCaps overruns; D3D12 resource offsets.
- SMB2: no signing after login.
- audio: microphone read has no capability check.

**Not yet connected to production code** (features still to build): SDHCI, RAID, TPM disk encryption, the GUI send broker, and WireGuard/QUIC/mDNS/DoH/RDP outside self-tests.

## Harness notes

- `test-parallel-claim-safety.py` fails whenever GIT_DIR or GIT_WORK_TREE is exported in the calling shell; it passes 20/20 in a clean shell.
- A single QEMU run under heavy host load can take seconds per virtio write. Keep concurrent QEMU smoke runs to one per box when judging flakes.

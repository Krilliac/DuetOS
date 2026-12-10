# Waves 3-25 failure ledger

Persistent record of defects found in the Antigravity-drafted Waves 3-25 and in the
Claude review that preceded the PR into `main`. FL-01..FL-12 were tracked by the
Antigravity swarm outside the repo (wave 26 handoff brief); they are copied here so
the ledger lives with the code. FL-13 onward come from the independent Claude review
of `integration/waves-3-through-25` (2026-12-09).

Status values: OPEN, FIXED (fix on branch, not yet CI-verified), VERIFIED (CI or
QEMU run proves it), DEFERRED (needs hardware or a missing subsystem), RESOLVED
(closed by an earlier wave).

| ID | Area | Defect | Status | Where fixed / notes |
|---|---|---|---|---|
| FL-01 | sched | `ReaperMain` 0xDEDEDEDE race | RESOLVED (W22) | a738aa11; Claude review confirms the drain is now under `g_sched_lock` |
| FL-02 | lapic | xAPIC split-ICR IRQ clobber | RESOLVED (W22) | a738aa11; NMI senders can still interleave (panic/stop paths only) |
| FL-03 | virtio | virtio-blk selftest 2 s timeout flake under TCG | MITIGATED (W23) | |
| FL-04 | nvme | post-boot completion timeout under TCG | MITIGATED (W23) | needs bare-metal check |
| FL-05 | linux | cgroup write bypass in syscall_io.cpp | RESOLVED (W23) | 82833c91 |
| FL-06 | tests | 14 contract-test failures | RESOLVED (W24) | 0671c671 |
| FL-07 | env/hw | no bare-metal boots; WSL lacks cppcheck/imagemagick | DEFERRED | HW-gated |
| FL-08 | diag | SelfPortraitSnapshot ordering | RESOLVED (W24) | 0671c671 |
| FL-09 | time | cyclic.cpp lost wakeup | RESOLVED (W24) | 0671c671; Claude review confirms |
| FL-10 | iommu | IommuDestroyDeviceDomain double-destroy TOCTOU | RESOLVED (W25) | a5931e8a; see FL-17 for the remaining assign/destroy race |
| FL-11 | iommu | VT-d intremap CFIS poll | RESOLVED (W25) | a5931e8a |
| FL-12 | lapic | ApicModeSelfTest migration race | RESOLVED (W25) | a5931e8a |
| FL-13 | ci | integration branch was pushed without any CI run (push trigger only covers main, claude/**, codex/**) | FIXED | gated via PR #488 |
| FL-14 | rust | `cargo fmt --check` failed in ext4_rust and tls_rust | FIXED | formatted with the pinned nightly-2026-01-15 rustfmt |
| FL-15 | iommu | BLOCKING: VT-d QIE enabled for intremap while CCMD/IOTLB register invalidation is still used for every map/unmap | FIXED (code) | QI routing + register-path refusal (vtd.cpp); test_iommu_intremap_live_wave25 |
| FL-16 | iommu | VT-d/AMD-Vi intremap rollback incomplete; AMD may free an IRT frame still cached; AMD reports intremap active with no real source covered | FIXED (code) | ReleaseOrQuarantineIrt, DTE rollback, covered==madt_n; test_iommu_intremap_live_wave25 |
| FL-17 | iommu | IommuAssignDeviceDomain ignores a same-bdf `destroying` slot (backend-ID ABA) | FIXED (code) | destroying slot counted Busy (iommu.cpp); test_iommu_assign_destroying_wave26b (mutant-killed) |
| FL-18 | tests | iommu-smoke.sh can pass a boot that hangs after IOMMU enable | FIXED (code) | smoke requires tick-irq after last IOMMU sentinel |
| FL-19 | linux | BLOCKING: mseal seals not inherited across fork | FIXED (code) | LinuxMsealInheritForFork in fork; test_linux_mseal_fork_wave26b (mutants killed) |
| FL-20 | linux | sigaltstack: SS_DISABLE revives inherited stack; SS_AUTODISARM never re-armed on sigreturn; global table exhaustion | FIXED (code) | per-tid shadowing, caps, SS_AUTODISARM re-arm; test_linux_ipc_signal_depth_wave25 |
| FL-21 | linux | siginfo reports receiver as sender; shmdt ignores seals; seal overlap fails open on overflow | FIXED (code) | sender=caller, shmdt seal refusal, overlap fail-closed; test_linux_shmdt_sealed_wave26b |
| FL-22 | storage | BLOCKING: degraded RAID-5 rejects most writes; no RAID-5 rebuild; RAID-5 I/O untested | FIXED (code) | degraded RAID-5 writes + XOR rebuild; test_storage_raid5_runtime |
| FL-23 | storage | AHCI hotplug COMRESET outside port lock; NVMe DSM TRIM bypasses reserved-region checks | FIXED (code) | COMRESET under PortLockScope; DSM TRIM region checks; test_ahci_recover_lock_wave26b (mirrored Port/lock types) |
| FL-24 | security | BLOCKING: CSME HFSTS1/2 and AMD PSP capability bits decoded at wrong positions | FIXED (code) | bit layouts in me_psp_guard.h; external-source check pending |
| FL-25 | wifi | unprotected deauth accepted with PMF required; forged SAE/M1 frames abort the exchange | FIXED (code) | see FL-42 for hardware caveat (protection_verified) |
| FL-26 | security | TPM baseline isolation unwired but marked closed; KCFI validator trusts caller-supplied prologue | FIXED (code) | KCFI prologue read from arena; baseline initcall wired; tests wave25/26 |
| FL-27 | sched | SchedSetTaskLinuxRtPolicy races a running task's MLFQ state; queued tasks not re-banded | FIXED | sched lane; needs QEMU SMP run |
| FL-28 | win32 | KernelValidateHwndForProcess failed open on unresolved HWNDs | FIXED | fail closed; userland FlatSB/child-window fallout handled in user32 lane |
| FL-29 | security | livepatch fail-closed check refused every patch (trampoline target not in any registered arena; hash compare on KCFI-less kernels) | FIXED | KcfiRegistry livepatch arena registered per apply (livepatch_elf.cpp); hash skip when no KCFI |
| FL-30 | bluetooth | BLOCKING: unauthenticated HID auto-pair allowed keystroke injection | FIXED | BtHidSetRequireAuthorizedInput gate + Just Works approval; checkpoint security review verified end to end |
| FL-31 | gate | fuzz_bt_hci link failed: hid_report_desc.cpp missing from tests/fuzz/Makefile | FIXED | added; harness ran 16.5M inputs clean |
| FL-32 | gate | x86_64-release build stopped at browser.cpp:2709 -Wnull-character | OPEN | no raw NUL in current file; recheck in final gate |
| FL-33 | gate | win_gdi_raster failed under TSan only (tile readback narrowed clip bounds) | FIXED | fix lane C; 7/7 TSan runs pass |
| FL-34 | mm | BLOCKING: mprotect upgraded RO shared file mapping to writable (write to O_RDONLY file, kCapFsWrite bypass) | FIXED | kFileVmaMayWrite; cycle-2 review OK |
| FL-35 | mm | BLOCKING: FAT32 mmap read zeros past mmap-time size; cycle 2: existing entry size lowered by stale fd snapshot | FIXED | open never lowers size; 0-byte dirty writeback = error; tests wave26 |
| FL-36 | mm | page-cache coherence: truncate/Win32 writes stale; write-vs-writeback race loses write | FIXED | NoteFileWrite re-dirties matched slot; test wave26 |
| FL-37 | linux | concurrent kill double-delivered standard signal; rollback dropped other signal's info; SIGBUS killed instead of delivered | FIXED | cycle-2 review OK |
| FL-38 | linux | itimers/POSIX CPU timers fire only at syscall return | FIXED | exit-to-user work + tick accounting + wakeable waits; test_linux_exit_work_wave26 (host model; not booted) |
| FL-39 | web | BLOCKING: JS timers never got a fresh step budget | FIXED | per-pump 500k budget; review OK |
| FL-40 | web | timer relayout did network I/O under CompositorLock; image batches block navigation; RenderPage writes g_state unlocked | FIXED | image token + cancel gen, RenderPage under lock; brokered fetch drops CompositorLock with revalidation |
| FL-41 | gdi | BLOCKING: one GDI call could freeze compose (polygon O(rows*n^2)); cycle 2: brush/clip/ROP paths still unbounded | FIXED | every raster path metered, O(log n) clip search; attack 53.4M ops < 134M cap |
| FL-42 | wifi | PMF bypass via forged Protected bit; cycle 2: no driver sets protection_verified so genuine frames dropped | FIXED (GAP) | verifies_mgmt_protection driver flag (no HW driver sets it yet); transition-mode PSK fallback; M3 RSN IE/RSNXE binding |
| FL-43 | tls | revocation failed open on state alloc failure; second decide() re-derived verdict | FIXED | fail closed + cached verdict; review OK |
| FL-44 | tpm | deleting TPMBASE.DAT silenced tripwire; cycle 2: require flag stripped from PCR9 measurement | FIXED (GAP) | require measured in PCR 11; NV index impossible (no TPM2_NV in allow-list) |
| FL-45 | win32 | file IOCP bound by handle value, global table exhaustible; handles carry no access mask | FIXED | retained port, 32/proc cap, ring budget, granted-access mask (SYS_FILE_OPEN rsi bit31); positional READ_AT/WRITE_AT |
| FL-46 | hda | verb transport unlocked; PCM layer unwired | FIXED (GAP) | lock + route arbitration; audio_backend not ported onto HdaPcm |
| FL-47 | mm | page-cache release use-after-free (concurrent release vs unlocked writeback), found by automated scan | FIXED | ASan-confirmed; teardown_pins; ASan+TSan pass |
| FL-48 | fs | page-cache identity aliasable (FAT32 first cluster reuse, NTFS seq dropped, ext4 no i_generation) -> cross-file data leak | FIXED | identity = kind+volume+object+generation per FS; truncate keeps identity; DuetFS retire at last link; tests fail-before |
| FL-49 | contracts | cxxeh_context_contract pinned old vcruntime140.c text after builder moved to cxx_catch_object.h | FIXED | contract checks same MSVC rules in new location; mutant (unadjusted by_ref) fails |
| FL-50 | boot | all 11 x86 QEMU smoke rows fail strict verdict: [image] self-test FAILED (imageview PNG fixtures; png.cpp APNG rewrite suspect) | FIXED | root cause: JPEG gained progressive decode, imageview selftest still required rejection; shared ImageViewCodecSelfCheck + host test; 11/11 rows pass |
| FL-51 | gate | first x86 smoke run invalid: smoke script copied ovmf-vars.fd into nonexistent repo build dir when built out of tree | NOTED | use DUETOS_BUILD_DIR; consider making the script create/use the build dir it is given |
| FL-52 | boot | flake: [klog-persist] pending queue full (2/22 rows; 256-line queue drained 1/s vs ~190 lines/s selftest burst) | OPEN | lane G |
| FL-53 | boot | flake: nvme completion timed out 15000 ms under TCG matched qemu_timeout pattern (1/22 rows, boot itself passed 75/0) | NOTED | watch in CI |
| FL-54 | fs | FAT32 open files broke on rename/unlink (EIO), truncate race could hit replacement file | FIXED | forward/orphan tables, slot-keyed truncate; Win32 share-delete semantics in lane G |
| FL-55 | ci | fuzz-all: fuzz_fat32 link failed (Fat32TrackResetVolume added by FAT32 tracking; fuzz links read TUs only) | FIXED | host_shim/fat32_track_stub.cpp |
| FL-56 | review | pre-merge review: FAT32 orphan chains not reaped on exit/cloexec/dup2/fd<3/munmap/unmount (permanent cluster leak) | FIXED | single OFD release path reaps (exit/cloexec/dup2/fd<3/receipts), munmap + writable-unmount reap; host test RED/GREEN |
| FL-57 | security | pre-existing Fat32WriteInPlace TOCTOU: write through stale snapshot can land in another file after truncate+reuse | FIXED | Fat32WriteInPlace re-resolves slot identity under its own guard, writes live chain within live size |
| FL-58 | fuzz | fuzz_touchpad hangs on tiny inputs, libFuzzer timeout never fires | FIXED | not a code bug: llvm-symbolizer debuginfod lookup (DEBUGINFOD_URLS from Ubuntu login shell) stalled NEW_FUNC symbolization outside any input; unset in Makefile + fuzz-all.sh (PR #489, rebased into this branch) |
| FL-59 | ci | aarch64 CI job: every smoke config exit 126 (script committed from Windows as 100644) | FIXED | git update-index --chmod=+x on the 3 new .sh scripts (c673602e) |
| FL-60 | fs | pre-existing: FAT32 rename-with-overwrite onto a path that resolves to the source itself (//, /./, case variants) deleted the file | FIXED | same (slot_pos, slot_gen) -> no-op success; host test RED 5/GREEN. 8.3-alias lookup is not implemented (lookup matches long names only), so the literal alias case cannot occur today |
| FL-61 | fs | pre-merge review NIT: a write to a FAT32 file that another holder truncated below the write range since the caller's snapshot fails with EIO (Fat32WriteInPlace bound check); Linux would extend the file | GAP | documented at Fat32WriteInPlace (fat32_write.cpp); extending needs the extend path under the same guard hold against the live entry |
| FL-62 | aarch64 | pre-merge review IMPORTANT: execve checked only live == 1; a sibling in ExitThread dropped live before leaving its CPU, whose TTBR0 (EPD0 clear) still pointed at the old root execve then freed -> speculative walks of freed frames / TLB refill under the ASID after the TLBI | FIXED | ExitThread retires TTBR0 to the kernel root + ISB before publishing the decrement (IRQs masked to the switch-out); execve also waits until exited siblings are kDead; UserExecRaceSelfTest (24 rounds x 2 exiting siblings) checks no exit was published with the old root in TTBR0. QEMU TCG does not model speculative walks, so the boot test checks the ordering, not the hardware symptom |

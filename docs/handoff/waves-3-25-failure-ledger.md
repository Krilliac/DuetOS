# Waves 3-25 failure ledger

Persistent record of defects found in the Antigravity-drafted Waves 3-25 and in the
Claude review that preceded the PR into `main`. FL-01..FL-12 were tracked by the
Antigravity swarm outside the repo (wave 26 handoff brief); they are copied here so
the ledger lives with the code. FL-13 onward come from the independent Claude review
of `integration/waves-3-through-25` (2026-12-09).

Status values used by rows today: OPEN, OPEN-watch (open, watch in CI), FIXED (fix on branch,
not yet CI-verified), DEFERRED (needs hardware or a missing subsystem), RESOLVED (closed by
a named wave), MITIGATED (risk reduced, root cause or hardware confirmation outstanding),
PARTIAL (part fixed, residual stated in the notes), GAP as a bare status (known limitation,
documented in code; FL-64, FL-65). Defined but not used by any row today: VERIFIED (CI or
QEMU run proves it), NOTED (observed, no action taken yet), CLOSED (process slip, no code change).
Qualifiers: "(code)" on FIXED means fixed in code, with any GAP stated in the notes;
"(GAP)" on PARTIAL or "(GAP: ...)" on OPEN means the residual is a documented limitation;
"(Wnn)" on RESOLVED or MITIGATED names the wave that resolved or mitigated the defect;
"(low)" on OPEN is a priority hint. Verification pass 2026-12-19 against main f2cd14315: CI run
49613834982 (build.yml, push) passed every job, but no row has been re-graded to VERIFIED
yet, because one clean run is weak evidence for the flake rows.

| ID | Area | Defect | Status | Where fixed / notes |
|---|---|---|---|---|
| FL-01 | sched | `ReaperMain` 0xDEDEDEDE race | RESOLVED (W22) | a738aa11; Claude review confirms the drain is now under `g_sched_lock` |
| FL-02 | lapic | xAPIC split-ICR IRQ clobber | RESOLVED (W22) | a738aa11; NMI senders can still interleave (panic/stop paths only) |
| FL-03 | virtio | virtio-blk selftest 2 s timeout flake under TCG | MITIGATED (W23) | (unverified 2026-12-19: needs a run/hardware) |
| FL-04 | nvme | post-boot completion timeout under TCG | MITIGATED (W23) | needs bare-metal check; FL-53 is a recurrence of the same symptom; (unverified 2026-12-19: needs a run/hardware) |
| FL-05 | linux | cgroup write bypass in syscall_io.cpp | RESOLVED (W23) | 82833c91 |
| FL-06 | tests | 14 contract-test failures | RESOLVED (W24) | 0671c671 |
| FL-07 | env/hw | no bare-metal boots; WSL lacks cppcheck/imagemagick | DEFERRED | HW-gated; two halves: hardware (bare-metal boots) stays DEFERRED, tooling (cppcheck/imagemagick on the CI runner's Ubuntu-24.04 distro) to be re-checked; (unverified 2026-12-19: needs a run/hardware) |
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
| FL-24 | security | BLOCKING: CSME HFSTS1/2 and AMD PSP capability bits decoded at wrong positions | FIXED (code) | bit layouts in me_psp_guard.h; CSME HFSTS bits checked 2026-12-19 against coreboot src/soc/intel/skylake/include/soc/me.h (all field positions match); AMD PSP capability bits still need an external-source check (open follow-up) |
| FL-25 | wifi | unprotected deauth accepted with PMF required; forged SAE/M1 frames abort the exchange | FIXED (code) | see FL-42 for hardware caveat (protection_verified) |
| FL-26 | security | TPM baseline isolation unwired but marked closed; KCFI validator trusts caller-supplied prologue | FIXED (code) | KCFI prologue read from arena; baseline initcall wired; tests wave25/26 |
| FL-27 | sched | SchedSetTaskLinuxRtPolicy races a running task's MLFQ state; queued tasks not re-banded | FIXED | sched lane; needs QEMU SMP run |
| FL-28 | win32 | KernelValidateHwndForProcess failed open on unresolved HWNDs | FIXED | fail closed; userland FlatSB/child-window fallout handled in user32 lane |
| FL-29 | security | livepatch fail-closed check refused every patch (trampoline target not in any registered arena; hash compare on KCFI-less kernels) | FIXED | KcfiRegistry livepatch arena registered per apply (livepatch_elf.cpp); hash skip when no KCFI |
| FL-30 | bluetooth | BLOCKING: unauthenticated HID auto-pair allowed keystroke injection | FIXED | BtHidSetRequireAuthorizedInput gate + Just Works approval; checkpoint security review verified end to end |
| FL-31 | gate | fuzz_bt_hci link failed: hid_report_desc.cpp missing from tests/fuzz/Makefile | FIXED | added; harness ran 16.5M inputs clean |
| FL-32 | gate | x86_64-release build stopped at browser.cpp:2709 -Wnull-character | RESOLVED | not reproducible: kernel/apps/browser.cpp has 0 NUL bytes on main f2cd14315 (line 2709 is plain `while (i < pathEnd)`); build release job (cmake --preset x86_64-release, -Werror) passed in CI run 49613834982 |
| FL-33 | gate | win_gdi_raster failed under TSan only (tile readback narrowed clip bounds) | FIXED | fix lane C; 7/7 TSan runs pass |
| FL-34 | mm | BLOCKING: mprotect upgraded RO shared file mapping to writable (write to O_RDONLY file, kCapFsWrite bypass) | FIXED | kFileVmaMayWrite; cycle-2 review OK |
| FL-35 | mm | BLOCKING: FAT32 mmap read zeros past mmap-time size; cycle 2: existing entry size lowered by stale fd snapshot | FIXED | open never lowers size; 0-byte dirty writeback = error; tests wave26 |
| FL-36 | mm | page-cache coherence: truncate/Win32 writes stale; write-vs-writeback race loses write | FIXED | NoteFileWrite re-dirties matched slot; test wave26 |
| FL-37 | linux | concurrent kill double-delivered standard signal; rollback dropped other signal's info; SIGBUS killed instead of delivered | FIXED | cycle-2 review OK |
| FL-38 | linux | itimers/POSIX CPU timers fire only at syscall return | FIXED | exit-to-user work + tick accounting + wakeable waits; test_linux_exit_work_wave26 (host model; not booted) |
| FL-39 | web | BLOCKING: JS timers never got a fresh step budget | FIXED | per-pump 500k budget; review OK |
| FL-40 | web | timer relayout did network I/O under CompositorLock; image batches block navigation; RenderPage writes g_state unlocked | FIXED | image token + cancel gen, RenderPage under lock; brokered fetch drops CompositorLock with revalidation |
| FL-41 | gdi | BLOCKING: one GDI call could freeze compose (polygon O(rows*n^2)); cycle 2: brush/clip/ROP paths still unbounded | FIXED | every raster path metered, O(log n) clip search; attack 53.4M ops < 134M cap |
| FL-42 | wifi | PMF bypass via forged Protected bit; cycle 2: no driver sets protection_verified so genuine frames dropped | PARTIAL (GAP) | verifies_mgmt_protection driver flag (no HW driver sets it yet; only mock_isp.cpp sets it, so PMF-required networks are refused, fail closed, but unusable on real hardware; FL-25 depends on this); transition-mode PSK fallback; M3 RSN IE/RSNXE binding |
| FL-43 | tls | revocation failed open on state alloc failure; second decide() re-derived verdict | FIXED | fail closed + cached verdict; review OK |
| FL-44 | tpm | deleting TPMBASE.DAT silenced tripwire; cycle 2: require flag stripped from PCR9 measurement | PARTIAL (GAP) | require measured in PCR 11; NV index impossible (no TPM2_NV in allow-list); residual: tpm.baseline=seal re-provisions after TPMBASE.DAT deletion without owner auth, rollback narrowed by the counter, not closed (kernel/drivers/tpm/tpm_measure.h:112-125) (backlog: drivers-misc:tpm-baseline-reprovision, ledger-roadmap:tpm-baseline-reseal-gap) |
| FL-45 | win32 | file IOCP bound by handle value, global table exhaustible; handles carry no access mask | FIXED | retained port, 32/proc cap, ring budget, granted-access mask (SYS_FILE_OPEN rsi bit31); positional READ_AT/WRITE_AT |
| FL-46 | hda | verb transport unlocked; PCM layer unwired | PARTIAL (GAP) | lock + route arbitration FIXED; PCM wiring OPEN (GAP): audio_backend not ported onto HdaPcm (hda_pcm.h:29-38, audio_backend.h:552-556); no backlog id covers the port (related: gap-boot-install-update-power:suspend-no-usb-audio-gpu-fs-participants) |
| FL-47 | mm | page-cache release use-after-free (concurrent release vs unlocked writeback), found by automated scan | FIXED | ASan-confirmed; teardown_pins; ASan+TSan pass |
| FL-48 | fs | page-cache identity aliasable (FAT32 first cluster reuse, NTFS seq dropped, ext4 no i_generation) -> cross-file data leak | FIXED | identity = kind+volume+object+generation per FS; truncate keeps identity; DuetFS retire at last link; tests fail-before |
| FL-49 | contracts | cxxeh_context_contract pinned old vcruntime140.c text after builder moved to cxx_catch_object.h | FIXED | contract checks same MSVC rules in new location; mutant (unadjusted by_ref) fails |
| FL-50 | boot | all 11 x86 QEMU smoke rows fail strict verdict: [image] self-test FAILED (imageview PNG fixtures; png.cpp APNG rewrite suspect) | FIXED | root cause: JPEG gained progressive decode, imageview selftest still required rejection; shared ImageViewCodecSelfCheck + host test; 11/11 rows pass |
| FL-51 | gate | first x86 smoke run invalid: smoke script copied ovmf-vars.fd into nonexistent repo build dir when built out of tree | OPEN (low) | use DUETOS_BUILD_DIR; still present on main f2cd14315: tools/qemu/run.sh:105-106 copies ovmf-vars.fd with no mkdir -p and ctest-boot-smoke.sh does not export DUETOS_BUILD_DIR; fix by creating the build dir in run.sh |
| FL-52 | boot | flake: [klog-persist] pending queue full (2/22 rows; 256-line queue drained 1/s vs ~190 lines/s selftest burst) | FIXED | 5101a33f4: ring kCapacity 1024 (klog_pending_ring.h), doorbell-driven drain task (kDrainHighWater), drops reported per drain with a gap marker; smoke gates (ctest-boot-smoke.sh, profile-boot-smoke.sh, bochs-smoke.sh) still fail on any loss; smoke matrix in CI run 49613834982 was clean, but the flake rate was 2/22, so cite several runs before VERIFIED |
| FL-53 | boot | flake: nvme completion timed out 15000 ms under TCG matched qemu_timeout pattern (1/22 rows, boot itself passed 75/0) | OPEN-watch | watch in CI; same symptom as FL-04 (nvme.cpp:831) |
| FL-54 | fs | FAT32 open files broke on rename/unlink (EIO), truncate race could hit replacement file | FIXED | forward/orphan tables, slot-keyed truncate; Win32 share-delete semantics in lane G |
| FL-55 | ci | fuzz-all: fuzz_fat32 link failed (Fat32TrackResetVolume added by FAT32 tracking; fuzz links read TUs only) | FIXED | host_shim/fat32_track_stub.cpp |
| FL-56 | review | pre-merge review: FAT32 orphan chains not reaped on exit/cloexec/dup2/fd<3/munmap/unmount (permanent cluster leak) | FIXED | single OFD release path reaps (exit/cloexec/dup2/fd<3/receipts), munmap + writable-unmount reap; host test RED/GREEN |
| FL-57 | security | pre-existing Fat32WriteInPlace TOCTOU: write through stale snapshot can land in another file after truncate+reuse | FIXED | Fat32WriteInPlace re-resolves slot identity under its own guard, writes live chain within live size |
| FL-58 | fuzz | fuzz_touchpad hangs on tiny inputs, libFuzzer timeout never fires | FIXED | not a code bug: llvm-symbolizer debuginfod lookup (DEBUGINFOD_URLS from Ubuntu login shell) stalled NEW_FUNC symbolization outside any input; unset in Makefile + fuzz-all.sh (PR #489, rebased into this branch) |
| FL-59 | ci | aarch64 CI job: every smoke config exit 126 (script committed from Windows as 100644) | FIXED | git update-index --chmod=+x on the 3 new .sh scripts (c673602e) |
| FL-60 | fs | pre-existing: FAT32 rename-with-overwrite onto a path that resolves to the source itself (//, /./, case variants) deleted the file | FIXED | same (slot_pos, slot_gen) -> no-op success; host test RED 5/GREEN. 8.3-alias lookup is not implemented (lookup matches long names only), so the literal alias case cannot occur today |
| FL-61 | fs | pre-merge review NIT: a write to a FAT32 file that another holder truncated below the write range since the caller's snapshot fails with EIO (Fat32WriteInPlace bound check); Linux would extend the file | PARTIAL | Fat32WriteAtSlot resolves the live size and extends under one guard hold; file_route identity writes and linux mmap writeback use it; test_fat32_write_at_slot. The user-visible symptom (EIO on a write after a concurrent truncate) is still present in Linux write(2)/pwrite(2) (syscall_io.cpp), which composes size check + Fat32WriteInPlace + Fat32AppendAtSlot in separate holds: tracked as FL-65 (GAP) (backlog: fs-storage:fat32-write-past-truncated-snapshot-fails) |
| FL-62 | aarch64 | pre-merge review IMPORTANT: execve checked only live == 1; a sibling in ExitThread dropped live before leaving its CPU, whose TTBR0 (EPD0 clear) still pointed at the old root execve then freed -> speculative walks of freed frames / TLB refill under the ASID after the TLBI | FIXED | ExitThread retires TTBR0 to the kernel root + ISB before publishing the decrement (IRQs masked to the switch-out); execve also waits until exited siblings are kDead; UserExecRaceSelfTest (24 rounds x 2 exiting siblings) checks no exit was published with the old root in TTBR0. QEMU TCG does not model speculative walks, so the boot test checks the ordering, not the hardware symptom |
| FL-63 | fs | pre-existing: FAT32 WalkDirChain stopped after 64 directory clusters and reported success - lookup/open/stat of a name past cluster 64 failed (and was negative-cached), listings were silently truncated, a cyclic chain read as complete; directory listing I/O errors looked like complete short listings | FIXED | 2 MiB spec bound like WalkDirOnDisk, bound hit = error; Fat32ListDirByClusterChecked used by dir_snapshot, trash, sxs, open_by_handle_at; Fat32FindInDirByCluster in the mount fallback; test_fat32_dir_chain_bound + test-fat32-dir-integrity-contract.py |
| FL-64 | fs | Fat32LeakUnpublished: clusters leaked after an unknown-status failed FAT32 write are not reclaimed online (volume stays dirty until fsck); not caused by FL-61 | GAP | GAP marker at Fat32LeakUnpublished (fat32_write.cpp); needs a mount-time reachability scan, Roadmap row added |
| FL-65 | fs | Linux write(2)/pwrite(2) on a slot-identified FAT32 fd (syscall_io.cpp) still checks the size, overwrites in place and appends in separate volume-lock holds: a racing truncate gives EIO instead of POSIX extend (same class as FL-61) | GAP | convert to Fat32WriteAtSlot (Extend) once syscall_io.cpp is claimed; its offset > size / pending-create handling needs care |
| FL-66 | fs | FAT32 directory snapshots cap at 4096 entries and several display/shell callers pass fixed 32..64-entry caps to the legacy Fat32ListDirByCluster | PARTIAL | Win32 FindFirstFile/DirSnapshotOpen lists a FAT32 directory in 256-entry windows with no total cap (lane L26; each window re-proves the directory identity, or for the root the volume incarnation, in the same volume-lock hold as the walk: Fat32ListDirWindowAtSlot). Linux dirfds (getdents/getdents64 read the published array directly, never refill) open through DirSnapshotOpenFull: whole directory, still capped at 4096 entries, a larger one fails the open. Display/shell callers with fixed 32..64-entry caps unchanged. Roadmap: "FAT32 - directory listing caps" |

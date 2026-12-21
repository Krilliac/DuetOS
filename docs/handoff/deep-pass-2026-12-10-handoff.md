# Handoff: everything still to do after the 2026-12-10 deep pass

> **Status checked 2026-12-19 against main f2cd14315.** Of 56 entries checked: 26 done, 12 partial, 12 open, 2 obsolete, 4 not decidable from the repo (unknown). The original text below is kept as history; each entry carries its status inline. The live list of open work is [`backlog-2026-12-19.md`](backlog-2026-12-19.md) (193 kept items); section 2 of this handoff is superseded by it.

This is a todo list for a future session. Nathan (2026-12-10): "all/everything", saved for later rather than done now.

Read these first:
- `deep-pass-2026-12-10-ledger.md` (DP-xx items);
- `waves-3-25-failure-ledger.md` (the FL-xx rows still OPEN or GAP).

## 0. State at handoff

- **DONE (2026-12-19): PR [Krilliac/DuetOS#490](https://github.com/Krilliac/DuetOS/pull/490) merged as 56ea8bcd2.** Waves 2-4 landed in #491-#500 (main f2cd14315, 2026-12-15). The old first step (check CI, fix red, merge) no longer applies; start new work from fresh main.
- **DONE (2026-12-19): local worktrees from this pass** (`DuetOS-fix`, `-fix-r1`, `-deep`, `-base`, `-finish`, sibling directories of the main checkout) are already removed; `git worktree list` shows none of them.
- **The local orchestrator notes directory** (not in git):
  - PARTIAL (2026-12-19): verified open-work backlog as of 2026-12-19 is `docs/handoff/backlog-2026-12-19.md` (193 kept items; the security findings stay in the local notes); this handoff's section 2 is superseded by them.
  - `triage-{A..E}-{security,bugs-unwired}.md`: every confirmed and plausible finding, with file:line, root cause, proposed fix, proposed test and fix groups with disjoint file ownership. They are the input for section 2.
  - `LANES.md`: the wave plan.
  - `codex-out/`: raw Codex reports.
  - `scratch-tools/`, which holds:
    - `lane-rules.md`, the rules every fix lane followed;
    - `brief.md` and `launch.sh`, the Codex deep-pass prompt and launcher;
    - `rows.sh` and `fixF_rows.sh`, the smoke-row runners;
    - `host.sh`;
    - `syn.py`, the kernel syntax checker;
    - `seams.patch`, the aarch64 seam switch;
    - `STATE.md`, the full orchestrator log.

## 1. Design decisions already made (Nathan, 2026-12-10)

| Item | Decision | Size |
|---|---|---|
| DP-20 IOMMU (PARTIAL 2026-12-19) | Real per-device domains for every DMA driver. IommuCreateDeviceDomain/IommuMapDeviceRange already exist and are unused. Strict mode must stop identity-mapping 512 GiB | Multi-lane: IOMMU core first, then each DMA driver (nvme, ahci, virtio-*, xhci, e1000, hda, gpu). Status: the core, mm/dma API and the AHCI, NVMe, virtio, HDA, e1000/intel_wired and other NIC drivers use per-device domains (DmaDeviceAttach). Still on legacy identity (iommu.cpp:2508, IommuLegacyIdentityCandidate): xHCI, display/GPU and Wi-Fi. Open: AMD-Vi event IRQ and bridge aliasing (backlog: drivers-misc:amdvi-event-irq, drivers-misc:iommu-bridge-alias). The QEMU Strict smoke has run (Intel Strict + fault probe, 34732631a) |
| DP-21 KPTI (DONE 2026-12-19: 2ee3449f2, 2dad70948, 07a16e88a, 19903acad) | Implement KPTI on Meltdown-affected CPUs, with PCID where available | One lane in arch/x86_64 + mm; entry stubs (coordinate with the 34fbca44 RIP gate). PCID is used; residuals are the 'Known limits' in wiki/security/KPTI.md (e.g. no per-address-space PCID retention) |
| DP-22 Browser privileged origins (DONE 2026-12-19: 42ccb0f08, 02767b2a9) | Load the pins from a signed config file, verified with the existing firmware/package signing | One lane (web + loader). GAPs kept from the commits: rollback protection is only a compiled-in minimum, no production root or real SPKI pin ships |
| DP-23 Dormant services (DONE 2026-12-19: DORMANT state landed in bdd0943cf, 5c9a61658) | A separate DORMANT state; "ready" means serving | One lane (serviced, supervisor, boot report). The native services still park dormant: separate open item (backlog: userland-apps:native-services-dormant) |

## 2. Deep-pass findings still open (waves 2+)

> SUPERSEDED 2026-12-19: waves 2-4 are merged (#491-#500). The live open list is `docs/handoff/backlog-2026-12-19.md`. Per-item status is marked inline below.

About 400 confirmed or plausible findings remain. Work through them by fix group from the triage files, highest severity first, one lane per group, with no file owned by two lanes at once.

Overlaps to merge into one owner (OBSOLETE 2026-12-19: waves 2-4 merged; kept as history):
- audio: A-G6 and B-G2;
- sockets/process.cpp: D-G2, B-G3 and A-G9;
- browser and cookies: D-G3, E-G3 and D-H5;
- auth and login: A-G5, E auth and A-H1;
- firmware: A-G8 and C-G;
- ntdll_facades: E-G1 and B-G6;
- storage: C-A, C-G1, E-G3 and A-H6 (x2APIC shifts in ahci/nvme);
- virtio: C-B and C-G2.

### Wave 2: highest severity

**Security**
- DONE (58a80fd12): E-S10: RtlGenRandom/CryptGenRandom are predictable. Use SYS_RANDOM_BYTES 212.
- DONE (f4308b774): E-S5/S5b: Task Manager and live-update pass a PID as a TID.
- PARTIAL: A-S7/B-S4: microphone read is now gated by kCapInput (fb97c1b97, d091b0c50); a dedicated capability is still open (backlog: ledger-deep-pass:mic-shares-kcapinput).
- DONE (603203d7a): C-S1: Intel GPU dangling `g_intel_info`.
- DONE (3820d94d0): D-S2: SMB2 is not signed after login.
- DONE (ab0284645): A-S3: admin/admin and a passwordless guest. Autologin in release is tracked separately (backlog: core-diag-util:autologin-in-release).
- PARTIAL (mostly done, e7b99912a, ab0284645): A-S8/S9: the image guard is advisory, and `block_unsigned` only checks that a cert table exists. Residual: basename-keyed bypass (backlog: security-crypto:guard-rules-basename-bypass). GAP: no Authenticode verifier exists, so block_unsigned fails closed for every image.
- DONE (f4308b774): E-S3: live-update reload-all respawns /tmp binaries with trust.
- DONE (58a80fd12): E-S11/S12: BCrypt HMAC drops its key; Crypt32 verify always reports success. (Crypt32 verification now fails closed; there is still no trust store.)
- DONE (58a80fd12): E-S9: WinHTTP "secure" requests go out in plain text.
- DONE (e3ee0bde5, a4bd67215): D-S4/S8: cookie Secure and SameSite.
- DONE (e3ee0bde5): D-S14: privileged write deletes before create.
- DONE (e3ee0bde5): D-S11: JPEG signed overflow.
- DONE (603203d7a): C-S5/S4: modeset and balloon frames are freed while the device may still hold them.
- DONE (603203d7a): C-S7: HID report count is not capped.
- DONE (fb97c1b97): B-S9: setuid/setgroups/capset are no-ops.
- DONE (fb97c1b97): B-S15: inotify crosses sandbox roots.
- DONE (fb97c1b97): B-S19: Linux stdout reaches COM1 without the serial capability.
- PARTIAL: B-S1/S2 follow-ups in D2D (S24): see DP-14. The B-S24 per-PID quota is done (79d8c61ef); the shared Program I/O heap part of DP-14 has no fix and no backlog id yet.

**Bugs**
- DONE (3c8c40061): A-U7: HPET self-test leaves TSC calibration spinning (boot hang). (Calibration and the fallback are not exercised in QEMU.)
- DONE (3c8c40061): A-B9: page-cache release drops dirty pages on a writeback error.
- DONE (3c8c40061): A-B21: MADV_WIPEONFORK on a COW page.
- DONE (8e7b7d9c7): B-B1: DuetFS 64-bit offsets narrowed to u32. (Residual: backlog fs-storage:duetfs-sparse-write-fills-volume.)
- DONE (8e7b7d9c7): B-B5: DuetFS inode allocation race.
- DONE (8e7b7d9c7): B-B3: renameat2 EXCHANGE is destructive. (GAP: RENAME_EXCHANGE now returns EINVAL on DuetFS and FAT32: safe but unsupported.)
- PARTIAL (a4b47065e, ff9ab30c5, 5c7fba7e0): B-B13/B14: the boot slot is never loaded and tries are never decremented. Main fixes are done; residuals (backlog: gap-boot-install-update-power:boot-slot-state-unlocked-race, gap-boot-install-update-power:slot-state-replace-not-atomic-no-boot-recovery, gap-boot-install-update-power:anti-rollback-floor-unauthenticated).
- DONE (a4b47065e, 8c7eb21dd): B-B18: exit_group stops only the caller.
- DONE (a4b47065e, 8c7eb21dd): B-B15: the registry hive is deleted before it is written.
- DONE (358cd1c58): C-B7: GPT installer calls VirtToPhys on a stack buffer. (Residual GAP: 4Kn GPT.)
- DONE (358cd1c58): C-U5: MSI-X vector 0x80 panic. (Residual: vectors still leak in the virtio_queue failure paths, hda TeardownMsi and other virtio detach paths.)
- DONE (a40278e92, cfdd764d1): D-BS1-BS4: TCP close/MSS/127.x listener/pre-accept FIN.
- DONE (a2672c5c4): E-B6/B9: Trash copy over 64 KiB, and the Files trash path. (GAP: restore always goes to the volume root; backlog: apps-shell-ux:files-no-copy-move-dir-ops.)
- DONE (a2672c5c4): E-B1/B5: shell script buffer overflow and `!!` recursion.
- DONE (e5a8d5704, 0679b50ff): E-B14/B15/B28/B26: D3D/DirectSound overruns and D3D12 offsets.

### Wave 3+

PARTIAL (2026-12-19): the w3*/W4 commits are on main; the live list is `docs/handoff/backlog-2026-12-19.md` (193 kept items), replacing the old 'about 400 findings' count. Everything else is medium or low. Use the fix-group tables in each triage file (A H1-H14, B A-L, C G1-G7, D H1-H10, E G1-G6).

**Unwired features to build** (code that exists but is never connected to production), status 2026-12-19:
- OPEN: SDHCI, RAID (backlog: ledger-deep-pass:raid-sdhci-unwired).
- OPEN: TPM disk encryption (kernel/drivers/tpm/tpm_crb_fde.* is called only from the self-test at kernel/core/boot_bringup.cpp:1694) and the GUI send broker (gui_send_service.h is included only by its own .cpp and exploit_regression.cpp). No backlog id covers either yet.
- OPEN: WireGuard/QUIC/mDNS/DoH/RDP outside self-tests (backlog: net-core:wireguard-no-transport, net-core:quic-doh-mdns-unwired, net-core:rdp-server-no-listener, gap-untrusted-parsers-unfuzzed:quic-mdns-unwired).
- OPEN: cgroup limits (backlog: mm-proc-sched:cgroup-cpu-unwired, mm-proc-sched:cgroup-memory-io-unwired, linux-subsystem-syscalls:cgroup-limits-unenforced).
- DONE (594c8f18e): FixJournalDrainTrapPending now has production callers (fix_journal_persist.cpp 1 Hz tick).
- Others are listed in the unwired sections of the triage files.

### Follow-ups from the wave-1 fixes

DP-10 to DP-19 and DP-24 in the ledger. The ones that matter most:
- DONE (5cce1076): DP-19b: virtio-blk should re-init after a quiesce instead of staying down until reboot.
- DONE (5cce1076): DP-19c: virtio-blk polling mode should not busy-wait for 60 s.
- DONE (5cce1076): DP-10: the NVMe suspend-rollback detach race.
- DONE (b1a8951e): DP-13: the JS arena never frees per-call temporaries. Residual GAP: loops, builtin callbacks (backlog: web-engine:js-arena-scope-gaps).
- DONE (03da6bb5a): DP-17: virtio-blk wrong sector units when blk_size is 4096.
- OPEN: DP-11, DP-12 (minidump.cpp g_buf returned without a claim), DP-14 (Program I/O heap part; the D2D quota part is done, 79d8c61ef), DP-16, DP-18: no backlog ids yet. DP-15 (backlog: ledger-deep-pass:memfd-seals). DP-25 (backlog: ledger-deep-pass:runaway-trap-recursion-flake). DP-19 (a, d, e) also stays open.

## 3. Queues deferred before the deep pass

From the waves 3-25 integration (STATE.md "Queue" lines):

| Queue | Work |
|---|---|
| q (ABI follow-up 3; unverified 2026-12-19: no item traced to a fix, treat as open; loosely related backlog: ledger-deep-pass:waitabletimer-apc) | 8.3 names, mount enum, ws2 sockopts; section-from-file + gdi32_32 CreateDIBSection hSection + kernel32_32 shared mappings; APC push delivery (ki_user_dispatchers.S); drsh absolute pointer; 64-bit kernel32 IOCP ops 11-14; virtio-blk polling-mode resize |
| l (Win32 runtime; PARTIAL 2026-12-19: msvcp140 __ExceptionPtr* exports landed in 7274b6ec7; x86 __CxxFrameHandler3 is still a stub (vcruntime140_32.c:176-183); the rest is open and needs its own backlog ids) | x86 __CxxFrameHandler3 (fs:[0], _CallSettingFrame, ntdll_32 unwind), msvcp140 __ExceptionPtr*, _set_se_translator, __uncaught_exceptions, real UTF-16 wide formatter in ucrtbase, ntdll_32 RtlAllocateHeap dispatching growable heaps, HeapCreate max > 1 MiB, set_unexpected export |
| m (user32; unverified 2026-12-19: not traced individually, needs backlog ids) | 32-bit dialog Tab/Enter + DS_SETFONT base units, SPI_GETWORKAREA work-area metric, SPI wallpaper, WM_SETTINGCHANGE broadcast, font-honouring TextOut + dialog font in the window DC, per-thread focus handles |
| o (GDI; unverified 2026-12-19: not traced individually, needs backlog ids) | 64-bit gdi32 (growable paths, CreateEllipticRgn/CreatePolygonRgn, module lock), CreateDIBSection hSection, StretchBlt dest-reading ROP, BS_DIBPATTERN, wide dashed pens, dashed ellipse, ext ops and text on memory DCs, lfOrientation, per-DC extents |
| i (IOMMU pass 3; PARTIAL 2026-12-19: DMAR device scopes, VT-d IOAPIC remap via the DRHD hook, CAP.ND-bounded DIDs and atomic AMD DTE writes landed with DP-20 (34732631a) with host tests; the intremap=on smokes and the g_live_amd_ir_tables/g_vtd_ir_active locking were not verified) | VT-d IOAPIC remappable RTEs + DRHD device scope in dmar_rust, domain-ID wrap, lock g_live_amd_ir_tables/g_vtd_ir_active, atomic DTE restore, IOAPIC remap host test, QEMU iommu smoke (intel and amd-iommu intremap=on). Do it together with DP-20 |
| p (TLS; OPEN 2026-12-19: leaf-only revocation GAP still at kernel/apps/browser.cpp:1877; no item shown done; needs backlog ids) | Intermediate revocation, revocation on PSK resumption, an async/shorter fetch budget (18 s block today), https responders without recursion, trust-purpose filtering |
| n2 (web pass 3; OPEN 2026-12-19: backlog: web-engine:js-no-promise-async-fetch, web-engine:no-cssom-style-bounds; other items unverified, need ids) | html/head/body synthesis, calc()/var()/vw/vh/@media, box-sizing for flex/grid/table, vertical-align, text-indent, Promise + fetch(), APNG partial-alpha OVER |
| j (Linux follow-up 2; PARTIAL 2026-12-19: pipe wake and O_NONBLOCK done 6bf2f3dfa, clock ids and per-thread CPU clocks done 5d1767dac; vfork is still a COW fork and flock is a no-op; backlog: linux-subsystem-syscalls:vfork-and-membarrier, linux-subsystem-syscalls:flock-noop, linux-subsystem-syscalls:cpu-clock-nanosleep, ledger-deep-pass:vfork-as-fork, ledger-deep-pass:flock-noop) | Real vfork, flock/fcntl locks, RLIMIT_NOFILE audit, pipe nonblock + PIPE_BUF, FAN_NOFD, pidfd_getfd for regular files, splice, CLONE_VM altstack, TIOCGPGRP/TIOCSPGRP, orphaned pgrp SIGHUP/SIGCONT, timerfd clock-set, CPU clock_getres, timer expiry outside syscall return, CLD_KILLED SIGCHLD |
| HDA / audio (OPEN 2026-12-19: hda_pcm.h:36-38 GAP, the backend still drives its own BDL/ring; needs a new backlog id) | Port audio_backend onto HdaPcm (GAP), INTx via _PRT, output SD arbitration, HDMI codecs, QEMU check of the capture path |
| b + g2 (Bluetooth; OPEN 2026-12-19: backlog: net-wireless-bt:sco-no-isoch, drivers-net-usb:btusb-fw-not-downloaded; classic HID/SSP and NOCP items need ids) | SCO -> HdaPcmSink + xHCI isoch API; classic HID connect orchestration + classic SSP approval; NOCP packet layout vs spec |
| c (VMM; OPEN 2026-12-19, backlog: tools:vmm-route-b-vpci-unprobed) | tools/vmm (duetos-vmm, MSVC/WHP) follow-ups; see section 4 |
| f (DCOM; unverified 2026-12-19: no item traced to a fix, treat as open, needs a backlog id) | Authenticated RPC (NTLMSSP integrity/privacy), ping sets, IRemoteSCMActivator, ITypeInfo proxy + SAFEARRAY/by-ref, 64-bit ole32/rpcrt4, PE32 in-proc fixture DLL |
| h (aarch64; OPEN 2026-12-19: the seam switch is not applied (518 kernel files still include arch/x86_64/serial.h); COW fork and exec from the VFS are not done (kernel/arch/aarch64/README.md:195, :232); backlog: arch-aarch64:dead-syscall-entry-usermode, arch-aarch64:stale-gap-comments) | Apply the seam switch (`seams.patch` / `kernel/arch/aarch64/tools/switch-arch-seams.py`, about 485 files) as a separate commit when no other lane is running, then update the 6 structural tests it breaks; COW fork and exec from VFS on aarch64 |

## 4. Hardware testing through a VMM (Nathan: build both)

**Today** (checked 2026-12-19):
- The in-kernel VMM (`kernel/virt/`) only builds VMCS/VMCB/EPT structures and interprets guests; it never executes VMX or SVM.
- `tools/vmm` (WHP) emulates serial/PIT/IOAPIC/PS2/ACPI and has no PCI.
- OBSOLETE (2026-12-19): the per-device domain API is now used through mm/dma by AHCI, NVMe, virtio, HDA and the NICs; xHCI, GPU and Wi-Fi are still on legacy identity.

**Route A: QEMU + VFIO on a Linux host.** Do this first; it is the fastest. (**Landed** tooling 2026-12-21 in L30-vmm-passthrough; real-hardware target runs remain.)
- **Landed:** `--vfio <BDF>` (repeatable) and `DUETOS_VFIO` in `tools/qemu/run.sh` + fail-closed preflight in `tools/qemu/vfio-args.sh`, emitting `-device vfio-pci,host=<BDF>,id=vfioN` (pins `accel=kvm`, enables `intel-iommu` `caching-mode=on`, warns on insufficient `ulimit -l`).
- **Landed:** host-only `hw-passthrough` profile in `tools/test/profile-boot-smoke.sh` over kernel `bringup` (drops QEMU-model scenario lines, refuses emulated-ID collisions, asserts exact guest PCI enumeration lines + `DUETOS_HW_EXPECT`, writes `smoke-hw-passthrough.devices`).
- **Landed:** host guide in `wiki/tooling/Hardware-Passthrough.md` (native Linux, IOMMU on, isolated group bound to `vfio-pci`, primary GPU and mass-storage guards).
- Targets (remaining real-hardware runs): the native winsock smokes (bare-metal only today, DP-16), the NVMe/AHCI panic writers and timeout recovery on real controllers, and real e1000/iwlwifi/xHCI.

**Route B: device assignment in duetos-vmm (Windows).** (**Step 1 tooling landed 2026-12-21 in L30-vmm-passthrough; Route B blocked on Windows 11 Pro client host, GAP kept.**)
- **Probed (2026-12-21, Windows 11 Pro build 26200 client SKU, read-only `tools/vmm/probe-vpci.ps1`):** SDK `10.0.26100.0` declares all 7 WHP vPCI entry points (`WHvCreateVpciDevice`, `WHvDeleteVpciDevice`, `WHvAllocateVpciResource`, `WHvMapVpciDeviceMmioRanges`, `WHvGetVpciDeviceInterruptTarget`, `WHvMapVpciDeviceInterrupt`, `WHvSetVpciDevicePowerState`) and `WinHvPlatform.dll` exports 7/7 (`ProbeVpciSupport()` + `[vmm] vpci:` startup log in `tools/vmm/src/{whp.h,whp.cpp,vmm.cpp}`).
- **DDA status:** Hyper-V DDA cmdlets (`Dismount-VMHostAssignableDevice` / `Mount-VMHostAssignableDevice`) are absent on this client host (DDA is officially Windows Server-only); `probe-vpci.ps1 -DismountLocationPath` remains available (with safe `finally` remount + re-enable) for an elevated test on a Server or Hyper-V-module host with a spare device.
- **GAP & Step 2 gate:** single `// GAP:` recorded in `tools/vmm/src/vmm.cpp` (`Vmm::HandleIoPort`), results table recorded in `wiki/tooling/Windows-VMM.md` and `wiki/tooling/Hardware-Passthrough.md#route-b`, and step 2 tracked in `wiki/reference/Roadmap.md` (gated on `api=complete` + `dda=dismount-ok` followed by an opening `WHvAllocateVpciResource` + `WHvCreateVpciDevice` trial returning `S_OK` before any ECAM/BAR/MSI bus model is built).

**Route C: the in-kernel VMM as a real hypervisor.** This is long term: VMXON/VMLAUNCH or VMRUN execution, EPT/NPT for real, PCI emulation, then passthrough through DP-20 per-device domains and interrupt remapping. Treat it as a design project. Ask Nathan before starting. (OPEN 2026-12-19: owner-decision item, not actionable.)

## 5. How to run lanes (lessons from this pass)

(unverified 2026-12-19: process guidance, not decidable from the repo. Check codex-preflight before using Codex.)

- **Routing** (global CLAUDE.md):
  - implementer: Sonnet, or Opus for security and concurrency;
  - build-runner: Haiku/Sonnet;
  - reviewer: Opus, fresh, read-only, at most 2 cycles;
  - security: Mythos as a Workflow agent if the account has it (check `message.model`), otherwise Opus plus the Sonder security models.
- **Codex:**
  - `bash ~/.claude/scripts/codex-run.sh -m <model> -e ultra -s read-only -C <repo> -o <out> -r 6 -- <prompt>`, after `codex-preflight.sh --force`.
  - gpt-6.2-sol and gpt-6.2-astra hit the cyber filter on kernel code; use gpt-daybreak-blue-latest for those.
  - Every Codex finding is a draft until it is checked against the code.
- **Parallel lanes:** lanes share one worktree with disjoint files and never commit; the orchestrator commits per lane by path. `tests/host/CMakeLists.txt` is shared (append only).
- **Gates:**
  - x86_64-debug build;
  - smoke rows (bringup/ring3/pe-*/linux/browser/cancellation-smp, 4 and 2 cpu);
  - host ASan + TSan ctest from a fresh tree configured from the right worktree (an old tree pointing at another worktree silently tests the wrong code);
  - `tools/test/run-contract-tests.py`;
  - the structural tools/test/*.py named in .github/workflows/build.yml;
  - fuzz (`unset DEBUGINFOD_URLS`; fuzz-all.sh);
  - aarch64 build + qemu-aarch64-smoke.sh;
  - clang-format-18.
- **Gotchas:**
  - WSL output containing Wsl/Service/0x8007274c did not run.
  - WSL ninja misses edits made on the Windows side: delete the .o before a RED/GREEN rebuild.
  - New .sh files need `git update-index --chmod=+x`.
  - Never export GIT_DIR/GIT_WORK_TREE in shells that run tests.
  - One QEMU smoke per box when judging flakes: host load makes virtio writes take seconds.
  - `gh` auth: `export GH_TOKEN=$(printf 'protocol=https\nhost=github.com\n\n' | git credential fill | sed -n 's/^password=//p')`.
  - Use Windows git for worktrees; WSL git cannot read them.
- **Budget:** start no new lanes near the weekly usage ceiling (70%).

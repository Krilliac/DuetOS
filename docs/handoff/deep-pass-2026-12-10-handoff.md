# Handoff: everything still to do after the 2026-12-10 deep pass

This is a todo list for a future session. Nathan (2026-12-10): "all/everything", saved for later rather than done now.

Read these first:
- `deep-pass-2026-12-10-ledger.md` (DP-xx items);
- `waves-3-25-failure-ledger.md` (the FL-xx rows still OPEN or GAP).

## 0. State at handoff

- **PR [Krilliac/DuetOS#490](https://github.com/Krilliac/DuetOS/pull/490)** has the first deep-pass fixes (branch `claude/duetos-deep-pass-fixes`, 11 commits on main c29fe4ab).
  - CI was pending at handoff.
  - Nathan has given permission to merge into main once CI is green and review is clean, through the PR only, never a direct push.
  - First step: check CI, fix anything red, merge, then start the next branch from fresh main.
- **Local worktrees from this pass** (safe to remove once #490 merges):
  - `D:/DuetOS-fix` (the PR branch)
  - `D:/DuetOS-fix-r1` (the same commits)
  - `D:/DuetOS-deep` (detached at c29fe4ab)
  - `D:/DuetOS-base` (detached at c29fe4ab, if it is still there)
  - `D:/DuetOS-finish`
- **`D:/DuetOS-deep-pass-notes/`** (local, not in git):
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
| DP-20 IOMMU | Real per-device domains for every DMA driver. IommuCreateDeviceDomain/IommuMapDeviceRange already exist and are unused. Strict mode must stop identity-mapping 512 GiB | Multi-lane: IOMMU core first, then each DMA driver (nvme, ahci, virtio-*, xhci, e1000, hda, gpu) |
| DP-21 KPTI | Implement KPTI on Meltdown-affected CPUs, with PCID where available | One lane in arch/x86_64 + mm; entry stubs (coordinate with the 34fbca44 RIP gate) |
| DP-22 Browser privileged origins | Load the pins from a signed config file, verified with the existing firmware/package signing | One lane (web + loader) |
| DP-23 Dormant services | A separate DORMANT state; "ready" means serving | One lane (serviced, supervisor, boot report) |

## 2. Deep-pass findings still open (waves 2+)

About 400 confirmed or plausible findings remain. Work through them by fix group from the triage files, highest severity first, one lane per group, with no file owned by two lanes at once.

Overlaps to merge into one owner:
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
- E-S10: RtlGenRandom/CryptGenRandom are predictable. Use SYS_RANDOM_BYTES 212.
- E-S5/S5b: Task Manager and live-update pass a PID as a TID.
- A-S7/B-S4: microphone read has no capability check.
- C-S1: Intel GPU dangling `g_intel_info`.
- D-S2: SMB2 is not signed after login.
- A-S3: admin/admin and a passwordless guest.
- A-S8/S9: the image guard is advisory, and `block_unsigned` only checks that a cert table exists.
- E-S3: live-update reload-all respawns /tmp binaries with trust.
- E-S11/S12: BCrypt HMAC drops its key; Crypt32 verify always reports success.
- E-S9: WinHTTP "secure" requests go out in plain text.
- D-S4/S8: cookie Secure and SameSite.
- D-S14: privileged write deletes before create.
- D-S11: JPEG signed overflow.
- C-S5/S4: modeset and balloon frames are freed while the device may still hold them.
- C-S7: HID report count is not capped.
- B-S9: setuid/setgroups/capset are no-ops.
- B-S15: inotify crosses sandbox roots.
- B-S19: Linux stdout reaches COM1 without the serial capability.
- B-S1/S2 follow-ups in D2D (S24): see DP-14.

**Bugs**
- A-U7: HPET self-test leaves TSC calibration spinning (boot hang).
- A-B9: page-cache release drops dirty pages on a writeback error.
- A-B21: MADV_WIPEONFORK on a COW page.
- B-B1: DuetFS 64-bit offsets narrowed to u32.
- B-B5: DuetFS inode allocation race.
- B-B3: renameat2 EXCHANGE is destructive.
- B-B13/B14: the boot slot is never loaded and tries are never decremented.
- B-B18: exit_group stops only the caller.
- B-B15: the registry hive is deleted before it is written.
- C-B7: GPT installer calls VirtToPhys on a stack buffer.
- C-U5: MSI-X vector 0x80 panic.
- D-BS1-BS4: TCP close/MSS/127.x listener/pre-accept FIN.
- E-B6/B9: Trash copy over 64 KiB, and the Files trash path.
- E-B1/B5: shell script buffer overflow and `!!` recursion.
- E-B14/B15/B28/B26: D3D/DirectSound overruns and D3D12 offsets.

### Wave 3+

Everything else is medium or low. Use the fix-group tables in each triage file (A H1-H14, B A-L, C G1-G7, D H1-H10, E G1-G6).

**Unwired features to build** (code that exists but is never connected to production): SDHCI, RAID, TPM disk encryption, the GUI send broker, and WireGuard/QUIC/mDNS/DoH/RDP outside self-tests. Others are listed in the unwired sections of the triage files: FixJournalDrainTrapPending, cgroup limits, and so on.

### Follow-ups from the wave-1 fixes

DP-10 to DP-19 and DP-24 in the ledger. The ones that matter most:
- DP-19b: virtio-blk should re-init after a quiesce instead of staying down until reboot.
- DP-19c: virtio-blk polling mode should not busy-wait for 60 s.
- DP-10: the NVMe suspend-rollback detach race.
- DP-13: the JS arena never frees per-call temporaries.

## 3. Queues deferred before the deep pass

From the waves 3-25 integration (STATE.md "Queue" lines):

| Queue | Work |
|---|---|
| q (ABI follow-up 3) | 8.3 names, mount enum, ws2 sockopts; section-from-file + gdi32_32 CreateDIBSection hSection + kernel32_32 shared mappings; APC push delivery (ki_user_dispatchers.S); drsh absolute pointer; 64-bit kernel32 IOCP ops 11-14; virtio-blk polling-mode resize |
| l (Win32 runtime) | x86 __CxxFrameHandler3 (fs:[0], _CallSettingFrame, ntdll_32 unwind), msvcp140 __ExceptionPtr*, _set_se_translator, __uncaught_exceptions, real UTF-16 wide formatter in ucrtbase, ntdll_32 RtlAllocateHeap dispatching growable heaps, HeapCreate max > 1 MiB, set_unexpected export |
| m (user32) | 32-bit dialog Tab/Enter + DS_SETFONT base units, SPI_GETWORKAREA work-area metric, SPI wallpaper, WM_SETTINGCHANGE broadcast, font-honouring TextOut + dialog font in the window DC, per-thread focus handles |
| o (GDI) | 64-bit gdi32 (growable paths, CreateEllipticRgn/CreatePolygonRgn, module lock), CreateDIBSection hSection, StretchBlt dest-reading ROP, BS_DIBPATTERN, wide dashed pens, dashed ellipse, ext ops and text on memory DCs, lfOrientation, per-DC extents |
| i (IOMMU pass 3) | VT-d IOAPIC remappable RTEs + DRHD device scope in dmar_rust, domain-ID wrap, lock g_live_amd_ir_tables/g_vtd_ir_active, atomic DTE restore, IOAPIC remap host test, QEMU iommu smoke (intel and amd-iommu intremap=on). Do it together with DP-20 |
| p (TLS) | Intermediate revocation, revocation on PSK resumption, an async/shorter fetch budget (18 s block today), https responders without recursion, trust-purpose filtering |
| n2 (web pass 3) | html/head/body synthesis, calc()/var()/vw/vh/@media, box-sizing for flex/grid/table, vertical-align, text-indent, Promise + fetch(), APNG partial-alpha OVER |
| j (Linux follow-up 2) | Real vfork, flock/fcntl locks, RLIMIT_NOFILE audit, pipe nonblock + PIPE_BUF, FAN_NOFD, pidfd_getfd for regular files, splice, CLONE_VM altstack, TIOCGPGRP/TIOCSPGRP, orphaned pgrp SIGHUP/SIGCONT, timerfd clock-set, CPU clock_getres, timer expiry outside syscall return, CLD_KILLED SIGCHLD |
| HDA / audio | Port audio_backend onto HdaPcm (GAP), INTx via _PRT, output SD arbitration, HDMI codecs, QEMU check of the capture path |
| b + g2 (Bluetooth) | SCO -> HdaPcmSink + xHCI isoch API; classic HID connect orchestration + classic SSP approval; NOCP packet layout vs spec |
| c (VMM) | tools/vmm (duetos-vmm, MSVC/WHP) follow-ups; see section 4 |
| f (DCOM) | Authenticated RPC (NTLMSSP integrity/privacy), ping sets, IRemoteSCMActivator, ITypeInfo proxy + SAFEARRAY/by-ref, 64-bit ole32/rpcrt4, PE32 in-proc fixture DLL |
| h (aarch64) | Apply the seam switch (`seams.patch` / `kernel/arch/aarch64/tools/switch-arch-seams.py`, about 485 files) as a separate commit when no other lane is running, then update the 6 structural tests it breaks; COW fork and exec from VFS on aarch64 |

## 4. Hardware testing through a VMM (Nathan: build both)

**Today:**
- The in-kernel VMM (`kernel/virt/`) only builds VMCS/VMCB/EPT structures and interprets guests; it never executes VMX or SVM.
- `tools/vmm` (WHP) emulates serial/PIT/IOAPIC/PS2/ACPI and has no PCI.
- The IOMMU per-device domain API exists but has no caller outside the tests.

**Route A: QEMU + VFIO on a Linux host.** Do this first; it is the fastest.
- Add `--vfio <BDF>` (repeatable) to `tools/qemu/run.sh`, emitting `-device vfio-pci,host=<BDF>`.
- Add a `hw-passthrough` smoke profile that drops the expectations that only hold under QEMU and records real-device markers.
- Add docs for the host: a native Linux boot (WSL2 cannot do VFIO), IOMMU on in firmware, a device in its own IOMMU group bound to vfio-pci, and a spare NVMe/NIC/xHCI. Don't use the primary GPU.
- Targets: the native winsock smokes (bare-metal only today, DP-16), the NVMe/AHCI panic writers and timeout recovery on real controllers, and real e1000/iwlwifi/xHCI.

**Route B: device assignment in duetos-vmm (Windows).**
- First check that WinHvPlatform's virtual-PCI API (`WHvCreateVpciDevice`, `WHvMapVpciDeviceMmioRanges`, `WHvGetVpciDeviceInterruptTarget`, `WHvAllocateVpciResource`) is in the installed SDK.
- Also check whether Hyper-V Discrete Device Assignment (`Dismount-VMHostAssignableDevice`) works on Windows 11 Pro; it is officially Server-only.
- If both hold: add a PCI bus model (ECAM config space, BARs, MSI/MSI-X) to tools/vmm, then vPCI passthrough of one device. Otherwise record it as a GAP with the evidence.

**Route C: the in-kernel VMM as a real hypervisor.** This is long term: VMXON/VMLAUNCH or VMRUN execution, EPT/NPT for real, PCI emulation, then passthrough through DP-20 per-device domains and interrupt remapping. Treat it as a design project. Ask Nathan before starting.

## 5. How to run lanes (lessons from this pass)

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

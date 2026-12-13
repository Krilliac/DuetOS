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

## Design decisions (Nathan, 2026-12-10), not yet implemented

| ID | Decision |
|---|---|
| DP-20 | IOMMU "Strict" still identity-maps 512 GiB for every device. Fix: real per-device domains for every DMA driver |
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

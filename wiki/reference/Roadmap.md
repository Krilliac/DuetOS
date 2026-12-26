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

## Verified backlog (2026-12-19)

[`docs/handoff/backlog-2026-12-19.md`](../../docs/handoff/backlog-2026-12-19.md)
is a dated snapshot of `main` at `f2cd14315`, not the current open list. Its
Status fields are not updated: check each id against the tree and the deep-pass
ledger before picking it up. It was made by a 63-agent sweep of the tree plus an
adversarial verification pass of every item;
entries below carry `(backlog: <id>)` pointers where one maps, and
`(unverified 2026-12-19: needs a run/hardware)` where only a run or hardware can
decide the state, and `(not decidable from the repo, 2026-12-19)` for counts,
policy and owner questions.

---

## Kernel / runtime

### Allocator fast paths & timer abstraction (post-B2 residuals)

Per-CPU runqueue locks (`g_runq_locks`), 2-deep LIFO context-switch lock handoff,
per-CPU lockdep/event-trace/soft-lockup arrays, and MLFQ aging have landed (see
[Scheduler](../kernel/Scheduler.md) and [Synchronization](../kernel/Synchronization.md)).
Remaining scalability/portability follow-ons:

- **Allocator fast paths:** per-CPU slab magazines (`KMalloc` up to 512 B) and a
  per-CPU frame pool are live (see [Memory Management](../kernel/Memory-Management.md)).
  Remaining: take the frame pool path out from under `g_frame_lock`, buddy
  coalescing in the frame allocator, and per-CPU scaling for `KMalloc` above
  512 B (still `g_kheap_lock`).
- **Timer frequency abstraction:** move LAPIC-divider + tick-frequency programming
  out of `arch::TimerInit` into `time::TimerConfigure(hz)` once an ARM64 /
  generic-timer backend justifies the abstraction.

### Win32 system information — memory figures from `NtQuerySystemInformation`

`userland/libs/ntdll/ntdll_info.c`: `SystemBasicInformation` reports 0 physical
pages and `SystemPerformanceInformation` returns fixed figures. The kernel32 and
psapi memory calls already repeat the kernel's numbers; use the same source.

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

### AdaptiveMutex — strict multi-vCPU boot gate (residual)

`AdaptiveMutex` delegates to `sched::Mutex` (see
[Synchronization](../kernel/Synchronization.md)).

- **Residual:** run the strict multi-vCPU boot gate for the `AdaptiveMutex`
  surface, then delete. (unverified 2026-12-19: needs a run/hardware)

### Cooperative cancellation of blocked user waits — remaining surfaces

Core cancellable WaitQueue/mutex/condvar detach (KEvent, KSemaphore, KMailbox,
KWaitable wait-any, GUI message wait, keyboard read) and the process-wide kill tombstone
linearized with spawn are live — see [Process Model](../kernel/Process-Model.md).

- **Residual:**
  - Additional user-visible blocking APIs and in-flight asynchronous syscalls
    (including full `TerminateThread` asynchronous unwind of subsystem-owned
    reservations) still need explicit cancellable-wait migration; ordinary
    kernel-only waits remain intentionally non-cancellable.
  - Runtime SMP kill-versus-wake and kill-versus-spawn stress beyond structural
    contracts and object-compilation gates.

### Serial log — names written raw in direct lines (residual)

`KLOG_*_S` values, task names and image names in the Security Guard's lines are
cleaned (see [Logging and Tracing](../kernel/Logging-And-Tracing.md)).

- **Residual:** direct `SerialWrite` lines elsewhere still print names and paths
  as they come, for example in `loader/pe_loader.cpp` (DLL and function names),
  `fs/file_route.cpp` (paths), `syscall/syscall.cpp` (the DLL name in the
  `[dll-load]` lines and the undecoded import name; its 14 caller-path lines
  are done, `test_native_fs_path_syscalls`) and the file systems' directory
  listings. Move them to `SerialWriteUntrusted` and add a contract
  test that names the files it covers.

### Real KASAN

- **Residual:** kernel-wide shadow-memory virtual mapping and compiler-plugin (`-fsanitize=kernel-address`) instrumentation (not wired: the flag appears only in comments saying clang rejects it for this target). The freestanding shadow-byte contract (`KasanShadowWindow` in `kernel/security/kcfi.{h,cpp}`, `tests/host/test_kcfi_livepatch_wave20.cpp`) and KMalloc→slab routing (`kernel/mm/kmalloc_route.h`) are already in tree.

### Linux CVE audit — invariants to honour before the surface lands

Each must be honoured **when the matching surface lands**, not
retrofitted after. See
[`Linux-CVE-Audit`](../security/Linux-CVE-Audit.md) for the
verdict matrix. (Classes E, M, N, O, CC, FF, GG, II-scaffolding
landed.)

- **Class D — COW / `fork()`.** `fork`/COW and `MADV_DONTNEED` have landed, so
  the Class D re-audit is due now. The invariant: dirty-bit clear-and-fault must
  be atomic w.r.t. any region-shrink primitive (`madvise(DONTNEED)`), mirroring
  Linux's `FOLL_WRITE` gate.
- **Class C — zero-copy sendmsg / IPsec.** Every externally-backed
  skb fragment carries an ownership marker; every in-place
  transform refuses to operate on a marked fragment. Bake into
  the network-stack ABI from day one.
- **Class B — user-facing crypto API.** An AF_ALG-equivalent must
  refuse src/dst aliasing on user scatterlists for any op that
  doesn't byte-copy the full output.
- **Class I — Bluetooth upper stack.** L2CAP / RFCOMM / SDP
  parser invariants per class C (Wave 19 L2CAP/RFCOMM/SDP/GATT/A2DP are in
  `kernel/net/bluetooth/`, bounds and standalone-link safety checked; keep
  enforcing on any extension).
- **Class L — IPv6 reassembly.** Every fragment length/offset
  comparison uses `len > end - off` form (never `end - len`).
- **Class K — FS write paths.** NTFS and ext4 were re-audited on
  2026-12-23 ([Linux CVE Audit](../security/Linux-CVE-Audit.md), class K).
  Still due: exFAT writes, and NTFS link counting before a volume written
  by another system may be mounted writable.
- **Class V — programmable kernel filters.** Do **not** adopt an
  unprivileged-JIT BPF-equivalent; gate any programmable filter
  behind a capability or a formally-verified interpreter.
- **Class W — GPU command submission.** Interpose a kernel
  translation step producing a verified-shape submission the user
  cannot edit post-validation, before any user-mode GPU
  command-buffer surface.
- **When to revisit:** every time a high-impact public
  Linux/Windows kernel CVE drops, walk the audit doc and update
  verdicts before the next slice lands in the affected area.

### Intel CET enable

- **Remaining enablement:** the Phase 1+2 groundwork is in tree
  (`kernel/arch/x86_64/cet.{h,cpp}`, `cet_asm.S`, `traps.cpp`), and every
  ring-0 entry (all IDT stubs, the SYSCALL entry, the NT gate) opens with
  `ENDBR64`, audited at boot by `CetAuditKernelEntryLandingPads`. Nothing
  calls `CetEnable` and the toolchain still sets `-fcf-protection=none`.
  Left: build the Rust leaf crates with `-Zcf-protection=branch` before
  flipping `-fcf-protection=branch`; allocate per-task shadow-stack pages,
  swap SSP tokens in the context switch, fill `IA32_INTERRUPT_SSP_TABLE` for
  the IST vectors and keep extable fixups in step with the shadow stack; then
  flip CR4.CET. Blocked on a CET-capable test host: the Node1 KVM guest has no
  CET (QEMU 10.2.1), QEMU TCG implements none. See Design-Decisions "Intel
  CET: entry landing pads now, the enable waits for CET hardware".

### FAT32 — intra-volume I/O lock-drop (residual)

Per-volume locking (`VolumeLockState`, `PathCacheGetSeqlock`) is live — see
[FAT32](../filesystem/FAT32.md#threading--locking-model).

- **Residual:** dropping a single volume's mutex around its own slow
  `BlockDeviceRead` remains deferred until a single-volume write-heavy
  profile shows contention beyond the seqlock path cache. Related FAT32 gaps
  (backlog: `fs-storage:dir-snapshot-4096-entry-cap`,
  `fs-storage:fat32-write-past-truncated-snapshot-fails`).

### ext4 / NTFS — symlink traversal & NTFS extended streams (residual)

Read + ownership-gated scoped write paths for DuetOS-owned ext4 and NTFS
volumes and native DuetFS v9 are live — see [VFS](../filesystem/VFS.md),
[ext4](../filesystem/ext4.md), [NTFS](../filesystem/NTFS.md), and
[DuetFS](../filesystem/DuetFS.md).

- **Residual:** automatic VFS-level symlink/reparse-point traversal for
  ext4/NTFS, and NTFS compressed/encrypted `$DATA` streams, alternate data
  streams (ADS), and `$UsnJrnl` replay remain out of scope. Foreign ext4
  and NTFS partitions stay strictly read-only by policy.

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
- **Also open (residual):** USB audio playback over xHCI isochronous OUT
  landed (`usb_audio_isoch.{h,cpp}`, verified on QEMU `-device usb-audio` via
  `usb-audio-isoch-smoke.sh`); USB audio capture (isoch IN) and physical
  UAC1/UAC2 hardware validation remain open.
- **Owner:** `kernel/drivers/audio/`,
  `kernel/subsystems/audio/`.

### Wireless — real-hardware verification

- **Residual / blocks on:** real-hardware verification cycles;
  firmware-package signing root / key IDs; per-vendor MSI/MSI-X
  IRQ wiring; wiring `IwlRingsActivate` into iwlwifi bring-up after
  ALIVE (the TFD/doorbell/per-RBD ring code exists in `iwlwifi_rings.cpp`
  but is only reached by `IwlRingsSelfTest`) and fixing the `FH_RSCSR`
  register map (see *iwlwifi* below); installer integration for the offline Wi-Fi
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
  (backlog: `net-wireless-bt:no-hw-wdev-driver`)
- **Owner:** `kernel/drivers/net/`, `kernel/net/wireless/`.

### iwlwifi — live-silicon TX / RX

- **Residual:** PCIe MSI-X negotiation (IVAR LUT writes at
  `CSR_MSIX_IVAR_AD_REG = 0x2890`, route every cause to vec 0 for
  single-vector start); activate the rings from `IwlwifiBringUp` (TFD
  build `iwl_pcie_txq_build_tfd` and the `HBUS_TARG_WRPTR = 0x460`
  doorbell exist in `iwlwifi_rings.cpp` but `IwlRingsActivate` /
  `IwlRingsServicePending` have no caller outside that file); fix the
  RX `FH_RSCSR_*` register map (Linux offsets are `0xBC0`, `0xBC4`,
  `0xBC8` from `FH_MEM_LOWER_BOUND`, i.e. absolute `0x1BC0`+; the
  constants in `iwlwifi_rings.h` and the writes in `iwlwifi_rings.cpp`
  put the RBD base in the WPTR register and the write pointer in the
  STTS register — note write-ptr must be multiple of 8);
  `iwl_rx_packet` cmd dispatch on `REPLY_RX_MPDU_CMD` → a `wdev` data-RX
  entry point (none exists yet; `wdev::OnDataRx` is the intended name).
  ALIVE handler in MSI-X "other" vector (the ALIVE poll exists in
  `iwlwifi_upload.cpp`, no MSI-X handler).
  (backlog: `net-wireless-bt:no-hw-wdev-driver`)
- **Reference:** `drivers/net/wireless/intel/iwlwifi/pcie/{tx,rx,trans}.c`
  in Linux. Start with legacy gen1 (7000/8000/9000) — gen2's BC
  table + dynamic scheduler is a separate slice.
- **Owner:** `kernel/drivers/net/iwlwifi_rings.cpp` (859 lines),
  `kernel/drivers/net/iwlwifi.cpp`.

### ath9k_htc — HTC service negotiation

- **Residual (first hardware `WirelessDevice` target):** post-firmware-upload
  HTC/WMI bring-up and `WirelessDeviceRegister` (CCMP-128 software data plane
  and `WNetifCipherFromSuite` landed in L13b; `ath9k_htc` deliberately does not
  register a stubbed `WirelessDevice` before these milestones land):
  (1) HTC transport over the AR9271 USB pipes (TX data / RX / register-in /
  WMI-out), including `HTC_MSG_READY_ID` on `USB_REG_IN_PIPE`,
  `HTC_MSG_CONFIG_PIPE_ID`, and `HTC_MSG_CONNECT_SERVICE_ID` for
  `WMI_CONTROL_SVC` / `WMI_BEACON_SVC` / `WMI_MGMT_SVC` / data endpoints;
  (2) WMI command layer (`WMI_ECHO`, `WMI_INIT_CMDID`, set-mode, RX filter,
  `WMI_SET_CHANNEL_CMDID`, `WMI_START_RECV_CMDID`);
  (3) `WirelessDeviceOps` (`Up`/`Down`/`Scan`/`Authenticate`/`Associate`/
  `SendMgmtFrame`/`SendEapolFrame`/`SendDataFrame`/`InstallKey`, keeping
  software CCMP-128 `nohwcrypt` and `verifies_mgmt_protection=false` until BIP
  lands);
  (4) RX demux into `WirelessDeliverBeacon`/`Mgmt`/`Eapol` and
  `WNetifInjectDecrypted`;
  (5) `WirelessDeviceRegister` from `BringUpSlot` after `firmware_uploaded`;
  (6) proof via QEMU `usb-host` passthrough or physical AR9271 smoke showing
  the `wdev` registers and a scan returns >= 1 BSS.
- **Reference:** `drivers/net/wireless/ath/ath9k/{htc_hst,hif_usb}.c`.
- **Owner:** `kernel/drivers/net/ath9k_htc.cpp`.
  (backlog: `net-wireless-bt:no-hw-wdev-driver`)

### USB mouse — high-DPI real-hardware verification

- **Residual:** plug in a high-DPI USB mouse and verify the
  device-supplied HID Report descriptor produces the expected
  12/16-bit X/Y layout, button mask, wheel, and AC-Pan fields on
  real interrupt-IN reports. (Descriptor-driven decoding +
  injector + synthetic self-tests landed.)
- **Owner:** `kernel/drivers/usb/`.

### Intel iGPU command submission (GGTT batch + 2D BLT)

- **Today (re-derived 2026-12-21):** the RCS ring at MMIO 0x2000 is
  programmed through the GGTT and `intel::Bringup` verifies
  `MI_STORE_DWORD_IMM` read-back, a batch and a 2D fill; the `intel_ring_live` host test runs it all
  against a fake GT. The Intel and AMD ring paths have never run on a real
  GPU; under QEMU they are skipped, and real Intel or AMD graphics use the
  firmware framebuffer with CPU drawing. The fills are queued on the RCS; Linux (v6.12
  `i915_cmd_parser.c`) accepts 2D commands on the blitter ring only, so on a
  real part expect the BLT probe to fail. The ring is then stopped, forcewake
  is released and fills stay on the CPU until they move to the BCS (slice 4).
  Forcewake (`intel_forcewake`), the GGTT manager (`intel_ggtt`, `GgttMap*`),
  batch/PIPE_CONTROL and `XY_COLOR_BLT`/`XY_SRC_COPY_BLT` encoders
  (`intel_gpu_cmds`) and GMBUS EDID (`intel_display`) are in tree, all
  unverified on silicon. The only live BLT consumer is the compositor fill
  (`TryIntelComposeFill` in `framebuffer.cpp`, gated on bring-up having
  verified the BLT); GDI `FillRect`/`BitBlt` and copy blits are not
  accelerated, and no primary-plane reprogram exists. The connector HPD
  topology layer (`display_connector.cpp`) is fed by virtio-gpu heads
  only; no Intel display path drives it.
- **Plan (research landed 2026-05-29 — see
  [`GPU-Implementation-Notes` §Intel](GPU-Implementation-Notes.md)):**
  five slices, in order (slices 1-3 and the slice-4 encoders are now in
  tree; the remaining work is silicon bring-up, GDI wiring, and slice 5) —
  1. **Forcewake + GT-init** — hold RENDER+GT domains (Gen9 set/ack
     `0xA278`/`0x0D84` + `0xA188`/`0x130044`) with the Gen9–11
     fallback-ack erratum, RC6 off, un-stop the ring via
     `RING_MI_MODE`.
  2. **GGTT manager** — encode 64-bit PTEs (`phys | present`, LM=0),
     write through the BAR0 GTTMMADR upper-half alias, scratch-fill
     only the driver's own window (the top 1/8 of the GGTT, never the
     low slots that hold the firmware framebuffer), allocate GPU-VA
     from that window.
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
- **Owner:** `kernel/drivers/gpu/intel_{gpu,ggtt,gpu_cmds,forcewake,display}.{h,cpp}`.

### I2C-HID touchpads — first laptop run and what follows it

The polled driver is in ([Input](../drivers/Input.md#built-in-touchpads-hid-over-i2c)),
unverified on silicon. Only a laptop can show that the bus timing fits the
real input clock, that the controller wakes from D3 and LPSS reset, that the
pad accepts the mode switch, and that pointer speed feels right. Open:

- **ACPI device initialisation:** run `_INI`, answer `_OSI`, and walk
  conditional definitions. Many laptops choose the touchpad's `_CRS` branch
  by a variable set there; until then those touchpads are not found.
- **GPIO interrupt** instead of polling (needs an Intel and an AMD GPIO
  controller driver).
- **Shared-bus semaphores** for `AMDI0019` and `80860F41` controllers.

### Brightness — per-vendor register backlight

- **Residual:** AMD native backlight (GAP in `power/backlight.h`; the DCN
  decoder offsets are UNVERIFIED), vendor WMI/EC interfaces, native ACPI
  Fn-key scancodes, for
  laptops that do brightness outside ACPI `_BCM`. (Intel native panel
  backlight — Gen9+ PCH PWM + eDP DPCD AUX, `kernel/drivers/video/backlight/intel_backlight.cpp`
  — and the Apple gmux PIO / indexed / MMIO paths landed (unverified on Apple hardware), as did the ACPI `_BCL`/`_BQC`/`_BCM` path,
  EC driver, freestanding `BacklightController`, Settings -> Display
  interactive brightness UI, `Ctrl+Alt+F5`/`F6` hotkeys, and
  `brightness` shell command all landed.)

### Source-tree STUB / GAP markers

Re-derive the live inventory directly from the tree rather than keeping a
hand-copied line list here: `git grep -nE "// (STUB|GAP):" -- kernel userland drivers subsystems` (0 `FIX_NOTE_GAP`
call sites remain in `kernel/`).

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
  (`DUETOS_IOMMU_ENABLE` defaults ON). It programs GCMD.TE when a DMAR
  is present. Under the default strict policy an unclaimed device gets a
  unity-only domain and drivers get per-device domains; the 512 GiB
  identity tree is used only at xHCI's explicit request or with
  `iommu=passthrough`. No-ops without a DMAR; `iommu=off` cmdline escape
  hatch; CI boots it under QEMU `intel-iommu` (`iommu-smoke.sh`, strict).
- **Residual:** (1) **AMD-Vi driver landed (Wave 18, unverified on real AMD silicon):** `kernel/drivers/iommu/amdvi.{h,cpp}` and `amdvi_regs.h` implement MMIO/EFR decode, 256-bit DTEs, 3/4-level identity paging + IVMD ranges, 4 KiB command/event rings, and `AmdViSelfTest` wired into `IommuInit`/`IommuEnableAtBoot` (`iommu.cpp`); bare-metal AMD boot remains pending hardware access. (2) **DMAR fault reporting & MSI IRQ `0x58` landed (Wave 15).** (3) Interrupt remapping is implemented for IOAPIC pins on both vendors (VT-d through the DRHD-scoped IOAPIC hook, AMD through the IVRS special-device IRT), only when booted with `iommu=intremap`; it is off on a default boot. MSI/MSI-X are not remapped (PciMsixRouteSimple does not call IommuAllocIntrRemapEntry), so VT-d keeps compatibility-format interrupts allowed (GCMD.CFI). Remaining: default-on and silicon validation. (4) Per-device domains landed (DP-20) for AHCI, NVMe, SDHCI, e1000, Intel wired (igb/igc/I219), rtl8125, pcnet, HDA and virtio except virtio-gpu. The legacy identity domain remains for xHCI (0C/03), the only driver that asks for it; GPU/display (03/xx, virtio-gpu included), Wi-Fi (02/80) and USB4 (0C/03/40) are on its allow-list but neither ask nor attach, so their DMA is blocked under Strict until those drivers attach per device (delete each case from `IommuLegacyIdentityCandidate` when its driver converts). Under QEMU < 10.2.0 AMD isolation blocks DMA but no AMD fault event is logged (QEMU limit); iommu-smoke.sh accepts the probe's BLOCKED verdict there with a GAP line and needs PASS again once CI runs QEMU >= 10.2.0. (5) The AMD-Vi event-log interrupt is armed for segment-0 units with a compatibility-format MSI only; other units stay heartbeat-polled and nothing re-arms it after S3. (6) Two functions behind one PCIe-to-PCI bridge share its requester-id alias: the second converted driver to attach is refused (no iommu groups), and IVRS alias entries are not consulted on AMD.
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
  (3) physical-hardware cable pull/insert soak validation; (4) downstream
  USB hub status-change interrupt endpoint is configured but never primed or
  polled, so hotplug behind hubs is not detected (backlog:
  `drivers-net-usb:hub-downstream-hotplug`); (5) volumes the post-settle
  storage watcher adopts are not yet auto-mounted under `/disk/N`
  (`g_mount_table_lock` landed in L15; post-settle auto-mount wiring and slot
  naming remain in `fs/system_volume.cpp` GAP).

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

- **Still gated:** HLSL bytecode already runs on the userland DXBC SM4/SM5
  register-machine VM (`userland/libs/dx_dxbc_vm.h`, used by d3d11/d3d12/
  `dx_raster`; texture sampling and the Z-buffer are live for D3D9, D3D11
  and D3D12, and D3D9 runs no app shaders); remaining is a
  DXBC->SPIR-V transpiler so
  draws use the now-live in-kernel SPIR-V interpreter (see
  [Vulkan ICD](../subsystems/Vulkan-ICD.md)) plus coverage of unsupported
  opcodes (related: `VkWaitForFences` is a polled yield loop, GAP in
  `graphics_vk.cpp`), geometry/hull/domain/compute shaders,
  D3D9 multi-stream input and fixed-function lighting,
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

### DXGI swap chain — size 0 takes the window's

- **Problem:** `Width` or `Height` 0 in a swap chain description means "the
  size of the window". `swap_chain_alloc` (`dxgi.c`) and `d3d11_swap_alloc`
  (`d3d11.c`) make it 640x480, so the program draws into a corner. DXGI also
  writes the size it took into the description, and the output rectangle and
  mode list are fixed at 1280x720.
- **Approach:** one helper in `dx_shared.h` that asks `dx_win_get_rect`, as
  `d3d11sc_ResizeBuffers` does, with 640x480 only without a window; the output
  description and mode list from the real screen size.
- **Test first:** `dx_win_get_rect` returns 1280x800; a 0x0 swap chain through
  each DLL reports 1280x800. The wave 16, 24 and 25 host tests replace
  `dx_shared.h` with their own copy, which needs the helper too.

### D3D11 / DXGI atomic reference counts

- **Problem:** `AddRef` and `Release` are plain `++` and `--` in `d3d11.c`,
  `dxgi.c`, `d2d1.c` and `dwrite.c`, and the method tables are filled behind a
  plain flag. `ID3D11Device` is free-threaded: two threads that create and
  release views of one texture can lose a count, and its pixels are freed
  under a live view. Found by reading, not reproduced.
- **Approach:** move `d12ref_inc` / `d12ref_dec` and `d12once_enter` /
  `d12once_leave` from `d3d12.c` to `dx_shared.h` and use them in every COM
  object of these DLLs.
- **Test first:** as `test_d3d12_refcount_threads`, under the thread
  sanitizer: two threads create and release views of one texture; its count
  is 1 at the end.

### Software rasterizer — one core, whole bounding boxes

- **Problem:** `dxr_raster_clipped_shader_tri` (`dx_raster.h`) visits every
  pixel of a triangle's bounding box, computes three edge values from the
  vertices each time, and runs on the thread that called Draw.
- **Approach:** first the start and end of each row with edge values stepped by
  addition, same top-left rule; then bands of rows for helper threads with
  their own shader state, one thread when the draw is small or a thread cannot
  be created.
- **Test first:** a counter: a 512x512 triangle that covers half its box looks
  at no more than 1.1 times the pixels it covers (about 2.0 today). 2,000
  random triangles give the same buffer with 1 and 4 workers.

### Windowing — modal dialogs, common controls

- **Landed (Waves 20–22 — kernel controls + ring-3 syscall + DLL thunks):** `kernel/subsystems/win32/win32_controls.{h,cpp}` lands freestanding menubar/accelerator trees (`WinMenuBar`), modal dialog Tab/radio/EndDialog state machine (`ModalDialogState`), scrollbar thumb/drag math (`ScrollBarInfo`), and multi-thread message queue routing + `AttachThreadInput` (`ThreadQueueRouter`, `[win32-controls-selftest] PASS`, `tests/host/test_win32_controls_wave20.cpp`), extended in Wave 21 with `kernel/subsystems/win32/controls_dispatch.{h,cpp}` (`ControlsDispatchRegistry`, PID-isolated menus/dialogs/scrollbars/thread queues, `ControlsCleanupProcess` reap in `process.cpp`, `[controls-dispatch-selftest] PASS`), and wired end-to-end across ring 3 in Wave 22 via `SYS_WIN_CONTROLS_DISPATCH = 236` (`kernel/subsystems/win32/controls_syscall.{h,cpp}`, `userland/libs/user32/user32.c`, `userland/libs/comctl32/comctl32.c`, `[controls-syscall-selftest] PASS`, `tests/host/test_win32_controls_syscall_wave22.cpp`).
- **Residual:** expand common-control visual rendering richness. `SYS_WIN_TRACK_POPUP` (`window_syscall.cpp`) ignores `TPM_LEFTBUTTON`/`TPM_RIGHTBUTTON` for real mouse clicks; only the `controls_syscall.cpp` `ClickPoint` path filters by button. See [`Compositor`](../subsystems/Compositor.md) §"Popup Menus" for live state.

### TCP BBR congestion control

- **Partial — BBR v1 state machine and self-test landed, unwired.** CUBIC
  (RFC 9438) is the default CA (integer-only `kernel/net/tcp_cubic.cpp`,
  `max(cubic, reno)` floor, `Tcb.cubic.enabled` kill switch). `kernel/net/tcp_bbr.{h,cpp}`
  carries the 4-state machine and `tcp_segment.cpp` branches on `CcAlgo::Bbr`,
  but `SetTcbCcAlgo` has no caller, there is no `TCP_CONGESTION` sockopt, and
  every TCB is forced to `CcAlgo::Cubic`, so BBR is unreachable in production.
  `pacing_rate_bps` is computed but no pacer applies it. Residual: a selector
  (sockopt or policy), a pacer, and delivery-rate refinements, only if a
  workload justifies them.

### Open-firmware adoption (per Wireless / GPU)

- See [Open Firmware Landscape 2026](../drivers/Open-Firmware-Landscape-2026.md)
  for the full decision matrix. Concrete next slices:
  - **Wire ath9k_htc HTC service negotiation against
    `qca/open-ath9k-htc-firmware` builds** — first physical-
    hardware Wi-Fi target with zero closed firmware. (USB ID match and
    firmware upload are in tree: `ath9k_htc.cpp`, `ath9k_htc_upload.cpp`;
    HTC/WMI service negotiation is absent.)
  - **`.duetfw` package signing root** — Ed25519 offline HSM
    project root + yearly intermediate; signer-key-ID format as
    SHA-256 truncated to 16 B (Sigstore convention). (The signing
    mechanism exists: `firmware_loader.cpp` checks `FWSG` signatures against
    `kFwTrustRoots` and `mkduetfw.py` signs; what remains is the offline HSM
    root and rotation ops.)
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
open Win32 item (D3D9, DirectWrite; console, fibers, COM and SxS manifests
have landed) is
bounded by "implement these functions"; this one is bounded by "implement
another language runtime", and is a multi-session project of its own.

Nothing else in the backlog depends on it, so deferring costs no ordering.

Diagnostics today: a managed executable (non-empty data directory 14) is
refused by name at spawn / `PEEXEC` (`PeStatus::ManagedClrImage`). Mixed-mode
DLLs on the `LoadLibrary` / side-by-side / preload paths keep native mapping
and import-binding behavior (unresolved CLR imports hit generic miss handling
returning `0` or load/init failure; neither a dedicated CLR diagnostic nor a
fault is guaranteed — see the PE-Loader GAP).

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
   surfaces those imports need to be real. (`user32_32`, `gdi32_32`,
   `msvcrt_32` heap/stdio, and icon/cursor resources have landed — see
   [Win32 Surface Status](Win32-Surface-Status.md) and
   [PE Resources](../subsystems/PE-Resources.md).)

2. **Large bundled-data staging + FAT large volume.** The exe reads
   multi-GB archive files. Staging needs a much larger disk image than
   the 16 MiB `make-gpt-image.py` default, exercising the FAT32
   large-volume + write paths. NOTE: the run-exe.sh staging-image boot
   currently trips the screenshot / trash / fix-journal-persist
   disk-write self-tests and a wild-LBA FAT read (the known transient
   emulated-block flake) — triage those here, where the FAT image work
   is. (unverified 2026-12-19: needs a run/hardware)
3. **OpenGL.** 32-bit `OPENGL32` (`opengl32_32.c`) is a software GL 1.1
   presenting with `SYS_GDI_BITBLT` (the target game's path). 64-bit
   `OPENGL32` (`opengl32.c`) exposes GL 1.1-3.3 state on a software
   rasterizer presenting with `VkOp_PresentClient`; `glCompileShader` reports
   success but GLSL is neither compiled nor run. Both export all of GL 1.1.
   Remaining: GL > 1.1 for 32-bit, the GL 1.1 calls marked STUB in
   `userland/libs/common/duet_gl11_stubs.h` (lighting, attribute stacks and
   bitmaps first), GLSL execution, the in-kernel Vulkan ICD path, and
   verification that the target game actually renders.
4. **WSOCK32 / WININET** (realm/login networking) and **FMOD** audio —
   later rungs once it renders. (`ws2_32` — `wsock32` is aliased to it —
   `wininet` and `winmm` 32-bit DLLs landed; `wsock32`-only exports such as
   `WSARecvEx` / `AcceptEx` / `TransmitFile` are MISSING (no export in
   `ws2_32`); FMOD, a
   third-party bundled DLL, runs as-is but is untested.)

### Socket lifetime — concurrent runtime soak (residual)

Transient socket lifetime pins, IRQ-save `g_sock_lock` / `g_tcb_lock` /
`g_interface_lock` / `g_arp_lock` lockdep ordering, and zero raw `Cli`/`Sti`
under `kernel/net/` are live — see [Network Stack](../networking/Network-Stack.md).
(The Win32 handle-band teardown audit, `tools/test/check-handle-bands.py`,
TID-backed thread handles, `KMutexAbandonOwnedByTask`, and PE32 user-range
clamping have all landed — see [Process Model](../kernel/Process-Model.md)
and [Win32 PE Subsystem](../subsystems/Win32-PE-Subsystem.md); the remaining
`TerminateThread` async-unwind residual is tracked under
*Cooperative cancellation of blocked user waits* above.)

- **Residual:** runtime concurrent socket open/close/I/O stress validation
  under multi-vCPU boot beyond the host contract checks. `TCP_KEEPIDLE` /
  `TCP_KEEPINTVL` / `TCP_KEEPCNT` are accepted and dropped (GAP in
  `syscall_socket.cpp`).

### Chrome tactility (Pass A) - residual

Pass A, Pass B, and Pass C are landed and documented in
[`Compositor`](../subsystems/Compositor.md).

- **Residual:** VirtualBox boot verification only (LAPIC / GS-base
  differences from QEMU have caught real bugs before). (unverified 2026-12-19: needs a run/hardware)

### Compositor text and strokes - residual

The glyph cache, the anti-aliased line / path / arc strokes and the static
wallpaper arcs are landed and documented in
[`Compositor`](../subsystems/Compositor.md#glyph-cache-and-anti-aliased-strokes).

- **Wallpaper arcs:** they are stroked on every compose and do not move.
  Bake the Aurora watermark into the cached backdrop
  (`wallpaper_aurora.cpp`). Rotation can return, with a fractional-angle
  arc entry point, once a compose can repaint just the arcs' region at
  10 Hz or more.
- **Stroke joints:** fringe pixels shared by two pieces of a stroked path
  are blended twice (`// GAP:` at `StrokeThickLine`); needs a per-path
  coverage pass.
- **Glyph cache hit path:** a cached glyph still costs a face resolve and
  a cmap lookup per draw; a per-string or per-code-point shortcut would
  remove them.
- **Dialog input box and buttons** (`dialog.cpp`) fill with a fixed 6 px
  radius under a focus ring that uses `Theme::window_radius`; move them to
  `FieldFramePaint` or pass the ring a radius.

### App widgets (Pass D) - residual

The widget library (`app_palette`, `app_text`, 28 app migrations) is live —
see [`AppWidgets`](../subsystems/AppWidgets.md).

- **Residual:** the Task Manager Performance resource rail is wired and
  boot-clean but has never been visually photographed (the demo-windows
  profile opens Task Manager on the Processes tab and the headless QMP
  harness could not drive a tab switch). (unverified 2026-12-19: needs a run/hardware)

### RBAC + elevation broker — v1 follow-ups

(Argon2id password hashing and durable per-install sealed persistence for both
`AUTH.DUE` and `RBAC.DUE` have landed — see [Sealing](../security/Sealing.md)
and [RBAC and Elevation](../security/RBAC-and-Elevation.md).)

- **v1 — First-boot installer flow.** Replace the per-boot random
  admin one-time password (deep-pass A-S3; printed to COM1 and shown on
  the local login screen until it is changed; never written to klog) with a
  userland install wizard launched by init when the system volume has no sealed store yet (no `AUTH.DUE`).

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
- **Today (2026-12-19, lane LG-pty-terminal):** the native ABI reaches PTYs (`SYS_FILE_OPEN` of `/dev/ptmx` and
  `/dev/pts/<N>` gives a `DevPts` file handle with non-blocking read/write, stdio inheritance through
  `SYS_PROCESS_SPAWN_EX`, and `SYS_PTY_IOCTL` 244 for termios / winsize / readiness;
  `kernel/drivers/tty/devpts_native.{h,cpp}`, `tests/host/test_devpts_native_lg.cpp`), and
  `userland/native-apps/duet-term/` is a ring-3 VT100/xterm terminal window that runs `/bin/usershell.elf` on a PTY
  (`svc start duet-term`; `tests/host/test_duet_term_vt_lg.cpp`, `test_duet_term_font_lg.cpp`). The boot smoke
  requires `[pty-probe] PASS`. Details and limits: [Native-Apps](../tooling/Native-Apps.md).
- **Remaining (`Owner: userland/native-apps/duet-term/`):** make it the default terminal and close its gaps: a
  Start-menu / taskbar entry and more than one instance (today it is one service row); a kernel wait that covers
  "window message or PTY readable" so the client and libc stop polling; signal delivery to the foreground program
  (`SIGINT` / `SIGHUP` / `SIGWINCH`); text selection and mouse reporting; glyphs beyond Latin-1 and double-width
  cells; a capability profile narrower than the trusted service profile. The kernel `Terminal` app stays until then.

### PNG / JPEG / PDF / video viewers

- **Today:** BMP, TGA, PNG (unified onto full `duetos::web::PngDecode` in
  `kernel/web/png.{h,cpp}` with 7-pass Adam7 interlace, palette+`tRNS`,
  grayscale+alpha, 1..16-bit depths, and RGBA8888 alpha compositing in
  Wave 19; `[png-selftest] PASS`), and JPEG (`kernel/web/jpeg.{h,cpp}`,
  wired into `kernel/apps/imageview.cpp` in Wave 12) all decode and
  display; HDA audio output + capture (Wave 13) and USB audio isochronous OUT
  playback (`usb_audio_isoch.{h,cpp}`, QEMU smoke `usb-audio-isoch-smoke.sh`)
  are live (physical UAC1/2 hardware and USB audio capture remain open).
- **Residual:** PDF and video container/codec viewers remain out of scope for v0.

### IME / non-Latin input

- **Landed (Waves 20–22 — engine + overlay bridge + live keyboard hooks):** `kernel/drivers/input/ime.{h,cpp}` implements `DirectAscii`, `DeadKeyLatin`, and `RomajiKana` preedit + bounded candidate selection (`[i18n-ime-a11y-selftest] PASS`, Wave 20), Wave 21 adds per-session `ImeInputBridge` focus/overlay routing (`kernel/i18n/ime_input_bridge.{h,cpp}`, `[i18n-a11y-bridge-selftest] PASS`), and Wave 22 wires live PS/2 + xHCI keyboard events and compositor candidate overlay geometry via `kernel/i18n/live_ui_hooks.{h,cpp}`, `kernel/drivers/input/hid_keyboard.cpp`, and `kernel/core/boot_tasks.cpp` (`[ime-a11y-hooks-selftest] PASS`, `tests/host/test_ime_a11y_live_hooks_wave22.cpp`).
- **Residual:** rich CJK/Hangul dictionary tables and ring-3 IME candidate window rendering. Kana and kanji now have glyphs (Noto Sans JP subset behind the TTF fallback chain, 115 kanji; `userland/assets/fonts/README.md`) and are drawn 12-16 px tall in TTF chrome text, the IME overlay and the narrator caption. Still open: the 8x8 app text path gives a code point one 8-px cell, which is too small to read a kanji, so `ja-JP` is left out of the Settings locale cycle until that text gets a taller / double-width cell; non-ASCII IME commits are dropped before they reach the ASCII-only app buffers (next: a UTF-8 Notes buffer); the kanji set grows by adding code points to `cjk-common.txt` and re-running `tools/build/subset-fallback-fonts.py`.

### Locale / language switching

- **Landed (Waves 20–22 — string catalog + live switcher + app migration):** `kernel/i18n/locale_table.{h,cpp}` provides a 5-locale (`en-US`/`es-ES`/`fr-FR`/`de-DE`/`ja-JP`) UTF-8 string catalog with BCP-47 fallback and per-session overrides (Wave 20), Wave 21 adds `ApplySettingsLocaleSelection` syncing per-session IME mode + `A11yCompositorBridge` localized label refresh (`kernel/i18n/ime_input_bridge.{h,cpp}`), and Wave 22 migrates core desktop apps (`notes.cpp`, `settings_display.cpp`, `devicemgr.cpp`, `terminal.cpp`, `tests/host/test_apps_i18n_terminal_wave22.cpp`) onto `i18n::LookupString`.
- **Residual:** migrate remaining niche/utility app strings and add full RTL shaping. `ja-JP` is not offered by the Settings locale cycle until 8x8 app text can draw kanji at a readable size (see the IME residual above; shell / programmatic setters still accept it).

### Disk installer — real-hardware boot verification

- **Residual:** boot an installed disk on real UEFI hardware. In QEMU + OVMF
  `tools/test/installer-uefi-boot-smoke.sh` installs from the published
  `x86_64-release` kernel and boots the disk alone to its login gate.
- **Residual:** `Fat32AppendAtPath` walks the whole cluster chain on every
  call and writes one cluster per command, so the three kernel copies take over
  a minute in a VM. An append cursor would cut most of it.

### System updater — production signing ops & bare-metal A/B soak (residual)

> **Status (2026-12-19): wired (L19).** `update apply <esp-path>` (admin) is the
> production caller; trust anchors are compiled in per domain from
> `-DDUETOS_RELEASE_KEYS_FILE` (a lab build also trusts the published DEV key,
> which the generator refuses in any non-lab build); the anti-rollback floor is
> durable (`UPDFLOOR.DAT` + TPM NV counter `0x018D0E04`, fail closed with a TPM). A
> failed floor raise refuses the apply before anything is staged
> (`EpochFloorRaiseFailed`); `update floor-reset confirm` seeds from
> max(compiled-in `DUETOS_IMAGE_EPOCH`, ESP record epoch, operator value) and prints the
> proposed floor first. The durable floor has not yet run on a physical TPM or swtpm.

- **Landed (Wave 14, `259cfadd`):** signed `DUPK` v1 Ed25519 + SHA-256
  A/B system updater (`kernel/fs/updater.{h,cpp}`), anti-rollback epoch
  persistence (`kernel/fs/boot_slot.{h,cpp}`), fail-closed stage-first
  inactive-slot replacement, and the `update` shell command
  (`tests/host/test_updater_wave14.cpp`).
- **Residual:** offline HSM signing root / key-rotation ops, remote
  package fetch integration, and real-hardware A/B reboot + rollback soak.
  Also open: the durable floor has only run against host fakes, never a
  physical TPM; the TPM owner auth is empty, so another OS can undefine NV
  `0x018D0E04` and delete `UPDFLOOR.DAT` (the floor then reads Absent and the
  ESP record is the only guard); with no TPM the floor file is MAC'd but not
  rollback-protected; the floor is raised at stage, not commit; the `update
  apply` raise is serialised only by a bounded wait; slot-state replace is
  still delete-then-create; a half-promoted record, `grub.cfg` or `grubenv` is
  recovered from its `.tmp` the next time DuetOS boots, but a cut can leave
  GRUB without `grub.cfg` until then. Load/persist pairs are not serialised
  (GAP in `updater.cpp`).
  Also open (L19 fix cycle 3): `DUETOS_IMAGE_EPOCH` defaults to 1 and no release
  script sets it, and `make-dupk.py --epoch` is not checked against it; the floor
  is raised before the ESP write, so a transient staging failure leaves that
  release unappliable until a higher epoch; `GlobalPkgInstallFromSignedIndex`
  (`kernel/fs/pkg_vfs_store.cpp`) has no production caller (no shell command
  installs from a signed index; no canonical repo-hosted index exists; release
  builds refuse the demo seed); injectors other than drsh and virtio-console
  default to `kKeySourceLocal` (the RDP listener tags itself remote);
  the published latest-debug ISO is still a lab build (autologin=1 and the public DEV key honoured; the OD-22 build must pass `-DDUETOS_LAB_BUILD=OFF`); the physical-presence check is code-verified only, no QEMU run.

### Accessibility — screen reader + on-screen keyboard

- **Landed:** Magnifier, docked 4-layer On-Screen Keyboard (`kernel/drivers/video/osk.{h,cpp}`, `[osk-selftest] PASS`, Wave 19), AT-SPI-equivalent 64-node accessibility tree + screen-reader narrator queue (`kernel/accessibility/screen_reader.{h,cpp}`, `[i18n-ime-a11y-selftest] PASS`, Wave 20), Wave 21 `A11yCompositorBridge` (`kernel/accessibility/a11y_compositor.{h,cpp}`, `[i18n-a11y-bridge-selftest] PASS`), and Wave 22 live widget/window focus hooks + audio-cue narration draining (`kernel/i18n/live_ui_hooks.{h,cpp}`, `kernel/drivers/video/widget.cpp`, `[ime-a11y-hooks-selftest] PASS`, `tests/host/test_ime_a11y_live_hooks_wave22.cpp`).
- **Residual:** narrator speech ([Narrator Speech](../subsystems/Narrator-Speech.md)) is English only and has no rate / volume control in Settings (only the `narrator` command); no braille sink. App reports are per app and still thin: Calculator reports its display, Files the selected row, Notes focus entering the find box, Settings its toggle; other apps and other widgets report nothing yet. The OSK is not painted or clickable while the GUI login gate is up.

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
  locale and NSS data, and the `/proc`/`/sys` surface it probes). Linux `stat` timestamps are boot-session only and sendfile, copy_file_range, splice,
  non-RamVol fallocate, io_uring writes and MAP_SHARED writeback do not advance mtime (`GAP:` markers in
  `syscall_io.cpp`, `pidfd_splice.cpp` and `extra_syscalls.cpp`; backlog: `linux-subsystem-syscalls:stat-no-timestamps` follow-up).
- **Acceptance:** a boot smoke that runs `python3 -c "import sys, json,
  threading; print(...)"` and greps a PASS line; a host test pinning the
  loader fallback tables (`kMuslLdFallbacks` / `kGlibcLdFallbacks`) — the host
  test half is met (`tests/host/test_w4_6_software_gaps.cpp`, fddbda7d2).
- **Depends on:** image-builder and mount-table support for the `/usr` tree
  (`tools/build/`); file routing itself is already process-root aware.
- **Blocks:** native compilers (below), PyTorch, any Linux userland.

### Real `msvcp140`

- **Status:** concurrency, the `_X*` throwers, `std::system_error` /
  `error_category`, `__ExceptionPtr*`, `_Lockit` and narrow cout/cin (including
  hex/octal/auto-base and exponent extraction) are real; locale and fstream are
  not.
- **Today:** `userland/libs/msvcp140/` (`msvcp140.c` + `msvcp140_throw.c`, built
  by `tools/build/build-msvcp140-dll.sh`) provides real `_Mtx_*` / `_Cnd_*` /
  `_Thrd_*` primitives over `SYS_WAIT_ON_ADDRESS` / `SYS_WAKE_BY_ADDRESS` /
  `SYS_THREAD_CREATE`; the `std::_X*` helpers and `_Throw_C_error` /
  `_Throw_Cpp_error` raise real C++ exceptions (including 40-byte
  `std::system_error` with `generic_category` / `system_category`, `_Syserror_map`,
  `_Winerror_map`, `_Winerror_message`, and `__std_system_error_*`) through
  vcruntime140's `_CxxThrowException`; `__ExceptionPtr*` and `std::_Lockit` are
  real; narrow `cout` / `cerr` / `clog` / `cin` with decimal, hex, octal,
  auto-base, and exponent number extraction. Pinned by the `msvcp_pe` test PE in
  the pe-winapi smoke and host tests `b1m_msvcp140_istream` /
  `msvcp140_system_error_w4`. Still shims (each carries a `// STUB:` / `// GAP:`
  marker): `std::locale` and facet data, `wcin`, and `ostream` precision.
  `fstream` and `ostream` basefield (`std::hex` / `std::oct` output prints
  decimal) are missing and carry no marker yet.
- **Scope:** real `std::locale` / `facet` / `codecvt` / `ctype` classic-locale
  data; `basic_ios` / `fstream` over `kernel32` file APIs; `std::string`
  out-of-line members MSVC code imports; `<filesystem>` and `<regex>` error
  plumbing; `wcin` and the remaining `ostream` `ios_base` basefield formatting.
- **Acceptance:** a PE built with MSVC (or clang-cl) that uses `try/catch` on
  `std::out_of_range`, `std::locale("")`, `std::ifstream` and `std::regex`
  runs in the smoke harness and prints PASS; the matching rows in
  Win32-Surface-Status flip from STUB to REAL.
- **Depends on:** SEH/unwind (landed); nothing else.

### Large registry payloads, and installer launch rights

- **Status:** sidecar value store grown to 512 slots with per-spawn-tree
  quota; large payloads and >64 dynamic keys remain.
- **Today:** runtime value writes land in a **bounded growable 512-slot**
  sidecar store (32-slot static inline chunk + up to 15 on-demand `KMalloc`
  chunks, **128-value per-spawn-tree quota** `kSidecarValuesPerProcess`);
  paths stay capped at 128 chars, names at 64, payload at 256 bytes;
  app-created keys stay in a 64-slot pool with a 16-key per-process,
  per-boot share (`kDynKeysPerProcess`); exhaustion returns
  `STATUS_INSUFFICIENT_RESOURCES`
  ([Win32 Registry](../subsystems/Win32-Registry.md); implementation
  `kernel/subsystems/win32/registry.cpp`, `registry_hive.cpp`, reached through
  `userland/libs/advapi32/advapi32.c`). [`msi.dll`](../subsystems/Windows-Installer.md) installs simple per-user
  packages, but `peexec` / Files launches hold no `kCapFsWrite`, so `msiexec`
  started by a user ends in "access denied". (backlog: `win32-subsystem:registry-volatile-no-fat`)
- **Scope:** (1) scale dynamic keys past 64 with hashed path lookup and a
  byte-level quota, raise the 256-byte payload cap (installers write long
  `REG_MULTI_SZ` / blobs), and keep the persisted hive format versioned;
  (2) an owner decision on how a user grants an installer write access
  (elevation broker prompt, not a wider default launch profile).
- **Acceptance:** a host test inserting >1000 keys and >256-byte payloads
  then reading all back and surviving a hive save/load; `msiexec /i` from the
  shell installs a package after the user approves it.
- **Depends on:** the [RBAC + elevation broker](#rbac--elevation-broker--v1-follow-ups).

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

### VMware SVGA II: hardware pointer and a run in VMware / VirtualBox

- **Status:** the driver ([Graphics Drivers](../drivers/Graphics-Drivers.md#vmware-svga-ii))
  sets modes, sends damage and blanks; live-tested under QEMU `-vga vmware`.
- **Left:** `SVGA_CMD_DEFINE_ALPHA_CURSOR` and the cursor registers. Needs a
  backend hook in `kernel/drivers/video/cursor.cpp`, shared with the
  virtio-gpu cursor queue. QEMU does not implement the command, so it can
  only be tested in VMware or VirtualBox.
- **Left:** a boot, a resolution change and a DPMS cycle in VMware
  Workstation and in VirtualBox (VMSVGA). Only their extended-FIFO doorbell
  path is host-tested today.

### GPU compute — real GPU driver, Vulkan compute, then PyTorch Vulkan

- **Status:** no hardware compute path exists.
- **Today:** the Vulkan ICD is **CPU-side**: `vkCmdDispatch` runs the SPIR-V
  interpreter on the CPU (`kernel/subsystems/graphics/graphics_vk.cpp`,
  `ShaderDispatchCompute`) and the ICD "does not route through the Intel ring"
  (see [Graphics Drivers](../drivers/Graphics-Drivers.md) "Known limits").
  Intel iGPU submission (forcewake, GGTT, batch/BLT encoders and a
  compositor-fill BLT hook) is in tree but unverified on silicon (the *Intel
  iGPU command submission* entry above; backlog:
  `drivers-gpu-graphics:handoff-doc-stale`, `drivers-gpu-graphics:wsi-notes-drift`). AMD and NVIDIA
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

### `elfexec=` boot runner — confined namespace for dynamic ELFs

- **Today (GAP, deliberate):** `ElfexecDeferredTask`
  (`kernel/core/boot_bringup.cpp`) spawns the volume image with
  `CapSetUserLaunch()` but in `RamfsTrustedRoot()`, so the image can read the
  whole boot namespace (no `kCapFsWrite`; debug-kernel (`DUETOS_BOOT_RUNNERS`, off in
  published images), emulator-only gate in
  `kernel/core/boot_exec_gate.h`). With `RamfsSandboxRoot()` every dynamic ELF
  fails to spawn: `SpawnElfLinux` loads `PT_INTERP` through the `RamfsNode*`
  root before the Process exists, and the sandbox root does not graft
  `/disk/0` (`tools/test/linux-dyn-smoke.sh`:
  `linux ELF PT_INTERP not found interp=/lib/ld-musl-x86_64.so.1`).
- **Work:** either a read-only graft of only the loader and library
  directories of `/disk/0` (`/lib`, `/lib64`, `/usr/lib`, `/etc/ld-musl-*`)
  into a sandbox namespace, or a per-runner namespace: `SpawnElfLinux` taking
  a `fs::VfsNode` root so the interpreter is read inside a subtree jail
  (`ProcessSetVfsRoot` already confines a live process to a subtree, but the
  spawn path cannot use it for `PT_INTERP` today).
- **Acceptance:** `ElfexecDeferredTask` no longer passes `RamfsTrustedRoot()`
  (tighten `tools/test/check-pe-compat-disk-row.sh` item 5),
  `linux-dyn-smoke.sh` prints `[linux-dyn] RESULT PASS`, and a probe ELF
  cannot open a file outside the grafted directories.

---

## Rust subsystems

The Rust bring-up checklist is **closed out** — twenty-six
production crates are live with C++ callers. Future Rust work
happens only through the two channels documented in
[`Rust-Subsystems`](../tooling/Rust-Subsystems.md): existing
crates growing to cover their successor surface, or a new
crate landing **with** its first real C++ caller. Not triggers:
"memory safety is cool" / "a library exists in Rust". The
crate-authoring rules also live in that page.

### DuetFS follow-ups

DuetFS v3..v9 (multi-block CRCs, journaled CoW, `DEXT`/`DDIR`, AES-XTS +
Argon2id, LZ4, snapshots, and `root=duetfs` boot pivot) is live — see
[DuetFS](../filesystem/DuetFS.md).

- **Residual:** a B-tree directory index (only if real workloads exceed
  linear multi-block scan latency) and a direct GRUB DuetFS reader to
  remove the ESP kernel stage. No sparse holes: a write that would leave a hole
  larger than 4 MiB past EOF is refused (`EFBIG`); holes need an
  unallocated-extent on-disk format change (GAP in `ffi.rs`).

---

## Imported backlog — remaining rows

The "Full Project TODO" import (2026-05-09) is closed except the
row below (`T5-03`, `T6-05`, `T7-04`, and `T8-01-followon` all landed —
see [UEFI Loader](../kernel/UEFI-Loader.md), [PE Loader](../subsystems/PE-Loader.md),
[NTFS](../filesystem/NTFS.md), and [Scheduler](../kernel/Scheduler.md)).
Syscall numbers are ABI — do not reuse retired numbers.

| ID | Scope | Pri | Task | Acceptance |
| --- | --- | --- | --- | --- |
| T4-03 | gfx | P2 | Intel iGPU Gen9+/Xe driver basics: GTT setup, command ring, 2D blitter acceleration (PCI probe + register peek + software fallback landed; GGTT, forcewake and BLT encoders landed, silicon-unverified; compose solid fills route through `XY_COLOR_BLT` when bring-up verifies it, while copy blits and BitBlt-heavy GDI paths are not accelerated). | BitBlt-heavy paths use the Intel blitter instead of software fills. |

---

## Testing / fuzzing

`tools/test/fuzz-all.sh` runs in CI on every push/PR (`FUZZ_SECONDS=90`)
across all parser targets under `tests/fuzz/` — see
[Testing](../advanced/Testing.md#contract--fuzz-suites).

- **Residual:** optional scheduled long-run fuzzing (`FUZZ_SECONDS=900` +
  persisted corpus cache) when CI budget warrants. The Rust `cargo-fuzz`
  targets and the hosted Rust unit tests now run in CI (fleet B1: `fuzz` job via
  `tools/test/fuzz-rust-wifi80211.sh`, `rust-host-tests` job).
- **Residual (2026-12-19, fleet B1): split smoke verdict writes, ratchet to 0.**
  `build.yml`'s `ci-guards` job runs
  `tools/test/check-smoke-line-atomicity.py --gate --max-verdict N` as a
  ratchet; run the script without arguments for the current count.
  PASS/FAIL verdict lines in many `userland/apps` are written in pieces (most as
  `SmokeOut("... = ")` then `SmokeExpect(...)` from `smoke_common.h`), so another
  CPU's klog can land between the writes and split the line a smoke grep
  looks for. Convert apps to
  the single-write `OutVerdict` pattern (`userland/apps/thread2_smoke`), or make
  `SmokeExpect` take the whole line and write it once, and
  lower the pin in the same commit. **Acceptance:** `--max-verdict 0` in
  `build.yml` and `check-smoke-line-atomicity.py --gate` exits 0.

### Host coverage for KSemaphore / KMailbox wait paths

KSemaphore runs under host threads in `test_kwait_multi`, whose scheduler shim
(cancellable waits, kill flag) can be reused. Remaining: `KSemaphoreAcquire`
cancel-vs-release and timeout-vs-release races, and any host coverage of
`kernel/ipc/kmailbox.cpp`.
**Acceptance:** a new host test, `test_ksemaphore_threads`, runs N waiters
against Release/TryRelease, cancel-vs-release and timeout-vs-release races,
under TSan.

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

(SEH/FH3/FH4, `.rsrc` icons/cursors/accelerators, SxS DLLs/manifests,
dialog manager, COM, delay-load imports, PE TLS attach callbacks, console,
and fibers have all landed — see [PE Loader](../subsystems/PE-Loader.md),
[PE Resources](../subsystems/PE-Resources.md), and
[Win32 Surface Status](Win32-Surface-Status.md).)

- **PE TLS residuals:** `DLL_THREAD_DETACH` callbacks for every module, and
  `DLL_PROCESS_DETACH` callbacks of the main image at process exit.
- **.NET spike (DEFERRED by owner, 2026-07-29):** see
  [.NET / CLR hosting](#net--clr-hosting--deferred-owner-acknowledged-2026-07-29).
  Do NOT write a CLR; determine whether CoreCLR can be hosted as a guest PE.
  **PROOF:** a managed hello-world runs, or a written account of the exact
  blocker.

### Tier 2 — graphics and media

- **GDI completeness (residuals):**
  - The kernel fill/stroke ops accept all 16 `R2_*` codes and PE32 `gdi32`
    uses them; the x64 `gdi32` still applies a destination-independent colour
    transform for its line, rectangle, ellipse and pixel calls (`PatBlt`
    applies all 16).
  - Clip enforcement for outlines, lines and text is whole-shape / whole-run
    bounding-box reject rather than per-pixel (`FillRect` clips per-piece).
  - A path holds at most 512 points and 32 subpaths (`GDI_PATH_MAX_PTS` /
    `GDI_PATH_MAX_SUBPATHS`); a call that would exceed either fails and leaves
    the path intact.
- **D3D9:** large back catalogue; simpler than 11/12.
- **D3D11 completeness** and **D3D12** beyond the current thunk layer.
- **DirectWrite / Direct2D (residual):** GPU-accelerated D2D layers, and text
  outside Windows-1252 or in a face other than the regular chrome font
  (`SYS_D2D_CALL = 237` software rasterizer, outline glyphs +
  shaping/line-break/hit-test core landed).
- **Vulkan ICD completeness (HW/real-GPU gap):** real GPU command-ring
  submission (per-RT depth, multi-format 0..7, compute barriers/atomics, and
  2×2-quad derivatives landed on the CPU ICD).
- **Hardware video decode.**
- **Audio depth (HW/USB/HDMI):** HDMI/DP audio, USB audio capture (isoch IN),
  and physical USB-audio validation (HDA capture/posbuf, multi-producer mixer,
  `duet_audio_mix.h`, UAC 1.0/2.0 driver, and xHCI isochronous OUT playback
  drain landed).
- **DirectInput8 remaining surfaces:** XInput (state, rumble, battery,
  keystroke, enable) and DirectInput8 force-feedback effects are live;
  `IDirectInputDevice8` has its real 32-slot dinput.h ABI with no `DX_HSTUB`
  slots. What remains: buffered `GetDeviceData` (`DIPROP_BUFFERSIZE` event
  queue), signalling the `SetEventNotification` handle, the action-map family
  (`BuildActionMap`/`SetActionMap`/`EnumDevicesBySemantics`/`ConfigureDevices`),
  `.ffe` effect files and device images. The action-map family, `.ffe` files
  and device images return `DIERR_UNSUPPORTED`. `GetDeviceData` returns `DI_OK`
  with zero events, and `SetEventNotification` returns `DI_POLLEDDEVICE` but
  never signals the handle, so an app that waits on it without a timeout hangs.

### Tier 3 — hardware needed to be a daily driver

- **Power management (residuals):** SeaBIOS S3 (including NVMe/AHCI/NIC
  quiesce+resume and SMP AP park/resume) is live; UEFI/OVMF S3 resume is
  unproven (OVMF never re-enters the waking vector) and S0ix is untouched.
- **PCI config space is not restored after S3 (found 2026-12-21, a-pollers):**
  under SeaBIOS the wake resets the chipset, so the ECAM window is gone and
  every config read returns 0, vendor IDs included; the BARs are cleared too.
  The e1000 stays down after the wake (`S3 resume: controller did not come
  back`), which contradicts "NIC resume is live" above, and NVMe / AHCI
  config access runs into the same reads. Needs a PCI core save/restore
  (host bridge PCIEXBAR through 0xCF8, then BARs, command, MSI-X control)
  before the device participants resume. PROOF: `NIC_AFTER_S3=1 python3
  tools/test/e1000e-msix-smoke.py` passes (it fails today, in poll mode too).
- **S3 resume participants for xHCI, HDA, display, virtio-blk, SDHCI,
  USB4, the IOMMU and the TPM:** each now vetoes S3 (`VetoScope::S3Only`,
  `kernel/power/suspend_vetoes.cpp`), so UI Sleep refuses by name on any
  machine that has one. Lifting a veto needs a real prepare/resume pair:
  xHCI ring + port re-init, HDA CORB/RIRB + stream + codec restore,
  display mode-set restore, virtio-blk virtqueue re-init, SDHCI host +
  card re-init, USB4 NHI ring restore, IOMMU register save/restore, and a
  TPM participant that sends `TPM2_Shutdown(STATE)` (a new allow-listed
  command in `tpm_wire.h`) so the wake resumes with `Startup(STATE)`.
  Before the display veto is lifted, the class scan must become
  default-deny (veto any PCI function no participant claims). PROOF:
  `s3-cycle-smoke.sh` with the veto removed still resumes, and the device
  works after wake.
- **Chipset watchdog, default and coverage:** `watchdog=1` works on QEMU's
  i6300ESB and q35 TCO. Remaining: a soak that reads `watchdog:max_reload_gap_ms`,
  then on by default for A/B update boots; arming before the heartbeat
  starts; a bounded hold for the TCO while a panic writes its dump; the SMI
  handlers of real firmware; the TCO of Intel chipsets after ICH9 and AMD's
  SP5100 TCO. See [Hardware Watchdog](../drivers/Watchdog.md).
- **CPU power management — silicon proof and defaults:** P-state selection
  (`cpufreq=tune`), HWP / CPPC with an energy preference (`cpufreq=auto`) and
  C1 / C1E / C6 idle selection with wake by store are in tree. Remaining: a
  bare-metal run of each (package watts at idle against `idle=c1`; effective
  MHz and watts under one load against `cpufreq=auto`), the owner's decision
  whether `cpufreq=auto` becomes the default, AMD states below C1 (ACPI
  `_CST`), and stopping the tick on idle CPUs, without which no idle lasts
  longer than 10 ms.
- **Full-disk encryption (residual):** block-layer FDE volume integration
  (kernel CRB/AES-256-GCM policy tier landed in `tpm_crb_fde.{h,cpp}`).
- **Measured boot (residual):** the sealed baseline has not run against swtpm,
  and nothing has run against a physical TPM, `TPM2_Shutdown(CLEAR)` at
  power-off included (that one passes on swtpm). The TPM owner auth is empty,
  so another OS can undefine NV `0x018D0E02` (the baseline epoch counter). The cmdline `tpm.baseline=seal` no longer
  re-provisions over an existing counter; the re-seal is `tpm baseline reseal
  confirm` (admin, local console, password retyped on the hardware keyboard).
- **Secure Boot chain verification.**
- **Bluetooth / Touchpad / UVC / Printer / SDHCI / USB4 / Wired NICs / NPU
  (HW bring-up residuals):** freestanding protocol/driver stacks and host
  tests landed across Waves 19–23; physical radio pairing, USB PTP
  hardware binding, a laptop run of the I2C-HID touchpad driver, live USB isochronous/bulk camera/printer transfers,
  bare-metal NIC/SDHCI/USB4 silicon bring-up, Bluetooth `bt_host` SCO wiring +
  HFP audio bridge, Bluetooth UART ACPI serdev (`BCM2E*`/`OBDA*`/`INT33E*`) +
  LPSS/DesignWare HS-UART + UART vendor patch download + H:5 reliable link
  (H:4 legacy 16550 `btuart_link` + `bt_uart16550` landed), non-Realtek btusb
  firmware download (Intel `.sfi`, MediaTek WMT, Qualcomm rampatch, Realtek
  epatch v2 + config; Realtek epatch v1 download and btusb SCO isochronous
  transport landed), and fingerprint/sensors remain HW-gated.
- **Multi-monitor (residual):** extended / span desktop (per-head
  framebuffer + compositor outputs) and HPD + per-head modeset on real
  GPUs. (virtio-gpu multi-head mirror, topology hot-plug, `GET_EDID` and
  the Settings head list landed: see
  [Graphics Drivers](../drivers/Graphics-Drivers.md#virtio-gpu-multi-head).)
- **Real GPU engine-busy sampling:** periodic sampler for AMD `mmGRBM_STATUS`,
  Intel RC6/RING, and NVIDIA `NV_PGRAPH_STATUS` (virtual adapters must report
  NOT APPLICABLE, never 0%; requires bare-metal boot).

### Tier 4 — storage and filesystems

(DuetFS v9, scoped ext4/NTFS write, exFAT recursion + up-case + foreign RO,
TRIM/discard, multi-namespace NVMe, software RAID, `fs_watch`, SMB2/3 client,
disk quotas, and NFSv3 client have all landed — see owning pages under
`wiki/filesystem/` and `wiki/networking/`.)

- **Disk quota coverage.** Quotas work on FAT32 and RamVol, per uid ([VFS](../filesystem/VFS.md#disk-quotas)). Open: per-account limits (today a limit has an effect on uid 0, the system services, and on uid 65534, where it caps the data folders of all programs that users start, whichever account started them); DuetFS create / unlink hooks; per-file owners so refunds reach the right user and usage can be recounted (`GAP:` in `kernel/fs/quota_policy.h`).
- **Folder rename through the Linux and Win32 calls on FAT32.** Files renames and moves folders in place (`Fat32RenameDirAtPath`), but `rename(2)` and `MoveFile` on a FAT32 folder are refused: those callers check two paths, not the canary / persistence rules for every entry inside (`trash::DirMove` does). Give them that walk first.
- **Folder copies lose times and attributes; bounds.** A Files folder copy carries no timestamps or attribute bits (`GAP:` in `trash.cpp` above `TreeWork`), and copy / delete refuse trees deeper than 16 levels or folders with 128 or more entries. ImageView cannot open images from memory (RAM / DuetFS / Trash images open in HexView).
- **Notes save off the compositor lock.** `notes_persist.cpp` `SaveConfirmed` / `NotesSave` make FAT32 calls under the compositor lock, and those wait for the volume without a bound; while the Files worker holds the volume for a folder-tree copy / move / delete, Ctrl+S in Notes freezes every window until the job ends. Run the save on a worker like the Files job (or take a short bounded volume hold, which needs the save path's serial lines moved out of the hold); a single-file Files copy / move is also screened before the volume hold, not under it (`files.cpp` `TrashJobWorker`).
- **Memory-mapped file completeness (residual).** Past-EOF revocation ->
  `SIGBUS` landed in L11 (`PageCacheMappingCallbacks` + `truncate_seq` TOCTOU
  guard); COW-broken `MAP_PRIVATE` copies and write-leased pages stay intact
  across truncate (late past-EOF stores discarded at writeback, A-B22).
- **NFSv3 physical server integration tests** (loopback/wire transport landed).

### Tier 5 — networking

(TLS 1.3 + PSK/OCSP (mTLS is in `tls13.cpp` with host tests only; no kernel caller uses it), dual-stack IPv6 + NDP/SLAAC, and `http_pool` have landed; WireGuard is wired to a UDP transport (`wg up`, off by default; live interop against a reference peer and a two-node QEMU smoke are PROOF pending); DoQ, DoH, and mDNS are wired into name resolution (`resolver`: `.local` via one-shot mDNS, opt-in strict DoQ over real QUIC v1 / TLS 1.3 / X.509 (`resolver doq`), opt-in strict DoH, opt-in mDNS responder; AAAA in `NetDnsQueryA`, a boot-time TLS verifier for DoH, and live internet DoQ interop remain open); the RDP TCP listener exists, off by default, behind an access-key pre-handshake (server-side TLS/CredSSP and stock-client interop remain open) — see [Network Stack](../networking/Network-Stack.md) and [WireGuard](../networking/WireGuard.md).)

- **IPv6 deferred items:** MLD multicast and IPv6 fragment reassembly.
- **NAT + bridging.** (The firewall / packet filter and WPA3-SAE
  (`kernel/net/wireless/wpa3_sae.{h,cpp}`) have landed; `FwEvaluate` runs on
  the IPv4/IPv6 datapath. NAT: the engine and self-test exist, but it is not
  on the IPv4 datapath because `FwEvaluatePacket` has no caller — wire NAT
  into `stack.cpp` ingress/egress or call `FwEvaluatePacket` there. No bridge
  code exists in `kernel/net`.)
- **Wi-Fi depth** — roaming, the group key handshake (after an AP rekeys its
  GTK, broadcast frames are lost), scans that name the network to join in
  `ssid_filter` and profiles that remember a WPA3 network (until then a flood of
  32 or more stronger forged beacons can hide the WPA3 entry, and a WPA2-PSK
  fake of the same name collects a handshake) and first real hardware `WirelessDevice` driver
  (`ath9k_htc` HTC/WMI or `iwlwifi` live rings; software CCMP-128 default +
  GCMP-128 data plane, WPA3-SAE, and iwlwifi firmware load landed).
  (backlog: `ledger-roadmap:tier5-roadmap-claims-landed-features-open`,
  `net-wireless-bt:no-hw-wdev-driver`, `net-core:ipv6-ndp-miss-and-no-fragments`)

### Tier 6 — kernel hardening and quality

(Cancellable WaitQueue detach, `sync/spinlock` IRQ-safe self-deadlock fix,
`io_uring`, signed `.kpatch` kernel live patching, and PMU-backed sampling
profiler have landed — see [Live Updates](../tooling/Live-Updates.md) and
[Diagnostics](../kernel/Diagnostics.md).)

- **CET / shadow stacks, per-entry IBRS, KCFI:** compiler `-fcf-protection=branch`
  + per-task shadow stacks + `CR4.CET` enable (see "Intel CET enable" above;
  entry `ENDBR64` landing pads landed); per-entry IBRS; compiler
  `-fsanitize=kcfi` build flag enablement (freestanding `cet.{h,cpp}` and
  `KcfiRegistry`/`KasanShadowWindow` landed).
- **NUMA awareness (residual):** huge pages and memory compression (SRAT +
  SLIT distance-weighted balancing landed).
- **Real-time scheduling class & cgroup v2 enforcement (residual):** `cpu.max`,
  `memory.max`/`memory.high`, `io.max`, `SCHED_FIFO`/`SCHED_RR` in-band
  priority ordering (with PI RT-key inheritance, kernel-100 precedence, and
  950 ms / 1000 ms per-CPU RT budget), `LinuxCgroupOnTaskExit` with a lock-free
  zero-bound-charge fast path, and per-thread Linux signal masks landed in L11.
  Remaining residuals:
  `cpu.weight` proportional scheduling shares, `cgroup_linux.cpp` extended
  control-file (`io.max`/`memory.events`/`pids.events`) delegation filtering,
  cross-CPU RT push/pull migration, RT policy
  inheritance across `fork`/`clone`, and pre-attach thread accounting.
- **Checkpoint / restore (residual):** live multi-thread process
  freeze/rehydrate (`DKCP` codec, A/B VFS stream, and `SYS_CHECKPOINT_OP = 238`
  landed). Until it lands, `SYS_CHECKPOINT_OP` stores only a caller-supplied
  register record and payload; a save with no register record (a live-capture
  request, and so `checkpoint save <pid> <path>`) returns `-ENOSYS` /
  `Unsupported`.
- **env-monitor SCI arming vs the ~17 s headless auto-poweroff.** The
  `env-monitor` task (Normal priority) only gets CPU once the boot task winds
  down, which in a headless QEMU boot is about when a pre-existing automatic
  ACPI poweroff fires (see [Environment](../kernel/Environment.md) "Live-test
  caveat"). When it loses that race, `tools/test/env-powerbtn-smoke.sh` either
  never sees `[acpi/sci] armed` or sees it too late to land the button press,
  and SKIPs; CI sets `DUETOS_SMOKE_STRICT=1`, so the
  `tool-smokes (env-powerbtn-smoke.sh)` leg then fails (exit 2). Fix: find what triggers the auto-poweroff and stop it in
  the smoke boot, or arm the SCI before the boot task idles. PROOF: the strict
  leg passes on 10 consecutive CI runs.

### Tier 7 — the differentiator

(PE/ELF `|` interop pipelines over kernel `KPipe` landed.)

- **Hypervisor & AArch64 core (residual):** live `VMXON`/`VMRUN` ring-0
  execution; ARM64 on real hardware and the port of the rest of the kernel (a
  QEMU `virt` kernel with SMP, EL0, virtio and PCIe boots in CI; freestanding
  VT-x/AMD-V/EPT/NPT/VMM pieces landed).
- **Package manager & RDP (residual):** (backlog: `net-core:rdp-server-no-listener`)
  live network RDP transport (needs server-side TLS/CredSSP + certificate
  provisioning first; any listener ships off by default) and on-target
  `duet-pkg` remote HTTP/HTTPS fetch, Ed25519 detached signature verification,
  and TOML manifest/dep resolution (on-target `duet-pkg` v0.3.0-pinned now ships
  SHA-256-pinned `verify` and atomic local `install`; host `tools/pkg/`,
  authenticated RDP server, multi-user session switch, and AT-SPI/IME/locale
  stack landed).

### Standing rules for this backlog

- An item is done when its **PROOF** artefact runs, not when it compiles.
- Anything returning a constant carries `// STUB:`; real-but-limited carries
  `// GAP: <what> - <when>`. A present-but-lying export is worse than a
  missing one.
- Prefer extending an existing subsystem over adding one.
- Re-run `tools/test/pe-compat-survey.py` after Tier 1 items: it measures
  which real binaries each change actually unblocked, turning "what next"
  into a measurement instead of a guess.

### FAT32 - directory listing caps (open)

- Linux `getdents` / `getdents64` need a windowed readdir: today a dirfd opens
  through `DirSnapshotOpenFull` (whole directory, 4096-entry cap, a larger
  FAT32 directory fails to open). Needs a `d_off` that stays valid across
  windows (the raw record ordinal) and a refill under `win32_file_lock`
  (ledger FL-66).
- Fixed 32..64-entry caps in display/shell callers of the legacy
  `Fat32ListDirByCluster` (ledger FL-66).
- Each window refill re-walks the FAT chain from the directory start
  (quadratic in clusters for very large directories); a cluster hint in the
  cursor would fix it.
- Every identified FAT32 route write (`Fat32WriteAtSlot`) reads the file's
  directory record 2-3 more times than a bare overwrite: the entry resolve,
  the resolve inside `Fat32WriteInPlace` / `Fat32AppendAtSlot`, and the
  trailing `Fat32EntryAtSlot` for the caller's entry. One resolved
  `RecordLoc` passed down the nested calls would remove the repeats.

### exFAT - files above 65536 clusters cannot always be resized (open)

`kMaxChainClusters` limits growing, a shrink whose result is still longer,
and every resize of a contiguous file (it is converted to a chain first).
All of them refuse without writing. Loops are found by the cycle check in
`FindChainEnd`, so the limit could become the volume's cluster count.
Freeing a very long chain also writes cluster by cluster under the volume
lock; batch those writes first.

### FAT32 - an append costs more the longer the file is (open)

- `AppendAtLoc` (`fat32_write.cpp`) finds the tail by walking the chain from the
  first cluster on every call, one FAT sector read per 128 links, and a native
  `SYS_FILE_WRITE` appends 4 KiB at a time. With 4 KiB clusters each append to a
  48 MiB file reads 96 FAT sectors first; `pkg install` of 60 MiB took 360 s and
  465 s in two QEMU runs (first 14 MiB 40 s, last 14 MiB 105 s). Remember
  the tail (cluster number and index) with the open file or the slot identity,
  dropped by truncate, delete, rename and remount.
- The same walk gives up after 65536 clusters, so a file with 512-byte clusters
  cannot grow past 32 MiB.

### FAT32 - leaked-cluster reclamation and Linux write(2) extend (open)

- `Fat32LeakUnpublished` (`fat32_write.cpp`): clusters leaked after an
  unknown-status failed write are never reclaimed online; needs a mount-time
  reachability scan (ledger FL-64).
- Linux `write(2)`/`pwrite(2)` on a slot-identified FAT32 fd (`syscall_io.cpp`)
  should use `Fat32WriteAtSlot` so a racing truncate extends instead of EIO
  (ledger FL-65).
- `Fat32ReleaseChain` (delete, shrink) frees one cluster at a time, four disk
  commands each, and stops after 65536 clusters. `WriteFatExtents` can free whole
  runs, as `FreeClusterChain` does; keep "leak from the first unreadable link on"
  and the flush before the first freed entry.

### KASLR on the supported GRUB/Multiboot2 boot path

- **Residual:** the kernel image is slid only when the experimental UEFI
  direct loader (`boot/uefi/main.cpp`) hands off with `kDuetosUefiBootMagic`.
  The release ISO and installer boot through GRUB + Multiboot2, where
  `KaslrGetKernelSlide()` is 0. Either make the kernel self-relocate from
  its Multiboot2 entry, or promote the direct loader to a required CI gate
  (full-handoff smoke) and ship it.
- **Owner:** `kernel/security/kaslr.cpp`, `kernel/core/boot_bringup.cpp`,
  `boot/uefi/`.

### diff-boot-smoke: Bochs row D (added 2026-12-19)

- The QEMU rows A-C of `tools/test/diff-boot-smoke.sh` gate the job. The Bochs row D (`bochs-smoke.sh`) is advisory because the kernel cannot finish a boot there. The start-up faults are fixed (2026-12-22: Bochs 2.7 in CI exited on an unknown `$TERM`; 2.8 also aborted without a sound card), and the kernel now runs until `AcpiInit`, which panics with "no ACPI RSDP tag": SeaBIOS as packaged by Ubuntu provides no ACPI tables under Bochs. Of the ROMs in Ubuntu's `bochsbios` 2.8, `BIOS-bochs-latest` triple-faults before GRUB and `BIOS-bochs-legacy` stops at GRUB's graphics mode. Find a ROM that boots and provides ACPI, and shorten the run (the debug kernel needs about 6 minutes to reach `AcpiInit`; the row is cut after `DUETOS_BOCHS_TIMEOUT`, 90 s), then flip row D to `advisory=0` in the `ROWS` table and in `tools/test/test-diff-boot-gate-contract.py`. Exit: row D rc=0 with a canonical set equal to rows A-C on 10 consecutive main runs. Delete this item.

### Integer-UBSan: latent `i-- > 0` loops (added 2026-12-19)

- `for (u32 i = n; i-- > 0;)` wraps `i` once when the loop finishes, which the `-fsanitize=integer` family reports. The bringup boot of `x86_64-debug-san` is clean (gated by `tools/check-ubsan-reports.py`); these sites run only in other profiles or on rare paths and are not yet rewritten as `for (u32 r = n; r > 0; --r) { const u32 i = r - 1; ... }`: `kernel/crypto/bigint.cpp`, `kernel/fs/fat32_write.cpp`, `kernel/fs/installer_rollback.h`, `kernel/fs/system_volume.cpp`, `kernel/mm/slab.cpp`, `kernel/net/bluetooth/smp_crypto.cpp`, `kernel/subsystems/win32/registry.cpp` (find them with `git grep -nE '[a-z]+-- > 0u?;' -- kernel`), and the `ipc`/`sysv_ipc`/`sock_iocp`/`thread_syscall` deadline helpers that still spell `static_cast<i64>(now - deadline) >= 0` (use `util::CounterReached` from `kernel/util/wrap_arith.h`). Exit: a multi-profile `x86_64-debug-san` sweep reports zero. Delete this item.

### AArch64 early-memory follow-ups

- AArch64 unmap primitive (`AsUnmap`): a failed `SysMmap` leaves its partially mapped pages mapped and charged until exit (`// GAP:` in `kernel/arch/aarch64/hw/user.cpp`).
- aarch64: per-thread TPIDR_EL0 (EL0 TLS): `AArch64ContextSwitch` (`kernel/arch/aarch64/context_switch.S`) does not save or restore TPIDR_EL0, so EL0 TLS is unusable and a value one EL0 thread writes is visible to the next EL0 thread scheduled on that CPU (a cross-process channel). Fix: save/restore it in the reserved `+0x68` slot of `ThreadContext`, zero it for new threads, define fork/clone inheritance (fork inherits; a set-TLS syscall sets it) and add an EL0 proctest where two processes' values survive repeated yields on one CPU; then remove the GAP in `context_switch.S` and the README Known-gaps clause.
- `kBootInfoFlag` truncation bit: the UEFI loader cannot tell the kernel its memory map was cut (`// GAP:` in `boot/uefi/main.cpp`).

### Authenticated time and AEAD CryptoAPI (LSEC-sec-crypto)

- Authenticated time: SNTP is unauthenticated, so a forged step within `kNtpMaxStepSecs` (48 h) of a plausible RTC still lands (`// GAP:` in `kernel/apps/settings_datetime.cpp`). Fix: NTS (RFC 8915) over the in-tree TLS stack, or agreement across at least three SNTP servers. The release floor (`kernel/time/realtime_floor.h`) is a hand-bumped constant; bump it at every release, never backwards.
- bcrypt AES-GCM / CCM (`BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO`) and `BCRYPT_BLOCK_PADDING` (PKCS#7): currently refused with `STATUS_NOT_SUPPORTED` (`// GAP:` in `userland/libs/bcrypt/bcrypt.c`).
- KDF cheap profile gate: `kBootSelfTests && IsEmulator()`. The published `duetos-debug.iso`, `duetos-debug-fast.iso` and `duetos-release-audit.iso` all build with `DUETOS_BOOT_SELFTESTS=ON`, so installing one under KVM, VMware or Hyper-V persists the 16 MiB / t=2 Argon2id floor and 1000-iteration PBKDF2 records (GAP). They are re-hashed on the first login under a production image (`PasswordHashBelowDefaults`). Fix: narrow the gate to TCG only or to the auth self-test window.
- NTP residuals (LSEC-sec-crypto): the era pivot plus `NtpStepAllowed` runs when the time is applied, not in `NtpOnUdp`, so an on-path responder can win the race with a far-future reply and the genuine answer to that query is lost (one-shot, fail-closed denial of service). When the RTC is below the release floor `NtpStepAllowed` accepts anything up to floor+2^32 s (about year 2162); later SNTP steps are then outside 48 h, so the clock stays wrong and certificates read as expired until an admin sets it by hand. Neither is a trust bypass.

### Win32 userland follow-ups (LG-win32-userland-libs, added 2026-12-19)

- **32-bit C++ runtime leftovers (c-pe32-cxx).** Catching works (`duet_cxx_frame32.h`); still missing around it: `vcruntime140_32` exports no `__RTDynamicCast` / `__RTtypeid`, so a program using `dynamic_cast` or `typeid` binds them to the unresolved-import stub, which ends the process with `0xDEAD0042`; `terminate` handlers are never called (`__std_terminate` exits with code 3); an uncaught C++ exception ends the process without asking `SetUnhandledExceptionFilter`; `kernel32_32` lacks what the static CRT of a /MT program calls at start-up (`FlsAlloc`, `FlsFree`, `FlsGetValue`, `FlsSetValue`, `InitializeSListHead`, `EncodePointer`, `DecodePointer`, `FindFirstFileExW`, `FindNextFileW`, `GetConsoleOutputCP`). With those ten supplied by a shim, an MSVC /MT build of `pe32_cxxeh` passes on DuetOS. Exit: that build passes without the shim, and a `dynamic_cast` case is added to the fixture.
- **Remaining name narrowing.** These still mask UTF-16 code units with `& 0xFF`, or put `?` in their place, so distinct names can alias. Known name and path sites: the registry key and value names in `ntdll_reg.c` and `ntdll_token.c` (`tok_reg_resolve`, used by `NtCreateKey`), where a create, set or delete can reach another key or value; `user32.c` (the `LoadImageW` `LR_LOADFROMFILE` path and `RegisterClassW`); `ws2_32.c` (`ws2_w2a`), `wininet.c` (`wininet_w2a`) and `vcruntime140.c` (`__vcrt_GetModuleHandleW`). The list is not exhaustive; `git grep -nE '\(char\) ?\(.*& ?0x[Ff][Ff]u?\)' -- userland/libs` and a search for `: '?'` show the candidates. Route them through `Win32WidePathToNarrow` / `Duet32WideToAscii` and fail on a code unit above 0xFF.

- **File names: what still differs from Windows (win-answers).** `kernel32`, its PE32 form, the C runtimes and `shlwapi` share one resolver (`duet_win32_path.h`; [Win32 Surface Status](Win32-Surface-Status.md)). Left, each with a `// GAP:` in the code: no `NUL`, `CON` or other device can be opened by name (the kernel needs a null device for Win32); `D:name` starts at the root of D: when another drive is current (no `=D:` variables); a current directory of more than 127 characters does not reach the PE32 `kernel32` or the C runtimes, and `CreateProcess` without a directory of its own fails with 206 while it is set (longer slot in the proc-env page); `FindFirstFile` refuses names of 64 characters and more, and listings cut them (`Win32DirEntryReport`); `GetTempFileName` does not create its file; `SYS_DLL_LOAD_FROM_PATH` takes a DLL of the same name from `/lib` before the one a full path names beside the EXE. `NtCreateFile` and the other file calls of `ntdll` refuse a name relative to a `RootDirectory` handle. `LoadImage` from a file in `user32.c` hands the kernel the name as it is, so it opens nothing with a drive letter: move it to the shared header.

### ResourceDomain frame + tick charging

- Spawn budgets are clamped per process (`ProcessDeriveSpawnBudgets`), so a spawn tree's aggregate frames and ticks still grow with fan-out. Charge frames and ticks to the spawn-tree ResourceDomain (touches `AddressSpaceMapUserPage` and the scheduler tick charge). `// GAP:` in `kernel/proc/process.cpp` and `kernel/syscall/syscall.cpp`.

### Mass-overwrite guard: ask before the kill, and count a process tree

- New files no longer trip the guard ([Attack Simulation](../security/Attack-Simulation.md#mass-overwrite-guard--canary-wall)). It still kills ordinary work that looks the same as an attack: moving more than 8 files to another volume at over 16 MiB/s, and rewriting or appending to one existing large file that fast (a disk image, a database, a resumed download). Two more need no old content over the cap, only new bytes above it in the same window: copying or unpacking over more than 8 existing files (`O_TRUNC`, `CREATE_ALWAYS`), and deleting more than 8 of the program's own temporary files (an unlink counts whoever made the file). Pause the program and ask the signed-in admin; kill when nobody can answer.
- The windows belong to one process. A program that writes the copies in one process and deletes the originals in another is not caught, and one that forks a child per 16 MiB never was. Charge the spawn tree's ResourceDomain.
- A handle counts its file once. A cut through a Linux descriptor that was opened for writing in an earlier window, or inherited from the process that opened it, is not counted in the window (or process) where it happens; at most 16 descriptors per process. Win32 handles have the same gap (`GuardState::ExistingCounted` outlives the window, `kWin32HandleCap` is 16): write one byte through each handle, wait for the next window, cut every file to nothing, which is not counted again and turns the handle `Fresh`, and write the new content as new data. A count per distinct file and window would close both.
- Bytes stored through a shared file mapping (`linux_file_mmap.cpp`) are not counted; opening the file for writing is.

### Cgroup tree mutation by kCapDebug holders

- `mkdir`/`rmdir` under `/sys/fs/cgroup` admit any `kCapDebug` holder (`CanMutateCgroup`), so a developer-role debugger can fill the 32-node pool with empty cgroups or remove an empty cgroup a supervisor prepared. Limit writes and `cgroup.procs` are already narrowed by `ProcessMayDebug`; narrow `mkdir`/`rmdir` the same way (members of the parent subtree) or give the debugger a per-domain node quota. `// GAP:` at `CanMutateCgroup` in `kernel/subsystems/linux/cgroup_linux.cpp`.
- A limit write on a cgroup with no live member passes `CallerMayLimitCgroup`, so a `kCapDebug`-only holder can pre-set `pids.max`/`memory.max`/`cpu.max` on an empty cgroup a supervisor made and fills later. Record the creating domain on the cgroup node (`kernel/proc/cgroup.h`) and refuse limit writes on a cgroup the caller did not create. The member check and the write (limit or `cgroup.procs` attach) are also two critical sections; do both under one cgroup-table visit once the node carries what the check needs. `// GAP:` at `CallerMayLimitCgroup` and `CallerMayPopulateCgroup`.
- Linux IPC pools: one scope may hold `kLinuxIpcPerScopeObjectCap` (4) of each 8-slot shm/sem/msg/mq pool, so two cooperating scopes (two separately launched apps, or processes on the `MakeProcessFallbackNamedScope` fallback) can still exhaust a family for everyone. Grow the pools or charge objects to a per-user quota. `// GAP:` in `kernel/subsystems/linux/linux_ipc_scope.h`.

### Foreground grant minted only for user-action launches

- `ProcessCreate` mints the one-shot foreground grant for every spawn by a kernel task and every child of a `kCapInput` holder, so a process (re)spawned while the user is idle can take the foreground once. Carry a launch-context token on user-action spawns (Files, desktop, shell, launcher) and mint from it; the same token gives the child of a foreground untrusted parent its grant. `// GAP:` in `ProcessCreate` (`kernel/proc/process.cpp`).
- Crypto KDF result checks (LG-crypto-kat-ct): `Pbkdf2HmacSha1/256` and `HkdfSha256Extract` return `bool` but are not `[[nodiscard]]`, and these callers ignore it: security/password_hash.cpp (create/verify/migrate paths), net/drsh/drsh_auth.cpp, net/tls13.cpp, net/wireless/wpa3_sae.cpp, and `WpaPmkDerive` (void cast). Today the verify paths pre-check iterations and nulls so nothing is exploitable; add `[[nodiscard]]` and make each caller fail closed (a dropped pre-check would otherwise compare an uninitialised buffer). Once callers check results, latch a failed HKDF boot KAT like `RsaPrimitiveTrusted` in rsa.cpp (HkdfSha256Extract/Expand return false) with a forced-failure host test (`GAP` in hkdf.cpp).
- tls13.cpp HKDF-Expand fallback (L12): `kernel/net/tls13.cpp` (about lines 193-223) keeps a hand-rolled HKDF-Expand for info > 256 and a stale comment about `HkdfSha256Expand`'s 256-byte cap. `HkdfSha256Expand` now has no info limit, so delete the fallback and call it directly.
- Table-based AES on secret keys: `kernel/net/wireless/eapol.cpp` (about lines 50-88, KCK S-box lookups, L12) and `userland/libs/common/duet_aes.h` (used by bcrypt.dll and the CryptoAPI core, LSEC-sec-crypto) still index an S-box by secret data (cache-timing). Move eapol.cpp onto `crypto/aes.cpp` + `aes_cmac.cpp` (host targets and fuzz Makefile need the sources added); duet_aes.h is userland C and needs its own constant-time AES. Also tracked in `docs/handoff/deep-pass-2026-12-10-ledger.md`.
- IOMMU REQUIRE bypass (LG-iommu-hardening): under DUETOS_IOMMU_REQUIRE, `iommu=off` or the `hw-safe=1` default still takes the skip branch in boot_bringup.cpp before the firmware-table verdict, and an absent or checksum-hidden DMAR leaves the vendor None (unprotected boot). Fix: make the skip branch fail closed under REQUIRE and checksum-validate the DMAR in AcpiFindTablePhys consumers. Also: AMD strict + FAULT_PROBE iommu-smoke fails at base and HEAD (untracked until now).
- Job-terminate recheck (S22 residual): `SysJobTerminate` and `sched::SchedTerminateJob` kill foreign members without re-checking `kCapDebug`, so membership acquired while a (time-limited) `kCapDebug` lease was live outlives revocation, and job inheritance extends it to the target's future children. Record foreign members at assign time and recheck at terminate. Also update the `SYS_JOB_ASSIGN` row in `abi/native_syscalls.json` (it still declares no capabilities and no handle argument) and regenerate.
- int 0x2E NT gate (S29 residual): `nt_dispatch.cpp` is not installed in the IDT and passes the raw NT-ABI frame to `SYS_NT_INVOKE`, which expects the NT number in rdi and arguments in rsi/rdx/r10/r8, so the gate would dispatch with shifted arguments. The `thunks_table.inc` Nt/ZwSetInformationThread rows still map to `kOffReturnStatusNotImpl` (the ntdll facade is the live path).

### FAT32 trust boundary follow-ups (LG-fat32-trust-boundary)

- S14: the owned registry is seeded and enforced at the first FAT32 probe. Remaining: the seed adopts any non-RAM, non-USB disk present at that probe whose volume id and label look like DuetOS, not only volumes DuetOS formatted or installed; it needs an unforgeable binding (for example a sealed install record).
- S10 for the other readers: `Fat32ReadAt` and `Fat32ReadFileStream` (`kernel/fs/fat32_read.cpp`) still read a stale snapshot's first cluster and size with no slot identity recheck; both feed process loading (`kernel/proc/spawn.cpp`). Apply the same Fat32TrackResolve/Fat32RecordLoad recheck `Fat32ReadFile` does.

### Vulkan dynamic state and descriptor copies follow-ups (LG-vulkan-d2d)

- U22 stencil dynamic state: `VkCmdSetStencilCompareMask/WriteMask/Reference` (`kernel/subsystems/graphics/graphics_vk.cpp`) drop their values although the rasterizer reads `StencilOpState`. Carry the values in `CmdRecord` and apply them at `CmdOp::SetStencilState` replay with a host test. Depth bias, blend constants, line width and depth bounds also drop values (no rasterizer consumer yet).
- Ring-3 descriptor copies: add a `kVkOp` for `VkCopyDescriptorSet` so `vkUpdateDescriptorSets` in `userland/libs/vulkan_1/vulkan_1.c` stops dropping `pDescriptorCopies` (`// GAP:` there).
- Ring-3 swapchain image tracking (triage-B B56 for apps): `vkAcquireNextImageKHR` in `userland/libs/vulkan_1/vulkan_1.c` hands out `next_index` round-robin even when the app still holds that image, ignores `timeout` and never returns `NotReady`/`Timeout`, and `vkQueuePresentKHR` accepts an index that was never acquired (GAP there). Add an acquired mask to `dv_swapchain_rec` matching the kernel `VkAcquireNextImageKHR` (set on acquire, required and cleared on present, `NotReady`/`Timeout` with every image held) with a host test. The kernel acquired bitmask covers kernel-only scanout swapchains (boot self-test caller) only.

### `duetos-vmm`: PCI bus model + vPCI passthrough (handoff section 4 Route B, step 2)

- **Blocked on Route B feasibility gate** (see [Windows-VMM.md](../tooling/Windows-VMM.md#pci-and-device-assignment-route-b) and [Hardware-Passthrough.md](../tooling/Hardware-Passthrough.md#route-b)). On Windows 11 Pro build 26200 (client SKU), SDK `10.0.26100.0` and `WinHvPlatform.dll` expose all 7 vPCI exports, but Hyper-V DDA cmdlets are absent (DDA is officially Windows Server-only).
- **Opening gate for step 2:** once a host records `api=complete` and `dda=dismount-ok` via `tools/vmm/probe-vpci.ps1 -DismountLocationPath ...`, step 2 begins with a throwaway-partition `WHvAllocateVpciResource` + `WHvCreateVpciDevice` trial and records its `HRESULT`. Do not build the PCI bus model unless that trial returns `S_OK`.
- **Scope once unblocked:** ECAM config space + ACPI `MCFG` table in `tools/vmm/src/acpi.*`, BAR sizing, MSI/MSI-X delivery, `vmm-tests` coverage for config read/write and BAR sizing, then vPCI passthrough of one spare device.

### Native service daemons (`displayd`, `execd`, `serviced`) — missing kernel surfaces

`SYS_SERVICE_ENDPOINT_OP` (227) is live, but all three userland system daemons remain intentionally DORMANT (`DUET_SERVICE_READINESS_REASON_DORMANT_INGRESS_UNAVAILABLE`, DP-23) until their domain-specific kernel surfaces land (`// STUB:` in `userland/native-apps/{displayd,execd,serviced}/*.c`):

- **`displayd`:** revocable `DisplayMaster` hardware/compositor lease and transferable surface/input KObject kinds.
- **`execd`:** sealed `SourceImage` and `LoadPlan` KObject kinds in `duet_kobject_type` plus replay-ledger commit wiring (`kernel/loader/execd_protocol.h` forbids inlining 18 KiB `LoadPlan` payloads over the 4 KiB endpoint frame cap).
- **`serviced`:** authenticated `LifecycleBroker` manifest-snapshot, lifecycle-event, and reconciliation command ingress replacing the process-private `kDormantManifest` fixture.

### Start menu and shell chrome follow-ups (fx-shell)

- **File search beyond the main drive.** The start menu and the Quick Launcher find folders and files of `/duetfs` by name (`drive_index.{h,cpp}`: 32 names, breadth-first, refreshed once a second by the UI ticker). FAT (`/disks/...`) and ramfs names are not indexed and `FilesOpenPath` cannot walk to them; file contents are not searched. Needs a per-volume index and a Files entry point that takes a path on any volume.
- **Recently used and pinned apps are not persisted or editable.** The recent list (`DuetStartMenuState::NoteLaunched`) lives for one boot; the pinned set is the fixed `kAeroStartPinnedApps`. Persist both in `SESSION.CFG` and add a pin / unpin gesture.
- **Switch to TTY has no pointer path.** The classic Start menu's SYSTEM submenu carried it; it is Ctrl+Alt+T only now.
- **Aero start menu still has its own app list and executor** (`AeroStartMenuState`, `ExecuteAeroStartAction`) beside the Quick Launcher catalog the Duet start menu uses; its "Recent & open" section lists hidden boot-time app windows as open and hands their titles to `FilesOpenPath` as if they were paths (refused with a toast). Move it onto `QuickLauncherCoreState` too, so those rows focus their window.

### Web scripts: short numbers with an exponent (s-js-depth)

- `ParseNumberText` in `kernel/web/js/convert.cpp` does one soft-float operation per unit of a decimal exponent, up to about 45 for a text of four characters such as `1e37`. `JSON.parse` of a long list of such numbers takes about seven times as long per step as plain digits (218 against 31 ms per 100,000 steps on the build host). Scale by a table of powers of ten instead.

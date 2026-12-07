# Daily-Driver Readiness — Gap Audit

> **Audience:** project planners, contributors picking the next slice,
> anyone asking "could I run this on my laptop next month?"
>
> **Maturity:** living document; refresh when a row lands or a new
> gap is found

This page consolidates the user-visible gaps between today's
DuetOS and a state where a non-developer could install it on a
commodity laptop and use it as their primary OS. It is a digest
of [`Roadmap`](Roadmap.md) and the wider wiki, organised by
"what stops the box being usable in normal life" rather than by
subsystem.

If a row here lands, **delete it from this page** in the same
commit and update [`Roadmap`](Roadmap.md) (delete or shrink its
section) and the relevant subsystem page.

---

## Tier 0 — install + persistence (without these you cannot actually use the OS)

| Topic | Today | What's needed | Roadmap row |
|-------|-------|---------------|-------------|
| **Disk installer — orchestration + boot staging (not yet self-booting)** | `install <handle> INSTALL [--duetfs]` lays down a 3-partition GPT (ESP / system / crash-dump), formats the ESP as FAT32 and the system as FAT32 (default) or DuetFS (`--duetfs`, writing `/etc/installed` + `StageBootArtifacts` + `GrubCfgGenerateWithRoot` in Wave 14), writes `/esp/boot/grub/grub.cfg`, stamps the **experimental** direct-loader `BOOTX64.EFI` at the UEFI removable-media filename, optionally stages an `.incbin`-embedded kernel ELF when `DUETOS_INSTALLER_KERNEL_EMBED=ON`, and mounts `/esp` + `/system`. Admin-gated; literal `INSTALL` confirmation token. Pure-math `PlanLayout` self-test runs every boot. Separately, `tools/image/build-removable-media.sh` creates a regular-file-only GPT/FAT32 image with standalone GRUB at the UEFI removable path; `tools/test/removable-media-boot-smoke.sh` boots that artifact through OVMF to `bringup-complete`, and `tools/test/uefi-smoke.sh` boots the direct UEFI+KASLR loader (`T5-03`, Wave 10) under OVMF. The in-OS installer still does not stage supported GRUB BIOS/EFI binaries onto an arbitrary target disk for real-hardware self-boot. | Install the same verified GRUB artifacts from the in-OS installer (or promote the direct UEFI loader as the primary bare-metal boot path after hardware validation). Add a reviewed Secure Boot signing/shim chain before claiming boot on machines that enforce Secure Boot. | In progress |
| **Writable native FS** | DuetFS shipped with the full write surface: `duetfs_write_at`, `duetfs_create_path`, `duetfs_unlink_path`, `duetfs_truncate`, `duetfs_link`, `duetfs_create_symlink`, `duetfs_rename`, multi-block `DDIR` directories & `DEXT` indirect extents, journaled CoW writes (`duetfs_journal_apply` / `duetfs_journal_state`), multi-block CRC table (up to 128 MiB), AES-XTS sector encryption + Argon2id KDF, LZ4 compression, and snapshots. Wave 14 moved `DuetFsSelfTest` off-stack (removing the emulator/debug skip), added `DiskMountRegistry`, and wired `root=duetfs` boot-root pivot (`ResolveRootPivotTarget` + `SeedBootRootLayout` + `VfsPivotGlobalRoot`, verified in QEMU SMP=4/4). FAT32 (per-volume `VolumeLockState` locks in Wave 14), ramfs/RamVol, DuetOS-owned NTFS (T7-04, Wave 7), DuetOS-owned journal-free ext4 (Wave 10), and DuetOS-owned exFAT (Waves 8–9; foreign RO + Up-case Table in Wave 11) are writable; foreign NTFS/ext4/exFAT remain strictly read-only. | Load the kernel image itself directly from a DuetFS partition in GRUB rather than staging the kernel on the FAT32 ESP and pivoting via `root=duetfs`; real-hardware persistence soak. | Filesystem → DuetFS follow-ups |
| **System updater** | **Core signed A/B updater landed (Wave 14).** `kernel/fs/updater.{h,cpp}` implements `DUPK` v1 packages with domain-separated SHA-256 commitments + RFC 8032 Ed25519 signature verification, anti-rollback epoch tracking in `kernel/fs/boot_slot.{h,cpp}`, fail-closed stage-first inactive-slot replacement, and the `update` shell command (`tests/host/test_updater_wave14.cpp`). | Offline HSM signing root / key-rotation ops, network fetch integration, and real-hardware A/B reboot + rollback verification. | End-user features → System updater |
| **ACPI S5 / soft-off** | `AcpiShutdown()` parses both `Name(_S5_, Package(...))` AND `Method(_S5_) { Return(Package(...)) }` shapes via `AmlReadS5`; the QEMU path + consumer firmware that defines `_S5_` as a method both reach the PM1 control register write. `AcpiShutdown` runs `\_PTS(5)` + `\_GTS(5)` through the AML interpreter (`AcpiRunSleepPrep`) **before** the PM1 SLP_TYP/SLP_EN write, and selective namespace-guided GPE enable + EC `_Qxx` dispatch are wired. Multi-CPU S3 AP park/resume landed in Wave 15 and passes live QEMU SeaBIOS (`tools/test/s3-cycle-smoke.sh` `s3test=smp`). | OVMF UEFI S3 waking vector + S0ix; real-hardware soft-off/S3 validation pending (no HW in CI). | End-user features → ACPI S5 / soft-off |

## Tier 1 — basic hardware support (without these the laptop is unpleasant)

| Topic | Today | What's needed | Roadmap row |
|-------|-------|---------------|-------------|
| **Audio playback & capture** | DMA-coherent BDL + PCM output ring + HDA DMA Position Buffer (`DPLBASE`/`DPUBASE`, `SD_LPIB` fallback), HDA `StreamDirection::Input` capture ring (`SYS_AUDIO_READ` 235), per-PID multi-producer software mixer (`WritePcmForOwner` + LRU eviction), USB Audio Class 1.0/2.0 descriptor/PCM ring + `AudioOutputBackend::UsbAudio` fallback to HDA (`kernel/drivers/usb/usb_audio.{h,cpp}`, Wave 19), and freestanding DSP format conversion/resampling/gain mixing across `xaudio2_8`, `mmdevapi` (`IAudioCaptureClient`), `winmm`/`winmm_32`, and `dsound`; QEMU smoke verifies codec routing + DMA LPIB advancement + `[usb-audio-selftest]` every boot. | Real-hardware audible & microphone capture validation (no HW in CI); real isochronous USB-audio HW validation and HDMI/DP audio. | Drivers → Audio; Track 12 → T12-03 |
| **Wi-Fi on real hardware** | Data + control tier complete (parsers, 4-way handshake, MLME/WDEV state machine, ring scaffolds, AES key wrap, firmware envelope verification). All exercised by self-tests; libFuzzer corpus clean. NIC MMIO paths still log "mmio_virt is null". | Real-hardware verification cycles (recommended: AR9271/AR7010 `ath9k_htc` USB first, then Intel iwlwifi). IRQ wiring on per-vendor MSI/MSI-X. iwlwifi TFD descriptor build / doorbell / per-RBD data buffers. Installer integration for offline firmware kit. | Drivers → Wireless; End-user features → Network Status |
| **Bluetooth** | HCI command/event packet parser (`bluetooth.{h,cpp}`), `btusb` ACL/LE scan+connect transport, L2CAP B-frame/K-frame + signaling mux, TS 07.10 RFCOMM (`0xE0` FCS, PN/MSC), ATT/GATT Battery (`0x180F`) + HOGP (`0x1812` LE HID binding), and AVDTP v1.3 + SBC A2DP (`kernel/net/bluetooth/`, Wave 19). | Serial UART (`btuart`) transport driver and real-hardware Bluetooth adapter pairing/audio validation (no HW in CI). | Drivers → Bluetooth |
| **Battery + suspend** | ACPI EC driver (`kernel/acpi/ec.{h,cpp}`) discovers ports via ECDT -> PNP0C09 `_CRS` -> `0x66`/`0x62` fallback, registers the EmbeddedControl region handler, and dispatches `<ec_dev>._Qxx` / `\_GPE._Qxx` queries; `kernel/acpi/acpi_power.cpp` decodes `_STA`/`_BIF`/`_BST`/`_PSR`/`_LID`; selective GPE arming enables known `_Lxx`/`_Exx`/EC GPEs; NVMe/AHCI/Net drivers implement zero-`MapMmio` S3 `PowerSuspendRegister` prepare/resume hooks; and Wave 15 added full SMP S3 AP park/quiesce & INIT-SIPI-SIPI resume (verified live under QEMU SeaBIOS `s3test=smp`). QEMU (no power AML) falls back to the SMBIOS heuristic. | OVMF UEFI S3 waking vector + S0ix; real-hardware battery/EC/S3 validation pending (no HW in CI). | Drivers → Battery + ACPI suspend |
| **Brightness / Fn-keys** | ACPI path + full UI/hotkey/shell wiring landed: `AcpiBacklight{Levels,Get,Set}` (`kernel/acpi/acpi_power.cpp`) feeds `kernel/drivers/power/backlight.{h,cpp}`, the interactive Brightness section in Settings → Display (`kernel/apps/settings_display.cpp`, honest `ACPI _BCL` vs `No ACPI _BCL` status), `Ctrl+Alt+F5`/`F6` hotkeys, and the `brightness` shell command. | Per-vendor *register* backlight (Intel/AMD PWM, vendor WMI) for laptops that do brightness outside ACPI `_BCM`; real-hardware verification. | Drivers → Brightness |
| **Multi-monitor / hot-plug display** | Single linear framebuffer; mode set at boot via Bochs VBE. EDID parser landed; hot-plug detection missing. | Per-vendor GPU drivers + mode-set negotiation. | Drivers → Multi-monitor |
| **Real GPU acceleration** | AMD/NVIDIA/Intel probe + register peek; D3D11/D3D12/Vulkan all fall back to a software rasterizer. | Per-vendor command-ring submission (Intel RCS, AMD CP, NVIDIA GSP). | Win32 → DirectX backends; Drivers → GPU |
| **Printer / Webcam** | UVC 1.1/1.5 VC/VS descriptor + probe/commit + payload header parser (`kernel/drivers/usb/uvc.{h,cpp}`), USB Printer Class `0x07` IEEE 1284 Device ID + status/queue driver (`kernel/drivers/usb/usb_printer.{h,cpp}`), and RFC 8010/8011 IPP v1.1/2.0 binary codec (`kernel/net/ipp.{h,cpp}`, `[uvc-printer-ipp-selftest] PASS`, Wave 20) landed. | Live xHCI isochronous video stream + bulk printer USB transport and real-hardware camera/printer validation (no HW in CI). | Drivers → Bluetooth / Printer / Webcam |
| **High-DPI USB mouse** | Descriptor-driven decoder ships and is wired through xHCI bring-up; boot-protocol fallback works. | Real-hardware verification with a high-DPI 5-button + wheel + AC-Pan device. | Drivers → USB mouse |

## Tier 2 — common application paths (without these third-party software can't run)

| Topic | Today | What's needed | Roadmap row |
|-------|-------|---------------|-------------|
| **Structured Exception Handling & C++ EH** | **Landed & verified (x64 SEH + C++ EH FH3/FH4 + PE32 SEH3/SEH4).** Unwinder (`RtlCaptureContext` / `RtlLookupFunctionEntry` cross-module via `SYS_MODULE_BASE_BY_VA` / `RtlVirtualUnwind` / `RtlCaptureStackBackTrace`) plus kernel-fault → user dispatch: ring-3 #DE/#OF/#BR/#UD/#GP/#PF/#MF/#AC/#XM map to exact Microsoft `STATUS_*` codes (including x87 FSW/FCW & SSE MXCSR decode to exact `STATUS_FLOAT_*`, Wave 9) and resume at `ntdll!KiUserExceptionDispatcher` → VEH → `__C_specific_handler`/`RtlUnwindEx`/`RtlRestoreContext`. Verified live by `seh_pe`, `seh_try_pe`, **`cxxeh_pe` (8/8 subtests across FH3 + compressed FH4 incl. nested/cross-function `throw;` rethrow, `[cxxeh] RESULT PASS` in `smoke=pe-hello`)**, and **`pe32_seh` (i386 SEH3 + XOR-cookie SEH4 in `smoke=ring3`, Wave 7)**. | Incremental C++ EH extensions only: non-trivial copy-constructor catch objects and `ESTypeList`. | Track 6 → C++ EH (T6-05, complete) |
| **Win32 synchronization (V8/Chrome thread-pool)** | **Landed (incl. cross-process futex, Wave 15).** Address-keyed wait is real end-to-end: kernel `SYS_WAIT_ON_ADDRESS` / `SYS_WAKE_BY_ADDRESS` futex keys on physical frame + page offset (`AddressSpaceLookupUserFutexPage`) so both in-process and cross-process shared-section waits wake cleanly (`tests/host/test_win32_iocp_futex_wave15.cpp`); true multi-reader/single-writer `SRWLOCK` (`userland/libs/common/duet_srwlock.h`), condition variables (`SleepConditionVariableCS` / `SleepConditionVariableSRW` incl. shared mode), and `InitOnceBeginInitialize` / `InitOnceComplete` bind through the two-tier api-set host resolver (`kernel/loader/apiset_static.cpp`). Verified by `tests/host/test_win32_srw_and_xinput.cpp` (ASan+UBSan+TSan) and `userland/apps/sync_smoke` (`smoke=pe-hello`). | Complete for Win10 thread-pool primitives; profile under larger multi-process workloads if contention appears. | Win10 API breadth → synchronization |
| **GDI accelerated paint** | Software fills via `FramebufferPutPixel` / `FillRgba`. | Intel iGPU 2D blitter (Gen9+/Xe). | Track 4 → T4-03 |
| **Async sockets** | **Landed (Wave 15).** Synchronous BSD subset + wire-TCP `SocketPollEvents` probes (`BacklogCount`/`RecvPendingBytes`/`SendFreeBytes`/`PeerClosed`), kernel-direct socket `KEvent` notification retiring 10 ms `WSAWaitForMultipleEvents` polling, and IOCP overlapped socket readiness/completion (`kernel/subsystems/win32/sock_iocp.{h,cpp}`, `WSASend@93`, `kernel32_io.c`, `ws2_32.c`, `tests/host/test_win32_iocp_futex_wave15.cpp`). | Full zero-copy `AcceptEx`/`TransmitFile`/`RIO` Winsock extensions if future servers require them. | Win32 → Winsock async |
| **HLSL / shader execution** | DirectX DLLs ship real COM vtables; shaders are parsed by `d3dcompiler` to a DXBC-shaped blob but never executed. | Bytecode interpreter (or JIT) + texture sampling + Z-buffer. | Win32 → DirectX backends |
| **Modal dialogs / common controls** | Popup menus + `WM_CONTEXTMENU`, freestanding kernel-side Win32 menubar/accelerator tree, modal dialog loop state machine, scrollbar geometry/tracking math, and multi-thread message queue router (`kernel/subsystems/win32/win32_controls.{h,cpp}`, `[win32-controls-selftest] PASS`, Wave 20), plus fixed-point Direct2D software rasterizer + DirectWrite shaping/line-break/hit-test engine (`kernel/subsystems/graphics/d2d_dwrite.{h,cpp}`, `[d2d-dwrite-selftest] PASS`, Wave 20) landed. | Wire `user32`/`d2d1`/`dwrite` ring-3 DLL syscalls into these kernel state machines + outline font rasterization. | Win32 → Windowing |
| **Image viewers (PNG / JPEG / TGA)** | BMP, TGA, PNG, and JPEG all decode + display through ImageView (`kernel/apps/imageview.cpp` routes `.jpg`/`.jpeg` via `kernel/web/jpeg.{h,cpp}` in Wave 12 and `.png` via the unified full `duetos::web::PngDecode` path in `kernel/web/png.{h,cpp}` supporting 7-pass Adam7 interlace, palette+`tRNS`, grayscale+alpha, 1/2/4/8/16-bit depths, and RGBA8888 alpha compositing in Wave 19). | Done for BMP/TGA/PNG/JPEG; SVG/WebP/animated containers remain out of scope for v0. | End-user features → Image viewers |
| **PDF / video viewers** | None. | Out of scope until base apps mature; PDF is large. | End-user features → PDF / video |

## Tier 3 — quality-of-life (without these the OS feels unfinished)

| Topic | Today | What's needed | Roadmap row |
|-------|-------|---------------|-------------|
| **Terminal emulator (windowed shell)** | Per-session `ConsoleMux` (`kMaxMuxSessions=8`, `console_mux.{h,cpp}`), isolated `ShellSwitchSession`/`ShellExecuteInSession` channels (`shell.{h,cpp}`), multi-session `Terminal` (`kMaxTerminalSessions=4` tabs, Wave 19), and POSIX PTY master/slave pair + termios line discipline + `TIOCSWINSZ`/`SIGWINCH` + `ConsoleMux` bridge (`kernel/drivers/tty/pty.{h,cpp}`, `[pty-selftest] PASS`, Wave 20) landed. | Bind ring-3 `/dev/pts/*` VFS descriptors and userland windowed terminal host (`userland/shell/`). | End-user features → Terminal emulator |
| **IME / non-Latin input** | Freestanding dead-key Latin + Romaji-to-Kana preedit/candidate IME state machine (`kernel/drivers/input/ime.{h,cpp}`, `[i18n-ime-a11y-selftest] PASS`, Wave 20) landed alongside US PS/2 + xHCI HID drivers. | Route live PS/2 + xHCI keyboard events through active IME context and compositor candidate popup. | End-user features → IME |
| **Locale / language switching** | Freestanding 5-locale (`en-US`/`es-ES`/`fr-FR`/`de-DE`/`ja-JP`) UTF-8 string catalog with BCP-47 fallback and per-session locale state (`kernel/i18n/locale_table.{h,cpp}`, Wave 20) landed. | Migrate remaining hardcoded C++ UI literals in `kernel/apps/*.cpp` onto `i18n::LookupString`. | End-user features → Locale |
| **Accessibility** | Magnifier, docked multi-layer On-Screen Keyboard (`kernel/drivers/video/osk.{h,cpp}`, Wave 19), and AT-SPI-equivalent accessibility node tree + assertive/polite screen-reader narrator queue (`kernel/accessibility/screen_reader.{h,cpp}`, `[i18n-ime-a11y-selftest] PASS`, Wave 20) landed. | Wire live widget focus/mutation hooks and speech-synthesis audio output sink. | End-user features → Accessibility |
| **Device Manager — virtio + eject + hot-unplug** | Hierarchical PCI + USB tables with full VirtIO PCI class/ID classification (`virtio-net`, `virtio-blk`, `virtio-console`, `virtio-gpu`, `virtio-scsi`, `virtio-vsock`, `virtio-balloon`, `virtio-rng`, `virtio-input`, `virtio-snd`), admin-gated `Eject` toolbar button / `E` hotkey (`AuthIsAdmin` capability gate + root/mount/busy/system-critical precheck + `VirtioPciDetachDevice` detach + UI status bar & klog, Wave 15 Track 4), Wave 13 VirtIO surprise-removal detach across all VirtIO class drivers, and Wave 19 `BlockDeviceUnregister`/`Reattach` + live AHCI/NVMe/xHCI detach/re-attach/hotplug-poll recovery (`HotplugRecoverySelfTest`). | Real-hardware physical drive/xHCI hot-unplug soak validation (no HW in CI). | End-user features → Device Manager |

## Tier 4 — kernel hardening (transparent to a daily-driver user; matters for production)

| Topic | Today | What's needed | Roadmap row |
|-------|-------|---------------|-------------|
| **Per-CPU scheduler lock** | **Landed (Wave 16–18, `B2-followup` Steps 3a–4).** Per-CPU runqueue locks (`g_runq_locks[kMaxCpus]`), 2-deep LIFO context-switch lock handoff (`PerCpuPushCtxswLock`/`Pop`), dynamic lockdep held-set reconciliation, `SpinLockTryGuard` + `PeerTryBudget` peer stealing/balancing, `SchedSetPercpuFastpath`/`SchedB2Steps3b4SelfTest`, `kEventMaxCpus` (`32`) per-CPU lockless `event_trace` rings, and `SmpSyncStressSelfTest` are live and verified across UP and SMP QEMU boots. | Keep conservative blocking-path `g_sched_lock` envelope unless future multi-socket workloads warrant removing the no-gap global handoff. | Kernel/runtime → B2-followup |
| **Buddy coalescing + per-CPU slab magazines** | **Landed (Wave 11).** IRQ-safe `KMalloc` / `KFree` ship with `kheap` coalescing and cross-CPU `SlabCacheDrainAllMagazines`. | Profile-driven huge-page / NUMA pool tuning if real workloads demand it. | Kernel/runtime → Slab/buddy; Track 5 → T5-04 |
| **Real KASLR** | **Landed (Wave 10).** Both Multiboot2 and the direct UEFI loader (`BOOTX64.EFI`) scan the memory map, choose a random 2 MiB-aligned base in a 64 MiB window, pass versioned `DuetosBootInfo`, and verify via OVMF smoke. | Secure Boot signing/shim chain before production bare-metal claims. | Track 5 → T5-03 |
| **Intel CET token priming & `#CP` decode** | Probe (`CetProbe`), supervisor shadow-stack token priming (`CetSeedSupervisorTokenStack`), vector 21 `#CP` mnemonic decode (`CetDecodeControlProtectionFault`), `CetSelfTest`, and Per-Image Exploit Guard Matrix (`GuardCheckImageMitigations`) are live (Wave 18); CR4.CET enable remains gated until kernel binary is built with `-fcf-protection=branch` + per-task shadow-stack pages. | Allocate per-task shadow-stack pages, add per-IDT `ENDBR64` prologues, and enable `-fcf-protection=branch`. | Kernel/runtime → CET enable |
| **Crash-dump persistence on installed disk** | End-to-end and fail-closed. **NVMe + AHCI panic-write paths require `GptFindCrashDumpRegion` to find a bounds-checked, DuetOS-owned `kDuetCrashDumpTypeGuid` partition.** There is no tail-of-drive fallback; without that reservation the disk write is skipped while serial/debugcon output remains available. `lastdump` surfaces the owned on-disk LBA + byte count, and `DiskPersistSelfTest` SKIPs rather than writing when the installer has not created the partition. | Real-hardware verification: boot media with an installer-created crash-dump reservation, trigger one controlled panic, then confirm `lastdump` reads back the persisted bytes. | Storage → Crash-dump persistence |
| **Cluster-broadcast IPIs** | UMA + SRAT-aware NUMA frame allocator + cluster-aware work-stealing live. | x2APIC cluster-mode broadcast for fan-out wakes / shootdowns. | Kernel/runtime → Topology follow-ons |
| **DMA protection (IOMMU on by default)** | **Intel VT-d enforcing by default + FECTL fault-IRQ `0x58` (Wave 15) + AMD-Vi register/DTE/paging driver wired into `IommuInit`/`IommuEnableAtBoot` (Wave 18)** (`DUETOS_IOMMU_ENABLE` defaults ON in `kernel/CMakeLists.txt`, identity map 0..512 GiB, VT-d `FECTL`/`FEADDR`/`FEDATA` MSI fault-IRQ on reserved vector `0x58`, and `amdvi.{h,cpp}` MMIO/DTE/3-4-level paging/IVMD/4K command+event rings with `AmdViSelfTest`). | Interrupt remapping (`intremap`), per-device isolation domains beyond shared identity maps, and real-hardware AMD-Vi silicon boot validation. | Hardware safety → IOMMU |
| **Hardware-damage safety contract** | Audited 2026-06-06: storage ownership gates, read-only NTFS/ext4, no voltage/RAPL/thermal/firmware/NVRAM writes, ME/PSP fence. exFAT ownership gate landed. | Hold the line as risky controllers (GPU clock/fan, NIC EEPROM, UEFI NVRAM, secure-erase) land — each must ship its default-inert gate in the same slice. The contract + per-controller preconditions live in [`Hardware-Safety`](../security/Hardware-Safety.md). | Hardware safety → (all rows) |

## Tier 5 — verification gaps (matters for whether the above can be trusted)

| Topic | Today | What's needed |
|-------|-------|---------------|
| **Hosted ctest pillars** | **311 hosted CTests pass** (`ctest --test-dir build/host-tests`, verified under Clang-18 ASan+UBSan and 74/74 MSVC `/W4 /WX`), covering PE32/PE32+ parsing/relocs/resources/manifests/C++ EH, Win32 IOCP/futex/thunks/NLS/controls, VFS Stage-6/DuetFS/FAT32/NTFS/ext4/exFAT/SMB2/NFSv3/disk quotas, compositor/tactility/Duet Aero Studio/widgets/ConsoleMux/PTY/OSK/ImageView/Device Manager/D2D+DWrite, crypto/TLS 1.3/QUIC/DoH/mDNS/OCSP/CRL/TPM CRB, Bluetooth L2CAP/RFCOMM/GATT/A2DP, Vulkan/SPIR-V, audio DSP + UAC, VirtIO/ACPI/SMP-S3/SLIT/VT-d/AMD-Vi/AHCI-NVMe-xHCI hotplug/RAID/SDHCI/USB4/UVC/Printer+IPP/PTP touchpad, KCFI/KASAN-shadow/livepatch/RT-sched/cgroups/checkpoint+profiler, VT-x/AMD-V/EPT+NPT hypervisor core, AArch64 GICv3/MMU/timer, I18N/IME/screen reader, multi-user sessions/`duet-pkg`/RDP, signed DUPK updater, and syscall number + register-argument contracts (0 baseline findings). | Continue promoting pure kernel decision/parser logic into freestanding headers linked directly by `tests/host/` as kernel TUs shed transitive hardware/global dependencies. |
| **CI smoke ISO** | `tools/test/ctest-boot-smoke.sh` runs the debug ISO under QEMU and asserts **41 sentinel signatures** (PE smoke + boot self-tests + installer layout self-test + the three portable native apps). Inner DUETOS_TIMEOUT default bumped from 90s → 150s; outer CTest TIMEOUT bumped from 120s → 200s so neither flakes when QEMU TCG runs a hair slow on CI. | Convert the harness from "string-search the serial log" to "structured `[smoke] profile=… complete` event + assertions" — single sentinel, no per-signature pattern matching. Out of scope for v0. |
| **Real-hardware bring-up** | Hardware execution remains unverified. A regular-file UEFI removable image now boots through GRUB to `bringup-complete` under QEMU/OVMF, which validates the artifact path but not a physical controller, firmware, display, input, or power stack. | Boot the artifact on at least one Intel-NUC-class machine and one AMD laptop, then add an ARM64 board post-port. Secure Boot remains a separate signing/shim gate. |

---

## Cross-cutting prerequisites

A handful of items unblock several tiers at once. Land them
before the dependent rows:

- ~~**AML method interpreter**~~ — **LANDED**
  (`kernel/acpi/aml_eval.{h,cpp}`): a v0 tree-walking interpreter
  (operands / arithmetic / control flow / Field + OperationRegion
  access / nested method calls) with a registrable
  EmbeddedControl region handler and a boot self-test. (Tier 0,
  Tier 1.)
- ~~**ACPI EC driver + battery/AC/lid/brightness + ECDT/`_CRS` + selective GPE/`_Qxx` + computed AML OpRegion**~~ — **LANDED**
  (`kernel/acpi/ec.{h,cpp}`, `acpi_power.{h,cpp}`, `acpi_sci.{h,cpp}`, `aml_rust/`):
  ECDT/`_CRS` discovery, EmbeddedControl handler, selective GPE arming + `_Qxx`/`_Lxx`/`_Exx` dispatch,
  computed `OperationRegion` offset/length evaluation, and `_STA`/`_BIF`/`_BST`/`_PSR`/`_LID`/`_BCL`/`_BQC`/`_BCM`
  all live. Remaining: per-vendor register backlight, multi-CPU S3 AP park, real-HW validation. (Tier 1.)
- **Disk installer orchestration** — unblocks GPT partition
  reservation for crash dumps and the writable-FS rollout. (Tier 0,
  Tier 4.)
- **Per-CPU `g_sched_lock` split** — unblocks MLFQ priority bands
  (T8-01-followon), real Win32 priority class effects, lockdep
  arrays keyed by current-CPU. (Tier 4, Tier 2.)
- **Per-vendor GPU command-ring submission** — unblocks DirectX
  real-device backends, GPU-accelerated GDI paint (T4-03), and
  hot-plug / mode-set on multi-monitor setups. (Tier 1, Tier 2.)

---

## Audit cadence

Refresh this page when:

1. A row in [`Roadmap`](Roadmap.md) lands and removes a daily-driver gap.
2. New hardware bring-up surfaces a category of failure not currently listed.
3. A user-visible feature graduates from "works in QEMU" to "works on real hardware."

Cross-check with `git grep -nE "// (STUB|GAP):"` and `git grep -n "FIX_NOTE_GAP"` (0 `[SW-NOW]` software `FIX_NOTE_GAP`s remain; only 4 `[HW-GATED]` sites in `iwlwifi_rings.cpp`, `iwlwifi_upload.cpp`, and `npu.cpp`), and with [`Win32-Surface-Status`](Win32-Surface-Status.md)
for the user-mode DLL inventory.

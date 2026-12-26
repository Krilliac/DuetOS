# Hardware Safety — the default-inert contract

> **Audience:** Driver authors, kernel hackers, security / threat modellers, anyone wiring a new controller into the boot path
>
> **Execution context:** Spans kernel boot bring-up, driver probe, and the storage/FS write paths — wherever DuetOS touches *persistent* or *physical* hardware state
>
> **Maturity:** Living contract. The "current posture" table reflects an audit as of 2026-06-06; the "pre-landing preconditions" table is forward-looking and binds work that is **not yet in tree**.

## The principle

DuetOS boots on **real commodity hardware** — a laptop or desktop that
very likely already holds a Windows or Linux install and the owner's
data. Unlike a hobby OS that only ever runs in QEMU against a scratch
image, every persistent or physical effect DuetOS has on that machine
is real and frequently **irreversible**: a clobbered partition table,
a filled NVRAM store, an over-volted CPU, a stopped fan.

The governing rule, established by the incident below and binding on
every subsystem that follows:

> **Default to inert.** A path that mutates persistent storage, firmware
> / NVRAM, or any physical-state register (voltage, power, thermal, fan,
> RF transmit power, display timings) must be **closed by default** and
> open **only** after a *positive* proof of DuetOS ownership *and* an
> explicit operator-authorized action. The absence of a guard is not a
> licence to act — it is the signal to stay inert.

Four corollaries, each grep-able into existence:

1. **Positive ownership, never default-to-act.** Adopt / write only when
   a DuetOS-owned signature is present (a GPT type GUID, a FAT
   `kDuetOsVolumeId`, an exFAT `kDuetOsVolumeSerial`, a region-sanity
   bounds check). No marker ⇒ not ours ⇒ hands off. "Fall back to the
   first writable thing" is the bug class, not the feature.
2. **The gate is kernel-owned.** Per the [Subsystem
   Isolation](../kernel/Subsystem-Isolation.md) rules, a Win32 or Linux
   guest can never flip a physical-state capability. These mutators sit
   behind a kernel capability that only an operator-authorized native
   action sets.
3. **Honor safety signals; never suppress them.** Thermal throttle /
   PROCHOT, regulatory TX-power clamp, IOMMU faults, EC-owned fan floors
   are *obeyed*. Code that disables a protection mechanism is presumed
   wrong.
4. **One ownership predicate, not N call-site checks.** The incident
   happened because ownership was checked per-call-site and one site was
   missed. The durable form is a single predicate every persistent-write
   primitive routes through (see *Cross-cutting structural gates*).

## The incident anchor (commit 7bb94062)

Two boot-time paths could corrupt a disk DuetOS was merely *running on*,
because both defaulted to acting in the absence of a guard:

- **Vector A — crash-dump persist wrote the physical disk tail.**
  `NvmeDumpReservedLba` / `AhciDumpReservedLba` fell back to
  `sector_count - kReservedSectors` (the last 4 MiB) when no DuetOS
  crash-dump partition existed — landing on the backup GPT header and a
  WinRE partition. `DiskPersistSelfTest` fired the write on *every*
  boot. **Fix:** return 0 (skip) unless `GptFindCrashDumpRegion` finds a
  `kDuetCrashDumpTypeGuid` partition that passes `GptCrashDumpRegionSane`.
- **Vector B — any FAT volume was adopted as the system volume.**
  `Fat32Probe` registered every probed FAT volume, so a Windows EFI
  System Partition could become `Fat32Volume(0)` — the volume ~120 call
  sites write to. **Fix:** adopt only volumes carrying both
  `kDuetOsVolumeId` + `kDuetOsVolumeLabel` (`Fat32VolumeIsDuetOsOwned`).

Both fixes inverted the default from *act* to *inert*. This page
generalizes that inversion to every hardware surface, current and
future.

## Current posture — what the 2026-06-06 audit confirmed safe

A five-domain audit (storage/FS, CPU/power/firmware, memory/DMA/MMIO,
GPU/display/NIC/audio, plus a web-sourced damage checklist) found the
tree already follows the contract everywhere except one latent gap
(exFAT, since fixed). Confirmed-safe state, so a future change that
*regresses* one of these is a contract violation:

| Surface | Posture today | Guard |
|---------|---------------|-------|
| **FAT32 adoption** | Inert-by-default | `Fat32VolumeIsDuetOsOwned` — foreign FAT (Windows ESP, USB) never registered |
| **exFAT adoption** | Inert-by-default | `ExfatVolumeIsDuetOsOwned` (`kDuetOsVolumeSerial`) — landed 2026-06-06; foreign exFAT not registered |
| **Crash-dump persist** | Inert-by-default | `GptFindCrashDumpRegion` + `GptCrashDumpRegionSane` bounds (excludes primary + backup GPT) |
| **NTFS / ext4** | Read-only foreign / owned-only write | Foreign NTFS and ext4 stay strictly read-only (`PermissionDenied`, zero disk writes); DuetOS-owned volumes require explicit ownership markers + writable block device + `BlockOwnedRegionAdd` |
| **Partition / GPT writes** (disk installer) | Operator-consented | Only inside `installer::Install`, after an admin-session check and typed confirmation, under a `BlockInstallGrant` bound to one disk and one task (see [Cross-cutting structural gates](#cross-cutting-structural-gates)) |
| **FAT32 / exFAT write** | Bounded tier | FAT32: in-place / append / create / delete / rename; offset writes may grow a chain only within the 32-bit file-size envelope and reject sparse or overflowing ranges before mutation. exFAT: driver-level in-place / append / create / truncate / mkdir on DuetOS-owned volumes, no delete or rename; mounted read-only through the VFS |
| **TRIM (`fstrim`)** | Owned-only | Routes through `Fat32Volume(idx)` → only owned volumes; discards free clusters within the partition |
| **CPU MSRs** | No physical-state writes | No Vcore/`0x150`, no RAPL `PKG_POWER_LIMIT`, no thermal-throttle/PROCHOT disable. SYSCALL/EFER/CET writes panic-on-fault by design |
| **RAPL telemetry** | Read-only (landed 2026-06-06) | `arch/x86_64/rapl.cpp` reads energy/power/TDP MSRs only; never writes a limit. Vendor + hypervisor gated like thermal. See [Power-Management](../drivers/Power-Management.md) |
| **CPU frequency telemetry** | Read-only | `arch/x86_64/cpufreq.cpp` reads current/base/min + effective (MPERF/APERF) frequency. Probed per-MSR through `ReadMsrSafe`, not predicted from vendor + hypervisor |
| **CPU P-state control** | **Default-inert, operator-unlocked (landed 2026-07-29)** | `arch/x86_64/cpufreq_ctl.cpp` — the only file in the tree that writes a CPU operating-point MSR, split out of `cpufreq.cpp` (which stays read-only, row above) precisely so this is answerable by file name. It MAY write `IA32_PERF_CTL` / `IA32_HWP_REQUEST` (Intel) or `MSR_PSTATE_CTL` (AMD) — **ratio / P-state index selection only, never voltage**. Owner-approved 2026-07-29; superseded the previous "never writes `IA32_PERF_CTL`/HWP" row. Three gates, all required: (1) `cpufreq=tune` on the boot cmdline — off by default; (2) `kCapPowerTune` on the caller; (3) the value must fall inside a window read this boot from the part's own registers (`IA32_PLATFORM_INFO` + `MSR_TURBO_RATIO_LIMIT`, or `IA32_HWP_CAPABILITIES`, or the enabled `MSR_PSTATE_DEF` entries) — out-of-window is **refused, not clamped**. All writes go through `WriteMsrSafe` (extable-recovered #GP) and are read back and verified. **No syscall exposes it** — no guest PE/ELF can drive the clock, which is both a thermal and a side-channel (Hertzbleed) containment. Still forbidden: `MSR_PSTATE_DEF` (couples `CpuVid`), the OC mailbox `0x150`, RAPL limits, PROCHOT/thermal-throttle defeat, and, on this path, enabling HWP where firmware left it off (next row). See [Power-Management](../drivers/Power-Management.md) |
| **CPU autonomous policy (HWP / CPPC)** | **Default-inert, boot switch only (landed 2026-12-21)** | `cpufreq_ctl.cpp` `CpuFreqAutoPoll`, logic in `cpufreq_policy.h`. Without `cpufreq=auto` nothing is written; the state is read (by the boot-time control probe on AMD parts with CPPC, and by the `cpufreq` command). With it, it MAY set the enable bit of `IA32_PM_ENABLE` or AMD `CPPC_ENABLE` (both last until reset, nothing persists) and the energy-preference byte of `IA32_HWP_REQUEST` / `CPPC_REQ`; an AMD request still at its reset value also gets the part's own full window. Never a fixed ratio, a voltage or a limit; no syscall reaches it. This narrows the earlier "never enable HWP" rule to "never by default": making it the default needs the owner's decision |
| **Chipset watchdog** | **Default-inert** (`watchdog=1`) | `drivers/watchdog/` writes only the i6300ESB's own registers (plus its PCI memory-decode bit) or the ICH9 TCO block and the `NO_REBOOT` bit of GCS (`RCBA+0x3410`). Without the boot option it does not even look for the device. The TCO bases from the LPC bridge must match the FADT and lie in the chipset window before anything is written there. The effect is a machine reset 64 s after the last reload. It is never started on registers that read all ones. See [Hardware Watchdog](../drivers/Watchdog.md) |
| **SPI flash status** | Read-only (landed 2026-06-06) | `arch/x86_64/spi_flash.cpp` reads the PCH SPI HSFSTS lock/descriptor bits only; never writes the SPI controller or flash. Legacy ICH9 RCBA path GAP'd; JEDEC RDID GAP'd |
| **GPU telemetry** | Read-only (landed 2026-06-06) | `drivers/gpu/gpu_telemetry.cpp` reads the Intel GT P-state register only; never writes clock/voltage/fan. MHz decode + temp GAP'd |
| **NIC telemetry** | Read-only (landed 2026-06-06) | `drivers/net/nic_telemetry.cpp` surfaces the already-read MAC/link; never writes NIC NVM/MAC |
| **Wi-Fi TX-power caps** | Read-only (landed 2026-06-06) | `net/wireless/reg_telemetry.cpp` reports the regdb regulatory caps; never programs radio TX power (the clamp belongs in the future TX path) |
| **UEFI firmware/NVRAM** | Read-only (landed 2026-06-06) | `arch/x86_64/uefi_nvram.cpp` reads the EFI System Table + (opt-in `uefi-getvar`) calls RuntimeServices->GetVariable to read `BootOrder`/`Boot####`; never calls `SetVariable`. The firmware call is cmdline-gated (off by default) |
| **UEFI NVRAM** | No writes | No `SetVariable` / capsule / `UpdateCapsule` path exists |
| **SPI flash / microcode** | No writes | None; **ME/PSP guard** actively refuses PCI config writes to coprocessor BDFs (`me_psp_guard`) |
| **CMOS / RTC** | Bounded | `RtcWrite` bounds-checked, freeze/unfreeze, touches only time bytes 0x00–0x09 |
| **ACPI** | Read-only inputs | Tables not mutated; only spec-mandated FADT-sourced handshakes (ACPI_ENABLE, S5, RESET_REG) |
| **EC** | ACPI-mediated only | Writes only via AML region handler with timeouts; no EC-firmware flash, no raw register pokes |
| **DMA** | Owned-buffer only | NVMe PRP / AHCI PRDT point only at kernel-owned staging buffers; zone-clamped with panic-on-violation |
| **PCI BARs** | Firmware-assigned | Size-probe writes restored; no permanent BAR reprogram |
| **GPU / display / NIC / audio** | Fail-closed + volatile-only | Wave 23 `amd::Bringup` fails closed (`ErrorCode::Unsupported`, zero `mmCP_RB0_*` writes, zero DMA allocs) on `Gfx11` / `Gfx12` (RDNA 3/4, incl. RX 9060 XT / RX 9070), `PreGfx9`, `Unknown`, and `SafeMode`, preserving read-only GOP fallback; `BootSafetyPolicy` enforces `hw-safe=1`, `nomodeset`/`nomodeset=1`, and `no-disk-write=1` (failing closed across non-RAM `block`, `nvme`, `ahci`, `virtio_blk`, `sdhci_blk`, `fat32`, `duetfs` root-seed, `klog_persist`, `minidump`, and `screenshot`). No clock/voltage/fan/VBIOS/EEPROM/MAC/TX-power writes; SMBus/I2C & Zen/GPU telemetry probes are read-only (I2C transfers to a touchpad: next row) |
| **I2C transfers (built-in touchpads)** | Only to addresses ACPI names; protected ranges always refused | `DwI2cMaster` (`drivers/pci/smbus_i2c.cpp`) writes a DesignWare I2C controller only through `Transfer`, which refuses, before any register access, every address not on the instance's allow-list. `AllowTarget` refuses the SPD, SPD write-protect, PMIC/thermal, host and reserved ranges, whoever asks. The one caller, `drivers/input/i2c_hid_task.cpp`, allows a single address: the `_CRS` address of a present `PNP0C50`/`ACPI0C50` device that also answers the HID-over-I2C `_DSM`. Without such a device no I2C controller is opened. Before a transfer it may set the ACPI-named PCI function to D0, turn its memory decoding on, take an Intel LPSS block out of reset, or run the controller's `_PS0`. Controllers shared with firmware through a semaphore (`AMDI0019`, `80860F41`) are refused. The i801 SMBus host stays read-only. Off: `i2ctouchpad=off`, `hw-safe=1`. Unverified on silicon. |
| **Backlight (Apple gmux MMIO)** | Read-only detect; protocol command writes on read; clamped brightness writes | The probe validates that `_CRS` declares an untranslated, 4-byte-aligned memory resource of at least 16 bytes (`GmuxParseCrs` + `GmuxMmioMapPlan`), maps it, and runs read-only detection (one byte read at `COMMAND_SEND != 0xFF`). Subsequent brightness reads write the protocol's `PORT_SELECT` (`+0x0e`) and `COMMAND_SEND` (`+0x0f`, read command) registers — including the backlight controller's initial brightness query — without writing any brightness value; brightness value writes go through the backlight core's clamp and `min_safe_raw` floor. Enabled by default like the PIO / indexed flavours. Unverified on Apple hardware. GAP: the `_CRS` base is trusted as a device window (no "is this RAM" check before the mapping). |
| **IOMMU** | **VT-d enforcing by default** (`iommu=off\|passthrough\|strict`) | `DUETOS_IOMMU_ENABLE` defaults ON and the default policy is Strict: a unity-only default domain and per-device domains for converted drivers. Nothing gets the legacy identity domain at boot: a driver must ask for it after binding (`IommuRequestLegacyIdentity`), and only xHCI does. Every other unconverted function stays in the unity-only default domain. `iommu=passthrough` gives the full identity map (IOVA==phys); `hw-safe=1` turns translation off unless an `iommu=` token is given. VT-d sets GCMD.TE when a DMAR is present, with Wave 23 `IommuRegisterCriticalUnityRegion` protecting the UEFI GOP framebuffer and runtime `iommu=off\|passthrough\|strict` selection (`BootSafetyPolicy`). AMD-Vi + fault-IRQ (`0x58`) implemented, unverified on real AMD silicon |
| **Storage surprise-removal** | **Fail-fast detect (landed 2026-06-06)** | A SATA/NVMe device unplugged at runtime is detected (all-ones MMIO decode / SATA-link DET loss / NVMe CFS) and latched offline so I/O fails fast instead of hanging the full per-command timeout. See [Runtime hardware faults](#runtime-hardware-faults--device-disappears-or-misbehaves-at-runtime) below |
| **xHCI / wired NIC surprise-removal** | **Fail-fast detect** | An xHCI controller/USB device (`USBSTS` all-ones / `HSE` / `HCE` / `PORTSC.CCS==0`) or wired NIC (`e1000` / `pcnet` / `rtl8125` all-ones BAR/I/O decode) unplugged at runtime latches offline and fails fast; `XhciHealthPoll` / `NetHealthPoll` sweep idle devices at 1 Hz |

## Pre-landing preconditions — bind these BEFORE the owning driver lands

Most of the high-severity damage classes correspond to controllers
DuetOS **has not implemented yet**. The safest state for an unwritten
risky writer is *non-existence* — and when one is written, it must ship
its safety gate in the same slice, not as a follow-up. Each row is the
acceptance criterion the implementing slice must satisfy; the owning
roadmap section links back here.

Severity: **BRICK** (permanent, no software recovery) > **PHYS-DMG**
(hardware degradation) > **DATA-LOSS** (user/other-OS data) >
**RECOVERABLE** (a tool can repair).

| Controller (unimplemented) | Severity | Damage if unguarded | Mandatory gate before it lands |
|----------------------------|----------|---------------------|--------------------------------|
| **UEFI variable writes** (boot-entry install, OS-indications) | BRICK | Wiping/corrupting NVRAM bricks non-conformant boards; `BootOrder` edits lock the user out of Windows | Read-only by default; **append-only** to your own `Boot####` + vendor-GUID namespace; never delete/reorder existing entries; back up `BootOrder` first; explicit "install bootloader" action |
| **UEFI capsule / firmware update** | BRICK | A bad/unsigned capsule bricks the board | Do not implement. If ever added: signed capsules verified against firmware keys, Secure-Boot-aware, multi-confirm operator gate |
| **SPI flash / BIOS ROM writes** | BRICK | Partial/incorrect write bricks the platform | Do not write platform SPI flash. Respect hardware WP / flash-descriptor lockdown. Keep the `me_psp_guard` fence |
| **EC firmware flash / raw EC register writes** | BRICK / PHYS-DMG | EC owns fan, battery, thermal, power sequencing — misprogramming permanently overheats the machine | EC access stays ACPI/AML-mediated only; no EC-firmware flashing; no undocumented register pokes |
| **GPU VBIOS / EEPROM flashing** | BRICK | A power-loss mid-flash, or wrong image, bricks the card | Do not flash GPU ROM. No code path writes the card's EEPROM |
| **NIC EEPROM / NVM / MAC writes** | BRICK | Corrupting EEPROM/MAC/calibration permanently disables the adapter | NIC NVM read-only; load vendor RF firmware to RAM only, never write it |
| **MSR voltage / Vcore offset** (`0x150`, OC mailbox) | PHYS-DMG | Undervolt faults silicon (Plundervolt); overvolt degrades the die | **Still forbidden outright — no code path writes a voltage.** Note the 2026-07-29 P-state slice did NOT open this: it selects a ratio (Intel) or an index into the platform's own pre-validated P-state table (AMD), so no `(ratio, voltage)` pair is ever synthesised, and `MSR_PSTATE_DEF` — whose `CpuVid` field would couple one — is never written |
| **RAPL power-limit raise** (`MSR_PKG_POWER_LIMIT`) | PHYS-DMG | Raising PL1/PL2 without cooling overheats the package | RAPL is read-only telemetry by default; raising limits requires an explicit cooling-aware tune mode |
| **Thermal-throttle / PROCHOT / TCC disable** | PHYS-DMG | Last line of defence against silicon cook-off | Never disable. Honor throttle signals; no code clears thermal-control bits |
| **Fan PWM / RPM control** (EC fan, GPU fan curve) | PHYS-DMG | A stuck-at-0% fan thermally kills CPU/GPU | Never command below the hardware safety floor; if DuetOS doesn't run a thermal feedback loop, leave fans to EC/firmware (inert) |
| **GPU clock / voltage tables** (pp_table, SMU/SMC) | PHYS-DMG | Overvolt degrades/destabilizes the GPU | Ship stock clocks/voltages only; no OC by default |
| **Display modeset / PLL programming** | PHYS-DMG | Driving a panel out of spec can electrically stress aging hardware | Drive only EDID-advertised modes; if EDID is absent/invalid, fall back to a guaranteed-safe low mode (640×480@60 / 1024×768@60), never a guessed high-rate mode |
| **Wi-Fi TX power** | PHYS-DMG (+ legal) | Exceeding limits overheats the PA/PHY and is illegal | Clamp to lesser of regulatory limit and EEPROM-calibrated max; default to the most-restrictive ("world") domain until a country is set. See [Wireless-Regulatory](../drivers/Wireless-Regulatory.md) |
| **Battery charge thresholds** (charger IC / EC) | PHYS-DMG | Misprogrammed charge voltage/current is a fire/thermal hazard | Leave battery management to EC/firmware; no charge-limit writes without a validated EC-mediated API |
| **ATA Secure-Erase / NVMe Sanitize / Format-NVM** | DATA-LOSS | Wipes the *entire* drive, unrecoverably | Never in a default/boot path; explicit operator command; select the device **by serial, not enumeration index** |
| **TRIM on a new range / non-owned volume** | DATA-LOSS | Discarded blocks are unrecoverable | Never auto-TRIM outside an owned partition (today's `fstrim` already satisfies this — keep it owned-only) |
| **DMA without IOMMU** (any new bus-master driver) | DATA-LOSS | A bad descriptor scribbles firmware / other-OS memory | Enable + enforce the IOMMU before bus-master DMA; map only driver-owned buffers; validate descriptor targets (the NVMe/AHCI staging-buffer pattern) |
| **Interactive partitioner** (GPT writes outside the installer) | DATA-LOSS | Clobbering primary/backup GPT or a foreign partition destroys another OS | Partition-relative LBA with hardcoded bounds; never touch protective MBR / primary GPT / **backup GPT at the last LBA** except in an explicit, consented partition op; validate primary↔backup agreement first |
| **Write tier for foreign volumes** (NTFS, ext4 or FAT volumes DuetOS does not own) | DATA-LOSS | Corrupts another OS's data + journal | Enforce the documented read-only/bounded tiers at the VFS boundary; a write into a read-only backend must hard-fail, not fall through; require an ownership signature + explicit consent for RW |

## Cross-cutting structural gates

Three structural moves convert "remember to check at each call site" (the
class-of-bug that caused the incident) into enforced properties:

1. **One ownership predicate, one chokepoint.**
   `DiskRegionIsOwned(handle, lba, count)` is checked in the block write
   and discard path (`kernel/drivers/storage/block.cpp`) against a registry
   of owned regions, and all legitimate writers register there. The check
   is Off by default, so an unowned write is not refused unless
   `ownedwrite=deny` is on the command line or the Production or Forensic
   policy is applied (`ownedwrite=advisory` only logs). The open work is
   changing the default; see the [Roadmap](../reference/Roadmap.md)
   "ownership write-chokepoint" item. Matches the
   [CLAUDE.md](../../CLAUDE.md) "whitelist incompleteness" class-of-bug
   guidance — convert per-call-site allow-lists into a property test.
   The one scoped exception to the boot-sector rules is the disk
   installer's `BlockInstallGrant` (kernel-owned, RAII, held across the GPT
   write only, bound to one whole 512-byte-sector disk, the slot generation
   the install validated and the task that took it; taken only inside
   `installer::Install` after an admin-session check on the calling line:
   one `AuthCurrentSession` snapshot holds an admin session that is not
   Remote, and the line's channel is that session's console).
   Only that task's writes are exempted: a write to the same disk from any
   other task during the window (a `mkfs <target> ERASE` typed on another
   console, a RAID member write) is refused under Deny and never marked. It
   never exempts discards, other devices or a non-boot-sector rule. The block
   layer records the hash of each sector a successful grant write leaves at
   LBA 0/1. The installer holds the health checker's boot-sector lock
   (`core::BootSectorInstallWindow`) across the write, so no scan reads LBA
   0/1 of any disk mid-install, and the window's destructor re-baselines only
   the target's marked sectors, on success and on a failed or partial GPT
   write alike: a read-back equal to the mark moves the baseline, a different
   one reports `BootSectorModified`, a failed read-back sets the baseline to
   the mark. Releasing the grant clears every record, so a reinstall that
   rewrites an identical PMBR cannot launder a later tamper. The same
   line-bound admin rule gates every admin-only shell command that can reach
   a disk (`mkfs <target> ERASE`, `install`, `bootslot`): a command typed on
   COM1 or a drsh line while a keyboard admin is logged in is refused
   ([Auth-and-Login](Auth-and-Login.md), "Admin authority is per line").
2. **Default-inert capability.** Every physical-state mutator (voltage /
   RAPL / thermal, fan PWM, TX power, out-of-EDID timings, TRIM / erase,
   any firmware / NVRAM write) compiles behind a kernel capability that is
   **off** unless an explicit operator install/tune step set it. Per
   [Subsystem Isolation](../kernel/Subsystem-Isolation.md), a guest
   PE/ELF can never flip it.
3. **Device selection by serial, never by index.** Whole-device
   destructive ops (erase / sanitize / format / partition) identify the
   target by serial number, so an enumeration-order change can't redirect
   the operation onto the wrong drive.

## Runtime hardware faults — device disappears or misbehaves at runtime

The rest of this page is about *data*-safety: don't write to hardware
DuetOS doesn't own. This section is the orthogonal *availability*-safety
facet: the hardware was fine at boot but **breaks, is removed, or starts
returning garbage while the OS is running** — someone yanks a SATA/NVMe
drive out of a running machine, a PCIe link drops, a controller wedges. A
driver that assumes its device is immortal hangs (spinning a command
timeout against absent hardware) or, worse, mis-reads the synthesized
all-ones bus reply as a valid register value.

**The signal.** When a PCIe device's config/BAR decode goes away (surprise
removal, fatal link error), the root complex synthesizes **all-ones
(`0xFFFFFFFF`)** for every MMIO read to it. A live controller never reads
all-ones from a real status register (reserved bits read 0), so all-ones
is an unambiguous "the card isn't there any more" sentinel. SATA adds a
second in-band signal: `PxSSTS.DET != 3` means the link is no longer
established (the drive was unplugged but the HBA stayed put). NVMe adds
`CSTS.CFS` (Controller Fatal Status).

**The contract (storage, landed 2026-06-06).** Both block drivers now:

1. **Bail fast in the hot poll loop.** `IssueSlot0` (AHCI) and
   `SubmitAndWait` (NVMe) check the gone-sentinel each pending iteration
   and return in microseconds instead of burning the full 30 s / CAP.TO
   command budget against a device that will never answer. NVMe's
   completion slot lives in host RAM (a removed device simply never flips
   the phase bit), so the loop reads the MMIO `CSTS` register — the only
   reliable in-band liveness signal — on the still-pending path.
2. **Latch the device offline.** First detection flips `online = false`
   (`AhciMarkGone` / `NvmeMarkGone`), so every *subsequent* I/O fails fast
   at the `!online` guard rather than re-hanging. The latch is idempotent:
   only the first transition logs.
3. **Surface it loud + correlatable.** Each transition leaves a
   `KLOG_WARN` sentinel, fires the `kStorageDeviceGone` probe (ArmedLog —
   an attached GDB can `b duetos::debug::ProbeFire`), and posts a
   `StorageError` ereport so the heartbeat FMA engine correlates the loss
   with any concurrent MCA/driver events.
4. **Sweep idle devices from the heartbeat.** `AhciHealthPoll` /
   `NvmeHealthPoll` run each `kheartbeat` beat (next to `VtdFaultPoll`),
   reading one cheap status register per online device. `XhciHealthPoll`
   and `NetHealthPoll` (`E1000HealthPoll`, `PcnetHealthPoll`,
   `Rtl8125HealthPoll`) run from the 1 Hz `UiTickerTask` in
   `kernel/core/boot_tasks.cpp` to catch idle xHCI controllers,
   unplugged USB devices, and vanished wired NICs. Silent when every
   device is healthy.

**Why fail-fast, not auto-recover.** Bringing a *re-plugged* drive back
online (re-enumeration, COMRESET, re-IDENTIFY, re-register) is a separate,
larger slice — see the AHCI/NVMe headers' scope notes. The landed work is
the safety half: a broken/absent device fails predictably and loudly
instead of wedging the caller or feeding it synthesized garbage.

**Adjacent runtime-fault surfaces already covered.** CPU/memory hardware
faults have their own handlers, distinct from this storage work: `#MC`
(vector 18, `arch/x86_64/machine_check.cpp` — MCA bank decode, ECC class,
SRAR frame-poison verdict), the chipset-NMI decode (port-0x61 SERR#/IOCHK#
→ `kChipsetNmi`), and the heartbeat FMA engine that correlates ECC /
driver / kernel-integrity ereports. The storage detection above feeds the
same ereport ring, so a drive vanishing and a DIMM throwing ECC in the
same window are correlated by one engine.

## Re-running the audit

This contract was derived by a five-way parallel audit. To re-run it
after a hardware slice lands (or on a cadence):

- **Fan-out by domain** — storage/FS write paths; CPU/power/firmware
  MSR + port writes; memory/DMA/MMIO; GPU/display/NIC/audio device state.
  For each, the question is literally: *"Could a default boot, or a
  malicious/buggy PE/ELF guest, reach this mutation without an ownership
  check and an explicit enable?"*
- **Greps that bound the surface** (every hit is a review target):
  ```
  git grep -nE '\bwrmsr\b|SetVariable|UpdateCapsule|spi.?flash'
  git grep -niE '\b(trim|blkdiscard|secure.?erase|sanitize|format.?nvm)\b'
  git grep -niE 'fan.?(pwm|speed|curve)|txpower|tx_power|charge.?(limit|voltage)|vbios|eeprom.?write'
  git grep -nE '0xCF9|outb?\(0x64|Outw?\(g_pm1|wrmsr.*0x150'
  ```
- **The self-tests are the regression anchors.** `Fat32OwnershipSelfTest`,
  `ExfatSelfTest` (foreign-reject leg), and the `GptCrashDumpRegionSane`
  math test panic-on-fail and gate CI. A new ownership gate should land
  with a matching foreign-reject self-test.
- **Runtime-fault anchors.** The storage surprise-removal predicates run
  unconditionally in `AhciSelfTest` / `NvmeSelfTest` (no device required)
  and emit `[ahci-selftest] PASS (surprise-removal predicate)` /
  `[nvme-selftest] PASS (...)`; `XhciSurpriseRemovalSelfTest` and
  `NetSurpriseRemovalSelfTest` emit `[xhci-selftest] PASS (surprise-removal predicate)`
  and `[net-selftest] PASS (surprise-removal predicate)`; a clean boot also
  emits **no** `storage.device_gone` / `drivers.probe_fail` surprise-removal
  fire and no `port/controller vanished` WARN. Hosted coverage lives in
  `tests/host/test_surprise_removal.cpp`.
  Grep the gone-detection surface with:
  ```
  git grep -nE '0xFFFFFFFFu?|kMmioGone|kXhciMmioGone|kNicMmioGone|Vanished|MarkGone|CstsGone|StatusGone|HealthPoll'
  ```

## Sources

External damage taxonomy and mitigations behind the pre-landing table:

- [LWN — Bricking systems using rm](https://lwn.net/Articles/674940/) (UEFI NVRAM brick)
- [rodsbooks — Repairing GPT disks](https://www.rodsbooks.com/gdisk/repairing.html) (backup GPT at last LBA)
- [fwupd — uefi-capsule plugin](https://github.com/fwupd/fwupd/blob/main/plugins/uefi-capsule/README.md) (capsule / BootOrder hazards)
- [Plundervolt](https://www.techtarget.com/searchsecurity/definition/Plundervolt) + [intel-undervolt MSR warning](https://github.com/kitsunyan/intel-undervolt) (voltage MSR damage)
- [Intel Community — Disabling Thermal Throttling](https://community.intel.com/t5/Processors/Disabling-Thermal-Throttling/td-p/1238985) (PROCHOT/TCC)
- [Chromium EC — write protection / fan / battery](https://chromium.googlesource.com/chromiumos/platform/ec/+/HEAD/docs/write_protection.md) (EC-owned thermal/power)
- [Overclock.net — how flashing a GPU BIOS bricks](https://www.overclock.net/threads/so-how-does-flashing-a-gpu-bios-actually-brick-the-card.1796252/) (VBIOS)
- [KTC — damage from forcing higher refresh](https://us.ktcplay.com/blogs/support-tips/damage-monitor-forcing-higher-refresh-rate) (out-of-spec modeset)
- [Wolph — max Wi-Fi TX power per country](https://w.wol.ph/2015/08/28/maximum-wifi-transmission-power-country/) (regulatory)
- [Attingo — TRIM data loss](https://www.attingo.com/blog/trim-command-with-solid-state-drives/) + [ata.wiki — ATA Secure Erase](https://ata.wiki.kernel.org/index.php/ATA_Secure_Erase) (irreversible discard/erase)
- [Intel — Using IOMMU for DMA Protection in UEFI (PDF)](https://www.intel.com/content/dam/develop/external/us/en/documents/intel-whitepaper-using-iommu-for-dma-protection-in-uefi-820238.pdf) + [CERT VU#382314](https://kb.cert.org/vuls/id/382314) (DMA / IOMMU)

## See also

- [Subsystem Isolation](../kernel/Subsystem-Isolation.md) — why a guest can never flip a physical-state capability
- [IOMMU (VT-d + AMD-Vi)](../drivers/IOMMU.md) — DMA-remapping driver (on by default, strict policy)
- [ME / PSP Mitigation](ME-PSP-Mitigation.md) — the coprocessor config-write fence
- [Wireless-Regulatory](../drivers/Wireless-Regulatory.md) — TX-power clamp domain
- [Roadmap → Hardware safety](../reference/Roadmap.md) — the open work items this page anchors

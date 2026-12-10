#pragma once

#include "util/types.h"

/*
 * DuetOS — Intel ME / AMD PSP fencing policy, v0.
 *
 * Intel's Management Engine (ME / CSME / TXE / GSC) and AMD's
 * Platform Security Processor (PSP / SMU) are independent
 * coprocessors that run their own firmware on dedicated silicon
 * inside the chipset / SoC. They have full DMA reach into host
 * RAM, their own network paths (Intel AMT uses the integrated
 * Ethernet PHY directly, transparent to the host OS), and they
 * remain powered while the host CPU is in S3 / S5. The host OS
 * cannot turn them off — power, firmware and lifetime are owned
 * by the platform vendor.
 *
 * What the OS CAN do — and what this module enforces — is fence
 * the host-side interfaces the coprocessors expose, so that:
 *
 *   1) No code on this kernel can re-map the MEI / PSP MMIO
 *      register file after the (single, audited) kernel driver
 *      has done its one probe-time map. Userland never sees the
 *      BAR; subsystems (Win32 / Linux ABI) cannot mediate access
 *      to it; a compromised driver elsewhere cannot opportunistically
 *      ioremap the management interface and start whispering at it.
 *
 *   2) The well-known AMT / vPro / IPMI management ports are
 *      dropped at the kernel firewall on every interface, so a
 *      remote operator who reaches the box on TCP/IP cannot
 *      simply connect to AMT's web UI / RAS endpoint over the
 *      same network. (AMT can still receive traffic delivered
 *      to it BELOW the OS — that is the architectural limit of
 *      what an OS-side firewall can do — but the OS-visible
 *      attack surface stops here.)
 *
 *   3) Boot-log evidence + a selftest sentinel record what was
 *      detected, what was fenced, and what was deferred, so an
 *      operator can verify the platform's posture without
 *      trusting a vendor BIOS screen.
 *
 * Out of scope (tracked in wiki/security/ME-PSP-Mitigation.md):
 *   - IOMMU (VT-d / AMD-Vi) DMA fencing. No IOMMU code exists
 *     in the tree yet; once it does, this module grows a
 *     "deny-DMA-from-ME/PSP-BDF" hook.
 *   - HAP (Intel "High Assurance Platform") bit detection. That
 *     bit lives in the ME firmware region on the SPI flash; it
 *     is set with external tools (me_cleaner, flashrom) and the
 *     OS only observes whether the ME completed its bring-up.
 *     We can probe its absence indirectly (HFS register), which
 *     a future slice can add.
 *   - PSP fuses / fTPM disable. AMD's fuses are platform-final
 *     and set by AGESA before the OS ever runs.
 *
 * Threading: kernel context only. Registration happens at boot
 * from the MEI / PSP drivers; queries (IsForbiddenMmio) happen
 * on every MapMmio call thereafter. v0 is single-CPU; the
 * lookup is a linear scan over a tiny static table. SMP-safe
 * once the global is upgraded to a seqlock, which is trivial
 * because writes only happen during single-threaded boot.
 *
 * Subsystem isolation: this is a kernel-internal security
 * module. Win32 / Linux subsystem code never reaches it
 * directly; the gate sits behind `mm::MapMmio`, which itself
 * is a kernel-only API.
 */

namespace duetos::security
{

enum class CoProcessor : u8
{
    None = 0,
    IntelMeCsme, // chipset CSME (laptops / desktops / servers)
    IntelMeGsc,  // discrete-GPU Graphics System Controller
    IntelMeTxe,  // Atom Trusted Execution Engine
    IntelMeSps,  // Server Platform Services (Xeon SP)
    AmdPspCcp,   // AMD Cryptographic Co-Processor / PSP mailbox
    AmdSmu,      // AMD System Management Unit
};

const char* CoProcessorTag(CoProcessor c);

/// One fenced device — registered by the MEI or PSP driver
/// immediately after its own probe-time MMIO map succeeds, so
/// that every subsequent MapMmio attempt at the same physical
/// range is refused.
struct FencedDevice
{
    bool live;
    CoProcessor kind;
    u16 vendor_id;
    u16 device_id;
    u8 bus;
    u8 device;
    u8 function;
    u8 _pad;
    u64 mmio_phys;       // page-aligned base of the BAR
    u64 mmio_size;       // total size in bytes (rounded up to a page)
    bool dma_quarantine; // set by IOMMU when it lands; v0 reads as false
};

inline constexpr u32 kMaxFencedDevices = 8;

/// Reset internal state. Idempotent. Called by `MePspGuardInit`
/// at boot before any registration runs.
void MePspGuardInit();

/// Register a coprocessor host interface as forbidden. Called by
/// the MEI / PSP probes right after their own MapMmio of the
/// register file succeeds. After this call, any subsequent
/// `mm::MapMmio` whose [phys, phys+bytes) overlaps the registered
/// range will return nullptr and emit a KLOG_WARN sentinel.
/// Returns the index of the new slot, or `kMaxFencedDevices` if
/// the table is full (which is itself logged as a WARN so the
/// limit can be lifted before it bites silently).
u32 MePspGuardRegister(const FencedDevice& dev);

/// Number of currently-fenced devices.
u32 MePspGuardCount();

/// Accessor — for shell / diagnostic output. Panics on
/// out-of-range index.
const FencedDevice& MePspGuardDevice(u32 index);

/// Return true if the half-open physical range [phys, phys+bytes)
/// overlaps any registered fenced device's BAR. Cheap (linear
/// scan over kMaxFencedDevices). Safe from any kernel context
/// including the panic / trap path.
bool MePspGuardIsForbiddenMmio(u64 phys, u64 bytes);

/// Return true if (bus, device, function) names a fenced
/// coprocessor PCI endpoint. Used by `PciConfigWrite32` to
/// refuse config-space writes that would otherwise let a
/// caller reach in via the legacy 0xCF8 / 0xCFC backdoor and
/// reconfigure BARs, IRQs, or capability state on the fenced
/// device. Reads remain allowed — they are observation only
/// and a real attacker already knows the device exists.
bool MePspGuardIsForbiddenBdf(u8 bus, u8 device, u8 function);

/// Number of `PciConfigWrite32` calls refused for hitting a
/// fenced BDF. Resets to 0 only by `MePspGuardInit`.
u64 MePspGuardConfigWriteRefusalCount();

/// Install AMT / vPro / IPMI port blocks into the kernel
/// firewall. Idempotent — safe to call more than once; duplicate
/// rules are detected and skipped. Returns the number of rules
/// newly installed (0 means "already in place"). Called from
/// `MePspGuardActivate` after the firewall is online.
u32 MePspGuardInstallNetworkBlocks();

/// Final activation step. Called from boot bringup AFTER both
/// `MeiInit` and `PspInit` have registered their devices.
/// Installs the network blocks, emits the boot-log summary
/// line, and primes counters used by the selftest. Idempotent.
void MePspGuardActivate();

/// Number of `MapMmio` calls that were refused because they
/// overlapped a fenced range. Resets to 0 only by `MePspGuardInit`.
u64 MePspGuardRefusalCount();

// ---------------------------------------------------------------------------
// Wave 25: Read-Only Hardware Posture Decoders (Intel CSME & AMD PSP/ASP).
// Strictly read-only value decoders over caller-supplied register snapshots —
// ZERO PCI configuration writes and ZERO MMIO writes.
// ---------------------------------------------------------------------------

// Intel CSME HECI1 PCI config space offsets (read-only observation).
inline constexpr u8 kCsmePciRegHfsts1 = 0x40u;
inline constexpr u8 kCsmePciRegHfsts2 = 0x48u;

// Intel CSME HFSTS1 bitfields, LSB-first. Source: coreboot
// src/soc/intel/skylake/include/soc/me.h `union me_hfsts1`:
//   working_state 0-3, mfg_mode 4, fpt_bad 5, operation_state 6-8,
//   fw_init_complete 9, ft_bup_ld_flr 10, update_in_progress 11,
//   error_code 12-15, operation_mode 16-19, reserved 20-23,
//   boot_options_present 24, reserved 25-29, d3_support_valid 30,
//   d0i3_support_valid 31.
inline constexpr u32 kHfsts1WorkingStateMask = 0x0000000Fu;
inline constexpr u32 kHfsts1ManufacturingMode = 1u << 4u;
inline constexpr u32 kHfsts1FptBad = 1u << 5u;
inline constexpr u32 kHfsts1OpStateShift = 6u;
inline constexpr u32 kHfsts1OpStateMask = 0x7u << kHfsts1OpStateShift;
inline constexpr u32 kHfsts1FwInitComplete = 1u << 9u;
inline constexpr u32 kHfsts1BupLoadFailure = 1u << 10u;
inline constexpr u32 kHfsts1FwUpdateInProgress = 1u << 11u;
inline constexpr u32 kHfsts1ErrorCodeShift = 12u;
inline constexpr u32 kHfsts1ErrorCodeMask = 0xFu << kHfsts1ErrorCodeShift;
inline constexpr u32 kHfsts1OpModeShift = 16u;
inline constexpr u32 kHfsts1OpModeMask = 0xFu << kHfsts1OpModeShift;
inline constexpr u32 kHfsts1BootOptionsPresent = 1u << 24u;
inline constexpr u32 kHfsts1D3SupportValid = 1u << 30u;
inline constexpr u32 kHfsts1D0i3SupportValid = 1u << 31u;

// Intel CSME HFSTS1 Current Working State values.
inline constexpr u8 kCsmeWorkStateReset = 0u;
inline constexpr u8 kCsmeWorkStateInit = 1u;
inline constexpr u8 kCsmeWorkStateRecovery = 2u;
inline constexpr u8 kCsmeWorkStateDisabled = 4u;
inline constexpr u8 kCsmeWorkStateNormal = 5u;

// Intel CSME HFSTS1 Operation Mode values.
inline constexpr u8 kCsmeRawOpModeNormal = 0u;
inline constexpr u8 kCsmeRawOpModeDebug = 2u;
inline constexpr u8 kCsmeRawOpModeSoftTempDisable = 3u; // HAP / AltMeDisable
inline constexpr u8 kCsmeRawOpModeSecOverrideJumper = 4u;
inline constexpr u8 kCsmeRawOpModeSecOverrideMei = 5u;
inline constexpr u8 kCsmeRawOpModeEnhancedDebug = 6u;
inline constexpr u8 kCsmeRawOpModeHapAltDisable = 7u;

// Intel CSME HFSTS2 bitfields, LSB-first. Source: coreboot
// src/soc/intel/skylake/include/soc/me.h `union me_hfsts2`:
//   reserved 0-3, cpu_replaced_sts 4, reserved 5-7, cpu_replaced_valid 8,
//   low_power_state 9, reserved 10-15, current_state 16-23,
//   current_pmevent 24-27, progress_code 28-31.
// Reserved bits are not decoded; no recovery / power-gating flag exists in
// this register, so none is derived from it.
inline constexpr u32 kHfsts2CpuReplacedSts = 1u << 4u;
inline constexpr u32 kHfsts2CpuReplacedValid = 1u << 8u;
inline constexpr u32 kHfsts2LowPowerState = 1u << 9u;
inline constexpr u32 kHfsts2CurrentStateShift = 16u;
inline constexpr u32 kHfsts2CurrentStateMask = 0xFFu << kHfsts2CurrentStateShift;
inline constexpr u32 kHfsts2CurrentPmEventShift = 24u;
inline constexpr u32 kHfsts2CurrentPmEventMask = 0xFu << kHfsts2CurrentPmEventShift;
inline constexpr u32 kHfsts2ProgressCodeShift = 28u;
inline constexpr u32 kHfsts2ProgressCodeMask = 0xFu << kHfsts2ProgressCodeShift;

enum class CsmeOperationMode : u8
{
    Unavailable = 0,
    Normal = 1,
    HapDisabled = 2,
    Recovery = 3,
    Manufacturing = 4,
    Debug = 5,
    SecurityOverride = 6,
    Unknown = 7,
};

const char* CsmeOperationModeName(CsmeOperationMode mode);

/// Decoded read-only Intel CSME hardware posture from HFSTS1 + HFSTS2.
struct CsmeHardwarePosture
{
    bool valid;
    u32 raw_hfsts1;
    u32 raw_hfsts2;
    u8 working_state;
    u8 raw_operation_mode;
    u8 error_code;
    CsmeOperationMode mode;
    bool fw_init_complete;
    bool manufacturing_mode;
    bool flash_descriptor_override;
    bool fpt_bad;
    bool bup_load_failure;
    bool update_in_progress;
    bool boot_options_present;
    // HFSTS2 fields; only meaningful when `hfsts2_valid` (HFSTS2 read was not
    // the all-1s value of an unbacked config read).
    bool hfsts2_valid;
    bool cpu_replaced;    // cpu_replaced_sts AND cpu_replaced_valid
    bool low_power_state; // HFSTS2 bit 9
    u8 current_state;     // HFSTS2 bits 16-23 (raw)
    u8 current_pmevent;   // HFSTS2 bits 24-27 (raw)
    u8 progress_code;     // HFSTS2 bits 28-31 (raw)
};

/// Pure read-only decoder for Intel CSME HFSTS1 (PCI 0x40) and HFSTS2 (PCI 0x48).
/// Fails closed (`valid = false`, `mode = Unavailable`) on unbacked all-0xFF /
/// all-0x00 PCI reads. Performs ZERO PCI config writes.
CsmeHardwarePosture DecodeIntelCsmePosture(u32 hfsts1, u32 hfsts2);

// AMD PSP capability register bits, LSB-first. Source: Linux
// drivers/crypto/ccp/psp-dev.h `union psp_cap_register`:
//   sev 0, tee 1, dbc_thru_ext 2, sfs 3, security_reporting 7, fused_part 8,
//   boot_integrity 9, debug_lock_on 10, tsme_status 13,
//   anti_rollback_status 15, rpmc_production_enabled 16,
//   rpmc_spirom_available 17, hsp_tpm_available 18, rom_armor_enforced 19.
// Bits 8 and up are only meaningful when security_reporting (bit 7) is set;
// otherwise they decode as `PspSecurityBit::Unknown`.
inline constexpr u32 kPspCapSev = 1u << 0u;
inline constexpr u32 kPspCapTee = 1u << 1u;
inline constexpr u32 kPspCapDbcThruExt = 1u << 2u;
inline constexpr u32 kPspCapSfs = 1u << 3u;
inline constexpr u32 kPspCapSecurityReporting = 1u << 7u;
inline constexpr u32 kPspCapFusedPart = 1u << 8u;
inline constexpr u32 kPspCapBootIntegrity = 1u << 9u;
inline constexpr u32 kPspCapDebugLockOn = 1u << 10u;
inline constexpr u32 kPspCapTsmeStatus = 1u << 13u;
inline constexpr u32 kPspCapAntiRollbackStatus = 1u << 15u;
inline constexpr u32 kPspCapRpmcProductionEnabled = 1u << 16u;
inline constexpr u32 kPspCapRpmcSpiromAvailable = 1u << 17u;
inline constexpr u32 kPspCapHspTpmAvailable = 1u << 18u;
inline constexpr u32 kPspCapRomArmorEnforced = 1u << 19u;

// AMD64 CPUID Fn8000_001F EAX memory encryption capability bits.
inline constexpr u32 kAmdCpuid8000001fSme = 1u << 0u;
inline constexpr u32 kAmdCpuid8000001fSev = 1u << 1u;
inline constexpr u32 kAmdCpuid8000001fPageFlushMsr = 1u << 2u;
inline constexpr u32 kAmdCpuid8000001fSevEs = 1u << 3u;
inline constexpr u32 kAmdCpuid8000001fSevSnp = 1u << 4u;

enum class AmdPspMode : u8
{
    Unavailable = 0,         // capability register unbacked (all-0s / all-1s)
    SecurityReporting = 1,   // readable, security_reporting set: bits 8+ decoded
    NoSecurityReporting = 2, // readable, security_reporting clear: bits 8+ unknown
};

const char* AmdPspModeName(AmdPspMode mode);

/// Tri-state for PSP security-report bits that are only defined when the
/// firmware sets `security_reporting`.
enum class PspSecurityBit : u8
{
    Unknown = 0,
    Clear = 1,
    Set = 2,
};

/// Decoded read-only AMD PSP/ASP capability + memory-encryption posture.
struct AmdPspHardwarePosture
{
    bool valid;
    u32 raw_capability;
    u32 raw_cpuid_8000001f_eax;
    AmdPspMode mode;
    // Capability bits 0-3 / 7 (always defined when `valid`).
    bool psp_sev;
    bool psp_tee;
    bool psp_dbc_thru_ext;
    bool psp_sfs;
    bool security_reporting;
    // Security-report bits (Unknown unless `security_reporting`).
    PspSecurityBit fused_part;
    PspSecurityBit boot_integrity;
    PspSecurityBit debug_lock_on;
    PspSecurityBit tsme_status;
    PspSecurityBit anti_rollback_status;
    PspSecurityBit rpmc_production_enabled;
    PspSecurityBit rpmc_spirom_available;
    PspSecurityBit hsp_tpm_available;
    PspSecurityBit rom_armor_enforced;
    // CPUID Fn8000_001F EAX (independent of the PSP register).
    bool sme_supported;
    bool sev_supported;
    bool sev_es_supported;
    bool sev_snp_supported;
};

/// Pure read-only decoder for the AMD PSP capability register
/// (`union psp_cap_register`) and CPUID Fn8000_001F EAX SME/SEV/SEV-ES/SEV-SNP
/// capability posture. Fails closed on unbacked all-0xFF / all-0x00
/// `psp_capability`. Performs ZERO hardware writes.
AmdPspHardwarePosture DecodeAmdPspPosture(u32 psp_capability, u32 cpuid_8000001f_eax);

/// Record and query the last read-only hardware posture snapshots observed at boot.
void MePspGuardRecordCsmePosture(u32 hfsts1, u32 hfsts2);
void MePspGuardRecordAmdPspPosture(u32 psp_capability, u32 cpuid_8000001f_eax);
CsmeHardwarePosture MePspGuardCsmePosture();
AmdPspHardwarePosture MePspGuardAmdPspPosture();

/// Boot self-test. Asserts:
///   - Tag lookup is wired up for every CoProcessor enumerator.
///   - The forbidden-range check correctly accepts a benign
///     phys range, rejects an overlapping one, and rejects an
///     adjacent-but-non-overlapping range only when it should.
///   - The refusal counter increments on a denied call.
/// Emits `[me-psp-selftest] PASS/FAIL` via the serial port so
/// it shows up in the boot log unconditionally; panics on FAIL.
void MePspGuardSelfTest();

} // namespace duetos::security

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

// Intel CSME HFSTS1 bitfields.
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
inline constexpr u32 kHfsts1ResetCountShift = 20u;
inline constexpr u32 kHfsts1ResetCountMask = 0xFu << kHfsts1ResetCountShift;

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

// Intel CSME HFSTS2 bitfields.
inline constexpr u32 kHfsts2NftpLoadFailure = 1u << 0u;
inline constexpr u32 kHfsts2MfsFailure = 1u << 4u;
inline constexpr u32 kHfsts2LowPowerState = 1u << 7u;
inline constexpr u32 kHfsts2PowerGated = 1u << 8u;
inline constexpr u32 kHfsts2ForceBootRecovery = 1u << 10u;
inline constexpr u32 kHfsts2FwUpdSafeBoot = 1u << 12u;
inline constexpr u32 kHfsts2PhaseShift = 24u;
inline constexpr u32 kHfsts2PhaseMask = 0xFu << kHfsts2PhaseShift;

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
    u8 reset_count;
    u8 boot_phase;
    CsmeOperationMode mode;
    bool fw_init_complete;
    bool manufacturing_mode;
    bool flash_descriptor_override;
    bool fpt_bad;
    bool bup_load_failure;
    bool nftp_load_failure;
    bool recovery_forced;
    bool power_gated;
};

/// Pure read-only decoder for Intel CSME HFSTS1 (PCI 0x40) and HFSTS2 (PCI 0x48).
/// Fails closed (`valid = false`, `mode = Unavailable`) on unbacked all-0xFF /
/// all-0x00 PCI reads. Performs ZERO PCI config writes.
CsmeHardwarePosture DecodeIntelCsmePosture(u32 hfsts1, u32 hfsts2);

// AMD PSP / ASP C2PMSG security status bits (read-only observation).
inline constexpr u32 kPspC2pMsgStatusMask = 0x0000FFFFu;
inline constexpr u32 kPspC2pMsgRomArmorEnabled = 1u << 25u;
inline constexpr u32 kPspC2pMsgTsmeEnabled = 1u << 26u;
inline constexpr u32 kPspC2pMsgFtpmEnabled = 1u << 27u;
inline constexpr u32 kPspC2pMsgDebugLockOn = 1u << 28u;
inline constexpr u32 kPspC2pMsgFusedSecureBoot = 1u << 29u;
inline constexpr u32 kPspC2pMsgRecovery = 1u << 30u;
inline constexpr u32 kPspC2pMsgReady = 1u << 31u;

// AMD64 CPUID Fn8000_001F EAX memory encryption capability bits.
inline constexpr u32 kAmdCpuid8000001fSme = 1u << 0u;
inline constexpr u32 kAmdCpuid8000001fSev = 1u << 1u;
inline constexpr u32 kAmdCpuid8000001fPageFlushMsr = 1u << 2u;
inline constexpr u32 kAmdCpuid8000001fSevEs = 1u << 3u;
inline constexpr u32 kAmdCpuid8000001fSevSnp = 1u << 4u;

enum class AmdPspMode : u8
{
    Unavailable = 0,
    Operational = 1,
    Recovery = 2,
    Fault = 3,
};

const char* AmdPspModeName(AmdPspMode mode);

/// Decoded read-only AMD PSP/ASP security & memory-encryption capability posture.
struct AmdPspHardwarePosture
{
    bool valid;
    u32 raw_c2pmsg_status;
    u32 raw_cpuid_8000001f_eax;
    u16 status_code;
    AmdPspMode mode;
    bool psp_ready;
    bool recovery_mode;
    bool platform_secure_boot;
    bool debug_locked;
    bool ftpm_enabled;
    bool tsme_enabled;
    bool rom_armor_enabled;
    bool sme_supported;
    bool sev_supported;
    bool sev_es_supported;
    bool sev_snp_supported;
};

/// Pure read-only decoder for AMD PSP/ASP `PSP_C2PMSG` status word and CPUID
/// Fn8000_001F EAX SME/SEV/SEV-ES/SEV-SNP capability posture. Fails closed on
/// unbacked all-0xFF / all-0x00 `c2pmsg_status`. Performs ZERO hardware writes.
AmdPspHardwarePosture DecodeAmdPspPosture(u32 c2pmsg_status, u32 cpuid_8000001f_eax);

/// Record and query the last read-only hardware posture snapshots observed at boot.
void MePspGuardRecordCsmePosture(u32 hfsts1, u32 hfsts2);
void MePspGuardRecordAmdPspPosture(u32 c2pmsg_status, u32 cpuid_8000001f_eax);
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

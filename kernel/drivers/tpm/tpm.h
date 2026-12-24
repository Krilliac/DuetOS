#pragma once

#include "drivers/tpm/tpm_crb.h"
#include "drivers/tpm/tpm_nv.h"
#include "drivers/tpm/tpm_seal.h"
#include "power/shutdown.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — TPM 2.0 command layer (sealing half only).
 *
 * Sits on `drivers/tpm/tpm_tis` (FIFO/TIS byte pipe), `drivers/tpm/tpm_crb`
 * (CRB MMIO transport for AMD fTPM / Intel PTT), and `drivers/tpm/tpm_wire`
 * (marshalling), exposing the small set of operations DuetOS is willing to
 * perform. Read the header of `tpm_wire.h` before extending this file: the
 * set of commands that may reach the bus is an allow-list, and the identity
 * half is permanently excluded from it.
 *
 * WHAT THIS DELIBERATELY DOES NOT EXPOSE, at any privilege level:
 *   - the endorsement key, its public half, or its certificate
 *   - attestation identity keys
 *   - quote signing or any other signed assertion
 *   - a raw "submit this buffer to the TPM" entrypoint
 *
 * That last one matters as much as the others. A generic passthrough
 * would let any caller hand-marshal TPM2_Quote and defeat the
 * allow-list, so every operation below is a typed function that builds
 * its own command. There is intentionally no way to say "send these
 * bytes".
 *
 * Context: kernel. `TpmInit` runs once from BootBringupKernelServices
 * alongside the other ACPI-discovered drivers. Every entrypoint below
 * takes `g_tpm_lock` and may spin for milliseconds; none may be called
 * from an interrupt handler.
 *
 * On a machine with no TPM every operation returns `NoDevice`. That is
 * a distinct answer from a TPM that answered — no path in this file
 * ever substitutes a zero, an empty digest, or a fabricated success
 * for an absent chip.
 */

namespace duetos::drivers::tpm
{

// ---------------------------------------------------------------------------
// Transport, Vendor Family, and TPM2_GetCapability Constants
// ---------------------------------------------------------------------------

enum class TpmTransport : u8
{
    None = 0u,
    FifoTis = 1u,
    CrbMmio = 2u,
};

enum class TpmVendorFamily : u8
{
    Unknown = 0u,
    AmdFtpm = 1u,      // "AMD\0" / "AMD " — AMD PSP firmware TPM
    IntelPtt = 2u,     // "INTC"           — Intel Platform Trust Technology
    Infineon = 3u,     // "IFX\0" / "IFX " — Infineon OPTIGA discrete TPM
    Nuvoton = 4u,      // "NTC\0" / "NTC " — Nuvoton NPCT discrete TPM
    StMicro = 5u,      // "STM " / "STM\0" — STMicroelectronics discrete TPM
    SwTpm = 6u,        // "SWTP" / "IBM "  — software TPM (QEMU swtpm)
    MicrosoftSim = 7u, // "MSFT"           — Microsoft TPM 2.0 simulator
};

// TCG TPM Vendor ID Registry 4-byte ASCII codes (big-endian u32).
inline constexpr u32 kTpmMfgAmdNul = 0x414D4400u;        // "AMD\0"
inline constexpr u32 kTpmMfgAmdSpace = 0x414D4420u;      // "AMD "
inline constexpr u32 kTpmMfgIntel = 0x494E5443u;         // "INTC"
inline constexpr u32 kTpmMfgInfineonNul = 0x49465800u;   // "IFX\0"
inline constexpr u32 kTpmMfgInfineonSpace = 0x49465820u; // "IFX "
inline constexpr u32 kTpmMfgNuvotonNul = 0x4E544300u;    // "NTC\0"
inline constexpr u32 kTpmMfgNuvotonSpace = 0x4E544320u;  // "NTC "
inline constexpr u32 kTpmMfgStMicroSpace = 0x53544D20u;  // "STM "
inline constexpr u32 kTpmMfgStMicroNul = 0x53544D00u;    // "STM\0"
inline constexpr u32 kTpmMfgSwTpm = 0x53575450u;         // "SWTP"
inline constexpr u32 kTpmMfgIbmSpace = 0x49424D20u;      // "IBM "
inline constexpr u32 kTpmMfgIbmNul = 0x49424D00u;        // "IBM\0"
inline constexpr u32 kTpmMfgMicrosoft = 0x4D534654u;     // "MSFT"

// TPM2_GetCapability capability and property constants (TCG Part 2).
inline constexpr u32 kTpmCapPcrs = 0x00000005u;
inline constexpr u32 kTpmCapTpmProperties = 0x00000006u;

inline constexpr u32 kTpmPtManufacturer = 0x00000105u;
inline constexpr u32 kTpmPtVendorString1 = 0x00000106u;
inline constexpr u32 kTpmPtFirmwareVersion1 = 0x0000010Bu;
inline constexpr u32 kTpmPtFirmwareVersion2 = 0x0000010Cu;
inline constexpr u32 kTpmPtStartupClear = 0x00000201u;    // TPMA_STARTUP_CLEAR
inline constexpr u32 kTpmaStartupClearOrderly = 1u << 31; // a TPM2_Shutdown preceded this TPM2_Startup

// Hash algorithm IDs for TPM_CAP_PCRS bank decoding.
inline constexpr u16 kTpmAlgSha1 = 0x0004u;
inline constexpr u16 kTpmAlgSha256 = 0x000Bu;
inline constexpr u16 kTpmAlgSha384 = 0x000Cu;
inline constexpr u16 kTpmAlgSha512 = 0x000Du;
inline constexpr u16 kTpmAlgSm3_256 = 0x0012u;

// Bitmask flags for active PCR banks.
inline constexpr u32 kTpmPcrBankSha1 = 1u << 0u;
inline constexpr u32 kTpmPcrBankSha256 = 1u << 1u;
inline constexpr u32 kTpmPcrBankSha384 = 1u << 2u;
inline constexpr u32 kTpmPcrBankSha512 = 1u << 3u;
inline constexpr u32 kTpmPcrBankSm3 = 1u << 4u;

inline constexpr u32 kMaxTpmPcrBanks = 8u;

/// Chip identity. This is a MODEL identifier (vendor / part / stepping),
/// not a unit identifier — every chip of the same part reports the same
/// values, so it cannot single out a machine. It is surfaced to the
/// kernel shell for diagnostics and is not reachable from ring 3.
struct TpmIdentity
{
    u16 vendor_id = 0;
    u16 device_id = 0;
    u8 revision_id = 0;
    bool started = false; // TPM2_Startup accepted (or was already done)
    TpmTransport transport = TpmTransport::None;
    u32 manufacturer_id = 0u;
    TpmVendorFamily vendor_family = TpmVendorFamily::Unknown;
    u32 pcr_banks_mask = 0u;
    u8 active_pcr_bank_count = 0u;
    u32 firmware_version_1 = 0u;
    u32 firmware_version_2 = 0u;
};

// ---------------------------------------------------------------------------
// Hardened CRB Control State Machine & Capability Decoders (freestanding)
// ---------------------------------------------------------------------------

enum class CrbControlState : u8
{
    Idle = 0u,
    Ready = 1u,
    Executing = 2u,
    Error = 3u,
    Absent = 4u,
};

struct CrbHardenedTimeouts
{
    u32 locality_polls = 20000u;
    u32 ready_polls = 20000u;
    u32 idle_polls = 20000u;
    u32 start_polls = 200000u;
    u32 cancel_polls = 20000u;
};

struct TpmCapabilityProperties
{
    u32 manufacturer_id = 0u;
    TpmVendorFamily vendor_family = TpmVendorFamily::Unknown;
    u32 firmware_version_1 = 0u;
    u32 firmware_version_2 = 0u;
    bool has_manufacturer = false;
    bool has_firmware_version = false;
    bool has_startup_clear = false;
    u32 startup_clear = 0u; // TPMA_STARTUP_CLEAR bits
    u32 property_count = 0u;
};

struct TpmPcrBankInfo
{
    u16 hash_alg = 0u;
    u8 select_size = 0u;
    u32 active_pcr_mask = 0u;
};

struct TpmCapabilityPcrs
{
    u32 bank_count = 0u;
    u32 bank_mask = 0u;
    bool has_sha256_bank = false;
    TpmPcrBankInfo banks[kMaxTpmPcrBanks]{};
};

/// Classify the live CRB control register snapshot (`CRB_CTRL_STS`, `CRB_CTRL_START`).
CrbControlState TpmCrbClassifyControlState(u32 ctrl_sts, u32 ctrl_start) noexcept;

/// Hardened CRB locality 0 acquisition over `CRB_LOC_STATE` / `CRB_LOC_CTRL` / `CRB_LOC_STS`.
/// Detects already-granted locality 0, handles `beenSeized`, fails closed on `0xFFFFFFFF`
/// (`NoDevice`), and enforces bounded polling (`Timeout`).
::duetos::core::Result<void> TpmCrbAcquireLocalityHardened(const crb::CrbRegOps& ops, u32 poll_limit = 20000u) noexcept;

/// Hardened CRB Idle/Error/Stuck-Start -> Ready transition over `CRB_CTRL_REQ` / `CRB_CTRL_STS`.
/// Cancels a stuck `CRB_CTRL_START` if set, recovers latched `CTRL_STS.tpmSts` errors,
/// and enforces bounded polling on `cmdReady` handshake completion.
::duetos::core::Result<void> TpmCrbEnsureReadyHardened(
    const crb::CrbRegOps& ops, const CrbHardenedTimeouts& timeouts = CrbHardenedTimeouts{}) noexcept;

/// Hardened CRB Ready -> Idle transition over `CRB_CTRL_REQ` / `CRB_CTRL_STS` (respects
/// `idle_bypass` when advertised by `CRB_INTF_ID`, enforces bounded timeout otherwise).
::duetos::core::Result<void> TpmCrbTransitionIdleHardened(
    const crb::CrbRegOps& ops, bool idle_bypass = false,
    const CrbHardenedTimeouts& timeouts = CrbHardenedTimeouts{}) noexcept;

/// Hardened end-to-end CRB MMIO transaction enforcing the sealing-only allow-list,
/// hardened locality + Ready/Idle transitions, bounded `CRB_CTRL_START` polling with
/// `CRB_CTRL_CANCEL` on timeout, and response-size TOCTOU defense.
::duetos::core::Result<u32> TpmCrbTransactHardened(
    const crb::CrbRegOps& ops, const crb::CrbDeviceInfo& info, const u8* cmd, u32 cmd_len, u8* rsp, u32 rsp_cap,
    const CrbHardenedTimeouts& timeouts = CrbHardenedTimeouts{}) noexcept;

/// Map a big-endian 4-byte `TPM_PT_MANUFACTURER` ID (e.g. `AMD `, `INTC`, `IFX `, `NTC `)
/// to its vendor family.
TpmVendorFamily TpmDecodeManufacturer(u32 manufacturer_id) noexcept;

/// Stable short string for a `TpmVendorFamily`.
const char* TpmVendorFamilyName(TpmVendorFamily family) noexcept;

/// Format a 4-byte big-endian `TPM_PT_MANUFACTURER` ID as a printable 4-char C-string.
void TpmFormatManufacturerId(u32 manufacturer_id, char out[5]) noexcept;

/// Map a TPM hash algorithm ID (`kTpmAlgSha*`) to a `kTpmPcrBank*` bit flag (0 if unknown).
u32 TpmPcrBankFlagFromAlg(u16 hash_alg) noexcept;

/// Build a `TPM2_GetCapability` command (allow-listed read-only metadata command `0x17A`).
/// Returns total command bytes written, or 0 on invalid arguments/overflow.
u32 TpmBuildGetCapability(u8* out, u32 capacity, u32 capability, u32 property, u32 property_count) noexcept;

/// Parse a `TPM2_GetCapability(TPM_CAP_TPM_PROPERTIES)` response, extracting
/// `TPM_PT_MANUFACTURER` and `TPM_PT_FIRMWARE_VERSION_1/2` safely within bounds.
bool TpmParseGetCapabilityProperties(const u8* data, u32 length, TpmCapabilityProperties* out,
                                     bool* out_more_data = nullptr) noexcept;

/// Parse a `TPM2_GetCapability(TPM_CAP_PCRS)` response, extracting active PCR banks
/// (`SHA-1`, `SHA-256`, `SHA-384`, `SHA-512`, `SM3`) safely within bounds.
bool TpmParseGetCapabilityPcrs(const u8* data, u32 length, TpmCapabilityPcrs* out,
                               bool* out_more_data = nullptr) noexcept;

// ---------------------------------------------------------------------------
// Kernel TPM 2.0 Command Layer (Sealing Half Only)
// ---------------------------------------------------------------------------

/// Probe the ACPI TPM2 table and TIS/CRB window, start the TPM if firmware
/// has not, query read-only capabilities (manufacturer & PCR banks), and mix
/// a sample of its RNG into the kernel entropy pool. Safe to call once;
/// later calls are no-ops. Never panics — a missing or broken TPM degrades
/// to `present=no` and the rest of boot continues.
void TpmInit();

/// True iff a TPM responded to the probe AND accepted TPM2_Startup.
/// A chip that answered the bus but failed startup is NOT present for
/// the purposes of sealing, and reports so rather than half-working.
bool TpmPresent();

/// Shutdown hook (power/shutdown.h, ControllerOff phase, after the disks): send
/// TPM2_Shutdown(CLEAR) and wait at most kTpmShutdownLimitMs for the answer.
/// Afterwards every other command is refused, because one more command would
/// undo the clean state. Registered only when a TPM is present.
void TpmShutdownPrepare(::duetos::power::ShutdownKind kind);

/// Identity as read at probe. Zeroed when `TpmPresent()` is false.
TpmIdentity TpmGetIdentity();

/// Fill `out` with `length` bytes from the TPM's hardware RNG.
///
/// The TPM may return fewer bytes per command than requested; this
/// loops until `length` is satisfied or the chip stops making
/// progress. Returns `NoDevice` with no TPM, `IoError` if the chip
/// returns a short read twice in a row.
///
/// NOTE: kernel callers should normally use `core::RandomFillBytes`
/// instead. This is the source that feeds it, not a competitor to it —
/// `TpmInit` mixes TPM output into the shared pool, so the pool already
/// carries this entropy and cannot be made worse by it.
::duetos::core::Result<void> TpmGetRandom(u8* out, u32 length);

/// Read one SHA-256 bank PCR. `index` must be < 24.
::duetos::core::Result<void> TpmPcrRead(u32 index, u8 out_digest[32]);

/// Extend one SHA-256 bank PCR: PCR[index] = SHA256(PCR[index] || digest).
///
/// Extension is one-way and cannot be undone short of a platform
/// reset, which is the entire point — it is what makes a PCR a
/// tamper-evident record of what ran.
::duetos::core::Result<void> TpmPcrExtend(u32 index, const u8 digest[32]);

/// Software mirror of the PCR extend rule, for computing an expected
/// value without touching hardware. `pcr` is updated in place.
void TpmPcrExtendSoftware(u8 pcr[32], const u8 digest[32]);

/// Seal `secret` (`1..wire::kMaxSealedSecretBytes` bytes) under the
/// owner ECC P-256 storage primary key, bound to the current values of
/// the SHA-256 PCRs selected by `pcr_mask` (bits 0..23, non-zero).
///
/// The resulting `out_blob` can only be unsealed via `TpmUnseal` when
/// the chip's PCRs match those active at sealing time; password auth is
/// deliberately disabled on the sealed object (`kObjUserWithAuth` off).
::duetos::core::Result<void> TpmSeal(u32 pcr_mask, const u8* secret, u16 secret_len, SealedBlob* out_blob);

/// Unseal `blob` back into `out_secret` using a live `TPM2_PolicyPCR`
/// session over `blob.pcr_mask`.
///
/// Returns `PermissionDenied` if the current PCR values do not satisfy
/// the sealed policy, `BufferTooSmall` if `out_capacity` cannot fit the
/// secret, or `NoDevice` when no TPM is present.
::duetos::core::Result<void> TpmUnseal(const SealedBlob& blob, u8* out_secret, u32 out_capacity, u16* out_length);

/// NV monotonic counters (see tpm_nv.h for the attribute template and
/// why an existing Index is adopted only on an exact attribute + Name
/// match). `nv_index` must be in the Owner NV range; DuetOS's indices are
/// `nv::kNvIndexRollbackCounter`, `nv::kNvIndexSelfTestCounter` and
/// `nv::kNvIndexBaselineCounter`.
/// Each call takes `g_tpm_lock` for its whole ReadPublic → verify → act
/// sequence. A TPM counter only ever increases; there is no reset.
///
/// Ensure: adopt the Index if it matches, define it (owner auth, empty)
/// if absent, initialise it if never incremented; returns its value.
/// Errors: NoDevice, InvalidIndex, IndexMismatch (taken with the wrong
/// attributes or Name — refused, never adopted), NvSpaceExhausted,
/// AuthFailed (owner password set / hierarchy disabled), Lockout, NvBusy,
/// Corrupt, Transport, TpmError.
::duetos::core::Result<u64, TpmNvError> TpmNvCounterEnsure(u32 nv_index);

/// Verify the Index and read its value. Additionally NotDefined /
/// Uninitialized when Ensure has never run for it.
::duetos::core::Result<u64, TpmNvError> TpmNvCounterRead(u32 nv_index);

/// TpmNvCounterRead that also reports `*out_anchor_proven` (may be null):
/// true iff NV_ReadPublic proved the Index is exactly the DuetOS counter
/// with TPMA_NV_WRITTEN set, even when the value read that follows fails;
/// false when existence is unknown (NoDevice, ReadPublic failed) or
/// disproved (NotDefined, IndexMismatch, Uninitialized). See
/// nv::NvCounterReadAnchored.
::duetos::core::Result<u64, TpmNvError> TpmNvCounterReadAnchored(u32 nv_index, bool* out_anchor_proven);

/// Verify the Index, increment it, and return the new value.
::duetos::core::Result<u64, TpmNvError> TpmNvCounterIncrement(u32 nv_index);

/// Boot self-test. The wire/decode/CRB-state-machine assertions always run;
/// the live round-trip (GetRandom + PCR read + NV counter increment on
/// `nv::kNvIndexSelfTestCounter`) only runs when a TPM is present,
/// and reports which of the two it did so a passing line can never be
/// mistaken for evidence about hardware that is not there.
void TpmSelfTest();

} // namespace duetos::drivers::tpm

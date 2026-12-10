#pragma once

#include "crypto/sha256.h"
#include "drivers/tpm/tpm_seal.h"
#include "drivers/tpm/tpm_wire.h"
#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — TPM 2.0 Command Response Buffer (CRB) transport, ACPI TPM2
 * table parser, software PCR bank / quote verifier, and sealed-object
 * envelope codec.
 *
 * FREESTANDING by design: zero heap allocation, zero kernel-only globals,
 * zero direct MMIO pointer dereferences inside the protocol core. All
 * register and buffer accesses flow through `CrbRegOps` so both bare-metal
 * MMIO backends and synthetic host-test harnesses drive the exact same
 * state machine.
 *
 * Hardware absence rule (same contract as `tpm_tis.h`):
 *   An unbacked or wedged MMIO window reads back all-0xFF or all-0x00.
 *   `CrbProbe` maps both to `ErrorCode::NoDevice` and NEVER fabricates a
 *   present device.
 *
 * References:
 *   - TCG ACPI Specification for Family "1.2" and "2.0" (Table 7: TPM2)
 *   - TCG PC Client Platform TPM Profile (PTP) Specification 1.05 §5.5.2.3
 *   - TCG TPM 2.0 Library Part 2 §10.12 (TPMS_ATTEST / TPMS_QUOTE_INFO)
 *   - TCG TPM 2.0 Library Part 3 §23.7 (TPM2_PolicyPCR)
 */

namespace duetos::drivers::tpm::crb
{

// ---------------------------------------------------------------------------
// ACPI "TPM2" table parser
// ---------------------------------------------------------------------------

inline constexpr usize kAcpiTpm2MinLength = 52u;
inline constexpr usize kAcpiTpm2MaxLength = 4096u;
inline constexpr usize kAcpiTpm2StartParamsMax = 12u;
inline constexpr usize kAcpiTpm2LogAreaMinTableLen = 76u;

/// TCG ACPI TPM2 Table Start Method values (TCG ACPI Spec Table 7).
/// Matches `kernel/drivers/tpm/tpm.cpp` (`kStartMethodTis12Fifo = 2`,
/// `kStartMethodFifoMmio = 6`).
enum class AcpiStartMethod : u32
{
    AcpiStart = 2u,          // Legacy TIS / ACPI Start (non-CRB)
    FifoMmio = 6u,           // Memory Mapped I/O (PTP FIFO / TIS, non-CRB)
    CrbMmio = 7u,            // Command Response Buffer (memory-mapped CTRL_START)
    CrbCrbAndAcpiStart = 8u, // CRB with both CTRL_START and ACPI Start
    ArmSmc = 11u,            // CRB with ARM SMC Start Method
};

/// True iff `method` drives a Command Response Buffer (CRB) register block on x86.
inline constexpr bool IsCrbStartMethod(AcpiStartMethod method)
{
    return method == AcpiStartMethod::CrbMmio || method == AcpiStartMethod::CrbCrbAndAcpiStart;
}

/// True iff `method` uses an ACPI Start trigger alongside MMIO CTRL_START.
inline constexpr bool UsesAcpiStartMethod(AcpiStartMethod method)
{
    return method == AcpiStartMethod::CrbCrbAndAcpiStart;
}

/// Parsed fields of an ACPI "TPM2" table.
/// Plain aggregate (no default member initializers) so it stays trivially copyable.
struct AcpiTpm2Info
{
    u32 table_length;
    u8 revision;
    u16 platform_class;
    u64 control_area_pa;
    AcpiStartMethod start_method;
    u32 raw_start_method;
    u8 start_params_len;
    u8 start_params[kAcpiTpm2StartParamsMax];
    bool has_log_area;
    u32 log_area_min_len;
    u64 log_area_start_pa;
};

/// Validate and parse a raw ACPI "TPM2" table from `buf[0..len)`.
/// Checks the `"TPM2"` signature, length >= 52 and <= `len`, 8-bit ACPI
/// checksum, platform class (0 = Client, 1 = Server), known TCG start method,
/// and non-zero aligned `control_area_pa` for CRB start methods.
/// Rejects malformed or truncated tables cleanly without reading out of bounds.
::duetos::core::Result<void> ParseAcpiTpm2Table(const u8* buf, usize len, AcpiTpm2Info* out);

// ---------------------------------------------------------------------------
// CRB MMIO register layout & state machine (TCG PC Client PTP §5.5.2.3)
// ---------------------------------------------------------------------------

inline constexpr u64 kCrbDefaultPhysBase = 0xFED40000ULL;
inline constexpr u32 kCrbLocalityBytes = 0x1000u;
inline constexpr u32 kMaxCrbBufferBytes = 4096u;
inline constexpr u32 kDefaultPollLimit = 100000u;

// Register offsets within locality 0.
inline constexpr u32 kRegLocState = 0x0000u;
inline constexpr u32 kRegLocCtrl = 0x0008u;
inline constexpr u32 kRegLocSts = 0x000Cu;
inline constexpr u32 kRegIntfIdLo = 0x0030u;
inline constexpr u32 kRegIntfIdHi = 0x0034u;
inline constexpr u32 kRegCtrlReq = 0x0040u;
inline constexpr u32 kRegCtrlSts = 0x0044u;
inline constexpr u32 kRegCtrlCancel = 0x0048u;
inline constexpr u32 kRegCtrlStart = 0x004Cu;
inline constexpr u32 kRegIntEnable = 0x0050u;
inline constexpr u32 kRegIntSts = 0x0054u;
inline constexpr u32 kRegCmdSize = 0x0058u;
inline constexpr u32 kRegCmdAddrLo = 0x005Cu;
inline constexpr u32 kRegCmdAddrHi = 0x0060u;
inline constexpr u32 kRegRspSize = 0x0064u;
inline constexpr u32 kRegRspAddrLo = 0x0068u;
inline constexpr u32 kRegRspAddrHi = 0x006Cu;
inline constexpr u32 kRegDataBuffer = 0x0080u;

// TPM_LOC_STATE bits.
inline constexpr u32 kLocStateEstablished = 1u << 0u;
inline constexpr u32 kLocStateAssigned = 1u << 1u;
inline constexpr u32 kLocStateActiveShift = 2u;
inline constexpr u32 kLocStateActiveMask = 0x7u << kLocStateActiveShift;
inline constexpr u32 kLocStateBeenSeized = 1u << 5u;
inline constexpr u32 kLocStateValid = 1u << 7u;

// TPM_LOC_CTRL bits.
inline constexpr u32 kLocCtrlRequestAccess = 1u << 0u;
inline constexpr u32 kLocCtrlRelinquish = 1u << 1u;
inline constexpr u32 kLocCtrlSeize = 1u << 2u;
inline constexpr u32 kLocCtrlResetEstab = 1u << 3u;

// TPM_LOC_STS bits.
inline constexpr u32 kLocStsGranted = 1u << 0u;
inline constexpr u32 kLocStsBeenSeized = 1u << 1u;

// TPM_CRB_INTF_ID low-word fields.
inline constexpr u32 kIntfTypeMask = 0x0Fu;
inline constexpr u8 kIntfTypeFifo = 0x00u;
inline constexpr u8 kIntfTypeCrb = 0x01u;
inline constexpr u32 kIntfVersionShift = 4u;
inline constexpr u32 kIntfVersionMask = 0x0Fu;
inline constexpr u32 kIntfCapIdleBypass = 1u << 11u;
inline constexpr u32 kIntfCapCrb = 1u << 16u;
inline constexpr u32 kIntfRidShift = 24u;

// TPM_CRB_CTRL_REQ bits.
inline constexpr u32 kCtrlReqCmdReady = 1u << 0u;
inline constexpr u32 kCtrlReqGoIdle = 1u << 1u;

// TPM_CRB_CTRL_STS bits.
inline constexpr u32 kCtrlStsError = 1u << 0u;
inline constexpr u32 kCtrlStsIdle = 1u << 1u;

// TPM_CRB_CTRL_CANCEL values.
inline constexpr u32 kCtrlCancelClear = 0x00000000u;
inline constexpr u32 kCtrlCancelSet = 0x00000001u;

// TPM_CRB_CTRL_START bit.
inline constexpr u32 kCtrlStartBit = 1u << 0u;

/// Compose a synthetic 64-bit `TPM_CRB_INTF_ID` value.
inline constexpr u64 MakeIntfId(u16 vendor_id, u16 device_id, u8 revision_id, u8 intf_type = kIntfTypeCrb,
                                u8 intf_version = 1u, bool idle_bypass = false)
{
    u32 lo = (static_cast<u32>(intf_type) & kIntfTypeMask) |
             ((static_cast<u32>(intf_version) & kIntfVersionMask) << kIntfVersionShift) | kIntfCapCrb |
             (static_cast<u32>(revision_id) << kIntfRidShift);
    if (idle_bypass)
    {
        lo |= kIntfCapIdleBypass;
    }
    const u32 hi = static_cast<u32>(vendor_id) | (static_cast<u32>(device_id) << 16u);
    return static_cast<u64>(lo) | (static_cast<u64>(hi) << 32u);
}

/// True iff `did_vid` represents a real responder (not unbacked 0xFFFFFFFF or wedged 0x00000000).
inline constexpr bool CrbDidVidIsResponder(u32 did_vid)
{
    if (did_vid == 0xFFFFFFFFu || did_vid == 0x00000000u)
    {
        return false;
    }
    const u16 vid = static_cast<u16>(did_vid & 0xFFFFu);
    return vid != 0xFFFFu && vid != 0x0000u;
}

/// Abstract MMIO + command/response buffer operations for CRB transport.
/// Guarantees zero direct hardware access in hosted tests.
struct CrbRegOps
{
    void* ctx;
    u32 (*read32)(void* ctx, u32 offset);
    void (*write32)(void* ctx, u32 offset, u32 value);
    u64 (*read64)(void* ctx, u32 offset);
    bool (*write_cmd_buf)(void* ctx, u64 pa, const u8* src, u32 len);
    bool (*read_rsp_buf)(void* ctx, u64 pa, u8* dst, u32 len);
    // Optional ACPI-Start trigger hook (invoked after CTRL_START=1 for
    // CrbAcpiStart and CrbCrbAndAcpiStart start methods).
    bool (*acpi_start_hook)(void* ctx);
};

/// Discovered CRB device identity and bounds-checked buffer geometry.
/// Plain aggregate (no default member initializers) for `core::Result<T>`.
struct CrbDeviceInfo
{
    u16 vendor_id;
    u16 device_id;
    u8 revision_id;
    u8 interface_type;
    u8 interface_version;
    bool idle_bypass;
    u64 cmd_pa;
    u32 cmd_size;
    u64 rsp_pa;
    u32 rsp_size;
};

/// Request locality 0 via `LOC_CTRL.requestAccess` and poll `LOC_STATE`/`LOC_STS`.
::duetos::core::Result<void> CrbRequestLocality(const CrbRegOps& ops, u32 poll_limit = kDefaultPollLimit);

/// Relinquish locality 0 via `LOC_CTRL.relinquish`.
void CrbRelinquishLocality(const CrbRegOps& ops);

/// Transition CRB control area from Idle to Ready (`CTRL_REQ.cmdReady`).
::duetos::core::Result<void> CrbGoReady(const CrbRegOps& ops, u32 poll_limit = kDefaultPollLimit);

/// Transition CRB control area from Ready to Idle (`CTRL_REQ.goIdle`).
::duetos::core::Result<void> CrbGoIdle(const CrbRegOps& ops, u32 poll_limit = kDefaultPollLimit);

/// Cancel an in-flight command (`CTRL_CANCEL` assert -> wait `CTRL_START==0` -> deassert).
::duetos::core::Result<void> CrbCancelCommand(const CrbRegOps& ops, u32 poll_limit = kDefaultPollLimit);

/// Recover from a latched `CTRL_STS.tpmSts` error or stuck start condition
/// (cancel if started, cycle Idle -> Ready, verify clean Ready state).
::duetos::core::Result<void> CrbRecoverError(const CrbRegOps& ops, u32 poll_limit = kDefaultPollLimit);

/// Probe CRB identity and command/response buffer geometry through `ops`.
/// Fails closed with `NoDevice` on all-0xFF or all-0x00 VID/DID.
/// Bounds-checks `cmd_pa`/`cmd_size` and `rsp_pa`/`rsp_size` (capped <= 4096).
::duetos::core::Result<CrbDeviceInfo> CrbProbe(const CrbRegOps& ops, u32 poll_limit = kDefaultPollLimit);

/// Execute one complete CRB transaction:
///   RequestLocality -> GoReady (or RecoverError) -> write cmd -> CTRL_START
///   [+ optional ACPI-Start hook] -> poll completion (cancel on timeout) ->
///   read & bounds-check response -> GoIdle -> RelinquishLocality.
::duetos::core::Result<u32> CrbTransact(const CrbRegOps& ops, const CrbDeviceInfo& info, AcpiStartMethod start_method,
                                        const u8* cmd, u32 cmd_len, u8* rsp, u32 rsp_cap,
                                        u32 poll_limit = kDefaultPollLimit);

/// Optional command execution callback for `CrbSimulatedDevice`.
/// Returns total response length written into `rsp[0..rsp_cap)`.
using CrbCommandHandler = u32 (*)(void* user_ctx, const u8* cmd, u32 cmd_len, u8* rsp, u32 rsp_cap);

/// Synthetic CRB MMIO register block + caller-backed command/response buffer
/// for kernel self-tests and hosted unit tests. Small footprint (< 200 B).
struct CrbSimulatedDevice
{
    u64 intf_id = 0ULL;
    u32 loc_state = kLocStateValid;
    u32 loc_sts = 0u;
    u32 ctrl_req = 0u;
    u32 ctrl_sts = kCtrlStsIdle;
    u32 ctrl_cancel = 0u;
    u32 ctrl_start = 0u;
    u64 cmd_pa = kCrbDefaultPhysBase + kRegDataBuffer;
    u32 cmd_size = 0u;
    u64 rsp_pa = kCrbDefaultPhysBase + kRegDataBuffer;
    u32 rsp_size = 0u;

    u8* cmd_storage = nullptr;
    u32 cmd_storage_cap = 0u;
    u8* rsp_storage = nullptr;
    u32 rsp_storage_cap = 0u;
    u32 last_cmd_len = 0u;
    u32 last_rsp_len = 0u;

    // Fault-injection and protocol-timing controls.
    u32 exec_delay_polls = 0u;
    u32 pending_polls = 0u;
    bool wait_for_acpi_start = false;
    bool acpi_start_armed = false;
    bool fail_acpi_start = false;
    bool inject_fatal_error = false;
    bool inject_stuck_start = false;
    bool reject_locality = false;

    // Observable state-machine counters.
    u32 acpi_start_count = 0u;
    u32 cancel_count = 0u;
    u32 error_recovery_count = 0u;
    u32 ready_transitions = 0u;
    u32 idle_transitions = 0u;
    u32 locality_acquires = 0u;
    u32 locality_releases = 0u;
    u32 commands_executed = 0u;

    CrbCommandHandler command_handler = nullptr;
    void* handler_ctx = nullptr;

    void Init(u8* cmd_buf, u32 cmd_cap, u8* rsp_buf, u32 rsp_cap, u16 vendor_id = 0x15D1u, u16 device_id = 0x001Bu,
              u8 revision_id = 0x01u);

    CrbRegOps MakeOps();
};

/// Probe a synthetic `CrbSimulatedDevice` through the full `CrbProbe` path.
::duetos::core::Result<CrbDeviceInfo> CrbProbeSimulated(CrbSimulatedDevice& dev, u32 poll_limit = kDefaultPollLimit);

/// Self-check proving that all-0xFFFFFFFF and all-0x00000000 VID/DID (as well
/// as full-zero and full-ones INTF_ID) fail closed with `ErrorCode::NoDevice`.
bool CrbProbeNoDeviceCheck();

// ---------------------------------------------------------------------------
// Software SHA-256 PCR bank (24 PCRs)
// ---------------------------------------------------------------------------

inline constexpr u32 kPcrCount = wire::kPcrCount;
inline constexpr u32 kDigestBytes = crypto::kSha256DigestBytes;

struct CrbPcrBank
{
    u8 values[kPcrCount][kDigestBytes];
    u32 update_counter;

    void Reset();
    ::duetos::core::Result<void> Extend(u32 index, const u8 digest[kDigestBytes]);
    ::duetos::core::Result<void> ExtendData(u32 index, const u8* data, u32 len);
    ::duetos::core::Result<void> Read(u32 index, u8 out_digest[kDigestBytes]) const;
    ::duetos::core::Result<void> ComputeCompositeDigest(u32 pcr_mask, u8 out_digest[kDigestBytes]) const;
    ::duetos::core::Result<void> ComputePolicyDigest(u32 pcr_mask, u8 out_policy[kDigestBytes]) const;
};

// ---------------------------------------------------------------------------
// TPM2_Quote attestation body (TPMS_ATTEST / TPMS_QUOTE_INFO) builder & verifier
// ---------------------------------------------------------------------------

inline constexpr u32 kTpmGeneratedValue = 0xFF544347u; // TPM_GENERATED_VALUE
inline constexpr u16 kTpmStAttestQuote = 0x8018u;      // TPM_ST_ATTEST_QUOTE
inline constexpr u32 kMaxQuoteBodyBytes = 256u;
inline constexpr u16 kMaxQuoteNonceBytes = 64u;
inline constexpr u16 kMaxSignerNameBytes = 68u;

/// Parameters for constructing a `TPMS_ATTEST` quote attestation body.
struct QuoteParams
{
    u32 pcr_mask;
    const u8* nonce;
    u16 nonce_len;
    const u8* qualified_signer;
    u16 qualified_signer_len;
    u64 clock;
    u32 reset_count;
    u32 restart_count;
    bool safe;
    u64 firmware_version;
};

/// Result of `BuildQuoteDigest`. Plain aggregate for `core::Result<T>`.
struct QuoteBuildResult
{
    u32 body_len;
    u8 quote_digest[kDigestBytes]; // SHA-256 over the marshalled TPMS_ATTEST body
    u8 pcr_digest[kDigestBytes];   // Composite SHA-256 of the selected PCRs
};

/// Build a big-endian `TPMS_ATTEST` (`TPM_ST_ATTEST_QUOTE`) body over `bank`
/// and compute its SHA-256 attestation digest (`quote_digest`).
::duetos::core::Result<QuoteBuildResult> BuildQuoteDigest(const CrbPcrBank& bank, const QuoteParams& params,
                                                          u8* out_body, u32 out_body_cap);

/// Verify a `TPMS_ATTEST` quote body against an expected SHA-256 quote digest,
/// expected qualifyingData/nonce, expected PCR selection mask, and expected PCR
/// bank values. Rejects wrong magic, wrong type, digest tamper, trailing bytes,
/// nonce mismatch, PCR mask mismatch, and PCR composite digest mismatch.
::duetos::core::Result<void> VerifyQuoteDigest(const u8* body, u32 body_len,
                                               const u8 expected_quote_digest[kDigestBytes], const u8* expected_nonce,
                                               u16 expected_nonce_len, u32 expected_pcr_mask,
                                               const CrbPcrBank& expected_bank);

// ---------------------------------------------------------------------------
// Sealed-object envelope codec (PCR-policy bound + HMAC-SHA256 authenticated)
// ---------------------------------------------------------------------------

inline constexpr u32 kSealedEnvelopeMagic = 0x44545331u; // "DTS1"
inline constexpr u16 kSealedEnvelopeVersion = 1u;
inline constexpr u32 kEnvelopeSaltBytes = 16u;
inline constexpr u32 kMaxEnvelopeSecretBytes = wire::kMaxSealedSecretBytes;
inline constexpr u32 kEnvelopeHeaderBytes = 60u; // magic(4)+ver(2)+len(2)+mask(4)+salt(16)+policy(32)
inline constexpr u32 kEnvelopeMaxWireBytes = kEnvelopeHeaderBytes + kMaxEnvelopeSecretBytes + kDigestBytes;

/// PCR-policy-bound sealed secret envelope with Encrypt-then-MAC (HMAC-SHA256).
/// Plain aggregate (no default member initializers).
struct CrbSealedEnvelope
{
    u32 magic;
    u16 version;
    u16 secret_len;
    u32 pcr_mask;
    u8 salt[kEnvelopeSaltBytes];
    u8 policy_digest[kDigestBytes];
    u8 ciphertext[kMaxEnvelopeSecretBytes];
    u8 mac_tag[kDigestBytes];
};

/// Seal `secret[0..secret_len)` to `bank`'s current PCR values selected by
/// `pcr_mask`. Computes the TPM 2.0 `TPM2_PolicyPCR` digest, derives separate
/// encryption and MAC keys from `(master_key, pcr_mask, salt, policy_digest)`,
/// encrypts `secret`, and authenticates header + ciphertext with HMAC-SHA256.
::duetos::core::Result<void> SealEnvelope(const CrbPcrBank& bank, u32 pcr_mask, const u8 master_key[kDigestBytes],
                                          const u8 salt[kEnvelopeSaltBytes], const u8* secret, u16 secret_len,
                                          CrbSealedEnvelope* out_env);

/// Verify PCR policy and HMAC-SHA256 integrity tag (via `crypto::HmacSha256Verify`)
/// BEFORE decrypting `env` into `out_secret[0..out_cap)`. Fails closed on wrong
/// PCR state (`PermissionDenied`) or tampered envelope/tag (`Corrupt`).
::duetos::core::Result<void> UnsealEnvelope(const CrbPcrBank& bank, const u8 master_key[kDigestBytes],
                                            const CrbSealedEnvelope& env, u8* out_secret, u32 out_cap, u16* out_len);

/// Serialize `env` into canonical big-endian wire format (`60 + secret_len + 32` bytes).
::duetos::core::Result<u32> EncodeSealedEnvelope(const CrbSealedEnvelope& env, u8* out, u32 out_cap);

/// Parse and structurally validate a canonical wire-encoded `CrbSealedEnvelope`.
::duetos::core::Result<void> DecodeSealedEnvelope(const u8* buf, u32 len, CrbSealedEnvelope* out);

// ---------------------------------------------------------------------------
// Boot self-test
// ---------------------------------------------------------------------------

/// Exercise ACPI TPM2 parsing, CRB absent-chip fail-closed + state machine,
/// PCR extend + quote verification, and sealed-envelope round-trip + tamper
/// rejection. Emits `[tpm-crb-selftest] PASS (...)` or `FAIL` + probe 0x2003.
void TpmCrbSelfTest();

} // namespace duetos::drivers::tpm::crb

namespace duetos::drivers::tpm
{
using crb::TpmCrbSelfTest;
} // namespace duetos::drivers::tpm

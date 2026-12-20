#pragma once

#include "util/result.h"
#include "util/types.h"

/*
 * DuetOS — measured boot as a LOCAL tripwire.
 *
 * Measures what actually booted into the TPM's PCRs and answers one
 * question, on this machine, for this machine's owner: HAS THE BOOT
 * CHAIN CHANGED SINCE THE LAST TIME I LOOKED?
 *
 * DETECTION WITHOUT REPORTING. Measurement and attestation are
 * separable and DuetOS implements only the first. There is no code
 * here that signs a PCR set, no code that sends one anywhere, and no
 * API that hands a guest a value derived from the chip's identity.
 * The composite digest below is a function of the FIRMWARE and the
 * KERNEL CONFIGURATION, not of the TPM's endorsement key — two
 * machines with identical firmware and an identical boot command line
 * produce an identical digest, so it cannot single out a machine even
 * if it did leak.
 *
 * That property is load-bearing, not incidental. A "measured boot"
 * that reported to a remote verifier would be the attestation feature
 * this project has declined to build; see the header comment in
 * `drivers/tpm/tpm_wire.h` for the full rule and the condition that
 * would void it.
 *
 * WHAT GETS MEASURED, and into which PCR (TCG convention: 0-7 belong
 * to firmware, 8+ to the OS):
 *   - PCR 10: the kernel's build identity (git hash + branch). Changes
 *             when the kernel binary changes.
 *   - PCR 11: the kernel command line. Changes when someone alters how
 *             the kernel was told to behave, which is the cheapest way
 *             to subvert a machine you have physical access to.
 *
 * The composite digest is SHA-256 over PCR 0-7, 10 and 11, read back
 * FROM THE CHIP, so it covers firmware's own measurements as well as
 * ours. Reading back rather than trusting our own arithmetic is the
 * point: if anything else extended those PCRs, the readback differs.
 *
 * PCR 8 and 9 are deliberately EXCLUDED. GRUB's TPM module measures
 * its own commands into 8 and the files it loads into 9, and those
 * commands include the raw kernel command line — the pinned baseline
 * included. Folding them in would make the digest depend on the
 * baseline, so pinning it would change it and no boot could ever
 * report a match. The cost is that a tampered grub.cfg is not caught
 * by the composite; the kernel command line it produces still is, via
 * PCR 11.
 *
 * Context: kernel, boot path, after TpmInit. No-op with no TPM.
 */

namespace duetos::drivers::tpm
{

/// The PCRs folded into the composite boot digest, in this order.
/// 0-7 are firmware's own measurements; 10 and 11 are ours. 8 and 9
/// are GRUB's and are excluded — see the file comment.
inline constexpr u32 kMeasuredPcrs[] = {0, 1, 2, 3, 4, 5, 6, 7, 10, 11};
inline constexpr u32 kMeasuredPcrCount = sizeof(kMeasuredPcrs) / sizeof(kMeasuredPcrs[0]);

/// Outcome of the tripwire comparison. Deliberately distinguishes "no
/// baseline to compare against" from "compared and matched" — a system
/// that has never been pinned is not the same as one that verified.
enum class BootIntegrity : u8
{
    NoTpm,       // no chip; nothing was measured
    NotMeasured, // chip present but measurement failed
    Unpinned,    // measured, but no baseline was supplied to compare to
    Match,       // measured and identical to the pinned baseline
    Changed,     // measured and DIFFERENT from the pinned baseline
};

/// Extend PCR 8 / 9 with the kernel identity and command line, then
/// compute the composite digest and compare it against a baseline
/// pinned on the kernel command line as `tpm.baseline=<64 hex chars>`.
///
/// The baseline lives on the command line rather than on disk because
/// DuetOS has no writable persistent store yet (see the Persistence
/// item in the roadmap). That is a real constraint, not a placeholder:
/// an operator reads the digest off one trusted boot and pins it, and
/// the tripwire is complete and useful from that point on. When a
/// persistent store lands, it becomes an additional baseline source
/// rather than a redesign.
///
/// Pinning a raw baseline on the command line only works where editing the
/// boot configuration leaves the boot IMAGE byte-identical (PCR 4 measures
/// it), and the pin shares storage with the measured cmdline, so anyone who
/// can edit the boot config can re-pin it. The isolated alternative is the
/// sealed baseline (`drivers/tpm/tpm_baseline_store.h`): a manifest + a
/// `TpmSeal`ed key stored in TPMBASE.DAT on the DuetOS-owned FAT32 volume,
/// checked after the volume mounts (initcall `drivers/tpm.sealed-baseline`,
/// Phase::Userland) against a live 24-PCR readback, a PCR-policy `TpmUnseal`
/// of the key and the firmware TCG2 event log; its verdict is folded in by
/// `TpmApplySealedBaselineOutcome`, and it is provisioned with the cmdline
/// token `tpm.baseline=seal`.
/// Once provisioned, boot with `tpm.baseline=require`: a missing TPMBASE.DAT
/// is then StoreMissing -> Changed. That flag lives in the command line and
/// is measured into PCR 11 (sealed with the baseline): `seal` is measured as
/// `require`, so the provisioning boot seals the PCRs of the `require` boots
/// that follow, and deleting `require` changes PCR 11 -> Mismatch rather
/// than silently downgrading the check. Only a `tpm.baseline=<digest>` pin is
/// excluded from the measurement.
/// Rollback anchor: the TPM NV monotonic counter `nv::kNvIndexBaselineCounter`
/// is advanced by every provisioning boot and its new value sealed into the
/// manifest's MAC-covered `policy_epoch`; each check requires
/// `policy_epoch >= counter`, so an older TPMBASE.DAT restored with its older
/// OS image is RollbackRejected (Mismatch), and a deleted store next to a
/// counter proven to exist (read, or NV_ReadPublic matched our written
/// counter before the value read failed) is StoreMissing even without
/// `tpm.baseline=require`.
/// Re-provisioning (owner decision 2026-12-19, drivers-misc:tpm-baseline-reprovision):
/// `tpm.baseline=seal` provisions only a machine the TPM shows was never
/// provisioned (counter undefined or never written). With the counter proven,
/// a deleted TPMBASE.DAT plus `seal` is refused before any seal, NV increment
/// or store write (StoreMissing -> Changed); with its existence unverifiable
/// (NV busy after retries, transport, auth, foreign index) it is refused as
/// Error. Re-sealing over an existing counter (e.g. after a kernel update
/// changed PCR 10) is owner-authorised: `TpmReprovisionSealedBaseline`, reached
/// only from `tpm baseline reseal`, which requires an admin session on the
/// local console (admin password + physical presence; never COM1 or drsh).
/// GAP: an owner who undefines the counter AND deletes the store reads as never
/// provisioned (NoStore) unless booted with `require`, and so does a deleted
/// store next to a counter whose existence cannot be checked (NV_ReadPublic
/// itself fails: busy after retries, transport, auth) or whose index was
/// replaced by a foreign one (owner decision 2026-12-13: unproven anchor + no
/// store is NoStore, not Error); an image built before this gate still
/// re-provisions after a store delete; the UEFI final-events table (events
/// logged after ExitBootServices) is not read; none of this has run against a
/// physical TPM or firmware log (host fakes only).
///
/// Safe to call with a nullptr cmdline and safe with no TPM.
void TpmMeasureBoot(const char* cmdline);

/// Result of the last `TpmMeasureBoot` call.
BootIntegrity TpmBootIntegrity();

/// Copy the composite boot digest computed by `TpmMeasureBoot`. False
/// if no measurement has been taken, in which case `out` is untouched
/// — an unmeasured system reports nothing rather than reporting zeros.
bool TpmBootDigest(u8 out[32]);

/// Human-readable form of `TpmBootIntegrity`, for the shell.
const char* BootIntegrityName(BootIntegrity state);

/// Verdict of the boot-time sealed-baseline check (tpm_baseline_store.h).
enum class TpmSealedBaselineOutcome : u8
{
    NotChecked = 0,   // check has not run (no TPM, or before the volume mounts)
    NoStore = 1,      // no TPMBASE.DAT and provisioning not requested
    Verified = 2,     // manifest, unsealed key, live PCRs and event log agree
    Provisioned = 3,  // no store existed; a new one was sealed to this boot
    Mismatch = 4,     // PCR policy / manifest / event log disagree with this boot
    StoreCorrupt = 5, // TPMBASE.DAT exists but does not decode
    Error = 6,        // TPM or storage I/O failure while checking
    StoreMissing = 7, // provisioned (tpm.baseline=require or NV epoch counter proven) but TPMBASE.DAT is gone;
                      // also a refused cmdline `seal` over a proven counter
};

/// Human-readable form of `TpmSealedBaselineOutcome`.
const char* TpmSealedBaselineOutcomeName(TpmSealedBaselineOutcome outcome);

/// Fold the sealed-baseline verdict into `TpmBootIntegrity()`. Fail closed:
/// Mismatch / StoreCorrupt / StoreMissing / Error report Changed (unless no
/// TPM was ever measured); Verified reports Match unless the cmdline pin
/// already said Changed; NoStore / Provisioned / NotChecked leave the cmdline
/// verdict (NoStore additionally warns loudly: no store and no proven NV
/// epoch counter reads as never provisioned, so the verdict stays Unpinned
/// rather than Match).
void TpmApplySealedBaselineOutcome(TpmSealedBaselineOutcome outcome);

/// Owner-authorised re-provision of the sealed baseline: deletes TPMBASE.DAT,
/// then seals this boot's PCRs, advancing the NV epoch counter (create-only
/// store write). The CALLER must have verified admin authority plus
/// local-console presence (`tpm baseline reseal` does); this function is the
/// only code that passes `reprovision_authorised` to the check. Err(BadState)
/// before the boot check ran, Err(NoDevice) without a TPM, Err(NotReady) with
/// no trusted system volume, Err(Busy) if the boot check or another re-seal
/// holds the scratch, Err(IoError) if the old store cannot be deleted.
/// Otherwise returns the outcome (Provisioned on success); any other outcome
/// leaves NO store, so the next boot reports StoreMissing (fail closed).
/// Applies the outcome to `TpmBootIntegrity()`. Kernel build only.
::duetos::core::Result<TpmSealedBaselineOutcome> TpmReprovisionSealedBaseline();

/// Last value passed to `TpmApplySealedBaselineOutcome` (NotChecked if none).
TpmSealedBaselineOutcome TpmSealedBaselineLastOutcome();

// ---------------------------------------------------------------------------
// Baseline isolation: SHA-256 PCR event-log replay & PCR-bound HMAC-SHA256
// sealed golden manifest verification (pure logic; the boot-path caller is
// tpm_baseline_store.h's TpmRunSealedBaselineCheck).
// ---------------------------------------------------------------------------

inline constexpr u32 kTpmMeasurePcrCount = 24u;
inline constexpr u32 kTpmMeasureDigestBytes = 32u;
inline constexpr u32 kTpmEventLogMaxEntries = 256u;
inline constexpr u32 kTpmEventLogMagic = 0x4454454Cu; // "DTEL"
inline constexpr u16 kTpmEventLogVersion = 1u;
inline constexpr u32 kTpmEventLogHeaderWireBytes = 12u; // magic(4) + version(2) + reserved(2) + expected_count(4)
inline constexpr u32 kTpmEventLogEntryWireBytes = 44u;  // pcr_index(4) + event_type(4) + digest(32) + event_size(4)

inline constexpr u32 kTpmBaselineMagic = 0x4454424Du; // "DTBM"
inline constexpr u16 kTpmBaselineVersion = 1u;
inline constexpr u32 kTpmBaselineSaltBytes = 16u;

inline constexpr u16 kTpmBaselineFlagNone = 0u;
inline constexpr u16 kTpmBaselineFlagRequireEventLog = 1u << 0u;
inline constexpr u16 kTpmBaselineFlagImmutablePcrBound = 1u << 1u;
inline constexpr u16 kTpmBaselineFlagValidMask = kTpmBaselineFlagRequireEventLog | kTpmBaselineFlagImmutablePcrBound;

/// One TCG SHA-256 measurement log entry to replay into `pcr_index`.
struct TpmEventLogEntry
{
    u32 pcr_index;
    u32 event_type;
    u8 digest[kTpmMeasureDigestBytes];
    u32 event_size;
};

/// Replayed 24-PCR SHA-256 bank snapshot.
struct TpmPcrBankSnapshot
{
    u8 values[kTpmMeasurePcrCount][kTpmMeasureDigestBytes];
    u32 extended_mask;
    u32 replayed_events;
};

enum class TpmReplayStatus : u8
{
    Ok = 0,
    InvalidArgument = 1,
    TruncatedLog = 2,
    InvalidPcrIndex = 3,
    EventLimitExceeded = 4,
    PcrDivergence = 5,
    MalformedLog = 6,
};

/// Human-readable form of `TpmReplayStatus`.
const char* TpmReplayStatusName(TpmReplayStatus status);

/// First and last PCR whose platform-reset value is all-0xFF rather than
/// all-zero: the DRTM PCRs 17-22 (TCG PC Client Platform TPM Profile; they
/// are reset to zero only by a locality-4 dynamic launch). Every other PCR
/// in the 24-PCR bank resets to all-zero.
inline constexpr u32 kTpmDrtmPcrFirst = 17u;
inline constexpr u32 kTpmDrtmPcrLast = 22u;

/// Freestanding SHA-256 PCR extend-chain replay verifier:
///   PCR_new = SHA256(PCR_old || entry.digest) starting from the platform-reset
///   values (all-0xFF for PCRs 17-22, all-zero otherwise). No dynamic launch
///   is modelled, so DRTM PCRs replay from their pre-launch value. PCR 0
///   starts with its last byte = `pcr0_startup_locality` (the TCG
///   StartupLocality event: 0, 3 or 4; anything above 4 is InvalidArgument).
///   H-CRTM (locality-4 sequence) starts are not modelled.
/// Fails closed on null outputs, truncated/mismatched entry counts
/// (`entry_count != expected_entry_count` or `expected_entry_count == 0`),
/// out-of-range PCR indices (`>= 24`), or any single-bit divergence against
/// `hardware_pcrs` on the checked `verify_pcr_mask` (defaults to all extended
/// PCRs when `verify_pcr_mask == 0`).
TpmReplayStatus TpmReplayEventLogToPcr(const TpmEventLogEntry* entries, u32 entry_count, u32 expected_entry_count,
                                       TpmPcrBankSnapshot* out_bank,
                                       const u8 (*hardware_pcrs)[kTpmMeasureDigestBytes] = nullptr,
                                       u32 verify_pcr_mask = 0u, u8 pcr0_startup_locality = 0u);

/// Parse and replay a big-endian wire-serialized event log (`DTEL` header +
/// fixed 44-byte SHA-256 entries), failing closed on truncated or trailing bytes.
TpmReplayStatus TpmReplaySerializedEventLogToPcr(const u8* buf, u32 len, TpmPcrBankSnapshot* out_bank,
                                                 const u8 (*hardware_pcrs)[kTpmMeasureDigestBytes] = nullptr,
                                                 u32 verify_pcr_mask = 0u);

/// PCR-bound, HMAC-SHA256 authenticated golden measured-boot manifest.
/// Isolates baseline verification from untrusted mutable disk/cmdline storage
/// by binding the manifest MAC key to `(sealed_key, salt, TPM2_PolicyPCR digest)`
/// derived from hardware/immutable PCR values.
struct TpmSealedBaselineManifest
{
    u32 magic;
    u16 version;
    u16 flags;
    u32 pcr_mask;
    u32 event_count;
    u64 policy_epoch;
    u8 salt[kTpmBaselineSaltBytes];
    u8 expected_composite_digest[kTpmMeasureDigestBytes];
    u8 pcr_policy_digest[kTpmMeasureDigestBytes];
    u8 hmac_tag[kTpmMeasureDigestBytes];
};

enum class TpmBaselineVerifyStatus : u8
{
    Verified = 0,
    InvalidArgument = 1,
    MalformedManifest = 2,
    RollbackRejected = 3,
    PcrMaskMismatch = 4,
    PcrDigestDivergence = 5,
    PolicyDigestDivergence = 6,
    HmacTamper = 7,
    EventLogDivergence = 8,
};

/// Human-readable form of `TpmBaselineVerifyStatus`.
const char* TpmBaselineVerifyStatusName(TpmBaselineVerifyStatus status);

/// Construct a PCR-bound, HMAC-SHA256 authenticated golden baseline manifest
/// over `hardware_pcrs` selected by `pcr_mask` using `sealed_key[32]` and
/// `salt[16]`. Scrubs all derived key material before returning.
bool TpmSealGoldenBaseline(const u8 hardware_pcrs[kTpmMeasurePcrCount][kTpmMeasureDigestBytes], u32 pcr_mask,
                           u64 policy_epoch, const u8 sealed_key[kTpmMeasureDigestBytes],
                           const u8 salt[kTpmBaselineSaltBytes], u32 event_count, u16 flags,
                           TpmSealedBaselineManifest* out_manifest);

/// Verify `manifest` against live `hardware_pcrs` and `sealed_key[32]`, enforcing
/// `manifest.policy_epoch >= min_epoch`, required `required_pcr_mask` coverage,
/// exact composite PCR digest and `TPM2_PolicyPCR` digest agreement, constant-time
/// HMAC-SHA256 authentication bound to the live PCR policy digest, and (when
/// required by `manifest.flags` or supplied) full event-log replay agreement.
/// Fails closed on any single-bit tamper, PCR divergence, rollback, or truncated log.
TpmBaselineVerifyStatus TpmVerifySealedBaseline(const TpmSealedBaselineManifest& manifest,
                                                const u8 hardware_pcrs[kTpmMeasurePcrCount][kTpmMeasureDigestBytes],
                                                const u8 sealed_key[kTpmMeasureDigestBytes], u64 min_epoch,
                                                u32 required_pcr_mask, const TpmEventLogEntry* event_log = nullptr,
                                                u32 event_log_count = 0u);

/// Exercise the composite-digest folding, event-log PCR replay, sealed golden
/// baseline verification, and baseline comparison against synthetic PCR values.
/// Pure logic; runs with no TPM.
void TpmMeasureSelfTest();

} // namespace duetos::drivers::tpm

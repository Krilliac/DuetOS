#pragma once

#include "drivers/tpm/tpm_event_log.h"
#include "drivers/tpm/tpm_measure.h"
#include "drivers/tpm/tpm_nv.h"
#include "drivers/tpm/tpm_seal.h"
#include "util/types.h"

/*
 * DuetOS -- persistent sealed measured-boot baseline (TPMBASE.DAT).
 *
 * The store binds a `TpmSealedBaselineManifest` (HMAC-SHA256 over the
 * expected composite + TPM2_PolicyPCR digest) to a 32-byte manifest key that
 * exists on disk only as a `TpmSeal`ed blob: the TPM releases it only when
 * PCRs 0-7, 10 and 11 hold the values they held at provisioning. Editing the
 * boot chain therefore makes the unseal fail, and editing the file breaks the
 * blob or the manifest MAC. Nothing here is a secret that leaves the machine.
 *
 * Wire format (big-endian), `kTpmBaselineStoreMaxBytes` at most:
 *   magic u32 "DTBS" | version u16 (1) | reserved u16 (0)
 *   manifest: magic u32 | version u16 | flags u16 | pcr_mask u32 |
 *             event_count u32 | policy_epoch u64 | salt[16] |
 *             expected_composite[32] | pcr_policy_digest[32] | hmac_tag[32]
 *   sealed key blob: pcr_mask u32 | private_len u16 | public_len u16 |
 *             private[private_len] | public[public_len]
 *   checksum: SHA-256 over every preceding byte (integrity only; the
 *             authenticity comes from the TPM policy + manifest MAC)
 *
 * Rollback anchor: the manifest's MAC-covered `policy_epoch` is the value of
 * the TPM NV monotonic counter `nv::kNvIndexBaselineCounter` right after the
 * provisioning boot incremented it. Every later check reads the counter and
 * requires `policy_epoch >= counter`, so an older TPMBASE.DAT restored next
 * to its older OS image (same PCRs, so the TPM still unseals its key) is
 * RollbackRejected -> Mismatch once any newer store was provisioned. A
 * counter proven to exist with no store means the store was deleted
 * (StoreMissing): proven means read, or NV_ReadPublic matched our written
 * template even though the value read after it failed (`anchor_proven`).
 * No store and a counter that is undefined, foreign, never incremented, or
 * whose NV_ReadPublic itself failed is NoStore: nothing proves this TPM was
 * ever provisioned, so the verdict stays Unpinned instead of Changed (owner
 * decision 2026-12-13); only `tpm.baseline=require` makes that StoreMissing.
 *
 * Ordering consequence: provisioning advances the counter BEFORE it writes
 * the store, so a provisioning boot that fails after the advance (manifest
 * sealing, encoding or the FAT32 save) leaves a defined counter and no store;
 * the next ordinary boot reports StoreMissing until an operator boots once
 * more with `tpm.baseline=seal`. That is the fail-closed direction: the
 * reverse order would let a crash between save and advance leave a store
 * the counter does not yet protect.
 *
 * Upgrade: a store sealed before this anchor existed (policy_epoch 1, no NV
 * counter) reads as an anchor-less store -> Mismatch (`anchor_missing`), the
 * same verdict as a removed anchor; the two cannot be told apart. Recovery is
 * deleting TPMBASE.DAT and booting once with `tpm.baseline=seal`.
 *
 * The boot check (`TpmRunSealedBaselineCheck`) is pure logic over injected
 * operations so it is host-testable; the kernel binding (FAT32, TPM, ACPI
 * event log) lives in tpm_baseline_boot.cpp.
 */

namespace duetos::drivers::tpm
{

inline constexpr u32 kTpmBaselineStoreMagic = 0x44544253u; // "DTBS"
inline constexpr u16 kTpmBaselineStoreVersion = 1u;
inline constexpr u32 kTpmBaselineStoreHeaderBytes = 8u;
inline constexpr u32 kTpmBaselineManifestWireBytes = 136u;
inline constexpr u32 kTpmBaselineBlobHeaderBytes = 8u;
inline constexpr u32 kTpmBaselineStoreMaxBytes = kTpmBaselineStoreHeaderBytes + kTpmBaselineManifestWireBytes +
                                                 kTpmBaselineBlobHeaderBytes + wire::kMaxPrivateBlobBytes +
                                                 wire::kMaxPublicBlobBytes + kTpmMeasureDigestBytes;
/// PCRs the manifest and the key blob are bound to: kMeasuredPcrs {0-7,10,11}.
inline constexpr u32 kTpmBaselinePcrMask = 0x00000CFFu;
/// File name on the DuetOS-owned FAT32 volume (8.3).
inline constexpr char kTpmBaselineStoreFile[] = "TPMBASE.DAT";

/// Encode `manifest` + `blob` into `out[0 .. cap)`. False (nothing usable
/// written) on null arguments, a blob whose lengths exceed its arrays, or
/// `cap` too small. `*out_len` receives the encoded size.
bool TpmEncodeBaselineStore(const TpmSealedBaselineManifest& manifest, const SealedBlob& blob, u8* out, u32 cap,
                            u32* out_len);

/// Decode a store. False (outputs zeroed) on a bad magic/version/reserved,
/// blob lengths over `wire::kMaxPrivateBlobBytes`/`wire::kMaxPublicBlobBytes`, truncation,
/// trailing bytes, or a checksum mismatch.
bool TpmDecodeBaselineStore(const u8* buf, u32 len, TpmSealedBaselineManifest* out_manifest, SealedBlob* out_blob);

enum class TpmStoreLoad : u8
{
    Absent = 0,
    Loaded = 1,
    IoError = 2,
};

enum class TpmUnsealResult : u8
{
    Ok = 0,
    PolicyMismatch = 1, // the TPM refused: PCRs differ from the sealing policy
    Error = 2,
};

/// Platform operations for the boot check. Every function pointer must be
/// non-null; `event_log` may be null (no firmware log published).
/// `read_epoch` reads the baseline NV counter without writing anything
/// (TpmNvError::None + value, NotDefined / Uninitialized when no provisioning
/// ever defined it, anything else is a failure; the kernel binding retries a
/// transient NvBusy a bounded number of times before reporting it) and sets
/// `*out_anchor_proven` when the counter's existence is proven even though
/// its value may not be (NV_ReadPublic matched our written template on some
/// attempt; nv::NvCounterReadAnchored);
/// `advance_epoch` defines the counter if needed and increments it, returning
/// the new value (only the provisioning boot calls it).
struct TpmBaselineBootOps
{
    void* ctx;
    TpmStoreLoad (*load_store)(void* ctx, u8* buf, u32 cap, u32* out_len);
    bool (*save_store)(void* ctx, const u8* buf, u32 len);
    bool (*read_pcrs)(void* ctx, u8 out[kTpmMeasurePcrCount][kTpmMeasureDigestBytes]);
    TpmUnsealResult (*unseal_key)(void* ctx, const SealedBlob& blob, u8 out_key[kTpmMeasureDigestBytes]);
    bool (*seal_key)(void* ctx, u32 pcr_mask, const u8 key[kTpmMeasureDigestBytes], SealedBlob* out_blob);
    bool (*get_random)(void* ctx, u8* out, u32 len);
    TpmNvError (*read_epoch)(void* ctx, u64* out_epoch, bool* out_anchor_proven);
    TpmNvError (*advance_epoch)(void* ctx, u64* out_epoch);
    const u8* event_log;
    u32 event_log_len;
};

/// What the firmware event log said about this boot.
enum class TpmEventLogCheck : u8
{
    Unavailable = 0, // no log, or a format we cannot replay (SHA-1 only, too long)
    Consistent = 1,  // replay of the log reproduces every firmware PCR it extends
    Divergent = 2,   // malformed/truncated log, or replay != live PCRs
};

struct TpmSealedBaselineReport
{
    TpmSealedBaselineOutcome outcome;
    TpmBaselineVerifyStatus verify_status; // valid when the manifest was verified
    TcgLogStatus log_status;
    TpmReplayStatus replay_status;
    TpmEventLogCheck event_log;
    u32 log_events;
    u32 log_replay_mask;    // firmware PCRs (0-7) checked against the log
    TpmNvError epoch_error; // last baseline NV counter read/advance result
    u64 nv_epoch;           // counter value when epoch_error == None
    bool anchor_missing;    // a store unsealed but the NV epoch counter is not defined
    bool anchor_proven;     // read_epoch proved the counter exists (value may be unreadable)
    /// A provisioning request (`tpm.baseline=seal`) was refused because the NV
    /// epoch counter exists (outcome StoreMissing) or its existence could not
    /// be checked (Error); nothing was sealed, incremented or written.
    bool reprovision_refused;
};

/// "No provisioning ever defined the baseline counter": the only
/// `read_epoch` results that mean absence rather than failure.
inline bool TpmBaselineEpochAbsent(TpmNvError e)
{
    return e == TpmNvError::NotDefined || e == TpmNvError::Uninitialized;
}

/// Scratch space the check needs (no heap; kernel callers keep it in BSS).
struct TpmBaselineScratch
{
    u8 store[kTpmBaselineStoreMaxBytes];
    TpmEventLogEntry events[kTpmEventLogMaxEntries];
    u8 pcrs[kTpmMeasurePcrCount][kTpmMeasureDigestBytes];
    TpmSealedBaselineManifest manifest;
    SealedBlob blob;
};

/// Run the boot-time sealed-baseline check:
///   1. read the live 24-PCR bank;
///   2. if `ops.event_log` is set, parse it (TCG2 crypto-agile), replay it
///      (with its StartupLocality) and compare every firmware PCR 0-7 it
///      extends against the live bank;
///   3. load TPMBASE.DAT: absent -> StoreMissing when `store_required` (the
///      operator declared this machine provisioned: `tpm.baseline=require`;
///      fail closed, never re-provisions), else provision when
///      `provision_requested` (fresh random key + salt, key sealed to
///      `kTpmBaselinePcrMask`, manifest over the live PCRs), else NoStore;
///      present -> decode, unseal the key under the PCR policy, read the NV
///      epoch counter and `TpmVerifySealedBaseline` it with that counter as
///      the epoch floor (a store older than the counter is a rollback:
///      Mismatch; an undefined counter next to a store is Mismatch too).
///   4. absent store and the NV epoch counter is read, or proven to exist
///      (`anchor_proven`: NV_ReadPublic matched our written counter, the
///      value read failed): the machine was provisioned, so StoreMissing
///      unless `provision_requested` (the operator's re-provisioning path).
///      Absent store and a counter that is undefined, foreign, never
///      incremented, or whose existence could not be checked (ReadPublic
///      failed): no anchor proves provisioning, so NoStore (owner decision
///      2026-12-13; `epoch_error` keeps the cause). A present store next to
///      a counter that cannot be read is Error. Provisioning advances the counter
///      first and seals its new value into the manifest; a failed advance
///      is Error and writes nothing, while a failure AFTER the advance is
///      Error with the counter already moved (next boot: StoreMissing).
/// An existing store is never overwritten. Fail closed: a divergent event log
/// turns a verified manifest into Mismatch; every TPM/storage failure is
/// Error, except the one fail-open case above (no store, counter existence
/// unknown: NoStore). Key material is wiped before return. Callers: the boot
/// initcall and the owner-authorised TpmReprovisionSealedBaseline (serialised
/// by tpm_baseline_boot.cpp's scratch claim).
///
/// `provision_requested` provisions only when the epoch counter is absent
/// (TpmBaselineEpochAbsent and not anchor_proven); otherwise the request is
/// refused before any TPM or store write (report.reprovision_refused), unless
/// `reprovision_authorised` (admin password + local-console presence, checked
/// by the caller) says the owner approved re-sealing over an existing counter.
TpmSealedBaselineOutcome TpmRunSealedBaselineCheck(const TpmBaselineBootOps& ops, bool provision_requested,
                                                   TpmBaselineScratch* scratch, TpmSealedBaselineReport* out_report,
                                                   bool store_required = false, bool reprovision_authorised = false);

} // namespace duetos::drivers::tpm

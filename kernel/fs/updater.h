#pragma once

#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "fs/boot_slot.h"
#include "util/types.h"

/*
 * DuetOS — Signed A/B System Update Engine (`DUPK` v1).
 *
 * Verifies cryptographically signed update bundles fail-closed BEFORE
 * touching the ESP, then atomically stages the new kernel ELF into the
 * INACTIVE A/B boot slot (and optionally `/EFI/BOOT/BOOTX64.EFI`),
 * transitions `boot_slot` state with monotonic anti-rollback epoch
 * tracking, and persists `/boot/duetos-slot.cfg` + `/boot/grub/grub.cfg`.
 *
 * Wire format (`DuetUpdateHeader`, 160 bytes, all multi-byte integers
 * little-endian):
 *
 *   [  0..  3]  magic[4]            = "DUPK"
 *   [  4..  7]  format_version      = 1 (u32 LE)
 *   [  8.. 15]  target_epoch        = monotonic build/epoch sequence (u64 LE)
 *   [ 16.. 19]  flags               = kBundleFlagHasKernel | kBundleFlagHasEfi (u32 LE)
 *   [ 20.. 23]  reserved            = 0 (u32 LE, must be 0)
 *   [ 24.. 31]  kernel_offset       = byte offset in bundle (u64 LE; 0 iff !kHasKernel)
 *   [ 32.. 39]  kernel_size         = byte length (u64 LE; 0 iff !kHasKernel)
 *   [ 40.. 47]  efi_offset          = byte offset in bundle (u64 LE; 0 iff !kHasEfi)
 *   [ 48.. 55]  efi_size            = byte length (u64 LE; 0 iff !kHasEfi)
 *   [ 56.. 87]  payload_sha256[32]  = SHA-256 over domain-separated payload commitment:
 *                                     "DUETOS-DUPK-PAYLOAD-V1\0" ||
 *                                     le64(kernel_size) || kernel_bytes ||
 *                                     le64(efi_size)    || efi_bytes
 *   [ 88.. 95]  signer_key_id[8]    = 8-byte signer key identifier
 *   [ 96..159]  ed25519_sig[64]     = RFC 8032 PureEd25519 signature over:
 *                                     "DUETOS-DUPK-SIG-V1\0" || wire_header[0..96)
 *
 * Every metadata field (magic, version, epoch, flags, offsets, sizes,
 * payload_sha256, signer_key_id) is cryptographically bound under the
 * Ed25519 signature with explicit domain separation and length prefixes,
 * preventing length-extension and section-boundary-shift attacks.
 */

namespace duetos::fs::fat32
{
struct Volume;
}

namespace duetos::fs::updater
{

inline constexpr u8 kMagic[4] = {'D', 'U', 'P', 'K'};
inline constexpr u32 kFormatVersion = 1;
inline constexpr u64 kBundleHeaderSize = 160;
inline constexpr u64 kSignedHeaderPrefixBytes = 96;
inline constexpr u32 kSignerKeyIdBytes = 8;
inline constexpr u64 kMaxBundleSize = 64ull * 1024ull * 1024ull; // 64 MiB hard cap

inline constexpr u32 kHasKernel = 1u << 0;
inline constexpr u32 kHasEfi = 1u << 1;
inline constexpr u32 kKnownFlagsMask = kHasKernel | kHasEfi;

// Domain-separated signature input: "DUETOS-DUPK-SIG-V1\0" (19 B) + wire_header[0..96).
inline constexpr u32 kSignDomainBytes = 19u;
inline constexpr u32 kSignMessageSize = kSignDomainBytes + static_cast<u32>(kSignedHeaderPrefixBytes);

inline constexpr const char* kEspEfiPath = "/EFI/BOOT/BOOTX64.EFI";

struct DuetUpdateHeader
{
    u8 magic[4];
    u32 format_version;
    u64 target_epoch; // monotonic anti-rollback build sequence
    u32 flags;        // bitmask of kHasKernel | kHasEfi
    u32 reserved;     // must be 0
    u64 kernel_offset;
    u64 kernel_size;
    u64 efi_offset;
    u64 efi_size;
    u8 payload_sha256[crypto::kSha256DigestBytes];
    u8 signer_key_id[kSignerKeyIdBytes];
    u8 ed25519_sig[crypto::kEd25519SignatureBytes];
};

/// Validated non-owning view over a verified `DUPK` update bundle.
struct DuetUpdateBundle
{
    DuetUpdateHeader header;
    const u8* kernel_bytes; // nullptr when (header.flags & kHasKernel) == 0
    u64 kernel_size;
    const u8* efi_bytes; // nullptr when (header.flags & kHasEfi) == 0
    u64 efi_size;
};

struct TrustedKey
{
    u8 key_id[kSignerKeyIdBytes];
    u8 pubkey[crypto::kEd25519PublicKeyBytes];
    bool active;
};

enum class UpdateStatus : u32
{
    Ok = 0,
    InvalidArgs = 1,
    TooSmall = 2,
    TooLarge = 3,
    BadMagic = 4,
    UnsupportedVersion = 5,
    InvalidFlags = 6,
    InvalidBounds = 7,
    OverlappingSections = 8,
    RollbackRejected = 9,
    UntrustedKey = 10,
    BadPayloadHash = 11,
    BadSignature = 12,
    InvalidSlotState = 13,
    EspReadOnly = 14,
    StageKernelFailed = 15,
    StageEfiFailed = 16,
    PersistStateFailed = 17,
    NoPendingUpdate = 18,
    RunningSlotUnknown = 19,    // no trustworthy `slot=`; nothing charged/confirmed
    PendingNotRunning = 20,     // commit asked while the pending slot is not the running one
    NoReleaseKey = 21,          // this build carries no usable release key for the SystemUpdate domain
    EpochFloorUnavailable = 22, // the durable anti-rollback floor is registered but unreadable / tampered
    EpochFloorRaiseFailed = 23, // the durable floor could not be raised: refused, nothing staged
};

const char* UpdateStatusName(UpdateStatus s);

/// Result of reading the durable (TPM-anchored) anti-rollback floor.
enum class FloorRead : u8
{
    Ok = 0,     // `*out_floor` is the floor
    Absent = 1, // nothing recorded yet (first use): the ESP record is the only floor
    Error = 2,  // unreadable, tampered, or rolled back: fail closed
};

/// Durable anti-rollback floor, registered once at boot by the seal layer
/// (security/seal_update_floor.cpp) on every boot path (SealBootAttach).
/// The ESP slot record is plain text any ESP writer can rewrite, so the floor it
/// holds can be reset; this store survives that. `raise` is called only with a
/// signature-verified bundle `target_epoch`, BEFORE the apply persists (a failed raise refuses the apply with
/// EpochFloorRaiseFailed and writes nothing to the ESP): only
/// verified values ever reach the durable store. The seal layer serialises
/// concurrent applies on a bounded wait.
/// The raise happens when the update is STAGED, not when it is committed: a
/// staged update that later fails and rolls back still raises the floor for
/// good, and that epoch can never be applied again (a new, higher-epoch bundle
/// is needed). Deliberate: a floor raised too late is a rollback window.
/// With a TPM the store fails closed (an unreadable floor refuses the apply);
/// without one it is the MAC'd UPDFLOOR.DAT alone (security/update_floor.h).
/// GAP: only a build that never registers a store (host tests, a kernel that
/// has not run SealBootAttach) falls back to the unauthenticated ESP record.
struct EpochFloorStore
{
    void* ctx;
    FloorRead (*read)(void* ctx, u64* out_floor);
    bool (*raise)(void* ctx, u64 epoch);
};

/// Register (or, with nullptr, clear) the durable floor. The store must outlive
/// the registration. Boot thread, once, before any apply.
void UpdaterSetEpochFloorStore(const EpochFloorStore* store);

struct UpdateApplyResult
{
    UpdateStatus status;
    boot_slot::Slot previous_active;
    boot_slot::Slot target_slot;
    u64 previous_epoch;
    u64 applied_epoch;
    u64 kernel_bytes_written;
    u64 efi_bytes_written;
    bool efi_updated;
    boot_slot::State resulting_state;
};

/// Serialise `hdr` into canonical 160-byte little-endian wire layout.
bool SerializeBundleHeader(const DuetUpdateHeader& hdr, u8 out[kBundleHeaderSize]);

/// Parse canonical 160-byte little-endian wire header from `buf[0..len)`.
bool ParseBundleHeader(const u8* buf, u64 len, DuetUpdateHeader* out);

/// Compute the domain-separated payload commitment SHA-256 over kernel + EFI
/// sections. Both pointers may be nullptr iff their corresponding size is 0.
bool ComputePayloadSha256(const u8* kernel, u64 kernel_size, const u8* efi, u64 efi_size,
                          u8 out[crypto::kSha256DigestBytes]);

/// Construct the canonical 115-byte Ed25519 signing input for `hdr`.
bool BuildSignMessage(const DuetUpdateHeader& hdr, u8 out[kSignMessageSize]);

/// Verify a `DUPK` bundle fail-closed against a single caller-supplied
/// Ed25519 public key and anti-rollback floor (`new_epoch > current_installed_epoch`).
/// Performs zero disk I/O and zero heap allocation.
UpdateStatus VerifyBundle(const u8* bundle, u64 bundle_len, const u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes],
                          u64 current_installed_epoch, DuetUpdateBundle* out_bundle = nullptr);

/// Verify a `DUPK` bundle fail-closed against a trusted key table (matched
/// in constant time on `signer_key_id`, requiring `active == true`).
UpdateStatus VerifyBundleWithKeyTable(const u8* bundle, u64 bundle_len, const TrustedKey* keys, u32 key_count,
                                      u64 current_installed_epoch, DuetUpdateBundle* out_bundle = nullptr);

/// Load the current `boot_slot::State` from `esp_vol`'s `/boot/duetos-slot.cfg`.
/// Returns true if a valid on-disk state file was read and parsed.
bool UpdaterLoadEspState(const fat32::Volume* esp_vol, boot_slot::State* out_state);

/// The record the updater transitions from, after repairing a half-promoted
/// record / grub.cfg / grubenv (`installer::RecoverBootSlotFiles`). Returns
/// false -- and `*out_state` is Default() with valid=false -- when a record
/// existed but no longer loads (the record, its staging copy or a slot kernel
/// is on the ESP): callers must not persist over it, since rebuilding it from
/// Default() would reset the anti-rollback epoch. `UpdaterRollback` is the
/// explicit operator re-seed. Returns true for a loaded record and for a fresh
/// ESP with no slot files (RAM fallback in `*out_state`).
bool UpdaterResolveEspRecord(const fat32::Volume* esp_vol, boot_slot::State* out_state);

/// Verify and apply a signed `DUPK` update bundle onto `esp_vol`:
///   1. Validates ESP writability and loads persisted slot state.
///   2. Enforces signature, payload SHA-256, structural bounds, and
///      anti-rollback (`target_epoch > max(on_disk.installed_epoch, min_epoch)`)
///      BEFORE issuing any disk write.
///   3. If `kHasKernel` is set, atomically stages `/boot/duetos-kernel-{a,b}.elf`
///      into the inactive slot `Other(cur.active)` with read-back verification.
///   4. If `kHasEfi` is set, atomically stages `/EFI/BOOT/BOOTX64.EFI` with
///      read-back verification.
///   5. Transitions `boot_slot` (`BeginInstallWithEpoch` for kernel updates;
///      in-place epoch advance for EFI-only updates) and persists
///      `/boot/duetos-slot.cfg` + `/boot/grub/grub.cfg` via
///      `installer::PersistSlotState`.
// Production caller: shell `update apply` (shell_bootslot.cpp) through
// UpdaterApplyBundleFromReleaseKeys. UpdaterSelfTest uses the test keypair
// through UpdaterApplyBundleWithKeyTable only.
UpdateStatus UpdaterApplyBundle(const fat32::Volume* esp_vol, const u8* bundle, u64 bundle_len,
                                const u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes], u64 min_epoch,
                                UpdateApplyResult* out_res = nullptr);

/// Key-table variant of `UpdaterApplyBundle`.
UpdateStatus UpdaterApplyBundleWithKeyTable(const fat32::Volume* esp_vol, const u8* bundle, u64 bundle_len,
                                            const TrustedKey* keys, u32 key_count, u64 min_epoch,
                                            UpdateApplyResult* out_res = nullptr);

/// Production policy over `UpdaterApplyBundleWithKeyTable`, checked in order:
///   1. inactive and RFC 8032 test-vector keys dropped; none left -> NoReleaseKey
///      (no parse, no I/O);
///   2. `running_slot` not A/B, or not the record's active slot -> RunningSlotUnknown;
///   3. a pending install in flight -> InvalidSlotState (commit or roll back
///      first), so a staged-but-uncommitted (possibly running) image is never
///      overwritten.
/// The record is the ESP record, or CurrentState() when the ESP has none.
UpdateStatus UpdaterApplyBundleWithReleasePolicy(const fat32::Volume* esp_vol, boot_slot::Slot running_slot,
                                                 const u8* bundle, u64 bundle_len, const TrustedKey* keys,
                                                 u32 key_count, u64 min_epoch, UpdateApplyResult* out_res = nullptr);

/// `update apply`: the release policy over the compiled-in SystemUpdate keys
/// (security/release_keys.h). The only production entry that stages a bundle.
/// The default build carries none (NoReleaseKey); lab builds carry the DEV key.
UpdateStatus UpdaterApplyBundleFromReleaseKeys(const fat32::Volume* esp_vol, boot_slot::Slot running_slot,
                                               const u8* bundle, u64 bundle_len, u64 min_epoch,
                                               UpdateApplyResult* out_res = nullptr);

/// Number of usable SystemUpdate release keys compiled into this build.
u32 UpdaterReleaseKeyCount();

/// Operator commit (`update commit`): confirm the slot this kernel is running
/// from as healthy (`boot_slot::MarkHealthy`) and persist
/// `/boot/duetos-slot.cfg` + `/boot/grub/grub.cfg` onto `esp_vol`.
/// `running_slot` is the bootloader's `slot=` (`boot_slot::BootRunningSlot()`)
/// and is checked against the persisted record:
///   - pending install, running == pending: promote it, advance `installed_epoch`.
///   - pending install, running == active: `PendingNotRunning`, nothing written
///     (committing would promote an image that never booted).
///   - no pending install, running == active: refresh `last_healthy`.
///   - running slot unknown (no `slot=`, or a slot the record does not name):
///     `RunningSlotUnknown`, nothing written.
UpdateStatus UpdaterConfirmHealthy(const fat32::Volume* esp_vol, boot_slot::Slot running_slot,
                                   boot_slot::State* out_state = nullptr);

/// Roll back to `last_healthy` (`boot_slot::Rollback`), clearing any pending
/// slot/epoch and persisting `/boot/duetos-slot.cfg` + `/boot/grub/grub.cfg`.
UpdateStatus UpdaterRollback(const fat32::Volume* esp_vol, boot_slot::State* out_state = nullptr);

/// Boot-path A/B accounting, phase 1: call once per boot after the ESP is
/// mounted and BEFORE the boot is declared healthy. Loads the persisted
/// `/boot/duetos-slot.cfg` (falling back to the in-RAM state when the ESP has
/// none), resolves the running slot (`cmdline_slot` = the bootloader's
/// `slot=`, or the record's active slot when it passed none), applies
/// `boot_slot::BeginBootAttempt`, persists the record (and grub.cfg) only when
/// it changed, and installs the result as the in-RAM current state.
/// `esp_vol == nullptr` or a read-only ESP: the transition is applied in RAM
/// only and `PersistStateFailed` / `EspReadOnly` is returned.
UpdateStatus UpdaterBeginBootAttempt(const fat32::Volume* esp_vol, boot_slot::Slot cmdline_slot,
                                     boot_slot::State* out_state = nullptr);

/// Boot-path A/B accounting, phase 2: the boot reached steady state.
/// Re-loads the persisted record (never trusting the in-RAM copy over it),
/// applies `boot_slot::MarkHealthy(record, running)` -- promoting `pending`
/// with its epoch only when this boot ran the pending slot, refreshing
/// `last_healthy` when it ran the active slot -- persists, and installs the
/// result in RAM. Same null / read-only handling as phase 1.
UpdateStatus UpdaterConfirmBootHealthy(const fat32::Volume* esp_vol, boot_slot::Slot cmdline_slot,
                                       boot_slot::State* out_state = nullptr);

/// Persist an already computed boot-slot record again (slot record +
/// grub.cfg + flush) without re-running any transition. The retry path for a
/// phase-1/phase-2 persist failure: the state file may already hold the
/// charged record, so re-running the transition would charge a second try.
UpdateStatus UpdaterPersistBootSlotState(const fat32::Volume* esp_vol, const boot_slot::State& state);

/// Boot-time self-test (`[updater-selftest] PASS`): exercises a real signed
/// RFC 8032 Ed25519 bundle round-trip, payload/signature tamper rejection,
/// wrong-key & untrusted key-table rejection, malformed bounds rejection, and
/// anti-rollback downgrade rejection. Panics via `KASSERT` on any mismatch.
void UpdaterSelfTest();

} // namespace duetos::fs::updater

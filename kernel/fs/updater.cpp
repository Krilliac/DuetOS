#include "fs/updater.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "crypto/ed25519.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "fs/boot_slot.h"
#include "fs/fat32.h"
#include "fs/installer.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "security/release_keys.h"

namespace duetos::fs::updater
{

namespace
{

constexpr u8 kPayloadDomain[23] = {'D', 'U', 'E', 'T', 'O', 'S', '-', 'D', 'U', 'P', 'K', '-',
                                   'P', 'A', 'Y', 'L', 'O', 'A', 'D', '-', 'V', '1', '\0'};

constexpr u8 kSignDomain[kSignDomainBytes] = {'D', 'U', 'E', 'T', 'O', 'S', '-', 'D', 'U', 'P',
                                              'K', '-', 'S', 'I', 'G', '-', 'V', '1', '\0'};

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline u64 LoadLe64(const u8* p)
{
    return static_cast<u64>(p[0]) | (static_cast<u64>(p[1]) << 8) | (static_cast<u64>(p[2]) << 16) |
           (static_cast<u64>(p[3]) << 24) | (static_cast<u64>(p[4]) << 32) | (static_cast<u64>(p[5]) << 40) |
           (static_cast<u64>(p[6]) << 48) | (static_cast<u64>(p[7]) << 56);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
    p[4] = static_cast<u8>((v >> 32) & 0xFFu);
    p[5] = static_cast<u8>((v >> 40) & 0xFFu);
    p[6] = static_cast<u8>((v >> 48) & 0xFFu);
    p[7] = static_cast<u8>((v >> 56) & 0xFFu);
}

void Sha256UpdateU64(crypto::Sha256Ctx& ctx, const u8* data, u64 len)
{
    constexpr u64 kChunkMax = 1024ull * 1024ull;
    u64 off = 0;
    while (off < len)
    {
        const u64 rem = len - off;
        const u32 step = static_cast<u32>((rem < kChunkMax) ? rem : kChunkMax);
        crypto::Sha256Update(ctx, data + off, step);
        off += step;
    }
}

bool EnsureEspDirectory(const fat32::Volume* vol, const char* path)
{
    // /boot is system-reserved (fs/system_reserved.h); the updater is a
    // kernel system-file writer.
    SystemFileWriteScope system_scope(vol);
    fat32::DirEntry e{};
    if (fat32::Fat32LookupPath(vol, path, &e))
        return (e.attributes & 0x10u) != 0;
    return fat32::Fat32MkdirAtPath(vol, path);
}

UpdateStatus ValidateStructureAndEpoch(const u8* bundle, u64 bundle_len, u64 current_installed_epoch,
                                       DuetUpdateHeader* out_hdr)
{
    if (bundle == nullptr || out_hdr == nullptr)
        return UpdateStatus::InvalidArgs;
    if (bundle_len < kBundleHeaderSize)
        return UpdateStatus::TooSmall;
    if (bundle_len > kMaxBundleSize)
        return UpdateStatus::TooLarge;

    DuetUpdateHeader hdr{};
    if (!ParseBundleHeader(bundle, bundle_len, &hdr))
        return UpdateStatus::TooSmall;

    for (u32 i = 0; i < 4; ++i)
    {
        if (hdr.magic[i] != kMagic[i])
            return UpdateStatus::BadMagic;
    }
    if (hdr.format_version != kFormatVersion)
        return UpdateStatus::UnsupportedVersion;
    if (hdr.reserved != 0)
        return UpdateStatus::InvalidFlags;
    if ((hdr.flags & ~kKnownFlagsMask) != 0 || (hdr.flags & kKnownFlagsMask) == 0)
        return UpdateStatus::InvalidFlags;

    const bool has_kernel = (hdr.flags & kHasKernel) != 0;
    const bool has_efi = (hdr.flags & kHasEfi) != 0;

    u64 max_end = kBundleHeaderSize;
    u64 k_end = 0;
    u64 e_end = 0;

    if (has_kernel)
    {
        if (hdr.kernel_size == 0 || hdr.kernel_offset < kBundleHeaderSize || hdr.kernel_offset > bundle_len ||
            hdr.kernel_size > bundle_len - hdr.kernel_offset)
        {
            return UpdateStatus::InvalidBounds;
        }
        k_end = hdr.kernel_offset + hdr.kernel_size;
        if (k_end > max_end)
            max_end = k_end;
    }
    else
    {
        if (hdr.kernel_offset != 0 || hdr.kernel_size != 0)
            return UpdateStatus::InvalidBounds;
    }

    if (has_efi)
    {
        if (hdr.efi_size == 0 || hdr.efi_offset < kBundleHeaderSize || hdr.efi_offset > bundle_len ||
            hdr.efi_size > bundle_len - hdr.efi_offset)
        {
            return UpdateStatus::InvalidBounds;
        }
        e_end = hdr.efi_offset + hdr.efi_size;
        if (e_end > max_end)
            max_end = e_end;
    }
    else
    {
        if (hdr.efi_offset != 0 || hdr.efi_size != 0)
            return UpdateStatus::InvalidBounds;
    }

    if (has_kernel && has_efi)
    {
        // Reject any overlap between kernel and EFI payload ranges.
        const bool kernel_before_efi = (k_end <= hdr.efi_offset);
        const bool efi_before_kernel = (e_end <= hdr.kernel_offset);
        if (!kernel_before_efi && !efi_before_kernel)
            return UpdateStatus::OverlappingSections;
    }

    // Reject unauthenticated trailing bytes past the last declared section.
    if (max_end != bundle_len)
        return UpdateStatus::InvalidBounds;

    // Monotonic anti-rollback floor: strictly greater than current installed epoch.
    if (hdr.target_epoch <= current_installed_epoch)
        return UpdateStatus::RollbackRejected;

    *out_hdr = hdr;
    return UpdateStatus::Ok;
}

UpdateStatus VerifySignatureAndPayload(const u8* bundle, const DuetUpdateHeader& hdr,
                                       const u8 pubkey[crypto::kEd25519PublicKeyBytes], DuetUpdateBundle* out_bundle)
{
    u8 sign_msg[kSignMessageSize];
    crypto::ScopeWipe wipe_sign{sign_msg, sizeof(sign_msg)};
    if (!BuildSignMessage(hdr, sign_msg))
        return UpdateStatus::InvalidArgs;

    if (!crypto::Ed25519Verify(pubkey, sign_msg, kSignMessageSize, hdr.ed25519_sig))
        return UpdateStatus::BadSignature;

    const u8* kernel_ptr = ((hdr.flags & kHasKernel) != 0) ? (bundle + hdr.kernel_offset) : nullptr;
    const u8* efi_ptr = ((hdr.flags & kHasEfi) != 0) ? (bundle + hdr.efi_offset) : nullptr;

    u8 actual_sha[crypto::kSha256DigestBytes];
    crypto::ScopeWipe wipe_sha{actual_sha, sizeof(actual_sha)};
    if (!ComputePayloadSha256(kernel_ptr, hdr.kernel_size, efi_ptr, hdr.efi_size, actual_sha))
        return UpdateStatus::InvalidArgs;

    if (!crypto::ConstTimeEqual(actual_sha, hdr.payload_sha256, crypto::kSha256DigestBytes))
        return UpdateStatus::BadPayloadHash;

    if (out_bundle != nullptr)
    {
        out_bundle->header = hdr;
        out_bundle->kernel_bytes = kernel_ptr;
        out_bundle->kernel_size = hdr.kernel_size;
        out_bundle->efi_bytes = efi_ptr;
        out_bundle->efi_size = hdr.efi_size;
    }
    return UpdateStatus::Ok;
}

// True when the volume shows a boot-slot record existed (or was being
// replaced) and has since been lost or damaged: the record file, its staging
// copy, or a slot kernel image is on the ESP although no record loads. A
// record rebuilt from Default() would reset installed_epoch (the anti-rollback
// floor) and drop a pending install, so callers must refuse to write over it.
// A volume with none of those is a fresh ESP / dev scratch volume.
bool SlotRecordLost(const fat32::Volume* esp_vol)
{
    fat32::DirEntry e{};
    if (fat32::Fat32LookupPath(esp_vol, boot_slot::kSlotStateFilePath, &e))
        return true;
    char staging[260];
    if (installer::MakeStagingPath(boot_slot::kSlotStateFilePath, staging, sizeof(staging)) &&
        fat32::Fat32LookupPath(esp_vol, staging, &e))
        return true;
    return fat32::Fat32LookupPath(esp_vol, boot_slot::SlotKernelPath(boot_slot::Slot::kA), &e) ||
           fat32::Fat32LookupPath(esp_vol, boot_slot::SlotKernelPath(boot_slot::Slot::kB), &e);
}

// The record the updater transitions from. Repairs a half-promoted record /
// grub.cfg / grubenv first (installer::RecoverBootSlotFiles), then loads the
// ESP record. `*record_lost` is set when no record loads although the ESP
// shows one existed (SlotRecordLost); the returned state is then
// Default() with valid=false and must not be persisted or applied over.
boot_slot::State ResolveCurrentStateForEsp(const fat32::Volume* esp_vol, bool* record_lost = nullptr)
{
    if (record_lost != nullptr)
        *record_lost = false;
    if (esp_vol != nullptr)
        (void)installer::RecoverBootSlotFiles(esp_vol);
    boot_slot::State st{};
    if (UpdaterLoadEspState(esp_vol, &st) && st.valid)
        return st;
    if (esp_vol != nullptr && SlotRecordLost(esp_vol))
    {
        if (record_lost != nullptr)
            *record_lost = true;
        static constinit bool s_warned = false;
        if (!__atomic_exchange_n(&s_warned, true, __ATOMIC_RELAXED))
            KLOG_WARN("fs/updater", "boot-slot record lost; slot updates refused this boot");
        st = boot_slot::Default();
        st.valid = false;
        return st;
    }
    st = boot_slot::CurrentState();
    if (st.valid && (st.active == boot_slot::Slot::kA || st.active == boot_slot::Slot::kB))
        return st;
    return boot_slot::Default();
}

UpdateStatus ApplyVerifiedBundle(const fat32::Volume* esp_vol, const boot_slot::State& cur_state,
                                 const DuetUpdateBundle& parsed, UpdateApplyResult* out_res)
{
    const bool has_kernel = (parsed.header.flags & kHasKernel) != 0;
    const bool has_efi = (parsed.header.flags & kHasEfi) != 0;

    if (cur_state.active != boot_slot::Slot::kA && cur_state.active != boot_slot::Slot::kB)
        return UpdateStatus::InvalidSlotState;

    const boot_slot::Slot target = has_kernel ? boot_slot::Other(cur_state.active) : cur_state.active;
    if (target == boot_slot::Slot::kInvalid)
        return UpdateStatus::InvalidSlotState;

    // Ensure ESP directory skeleton exists before staging payloads.
    if (!EnsureEspDirectory(esp_vol, "/boot") || !EnsureEspDirectory(esp_vol, "/boot/grub"))
        return UpdateStatus::StageKernelFailed;
    if (has_efi)
    {
        if (!EnsureEspDirectory(esp_vol, "/EFI") || !EnsureEspDirectory(esp_vol, "/EFI/BOOT"))
            return UpdateStatus::StageEfiFailed;
    }

    // Stage kernel into the INACTIVE slot with atomic stage-first replace +
    // byte-for-byte read-back verification before flipping any boot metadata.
    if (has_kernel)
    {
        const char* target_path = boot_slot::SlotKernelPath(target);
        if (target_path == nullptr ||
            !installer::StageFileVerified(esp_vol, target_path, parsed.kernel_bytes, parsed.kernel_size))
        {
            core::Log(core::LogLevel::Error, "fs/updater", "Apply: failed to stage kernel into inactive slot");
            return UpdateStatus::StageKernelFailed;
        }
    }

    // Optionally stage updated BOOTX64.EFI with read-back verification.
    if (has_efi)
    {
        if (!installer::StageFileVerified(esp_vol, kEspEfiPath, parsed.efi_bytes, parsed.efi_size))
        {
            core::Log(core::LogLevel::Error, "fs/updater", "Apply: failed to stage BOOTX64.EFI");
            return UpdateStatus::StageEfiFailed;
        }
    }

    boot_slot::State next_state{};
    if (has_kernel)
    {
        next_state = boot_slot::BeginInstallWithEpoch(cur_state, target, parsed.header.target_epoch);
        if (!next_state.valid)
            return UpdateStatus::InvalidSlotState;
    }
    else
    {
        // EFI-only update: do not flip pending to an unstaged kernel slot.
        next_state = cur_state;
        if (parsed.header.target_epoch > next_state.installed_epoch)
            next_state.installed_epoch = parsed.header.target_epoch;
    }

    if (!installer::PersistSlotState(esp_vol, next_state))
    {
        core::Log(core::LogLevel::Error, "fs/updater", "Apply: failed to persist slot state + grub.cfg");
        return UpdateStatus::PersistStateFailed;
    }

    boot_slot::SetCurrentState(next_state);

    if (out_res != nullptr)
    {
        out_res->status = UpdateStatus::Ok;
        out_res->previous_active = cur_state.active;
        out_res->target_slot = target;
        out_res->previous_epoch = cur_state.installed_epoch;
        out_res->applied_epoch = parsed.header.target_epoch;
        out_res->kernel_bytes_written = has_kernel ? parsed.kernel_size : 0;
        out_res->efi_bytes_written = has_efi ? parsed.efi_size : 0;
        out_res->efi_updated = has_efi;
        out_res->resulting_state = next_state;
    }

    return UpdateStatus::Ok;
}

} // namespace

const char* UpdateStatusName(UpdateStatus s)
{
    switch (s)
    {
    case UpdateStatus::Ok:
        return "Ok";
    case UpdateStatus::InvalidArgs:
        return "InvalidArgs";
    case UpdateStatus::TooSmall:
        return "TooSmall";
    case UpdateStatus::TooLarge:
        return "TooLarge";
    case UpdateStatus::BadMagic:
        return "BadMagic";
    case UpdateStatus::UnsupportedVersion:
        return "UnsupportedVersion";
    case UpdateStatus::InvalidFlags:
        return "InvalidFlags";
    case UpdateStatus::InvalidBounds:
        return "InvalidBounds";
    case UpdateStatus::OverlappingSections:
        return "OverlappingSections";
    case UpdateStatus::RollbackRejected:
        return "RollbackRejected";
    case UpdateStatus::UntrustedKey:
        return "UntrustedKey";
    case UpdateStatus::BadPayloadHash:
        return "BadPayloadHash";
    case UpdateStatus::BadSignature:
        return "BadSignature";
    case UpdateStatus::InvalidSlotState:
        return "InvalidSlotState";
    case UpdateStatus::EspReadOnly:
        return "EspReadOnly";
    case UpdateStatus::StageKernelFailed:
        return "StageKernelFailed";
    case UpdateStatus::StageEfiFailed:
        return "StageEfiFailed";
    case UpdateStatus::PersistStateFailed:
        return "PersistStateFailed";
    case UpdateStatus::NoPendingUpdate:
        return "NoPendingUpdate";
    case UpdateStatus::RunningSlotUnknown:
        return "RunningSlotUnknown";
    case UpdateStatus::PendingNotRunning:
        return "PendingNotRunning";
    case UpdateStatus::NoReleaseKey:
        return "NoReleaseKey";
    case UpdateStatus::EpochFloorUnavailable:
        return "EpochFloorUnavailable";
    case UpdateStatus::EpochFloorRaiseFailed:
        return "EpochFloorRaiseFailed";
    }
    return "?";
}

bool SerializeBundleHeader(const DuetUpdateHeader& hdr, u8 out[kBundleHeaderSize])
{
    if (out == nullptr)
        return false;
    for (u32 i = 0; i < 4; ++i)
        out[i] = hdr.magic[i];
    StoreLe32(out + 4, hdr.format_version);
    StoreLe64(out + 8, hdr.target_epoch);
    StoreLe32(out + 16, hdr.flags);
    StoreLe32(out + 20, hdr.reserved);
    StoreLe64(out + 24, hdr.kernel_offset);
    StoreLe64(out + 32, hdr.kernel_size);
    StoreLe64(out + 40, hdr.efi_offset);
    StoreLe64(out + 48, hdr.efi_size);
    for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
        out[56 + i] = hdr.payload_sha256[i];
    for (u32 i = 0; i < kSignerKeyIdBytes; ++i)
        out[88 + i] = hdr.signer_key_id[i];
    for (u32 i = 0; i < crypto::kEd25519SignatureBytes; ++i)
        out[96 + i] = hdr.ed25519_sig[i];
    return true;
}

bool ParseBundleHeader(const u8* buf, u64 len, DuetUpdateHeader* out)
{
    if (buf == nullptr || out == nullptr || len < kBundleHeaderSize)
        return false;
    for (u32 i = 0; i < 4; ++i)
        out->magic[i] = buf[i];
    out->format_version = LoadLe32(buf + 4);
    out->target_epoch = LoadLe64(buf + 8);
    out->flags = LoadLe32(buf + 16);
    out->reserved = LoadLe32(buf + 20);
    out->kernel_offset = LoadLe64(buf + 24);
    out->kernel_size = LoadLe64(buf + 32);
    out->efi_offset = LoadLe64(buf + 40);
    out->efi_size = LoadLe64(buf + 48);
    for (u32 i = 0; i < crypto::kSha256DigestBytes; ++i)
        out->payload_sha256[i] = buf[56 + i];
    for (u32 i = 0; i < kSignerKeyIdBytes; ++i)
        out->signer_key_id[i] = buf[88 + i];
    for (u32 i = 0; i < crypto::kEd25519SignatureBytes; ++i)
        out->ed25519_sig[i] = buf[96 + i];
    return true;
}

bool ComputePayloadSha256(const u8* kernel, u64 kernel_size, const u8* efi, u64 efi_size,
                          u8 out[crypto::kSha256DigestBytes])
{
    if (out == nullptr)
        return false;
    if ((kernel == nullptr && kernel_size > 0) || (efi == nullptr && efi_size > 0))
        return false;

    crypto::Sha256Ctx ctx{};
    crypto::ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    crypto::Sha256Init(ctx);
    crypto::Sha256Update(ctx, kPayloadDomain, static_cast<u32>(sizeof(kPayloadDomain)));

    u8 len_le[8];
    StoreLe64(len_le, kernel_size);
    crypto::Sha256Update(ctx, len_le, 8);
    if (kernel_size > 0)
        Sha256UpdateU64(ctx, kernel, kernel_size);

    StoreLe64(len_le, efi_size);
    crypto::Sha256Update(ctx, len_le, 8);
    if (efi_size > 0)
        Sha256UpdateU64(ctx, efi, efi_size);

    crypto::Sha256Final(ctx, out);
    return true;
}

bool BuildSignMessage(const DuetUpdateHeader& hdr, u8 out[kSignMessageSize])
{
    if (out == nullptr)
        return false;
    u8 wire[kBundleHeaderSize];
    crypto::ScopeWipe wipe_wire{wire, sizeof(wire)};
    if (!SerializeBundleHeader(hdr, wire))
        return false;
    for (u32 i = 0; i < kSignDomainBytes; ++i)
        out[i] = kSignDomain[i];
    for (u32 i = 0; i < static_cast<u32>(kSignedHeaderPrefixBytes); ++i)
        out[kSignDomainBytes + i] = wire[i];
    return true;
}

UpdateStatus VerifyBundle(const u8* bundle, u64 bundle_len, const u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes],
                          u64 current_installed_epoch, DuetUpdateBundle* out_bundle)
{
    if (bundle == nullptr || trusted_pubkey == nullptr)
        return UpdateStatus::InvalidArgs;

    DuetUpdateHeader hdr{};
    const UpdateStatus st = ValidateStructureAndEpoch(bundle, bundle_len, current_installed_epoch, &hdr);
    if (st != UpdateStatus::Ok)
        return st;

    return VerifySignatureAndPayload(bundle, hdr, trusted_pubkey, out_bundle);
}

UpdateStatus VerifyBundleWithKeyTable(const u8* bundle, u64 bundle_len, const TrustedKey* keys, u32 key_count,
                                      u64 current_installed_epoch, DuetUpdateBundle* out_bundle)
{
    if (bundle == nullptr || keys == nullptr || key_count == 0)
        return UpdateStatus::InvalidArgs;

    DuetUpdateHeader hdr{};
    const UpdateStatus st = ValidateStructureAndEpoch(bundle, bundle_len, current_installed_epoch, &hdr);
    if (st != UpdateStatus::Ok)
        return st;

    const TrustedKey* matched = nullptr;
    for (u32 i = 0; i < key_count; ++i)
    {
        if (keys[i].active && crypto::ConstTimeEqual(keys[i].key_id, hdr.signer_key_id, kSignerKeyIdBytes))
        {
            matched = &keys[i];
            break;
        }
    }
    if (matched == nullptr)
        return UpdateStatus::UntrustedKey;

    return VerifySignatureAndPayload(bundle, hdr, matched->pubkey, out_bundle);
}

bool UpdaterLoadEspState(const fat32::Volume* esp_vol, boot_slot::State* out_state)
{
    if (esp_vol == nullptr || out_state == nullptr)
        return false;
    struct Ctx
    {
        const fat32::Volume* vol;
    } ctx{esp_vol};
    auto load_fn = +[](void* c, u8* buf, u64 cap) -> i64
    {
        auto* x = static_cast<Ctx*>(c);
        fat32::DirEntry entry{};
        if (!fat32::Fat32LookupPath(x->vol, boot_slot::kSlotStateFilePath, &entry))
            return -1;
        if ((entry.attributes & 0x10u) != 0)
            return -1;
        return fat32::Fat32ReadFile(x->vol, &entry, buf, cap);
    };
    return boot_slot::LoadVia(load_fn, &ctx, out_state);
}

bool UpdaterResolveEspRecord(const fat32::Volume* esp_vol, boot_slot::State* out_state)
{
    bool record_lost = false;
    const boot_slot::State st = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (out_state != nullptr)
        *out_state = st;
    return !record_lost;
}

namespace
{

constinit const EpochFloorStore* g_floor_store = nullptr;

// Durable floor, read BEFORE any ESP access (the slot-record recovery below
// can write). No store registered (host tests / before SealBootAttach) or
// Absent (never raised): the ESP record is the only floor (GAP in updater.h).
// Error fails closed.
UpdateStatus ReadDurableFloor(u64* out_floor)
{
    *out_floor = 0;
    const EpochFloorStore* store = __atomic_load_n(&g_floor_store, __ATOMIC_ACQUIRE);
    if (store == nullptr || store->read == nullptr)
        return UpdateStatus::Ok;
    u64 v = 0;
    switch (store->read(store->ctx, &v))
    {
    case FloorRead::Ok:
        *out_floor = v;
        return UpdateStatus::Ok;
    case FloorRead::Absent:
        return UpdateStatus::Ok;
    case FloorRead::Error:
        break;
    }
    return UpdateStatus::EpochFloorUnavailable;
}

// Fail closed: a registered store that cannot take the raise refuses the apply
// (before anything is written to the ESP). No store registered: nothing to raise.
bool RaiseDurableFloor(u64 verified_epoch)
{
    const EpochFloorStore* store = __atomic_load_n(&g_floor_store, __ATOMIC_ACQUIRE);
    if (store == nullptr || store->raise == nullptr)
        return true;
    if (!store->raise(store->ctx, verified_epoch))
    {
        KLOG_WARN("fs/updater", "durable epoch floor NOT raised; update refused (nothing staged)");
        return false;
    }
    return true;
}

UpdateStatus FloorRefusal(UpdateApplyResult* out_res)
{
    if (out_res != nullptr)
        out_res->status = UpdateStatus::EpochFloorUnavailable;
    return UpdateStatus::EpochFloorUnavailable;
}

} // namespace

void UpdaterSetEpochFloorStore(const EpochFloorStore* store)
{
    __atomic_store_n(&g_floor_store, store, __ATOMIC_RELEASE);
}

UpdateStatus UpdaterApplyBundle(const fat32::Volume* esp_vol, const u8* bundle, u64 bundle_len,
                                const u8 trusted_pubkey[crypto::kEd25519PublicKeyBytes], u64 min_epoch,
                                UpdateApplyResult* out_res)
{
    if (out_res != nullptr)
        *out_res = UpdateApplyResult{};
    if (esp_vol == nullptr || bundle == nullptr || trusted_pubkey == nullptr)
    {
        if (out_res != nullptr)
            out_res->status = UpdateStatus::InvalidArgs;
        return UpdateStatus::InvalidArgs;
    }
    u64 durable_floor = 0;
    if (ReadDurableFloor(&durable_floor) != UpdateStatus::Ok)
        return FloorRefusal(out_res);
    if (fat32::Fat32VolumeIsReadOnly(esp_vol))
    {
        if (out_res != nullptr)
            out_res->status = UpdateStatus::EspReadOnly;
        return UpdateStatus::EspReadOnly;
    }

    bool record_lost = false;
    const boot_slot::State cur_state = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (record_lost)
    {
        // installed_epoch (the anti-rollback floor) is unknown; never apply over it.
        if (out_res != nullptr)
            out_res->status = UpdateStatus::InvalidSlotState;
        return UpdateStatus::InvalidSlotState;
    }
    u64 effective_floor = (cur_state.installed_epoch > min_epoch) ? cur_state.installed_epoch : min_epoch;
    if (durable_floor > effective_floor)
        effective_floor = durable_floor;

    DuetUpdateBundle parsed{};
    const UpdateStatus vst = VerifyBundle(bundle, bundle_len, trusted_pubkey, effective_floor, &parsed);
    if (vst != UpdateStatus::Ok)
    {
        if (out_res != nullptr)
            out_res->status = vst;
        return vst;
    }

    // Raise the durable floor after signature verification but BEFORE anything is
    // persisted: a failed raise must never leave a staged update without a floor.
    if (!RaiseDurableFloor(parsed.header.target_epoch))
    {
        if (out_res != nullptr)
            out_res->status = UpdateStatus::EpochFloorRaiseFailed;
        return UpdateStatus::EpochFloorRaiseFailed;
    }
    const UpdateStatus ast = ApplyVerifiedBundle(esp_vol, cur_state, parsed, out_res);
    if (out_res != nullptr)
        out_res->status = ast;
    return ast;
}

UpdateStatus UpdaterApplyBundleWithKeyTable(const fat32::Volume* esp_vol, const u8* bundle, u64 bundle_len,
                                            const TrustedKey* keys, u32 key_count, u64 min_epoch,
                                            UpdateApplyResult* out_res)
{
    if (out_res != nullptr)
        *out_res = UpdateApplyResult{};
    if (esp_vol == nullptr || bundle == nullptr || keys == nullptr || key_count == 0)
    {
        if (out_res != nullptr)
            out_res->status = UpdateStatus::InvalidArgs;
        return UpdateStatus::InvalidArgs;
    }
    u64 durable_floor = 0;
    if (ReadDurableFloor(&durable_floor) != UpdateStatus::Ok)
        return FloorRefusal(out_res);
    if (fat32::Fat32VolumeIsReadOnly(esp_vol))
    {
        if (out_res != nullptr)
            out_res->status = UpdateStatus::EspReadOnly;
        return UpdateStatus::EspReadOnly;
    }

    bool record_lost = false;
    const boot_slot::State cur_state = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (record_lost)
    {
        // installed_epoch (the anti-rollback floor) is unknown; never apply over it.
        if (out_res != nullptr)
            out_res->status = UpdateStatus::InvalidSlotState;
        return UpdateStatus::InvalidSlotState;
    }
    u64 effective_floor = (cur_state.installed_epoch > min_epoch) ? cur_state.installed_epoch : min_epoch;
    if (durable_floor > effective_floor)
        effective_floor = durable_floor;

    DuetUpdateBundle parsed{};
    const UpdateStatus vst = VerifyBundleWithKeyTable(bundle, bundle_len, keys, key_count, effective_floor, &parsed);
    if (vst != UpdateStatus::Ok)
    {
        if (out_res != nullptr)
            out_res->status = vst;
        return vst;
    }

    // Raise the durable floor after signature verification but BEFORE anything is
    // persisted: a failed raise must never leave a staged update without a floor.
    if (!RaiseDurableFloor(parsed.header.target_epoch))
    {
        if (out_res != nullptr)
            out_res->status = UpdateStatus::EpochFloorRaiseFailed;
        return UpdateStatus::EpochFloorRaiseFailed;
    }
    const UpdateStatus ast = ApplyVerifiedBundle(esp_vol, cur_state, parsed, out_res);
    if (out_res != nullptr)
        out_res->status = ast;
    return ast;
}

namespace
{

constexpr u32 kMaxReleaseKeys = security::kMaxReleaseKeysPerDomain;

UpdateStatus RefusePolicy(UpdateApplyResult* out_res, UpdateStatus st)
{
    if (out_res != nullptr)
    {
        *out_res = UpdateApplyResult{};
        out_res->status = st;
    }
    return st;
}

// SystemUpdate-domain release keys as a TrustedKey table; returns the count.
u32 LoadReleaseTrustedKeys(TrustedKey out[kMaxReleaseKeys])
{
    security::ReleaseKey rk[kMaxReleaseKeys] = {};
    const u32 n = security::CopyReleaseKeys(security::TrustDomain::SystemUpdate, rk, kMaxReleaseKeys);
    for (u32 i = 0; i < n; ++i)
    {
        for (u32 j = 0; j < kSignerKeyIdBytes; ++j)
            out[i].key_id[j] = rk[i].key_id[j];
        for (u32 j = 0; j < crypto::kEd25519PublicKeyBytes; ++j)
            out[i].pubkey[j] = rk[i].pubkey[j];
        out[i].active = true;
    }
    return n;
}

} // namespace

u32 UpdaterReleaseKeyCount()
{
    TrustedKey keys[kMaxReleaseKeys] = {};
    return LoadReleaseTrustedKeys(keys);
}

UpdateStatus UpdaterApplyBundleWithReleasePolicy(const fat32::Volume* esp_vol, boot_slot::Slot running_slot,
                                                 const u8* bundle, u64 bundle_len, const TrustedKey* keys,
                                                 u32 key_count, u64 min_epoch, UpdateApplyResult* out_res)
{
    TrustedKey usable[kMaxReleaseKeys] = {};
    u32 usable_count = 0;
    for (u32 i = 0; keys != nullptr && i < key_count && usable_count < kMaxReleaseKeys; ++i)
    {
        if (!keys[i].active || security::IsPublicTestKey(keys[i].pubkey))
            continue;
        usable[usable_count++] = keys[i];
    }
    if (usable_count == 0)
    {
        KLOG_WARN("fs/updater", "update apply refused: no release update key provisioned in this build");
        return RefusePolicy(out_res, UpdateStatus::NoReleaseKey); // before any parse or I/O
    }

    // Boot-slot transitions act only on the slot this kernel booted (B41).
    if (running_slot != boot_slot::Slot::kA && running_slot != boot_slot::Slot::kB)
        return RefusePolicy(out_res, UpdateStatus::RunningSlotUnknown);
    bool record_lost = false;
    const boot_slot::State rec = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (record_lost)
        return RefusePolicy(out_res, UpdateStatus::InvalidSlotState);
    if (rec.pending != boot_slot::Slot::kInvalid)
        return RefusePolicy(out_res, UpdateStatus::InvalidSlotState);
    if (rec.active != running_slot)
        return RefusePolicy(out_res, UpdateStatus::RunningSlotUnknown);
    return UpdaterApplyBundleWithKeyTable(esp_vol, bundle, bundle_len, usable, usable_count, min_epoch, out_res);
}

UpdateStatus UpdaterApplyBundleFromReleaseKeys(const fat32::Volume* esp_vol, boot_slot::Slot running_slot,
                                               const u8* bundle, u64 bundle_len, u64 min_epoch,
                                               UpdateApplyResult* out_res)
{
    TrustedKey keys[kMaxReleaseKeys] = {};
    const u32 n = LoadReleaseTrustedKeys(keys);
    return UpdaterApplyBundleWithReleasePolicy(esp_vol, running_slot, bundle, bundle_len, keys, n, min_epoch, out_res);
}

UpdateStatus UpdaterRollback(const fat32::Volume* esp_vol, boot_slot::State* out_state)
{
    if (esp_vol == nullptr)
        return UpdateStatus::InvalidArgs;
    if (fat32::Fat32VolumeIsReadOnly(esp_vol))
        return UpdateStatus::EspReadOnly;

    bool record_lost = false;
    boot_slot::State cur = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (record_lost)
    {
        // The explicit operator re-seed: the only path that may write over a
        // lost record. The anti-rollback epoch restarts from Default().
        KLOG_WARN("fs/updater", "rollback re-seeds a lost boot-slot record (anti-rollback epoch restarts)");
        cur = boot_slot::Default();
    }
    const boot_slot::State next = boot_slot::Rollback(cur);
    if (next.active != boot_slot::Slot::kA && next.active != boot_slot::Slot::kB)
        return UpdateStatus::InvalidSlotState;

    if (!installer::PersistSlotState(esp_vol, next))
        return UpdateStatus::PersistStateFailed;

    boot_slot::SetCurrentState(next);
    if (out_state != nullptr)
        *out_state = next;
    return UpdateStatus::Ok;
}

namespace
{

// The slot this kernel was booted from, as far as the kernel can tell:
// GRUB's `slot=`, and only when it names a slot the record knows (active or
// pending). The kernel cannot measure which image it is: no multiboot2 tag
// names the loaded file, both slot kernels sit on the same ESP partition
// (the bootdev tag is identical for both) and the image carries no
// per-build identity to compare with the slot files. So a boot without
// `slot=` (legacy entry, hand-edited entry) or with a slot the record does
// not expect is "unknown" and never charges, confirms or promotes anything;
// it used to be treated as the record's active slot.
// GAP: a `slot=` edited at the GRUB prompt to name the pending slot is still
// believed -- revisit with a per-image identity marker linked into the kernel
// and recorded per slot when the updater stages it.
boot_slot::Slot ResolveRunningSlot(const boot_slot::State& record, boot_slot::Slot cmdline_slot)
{
    if (cmdline_slot != boot_slot::Slot::kA && cmdline_slot != boot_slot::Slot::kB)
        return boot_slot::Slot::kInvalid;
    if (cmdline_slot != record.active && cmdline_slot != record.pending)
        return boot_slot::Slot::kInvalid;
    return cmdline_slot;
}

// Install `next` in RAM and, when `write` is set and the ESP is writable,
// persist it (slot record + regenerated grub.cfg).
UpdateStatus PublishBootSlotState(const fat32::Volume* esp_vol, const boot_slot::State& next, bool write,
                                  boot_slot::State* out_state)
{
    boot_slot::SetCurrentState(next);
    if (out_state != nullptr)
        *out_state = next;
    if (esp_vol == nullptr)
        return UpdateStatus::PersistStateFailed;
    if (fat32::Fat32VolumeIsReadOnly(esp_vol))
        return UpdateStatus::EspReadOnly;
    if (write && !installer::PersistSlotState(esp_vol, next))
        return UpdateStatus::PersistStateFailed;
    return UpdateStatus::Ok;
}

// GRUB's `duetos_tries` from /boot/grub/grubenv, or -1 when the ESP has no
// readable environment block (a pre-grubenv install, or no /boot/grub).
i32 LoadGrubEnvTries(const fat32::Volume* esp_vol)
{
    fat32::DirEntry entry{};
    if (esp_vol == nullptr || !fat32::Fat32LookupPath(esp_vol, boot_slot::kGrubEnvPath, &entry) ||
        (entry.attributes & 0x10u) != 0)
        return -1;
    u8 env[boot_slot::kGrubEnvBytes];
    const i64 n = fat32::Fat32ReadFile(esp_vol, &entry, env, sizeof(env));
    if (n <= 0)
        return -1;
    return boot_slot::GrubEnvLoaderTries(env, static_cast<u64>(n));
}

bool SameSlotRecord(const boot_slot::State& a, const boot_slot::State& b)
{
    return a.active == b.active && a.pending == b.pending && a.last_healthy == b.last_healthy &&
           a.tries_remaining == b.tries_remaining && a.installed_epoch == b.installed_epoch &&
           a.pending_epoch == b.pending_epoch;
}

} // namespace

// GAP: UpdaterBeginBootAttempt / UpdaterConfirmBootHealthy (heartbeat) and
// UpdaterConfirmHealthy / UpdaterApplyBundle* / UpdaterRollback and the shell
// `bootslot` commands each load the ESP record, compute and PersistSlotState
// with no mutual exclusion, so one can overwrite the other's record/grub.cfg
// (lost update) -- revisit with a sleeping record mutex shared with
// shell_bootslot.cpp around the load/persist pair.
UpdateStatus UpdaterConfirmHealthy(const fat32::Volume* esp_vol, boot_slot::Slot running_slot,
                                   boot_slot::State* out_state)
{
    if (esp_vol == nullptr)
        return UpdateStatus::InvalidArgs;
    if (fat32::Fat32VolumeIsReadOnly(esp_vol))
        return UpdateStatus::EspReadOnly;

    bool record_lost = false;
    const boot_slot::State cur = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (record_lost)
        return UpdateStatus::InvalidSlotState;
    if (cur.active != boot_slot::Slot::kA && cur.active != boot_slot::Slot::kB)
        return UpdateStatus::InvalidSlotState;
    // B41: the commit promotes only the slot this kernel actually booted.
    // Picking `cur.pending` unconditionally let `update commit` on the old
    // slot promote a never-booted image (and advance the anti-rollback
    // epoch to it), defeating the A/B fallback.
    const boot_slot::Slot running = ResolveRunningSlot(cur, running_slot);
    if (running == boot_slot::Slot::kInvalid)
        return UpdateStatus::RunningSlotUnknown;
    const bool has_pending = (cur.pending == boot_slot::Slot::kA || cur.pending == boot_slot::Slot::kB);
    if (has_pending && running != cur.pending)
        return UpdateStatus::PendingNotRunning;

    const boot_slot::State next = boot_slot::MarkHealthy(cur, running);
    if (!installer::PersistSlotState(esp_vol, next))
        return UpdateStatus::PersistStateFailed;

    boot_slot::SetCurrentState(next);
    if (out_state != nullptr)
        *out_state = next;
    return UpdateStatus::Ok;
}

UpdateStatus UpdaterBeginBootAttempt(const fat32::Volume* esp_vol, boot_slot::Slot cmdline_slot,
                                     boot_slot::State* out_state)
{
    // The persisted record is the source of truth (B13): the in-RAM state is
    // Default() plus the cmdline slot at this point, and saving that would
    // reset installed_epoch (the anti-rollback floor) and drop `pending`.
    bool record_lost = false;
    const boot_slot::State cur = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (record_lost)
    {
        // Never seed Default() (installed_epoch 0, pending dropped) over a
        // record that existed but no longer loads. Nothing is written and the
        // in-RAM state is left as the boot hand-off set it.
        if (out_state != nullptr)
            *out_state = cur;
        return UpdateStatus::InvalidSlotState;
    }
    const boot_slot::Slot running = ResolveRunningSlot(cur, cmdline_slot);
    // GRUB already spent a try from its grubenv mirror if it booted the
    // pending entry (and for every earlier attempt that died before storage
    // mounted); fold that in with min() instead of charging twice.
    const boot_slot::State next = boot_slot::BeginBootAttemptWithLoaderTries(cur, running, LoadGrubEnvTries(esp_vol));
    // Rewrite when the record changed, or when grub.cfg disagrees with it:
    // a crash between the state-file commit and the grub.cfg regenerate
    // leaves the old `set default`, and an unchanged record would otherwise
    // never move it.
    const bool write = !SameSlotRecord(cur, next) || !installer::BootSlotGrubCfgCurrent(esp_vol, next);
    const UpdateStatus rc = PublishBootSlotState(esp_vol, next, write, out_state);
    if (rc == UpdateStatus::Ok && running == boot_slot::Slot::kInvalid)
        return UpdateStatus::RunningSlotUnknown;
    return rc;
}

UpdateStatus UpdaterPersistBootSlotState(const fat32::Volume* esp_vol, const boot_slot::State& state)
{
    return PublishBootSlotState(esp_vol, state, true, nullptr);
}

UpdateStatus UpdaterConfirmBootHealthy(const fat32::Volume* esp_vol, boot_slot::Slot cmdline_slot,
                                       boot_slot::State* out_state)
{
    bool record_lost = false;
    const boot_slot::State cur = ResolveCurrentStateForEsp(esp_vol, &record_lost);
    if (record_lost)
    {
        if (out_state != nullptr)
            *out_state = cur;
        return UpdateStatus::InvalidSlotState;
    }
    const boot_slot::Slot running = ResolveRunningSlot(cur, cmdline_slot);
    if (running == boot_slot::Slot::kInvalid)
    {
        // Never confirm or promote a slot the kernel cannot identify; the
        // record (and any pending install's tries) stays as it is.
        (void)PublishBootSlotState(esp_vol, cur, false, out_state);
        return UpdateStatus::RunningSlotUnknown;
    }
    const boot_slot::State next = boot_slot::MarkHealthy(cur, running);
    // Always written: refreshes last_healthy / tries on disk and regenerates
    // grub.cfg from the record, matching the pre-existing heartbeat persist.
    return PublishBootSlotState(esp_vol, next, true, out_state);
}

void UpdaterSelfTest()
{
    // Deterministic RFC 8032 TEST 1 signing keypair (test-only; never used for
    // production release signing) signing a canonical DUPK v1 bundle:
    //   epoch = 2, flags = kHasKernel | kHasEfi, key_id = "DUETK001"
    //   kernel = "\x7fELFDUETOS-UPDATER-SELFTEST-KERNEL-V2" (37 B)
    //   efi    = "MZDUETOS-SELFTEST-BOOTX64-V2" (28 B)
    static constexpr u8 kSelfTestPubKey[crypto::kEd25519PublicKeyBytes] = {
        0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
        0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
    };
    static constexpr u8 kWrongPubKey[crypto::kEd25519PublicKeyBytes] = {
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc,
        0x9c, 0x98, 0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
    };
    static constexpr u8 kSelfTestBundle[225] = {
        0x44, 0x55, 0x50, 0x4b, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x25, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xc5, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x2e, 0xf6, 0xb8, 0x07, 0xf8, 0x50, 0x23, 0x92, 0xa8, 0x9b, 0x61, 0x12, 0xea, 0x03, 0x19, 0xa1,
        0x29, 0xe3, 0x8b, 0x4e, 0xc8, 0x91, 0x96, 0x0b, 0xea, 0x60, 0xc0, 0xac, 0x50, 0xea, 0xf0, 0x53, 0x44, 0x55,
        0x45, 0x54, 0x4b, 0x30, 0x30, 0x31, 0x2a, 0x2e, 0xd4, 0xb7, 0x90, 0x07, 0xfc, 0x04, 0xae, 0x15, 0x67, 0x33,
        0x67, 0xb1, 0x3c, 0x33, 0x2a, 0xca, 0x15, 0x0a, 0xee, 0xe0, 0xa7, 0x88, 0x0d, 0xea, 0x1c, 0x1b, 0xe1, 0xcf,
        0x79, 0x4c, 0xd5, 0x10, 0x96, 0x09, 0xd8, 0x7c, 0x96, 0x66, 0x4e, 0x7c, 0x51, 0x5e, 0x7f, 0xa6, 0x70, 0xb5,
        0x6b, 0x1e, 0x5c, 0x27, 0xa0, 0x07, 0xaf, 0xdd, 0x68, 0xc1, 0x87, 0x81, 0x5d, 0x99, 0xed, 0x0c, 0x7f, 0x45,
        0x4c, 0x46, 0x44, 0x55, 0x45, 0x54, 0x4f, 0x53, 0x2d, 0x55, 0x50, 0x44, 0x41, 0x54, 0x45, 0x52, 0x2d, 0x53,
        0x45, 0x4c, 0x46, 0x54, 0x45, 0x53, 0x54, 0x2d, 0x4b, 0x45, 0x52, 0x4e, 0x45, 0x4c, 0x2d, 0x56, 0x32, 0x4d,
        0x5a, 0x44, 0x55, 0x45, 0x54, 0x4f, 0x53, 0x2d, 0x53, 0x45, 0x4c, 0x46, 0x54, 0x45, 0x53, 0x54, 0x2d, 0x42,
        0x4f, 0x4f, 0x54, 0x58, 0x36, 0x34, 0x2d, 0x56, 0x32,
    };

    // 1. Valid signed Ed25519 bundle passes against direct key + key table.
    DuetUpdateBundle parsed{};
    KASSERT(VerifyBundle(kSelfTestBundle, sizeof(kSelfTestBundle), kSelfTestPubKey, 1, &parsed) == UpdateStatus::Ok,
            "fs/updater", "selftest: valid signed bundle rejected");
    KASSERT(parsed.header.target_epoch == 2 && parsed.kernel_size == 37 && parsed.efi_size == 28, "fs/updater",
            "selftest: parsed bundle metadata mismatch");

    TrustedKey key_table[1]{};
    const u8 kid[kSignerKeyIdBytes] = {'D', 'U', 'E', 'T', 'K', '0', '0', '1'};
    for (u32 i = 0; i < kSignerKeyIdBytes; ++i)
        key_table[0].key_id[i] = kid[i];
    for (u32 i = 0; i < crypto::kEd25519PublicKeyBytes; ++i)
        key_table[0].pubkey[i] = kSelfTestPubKey[i];
    key_table[0].active = true;
    KASSERT(VerifyBundleWithKeyTable(kSelfTestBundle, sizeof(kSelfTestBundle), key_table, 1, 1, &parsed) ==
                UpdateStatus::Ok,
            "fs/updater", "selftest: valid key-table verification failed");

    // 2. Payload tamper rejected (SHA-256 mismatch).
    u8 tampered[sizeof(kSelfTestBundle)];
    for (u64 i = 0; i < sizeof(kSelfTestBundle); ++i)
        tampered[i] = kSelfTestBundle[i];
    tampered[kBundleHeaderSize + 4] ^= 0x01u;
    KASSERT(VerifyBundle(tampered, sizeof(tampered), kSelfTestPubKey, 1, nullptr) == UpdateStatus::BadPayloadHash,
            "fs/updater", "selftest: tampered payload accepted");

    // 3. Signature tamper rejected.
    tampered[kBundleHeaderSize + 4] ^= 0x01u;
    tampered[96] ^= 0x80u;
    KASSERT(VerifyBundle(tampered, sizeof(tampered), kSelfTestPubKey, 1, nullptr) == UpdateStatus::BadSignature,
            "fs/updater", "selftest: tampered signature accepted");

    // 4. Wrong public key rejected.
    KASSERT(VerifyBundle(kSelfTestBundle, sizeof(kSelfTestBundle), kWrongPubKey, 1, nullptr) ==
                UpdateStatus::BadSignature,
            "fs/updater", "selftest: wrong public key accepted");

    // 5. Inactive / revoked key in trusted key table rejected.
    key_table[0].active = false;
    KASSERT(VerifyBundleWithKeyTable(kSelfTestBundle, sizeof(kSelfTestBundle), key_table, 1, 1, nullptr) ==
                UpdateStatus::UntrustedKey,
            "fs/updater", "selftest: inactive key accepted");

    // 6. Anti-rollback downgrade & replay rejected (epoch 2 vs current 2 or 5).
    KASSERT(VerifyBundle(kSelfTestBundle, sizeof(kSelfTestBundle), kSelfTestPubKey, 2, nullptr) ==
                UpdateStatus::RollbackRejected,
            "fs/updater", "selftest: replay epoch accepted");
    KASSERT(VerifyBundle(kSelfTestBundle, sizeof(kSelfTestBundle), kSelfTestPubKey, 5, nullptr) ==
                UpdateStatus::RollbackRejected,
            "fs/updater", "selftest: downgrade epoch accepted");

    // 7. Overlapping sections rejected before signature check.
    for (u64 i = 0; i < sizeof(kSelfTestBundle); ++i)
        tampered[i] = kSelfTestBundle[i];
    StoreLe64(tampered + 40, kBundleHeaderSize + 8); // efi_offset inside kernel
    KASSERT(VerifyBundle(tampered, sizeof(tampered), kSelfTestPubKey, 1, nullptr) == UpdateStatus::OverlappingSections,
            "fs/updater", "selftest: overlapping sections accepted");

    arch::SerialWrite("[updater-selftest] PASS\n");
}

} // namespace duetos::fs::updater

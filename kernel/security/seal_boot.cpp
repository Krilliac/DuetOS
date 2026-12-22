#include "security/seal_boot.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "core/boot_cmdline.h"
#include "core/boot_safety_policy.h"
#include "crypto/hmac.h"
#include "crypto/wipe.h"
#include "drivers/tpm/tpm.h"
#include "fs/fat32.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "log/klog.h"
#if !defined(DUETOS_HOST_TEST)
#include "mm/frame_allocator.h"
#endif
#include "mm/kheap.h"
#include "security/auth.h"
#include "security/persistence.h"
#include "security/rbac.h"
#include "security/seal_console.h"
#include "security/seal_key.h"
#include "security/seal_update_floor.h"
#include "util/build_config.h"
#include "util/random.h"

/*
 * Kernel binding of security/seal_key.h (see seal_boot.h).
 *
 * State: g_volume / g_binding / g_unlocked / g_scratch are written once by
 * SealBootAttach (boot task) before AuthAttachSealedStore publishes the
 * store; afterwards they are touched only by the AUTH.DUE callbacks, which
 * auth runs under its persist mutex (one at a time). g_unlocked holds
 * K_auth for the life of the boot (it is what every save seals with).
 * g_warned_no_barrier latches the once-per-boot NoBarrier WARN (Synced).
 * SealBootBoundVolume / SealBootDeriveSubkey (below) are the only other
 * readers: security/seal_update_floor.cpp copies the derived 32-byte subkey
 * per use and does its own file I/O with private buffers, so it never touches
 * g_scratch or the AUTH.DUE callback state.
 * The console prompts live in seal_console.cpp.
 */

namespace duetos::security
{

namespace
{

using namespace seal;
namespace tpm = drivers::tpm;
using core::AuthAttachSealedStore;
using core::AuthSealedAttach;
using core::AuthSealedLoad;
using core::AuthSealedStore;
using core::AuthSealedStoreUnavailable;

const fs::fat32::Volume* g_volume = nullptr;
SealBinding g_binding{};
SealUnlocked g_unlocked{};
SealScratch g_scratch{};
SealRbacStoreState g_rbac_state{};
SealScratch g_rbac_scratch{};
bool g_warned_no_barrier = false;

// The system volume the key is bound to, if it is still the selected one
// with the same identity; nullptr makes every file op fail closed (a
// revoked or replaced selection never receives a write).
const fs::fat32::Volume* BoundVolume()
{
    const fs::fat32::Volume* v = fs::fat32::Fat32SystemVolume();
    if (v == nullptr || v != g_volume)
        return nullptr;
    const fs::SystemVolumeIdentity id = fs::SystemVolumeIdentityOf(v);
    if (static_cast<u32>(id.kind) != g_binding.volume_kind)
        return nullptr;
    for (u32 i = 0; i < kVolumeIdBytes; ++i)
    {
        if (id.id[i] != g_binding.volume_id[i])
            return nullptr;
    }
    return v;
}

// Absent only when the root directory was read in full and has no such
// name: a failed directory read is Error, never "no key file" (which would
// provision over SEALKEY.DAT, or migrate over an unbound AUTH.DUE).
SealFileRead ReadFile(void*, const char* path, u8* out, u32 cap, u32* out_len)
{
    const fs::fat32::Volume* v = BoundVolume();
    if (v == nullptr)
        return SealFileRead::Error;
    fs::fat32::DirEntry e{};
    const fs::SystemFileLookup found = fs::SystemVolumeLookupRootFile(v, path, &e);
    if (found == fs::SystemFileLookup::Absent)
        return SealFileRead::Absent;
    if (found != fs::SystemFileLookup::Found || e.size_bytes > cap)
        return SealFileRead::Error;
    if (fs::fat32::Fat32ReadAt(v, &e, 0, out, e.size_bytes) != static_cast<i64>(e.size_bytes))
        return SealFileRead::Error;
    *out_len = e.size_bytes;
    return SealFileRead::Ok;
}

// Read `path` back and compare with `data` (no plaintext is ever written).
bool VerifyWritten(const fs::fat32::Volume* v, const char* path, const u8* data, u32 len)
{
    fs::fat32::DirEntry e{};
    if (fs::SystemVolumeLookupRootFile(v, path, &e) != fs::SystemFileLookup::Found || e.size_bytes != len)
        return false;
    u8* back = static_cast<u8*>(mm::KMalloc(len));
    if (back == nullptr)
        return false;
    const bool same =
        fs::fat32::Fat32ReadAt(v, &e, 0, back, len) == static_cast<i64>(len) && crypto::ConstTimeEqual(back, data, len);
    crypto::VolatileZero(back, len);
    mm::KFree(back);
    return same;
}

// "No barrier": a device with no flush command reports NoBarrier, and the
// seal paths accept it as flushed (owner decision 2026-12-12,
// wiki/security/Sealing.md "Known limits"): the alternative - refusing -
// would leave such a machine with no durable accounts at all. The cost lands only on counter-bound stores: a power cut
// after NV_Increment that loses the unflushed AUTH.DUE.tmp leaves the next
// boot RolledBack (fail closed, RAM-only until an admin replace), never a
// silently older store. Warned once per boot.
// GAP: no durability on flush-less devices - revisit if the block layer
// grows a write-through / FUA mode for them.
bool Synced(const fs::fat32::Volume* v)
{
    const fs::fat32::Fat32SyncResult r = fs::fat32::Fat32SyncStatus(v);
    if (r == fs::fat32::Fat32SyncResult::NoBarrier && !g_warned_no_barrier)
    {
        g_warned_no_barrier = true;
        KLOG_WARN("seal", "system volume has no flush barrier: a power cut right after an auth save can lock the "
                          "store (RAM-only until an admin replace)");
    }
    return r != fs::fat32::Fat32SyncResult::Failed;
}

bool WriteFile(void*, const char* path, const u8* data, u32 len)
{
    const fs::fat32::Volume* v = BoundVolume();
    if (v == nullptr)
        return false;
    fs::SystemFileWriteScope scope(v); // reserved names: this TU is a kernel writer
    fs::fat32::DirEntry e{};
    const fs::SystemFileLookup found = fs::SystemVolumeLookupRootFile(v, path, &e);
    if (found == fs::SystemFileLookup::Error)
        return false;
    if (found == fs::SystemFileLookup::Found && !fs::fat32::Fat32DeleteAtPath(v, path))
        return false;
    if (fs::fat32::Fat32CreateAtPath(v, path, data, len) != static_cast<i64>(len))
        return false;
    return VerifyWritten(v, path, data, len) && Synced(v);
}

bool RenameOver(void*, const char* from, const char* to)
{
    const fs::fat32::Volume* v = BoundVolume();
    if (v == nullptr)
        return false;
    fs::SystemFileWriteScope scope(v);
    return fs::fat32::Fat32RenameAtPathOverwrite(v, from, to) && Synced(v);
}

bool RemoveFile(void*, const char* path)
{
    const fs::fat32::Volume* v = BoundVolume();
    if (v == nullptr)
        return false;
    fs::SystemFileWriteScope scope(v);
    return fs::fat32::Fat32DeleteAtPath(v, path) && Synced(v);
}

bool TpmIsPresent(void*)
{
    return tpm::TpmPresent();
}

bool TpmSealIrk(void*, u32 pcr_mask, const u8* secret, u16 len, tpm::SealedBlob* out)
{
    return tpm::TpmSeal(pcr_mask, secret, len, out).has_value();
}

SealTpmUnseal TpmUnsealIrk(void*, const tpm::SealedBlob& blob, u8* out, u32 cap, u16* out_len)
{
    const auto r = tpm::TpmUnseal(blob, out, cap, out_len);
    if (r.has_value())
        return SealTpmUnseal::Ok;
    crypto::VolatileZero(out, cap);
    return (r.error() == core::ErrorCode::PermissionDenied) ? SealTpmUnseal::PolicyMismatch : SealTpmUnseal::Error;
}

tpm::TpmNvError CounterResult(const core::Result<u64, tpm::TpmNvError>& r, u64* out)
{
    if (!r.has_value())
        return r.error();
    *out = r.value();
    return tpm::TpmNvError::None;
}

tpm::TpmNvError CounterEnsure(void*, u64* out)
{
    return CounterResult(tpm::TpmNvCounterEnsure(tpm::nv::kNvIndexRollbackCounter), out);
}

tpm::TpmNvError CounterRead(void*, u64* out)
{
    return CounterResult(tpm::TpmNvCounterRead(tpm::nv::kNvIndexRollbackCounter), out);
}

tpm::TpmNvError CounterIncrement(void*, u64* out)
{
    return CounterResult(tpm::TpmNvCounterIncrement(tpm::nv::kNvIndexRollbackCounter), out);
}

tpm::TpmNvError RbacCounterEnsure(void*, u64* out)
{
    return CounterResult(tpm::TpmNvCounterEnsure(tpm::nv::kNvIndexRbacRollbackCounter), out);
}

tpm::TpmNvError RbacCounterRead(void*, u64* out)
{
    return CounterResult(tpm::TpmNvCounterRead(tpm::nv::kNvIndexRbacRollbackCounter), out);
}

tpm::TpmNvError RbacCounterIncrement(void*, u64* out)
{
    return CounterResult(tpm::TpmNvCounterIncrement(tpm::nv::kNvIndexRbacRollbackCounter), out);
}

// The seal core's root key, passphrase salt and every AUTH.DUE nonce. An
// unseeded pool (no RDSEED/RDRAND, TPM or virtio-rng credit yet) is only the
// TSC-seeded DRBG, so the draw fails and the core refuses (NoEntropy): the
// accounts stay RAM-only, the same fail-closed rule as PersistenceEncode.
// Arm the deferred-seal marker BEFORE the deciding seeded check (matching
// PersistenceEncode) so a concurrent PersistenceFlushDeferredSeals() that
// sees the pool seeded never misses a dropped sealed save.
bool Random(void*, u8* out, u32 len)
{
    if (!core::RandomIsSeeded())
    {
        security::PersistenceArmDeferredSeal();
        if (!core::RandomIsSeeded())
            return false;
    }
    core::RandomFillBytes(out, len);
    return true;
}

u32 PassKdfTargetMemoryKib(void*)
{
#if !defined(DUETOS_HOST_TEST)
    constexpr u64 kLowRamFrames = (128ULL * 1024ULL * 1024ULL) / 4096ULL;
    if ((core::kBootSelfTests && arch::IsEmulator()) || mm::FreeFramesCount() < kLowRamFrames)
        return seal::kPassKdfFloorMemoryKib;
#endif
    return seal::kPassKdfMemoryKib;
}

SealPlatform MakePlatform()
{
    SealPlatform p{};
    p.ctx = nullptr;
    p.read_file = ReadFile;
    p.write_file = WriteFile;
    p.rename_over = RenameOver;
    p.remove_file = RemoveFile;
    p.tpm_present = TpmIsPresent;
    p.tpm_seal = TpmSealIrk;
    p.tpm_unseal = TpmUnsealIrk;
    p.counter_ensure = CounterEnsure;
    p.counter_read = CounterRead;
    p.counter_increment = CounterIncrement;
    p.random = Random;
    p.rbac_counter_ensure = RbacCounterEnsure;
    p.rbac_counter_read = RbacCounterRead;
    p.pass_kdf_target_memory_kib = PassKdfTargetMemoryKib;
    return p;
}

SealPlatform MakeRbacPlatform()
{
    SealPlatform p = MakePlatform();
    p.counter_ensure = RbacCounterEnsure;
    p.counter_read = RbacCounterRead;
    p.counter_increment = RbacCounterIncrement;
    return p;
}

// --- RBAC.DUE as rbac sees it ------------------------------------------------

RbacSealedLoad RbacStoreLoad(void*, u8* plain, u32 cap, u32* out_len)
{
    switch (SealRbacStoreLoad(MakeRbacPlatform(), g_unlocked, &g_rbac_state, &g_rbac_scratch, plain, cap, out_len))
    {
    case SealStoreLoadResult::Ok:
        return RbacSealedLoad::Ok;
    case SealStoreLoadResult::NoStore:
        return RbacSealedLoad::NoStore;
    case SealStoreLoadResult::Unreadable:
        KLOG_WARN("seal", "RBAC.DUE does not authenticate (tampered or corrupt): kept, RBAC RAM-only");
        return RbacSealedLoad::Unreadable;
    case SealStoreLoadResult::RolledBack:
        KLOG_WARN("seal", "RBAC.DUE epoch does not match the TPM counter (rollback or deletion): kept, RBAC RAM-only");
        return RbacSealedLoad::RolledBack;
    case SealStoreLoadResult::CounterError:
        KLOG_WARN("seal", "TPM rollback counter unavailable for counter-bound RBAC store: RAM-only");
        return RbacSealedLoad::CounterError;
    case SealStoreLoadResult::IoError:
        break;
    }
    KLOG_WARN("seal", "RBAC.DUE could not be read or committed: RAM-only");
    return RbacSealedLoad::IoError;
}

bool RbacStoreSave(void*, const u8* plain, u32 len)
{
    switch (SealRbacStoreSave(MakeRbacPlatform(), g_unlocked, &g_rbac_state, &g_rbac_scratch, plain, len))
    {
    case SealStoreSaveResult::Saved:
        return true;
    case SealStoreSaveResult::CounterError:
        KLOG_WARN("seal", "TPM RBAC rollback counter failed or moved during a save: no further RBAC saves this boot");
        return false;
    case SealStoreSaveResult::EpochUnknown:
        KLOG_WARN("seal", "RBAC store save refused: store epoch unknown this boot");
        return false;
    case SealStoreSaveResult::NoEntropy:
        security::PersistenceArmDeferredSeal();
        KLOG_WARN("seal", "RBAC store save refused: kernel entropy pool not seeded from a hardware RNG (no nonce)");
        return false;
    case SealStoreSaveResult::WriteFailed:
        break;
    }
    KLOG_WARN("seal", "RBAC store save failed (system volume write)");
    return false;
}

// --- AUTH.DUE as auth sees it ------------------------------------------------

AuthSealedLoad StoreLoad(void*, u8* plain, u32 cap, u32* out_len)
{
    switch (SealStoreLoad(MakePlatform(), &g_unlocked, &g_scratch, plain, cap, out_len))
    {
    case SealStoreLoadResult::Ok:
        return AuthSealedLoad::Ok;
    case SealStoreLoadResult::NoStore:
        return AuthSealedLoad::NoStore;
    case SealStoreLoadResult::Unreadable:
        KLOG_WARN("seal", "AUTH.DUE does not authenticate (tampered or corrupt): kept, accounts RAM-only");
        return AuthSealedLoad::Unreadable;
    case SealStoreLoadResult::RolledBack:
        KLOG_WARN("seal", "AUTH.DUE epoch does not match the TPM counter (rollback or deletion): kept, RAM-only");
        return AuthSealedLoad::RolledBack;
    case SealStoreLoadResult::CounterError:
        KLOG_WARN("seal", "TPM rollback counter unavailable for a counter-bound store: RAM-only");
        return AuthSealedLoad::CounterError;
    case SealStoreLoadResult::IoError:
        break;
    }
    KLOG_WARN("seal", "AUTH.DUE could not be read or committed: RAM-only");
    return AuthSealedLoad::IoError;
}

bool StoreSave(void*, const u8* plain, u32 len)
{
    switch (SealStoreSave(MakePlatform(), &g_unlocked, &g_scratch, plain, len))
    {
    case SealStoreSaveResult::Saved:
        return true;
    case SealStoreSaveResult::CounterError:
        KLOG_WARN("seal", "TPM rollback counter failed or moved during a save: no further saves this boot");
        return false;
    case SealStoreSaveResult::EpochUnknown:
        KLOG_WARN("seal", "auth store save refused: store epoch unknown this boot");
        return false;
    case SealStoreSaveResult::NoEntropy:
        security::PersistenceArmDeferredSeal();
        KLOG_WARN("seal", "auth store save refused: kernel entropy pool not seeded from a hardware RNG (no nonce)");
        return false;
    case SealStoreSaveResult::WriteFailed:
        break;
    }
    KLOG_WARN("seal", "auth store save failed (system volume write)");
    return false;
}

const char* UnlockResultName(SealUnlockResult r)
{
    switch (r)
    {
    case SealUnlockResult::Unlocked:
        return "unlocked";
    case SealUnlockResult::NoKeyFile:
        return "no key file";
    case SealUnlockResult::ReadError:
        return "key file unreadable";
    case SealUnlockResult::Malformed:
        return "key file malformed";
    case SealUnlockResult::NoTpm:
        return "key file sealed to a TPM, none present";
    case SealUnlockResult::PolicyMismatch:
        return "TPM refused to unseal (PCRs changed: firmware, Secure Boot or kernel update)";
    case SealUnlockResult::TpmError:
        return "TPM error during unseal";
    case SealUnlockResult::WrongPassphrase:
        return "boot passphrase not accepted";
    case SealUnlockResult::NeedPassphrase:
        return "no boot passphrase entered";
    case SealUnlockResult::Tampered:
        return "key file metadata fails authentication (tampered)";
    case SealUnlockResult::WrongVolume:
        return "key file belongs to another volume or install (copied)";
    case SealUnlockResult::Downgraded:
    {
        // Tie the operator message directly to tpm_nv.h constants so the hex
        // indices can never drift again.
        static_assert(tpm::nv::kNvIndexRollbackCounter == 0x018D0E00u,
                      "Update Downgraded operator message if kNvIndexRollbackCounter changes");
        static_assert(tpm::nv::kNvIndexRbacRollbackCounter == 0x018D0E03u,
                      "Update Downgraded operator message if kNvIndexRbacRollbackCounter changes");
        return "key file lacks the auth (0x018D0E00) or RBAC (0x018D0E03) rollback-counter flag while this TPM holds "
               "that counter (substituted or pre-upgrade key file; boot with sealkey=reprovision and type "
               "REPROVISION on the local keyboard to recover)";
    }
    case SealUnlockResult::AnchorUnknown:
        return "key file has no rollback protection and the TPM rollback counter could not be checked";
    }
    return "unknown";
}

const char* ProvisionResultName(SealProvisionResult r)
{
    switch (r)
    {
    case SealProvisionResult::Provisioned:
        return "provisioned";
    case SealProvisionResult::AlreadyProvisioned:
        return "a key file is present or could not be ruled out";
    case SealProvisionResult::CounterExists:
        return "SEALKEY.DAT is missing but this TPM already holds the rollback counter (key file deleted?)";
    case SealProvisionResult::NoTpmNoPassphrase:
        return "no passphrase";
    case SealProvisionResult::TpmUnavailable:
        return "no TPM";
    case SealProvisionResult::CounterUnavailable:
        return "TPM rollback counter unavailable (busy, lockout or a foreign NV index)";
    case SealProvisionResult::SealFailed:
        return "sealing the key failed";
    case SealProvisionResult::WriteFailed:
        return "SEALKEY.DAT could not be written";
    case SealProvisionResult::NoEntropy:
        return "kernel entropy pool not seeded from a hardware RNG (no RDRAND/RDSEED, TPM or virtio-rng)";
    }
    return "unknown";
}

void AnnounceProtection(const SealKeyMeta& meta)
{
    if (meta.mode == SealMode::Tpm)
        KLOG_INFO("seal", "auth/RBAC store key sealed to the TPM (PCR 0,2,4,7,10)");
    else
        KLOG_INFO("seal", "auth/RBAC store key wrapped under the boot passphrase (Argon2id)");
    if (meta.counter_bound)
    {
        KLOG_INFO("seal", "rollback protection: TPM NV counter");
        if (!meta.rbac_counter_bound)
        {
            KLOG_WARN("seal", "RBAC.DUE has no TPM NV rollback counter bound in SEALKEY.DAT; "
                              "sealkey=reprovision does not run while this key file unlocks: to enable RBAC rollback "
                              "protection, remove SEALKEY.DAT from outside first, then boot with sealkey=reprovision "
                              "and type REPROVISION on the local keyboard");
            arch::SerialWrite(
                "[seal] WARNING: RBAC store has NO rollback protection (SEALKEY.DAT lacks RBAC counter; "
                "remove SEALKEY.DAT from outside then boot sealkey=reprovision + REPROVISION to upgrade)\n");
        }
        return;
    }
    // Owner decision: visible on every boot, never silent.
    const char* why = "no TPM on this machine";
    if (meta.mode == SealMode::Tpm)
        why = "the TPM refused to define the rollback counter (owner password set by another OS?)";
    else if (tpm::TpmPresent())
        why = "the key is protected by a boot passphrase, not by this TPM";
    KLOG_WARN_S("seal", "rollback protection: NONE - older AUTH.DUE / RBAC.DUE copied back will be accepted", "reason",
                why);
    arch::SerialWrite("[seal] WARNING: auth/RBAC stores have NO rollback protection (");
    arch::SerialWrite(why);
    arch::SerialWrite(")\n");
}

// The operator asks for a re-provision on the command line and confirms it
// by typing REPROVISION on the machine's own keyboard, so neither a disk edit
// nor a boot-menu edit alone discards the store. Local means every byte of
// the line came from the i8042 (PS/2) scancode ring, the only Local source;
// a COM1 byte (a BMC / IPMI serial-over-LAN console) or the network cannot
// confirm. A BMC or KVM that emulates an i8042 keyboard is indistinguishable
// from a physical one. USB HID is not up at this stage, so a USB-only TPM
// machine that lost SEALKEY.DAT cannot confirm here (see seal_console.cpp). Owner
// decision (2026-12-12, wiki/security/Sealing.md "Known limits"): this gate
// is the accepted recovery path for a lost SEALKEY.DAT and the discard path
// for a Downgraded one; the Local channel is the physical-presence factor.
// GAP: neither factor is authenticated (the command line is not in the seal
// PCR set; the keyboard needs only physical presence), so disk write plus
// physical keyboard access can start a store of one's own - accepted by the
// owner; revisit if the command line joins the measured PCR set.
bool OperatorReprovision()
{
    if (!core::CmdlineMatches(core::FindBootCmdline(0), "sealkey", "reprovision"))
        return false;
    core::AuthChannel channel = core::AuthChannel::Remote;
    if (!SealConfirmReprovision(&channel))
    {
        KLOG_WARN("seal", "sealkey=reprovision not confirmed at the console: nothing discarded");
        return false;
    }
    if (channel != core::AuthChannel::Local)
    {
        KLOG_WARN("seal", "sealkey=reprovision refused: REPROVISION must be typed on the machine's own keyboard, "
                          "not over COM1 or a remote console; nothing discarded");
        arch::SerialWrite("[seal] re-provision refused: confirm on the local keyboard\n");
        return false;
    }
    return true;
}

// Remove root file `path` when present. False on a lookup or delete error.
bool RemoveIfPresent(const char* path)
{
    const fs::fat32::Volume* v = BoundVolume();
    if (v == nullptr)
        return false;
    fs::fat32::DirEntry e{};
    const fs::SystemFileLookup found = fs::SystemVolumeLookupRootFile(v, path, &e);
    if (found == fs::SystemFileLookup::Absent)
        return true;
    return found == fs::SystemFileLookup::Found && RemoveFile(nullptr, path);
}

// Confirmed re-provision. Order: probe -> delete -> provision.
// 1. Refuse before deleting anything if the entropy pool is unseeded or if the
//    TPM refuses/fails to ensure either the auth or RBAC NV rollback counter
//    (so a TPM failure cannot discard existing stores and strand the machine).
// 2. Remove RBAC.DUE.tmp, RBAC.DUE, AUTH.DUE.tmp, AUTH.DUE, and SEALKEY.DAT:
//    the old stores cannot be opened without the old key, and deleting first
//    means a crash midway leaves CounterExists (re-provision again), never a
//    new key next to an old store (which would end Blocked).
// 3. Provision a fresh key bound to both live counters; this boot starts new
//    stores (NoStore -> migrate).
SealProvisionResult Reprovision(const SealPlatform& p)
{
    if (!core::RandomIsSeeded())
        return SealProvisionResult::NoEntropy;
    // Probe/ensure both the auth and RBAC NV counters BEFORE deleting any
    // existing store file so a TPM error never strands the machine RAM-only.
    if (p.counter_ensure != nullptr)
    {
        u64 auth_probe = 0;
        if (p.counter_ensure(p.ctx, &auth_probe) != tpm::TpmNvError::None)
        {
            KLOG_WARN("seal", "re-provision aborted: TPM refused or failed the auth rollback counter; "
                              "existing SEALKEY.DAT / AUTH.DUE / RBAC.DUE kept");
            return SealProvisionResult::CounterUnavailable;
        }
    }
    if (p.rbac_counter_ensure != nullptr)
    {
        u64 rbac_probe = 0;
        if (p.rbac_counter_ensure(p.ctx, &rbac_probe) != tpm::TpmNvError::None)
        {
            KLOG_WARN("seal", "re-provision aborted: TPM refused or failed the RBAC rollback counter; "
                              "existing SEALKEY.DAT / AUTH.DUE / RBAC.DUE kept");
            return SealProvisionResult::CounterUnavailable;
        }
    }
    if (!RemoveIfPresent(kRbacStoreStaging) || !RemoveIfPresent(kRbacStorePath) || !RemoveIfPresent(kStoreStaging) ||
        !RemoveIfPresent(kStorePath) || !RemoveIfPresent(kSealKeyPath))
    {
        KLOG_WARN("seal", "re-provision: the old SEALKEY.DAT / AUTH.DUE / RBAC.DUE could not be removed");
        return SealProvisionResult::WriteFailed;
    }
    const SealProvisionResult r = SealKeyProvision(p, SealMode::Tpm, nullptr, 0, g_binding, &g_unlocked, true);
    if (r == SealProvisionResult::Provisioned)
    {
        g_rbac_state = SealRbacStoreState{};
        KLOG_WARN("seal", "operator re-provisioned the install root key: previous accounts and RBAC discarded");
    }
    return r;
}

// Provision a key file. True when g_unlocked holds a fresh key.
// `reprovision_confirmed`: the operator already confirmed discarding an
// unusable (Downgraded) key file.
bool Provision(bool reprovision_confirmed)
{
    const SealPlatform p = MakePlatform();
    SealProvisionResult r = SealProvisionResult::TpmUnavailable;
    // The TPM says a store existed: any failure from here is RAM-only.
    bool anchored = reprovision_confirmed;
    if (reprovision_confirmed)
    {
        r = Reprovision(p);
    }
    else if (tpm::TpmPresent())
    {
        r = SealKeyProvision(p, SealMode::Tpm, nullptr, 0, g_binding, &g_unlocked, false);
        if (r == SealProvisionResult::CounterExists && OperatorReprovision())
        {
            anchored = true;
            r = Reprovision(p);
        }
    }
    else if (core::CmdlineMatches(core::FindBootCmdline(0), "sealpass", "set"))
    {
        char pass[kPassphraseMaxChars + 1];
        u32 len = 0;
        r = SealPromptNewPassphrase(pass, sizeof(pass), &len)
                ? SealKeyProvision(p, SealMode::Passphrase, pass, len, g_binding, &g_unlocked)
                : SealProvisionResult::NoTpmNoPassphrase;
        crypto::VolatileZero(pass, sizeof(pass));
    }
    else
    {
        KLOG_WARN("seal", "no TPM and no boot passphrase: accounts are NOT saved to disk (RAM-only). "
                          "Boot once with sealpass=set on the kernel command line to choose a passphrase.");
        arch::SerialWrite("[seal] auth store not sealed: no TPM, no boot passphrase (sealpass=set); RAM-only\n");
        return false;
    }
    if (r != SealProvisionResult::Provisioned)
    {
        KLOG_WARN_S("seal", "auth store key not provisioned: accounts RAM-only", "reason", ProvisionResultName(r));
        if (r == SealProvisionResult::CounterExists)
        {
            KLOG_WARN("seal", "to start a new auth store deliberately, boot once with sealkey=reprovision and "
                              "type REPROVISION on the local keyboard");
            arch::SerialWrite("[seal] auth store locked: SEALKEY.DAT missing but the TPM holds the rollback "
                              "counter; accounts RAM-only (sealkey=reprovision to start over)\n");
        }
        if (r == SealProvisionResult::NoEntropy)
            arch::SerialWrite("[seal] auth store not sealed: no hardware RNG seeded the entropy pool; RAM-only\n");
        // A key file that may exist, or a TPM anchor that says one did:
        // never fall back to another store.
        if (anchored || r == SealProvisionResult::AlreadyProvisioned || r == SealProvisionResult::CounterExists ||
            r == SealProvisionResult::CounterUnavailable)
        {
            AuthSealedStoreUnavailable();
            RbacSealedStoreUnavailable();
        }
        return false;
    }
    KLOG_INFO("seal", "provisioned a new install root key (SEALKEY.DAT)");
    return true;
}

} // namespace

const fs::fat32::Volume* SealBootBoundVolume()
{
    return BoundVolume();
}

bool SealBootDeriveSubkey(const char* label, u8 out[32])
{
    if (label == nullptr || out == nullptr || g_volume == nullptr)
        return false;
    // g_unlocked is zeroed (Wipe) unless unlocked; a zero K_auth is never a key.
    u8 acc = 0;
    for (u32 i = 0; i < kKeyBytes; ++i)
        acc = static_cast<u8>(acc | g_unlocked.k_auth[i]);
    if (acc == 0)
        return false;
    u32 n = 0;
    while (label[n] != '\0' && n < 64)
        ++n;
    crypto::HmacSha256(g_unlocked.k_auth, kKeyBytes, reinterpret_cast<const u8*>(label), n, out);
    return true;
}

void SealBootAttach()
{
    // Every return below, including the early ones (no-disk-write, locked or downgraded store, no
    // install record, no volume), runs this destructor: the update anti-rollback floor is registered
    // on every path and fails closed when the seal key is unavailable (security/seal_update_floor.h).
    // Registering only on the unlocked path left no store, so `update apply` trusted the ESP record.
    struct FloorRegistrar
    {
        ~FloorRegistrar() { SealUpdateFloorRegister(); }
    } const floor_registrar;

    if (core::BootNoDiskWrite())
    {
        KLOG_INFO("seal", "no-disk-write: durable auth/RBAC stores not attached (RAM-only)");
        return;
    }
    const fs::fat32::Volume* v = fs::fat32::Fat32SystemVolume();
    if (v == nullptr)
    {
        if (fs::SystemVolumeUnavailable())
        {
            KLOG_WARN("seal",
                      "system volume unavailable (possible tampering): auth/RBAC stores not attached, RAM-only");
            AuthSealedStoreUnavailable();
            RbacSealedStoreUnavailable();
        }
        else
        {
            KLOG_INFO("seal", "no installed system volume: accounts and RBAC RAM-only");
        }
        return;
    }
    fs::SystemVolumeRecord rec{};
    if (!fs::SystemVolumeReadOwnRecord(v, &rec))
    {
        KLOG_WARN("seal", "system volume has no valid install record: auth/RBAC stores not attached, RAM-only");
        AuthSealedStoreUnavailable();
        RbacSealedStoreUnavailable();
        return;
    }
    g_rbac_state = SealRbacStoreState{};
    g_volume = v;
    g_binding.volume_kind = static_cast<u32>(rec.identity.kind);
    for (u32 i = 0; i < kVolumeIdBytes; ++i)
        g_binding.volume_id[i] = rec.identity.id[i];
    for (u32 i = 0; i < kInstallIdBytes; ++i)
        g_binding.install_id[i] = rec.install_id[i];

    u32 attempts = 0;
    const SealUnlockResult ur =
        SealKeyUnlock(MakePlatform(), g_binding, SealPromptUnlock, nullptr, &g_unlocked, &attempts);
    // An unbound key file while this TPM holds a rollback counter never unlocks
    // here; the operator may discard it like a lost one (no wider than
    // deleting it from disk first, which needs the same two factors).
    const bool discard_downgraded = (ur == SealUnlockResult::Downgraded) && OperatorReprovision();
    if (ur == SealUnlockResult::NoKeyFile || discard_downgraded)
    {
        SealUnlockedWipe(&g_unlocked);
        if (!Provision(discard_downgraded))
            return;
    }
    else if (ur != SealUnlockResult::Unlocked)
    {
        SealUnlockedWipe(&g_unlocked);
        if (ur == SealUnlockResult::Downgraded)
            KLOG_WARN("seal", "to discard this key file and start new auth/RBAC stores, boot once with "
                              "sealkey=reprovision and type REPROVISION on the local keyboard");
        KLOG_WARN_S("seal", "auth/RBAC stores locked this boot: RAM-only, SEALKEY.DAT / AUTH.DUE / RBAC.DUE kept",
                    "reason", UnlockResultName(ur));
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[seal] auth/RBAC stores locked: ");
            arch::SerialWrite(UnlockResultName(ur));
            arch::SerialWrite("; accounts and RBAC RAM-only this boot\n");
        }
        AuthSealedStoreUnavailable();
        RbacSealedStoreUnavailable();
        return;
    }
    AnnounceProtection(g_unlocked.meta);

    AuthSealedStore store{};
    store.load = StoreLoad;
    store.save = StoreSave;
    store.ctx = nullptr;
    // Orphan RBAC rows are pruned only against an account table that came from
    // the durable auth store; seeded defaults would make real rows look orphaned.
    bool auth_table_durable = false;
    switch (AuthAttachSealedStore(store))
    {
    case AuthSealedAttach::Restored:
        arch::SerialWrite("[seal] auth store unlocked and restored\n");
        auth_table_durable = true;
        break;
    case AuthSealedAttach::Migrated:
        arch::SerialWrite("[seal] auth store created from the current accounts\n");
        auth_table_durable = true;
        break;
    case AuthSealedAttach::Blocked:
        // RBAC.DUE may still restore below, but nothing RBAC changes this boot
        // is saved until an admin replaces the auth store (RbacSavePersisted).
        arch::SerialWrite("[seal] auth store present but unusable: accounts and RBAC changes RAM-only, store kept\n");
        break;
    case AuthSealedAttach::MigrationFailed:
        arch::SerialWrite("[seal] auth store could not be created: accounts RAM-only\n");
        break;
    }

    RbacSealedStore rbac_store{};
    rbac_store.load = RbacStoreLoad;
    rbac_store.save = RbacStoreSave;
    rbac_store.ctx = nullptr;
    switch (RbacAttachSealedStore(rbac_store))
    {
    case RbacSealedAttach::Restored:
        arch::SerialWrite("[seal] rbac store unlocked and restored\n");
        if (auth_table_durable && RbacPruneOrphanMemberships() != 0)
            arch::SerialWrite("[seal] rbac: dropped memberships of accounts that no longer exist\n");
        break;
    case RbacSealedAttach::Migrated:
        arch::SerialWrite("[seal] rbac store created from the current roles\n");
        break;
    case RbacSealedAttach::Blocked:
        arch::SerialWrite("[seal] rbac store present but unusable: RBAC RAM-only, store kept\n");
        break;
    case RbacSealedAttach::MigrationFailed:
        arch::SerialWrite("[seal] rbac store could not be created: RBAC RAM-only\n");
        break;
    }
}

} // namespace duetos::security

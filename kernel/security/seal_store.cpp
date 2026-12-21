#include "security/seal_key.h"

#include "crypto/wipe.h"
#include "security/chacha20_poly1305.h"
#include "security/seal_internal.h"

/*
 * Durable sealed stores AUTH.DUE and RBAC.DUE (see seal_key.h): ChaCha20-Poly1305
 * envelopes under K_auth / K_rbac with distinct magic tags in the associated data,
 * the shared epoch / NV-counter acceptance matrix, and the crash-safe save order
 * (stage, increment, rename).
 *
 * Context: any task context; no locks, no logging, no kernel globals.
 * Plaintext copies in the caller's scratch are wiped before return.
 */

namespace duetos::security::seal
{

using namespace seal_internal;

namespace
{

using drivers::tpm::TpmNvError;

constexpr u8 kStoreMagic[8] = {'D', 'U', 'E', 'T', 'A', 'U', 'T', 'H'};
constexpr u8 kRbacStoreMagic[8] = {'D', 'U', 'E', 'T', 'R', 'B', 'A', 'C'};

// AUTH.DUE / RBAC.DUE header offsets.
constexpr u32 kStoreOffVersion = 8;
constexpr u32 kStoreOffFlags = 12;
constexpr u32 kStoreOffEpoch = 16;
constexpr u32 kStoreOffNonce = 24;
constexpr u32 kStoreOffLen = 36;
static_assert(kStoreOffLen + 4 == kStoreHeaderBytes, "AUTH.DUE header drift");

struct StoreSpec
{
    const char* path;
    const char* staging;
    const u8* magic;
};

constexpr StoreSpec kAuthStoreSpec{kStorePath, kStoreStaging, kStoreMagic};
constexpr StoreSpec kRbacStoreSpec{kRbacStorePath, kRbacStoreStaging, kRbacStoreMagic};

bool StoreEncodeWithMagic(const u8 magic[8], const u8 key[kKeyBytes], u64 epoch, const u8 nonce[12], const u8* plain,
                          u32 len, u8* out, u32 cap, u32* out_len)
{
    if (key == nullptr || nonce == nullptr || plain == nullptr || out == nullptr || out_len == nullptr || len == 0 ||
        len > kStoreMaxPayloadBytes || cap < kStoreHeaderBytes + len + kStoreTagBytes)
        return false;
    Zero(out, kStoreHeaderBytes);
    Copy(out, magic, 8);
    PutU32(out + kStoreOffVersion, kStoreVersion);
    PutU32(out + kStoreOffFlags, 0);
    PutU64(out + kStoreOffEpoch, epoch);
    Copy(out + kStoreOffNonce, nonce, kNonceBytes);
    PutU32(out + kStoreOffLen, len);
    if (!ChaCha20Poly1305Encrypt(key, out + kStoreOffNonce, out, kStoreHeaderBytes, plain, len, out + kStoreHeaderBytes,
                                 out + kStoreHeaderBytes + len))
    {
        crypto::VolatileZero(out, kStoreHeaderBytes + len + kStoreTagBytes);
        return false;
    }
    *out_len = kStoreHeaderBytes + len + kStoreTagBytes;
    return true;
}

bool StoreDecodeWithMagic(const u8 magic[8], const u8 key[kKeyBytes], const u8* in, u32 in_len, u64* out_epoch,
                          u8* plain, u32 cap, u32* out_len)
{
    if (key == nullptr || in == nullptr || out_epoch == nullptr || plain == nullptr || out_len == nullptr ||
        in_len < kStoreHeaderBytes + kStoreTagBytes)
        return false;
    for (u32 i = 0; i < 8; ++i)
    {
        if (in[i] != magic[i])
            return false;
    }
    if (GetU32(in + kStoreOffVersion) != kStoreVersion || GetU32(in + kStoreOffFlags) != 0)
        return false;
    const u32 len = GetU32(in + kStoreOffLen);
    if (len == 0 || len > kStoreMaxPayloadBytes || len > cap || in_len != kStoreHeaderBytes + len + kStoreTagBytes)
        return false;
    if (!ChaCha20Poly1305Decrypt(key, in + kStoreOffNonce, in, kStoreHeaderBytes, in + kStoreHeaderBytes, len,
                                 in + kStoreHeaderBytes + len, plain))
        return false;
    *out_epoch = GetU64(in + kStoreOffEpoch);
    *out_len = len;
    return true;
}

// Read and open one store file into `plain`.
SealStoreCandidate ReadCandidate(const SealPlatform& p, const char* path, const u8 magic[8], const u8 key[kKeyBytes],
                                 u8* file, u8* plain, u32 cap, u32* out_len, bool* io_error)
{
    SealStoreCandidate c{false, false, 0};
    u32 len = 0;
    const SealFileRead r = p.read_file(p.ctx, path, file, kStoreMaxFileBytes, &len);
    if (r == SealFileRead::Absent)
        return c;
    c.present = true;
    if (r != SealFileRead::Ok)
    {
        *io_error = true;
        return c;
    }
    c.valid = StoreDecodeWithMagic(magic, key, file, len, &c.epoch, plain, cap, out_len);
    return c;
}

namespace detail
{

SealStoreLoadResult SealStoreLoad(const SealPlatform& p, const StoreSpec& desc, const u8 key[kKeyBytes],
                                  bool counter_bound, u64 counter_base, u64* epoch, bool* epoch_known,
                                  SealScratch* scratch, u8* plain, u32 cap, u32* out_len)
{
    if (epoch == nullptr || epoch_known == nullptr || scratch == nullptr || plain == nullptr || out_len == nullptr)
        return SealStoreLoadResult::IoError;
    *epoch_known = false;
    *out_len = 0;
    bool io_error = false;
    u32 main_len = 0;
    u32 staged_len = 0;
    const SealStoreCandidate main =
        ReadCandidate(p, desc.path, desc.magic, key, scratch->file, plain, cap, &main_len, &io_error);
    const SealStoreCandidate staged = ReadCandidate(p, desc.staging, desc.magic, key, scratch->file, scratch->plain,
                                                    sizeof(scratch->plain), &staged_len, &io_error);
    crypto::VolatileZero(scratch->file, sizeof(scratch->file));

    SealStoreLoadResult result = SealStoreLoadResult::IoError;
    if (!io_error)
    {
        u64 counter = 0;
        bool counter_ok = true;
        if (counter_bound)
            counter_ok = p.counter_read(p.ctx, &counter) == TpmNvError::None;
        const SealEpochVerdict verdict =
            SealEpochDecide(main, staged, counter_bound, counter_ok, counter, counter_base);
        switch (verdict)
        {
        case SealEpochVerdict::UseMain:
            // A staged copy beside a current store was never committed.
            if (staged.present)
                (void)p.remove_file(p.ctx, desc.staging);
            *epoch = main.epoch;
            *epoch_known = true;
            *out_len = main_len;
            result = SealStoreLoadResult::Ok;
            break;
        case SealEpochVerdict::CommitStaged:
            // Finish the torn save before anything can overwrite the only
            // copy of the current epoch; refuse to go on if that fails.
            if (staged_len <= cap && p.rename_over(p.ctx, desc.staging, desc.path))
            {
                Copy(plain, scratch->plain, staged_len);
                *epoch = staged.epoch;
                *epoch_known = true;
                *out_len = staged_len;
                result = SealStoreLoadResult::Ok;
            }
            break;
        case SealEpochVerdict::NoStore:
            if (staged.present)
                (void)p.remove_file(p.ctx, desc.staging);
            *epoch = counter_bound ? counter : 0;
            *epoch_known = true;
            result = SealStoreLoadResult::NoStore;
            break;
        case SealEpochVerdict::RolledBack:
        case SealEpochVerdict::Unreadable:
            // The files stay as they are. The epoch is still known (the
            // counter's, or 0 when unbound), so an explicit admin replace
            // commits counter + 1 over the kept store.
            *epoch = counter_bound ? counter : 0;
            *epoch_known = true;
            result = (verdict == SealEpochVerdict::RolledBack) ? SealStoreLoadResult::RolledBack
                                                               : SealStoreLoadResult::Unreadable;
            break;
        case SealEpochVerdict::CounterError:
            result = SealStoreLoadResult::CounterError;
            break;
        }
    }
    crypto::VolatileZero(scratch->plain, sizeof(scratch->plain));
    if (result != SealStoreLoadResult::Ok)
    {
        crypto::VolatileZero(plain, cap);
        *out_len = 0;
    }
    return result;
}

SealStoreSaveResult SealStoreSave(const SealPlatform& p, const StoreSpec& desc, const u8 key[kKeyBytes],
                                  bool counter_bound, u64* epoch, bool* epoch_known, SealScratch* scratch,
                                  const u8* plain, u32 len)
{
    if (epoch == nullptr || epoch_known == nullptr || scratch == nullptr || plain == nullptr || !*epoch_known)
        return SealStoreSaveResult::EpochUnknown;
    u64 next = *epoch + 1;
    if (counter_bound)
    {
        u64 counter = 0;
        if (p.counter_read(p.ctx, &counter) != TpmNvError::None || counter != *epoch)
        {
            *epoch_known = false; // someone moved the counter: stop saving this boot
            return SealStoreSaveResult::CounterError;
        }
        next = counter + 1;
    }
    u8 nonce[kNonceBytes];
    if (!p.random(p.ctx, nonce, kNonceBytes))
        return SealStoreSaveResult::NoEntropy; // nothing staged, counter untouched, epoch kept
    u32 file_len = 0;
    if (!StoreEncodeWithMagic(desc.magic, key, next, nonce, plain, len, scratch->file, sizeof(scratch->file),
                              &file_len))
        return SealStoreSaveResult::WriteFailed;
    const bool staged = p.write_file(p.ctx, desc.staging, scratch->file, file_len);
    crypto::VolatileZero(scratch->file, sizeof(scratch->file));
    if (!staged)
        return SealStoreSaveResult::WriteFailed; // store file and counter untouched

    if (counter_bound)
    {
        u64 now = 0;
        if (p.counter_increment(p.ctx, &now) != TpmNvError::None || now != next)
        {
            // Unknown whether the increment landed: the next boot decides
            // from the files (a committed staged copy is picked up there).
            *epoch_known = false;
            return SealStoreSaveResult::CounterError;
        }
    }
    // Commit point passed (counter_bound): .tmp is the only copy of epoch
    // `next`, so a failed rename stops further saves this boot (one would
    // overwrite it); the next boot commits it.
    if (!p.rename_over(p.ctx, desc.staging, desc.path))
    {
        *epoch_known = false;
        return SealStoreSaveResult::WriteFailed;
    }
    *epoch = next;
    return SealStoreSaveResult::Saved;
}

} // namespace detail

} // namespace

bool SealStoreEncode(const u8 k_auth[kKeyBytes], u64 epoch, const u8 nonce[12], const u8* plain, u32 len, u8* out,
                     u32 cap, u32* out_len)
{
    return StoreEncodeWithMagic(kStoreMagic, k_auth, epoch, nonce, plain, len, out, cap, out_len);
}

bool SealStoreDecode(const u8 k_auth[kKeyBytes], const u8* in, u32 in_len, u64* out_epoch, u8* plain, u32 cap,
                     u32* out_len)
{
    return StoreDecodeWithMagic(kStoreMagic, k_auth, in, in_len, out_epoch, plain, cap, out_len);
}

bool SealRbacStoreEncode(const u8 k_rbac[kKeyBytes], u64 epoch, const u8 nonce[12], const u8* plain, u32 len, u8* out,
                         u32 cap, u32* out_len)
{
    return StoreEncodeWithMagic(kRbacStoreMagic, k_rbac, epoch, nonce, plain, len, out, cap, out_len);
}

bool SealRbacStoreDecode(const u8 k_rbac[kKeyBytes], const u8* in, u32 in_len, u64* out_epoch, u8* plain, u32 cap,
                         u32* out_len)
{
    return StoreDecodeWithMagic(kRbacStoreMagic, k_rbac, in, in_len, out_epoch, plain, cap, out_len);
}

SealEpochVerdict SealEpochDecide(const SealStoreCandidate& main, const SealStoreCandidate& staged, bool counter_bound,
                                 bool counter_ok, u64 counter, u64 counter_base)
{
    if (counter_bound)
    {
        if (!counter_ok)
            return SealEpochVerdict::CounterError;
        if (main.valid && main.epoch == counter)
            return SealEpochVerdict::UseMain;
        if (staged.valid && staged.epoch == counter)
            return SealEpochVerdict::CommitStaged; // incremented, not yet renamed
        if (main.present)
            return main.valid ? SealEpochVerdict::RolledBack : SealEpochVerdict::Unreadable;
        // No main store file. Nothing was ever committed only while the counter
        // still has its provisioning value; past it, a store existed and was
        // removed (or replaced by a replay) - never a fresh start. Any staged
        // copy here is uncommitted (epoch counter + 1) or junk.
        return (counter == counter_base) ? SealEpochVerdict::NoStore : SealEpochVerdict::RolledBack;
    }
    // Unbound: the rename is the commit point; no rollback protection.
    if (main.valid)
        return SealEpochVerdict::UseMain;
    if (main.present)
        return SealEpochVerdict::Unreadable;
    if (staged.valid)
        return SealEpochVerdict::CommitStaged; // the rename removed main, then stopped
    return staged.present ? SealEpochVerdict::Unreadable : SealEpochVerdict::NoStore;
}

SealStoreLoadResult SealStoreLoad(const SealPlatform& p, SealUnlocked* s, SealScratch* scratch, u8* plain, u32 cap,
                                  u32* out_len)
{
    if (s == nullptr)
        return SealStoreLoadResult::IoError;
    return detail::SealStoreLoad(p, kAuthStoreSpec, s->k_auth, s->meta.counter_bound, s->meta.counter_base, &s->epoch,
                                 &s->epoch_known, scratch, plain, cap, out_len);
}

SealStoreSaveResult SealStoreSave(const SealPlatform& p, SealUnlocked* s, SealScratch* scratch, const u8* plain,
                                  u32 len)
{
    if (s == nullptr)
        return SealStoreSaveResult::EpochUnknown;
    return detail::SealStoreSave(p, kAuthStoreSpec, s->k_auth, s->meta.counter_bound, &s->epoch, &s->epoch_known,
                                 scratch, plain, len);
}

SealStoreLoadResult SealRbacStoreLoad(const SealPlatform& rbac_p, const SealUnlocked& unlocked,
                                      SealRbacStoreState* state, SealScratch* scratch, u8* plain, u32 cap, u32* out_len)
{
    if (state == nullptr)
        return SealStoreLoadResult::IoError;
    return detail::SealStoreLoad(rbac_p, kRbacStoreSpec, unlocked.k_rbac, unlocked.meta.rbac_counter_bound,
                                 unlocked.meta.rbac_counter_base, &state->epoch, &state->epoch_known, scratch, plain,
                                 cap, out_len);
}

SealStoreSaveResult SealRbacStoreSave(const SealPlatform& rbac_p, const SealUnlocked& unlocked,
                                      SealRbacStoreState* state, SealScratch* scratch, const u8* plain, u32 len)
{
    if (state == nullptr)
        return SealStoreSaveResult::EpochUnknown;
    return detail::SealStoreSave(rbac_p, kRbacStoreSpec, unlocked.k_rbac, unlocked.meta.rbac_counter_bound,
                                 &state->epoch, &state->epoch_known, scratch, plain, len);
}

} // namespace duetos::security::seal

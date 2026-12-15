#include "security/seal_key.h"

#include "crypto/wipe.h"
#include "security/chacha20_poly1305.h"
#include "security/seal_internal.h"

/*
 * Durable auth store AUTH.DUE (see seal_key.h): the ChaCha20-Poly1305
 * envelope under K_auth, the epoch / NV-counter acceptance matrix, and the
 * crash-safe save order (stage, increment, rename).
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

// AUTH.DUE / RBAC.DUE offsets.
constexpr u32 kStoreOffVersion = 8;
constexpr u32 kStoreOffFlags = 12;
constexpr u32 kStoreOffEpoch = 16;
constexpr u32 kStoreOffNonce = 24;
constexpr u32 kStoreOffLen = 36;
static_assert(kStoreOffLen + 4 == kStoreHeaderBytes, "AUTH.DUE header drift");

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
    ChaCha20Poly1305Encrypt(key, out + kStoreOffNonce, out, kStoreHeaderBytes, plain, len, out + kStoreHeaderBytes,
                            out + kStoreHeaderBytes + len);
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
        // No AUTH.DUE. Nothing was ever committed only while the counter
        // still has its provisioning value; past it, a store existed and
        // was removed (or replaced by a replay) - never a fresh start.
        // Any staged copy here is uncommitted (epoch counter + 1) or junk.
        return (counter == counter_base) ? SealEpochVerdict::NoStore : SealEpochVerdict::RolledBack;
    }
    // Unbound: the rename is the commit point; no rollback protection.
    if (main.valid)
        return SealEpochVerdict::UseMain;
    if (main.present)
        return SealEpochVerdict::Unreadable;
    if (staged.valid)
        return SealEpochVerdict::CommitStaged; // the rename removed AUTH.DUE, then stopped
    return staged.present ? SealEpochVerdict::Unreadable : SealEpochVerdict::NoStore;
}

SealStoreLoadResult SealStoreLoad(const SealPlatform& p, SealUnlocked* s, SealScratch* scratch, u8* plain, u32 cap,
                                  u32* out_len)
{
    if (s == nullptr || scratch == nullptr || plain == nullptr || out_len == nullptr)
        return SealStoreLoadResult::IoError;
    s->epoch_known = false;
    *out_len = 0;
    bool io_error = false;
    u32 main_len = 0;
    u32 staged_len = 0;
    const SealStoreCandidate main =
        ReadCandidate(p, kStorePath, kStoreMagic, s->k_auth, scratch->file, plain, cap, &main_len, &io_error);
    const SealStoreCandidate staged = ReadCandidate(p, kStoreStaging, kStoreMagic, s->k_auth, scratch->file,
                                                    scratch->plain, sizeof(scratch->plain), &staged_len, &io_error);
    crypto::VolatileZero(scratch->file, sizeof(scratch->file));

    SealStoreLoadResult result = SealStoreLoadResult::IoError;
    if (!io_error)
    {
        u64 counter = 0;
        bool counter_ok = true;
        if (s->meta.counter_bound)
            counter_ok = p.counter_read(p.ctx, &counter) == TpmNvError::None;
        const SealEpochVerdict verdict =
            SealEpochDecide(main, staged, s->meta.counter_bound, counter_ok, counter, s->meta.counter_base);
        switch (verdict)
        {
        case SealEpochVerdict::UseMain:
            // A staged copy beside a current AUTH.DUE was never committed.
            if (staged.present)
                (void)p.remove_file(p.ctx, kStoreStaging);
            s->epoch = main.epoch;
            s->epoch_known = true;
            *out_len = main_len;
            result = SealStoreLoadResult::Ok;
            break;
        case SealEpochVerdict::CommitStaged:
            // Finish the torn save before anything can overwrite the only
            // copy of the current epoch; refuse to go on if that fails.
            if (staged_len <= cap && p.rename_over(p.ctx, kStoreStaging, kStorePath))
            {
                Copy(plain, scratch->plain, staged_len);
                s->epoch = staged.epoch;
                s->epoch_known = true;
                *out_len = staged_len;
                result = SealStoreLoadResult::Ok;
            }
            break;
        case SealEpochVerdict::NoStore:
            if (staged.present)
                (void)p.remove_file(p.ctx, kStoreStaging);
            s->epoch = s->meta.counter_bound ? counter : 0;
            s->epoch_known = true;
            result = SealStoreLoadResult::NoStore;
            break;
        case SealEpochVerdict::RolledBack:
        case SealEpochVerdict::Unreadable:
            // The files stay as they are. The epoch is still known (the
            // counter's, or 0 when unbound), so an explicit admin replace -
            // which auth alone may issue while it blocks ordinary saves -
            // commits counter + 1 over the kept store.
            s->epoch = s->meta.counter_bound ? counter : 0;
            s->epoch_known = true;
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

SealStoreSaveResult SealStoreSave(const SealPlatform& p, SealUnlocked* s, SealScratch* scratch, const u8* plain,
                                  u32 len)
{
    if (s == nullptr || scratch == nullptr || plain == nullptr || !s->epoch_known)
        return SealStoreSaveResult::EpochUnknown;
    u64 next = s->epoch + 1;
    if (s->meta.counter_bound)
    {
        u64 counter = 0;
        if (p.counter_read(p.ctx, &counter) != TpmNvError::None || counter != s->epoch)
        {
            s->epoch_known = false; // someone moved the counter: stop saving this boot
            return SealStoreSaveResult::CounterError;
        }
        next = counter + 1;
    }
    u8 nonce[kNonceBytes];
    if (!p.random(p.ctx, nonce, kNonceBytes))
        return SealStoreSaveResult::NoEntropy; // nothing staged, counter untouched, epoch kept
    u32 file_len = 0;
    if (!SealStoreEncode(s->k_auth, next, nonce, plain, len, scratch->file, sizeof(scratch->file), &file_len))
        return SealStoreSaveResult::WriteFailed;
    const bool staged = p.write_file(p.ctx, kStoreStaging, scratch->file, file_len);
    crypto::VolatileZero(scratch->file, sizeof(scratch->file));
    if (!staged)
        return SealStoreSaveResult::WriteFailed; // AUTH.DUE and the counter untouched

    if (s->meta.counter_bound)
    {
        u64 now = 0;
        if (p.counter_increment(p.ctx, &now) != TpmNvError::None || now != next)
        {
            // Unknown whether the increment landed: the next boot decides
            // from the files (a committed staged copy is picked up there).
            s->epoch_known = false;
            return SealStoreSaveResult::CounterError;
        }
    }
    // Commit point passed (counter_bound): AUTH.DUE.tmp is the only copy of
    // epoch `next`, so a failed rename stops further saves this boot (one
    // would overwrite it); the next boot commits it.
    if (!p.rename_over(p.ctx, kStoreStaging, kStorePath))
    {
        s->epoch_known = false;
        return SealStoreSaveResult::WriteFailed;
    }
    s->epoch = next;
    return SealStoreSaveResult::Saved;
}

SealStoreLoadResult SealRbacStoreLoad(const SealPlatform& rbac_p, const SealUnlocked& unlocked,
                                      SealRbacStoreState* state, SealScratch* scratch, u8* plain, u32 cap, u32* out_len)
{
    if (state == nullptr || scratch == nullptr || plain == nullptr || out_len == nullptr)
        return SealStoreLoadResult::IoError;
    state->epoch_known = false;
    state->counter_defined = false;
    *out_len = 0;
    bool io_error = false;
    u32 main_len = 0;
    u32 staged_len = 0;
    const SealStoreCandidate main = ReadCandidate(rbac_p, kRbacStorePath, kRbacStoreMagic, unlocked.k_rbac,
                                                  scratch->file, plain, cap, &main_len, &io_error);
    const SealStoreCandidate staged =
        ReadCandidate(rbac_p, kRbacStoreStaging, kRbacStoreMagic, unlocked.k_rbac, scratch->file, scratch->plain,
                      sizeof(scratch->plain), &staged_len, &io_error);
    crypto::VolatileZero(scratch->file, sizeof(scratch->file));

    SealStoreLoadResult result = SealStoreLoadResult::IoError;
    if (!io_error)
    {
        u64 counter = 0;
        bool counter_ok = true;
        u64 effective_base = 0;
        if (unlocked.meta.counter_bound)
        {
            const TpmNvError ce = rbac_p.counter_read(rbac_p.ctx, &counter);
            if (ce == TpmNvError::NotDefined)
            {
                // First boot for RBAC.DUE on this TPM: valid only when no
                // RBAC store file already exists. Any file present without a
                // defined counter fails closed (RolledBack / Unreadable).
                state->counter_defined = false;
                if (main.present)
                {
                    result = main.valid ? SealStoreLoadResult::RolledBack : SealStoreLoadResult::Unreadable;
                    crypto::VolatileZero(scratch->plain, sizeof(scratch->plain));
                    crypto::VolatileZero(plain, cap);
                    return result;
                }
                if (staged.present)
                {
                    result = staged.valid ? SealStoreLoadResult::RolledBack : SealStoreLoadResult::Unreadable;
                    crypto::VolatileZero(scratch->plain, sizeof(scratch->plain));
                    crypto::VolatileZero(plain, cap);
                    return result;
                }
                state->epoch = 0;
                state->counter_base = 0;
                state->epoch_known = true;
                crypto::VolatileZero(scratch->plain, sizeof(scratch->plain));
                crypto::VolatileZero(plain, cap);
                return SealStoreLoadResult::NoStore;
            }
            if (ce == TpmNvError::None)
            {
                state->counter_defined = true;
                // A defined RBAC counter with no file means RBAC.DUE was deleted
                // (RolledBack), except on an operator-confirmed reprovision boot
                // which starts fresh at the live counter value.
                effective_base = state->reprovisioned ? counter : 0;
                state->counter_base = effective_base;
            }
            else
            {
                counter_ok = false;
            }
        }
        const SealEpochVerdict verdict =
            SealEpochDecide(main, staged, unlocked.meta.counter_bound, counter_ok, counter, effective_base);
        switch (verdict)
        {
        case SealEpochVerdict::UseMain:
            if (staged.present)
                (void)rbac_p.remove_file(rbac_p.ctx, kRbacStoreStaging);
            state->epoch = main.epoch;
            state->epoch_known = true;
            *out_len = main_len;
            result = SealStoreLoadResult::Ok;
            break;
        case SealEpochVerdict::CommitStaged:
            if (staged_len <= cap && rbac_p.rename_over(rbac_p.ctx, kRbacStoreStaging, kRbacStorePath))
            {
                Copy(plain, scratch->plain, staged_len);
                state->epoch = staged.epoch;
                state->epoch_known = true;
                *out_len = staged_len;
                result = SealStoreLoadResult::Ok;
            }
            break;
        case SealEpochVerdict::NoStore:
            if (staged.present)
                (void)rbac_p.remove_file(rbac_p.ctx, kRbacStoreStaging);
            state->epoch = unlocked.meta.counter_bound ? counter : 0;
            state->epoch_known = true;
            result = SealStoreLoadResult::NoStore;
            break;
        case SealEpochVerdict::RolledBack:
        case SealEpochVerdict::Unreadable:
            state->epoch = unlocked.meta.counter_bound ? counter : 0;
            state->epoch_known = true;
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

SealStoreSaveResult SealRbacStoreSave(const SealPlatform& rbac_p, const SealUnlocked& unlocked,
                                      SealRbacStoreState* state, SealScratch* scratch, const u8* plain, u32 len)
{
    if (state == nullptr || scratch == nullptr || plain == nullptr || !state->epoch_known)
        return SealStoreSaveResult::EpochUnknown;
    u8 nonce[kNonceBytes];
    if (!rbac_p.random(rbac_p.ctx, nonce, kNonceBytes))
        return SealStoreSaveResult::NoEntropy; // nothing staged, counter untouched, epoch kept
    u64 next = state->epoch + 1;
    if (unlocked.meta.counter_bound)
    {
        u64 counter = 0;
        if (!state->counter_defined)
        {
            if (rbac_p.counter_ensure(rbac_p.ctx, &counter) != TpmNvError::None)
            {
                state->epoch_known = false;
                return SealStoreSaveResult::CounterError;
            }
            state->counter_defined = true;
            state->epoch = counter;
            next = counter + 1;
        }
        else
        {
            if (rbac_p.counter_read(rbac_p.ctx, &counter) != TpmNvError::None || counter != state->epoch)
            {
                state->epoch_known = false;
                return SealStoreSaveResult::CounterError;
            }
            next = counter + 1;
        }
    }
    u32 file_len = 0;
    if (!SealRbacStoreEncode(unlocked.k_rbac, next, nonce, plain, len, scratch->file, sizeof(scratch->file), &file_len))
        return SealStoreSaveResult::WriteFailed;
    const bool staged = rbac_p.write_file(rbac_p.ctx, kRbacStoreStaging, scratch->file, file_len);
    crypto::VolatileZero(scratch->file, sizeof(scratch->file));
    if (!staged)
        return SealStoreSaveResult::WriteFailed;
    if (unlocked.meta.counter_bound)
    {
        u64 now = 0;
        if (rbac_p.counter_increment(rbac_p.ctx, &now) != TpmNvError::None || now != next)
        {
            state->epoch_known = false;
            return SealStoreSaveResult::CounterError;
        }
    }
    if (!rbac_p.rename_over(rbac_p.ctx, kRbacStoreStaging, kRbacStorePath))
    {
        state->epoch_known = false;
        return SealStoreSaveResult::WriteFailed;
    }
    state->epoch = next;
    state->reprovisioned = false;
    return SealStoreSaveResult::Saved;
}

} // namespace duetos::security::seal

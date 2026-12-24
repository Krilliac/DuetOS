#include "loader/builtin_image.h"

#include "crypto/sha256.h"
#include "sync/spinlock.h"

extern "C" const duetos::u8 _rodata_start[];
extern "C" const duetos::u8 _rodata_end[];

namespace duetos::core
{

namespace
{

struct DigestEntry
{
    const u8* bytes;
    u32 len;
    u8 sha256[32];
};

// Only programs are looked up here, not DLLs; about ninety are linked in. A full
// table just means hashing again.
constexpr u32 kDigestCap = 128;
constinit DigestEntry g_digests[kDigestCap] = {};
constinit u32 g_digest_count = 0;
constinit sync::SpinLock g_digest_lock{}; // guards both

bool FindDigest(const u8* bytes, u32 len, u8 out[32])
{
    sync::SpinLockGuard lock(g_digest_lock);
    for (u32 i = 0; i < g_digest_count; ++i)
    {
        if (g_digests[i].bytes != bytes || g_digests[i].len != len)
            continue;
        for (u32 k = 0; k < 32; ++k)
            out[k] = g_digests[i].sha256[k];
        return true;
    }
    return false;
}

} // namespace

bool IsBuiltinImage(const u8* bytes, u64 len)
{
    const u64 start = reinterpret_cast<u64>(bytes);
    const u64 low = reinterpret_cast<u64>(_rodata_start);
    const u64 high = reinterpret_cast<u64>(_rodata_end);
    return bytes != nullptr && len != 0 && start >= low && start < high && len <= high - start;
}

u64 ImageSha256(const u8* bytes, u32 len, u8 out[32])
{
    const bool builtin = IsBuiltinImage(bytes, len);
    if (builtin && FindDigest(bytes, len, out))
        return 0;
    crypto::Sha256Hash(bytes, len, out);
    if (builtin)
    {
        // Two first launches of one image may both get here; the second entry
        // is the same digest and is never reached.
        sync::SpinLockGuard lock(g_digest_lock);
        if (g_digest_count < kDigestCap)
        {
            DigestEntry& entry = g_digests[g_digest_count++];
            entry.bytes = bytes;
            entry.len = len;
            for (u32 k = 0; k < 32; ++k)
                entry.sha256[k] = out[k];
        }
    }
    return len;
}

} // namespace duetos::core

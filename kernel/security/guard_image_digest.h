#pragma once

#include "security/exception_id.h"
#include "util/types.h"

/*
 * DuetOS security guard - whole-image digest resolution and the hash deny list.
 *
 * Extracted from `kernel/security/guard.cpp` so the kernel and
 * `tests/host/test_guard_image_digest.cpp` run the same code. Image Guard keys
 * its allowlist, its hash deny list and its "always" exceptions on the digest of
 * the WHOLE image file. A streamed PE only has a header prefix in memory, so the
 * caller hands over the digest of the whole file (`full_sha256`) and every key
 * must use it; hashing `bytes/size` of a prefix would let two different files
 * that share a header collide on one key.
 */

namespace duetos::security
{

/// One hash deny-list entry. A list ends at the first entry whose `label` is null.
struct DeniedDigest
{
    u8 hash[kImageDigestBytes];
    const char* label;
};

/// The digest of the whole image behind (`bytes`, `size`, `full_sha256`): a copy of
/// `full_sha256` when the caller supplied one (`bytes` is then only a prefix), else
/// `hash(bytes, size, out)` over the whole in-memory image. `hash` is called as
/// `hash(const u8* data, u64 len, u8* out32)`. False when there is nothing to
/// digest (a thread gate: no bytes and no full digest); `out` is left untouched.
template <typename HashFn>
[[nodiscard]] bool ResolveImageDigest(const u8* bytes, u64 size, const u8* full_sha256, HashFn&& hash,
                                      u8 (&out)[kImageDigestBytes]) noexcept
{
    if (full_sha256 != nullptr)
    {
        for (u32 i = 0; i < kImageDigestBytes; ++i)
            out[i] = full_sha256[i];
        return true;
    }
    if (bytes == nullptr || size == 0)
        return false;
    hash(bytes, size, out);
    return true;
}

/// The label of the deny-list entry equal to `digest`, or nullptr when it is not listed.
[[nodiscard]] constexpr const char* FindDeniedDigest(const DeniedDigest* list,
                                                     const u8 (&digest)[kImageDigestBytes]) noexcept
{
    if (list == nullptr)
        return nullptr;
    for (u32 i = 0; list[i].label != nullptr; ++i)
    {
        if (DigestEqual(list[i].hash, digest))
            return list[i].label;
    }
    return nullptr;
}

} // namespace duetos::security

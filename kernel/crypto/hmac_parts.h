#pragma once

#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "util/types.h"

/*
 * DuetOS - HMAC over a gather list (RFC 2104), header-only.
 *
 * `HmacSha256` / `HmacSha1` in hmac.h take one contiguous buffer, so a caller
 * that wants HMAC(K, a || b || c) has to copy the parts into a bounded scratch
 * array first (HKDF-Expand's T(i-1) || info || counter, PBKDF2's
 * salt || INT(i)). That scratch array turned into a silent length limit
 * (HKDF info <= 256, PBKDF2 salt <= 252). These helpers stream each part into
 * the hash context instead, so there is no input-size ceiling.
 *
 * Ownership: all state is on the caller's stack and wiped before return.
 * Thread affinity: none (no globals). No allocation.
 */

namespace duetos::crypto
{

struct HmacPart
{
    const u8* data; // may be nullptr only when len == 0
    u32 len;
};

namespace detail
{

inline constexpr u32 kHmacPartsBlockBytes = 64;

// Fills ipad/opad from `key` (hashing it first when longer than a block).
// Hash = Sha256 or Sha1 selected by digest_bytes.
inline void HmacPartsPads(const u8* key, u32 key_len, u32 digest_bytes, u8 ipad[kHmacPartsBlockBytes],
                          u8 opad[kHmacPartsBlockBytes])
{
    u8 hashed[kSha256DigestBytes];
    ScopeWipe wipe_hashed{hashed, sizeof(hashed)};
    const u8* effective = key;
    u32 effective_len = key_len;
    if (key_len > kHmacPartsBlockBytes)
    {
        if (digest_bytes == kSha1DigestBytes)
            Sha1Hash(key, key_len, hashed);
        else
            Sha256Hash(key, key_len, hashed);
        effective = hashed;
        effective_len = digest_bytes;
    }
    for (u32 i = 0; i < kHmacPartsBlockBytes; ++i)
    {
        const u8 kb = (i < effective_len) ? effective[i] : static_cast<u8>(0);
        ipad[i] = static_cast<u8>(kb ^ 0x36u);
        opad[i] = static_cast<u8>(kb ^ 0x5Cu);
    }
}

} // namespace detail

/// HMAC-SHA256 over the concatenation of `parts[0..part_count)`.
/// `key` may be nullptr only when key_len == 0. `out` receives 32 bytes.
inline void HmacSha256Parts(const u8* key, u32 key_len, const HmacPart* parts, u32 part_count,
                            u8 out[kSha256DigestBytes])
{
    u8 ipad[detail::kHmacPartsBlockBytes];
    u8 opad[detail::kHmacPartsBlockBytes];
    u8 inner[kSha256DigestBytes];
    Sha256Ctx ctx;
    ScopeWipe wipe_ipad{ipad, sizeof(ipad)};
    ScopeWipe wipe_opad{opad, sizeof(opad)};
    ScopeWipe wipe_inner{inner, sizeof(inner)};
    ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    detail::HmacPartsPads(key, key_len, kSha256DigestBytes, ipad, opad);
    Sha256Init(ctx);
    Sha256Update(ctx, ipad, detail::kHmacPartsBlockBytes);
    for (u32 i = 0; i < part_count; ++i)
    {
        if (parts[i].len > 0)
            Sha256Update(ctx, parts[i].data, parts[i].len);
    }
    Sha256Final(ctx, inner);
    Sha256Init(ctx);
    Sha256Update(ctx, opad, detail::kHmacPartsBlockBytes);
    Sha256Update(ctx, inner, kSha256DigestBytes);
    Sha256Final(ctx, out);
}

/// HMAC-SHA1 over the concatenation of `parts[0..part_count)`.
inline void HmacSha1Parts(const u8* key, u32 key_len, const HmacPart* parts, u32 part_count, u8 out[kSha1DigestBytes])
{
    u8 ipad[detail::kHmacPartsBlockBytes];
    u8 opad[detail::kHmacPartsBlockBytes];
    u8 inner[kSha1DigestBytes];
    Sha1Ctx ctx;
    ScopeWipe wipe_ipad{ipad, sizeof(ipad)};
    ScopeWipe wipe_opad{opad, sizeof(opad)};
    ScopeWipe wipe_inner{inner, sizeof(inner)};
    ScopeWipe wipe_ctx{&ctx, sizeof(ctx)};
    detail::HmacPartsPads(key, key_len, kSha1DigestBytes, ipad, opad);
    Sha1Init(ctx);
    Sha1Update(ctx, ipad, detail::kHmacPartsBlockBytes);
    for (u32 i = 0; i < part_count; ++i)
    {
        if (parts[i].len > 0)
            Sha1Update(ctx, parts[i].data, parts[i].len);
    }
    Sha1Final(ctx, inner);
    Sha1Init(ctx);
    Sha1Update(ctx, opad, detail::kHmacPartsBlockBytes);
    Sha1Update(ctx, inner, kSha1DigestBytes);
    Sha1Final(ctx, out);
}

} // namespace duetos::crypto

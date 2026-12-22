#include "crypto/prf.h"

#include "core/panic.h"
#include "crypto/hmac.h"
#include "crypto/sha1.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "log/klog.h"

namespace duetos::crypto
{

namespace
{

u32 StringLen(const char* s)
{
    u32 n = 0;
    if (s == nullptr)
        return 0;
    while (s[n] != '\0')
        ++n;
    return n;
}

} // namespace

void Prf(const u8* key, u32 key_len, const char* label, const u8* seed, u32 seed_len, u32 out_bits, u8* out)
{
    if (out == nullptr || out_bits == 0 || label == nullptr)
        return;
    if ((key == nullptr && key_len > 0) || (seed == nullptr && seed_len > 0))
        return;
    if ((out_bits & 7u) != 0u)
    {
        KLOG_ONCE_WARN_V("crypto/prf", "PRF out_bits not multiple of 8", out_bits);
        return;
    }
    const u32 out_bytes = out_bits / 8u;
    if (out_bytes > 256u * kSha1DigestBytes)
    {
        KLOG_ONCE_WARN_V("crypto/prf", "PRF out_bits exceeds 256-block limit", out_bits);
        return;
    }
    const u32 label_len = StringLen(label);

    // PRF input is `label || 0x00 || seed || counter(u8)`. Buffer
    // is bounded — labels are <= ~30 chars, seeds <= 76 bytes for
    // 802.11 PTK derivation. Use subtraction to avoid u32 wrap.
    u8 buf[256];
    ScopeWipe wipe_buf{buf, sizeof(buf)};
    if (seed_len > sizeof(buf) - 2u || label_len > sizeof(buf) - 2u - seed_len)
    {
        KLOG_ONCE_WARN_V("crypto/prf", "PRF input too long (seed_len)", seed_len);
        return;
    }
    for (u32 i = 0; i < label_len; ++i)
        buf[i] = static_cast<u8>(label[i]);
    buf[label_len] = 0;
    for (u32 i = 0; i < seed_len; ++i)
        buf[label_len + 1u + i] = seed[i];
    const u32 counter_off = label_len + 1u + seed_len;

    u32 produced = 0;
    u8 counter = 0;
    u8 mac[kSha1DigestBytes];
    ScopeWipe wipe_mac{mac, sizeof(mac)};
    while (produced < out_bytes)
    {
        buf[counter_off] = counter;
        HmacSha1(key, key_len, buf, counter_off + 1u, mac);
        const u32 take = (out_bytes - produced < kSha1DigestBytes) ? (out_bytes - produced) : kSha1DigestBytes;
        for (u32 i = 0; i < take; ++i)
            out[produced + i] = mac[i];
        produced += take;
        // The 256th block, the last one allowed, takes the counter back to zero.
        counter = static_cast<u8>(counter + 1u);
    }
}

void KdfSha256(const u8* key, u32 key_len, const char* label, const u8* context, u32 context_len, u32 out_bits, u8* out)
{
    // 802.11-2020 §12.7.1.7.5:
    //   KDF-Hash(K, label, context) =
    //     for i in 1..ceil(out_bits/256):
    //       result_i = HMAC-Hash(K, i || label || context || out_bits)
    //     result = result_1 || ... || result_n  truncated to out_bits.
    // The counter `i` is encoded as a 16-bit little-endian
    // integer; `out_bits` is also 16-bit little-endian.
    if (out == nullptr || out_bits == 0 || label == nullptr)
        return;
    if ((key == nullptr && key_len > 0) || (context == nullptr && context_len > 0))
        return;
    if ((out_bits & 7u) != 0u || out_bits > 0xFFFFu)
    {
        KLOG_ONCE_WARN_V("crypto/prf", "KDF out_bits invalid", out_bits);
        return;
    }
    const u32 label_len = StringLen(label);
    u32 produced = 0;
    const u32 out_bytes = out_bits / 8u;
    u16 i_le = 1;

    u8 buf[256];
    u8 mac[kSha256DigestBytes];
    ScopeWipe wipe_buf{buf, sizeof(buf)};
    ScopeWipe wipe_mac{mac, sizeof(mac)};
    if (context_len > sizeof(buf) - 4u || label_len > sizeof(buf) - 4u - context_len)
    {
        KLOG_ONCE_WARN_V("crypto/prf", "KDF input too long (context_len)", context_len);
        return;
    }
    while (produced < out_bytes)
    {
        u32 off = 0;
        buf[off++] = static_cast<u8>(i_le & 0xFFu);
        buf[off++] = static_cast<u8>((i_le >> 8) & 0xFFu);
        for (u32 k = 0; k < label_len; ++k)
            buf[off++] = static_cast<u8>(label[k]);
        for (u32 k = 0; k < context_len; ++k)
            buf[off++] = context[k];
        buf[off++] = static_cast<u8>(out_bits & 0xFFu);
        buf[off++] = static_cast<u8>((out_bits >> 8) & 0xFFu);

        HmacSha256(key, key_len, buf, off, mac);
        const u32 take = (out_bytes - produced < kSha256DigestBytes) ? (out_bytes - produced) : kSha256DigestBytes;
        for (u32 k = 0; k < take; ++k)
            out[produced + k] = mac[k];
        produced += take;
        ++i_le;
    }
}

void PrfSelfTest()
{
    // 802.11i Annex H test vector: PRF-512 with all-zero key,
    // label "prefix", data "Hi There" (a non-canonical vector
    // we construct synthetically — the real 802.11i Annex H
    // vectors are PTK-shaped and need full handshake setup).
    // Instead, validate algorithmic invariants: identical inputs
    // produce identical outputs; counter advancement is correct;
    // 8-byte multi-block output starts with the same 20 bytes as
    // a single-block 20-byte run.
    {
        const u8 key[20] = {0};
        u8 a[20];
        u8 b[40];
        Prf(key, 20, "test", reinterpret_cast<const u8*>("data"), 4, 160, a);
        Prf(key, 20, "test", reinterpret_cast<const u8*>("data"), 4, 320, b);
        for (u32 i = 0; i < 20; ++i)
            KASSERT(a[i] == b[i], "crypto/prf", "PRF prefix invariant broken (counter ≠ 0 first block)");
    }

    // Fixed known-answer vectors. The expected bytes come from an
    // independent implementation (Python hmac/hashlib), not from this code,
    // so a regression in the counter, label/seed layout, or truncation trips
    // here instead of agreeing with itself.
    //
    // PRF (802.11i HMAC-SHA1, 8-bit counter from 0, 0x00 after the label):
    // 384 bits = three SHA-1 blocks, last one used in full.
    {
        const u8 key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
        const u8 seed[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02};
        const u8 want[48] = {0x7b, 0x4a, 0x5a, 0x7e, 0xad, 0xdc, 0x02, 0xfa, 0x69, 0x8e, 0xd1, 0x1b,
                             0xf9, 0x11, 0x53, 0x66, 0x75, 0xb1, 0xd8, 0xbe, 0x6c, 0xe7, 0x5a, 0xda,
                             0xab, 0x7d, 0x6e, 0x7f, 0x5a, 0x62, 0x6b, 0xa3, 0xb1, 0x19, 0xa2, 0x16,
                             0x99, 0x1d, 0x41, 0x95, 0x0c, 0xe3, 0x83, 0x28, 0x56, 0xe6, 0x8e, 0x59};
        u8 got[48];
        Prf(key, 16, "Pairwise key expansion", seed, 8, 384, got);
        for (u32 i = 0; i < 48; ++i)
            KASSERT(got[i] == want[i], "crypto/prf", "PRF-384 known-answer mismatch");
    }
    // KDF-SHA256 (802.11-2020 12.7.1.7.5: 16-bit LE counter from 1, label,
    // context, 16-bit LE out_bits): 384 bits = two blocks, second truncated.
    {
        u8 key[32];
        for (u32 i = 0; i < 32; ++i)
            key[i] = 0x0B;
        u8 context[10];
        for (u32 i = 0; i < 10; ++i)
            context[i] = static_cast<u8>(i);
        const u8 want[48] = {0x80, 0xe2, 0xd5, 0x40, 0xea, 0xfc, 0x7e, 0x13, 0xd2, 0x94, 0x55, 0x77,
                             0xa7, 0x0e, 0xcd, 0xaf, 0x57, 0xb6, 0xf5, 0x26, 0x31, 0xd3, 0x49, 0xc2,
                             0x8f, 0x7d, 0x3c, 0x8a, 0x2a, 0x0f, 0x2a, 0x58, 0xa1, 0xdf, 0x8e, 0xf7,
                             0x7c, 0xc3, 0xb6, 0x53, 0x77, 0x1e, 0x28, 0x5d, 0xfd, 0x45, 0xc7, 0x35};
        u8 got[48];
        KdfSha256(key, 32, "SAE KCK and PMK", context, 10, 384, got);
        for (u32 i = 0; i < 48; ++i)
            KASSERT(got[i] == want[i], "crypto/prf", "KDF-SHA256-384 known-answer mismatch");
    }
}

} // namespace duetos::crypto

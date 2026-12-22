#pragma once

#include "crypto/block_loop.h"
#include "crypto/wipe.h"
#include "util/compiler.h"
#include "util/types.h"

/*
 * DuetOS — GHASH (NIST SP 800-38D 6.4), constant time, without tables or SIMD.
 *
 * GHASH multiplies in GF(2^128). The method is the one known as ctmul64 (T. Pornin, BearSSL): an ordinary 64-bit
 * integer multiplication gives a carry-less product if carries cannot reach the bits that are read. Each operand is
 * split into four parts that keep every fourth bit. The partial sums of one product are then at most 16, so a carry
 * can disturb only the three bits next to each position, and those are masked away.
 *
 * There is no secret-dependent branch or memory access. The one assumption is that a 64-bit multiplication takes the
 * same time for all operands, which holds for x86-64 and for current arm64 cores.
 *
 * Header-only: the block loop inlines into its caller. No allocation, no locks; an object belongs to one thread.
 */

namespace duetos::crypto
{

namespace ghash_detail
{

inline u64 LoadBe64(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v = (v << 8) | p[i];
    return v;
}

inline void StoreBe64(u8* p, u64 v)
{
    for (u32 i = 8; i-- > 0; v >>= 8)
        p[i] = static_cast<u8>(v);
}

/// Low 64 bits of the carry-less product of x and y.
DUETOS_NO_SANITIZE_WRAP inline u64 ClMulLow(u64 x, u64 y)
{
    constexpr u64 kEvery4th = 0x1111111111111111ULL;
    const u64 x0 = x & kEvery4th;
    const u64 x1 = x & (kEvery4th << 1);
    const u64 x2 = x & (kEvery4th << 2);
    const u64 x3 = x & (kEvery4th << 3);
    const u64 y0 = y & kEvery4th;
    const u64 y1 = y & (kEvery4th << 1);
    const u64 y2 = y & (kEvery4th << 2);
    const u64 y3 = y & (kEvery4th << 3);
    // Part i times part j lands on the bit positions (i + j) mod 4.
    const u64 z0 = (x0 * y0) ^ (x1 * y3) ^ (x2 * y2) ^ (x3 * y1);
    const u64 z1 = (x0 * y1) ^ (x1 * y0) ^ (x2 * y3) ^ (x3 * y2);
    const u64 z2 = (x0 * y2) ^ (x1 * y1) ^ (x2 * y0) ^ (x3 * y3);
    const u64 z3 = (x0 * y3) ^ (x1 * y2) ^ (x2 * y1) ^ (x3 * y0);
    return (z0 & kEvery4th) | (z1 & (kEvery4th << 1)) | (z2 & (kEvery4th << 2)) | (z3 & (kEvery4th << 3));
}

/// The bits of x in reverse order. Reversing both factors reverses their product, which gives the high half.
inline u64 ReverseBits(u64 x)
{
    x = ((x & 0x5555555555555555ULL) << 1) | ((x >> 1) & 0x5555555555555555ULL);
    x = ((x & 0x3333333333333333ULL) << 2) | ((x >> 2) & 0x3333333333333333ULL);
    x = ((x & 0x0F0F0F0F0F0F0F0FULL) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL);
    x = ((x & 0x00FF00FF00FF00FFULL) << 8) | ((x >> 8) & 0x00FF00FF00FF00FFULL);
    x = ((x & 0x0000FFFF0000FFFFULL) << 16) | ((x >> 16) & 0x0000FFFF0000FFFFULL);
    return (x << 32) | (x >> 32);
}

} // namespace ghash_detail

/// One GHASH computation under the subkey H = E_K(0^128). Key-derived state is wiped on destruction.
class Ghash
{
  public:
    explicit Ghash(const u8 h[16])
    {
        m_h_hi = ghash_detail::LoadBe64(h);
        m_h_lo = ghash_detail::LoadBe64(h + 8);
        m_h_mid = m_h_hi ^ m_h_lo;
        m_h_hi_rev = ghash_detail::ReverseBits(m_h_hi);
        m_h_lo_rev = ghash_detail::ReverseBits(m_h_lo);
        m_h_mid_rev = m_h_hi_rev ^ m_h_lo_rev;
    }
    ~Ghash() { VolatileZero(this, sizeof(*this)); }
    Ghash(const Ghash&) = delete;
    Ghash& operator=(const Ghash&) = delete;

    /// Absorb `n` bytes; a last partial block is filled up with zeros, as GCM does after the additional data and
    /// after the ciphertext.
    void Update(const u8* data, u32 n)
    {
        u32 off = 0;
        for (; HasFullBlock(off, n, 16); off += 16)
            Block(ghash_detail::LoadBe64(data + off), ghash_detail::LoadBe64(data + off + 8));
        if (off < n)
        {
            u8 padded[16] = {};
            const ScopeWipe wipe_padded{padded, sizeof(padded)};
            for (u32 i = 0; i < n - off; ++i)
                padded[i] = data[off + i];
            Block(ghash_detail::LoadBe64(padded), ghash_detail::LoadBe64(padded + 8));
        }
    }

    /// Absorb the closing length block and write the hash.
    void Finish(u64 aad_bytes, u64 data_bytes, u8 out[16])
    {
        Block(aad_bytes * 8, data_bytes * 8);
        ghash_detail::StoreBe64(out, m_y_hi);
        ghash_detail::StoreBe64(out + 8, m_y_lo);
    }

  private:
    /// Y = (Y xor X) * H.
    void Block(u64 x_hi, u64 x_lo)
    {
        using ghash_detail::ClMulLow;
        using ghash_detail::ReverseBits;
        const u64 hi = m_y_hi ^ x_hi;
        const u64 lo = m_y_lo ^ x_lo;
        const u64 hi_rev = ReverseBits(hi);
        const u64 lo_rev = ReverseBits(lo);

        // Karatsuba: three products for the low halves, three on reversed operands for the high halves.
        const u64 ll = ClMulLow(lo, m_h_lo);
        const u64 hh = ClMulLow(hi, m_h_hi);
        const u64 mid = ClMulLow(hi ^ lo, m_h_mid) ^ ll ^ hh;
        const u64 ll_rev = ClMulLow(lo_rev, m_h_lo_rev);
        const u64 hh_rev = ClMulLow(hi_rev, m_h_hi_rev);
        const u64 mid_rev = ClMulLow(hi_rev ^ lo_rev, m_h_mid_rev) ^ ll_rev ^ hh_rev;

        // The 255-bit product, v3 highest.
        u64 v0 = ll;
        u64 v1 = (ReverseBits(ll_rev) >> 1) ^ mid;
        u64 v2 = hh ^ (ReverseBits(mid_rev) >> 1);
        u64 v3 = ReverseBits(hh_rev) >> 1;

        // GCM numbers bits from the other end, which leaves the product one bit too low.
        v3 = (v3 << 1) | (v2 >> 63);
        v2 = (v2 << 1) | (v1 >> 63);
        v1 = (v1 << 1) | (v0 >> 63);
        v0 = v0 << 1;

        // Reduce by x^128 + x^7 + x^2 + x + 1, one word at a time.
        v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
        v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
        v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
        v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
        m_y_hi = v3;
        m_y_lo = v2;
    }

    u64 m_h_hi;
    u64 m_h_lo;
    u64 m_h_mid;
    u64 m_h_hi_rev;
    u64 m_h_lo_rev;
    u64 m_h_mid_rev;
    u64 m_y_hi = 0;
    u64 m_y_lo = 0;
};

} // namespace duetos::crypto

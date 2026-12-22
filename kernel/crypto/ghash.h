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
 *
 * Bits are shifted out of unsigned words on purpose, so the functions that do it carry DUETOS_NO_SANITIZE_UWRAP
 * for the x86_64-debug-san preset.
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

DUETOS_NO_SANITIZE_UWRAP inline void StoreBe64(u8* p, u64 v)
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
DUETOS_NO_SANITIZE_UWRAP inline u64 ReverseBits(u64 x)
{
    x = ((x & 0x5555555555555555ULL) << 1) | ((x >> 1) & 0x5555555555555555ULL);
    x = ((x & 0x3333333333333333ULL) << 2) | ((x >> 2) & 0x3333333333333333ULL);
    x = ((x & 0x0F0F0F0F0F0F0F0FULL) << 4) | ((x >> 4) & 0x0F0F0F0F0F0F0F0FULL);
    x = ((x & 0x00FF00FF00FF00FFULL) << 8) | ((x >> 8) & 0x00FF00FF00FF00FFULL);
    x = ((x & 0x0000FFFF0000FFFFULL) << 16) | ((x >> 16) & 0x0000FFFF0000FFFFULL);
    return (x << 32) | (x >> 32);
}

} // namespace ghash_detail

/// One GHASH computation under the subkey H = E_K(0^128). Key-derived state, the block intermediates included, is
/// kept in the object and wiped on destruction. Copies in registers, compiler spills (many under -O0 with UBSan) and
/// the frames of the helpers are out of reach of C++ and are not wiped.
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
    ~Ghash()
    {
        // Word by word: every member is a u64, and a byte-wise wipe of this many shows on short records.
        static_assert(sizeof(Ghash) % sizeof(u64) == 0 && alignof(Ghash) == alignof(u64));
        volatile u64* words = reinterpret_cast<volatile u64*>(this);
        for (u32 i = 0; i < sizeof(Ghash) / sizeof(u64); ++i)
            words[i] = 0;
    }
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
    /// Intermediates of Block. A member so that one wipe per object covers them; a wipe per block costs speed.
    struct Scratch
    {
        u64 hi, lo, hi_rev, lo_rev;
        u64 ll, hh, mid, ll_rev, hh_rev, mid_rev;
        u64 v0, v1, v2, v3;
    };

    /// Y = (Y xor X) * H.
    DUETOS_NO_SANITIZE_UWRAP void Block(u64 x_hi, u64 x_lo)
    {
        using ghash_detail::ClMulLow;
        using ghash_detail::ReverseBits;
        Scratch& s = m_scratch;
        s.hi = m_y_hi ^ x_hi;
        s.lo = m_y_lo ^ x_lo;
        s.hi_rev = ReverseBits(s.hi);
        s.lo_rev = ReverseBits(s.lo);

        // Karatsuba: three products for the low halves, three on reversed operands for the high halves.
        s.ll = ClMulLow(s.lo, m_h_lo);
        s.hh = ClMulLow(s.hi, m_h_hi);
        s.mid = ClMulLow(s.hi ^ s.lo, m_h_mid) ^ s.ll ^ s.hh;
        s.ll_rev = ClMulLow(s.lo_rev, m_h_lo_rev);
        s.hh_rev = ClMulLow(s.hi_rev, m_h_hi_rev);
        s.mid_rev = ClMulLow(s.hi_rev ^ s.lo_rev, m_h_mid_rev) ^ s.ll_rev ^ s.hh_rev;

        // The 255-bit product, v3 highest.
        s.v0 = s.ll;
        s.v1 = (ReverseBits(s.ll_rev) >> 1) ^ s.mid;
        // The call stands first: -O0 would otherwise park a copy of hh on the stack around it.
        s.v2 = (ReverseBits(s.mid_rev) >> 1) ^ s.hh;
        s.v3 = ReverseBits(s.hh_rev) >> 1;

        // GCM numbers bits from the other end, which leaves the product one bit too low.
        s.v3 = (s.v3 << 1) | (s.v2 >> 63);
        s.v2 = (s.v2 << 1) | (s.v1 >> 63);
        s.v1 = (s.v1 << 1) | (s.v0 >> 63);
        s.v0 = s.v0 << 1;

        // Reduce by x^128 + x^7 + x^2 + x + 1, one word at a time.
        s.v2 ^= s.v0 ^ (s.v0 >> 1) ^ (s.v0 >> 2) ^ (s.v0 >> 7);
        s.v1 ^= (s.v0 << 63) ^ (s.v0 << 62) ^ (s.v0 << 57);
        s.v3 ^= s.v1 ^ (s.v1 >> 1) ^ (s.v1 >> 2) ^ (s.v1 >> 7);
        s.v2 ^= (s.v1 << 63) ^ (s.v1 << 62) ^ (s.v1 << 57);
        m_y_hi = s.v3;
        m_y_lo = s.v2;
    }

    u64 m_h_hi;
    u64 m_h_lo;
    u64 m_h_mid;
    u64 m_h_hi_rev;
    u64 m_h_lo_rev;
    u64 m_h_mid_rev;
    u64 m_y_hi = 0;
    u64 m_y_lo = 0;
    Scratch m_scratch = {};
};

} // namespace duetos::crypto

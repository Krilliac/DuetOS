#pragma once

#include "util/types.h"

namespace duetos::crypto
{

#if defined(DUETOS_WIPE_HOST_COUNT)
/// Host tests only: how many bytes were asked to be wiped, and how many stores
/// that took.
inline u64 g_wipeHostBytes = 0;
inline u64 g_wipeHostStores = 0;
#define DUETOS_WIPE_COUNT(counter, n) ((counter) += (n))
#else
#define DUETOS_WIPE_COUNT(counter, n) ((void)0)
#endif

#if defined(__GNUC__) || defined(__clang__)
/// The wiped buffer is an array of bytes or 32-bit words; may_alias keeps the
/// 8-byte store into it defined.
typedef u64 __attribute__((__may_alias__)) WipeWord;
#else
typedef u64 WipeWord; // MSVC does no type-based alias analysis
#endif

/// Wipe `len` bytes of sensitive memory through a volatile pointer so
/// the compiler cannot dead-store eliminate the zeroing. The aligned middle is
/// written eight bytes at a time: a volatile byte loop is never merged by the
/// compiler, and hashes and curves wipe on their hot paths.
inline void VolatileZero(void* ptr, u64 len)
{
    if (ptr == nullptr || len == 0)
        return;
    DUETOS_WIPE_COUNT(g_wipeHostBytes, len);
    volatile u8* p = static_cast<volatile u8*>(ptr);
    u64 left = len;
    for (; left != 0 && (reinterpret_cast<uptr>(p) & 7u) != 0; --left)
    {
        *p++ = 0;
        DUETOS_WIPE_COUNT(g_wipeHostStores, 1);
    }
    volatile WipeWord* words = reinterpret_cast<volatile WipeWord*>(p);
    for (; left >= 8; left -= 8)
    {
        *words++ = 0;
        DUETOS_WIPE_COUNT(g_wipeHostStores, 1);
    }
    p = reinterpret_cast<volatile u8*>(words);
    for (; left != 0; --left)
    {
        *p++ = 0;
        DUETOS_WIPE_COUNT(g_wipeHostStores, 1);
    }
}

/// Compiler optimization barrier for a single byte. Prevents the optimizer from
/// proving properties about a mask or accumulator and re-introducing secret-
/// dependent branches or short-circuiting.
inline u8 ConstTimeBarrierU8(u8 v)
{
    volatile u8 tmp = v;
    return tmp;
}

/// Compiler optimization barrier for a 64-bit word.
inline u64 ConstTimeBarrierU64(u64 v)
{
    volatile u64 tmp = v;
    return tmp;
}

/// Constant-time byte comparison: returns true iff a[0..len) == b[0..len).
/// Uses a volatile-barrier XOR accumulator with no early exit.
inline bool ConstTimeEqual(const u8* a, const u8* b, u64 len)
{
    if (len == 0)
        return true;
    if (a == nullptr || b == nullptr)
        return false;
    u8 diff = 0;
    for (u64 i = 0; i < len; ++i)
        diff = static_cast<u8>(diff | static_cast<u8>(a[i] ^ b[i]));
    return ConstTimeBarrierU8(diff) == 0;
}

/// Constant-time all-zero test: returns true iff every byte in a[0..len) is 0.
inline bool ConstTimeIsZero(const u8* a, u64 len)
{
    if (len == 0)
        return true;
    if (a == nullptr)
        return false;
    u8 acc = 0;
    for (u64 i = 0; i < len; ++i)
        acc = static_cast<u8>(acc | a[i]);
    return ConstTimeBarrierU8(acc) == 0;
}

/// Constant-time byte equality mask: returns 0xFF if a == b, else 0x00.
inline u8 ConstTimeByteEqMask(u8 a, u8 b)
{
    u8 x = static_cast<u8>(a ^ b);
    x = static_cast<u8>(x | static_cast<u8>(x >> 4));
    x = static_cast<u8>(x | static_cast<u8>(x >> 2));
    x = static_cast<u8>(x | static_cast<u8>(x >> 1));
    const u8 is_neq = static_cast<u8>(x & 1u);
    // is_neq - 1 modulo 256, written without a subtraction that wraps.
    return ConstTimeBarrierU8(static_cast<u8>(is_neq + 0xFFu));
}

/// Constant-time select: returns `a` when `mask == 0xFF`, `b` when `mask == 0x00`.
inline u8 ConstTimeSelectU8(u8 mask, u8 a, u8 b)
{
    const u8 m = ConstTimeBarrierU8(mask);
    return static_cast<u8>((a & m) | (b & static_cast<u8>(~m)));
}

/// Constant-time select for 64-bit words: `mask` must be all-1s or all-0s.
inline u64 ConstTimeSelectU64(u64 mask, u64 a, u64 b)
{
    const u64 m = ConstTimeBarrierU64(mask);
    return (a & m) | (b & ~m);
}

/// Constant-time conditional copy: overwrites dst[0..len) with src[0..len)
/// when `mask == 0xFF`, leaves dst unchanged when `mask == 0x00`.
inline void ConstTimeCopy(u8 mask, u8* dst, const u8* src, u64 len)
{
    if (dst == nullptr || src == nullptr || len == 0)
        return;
    const u8 m = ConstTimeBarrierU8(mask);
    for (u64 i = 0; i < len; ++i)
        dst[i] = static_cast<u8>((src[i] & m) | (dst[i] & static_cast<u8>(~m)));
}

/// RAII scope guard that scrubs `len` bytes starting at `ptr` on exit,
/// covering normal return and early error exits alike.
struct ScopeWipe
{
    void* ptr;
    u64 len;

    constexpr ScopeWipe(void* p, u64 l) : ptr(p), len(l) {}
    ~ScopeWipe() { VolatileZero(ptr, len); }

    ScopeWipe(const ScopeWipe&) = delete;
    ScopeWipe& operator=(const ScopeWipe&) = delete;
};

} // namespace duetos::crypto

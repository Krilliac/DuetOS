#pragma once

#include "util/types.h"

namespace duetos::crypto
{

/// Wipe `len` bytes of sensitive memory through a volatile pointer so
/// the compiler cannot dead-store eliminate the zeroing.
inline void VolatileZero(void* ptr, u64 len)
{
    if (ptr == nullptr || len == 0)
        return;
    volatile u8* p = static_cast<volatile u8*>(ptr);
    for (u64 i = 0; i < len; ++i)
        p[i] = 0;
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

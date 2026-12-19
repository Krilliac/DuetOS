// DuetOS fuzz harness helpers: input cursor, sliced byte-stream
// transport, trap-on-violation assert and an optimiser-proof Touch.
//
// Header-only. Used by the harnesses added with the L14 lane
// (fuzz_http, fuzz_smb2, fuzz_quic, fuzz_mdns, fuzz_uefi_elf,
// fuzz_drsh_wire). Thread affinity: none; every object is plain data
// owned by the calling LLVMFuzzerTestOneInput.
#pragma once

#include "util/types.h"

#include <cstring>

// A violated harness invariant must be a hard crash libFuzzer records
// as an artifact, never a return value the gate can ignore.
#define FUZZ_ASSERT(x)                                                                                                 \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(x))                                                                                                      \
            __builtin_trap();                                                                                          \
    } while (0)

namespace fuzzin
{

// Reads fuzz bytes front to back; reads past the end yield zeros.
struct Cursor
{
    const duetos::u8* p;
    duetos::usize n;

    duetos::u8 U8()
    {
        if (n == 0)
            return 0;
        const duetos::u8 v = *p;
        ++p;
        --n;
        return v;
    }
    duetos::u16 U16()
    {
        const duetos::u16 lo = U8();
        return static_cast<duetos::u16>(lo | (static_cast<duetos::u16>(U8()) << 8));
    }
    // Hands out up to `want` bytes; returns how many were available.
    duetos::usize Take(duetos::usize want, const duetos::u8** out)
    {
        const duetos::usize k = want < n ? want : n;
        *out = p;
        p += k;
        n -= k;
        return k;
    }
};

// Serves `p[0..n)` in fuzz-chosen slice sizes (1..256, from `sched`)
// with an optional injected transport error once `pos >= fail_at`
// (fail_at < 0 disables it).
struct SliceStream
{
    const duetos::u8* p;
    duetos::usize n;
    duetos::usize pos;
    duetos::u8 sched[4];
    duetos::u32 idx;
    duetos::i64 fail_at;
};

inline duetos::i64 SliceRead(void* ctx, duetos::u8* buf, duetos::u32 len)
{
    auto* s = static_cast<SliceStream*>(ctx);
    if (s->fail_at >= 0 && s->pos >= static_cast<duetos::usize>(s->fail_at))
        return -1;
    if (s->pos >= s->n)
        return 0;
    duetos::usize k = s->n - s->pos;
    const duetos::usize step = static_cast<duetos::usize>(s->sched[s->idx++ & 3u]) + 1u;
    if (k > step)
        k = step;
    if (k > len)
        k = len;
    std::memcpy(buf, s->p + s->pos, k);
    s->pos += k;
    return static_cast<duetos::i64>(k);
}

inline duetos::i64 SinkWrite(void*, const duetos::u8*, duetos::u32 len)
{
    return static_cast<duetos::i64>(len);
}

// Reads every byte so ASan sees an out-of-range pointer/length pair.
inline void Touch(const void* p, duetos::usize n)
{
    static volatile duetos::u8 sink;
    for (duetos::usize i = 0; i < n; ++i)
        sink = static_cast<const duetos::u8*>(p)[i];
}

} // namespace fuzzin

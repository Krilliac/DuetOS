// SPDX-License-Identifier: MIT
//
// Hosted regression tests for deep-pass findings B57 and B56
// (kernel/diag/bsod.cpp, kernel/mm/kheap.cpp).
//
// B57:
// The BSOD backtrace validated only `rbp` before reading both [rbp] and
// [rbp + 8]. At the outermost frame of an arena kernel stack RBP sits at
// `top - 8`, so [rbp + 8] is the first quad of the next slot's guard page:
// the BSOD faulted there and re-entered the trap path as a bogus stack
// overflow, burying the real stop.
//
// DrawBacktrace is compiled verbatim from bsod.cpp (host_kernel_function).
// The fake stack slot is an exactly sized heap block, so under ASan any read
// one quad past its top (the "guard page") aborts the test. The fake
// KernelStackUsableRangeOf reports that block as the slot; the fake
// PlausibleStackPointer accepts any aligned address in the block or the
// quad just past it, the way the real one accepts any higher-half address.
//
// B56: the BSOD memory line called the blocking KernelHeapStatsRead; a CPU
// the panic NMI-halted while it held the heap lock left a black screen. The
// BSOD now calls KernelHeapStatsTryRead, compiled verbatim from kheap.cpp
// here against a fake bounded try-acquire: Timeout / Deadlock must return false
// without touching the output, and a successful read must skip the
// route-cache stats (they take each cache's own lock) and release the lock.

#include "host_test_helper.h"

#include "mm/kheap.h"
#include "sync/spinlock.h"
#include "util/types.h"

#include <cstring>
#include <string>
#include <vector>

namespace
{
duetos::u64 g_slot_lo = 0;
duetos::u64 g_slot_hi = 0;
bool g_slot_is_arena = true;
std::vector<std::string> g_drawn;
// Fake heap-lock state for the B56 try-read.
duetos::core::ErrorCode g_try_error = duetos::core::ErrorCode::Timeout;
bool g_try_fails = false;
int g_try_calls = 0;
int g_releases = 0;
int g_collect_calls = 0;
bool g_collect_routes = true;
} // namespace

namespace duetos::sync
{
core::Result<IrqFlags> SpinLockTryAcquireFor(SpinLock&, u32)
{
    ++g_try_calls;
    if (g_try_fails)
        return core::Err{g_try_error};
    return IrqFlags{0x202};
}
void SpinLockRelease(SpinLock&, IrqFlags flags)
{
    EXPECT_EQ(flags.rflags, 0x202u);
    ++g_releases;
}
} // namespace duetos::sync

namespace duetos::mm
{
namespace
{
sync::SpinLock g_kheap_lock{};
KernelHeapStats CollectHeapStatsLocked(bool include_route_caches)
{
    ++g_collect_calls;
    g_collect_routes = include_route_caches;
    KernelHeapStats s{};
    s.used_bytes = 4096;
    return s;
}
} // namespace
#include "w3eg3_kheap_try_read.inc"
} // namespace duetos::mm

namespace duetos::core
{
struct SymbolEntry
{
    u64 addr;
    const char* name;
};
struct SymbolResolution
{
    const SymbolEntry* entry;
    u64 offset;
};
bool ResolveAddress(u64, SymbolResolution*)
{
    return false;
}
} // namespace duetos::core

namespace duetos::mm
{
bool KernelStackUsableRangeOf(u64 va, u64* out_lo, u64* out_hi)
{
    if (!g_slot_is_arena || va < g_slot_lo || va >= g_slot_hi)
        return false;
    *out_lo = g_slot_lo;
    *out_hi = g_slot_hi;
    return true;
}
} // namespace duetos::mm

namespace duetos::diag
{
namespace
{
constexpr u32 kGlyphW = 8;
constexpr u32 kLineH = 12;

u32 DrawString(u32, u32, const char* s, u32, u32)
{
    g_drawn.emplace_back(s);
    return static_cast<u32>(std::strlen(s));
}
u32 DrawDecU32(u32 x, u32, u32, u32, u32)
{
    return x + kGlyphW;
}
void DrawHex64(u32, u32, u64 v, u32, u32)
{
    g_drawn.push_back("hex:" + std::to_string(v));
}

// The real check accepts any aligned higher-half address that is not a
// guard page; the fake accepts the block and the quad just past it, so
// only the slot bound (not the plausibility test) can stop the walk there.
bool PlausibleStackPointer(u64 addr)
{
    return addr != 0 && (addr & 7) == 0 && addr >= g_slot_lo && addr <= g_slot_hi;
}

#include "w3eg3_bsod_draw_backtrace.inc"

} // namespace
} // namespace duetos::diag

namespace
{
using namespace duetos;

bool Drew(const char* s)
{
    for (const auto& d : g_drawn)
    {
        if (d == s)
            return true;
    }
    return false;
}

// Outermost frame at `top - 8`: [rbp] is the slot's last quad, [rbp + 8]
// would be the next slot's guard page.
void TestOutermostFrameStopsAtSlotTop()
{
    constexpr usize kQuads = 8;
    u64* slot = new u64[kQuads];
    for (usize i = 0; i < kQuads; ++i)
        slot[i] = 0;
    g_slot_lo = reinterpret_cast<u64>(slot);
    g_slot_hi = reinterpret_cast<u64>(slot + kQuads);
    g_slot_is_arena = true;
    g_drawn.clear();

    // Frame 0 at slot[2] links to frame 1 at slot[7] (= top - 8).
    slot[2] = reinterpret_cast<u64>(&slot[7]);
    slot[3] = 0xFFFFFFFF80001234ull; // frame 0 return address
    slot[7] = 0x1111;                // saved rbp of the outermost frame

    const u32 y = diag::DrawBacktrace(0, 0, reinterpret_cast<u64>(&slot[2]), 8, 0, 0);
    EXPECT_TRUE(y > 0);
    EXPECT_TRUE(Drew("hex:18446744071562072628")); // 0xFFFFFFFF80001234: frame 0 rendered
    EXPECT_TRUE(Drew("[end of chain - frame outside stack bounds]"));
    delete[] slot;
}

// Not an arena stack (boot stack, IST): no slot range, so each quad must
// pass the plausibility test on its own; [rbp + 8] failing it ends the walk.
void TestNonArenaChecksRbpPlus8()
{
    constexpr usize kQuads = 4;
    u64* stack = new u64[kQuads];
    for (usize i = 0; i < kQuads; ++i)
        stack[i] = 0;
    g_slot_lo = reinterpret_cast<u64>(stack);
    // The plausible window ends one quad early: [rbp + 8] is outside it.
    g_slot_hi = reinterpret_cast<u64>(stack + kQuads - 1);
    g_slot_is_arena = false;
    g_drawn.clear();

    (void)diag::DrawBacktrace(0, 0, reinterpret_cast<u64>(&stack[kQuads - 1]), 8, 0, 0);
    EXPECT_TRUE(Drew("[end of chain]"));
    EXPECT_FALSE(Drew("hex:0"));
    delete[] stack;
}

// A healthy two-frame chain inside the slot still renders both frames.
void TestHealthyChainRenders()
{
    constexpr usize kQuads = 16;
    u64* slot = new u64[kQuads];
    for (usize i = 0; i < kQuads; ++i)
        slot[i] = 0;
    g_slot_lo = reinterpret_cast<u64>(slot);
    g_slot_hi = reinterpret_cast<u64>(slot + kQuads);
    g_slot_is_arena = true;
    g_drawn.clear();

    slot[2] = reinterpret_cast<u64>(&slot[6]);
    slot[3] = 0xA1;
    slot[6] = reinterpret_cast<u64>(&slot[12]);
    slot[7] = 0xA2;
    slot[12] = reinterpret_cast<u64>(&slot[1]); // stops climbing
    slot[13] = 0xA3;

    (void)diag::DrawBacktrace(0, 0, reinterpret_cast<u64>(&slot[2]), 8, 0, 0);
    EXPECT_TRUE(Drew("hex:161"));
    EXPECT_TRUE(Drew("hex:162"));
    EXPECT_TRUE(Drew("hex:163"));
    EXPECT_TRUE(Drew("[chain stopped climbing]"));
    delete[] slot;
}

void TestHeapTryReadNeverBlocks()
{
    for (const core::ErrorCode err : {core::ErrorCode::Timeout, core::ErrorCode::Deadlock})
    {
        g_try_fails = true;
        g_try_error = err;
        g_try_calls = 0;
        g_releases = 0;
        g_collect_calls = 0;
        mm::KernelHeapStats out{};
        out.used_bytes = 0xABCD;
        EXPECT_FALSE(mm::KernelHeapStatsTryRead(&out));
        EXPECT_EQ(g_try_calls, 1);
        EXPECT_EQ(g_collect_calls, 0); // no walk of a list the holder may be mid-update on
        EXPECT_EQ(g_releases, 0);
        EXPECT_EQ(out.used_bytes, 0xABCDu);
    }

    g_try_fails = false;
    g_try_calls = 0;
    g_releases = 0;
    g_collect_calls = 0;
    mm::KernelHeapStats out{};
    EXPECT_TRUE(mm::KernelHeapStatsTryRead(&out));
    EXPECT_EQ(out.used_bytes, 4096u);
    EXPECT_EQ(g_collect_calls, 1);
    EXPECT_FALSE(g_collect_routes);
    EXPECT_EQ(g_releases, 1);
    EXPECT_FALSE(mm::KernelHeapStatsTryRead(nullptr));
}

} // namespace

int main()
{
    TestHeapTryReadNeverBlocks();
    TestOutermostFrameStopsAtSlotTop();
    TestNonArenaChecksRbpPlus8();
    TestHealthyChainRenders();
    return duetos_host_test::finish_main("diag_bsod_backtrace_g3");
}

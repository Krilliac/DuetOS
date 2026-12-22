// Covers: kernel/crypto/ghash.h. The intermediates of one block multiplication are functions of the subkey H, so
// none of them may still be readable once the Ghash object is gone. GHASH runs here on a stack of its own, which is
// an ordinary array afterwards and is searched for the values. Built without optimisation, so that every named local
// has a stack slot, and without sanitizers, whose checks make the compiler park temporaries on the stack. So this
// shows that no named storage keeps a value, not that the compiler never made a copy.

#include <cstdio>

#if defined(__linux__) && defined(__clang__)

#include "host_test_helper.h"

#include "crypto/ghash.h"

#include <ucontext.h>

#include <cstring>

namespace
{

using duetos::u32;
using duetos::u64;
using duetos::u8;

alignas(16) u8 g_stack[64 * 1024];
u8 g_key[16];
u8 g_data[16];
u8 g_hash[16];
constexpr u64 kSentinel = 0x5E17AB1E0DDBA11ULL;

void RunGhash()
{
    volatile u64 sentinel = kSentinel;
    (void)sentinel;
    duetos::crypto::Ghash ghash{g_key};
    ghash.Update(g_data, sizeof(g_data));
}

bool OnStack(u64 value)
{
    for (u32 off = 0; off + sizeof(value) <= sizeof(g_stack); ++off)
        if (std::memcmp(g_stack + off, &value, sizeof(value)) == 0)
            return true;
    return false;
}

struct Wide
{
    u64 lo;
    u64 hi;
};

Wide ClMul(u64 a, u64 b)
{
    Wide r{0, 0};
    for (u32 i = 0; i < 64; ++i)
    {
        if (((a >> i) & 1u) == 0)
            continue;
        r.lo ^= b << i;
        if (i != 0)
            r.hi ^= b >> (64 - i);
    }
    return r;
}

struct Product
{
    u64 ll;
    u64 hh;
    u64 v1; // after the first reduction step
    u64 yHi;
    u64 yLo;
};

// X * H as SP 800-38D defines it, keeping the three words the kernel's version computes on the way.
Product Multiply(u64 xHi, u64 xLo, u64 hHi, u64 hLo)
{
    const Wide low = ClMul(xLo, hLo);
    const Wide high = ClMul(xHi, hHi);
    const Wide crossA = ClMul(xHi, hLo);
    const Wide crossB = ClMul(xLo, hHi);
    u64 v0 = low.lo;
    u64 v1 = low.hi ^ crossA.lo ^ crossB.lo;
    u64 v2 = high.lo ^ crossA.hi ^ crossB.hi;
    u64 v3 = high.hi;
    v3 = (v3 << 1) | (v2 >> 63);
    v2 = (v2 << 1) | (v1 >> 63);
    v1 = (v1 << 1) | (v0 >> 63);
    v0 = v0 << 1;
    v2 ^= v0 ^ (v0 >> 1) ^ (v0 >> 2) ^ (v0 >> 7);
    v1 ^= (v0 << 63) ^ (v0 << 62) ^ (v0 << 57);
    v3 ^= v1 ^ (v1 >> 1) ^ (v1 >> 2) ^ (v1 >> 7);
    v2 ^= (v1 << 63) ^ (v1 << 62) ^ (v1 << 57);
    return {low.lo, high.lo, v1, v3, v2};
}

} // namespace

#endif

int main()
{
#if defined(__linux__) && defined(__clang__)
    for (u32 i = 0; i < 16; ++i)
    {
        g_key[i] = static_cast<u8>(0x3D + i * 29);
        g_data[i] = static_cast<u8>(0xC1 + i * 53);
    }
    using duetos::crypto::ghash_detail::LoadBe64;
    const u64 hHi = LoadBe64(g_key);
    const u64 hLo = LoadBe64(g_key + 8);
    const Product block = Multiply(LoadBe64(g_data), LoadBe64(g_data + 8), hHi, hLo);

    // The reference must agree with the kernel on the result, or the values searched for mean nothing.
    const Product last = Multiply(block.yHi, block.yLo ^ 128u, hHi, hLo);
    duetos::crypto::Ghash check{g_key};
    check.Update(g_data, sizeof(g_data));
    check.Finish(0, sizeof(g_data), g_hash);
    EXPECT_EQ(LoadBe64(g_hash), last.yHi);
    EXPECT_EQ(LoadBe64(g_hash + 8), last.yLo);

    ucontext_t back{};
    ucontext_t run{};
    EXPECT_EQ(getcontext(&run), 0);
    run.uc_stack.ss_sp = g_stack;
    run.uc_stack.ss_size = sizeof(g_stack);
    run.uc_link = &back;
    makecontext(&run, RunGhash, 0);
    EXPECT_EQ(swapcontext(&back, &run), 0);

    EXPECT_TRUE(OnStack(kSentinel)); // the search sees that stack
    EXPECT_FALSE(OnStack(block.ll));
    EXPECT_FALSE(OnStack(block.hh));
    EXPECT_FALSE(OnStack(block.v1));
    return ::duetos_host_test::finish_main("ghash_wipe");
#else
    std::printf("SKIPPED: needs clang and ucontext\n");
    return 77;
#endif
}

#include "proc/debug_access_policy.h"

#include <cstdint>
#include <cstdio>

using duetos::core::AuthorityWithin;
using duetos::core::DebugAccessAllowed;

namespace
{
int g_failures = 0;
#define CHECK(cond)                                                                                                    \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d CHECK(%s) failed\n", __FILE__, __LINE__, #cond);                               \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

constexpr std::uint64_t Bit(unsigned n)
{
    return 1ULL << n;
}
// Bit numbers are arbitrary here: the policy is bit-agnostic.
constexpr std::uint64_t kDebug = Bit(7);
constexpr std::uint64_t kFsRead = Bit(2);
constexpr std::uint64_t kSpawn = Bit(4);
constexpr std::uint64_t kDiag = Bit(9);
constexpr std::uint64_t kAll = (Bit(14) - 1) & ~1ULL;
} // namespace

int main()
{
    const std::uint64_t dev = kFsRead | kSpawn | kDebug;
    // Reported escalation: developer debugger vs CapSetTrusted target.
    CHECK(!DebugAccessAllowed(dev, dev, kAll, kAll, kDebug));
    // Weaker target is fine.
    CHECK(DebugAccessAllowed(dev, dev, kFsRead, kFsRead, kDebug));
    // Equal authority is fine.
    CHECK(DebugAccessAllowed(dev, dev, dev, dev, kDebug));
    // Trusted debugger may debug anything.
    CHECK(DebugAccessAllowed(kAll, kAll, dev, kAll, kDebug));
    // Effective subset but a wider ceiling is refused (latent lease headroom).
    CHECK(!DebugAccessAllowed(dev, dev, kFsRead, kFsRead | kDiag, kDebug));
    // Caller without the Debug bit is refused; so is a zero debug bit.
    CHECK(!DebugAccessAllowed(kFsRead, kAll, kFsRead, kFsRead, kDebug));
    CHECK(!DebugAccessAllowed(dev, dev, kFsRead, kFsRead, 0));
    static_assert(!DebugAccessAllowed(kFsRead | kSpawn | kDebug, kFsRead | kSpawn | kDebug, kAll, kAll, kDebug));
    static_assert(DebugAccessAllowed(kAll, kAll, kFsRead, kFsRead, kDebug));
    // A creator controls its own child on the subset rule alone, without the
    // debug bit; a child that outgrew its creator is out of reach.
    CHECK(AuthorityWithin(kFsRead | kSpawn, kFsRead | kSpawn, kFsRead, kFsRead));
    CHECK(!AuthorityWithin(kFsRead, kFsRead, kFsRead | kDiag, kFsRead | kDiag));
    CHECK(!AuthorityWithin(kFsRead, kFsRead, kFsRead, kFsRead | kDiag));
    if (g_failures == 0)
        std::puts("test_debug_access_policy: PASS");
    return g_failures == 0 ? 0 : 1;
}

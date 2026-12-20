// L08 fix cycle 1: the decisions behind the native syscall path's CFG and stack-pivot
// checks (security/guard_syscall_checks.h, run verbatim by kernel/syscall/syscall.cpp).
//   - ThreadCreateCfgDenied: kernel32!CreateThread enters through an in-module trampoline
//     (rdi) and announces the caller's real start in r10 with the r8 magic; the real start
//     is validated against the GuardCF table. Pre-fix only rdi was validated, and the
//     trampoline is outside the main image, so every CreateThread was admitted.
//   - UserEntryCfgDenied: enforce flag, Covers gate, rule verdict (fiber start, APC
//     routine and SET_CONTEXT RIP use it too).
//   - SyscallPivotBounds: the main window starts at the guard region (a stack-overflow
//     handler in the guard pages is not a pivot); the arena wins when RSP is in it.
//   - ExploitGuardTable::HasExplicitRule / SystemImageStackPivotCheck: owner decision 10,
//     stack-pivot enforcement on by default for kernel-embedded images with no rule.
// Without guard_syscall_checks.h this TU does not build.
#include "host_test_helper.h"
#include "security/guard_syscall_checks.h"
#include "util/types.h"

using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::security;

namespace
{

constexpr u64 kBase = 0x140000000ULL;
constexpr u64 kSize = 0x10000;
constexpr u64 kTrampoline = 0x7FF800001000ULL; // kernel32, outside the main image

struct Rig
{
    ExploitGuardTable eg;
    CfgTargetTable table;
    u32 rvas[3] = {0x1000u, 0x2000u, 0x3000u};
    Rig()
    {
        eg.Clear();
        EXPECT_TRUE(eg.SetPolicy("game.exe", nullptr, ExploitGuardPolicy::Hardened()));
        EXPECT_TRUE(table.Init(kBase, kSize, rvas, 3));
    }
    bool RuleDenies(u64 va) { return !eg.ValidateIndirectCallTarget("game.exe", nullptr, &table, va).allowed; }
    bool EntryDenied(u64 va)
    {
        return UserEntryCfgDenied(true, table, va, [this](u64 v) { return RuleDenies(v); });
    }
};

void TestUserEntry()
{
    Rig r;
    EXPECT_FALSE(r.EntryDenied(kBase + 0x1000)); // GuardCF target
    EXPECT_TRUE(r.EntryDenied(kBase + 0x1004));  // main image, not a target
    EXPECT_FALSE(r.EntryDenied(kTrampoline));    // outside the image: not validated (documented GAP)
    // Not enforcing: never denied.
    EXPECT_FALSE(UserEntryCfgDenied(false, r.table, kBase + 0x1004, [&](u64 v) { return r.RuleDenies(v); }));
}

void TestThreadCreate()
{
    Rig r;
    auto denied = [&](u64 rdi, u64 r10, u64 r8)
    { return ThreadCreateCfgDenied(rdi, r10, r8, [&](u64 v) { return r.EntryDenied(v); }); };
    // kernel32 path: trampoline in rdi, real start in r10, magic in r8.
    EXPECT_FALSE(denied(kTrampoline, kBase + 0x2000, kThreadCreateRealStartMagic)); // valid real start
    EXPECT_TRUE(denied(kTrampoline, kBase + 0x2008, kThreadCreateRealStartMagic));  // the abuse case
    // Without the magic r10 is ignored (NtCreateThreadEx and friends use r10 for other things).
    EXPECT_FALSE(denied(kTrampoline, kBase + 0x2008, 0));
    // A direct entry address inside the image is still checked.
    EXPECT_TRUE(denied(kBase + 0x2008, 0, 0));
    EXPECT_FALSE(denied(kBase + 0x2000, 0, 0));
}

void TestPivotBounds()
{
    SyscallStackSet set;
    set.arena_base = 0x68000000ULL;
    set.arena_limit = 0x70000000ULL;
    set.main_guard_lo = 0x1000000ULL;
    set.main_top = 0x1100000ULL;
    ExploitGuardTable eg;
    eg.Clear();
    EXPECT_TRUE(eg.SetPolicy("game.exe", nullptr, ExploitGuardPolicy::Hardened()));
    auto allowed = [&](u64 rsp)
    {
        const ThreadStackBounds b = SyscallPivotBounds(set, rsp);
        return eg.StackPivotPrecheckFor("game.exe", nullptr, rsp, b, nullptr, false).result.allowed;
    };
    EXPECT_TRUE(allowed(0x10FFF00ULL));   // main stack
    EXPECT_TRUE(allowed(0x1000000ULL));   // guard_lo: a stack-overflow handler in the guard pages
    EXPECT_TRUE(allowed(0x68100000ULL));  // thread arena
    EXPECT_FALSE(allowed(0x0FFFFF00ULL)); // below the reservation: pivot
    EXPECT_FALSE(allowed(0x1100000ULL));  // one past the top
    EXPECT_FALSE(allowed(0x2000000ULL));  // heap
    EXPECT_FALSE(allowed(0x70000000ULL)); // arena limit
    // No arena: the main window alone.
    set.arena_limit = set.arena_base;
    EXPECT_FALSE(allowed(0x68100000ULL));
}

void TestSystemImageDefault()
{
    ExploitGuardTable eg;
    eg.Clear();
    u8 sha[32] = {1, 2, 3};
    EXPECT_FALSE(eg.HasExplicitRule("sys.exe", sha));
    EXPECT_FALSE(eg.HasExplicitRule(nullptr, nullptr));
    EXPECT_TRUE(eg.SetPolicy("sys.exe", nullptr, ExploitGuardPolicy::Permissive()));
    EXPECT_TRUE(eg.HasExplicitRule("sys.exe", nullptr));
    EXPECT_FALSE(eg.HasExplicitRule("other.exe", nullptr));
    EXPECT_TRUE(eg.SetPolicy(nullptr, sha, ExploitGuardPolicy::Permissive()));
    EXPECT_TRUE(eg.HasExplicitRule("other.exe", sha)); // digest rule names it

    const ThreadStackBounds b{0x1000000ULL, 0x1100000ULL, 0, false};
    EXPECT_TRUE(ExploitGuardTable::SystemImageStackPivotCheck(0x10FFF00ULL, b).allowed);
    const ExploitGuardQueryResult bad = ExploitGuardTable::SystemImageStackPivotCheck(0x2000000ULL, b);
    EXPECT_FALSE(bad.allowed);
    EXPECT_EQ(bad.violation_mask, static_cast<u32>(kEgViolationStackPivot));
    // Unusable bounds fail closed.
    EXPECT_FALSE(ExploitGuardTable::SystemImageStackPivotCheck(0x10FFF00ULL, ThreadStackBounds{}).allowed);
    // The default policy is the pivot leg only: nothing else, and the table default is untouched.
    const ExploitGuardPolicy d = ExploitGuardPolicy::SystemImageDefault();
    EXPECT_TRUE(d.stack_pivot_enforce);
    EXPECT_FALSE(d.cfg_bitmap_enforce);
    EXPECT_FALSE(d.strict_wx_no_dynamic_code);
    EXPECT_FALSE(d.AnyEnforced() && d.block_unsigned_dll);
    EXPECT_FALSE(eg.DefaultPolicy().stack_pivot_enforce);
}

} // namespace

int main()
{
    TestUserEntry();
    TestThreadCreate();
    TestPivotBounds();
    TestSystemImageDefault();
    return ::duetos_host_test::finish_main("tests/host/test_guard_syscall_checks.cpp");
}

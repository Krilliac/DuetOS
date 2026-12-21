// U10: pid-keyed cgroup cpu.max charge, resume time, Linux cpu.max range, and
// the arming latch. Separate binary on purpose: the latch is process-global and
// never cleared, so the "not armed before any attach" leg needs a fresh process.
#include "host_test_helper.h"
#include "crypto_host_shims.h"
#include "proc/cgroup.h"

#include <atomic>
#include <memory>
#include <thread>

using namespace duetos;
using namespace duetos::proc::cgroup;

namespace
{

i64 AttachViaVisitor(CgroupTable* table, void* ctx)
{
    const u32* args = static_cast<const u32*>(ctx);
    return (CgroupTableAttachPid(table, args[0], args[1]) == CgroupStatus::Ok) ? 0 : -22;
}

void TestVisitorAttachArmsAccounting()
{
    EXPECT_FALSE(CgroupCpuAccountingArmed());
    u32 cg = kCgroupInvalidId;
    EXPECT_EQ(CgroupCreate(kCgroupRootId, "l11-arm", &cg), CgroupStatus::Ok);
    EXPECT_FALSE(CgroupCpuAccountingArmed()); // a node alone does not arm
    u32 args[2] = {cg, 7101u};
    EXPECT_EQ(CgroupWithDefaultTableLocked(&AttachViaVisitor, args), 0);
    EXPECT_TRUE(CgroupCpuAccountingArmed());
    EXPECT_EQ(CgroupSetCpuMax(cg, 2000u, 100000u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupChargePidCpu(7101u, 1000u, 0u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupChargePidCpu(7101u, 1500u, 1000u), CgroupStatus::CpuThrottled);
    EXPECT_EQ(CgroupPidCpuResumeUs(7101u, 3000u), 100000u);
    EXPECT_EQ(CgroupDetachPid(7101u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupDestroy(cg), CgroupStatus::Ok);
}

void TestPidCpuChargeAndResume()
{
    auto tbl = std::make_unique<CgroupTable>();
    CgroupTableInit(tbl.get());
    u32 parent = kCgroupInvalidId;
    u32 child = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "cpuq-parent", &parent), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableCreate(tbl.get(), parent, "cpuq-child", &child), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), child, 10000u, 100000u, 0u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), child, 900u), CgroupStatus::Ok);

    EXPECT_EQ(CgroupTableChargePidCpu(tbl.get(), 901u, 1000u, 0u), CgroupStatus::NotFound);
    EXPECT_EQ(CgroupTablePidCpuResumeUs(tbl.get(), 901u, 0u), 0u);

    // 3 x 3000 us = 9000 < 10000: runnable; the 4th crosses the quota.
    for (u32 t = 0u; t < 3u; ++t)
    {
        EXPECT_EQ(CgroupTableChargePidCpu(tbl.get(), 900u, 3000u, static_cast<u64>(t) * 3000u), CgroupStatus::Ok);
        EXPECT_EQ(CgroupTablePidCpuResumeUs(tbl.get(), 900u, static_cast<u64>(t) * 3000u), 0u);
    }
    EXPECT_EQ(CgroupTableChargePidCpu(tbl.get(), 900u, 3000u, 9000u), CgroupStatus::CpuThrottled);
    EXPECT_EQ(CgroupTableChargePidCpu(tbl.get(), 900u, 1000u, 12000u), CgroupStatus::CpuThrottled);
    EXPECT_EQ(CgroupTablePidCpuResumeUs(tbl.get(), 900u, 12000u), 100000u);
    EXPECT_EQ(CgroupTablePidCpuResumeUs(tbl.get(), 900u, 99999u), 100000u);
    EXPECT_EQ(CgroupTablePidCpuResumeUs(tbl.get(), 900u, 100000u), 0u); // lazy replenish
    EXPECT_EQ(CgroupTableChargePidCpu(tbl.get(), 900u, 1000u, 100000u), CgroupStatus::Ok);

    // Ancestor-only quota throttles a descendant's pid; resume = parent's period end.
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), child, kCgroupUnlimitedCpuQuota, 100000u, 0u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), parent, 5000u, 50000u, 0u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableChargePidCpu(tbl.get(), 900u, 6000u, 200000u), CgroupStatus::CpuThrottled);
    const u64 resume = CgroupTablePidCpuResumeUs(tbl.get(), 900u, 201000u);
    EXPECT_TRUE(resume > 201000u);
    EXPECT_TRUE(resume <= 250000u);
}

void TestCpuMaxLinuxRange()
{
    auto tbl = std::make_unique<CgroupTable>();
    CgroupTableInit(tbl.get());
    u32 cg = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "range", &cg), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), cg, 5000u, 999u, 0u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), cg, 5000u, 1000001u, 0u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), cg, 999u, 100000u, 0u), CgroupStatus::InvalidArg);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), cg, 1000u, 1000u, 0u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), cg, kCgroupUnlimitedCpuQuota, 100000u, 0u), CgroupStatus::Ok);
}

void TestResumeUsSaturatesAtMaxU64()
{
    // I12(d): CgroupTablePidCpuResumeUs must never wrap now_us + 1u to 0 at u64::max.
    auto tbl = std::make_unique<CgroupTable>();
    CgroupTableInit(tbl.get());
    u32 cg = kCgroupInvalidId;
    EXPECT_EQ(CgroupTableCreate(tbl.get(), kCgroupRootId, "sat", &cg), CgroupStatus::Ok);
    const u64 near_max = ~u64{0} - 50000u;
    EXPECT_EQ(CgroupTableSetCpuMax(tbl.get(), cg, 1000u, 100000u, 0u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableAttachPid(tbl.get(), cg, 910u), CgroupStatus::Ok);
    EXPECT_EQ(CgroupTableChargePidCpu(tbl.get(), 910u, 2000u, near_max), CgroupStatus::CpuThrottled);
    const u64 resume = CgroupTablePidCpuResumeUs(tbl.get(), 910u, ~u64{0});
    EXPECT_EQ(resume, ~u64{0});
}

void TestAtomicThrottleEpochPreventsSiblingEscape()
{
    // B1 (r3): Verify the bit-0 active flag + never-zeroed bits 1..31 monotonic
    // generation CAS protocol:
    //   1. Wraparound 0xFFFFFFFE/0xFFFFFFFF -> 1 preserves active bit 0.
    //   2. 2-clearer + fresh-tick ABA interleaving (3 -> 2 -> 5): a stale
    //      clearer that observed 3 MUST fail CAS against 5 and never clear a
    //      subsequent throttle tick.
    //   3. While throttled, a concurrent sibling observer NEVER observes
    //      `(epoch & 1u) == 0u` (strictly race-free: observer joins before clear).
    std::atomic<u32> epoch{0u};
    auto bump_epoch = [&]()
    {
        u32 cur = epoch.load(std::memory_order_relaxed);
        for (;;)
        {
            const u32 next = ((cur & ~1u) + 2u) | 1u;
            if (epoch.compare_exchange_weak(cur, next, std::memory_order_release, std::memory_order_relaxed))
                break;
        }
    };
    auto try_clear = [&](u32 sampled) -> bool
    {
        u32 expected = sampled;
        return epoch.compare_exchange_strong(expected, sampled & ~1u, std::memory_order_acq_rel,
                                             std::memory_order_acquire);
    };

    // 1. 2-clearer + fresh-tick ABA resistance:
    //    Tick 1 sets 0 -> 3 (gen=1, active=1). Thread A & B both sample 3.
    //    Thread B clears 3 -> 2 (gen=1, active=0). Tick 2 bumps 2 -> 5 (gen=2,
    //    active=1). Thread A's stale CAS (3 -> 2) MUST fail and keep epoch == 5!
    bump_epoch();
    const u32 sampled_a = epoch.load(std::memory_order_acquire);
    const u32 sampled_b = epoch.load(std::memory_order_acquire);
    EXPECT_EQ(sampled_a, 3u);
    EXPECT_TRUE((sampled_a & 1u) == 1u);
    EXPECT_TRUE(try_clear(sampled_b)); // Thread B clears bit 0 only -> 2
    EXPECT_EQ(epoch.load(std::memory_order_acquire), 2u);
    bump_epoch(); // Fresh throttle tick -> 5 (never reuses 3!)
    EXPECT_EQ(epoch.load(std::memory_order_acquire), 5u);
    EXPECT_FALSE(try_clear(sampled_a)); // Thread A's stale CAS fails!
    EXPECT_EQ(epoch.load(std::memory_order_acquire), 5u);
    EXPECT_TRUE((epoch.load(std::memory_order_acquire) & 1u) == 1u);
    // Fresh clear of 5 -> 4 succeeds and leaves bit 0 clear.
    EXPECT_TRUE(try_clear(5u));
    EXPECT_EQ(epoch.load(std::memory_order_acquire), 4u);
    EXPECT_EQ(epoch.load(std::memory_order_acquire) & 1u, 0u);

    // 2. Wraparound preserves active bit 0.
    epoch.store(0xFFFFFFFEu, std::memory_order_release);
    bump_epoch();
    EXPECT_EQ(epoch.load(std::memory_order_acquire), 1u);
    EXPECT_TRUE(try_clear(1u));
    EXPECT_EQ(epoch.load(std::memory_order_acquire), 0u);
    bump_epoch();
    EXPECT_EQ(epoch.load(std::memory_order_acquire), 3u);

    // 3. Sibling observer while throttled must NEVER read (epoch & 1u) == 0u.
    //    Join sibling BEFORE clearing bit 0 so this assertion is 100% race-free.
    std::atomic<bool> start{false};
    std::atomic<bool> done{false};
    std::atomic<u64> sibling_zero_escapes{0};
    std::thread sibling(
        [&]()
        {
            while (!start.load(std::memory_order_acquire))
            {
            }
            while (!done.load(std::memory_order_acquire))
            {
                if ((epoch.load(std::memory_order_acquire) & 1u) == 0u)
                {
                    sibling_zero_escapes.fetch_add(1u, std::memory_order_relaxed);
                }
            }
        });
    start.store(true, std::memory_order_release);
    for (u32 i = 0; i < 4000u; ++i)
    {
        bump_epoch();
        const u32 e = epoch.load(std::memory_order_acquire);
        EXPECT_TRUE((e & 1u) == 1u);
    }
    done.store(true, std::memory_order_release);
    sibling.join();
    EXPECT_EQ(sibling_zero_escapes.load(std::memory_order_acquire), 0u);

    const u32 final_e = epoch.load(std::memory_order_acquire);
    EXPECT_TRUE(try_clear(final_e));
    EXPECT_EQ(epoch.load(std::memory_order_acquire) & 1u, 0u);
}

} // namespace

int main()
{
    TestVisitorAttachArmsAccounting(); // must run first (latch)
    TestPidCpuChargeAndResume();
    TestCpuMaxLinuxRange();
    TestResumeUsSaturatesAtMaxU64();
    TestAtomicThrottleEpochPreventsSiblingEscape();
    return duetos_host_test::finish_main("cgroup_cpu_tick_l11");
}

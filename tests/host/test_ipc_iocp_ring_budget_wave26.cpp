// Hosted ASan + UBSan tests for the IOCP extended-ring memory budget
// (kernel/ipc/iocp.h: IocpRingLedger, IocpRingChargeFor,
// IocpProcessRingAllowed). S6: IocpCreateEx accepted up to 4096 packets per
// port with the port count bounded only by the handle table, so a process
// (or many) could pin unbounded kernel heap in rings.

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include <atomic>

#include "ipc/iocp.h"

using namespace duetos;
using namespace duetos::ipc;

namespace
{

void TestChargeFor()
{
    EXPECT_EQ(IocpRingChargeFor(0), 0u);
    EXPECT_EQ(IocpRingChargeFor(IocpPort::kCapacity), 0u); // inline ring
    EXPECT_EQ(IocpRingChargeFor(IocpPort::kCapacity + 1), IocpPort::kCapacity + 1);
    EXPECT_EQ(IocpRingChargeFor(IocpPort::kMaxCapacity), IocpPort::kMaxCapacity);
}

void TestGlobalLedger()
{
    IocpRingLedger l{};
    // Fill the global budget with max-size rings.
    const u64 ports = kIocpGlobalRingBudget / IocpPort::kMaxCapacity;
    for (u64 i = 0; i < ports; ++i)
        EXPECT_TRUE(l.TryCharge(IocpPort::kMaxCapacity, kIocpGlobalRingBudget));
    EXPECT_EQ(l.charged, kIocpGlobalRingBudget);
    // The next extended ring is refused, no partial charge.
    EXPECT_FALSE(l.TryCharge(IocpPort::kCapacity + 1, kIocpGlobalRingBudget));
    EXPECT_EQ(l.charged, kIocpGlobalRingBudget);
    // Inline rings never count.
    EXPECT_TRUE(l.TryCharge(IocpRingChargeFor(IocpPort::kCapacity), kIocpGlobalRingBudget));
    // Destroying one port frees exactly its charge.
    l.Uncharge(IocpPort::kMaxCapacity);
    EXPECT_EQ(l.charged, kIocpGlobalRingBudget - IocpPort::kMaxCapacity);
    EXPECT_TRUE(l.TryCharge(IocpPort::kMaxCapacity, kIocpGlobalRingBudget));
    EXPECT_FALSE(l.TryCharge(1, kIocpGlobalRingBudget));
    // Over-uncharge saturates at zero instead of wrapping.
    IocpRingLedger z{};
    z.Uncharge(5);
    EXPECT_EQ(z.charged, 0u);
    // A ledger already beyond its limit (limit lowered) refuses everything.
    IocpRingLedger over{100};
    EXPECT_FALSE(over.TryCharge(1, 50));
    EXPECT_TRUE(over.TryCharge(0, 50));
}

void TestPerProcessAdmission()
{
    // Four max-size rings fit the per-process budget, the fifth does not.
    u64 held = 0;
    for (int i = 0; i < 4; ++i)
    {
        EXPECT_TRUE(IocpProcessRingAllowed(held, IocpPort::kMaxCapacity, kIocpProcessRingBudget));
        held += IocpPort::kMaxCapacity;
    }
    EXPECT_EQ(held, kIocpProcessRingBudget);
    EXPECT_FALSE(IocpProcessRingAllowed(held, IocpPort::kCapacity + 1, kIocpProcessRingBudget));
    // Default (inline) ports are still allowed at the limit.
    EXPECT_TRUE(IocpProcessRingAllowed(held, 0, kIocpProcessRingBudget));
    // No overflow on absurd inputs.
    EXPECT_FALSE(IocpProcessRingAllowed(~u64{0}, 1, kIocpProcessRingBudget));
    static_assert(kIocpProcessRingBudget <= kIocpGlobalRingBudget);
    static_assert(kIocpProcessRingBudget >= IocpPort::kMaxCapacity);
}

} // namespace

int main()
{
    TestChargeFor();
    TestGlobalLedger();
    TestPerProcessAdmission();
    return duetos_host_test::finish_main("ipc_iocp_ring_budget_wave26");
}

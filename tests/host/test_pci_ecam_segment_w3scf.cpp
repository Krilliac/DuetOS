// Host tests for the PCI ECAM window planner's segment rule (w3s-cf, S16/S21).
//
// `pci::detail::PlanEcamWindow` is the one place that decides whether an ACPI
// MCFG entry costs MMIO arena. The enumerator and every config accessor reach
// segment group 0 only (DeviceAddress has no segment), so a non-zero segment
// entry must not be planned: mapping it wastes the shared 64 MiB ECAM budget
// on buses nothing can address, and when such an entry precedes the
// segment-0 entry in MCFG order it starves the segment-0 window.
//
// The budget walk below mirrors `MapMcfgRecord` in kernel/drivers/pci/pci.cpp:
// each valid plan subtracts its map_bytes from the remaining budget.

#include "host_test_helper.h"

#include "drivers/pci/pci.h"

namespace
{

namespace pci = duetos::drivers::pci;
using duetos::u16;
using duetos::u64;
using duetos::u8;

constexpr u64 kMiB = 1024ULL * 1024ULL;

struct McfgEntry
{
    u64 base;
    u16 segment;
    u8 start_bus;
    u8 end_bus;
};

void TestNonZeroSegmentIsNeverPlanned()
{
    // Ample budget: the only reason to refuse is the segment.
    constexpr u16 kSegments[] = {1u, 2u, 0x7FFFu, 0xFFFFu};
    for (const u16 segment : kSegments)
    {
        const pci::detail::EcamWindowPlan plan =
            pci::detail::PlanEcamWindow(0xF0000000ULL, segment, 0u, 31u, pci::kMaxEcamTotalBytes);
        EXPECT_FALSE(plan.valid);
        EXPECT_EQ(plan.map_bytes, 0ULL);
    }

    // Segment 0 with the same geometry still plans the full 32-bus window.
    const pci::detail::EcamWindowPlan seg0 =
        pci::detail::PlanEcamWindow(0xF0000000ULL, 0u, 0u, 31u, pci::kMaxEcamTotalBytes);
    EXPECT_TRUE(seg0.valid);
    EXPECT_EQ(seg0.map_bytes, 32ULL * kMiB);
    EXPECT_EQ(seg0.mapped_end_bus, 31u);
}

void TestSegmentZeroKeepsFullBudgetWhenListedLast()
{
    // Server-style MCFG: two non-zero segments listed before segment 0.
    const McfgEntry entries[] = {
        {0x0000004000000000ULL, 1u, 0u, 255u},
        {0x0000005000000000ULL, 2u, 0u, 63u},
        {0x00000000E0000000ULL, 0u, 0u, 255u},
    };

    u64 budget = pci::kMaxEcamTotalBytes;
    u64 mapped_total = 0;
    u64 seg0_bytes = 0;
    for (const McfgEntry& e : entries)
    {
        const pci::detail::EcamWindowPlan plan =
            pci::detail::PlanEcamWindow(e.base, e.segment, e.start_bus, e.end_bus, budget);
        if (!plan.valid)
        {
            continue;
        }
        EXPECT_EQ(plan.segment_group, 0u);
        budget -= plan.map_bytes;
        mapped_total += plan.map_bytes;
        if (e.segment == 0u)
        {
            seg0_bytes = plan.map_bytes;
        }
    }

    // Segment 0 gets the whole 64 MiB (64 buses); nothing else is mapped.
    EXPECT_EQ(seg0_bytes, 64ULL * kMiB);
    EXPECT_EQ(mapped_total, 64ULL * kMiB);
}

void TestMultiRootSegmentZeroSharesBudget()
{
    // Two segment-0 host bridges with disjoint bus ranges share the budget.
    const pci::detail::EcamWindowPlan low =
        pci::detail::PlanEcamWindow(0xE0000000ULL, 0u, 0u, 39u, pci::kMaxEcamTotalBytes);
    EXPECT_TRUE(low.valid);
    EXPECT_EQ(low.map_bytes, 40ULL * kMiB);

    const pci::detail::EcamWindowPlan high =
        pci::detail::PlanEcamWindow(0xE8000000ULL, 0u, 128u, 191u, pci::kMaxEcamTotalBytes - low.map_bytes);
    EXPECT_TRUE(high.valid);
    EXPECT_EQ(high.map_bytes, 24ULL * kMiB);
    EXPECT_EQ(high.start_bus, 128u);
    EXPECT_EQ(high.mapped_end_bus, 151u);
}

} // namespace

int main()
{
    TestNonZeroSegmentIsNeverPlanned();
    TestSegmentZeroKeepsFullBudgetWhenListedLast();
    TestMultiRootSegmentZeroSharesBudget();
    return ::duetos_host_test::finish_main("test_pci_ecam_segment_w3scf");
}

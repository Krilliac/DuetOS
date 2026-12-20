// Host test for the VT-d fault-IRQ rate limit (lane L18, the VT-d side of
// FL-l18-amd-event-irq-ratelimit).
//
// The primary fault event MSI is pinned to the BSP. A device that keeps
// faulting must not hold that CPU in VtdHandleFaultIrq until the heartbeat
// suppresses it:
//   1. A unit gets kVtdFaultIrqBurstPerPoll record-carrying IRQ drains per
//      poll interval; the next one sets FECTL.IM and the handler stops
//      draining that unit.
//   2. VtdFaultPoll unmasks the unit, drains it and opens a new window.
//   3. IRQs that find no fault record never mask.
//   4. A unit whose FECTL.IM was already set is not unmasked by the poll.
//   5. VtdArmFaultIrqOnMmio voids a pending rate-limit mask.
//
// The fake register window keeps a fault record valid for ever (a store to
// the F bit does not clear it), which is exactly a device that faults again
// as soon as its record is released.
//
// Linked production TUs (DUETOS_HOST_TEST=1): iommu.cpp, vtd.cpp,
// vtd_paging.cpp, amdvi.cpp, dmar.cpp, ivrs.cpp.

#include "host_test_helper.h"

#undef ASSERT_TRUE
#define ASSERT_TRUE(cond)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: ASSERT_TRUE(%s)\n", __FILE__, __LINE__, #cond);                        \
            ++::duetos_host_test::failure_count();                                                                     \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

#include "core/panic.h"
#include "drivers/iommu/vtd.h"
#include "drivers/iommu/vtd_regs.h"

#include <array>
#include <cstdlib>
#include <cstring>

namespace duetos::core
{
void Panic(const char*, const char*)
{
    std::abort();
}
void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::iommu;
using namespace duetos::drivers::iommu::vtd;

constexpr u32 kFro = 0x400u;

alignas(8) std::array<u8, 0x1000> g_mmio{};
u32 g_sink_count = 0u;

void Wr32(u32 off, u32 v)
{
    std::memcpy(g_mmio.data() + off, &v, sizeof(v));
}
u32 Rd32(u32 off)
{
    u32 v = 0u;
    std::memcpy(&v, g_mmio.data() + off, sizeof(v));
    return v;
}
void Wr64(u32 off, u64 v)
{
    std::memcpy(g_mmio.data() + off, &v, sizeof(v));
}

void Sink(u16, u64, u8, bool)
{
    ++g_sink_count;
}

// One registered unit with one fault-record register. `faulting`: the record
// is valid and FSTS.PPF is set.
VtdIommuInfo Setup(bool faulting)
{
    VtdResetForHostTest();
    g_mmio.fill(0u);
    g_sink_count = 0u;
    VtdSetFaultSink(&Sink);
    VtdIommuInfo info{};
    info.register_base_phys = 0xFED90000ULL;
    info.register_mmio = g_mmio.data();
    info.fault_record_offset = kFro;
    info.num_fault_records = 1u;
    if (faulting)
    {
        Wr64(kFro, 0x00000000DEAD0000ULL);
        Wr64(kFro + 8u, kFrcdFaultBit | (0x05ULL << 32) | 0x0010ULL);
        Wr32(kRegFsts, kFstsPpf);
    }
    return info;
}

void StopFaulting()
{
    Wr64(kFro + 8u, 0ULL);
    Wr32(kRegFsts, 0u);
}

void TestFaultStormIsMaskedUntilPoll()
{
    const VtdIommuInfo info = Setup(/*faulting=*/true);
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(info));
    Wr32(kRegFectl, 0u); // armed: unmasked

    // The burst is served from the IRQ with the interrupt unmasked.
    for (u32 i = 0u; i < kVtdFaultIrqBurstPerPoll; ++i)
        VtdHandleFaultIrq();
    EXPECT_EQ(g_sink_count, kVtdFaultIrqBurstPerPoll);
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, 0u);
    EXPECT_EQ(VtdFaultIrqThrottleCount(), 0ULL);

    // One more: that record is still taken, then the unit is masked.
    VtdHandleFaultIrq();
    EXPECT_EQ(g_sink_count, kVtdFaultIrqBurstPerPoll + 1u);
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, kFectlIm);
    EXPECT_EQ(VtdFaultIrqThrottleCount(), 1ULL);

    // Further IRQs (another unit sharing the vector) drain nothing here.
    for (u32 i = 0u; i < 5u; ++i)
        VtdHandleFaultIrq();
    EXPECT_EQ(g_sink_count, kVtdFaultIrqBurstPerPoll + 1u);
    EXPECT_EQ(VtdFaultIrqThrottleCount(), 1ULL);

    // The heartbeat poll unmasks and drains.
    VtdFaultPoll();
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, 0u);
    EXPECT_EQ(g_sink_count, kVtdFaultIrqBurstPerPoll + 2u);

    // A new window: a second storm is masked after a full burst again.
    for (u32 i = 0u; i < kVtdFaultIrqBurstPerPoll; ++i)
        VtdHandleFaultIrq();
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, 0u);
    VtdHandleFaultIrq();
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, kFectlIm);
    EXPECT_EQ(VtdFaultIrqThrottleCount(), 2ULL);
    EXPECT_EQ(g_sink_count, 2u * kVtdFaultIrqBurstPerPoll + 3u);

    // Re-arming the unit voids the mask: the handler drains again at once.
    VtdArmFaultIrqOnMmio(info, 0x00u, kVtdFaultIrqVector);
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, 0u);
    const u32 before = g_sink_count;
    VtdHandleFaultIrq();
    EXPECT_EQ(g_sink_count, before + 1u);
}

void TestEmptyIrqsNeverMask()
{
    const VtdIommuInfo info = Setup(/*faulting=*/false);
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(info));
    Wr32(kRegFectl, 0u);
    for (u32 i = 0u; i < 4u * kVtdFaultIrqBurstPerPoll; ++i)
        VtdHandleFaultIrq();
    EXPECT_EQ(g_sink_count, 0u);
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, 0u);
    EXPECT_EQ(VtdFaultIrqThrottleCount(), 0ULL);
}

// The unit's interrupt was masked by someone else (never armed): the rate
// limit still stops the drains, and the poll does not unmask it.
void TestPollDoesNotUnmaskAnUnarmedUnit()
{
    const VtdIommuInfo info = Setup(/*faulting=*/true);
    ASSERT_TRUE(VtdRegisterFakeIommuForHostTest(info));
    Wr32(kRegFectl, kFectlIm);
    for (u32 i = 0u; i < kVtdFaultIrqBurstPerPoll + 4u; ++i)
        VtdHandleFaultIrq();
    EXPECT_EQ(g_sink_count, kVtdFaultIrqBurstPerPoll + 1u);
    EXPECT_EQ(VtdFaultIrqThrottleCount(), 1ULL);
    StopFaulting();
    VtdFaultPoll();
    EXPECT_EQ(Rd32(kRegFectl) & kFectlIm, kFectlIm);
}

} // namespace

int main()
{
    TestFaultStormIsMaskedUntilPoll();
    TestEmptyIrqsNeverMask();
    TestPollDoesNotUnmaskAnUnarmedUnit();
    return ::duetos_host_test::finish_main("test_vtd_fault_irq_ratelimit");
}

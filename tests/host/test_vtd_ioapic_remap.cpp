// Hosted tests for the VT-d IOAPIC redirection-entry remap hook (queue i,
// DP-20): VtdIoapicRteRemapHook in kernel/drivers/iommu/iommu.cpp with the
// IOAPIC source-id from the DRHD device scope (kernel/drivers/iommu/dmar.cpp).
// Before DP-20 VT-d installed no IOAPIC hook: every pin stayed in
// compatibility format and its interrupts were not source-id checked.
//
//   1. The hook returns a remappable-format RTE (bit 48) whose handle is the
//      IRTE it programmed; the handle split (handle[14:0] at 63:49,
//      handle[15] at bit 11) follows VT-d 5.1.5.1.
//   2. The IRTE carries the IOAPIC's DRHD source-id (SVT = all 16 bits), the
//      vector, destination, trigger and destination mode of the compat RTE.
//   3. mask / trigger / polarity survive arch::IoApicMergeRemappedRte.
//   4. An IOAPIC no DRHD scope names is refused (pin stays masked).
//   5. Routing a pin again programs a fresh IRTE and frees the old one.

#include "host_test_helper.h"

#include "arch/x86_64/ioapic.h"
#include "core/panic.h"
#include "drivers/iommu/dmar.h"
#include "drivers/iommu/iommu.h"
#include "drivers/iommu/vtd.h"

#include <array>
#include <cstdio>
#include <cstdlib>

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "%s:%d: FATAL: REQUIRE(%s)\n", __FILE__, __LINE__, #cond);                            \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)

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
namespace dm = duetos::drivers::iommu::dmar;

constexpr u8 kIoapicId = 2u;
constexpr u16 kIoapicSid = 0xF0F8u; // F0:1F.0

alignas(4096) std::array<VtdIrte, 256> g_irte{};
VtdIntrRemapTable g_tbl{};

void Setup()
{
    IommuResetForHostTest();
    VtdResetForHostTest();
    DmarResetForHostTest();
    REQUIRE(DmarAddDrhdForHostTest(dm::kDmarDrhdFlagIncludePciAll, 0u, 0xFED90000ULL));
    const u8 path[] = {0x1Fu, 0u};
    REQUIRE(DmarAddScopeForHostTest(false, 0u, dm::kDmarScopeIoapic, kIoapicId, 0xF0u, path, 1u));
    g_tbl.Reset();
    g_irte.fill(VtdIrte{});
    REQUIRE(g_tbl.Init(g_irte.data(), 0x30000000ULL, 256u, /*x2apic_eime=*/false).has_value());
    IommuAttachVtdIntrRemapTable(&g_tbl);
    IommuSetIntrRemapWaitHwForHostTest(false);
}

// Compat RTE: vector, delivery mode, logical, polarity, trigger, mask, dest.
u64 CompatRte(u8 vector, bool logical, bool active_low, bool level, bool masked, u8 dest)
{
    return static_cast<u64>(vector) | (logical ? (1ULL << 11) : 0ULL) | (active_low ? (1ULL << 13) : 0ULL) |
           (level ? (1ULL << 15) : 0ULL) | (masked ? (1ULL << 16) : 0ULL) | (static_cast<u64>(dest) << 56);
}

void TestRemappableRteAndIrte()
{
    Setup();
    const u64 compat = CompatRte(0x41u, false, true, true, true, 0x03u);
    u64 out = 0ULL;
    REQUIRE(VtdIoapicRteRemapHook(kIoapicId, 9u, compat, &out));
    EXPECT_NE(out & kVtdIoapicRteRemapFormat, 0ULL);

    u16 handle = 0xFFFFu;
    u8 vec = 0u;
    bool level = false;
    bool active_low = false;
    bool masked = false;
    REQUIRE(VtdDecodeRemappableIoapicRte(out, &handle, &vec, &level, &active_low, &masked));
    EXPECT_EQ(vec, 0x41u);
    EXPECT_TRUE(level);
    EXPECT_TRUE(active_low);
    EXPECT_TRUE(masked);
    u16 bound = 0xFFFFu;
    REQUIRE(VtdIoapicPinHandle(kIoapicId, 9u, &bound));
    EXPECT_EQ(bound, handle);
    EXPECT_EQ(out >> 49, static_cast<u64>(handle & 0x7FFFu));

    auto cfg = g_tbl.ReadSlot(handle);
    REQUIRE(cfg.has_value());
    EXPECT_TRUE(cfg.value().present);
    EXPECT_EQ(cfg.value().vector, 0x41u);
    EXPECT_EQ(cfg.value().dest_apic_id, 0x03u);
    EXPECT_TRUE(cfg.value().level_trigger);
    EXPECT_FALSE(cfg.value().logical_dest);
    EXPECT_EQ(cfg.value().source_id, kIoapicSid);
    EXPECT_EQ(cfg.value().sq, 0u);
    EXPECT_TRUE(cfg.value().svt == VtdIrteSvt::ExactSid);
    EXPECT_TRUE(VtdValidateIrteSourceId(cfg.value(), kIoapicSid));
    EXPECT_FALSE(VtdValidateIrteSourceId(cfg.value(), 0x00A0u));

    // The IOAPIC layer forces mask / trigger / polarity back from the compat entry.
    const u64 merged = arch::IoApicMergeRemappedRte(compat, out);
    EXPECT_EQ(merged & arch::kIoApicRteLayerOwnedBits, compat & arch::kIoApicRteLayerOwnedBits);
    EXPECT_NE(merged & kVtdIoapicRteRemapFormat, 0ULL);
    const u64 compat_edge = CompatRte(0x42u, true, false, false, false, 0x01u);
    REQUIRE(VtdIoapicRteRemapHook(kIoapicId, 4u, compat_edge, &out));
    const u64 merged_edge = arch::IoApicMergeRemappedRte(compat_edge, out);
    EXPECT_EQ(merged_edge & arch::kIoApicRteLayerOwnedBits, 0ULL);
    REQUIRE(VtdIoapicPinHandle(kIoapicId, 4u, &bound));
    auto cfg_edge = g_tbl.ReadSlot(bound);
    REQUIRE(cfg_edge.has_value());
    EXPECT_TRUE(cfg_edge.value().logical_dest);
    EXPECT_FALSE(cfg_edge.value().level_trigger);
}

void TestHandleSplitEncoding()
{
    const u64 rte = VtdEncodeRemappableIoapicRte(0x8001u, 0x50u, false, false, false);
    EXPECT_NE(rte & (1ULL << 11), 0ULL); // handle[15]
    EXPECT_EQ(rte >> 49, 0x0001ULL);     // handle[14:0]
    EXPECT_NE(rte & kVtdIoapicRteRemapFormat, 0ULL);
    u16 h = 0u;
    REQUIRE(VtdDecodeRemappableIoapicRte(rte, &h));
    EXPECT_EQ(h, 0x8001u);
}

void TestUnscopedIoapicRefused()
{
    Setup();
    u64 out = 0x1234ULL;
    EXPECT_FALSE(VtdIoapicRteRemapHook(7u, 1u, CompatRte(0x43u, false, false, false, true, 0u), &out));
    EXPECT_EQ(out, 0x1234ULL);
    EXPECT_FALSE(VtdIoapicPinHandle(7u, 1u, nullptr));
    EXPECT_EQ(g_tbl.AllocatedCount(), 0u);
    EXPECT_FALSE(VtdIoapicRteRemapHook(kIoapicId, 1u, 0ULL, nullptr));
}

void TestRerouteFreesOldIrte()
{
    Setup();
    u64 out = 0ULL;
    REQUIRE(VtdIoapicRteRemapHook(kIoapicId, 3u, CompatRte(0x44u, false, false, false, true, 0u), &out));
    u16 first = 0u;
    REQUIRE(VtdIoapicPinHandle(kIoapicId, 3u, &first));
    REQUIRE(VtdIoapicRteRemapHook(kIoapicId, 3u, CompatRte(0x45u, false, false, false, true, 1u), &out));
    u16 second = 0u;
    REQUIRE(VtdIoapicPinHandle(kIoapicId, 3u, &second));
    EXPECT_NE(first, second);
    EXPECT_FALSE(g_tbl.IsAllocated(first));
    EXPECT_TRUE(g_tbl.IsAllocated(second));
    EXPECT_EQ(g_tbl.AllocatedCount(), 1u);
    auto cfg = g_tbl.ReadSlot(second);
    REQUIRE(cfg.has_value());
    EXPECT_EQ(cfg.value().vector, 0x45u);
    EXPECT_EQ(cfg.value().dest_apic_id, 1u);
}

} // namespace

int main()
{
    TestRemappableRteAndIrte();
    TestHandleSplitEncoding();
    TestUnscopedIoapicRefused();
    TestRerouteFreesOldIrte();
    IommuResetForHostTest();
    return duetos_host_test::finish_main("vtd_ioapic_remap");
}

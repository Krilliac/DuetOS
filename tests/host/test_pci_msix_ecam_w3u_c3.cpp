// Hosted tests for the PCI / MSI-X group of the 2026-12 deep pass (lane
// w3u-c3), against kernel/drivers/pci/{pci.h, pci.cpp}:
//   C-B10  an MCFG base address is bus 0's, so a window whose range starts
//          at bus N maps base + (N << 20) (PlanEcamWindow, pure in pci.h)
//   C-B27  PciMsixBindSimple targets LapicCurrentId (x2APIC-aware) and
//          refuses an APIC ID above the 8-bit compat destination without
//          consuming a vector; a failed route returns the vector (C-U5/B28)
//   C-B16  a rescan logs the BAR set the first enumeration sized instead of
//          re-sizing BARs under a live driver (EnumerationBars + its use in
//          PciEnumerate)
// PciMsixBindSimple and EnumerationBars are extracted verbatim from pci.cpp
// (host_kernel_function) and run against fakes; the PciEnumerate gate is
// pinned by a source check.

#include "host_test_helper.h"

#include "arch/x86_64/lapic.h"
#include "drivers/pci/pci.h"

#include <fstream>
#include <sstream>
#include <string>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ---- Fakes for the extracted PciMsixBindSimple ------------------------------
namespace
{
bool g_fake_x2apic = false;
u32 g_fake_apic_id = 0;
u8 g_next_vector = 0x40;
u32 g_alloc_calls = 0;
u8 g_installed_vector = 0;
u8 g_freed_vector = 0;
bool g_route_fails = false;
u8 g_routed_lapic = 0xEE;
u8 g_routed_vector = 0;
u32 g_route_calls = 0;

void FakeHandler() {}

void ResetFakes(bool x2apic, u32 apic_id)
{
    g_fake_x2apic = x2apic;
    g_fake_apic_id = apic_id;
    g_alloc_calls = 0;
    g_installed_vector = 0;
    g_freed_vector = 0;
    g_route_fails = false;
    g_routed_lapic = 0xEE;
    g_routed_vector = 0;
    g_route_calls = 0;
}
} // namespace

namespace duetos::arch
{
// Mode-transparent like the real LapicRead: xAPIC packs the ID into 31:24,
// x2APIC's ID MSR is the full 32-bit value.
u32 LapicRead(u64 reg_offset)
{
    if (reg_offset != 0x20u)
    {
        return 0;
    }
    return g_fake_x2apic ? g_fake_apic_id : (g_fake_apic_id << 24u);
}
u32 LapicCurrentId()
{
    return g_fake_x2apic ? g_fake_apic_id : ((g_fake_apic_id << 24u) >> 24u);
}
u8 IrqAllocVector()
{
    ++g_alloc_calls;
    return g_next_vector;
}
void IrqInstall(u8 vector, IrqHandler)
{
    g_installed_vector = vector;
}
void IrqFreeVector(u8 vector)
{
    g_freed_vector = vector;
}
} // namespace duetos::arch

namespace duetos::drivers::pci
{
::duetos::core::Result<MsixRoute> PciMsixRouteSimple(DeviceAddress, u16, u8 lapic_id, u8 vector)
{
    ++g_route_calls;
    g_routed_lapic = lapic_id;
    g_routed_vector = vector;
    if (g_route_fails)
    {
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    }
    return MsixRoute{};
}

#include "w3uc3_msix_bind_simple.inc"

// Fake BAR sizing: BAR0 is a 64-bit pair, BAR2 a 32-bit MMIO window, the
// rest empty. Every call is one decode-off probe on real hardware.
u32 g_read_bar_calls = 0;
Bar PciReadBar(DeviceAddress addr, u8 index)
{
    ++g_read_bar_calls;
    if (index == 0u)
    {
        return Bar{.address = 0xC000000000ULL + addr.device,
                   .size = 0x4000u,
                   .is_io = false,
                   .is_64bit = true,
                   .is_prefetchable = false,
                   ._pad = false};
    }
    if (index == 2u)
    {
        return Bar{.address = 0x81000000ULL,
                   .size = 0x1000u,
                   .is_io = false,
                   .is_64bit = false,
                   .is_prefetchable = false,
                   ._pad = false};
    }
    return Bar{};
}

// EnumerationBars' file-scope state, as in pci.cpp.
struct EnumerationBarSet
{
    u64 key;
    Bar bars[6];
};
constexpr u32 kMaxEnumerationBarSets = static_cast<u32>(kMaxDevices);
EnumerationBarSet g_enum_bar_sets[kMaxEnumerationBarSets] = {};
u32 g_enum_bar_set_count = 0;

#include "w3uc3_enumeration_bars.inc"
} // namespace duetos::drivers::pci

namespace pci = duetos::drivers::pci;

namespace
{
constexpr u64 kMiB = 1ULL << 20u;

void TestEcamBaseIsBusZeroRelative()
{
    // C-B10: a segment-0 host bridge whose MCFG range covers buses 0x40..0x7F.
    constexpr u64 kBase = 0xE0000000ULL;
    const pci::detail::EcamWindowPlan plan = pci::detail::PlanEcamWindow(kBase, 0u, 0x40u, 0x7Fu, 64ULL * kMiB);
    EXPECT_TRUE(plan.valid);
    EXPECT_EQ(plan.start_bus, 0x40u);
    EXPECT_EQ(plan.mapped_end_bus, 0x7Fu);
    EXPECT_EQ(plan.map_bytes, 64ULL * kMiB);
    EXPECT_EQ(plan.phys_base, kBase + 0x4000000ULL);

    // Mapped phys + in-window offset must equal the PCIe ECAM absolute
    // address base + (bus << 20 | dev << 15 | fn << 12 | reg).
    const pci::DeviceAddress addr{.bus = 0x45u, .device = 3u, .function = 1u, ._pad = 0u};
    const u64 absolute = kBase + ((0x45ULL << 20u) | (3ULL << 15u) | (1ULL << 12u) | 0x10ULL);
    EXPECT_EQ(plan.phys_base + pci::detail::EcamByteOffset(plan.start_bus, addr, 0x10u), absolute);

    // A bus-0 range is unchanged.
    const pci::detail::EcamWindowPlan low = pci::detail::PlanEcamWindow(kBase, 0u, 0u, 31u, 64ULL * kMiB);
    EXPECT_EQ(low.phys_base, kBase);
}

void TestMsixBindUsesX2apicId()
{
    // C-B27: x2APIC ID 5 must be the programmed destination (the old
    // `LapicRead(0x20) >> 24` yields 0 in x2APIC mode).
    ResetFakes(true, 5u);
    auto r = pci::PciMsixBindSimple(pci::DeviceAddress{}, 0u, FakeHandler, nullptr);
    EXPECT_TRUE(r.has_value());
    EXPECT_EQ(g_route_calls, 1u);
    EXPECT_EQ(g_routed_lapic, 5u);
    EXPECT_EQ(g_routed_vector, g_next_vector);
    EXPECT_EQ(g_freed_vector, 0u);

    // xAPIC ID 3 (packed in 31:24) still resolves to 3.
    ResetFakes(false, 3u);
    auto r2 = pci::PciMsixBindSimple(pci::DeviceAddress{}, 0u, FakeHandler, nullptr);
    EXPECT_TRUE(r2.has_value());
    EXPECT_EQ(g_routed_lapic, 3u);
}

void TestMsixBindRefusesWideApicId()
{
    // C-B27: an x2APIC ID above 0xFF is not addressable in compat format;
    // refuse before a vector is allocated or a device entry programmed.
    ResetFakes(true, 0x100u);
    auto r = pci::PciMsixBindSimple(pci::DeviceAddress{}, 0u, FakeHandler, nullptr);
    EXPECT_FALSE(r.has_value());
    EXPECT_TRUE(r.error() == duetos::core::ErrorCode::Unsupported);
    EXPECT_EQ(g_alloc_calls, 0u);
    EXPECT_EQ(g_route_calls, 0u);
    EXPECT_EQ(g_installed_vector, 0u);
}

void TestMsixBindFailureReturnsVector()
{
    // C-U5 / C-B28: a route failure hands the vector back to the pool.
    ResetFakes(false, 0u);
    g_route_fails = true;
    auto r = pci::PciMsixBindSimple(pci::DeviceAddress{}, 0u, FakeHandler, nullptr);
    EXPECT_FALSE(r.has_value());
    EXPECT_EQ(g_freed_vector, g_next_vector);
}

pci::Device MakeDevice(u8 bus, u8 dev, u16 vendor, u16 device)
{
    pci::Device d{};
    d.addr = pci::DeviceAddress{.bus = bus, .device = dev, .function = 0u, ._pad = 0u};
    d.vendor_id = vendor;
    d.device_id = device;
    return d;
}

void TestEnumerationBarsSizeOncePerIdentity()
{
    // C-B16: the first enumeration sizes (BAR0 pair skips slot 1: 5 probes);
    // a rescan finding the same function gets the cached set, no probe.
    const pci::Device nvme = MakeDevice(0u, 2u, 0x1B36u, 0x0010u);
    const pci::Bar* first = pci::EnumerationBars(nvme);
    EXPECT_TRUE(first != nullptr);
    EXPECT_EQ(pci::g_read_bar_calls, 5u);
    const pci::Bar* again = pci::EnumerationBars(nvme);
    EXPECT_EQ(pci::g_read_bar_calls, 5u);
    EXPECT_TRUE(again == first);
    if (again != nullptr)
    {
        EXPECT_EQ(again[0].size, 0x4000u);
        EXPECT_TRUE(again[0].is_64bit);
        EXPECT_EQ(again[1].size, 0u);
        EXPECT_EQ(again[2].address, 0x81000000ULL);
    }

    // A different function at the same slot (hot-swap) is new and sized.
    const pci::Device swapped = MakeDevice(0u, 2u, 0x1B36u, 0x0011u);
    EXPECT_TRUE(pci::EnumerationBars(swapped) != nullptr);
    EXPECT_EQ(pci::g_read_bar_calls, 10u);

    // Full cache: an unseen function is refused, never sized blind.
    for (u32 i = 0u; pci::g_enum_bar_set_count < pci::kMaxEnumerationBarSets; ++i)
    {
        EXPECT_TRUE(pci::EnumerationBars(MakeDevice(static_cast<u8>(1u + i / 32u), static_cast<u8>(i % 32u), 0x1AF4u,
                                                    0x1000u)) != nullptr);
    }
    const u32 calls_when_full = pci::g_read_bar_calls;
    EXPECT_TRUE(pci::EnumerationBars(MakeDevice(0xFEu, 0u, 0x10DEu, 0x2C05u)) == nullptr);
    EXPECT_EQ(pci::g_read_bar_calls, calls_when_full);
    // ...while a cached one is still served.
    EXPECT_TRUE(pci::EnumerationBars(nvme) == first);
}

std::string ReadKernelFile(const char* rel)
{
    std::ifstream in(std::string(DUETOS_KERNEL_DIR) + "/" + rel, std::ios::binary);
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

void TestEnumerateGatesBarSizing()
{
    // C-B16: PciEnumerate's BAR log loop reads the EnumerationBars set and
    // never sizes a BAR itself.
    const std::string src = ReadKernelFile("drivers/pci/pci.cpp");
    const size_t begin = src.find("\nvoid EnumerateHoldingCycle()");
    EXPECT_TRUE(begin != std::string::npos);
    if (begin == std::string::npos)
    {
        return;
    }
    const size_t end = src.find("\n}\n", begin);
    EXPECT_TRUE(end != std::string::npos);
    const std::string body = src.substr(begin, end - begin);
    EXPECT_TRUE(body.find("EnumerationBars(d)") != std::string::npos);
    EXPECT_TRUE(body.find("PciReadBar(") == std::string::npos);
    EXPECT_TRUE(body.find("const Bar bar = bars[slot];") != std::string::npos);
}

} // namespace

int main()
{
    TestEcamBaseIsBusZeroRelative();
    TestMsixBindUsesX2apicId();
    TestMsixBindRefusesWideApicId();
    TestMsixBindFailureReturnsVector();
    TestEnumerationBarsSizeOncePerIdentity();
    TestEnumerateGatesBarSizing();
    return ::duetos_host_test::finish_main("test_pci_msix_ecam_w3u_c3");
}

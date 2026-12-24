// The ICH9 TCO driver takes I/O ports and a physical address from the LPC
// bridge's config space and then writes there. What the bridge reports is
// believed only when it fits the machine: PMBASE where the FADT puts the PM1a
// event block, and the root complex block inside the chipset's own window,
// which is never RAM.
//
// MapTco is compiled from kernel/drivers/watchdog/watchdog.cpp.

#include "host_test_helper.h"

#include "drivers/pci/pci.h"
#include "drivers/watchdog/chipset_watchdog.h"

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{
u32 g_pm_base = 0;
u32 g_rcba = 0;
u8 g_acpi_control = 0;
u32 g_fadt_pm1a_event = 0;
u32 g_maps = 0;
u64 g_mapped_phys = 0;
u8 g_page[16];
} // namespace

namespace duetos::drivers::pci
{
u32 PciConfigRead32(DeviceAddress, u8 offset)
{
    return offset == 0x40u ? g_pm_base : offset == 0xF0u ? g_rcba : 0u;
}
u8 PciConfigRead8(DeviceAddress, u8 offset)
{
    return offset == 0x44u ? g_acpi_control : 0u;
}
} // namespace duetos::drivers::pci

namespace duetos::acpi
{
u32 Pm1aEventPort()
{
    return g_fadt_pm1a_event;
}
} // namespace duetos::acpi

namespace duetos::mm
{
void* MapMmio(u64 phys, u64)
{
    ++g_maps;
    g_mapped_phys = phys;
    return g_page;
}
} // namespace duetos::mm

namespace duetos::drivers::watchdog
{
namespace
{
#include "wmt_constants.inc"
static_assert(kPciCommand == 0x04 && kPciCommandMemory == 2u); // the i6300ESB's; MapTco has no use for them
struct
{
    volatile u8* mmio;
    u16 tco_base;
} g_hw{};
#include "wmt_map_tco.inc"
} // namespace
} // namespace duetos::drivers::watchdog

using namespace duetos_host_test;

namespace
{
bool Map(u32 pm_base, u8 acpi_control, u32 rcba, u32 fadt)
{
    g_pm_base = pm_base;
    g_acpi_control = acpi_control;
    g_rcba = rcba;
    g_fadt_pm1a_event = fadt;
    g_maps = 0;
    duetos::drivers::watchdog::g_hw = {};
    const bool ok = duetos::drivers::watchdog::MapTco(duetos::drivers::pci::Device{});
    if (!ok)
        EXPECT_EQ(g_maps, 0u); // a refusal maps nothing
    return ok;
}
} // namespace

int main()
{
    // QEMU q35 and real ICH9 boards. Bit 0 of PMBASE says "I/O space".
    EXPECT_TRUE(Map(0x0601u, 0x80u, 0xFED1C001u, 0x600u));
    EXPECT_EQ(duetos::drivers::watchdog::g_hw.tco_base, 0x660u);
    EXPECT_EQ(g_mapped_phys, 0xFED1F410ULL);
    EXPECT_TRUE(Map(0x0401u, 0x80u, 0xFED1C001u, 0x400u));
    // Switched off by firmware.
    EXPECT_FALSE(Map(0x0601u, 0x00u, 0xFED1C001u, 0x600u));
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0xFED1C000u, 0x600u));
    EXPECT_FALSE(Map(0x0001u, 0x80u, 0xFED1C001u, 0x000u));
    // PMBASE is not where ACPI has its PM1a block: not this machine's bridge.
    EXPECT_FALSE(Map(0x1001u, 0x80u, 0xFED1C001u, 0x600u));
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0xFED1C001u, 0x000u));
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0xFED1C001u, 0x604u));
    // A root complex block in RAM, at the local APIC, or at the top of memory.
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0x00100001u, 0x600u));
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0x7FFFC001u, 0x600u));
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0xFECFC001u, 0x600u));
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0xFEE00001u, 0x600u));
    EXPECT_FALSE(Map(0x0601u, 0x80u, 0xFFFFC001u, 0x600u));
    // The edges of the window.
    EXPECT_TRUE(Map(0x0601u, 0x80u, 0xFED00001u, 0x600u));
    EXPECT_TRUE(Map(0x0601u, 0x80u, 0xFEDFC001u, 0x600u));
    return finish_main("watchdog_map_tco");
}

// Which I2C addresses ACPI gives the touchpad driver
// (drivers/input/i2c_hid_acpi.cpp + acpi/aml_crs_serial.h), evaluated by the
// real method interpreter over a synthetic namespace.

#include "host_test_helper.h"

#include "acpi/aml_crs_serial.h"
#include "aml_eval_host_stubs.h"
#include "drivers/input/i2c_hid_acpi.h"

using namespace duetos;
using namespace duetos::aml_test;
using acpi::AmlObjectKind;
using drivers::input::I2cControllerSite;
using drivers::input::I2cHidAcpiDevice;
using drivers::input::I2cHidFindAcpiDevices;

namespace duetos::arch
{
void SerialWriteDec(u64) {}
} // namespace duetos::arch

namespace
{

constexpr u32 kPnp0C50 = 0x500CD041u;

struct PadShape
{
    u16 address = 0x2C;
    const char* source = "\\_SB.PCI0.I2C1";
    bool dsm = true;
    int sta = 0x0F;
    u16 type_flags = 0;
    Bytes cid = Str("PNP0C50");
};

// A PCI Express root with an Intel-style controller at 15.1 and a touchpad.
void BuildIntel(const PadShape& s)
{
    g_objects.clear();
    Add("\\_SB_", AmlObjectKind::Scope);
    AddDevice("\\_SB_.PCI0");
    AddName("\\_SB_.PCI0._HID", Int(0x080AD041u));
    AddDevice("\\_SB_.PCI0.I2C1");
    AddName("\\_SB_.PCI0.I2C1._ADR", Int(0x00150001u));
    AddMethod("\\_SB_.PCI0.I2C1.FMCN", 0, Return(Pkg(0x12, Cat({{3}, Int(0x80), Int(0xE8), Int(30)}))));
    AddDevice("\\_SB_.PCI0.I2C1.TPD0");
    AddName("\\_SB_.PCI0.I2C1.TPD0._HID", Str("SYNA3602"));
    AddName("\\_SB_.PCI0.I2C1.TPD0._CID", s.cid);
    AddMethod("\\_SB_.PCI0.I2C1.TPD0._STA", 0, Return(Int(static_cast<u64>(s.sta))));
    const Bytes i2c = Cat({I2cSerialBus(s.address, 400000, s.source, 0x02, s.type_flags), EndTag()});
    AddMethod("\\_SB_.PCI0.I2C1.TPD0._CRS", 0,
              Cat({Name("SBFB", Buf(i2c)), Name("SBFI", Buf(Cat({ExtInterrupt(0x6D), EndTag()}))),
                   Return(Cat({{0x84}, Seg("SBFB"), Seg("SBFI"), {0x00}}))}));
    if (s.dsm)
        AddMethod("\\_SB_.PCI0.I2C1.TPD0._DSM", 4,
                  Cat({If(LEqual({0x68}, Buf(HidI2cUuid())),
                          If(LEqual({0x69}, Int(1)), If(LEqual({0x6A}, Int(1)), Return(Int(0x20))))),
                       Return(Buf({0x00}))}));
}

void TestIntelTouchpad()
{
    BuildIntel({});
    I2cHidAcpiDevice d[4];
    u32 named = 0;
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4, &named), 1u);
    EXPECT_EQ(named, 1u);
    EXPECT_STREQ(d[0].path, "\\_SB_.PCI0.I2C1.TPD0");
    EXPECT_EQ(d[0].address, 0x2C);
    EXPECT_EQ(d[0].speed_hz, 400000u);
    EXPECT_EQ(d[0].hid_descriptor_register, 0x20);
    EXPECT_TRUE(d[0].controller.site == I2cControllerSite::Pci);
    EXPECT_STREQ(d[0].controller.path, "\\_SB_.PCI0.I2C1");
    EXPECT_EQ(d[0].controller.pci_bus, 0u);
    EXPECT_EQ(d[0].controller.pci_device, 0x15u);
    EXPECT_EQ(d[0].controller.pci_function, 1u);
    EXPECT_TRUE(d[0].controller.fast.valid);
    EXPECT_EQ(d[0].controller.fast.hcnt, 0x80u);
    EXPECT_EQ(d[0].controller.fast.lcnt, 0xE8u);
    EXPECT_EQ(d[0].controller.fast.sda_hold, 30u);
    EXPECT_FALSE(d[0].controller.standard.valid);
}

// Names other ways firmware spells the controller.
void TestControllerNames()
{
    I2cHidAcpiDevice d[4];
    for (const char* name : {"I2C1", "^", "^^I2C1", "\\_SB_.PCI0.I2C1", "PCI0.I2C1"})
    {
        PadShape s;
        s.source = name;
        BuildIntel(s);
        const bool usable = name[0] != '^' || name[1] == '^';
        EXPECT_EQ(I2cHidFindAcpiDevices(d, 4), usable ? 1u : 0u);
    }
    for (const char* name : {"\\_SB.PCI0.I2C9", "\\", ".", "\\_SB..I2C1", "\\_SB.PCI0.", "TOOLONG", "^^^^^^^^I2C1"})
    {
        PadShape s;
        s.source = name;
        BuildIntel(s);
        EXPECT_EQ(I2cHidFindAcpiDevices(d, 4), 0u);
    }
}

// _CID as a list, whose ids may be strings or integers (ACPI 6.5, 6.1.2).
void TestCompatibleIdLists()
{
    I2cHidAcpiDevice d[4];
    const auto found = [&d](const Bytes& cid)
    {
        PadShape s;
        s.cid = cid;
        BuildIntel(s);
        return I2cHidFindAcpiDevices(d, 4);
    };
    EXPECT_EQ(found(Pkg(0x12, Cat({{2}, Str("SYNA0000"), Str("PNP0C50")}))), 1u);
    EXPECT_EQ(found(Pkg(0x12, Cat({{1}, Str("ACPI0C50")}))), 1u);
    EXPECT_EQ(found(Pkg(0x12, Cat({{2}, Str("SYNA0000"), Int(kPnp0C50)}))), 1u);
    EXPECT_EQ(found(Pkg(0x12, Cat({{2}, Str("SYNA0000"), Str("PNP0C5")}))), 0u);
    EXPECT_EQ(found(Pkg(0x12, {0})), 0u);
}

// An AMD laptop: static resources, integer _CID, a memory-mapped controller.
void TestAmdTouchpad()
{
    const auto build = [](const char* controller_id, u32 base = 0xFEDC5000u)
    {
        g_objects.clear();
        Add("\\_SB_", AmlObjectKind::Scope);
        AddDevice("\\_SB_.I2CD");
        AddName("\\_SB_.I2CD._HID", Str(controller_id));
        AddName("\\_SB_.I2CD._CRS", Buf(Cat({ExtInterrupt(6), Memory32Fixed(base, 0x1000u), EndTag()})));
        AddDevice("\\_SB_.I2CD.TPDD");
        AddName("\\_SB_.I2CD.TPDD._HID", Str("ELAN0650"));
        AddName("\\_SB_.I2CD.TPDD._CID", Int(kPnp0C50));
        AddName("\\_SB_.I2CD.TPDD._CRS", Buf(Cat({I2cSerialBus(0x15, 400000, "\\_SB.I2CD"), EndTag()})));
        AddMethod("\\_SB_.I2CD.TPDD._DSM", 4,
                  Cat({If(LEqual({0x68}, Buf(HidI2cUuid())), Return(Int(1))), Return(Buf({0x00}))}));
    };
    I2cHidAcpiDevice d[4];
    build("AMDI0010");
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4), 1u);
    EXPECT_EQ(d[0].address, 0x15);
    EXPECT_EQ(d[0].hid_descriptor_register, 1);
    EXPECT_TRUE(d[0].controller.site == I2cControllerSite::Mmio);
    EXPECT_EQ(d[0].controller.mmio_base, 0xFEDC5000u);
    EXPECT_EQ(d[0].controller.mmio_size, 0x1000u);
    // The driver maps whole pages, so a base inside one is refused here, where
    // the log can name the reason.
    build("AMDI0010", 0xFEDC5100u);
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4), 0u);
    // This one shares its bus with the security processor.
    build("AMDI0019");
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4), 0u);
}

void TestRefusals()
{
    I2cHidAcpiDevice d[4];
    u32 named = 0;
    // Addresses the SMBus safety policy protects stay refused, even from ACPI.
    for (const u16 a : {u16{0x50}, u16{0x36}, u16{0x48}, u16{0x0A}, u16{0x00}, u16{0x7A}, u16{0x12C}})
    {
        PadShape s;
        s.address = a;
        BuildIntel(s);
        EXPECT_EQ(I2cHidFindAcpiDevices(d, 4, &named), 0u);
        EXPECT_EQ(named, 1u);
    }
    PadShape ten_bit;
    ten_bit.type_flags = 1;
    BuildIntel(ten_bit);
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4), 0u);

    PadShape no_dsm;
    no_dsm.dsm = false;
    BuildIntel(no_dsm);
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4), 0u);

    PadShape absent;
    absent.sta = 0;
    BuildIntel(absent);
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4, &named), 0u);
    EXPECT_EQ(named, 0u);

    // A machine that names no such device.
    BuildIntel({});
    g_objects.pop_back(); // _DSM
    while (g_objects.size() > 6u)
        g_objects.pop_back();
    EXPECT_EQ(I2cHidFindAcpiDevices(d, 4, &named), 0u);
    EXPECT_EQ(named, 0u);
}

void TestDescriptorParser()
{
    const Bytes good = Cat({ExtInterrupt(1), I2cSerialBus(0x2C, 100000, "\\_SB.PCI0.I2C1"), EndTag()});
    acpi::AmlCrsI2cSerialBus out{};
    EXPECT_TRUE(acpi::AmlParseCrsI2cSerialBus(good.data(), static_cast<u32>(good.size()), &out));
    EXPECT_EQ(out.address, 0x2C);
    EXPECT_EQ(out.speed_hz, 100000u);
    EXPECT_STREQ(out.controller, "\\_SB.PCI0.I2C1");
    // Cut anywhere, the template has no End Tag left and is refused whole.
    for (usize n = 0; n + 2u < good.size(); ++n)
    {
        const Bytes cut(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(n));
        EXPECT_FALSE(acpi::AmlParseCrsI2cSerialBus(cut.data(), static_cast<u32>(cut.size()), &out));
    }
    // SPI bus type, and a device-initiated connection.
    Bytes spi = good;
    spi[9 + 5] = 2;
    EXPECT_FALSE(acpi::AmlParseCrsI2cSerialBus(spi.data(), static_cast<u32>(spi.size()), &out));
    const Bytes target = Cat({I2cSerialBus(0x2C, 100000, "X", 0x03), EndTag()});
    EXPECT_FALSE(acpi::AmlParseCrsI2cSerialBus(target.data(), static_cast<u32>(target.size()), &out));
    // A source name that does not fit is not cut short.
    const std::string longname(70, 'A');
    const Bytes long_source = Cat({I2cSerialBus(0x2C, 100000, longname.c_str()), EndTag()});
    EXPECT_FALSE(acpi::AmlParseCrsI2cSerialBus(long_source.data(), static_cast<u32>(long_source.size()), &out));
}

} // namespace

int main()
{
    TestIntelTouchpad();
    TestControllerNames();
    TestCompatibleIdLists();
    TestAmdTouchpad();
    TestRefusals();
    TestDescriptorParser();
    return ::duetos_host_test::finish_main("test_i2c_hid_acpi");
}

// The AML shapes laptop firmware uses in a touchpad's _CRS and _DSM:
// names declared inside a method, CreateWordField on them, a template joined
// from two parts, a Switch over ToInteger(Arg2), and a UUID comparison.
//
// Compiles kernel/acpi/aml_eval.cpp and runs it on hand-spelled bytecode.

#include "host_test_helper.h"

#include "aml_eval_host_stubs.h"

using namespace duetos;
using namespace duetos::acpi;
using namespace duetos::aml_test;

namespace
{

constexpr const char* kPad = "\\_SB_.PCI0.I2C1.TPD0";

const Bytes kArg0{0x68};
const Bytes kArg2{0x6A};

void AddPad()
{
    g_objects.clear();
    Add("\\_SB_", AmlObjectKind::Scope);
    AddDevice("\\_SB_.PCI0");
    AddDevice("\\_SB_.PCI0.I2C1");
    AddDevice(kPad);
}

// Name(_T_0, 0); If (Arg0 == UUID) { While (One) { _T_0 = ToInteger(Arg2);
//   If (_T_0 == 0) { Return (Buffer {3}) }  If (_T_0 == 1) { Return (0x20) }
//   Break } }  Return (Buffer {0})
Bytes DsmBody()
{
    const Bytes loop = Cat({Store(Cat({{0x99}, kArg2, {0x00}}), Seg("_T_0")),
                            If(LEqual(Seg("_T_0"), Int(0)), Return(Buf({0x03}))),
                            If(LEqual(Seg("_T_0"), Int(1)), Return(Int(0x20))),
                            {0xA5}});
    return Cat({Name("_T_0", Int(0)), If(LEqual(kArg0, Buf(HidI2cUuid())), Pkg(0xA2, Cat({{0x01}, loop}))),
                Return(Buf({0x00}))});
}

AmlValue BufferValue(const Bytes& b)
{
    AmlValue v;
    v.type = AmlType::Buffer;
    v.len = static_cast<u16>(b.size());
    std::memcpy(v.bytes, b.data(), b.size());
    return v;
}

void TestDsmSwitchAndUuidCompare()
{
    AddPad();
    AddMethod("\\_SB_.PCI0.I2C1.TPD0._DSM", 4, DsmBody());

    AmlValue args[4];
    args[0] = BufferValue(HidI2cUuid());
    args[1] = AmlValue::Int(1);
    args[2] = AmlValue::Int(1);
    args[3].type = AmlType::Package;

    AmlValue out;
    EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._DSM", args, 4, &out).has_value());
    EXPECT_TRUE(out.type == AmlType::Integer);
    EXPECT_EQ(out.integer, 0x20u);

    args[2] = AmlValue::Int(0);
    EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._DSM", args, 4, &out).has_value());
    EXPECT_TRUE(out.type == AmlType::Buffer);
    EXPECT_EQ(out.bytes[0], 0x03u);

    // A UUID that differs only past its eighth byte is another UUID.
    Bytes other = HidI2cUuid();
    other[15] = static_cast<u8>(other[15] ^ 1u);
    args[0] = BufferValue(other);
    args[2] = AmlValue::Int(1);
    EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._DSM", args, 4, &out).has_value());
    EXPECT_TRUE(out.type == AmlType::Buffer);
    EXPECT_EQ(out.bytes[0], 0x00u);
}

// Name(SBFB, I2C template with address 0); Name(SBFI, interrupt template)
// CreateWordField(SBFB, 0x10, BADR); BADR = <addr>
// Return (ConcatenateResTemplate(SBFB, SBFI))
Bytes CrsBody(u64 field_index)
{
    const Bytes i2c = Cat({I2cSerialBus(0, 400000, "\\_SB.PCI0.I2C1"), EndTag()});
    const Bytes irq = Cat({ExtInterrupt(0x6D), EndTag()});
    return Cat({Name("SBFB", Buf(i2c)), Name("SBFI", Buf(irq)),
                Cat({{0x8B}, Seg("SBFB"), Int(field_index), Seg("BADR")}), Store(Int(0x2C), Seg("BADR")),
                Return(Cat({{0x84}, Seg("SBFB"), Seg("SBFI"), {0x00}}))});
}

void TestCrsBuiltInsideAMethod()
{
    AddPad();
    AddMethod("\\_SB_.PCI0.I2C1.TPD0._CRS", 0, CrsBody(0x10));
    AmlValue out;
    EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._CRS", nullptr, 0, &out).has_value());
    EXPECT_TRUE(out.type == AmlType::Buffer);
    const Bytes want = Cat({I2cSerialBus(0x2C, 400000, "\\_SB.PCI0.I2C1"), ExtInterrupt(0x6D), EndTag()});
    EXPECT_EQ(static_cast<usize>(out.len), want.size());
    EXPECT_TRUE(out.len == want.size() && std::memcmp(out.bytes, want.data(), want.size()) == 0);

    // The method's names do not outlive the call: a second run starts fresh.
    AmlValue again;
    EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._CRS", nullptr, 0, &again).has_value());
    EXPECT_TRUE(again.len == out.len && std::memcmp(again.bytes, out.bytes, out.len) == 0);
}

// A device-level template edited by the method, and a field read back.
void TestFieldOnADeviceLevelTemplate()
{
    AddPad();
    AddName("\\_SB_.PCI0.I2C1.TPD0.SBFB", Buf(Cat({I2cSerialBus(0x15, 400000, "\\_SB.PCI0.I2C1"), EndTag()})));
    AddMethod("\\_SB_.PCI0.I2C1.TPD0.RDAD", 0,
              Cat({Cat({{0x8B}, Seg("SBFB"), Int(0x10), Seg("BADR")}), Return(Seg("BADR"))}));
    AddMethod(
        "\\_SB_.PCI0.I2C1.TPD0._CRS", 0,
        Cat({Cat({{0x8B}, Seg("SBFB"), Int(0x10), Seg("BADR")}), Store(Int(0x2C), Seg("BADR")), Return(Seg("SBFB"))}));
    u64 v = 0;
    EXPECT_TRUE(AmlEvaluateInteger("\\_SB_.PCI0.I2C1.TPD0.RDAD", &v));
    EXPECT_EQ(v, 0x15u);
    AmlValue out;
    EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._CRS", nullptr, 0, &out).has_value());
    EXPECT_TRUE(out.type == AmlType::Buffer);
    EXPECT_EQ(out.bytes[16], 0x2Cu);
}

// ToString(Source, Length, Result): three operands, and Length limits the copy.
void TestToString()
{
    const Bytes ones{0xFF};
    const Bytes local0{0x60};
    const Bytes no_target{0x00};
    const auto to_string = [](const Bytes& source, const Bytes& length, const Bytes& target)
    { return Cat({{0x9C}, source, length, target}); };
    const Bytes text = Buf({'A', 'B', 'C', 'D', 'E', 0x00, 'F'});
    struct Case
    {
        Bytes body;
        const char* want;
    };
    const Case cases[] = {
        {Return(to_string(text, Int(3), no_target)), "ABC"},
        {Return(to_string(text, ones, no_target)), "ABCDE"}, // Ones: up to the NUL
        {Return(to_string(text, Int(0x40), no_target)), "ABCDE"},
        {Return(to_string(text, Int(0), no_target)), ""},
        {Return(to_string(Str("PNP0C50"), Int(3), no_target)), "PNP"},
        {Cat({to_string(text, Int(2), local0), Return(local0)}), "AB"},
        // Longer than a value holds: cut, and still terminated.
        {Return(to_string(Buf(Bytes(300, 'x')), ones, no_target)), nullptr},
    };
    for (const Case& c : cases)
    {
        AddPad();
        AddMethod("\\_SB_.PCI0.I2C1.TPD0.TSTR", 0, c.body);
        AmlValue out;
        EXPECT_TRUE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0.TSTR", nullptr, 0, &out).has_value());
        EXPECT_TRUE(out.type == AmlType::String);
        if (c.want != nullptr)
        {
            EXPECT_EQ(static_cast<usize>(out.len), std::strlen(c.want));
            EXPECT_STREQ(reinterpret_cast<const char*>(out.bytes), c.want);
        }
        else
        {
            EXPECT_EQ(out.len, kAmlBufCap - 1u);
            EXPECT_EQ(out.bytes[kAmlBufCap - 1u], 0u);
        }
    }
}

void TestMalformedShapesFailClosed()
{
    AddPad();
    // A field past the end of its buffer.
    AddMethod("\\_SB_.PCI0.I2C1.TPD0._CRS", 0, CrsBody(0x200));
    AmlValue out;
    EXPECT_FALSE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._CRS", nullptr, 0, &out).has_value());

    // A field index near 2^64 must not wrap back into the buffer.
    AddPad();
    AddMethod(
        "\\_SB_.PCI0.I2C1.TPD0._CRS", 0,
        Cat({Name("SBFB", Buf(Cat({I2cSerialBus(0, 400000, "X"), EndTag()}))),
             Cat({{0x8B}, Seg("SBFB"), {0xFF}, Seg("BADR")}), Store(Int(0x2C), Seg("BADR")), Return(Seg("SBFB"))}));
    EXPECT_FALSE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._CRS", nullptr, 0, &out).has_value());

    // A resource template with no End Tag cannot be joined.
    AddPad();
    AddMethod("\\_SB_.PCI0.I2C1.TPD0._CRS", 0,
              Cat({Name("SBFB", Buf(I2cSerialBus(0x2C, 400000, "X"))), Name("SBFI", Buf(EndTag())),
                   Return(Cat({{0x84}, Seg("SBFB"), Seg("SBFI"), {0x00}}))}));
    EXPECT_FALSE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._CRS", nullptr, 0, &out).has_value());

    // More names than one evaluation may declare.
    AddPad();
    Bytes many;
    for (char c = 'A'; c <= 'Z'; ++c)
    {
        const char seg[5] = {'N', 'M', '_', c, '\0'};
        many = Cat({many, Name(seg, Int(5))});
    }
    AddMethod("\\_SB_.PCI0.I2C1.TPD0._CRS", 0, Cat({many, Return(Int(1))}));
    EXPECT_FALSE(AmlEvaluate("\\_SB_.PCI0.I2C1.TPD0._CRS", nullptr, 0, &out).has_value());
}

} // namespace

int main()
{
    TestDsmSwitchAndUuidCompare();
    TestCrsBuiltInsideAMethod();
    TestFieldOnADeviceLevelTemplate();
    TestToString();
    TestMalformedShapesFailClosed();
    return ::duetos_host_test::finish_main("test_aml_method_buffers");
}

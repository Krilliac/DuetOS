// Hosted test for the ACPI root-bus scan (kernel/acpi/pci_roots.cpp) that
// feeds the DMA requester-id alias resolver. The real AML evaluator
// (aml_eval.cpp) runs over hand-assembled AML; only the namespace table is a
// fake.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/aml.h"
#include "acpi/aml_eval.h"
#include "acpi/pci_roots.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "log/klog.h"
#include "mm/page.h"
#include "time/timekeeper.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <string>
#include <vector>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::acpi;

namespace
{

using Bytes = std::vector<u8>;

struct Object
{
    AmlNamespaceEntry entry;
    Bytes aml; // Name: the DataRefObject. Method: the body.
};

std::deque<Object> g_objects;
u32 g_reported_count = 0; // 0 = the real number
u32 g_body_reads = 0;     // Name / Method values handed to the evaluator

void Add(const std::string& path, AmlObjectKind kind, Bytes aml = {})
{
    Object o{};
    std::snprintf(o.entry.path, sizeof(o.entry.path), "%s", path.c_str());
    o.entry.kind = kind;
    o.aml = std::move(aml);
    g_objects.push_back(o);
}

Bytes Int(u32 v)
{
    return {0x0C, static_cast<u8>(v), static_cast<u8>(v >> 8), static_cast<u8>(v >> 16), static_cast<u8>(v >> 24)};
}

Bytes Str(const char* s)
{
    Bytes b{0x0D};
    b.insert(b.end(), s, s + std::strlen(s) + 1);
    return b;
}

// PkgLength + body, in the two-byte form.
Bytes Packaged(u8 op, const Bytes& body)
{
    const u32 len = static_cast<u32>(body.size()) + 2u;
    Bytes b{op, static_cast<u8>(0x40u | (len & 0x0Fu)), static_cast<u8>(len >> 4)};
    b.insert(b.end(), body.begin(), body.end());
    return b;
}

Bytes Buffer(const Bytes& data)
{
    Bytes body{0x0B, static_cast<u8>(data.size()), static_cast<u8>(data.size() >> 8)};
    body.insert(body.end(), data.begin(), data.end());
    return Packaged(0x11, body);
}

Bytes Return(Bytes value)
{
    value.insert(value.begin(), 0xA4);
    return value;
}

// WordBusNumber(min..max) as iasl and QEMU emit it.
Bytes BusRange(u16 min, u16 max)
{
    const u16 n = static_cast<u16>(max - min + 1);
    Bytes b{0x88, 0x0D, 0x00, 0x02, 0x0C, 0x00, 0x00, 0x00}; // tag, length, type 2 = bus, flags, granularity
    for (const u16 field : {min, max, u16{0}, n})            // _MIN, _MAX, _TRA, _LEN
    {
        b.push_back(static_cast<u8>(field));
        b.push_back(static_cast<u8>(field >> 8));
    }
    return b;
}

Bytes Concat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const Bytes& p : parts)
    {
        out.insert(out.end(), p.begin(), p.end());
    }
    return out;
}

const Bytes kIoPort{0x47, 0x01, 0xF8, 0x0C, 0xF8, 0x0C, 0x01, 0x08}; // IO(Decode16, 0xCF8, ..)
const Bytes kEndTag{0x79, 0x00};
constexpr u32 kPnp0a03 = 0x030AD041u;
constexpr u32 kPnp0a08 = 0x080AD041u;

// A PCIe host bridge device; more leaves are added by the caller.
std::string HostBridge(const char* name)
{
    const std::string dev = std::string("\\_SB.") + name;
    Add(dev, AmlObjectKind::Device);
    Add(dev + "._HID", AmlObjectKind::Name, Int(kPnp0a08));
    return dev;
}

void Reset()
{
    g_objects.clear();
    g_reported_count = 0u;
    g_body_reads = 0u;
}

struct Roots
{
    bool complete;
    std::vector<u8> buses;
};

Roots Scan(u32 cap = kMaxPciRootBuses)
{
    u8 buses[kMaxPciRootBuses] = {};
    u32 n = 0xFFFFFFFFu;
    const bool complete = AcpiPciRootBuses(buses, cap, &n);
    EXPECT_TRUE(n <= cap);
    n = n <= cap ? n : 0u;
    return Roots{complete, std::vector<u8>(buses, buses + n)};
}

using Buses = std::vector<u8>;

} // namespace

// --- Kernel symbols aml_eval.cpp and pci_roots.cpp need ---------------------

namespace duetos::acpi
{
const void* AcpiMapTable(u64, u64)
{
    return nullptr;
}
u32 AmlNamespaceCount()
{
    return g_reported_count != 0u ? g_reported_count : static_cast<u32>(g_objects.size());
}
const AmlNamespaceEntry* AmlNamespaceEntryAt(u32 i)
{
    return i < g_objects.size() ? &g_objects[i].entry : nullptr;
}
const AmlNamespaceEntry* AmlNamespaceFind(const char* path)
{
    for (const Object& o : g_objects)
    {
        if (std::strcmp(o.entry.path, path) == 0)
        {
            return &o.entry;
        }
    }
    return nullptr;
}
u32 AmlNamespaceCountByKind(AmlObjectKind)
{
    return 0;
}
const AmlRegionInfo* AmlRegionFind(const char*)
{
    return nullptr;
}
const AmlFieldInfo* AmlFieldFind(const char*)
{
    return nullptr;
}
bool AmlMethodBody(const AmlNamespaceEntry* e, const u8** body, u32* len, u8* argc)
{
    ++g_body_reads;
    const auto* o = reinterpret_cast<const Object*>(e); // entry is the first member
    *body = o->aml.data();
    *len = static_cast<u32>(o->aml.size());
    *argc = 0;
    return true;
}
bool AmlNameValue(const AmlNamespaceEntry* e, const u8** data, u32* len)
{
    ++g_body_reads;
    const auto* o = reinterpret_cast<const Object*>(e);
    *data = o->aml.data();
    *len = static_cast<u32>(o->aml.size());
    return true;
}
} // namespace duetos::acpi

namespace duetos::mm
{
void* PhysToVirt(PhysAddr)
{
    return nullptr;
}
} // namespace duetos::mm
namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch
namespace duetos::time
{
u64 MonotonicNs()
{
    return 1'000'000ULL;
}
} // namespace duetos::time
namespace duetos::core
{
[[noreturn]] void Panic(const char*, const char*)
{
    std::abort();
}
[[noreturn]] void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

namespace
{

// The shape QEMU builds for q35 + pxb-pcie: PCI0 without _BBN, PC20 with one.
void TestQemuTwoRoots()
{
    Reset();
    const std::string pci0 = HostBridge("PCI0");
    Add(pci0 + "._CRS", AmlObjectKind::Name, Buffer(Concat({BusRange(0x00, 0x1F), kIoPort, kEndTag})));
    const std::string pc20 = HostBridge("PC20");
    Add(pc20 + "._BBN", AmlObjectKind::Name, {0x0A, 0x20});
    Add("\\_SB.PCI0.ISA_", AmlObjectKind::Device);
    Add("\\_SB.PCI0.ISA_._HID", AmlObjectKind::Name, Int(0x0105D041u));
    const Roots r = Scan();
    EXPECT_TRUE(r.complete);
    EXPECT_TRUE(r.buses == (Buses{0x00, 0x20}));
}

// One host bridge (or none): bus 0, and none of its other objects is read.
void TestSingleRootIsBusZero()
{
    Reset();
    EXPECT_TRUE(Scan().buses == Buses{0x00});
    const std::string pci0 = HostBridge("PCI0");
    Add(pci0 + "._BBN", AmlObjectKind::Method, {0xFE}); // not evaluable
    Add(pci0 + "._CRS", AmlObjectKind::Method, {0xFE});
    const Roots r = Scan();
    EXPECT_TRUE(r.complete);
    EXPECT_TRUE(r.buses == Buses{0x00});
    EXPECT_EQ(g_body_reads, 1u); // the _HID
    // A full table with one bridge in it changes nothing either.
    g_reported_count = kMaxAmlNsEntries;
    EXPECT_TRUE(Scan().complete);
}

void TestIdForms()
{
    Reset();
    HostBridge("PCI0");
    // String _HID.
    Add("\\_SB.PCI1", AmlObjectKind::Device);
    Add("\\_SB.PCI1._HID", AmlObjectKind::Name, Str("PNP0A03"));
    Add("\\_SB.PCI1._BBN", AmlObjectKind::Method, Return({0x0A, 0x40}));
    // _HID of something else, integer _CID.
    Add("\\_SB.PCI2", AmlObjectKind::Device);
    Add("\\_SB.PCI2._HID", AmlObjectKind::Name, Str("ABCD0001"));
    Add("\\_SB.PCI2._CID", AmlObjectKind::Name, Int(kPnp0a03));
    Add("\\_SB.PCI2._BBN", AmlObjectKind::Name, {0x0A, 0x60});
    // CXL host bridge: _HID ACPI0016, _CID a package of both ids.
    Add("\\_SB.CXL0", AmlObjectKind::Device);
    Add("\\_SB.CXL0._HID", AmlObjectKind::Name, Str("ACPI0016"));
    Add("\\_SB.CXL0._CID", AmlObjectKind::Name, Packaged(0x12, Concat({{0x02}, Int(0x12345678u), Int(kPnp0a08)})));
    Add("\\_SB.CXL0._BBN", AmlObjectKind::Name, {0x0A, 0x80});
    // Look-alikes.
    Add("\\_SB.LNKA", AmlObjectKind::Device);
    Add("\\_SB.LNKA._HID", AmlObjectKind::Name, Str("PNP0A05"));
    Add("\\_SB.LNKA._BBN", AmlObjectKind::Name, {0x0A, 0x90});
    const Roots r = Scan();
    EXPECT_TRUE(r.complete);
    EXPECT_TRUE(r.buses == (Buses{0x00, 0x40, 0x60, 0x80}));
}

// A _CID list may name its ids as strings, as integers, or as both.
void TestCidListOfStrings()
{
    Reset();
    HostBridge("PCI0");
    Add(HostBridge("PCI1") + "._BBN", AmlObjectKind::Name, {0x0A, 0x40});
    const auto with_cid_list = [](const char* name, u8 bus, AmlObjectKind kind, const Bytes& cid)
    {
        const std::string dev = std::string("\\_SB.") + name;
        Add(dev, AmlObjectKind::Device);
        Add(dev + "._HID", AmlObjectKind::Name, Str("ACPI0016"));
        Add(dev + "._CID", kind, cid);
        Add(dev + "._BBN", AmlObjectKind::Name, {0x0A, bus});
    };
    with_cid_list("CXL0", 0x80, AmlObjectKind::Name,
                  Packaged(0x12, Concat({{0x02}, Str("PNP0A08"), Str("PNP0A03")})));
    with_cid_list("CXL1", 0xA0, AmlObjectKind::Name,
                  Packaged(0x12, Concat({{0x02}, Int(0x12345678u), Str("PNP0A03")})));
    with_cid_list("CXL2", 0xC0, AmlObjectKind::Method,
                  Return(Packaged(0x12, Concat({{0x02}, Str("ABCD0001"), Str("PNP0A08")}))));
    // Neither id: not a host bridge.
    with_cid_list("LNKB", 0xE0, AmlObjectKind::Name,
                  Packaged(0x12, Concat({{0x03}, Str("PNP0A05"), Str("PNP0A08X"), Str("PNP0A0")})));
    const Roots r = Scan();
    EXPECT_TRUE(r.complete);
    EXPECT_TRUE(r.buses == (Buses{0x00, 0x40, 0x80, 0xA0, 0xC0}));
}

// Empty sockets are declared and absent; another segment has its own numbers.
void TestAbsentAndOtherSegmentSkipped()
{
    Reset();
    HostBridge("PC00");
    const std::string absent = HostBridge("PC01");
    Add(absent + "._BBN", AmlObjectKind::Name, {0x0A, 0x10});
    Add(absent + "._STA", AmlObjectKind::Method, Return({0x00}));
    const std::string present = HostBridge("PC02");
    Add(present + "._BBN", AmlObjectKind::Name, {0x0A, 0x40});
    Add(present + "._STA", AmlObjectKind::Method, Return({0x0A, 0x0F}));
    const std::string segment1 = HostBridge("PC03");
    Add(segment1 + "._BBN", AmlObjectKind::Name, {0x0A, 0x05});
    Add(segment1 + "._SEG", AmlObjectKind::Name, {0x01});
    const std::string odd_sta = HostBridge("PC04");
    Add(odd_sta + "._BBN", AmlObjectKind::Name, {0x0A, 0x80});
    Add(odd_sta + "._STA", AmlObjectKind::Method, Return({0xFE})); // does not evaluate: present
    const Roots r = Scan();
    EXPECT_TRUE(r.complete);
    EXPECT_TRUE(r.buses == (Buses{0x00, 0x40, 0x80}));
}

void TestCrsWhenBbnIsNoHelp()
{
    Reset();
    const std::string a = HostBridge("PC00");
    Add(a + "._BBN", AmlObjectKind::Name, {0x00});
    Add(a + "._CRS", AmlObjectKind::Name, Buffer(Concat({BusRange(0x00, 0x3F), kEndTag})));
    const std::string zero_bbn = HostBridge("PC01");
    Add(zero_bbn + "._BBN", AmlObjectKind::Name, {0x00});
    Add(zero_bbn + "._CRS", AmlObjectKind::Name, Buffer(Concat({kIoPort, BusRange(0x40, 0x7F), kEndTag})));
    const std::string bad_bbn = HostBridge("PC02");
    Add(bad_bbn + "._BBN", AmlObjectKind::Method, Return({0xFE}));
    Add(bad_bbn + "._CRS", AmlObjectKind::Method, Return(Buffer(Concat({BusRange(0x80, 0xBF), kEndTag}))));
    const Roots r = Scan();
    EXPECT_TRUE(r.complete);
    EXPECT_TRUE(r.buses == (Buses{0x00, 0x40, 0x80}));
}

void TestUnknownNumberIsIncomplete()
{
    // Unreadable _BBN, no _CRS.
    Reset();
    HostBridge("PC00");
    Add(HostBridge("PC01") + "._BBN", AmlObjectKind::Method, Return({0xFE}));
    Roots r = Scan();
    EXPECT_FALSE(r.complete);
    EXPECT_TRUE(r.buses == Buses{0x00});
    // Out of range (a failed field read is all ones).
    Reset();
    HostBridge("PC00");
    Add(HostBridge("PC01") + "._BBN", AmlObjectKind::Name, {0xFF});
    EXPECT_FALSE(Scan().complete);
    // Two bridges that both read as bus 0.
    Reset();
    HostBridge("PC00");
    HostBridge("PC01");
    r = Scan();
    EXPECT_FALSE(r.complete);
    EXPECT_TRUE(r.buses == Buses{0x00});
    // Two roots known, but the namespace table is full: a third may be missing.
    Reset();
    HostBridge("PC00");
    Add(HostBridge("PC01") + "._BBN", AmlObjectKind::Name, {0x0A, 0x40});
    EXPECT_TRUE(Scan().complete);
    g_reported_count = kMaxAmlNsEntries;
    r = Scan();
    EXPECT_FALSE(r.complete);
    EXPECT_TRUE(r.buses == (Buses{0x00, 0x40}));
    // Caller's array too small.
    g_reported_count = 0u;
    EXPECT_FALSE(Scan(1u).complete);
}

void TestCrsParserBounds()
{
    u8 bus = 0xEE;
    const Bytes good = Concat({kIoPort, BusRange(0x40, 0x7F), kEndTag});
    EXPECT_TRUE(AmlParseCrsBusStart(good.data(), static_cast<u32>(good.size()), &bus));
    EXPECT_EQ(u32{bus}, 0x40u);
    // Every truncation in front of the end of the descriptor finds nothing.
    // The copy is exact-size so ASan sees an over-read.
    const u32 need = static_cast<u32>(kIoPort.size() + 16u);
    for (u32 n = 0u; n < need; ++n)
    {
        const Bytes cut(good.begin(), good.begin() + n);
        EXPECT_FALSE(AmlParseCrsBusStart(cut.data(), n, &bus));
    }
    // After the End Tag, memory ranges, empty ranges, numbers above 255.
    const Bytes after = Concat({kEndTag, BusRange(0x40, 0x7F)});
    EXPECT_FALSE(AmlParseCrsBusStart(after.data(), static_cast<u32>(after.size()), &bus));
    Bytes memory = Concat({BusRange(0x40, 0x7F), kEndTag});
    memory[3] = 0x00;
    EXPECT_FALSE(AmlParseCrsBusStart(memory.data(), static_cast<u32>(memory.size()), &bus));
    Bytes empty = Concat({BusRange(0x40, 0x7F), kEndTag});
    empty[14] = 0x00;
    empty[15] = 0x00;
    EXPECT_FALSE(AmlParseCrsBusStart(empty.data(), static_cast<u32>(empty.size()), &bus));
    const Bytes high = Concat({BusRange(0x140, 0x17F), kEndTag});
    EXPECT_FALSE(AmlParseCrsBusStart(high.data(), static_cast<u32>(high.size()), &bus));
    EXPECT_FALSE(AmlParseCrsBusStart(nullptr, 4u, &bus));
}

} // namespace

int main()
{
    TestQemuTwoRoots();
    TestSingleRootIsBusZero();
    TestIdForms();
    TestCidListOfStrings();
    TestAbsentAndOtherSegmentSkipped();
    TestCrsWhenBbnIsNoHelp();
    TestUnknownNumberIsIncomplete();
    TestCrsParserBounds();
    return ::duetos_host_test::finish_main("test_acpi_pci_roots");
}

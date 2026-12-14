// Hosted unit tests for deep-pass lane H7 (ACPI static tables + SCI GPE re-arm).
//
//   B17  ParseMadt must skip an entry whose declared length is shorter than
//        its type's body instead of casting and reading the full body (it
//        read the next entry's bytes, or past the table end for the last
//        entry). The real ParseMadt / MadtEntryMinLength bodies are pulled
//        out of kernel/acpi/acpi.cpp by host_kernel_function at configure
//        time and compiled against the wire structs below.
//   B18  The FADT-referenced DSDT must pass the same signature + checksum
//        gate as every SSDT (DsdtTableValid, extracted the same way).
//   B15  AcpiSciGpeBlockReenable (kernel/acpi/acpi_sci.h) against a fake GPE
//        block whose status latches regardless of the enable bit: an edge
//        that arrived while masked must survive the re-arm; a level bit's
//        status must be cleared.
//
// The MADT tables are heap-allocated at their exact size so ASan flags any
// read past the table end.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "acpi/acpi_sci.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::uptr;

// Logging / panic shims the extracted bodies reference.
#undef KLOG_WARN_V
#undef KLOG_ONCE_WARN_V
#define KLOG_WARN_V(subsys, msg, value) (++g_madt_warns)
#define KLOG_ONCE_WARN_V(subsys, msg, value) (++g_madt_warns)

namespace
{

int g_madt_warns = 0;
int g_madt_panics = 0;

[[noreturn]] void PanicAcpi(const char* message)
{
    ++g_madt_panics;
    std::fprintf(stderr, "PanicAcpi: %s\n", message);
    std::abort();
}

// Wire structs: byte-for-byte copies of the anonymous-namespace layouts in
// kernel/acpi/acpi.cpp (static_asserts there pin the same sizes).
#pragma pack(push, 1)
struct SdtHeader
{
    char signature[4];
    u32 length;
    u8 revision;
    u8 checksum;
    char oem_id[6];
    char oem_table_id[8];
    u32 oem_revision;
    u32 creator_id;
    u32 creator_revision;
};
struct Madt
{
    SdtHeader header;
    u32 local_apic_addr;
    u32 flags;
};
struct MadtEntryHeader
{
    u8 type;
    u8 length;
};
struct MadtIoApic
{
    MadtEntryHeader header;
    u8 id;
    u8 reserved;
    u32 address;
    u32 gsi_base;
};
struct MadtIntSourceOverride
{
    MadtEntryHeader header;
    u8 bus;
    u8 source;
    u32 gsi;
    u16 flags;
};
struct MadtLapicAddrOverride
{
    MadtEntryHeader header;
    u16 reserved;
    u64 address;
};
struct MadtLocalX2Apic
{
    MadtEntryHeader header;
    u16 reserved;
    u32 apic_id;
    u32 flags;
    u32 processor_uid;
};
#pragma pack(pop)
static_assert(sizeof(SdtHeader) == 36);
static_assert(sizeof(MadtIoApic) == 12);
static_assert(sizeof(MadtLocalX2Apic) == 16);

constexpr u8 kMadtEntryLapic = 0;
constexpr u8 kMadtEntryIoApic = 1;
constexpr u8 kMadtEntryIntSourceOverride = 2;
constexpr u8 kMadtEntryLapicAddrOverride = 5;
constexpr u8 kMadtEntryLocalX2Apic = 9;
constexpr u8 kMadtEntryLocalX2ApicNmi = 10;
constexpr u32 kLapicFlagEnabled = 1U << 0;
constexpr u32 kLapicFlagOnlineCapable = 1U << 1;
constexpr u32 kX2ApicIdInvalid = 0xFFFFFFFFu;

using duetos::acpi::InterruptOverride;
using duetos::acpi::IoApicRecord;
using duetos::acpi::kMaxCpus;
using duetos::acpi::kMaxInterruptOverrides;
using duetos::acpi::kMaxIoapics;
using duetos::acpi::LapicRecord;

u64 g_lapic_address = 0;
IoApicRecord g_ioapics[kMaxIoapics]{};
u64 g_ioapic_count = 0;
InterruptOverride g_overrides[kMaxInterruptOverrides]{};
u64 g_override_count = 0;
LapicRecord g_lapics[kMaxCpus]{};
u64 g_lapic_count = 0;

#include "h7_madt_min_length.inc"

#include "h7_parse_madt.inc"

#include "h7_bytes_equal.inc"

#include "h7_checksum_ok.inc"

#include "h7_dsdt_table_valid.inc"

void ResetMadtState()
{
    g_lapic_address = 0;
    g_ioapic_count = 0;
    g_override_count = 0;
    g_lapic_count = 0;
    g_madt_warns = 0;
    std::memset(g_ioapics, 0, sizeof(g_ioapics));
}

// Build an exact-size MADT on the heap: header + the given entry bytes.
std::unique_ptr<u8[]> MakeMadt(const u8* entries, u32 entries_len, u32* out_len)
{
    const u32 total = static_cast<u32>(sizeof(Madt)) + entries_len;
    auto buf = std::make_unique<u8[]>(total);
    auto* m = reinterpret_cast<Madt*>(buf.get());
    std::memcpy(m->header.signature, "APIC", 4);
    m->header.length = total;
    m->local_apic_addr = 0xFEE00000u;
    std::memcpy(buf.get() + sizeof(Madt), entries, entries_len);
    *out_len = total;
    return buf;
}

void TestMadtShortEntryMidTable()
{
    ResetMadtState();
    // [IOAPIC declaring length 2][well-formed IOAPIC id 7]
    const u8 entries[] = {
        kMadtEntryIoApic, 2,                                             // truncated type-1 entry
        kMadtEntryIoApic, 12, 7, 0, 0x00, 0x10, 0xC0, 0xFE, 24, 0, 0, 0, // id 7 @ 0xFEC01000, gsi 24
    };
    u32 len = 0;
    auto buf = MakeMadt(entries, sizeof(entries), &len);
    ParseMadt(*reinterpret_cast<const Madt*>(buf.get()));
    EXPECT_EQ(g_ioapic_count, 1ULL);
    EXPECT_EQ(static_cast<u32>(g_ioapics[0].id), 7u);
    EXPECT_EQ(g_ioapics[0].address, 0xFEC01000u);
    EXPECT_EQ(g_ioapics[0].gsi_base, 24u);
    EXPECT_EQ(g_madt_warns, 1);
}

void TestMadtShortEntryAtTableEnd()
{
    ResetMadtState();
    // [well-formed LAPIC][x2APIC declaring length 4 as the last entry]: the
    // old parser read 12 bytes past the table end here (ASan heap overflow).
    const u8 entries[] = {
        kMadtEntryLapic,       8, 0, 3, 1, 0, 0, 0, // uid 0, apic id 3, enabled
        kMadtEntryLocalX2Apic, 4, 0, 0,             // truncated type-9 entry
    };
    u32 len = 0;
    auto buf = MakeMadt(entries, sizeof(entries), &len);
    ParseMadt(*reinterpret_cast<const Madt*>(buf.get()));
    EXPECT_EQ(g_lapic_count, 1ULL);
    EXPECT_EQ(g_lapics[0].apic_id, 3u);
    EXPECT_FALSE(g_lapics[0].is_x2apic);
}

void TestMadtMinLengthTable()
{
    EXPECT_EQ(static_cast<u32>(MadtEntryMinLength(kMadtEntryLapic)), 8u);
    EXPECT_EQ(static_cast<u32>(MadtEntryMinLength(kMadtEntryIoApic)), static_cast<u32>(sizeof(MadtIoApic)));
    EXPECT_EQ(static_cast<u32>(MadtEntryMinLength(kMadtEntryIntSourceOverride)),
              static_cast<u32>(sizeof(MadtIntSourceOverride)));
    EXPECT_EQ(static_cast<u32>(MadtEntryMinLength(kMadtEntryLapicAddrOverride)),
              static_cast<u32>(sizeof(MadtLapicAddrOverride)));
    EXPECT_EQ(static_cast<u32>(MadtEntryMinLength(kMadtEntryLocalX2Apic)), static_cast<u32>(sizeof(MadtLocalX2Apic)));
    EXPECT_EQ(static_cast<u32>(MadtEntryMinLength(kMadtEntryLocalX2ApicNmi)), 12u);
    EXPECT_EQ(static_cast<u32>(MadtEntryMinLength(4)), 2u); // LAPIC NMI: body never read
}

void TestMadtWellFormedUnchanged()
{
    ResetMadtState();
    const u8 entries[] = {
        kMadtEntryIntSourceOverride, 10, 0, 9, 9,    0,    0,    0,    0x0D, 0x00,       // ISA 9 -> GSI 9, level/low
        kMadtEntryLapicAddrOverride, 12, 0, 0, 0x00, 0x00, 0xE1, 0xFE, 0,    0,    0, 0, // LAPIC base 0xFEE10000
    };
    u32 len = 0;
    auto buf = MakeMadt(entries, sizeof(entries), &len);
    ParseMadt(*reinterpret_cast<const Madt*>(buf.get()));
    EXPECT_EQ(g_override_count, 1ULL);
    EXPECT_EQ(g_overrides[0].gsi, 9u);
    EXPECT_EQ(g_lapic_address, 0xFEE10000ULL);
    EXPECT_EQ(g_madt_warns, 0);
}

void FixChecksum(u8* table, u32 len)
{
    auto* h = reinterpret_cast<SdtHeader*>(table);
    h->checksum = 0;
    u8 sum = 0;
    for (u32 i = 0; i < len; ++i)
        sum = static_cast<u8>(sum + table[i]);
    h->checksum = static_cast<u8>(0x100u - sum);
}

void TestDsdtGate()
{
    constexpr u32 kLen = sizeof(SdtHeader) + 8;
    u8 table[kLen] = {};
    auto* h = reinterpret_cast<SdtHeader*>(table);
    std::memcpy(h->signature, "DSDT", 4);
    h->length = kLen;
    h->revision = 2;
    table[sizeof(SdtHeader)] = 0x10;
    FixChecksum(table, kLen);
    EXPECT_TRUE(DsdtTableValid(h));

    // Bad checksum: one body byte flipped after the checksum was computed.
    table[sizeof(SdtHeader) + 3] ^= 0x5A;
    EXPECT_FALSE(DsdtTableValid(h));

    // Right checksum, wrong signature.
    table[sizeof(SdtHeader) + 3] ^= 0x5A;
    std::memcpy(h->signature, "SSDT", 4);
    FixChecksum(table, kLen);
    EXPECT_FALSE(DsdtTableValid(h));

    EXPECT_FALSE(DsdtTableValid(nullptr));
}

// Fake two-byte GPE block: status bytes at base+0/1, enable bytes at
// base+2/3. Status latches whether or not the matching enable bit is set
// (ACPI 6.5 5.6.4) and is write-1-to-clear.
struct FakeGpeBlock
{
    u16 base = 0x400;
    u8 status[2] = {};
    u8 enable[2] = {};
    u8 Inb(u16 port)
    {
        const u16 off = static_cast<u16>(port - base);
        return (off < 2) ? status[off] : enable[off - 2];
    }
    void Outb(u16 port, u8 value)
    {
        const u16 off = static_cast<u16>(port - base);
        if (off < 2)
            status[off] = static_cast<u8>(status[off] & ~value);
        else
            enable[off - 2] = value;
    }
};

void TestGpeReenableKeepsEdgeClearsLevel()
{
    FakeGpeBlock blk;
    // GPE 0x01 is edge (EC), GPE 0x09 is level (_L09). Both fired, were
    // acked and masked by the SCI handler, then each latched again while
    // masked (a second EC edge; the level source still asserted).
    blk.status[0] = 0x02;
    blk.status[1] = 0x02;
    blk.enable[0] = 0x00;
    blk.enable[1] = 0x00;
    const u32 reenable = (1u << 0x01) | (1u << 0x09);
    const u32 level = (1u << 0x09);
    duetos::acpi::AcpiSciGpeBlockReenable(blk, blk.base, 2u, reenable, level);
    EXPECT_EQ(static_cast<u32>(blk.status[0]), 0x02u); // edge kept: SCI fires again for it
    EXPECT_EQ(static_cast<u32>(blk.status[1]), 0x00u); // level cleared
    EXPECT_EQ(static_cast<u32>(blk.enable[0]), 0x02u);
    EXPECT_EQ(static_cast<u32>(blk.enable[1]), 0x02u);

    // Bits outside the re-enable mask are never touched.
    FakeGpeBlock other;
    other.status[0] = 0xFF;
    other.enable[0] = 0x10;
    duetos::acpi::AcpiSciGpeBlockReenable(other, other.base, 2u, 1u << 0x02, 0xFFFFFFFFu);
    EXPECT_EQ(static_cast<u32>(other.status[0]), 0xFBu);
    EXPECT_EQ(static_cast<u32>(other.enable[0]), 0x14u);
}

} // namespace

int main()
{
    TestMadtMinLengthTable();
    TestMadtShortEntryMidTable();
    TestMadtShortEntryAtTableEnd();
    TestMadtWellFormedUnchanged();
    TestDsdtGate();
    TestGpeReenableKeepsEdgeClearsLevel();
    EXPECT_EQ(g_madt_panics, 0);
    return duetos_host_test::finish_main("acpi_power_h7");
}

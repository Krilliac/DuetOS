// SPDX-License-Identifier: MIT
//
// Behavioral host regression test for gm:s01:01 (and db:s01:08):
// Compiles FindRsdpInMultiboot verbatim from kernel/acpi/acpi.cpp under ASan +
// UBSan using exact-sized heap allocations for Multiboot2 snapshots, proving
// that truncated headers, trailing tag fragments, undersized ACPI old/new tags,
// tags claiming length beyond total_size/snap_size, zero-size tags, and
// spoofed/inflated v2 RSDP lengths can never read out of bounds or pass an
// unbounded length to Rust slice::from_raw_parts.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "mm/multiboot2.h"

#include <cstring>
#include <vector>

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::uptr;
using duetos::usize;

namespace
{

const void* g_snap_ptr = nullptr;
u64 g_snap_size = 0;

void PutLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
bool SerialTraceEnabled()
{
    return false;
}
} // namespace duetos::core

namespace duetos::mm
{
const void* MultibootInfoSnapshot()
{
    return g_snap_ptr;
}
u64 MultibootInfoSnapshotSize()
{
    return g_snap_size;
}
void* PhysToVirt(uptr p)
{
    return reinterpret_cast<void*>(p);
}
} // namespace duetos::mm

namespace duetos::acpi
{

namespace
{

void SerialWriteHex(u64) {}

struct [[gnu::packed]] Rsdp
{
    char signature[8];
    u8 checksum;
    char oem_id[6];
    u8 revision;
    u32 rsdt_address;
    u32 length;
    u64 xsdt_address;
    u8 extended_checksum;
    u8 reserved[3];
};

struct [[gnu::packed]] MbAcpiTag
{
    u32 type;
    u32 size;
};

#include "dpacpi_find_rsdp.inc"

} // namespace

} // namespace duetos::acpi

namespace
{

namespace acpi = duetos::acpi;
namespace mm = duetos::mm;

void TestTruncatedSnapshotHeaderRejected()
{
    // Exact 4-byte heap buffer (< sizeof(MultibootInfoHeader) == 8).
    // On unfixed code, cursor starts at base + 8 > end, or header read is OOB.
    std::vector<u8> tiny(4u, 0xAAu);
    g_snap_ptr = tiny.data();
    g_snap_size = tiny.size();
    EXPECT_TRUE(acpi::FindRsdpInMultiboot(0) == nullptr);
}

void TestTrailingTagFragmentDoesNotReadOob()
{
    // 8-byte header + 4 trailing bytes (< sizeof(MultibootTagHeader) == 8).
    // On unfixed code, `while (cursor < end)` reads tag->size 4 bytes past heap end -> ASan crash!
    std::vector<u8> buf(12u, 0u);
    PutLe32(buf.data() + 0, 12u);
    PutLe32(buf.data() + 8, mm::kMultibootTagAcpiOld);
    g_snap_ptr = buf.data();
    g_snap_size = buf.size();
    EXPECT_TRUE(acpi::FindRsdpInMultiboot(0) == nullptr);
}

void TestUndersizedAcpiOldTagRejected()
{
    // Header (8) + AcpiOld tag with size=12 (only 4 bytes payload, need >= 20) + End tag (8).
    std::vector<u8> buf(8u + 16u + 8u, 0u);
    PutLe32(buf.data() + 0, static_cast<u32>(buf.size()));
    PutLe32(buf.data() + 8, mm::kMultibootTagAcpiOld);
    PutLe32(buf.data() + 12, 12u);
    PutLe32(buf.data() + 24, mm::kMultibootTagEnd);
    PutLe32(buf.data() + 28, 8u);
    g_snap_ptr = buf.data();
    g_snap_size = buf.size();
    EXPECT_TRUE(acpi::FindRsdpInMultiboot(0) == nullptr);
}

void TestUndersizedAcpiNewTagRejected()
{
    // Header (8) + AcpiNew tag with size=28 (only 20 bytes payload, need >= 36) + End tag (8).
    std::vector<u8> buf(8u + 32u + 8u, 0u);
    PutLe32(buf.data() + 0, static_cast<u32>(buf.size()));
    PutLe32(buf.data() + 8, mm::kMultibootTagAcpiNew);
    PutLe32(buf.data() + 12, 28u);
    PutLe32(buf.data() + 40, mm::kMultibootTagEnd);
    PutLe32(buf.data() + 44, 8u);
    g_snap_ptr = buf.data();
    g_snap_size = buf.size();
    EXPECT_TRUE(acpi::FindRsdpInMultiboot(0) == nullptr);
}

void TestAcpiTagExtendingPastBufferRejected()
{
    // Header (8) + AcpiNew tag claiming size=512 in a 64-byte buffer.
    std::vector<u8> buf(64u, 0u);
    PutLe32(buf.data() + 0, static_cast<u32>(buf.size()));
    PutLe32(buf.data() + 8, mm::kMultibootTagAcpiNew);
    PutLe32(buf.data() + 12, 512u);
    g_snap_ptr = buf.data();
    g_snap_size = buf.size();
    EXPECT_TRUE(acpi::FindRsdpInMultiboot(0) == nullptr);
}

void TestZeroSizeTagAbortsWalk()
{
    // Malformed size=0 tag followed by an AcpiNew tag: must abort rather than sliding +8 into attacker data.
    std::vector<u8> buf(8u + 8u + 48u + 8u, 0u);
    PutLe32(buf.data() + 0, static_cast<u32>(buf.size()));
    PutLe32(buf.data() + 8, 99u); // unknown tag
    PutLe32(buf.data() + 12, 0u); // illegal size < 8
    PutLe32(buf.data() + 16, mm::kMultibootTagAcpiNew);
    PutLe32(buf.data() + 20, 44u);
    PutLe32(buf.data() + 64, mm::kMultibootTagEnd);
    PutLe32(buf.data() + 68, 8u);
    g_snap_ptr = buf.data();
    g_snap_size = buf.size();
    EXPECT_TRUE(acpi::FindRsdpInMultiboot(0) == nullptr);
}

void TestValidOldAndNewPrefersNew()
{
    // Header (8) + AcpiOld (size=28, aligned=32) + AcpiNew (size=44, aligned=48) + End (8).
    std::vector<u8> buf(8u + 32u + 48u + 8u, 0u);
    PutLe32(buf.data() + 0, static_cast<u32>(buf.size()));
    PutLe32(buf.data() + 8, mm::kMultibootTagAcpiOld);
    PutLe32(buf.data() + 12, 28u);
    std::memcpy(buf.data() + 16, "RSD PTR ", 8);
    PutLe32(buf.data() + 40, mm::kMultibootTagAcpiNew);
    PutLe32(buf.data() + 44, 44u);
    std::memcpy(buf.data() + 48, "RSD PTR ", 8);
    buf[48 + 15] = 2u;
    PutLe32(buf.data() + 48 + 20, 36u);
    PutLe32(buf.data() + 88, mm::kMultibootTagEnd);
    PutLe32(buf.data() + 92, 8u);

    g_snap_ptr = buf.data();
    g_snap_size = buf.size();
    usize payload_len = 0;
    const acpi::Rsdp* rsdp = acpi::FindRsdpInMultiboot(0, &payload_len);
    EXPECT_TRUE(rsdp != nullptr);
    EXPECT_EQ(reinterpret_cast<const u8*>(rsdp), buf.data() + 48);
    EXPECT_EQ(payload_len, 36u);
}

void TestAcpiRsdpLengthForRustRejectsSpoofedAndOversized()
{
    // Exact 20-byte v1 buffer: valid when revision == 0.
    std::vector<u8> v1(20u, 0u);
    std::memcpy(v1.data(), "RSD PTR ", 8);
    v1[15] = 0u;
    usize out_len = 0;
    EXPECT_TRUE(acpi::AcpiRsdpLengthForRust(v1.data(), v1.size(), &out_len));
    EXPECT_EQ(out_len, 20u);

    // Exact 20-byte buffer with spoofed revision == 2: must NOT read bytes 20..23
    // (ASan catches any OOB read of rsdp->length) and must reject.
    v1[15] = 2u;
    out_len = 999u;
    EXPECT_FALSE(acpi::AcpiRsdpLengthForRust(v1.data(), v1.size(), &out_len));
    EXPECT_EQ(out_len, 0u);

    // Valid 36-byte v2 buffer with length == 36.
    std::vector<u8> v2(36u, 0u);
    std::memcpy(v2.data(), "RSD PTR ", 8);
    v2[15] = 2u;
    PutLe32(v2.data() + 20, 36u);
    EXPECT_TRUE(acpi::AcpiRsdpLengthForRust(v2.data(), v2.size(), &out_len));
    EXPECT_EQ(out_len, 36u);

    // Oversized length > payload_len (including 0xFFFFFFFF) rejected.
    PutLe32(v2.data() + 20, 40u);
    EXPECT_FALSE(acpi::AcpiRsdpLengthForRust(v2.data(), v2.size(), &out_len));
    PutLe32(v2.data() + 20, 0xFFFFFFFFu);
    EXPECT_FALSE(acpi::AcpiRsdpLengthForRust(v2.data(), v2.size(), &out_len));

    // Undersized v2 length < 36 rejected.
    PutLe32(v2.data() + 20, 20u);
    EXPECT_FALSE(acpi::AcpiRsdpLengthForRust(v2.data(), v2.size(), &out_len));
}

} // namespace

int main()
{
    TestTruncatedSnapshotHeaderRejected();
    TestUndersizedAcpiOldTagRejected();
    TestUndersizedAcpiNewTagRejected();
    TestAcpiTagExtendingPastBufferRejected();
    TestZeroSizeTagAbortsWalk();
    TestValidOldAndNewPrefersNew();
    TestAcpiRsdpLengthForRustRejectsSpoofedAndOversized();
    TestTrailingTagFragmentDoesNotReadOob();
    return ::duetos_host_test::finish_main("test_dp_acpi_mb2_rsdp");
}

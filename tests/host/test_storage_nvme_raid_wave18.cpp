// Host unit tests for Wave 18 Storage Phase 2:
//   - kernel/drivers/storage/nvme_ns.h (NVMe CNS=0x02 Active NS List & CNS=0x00 Identify NS)
//   - kernel/drivers/storage/raid.h    (DuetRaidSuperblock CRC-32, Linear / RAID-0 / RAID-1 mapping & failover)

#include "drivers/storage/nvme_ns.h"
#include "drivers/storage/raid.h"
#include "host_test_helper.h"

#include <cstring>
#include <vector>

using namespace duetos;
using namespace duetos::drivers::storage;

namespace
{

void WriteLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteLe64(u8* p, u64 v)
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
    }
}

void TestNvmeActiveNamespaceList()
{
    u8 page[kNvmeIdentifyPageBytes] = {};
    u32 out[kNvmeMaxNamespaces] = {};

    // Empty all-zero page -> 0 namespaces.
    EXPECT_EQ(NvmeParseActiveNamespaceList(page, out, kNvmeMaxNamespaces), 0u);
    EXPECT_EQ(NvmeParseActiveNamespaceList(nullptr, out, kNvmeMaxNamespaces), 0u);
    EXPECT_EQ(NvmeParseActiveNamespaceList(page, nullptr, kNvmeMaxNamespaces), 0u);
    EXPECT_EQ(NvmeParseActiveNamespaceList(page, out, 0u), 0u);

    // Duplicates, broadcast NSID skip, and hard stop at first 0 entry.
    const u32 raw[] = {1u, 3u, 3u, kNvmeBroadcastNsid, 7u, 1u, 12u, 0u, 99u, 100u};
    for (u32 i = 0u; i < sizeof(raw) / sizeof(raw[0]); ++i)
    {
        WriteLe32(page + static_cast<usize>(i) * 4u, raw[i]);
    }
    const u32 n = NvmeParseActiveNamespaceList(page, out, kNvmeMaxNamespaces);
    EXPECT_EQ(n, 4u);
    EXPECT_EQ(out[0], 1u);
    EXPECT_EQ(out[1], 3u);
    EXPECT_EQ(out[2], 7u);
    EXPECT_EQ(out[3], 12u);

    // Cap enforcement smaller than active list length.
    u32 small_out[2] = {0xDEADu, 0xBEEFu};
    const u32 n_cap = NvmeParseActiveNamespaceList(page, small_out, 2u);
    EXPECT_EQ(n_cap, 2u);
    EXPECT_EQ(small_out[0], 1u);
    EXPECT_EQ(small_out[1], 3u);

    // Full 1024-entry non-zero page caps cleanly at kNvmeMaxNamespaces without OOB.
    for (u32 i = 0u; i < kNvmeActiveNsListMaxEntries; ++i)
    {
        WriteLe32(page + static_cast<usize>(i) * 4u, i + 1u);
    }
    const u32 n_full = NvmeParseActiveNamespaceList(page, out, kNvmeMaxNamespaces);
    EXPECT_EQ(n_full, kNvmeMaxNamespaces);
    for (u32 i = 0u; i < kNvmeMaxNamespaces; ++i)
    {
        EXPECT_EQ(out[i], i + 1u);
    }
}

void TestNvmeIdentifyNamespace()
{
    u8 page[kNvmeIdentifyPageBytes] = {};
    NvmeNamespaceDesc desc{};

    // Reject null / nsid==0 / broadcast / zero NSZE.
    EXPECT_FALSE(NvmeParseIdentifyNamespace(0u, page, &desc));
    EXPECT_FALSE(NvmeParseIdentifyNamespace(kNvmeBroadcastNsid, page, &desc));
    EXPECT_FALSE(NvmeParseIdentifyNamespace(1u, nullptr, &desc));
    EXPECT_FALSE(NvmeParseIdentifyNamespace(1u, page, nullptr));
    EXPECT_FALSE(NvmeParseIdentifyNamespace(1u, page, &desc));
    EXPECT_FALSE(desc.active);

    // Populate multi-LBAF Identify Namespace page:
    //   LBAF[0] = 512B (lbads=9, ms=0)
    //   LBAF[1] = 1024B (lbads=10, ms=8)
    //   LBAF[2] = 2048B (lbads=11, ms=16)
    //   LBAF[3] = 4096B (lbads=12, ms=64)
    //   LBAF[15] = 4096B (lbads=12, ms=128)
    WriteLe64(page + 0u, 0x0000000100004000ULL); // NSZE
    WriteLe64(page + 8u, 0x00000000FFFF0000ULL); // NCAP
    for (u32 i = 0u; i < 16u; ++i)
    {
        page[104u + i] = static_cast<u8>(0xA0u + i);
    }
    for (u32 i = 0u; i < 8u; ++i)
    {
        page[120u + i] = static_cast<u8>(0x50u + i);
    }
    WriteLe16(page + 128u + 0u * 4u, 0u);
    page[128u + 0u * 4u + 2u] = 9u;
    WriteLe16(page + 128u + 1u * 4u, 8u);
    page[128u + 1u * 4u + 2u] = 10u;
    WriteLe16(page + 128u + 2u * 4u, 16u);
    page[128u + 2u * 4u + 2u] = 11u;
    WriteLe16(page + 128u + 3u * 4u, 64u);
    page[128u + 3u * 4u + 2u] = 12u;
    WriteLe16(page + 128u + 15u * 4u, 128u);
    page[128u + 15u * 4u + 2u] = 12u;

    // LBAF 0 -> 512B
    page[26u] = 0u;
    EXPECT_TRUE(NvmeParseIdentifyNamespace(1u, page, &desc));
    EXPECT_TRUE(desc.active);
    EXPECT_EQ(desc.nsid, 1u);
    EXPECT_EQ(desc.sector_count, 0x0000000100004000ULL);
    EXPECT_EQ(desc.capacity_sectors, 0x00000000FFFF0000ULL);
    EXPECT_EQ(desc.sector_size, 512u);
    EXPECT_EQ(desc.flbas, 0u);
    EXPECT_EQ(desc.metadata_bytes, 0u);
    for (u32 i = 0u; i < 16u; ++i)
    {
        EXPECT_EQ(desc.nguid[i], static_cast<u8>(0xA0u + i));
    }
    for (u32 i = 0u; i < 8u; ++i)
    {
        EXPECT_EQ(desc.eui64[i], static_cast<u8>(0x50u + i));
    }

    // LBAF 2 with FLBAS bit 4 (extended metadata) set -> 2048B, ms=16
    page[26u] = 0x12u;
    EXPECT_TRUE(NvmeParseIdentifyNamespace(4u, page, &desc));
    EXPECT_EQ(desc.nsid, 4u);
    EXPECT_EQ(desc.sector_size, 2048u);
    EXPECT_EQ(desc.flbas, 0x12u);
    EXPECT_EQ(desc.metadata_bytes, 16u);

    // LBAF 15 -> 4096B, ms=128
    page[26u] = 15u;
    EXPECT_TRUE(NvmeParseIdentifyNamespace(8u, page, &desc));
    EXPECT_EQ(desc.sector_size, 4096u);
    EXPECT_EQ(desc.metadata_bytes, 128u);

    // Invalid LBADS values (0, 8, 13, 255) -> safe reject.
    const u8 bad_lbads[] = {0u, 8u, 13u, 255u};
    page[26u] = 4u;
    for (u8 bad : bad_lbads)
    {
        page[128u + 4u * 4u + 2u] = bad;
        EXPECT_FALSE(NvmeParseIdentifyNamespace(2u, page, &desc));
        EXPECT_FALSE(desc.active);
        EXPECT_EQ(desc.sector_size, 0u);
    }
}

void TestRaidCrcAndSuperblock()
{
    // Standard IEEE 802.3 CRC-32 check vector: "123456789" -> 0xCBF43926.
    const u8 vec[9] = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    EXPECT_EQ(RaidCrc32Ieee(vec, 9u), 0xCBF43926u);
    EXPECT_EQ(RaidCrc32Ieee(nullptr, 9u), 0u);
    EXPECT_EQ(RaidCrc32Ieee(vec, 0u), 0u);

    const u8 uuid[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88,
                         0x89, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01};
    DuetRaidSuperblock in{};
    RaidSuperblockInit(&in, RaidLevel::Raid0, 8u, 4u, 2u, 4096u, 1024u, 256u, 7u, uuid);

    u8 raw[kRaidSuperblockBytes] = {};
    u32 crc = 0u;
    EXPECT_TRUE(RaidSuperblockEncode(in, raw, &crc));
    EXPECT_NE(crc, 0u);
    EXPECT_TRUE(RaidSuperblockVerify(raw));

    DuetRaidSuperblock out{};
    EXPECT_TRUE(RaidSuperblockDecode(raw, &out));
    EXPECT_EQ(out.version, kRaidSuperblockVersion);
    EXPECT_EQ(static_cast<u8>(out.level), static_cast<u8>(RaidLevel::Raid0));
    EXPECT_EQ(out.chunk_sectors, 8u);
    EXPECT_EQ(out.member_count, 4u);
    EXPECT_EQ(out.member_index, 2u);
    EXPECT_EQ(out.sector_size, 4096u);
    EXPECT_EQ(out.array_sectors, 1024u);
    EXPECT_EQ(out.member_sectors, 256u);
    EXPECT_EQ(out.generation, 7u);
    EXPECT_EQ(out.crc32, crc);
    EXPECT_EQ(std::memcmp(out.array_uuid, uuid, 16u), 0);

    // Tamper detection across header, CRC, and reserved tail bytes.
    const u32 tamper_offsets[] = {0u, 8u, 12u, 16u, 20u, 24u, 48u, 60u, kRaidSuperblockCrcOffset, 200u, 511u};
    for (u32 off : tamper_offsets)
    {
        u8 tampered[kRaidSuperblockBytes];
        std::memcpy(tampered, raw, kRaidSuperblockBytes);
        tampered[off] ^= 0x01u;
        EXPECT_FALSE(RaidSuperblockVerify(tampered));
        EXPECT_FALSE(RaidSuperblockDecode(tampered, &out));
    }

    // Semantic validation rejects invalid configs on encode.
    DuetRaidSuperblock bad = in;
    bad.version = 2u;
    EXPECT_FALSE(RaidSuperblockEncode(bad, raw));

    bad = in;
    bad.member_count = kRaidMaxMembers + 1u;
    EXPECT_FALSE(RaidSuperblockEncode(bad, raw));

    bad = in;
    bad.member_index = bad.member_count;
    EXPECT_FALSE(RaidSuperblockEncode(bad, raw));

    bad = in;
    bad.chunk_sectors = 0u; // illegal for RAID-0
    EXPECT_FALSE(RaidSuperblockEncode(bad, raw));

    bad = in;
    bad.sector_size = 513u;
    EXPECT_FALSE(RaidSuperblockEncode(bad, raw));

    bad = in;
    bad.level = RaidLevel::Raid1;
    bad.member_count = 1u;
    bad.member_index = 0u;
    EXPECT_FALSE(RaidSuperblockEncode(bad, raw));
}

void TestRaidGeometryAndOverflow()
{
    u64 total = 0u;

    // Linear sum and overflow guard.
    const u64 lin_members[3] = {100u, 250u, 50u};
    EXPECT_TRUE(RaidComputeArraySectors(RaidLevel::Linear, lin_members, 3u, 0u, &total));
    EXPECT_EQ(total, 400u);

    const u64 lin_overflow[2] = {~0ULL - 10ULL, 20ULL};
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Linear, lin_overflow, 2u, 0u, &total));

    // RAID-0 uneven members truncate to full stripes; overflow guarded.
    const u64 r0_members[2] = {35u, 50u};
    EXPECT_TRUE(RaidComputeArraySectors(RaidLevel::Raid0, r0_members, 2u, 8u, &total));
    EXPECT_EQ(total, 64u); // floor(35/8) = 4 stripes * 8 * 2 = 64

    const u64 r0_too_small[2] = {7u, 50u};
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid0, r0_too_small, 2u, 8u, &total));
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid0, r0_members, 2u, 0u, &total));
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid0, r0_members, 1u, 8u, &total));

    const u64 r0_overflow[2] = {(~0ULL / 2ULL) + 16ULL, (~0ULL / 2ULL) + 16ULL};
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid0, r0_overflow, 2u, 8u, &total));

    // RAID-1 takes minimum member size and requires >= 2 members.
    const u64 r1_members[3] = {200u, 150u, 300u};
    EXPECT_TRUE(RaidComputeArraySectors(RaidLevel::Raid1, r1_members, 3u, 0u, &total));
    EXPECT_EQ(total, 150u);
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid1, r1_members, 1u, 0u, &total));

    // Zero-sector member rejected everywhere.
    const u64 zero_mem[2] = {100u, 0u};
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Linear, zero_mem, 2u, 0u, &total));
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid0, zero_mem, 2u, 4u, &total));
    EXPECT_FALSE(RaidComputeArraySectors(RaidLevel::Raid1, zero_mem, 2u, 0u, &total));
}

void TestRaidMapLinear()
{
    const u64 members[3] = {10u, 20u, 30u};
    RaidIoSegment segs[kRaidMaxIoSegments] = {};
    u32 seg_count = 0u;

    // Cross-member split spanning all 3 disks: [8..32] -> m0[8..9], m1[0..19], m2[0..2].
    EXPECT_TRUE(RaidMapLinear(members, 3u, 8u, 25u, segs, kRaidMaxIoSegments, &seg_count));
    EXPECT_EQ(seg_count, 3u);
    EXPECT_EQ(segs[0].member_idx, 0u);
    EXPECT_EQ(segs[0].member_lba, 8u);
    EXPECT_EQ(segs[0].sector_count, 2u);
    EXPECT_EQ(segs[0].buf_sector_off, 0u);

    EXPECT_EQ(segs[1].member_idx, 1u);
    EXPECT_EQ(segs[1].member_lba, 0u);
    EXPECT_EQ(segs[1].sector_count, 20u);
    EXPECT_EQ(segs[1].buf_sector_off, 2u);

    EXPECT_EQ(segs[2].member_idx, 2u);
    EXPECT_EQ(segs[2].member_lba, 0u);
    EXPECT_EQ(segs[2].sector_count, 3u);
    EXPECT_EQ(segs[2].buf_sector_off, 22u);

    // Insufficient segment buffer, OOB, zero count, and u64 wraparound rejected.
    EXPECT_FALSE(RaidMapLinear(members, 3u, 8u, 25u, segs, 2u, &seg_count));
    EXPECT_FALSE(RaidMapLinear(members, 3u, 59u, 2u, segs, kRaidMaxIoSegments, &seg_count));
    EXPECT_FALSE(RaidMapLinear(members, 3u, 60u, 1u, segs, kRaidMaxIoSegments, &seg_count));
    EXPECT_FALSE(RaidMapLinear(members, 3u, 0u, 0u, segs, kRaidMaxIoSegments, &seg_count));
    EXPECT_FALSE(RaidMapLinear(members, 3u, ~0ULL - 1ULL, 5u, segs, kRaidMaxIoSegments, &seg_count));
}

void TestRaidMapRaid0AndSimulation()
{
    const u64 members[3] = {16u, 16u, 16u}; // chunk=4 -> 4 chunks/disk -> 48 array sectors
    RaidIoSegment segs[kRaidMaxIoSegments] = {};
    u32 seg_count = 0u;

    // Cross-chunk, multi-member split: lba=3, count=14 ->
    //   [3]      : m0 lba 3, len 1, buf 0
    //   [4..7]   : m1 lba 0, len 4, buf 1
    //   [8..11]  : m2 lba 0, len 4, buf 5
    //   [12..15] : m0 lba 4, len 4, buf 9
    //   [16]     : m1 lba 4, len 1, buf 13
    EXPECT_TRUE(RaidMapRaid0(members, 3u, 4u, 3u, 14u, segs, kRaidMaxIoSegments, &seg_count));
    EXPECT_EQ(seg_count, 5u);
    EXPECT_EQ(segs[0].member_idx, 0u);
    EXPECT_EQ(segs[0].member_lba, 3u);
    EXPECT_EQ(segs[0].sector_count, 1u);
    EXPECT_EQ(segs[0].buf_sector_off, 0u);

    EXPECT_EQ(segs[1].member_idx, 1u);
    EXPECT_EQ(segs[1].member_lba, 0u);
    EXPECT_EQ(segs[1].sector_count, 4u);
    EXPECT_EQ(segs[1].buf_sector_off, 1u);

    EXPECT_EQ(segs[2].member_idx, 2u);
    EXPECT_EQ(segs[2].member_lba, 0u);
    EXPECT_EQ(segs[2].sector_count, 4u);
    EXPECT_EQ(segs[2].buf_sector_off, 5u);

    EXPECT_EQ(segs[3].member_idx, 0u);
    EXPECT_EQ(segs[3].member_lba, 4u);
    EXPECT_EQ(segs[3].sector_count, 4u);
    EXPECT_EQ(segs[3].buf_sector_off, 9u);

    EXPECT_EQ(segs[4].member_idx, 1u);
    EXPECT_EQ(segs[4].member_lba, 4u);
    EXPECT_EQ(segs[4].sector_count, 1u);
    EXPECT_EQ(segs[4].buf_sector_off, 13u);

    // End-to-end virtual backing store roundtrip over RAID-0.
    constexpr u32 kSecBytes = 64u; // compact sector size for pure mapping verification
    std::vector<u8> disk[3];
    for (u32 m = 0u; m < 3u; ++m)
    {
        disk[m].assign(static_cast<usize>(members[m]) * kSecBytes, 0u);
    }
    std::vector<u8> tx(14u * kSecBytes);
    for (usize i = 0u; i < tx.size(); ++i)
    {
        tx[i] = static_cast<u8>((i * 13u + 7u) & 0xFFu);
    }
    for (u32 i = 0u; i < seg_count; ++i)
    {
        const RaidIoSegment& s = segs[i];
        std::memcpy(disk[s.member_idx].data() + static_cast<usize>(s.member_lba) * kSecBytes,
                    tx.data() + static_cast<usize>(s.buf_sector_off) * kSecBytes,
                    static_cast<usize>(s.sector_count) * kSecBytes);
    }
    // Read back with a shifted sub-range [5..15] (count=11) and compare against tx[2..12].
    u32 rx_segs_cnt = 0u;
    EXPECT_TRUE(RaidMapRaid0(members, 3u, 4u, 5u, 11u, segs, kRaidMaxIoSegments, &rx_segs_cnt));
    std::vector<u8> rx(11u * kSecBytes, 0u);
    for (u32 i = 0u; i < rx_segs_cnt; ++i)
    {
        const RaidIoSegment& s = segs[i];
        std::memcpy(rx.data() + static_cast<usize>(s.buf_sector_off) * kSecBytes,
                    disk[s.member_idx].data() + static_cast<usize>(s.member_lba) * kSecBytes,
                    static_cast<usize>(s.sector_count) * kSecBytes);
    }
    EXPECT_EQ(std::memcmp(rx.data(), tx.data() + 2u * kSecBytes, 11u * kSecBytes), 0);

    // Bounds / overflow / small-cap errors.
    EXPECT_FALSE(RaidMapRaid0(members, 3u, 4u, 3u, 14u, segs, 4u, &seg_count));
    EXPECT_FALSE(RaidMapRaid0(members, 3u, 4u, 48u, 1u, segs, kRaidMaxIoSegments, &seg_count));
    EXPECT_FALSE(RaidMapRaid0(members, 3u, 4u, 47u, 2u, segs, kRaidMaxIoSegments, &seg_count));
    EXPECT_FALSE(RaidMapRaid0(members, 3u, 4u, ~0ULL - 3ULL, 10u, segs, kRaidMaxIoSegments, &seg_count));
}

void TestRaidMapRaid1FailoverAndRebuild()
{
    RaidMemberHealth health[3] = {RaidMemberHealth::Online, RaidMemberHealth::Online, RaidMemberHealth::Rebuilding};
    RaidIoSegment segs[kRaidMaxMembers] = {};
    u32 seg_count = 0u;

    // Write broadcasts to Online + Rebuilding (all 3 legs).
    EXPECT_TRUE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Write, 10u, 4u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_EQ(seg_count, 3u);
    EXPECT_EQ(segs[0].member_idx, 0u);
    EXPECT_EQ(segs[1].member_idx, 1u);
    EXPECT_EQ(segs[2].member_idx, 2u);

    // Flush & Discard also broadcast to Online + Rebuilding.
    EXPECT_TRUE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Flush, 0u, 0u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_EQ(seg_count, 3u);
    EXPECT_TRUE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Discard, 20u, 2u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_EQ(seg_count, 3u);

    // Read returns ONLY Online legs (0 and 1, never Rebuilding leg 2), starting at preferred_read_member.
    EXPECT_TRUE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Read, 10u, 4u, 1u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_EQ(seg_count, 2u);
    EXPECT_EQ(segs[0].member_idx, 1u);
    EXPECT_EQ(segs[1].member_idx, 0u);

    // Simulate leg 1 failing a read -> marked Faulted -> reads fail over to leg 0, writes hit {0, 2}.
    health[1] = RaidMemberHealth::Faulted;
    EXPECT_TRUE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Read, 10u, 4u, 1u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_EQ(seg_count, 1u);
    EXPECT_EQ(segs[0].member_idx, 0u);

    EXPECT_TRUE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Write, 10u, 4u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_EQ(seg_count, 2u);
    EXPECT_EQ(segs[0].member_idx, 0u);
    EXPECT_EQ(segs[1].member_idx, 2u);

    // Healthy source selection for rebuilding leg 1 picks leg 0 (Online), never leg 2 (Rebuilding).
    u32 src = 99u;
    EXPECT_TRUE(RaidSelectHealthySource(health, 3u, 1u, &src));
    EXPECT_EQ(src, 0u);
    // Cannot rebuild leg 0 because no OTHER Online leg exists yet.
    EXPECT_FALSE(RaidSelectHealthySource(health, 3u, 0u, &src));

    // Degraded and Faulted legs are skipped for reads; if all non-Online, Read fails cleanly.
    health[0] = RaidMemberHealth::Degraded;
    EXPECT_FALSE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Read, 10u, 4u, 0u, segs, kRaidMaxMembers, &seg_count));
    // All Faulted -> Write / Flush / Discard all fail cleanly.
    health[0] = RaidMemberHealth::Faulted;
    health[2] = RaidMemberHealth::Faulted;
    EXPECT_FALSE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Write, 10u, 4u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_FALSE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Flush, 0u, 0u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_FALSE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Discard, 10u, 4u, 0u, segs, kRaidMaxMembers, &seg_count));

    // OOB & overflow checks on healthy RAID-1.
    health[0] = RaidMemberHealth::Online;
    health[1] = RaidMemberHealth::Online;
    EXPECT_FALSE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Read, 100u, 1u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_FALSE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Write, 99u, 2u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_FALSE(RaidMapRaid1(health, 3u, 100u, RaidIoOp::Write, 0u, 0u, 0u, segs, kRaidMaxMembers, &seg_count));
    EXPECT_FALSE(
        RaidMapRaid1(health, 3u, 100u, RaidIoOp::Read, ~0ULL - 1ULL, 4u, 0u, segs, kRaidMaxMembers, &seg_count));
}

} // namespace

int main()
{
    TestNvmeActiveNamespaceList();
    TestNvmeIdentifyNamespace();
    TestRaidCrcAndSuperblock();
    TestRaidGeometryAndOverflow();
    TestRaidMapLinear();
    TestRaidMapRaid0AndSimulation();
    TestRaidMapRaid1FailoverAndRebuild();
    return ::duetos_host_test::finish_main("storage_nvme_raid_wave18");
}

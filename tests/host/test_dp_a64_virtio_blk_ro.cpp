// SPDX-License-Identifier: MIT
//
// Behavioral host regression test for db:s05:00:
// Compiles Sector0Ok and ProbeBlk verbatim from kernel/arch/aarch64/hw/virtio.cpp
// against a synthetic virtio-blk model. Verifies that ProbeBlk NEVER issues
// kBlkTypeOut writes unless the disk carries the full 512-byte disposable
// smoke-test identity, is writable (VIRTIO_BLK_F_RO clear), has capacity >= 80
// sectors, and bootargs do not request read-only probing (duetos.blk_ro).

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>

namespace duetos::util
{
u32 Crc32(const void* data, u64 len)
{
    const auto* p = static_cast<const u8*>(data);
    u32 acc = 0x12345678u;
    for (u64 i = 0; i < len; ++i)
    {
        acc = (acc * 33u) ^ p[i];
    }
    return acc;
}
} // namespace duetos::util

namespace duetos::arch
{
struct SerialLineGuard
{
    SerialLineGuard() {}
    ~SerialLineGuard() {}
};
} // namespace duetos::arch

namespace duetos::arch::aarch64::hw
{

namespace
{

namespace reg
{
constexpr u32 kStatus = 0x070;
constexpr u32 kConfig = 0x100;
} // namespace reg

constexpr u32 kBlkTypeIn = 0;
constexpr u32 kBlkTypeOut = 1;
constexpr u8 kBlkStatusOk = 0;
constexpr u64 kSectorBytes = 512;
constexpr u32 kBlkMaxSectors = 8;
constexpr u16 kQueueSize = 32;
constexpr u32 kBlkDescsPerReq = 3;
constexpr u32 kBlkMaxInFlight = kQueueSize / kBlkDescsPerReq;
constexpr u32 kBlkFeatureRo = 1u << 5;

struct Transport
{
    u64 va;
    u64 pa;
    u32 version;
    u32 device_id;
    u32 intid;
    bool edge;
};

struct Virtq
{
    u16 index;
};

struct Thread
{
    u32 id;
};

struct Device
{
    Transport t;
    Virtq q[2];
    Thread* waiter;
    u64 irqs;
    u32 irq_cpu_mask;
    u32 timeouts;
    u16 irq_used_idx;
    bool ring_poisoned;
};

struct BlkIo
{
    u32 type;
    u64 sector;
    u32 nsect;
    u8* io;
    u8 status;
};

struct BlkBatchStats
{
    u32 completed;
    u32 harvests;
    u32 max_per_pass;
    bool irq_seen;
};

Device g_blk{};
u32 g_blk_requests = 0;
[[maybe_unused]] bool g_blk_ro_bootarg = false;

constexpr u32 kDiskSectors = 128;
struct BlkModel
{
    u8 disk[kDiskSectors * kSectorBytes];
    u64 capacity_sectors;
    u32 offered_features;
    u32 read_requests;
    u32 write_requests;
    u64 bytes_written;
    u32 reset_writes;
};

BlkModel g_m{};

void ResetDisk(u8 fill, u64 capacity, u32 offered, bool ro_bootarg)
{
    std::memset(&g_m, 0, sizeof(g_m));
    std::memset(g_m.disk, fill, sizeof(g_m.disk));
    g_m.capacity_sectors = capacity;
    g_m.offered_features = offered;
    g_blk = Device{};
    g_blk_requests = 0;
    g_blk_ro_bootarg = ro_bootarg;
}

void StampDisposableSector0()
{
    static constexpr char kMagic[] = "DUETOS-AARCH64-VIRTIO-BLK-SECTOR0";
    std::memset(g_m.disk, 0, kSectorBytes);
    std::memcpy(g_m.disk, kMagic, sizeof(kMagic) - 1);
    g_m.disk[510] = 0x55;
    g_m.disk[511] = 0xAA;
}

void ConsoleWrite(const char*) {}
void ConsolePutc(char) {}
void ConsoleWriteHex(u64) {}
void ConsoleWriteDec(u64) {}

u32 CpuCountOnline()
{
    return 4u;
}

u32 R32(const Transport&, u32 off)
{
    if (off == reg::kConfig)
    {
        return static_cast<u32>(g_m.capacity_sectors & 0xFFFFFFFFULL);
    }
    if (off == reg::kConfig + 4)
    {
        return static_cast<u32>(g_m.capacity_sectors >> 32);
    }
    return 0u;
}

void W32(const Transport&, u32 off, u32 v)
{
    if (off == reg::kStatus && v == 0u)
    {
        ++g_m.reset_writes;
    }
}

bool Negotiate(const Transport&, u32, u32* out_offered_lo)
{
    *out_offered_lo = g_m.offered_features;
    return true;
}

bool SetupQueue(const Transport&, u16 idx, Virtq* out)
{
    out->index = idx;
    return true;
}

void OnVirtioIrq(void*, u32) {}

bool GicEnableIrq(u32, bool, void (*)(void*, u32), void*)
{
    return true;
}

void RouteIrq(const Transport&, const char*, u32) {}
void DriverOk(const Transport&) {}

BlkBatchStats BlkBatch(BlkIo* ios, u32 n)
{
    BlkBatchStats st{};
    for (u32 i = 0; i < n; ++i)
    {
        ++g_blk_requests;
        const u64 byte_off = ios[i].sector * kSectorBytes;
        const u64 byte_len = static_cast<u64>(ios[i].nsect) * kSectorBytes;
        if (ios[i].type == kBlkTypeOut)
        {
            ++g_m.write_requests;
            g_m.bytes_written += byte_len;
            if (byte_off + byte_len <= sizeof(g_m.disk))
            {
                std::memcpy(g_m.disk + byte_off, ios[i].io, byte_len);
            }
        }
        else
        {
            ++g_m.read_requests;
            if (byte_off + byte_len <= sizeof(g_m.disk))
            {
                std::memcpy(ios[i].io, g_m.disk + byte_off, byte_len);
            }
        }
        ios[i].status = kBlkStatusOk;
        ++st.completed;
        __atomic_fetch_add(&g_blk.irqs, 1u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_blk.irq_cpu_mask, 1u << 3, __ATOMIC_RELAXED);
    }
    st.harvests = 1;
    st.max_per_pass = n;
    st.irq_seen = true;
    return st;
}

u8 BlkRequest(u32 type, u64 sector, u32 nsect, u8* io)
{
    BlkIo r{type, sector, nsect, io, 0xFF};
    const BlkBatchStats st = BlkBatch(&r, 1);
    return (st.completed == 1u && st.irq_seen) ? r.status : 0xFFu;
}

u8 QdPattern(u64 lba, u64 i)
{
    return static_cast<u8>(lba * 131u + i * 13u + 0x5Au);
}

constexpr char kSector0Magic[] = "DUETOS-AARCH64-VIRTIO-BLK-SECTOR0";

#include "dpa64_sector0_ok.inc"
#include "dpa64_blk_write_allowed.inc"
#include "dpa64_probe_blk.inc"

bool Lbas8To79AllByte(u8 expected)
{
    for (u64 off = 8u * kSectorBytes; off < 80u * kSectorBytes; ++off)
    {
        if (g_m.disk[off] != expected)
        {
            return false;
        }
    }
    return true;
}

void TestRealMbrDiskIsNeverOverwritten()
{
    ResetDisk(0xCCu, 128u, 0u, false);
    // Realistic MBR sector 0 without the disposable test signature.
    std::memset(g_m.disk, 0, kSectorBytes);
    g_m.disk[0] = 0xEBu;
    g_m.disk[446] = 0x80u; // active partition entry
    g_m.disk[450] = 0x0Cu; // FAT32 LBA
    g_m.disk[510] = 0x55u;
    g_m.disk[511] = 0xAAu;

    const Transport t{0x1000, 0x1000, 2, 2, 48, true};
    (void)ProbeBlk(t);

    EXPECT_EQ(g_m.read_requests, 1u);
    EXPECT_EQ(g_m.write_requests, 0u);
    EXPECT_EQ(g_m.bytes_written, 0ULL);
    EXPECT_TRUE(Lbas8To79AllByte(0xCCu));
}

void TestSpoofedPrefixWithPartitionTableIsNeverOverwritten()
{
    ResetDisk(0xD5u, 128u, 0u, false);
    StampDisposableSector0();
    // Non-zero MBR partition table entry inside bytes 446..509.
    g_m.disk[446] = 0x80u;
    g_m.disk[450] = 0xEEu; // protective GPT

    EXPECT_FALSE(Sector0Ok(g_m.disk));

    const Transport t{0x1000, 0x1000, 2, 2, 48, true};
    (void)ProbeBlk(t);

    EXPECT_EQ(g_m.write_requests, 0u);
    EXPECT_EQ(g_m.bytes_written, 0ULL);
    EXPECT_TRUE(Lbas8To79AllByte(0xD5u));
}

void TestReadOnlyFeatureBitSuppressesWrites()
{
    ResetDisk(0x7Au, 128u, kBlkFeatureRo, false);
    StampDisposableSector0();

    const Transport t{0x1000, 0x1000, 2, 2, 48, true};
    (void)ProbeBlk(t);

    EXPECT_EQ(g_m.write_requests, 0u);
    EXPECT_EQ(g_m.bytes_written, 0ULL);
    EXPECT_TRUE(Lbas8To79AllByte(0x7Au));
}

void TestUndersizedDiskSuppressesWrites()
{
    ResetDisk(0x3Eu, 32u, 0u, false);
    StampDisposableSector0();

    const Transport t{0x1000, 0x1000, 2, 2, 48, true};
    (void)ProbeBlk(t);

    EXPECT_EQ(g_m.write_requests, 0u);
    EXPECT_EQ(g_m.bytes_written, 0ULL);
    EXPECT_TRUE(Lbas8To79AllByte(0x3Eu));
}

void TestBootargRoSuppressesWrites()
{
    ResetDisk(0x91u, 128u, 0u, true);
    StampDisposableSector0();

    const Transport t{0x1000, 0x1000, 2, 2, 48, true};
    (void)ProbeBlk(t);

    EXPECT_EQ(g_m.write_requests, 0u);
    EXPECT_EQ(g_m.bytes_written, 0ULL);
    EXPECT_TRUE(Lbas8To79AllByte(0x91u));
}

void TestDisposableSmokeDiskRunsWriteAndQdSelfTest()
{
    ResetDisk(0x00u, 128u, 0u, false);
    StampDisposableSector0();

    const Transport t{0x1000, 0x1000, 2, 2, 48, true};
    EXPECT_TRUE(ProbeBlk(t));
    EXPECT_EQ(g_m.write_requests, 9u);
    EXPECT_EQ(g_m.bytes_written, 36ULL * 1024ULL);
    // Matches qemu-aarch64-smoke.sh LBA 8/16/79 checks.
    EXPECT_EQ(g_m.disk[8u * 512u + 0u], 0xF8u);
    EXPECT_EQ(g_m.disk[16u * 512u + 0u], 0x8Au);
    EXPECT_EQ(g_m.disk[79u * 512u + 0u], 0xC7u);
}

} // namespace

} // namespace duetos::arch::aarch64::hw

int main()
{
    using namespace duetos::arch::aarch64::hw;
    TestRealMbrDiskIsNeverOverwritten();
    TestSpoofedPrefixWithPartitionTableIsNeverOverwritten();
    TestReadOnlyFeatureBitSuppressesWrites();
    TestUndersizedDiskSuppressesWrites();
    TestBootargRoSuppressesWrites();
    TestDisposableSmokeDiskRunsWriteAndQdSelfTest();
    return ::duetos_host_test::finish_main("test_dp_a64_virtio_blk_ro");
}

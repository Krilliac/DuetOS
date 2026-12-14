// Hosted runtime tests for the RAID-5 block mapper in kernel/drivers/storage/raid.cpp:
//   - healthy read/write + RaidVerifyArrayParity scrub
//   - degraded read (XOR reconstruction of a missing data member)
//   - degraded write through every path: read-modify-write with a missing peer,
//     reconstruct-write with a missing target, data-only with missing parity
//   - parity-corruption detection by RaidVerifyArrayParity
//   - RaidSetMemberHealth refusing an administrative Online for a stale member
//   - RaidRebuildMember XOR-reconstruction rebuild (data and parity rows),
//     including a refused rebuild leaving the array unchanged
//   - mid-I/O member read failure re-planning the write
//   - the kernel RaidSelfTest() itself (RAID-0/1/5 legs) on RAM shims
//
// The block layer, heap, mutex, serial and klog symbols raid.cpp links against
// are replaced by the in-memory shims below; every RAID code path under test is
// the real kernel TU.

#include "drivers/storage/block.h"
#include "drivers/storage/raid.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"

#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

struct ShimDevice
{
    bool live = false;
    bool ram = false;
    // Raw RAM-backed child (ops == nullptr) or a registered composite device.
    std::vector<u8> bytes;
    u32 sector_size = 0;
    u64 sector_count = 0;
    const duetos::drivers::storage::BlockOps* ops = nullptr;
    void* cookie = nullptr;
    bool fail_reads = false;
    bool fail_writes = false;
    u64 reads = 0;
    u64 writes = 0;
};

constexpr u32 kMaxShimDevices = 64u;
ShimDevice g_dev[kMaxShimDevices];
u32 g_dev_count = 0;
std::string g_serial;

ShimDevice* Dev(u32 h)
{
    return (h < g_dev_count && g_dev[h].live) ? &g_dev[h] : nullptr;
}

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceRegister(const BlockDesc& desc)
{
    if (g_dev_count >= kMaxShimDevices || desc.ops == nullptr)
        return kBlockHandleInvalid;
    ShimDevice& d = g_dev[g_dev_count];
    d = ShimDevice{};
    d.live = true;
    d.ram = desc.is_ram_backed;
    d.sector_size = desc.sector_size;
    d.sector_count = desc.sector_count;
    d.ops = desc.ops;
    d.cookie = desc.cookie;
    return g_dev_count++;
}

// RaidDestroyArray retires the array's handle (C-B41).
bool BlockDeviceUnregister(u32 handle)
{
    ShimDevice* d = Dev(handle);
    if (d == nullptr)
        return false;
    d->live = false;
    return true;
}

u32 RamBlockDeviceCreate(const char*, u32 sector_size, u64 sector_count)
{
    if (g_dev_count >= kMaxShimDevices || sector_size == 0u || sector_count == 0u)
        return kBlockHandleInvalid;
    ShimDevice& d = g_dev[g_dev_count];
    d = ShimDevice{};
    d.live = true;
    d.ram = true;
    d.sector_size = sector_size;
    d.sector_count = sector_count;
    d.bytes.assign(static_cast<std::size_t>(sector_size * sector_count), 0u);
    return g_dev_count++;
}

u32 BlockDeviceSectorSize(u32 handle)
{
    const ShimDevice* d = Dev(handle);
    return d != nullptr ? d->sector_size : 0u;
}

u64 BlockDeviceSectorCount(u32 handle)
{
    const ShimDevice* d = Dev(handle);
    return d != nullptr ? d->sector_count : 0u;
}

bool BlockDeviceIsWritable(u32 handle)
{
    const ShimDevice* d = Dev(handle);
    return d != nullptr && (d->ops == nullptr || d->ops->write != nullptr);
}

bool BlockDeviceIsRamBacked(u32 handle)
{
    const ShimDevice* d = Dev(handle);
    return d != nullptr && d->ram;
}

bool DiskRegionIsOwned(u32, u64, u32)
{
    return true;
}

void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    ShimDevice* d = Dev(handle);
    if (d == nullptr || buf == nullptr || count == 0u || lba >= d->sector_count || count > d->sector_count - lba)
        return -1;
    if (d->ops != nullptr)
        return d->ops->read(d->cookie, lba, count, buf);
    ++d->reads;
    if (d->fail_reads)
        return -1;
    std::memcpy(buf, d->bytes.data() + lba * d->sector_size, static_cast<std::size_t>(count) * d->sector_size);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    ShimDevice* d = Dev(handle);
    if (d == nullptr || buf == nullptr || count == 0u || lba >= d->sector_count || count > d->sector_count - lba)
        return -1;
    if (d->ops != nullptr)
        return d->ops->write != nullptr ? d->ops->write(d->cookie, lba, count, buf) : -1;
    ++d->writes;
    if (d->fail_writes)
        return -1;
    std::memcpy(d->bytes.data() + lba * d->sector_size, buf, static_cast<std::size_t>(count) * d->sector_size);
    return 0;
}

i32 BlockDeviceFlush(u32 handle)
{
    ShimDevice* d = Dev(handle);
    if (d == nullptr)
        return -1;
    if (d->ops != nullptr)
        return d->ops->flush != nullptr ? d->ops->flush(d->cookie) : 0;
    return 0;
}

i32 BlockDeviceDiscard(u32 handle, u64 lba, u32 count)
{
    ShimDevice* d = Dev(handle);
    if (d == nullptr || count == 0u || lba >= d->sector_count || count > d->sector_count - lba)
        return -1;
    if (d->ops != nullptr)
        return d->ops->discard != nullptr ? d->ops->discard(d->cookie, lba, count) : -1;
    std::memset(d->bytes.data() + lba * d->sector_size, 0, static_cast<std::size_t>(count) * d->sector_size);
    return 0;
}

} // namespace duetos::drivers::storage

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::sched
{
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::arch
{
void SerialWrite(const char* s)
{
    g_serial += s;
}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

// Void-function early-return assertion (host_test_helper.h's ASSERT_TRUE
// returns an int for main()).
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

namespace
{

using namespace duetos::drivers::storage;

constexpr u32 kSs = 512u;
constexpr u64 kMemberSectors = 33u; // 32 data sectors + 1 trailing superblock
constexpr u32 kChunk = 4u;
constexpr u32 kMembers = 4u;
// 32 usable / 4 = 8 chunks per member -> 32 * 3 data members = 96 array sectors.
constexpr u64 kArraySectors = 96u;

struct Raid5Fixture
{
    u32 id = kRaidInvalidArray;
    u32 handle = kRaidInvalidBlockHandle;
    u32 members[kMembers] = {};
};

bool CreateRaid5(Raid5Fixture* f)
{
    RaidArrayConfig cfg{};
    cfg.level = RaidLevel::Raid5;
    cfg.chunk_sectors = kChunk;
    cfg.member_count = kMembers;
    for (u32 m = 0; m < kMembers; ++m)
    {
        f->members[m] = RamBlockDeviceCreate("r5", kSs, kMemberSectors);
        if (f->members[m] == kBlockHandleInvalid)
            return false;
        cfg.member_handles[m] = f->members[m];
    }
    f->id = RaidCreateArray(cfg);
    if (f->id == kRaidInvalidArray)
        return false;
    f->handle = RaidArrayBlockHandle(f->id);
    return f->handle != kRaidInvalidBlockHandle;
}

std::vector<u8> Pattern(u64 sectors, u32 seed)
{
    std::vector<u8> v(static_cast<std::size_t>(sectors * kSs));
    for (std::size_t i = 0; i < v.size(); ++i)
        v[i] = static_cast<u8>((i * 31u + seed * 17u + (i >> 9u)) & 0xFFu);
    return v;
}

bool ReadArray(const Raid5Fixture& f, u64 lba, u64 sectors, std::vector<u8>* out)
{
    out->assign(static_cast<std::size_t>(sectors * kSs), 0u);
    return BlockDeviceRead(f.handle, lba, static_cast<u32>(sectors), out->data()) == 0;
}

RaidMemberHealth Health(const Raid5Fixture& f, u32 m)
{
    RaidArrayInfoDesc info{};
    (void)RaidArrayInfo(f.id, &info);
    return info.member_health[m];
}

void TestRaid5HealthyReadWriteAndParity()
{
    Raid5Fixture f;
    REQUIRE(CreateRaid5(&f));
    RaidArrayInfoDesc info{};
    EXPECT_TRUE(RaidArrayInfo(f.id, &info));
    EXPECT_EQ(info.array_sectors, kArraySectors);

    const std::vector<u8> tx = Pattern(kArraySectors, 1u);
    EXPECT_EQ(BlockDeviceWrite(f.handle, 0u, static_cast<u32>(kArraySectors), tx.data()), 0);
    std::vector<u8> rx;
    EXPECT_TRUE(ReadArray(f, 0u, kArraySectors, &rx));
    EXPECT_TRUE(rx == tx);
    EXPECT_TRUE(RaidVerifyArrayParity(f.id, 0u, static_cast<u32>(kArraySectors)));

    // Physical placement: array LBA 0 -> member 1 (row 0 parity is member 3).
    Raid5StripeLocation loc{};
    EXPECT_TRUE(Raid5LocateSector(kMembers, kChunk, 0u, &loc));
    EXPECT_EQ(loc.parity_member, 3u);
    EXPECT_EQ(std::memcmp(g_dev[f.members[loc.data_member]].bytes.data(), tx.data(), kSs), 0);

    // Corrupt one parity byte: the scrub must catch it.
    g_dev[f.members[3]].bytes[17] ^= 0x40u;
    EXPECT_FALSE(RaidVerifyArrayParity(f.id, 0u, 1u));
    g_dev[f.members[3]].bytes[17] ^= 0x40u;
    EXPECT_TRUE(RaidVerifyArrayParity(f.id, 0u, 1u));

    // Unaligned partial overwrite keeps parity consistent.
    const std::vector<u8> patch = Pattern(7u, 9u);
    EXPECT_EQ(BlockDeviceWrite(f.handle, 5u, 7u, patch.data()), 0);
    EXPECT_TRUE(ReadArray(f, 5u, 7u, &rx));
    EXPECT_TRUE(rx == patch);
    EXPECT_TRUE(RaidVerifyArrayParity(f.id, 0u, static_cast<u32>(kArraySectors)));
    EXPECT_TRUE(RaidDestroyArray(f.id));
}

void TestRaid5DegradedReadWriteAndRebuild()
{
    for (u32 failed = 0; failed < kMembers; ++failed)
    {
        Raid5Fixture f;
        REQUIRE(CreateRaid5(&f));
        std::vector<u8> golden = Pattern(kArraySectors, 3u + failed);
        EXPECT_EQ(BlockDeviceWrite(f.handle, 0u, static_cast<u32>(kArraySectors), golden.data()), 0);

        EXPECT_TRUE(RaidSetMemberHealth(f.id, failed, RaidMemberHealth::Faulted));
        // Scribble the faulted disk: nothing may read it while degraded.
        std::memset(g_dev[f.members[failed]].bytes.data(), 0xEE, static_cast<std::size_t>(32u * kSs));
        const u64 reads_before = g_dev[f.members[failed]].reads;
        const u64 writes_before = g_dev[f.members[failed]].writes;

        // Degraded read of the whole array (reconstructs the missing member).
        std::vector<u8> rx;
        EXPECT_TRUE(ReadArray(f, 0u, kArraySectors, &rx));
        EXPECT_TRUE(rx == golden);

        // Degraded write over everything: covers RMW (missing peer),
        // reconstruct-write (missing target) and data-only (missing parity).
        const std::vector<u8> tx = Pattern(kArraySectors, 40u + failed);
        EXPECT_EQ(BlockDeviceWrite(f.handle, 0u, static_cast<u32>(kArraySectors), tx.data()), 0);
        golden = tx;
        // Small unaligned degraded writes straddling chunks.
        const std::vector<u8> patch = Pattern(6u, 77u + failed);
        EXPECT_EQ(BlockDeviceWrite(f.handle, 3u, 6u, patch.data()), 0);
        std::memcpy(golden.data() + 3u * kSs, patch.data(), patch.size());

        EXPECT_TRUE(ReadArray(f, 0u, kArraySectors, &rx));
        EXPECT_TRUE(rx == golden);
        EXPECT_EQ(g_dev[f.members[failed]].reads, reads_before);
        EXPECT_EQ(g_dev[f.members[failed]].writes, writes_before);
        // Parity cannot be verified with a member missing.
        EXPECT_FALSE(RaidVerifyArrayParity(f.id, 0u, 1u));

        // Stale member may not be flipped Online administratively.
        EXPECT_FALSE(RaidSetMemberHealth(f.id, failed, RaidMemberHealth::Online));
        EXPECT_FALSE(RaidSetMemberHealth(f.id, failed, RaidMemberHealth::Rebuilding));
        EXPECT_EQ(static_cast<u32>(Health(f, failed)), static_cast<u32>(RaidMemberHealth::Faulted));

        // XOR rebuild restores data and parity rows on the replaced member.
        EXPECT_TRUE(RaidRebuildMember(f.id, failed));
        RaidArrayInfoDesc info{};
        EXPECT_TRUE(RaidArrayInfo(f.id, &info));
        for (u32 m = 0; m < kMembers; ++m)
            EXPECT_EQ(static_cast<u32>(info.member_health[m]), static_cast<u32>(RaidMemberHealth::Online));
        EXPECT_EQ(info.generation, 2u);
        EXPECT_EQ(info.rebuild_count, 1u);
        EXPECT_TRUE(RaidVerifyArrayParity(f.id, 0u, static_cast<u32>(kArraySectors)));
        // Superblock (LBA 32) on the rebuilt member carries generation 2.
        DuetRaidSuperblock sb{};
        EXPECT_TRUE(RaidSuperblockDecode(g_dev[f.members[failed]].bytes.data() + 32u * kSs, &sb));
        EXPECT_EQ(sb.generation, 2u);
        EXPECT_EQ(sb.member_index, failed);

        // With the rebuilt member as the ONLY source of its blocks, data survives.
        const u32 other = (failed + 1u) % kMembers;
        EXPECT_TRUE(RaidSetMemberHealth(f.id, other, RaidMemberHealth::Faulted));
        EXPECT_TRUE(ReadArray(f, 0u, kArraySectors, &rx));
        EXPECT_TRUE(rx == golden);
        EXPECT_TRUE(RaidDestroyArray(f.id));
    }
}

void TestRaid5DoubleFaultAndRefusedRebuild()
{
    Raid5Fixture f;
    REQUIRE(CreateRaid5(&f));
    const std::vector<u8> tx = Pattern(kArraySectors, 5u);
    EXPECT_EQ(BlockDeviceWrite(f.handle, 0u, static_cast<u32>(kArraySectors), tx.data()), 0);
    EXPECT_TRUE(RaidSetMemberHealth(f.id, 0u, RaidMemberHealth::Faulted));
    EXPECT_TRUE(RaidSetMemberHealth(f.id, 2u, RaidMemberHealth::Faulted));

    // Two missing members: writes refused, rebuild refused, state untouched.
    EXPECT_EQ(BlockDeviceWrite(f.handle, 0u, 1u, tx.data()), -1);
    EXPECT_FALSE(RaidRebuildMember(f.id, 0u));
    EXPECT_EQ(static_cast<u32>(Health(f, 0u)), static_cast<u32>(RaidMemberHealth::Faulted));
    EXPECT_EQ(static_cast<u32>(Health(f, 1u)), static_cast<u32>(RaidMemberHealth::Online));
    EXPECT_EQ(static_cast<u32>(Health(f, 2u)), static_cast<u32>(RaidMemberHealth::Faulted));
    EXPECT_EQ(static_cast<u32>(Health(f, 3u)), static_cast<u32>(RaidMemberHealth::Online));
    // Online -> Online stays allowed (no-op), Online -> Faulted allowed.
    EXPECT_TRUE(RaidSetMemberHealth(f.id, 1u, RaidMemberHealth::Online));
    EXPECT_TRUE(RaidDestroyArray(f.id));
}

void TestRaid5ReadErrorReplansWrite()
{
    Raid5Fixture f;
    REQUIRE(CreateRaid5(&f));
    std::vector<u8> golden = Pattern(kArraySectors, 11u);
    EXPECT_EQ(BlockDeviceWrite(f.handle, 0u, static_cast<u32>(kArraySectors), golden.data()), 0);

    // Array LBA 0: data member 0, parity member 3, peers 1 and 2. A healthy
    // write reads the peers; make member 1 fail reads so the write faults it
    // and re-plans as a degraded RMW.
    g_dev[f.members[1]].fail_reads = true;
    const std::vector<u8> patch = Pattern(1u, 99u);
    EXPECT_EQ(BlockDeviceWrite(f.handle, 0u, 1u, patch.data()), 0);
    EXPECT_EQ(static_cast<u32>(Health(f, 1u)), static_cast<u32>(RaidMemberHealth::Faulted));
    std::memcpy(golden.data(), patch.data(), kSs);
    g_dev[f.members[1]].fail_reads = false;

    std::vector<u8> rx;
    EXPECT_TRUE(ReadArray(f, 0u, kArraySectors, &rx));
    EXPECT_TRUE(rx == golden);
    EXPECT_TRUE(RaidRebuildMember(f.id, 1u));
    EXPECT_TRUE(RaidVerifyArrayParity(f.id, 0u, static_cast<u32>(kArraySectors)));

    // A failing data member on read triggers degraded-read failover.
    g_dev[f.members[2]].fail_reads = true;
    EXPECT_TRUE(ReadArray(f, 0u, kArraySectors, &rx));
    EXPECT_TRUE(rx == golden);
    EXPECT_EQ(static_cast<u32>(Health(f, 2u)), static_cast<u32>(RaidMemberHealth::Faulted));
    g_dev[f.members[2]].fail_reads = false;

    // Rebuild target whose writes fail ends Faulted, never Online.
    g_dev[f.members[2]].fail_writes = true;
    EXPECT_FALSE(RaidRebuildMember(f.id, 2u));
    EXPECT_EQ(static_cast<u32>(Health(f, 2u)), static_cast<u32>(RaidMemberHealth::Faulted));
    g_dev[f.members[2]].fail_writes = false;
    EXPECT_TRUE(RaidRebuildMember(f.id, 2u));
    EXPECT_TRUE(RaidVerifyArrayParity(f.id, 0u, static_cast<u32>(kArraySectors)));
    EXPECT_TRUE(RaidDestroyArray(f.id));
}

void TestRaid1RebuildPreflightAndOnlineGate()
{
    const u32 a = RamBlockDeviceCreate("r1a", kSs, 17u);
    const u32 b = RamBlockDeviceCreate("r1b", kSs, 17u);
    RaidArrayConfig cfg{};
    cfg.level = RaidLevel::Raid1;
    cfg.member_count = 2u;
    cfg.member_handles[0] = a;
    cfg.member_handles[1] = b;
    const u32 id = RaidCreateArray(cfg);
    REQUIRE(id != kRaidInvalidArray);
    EXPECT_TRUE(RaidSetMemberHealth(id, 1u, RaidMemberHealth::Faulted));
    // Rebuilding the only healthy leg has no source: refused, leg 0 stays Online.
    EXPECT_FALSE(RaidRebuildMember(id, 0u));
    RaidArrayInfoDesc info{};
    EXPECT_TRUE(RaidArrayInfo(id, &info));
    EXPECT_EQ(static_cast<u32>(info.member_health[0]), static_cast<u32>(RaidMemberHealth::Online));
    EXPECT_FALSE(RaidSetMemberHealth(id, 1u, RaidMemberHealth::Online));
    EXPECT_TRUE(RaidRebuildMember(id, 1u));
    EXPECT_TRUE(RaidArrayInfo(id, &info));
    EXPECT_EQ(static_cast<u32>(info.member_health[1]), static_cast<u32>(RaidMemberHealth::Online));
    EXPECT_TRUE(RaidDestroyArray(id));
}

void TestKernelRaidSelfTest()
{
    g_serial.clear();
    RaidSelfTest();
    EXPECT_TRUE(g_serial.find("[raid-selftest] PASS") != std::string::npos);
    EXPECT_TRUE(g_serial.find("RAID-5") != std::string::npos);
    EXPECT_TRUE(g_serial.find("FAIL") == std::string::npos);
}

} // namespace

int main()
{
    TestRaid5HealthyReadWriteAndParity();
    TestRaid5DegradedReadWriteAndRebuild();
    TestRaid5DoubleFaultAndRefusedRebuild();
    TestRaid5ReadErrorReplansWrite();
    TestRaid1RebuildPreflightAndOnlineGate();
    TestKernelRaidSelfTest();
    return ::duetos_host_test::finish_main("storage_raid5_runtime");
}

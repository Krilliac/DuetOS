// Hosted test: RAID flush status aggregation (kernel/drivers/storage/raid.cpp
// RaidBlockFlush) against the BlockDeviceFlush contract in block.h:
//   0 = durable, kBlockFlushUnsupported = no barrier (not an error),
//   negative = I/O error. Any member Unsupported -> array Unsupported; an
//   array-level error wins; an Unsupported member is never faulted. A rebuild
//   onto a no-flush member completes but is reported member_not_durable.
// The block layer is shimmed (as in test_storage_raid5_runtime.cpp) so each
// member's flush status can be scripted.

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
    i32 flush_rc = 0; // scripted BlockDeviceFlush status for RAM shims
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
    return d->flush_rc;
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

namespace
{

using namespace duetos::drivers::storage;

constexpr u32 kSs = 512u;
constexpr u64 kMemberSectors = 65u;

struct Fixture
{
    u32 id = kRaidInvalidArray;
    u32 handle = kRaidInvalidBlockHandle;
    u32 members[4] = {};
};

bool Create(RaidLevel level, u32 member_count, Fixture* f)
{
    RaidArrayConfig cfg{};
    cfg.level = level;
    cfg.chunk_sectors = 4u;
    cfg.member_count = member_count;
    for (u32 m = 0; m < member_count; ++m)
    {
        f->members[m] = RamBlockDeviceCreate("rf", kSs, kMemberSectors);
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

i32 FlushWith(const Fixture& f, u32 member_count, const i32* rcs)
{
    for (u32 m = 0; m < member_count; ++m)
        g_dev[f.members[m]].flush_rc = rcs[m];
    const i32 rc = BlockDeviceFlush(f.handle);
    for (u32 m = 0; m < member_count; ++m)
        g_dev[f.members[m]].flush_rc = 0;
    return rc;
}

u32 OnlineMembers(const Fixture& f)
{
    RaidArrayInfoDesc info{};
    if (!RaidArrayInfo(f.id, &info))
        return 0;
    u32 online = 0;
    for (u32 m = 0; m < info.member_count; ++m)
        online += (info.member_health[m] == RaidMemberHealth::Online) ? 1u : 0u;
    return online;
}

void TestLevel(RaidLevel level, u32 members)
{
    Fixture f;
    EXPECT_TRUE(Create(level, members, &f));
    const i32 all_ok[4] = {0, 0, 0, 0};
    const i32 one_unsupported[4] = {0, kBlockFlushUnsupported, 0, 0};
    const i32 all_unsupported[4] = {kBlockFlushUnsupported, kBlockFlushUnsupported, kBlockFlushUnsupported,
                                    kBlockFlushUnsupported};
    EXPECT_EQ(FlushWith(f, members, all_ok), 0);
    EXPECT_EQ(FlushWith(f, members, one_unsupported), kBlockFlushUnsupported);
    EXPECT_EQ(FlushWith(f, members, all_unsupported), kBlockFlushUnsupported);
    EXPECT_EQ(OnlineMembers(f), members); // Unsupported never faults a member
    EXPECT_TRUE(RaidDestroyArray(f.id));
}

void TestErrorWins()
{
    // RAID-0: one member error fails the array even if another is Unsupported.
    Fixture r0;
    EXPECT_TRUE(Create(RaidLevel::Raid0, 2, &r0));
    const i32 err_and_unsupported[2] = {-1, kBlockFlushUnsupported};
    EXPECT_EQ(FlushWith(r0, 2, err_and_unsupported), -1);
    EXPECT_TRUE(RaidDestroyArray(r0.id));

    // RAID-1: all members failing is an error; one failing + one Unsupported
    // degrades to Unsupported (the surviving mirror has no barrier).
    Fixture r1;
    EXPECT_TRUE(Create(RaidLevel::Raid1, 2, &r1));
    const i32 r1_mixed[2] = {-1, kBlockFlushUnsupported};
    EXPECT_EQ(FlushWith(r1, 2, r1_mixed), kBlockFlushUnsupported);
    EXPECT_EQ(OnlineMembers(r1), 1u);
    EXPECT_TRUE(RaidDestroyArray(r1.id));
    Fixture r1b;
    EXPECT_TRUE(Create(RaidLevel::Raid1, 2, &r1b));
    const i32 r1_dead[2] = {-1, -1};
    EXPECT_EQ(FlushWith(r1b, 2, r1_dead), -1);
    EXPECT_TRUE(RaidDestroyArray(r1b.id));

    // RAID-5: two member errors exceed the one-failure tolerance.
    Fixture r5;
    EXPECT_TRUE(Create(RaidLevel::Raid5, 4, &r5));
    const i32 r5_two_dead[4] = {-1, -1, kBlockFlushUnsupported, 0};
    EXPECT_EQ(FlushWith(r5, 4, r5_two_dead), -1);
    EXPECT_TRUE(RaidDestroyArray(r5.id));
}

bool NotDurable(const Fixture& f, u32 m)
{
    RaidArrayInfoDesc info{};
    return RaidArrayInfo(f.id, &info) && info.member_not_durable[m];
}

RaidMemberHealth Health(const Fixture& f, u32 m)
{
    RaidArrayInfoDesc info{};
    (void)RaidArrayInfo(f.id, &info);
    return info.member_health[m];
}

// A rebuild onto a member without flush support completes (usable, Online)
// but is recorded not durable until a later flush of that member succeeds;
// a flush error still faults the rebuilt member.
void TestRebuildDurability()
{
    for (const RaidLevel level : {RaidLevel::Raid1, RaidLevel::Raid5})
    {
        const u32 members = (level == RaidLevel::Raid1) ? 2u : 3u;
        Fixture f;
        EXPECT_TRUE(Create(level, members, &f));
        EXPECT_FALSE(NotDurable(f, 1));

        EXPECT_TRUE(RaidSetMemberHealth(f.id, 1, RaidMemberHealth::Faulted));
        g_dev[f.members[1]].flush_rc = kBlockFlushUnsupported;
        EXPECT_TRUE(RaidRebuildMember(f.id, 1));
        EXPECT_TRUE(Health(f, 1) == RaidMemberHealth::Online);
        EXPECT_TRUE(NotDurable(f, 1));
        EXPECT_FALSE(NotDurable(f, 0));

        // Still no barrier: the array flush says so and the flag stays.
        EXPECT_EQ(BlockDeviceFlush(f.handle), kBlockFlushUnsupported);
        EXPECT_TRUE(NotDurable(f, 1));
        // First durable flush of that member clears it.
        g_dev[f.members[1]].flush_rc = 0;
        EXPECT_EQ(BlockDeviceFlush(f.handle), 0);
        EXPECT_FALSE(NotDurable(f, 1));

        // Flush error on the rebuilt member: rebuild fails, member Faulted.
        EXPECT_TRUE(RaidSetMemberHealth(f.id, 1, RaidMemberHealth::Faulted));
        g_dev[f.members[1]].flush_rc = -1;
        EXPECT_FALSE(RaidRebuildMember(f.id, 1));
        EXPECT_TRUE(Health(f, 1) == RaidMemberHealth::Faulted);
        g_dev[f.members[1]].flush_rc = 0;

        // A durable rebuild leaves the flag clear.
        EXPECT_TRUE(RaidRebuildMember(f.id, 1));
        EXPECT_FALSE(NotDurable(f, 1));
        EXPECT_TRUE(RaidDestroyArray(f.id));
    }
}

} // namespace

int main()
{
    TestLevel(RaidLevel::Raid0, 2);
    TestLevel(RaidLevel::Linear, 2);
    TestLevel(RaidLevel::Raid1, 2);
    TestLevel(RaidLevel::Raid5, 4);
    TestErrorWins();
    TestRebuildDurability();
    return duetos_host_test::finish_main("storage_raid_flush_status");
}

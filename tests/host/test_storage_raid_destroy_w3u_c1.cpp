// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding C-B41 (lane w3u-c1):
// RaidDestroyArray must unregister the array's block handle, and array
// creation must not consume a non-reclaimable resource. Before the fix the
// cookies came from a 32-entry table that only grew (the 33rd create failed)
// and destroy left the handle registered, still dispatching into the slot.
// A stale op (one that snapshotted the old handle's cookie) must fail even
// after the same slot is re-created.
//
// Real kernel/drivers/storage/raid.cpp; the block layer is shimmed as in
// test_storage_raid_flush_status.cpp, plus BlockDeviceUnregister.

#include "drivers/storage/block.h"
#include "drivers/storage/raid.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "sched/sched.h"

#include <cstdlib>
#include <cstring>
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
    std::vector<u8> bytes;
    u32 sector_size = 0;
    u64 sector_count = 0;
    const duetos::drivers::storage::BlockOps* ops = nullptr;
    void* cookie = nullptr;
};

constexpr u32 kMaxShimDevices = 64u;
ShimDevice g_dev[kMaxShimDevices];
u32 g_dev_count = 0;
u32 g_unregister_calls = 0;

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

bool BlockDeviceUnregister(u32 handle)
{
    ++g_unregister_calls;
    ShimDevice* d = Dev(handle);
    if (d == nullptr)
        return false;
    d->live = false; // ops / cookie kept: a stale op may still hold them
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
void SerialWrite(const char*) {}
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

u32 g_members[2] = {kBlockHandleInvalid, kBlockHandleInvalid};

u32 CreateMirror()
{
    RaidArrayConfig cfg{};
    cfg.level = RaidLevel::Raid1;
    cfg.member_count = 2u;
    cfg.member_handles[0] = g_members[0];
    cfg.member_handles[1] = g_members[1];
    return RaidCreateArray(cfg);
}

// 40 create / destroy cycles: each create succeeds (no exhausted table), each
// destroy unregisters exactly the array's handle.
void TestCreateDestroyCycles()
{
    g_members[0] = RamBlockDeviceCreate("m0", kSs, kMemberSectors);
    g_members[1] = RamBlockDeviceCreate("m1", kSs, kMemberSectors);
    EXPECT_NE(g_members[0], kBlockHandleInvalid);
    EXPECT_NE(g_members[1], kBlockHandleInvalid);
    u32 created = 0;
    for (u32 i = 0; i < 40u; ++i)
    {
        const u32 id = CreateMirror();
        if (id == kRaidInvalidArray)
        {
            std::printf("  create #%u failed\n", i + 1u);
            break;
        }
        ++created;
        const u32 h = RaidArrayBlockHandle(id);
        EXPECT_TRUE(Dev(h) != nullptr);
        const u32 calls_before = g_unregister_calls;
        EXPECT_TRUE(RaidDestroyArray(id));
        EXPECT_EQ(g_unregister_calls, calls_before + 1u);
        EXPECT_TRUE(Dev(h) == nullptr); // the destroyed array's handle is gone
        EXPECT_TRUE(Dev(g_members[0]) != nullptr);
    }
    EXPECT_EQ(created, 40u);
}

// An op that snapshotted the old handle's ops + cookie before destroy must fail,
// even once the same array slot has been re-created.
void TestStaleCookieRejectedAfterRecreate()
{
    const u32 id_a = CreateMirror();
    EXPECT_NE(id_a, kRaidInvalidArray);
    if (id_a == kRaidInvalidArray)
        return;
    const u32 h_a = RaidArrayBlockHandle(id_a);
    const BlockOps* stale_ops = g_dev[h_a].ops;
    void* stale_cookie = g_dev[h_a].cookie;
    u8 sector[kSs] = {};
    EXPECT_EQ(stale_ops->read(stale_cookie, 0u, 1u, sector), 0);
    EXPECT_TRUE(RaidDestroyArray(id_a));
    EXPECT_EQ(stale_ops->read(stale_cookie, 0u, 1u, sector), -1);

    const u32 id_b = CreateMirror();
    EXPECT_EQ(id_b, id_a); // same slot
    const u32 h_b = RaidArrayBlockHandle(id_b);
    EXPECT_NE(h_b, h_a);
    EXPECT_EQ(stale_ops->read(stale_cookie, 0u, 1u, sector), -1);
    EXPECT_EQ(stale_ops->write(stale_cookie, 0u, 1u, sector), -1);
    EXPECT_EQ(BlockDeviceRead(h_b, 0u, 1u, sector), 0);
    EXPECT_TRUE(RaidDestroyArray(id_b));
    EXPECT_FALSE(RaidDestroyArray(id_b)); // double destroy is refused
}

} // namespace

int main()
{
    TestCreateDestroyCycles();
    TestStaleCookieRejectedAfterRecreate();
    return ::duetos_host_test::finish_main("storage_raid_destroy_w3u_c1");
}

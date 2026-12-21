// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding C-U11 (lane w3u-c1): a disk
// that detaches (BlockDeviceUnregister, which also unregisters its partition
// views) and re-attaches on the same handle (BlockDeviceReattach) must get
// its GPT partition views back on the next probe. Before the fix,
// GptProbeAllBlockDevices skipped the handle forever (a sticky attempted bit
// plus "any record names this handle"), and GptDisk kept returning the dead
// record. Records are now keyed by the handle's block generation; a stale
// record is hidden, and a full registry reuses a stale slot.
//
// Lane installer-esp: GptPartitionBlockHandle hands back exactly the views
// GptProbe registered (the installer takes them instead of registering a
// second device per partition, which let FAT32 adopt two Volumes over the
// same sectors), and refuses a view that was unregistered since.
//
// Real kernel/drivers/storage/block.cpp + kernel/fs/gpt.cpp + util/crc32.cpp.
// The disk is a RAM-flagged fake backend whose BlockDesc the test owns, so it
// can be re-attached with the same descriptor.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes == 0 ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
bool TryVirtToPhys(uptr, PhysAddr*)
{
    return false; // nothing on the host is in the direct map
}
bool DmaDeviceIsolated(const DmaDevice&)
{
    return false;
}
bool DmaRangeIsMapped(const DmaDevice&, PhysAddr, u64)
{
    return true;
}
core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64, Zone)
{
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeDmaCoherent(const DmaBuffer&) {}
} // namespace duetos::mm

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 1;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

constexpr u32 kSs = 512u;
constexpr u64 kDiskSectors = 512u;

struct FakeDisk
{
    std::vector<u8> media;
    u64 write_calls = 0;
};

i32 FakeRead(void* c, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    std::memcpy(buf, d->media.data() + lba * kSs, static_cast<std::size_t>(count) * kSs);
    return 0;
}
i32 FakeWrite(void* c, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    ++d->write_calls;
    std::memcpy(d->media.data() + lba * kSs, buf, static_cast<std::size_t>(count) * kSs);
    return 0;
}
const BlockOps kFakeOps = {&FakeRead, &FakeWrite, nullptr, nullptr};

FakeDisk g_disk;
BlockDesc g_desc{};

BlockDesc MakeDesc()
{
    g_disk.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0u);
    BlockDesc d{};
    d.name = "fakegpt0";
    d.ops = &kFakeOps;
    d.cookie = &g_disk;
    d.sector_size = kSs;
    d.sector_count = kDiskSectors;
    d.is_ram_backed = true; // host buffers are not in the direct map: no bounce
    return d;
}

// Live partition views whose parent is `parent`.
u32 LivePartitionsOf(u32 parent)
{
    u32 n = 0;
    for (u32 h = 0; h < BlockDeviceCount(); ++h)
    {
        u32 p = kBlockHandleInvalid;
        u64 first = 0;
        if (BlockDeviceIsAlive(h) && BlockDeviceIsPartition(h) && BlockDevicePartitionOf(h, &p, &first) && p == parent)
            ++n;
    }
    return n;
}

// The newest record GptDisk still exposes for `handle`, or nullptr.
const fs::gpt::Disk* LiveRecordOf(u32 handle)
{
    for (u32 i = fs::gpt::GptDiskCount(); i-- > 0;)
    {
        const fs::gpt::Disk* d = fs::gpt::GptDisk(i);
        if (d != nullptr && d->block_handle == handle)
            return d;
    }
    return nullptr;
}

void TestReattachRestoresPartitions()
{
    g_desc = MakeDesc();
    const u32 h = BlockDeviceRegister(g_desc);
    EXPECT_NE(h, kBlockHandleInvalid);

    static const u8 kType[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static const u8 kUnique[16] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    static const u8 kName[72] = {'D', 0, 'u', 0, 'e', 0, 't', 0};
    const fs::gpt::PartitionSpec spec{kType, kUnique, 34, 400, 0, kName};
    EXPECT_TRUE(fs::gpt::GptInitDisk(h, kDiskSectors, kUnique, &spec, 1));

    fs::gpt::GptProbeAllBlockDevices();
    EXPECT_EQ(LivePartitionsOf(h), 1u);
    EXPECT_TRUE(LiveRecordOf(h) != nullptr);

    // 12 detach / re-attach cycles: more than kMaxDisks (8), so the registry
    // fills and stale slots must be reused.
    for (u32 cycle = 0; cycle < 12u; ++cycle)
    {
        EXPECT_TRUE(BlockDeviceUnregister(h));
        EXPECT_EQ(LivePartitionsOf(h), 0u);
        EXPECT_TRUE(LiveRecordOf(h) == nullptr); // the dead record is hidden

        const u32 h2 = BlockDeviceReattach(h, g_desc);
        EXPECT_EQ(h2, h);
        fs::gpt::GptProbeAllBlockDevices();
        const u32 parts = LivePartitionsOf(h);
        if (parts != 1u)
            std::printf("  cycle %u: %u live partition views after re-attach\n", cycle, parts);
        EXPECT_EQ(parts, 1u);
        const fs::gpt::Disk* rec = LiveRecordOf(h);
        EXPECT_TRUE(rec != nullptr);
        if (rec != nullptr)
        {
            EXPECT_EQ(rec->partition_count, 1u);
            EXPECT_EQ(rec->partitions[0].first_lba, 34u);
        }
        EXPECT_TRUE(fs::gpt::GptDiskCount() <= fs::gpt::kMaxDisks);
    }

    // A second probe-all at the same generation is a no-op (no duplicate views).
    fs::gpt::GptProbeAllBlockDevices();
    EXPECT_EQ(LivePartitionsOf(h), 1u);

    // The crash-dump lookup takes the newest record of the handle.
    u64 first = 0;
    u64 count = 0;
    EXPECT_FALSE(fs::gpt::GptFindCrashDumpRegion(h, &first, &count)); // no dump partition in this table
}

FakeDisk g_disk3;

// Three partitions like the installer's ESP / system / crash-dump layout:
// GptPartitionBlockHandle returns the very views GptProbe registered, in
// table order, and no other view exists over those ranges.
void TestPartitionViewAccessor()
{
    g_disk3.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0u);
    BlockDesc d{};
    d.name = "fakegpt3";
    d.ops = &kFakeOps;
    d.cookie = &g_disk3;
    d.sector_size = kSs;
    d.sector_count = kDiskSectors;
    d.is_ram_backed = true;
    const u32 h = BlockDeviceRegister(d);
    EXPECT_NE(h, kBlockHandleInvalid);

    static const u8 kType[16] = {3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3};
    static const u8 kU0[16] = {1};
    static const u8 kU1[16] = {2};
    static const u8 kU2[16] = {3};
    static const u8 kName[72] = {'p', 0};
    const fs::gpt::PartitionSpec specs[3] = {
        {kType, kU0, 34, 99, 0, kName},
        {kType, kU1, 100, 299, 0, kName},
        {kType, kU2, 300, 400, 0, kName},
    };
    EXPECT_TRUE(fs::gpt::GptInitDisk(h, kDiskSectors, kU0, specs, 3));
    u32 idx = 0;
    EXPECT_TRUE(fs::gpt::GptProbe(h, &idx));
    EXPECT_EQ(LivePartitionsOf(h), 3u); // GptProbe registered one view per entry, nothing else

    const u64 first[3] = {34, 100, 300};
    const u64 last[3] = {99, 299, 400};
    u32 views[3] = {kBlockHandleInvalid, kBlockHandleInvalid, kBlockHandleInvalid};
    for (u32 i = 0; i < 3; ++i)
    {
        EXPECT_TRUE(fs::gpt::GptPartitionBlockHandle(idx, i, &views[i]));
        u32 parent = kBlockHandleInvalid;
        u64 lba = 0;
        EXPECT_TRUE(BlockDevicePartitionOf(views[i], &parent, &lba));
        EXPECT_EQ(parent, h);
        EXPECT_EQ(lba, first[i]);
        EXPECT_EQ(BlockDeviceSectorCount(views[i]), last[i] - first[i] + 1u);
    }
    EXPECT_NE(views[0], views[1]);
    EXPECT_NE(views[1], views[2]);
    // Looking the views up registers nothing.
    EXPECT_EQ(LivePartitionsOf(h), 3u);

    // Out of range, null output, and a bogus record index are refused.
    u32 out = 0xABCDu;
    EXPECT_FALSE(fs::gpt::GptPartitionBlockHandle(idx, 3, &out));
    EXPECT_FALSE(fs::gpt::GptPartitionBlockHandle(idx, 0, nullptr));
    EXPECT_FALSE(fs::gpt::GptPartitionBlockHandle(fs::gpt::kMaxDisks, 0, &out));
    EXPECT_EQ(out, 0xABCDu); // untouched on refusal

    // An unregistered view (the installer's rollback) is never handed out
    // again; the others still are.
    EXPECT_TRUE(BlockDeviceUnregister(views[1]));
    EXPECT_FALSE(fs::gpt::GptPartitionBlockHandle(idx, 1, &out));
    EXPECT_EQ(out, 0xABCDu);
    u32 again = kBlockHandleInvalid;
    EXPECT_TRUE(fs::gpt::GptPartitionBlockHandle(idx, 0, &again));
    EXPECT_EQ(again, views[0]);

    // A detached parent hides the record, so none of its views resolve.
    EXPECT_TRUE(BlockDeviceUnregister(h));
    EXPECT_FALSE(fs::gpt::GptPartitionBlockHandle(idx, 0, &out));
    EXPECT_FALSE(fs::gpt::GptPartitionBlockHandle(idx, 2, &out));
}

// L15 r3 (B6): generation-checked GptInitDiskForGeneration and
// GptProbeForGeneration must refuse zero or stale generations with zero writes
// to replacement media, and accept the exact live generation (including
// atomic child-generation crash-dump ownership registration).
void TestGenerationCheckedGptInitAndProbe()
{
    FakeDisk disk_a;
    FakeDisk disk_b;
    disk_a.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0u);
    disk_b.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0x5Au);

    BlockDesc da{};
    da.name = "gptgen_a";
    da.ops = &kFakeOps;
    da.cookie = &disk_a;
    da.sector_size = kSs;
    da.sector_count = kDiskSectors;
    da.is_ram_backed = true;

    BlockDesc db = da;
    db.name = "gptgen_b";
    db.cookie = &disk_b;

    const u32 h = BlockDeviceRegister(da);
    EXPECT_NE(h, kBlockHandleInvalid);
    const u32 gen_a = BlockDeviceGeneration(h);
    EXPECT_NE(gen_a, 0u);

    static const u8 kUnique[16] = {9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6};
    static const u8 kName[72] = {'C', 0, 'r', 0, 'a', 0, 's', 0, 'h', 0};
    const fs::gpt::PartitionSpec spec{fs::gpt::kDuetCrashDumpTypeGuid, kUnique, 34, 200, 0, kName};

    // Zero generation must fail closed with zero writes.
    EXPECT_FALSE(fs::gpt::GptInitDiskForGeneration(h, 0u, kDiskSectors, kUnique, &spec, 1));
    EXPECT_EQ(disk_a.write_calls, 0u);

    // Replace disk A with disk B on the same handle; stale gen_a must fail
    // closed for both GptInitDiskForGeneration and GptProbeForGeneration with
    // zero writes touching disk B.
    EXPECT_TRUE(BlockDeviceUnregister(h));
    EXPECT_EQ(BlockDeviceReattach(h, db), h);
    const u32 gen_b = BlockDeviceGeneration(h);
    EXPECT_NE(gen_b, gen_a);

    EXPECT_FALSE(fs::gpt::GptInitDiskForGeneration(h, gen_a, kDiskSectors, kUnique, &spec, 1));
    EXPECT_EQ(disk_b.write_calls, 0u);
    u32 idx = 99u;
    EXPECT_FALSE(fs::gpt::GptProbeForGeneration(h, 0u, &idx));
    EXPECT_FALSE(fs::gpt::GptProbeForGeneration(h, gen_a, &idx));

    // Exact live generation succeeds for both init and probe, creates the
    // partition view, and registers the crash-dump owned region on that child.
    EXPECT_TRUE(fs::gpt::GptInitDiskForGeneration(h, gen_b, kDiskSectors, kUnique, &spec, 1));
    EXPECT_TRUE(disk_b.write_calls > 0u);
    EXPECT_TRUE(fs::gpt::GptProbeForGeneration(h, gen_b, &idx));
    EXPECT_EQ(LivePartitionsOf(h), 1u);

    u32 child = kBlockHandleInvalid;
    for (u32 c = 0; c < BlockDeviceCount(); ++c)
    {
        u32 p = kBlockHandleInvalid;
        u64 first = 0;
        if (BlockDeviceIsAlive(c) && BlockDeviceIsPartition(c) && BlockDevicePartitionOf(c, &p, &first) && p == h)
        {
            child = c;
            break;
        }
    }
    EXPECT_NE(child, kBlockHandleInvalid);
    EXPECT_TRUE(DiskRegionIsOwned(child, 0u, 200u - 34u + 1u));
    EXPECT_TRUE(BlockDeviceUnregisterForGeneration(h, gen_b));
}
} // namespace

int main()
{
    TestReattachRestoresPartitions();
    TestPartitionViewAccessor();
    TestGenerationCheckedGptInitAndProbe();
    return ::duetos_host_test::finish_main("gpt_reattach_reprobe_w3u_c1");
}

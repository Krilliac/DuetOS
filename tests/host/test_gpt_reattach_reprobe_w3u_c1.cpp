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
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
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
} // namespace

int main()
{
    TestReattachRestoresPartitions();
    return ::duetos_host_test::finish_main("gpt_reattach_reprobe_w3u_c1");
}

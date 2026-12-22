// Hosted test for the block-handle backend of DuetFS
// (kernel/fs/duetfs_block_dev.cpp): the callbacks that move file data between
// the crate and a disk, one block and up to 16 blocks per command, on 512- and
// 4096-byte sectors. Compiles the real adapter against a fake block layer.
//
//   1. A run lands on exactly its own sectors, at the first blocks, in the
//      middle and at the end of the device, and goes out as one command.
//   2. A run past the end, an empty one, one above the limit and one at an
//      unaligned buffer move nothing and are refused; a single unaligned
//      block goes through the bounce buffer.
//   3. cache_id, under which DuetFS keeps mount state, changes with the
//      generation, and a device of the old generation is refused.
//   4. DeviceWriteCount moves with every write, on a disk and in memory, and
//      with nothing else.

#include "cpu/critical.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <cstring>
#include <vector>

namespace
{

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

constexpr u32 kHandle = 3;
constexpr u32 kBlocks = 40;
constexpr u32 kBlock = duetos::fs::duetfs::kBlockSize;

std::vector<u8> g_disk;
u32 g_sector_size = 512;
u32 g_generation = 1;
u32 g_commands = 0;

bool InRange(u32 handle, u64 lba, u32 count)
{
    const u64 sectors = g_disk.size() / g_sector_size;
    return handle == kHandle && count != 0 && lba < sectors && count <= sectors - lba;
}

} // namespace

namespace duetos::drivers::storage
{
bool BlockDeviceIsAlive(u32 handle)
{
    return handle == kHandle;
}
u32 BlockDeviceGeneration(u32 handle)
{
    return handle == kHandle ? g_generation : 0u;
}
u32 BlockDeviceSectorSize(u32)
{
    return g_sector_size;
}
u64 BlockDeviceSectorCount(u32)
{
    return g_disk.size() / g_sector_size;
}
bool BlockDeviceIsWritable(u32)
{
    return true;
}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (!InRange(handle, lba, count))
        return -1;
    ++g_commands;
    std::memcpy(buf, g_disk.data() + lba * g_sector_size, static_cast<std::size_t>(count) * g_sector_size);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (!InRange(handle, lba, count))
        return -1;
    ++g_commands;
    std::memcpy(g_disk.data() + lba * g_sector_size, buf, static_cast<std::size_t>(count) * g_sector_size);
    return 0;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32 generation, u64 lba, u32 count, void* buf)
{
    return generation == g_generation ? BlockDeviceRead(handle, lba, count, buf) : -1;
}
i32 BlockDeviceWriteForGeneration(u32 handle, u32 generation, u64 lba, u32 count, const void* buf)
{
    return generation == g_generation ? BlockDeviceWrite(handle, lba, count, buf) : -1;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
i32 BlockDeviceFlushForGeneration(u32, u32 generation)
{
    return generation == g_generation ? 0 : -1;
}
} // namespace duetos::drivers::storage

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::cpu
{
u32 CriticalNesting()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::fs::duetfs
{
extern "C" u32 duetfs_probe(const Device*)
{
    return 0;
}
} // namespace duetos::fs::duetfs

namespace
{

using duetos::fs::duetfs::Device;
using duetos::fs::duetfs::kMaxRunBlocks;
using duetos::fs::duetfs::MakeBlockHandleDevice;
using duetos::fs::duetfs::MakeBlockHandleDeviceForGeneration;

// Byte `i` of block `b`, different in every block and every 512-byte sector.
u8 Pattern(u32 b, u32 i, u8 salt)
{
    return static_cast<u8>(b * 31u + i / 512u * 7u + i + salt);
}
void Reset(u32 sector_size)
{
    g_sector_size = sector_size;
    g_generation = 1;
    g_disk.resize(static_cast<std::size_t>(kBlocks) * kBlock);
    for (u32 b = 0; b < kBlocks; ++b)
        for (u32 i = 0; i < kBlock; ++i)
            g_disk[static_cast<std::size_t>(b) * kBlock + i] = Pattern(b, i, 0);
    g_commands = 0;
}
// A 4-byte aligned buffer of `blocks` blocks, and `shift` bytes past it.
struct Buffer
{
    std::vector<u64> words;
    u8* data;
    Buffer(u32 blocks, u32 shift) : words(static_cast<std::size_t>(blocks) * kBlock / 8u + 1u)
    {
        data = reinterpret_cast<u8*>(words.data()) + shift;
    }
};

void CheckRun(const Device& dev, u32 lba, u32 count)
{
    const std::vector<u8> before = g_disk;
    const std::size_t at = static_cast<std::size_t>(lba) * kBlock;
    const std::size_t bytes = static_cast<std::size_t>(count) * kBlock;

    Buffer in(count, 0);
    g_commands = 0;
    EXPECT_EQ(dev.read_many(dev.cookie, lba, count, in.data), 0);
    EXPECT_EQ(g_commands, 1u);
    EXPECT_TRUE(std::memcmp(in.data, before.data() + at, bytes) == 0);

    Buffer out(count, 0);
    for (std::size_t i = 0; i < bytes; ++i)
        out.data[i] = Pattern(lba + static_cast<u32>(i / kBlock), static_cast<u32>(i % kBlock), 101);
    g_commands = 0;
    EXPECT_EQ(dev.write_many(dev.cookie, lba, count, out.data), 0);
    EXPECT_EQ(g_commands, 1u);
    EXPECT_TRUE(std::memcmp(g_disk.data() + at, out.data, bytes) == 0);
    // Nothing before or after the run changed.
    EXPECT_TRUE(std::memcmp(g_disk.data(), before.data(), at) == 0);
    EXPECT_TRUE(std::memcmp(g_disk.data() + at + bytes, before.data() + at + bytes, before.size() - at - bytes) == 0);
    g_disk = before;
}

// The call is refused, no command reaches the device and nothing changes.
void CheckRefused(const Device& dev, u32 lba, u32 count, u32 shift)
{
    const std::vector<u8> before = g_disk;
    Buffer buf(kMaxRunBlocks + 1u, shift);
    g_commands = 0;
    EXPECT_TRUE(dev.read_many(dev.cookie, lba, count, buf.data) != 0);
    EXPECT_TRUE(dev.write_many(dev.cookie, lba, count, buf.data) != 0);
    EXPECT_EQ(g_commands, 0u);
    EXPECT_TRUE(g_disk == before);
}

void TestRuns(u32 sector_size)
{
    Reset(sector_size);
    const Device dev = MakeBlockHandleDevice(kHandle);
    EXPECT_EQ(dev.block_count, kBlocks);
    EXPECT_EQ(kMaxRunBlocks, 16u);
    for (u32 count : {1u, 2u, 16u})
    {
        for (u32 lba : {0u, 1u, 3u, 11u, kBlocks - count})
            CheckRun(dev, lba, count);
        // Past the end: by one block, wholly, and where the sector number
        // would no longer fit 32 bits.
        CheckRefused(dev, kBlocks - count + 1u, count, 0);
        CheckRefused(dev, kBlocks, count, 0);
        CheckRefused(dev, 0xFFFFFFFFu, count, 0);
    }
    CheckRefused(dev, 3, 0, 0);
    CheckRefused(dev, 3, kMaxRunBlocks + 1u, 0);
    CheckRefused(dev, 3, 2, 1);
    CheckRefused(dev, 3, 16, 2);
}

void TestSingleUnalignedBlock(u32 sector_size)
{
    Reset(sector_size);
    const Device dev = MakeBlockHandleDevice(kHandle);
    Buffer buf(1, 1);
    EXPECT_EQ(dev.read(dev.cookie, 5, buf.data), 0);
    EXPECT_TRUE(std::memcmp(buf.data, g_disk.data() + 5u * kBlock, kBlock) == 0);
    std::memset(buf.data, 0xA7, kBlock);
    std::vector<u8> want = g_disk;
    std::memset(want.data() + 6u * kBlock, 0xA7, kBlock);
    EXPECT_EQ(dev.write(dev.cookie, 6, buf.data), 0);
    EXPECT_TRUE(g_disk == want);
}

void TestIdentityFollowsTheGeneration()
{
    Reset(512);
    const Device old_dev = MakeBlockHandleDevice(kHandle);
    EXPECT_TRUE(old_dev.cache_id != 0);
    EXPECT_EQ(MakeBlockHandleDevice(kHandle).cache_id, old_dev.cache_id);
    EXPECT_EQ(MakeBlockHandleDeviceForGeneration(kHandle, 1).cache_id, old_dev.cache_id);

    g_generation = 3; // pulled and put back under the same handle
    const Device new_dev = MakeBlockHandleDevice(kHandle);
    EXPECT_TRUE(new_dev.cache_id != 0);
    EXPECT_TRUE(new_dev.cache_id != old_dev.cache_id);
    CheckRefused(old_dev, 3, 2, 0);
    CheckRun(new_dev, 3, 2);
    EXPECT_TRUE(MakeBlockHandleDeviceForGeneration(kHandle, 1).read_many == nullptr);

    g_generation = 0; // no generation: nothing may be kept
    EXPECT_EQ(MakeBlockHandleDevice(kHandle).cache_id, 0u);
}

void TestWriteCount()
{
    using duetos::fs::duetfs::DeviceWriteCount;
    using duetos::fs::duetfs::MakeMemoryDevice;
    Reset(512);
    Buffer image(2, 0);
    Buffer buf(2, 0);
    const Device disk = MakeBlockHandleDevice(kHandle);
    const Device memory = MakeMemoryDevice(image.data, 2u * kBlock, false);
    u64 last = DeviceWriteCount();
    const auto moved = [&last]
    {
        const u64 before = last;
        last = DeviceWriteCount();
        return last != before;
    };
    EXPECT_EQ(disk.write(disk.cookie, 1, buf.data), 0);
    EXPECT_TRUE(moved());
    EXPECT_EQ(disk.write_many(disk.cookie, 1, 2, buf.data), 0);
    EXPECT_TRUE(moved());
    EXPECT_EQ(memory.write(memory.cookie, 1, buf.data), 0);
    EXPECT_TRUE(moved());
    EXPECT_EQ(disk.read(disk.cookie, 1, buf.data), 0);
    EXPECT_EQ(disk.read_many(disk.cookie, 1, 2, buf.data), 0);
    EXPECT_EQ(memory.read(memory.cookie, 1, buf.data), 0);
    EXPECT_EQ(memory.flush(memory.cookie), 0);
    EXPECT_FALSE(moved());
}

} // namespace

int main()
{
    for (u32 sector_size : {512u, 4096u})
    {
        TestRuns(sector_size);
        TestSingleUnalignedBlock(sector_size);
    }
    TestIdentityFollowsTheGeneration();
    TestWriteCount();
    return ::duetos_host_test::finish_main("duetfs_block_runs");
}

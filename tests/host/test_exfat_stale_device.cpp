// An exFAT volume must stop using its block handle once the device behind it
// was replaced (kernel/fs/exfat.cpp). A block handle is a slot number: after a
// hot swap the same number names another disk, possibly with another sector
// size. Compiles the real exfat.cpp and Rust parser against RAM disks whose
// *ForGeneration calls follow the contract in drivers/storage/block.h.

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat.h"
#include "fs/mount.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"

#include <cstring>
#include <utility>
#include <vector>

extern "C" void rust_eh_personality() {}

namespace
{

using namespace duetos;
using namespace duetos::fs::exfat;

struct RamDisk
{
    std::vector<u8> bytes;
    u32 sector_size = 512;
    u64 sector_count = 0;
    u32 generation = 0;
    bool alive = false;
    u32 writes = 0;
    u32 flushes = 0;
};

RamDisk g_disk; // handle 0, the only slot

bool Usable(u32 handle, u64 lba, u32 count, const void* buf)
{
    return handle == 0 && g_disk.alive && buf != nullptr && count != 0 && lba < g_disk.sector_count &&
           count <= g_disk.sector_count - lba;
}

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return 1;
}
const char* BlockDeviceName(u32)
{
    return "ramexfat-host";
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle == 0 && g_disk.alive ? g_disk.sector_size : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle == 0 && g_disk.alive ? g_disk.sector_count : 0u;
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle == 0 && g_disk.alive;
}
// Runs once, right after this many answers from now (0: never): the disk on
// the handle is replaced.
u32 g_swap_at_generation_read = 0;
void (*g_swap)() = nullptr;
u32 BlockDeviceGeneration(u32 handle)
{
    const u32 now = handle == 0 ? g_disk.generation : 0u;
    if (g_swap_at_generation_read != 0 && --g_swap_at_generation_read == 0)
        g_swap();
    return now;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle == 0 && g_disk.alive;
}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (!Usable(handle, lba, count, buf))
        return -1;
    std::memcpy(buf, g_disk.bytes.data() + lba * g_disk.sector_size, static_cast<size_t>(count) * g_disk.sector_size);
    return 0;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected, u64 lba, u32 count, void* buf)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceRead(handle, lba, count, buf);
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (!Usable(handle, lba, count, buf))
        return -1;
    ++g_disk.writes;
    std::memcpy(g_disk.bytes.data() + lba * g_disk.sector_size, buf, static_cast<size_t>(count) * g_disk.sector_size);
    return 0;
}
i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected, u64 lba, u32 count, const void* buf)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceWrite(handle, lba, count, buf);
}

i32 BlockDeviceFlush(u32 handle)
{
    if (handle != 0 || !g_disk.alive)
        return -1;
    ++g_disk.flushes;
    return 0;
}
i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceFlush(handle);
}

void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
bool BlockOwnedRegionAddForGeneration(u32 handle, u32 expected, u64, u64, const char*)
{
    return expected != 0u && expected == BlockDeviceGeneration(handle);
}

} // namespace duetos::drivers::storage

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
const char* ErrorCodeName(ErrorCode)
{
    return "err";
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::util
{
char Utf16CpToSafeAscii(u32 cp)
{
    return (cp >= 0x20u && cp <= 0x7Eu) ? static_cast<char>(cp) : '?';
}
} // namespace duetos::util

// VfsMountForeignExfatReadOnly from kernel/fs/mount.cpp, with a mount table that is
// full: every backend mount has to be rolled back.
namespace duetos::fs
{
namespace
{
bool ValidMountPoint(const char* p)
{
    return p != nullptr && p[0] == '/';
}
// What another CPU does while the mount table is asked, once.
void (*g_meanwhile)() = nullptr;
MountId g_mount_answer = kInvalidMountId;
MountId MountPinnedImpl(const char*, FsType, u32, u32, u64, bool)
{
    const MountId answer = g_mount_answer;
    if (void (*other)() = std::exchange(g_meanwhile, nullptr); other != nullptr)
        other();
    return answer;
}
} // namespace
const MountEntry* VfsMountFind(const char*)
{
    return nullptr;
}
#include "exfat_stale_mount_foreign.inc"
} // namespace duetos::fs

namespace
{

constexpr u32 kFileBytes = 8192;
constexpr u32 kGuardBytes = 32768;
constexpr u8 kGuard = 0xA5;

void Put32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4u; ++i)
        p[i] = static_cast<u8>(v >> (i * 8u));
}

u8 FileByte(u32 i, u8 seed)
{
    return static_cast<u8>(i * 7u + (i >> 8) + seed);
}

// 512-byte sectors, 4 KiB clusters, 64 clusters: FAT at 24, heap at 25,
// bitmap in cluster 2, root directory in cluster 3.
void FormatDisk()
{
    constexpr u32 kHeap = 25u;
    constexpr u32 kClusters = 64u;
    g_disk.sector_size = 512;
    g_disk.sector_count = kHeap + kClusters * 8u;
    g_disk.bytes.assign(static_cast<size_t>(g_disk.sector_count) * 512u, 0);
    g_disk.alive = true;
    ++g_disk.generation;
    u8* vbr = g_disk.bytes.data();
    std::memcpy(vbr + 3, "EXFAT   ", 8);
    Put32(vbr + 0x48, static_cast<u32>(g_disk.sector_count));
    Put32(vbr + 0x50, 24u);
    Put32(vbr + 0x54, 1u);
    Put32(vbr + 0x58, kHeap);
    Put32(vbr + 0x5C, kClusters);
    Put32(vbr + 0x60, 3u);
    Put32(vbr + 0x64, kDuetOsVolumeSerial);
    vbr[0x6C] = 9;
    vbr[0x6D] = 3;
    vbr[0x6E] = 1;
    vbr[510] = 0x55;
    vbr[511] = 0xAA;
    u32 sum = 0;
    for (u32 i = 0; i < 11u * 512u; ++i)
    {
        if (i != 106u && i != 107u && i != 112u)
            sum = ((sum << 31) | (sum >> 1)) + vbr[i];
    }
    for (u32 off = 0; off < 512u; off += 4u)
        Put32(vbr + 11u * 512u + off, sum);
    u8* fat = vbr + 24u * 512u;
    Put32(fat, 0xFFFFFFF8u);
    for (u32 c = 1; c < 4u; ++c)
        Put32(fat + c * 4u, 0xFFFFFFFFu);
    vbr[kHeap * 512u] = 0x03; // bitmap: clusters 2 and 3
    u8* bm_ent = vbr + (kHeap + 8u) * 512u;
    bm_ent[0] = 0x81;
    Put32(bm_ent + 0x14, 2u);
    Put32(bm_ent + 0x18, (kClusters + 7u) / 8u);
}

// A formatted disk with DATA.BIN on it; nothing stays mounted.
void MakeDiskWithFile(u8 seed)
{
    ExfatResetRegistry();
    FormatDisk();
    const auto r = ExfatProbe(0);
    EXPECT_TRUE(r.has_value());
    if (!r.has_value())
        return;
    std::vector<u8> data(kFileBytes);
    for (u32 i = 0; i < kFileBytes; ++i)
        data[i] = FileByte(i, seed);
    auto* v = const_cast<Volume*>(ExfatVolumeByIndex(r.value()));
    EXPECT_EQ(ExfatCreateInRoot(v, "DATA.BIN", data.data(), kFileBytes), static_cast<i64>(kFileBytes));
    ExfatResetRegistry();
}

// Replace the disk behind handle 0. Sector N of the new disk starts with the
// bytes of the old sector N, so the old geometry still finds its metadata.
void SwapDisk(u32 sector_size)
{
    std::vector<u8> old = g_disk.bytes;
    g_disk.bytes.assign(static_cast<size_t>(g_disk.sector_count) * sector_size, 0xEE);
    for (u64 s = 0; s < g_disk.sector_count; ++s)
        std::memcpy(g_disk.bytes.data() + s * sector_size, old.data() + s * 512u, 512u);
    g_disk.sector_size = sector_size;
    g_disk.generation += 2u; // detach, reattach
    g_disk.writes = 0;
    g_disk.flushes = 0;
}

bool GuardIntact(const std::vector<u8>& buf, u32 from)
{
    for (size_t i = from; i < buf.size(); ++i)
    {
        if (buf[i] != kGuard)
            return false;
    }
    return true;
}

void ReadAfterSwap(u32 sector_size)
{
    MakeDiskWithFile(1);
    u32 idx = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &idx));
    const Volume* v = ExfatVolumeByIndex(idx);
    DirEntry e{};
    EXPECT_TRUE(ExfatFindByPath(v, "DATA.BIN", &e));

    std::vector<u8> buf(4096u + kGuardBytes, kGuard);
    EXPECT_EQ(ExfatReadAt(v, &e, 0, buf.data(), 4096), static_cast<i64>(4096));
    EXPECT_EQ(buf[100], FileByte(100, 1));
    EXPECT_TRUE(GuardIntact(buf, 4096));

    SwapDisk(sector_size);
    buf.assign(buf.size(), kGuard);
    EXPECT_EQ(ExfatReadAt(v, &e, 0, buf.data(), 4096), static_cast<i64>(-1));
    EXPECT_TRUE(GuardIntact(buf, 0));
    EXPECT_EQ(ExfatReadPathPinned(idx, ExfatVolumeEpoch(idx), "DATA.BIN", 0, buf.data(), 4096), static_cast<i64>(-1));
    EXPECT_TRUE(GuardIntact(buf, 0));
}

// The part of a file that was never written is answered with zeros from memory,
// without a transfer the block layer could refuse.
void ReadUnwrittenAfterSwap()
{
    MakeDiskWithFile(1);
    u32 idx = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &idx));
    const Volume* v = ExfatVolumeByIndex(idx);
    DirEntry e{};
    EXPECT_TRUE(ExfatFindByPath(v, "DATA.BIN", &e));
    e.valid_data_len = 512;
    std::vector<u8> buf(4096, kGuard);
    EXPECT_EQ(ExfatReadAt(v, &e, 512, buf.data(), 4096), static_cast<i64>(4096));
    EXPECT_EQ(buf[0], 0);
    EXPECT_EQ(buf[4095], 0);

    SwapDisk(512);
    EXPECT_EQ(ExfatReadAt(v, &e, 512, buf.data(), 4096), static_cast<i64>(-1));
    EXPECT_EQ(ExfatReadAt(v, &e, 0, buf.data(), 4096), static_cast<i64>(-1));
}

void ReadAfterRemoval()
{
    MakeDiskWithFile(1);
    u32 idx = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &idx));
    const Volume* v = ExfatVolumeByIndex(idx);
    DirEntry e{};
    EXPECT_TRUE(ExfatFindByPath(v, "DATA.BIN", &e));
    g_disk.alive = false;
    ++g_disk.generation;
    std::vector<u8> buf(4096, kGuard);
    EXPECT_EQ(ExfatReadAt(v, &e, 0, buf.data(), 4096), static_cast<i64>(-1));
}

// A second mount of the same handle after a swap reads the new disk with the
// new disk's geometry; it does not hand out the old volume.
void RemountAfterSwap()
{
    MakeDiskWithFile(1);
    u32 old_idx = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &old_idx));
    u32 again = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &again));
    EXPECT_EQ(again, old_idx); // unchanged device: idempotent
    const RamDisk first = g_disk;

    RamDisk second;
    second.generation = first.generation + 1u;
    g_disk = second;
    // The builder resets the registry, so take the second image and put the
    // first mount back before the swap.
    MakeDiskWithFile(9);
    second = g_disk;
    g_disk = first;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &old_idx));
    second.generation = first.generation + 2u;
    g_disk = second;

    u32 new_idx = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &new_idx));
    EXPECT_TRUE(new_idx != old_idx);
    const Volume* v = ExfatVolumeByIndex(new_idx);
    DirEntry e{};
    EXPECT_TRUE(ExfatFindByPath(v, "DATA.BIN", &e));
    std::vector<u8> buf(4096, kGuard);
    EXPECT_EQ(ExfatReadAt(v, &e, 0, buf.data(), 4096), static_cast<i64>(4096));
    EXPECT_EQ(buf[100], FileByte(100, 9));
}

// A volume DuetOS owns: nothing may reach the disk that took its place.
void WriteAfterSwap()
{
    MakeDiskWithFile(1);
    const auto r = ExfatProbe(0);
    EXPECT_TRUE(r.has_value());
    if (!r.has_value())
        return;
    auto* v = const_cast<Volume*>(ExfatVolumeByIndex(r.value()));
    DirEntry e{};
    EXPECT_TRUE(ExfatFindByPath(v, "DATA.BIN", &e));
    std::vector<u8> data(4096, 0x77);
    EXPECT_EQ(ExfatWriteInPlace(v, &e, 0, data.data(), 4096), static_cast<i64>(4096));

    SwapDisk(512);
    EXPECT_EQ(ExfatWriteInPlace(v, &e, 0, data.data(), 4096), static_cast<i64>(-1));
    EXPECT_EQ(ExfatWriteInPlace(v, &e, 100, data.data(), 10), static_cast<i64>(-1));
    EXPECT_TRUE(ExfatAppendInRoot(v, "DATA.BIN", data.data(), 4096) < 0);
    EXPECT_TRUE(ExfatCreateInRoot(v, "NEW.BIN", data.data(), 4096) < 0);
    EXPECT_TRUE(ExfatTruncateInRoot(v, "DATA.BIN", 10) < 0);
    EXPECT_FALSE(ExfatMkdir(v, "SUB"));
    EXPECT_EQ(g_disk.writes, 0u);
    EXPECT_EQ(g_disk.flushes, 0u);
}

u32 UsedSlots()
{
    u32 used = 0;
    for (u32 i = 0; i < kMaxVolumes; ++i)
        used += ExfatVolumeByIndex(i) != nullptr ? 1u : 0u;
    return used;
}

// A mount that fails after the volume was taken gives back the slot it took,
// also while a volume of the previous disk still sits on the same handle, and
// leaves a volume alone that was there before.
void FailedMountFreesItsSlot()
{
    MakeDiskWithFile(1);
    u32 old_idx = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &old_idx));
    EXPECT_EQ(UsedSlots(), 1u);
    EXPECT_EQ(fs::VfsMountForeignExfatReadOnly("/mnt/x", 0), fs::kInvalidMountId);
    EXPECT_EQ(UsedSlots(), 1u); // same disk: the volume was not this call's

    SwapDisk(512);
    EXPECT_EQ(fs::VfsMountForeignExfatReadOnly("/mnt/x", 0), fs::kInvalidMountId);
    EXPECT_EQ(UsedSlots(), 1u);
    EXPECT_TRUE(ExfatVolumeByIndex(old_idx) != nullptr);
}

// storage-3: whether the volume was there before is the backend's answer,
// given under its own guard. The disk is swapped at every point where the
// mount looks at the handle: the mount that then fails leaves no second
// volume behind, and the one that was there stays.
void FailedMountAfterASwapFreesItsSlot()
{
    namespace storage = duetos::drivers::storage;
    storage::g_swap = [] { SwapDisk(512); };
    u32 swaps = 0;
    for (u32 at = 1; at <= 32; ++at)
    {
        MakeDiskWithFile(1); // starts with an empty registry
        u32 old_idx = 0;
        EXPECT_TRUE(ExfatMountForeignReadOnly(0, &old_idx));
        EXPECT_EQ(UsedSlots(), 1u);
        storage::g_swap_at_generation_read = at;
        EXPECT_EQ(fs::VfsMountForeignExfatReadOnly("/mnt/x", 0), fs::kInvalidMountId);
        const bool swapped = storage::g_swap_at_generation_read == 0;
        storage::g_swap_at_generation_read = 0;
        if (!swapped)
            break; // the mount looks at the handle fewer times than that
        ++swaps;
        EXPECT_EQ(UsedSlots(), 1u);
        EXPECT_TRUE(ExfatVolumeByIndex(old_idx) != nullptr);
    }
    EXPECT_TRUE(swaps >= 1u);
}

// A second mount of the handle, on another CPU, adopts the volume while the
// first one is still at the mount table. The first then fails: the volume is
// the second one's now and stays.
u32 g_second_slot = 0;
fs::MountId g_second_mount = fs::kInvalidMountId;
void MountTheSameDiskAgain()
{
    fs::g_mount_answer = 5u;
    g_second_mount = fs::VfsMountForeignExfatReadOnly("/mnt/y", 0, &g_second_slot);
    fs::g_mount_answer = fs::kInvalidMountId;
}
void FailedMountKeepsAnAdoptedVolume()
{
    MakeDiskWithFile(1);
    fs::g_meanwhile = &MountTheSameDiskAgain;
    EXPECT_EQ(fs::VfsMountForeignExfatReadOnly("/mnt/x", 0), fs::kInvalidMountId);
    EXPECT_EQ(g_second_mount, 5u);
    EXPECT_TRUE(g_second_slot >= 1u);
    EXPECT_TRUE(ExfatVolumeByIndex(g_second_slot) != nullptr);

    // A third mount and its unmount change nothing; the second one's unmount
    // is the last claim. Another epoch has none.
    const u64 epoch = ExfatVolumeEpoch(g_second_slot);
    u32 third = 0;
    u64 third_epoch = 0;
    EXPECT_TRUE(ExfatMountForeignReadOnly(0, &third, &third_epoch));
    EXPECT_TRUE(third == g_second_slot && third_epoch == epoch);
    EXPECT_FALSE(ExfatReleaseForeignVolume(third, epoch + 1u));
    EXPECT_TRUE(ExfatReleaseForeignVolume(third, epoch));
    EXPECT_TRUE(ExfatVolumeByIndex(g_second_slot) != nullptr);
    EXPECT_TRUE(ExfatReleaseForeignVolume(g_second_slot, epoch));
    EXPECT_TRUE(ExfatVolumeByIndex(g_second_slot) == nullptr);
    EXPECT_FALSE(ExfatReleaseForeignVolume(g_second_slot, epoch));
}

} // namespace

int main()
{
    ReadAfterSwap(4096);
    ReadAfterSwap(512);
    ReadUnwrittenAfterSwap();
    ReadAfterRemoval();
    RemountAfterSwap();
    WriteAfterSwap();
    FailedMountFreesItsSlot();
    FailedMountAfterASwapFreesItsSlot();
    FailedMountKeepsAnAdoptedVolume();
    return ::duetos_host_test::finish_main("exfat_stale_device");
}

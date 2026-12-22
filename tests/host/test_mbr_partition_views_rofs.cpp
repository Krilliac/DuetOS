// SPDX-License-Identifier: MIT
//
// Hosted ASan + UBSan test, lane d-rofs: a disk with an ordinary MBR partition
// table (USB stick, SD card, older disk) gets one read-only partition view per
// primary and logical partition, on the same probe passes as a GPT disk. Before,
// GptProbe logged "no 0xEE protective-GPT entry" and registered nothing, so no
// filesystem probe and no `mount -t` could reach the partitions.
//
// Real kernel/drivers/storage/block.cpp + kernel/fs/gpt.cpp + util/crc32.cpp.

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
#include <string>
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


FakeDisk g_media[24]; // one per registered disk: the block layer keeps the cookie
u32 g_media_used = 0;

struct TestDisk
{
    FakeDisk* media;
    BlockDesc desc;
    u32 handle;
};

TestDisk NewDisk(const char* name)
{
    TestDisk t{&g_media[g_media_used++], {}, kBlockHandleInvalid};
    t.media->media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0u);
    t.desc.name = name;
    t.desc.ops = &kFakeOps;
    t.desc.cookie = t.media;
    t.desc.sector_size = kSs;
    t.desc.sector_count = kDiskSectors;
    t.desc.is_ram_backed = true; // host buffers are not in the direct map: no bounce
    return t;
}

u8* Sector(TestDisk& t, u64 lba)
{
    return t.media->media.data() + lba * kSs;
}

void PutEntry(u8* sector, u32 index, u8 boot, u8 type, u32 start, u32 count)
{
    u8* e = sector + 446 + index * 16;
    e[0] = boot;
    e[4] = type;
    for (u32 i = 0; i < 4; ++i)
    {
        e[8 + i] = static_cast<u8>(start >> (8 * i));
        e[12 + i] = static_cast<u8>(count >> (8 * i));
    }
    sector[510] = 0x55;
    sector[511] = 0xAA;
}

struct View
{
    u32 handle;
    u64 first;
    u64 count;
    std::string name;
};

std::vector<View> ViewsOf(u32 parent)
{
    std::vector<View> out;
    for (u32 h = 0; h < BlockDeviceCount(); ++h)
    {
        u32 p = kBlockHandleInvalid;
        u64 first = 0;
        if (BlockDeviceIsAlive(h) && BlockDeviceIsPartition(h) && BlockDevicePartitionOf(h, &p, &first) && p == parent)
            out.push_back(View{h, first, BlockDeviceSectorCount(h), BlockDeviceName(h)});
    }
    return out;
}

// One FAT32 primary at 64..163, an extended partition at 200..499 with two
// logical partitions: 210..259 (EBR at 200) and 310..359 (EBR at 300).
void WriteSampleTable(TestDisk& t)
{
    PutEntry(Sector(t, 0), 0, 0x80, 0x0C, 64, 100);
    PutEntry(Sector(t, 0), 1, 0x00, 0x0F, 200, 300);
    PutEntry(Sector(t, 200), 0, 0x00, 0x07, 10, 50);
    PutEntry(Sector(t, 200), 1, 0x00, 0x05, 100, 200);
    PutEntry(Sector(t, 300), 0, 0x00, 0x83, 10, 50);
    Sector(t, 0)[0] = 0xEB; // GRUB's MBR starts with a jump, as a FAT boot sector does
    Sector(t, 0)[1] = 0x63;
}

void ExpectSampleViews(u32 handle, const char* what)
{
    const std::vector<View> v = ViewsOf(handle);
    std::printf("  %s: %zu views (want 3)\n", what, v.size());
    EXPECT_EQ(v.size(), std::size_t{3});
    if (v.size() != 3)
        return;
    EXPECT_EQ(v[0].first, 64u);
    EXPECT_EQ(v[0].count, 100u);
    EXPECT_EQ(v[1].first, 210u);
    EXPECT_EQ(v[1].count, 50u);
    EXPECT_EQ(v[2].first, 310u);
    EXPECT_EQ(v[2].count, 50u);
}

void TestPrimaryAndLogicalViews()
{
    TestDisk t = NewDisk("mbr0");
    WriteSampleTable(t);
    Sector(t, 210)[0] = 0x5A;
    t.handle = BlockDeviceRegister(t.desc);
    fs::gpt::GptProbeAllBlockDevices();
    ExpectSampleViews(t.handle, "first probe");
    // GPT-only consumers (installer, crash dump, system volume) see no disk.
    EXPECT_EQ(fs::gpt::GptDiskCount(), 0u);

    const std::vector<View> v = ViewsOf(t.handle);
    if (v.size() == 3)
    {
        // Numbered as on other systems: primaries 1..4, logicals from 5.
        EXPECT_EQ(v[0].name, std::string("mbr0p1"));
        EXPECT_EQ(v[1].name, std::string("mbr0p5"));
        EXPECT_EQ(v[2].name, std::string("mbr0p6"));
        u8 buf[kSs] = {};
        EXPECT_EQ(BlockDeviceRead(v[1].handle, 0, 1, buf), 0);
        EXPECT_EQ(buf[0], 0x5A);
        EXPECT_FALSE(BlockDeviceIsWritable(v[1].handle));
        EXPECT_NE(BlockDeviceWrite(v[1].handle, 0, 1, buf), 0);
    }
    EXPECT_EQ(t.media->write_calls, 0u); // nothing ever writes the table

    // Later passes (probe-all, and the storage pass that calls GptProbe on
    // every disk it does not know) add nothing.
    fs::gpt::GptProbeAllBlockDevices();
    u32 idx = 0;
    EXPECT_FALSE(fs::gpt::GptProbe(t.handle, &idx));
    ExpectSampleViews(t.handle, "second probe");

    // A replaced disk is read again; a detached one keeps no view.
    for (u32 cycle = 0; cycle < 12; ++cycle)
    {
        EXPECT_TRUE(BlockDeviceUnregister(t.handle));
        EXPECT_EQ(ViewsOf(t.handle).size(), std::size_t{0});
        EXPECT_EQ(BlockDeviceReattach(t.handle, t.desc), t.handle);
        fs::gpt::GptProbeAllBlockDevices();
        EXPECT_EQ(ViewsOf(t.handle).size(), std::size_t{3});
    }

    // Installing a GPT over it retires the MBR views.
    static const u8 kGuid[16] = {1, 2, 3};
    static const u8 kName[72] = {'g', 0};
    const fs::gpt::PartitionSpec spec{kGuid, kGuid, 34, 400, 0, kName};
    EXPECT_TRUE(fs::gpt::GptInitDisk(t.handle, kDiskSectors, kGuid, &spec, 1));
    EXPECT_TRUE(fs::gpt::GptProbe(t.handle, &idx));
    const std::vector<View> g = ViewsOf(t.handle);
    EXPECT_EQ(g.size(), std::size_t{1});
    if (g.size() == 1)
    {
        EXPECT_EQ(g[0].first, 34u);
        EXPECT_TRUE(BlockDeviceIsWritable(g[0].handle)); // a GPT view stays writable
    }
    EXPECT_TRUE(BlockDeviceUnregister(t.handle));
}

template <typename Fill> void ExpectNoViews(const char* name, Fill fill)
{
    TestDisk t = NewDisk(name);
    fill(t);
    t.handle = BlockDeviceRegister(t.desc);
    u32 idx = 0;
    EXPECT_FALSE(fs::gpt::GptProbe(t.handle, &idx));
    const std::size_t n = ViewsOf(t.handle).size();
    if (n != 0)
        std::printf("  %s: %zu views (want 0)\n", name, n);
    EXPECT_EQ(n, std::size_t{0});
    EXPECT_TRUE(BlockDeviceUnregister(t.handle));
}

void FatBpb(u8* s)
{
    s[0] = 0xEB;
    s[12] = 0x02; // 512 bytes per sector
    s[13] = 8;    // sectors per cluster
    s[14] = 32;   // reserved sectors
    s[16] = 2;    // FATs
    s[21] = 0xF8; // media
}

void TestRefusedTables()
{
    // Whole-device filesystems. Boot code can look like entries: make it so.
    ExpectNoViews("fat32",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      FatBpb(Sector(t, 0));
                      std::memcpy(Sector(t, 0) + 82, "FAT32   ", 8);
                  });
    ExpectNoViews("exfat",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      std::memcpy(Sector(t, 0) + 3, "EXFAT   ", 8);
                  });
    ExpectNoViews("ntfs",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      std::memcpy(Sector(t, 0) + 3, "NTFS    ", 8);
                  });
    // One bad entry spoils the table.
    ExpectNoViews("overlap",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 0), 2, 0x00, 0x83, 163, 10);
                  });
    ExpectNoViews("in-extended",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 0), 2, 0x00, 0x83, 480, 10); // inside the extended partition
                  });
    ExpectNoViews("past-end",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 0), 2, 0x00, 0x83, 505, 8);
                  });
    ExpectNoViews("huge",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 0), 2, 0x00, 0x83, 0xFFFFFFFFu, 0xFFFFFFFFu);
                  });
    ExpectNoViews("boot-byte",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 0), 2, 0x17, 0x83, 170, 10);
                  });
    ExpectNoViews("lba0",
                  [](TestDisk& t)
                  {
                      PutEntry(Sector(t, 0), 0, 0x80, 0x17, 0, 100); // isohybrid image
                  });
    ExpectNoViews("empty-entry",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 0), 2, 0x00, 0x83, 170, 0);
                  });
    // EBR chains: a loop back to the first, one to itself, a logical partition
    // that leaves the extended one.
    ExpectNoViews("ebr-loop",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 300), 1, 0x00, 0x05, 0, 100);
                  });
    ExpectNoViews("ebr-self",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 300), 1, 0x00, 0x05, 100, 100);
                  });
    ExpectNoViews("logical-out",
                  [](TestDisk& t)
                  {
                      WriteSampleTable(t);
                      PutEntry(Sector(t, 300), 0, 0x00, 0x83, 10, 195);
                  });
    ExpectNoViews("no-entries",
                  [](TestDisk& t)
                  {
                      Sector(t, 0)[510] = 0x55;
                      Sector(t, 0)[511] = 0xAA;
                  });
    // A damaged GPT is not read through its protective MBR.
    ExpectNoViews("bad-gpt",
                  [](TestDisk& t)
                  {
                      PutEntry(Sector(t, 0), 0, 0x00, 0xEE, 1, 511);
                      PutEntry(Sector(t, 0), 1, 0x00, 0x0C, 64, 100);
                  });
}

// An extended partition whose first EBR was never written: the primary stays.
void TestUnwrittenEbrKeepsPrimaries()
{
    TestDisk t = NewDisk("noebr");
    PutEntry(Sector(t, 0), 0, 0x00, 0x0C, 64, 100);
    PutEntry(Sector(t, 0), 1, 0x00, 0x05, 200, 300);
    t.handle = BlockDeviceRegister(t.desc);
    u32 idx = 0;
    EXPECT_FALSE(fs::gpt::GptProbe(t.handle, &idx));
    EXPECT_EQ(ViewsOf(t.handle).size(), std::size_t{1});
    // A partition view is not searched for a table of its own.
    if (ViewsOf(t.handle).size() == 1)
    {
        const u32 view = ViewsOf(t.handle)[0].handle;
        PutEntry(Sector(t, 64), 0, 0x00, 0x0C, 10, 20);
        EXPECT_FALSE(fs::gpt::GptProbe(view, &idx));
        EXPECT_EQ(ViewsOf(view).size(), std::size_t{0});
    }
    EXPECT_TRUE(BlockDeviceUnregister(t.handle));
}
} // namespace

int main()
{
    TestPrimaryAndLogicalViews();
    TestRefusedTables();
    TestUnwrittenEbrKeepsPrimaries();
    return ::duetos_host_test::finish_main("mbr_partition_views_rofs");
}

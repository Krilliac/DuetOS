// LG-fat32-trust-boundary S18: GptProbe used to check only first<=last and
// last<sector_count per entry. An entry covering LBA 1 (the header) or the
// entry array, or two entries covering the same sectors, were registered as
// partition views. Entries must lie inside the header's usable-LBA window and
// must not overlap another in-use entry (both sides of an overlap dropped).
//
// Real kernel/drivers/storage/block.cpp + kernel/fs/gpt.cpp + util/crc32.cpp
// on a RAM-flagged fake disk. Valid tables come from GptInitDisk; the hostile
// ones are made by patching entries and re-signing both CRCs.

#include "host_test_helper.h"

#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"
#include "util/crc32.h"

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
    return false;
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
constexpr u32 kEntrySize = 128u;
constexpr u32 kEntryCount = 128u;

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
u32 g_serial = 0;

void PutU64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}
void PutU32(u8* p, u32 v)
{
    for (u32 i = 0; i < 4; ++i)
        p[i] = static_cast<u8>(v >> (8 * i));
}

// Re-sign the primary header (LBA 1) after the entry array (LBA 2..33) or the
// header fields changed.
void Resign()
{
    u8* hdr = g_disk.media.data() + 1 * kSs;
    u8* ents = g_disk.media.data() + 2 * kSs;
    PutU32(hdr + 88, util::Crc32(ents, kEntryCount * kEntrySize));
    PutU32(hdr + 16, 0);
    PutU32(hdr + 16, util::Crc32(hdr, 92));
}

u8* EntryAt(u32 idx)
{
    return g_disk.media.data() + 2 * kSs + static_cast<std::size_t>(idx) * kEntrySize;
}

void SetEntry(u32 idx, u64 first, u64 last)
{
    u8* e = EntryAt(idx);
    std::memset(e, 0, kEntrySize);
    for (u32 i = 0; i < 16; ++i)
    {
        e[i] = static_cast<u8>(0x10 + idx); // non-zero type guid
        e[16 + i] = static_cast<u8>(0x40 + idx + i);
    }
    PutU64(e + 32, first);
    PutU64(e + 40, last);
}

// Fresh single-partition disk (34..400), then the caller patches it.
u32 NewDisk()
{
    g_disk.media.assign(static_cast<std::size_t>(kDiskSectors * kSs), 0u);
    BlockDesc d{};
    char* name = new char[16];
    std::snprintf(name, 16, "gptlg%u", g_serial++);
    d.name = name;
    d.ops = &kFakeOps;
    d.cookie = &g_disk;
    d.sector_size = kSs;
    d.sector_count = kDiskSectors;
    d.is_ram_backed = true;
    g_desc = d;
    const u32 h = BlockDeviceRegister(g_desc);
    static const u8 kType[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    static const u8 kUnique[16] = {16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1};
    static const u8 kName[72] = {'D', 0};
    const fs::gpt::PartitionSpec spec{kType, kUnique, 34, 400, 0, kName};
    if (h == kBlockHandleInvalid || !fs::gpt::GptInitDisk(h, kDiskSectors, kUnique, &spec, 1))
        return kBlockHandleInvalid;
    return h;
}

const fs::gpt::Disk* RecordOf(u32 handle)
{
    for (u32 i = fs::gpt::GptDiskCount(); i-- > 0;)
    {
        const fs::gpt::Disk* d = fs::gpt::GptDisk(i);
        if (d != nullptr && d->block_handle == handle)
            return d;
    }
    return nullptr;
}

// Probe `h` and return how many partitions registered (0 when the probe failed).
u32 ProbeCount(u32 h)
{
    fs::gpt::GptProbeAllBlockDevices();
    const fs::gpt::Disk* r = RecordOf(h);
    return r == nullptr ? 0u : r->partition_count;
}

void TestValidTableStillProbes()
{
    const u32 h = NewDisk();
    EXPECT_NE(h, kBlockHandleInvalid);
    // Two disjoint entries inside the usable window.
    SetEntry(1, 401, 450);
    Resign();
    EXPECT_EQ(ProbeCount(h), 2u);
}

void TestEntryOverHeaderRejected()
{
    const u32 h = NewDisk();
    EXPECT_NE(h, kBlockHandleInvalid);
    // Entry 0 now claims LBA 1..300: it covers the GPT header and the entry array.
    SetEntry(0, 1, 300);
    Resign();
    EXPECT_EQ(ProbeCount(h), 0u);
}

void TestOutsideUsableRangeRejected()
{
    const u32 h = NewDisk();
    EXPECT_NE(h, kBlockHandleInvalid);
    // Entry 1 in range of the disk but past the header's last usable LBA (478).
    SetEntry(1, 490, 500);
    Resign();
    EXPECT_EQ(ProbeCount(h), 1u); // only the valid entry 0 survives
}

void TestOverlapRejectedBothSides()
{
    const u32 h = NewDisk();
    EXPECT_NE(h, kBlockHandleInvalid);
    // Entry 0 is 34..400. Entry 1 overlaps its tail; entry 2 is disjoint.
    SetEntry(1, 300, 450);
    SetEntry(2, 451, 470);
    Resign();
    // Both overlapping entries are dropped; the disjoint one remains.
    EXPECT_EQ(ProbeCount(h), 1u);
    const fs::gpt::Disk* r = RecordOf(h);
    EXPECT_TRUE(r != nullptr);
    if (r != nullptr && r->partition_count == 1u)
        EXPECT_EQ(r->partitions[0].first_lba, 451u);
}

void TestInvertedUsableRangeRejected()
{
    const u32 h = NewDisk();
    EXPECT_NE(h, kBlockHandleInvalid);
    u8* hdr = g_disk.media.data() + 1 * kSs;
    PutU64(hdr + 40, 400); // first_usable_lba
    PutU64(hdr + 48, 100); // last_usable_lba (< first)
    Resign();
    EXPECT_EQ(ProbeCount(h), 0u);
}

// The usable window comes from the header itself, so a header that widens it
// over LBA 0/1 or the entry array must be rejected whatever the entries say.
void TestHeaderWindowOverMetadataRejected()
{
    const u64 firsts[] = {0, 1, 2};
    for (const u64 first : firsts)
    {
        const u32 h = NewDisk();
        EXPECT_NE(h, kBlockHandleInvalid);
        u8* hdr = g_disk.media.data() + 1 * kSs;
        PutU64(hdr + 40, first); // first_usable_lba claimed over the metadata
        SetEntry(0, first, 300);
        Resign();
        EXPECT_EQ(ProbeCount(h), 0u);
    }
    // Window reaching into the backup entry array / alternate header.
    const u32 h2 = NewDisk();
    EXPECT_NE(h2, kBlockHandleInvalid);
    PutU64(g_disk.media.data() + 1 * kSs + 48, kDiskSectors - 1);
    Resign();
    EXPECT_EQ(ProbeCount(h2), 0u);
    // Entry array placed over the header region.
    const u32 h3 = NewDisk();
    EXPECT_NE(h3, kBlockHandleInvalid);
    PutU64(g_disk.media.data() + 1 * kSs + 72, 1);
    Resign();
    EXPECT_EQ(ProbeCount(h3), 0u);
}
} // namespace

int main()
{
    TestValidTableStillProbes();
    TestEntryOverHeaderRejected();
    TestOutsideUsableRangeRejected();
    TestOverlapRejectedBothSides();
    TestInvertedUsableRangeRejected();
    TestHeaderWindowOverMetadataRejected();
    return ::duetos_host_test::finish_main("lg_gpt_entry_trust");
}

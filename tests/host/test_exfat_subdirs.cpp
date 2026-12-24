// Hosted end-to-end tests for kernel/fs/exfat.h + kernel/fs/exfat.cpp
// + kernel/fs/exfat_rust/src/lib.rs (subdirectory recursion, path-based
// read/write/mkdir, directory listing, NoFatChain=1 contiguous subdirectories,
// and hostile/rollback invariants).
//
// Self-contained RAM disk harness mirroring tests/host/test_exfat_multisector.cpp
// (no fuzz/host_shim include; links kernel/fs/exfat.cpp + duetos_exfat staticlib
// with DUETOS_HOST_TEST=1).

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

// ---------------------------------------------------------------------------
// Host stubs for kernel services referenced by kernel/fs/exfat.cpp + rust lib
// ---------------------------------------------------------------------------

extern "C" void rust_eh_personality() {}

namespace
{

struct RamDisk
{
    std::vector<duetos::u8> bytes;
    duetos::u32 sector_size = 512;
    duetos::u64 sector_count = 0;
    bool writable = true;
    duetos::u32 flush_count = 0;
    duetos::u32 read_calls = 0;
};

constexpr duetos::u32 kMaxTestDisks = 4;
RamDisk g_disks[kMaxTestDisks];
duetos::u32 g_disk_count = 0;
duetos::u32 g_owned_region_adds = 0;

void ResetDisks()
{
    for (duetos::u32 i = 0; i < kMaxTestDisks; ++i)
    {
        g_disks[i].bytes.clear();
        g_disks[i].sector_size = 512;
        g_disks[i].sector_count = 0;
        g_disks[i].writable = true;
        g_disks[i].flush_count = 0;
    }
    g_disk_count = 0;
    g_owned_region_adds = 0;
    duetos::fs::exfat::ExfatResetRegistry();
}

duetos::u32 CreateRamDisk(duetos::u32 sector_size, duetos::u64 sector_count, bool writable = true)
{
    const duetos::u32 handle = g_disk_count++;
    RamDisk& d = g_disks[handle];
    d.sector_size = sector_size;
    d.sector_count = sector_count;
    d.writable = writable;
    d.flush_count = 0;
    d.bytes.assign(static_cast<std::size_t>(sector_count * sector_size), 0);
    return handle;
}

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return g_disk_count;
}

const char* BlockDeviceName(u32)
{
    return "ramexfat-subdirs";
}

u32 BlockDeviceSectorSize(u32 handle)
{
    if (handle >= g_disk_count)
        return 0;
    return g_disks[handle].sector_size;
}

u64 BlockDeviceSectorCount(u32 handle)
{
    if (handle >= g_disk_count)
        return 0;
    return g_disks[handle].sector_count;
}

bool BlockDeviceIsWritable(u32 handle)
{
    if (handle >= g_disk_count)
        return false;
    return g_disks[handle].writable;
}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= g_disk_count || buf == nullptr || count == 0)
        return -1;
    RamDisk& d = g_disks[handle];
    ++d.read_calls;
    if (lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    const std::size_t off = static_cast<std::size_t>(lba * d.sector_size);
    const std::size_t len = static_cast<std::size_t>(static_cast<u64>(count) * d.sector_size);
    std::memcpy(buf, d.bytes.data() + off, len);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= g_disk_count || buf == nullptr || count == 0)
        return -1;
    RamDisk& d = g_disks[handle];
    if (!d.writable)
        return -1;
    if (lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    const std::size_t off = static_cast<std::size_t>(lba * d.sector_size);
    const std::size_t len = static_cast<std::size_t>(static_cast<u64>(count) * d.sector_size);
    std::memcpy(d.bytes.data() + off, buf, len);
    return 0;
}

i32 BlockDeviceFlush(u32 handle)
{
    if (handle >= g_disk_count)
        return -1;
    ++g_disks[handle].flush_count;
    return 0;
}

void BlockOwnedRegionAdd(u32, u64, u64, const char*)
{
    ++g_owned_region_adds;
}
u32 BlockDeviceGeneration(u32)
{
    return 1;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32, u64 lba, u32 count, void* buf)
{
    return BlockDeviceRead(handle, lba, count, buf);
}
i32 BlockDeviceWriteForGeneration(u32 handle, u32, u64 lba, u32 count, const void* buf)
{
    return BlockDeviceWrite(handle, lba, count, buf);
}
i32 BlockDeviceFlushForGeneration(u32 handle, u32)
{
    return BlockDeviceFlush(handle);
}
bool BlockOwnedRegionAddForGeneration(u32 handle, u32, u64 first, u64 count, const char* tag)
{
    BlockOwnedRegionAdd(handle, first, count, tag);
    return true;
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
    if (cp == 0)
        return '\0';
    return (cp >= 0x20u && cp <= 0x7Eu) ? static_cast<char>(cp) : '?';
}
} // namespace duetos::util

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

// ---------------------------------------------------------------------------
// Synthetic exFAT volume builder & raw on-disk stream auditor
// ---------------------------------------------------------------------------

namespace
{

using namespace duetos;
using namespace duetos::fs::exfat;

void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8u; ++i)
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

u64 LoadLe64(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8u; ++i)
        v |= static_cast<u64>(p[i]) << (i * 8u);
    return v;
}

struct ExfatLayout
{
    u32 handle = 0;
    u32 bps_shift = 9;
    u32 spc_shift = 0;
    u32 bps = 512;
    u32 spc = 1;
    u32 fat_lba = 1;
    u32 fat_len = 1;
    u32 heap_lba = 2;
    u32 cluster_count = 64;
    u32 bitmap_cluster = 2;
    u32 root_cluster = 3;
};

ExfatLayout BuildExfatDisk(u32 bps_shift, u32 spc_shift, u32 cluster_count, u32 serial = kDuetOsVolumeSerial)
{
    ExfatLayout lay{};
    lay.bps_shift = bps_shift;
    lay.spc_shift = spc_shift;
    lay.bps = 1u << bps_shift;
    lay.spc = 1u << spc_shift;
    lay.cluster_count = cluster_count;
    lay.fat_lba = 24u;
    const u32 fat_bytes = (cluster_count + 2u) * 4u;
    lay.fat_len = (fat_bytes + lay.bps - 1u) / lay.bps;
    lay.heap_lba = lay.fat_lba + lay.fat_len;
    lay.bitmap_cluster = 2u;
    lay.root_cluster = 3u;
    const u64 total_sectors = static_cast<u64>(lay.heap_lba) + static_cast<u64>(cluster_count) * lay.spc;
    lay.handle = CreateRamDisk(lay.bps, total_sectors, true);

    RamDisk& d = g_disks[lay.handle];
    u8* vbr = d.bytes.data();
    std::memcpy(vbr + 3, "EXFAT   ", 8);
    StoreLe64(vbr + 0x40, 0);
    StoreLe64(vbr + 0x48, total_sectors);
    StoreLe32(vbr + 0x50, lay.fat_lba);
    StoreLe32(vbr + 0x54, lay.fat_len);
    StoreLe32(vbr + 0x58, lay.heap_lba);
    StoreLe32(vbr + 0x5C, lay.cluster_count);
    StoreLe32(vbr + 0x60, lay.root_cluster);
    StoreLe32(vbr + 0x64, serial);
    vbr[0x6C] = static_cast<u8>(lay.bps_shift);
    vbr[0x6D] = static_cast<u8>(lay.spc_shift);
    vbr[0x6E] = 1;
    vbr[510] = 0x55;
    vbr[511] = 0xAA;
    // Stamp Main Boot Region checksum (spec sec. 3.4) in sector 11.
    u32 boot_sum = 0;
    for (u32 s = 0; s < 11u; ++s)
    {
        const u8* sec = d.bytes.data() + static_cast<std::size_t>(s) * lay.bps;
        for (u32 i = 0; i < lay.bps; ++i)
        {
            if (s == 0u && (i == 106u || i == 107u || i == 112u))
                continue;
            boot_sum = ((boot_sum & 1u) ? 0x80000000u : 0u) | (boot_sum >> 1);
            boot_sum += static_cast<u32>(sec[i]);
        }
    }
    u8* csum_sec = d.bytes.data() + static_cast<std::size_t>(11u) * lay.bps;
    for (u32 off = 0; off < lay.bps; off += 4u)
        StoreLe32(csum_sec + off, boot_sum);

    u8* fat = d.bytes.data() + static_cast<std::size_t>(lay.fat_lba) * lay.bps;
    StoreLe32(fat + 0 * 4, 0xFFFFFFF8u);
    StoreLe32(fat + 1 * 4, 0xFFFFFFFFu);
    StoreLe32(fat + lay.bitmap_cluster * 4, 0xFFFFFFFFu);
    StoreLe32(fat + lay.root_cluster * 4, 0xFFFFFFFFu);

    const std::size_t bm_off = static_cast<std::size_t>(lay.heap_lba + (lay.bitmap_cluster - 2u) * lay.spc) * lay.bps;
    d.bytes[bm_off] = static_cast<u8>((1u << 0) | (1u << 1));

    const std::size_t root_off = static_cast<std::size_t>(lay.heap_lba + (lay.root_cluster - 2u) * lay.spc) * lay.bps;
    u8* bm_ent = d.bytes.data() + root_off;
    bm_ent[0] = 0x81;
    StoreLe32(bm_ent + 0x14, lay.bitmap_cluster);
    StoreLe64(bm_ent + 0x18, (static_cast<u64>(cluster_count) + 7u) / 8u);
    return lay;
}

std::size_t ClusterByteOffset(const ExfatLayout& lay, u32 cluster)
{
    return static_cast<std::size_t>(lay.heap_lba + (cluster - 2u) * lay.spc) * lay.bps;
}

u32 RawReadFat(const ExfatLayout& lay, u32 cluster)
{
    const std::size_t off = static_cast<std::size_t>(lay.fat_lba) * lay.bps + static_cast<std::size_t>(cluster) * 4u;
    return LoadLe32(g_disks[lay.handle].bytes.data() + off);
}

void RawWriteFat(const ExfatLayout& lay, u32 cluster, u32 value)
{
    const std::size_t off = static_cast<std::size_t>(lay.fat_lba) * lay.bps + static_cast<std::size_t>(cluster) * 4u;
    StoreLe32(g_disks[lay.handle].bytes.data() + off, value);
}

bool RawTestBitmap(const ExfatLayout& lay, u32 cluster)
{
    const std::size_t bm_off = ClusterByteOffset(lay, lay.bitmap_cluster);
    const u32 bit = cluster - 2u;
    return (g_disks[lay.handle].bytes[bm_off + bit / 8u] & static_cast<u8>(1u << (bit % 8u))) != 0;
}

void RawSetBitmap(const ExfatLayout& lay, u32 cluster, bool used)
{
    const std::size_t bm_off = ClusterByteOffset(lay, lay.bitmap_cluster);
    const u32 bit = cluster - 2u;
    const u8 mask = static_cast<u8>(1u << (bit % 8u));
    if (used)
        g_disks[lay.handle].bytes[bm_off + bit / 8u] |= mask;
    else
        g_disks[lay.handle].bytes[bm_off + bit / 8u] &= static_cast<u8>(~mask);
}

u32 RawCountUsedBitmapBits(const ExfatLayout& lay)
{
    u32 used = 0;
    for (u32 c = 2u; c < lay.cluster_count + 2u; ++c)
    {
        if (RawTestBitmap(lay, c))
            ++used;
    }
    return used;
}

std::vector<u32> RawFatChain(const ExfatLayout& lay, u32 first_cluster)
{
    std::vector<u32> chain;
    u32 cur = first_cluster;
    for (u32 i = 0; i < 256u && cur >= 2u && cur < 0xFFFFFFF7u; ++i)
    {
        chain.push_back(cur);
        cur = RawReadFat(lay, cur);
    }
    return chain;
}

std::vector<u8> RawReadDirStream(const ExfatLayout& lay, u32 first_cluster, bool no_fat_chain, u32 contig_clusters)
{
    std::vector<u8> out;
    const std::size_t cb = static_cast<std::size_t>(lay.bps) * lay.spc;
    std::vector<u32> chain;
    if (no_fat_chain)
    {
        for (u32 i = 0; i < contig_clusters; ++i)
            chain.push_back(first_cluster + i);
    }
    else
    {
        chain = RawFatChain(lay, first_cluster);
    }
    for (u32 c : chain)
    {
        const std::size_t off = ClusterByteOffset(lay, c);
        out.insert(out.end(), g_disks[lay.handle].bytes.begin() + static_cast<std::ptrdiff_t>(off),
                   g_disks[lay.handle].bytes.begin() + static_cast<std::ptrdiff_t>(off + cb));
    }
    return out;
}

struct DirStreamAudit
{
    bool all_checksums_valid = true;
    bool all_name_hashes_valid = true;
    u32 active_entries = 0;
    u32 sets_crossing_sector = 0;
    u32 sets_crossing_cluster = 0;
};

DirStreamAudit AuditRawDirStream(const ExfatLayout& lay, u32 first_cluster, bool no_fat_chain = false,
                                 u32 contig_clusters = 0)
{
    DirStreamAudit res{};
    const std::vector<u8> stream = RawReadDirStream(lay, first_cluster, no_fat_chain, contig_clusters);
    const u32 total_slots = static_cast<u32>(stream.size() / 32u);
    const u32 slots_per_sec = lay.bps / 32u;
    const u32 slots_per_cluster = slots_per_sec * lay.spc;

    u32 idx = 0;
    while (idx < total_slots)
    {
        const u8 type = stream[idx * 32u];
        if (type == kDirEntryEndOfDir)
            break;
        if (type != kDirEntryFile)
        {
            ++idx;
            continue;
        }
        const u8 sec_cnt = stream[idx * 32u + 1u];
        const u32 count = static_cast<u32>(sec_cnt) + 1u;
        if (sec_cnt < 2u || idx + count > total_slots)
        {
            res.all_checksums_valid = false;
            break;
        }
        const u8* set = stream.data() + idx * 32u;
        if (LoadLe16(set + 2u) != ExfatComputeSetChecksum(set, count))
            res.all_checksums_valid = false;

        const u8 name_len = set[32u + 3u];
        const u16 stored_hash = LoadLe16(set + 32u + 4u);
        u16 units[255] = {};
        u32 got = 0;
        for (u32 k = 2u; k < count && got < name_len; ++k)
        {
            const u8* fn = set + k * 32u;
            if (fn[0] != kDirEntryFileName)
                res.all_name_hashes_valid = false;
            for (u32 u = 0; u < 15u && got < name_len; ++u, ++got)
                units[got] = LoadLe16(fn + 2u + u * 2u);
        }
        if (got != name_len || ExfatComputeNameHash(units, name_len) != stored_hash)
            res.all_name_hashes_valid = false;

        if (idx / slots_per_sec != (idx + count - 1u) / slots_per_sec)
            ++res.sets_crossing_sector;
        if (idx / slots_per_cluster != (idx + count - 1u) / slots_per_cluster)
            ++res.sets_crossing_cluster;

        ++res.active_entries;
        idx += count;
    }
    return res;
}

struct RawDirentMeta
{
    bool found = false;
    bool checksum_valid = false;
    u8 attr = 0;
    u8 stream_flags = 0;
    u32 first_cluster = 0;
    u64 valid_data_len = 0;
    u64 data_length = 0;
};

RawDirentMeta FindRawDirentMeta(const ExfatLayout& lay, u32 dir_cluster, const char* target_name)
{
    RawDirentMeta out{};
    const std::vector<u8> stream = RawReadDirStream(lay, dir_cluster, false, 0);
    const u32 total_slots = static_cast<u32>(stream.size() / 32u);
    u32 idx = 0;
    while (idx < total_slots)
    {
        const u8 type = stream[idx * 32u];
        if (type == kDirEntryEndOfDir)
            break;
        if (type != kDirEntryFile)
        {
            ++idx;
            continue;
        }
        const u8 sec_cnt = stream[idx * 32u + 1u];
        const u32 count = static_cast<u32>(sec_cnt) + 1u;
        if (sec_cnt < 2u || idx + count > total_slots)
            break;
        const u8* set = stream.data() + idx * 32u;
        const u8 name_len = set[32u + 3u];
        std::string decoded;
        for (u32 k = 2u; k < count && decoded.size() < name_len; ++k)
        {
            const u8* fn = set + k * 32u;
            for (u32 u = 0; u < 15u && decoded.size() < name_len; ++u)
                decoded.push_back(static_cast<char>(LoadLe16(fn + 2u + u * 2u) & 0x7Fu));
        }
        if (decoded == target_name)
        {
            out.found = true;
            out.checksum_valid = (LoadLe16(set + 2u) == ExfatComputeSetChecksum(set, count));
            out.attr = set[4];
            out.stream_flags = set[32u + 1u];
            out.valid_data_len = LoadLe64(set + 32u + 0x08);
            out.first_cluster = LoadLe32(set + 32u + 0x14);
            out.data_length = LoadLe64(set + 32u + 0x18);
            return out;
        }
        idx += count;
    }
    return out;
}

// Hand-plant a 3-slot (<=15 ASCII chars) File+StreamExt+FileName dirent set at
// byte offset `dst_off` inside the disk image (supports setting NoFatChain=1).
void HandPlantShortDirent(const ExfatLayout& lay, std::size_t dst_off, const char* name, u8 attr, u8 stream_flags,
                          u32 first_cluster, u64 valid_len, u64 data_len)
{
    const u32 name_len = static_cast<u32>(std::strlen(name));
    u8 set[96] = {};
    set[0] = kDirEntryFile;
    set[1] = 2u;
    set[4] = attr;

    u8* st = set + 32u;
    st[0] = kDirEntryStreamExt;
    st[1] = stream_flags;
    st[3] = static_cast<u8>(name_len);
    u16 units[15] = {};
    for (u32 i = 0; i < name_len && i < 15u; ++i)
        units[i] = static_cast<u16>(static_cast<u8>(name[i]));
    StoreLe16(st + 0x04, ExfatComputeNameHash(units, name_len));
    StoreLe64(st + 0x08, valid_len);
    StoreLe32(st + 0x14, first_cluster);
    StoreLe64(st + 0x18, data_len);

    u8* fn = set + 64u;
    fn[0] = kDirEntryFileName;
    for (u32 i = 0; i < name_len && i < 15u; ++i)
        StoreLe16(fn + 2u + i * 2u, units[i]);

    StoreLe16(set + 0x02, ExfatComputeSetChecksum(set, 3u));
    std::memcpy(g_disks[lay.handle].bytes.data() + dst_off, set, sizeof(set));
}

// ---------------------------------------------------------------------------
// Test 1: Nested subdirectories 4 levels deep + CRUD + case-insensitive lookup
// ---------------------------------------------------------------------------

void TestNestedSubdirsFourLevelsDeep()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 96);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    // Create 4 levels deep (mixing leading '/' and relative forms).
    EXPECT_TRUE(ExfatMkdir(&vol, "/L1"));
    EXPECT_FALSE(ExfatMkdir(&vol, "l1")); // duplicate (case-insensitive)
    EXPECT_TRUE(ExfatMkdir(&vol, "L1/L2"));
    EXPECT_TRUE(ExfatMkdir(&vol, "/L1/L2/L3"));
    EXPECT_TRUE(ExfatMkdir(&vol, "L1/L2/L3/L4"));
    EXPECT_FALSE(ExfatMkdir(&vol, "/L1/L2/L3/L4")); // duplicate

    // Missing intermediate directory must fail.
    EXPECT_FALSE(ExfatMkdir(&vol, "/NO_SUCH/CHILD"));
    EXPECT_EQ(ExfatCreateAtPath(&vol, "/L1/NO_SUCH/F.TXT", "x", 1), -1);

    const char* init = "level-4-payload";
    const u64 init_len = std::strlen(init);
    EXPECT_EQ(ExfatCreateAtPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", init, init_len), static_cast<i64>(init_len));
    EXPECT_EQ(ExfatCreateAtPath(&vol, "l1/l2/l3/l4/deep.txt", "dup", 3), -1);

    DirEntry deep{};
    EXPECT_TRUE(ExfatFindByPath(&vol, "l1/l2/l3/l4/deep.txt", &deep));
    EXPECT_STREQ(deep.name, "DEEP.TXT");
    EXPECT_EQ(deep.attributes & kAttrDirectory, 0u);
    EXPECT_EQ(deep.size_bytes, init_len);

    u8 rbuf[700] = {};
    EXPECT_EQ(ExfatReadAt(&vol, &deep, 0, rbuf, init_len), static_cast<i64>(init_len));
    EXPECT_EQ(std::memcmp(rbuf, init, init_len), 0);

    // Append across a cluster boundary (> 512 B), read back, write-in-place, truncate.
    std::vector<u8> extra(600);
    for (std::size_t i = 0; i < extra.size(); ++i)
        extra[i] = static_cast<u8>('A' + (i % 26));
    EXPECT_EQ(ExfatAppendAtPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", extra.data(), extra.size()),
              static_cast<i64>(extra.size()));

    EXPECT_TRUE(ExfatFindByPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", &deep));
    EXPECT_EQ(deep.size_bytes, init_len + extra.size());
    EXPECT_EQ(ExfatReadAt(&vol, &deep, 0, rbuf, deep.size_bytes), static_cast<i64>(deep.size_bytes));
    EXPECT_EQ(std::memcmp(rbuf, init, init_len), 0);
    EXPECT_EQ(std::memcmp(rbuf + init_len, extra.data(), extra.size()), 0);

    // In-place overwrite at offset 0.
    EXPECT_EQ(ExfatWriteInPlace(&vol, &deep, 0, "LEVEL", 5), 5);
    EXPECT_EQ(ExfatTruncateAtPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", 12), 12);
    EXPECT_TRUE(ExfatFindByPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", &deep));
    EXPECT_EQ(deep.size_bytes, 12u);
    std::memset(rbuf, 0, sizeof(rbuf));
    EXPECT_EQ(ExfatReadAt(&vol, &deep, 0, rbuf, 12), 12);
    EXPECT_EQ(std::memcmp(rbuf, "LEVEL-4-payl", 12), 0);

    // Truncate to 0 then grow via truncate with zero-fill.
    EXPECT_EQ(ExfatTruncateAtPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", 0), 0);
    EXPECT_EQ(ExfatTruncateAtPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", 32), 32);
    EXPECT_TRUE(ExfatFindByPath(&vol, "/L1/L2/L3/L4/DEEP.TXT", &deep));
    EXPECT_EQ(deep.size_bytes, 32u);
    std::memset(rbuf, 0xEE, 32);
    EXPECT_EQ(ExfatReadAt(&vol, &deep, 0, rbuf, 32), 32);
    for (u32 i = 0; i < 32u; ++i)
        EXPECT_EQ(rbuf[i], 0u);

    // Audit every directory stream in the 4-level hierarchy.
    DirEntry d1{};
    DirEntry d2{};
    DirEntry d3{};
    DirEntry d4{};
    REQUIRE(ExfatFindByPath(&vol, "/L1", &d1));
    REQUIRE(ExfatFindByPath(&vol, "/L1/L2", &d2));
    REQUIRE(ExfatFindByPath(&vol, "/L1/L2/L3", &d3));
    REQUIRE(ExfatFindByPath(&vol, "/L1/L2/L3/L4", &d4));
    for (u32 c : {lay.root_cluster, d1.first_cluster, d2.first_cluster, d3.first_cluster, d4.first_cluster})
    {
        const DirStreamAudit a = AuditRawDirStream(lay, c);
        EXPECT_TRUE(a.all_checksums_valid);
        EXPECT_TRUE(a.all_name_hashes_valid);
        EXPECT_EQ(a.active_entries, 1u);
    }
}

// ---------------------------------------------------------------------------
// Test 2: Multi-sector / 220-char and 255-char filenames inside a subdir
// ---------------------------------------------------------------------------

void TestLongFilenamesInsideSubdir()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 96);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    EXPECT_TRUE(ExfatMkdir(&vol, "/LONGDIR"));

    std::string name220 = "SUB_LONG220_";
    while (name220.size() < 216)
        name220.push_back(static_cast<char>('a' + (name220.size() % 26)));
    name220 += ".TXT";
    REQUIRE(name220.size() == 220);

    std::string name255 = "SUB_MAX255_";
    while (name255.size() < 251)
        name255.push_back(static_cast<char>('0' + (name255.size() % 10)));
    name255 += ".BIN";
    REQUIRE(name255.size() == 255);

    const std::string path220 = "/LONGDIR/" + name220;
    const std::string path255 = "/LONGDIR/" + name255;

    EXPECT_EQ(ExfatCreateAtPath(&vol, path220.c_str(), "body-220", 8), 8);
    EXPECT_EQ(ExfatCreateAtPath(&vol, path255.c_str(), "body-255-init", 13), 13);

    // 17 + 19 = 36 slots inside LONGDIR -> LONGDIR must have grown to 3 clusters (1536 B)!
    DirEntry ldir{};
    REQUIRE(ExfatFindByPath(&vol, "/LONGDIR", &ldir));
    EXPECT_EQ(ldir.size_bytes, 3u * 512u);
    EXPECT_EQ(ldir.valid_data_len, 3u * 512u);
    EXPECT_EQ(RawFatChain(lay, ldir.first_cluster).size(), 3u);

    // Verify parent StreamExt checksum in root AND every entry in LONGDIR.
    const RawDirentMeta lmeta = FindRawDirentMeta(lay, lay.root_cluster, "LONGDIR");
    EXPECT_TRUE(lmeta.found);
    EXPECT_TRUE(lmeta.checksum_valid);
    EXPECT_EQ(lmeta.data_length, 3u * 512u);
    EXPECT_EQ(lmeta.valid_data_len, 3u * 512u);

    const DirStreamAudit aud = AuditRawDirStream(lay, ldir.first_cluster);
    EXPECT_TRUE(aud.all_checksums_valid);
    EXPECT_TRUE(aud.all_name_hashes_valid);
    EXPECT_EQ(aud.active_entries, 2u);
    EXPECT_EQ(aud.sets_crossing_cluster, 2u);

    // Append + truncate + readback on both long-named files.
    EXPECT_EQ(ExfatAppendAtPath(&vol, path220.c_str(), "+ext", 4), 4);
    EXPECT_EQ(ExfatTruncateAtPath(&vol, path220.c_str(), 10), 10);
    EXPECT_EQ(ExfatAppendAtPath(&vol, path255.c_str(), "-TAIL", 5), 5);

    DirEntry e220{};
    DirEntry e255{};
    REQUIRE(ExfatFindByPath(&vol, path220.c_str(), &e220));
    REQUIRE(ExfatFindByPath(&vol, path255.c_str(), &e255));
    EXPECT_STREQ(e220.name, name220.c_str());
    EXPECT_STREQ(e255.name, name255.c_str());
    EXPECT_EQ(e220.size_bytes, 10u);
    EXPECT_EQ(e255.size_bytes, 18u);

    u8 buf[32] = {};
    EXPECT_EQ(ExfatReadAt(&vol, &e220, 0, buf, 10), 10);
    EXPECT_EQ(std::memcmp(buf, "body-220+e", 10), 0);
    EXPECT_EQ(ExfatReadAt(&vol, &e255, 0, buf, 18), 18);
    EXPECT_EQ(std::memcmp(buf, "body-255-init-TAIL", 18), 0);

    EXPECT_TRUE(AuditRawDirStream(lay, ldir.first_cluster).all_checksums_valid);
}

// ---------------------------------------------------------------------------
// Test 3: Subdir growing across multiple non-contiguous clusters + parent update
// ---------------------------------------------------------------------------

void TestSubdirNonContiguousGrowthAndParentStreamUpdate()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 128);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    EXPECT_TRUE(ExfatMkdir(&vol, "/GROW"));

    // Create 17 files inside /GROW (17 * 3 = 51 slots -> 4 clusters on 512 B/1 spc).
    // Each file allocates a data cluster in between, forcing non-contiguous growth!
    for (u32 i = 0; i < 17u; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/GROW/ITEM_%02u.TXT", i);
        char body[32];
        std::snprintf(body, sizeof(body), "item-%02u", i);
        const u64 blen = std::strlen(body);
        EXPECT_EQ(ExfatCreateAtPath(&vol, path, body, blen), static_cast<i64>(blen));
    }

    // Create a nested subdir inside /GROW (slots 51..53 in cluster 3) and also
    // grow IT across 2 clusters, verifying nested parent StreamExt updates!
    EXPECT_TRUE(ExfatMkdir(&vol, "/GROW/INNER"));
    for (u32 i = 0; i < 6u; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/GROW/INNER/N%u.TXT", i);
        EXPECT_EQ(ExfatCreateAtPath(&vol, path, "in", 2), 2);
    }

    DirEntry grow_ent{};
    REQUIRE(ExfatFindByPath(&vol, "/GROW", &grow_ent));
    const std::vector<u32> grow_chain = RawFatChain(lay, grow_ent.first_cluster);
    EXPECT_EQ(grow_chain.size(), 4u);
    bool non_contig = false;
    for (std::size_t i = 0; i < grow_chain.size(); ++i)
    {
        EXPECT_TRUE(RawTestBitmap(lay, grow_chain[i]));
        if (i > 0 && grow_chain[i] != grow_chain[i - 1] + 1u)
            non_contig = true;
    }
    EXPECT_TRUE(non_contig);
    EXPECT_EQ(grow_ent.size_bytes, 4u * 512u);
    EXPECT_EQ(grow_ent.valid_data_len, 4u * 512u);

    // Check raw parent StreamExtension in root for /GROW.
    const RawDirentMeta gm = FindRawDirentMeta(lay, lay.root_cluster, "GROW");
    EXPECT_TRUE(gm.found);
    EXPECT_TRUE(gm.checksum_valid);
    EXPECT_EQ(gm.stream_flags, 0x01u); // AllocPossible=1, NoFatChain=0
    EXPECT_EQ(gm.data_length, 4u * 512u);
    EXPECT_EQ(gm.valid_data_len, 4u * 512u);

    // Root snapshot was also kept coherent when /GROW grew!
    const DirEntry* grow_snap = ExfatFindInRoot(&vol, "GROW");
    REQUIRE(grow_snap != nullptr);
    EXPECT_EQ(grow_snap->size_bytes, 4u * 512u);

    // Check raw parent StreamExtension in /GROW for INNER (grew to 2 clusters = 1024 B).
    const RawDirentMeta im = FindRawDirentMeta(lay, grow_ent.first_cluster, "INNER");
    EXPECT_TRUE(im.found);
    EXPECT_TRUE(im.checksum_valid);
    EXPECT_EQ(im.data_length, 2u * 512u);
    EXPECT_EQ(im.valid_data_len, 2u * 512u);
    EXPECT_EQ(RawFatChain(lay, im.first_cluster).size(), 2u);

    const DirStreamAudit root_aud = AuditRawDirStream(lay, lay.root_cluster);
    const DirStreamAudit grow_aud = AuditRawDirStream(lay, grow_ent.first_cluster);
    const DirStreamAudit inner_aud = AuditRawDirStream(lay, im.first_cluster);
    EXPECT_TRUE(root_aud.all_checksums_valid);
    EXPECT_TRUE(grow_aud.all_checksums_valid);
    EXPECT_TRUE(grow_aud.all_name_hashes_valid);
    EXPECT_EQ(grow_aud.active_entries, 18u);
    EXPECT_TRUE(grow_aud.sets_crossing_cluster > 0u);
    EXPECT_TRUE(inner_aud.all_checksums_valid);
    EXPECT_EQ(inner_aud.active_entries, 6u);

    // Verify readback of first and last items in /GROW.
    DirEntry item16{};
    REQUIRE(ExfatFindByPath(&vol, "/GROW/ITEM_16.TXT", &item16));
    u8 buf[16] = {};
    EXPECT_EQ(ExfatReadAt(&vol, &item16, 0, buf, 7), 7);
    EXPECT_EQ(std::memcmp(buf, "item-16", 7), 0);
}

// ---------------------------------------------------------------------------
// Test 4: Pre-existing NoFatChain=1 contiguous subdir read + growth conversion
// ---------------------------------------------------------------------------

void TestPreExistingNoFatChainSubdirReadAndGrow()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 96);

    // Hand-build a contiguous NoFatChain=1 subdirectory `CONTIG` occupying
    // clusters 10..11 (FAT[10]=0, FAT[11]=0; bitmap bits 10..11 set).
    // Inside CONTIG:
    //   - c10 slot 0..2: PRE_A.TXT (NoFatChain=1 regular file spanning c12..c13, 600 bytes)
    //   - c10 slot 3..15: 13 deleted slots (0x05) so c11 is reached via contiguous advance
    //   - c11 slot 0..2: PRE_B.TXT (FAT-chained regular file at c14, 11 bytes)
    const u32 dir_c0 = 10u;
    const u32 dir_c1 = 11u;
    const u32 file_a_c0 = 12u;
    const u32 file_a_c1 = 13u;
    const u32 file_b_c0 = 14u;

    for (u32 c : {dir_c0, dir_c1, file_a_c0, file_a_c1, file_b_c0})
        RawSetBitmap(lay, c, true);

    // Leave FAT[10]=0, FAT[11]=0, FAT[12]=0, FAT[13]=0 (true NoFatChain=1!).
    // Set FAT[14]=EOC for PRE_B.TXT.
    RawWriteFat(lay, file_b_c0, 0xFFFFFFFFu);

    // Populate PRE_A.TXT payload across c12 (512 B) + c13 (88 B) = 600 B.
    std::vector<u8> pre_a_data(600);
    for (std::size_t i = 0; i < pre_a_data.size(); ++i)
        pre_a_data[i] = static_cast<u8>('a' + (i % 26));
    std::memcpy(g_disks[lay.handle].bytes.data() + ClusterByteOffset(lay, file_a_c0), pre_a_data.data(), 512u);
    std::memcpy(g_disks[lay.handle].bytes.data() + ClusterByteOffset(lay, file_a_c1), pre_a_data.data() + 512u, 88u);

    // Populate PRE_B.TXT payload in c14.
    const char* pre_b_data = "from-c11-ok";
    std::memcpy(g_disks[lay.handle].bytes.data() + ClusterByteOffset(lay, file_b_c0), pre_b_data, 11u);

    // Plant CONTIG dirent in root at slot 1 (right after bitmap dirent at slot 0),
    // with GeneralSecondaryFlags = 0x03 (AllocPossible | NoFatChain).
    HandPlantShortDirent(lay, ClusterByteOffset(lay, lay.root_cluster) + 32u, "CONTIG", kAttrDirectory, 0x03u, dir_c0,
                         1024u, 1024u);

    // Plant PRE_A.TXT (NoFatChain=1) at CONTIG c10 slots 0..2.
    HandPlantShortDirent(lay, ClusterByteOffset(lay, dir_c0) + 0u, "PRE_A.TXT", 0x20u, 0x03u, file_a_c0, 600u, 600u);
    // Mark c10 slots 3..15 as active dummy volume-label entries (0x83) so c10 has
    // no free interior holes and walker MUST advance to c11!
    for (u32 s = 3u; s < 16u; ++s)
        g_disks[lay.handle].bytes[ClusterByteOffset(lay, dir_c0) + s * 32u] = 0x83u;

    // Plant PRE_B.TXT at CONTIG c11 slots 0..2.
    HandPlantShortDirent(lay, ClusterByteOffset(lay, dir_c1) + 0u, "PRE_B.TXT", 0x20u, 0x01u, file_b_c0, 11u, 11u);

    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    // Read CONTIG and both pre-existing files while CONTIG is still NoFatChain=1!
    DirEntry cdir{};
    REQUIRE(ExfatFindByPath(&vol, "/CONTIG", &cdir));
    EXPECT_TRUE(cdir.no_fat_chain);
    EXPECT_EQ(cdir.size_bytes, 1024u);

    DirEntry listed[8] = {};
    EXPECT_EQ(ExfatListDir(&vol, "/CONTIG", listed, 8), 2);
    EXPECT_STREQ(listed[0].name, "PRE_A.TXT");
    EXPECT_TRUE(listed[0].no_fat_chain);
    EXPECT_STREQ(listed[1].name, "PRE_B.TXT");

    DirEntry ea{};
    DirEntry eb{};
    REQUIRE(ExfatFindByPath(&vol, "/CONTIG/PRE_A.TXT", &ea));
    REQUIRE(ExfatFindByPath(&vol, "/CONTIG/PRE_B.TXT", &eb));
    std::vector<u8> rbuf(600, 0);
    EXPECT_EQ(ExfatReadAt(&vol, &ea, 0, rbuf.data(), rbuf.size()), 600);
    EXPECT_EQ(std::memcmp(rbuf.data(), pre_a_data.data(), pre_a_data.size()), 0);
    u8 bbuf[16] = {};
    EXPECT_EQ(ExfatReadAt(&vol, &eb, 0, bbuf, 11), 11);
    EXPECT_EQ(std::memcmp(bbuf, pre_b_data, 11), 0);

    // Fill the remaining 13 slots of c11 (4 files * 3 = 12 slots -> slots 3..14,
    // leaving only 1 slot free in c11), then create a 5th file to force CONTIG
    // to materialize its FAT chain and grow from 2 clusters -> 3 clusters!
    for (u32 i = 0; i < 5u; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/CONTIG/NEW_%u.TXT", i);
        EXPECT_EQ(ExfatCreateAtPath(&vol, path, "added", 5), 5);
    }

    // Verify CONTIG's FAT chain was materialized and extended to 3 clusters!
    EXPECT_EQ(RawReadFat(lay, dir_c0), dir_c1);
    const u32 dir_c2 = RawReadFat(lay, dir_c1);
    EXPECT_TRUE(dir_c2 >= 2u && dir_c2 < 0xFFFFFFF7u);
    EXPECT_EQ(RawReadFat(lay, dir_c2), 0xFFFFFFFFu);

    // Verify CONTIG's parent StreamExtension in root cleared NoFatChain,
    // bumped DataLength & ValidDataLength to 1536, and updated SetChecksum!
    const RawDirentMeta cm = FindRawDirentMeta(lay, lay.root_cluster, "CONTIG");
    EXPECT_TRUE(cm.found);
    EXPECT_TRUE(cm.checksum_valid);
    EXPECT_EQ(cm.stream_flags, 0x01u); // NoFatChain cleared!
    EXPECT_EQ(cm.data_length, 3u * 512u);
    EXPECT_EQ(cm.valid_data_len, 3u * 512u);

    // Verify all 7 entries (2 pre-existing + 5 newly added) are intact.
    DirEntry all_entries[16] = {};
    EXPECT_EQ(ExfatListDir(&vol, "/CONTIG", all_entries, 16), 7);
    EXPECT_TRUE(AuditRawDirStream(lay, dir_c0).all_checksums_valid);

    // Also append to the pre-existing NoFatChain=1 file PRE_A.TXT -> materializes
    // its FAT chain (c12 -> c13 -> EOC) and appends cleanly!
    EXPECT_EQ(ExfatAppendAtPath(&vol, "/CONTIG/PRE_A.TXT", "+MORE!", 6), 6);
    EXPECT_EQ(RawReadFat(lay, file_a_c0), file_a_c1);
    EXPECT_EQ(RawReadFat(lay, file_a_c1), 0xFFFFFFFFu);
    REQUIRE(ExfatFindByPath(&vol, "/CONTIG/PRE_A.TXT", &ea));
    EXPECT_FALSE(ea.no_fat_chain);
    EXPECT_EQ(ea.size_bytes, 606u);
    rbuf.assign(606, 0);
    EXPECT_EQ(ExfatReadAt(&vol, &ea, 0, rbuf.data(), rbuf.size()), 606);
    EXPECT_EQ(std::memcmp(rbuf.data(), pre_a_data.data(), 600), 0);
    EXPECT_EQ(std::memcmp(rbuf.data() + 600, "+MORE!", 6), 0);
    EXPECT_TRUE(AuditRawDirStream(lay, dir_c0).all_checksums_valid);
}

// ---------------------------------------------------------------------------
// Test 5: ExfatListDir behavior & edge cases
// ---------------------------------------------------------------------------

void TestListDirBehavior()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    DirEntry buf[8] = {};
    // Empty root -> 0 entries for both "" and "/".
    EXPECT_EQ(ExfatListDir(&vol, "", buf, 8), 0);
    EXPECT_EQ(ExfatListDir(&vol, "/", buf, 8), 0);

    EXPECT_TRUE(ExfatMkdir(&vol, "/EMPTY"));
    EXPECT_EQ(ExfatListDir(&vol, "/EMPTY", buf, 8), 0);
    EXPECT_EQ(ExfatListDir(&vol, "EMPTY", nullptr, 0), 0);

    EXPECT_EQ(ExfatCreateAtPath(&vol, "/ROOT.TXT", "r", 1), 1);
    EXPECT_EQ(ExfatListDir(&vol, "", buf, 8), 2);
    EXPECT_EQ(ExfatListDir(&vol, "/", buf, 8), 2);

    // Clamp cleanly to max_entries without buffer overflow.
    DirEntry one[1] = {};
    EXPECT_EQ(ExfatListDir(&vol, "/", one, 1), 1);

    // Invalid / non-dir / missing paths return -1.
    EXPECT_EQ(ExfatListDir(&vol, nullptr, buf, 8), -1);
    EXPECT_EQ(ExfatListDir(nullptr, "/", buf, 8), -1);
    EXPECT_EQ(ExfatListDir(&vol, "/", nullptr, 4), -1);
    EXPECT_EQ(ExfatListDir(&vol, "/ROOT.TXT", buf, 8), -1);
    EXPECT_EQ(ExfatListDir(&vol, "/MISSING", buf, 8), -1);
    EXPECT_EQ(ExfatListDir(&vol, "//", buf, 8), -1);
    EXPECT_EQ(ExfatListDir(&vol, "/EMPTY/", buf, 8), -1);
}

// ---------------------------------------------------------------------------
// Test 6: Hostile paths, depth > 32, cycles, full-disk rollback, & guards
// ---------------------------------------------------------------------------

void TestHostileCasesAndRollback()
{
    // (a) Path validation negatives, depth > kMaxSubdirDepth, file-as-dir, dir-as-file.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());

        EXPECT_TRUE(ExfatMkdir(&vol, "/D"));
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/F.TXT", "hello", 5), 5);

        DirEntry de{};
        const char* bad_paths[] = {"",
                                   "/",
                                   "//",
                                   "/D//A",
                                   "D/",
                                   ".",
                                   "..",
                                   "/D/..",
                                   "/D/../F.TXT",
                                   "/D/.",
                                   "A\nB",
                                   "A\x01"
                                   "B",
                                   "A\x7f"
                                   "B"};
        for (const char* bp : bad_paths)
        {
            EXPECT_FALSE(ExfatFindByPath(&vol, bp, &de));
            EXPECT_FALSE(ExfatMkdir(&vol, bp));
            EXPECT_EQ(ExfatCreateAtPath(&vol, bp, "x", 1), -1);
            EXPECT_EQ(ExfatAppendAtPath(&vol, bp, "x", 1), -1);
            EXPECT_EQ(ExfatTruncateAtPath(&vol, bp, 0), -1);
        }

        // Component > 255 chars rejected.
        std::string over255 = "/" + std::string(256, 'x');
        EXPECT_FALSE(ExfatFindByPath(&vol, over255.c_str(), &de));
        EXPECT_FALSE(ExfatMkdir(&vol, over255.c_str()));
        EXPECT_EQ(ExfatCreateAtPath(&vol, over255.c_str(), "x", 1), -1);

        // Depth > kMaxSubdirDepth (33 components) rejected.
        std::string deep33 = "D";
        for (u32 i = 1; i < kMaxSubdirDepth + 1u; ++i)
            deep33 += "/D";
        EXPECT_FALSE(ExfatFindByPath(&vol, deep33.c_str(), &de));
        EXPECT_EQ(ExfatListDir(&vol, deep33.c_str(), &de, 1), -1);
        EXPECT_FALSE(ExfatMkdir(&vol, deep33.c_str()));
        EXPECT_EQ(ExfatCreateAtPath(&vol, deep33.c_str(), "x", 1), -1);

        // File-as-directory rejected.
        EXPECT_FALSE(ExfatFindByPath(&vol, "/F.TXT/CHILD", &de));
        EXPECT_FALSE(ExfatMkdir(&vol, "/F.TXT/SUB"));
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/F.TXT/CHILD", "x", 1), -1);
        EXPECT_EQ(ExfatListDir(&vol, "/F.TXT", &de, 1), -1);

        // Reading / writing / appending / truncating a directory rejected.
        REQUIRE(ExfatFindByPath(&vol, "/D", &de));
        u8 tmp[8] = {};
        EXPECT_EQ(ExfatReadAt(&vol, &de, 0, tmp, sizeof(tmp)), -1);
        EXPECT_EQ(ExfatWriteInPlace(&vol, &de, 0, tmp, 1), -1);
        EXPECT_EQ(ExfatAppendAtPath(&vol, "/D", "x", 1), -1);
        EXPECT_EQ(ExfatTruncateAtPath(&vol, "/D", 0), -1);

        // Foreign volume write rejection & read-only device rejection.
        Volume foreign = vol;
        foreign.volume_serial = 0xDEADBEEFu;
        EXPECT_FALSE(ExfatMkdir(&foreign, "/FOREIGN"));
        EXPECT_EQ(ExfatCreateAtPath(&foreign, "/D/FOREIGN.TXT", "x", 1), -1);
        EXPECT_EQ(ExfatAppendAtPath(&foreign, "/F.TXT", "x", 1), -1);
        EXPECT_EQ(ExfatTruncateAtPath(&foreign, "/F.TXT", 1), -1);

        g_disks[lay.handle].writable = false;
        EXPECT_FALSE(ExfatMkdir(&vol, "/RO_DIR"));
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/D/RO.TXT", "x", 1), -1);
        EXPECT_EQ(ExfatAppendAtPath(&vol, "/F.TXT", "x", 1), -1);
        EXPECT_EQ(ExfatTruncateAtPath(&vol, "/F.TXT", 1), -1);
    }

    // (b) Cyclic subdirectory FAT chain (c_a -> c_b -> c_a).
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 32);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());

        EXPECT_TRUE(ExfatMkdir(&vol, "/CYC"));
        DirEntry cyc{};
        REQUIRE(ExfatFindByPath(&vol, "/CYC", &cyc));
        const u32 ca = cyc.first_cluster;
        const u32 cb = ca + 1u;
        RawSetBitmap(lay, cb, true);
        RawWriteFat(lay, ca, cb);
        RawWriteFat(lay, cb, ca); // 2-cluster cycle!
        // Fill both clusters with dummy active 0x83 entries so cursor traverses the cycle.
        for (u32 c : {ca, cb})
        {
            for (u32 s = 0; s < 16u; ++s)
                g_disks[lay.handle].bytes[ClusterByteOffset(lay, c) + s * 32u] = 0x83u;
        }
        // The media changed behind the mounted driver, which caches a FAT sector.
        ExfatRefreshVolume(probed.value());

        const u32 used_before = RawCountUsedBitmapBits(lay);
        DirEntry out[4] = {};
        EXPECT_EQ(ExfatListDir(&vol, "/CYC", out, 4), -1);
        EXPECT_FALSE(ExfatFindByPath(&vol, "/CYC/ANY.TXT", &out[0]));
        EXPECT_FALSE(ExfatMkdir(&vol, "/CYC/CHILD"));
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/CYC/FILE.TXT", "x", 1), -1);
        EXPECT_EQ(RawCountUsedBitmapBits(lay), used_before); // 0 leaked bitmap bits!
    }

    // (c) Cyclic directory graph: SUB/LOOP points back to SUB's cluster (or root).
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 32);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());

        EXPECT_TRUE(ExfatMkdir(&vol, "/SUB"));
        DirEntry sub{};
        REQUIRE(ExfatFindByPath(&vol, "/SUB", &sub));
        // Plant LOOP inside SUB pointing back to SUB's own cluster, and ROOTLOOP pointing to root.
        HandPlantShortDirent(lay, ClusterByteOffset(lay, sub.first_cluster) + 0u, "LOOP", kAttrDirectory, 0x01u,
                             sub.first_cluster, 512u, 512u);
        HandPlantShortDirent(lay, ClusterByteOffset(lay, sub.first_cluster) + 96u, "ROOTLOOP", kAttrDirectory, 0x01u,
                             lay.root_cluster, 512u, 512u);

        DirEntry de{};
        EXPECT_FALSE(ExfatFindByPath(&vol, "/SUB/LOOP/ANY.TXT", &de));
        EXPECT_FALSE(ExfatMkdir(&vol, "/SUB/LOOP/NEW"));
        EXPECT_FALSE(ExfatFindByPath(&vol, "/SUB/ROOTLOOP/SUB", &de));
        EXPECT_FALSE(ExfatMkdir(&vol, "/SUB/ROOTLOOP/NEW"));
    }

    // (d) Full-disk ExfatMkdir rollback with 0 leaked bitmap bits:
    //     both when 0 clusters remain AND when 1 cluster remains while parent must grow!
    {
        ResetDisks();
        // 8 clusters: c2 (bitmap), c3 (root), c4..c9 (6 free).
        const ExfatLayout lay = BuildExfatDisk(9, 0, 8);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());

        // Fill root c3 completely (1 bitmap + 5 * 3 = 16 slots; uses c4..c8).
        // Exactly 1 free cluster remains (cluster 9)!
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/F1.TXT", "1", 1), 1);
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/F2.TXT", "2", 1), 1);
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/F3.TXT", "3", 1), 1);
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/F4.TXT", "4", 1), 1);
        EXPECT_EQ(ExfatCreateAtPath(&vol, "/F5.TXT", "5", 1), 1);
        EXPECT_FALSE(RawTestBitmap(lay, 9));
        EXPECT_EQ(RawReadFat(lay, 9), 0u);
        EXPECT_EQ(RawReadFat(lay, lay.root_cluster), 0xFFFFFFFFu);

        // ExfatMkdir("/OVERFLOW") needs 1 cluster for new dir + 1 cluster to grow root = 2 > 1 free!
        // Must fail AND roll back cluster 9 cleanly (0 leaked bitmap bits, 0 leaked FAT)!
        EXPECT_FALSE(ExfatMkdir(&vol, "/OVERFLOW"));
        EXPECT_FALSE(RawTestBitmap(lay, 9));
        EXPECT_EQ(RawReadFat(lay, 9), 0u);
        EXPECT_EQ(RawReadFat(lay, lay.root_cluster), 0xFFFFFFFFu);
        EXPECT_TRUE(AuditRawDirStream(lay, lay.root_cluster).all_checksums_valid);

        // Same test inside a subdirectory whose parent dir is completely full and 1 cluster remains!
        ResetDisks();
        // 9 clusters: c2 (bm), c3 (root), c4..c10 (7 free).
        const ExfatLayout lay2 = BuildExfatDisk(9, 0, 9);
        auto probed2 = ExfatProbe(lay2.handle);
        REQUIRE(static_cast<bool>(probed2));
        Volume vol2 = *ExfatVolumeByIndex(probed2.value());

        // c4 = /FULLSUB; fill /FULLSUB with 5 files (15 slots, c5..c9 -> leaves 1 slot in c4, 1 free cluster c10).
        EXPECT_TRUE(ExfatMkdir(&vol2, "/FULLSUB"));
        for (u32 i = 0; i < 5u; ++i)
        {
            char p[32];
            std::snprintf(p, sizeof(p), "/FULLSUB/A%u.TXT", i);
            EXPECT_EQ(ExfatCreateAtPath(&vol2, p, "a", 1), 1);
        }
        EXPECT_FALSE(RawTestBitmap(lay2, 10));
        EXPECT_EQ(RawReadFat(lay2, 10), 0u);
        const RawDirentMeta before_meta = FindRawDirentMeta(lay2, lay2.root_cluster, "FULLSUB");
        REQUIRE(before_meta.found);
        EXPECT_EQ(before_meta.data_length, 512u);

        // Needs 1 cluster for SUBCHILD + 1 cluster to grow FULLSUB = 2 > 1 free!
        EXPECT_FALSE(ExfatMkdir(&vol2, "/FULLSUB/SUBCHILD"));
        EXPECT_FALSE(RawTestBitmap(lay2, 10));
        EXPECT_EQ(RawReadFat(lay2, 10), 0u);
        EXPECT_EQ(RawReadFat(lay2, before_meta.first_cluster), 0xFFFFFFFFu);
        const RawDirentMeta after_meta = FindRawDirentMeta(lay2, lay2.root_cluster, "FULLSUB");
        EXPECT_TRUE(after_meta.found);
        EXPECT_TRUE(after_meta.checksum_valid);
        EXPECT_EQ(after_meta.data_length, 512u);
        EXPECT_EQ(after_meta.valid_data_len, 512u);
    }
}

void TestForeignReadOnlyAndUpcaseCollation()
{
    using namespace duetos;
    using namespace duetos::fs::exfat;

    ResetDisks();
    // Build a foreign exFAT disk (non-DuetOS serial) with a compressed Up-case
    // Table (dirent 0x82) and non-ASCII UTF-16LE filenames.
    const ExfatLayout lay = BuildExfatDisk(9, 0, 32, 0x12345678u);
    auto& img = g_disks[lay.handle].bytes;

    // ExfatProbe must refuse foreign volume.
    auto refused = ExfatProbe(lay.handle);
    EXPECT_FALSE(static_cast<bool>(refused));
    EXPECT_EQ(g_owned_region_adds, 0u);

    // Plant compressed Up-case Table in cluster 4 (a..z -> A..Z, é -> É, я -> Я),
    // "café.txt" in cluster 5, "я.txt" in cluster 6.
    constexpr u32 kUpc = 4;
    constexpr u32 kCafe = 5;
    constexpr u32 kCyr = 6;
    auto write_le16 = [&](std::size_t off, u16 v)
    {
        img[off] = static_cast<u8>(v & 0xFFu);
        img[off + 1] = static_cast<u8>((v >> 8) & 0xFFu);
    };
    auto write_le32 = [&](std::size_t off, u32 v)
    {
        for (u32 i = 0; i < 4; ++i)
            img[off + i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
    };
    auto write_le64 = [&](std::size_t off, u64 v)
    {
        for (u32 i = 0; i < 8; ++i)
            img[off + i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
    };

    const std::size_t fat_off = static_cast<std::size_t>(lay.fat_lba) * lay.bps;
    write_le32(fat_off + kUpc * 4u, 0xFFFFFFFFu);
    write_le32(fat_off + kCafe * 4u, 0xFFFFFFFFu);
    write_le32(fat_off + kCyr * 4u, 0xFFFFFFFFu);

    const std::size_t upc_off = ClusterByteOffset(lay, kUpc);
    std::size_t w = 0;
    auto push16 = [&](u16 v)
    {
        write_le16(upc_off + w, v);
        w += 2;
    };
    push16(0xFFFFu);
    push16(0x0061u);
    for (u16 c = 0x0061u; c <= 0x007Au; ++c)
        push16(static_cast<u16>(c - 32u));
    push16(0xFFFFu);
    push16(0x006Eu);
    push16(0x00C9u); // é -> É
    push16(0xFFFFu);
    push16(0x0365u);
    push16(0x042Fu); // я -> Я
    u32 upc_sum = 0;
    for (std::size_t i = 0; i < w; ++i)
        upc_sum = (((upc_sum & 1u) ? 0x80000000u : 0u) | (upc_sum >> 1)) + static_cast<u32>(img[upc_off + i]);

    const char* cafe_payload = "foreign-cafe!";
    std::memcpy(img.data() + ClusterByteOffset(lay, kCafe), cafe_payload, 13);
    const char* cyr_payload = "cyrillic!";
    std::memcpy(img.data() + ClusterByteOffset(lay, kCyr), cyr_payload, 9);

    const std::size_t root_off = ClusterByteOffset(lay, lay.root_cluster);
    // Slot 1: 0x82 Up-case Table dirent
    img[root_off + 32u] = kDirEntryUpcaseTable;
    write_le32(root_off + 32u + 0x04u, upc_sum);
    write_le32(root_off + 32u + 0x14u, kUpc);
    write_le64(root_off + 32u + 0x18u, static_cast<u64>(w));

    auto plant_u16 = [&](u32 slot_idx, const std::vector<u16>& units, u32 cluster, u64 size)
    {
        const std::size_t base = root_off + static_cast<std::size_t>(slot_idx) * 32u;
        std::memset(img.data() + base, 0, 96);
        img[base + 0] = kDirEntryFile;
        img[base + 1] = 2u;
        img[base + 4] = 0x20u;
        img[base + 32 + 0] = kDirEntryStreamExt;
        img[base + 32 + 1] = 0x01u;
        img[base + 32 + 3] = static_cast<u8>(units.size());
        write_le64(base + 32 + 0x08u, size);
        write_le32(base + 32 + 0x14u, cluster);
        write_le64(base + 32 + 0x18u, size);
        img[base + 64 + 0] = kDirEntryFileName;
        for (std::size_t i = 0; i < units.size(); ++i)
            write_le16(base + 64 + 2 + i * 2, units[i]);
        write_le16(base + 2, ExfatComputeSetChecksum(img.data() + base, 3u));
    };
    plant_u16(2, {'c', 'a', 'f', 0x00E9u, '.', 't', 'x', 't'}, kCafe, 13);
    plant_u16(5, {0x044Fu, '.', 't', 'x', 't'}, kCyr, 9);

    u32 ro_idx = 0;
    REQUIRE(ExfatMountForeignReadOnly(lay.handle, &ro_idx));
    EXPECT_TRUE(ro_idx >= 1u); // NEVER slot 0!
    EXPECT_EQ(g_owned_region_adds, 0u);
    const Volume* fvol = ExfatVolumeByIndex(ro_idx);
    REQUIRE(fvol != nullptr);
    EXPECT_TRUE(ExfatVolumeIsReadOnly(fvol));
    EXPECT_TRUE(fvol->upcase_table != nullptr && fvol->upcase_table->valid);

    // Non-ASCII case-insensitive lookups using loaded Up-case Table:
    DirEntry de{};
    EXPECT_TRUE(ExfatFindByPath(fvol, "/CAF\xC3\x89.TXT", &de));
    EXPECT_EQ(de.size_bytes, 13u);
    u8 buf[32] = {};
    EXPECT_EQ(ExfatReadAt(fvol, &de, 0, buf, 13), 13);
    EXPECT_EQ(std::memcmp(buf, cafe_payload, 13), 0);

    EXPECT_TRUE(ExfatFindByPath(fvol, "/\xD0\xAF.TXT", &de));
    EXPECT_EQ(de.size_bytes, 9u);
    EXPECT_EQ(ExfatReadAt(fvol, &de, 0, buf, 9), 9);
    EXPECT_EQ(std::memcmp(buf, cyr_payload, 9), 0);

    // Listing works on foreign RO volume.
    DirEntry list[8]{};
    EXPECT_EQ(ExfatListDir(fvol, "/", list, 8), 2);

    // All mutating APIs fail closed on foreign RO volume.
    Volume fmut = *fvol;
    EXPECT_EQ(ExfatWriteInPlace(&fmut, &de, 0, "X", 1), -1);
    EXPECT_EQ(ExfatCreateInRoot(&fmut, "W.TXT", "a", 1), -1);
    EXPECT_EQ(ExfatAppendInRoot(&fmut, "W.TXT", "a", 1), -1);
    EXPECT_EQ(ExfatTruncateInRoot(&fmut, "W.TXT", 0), -1);
    EXPECT_FALSE(ExfatMkdir(&fmut, "/DIR"));
    EXPECT_EQ(ExfatCreateAtPath(&fmut, "/W.TXT", "a", 1), -1);
    EXPECT_EQ(ExfatAppendAtPath(&fmut, "/W.TXT", "a", 1), -1);
    EXPECT_EQ(ExfatTruncateAtPath(&fmut, "/W.TXT", 0), -1);

    // Corrupt upcase checksum must fall back cleanly to ASCII folding (non-ASCII
    // uppercase query misses, ASCII query still works).
    EXPECT_TRUE(ExfatForgetVolume(lay.handle));
    write_le32(root_off + 32u + 0x04u, upc_sum ^ 0xDEADBEEFu);
    u32 ro_idx2 = 0;
    REQUIRE(ExfatMountForeignReadOnly(lay.handle, &ro_idx2));
    const Volume* fvol2 = ExfatVolumeByIndex(ro_idx2);
    REQUIRE(fvol2 != nullptr);
    EXPECT_TRUE(fvol2->upcase_table == nullptr);
    EXPECT_FALSE(ExfatFindByPath(fvol2, "/CAF\xC3\x89.TXT", &de));
    EXPECT_TRUE(ExfatFindByPath(fvol2, "/CAF\xC3\xA9.TXT", &de));
}

// A foreign read-only mount of the block handle that also backs the RW system
// volume (slot 0) is torn down by slot, never by handle: the by-handle forget
// scans from slot 0 and would retract the system volume instead. Mirrors
// TestForeignForgetLeavesSystemSlot in test_system_volume_w2r.cpp.
void TestForeignForgetLeavesSystemSlot()
{
    using namespace duetos;
    using namespace duetos::fs::exfat;

    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 32);
    auto p0 = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(p0));
    EXPECT_EQ(p0.value(), 0u);
    const Volume* sys = ExfatVolumeByIndex(0u);
    REQUIRE(sys != nullptr);
    EXPECT_FALSE(ExfatVolumeIsReadOnly(sys));

    u32 k = 99u;
    u64 epoch = 0;
    REQUIRE(ExfatMountForeignReadOnly(lay.handle, &k, &epoch));
    EXPECT_TRUE(k >= 1u);
    const Volume* ro = ExfatVolumeByIndex(k);
    REQUIRE(ro != nullptr);
    EXPECT_TRUE(ExfatVolumeIsReadOnly(ro));

    // A second, writable (non-read_only) volume at a slot other than 0 and k.
    const ExfatLayout lay2 = BuildExfatDisk(9, 0, 32);
    auto p2 = ExfatProbe(lay2.handle);
    REQUIRE(static_cast<bool>(p2));
    const u32 rw = p2.value();
    EXPECT_TRUE(rw >= 1u && rw != k);
    const Volume* rwv = ExfatVolumeByIndex(rw);
    REQUIRE(rwv != nullptr);
    EXPECT_FALSE(ExfatVolumeIsReadOnly(rwv));

    // The release refuses slot 0 (RW), a non-read_only slot, a free slot, an
    // out-of-range index and another mount's epoch.
    EXPECT_FALSE(ExfatReleaseForeignVolume(0u, ExfatVolumeEpoch(0u)));
    EXPECT_FALSE(ExfatReleaseForeignVolume(rw, ExfatVolumeEpoch(rw)));
    EXPECT_FALSE(ExfatReleaseForeignVolume(rw + 1u, epoch));
    EXPECT_FALSE(ExfatReleaseForeignVolume(1000u, epoch));
    EXPECT_FALSE(ExfatReleaseForeignVolume(k, epoch + 1u));
    EXPECT_FALSE(ExfatReleaseForeignVolume(k, 0u));
    EXPECT_TRUE(ExfatVolumeByIndex(k) == ro);
    EXPECT_TRUE(ExfatVolumeByIndex(0u) == sys);
    EXPECT_TRUE(ExfatVolumeByIndex(rw) == rwv);

    EXPECT_TRUE(ExfatReleaseForeignVolume(k, epoch));
    EXPECT_TRUE(ExfatVolumeByIndex(k) == nullptr);
    EXPECT_TRUE(ExfatVolumeByIndex(0u) == sys); // slot 0 intact
    EXPECT_FALSE(ExfatVolumeIsReadOnly(sys));
    EXPECT_TRUE(ExfatVolumeByIndex(rw) == rwv);        // other slot intact
    EXPECT_FALSE(ExfatReleaseForeignVolume(k, epoch)); // already gone
}

// A FAT chain that runs into itself (a damaged or hostile card; found by
// fuzz_exfat) must be recognised, not followed to the driver's 65536-step
// bound: every step reads one sector while the volume lock is held.
void TestLoopedChainAppendIsCheap()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 300);
    auto p = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(p));
    Volume* vol = const_cast<Volume*>(ExfatVolumeByIndex(p.value()));
    const std::vector<u8> data(3u * 512u, 0x5A);
    EXPECT_EQ(ExfatCreateAtPath(vol, "/LOOP.BIN", data.data(), data.size()), static_cast<i64>(data.size()));
    DirEntry e{};
    REQUIRE(ExfatFindByPath(vol, "/LOOP.BIN", &e));
    const std::vector<u32> chain = RawFatChain(lay, e.first_cluster);
    REQUIRE(chain.size() == 3u);

    // Last -> last (length 1), last -> second (a tail before the loop), and
    // last -> first. The driver keeps one FAT sector, so only a loop with
    // entries in two of them reads the disk at every pass: last -> far -> second.
    const u32 far = 200u; // 128 entries a sector: far is in the second one
    REQUIRE(chain[0] < 128u && chain[1] < 128u && chain[2] < 128u);
    RawWriteFat(lay, far, chain[1]);
    RawSetBitmap(lay, far, true);
    for (const u32 target : {chain[2], chain[1], chain[0], far})
    {
        RawWriteFat(lay, chain[2], target);
        ExfatRefreshVolume(p.value()); // the disk was changed behind the driver
        const std::vector<u8> before = g_disks[lay.handle].bytes;
        g_disks[lay.handle].read_calls = 0;
        EXPECT_TRUE(ExfatAppendAtPath(vol, "/LOOP.BIN", "more", 4) < 0);
        EXPECT_TRUE(g_disks[lay.handle].read_calls < 256u);
        EXPECT_TRUE(g_disks[lay.handle].bytes == before);
    }

    RawWriteFat(lay, chain[2], 0xFFFFFFFFu);
    ExfatRefreshVolume(p.value());
    EXPECT_EQ(ExfatAppendAtPath(vol, "/LOOP.BIN", "more", 4), 4);
}

} // namespace

int main()
{
    TestNestedSubdirsFourLevelsDeep();
    TestLongFilenamesInsideSubdir();
    TestSubdirNonContiguousGrowthAndParentStreamUpdate();
    TestPreExistingNoFatChainSubdirReadAndGrow();
    TestListDirBehavior();
    TestHostileCasesAndRollback();
    TestForeignReadOnlyAndUpcaseCollation();
    TestForeignForgetLeavesSystemSlot();
    TestLoopedChainAppendIsCheap();
    return ::duetos_host_test::finish_main("exfat_subdirs");
}

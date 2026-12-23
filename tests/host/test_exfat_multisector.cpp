// Hosted end-to-end tests for kernel/fs/exfat.h + kernel/fs/exfat.cpp
// + kernel/fs/exfat_rust/src/lib.rs (multi-sector dirent sets + multi-cluster
// root directory).
//
// Exercises both the pure slot-addressing/checksum helpers in exfat.h and the
// production exfat.cpp + duetos_exfat Rust parser against writable in-memory
// RAM block devices:
//   1. Pure helpers: ExfatDirentSetSlotCount, ExfatResolveSlotCoords,
//      ExfatSpanSectorCount, ExfatComputeSetChecksum, ExfatComputeNameHash.
//   2. Sector-boundary straddling dirent sets inside a multi-sector cluster
//      (512 B / 2 spc): File(0x85) at end of sector 0 + StreamExt(0xC0) &
//      FileName(0xC1) in sector 1, plus File+StreamExt in sector 0 & FileName
//      in sector 1; create/append/truncate + raw on-disk SetChecksum audit.
//   3. Long filenames (>210 chars up to spec-max 255 chars = 19 slots = 608 B
//      > 512 B sector), spanning 3 non-contiguous clusters on 512 B / 1 spc,
//      with full create/find/read/append/truncate + raw checksum verification.
//   4. Multi-cluster root directory growth across 7+ non-contiguous clusters
//      (36 files, exceeding kMaxDirEntries = 32), bitmap & FAT chain checks,
//      and duplicate detection + append/truncate beyond the snapshot cap.
//   5. Deleted interior slot reuse across a cluster boundary without growing
//      the root chain or disturbing live neighbors.
//   6. Hostile & safety regressions: cyclic root FAT chain, OOB FAT cluster,
//      truncated dirent set at EOC, full-disk root growth rollback, read-only
//      block device enforcement, and foreign volume serial rejection.

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/exfat.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "volatile_cache_model.h"

// RED build only: HEAD block.h predates kBlockFlushUnsupported. Qualified lookup
// prefers block.h's direct declaration, so this is inert once it exists.
#ifndef DUETOS_FLUSH_RESULT_FALLBACK_DEFINED
#define DUETOS_FLUSH_RESULT_FALLBACK_DEFINED
namespace duetos::drivers::storage
{
namespace flush_result_fallback
{
inline constexpr i32 kBlockFlushUnsupported = 1;
} // namespace flush_result_fallback
using namespace flush_result_fallback;
} // namespace duetos::drivers::storage
#endif

#include <cstdio>
#include <cstring>
#include <functional>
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
};

constexpr duetos::u32 kMaxTestDisks = 4;
RamDisk g_disks[kMaxTestDisks];
duetos::u32 g_disk_count = 0;

// Volatile write-cache model for one disk (volatile_cache_model.h): while
// g_vcache.on, writes to g_vcache_handle land in the cache, reads overlay
// it, a flush commits it. g_write_budget >= 0 = writes still allowed before
// the power cut (then writes and flushes fail); g_write_calls counts writes.
vcm::Cache g_vcache;
duetos::u32 g_vcache_handle = 0xFFFFFFFFu;
long g_write_budget = -1;
duetos::u64 g_write_calls = 0;
bool g_flush_unsupported = false; // BlockDeviceFlush reports kBlockFlushUnsupported
int g_no_flush_warns = 0;
// Fault injection, counted from when the test arms it: the Nth flush fails
// (-1); the Nth write is applied but reports failure (a timed-out write that
// still reached the media).
long g_fail_flush_at = -1;
long g_flushes_seen = 0;
long g_land_fail_write_at = -1;
long g_writes_seen = 0;
// Run I/O tests: read commands issued, a per-command sector limit (a
// controller with a small transfer limit refuses longer ones; 0 = none) and
// one LBA that fails every read / write covering it.
duetos::u64 g_read_calls = 0;
duetos::u32 g_max_cmd_sectors = 0;
duetos::u64 g_bad_read_lba = ~0ull;
duetos::u64 g_bad_write_lba = ~0ull;

void ResetDisks()
{
    g_max_cmd_sectors = 0;
    g_bad_read_lba = ~0ull;
    g_bad_write_lba = ~0ull;
    for (duetos::u32 i = 0; i < kMaxTestDisks; ++i)
    {
        g_disks[i].bytes.clear();
        g_disks[i].sector_size = 512;
        g_disks[i].sector_count = 0;
        g_disks[i].writable = true;
        g_disks[i].flush_count = 0;
    }
    g_disk_count = 0;
    g_vcache.on = false;
    g_vcache.Clear();
    g_write_budget = -1;
    g_fail_flush_at = -1;
    g_flushes_seen = 0;
    g_land_fail_write_at = -1;
    g_writes_seen = 0;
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
    return "ramexfat-host";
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
    const RamDisk& d = g_disks[handle];
    if (lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    ++g_read_calls;
    if (g_max_cmd_sectors != 0 && count > g_max_cmd_sectors)
        return -1;
    if (g_bad_read_lba >= lba && g_bad_read_lba - lba < count)
        return -1;
    const std::size_t off = static_cast<std::size_t>(lba * d.sector_size);
    const std::size_t len = static_cast<std::size_t>(static_cast<u64>(count) * d.sector_size);
    std::memcpy(buf, d.bytes.data() + off, len);
    if (handle == g_vcache_handle)
    {
        for (u32 i = 0; i < count; ++i)
        {
            if (const u8* cached = g_vcache.Newest(lba + i))
                std::memcpy(static_cast<u8*>(buf) + static_cast<std::size_t>(i) * d.sector_size, cached, d.sector_size);
        }
    }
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
    if (handle == g_vcache_handle && g_write_budget == 0)
        return -1;
    if (handle == g_vcache_handle && g_write_budget > 0)
        --g_write_budget;
    ++g_write_calls;
    if (g_max_cmd_sectors != 0 && count > g_max_cmd_sectors)
        return -1;
    if (g_bad_write_lba >= lba && g_bad_write_lba - lba < count)
        return -1;
    if (handle == g_vcache_handle && g_vcache.on)
    {
        g_vcache.sector_bytes = d.sector_size;
        for (u32 i = 0; i < count; ++i)
            g_vcache.Write(lba + i, static_cast<const u8*>(buf) + static_cast<std::size_t>(i) * d.sector_size);
        return 0;
    }
    const std::size_t off = static_cast<std::size_t>(lba * d.sector_size);
    const std::size_t len = static_cast<std::size_t>(static_cast<u64>(count) * d.sector_size);
    std::memcpy(d.bytes.data() + off, buf, len);
    if (g_land_fail_write_at >= 0 && g_writes_seen++ == g_land_fail_write_at)
        return -1;
    return 0;
}

i32 BlockDeviceFlush(u32 handle)
{
    if (handle >= g_disk_count)
        return -1;
    if (handle == g_vcache_handle && g_write_budget == 0)
        return -1;
    if (g_flush_unsupported)
        return ::duetos::drivers::storage::kBlockFlushUnsupported;
    if (g_fail_flush_at >= 0 && g_flushes_seen++ == g_fail_flush_at)
        return -1;
    ++g_disks[handle].flush_count;
    if (handle == g_vcache_handle)
    {
        RamDisk& d = g_disks[handle];
        for (const auto& [lba, versions] : g_vcache.dirty)
            std::memcpy(d.bytes.data() + static_cast<std::size_t>(lba * d.sector_size), versions.back().bytes.data(),
                        d.sector_size);
        g_vcache.Clear();
    }
    return 0;
}

void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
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
void Log(LogLevel level, const char*, const char* msg, const char*, u32)
{
    if (level == LogLevel::Warn && msg != nullptr && std::strstr(msg, "no flush support") != nullptr)
        ++g_no_flush_warns;
}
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

// ---------------------------------------------------------------------------
// Synthetic exFAT volume builder & raw on-disk auditor
// ---------------------------------------------------------------------------

namespace
{

using namespace duetos;
using namespace duetos::fs::exfat;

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
    // VBR at LBA 0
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

    // FAT
    u8* fat = d.bytes.data() + static_cast<std::size_t>(lay.fat_lba) * lay.bps;
    StoreLe32(fat + 0 * 4, 0xFFFFFFF8u);
    StoreLe32(fat + 1 * 4, 0xFFFFFFFFu);
    StoreLe32(fat + lay.bitmap_cluster * 4, 0xFFFFFFFFu);
    StoreLe32(fat + lay.root_cluster * 4, 0xFFFFFFFFu);

    // Allocation bitmap at bitmap_cluster (clusters 2 and 3 used)
    const std::size_t bm_off = static_cast<std::size_t>(lay.heap_lba + (lay.bitmap_cluster - 2u) * lay.spc) * lay.bps;
    d.bytes[bm_off] = static_cast<u8>((1u << 0) | (1u << 1));

    // Root directory cluster 3: Allocation-Bitmap dirent at slot 0
    const std::size_t root_off = static_cast<std::size_t>(lay.heap_lba + (lay.root_cluster - 2u) * lay.spc) * lay.bps;
    u8* bm_ent = d.bytes.data() + root_off;
    bm_ent[0] = 0x81;
    StoreLe32(bm_ent + 0x14, lay.bitmap_cluster);
    StoreLe64(bm_ent + 0x18, (static_cast<u64>(cluster_count) + 7u) / 8u);
    return lay;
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
    const std::size_t bm_off = static_cast<std::size_t>(lay.heap_lba + (lay.bitmap_cluster - 2u) * lay.spc) * lay.bps;
    const u32 bit = cluster - 2u;
    return (g_disks[lay.handle].bytes[bm_off + bit / 8u] & static_cast<u8>(1u << (bit % 8u))) != 0;
}

std::vector<u32> RawRootChain(const ExfatLayout& lay)
{
    std::vector<u32> chain;
    u32 cur = lay.root_cluster;
    for (u32 i = 0; i < 256u && cur >= 2u && cur < 0xFFFFFFF7u; ++i)
    {
        chain.push_back(cur);
        cur = RawReadFat(lay, cur);
    }
    return chain;
}

// Read the entire raw logical root-directory byte stream following the FAT chain.
std::vector<u8> RawReadRootStream(const ExfatLayout& lay)
{
    std::vector<u8> out;
    const std::size_t cb = static_cast<std::size_t>(lay.bps) * lay.spc;
    for (u32 c : RawRootChain(lay))
    {
        const std::size_t off = static_cast<std::size_t>(lay.heap_lba + (c - 2u) * lay.spc) * lay.bps;
        out.insert(out.end(), g_disks[lay.handle].bytes.begin() + static_cast<std::ptrdiff_t>(off),
                   g_disks[lay.handle].bytes.begin() + static_cast<std::ptrdiff_t>(off + cb));
    }
    return out;
}

// Independently audit EVERY active File (0x85) dirent set in the raw root
// directory stream: verifies SetChecksum (exFAT spec §6.3.3), NameHash
// (exFAT spec §7.4.1), StreamExt + FileName types, and returns the count of
// valid active File dirent sets found.
struct RootStreamAudit
{
    bool all_checksums_valid = true;
    bool all_name_hashes_valid = true;
    u32 active_files = 0;
    u32 sets_crossing_sector = 0;
    u32 sets_crossing_cluster = 0;
};

RootStreamAudit AuditRawRootStream(const ExfatLayout& lay)
{
    RootStreamAudit res{};
    const std::vector<u8> stream = RawReadRootStream(lay);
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
        const u16 stored_chk = LoadLe16(set + 2u);
        const u16 calc_chk = ExfatComputeSetChecksum(set, count);
        if (stored_chk != calc_chk)
            res.all_checksums_valid = false;

        // Verify NameHash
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

        ++res.active_files;
        idx += count;
    }
    return res;
}

// ---------------------------------------------------------------------------
// Test 1: Pure helpers in exfat.h
// ---------------------------------------------------------------------------

void TestPureSlotAndChecksumHelpers()
{
    // ExfatDirentSetSlotCount
    EXPECT_EQ(ExfatDirentSetSlotCount(0), 0u);
    EXPECT_EQ(ExfatDirentSetSlotCount(1), 3u);
    EXPECT_EQ(ExfatDirentSetSlotCount(15), 3u);
    EXPECT_EQ(ExfatDirentSetSlotCount(16), 4u);
    EXPECT_EQ(ExfatDirentSetSlotCount(30), 4u);
    EXPECT_EQ(ExfatDirentSetSlotCount(31), 5u);
    EXPECT_EQ(ExfatDirentSetSlotCount(210), 16u); // exact 512-byte sector
    EXPECT_EQ(ExfatDirentSetSlotCount(211), 17u); // > 1 512-byte sector
    EXPECT_EQ(ExfatDirentSetSlotCount(220), 17u);
    EXPECT_EQ(ExfatDirentSetSlotCount(255), 19u); // max 608 bytes
    EXPECT_EQ(ExfatDirentSetSlotCount(256), 0u);

    // ExfatResolveSlotCoords
    ExfatSlotCoords c{};
    EXPECT_FALSE(ExfatResolveSlotCoords(0, 512, 1, nullptr));
    EXPECT_FALSE(ExfatResolveSlotCoords(0, 256, 1, &c));
    EXPECT_FALSE(ExfatResolveSlotCoords(0, 520, 1, &c));
    EXPECT_FALSE(ExfatResolveSlotCoords(0, 512, 0, &c));

    // 512 B / 1 spc = 16 slots per cluster
    EXPECT_TRUE(ExfatResolveSlotCoords(15, 512, 1, &c));
    EXPECT_EQ(c.cluster_index, 0u);
    EXPECT_EQ(c.sector_in_cluster, 0u);
    EXPECT_EQ(c.offset_in_sector, 480u);

    EXPECT_TRUE(ExfatResolveSlotCoords(16, 512, 1, &c));
    EXPECT_EQ(c.cluster_index, 1u);
    EXPECT_EQ(c.sector_in_cluster, 0u);
    EXPECT_EQ(c.offset_in_sector, 0u);

    // 512 B / 4 spc = 64 slots per cluster
    EXPECT_TRUE(ExfatResolveSlotCoords(64 + 16 + 5, 512, 4, &c));
    EXPECT_EQ(c.cluster_index, 1u);
    EXPECT_EQ(c.sector_in_cluster, 1u);
    EXPECT_EQ(c.offset_in_sector, 160u);

    // 4096 B / 1 spc = 128 slots per cluster
    EXPECT_TRUE(ExfatResolveSlotCoords(129, 4096, 1, &c));
    EXPECT_EQ(c.cluster_index, 1u);
    EXPECT_EQ(c.sector_in_cluster, 0u);
    EXPECT_EQ(c.offset_in_sector, 32u);

    // ExfatSpanSectorCount
    EXPECT_EQ(ExfatSpanSectorCount(0, 0, 512), 0u);
    EXPECT_EQ(ExfatSpanSectorCount(0, 3, 256), 0u);
    EXPECT_EQ(ExfatSpanSectorCount(~u64(0) - 2u, 5, 512), 0u);
    EXPECT_EQ(ExfatSpanSectorCount(0, 16, 512), 1u);
    EXPECT_EQ(ExfatSpanSectorCount(15, 3, 512), 2u);  // straddles 2 sectors
    EXPECT_EQ(ExfatSpanSectorCount(0, 19, 512), 2u);  // 608 B aligned -> 2 sectors
    EXPECT_EQ(ExfatSpanSectorCount(15, 19, 512), 3u); // 1 + 16 + 2 -> 3 sectors!

    // ExfatComputeSetChecksum skips bytes 2..3
    u8 set[96] = {};
    set[0] = kDirEntryFile;
    set[1] = 2;
    set[32] = kDirEntryStreamExt;
    set[64] = kDirEntryFileName;
    set[66] = 'A';
    const u16 chk1 = ExfatComputeSetChecksum(set, 3);
    set[2] = 0xAA;
    set[3] = 0x55;
    EXPECT_EQ(ExfatComputeSetChecksum(set, 3), chk1);
    EXPECT_EQ(ExfatComputeSetChecksum(nullptr, 3), 0u);
    EXPECT_EQ(ExfatComputeSetChecksum(set, 0), 0u);
    EXPECT_EQ(ExfatComputeSetChecksum(set, kMaxDirentSetSlots + 1u), 0u);

    // ExfatComputeNameHash is case-insensitive on ASCII a-z
    const u16 lo_name[] = {'h', 'e', 'l', 'l', 'o', '.', 't', 'x', 't'};
    const u16 hi_name[] = {'H', 'E', 'L', 'L', 'O', '.', 'T', 'X', 'T'};
    EXPECT_EQ(ExfatComputeNameHash(lo_name, 9), ExfatComputeNameHash(hi_name, 9));
}

// ---------------------------------------------------------------------------
// Test 2: Dirent sets straddling a 512 B sector boundary inside a 2-spc cluster
// ---------------------------------------------------------------------------

void TestStraddlingDirentSetMultiSectorCluster()
{
    ResetDisks();
    // 512 B sectors, 2 sectors/cluster (1024 B clusters = 32 slots/cluster)
    const ExfatLayout lay = BuildExfatDisk(9, 1, 64);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    // Slot 0 = bitmap. Add 14 slots (4 + 4 + 3 + 3) so slot 15 (byte 480 of
    // sector 0) is the next free slot.
    EXPECT_EQ(ExfatCreateInRoot(&vol, "PAD_16_CHAR_01.X", "a", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "PAD_16_CHAR_02.X", "b", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "PAD01.TXT", "c", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "PAD02.TXT", "d", 1), 1);

    // SPLIT_FS.TXT -> File(0x85) at sector 0 offset 480, StreamExt(0xC0) at
    // sector 1 offset 0, FileName(0xC1) at sector 1 offset 32.
    const char* init_data = "sector-boundary-straddle-payload";
    const u64 init_len = std::strlen(init_data);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "SPLIT_FS.TXT", init_data, init_len), static_cast<i64>(init_len));

    // Confirm raw layout on disk: sector 0 offset 480 == 0x85, sector 1 offset 0 == 0xC0
    const std::size_t root_off = static_cast<std::size_t>(lay.heap_lba + (lay.root_cluster - 2u) * lay.spc) * lay.bps;
    EXPECT_EQ(g_disks[lay.handle].bytes[root_off + 480u], kDirEntryFile);
    EXPECT_EQ(g_disks[lay.handle].bytes[root_off + 512u], kDirEntryStreamExt);
    EXPECT_EQ(g_disks[lay.handle].bytes[root_off + 544u], kDirEntryFileName);

    // Audit checksum after create
    RootStreamAudit a1 = AuditRawRootStream(lay);
    EXPECT_TRUE(a1.all_checksums_valid);
    EXPECT_TRUE(a1.all_name_hashes_valid);
    EXPECT_EQ(a1.sets_crossing_sector, 1u);
    EXPECT_EQ(a1.sets_crossing_cluster, 0u);

    // Append > 1 cluster (1200 bytes) to force multi-cluster data growth +
    // cross-sector PatchStreamSize (updates StreamExt in sec 1 and SetChecksum in sec 0).
    std::vector<u8> append_buf(1200);
    for (std::size_t i = 0; i < append_buf.size(); ++i)
        append_buf[i] = static_cast<u8>('A' + (i % 26));
    EXPECT_EQ(ExfatAppendInRoot(&vol, "SPLIT_FS.TXT", append_buf.data(), append_buf.size()),
              static_cast<i64>(append_buf.size()));

    const DirEntry* e = ExfatFindInRoot(&vol, "SPLIT_FS.TXT");
    REQUIRE(e != nullptr);
    EXPECT_EQ(e->size_bytes, init_len + append_buf.size());

    std::vector<u8> readback(e->size_bytes, 0);
    EXPECT_EQ(ExfatReadAt(&vol, e, 0, readback.data(), readback.size()), static_cast<i64>(readback.size()));
    EXPECT_EQ(std::memcmp(readback.data(), init_data, init_len), 0);
    EXPECT_EQ(std::memcmp(readback.data() + init_len, append_buf.data(), append_buf.size()), 0);

    RootStreamAudit a2 = AuditRawRootStream(lay);
    EXPECT_TRUE(a2.all_checksums_valid);
    EXPECT_TRUE(a2.all_name_hashes_valid);

    // Truncate down to 15 bytes, then to 0, then grow via truncate to 40 bytes,
    // verifying SetChecksum + readback every step.
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "SPLIT_FS.TXT", 15), 15);
    EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    e = ExfatFindInRoot(&vol, "SPLIT_FS.TXT");
    REQUIRE(e != nullptr);
    EXPECT_EQ(e->size_bytes, 15u);
    u8 small[40] = {};
    EXPECT_EQ(ExfatReadAt(&vol, e, 0, small, 15), 15);
    EXPECT_EQ(std::memcmp(small, init_data, 15), 0);

    EXPECT_EQ(ExfatTruncateInRoot(&vol, "SPLIT_FS.TXT", 0), 0);
    EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    e = ExfatFindInRoot(&vol, "SPLIT_FS.TXT");
    REQUIRE(e != nullptr);
    EXPECT_EQ(e->size_bytes, 0u);
    EXPECT_EQ(e->first_cluster, 0u);

    EXPECT_EQ(ExfatTruncateInRoot(&vol, "SPLIT_FS.TXT", 40), 40);
    EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    e = ExfatFindInRoot(&vol, "SPLIT_FS.TXT");
    REQUIRE(e != nullptr);
    EXPECT_EQ(e->size_bytes, 40u);
    std::memset(small, 0xCC, sizeof(small));
    EXPECT_EQ(ExfatReadAt(&vol, e, 0, small, 40), 40);
    for (u32 i = 0; i < 40u; ++i)
        EXPECT_EQ(small[i], 0u);

    // Fresh ExfatProbe from disk must parse the straddling set identically.
    ExfatResetRegistry();
    auto reprobed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(reprobed));
    const DirEntry* fresh = ExfatFindInRoot(ExfatVolumeByIndex(reprobed.value()), "split_fs.txt");
    REQUIRE(fresh != nullptr);
    EXPECT_EQ(fresh->size_bytes, 40u);
}

// ---------------------------------------------------------------------------
// Test 3: Long filenames (>210 chars up to spec-max 255 chars = 19 slots = 608 B)
// ---------------------------------------------------------------------------

void TestLongFilenamesExceedingOneSector()
{
    ResetDisks();
    // 512 B / 1 spc = 16 slots per cluster.
    const ExfatLayout lay = BuildExfatDisk(9, 0, 96);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    // Reject empty and >255-char filenames.
    EXPECT_EQ(ExfatCreateInRoot(&vol, "", "x", 1), -1);
    std::string too_long(256, 'x');
    EXPECT_EQ(ExfatCreateInRoot(&vol, too_long.c_str(), "x", 1), -1);

    // Pad cluster 0 from slot 1 to slot 14 (4+4+3+3 = 14 slots) so slot 15 is
    // the sole free slot in cluster 0.
    EXPECT_EQ(ExfatCreateInRoot(&vol, "LONGPAD_16_CH_1X", "1", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "LONGPAD_16_CH_2X", "2", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "LP1.TXT", "3", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "LP2.TXT", "4", 1), 1);

    // Max-spec 255-char filename -> 19 slots = 608 bytes!
    // Starting at cluster 0 slot 15, it spans THREE clusters:
    //   1 slot in cluster 0, 16 slots in cluster 1, 2 slots in cluster 2!
    std::string max_name = "MAX255_";
    while (max_name.size() < 251)
        max_name.push_back(static_cast<char>('a' + (max_name.size() % 26)));
    max_name += ".BIN";
    REQUIRE(max_name.size() == 255);

    const char* body255 = "payload-for-255-char-exfat-file";
    const u64 body255_len = std::strlen(body255);
    EXPECT_EQ(ExfatCreateInRoot(&vol, max_name.c_str(), body255, body255_len), static_cast<i64>(body255_len));

    // Also create a 220-char filename (17 slots = 544 bytes > 1 sector).
    std::string name220 = "LONG220_";
    while (name220.size() < 216)
        name220.push_back(static_cast<char>('0' + (name220.size() % 10)));
    name220 += ".TXT";
    REQUIRE(name220.size() == 220);
    EXPECT_EQ(ExfatCreateInRoot(&vol, name220.c_str(), "v220-init", 9), 9);

    // Root directory must have grown across >= 4 clusters.
    const std::vector<u32> chain = RawRootChain(lay);
    EXPECT_TRUE(chain.size() >= 4u);

    // Audit every on-disk SetChecksum and NameHash across all clusters.
    RootStreamAudit aud = AuditRawRootStream(lay);
    EXPECT_TRUE(aud.all_checksums_valid);
    EXPECT_TRUE(aud.all_name_hashes_valid);
    EXPECT_EQ(aud.active_files, 6u);
    EXPECT_TRUE(aud.sets_crossing_cluster >= 2u);

    // Lookup (exact + case-insensitive), read, append, truncate on 255-char file.
    const DirEntry* e255 = ExfatFindInRoot(&vol, max_name.c_str());
    REQUIRE(e255 != nullptr);
    EXPECT_STREQ(e255->name, max_name.c_str());
    EXPECT_EQ(e255->size_bytes, body255_len);

    std::string upper255 = max_name;
    for (char& ch : upper255)
    {
        if (ch >= 'a' && ch <= 'z')
            ch = static_cast<char>(ch - 32);
    }
    EXPECT_TRUE(ExfatFindInRoot(&vol, upper255.c_str()) != nullptr);

    // Append 700 bytes (> 1 cluster) to the 255-char file.
    std::vector<u8> ext(700, 0x5Au);
    EXPECT_EQ(ExfatAppendInRoot(&vol, max_name.c_str(), ext.data(), ext.size()), 700);
    EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);

    e255 = ExfatFindInRoot(&vol, max_name.c_str());
    REQUIRE(e255 != nullptr);
    EXPECT_EQ(e255->size_bytes, body255_len + 700u);
    std::vector<u8> rb(e255->size_bytes, 0);
    EXPECT_EQ(ExfatReadAt(&vol, e255, 0, rb.data(), rb.size()), static_cast<i64>(rb.size()));
    EXPECT_EQ(std::memcmp(rb.data(), body255, body255_len), 0);
    EXPECT_EQ(rb[body255_len], 0x5Au);
    EXPECT_EQ(rb.back(), 0x5Au);

    // Truncate 255-char file down to 12 bytes.
    EXPECT_EQ(ExfatTruncateInRoot(&vol, max_name.c_str(), 12), 12);
    EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    e255 = ExfatFindInRoot(&vol, max_name.c_str());
    REQUIRE(e255 != nullptr);
    EXPECT_EQ(e255->size_bytes, 12u);

    // Verify 220-char file append + truncate + readback.
    EXPECT_EQ(ExfatAppendInRoot(&vol, name220.c_str(), "+more", 5), 5);
    EXPECT_EQ(ExfatTruncateInRoot(&vol, name220.c_str(), 11), 11);
    const DirEntry* e220 = ExfatFindInRoot(&vol, name220.c_str());
    REQUIRE(e220 != nullptr);
    EXPECT_STREQ(e220->name, name220.c_str());
    u8 b220[16] = {};
    EXPECT_EQ(ExfatReadAt(&vol, e220, 0, b220, 11), 11);
    EXPECT_EQ(std::memcmp(b220, "v220-init+m", 11), 0);

    // Fresh ExfatProbe from disk must decode both 255-char and 220-char names intact.
    ExfatResetRegistry();
    auto reprobed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(reprobed));
    const Volume* rv = ExfatVolumeByIndex(reprobed.value());
    REQUIRE(rv != nullptr);
    EXPECT_EQ(rv->root_entry_count, 6u);
    EXPECT_TRUE(ExfatFindInRoot(rv, max_name.c_str()) != nullptr);
    EXPECT_TRUE(ExfatFindInRoot(rv, name220.c_str()) != nullptr);
}

// ---------------------------------------------------------------------------
// Test 4: Multi-cluster root directory growth & operations past kMaxDirEntries
// ---------------------------------------------------------------------------

void TestMultiClusterRootGrowthAndBeyondSnapshotCap()
{
    ResetDisks();
    // 512 B / 1 spc, 128 clusters. Creating 36 files uses ~36 data clusters +
    // 7 root directory clusters (1 + 36*3 = 109 slots -> 7 clusters = 112 slots).
    const ExfatLayout lay = BuildExfatDisk(9, 0, 128);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    for (u32 i = 0; i < 36u; ++i)
    {
        char name[32];
        std::snprintf(name, sizeof(name), "FILE_%02u.TXT", i);
        char content[32];
        std::snprintf(content, sizeof(content), "body-%02u", i);
        const u64 clen = std::strlen(content);
        EXPECT_EQ(ExfatCreateInRoot(&vol, name, content, clen), static_cast<i64>(clen));
    }

    // Root chain must span 7 clusters, non-contiguous (interleaved with data
    // clusters), every root cluster marked used in the bitmap.
    const std::vector<u32> chain = RawRootChain(lay);
    EXPECT_EQ(chain.size(), 7u);
    bool saw_non_contiguous = false;
    for (std::size_t i = 0; i < chain.size(); ++i)
    {
        EXPECT_TRUE(RawTestBitmap(lay, chain[i]));
        if (i > 0 && chain[i] != chain[i - 1] + 1u)
            saw_non_contiguous = true;
    }
    EXPECT_TRUE(saw_non_contiguous);

    // Snapshot is bounded cleanly at kMaxDirEntries (32).
    EXPECT_EQ(vol.root_entry_count, kMaxDirEntries);

    // File #35 lives past kMaxDirEntries: duplicate creation must STILL fail,
    // and append + truncate must STILL locate and patch it on disk!
    EXPECT_EQ(ExfatCreateInRoot(&vol, "FILE_35.TXT", "dup", 3), -1);
    EXPECT_EQ(ExfatAppendInRoot(&vol, "FILE_35.TXT", "-ext", 4), 4);
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "FILE_35.TXT", 5), 5);

    // Every single one of the 36 dirent sets on disk must have valid checksums.
    const RootStreamAudit aud = AuditRawRootStream(lay);
    EXPECT_TRUE(aud.all_checksums_valid);
    EXPECT_TRUE(aud.all_name_hashes_valid);
    EXPECT_EQ(aud.active_files, 36u);
    EXPECT_TRUE(aud.sets_crossing_cluster > 0u);

    // Verify readback of files in cluster 0 (FILE_00) and later cluster (FILE_31).
    const DirEntry* f0 = ExfatFindInRoot(&vol, "FILE_00.TXT");
    const DirEntry* f31 = ExfatFindInRoot(&vol, "FILE_31.TXT");
    REQUIRE(f0 != nullptr);
    REQUIRE(f31 != nullptr);
    u8 buf[16] = {};
    EXPECT_EQ(ExfatReadAt(&vol, f0, 0, buf, f0->size_bytes), 7);
    EXPECT_EQ(std::memcmp(buf, "body-00", 7), 0);
    EXPECT_EQ(ExfatReadAt(&vol, f31, 0, buf, f31->size_bytes), 7);
    EXPECT_EQ(std::memcmp(buf, "body-31", 7), 0);
}

// ---------------------------------------------------------------------------
// Test 5: Deleted interior slot reuse across a cluster boundary
// ---------------------------------------------------------------------------

void TestDeletedInteriorSlotReuseAcrossBoundary()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
    auto probed = ExfatProbe(lay.handle);
    REQUIRE(static_cast<bool>(probed));
    Volume vol = *ExfatVolumeByIndex(probed.value());

    // Fill slots 1..14 of c0, then put VICTIM.TXT straddling c0[15] + c1[0..1],
    // then KEEP.TXT at c1[2..4].
    EXPECT_EQ(ExfatCreateInRoot(&vol, "DEL_PAD_16_CH_1X", "1", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "DEL_PAD_16_CH_2X", "2", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "DP1.TXT", "3", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "DP2.TXT", "4", 1), 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "VICTIM.TXT", "old", 3), 3);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "KEEP.TXT", "alive!", 6), 6);

    const std::vector<u32> chain_before = RawRootChain(lay);
    REQUIRE(chain_before.size() == 2u);
    const u32 c0 = chain_before[0];
    const u32 c1 = chain_before[1];

    // Mark VICTIM.TXT's 3 slots (c0[15], c1[0], c1[1]) as deleted (clear bit 7).
    const std::size_t off_c0 = static_cast<std::size_t>(lay.heap_lba + (c0 - 2u) * lay.spc) * lay.bps;
    const std::size_t off_c1 = static_cast<std::size_t>(lay.heap_lba + (c1 - 2u) * lay.spc) * lay.bps;
    g_disks[lay.handle].bytes[off_c0 + 480u] &= 0x7Fu;
    g_disks[lay.handle].bytes[off_c1 + 0u] &= 0x7Fu;
    g_disks[lay.handle].bytes[off_c1 + 32u] &= 0x7Fu;

    ExfatRefreshVolume(probed.value());
    vol = *ExfatVolumeByIndex(probed.value());
    EXPECT_TRUE(ExfatFindInRoot(&vol, "VICTIM.TXT") == nullptr);
    EXPECT_TRUE(ExfatFindInRoot(&vol, "KEEP.TXT") != nullptr);

    // Creating REUSED.TXT (3 slots) must land in the deleted c0[15]+c1[0..1]
    // hole without growing the root chain or clobbering KEEP.TXT!
    EXPECT_EQ(ExfatCreateInRoot(&vol, "REUSED.TXT", "fresh", 5), 5);
    EXPECT_EQ(RawRootChain(lay).size(), 2u);
    EXPECT_EQ(g_disks[lay.handle].bytes[off_c0 + 480u], kDirEntryFile);
    EXPECT_EQ(g_disks[lay.handle].bytes[off_c1 + 0u], kDirEntryStreamExt);
    EXPECT_EQ(g_disks[lay.handle].bytes[off_c1 + 32u], kDirEntryFileName);

    const DirEntry* reused = ExfatFindInRoot(&vol, "REUSED.TXT");
    const DirEntry* kept = ExfatFindInRoot(&vol, "KEEP.TXT");
    REQUIRE(reused != nullptr);
    REQUIRE(kept != nullptr);
    u8 buf[16] = {};
    EXPECT_EQ(ExfatReadAt(&vol, reused, 0, buf, 5), 5);
    EXPECT_EQ(std::memcmp(buf, "fresh", 5), 0);
    EXPECT_EQ(ExfatReadAt(&vol, kept, 0, buf, 6), 6);
    EXPECT_EQ(std::memcmp(buf, "alive!", 6), 0);
    EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
}

// ---------------------------------------------------------------------------
// Test 6: Hostile images & safety invariants
// ---------------------------------------------------------------------------

void TestHostileImagesAndSafetyInvariants()
{
    // (a) Cyclic root-dir FAT chain: c3 -> c4 -> c3.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 32);
        // Mark c4 used in bitmap and chain c3 -> c4 -> c3 (2-cluster cycle).
        const std::size_t bm_off =
            static_cast<std::size_t>(lay.heap_lba + (lay.bitmap_cluster - 2u) * lay.spc) * lay.bps;
        g_disks[lay.handle].bytes[bm_off] |= static_cast<u8>(1u << (4u - 2u));
        RawWriteFat(lay, 3, 4);
        RawWriteFat(lay, 4, 3);
        // Fill c3 and c4 with dummy non-zero active entries (0x83 volume labels)
        // so the walker actually traverses the FAT link instead of stopping on 0x00.
        for (u32 c : {3u, 4u})
        {
            const std::size_t off = static_cast<std::size_t>(lay.heap_lba + (c - 2u) * lay.spc) * lay.bps;
            for (u32 s = (c == 3u ? 1u : 0u); s < 16u; ++s)
                g_disks[lay.handle].bytes[off + s * 32u] = 0x83;
        }
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());
        EXPECT_EQ(vol.root_entry_count, 0u);
        // Refuses to grow a cyclic root chain!
        EXPECT_EQ(ExfatCreateInRoot(&vol, "CYCLE.TXT", "x", 1), -1);
    }

    // (b) Out-of-bounds FAT cluster link: c3 -> 9999.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 16);
        RawWriteFat(lay, 3, 9999u);
        const std::size_t off = static_cast<std::size_t>(lay.heap_lba + (3u - 2u) * lay.spc) * lay.bps;
        for (u32 s = 1u; s < 16u; ++s)
            g_disks[lay.handle].bytes[off + s * 32u] = 0x83;
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());
        EXPECT_EQ(vol.root_entry_count, 0u);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "OOB.TXT", "x", 1), -1);
    }

    // (c) Truncated dirent set at the final slot of an EOC cluster.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 16);
        const std::size_t off = static_cast<std::size_t>(lay.heap_lba + (3u - 2u) * lay.spc) * lay.bps;
        for (u32 s = 1u; s < 15u; ++s)
            g_disks[lay.handle].bytes[off + s * 32u] = 0x83;
        // Put a File(0x85) claiming SecondaryCount=5 at slot 15 (no following slots).
        g_disks[lay.handle].bytes[off + 15u * 32u + 0u] = kDirEntryFile;
        g_disks[lay.handle].bytes[off + 15u * 32u + 1u] = 5u;
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        EXPECT_EQ(ExfatVolumeByIndex(probed.value())->root_entry_count, 0u);
    }

    // (d) Full disk when root needs to grow: ExfatCreateInRoot fails cleanly and
    // does NOT leak a speculatively allocated data cluster.
    {
        ResetDisks();
        // Tiny 8-cluster disk: clusters 2 (bm), 3 (root), 4..9 (6 free clusters).
        const ExfatLayout lay = BuildExfatDisk(9, 0, 8);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());
        // Create 5 files (5 * 3 = 15 slots -> fills c0 completely; uses 5 data clusters 4..8).
        // Only 1 free cluster remains (cluster 9)!
        EXPECT_EQ(ExfatCreateInRoot(&vol, "F1.TXT", "1", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "F2.TXT", "2", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "F3.TXT", "3", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "F4.TXT", "4", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "F5.TXT", "5", 1), 1);
        EXPECT_FALSE(RawTestBitmap(lay, 9));
        // Creating F6.TXT needs 1 data cluster + 1 root cluster = 2 clusters > 1 free!
        // Must fail with -1 AND roll back cluster 9 in the bitmap!
        EXPECT_EQ(ExfatCreateInRoot(&vol, "F6.TXT", "6", 1), -1);
        EXPECT_FALSE(RawTestBitmap(lay, 9));
        EXPECT_EQ(RawReadFat(lay, 9), 0u);
        EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    }

    // (e) Read-only block device: writes rejected, multi-cluster reads succeed.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 32);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());
        for (u32 i = 0; i < 6u; ++i)
        {
            char name[16];
            std::snprintf(name, sizeof(name), "RO_%u.TXT", i);
            EXPECT_EQ(ExfatCreateInRoot(&vol, name, "readonly", 8), 8);
        }
        g_disks[lay.handle].writable = false;
        EXPECT_EQ(ExfatCreateInRoot(&vol, "NEW.TXT", "x", 1), -1);
        EXPECT_EQ(ExfatAppendInRoot(&vol, "RO_5.TXT", "y", 1), -1);
        EXPECT_EQ(ExfatTruncateInRoot(&vol, "RO_5.TXT", 2), -1);
        const DirEntry* ro5 = ExfatFindInRoot(&vol, "RO_5.TXT");
        REQUIRE(ro5 != nullptr);
        EXPECT_EQ(ExfatWriteInPlace(&vol, ro5, 0, "Z", 1), -1);
        u8 rbuf[8] = {};
        EXPECT_EQ(ExfatReadAt(&vol, ro5, 0, rbuf, 8), 8);
        EXPECT_EQ(std::memcmp(rbuf, "readonly", 8), 0);
    }

    // (f) Foreign volume serial rejected by adoption gate.
    {
        ResetDisks();
        const ExfatLayout foreign = BuildExfatDisk(9, 0, 16, 0x12345678u);
        auto r = ExfatProbe(foreign.handle);
        EXPECT_FALSE(static_cast<bool>(r));
        EXPECT_EQ(r.error(), core::ErrorCode::NotFound);
        EXPECT_EQ(ExfatVolumeCount(), 0u);
    }
}

// ---------------------------------------------------------------------------
// Test 7: Partial multi-cluster GrowChain rollback + Fix Cycle 1 hardening
// ---------------------------------------------------------------------------

void TestPartialMultiClusterRollbackAndHardening()
{
    // (a) Partial multi-cluster DATA growth rollback (2 clusters needed, 1 free):
    // both fresh chain (ExfatCreateInRoot) and existing chain (ExfatAppendInRoot)
    // must roll back completely with zero leaked bitmap bits and intact EOC.
    {
        ResetDisks();
        // 4 clusters total: c2 (bitmap), c3 (root), c4 & c5 (2 free).
        const ExfatLayout lay = BuildExfatDisk(9, 0, 4);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());

        // Allocate c4 for SEED.TXT (1 cluster); only c5 remains free!
        EXPECT_EQ(ExfatCreateInRoot(&vol, "SEED.TXT", "seed", 4), 4);
        const DirEntry* seed = ExfatFindInRoot(&vol, "SEED.TXT");
        REQUIRE(seed != nullptr);
        const u32 seed_cluster = seed->first_cluster;
        EXPECT_EQ(seed_cluster, 4u);
        EXPECT_FALSE(RawTestBitmap(lay, 5));
        EXPECT_EQ(RawReadFat(lay, 5), 0u);
        EXPECT_EQ(RawReadFat(lay, seed_cluster), 0xFFFFFFFFu);

        // Fresh 2-cluster file (600 B > 512 B) when only 1 cluster (c5) is free:
        // GrowChain allocates c5 on step 0, fails on step 1 -> must roll back c5!
        std::vector<u8> big(600, 0x77u);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "BIG.TXT", big.data(), big.size()), -1);
        EXPECT_FALSE(RawTestBitmap(lay, 5));
        EXPECT_EQ(RawReadFat(lay, 5), 0u);
        EXPECT_TRUE(ExfatFindInRoot(&vol, "BIG.TXT") == nullptr);

        // Append needing 2 additional clusters (1024 B on top of 4 B -> total 1028 B = 3 clusters,
        // delta = 2) to SEED.TXT when only c5 is free: GrowChain links FAT[c4] = c5 on step 0,
        // fails on step 1 -> must restore FAT[c4] = EOC AND free c5 in bitmap+FAT!
        std::vector<u8> big_append(1024, 0x33u);
        EXPECT_EQ(ExfatAppendInRoot(&vol, "SEED.TXT", big_append.data(), big_append.size()), -1);
        EXPECT_FALSE(RawTestBitmap(lay, 5));
        EXPECT_EQ(RawReadFat(lay, 5), 0u);
        EXPECT_EQ(RawReadFat(lay, seed_cluster), 0xFFFFFFFFu);
        EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    }

    // (b) Partial multi-cluster ROOT-DIR growth rollback (255-char filename
    // needs 19 slots = 2 root clusters on 512 B/1 spc, only 1 free cluster left).
    {
        ResetDisks();
        // 8 clusters: c2 (bitmap), c3 (root), c4..c9 (6 free).
        const ExfatLayout lay = BuildExfatDisk(9, 0, 8);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());

        // Fill root c3 completely (1 bitmap + 5*3 = 16/16 slots; uses data c4..c8).
        // Only c9 remains free!
        EXPECT_EQ(ExfatCreateInRoot(&vol, "R1.TXT", "1", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "R2.TXT", "2", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "R3.TXT", "3", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "R4.TXT", "4", 1), 1);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "R5.TXT", "5", 1), 1);
        EXPECT_FALSE(RawTestBitmap(lay, 9));
        EXPECT_EQ(RawReadFat(lay, lay.root_cluster), 0xFFFFFFFFu);

        // 0-byte 255-char file needs 0 data clusters and 2 root clusters (> 1 free):
        // GrowChain links FAT[root]=c9 on step 0, fails on step 1 -> must restore
        // FAT[root] == EOC and free c9 in bitmap + FAT!
        std::string name255(255, 'z');
        EXPECT_EQ(ExfatCreateInRoot(&vol, name255.c_str(), nullptr, 0), -1);
        EXPECT_FALSE(RawTestBitmap(lay, 9));
        EXPECT_EQ(RawReadFat(lay, 9), 0u);
        EXPECT_EQ(RawReadFat(lay, lay.root_cluster), 0xFFFFFFFFu);
        EXPECT_EQ(RawRootChain(lay).size(), 1u);
        EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    }

    // (c) ExfatTruncateInRoot intra-cluster grow (15 -> 40 bytes on 512 B cluster):
    // must clamp slack zeroing to (new_size - cur), preserve [0..15), and zero [15..40).
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 16);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());

        std::vector<u8> init64(64, 0xAAu);
        EXPECT_EQ(ExfatCreateInRoot(&vol, "INTRA.TXT", init64.data(), init64.size()), 64);
        EXPECT_EQ(ExfatTruncateInRoot(&vol, "INTRA.TXT", 15), 15);
        // Now grow intra-cluster from 15 -> 40 bytes (stale 0xAA bytes sit at [15..64)).
        EXPECT_EQ(ExfatTruncateInRoot(&vol, "INTRA.TXT", 40), 40);
        const DirEntry* e = ExfatFindInRoot(&vol, "INTRA.TXT");
        REQUIRE(e != nullptr);
        EXPECT_EQ(e->size_bytes, 40u);
        u8 buf[40] = {};
        EXPECT_EQ(ExfatReadAt(&vol, e, 0, buf, sizeof(buf)), 40);
        for (u32 i = 0; i < 15u; ++i)
            EXPECT_EQ(buf[i], 0xAAu);
        for (u32 i = 15u; i < 40u; ++i)
            EXPECT_EQ(buf[i], 0u);
        EXPECT_TRUE(AuditRawRootStream(lay).all_checksums_valid);
    }

    // (d) Defense-in-depth foreign-volume rejection across all 4 write entry points.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 16);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());
        EXPECT_EQ(ExfatCreateInRoot(&vol, "OWN.TXT", "data", 4), 4);
        const DirEntry* e = ExfatFindInRoot(&vol, "OWN.TXT");
        REQUIRE(e != nullptr);

        Volume foreign_vol = vol;
        foreign_vol.volume_serial = 0x12345678u;
        EXPECT_EQ(ExfatWriteInPlace(&foreign_vol, e, 0, "X", 1), -1);
        EXPECT_EQ(ExfatAppendInRoot(&foreign_vol, "OWN.TXT", "X", 1), -1);
        EXPECT_EQ(ExfatCreateInRoot(&foreign_vol, "BAD.TXT", "X", 1), -1);
        EXPECT_EQ(ExfatTruncateInRoot(&foreign_vol, "OWN.TXT", 1), -1);
    }

    // (e) Corrupt active byte (bit 7 set) after a 0x00 EOD sentinel: FindFreeSlots
    // must fail closed rather than planting a new dirent behind EOD.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 16);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());
        EXPECT_EQ(ExfatCreateInRoot(&vol, "OK.TXT", "ok", 2), 2);
        // Slot 0 = bitmap, slots 1..3 = OK.TXT, slot 4 = 0x00 (EOD).
        // Inject corrupt active byte 0x83 at slot 5 (after EOD).
        const std::size_t root_off =
            static_cast<std::size_t>(lay.heap_lba + (lay.root_cluster - 2u) * lay.spc) * lay.bps;
        g_disks[lay.handle].bytes[root_off + 5u * 32u] = 0x83;
        EXPECT_EQ(ExfatCreateInRoot(&vol, "AFTER_EOD.TXT", "no", 2), -1);
    }

    // (f) Out-of-bounds cluster number in DirEntry rejected by ExfatReadAt & ExfatWriteInPlace.
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 16);
        auto probed = ExfatProbe(lay.handle);
        REQUIRE(static_cast<bool>(probed));
        Volume vol = *ExfatVolumeByIndex(probed.value());
        DirEntry oob{};
        oob.first_cluster = lay.cluster_count + 10u; // > cluster_count + 2, < kExfatBadCluster
        oob.size_bytes = 16;
        oob.valid_data_len = 16;
        u8 buf[16] = {};
        EXPECT_EQ(ExfatReadAt(&vol, &oob, 0, buf, sizeof(buf)), -1);
        EXPECT_EQ(ExfatWriteInPlace(&vol, &oob, 0, buf, sizeof(buf)), -1);
    }
}

} // namespace

// ---------------------------------------------------------------------------
// Test 8 (w2f2): exFAT shrink under a volatile write cache. A power cut at
// any write, with the cache persisting any subset of what was issued since
// the last flush, must leave the old file or the new file (plus at most
// leaked clusters): every stream extension's chain allocated in the bitmap,
// no cluster with two owners, size within the chain - and a second writer's
// file must survive the torn file being released afterwards.
// ---------------------------------------------------------------------------

// O2 over the durable image: FAT chain (or NoFatChain run) + bitmap.
bool ExfatFsck(const ExfatLayout& lay, std::string* why)
{
    std::vector<u32> owner(lay.cluster_count + 2u, 0u);
    u32 next_id = 1;
    auto own = [&](u32 c, u32 id, const char* what) -> bool
    {
        if (c < 2u || c >= lay.cluster_count + 2u)
        {
            *why = std::string("cluster out of range: ") + what;
            return false;
        }
        if (!RawTestBitmap(lay, c))
        {
            *why = std::string("record over a cluster the bitmap calls free: ") + what;
            return false;
        }
        if (owner[c] != 0u)
        {
            *why = std::string("cluster owned twice: ") + what;
            return false;
        }
        owner[c] = id;
        return true;
    };
    if (!own(lay.bitmap_cluster, next_id++, "bitmap"))
        return false;
    const u32 root_id = next_id++;
    for (u32 c : RawRootChain(lay))
    {
        if (!own(c, root_id, "root"))
            return false;
    }
    const std::vector<u8> stream = RawReadRootStream(lay);
    const u64 cb = static_cast<u64>(lay.bps) * lay.spc;
    for (std::size_t i = 0; i + 64u <= stream.size(); i += 32u)
    {
        const u8* e = stream.data() + i;
        if (e[0] == kDirEntryEndOfDir)
            break;
        if (e[0] != kDirEntryFile)
            continue;
        const u8* se = e + 32;
        const bool no_fat_chain = (se[1] & 0x02u) != 0;
        const u32 first = LoadLe32(se + 0x14);
        u64 size = 0;
        for (u32 k = 0; k < 8u; ++k)
            size |= static_cast<u64>(se[0x18 + k]) << (8u * k);
        if (first < 2u)
        {
            if (size != 0)
            {
                *why = "size without a chain";
                return false;
            }
            continue;
        }
        const u32 id = next_id++;
        u64 n = 0;
        if (no_fat_chain)
        {
            const u64 need = (size + cb - 1u) / cb;
            for (u64 k = 0; k < need; ++k)
            {
                if (!own(first + static_cast<u32>(k), id, "file (contiguous)"))
                    return false;
            }
            n = need;
        }
        else
        {
            for (u32 c = first; c >= 2u && c < 0xFFFFFFF7u; c = RawReadFat(lay, c))
            {
                if (n > lay.cluster_count || !own(c, id, "file"))
                {
                    if (why->empty())
                        *why = "file chain cyclic";
                    return false;
                }
                ++n;
            }
        }
        if (size > n * cb)
        {
            *why = "size past the end of the chain";
            return false;
        }
    }
    return true;
}

std::string ExfatReadAll(Volume* vol, const char* name)
{
    const DirEntry* e = ExfatFindInRoot(vol, name);
    if (e == nullptr)
        return "<absent>";
    std::string out(static_cast<std::size_t>(e->size_bytes), '\0');
    if (!out.empty() && ExfatReadAt(vol, e, 0, out.data(), out.size()) != static_cast<i64>(out.size()))
        return "<read error>";
    return out;
}

bool ExfatRemount(const ExfatLayout& lay, Volume* vol)
{
    ExfatResetRegistry();
    auto probed = ExfatProbe(lay.handle);
    if (!probed)
        return false;
    *vol = *ExfatVolumeByIndex(probed.value());
    return true;
}

// One exFAT operation under the volatile write cache: power is cut after
// every write the op issues, every reachable cache state is remounted, and
// O1 (op-specific old-or-new), O2 (ExfatFsck) and O3 (a second writer plus a
// release of the victim leaves the second writer's file intact) must hold.
struct ExfatCrashOp
{
    const char* label;
    std::function<void(Volume*, const ExfatLayout&)> setup; // runs once, before the base image is taken
    std::function<void(Volume*)> op;
    std::function<bool(Volume*, std::string*)> accept; // O1
};

const std::string kExfatVictim = []
{
    std::string s(1500, '\0'); // 3 clusters of 512 B, 36 bytes of slack in the last
    for (std::size_t i = 0; i < s.size(); ++i)
        s[i] = static_cast<char>('a' + (i * 7) % 26);
    return s;
}();

void CreateExfatVictim(Volume* vol, const ExfatLayout&)
{
    EXPECT_EQ(ExfatCreateInRoot(vol, "VICTIM.BIN", kExfatVictim.data(), kExfatVictim.size()),
              static_cast<i64>(kExfatVictim.size()));
}

// The victim's last-cluster slack (bytes past its size) holds stale non-zero
// bytes, as a reused cluster would: a size published before the bytes that
// cover it shows them.
void CreateExfatVictimWithStaleSlack(Volume* vol, const ExfatLayout& lay)
{
    CreateExfatVictim(vol, lay);
    const DirEntry* e = ExfatFindInRoot(vol, "VICTIM.BIN");
    REQUIRE(e != nullptr);
    u32 last = e->first_cluster;
    for (int hop = 0; hop < 2; ++hop)
        last = RawReadFat(lay, last);
    RamDisk& d = g_disks[lay.handle];
    const std::size_t cluster_off = static_cast<std::size_t>(lay.heap_lba + (last - 2u) * lay.spc) * lay.bps;
    std::memset(d.bytes.data() + cluster_off + (kExfatVictim.size() % 512u), 0xEE, 512u - kExfatVictim.size() % 512u);
}

// Fill slots 1-14 of the one-sector (16-slot) root cluster - slot 0 is the
// Allocation Bitmap entry; victim 3 + filler 3 + two long-named files of 4
// slots each - so the next 3-slot set takes slot 15 and the first two slots
// of a newly grown root cluster: a dirent set that spans two sectors.
void CreateExfatVictimAndFillRoot(Volume* vol, const ExfatLayout& lay)
{
    CreateExfatVictim(vol, lay);
    const std::string small(10, 's');
    for (const char* name : {"FILLA.BIN", "LONG-FILLER-NAME-1.BIN", "LONG-FILLER-NAME-2.BIN"})
        EXPECT_EQ(ExfatCreateInRoot(vol, name, small.data(), small.size()), static_cast<i64>(small.size()));
}

bool ExpectExfat(Volume* v, const char* name, const std::string& a, const std::string& b, std::string* why)
{
    const std::string seen = ExfatReadAll(v, name);
    if (seen == a || seen == b)
        return true;
    *why = std::string("O1: ") + name + " holds neither the old nor the new bytes";
    return false;
}

u32 RunExfatCrashMatrix(const ExfatCrashOp& c)
{
    const std::string other(1500, 'K');
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
    Volume vol{};
    if (!ExfatRemount(lay, &vol))
        return 1;
    c.setup(&vol, lay);
    const std::vector<u8> base = g_disks[lay.handle].bytes;
    g_vcache_handle = lay.handle;

    auto run_op = [&](long budget)
    {
        g_disks[lay.handle].bytes = base;
        EXPECT_TRUE(ExfatRemount(lay, &vol));
        g_vcache.Clear();
        g_vcache.on = true;
        g_write_budget = budget;
        const u64 before = g_write_calls;
        c.op(&vol);
        g_write_budget = -1;
        g_vcache.on = false;
        return g_write_calls - before;
    };
    const u64 total = run_op(-1);
    g_vcache.Clear();
    u32 bad = 0;
    u64 states = 0;
    vcm::g_sampled_points = 0;
    for (u64 n = 0; n <= total; ++n)
    {
        (void)run_op(static_cast<long>(n));
        const vcm::Cache crash = g_vcache;
        g_vcache.Clear();
        const std::vector<u8> at_cut = g_disks[lay.handle].bytes;
        states += vcm::Enumerate(
            crash, 0xE7FA7u + static_cast<u32>(n),
            [&](const vcm::Choice& ch)
            {
                RamDisk& d = g_disks[lay.handle];
                d.bytes = at_cut;
                vcm::Apply(crash, ch,
                           [&](u64 lba, const u8* src) {
                               std::memcpy(d.bytes.data() + static_cast<std::size_t>(lba * d.sector_size), src,
                                           d.sector_size);
                           });
                std::string why;
                Volume v2{};
                bool ok = ExfatRemount(lay, &v2);
                if (!ok)
                    why = "remount failed";
                ok = ok && c.accept(&v2, &why);
                ok = ok && ExfatFsck(lay, &why);
                if (ok)
                {
                    const bool victim = ExfatFindInRoot(&v2, "VICTIM.BIN") != nullptr;
                    if (ExfatCreateInRoot(&v2, "OTHER.BIN", other.data(), other.size()) !=
                        static_cast<i64>(other.size()))
                        why = "O3: second writer's create failed";
                    else if (victim && ExfatTruncateInRoot(&v2, "VICTIM.BIN", 0) != 0)
                        why = "O3: releasing the victim failed";
                    else if (!ExfatRemount(lay, &v2))
                        why = "O3: remount failed";
                    else if (ExfatReadAll(&v2, "OTHER.BIN") != other)
                        why = "O3: second writer's file damaged by releasing the torn file (reads " +
                              std::to_string(ExfatReadAll(&v2, "OTHER.BIN").size()) + " bytes)";
                    ok = why.empty() && ExfatFsck(lay, &why);
                }
                if (!ok && bad++ < 3)
                    std::fprintf(stderr, "[exfat %s] cut after write %llu {%s}: %s\n", c.label,
                                 static_cast<unsigned long long>(n), vcm::Describe(crash, ch).c_str(), why.c_str());
            });
    }
    std::fprintf(stderr, "exfat %s volatile crash matrix: %llu writes, %llu states, %u bad", c.label,
                 static_cast<unsigned long long>(total), static_cast<unsigned long long>(states), bad);
    if (vcm::g_sampled_points != 0)
        std::fprintf(stderr,
                     " (SAMPLED at %llu of %llu cut points: prefixes + every single-drop + every "
                     "single-survive + 256 random)",
                     static_cast<unsigned long long>(vcm::g_sampled_points),
                     static_cast<unsigned long long>(total + 1));
    std::fprintf(stderr, "\n");
    g_vcache_handle = 0xFFFFFFFFu;
    return bad;
}

u32 ExfatShrinkCrashMatrix(u64 new_size)
{
    const std::string after = kExfatVictim.substr(0, static_cast<std::size_t>(new_size));
    const std::string label = "shrink-to-" + std::to_string(new_size);
    return RunExfatCrashMatrix(ExfatCrashOp{label.c_str(), CreateExfatVictim, [new_size](Volume* v)
                                            { (void)ExfatTruncateInRoot(v, "VICTIM.BIN", new_size); },
                                            [after](Volume* v, std::string* why)
                                            { return ExpectExfat(v, "VICTIM.BIN", kExfatVictim, after, why); }});
}

void TestShrinkSurvivesVolatileCache()
{
    EXPECT_EQ(ExfatShrinkCrashMatrix(700), 0u);
    EXPECT_EQ(ExfatShrinkCrashMatrix(0), 0u);
}

// Growth publishes only durable clusters AND durable bytes: grow (truncate
// up: zero-fill), append across clusters, append inside the slack, create,
// mkdir.
void TestGrowthSurvivesVolatileCache()
{
    const std::string zeros(1500, '\0');
    const std::string tail(600, 'Z');
    const std::string small(20, 'z');
    EXPECT_EQ(RunExfatCrashMatrix(
                  ExfatCrashOp{"grow-to-3000", CreateExfatVictimWithStaleSlack, [](Volume* v)
                               { (void)ExfatTruncateInRoot(v, "VICTIM.BIN", 3000); }, [&](Volume* v, std::string* why)
                               { return ExpectExfat(v, "VICTIM.BIN", kExfatVictim, kExfatVictim + zeros, why); }}),
              0u);
    EXPECT_EQ(RunExfatCrashMatrix(ExfatCrashOp{"append-600", CreateExfatVictimWithStaleSlack, [&](Volume* v)
                                               { (void)ExfatAppendInRoot(v, "VICTIM.BIN", tail.data(), tail.size()); },
                                               [&](Volume* v, std::string* why) {
                                                   return ExpectExfat(v, "VICTIM.BIN", kExfatVictim,
                                                                      kExfatVictim + tail, why);
                                               }}),
              0u);
    EXPECT_EQ(RunExfatCrashMatrix(
                  ExfatCrashOp{"append-in-slack", CreateExfatVictimWithStaleSlack,
                               [&](Volume* v) { (void)ExfatAppendInRoot(v, "VICTIM.BIN", small.data(), small.size()); },
                               [&](Volume* v, std::string* why)
                               { return ExpectExfat(v, "VICTIM.BIN", kExfatVictim, kExfatVictim + small, why); }}),
              0u);
    const std::string fresh(1500, 'n');
    EXPECT_EQ(RunExfatCrashMatrix(ExfatCrashOp{"create", CreateExfatVictim, [&](Volume* v)
                                               { (void)ExfatCreateInRoot(v, "NEW.BIN", fresh.data(), fresh.size()); },
                                               [&](Volume* v, std::string* why)
                                               {
                                                   return ExpectExfat(v, "NEW.BIN", "<absent>", fresh, why) &&
                                                          ExpectExfat(v, "VICTIM.BIN", kExfatVictim, kExfatVictim, why);
                                               }}),
              0u);
    EXPECT_EQ(RunExfatCrashMatrix(ExfatCrashOp{"create-spanning-sectors", CreateExfatVictimAndFillRoot, [&](Volume* v)
                                               { (void)ExfatCreateInRoot(v, "NEW.BIN", fresh.data(), fresh.size()); },
                                               [&](Volume* v, std::string* why)
                                               {
                                                   return ExpectExfat(v, "NEW.BIN", "<absent>", fresh, why) &&
                                                          ExpectExfat(v, "VICTIM.BIN", kExfatVictim, kExfatVictim, why);
                                               }}),
              0u);
    EXPECT_EQ(RunExfatCrashMatrix(ExfatCrashOp{"mkdir-spanning-sectors", CreateExfatVictimAndFillRoot,
                                               [](Volume* v) { (void)ExfatMkdir(v, "SUB"); },
                                               [](Volume* v, std::string* why)
                                               {
                                                   const DirEntry* d = ExfatFindInRoot(v, "SUB");
                                                   if (d != nullptr && (d->attributes & 0x10u) == 0)
                                                   {
                                                       *why = "O1: SUB is not a directory";
                                                       return false;
                                                   }
                                                   return ExpectExfat(v, "VICTIM.BIN", kExfatVictim, kExfatVictim, why);
                                               }}),
              0u);
    EXPECT_EQ(
        RunExfatCrashMatrix(ExfatCrashOp{"mkdir", CreateExfatVictim, [](Volume* v) { (void)ExfatMkdir(v, "SUB"); },
                                         [](Volume* v, std::string* why)
                                         {
                                             const DirEntry* d = ExfatFindInRoot(v, "SUB");
                                             if (d != nullptr && (d->attributes & 0x10u) == 0)
                                             {
                                                 *why = "O1: SUB is not a directory";
                                                 return false;
                                             }
                                             return ExpectExfat(v, "VICTIM.BIN", kExfatVictim, kExfatVictim, why);
                                         }}),
        0u);
}

// The flush after GrowChain links the new run is checked: when it fails the
// append fails BEFORE the stream entry is patched (the old file survives).
void TestFailedPostLinkFlushPublishesNothing()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    const std::string full(1536, 'f'); // exactly 3 clusters: the append must link a new run
    EXPECT_EQ(ExfatCreateInRoot(&vol, "FULL.BIN", full.data(), full.size()), static_cast<i64>(full.size()));
    g_flushes_seen = 0;
    g_fail_flush_at = 1; // flush 0: run durable before the link; flush 1: the link itself
    const std::string tail(600, 'T');
    EXPECT_EQ(ExfatAppendInRoot(&vol, "FULL.BIN", tail.data(), tail.size()), -1);
    g_fail_flush_at = -1;
    REQUIRE(ExfatRemount(lay, &vol));
    EXPECT_EQ(ExfatReadAll(&vol, "FULL.BIN"), full);
    std::string why;
    EXPECT_TRUE(ExfatFsck(lay, &why));
}

// A failed write may still reach the media. When the write that publishes a
// chain (the dirent set's primary entry) reports failure after landing, the
// chain must be leaked, never freed under the live record.
void TestLandedFailedPublishLeaks(bool mkdir)
{
    const std::string bytes(1500, 'p');
    auto op = [&](Volume* v) -> bool
    {
        return mkdir ? ExfatMkdir(v, "SUB")
                     : ExfatCreateInRoot(v, "NEW.BIN", bytes.data(), bytes.size()) == static_cast<i64>(bytes.size());
    };
    ResetDisks();
    ExfatLayout lay = BuildExfatDisk(9, 0, 64);
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    const std::vector<u8> base = g_disks[lay.handle].bytes;
    const u64 before = g_write_calls;
    EXPECT_TRUE(op(&vol));
    const long writes = static_cast<long>(g_write_calls - before);
    g_disks[lay.handle].bytes = base;
    REQUIRE(ExfatRemount(lay, &vol));
    g_writes_seen = 0;
    g_land_fail_write_at = writes - 1; // the primary (0x85) slot: the last write of the op
    EXPECT_FALSE(op(&vol));
    g_land_fail_write_at = -1;
    REQUIRE(ExfatRemount(lay, &vol));
    std::string why;
    EXPECT_TRUE(ExfatFsck(lay, &why));
    if (!why.empty())
        std::fprintf(stderr, "landed failed %s: fsck: %s\n", mkdir ? "mkdir" : "create", why.c_str());
    // The leak marks the volume dirty (boot sector VolumeFlags bit 1) so a
    // checker reclaims it.
    EXPECT_TRUE((g_disks[lay.handle].bytes[106] & 0x02u) != 0);
}

void TestNoFlushDeviceProceeds()
{
    // A device without flush support: create / append / grow / shrink still
    // work (no barrier exists to wait for) and the WARN fires once.
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    g_flush_unsupported = true;
    g_no_flush_warns = 0;
    const std::string bytes(1500, 'q');
    EXPECT_EQ(ExfatCreateInRoot(&vol, "NOFLUSH.BIN", bytes.data(), bytes.size()), static_cast<i64>(bytes.size()));
    EXPECT_EQ(ExfatAppendInRoot(&vol, "NOFLUSH.BIN", bytes.data(), 600), 600);
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "NOFLUSH.BIN", 3000), 3000);
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "NOFLUSH.BIN", 700), 700);
    EXPECT_EQ(ExfatReadAll(&vol, "NOFLUSH.BIN"), bytes.substr(0, 700));
    EXPECT_EQ(g_no_flush_warns, 1);
    g_flush_unsupported = false;
    std::string why;
    EXPECT_TRUE(ExfatFsck(lay, &why));
}

// Let `patch` rewrite the stream extension of the first file set in the root
// cluster, then refresh the set checksum.
template <typename Patch> bool RawPatchStream(const ExfatLayout& lay, Patch patch)
{
    u8* const root = g_disks[lay.handle].bytes.data() +
                     static_cast<std::size_t>(lay.heap_lba + (lay.root_cluster - 2u) * lay.spc) * lay.bps;
    for (u32 slot = 0; slot + 2u < lay.bps / 32u; ++slot)
    {
        u8* const set = root + slot * 32u;
        if (set[0] != kDirEntryFile || set[32] != kDirEntryStreamExt)
            continue;
        patch(set + 32u);
        const u16 sum = ExfatComputeSetChecksum(set, static_cast<u32>(set[1]) + 1u);
        set[2] = static_cast<u8>(sum & 0xFFu);
        set[3] = static_cast<u8>(sum >> 8);
        return true;
    }
    return false;
}

// ValidDataLength, as a writer that preallocates would leave it.
bool RawSetValidDataLength(const ExfatLayout& lay, u64 valid)
{
    return RawPatchStream(lay, [&](u8* stream) { StoreLe64(stream + 0x08u, valid); });
}

void RawClearBitmap(const ExfatLayout& lay, u32 cluster)
{
    const std::size_t bitmap = static_cast<std::size_t>(lay.heap_lba + (lay.bitmap_cluster - 2u) * lay.spc) * lay.bps;
    const u32 bit = cluster - 2u;
    g_disks[lay.handle].bytes[bitmap + bit / 8u] &= static_cast<u8>(~(1u << (bit % 8u)));
}

// Changing the size of a file whose clusters do not add up is refused before
// anything is written. The directory entry used to be believed: with a size of
// 256 TiB over three clusters, one of them free in the bitmap, an append linked
// that cluster behind its own chain and zeroed the "unwritten tail" round the
// loop, under the volume lock (a fuzz input).
void TestResizeRefusesDamagedFile()
{
    struct Damage
    {
        const char* what;
        u64 shrink_to; // 0 = shrinking repairs it, not tried
        void (*apply)(const ExfatLayout& lay, u32 first);
    };
    const Damage kinds[] = {
        {"size one cluster past the chain", 0,
         [](const ExfatLayout& lay, u32) { RawPatchStream(lay, [](u8* s) { StoreLe64(s + 0x18u, 1537); }); }},
        {"huge size over a cluster the bitmap calls free", 0,
         [](const ExfatLayout& lay, u32 first)
         {
             RawClearBitmap(lay, first);
             RawPatchStream(lay, [](u8* s) { StoreLe64(s + 0x18u, u64(1) << 26); });
         }},
        {"right size, last cluster free in the bitmap", 1100,
         [](const ExfatLayout& lay, u32 first) { RawClearBitmap(lay, first + 2u); }},
        {"contiguous run into free clusters", 3000,
         [](const ExfatLayout& lay, u32)
         {
             RawPatchStream(lay,
                            [](u8* s)
                            {
                                s[1] |= 0x02; // NoFatChain
                                StoreLe64(s + 0x18u, 10 * 512);
                            });
         }},
        {"size without a cluster", 1100,
         [](const ExfatLayout& lay, u32) { RawPatchStream(lay, [](u8* s) { StoreLe32(s + 0x14u, 0); }); }},
        {"chain that loops", 1100, [](const ExfatLayout& lay, u32 first) { RawWriteFat(lay, first + 1u, first); }},
    };
    for (const Damage& kind : kinds)
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
        Volume vol{};
        REQUIRE(ExfatRemount(lay, &vol));
        const std::string data(1536, 'D');
        REQUIRE(ExfatCreateInRoot(&vol, "BAD.BIN", data.data(), data.size()) == 1536);
        const DirEntry* e = ExfatFindInRoot(&vol, "BAD.BIN");
        REQUIRE(e != nullptr);
        const u32 first = e->first_cluster;
        REQUIRE(RawReadFat(lay, first) == first + 1u && RawReadFat(lay, first + 1u) == first + 2u);
        REQUIRE(RawSetValidDataLength(lay, 700));
        kind.apply(lay, first);
        const std::vector<u8> before = g_disks[lay.handle].bytes;

        const auto refused = [&](const char* op, i64 rc)
        {
            if (rc != -1 || g_disks[lay.handle].bytes != before)
                std::fprintf(stderr, "exfat damaged file (%s): %s returned %lld%s\n", kind.what, op,
                             static_cast<long long>(rc), g_disks[lay.handle].bytes != before ? ", disk changed" : "");
            EXPECT_EQ(rc, -1);
            EXPECT_TRUE(g_disks[lay.handle].bytes == before);
            g_disks[lay.handle].bytes = before;
            return ExfatRemount(lay, &vol);
        };
        REQUIRE(ExfatRemount(lay, &vol));
        const u64 size = ExfatFindInRoot(&vol, "BAD.BIN")->size_bytes;
        REQUIRE(refused("append", ExfatAppendInRoot(&vol, "BAD.BIN", "tail", 4)));
        REQUIRE(refused("grow", ExfatTruncateInRoot(&vol, "BAD.BIN", size + 600)));
        if (kind.shrink_to != 0)
            REQUIRE(refused("shrink", ExfatTruncateInRoot(&vol, "BAD.BIN", kind.shrink_to)));
    }
}

// A power cut between the two halves of a shrink leaves clusters behind the
// size. Growing takes them before new ones, and never shows their old bytes.
void TestGrowUsesClustersBehindTheSize()
{
    for (const u32 left : {300u, 512u, 0u})
    {
        for (const bool append : {false, true})
        {
            ResetDisks();
            const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
            Volume vol{};
            REQUIRE(ExfatRemount(lay, &vol));
            const std::string stale(1536, 'S');
            REQUIRE(ExfatCreateInRoot(&vol, "CUT.BIN", stale.data(), stale.size()) == 1536);
            REQUIRE(RawPatchStream(lay,
                                   [&](u8* s)
                                   {
                                       StoreLe64(s + 0x08u, left);
                                       StoreLe64(s + 0x18u, left);
                                   }));
            REQUIRE(ExfatRemount(lay, &vol));
            const std::string more(1400 - left, 'N');
            if (append)
                EXPECT_EQ(ExfatAppendInRoot(&vol, "CUT.BIN", more.data(), more.size()), static_cast<i64>(more.size()));
            else
                EXPECT_EQ(ExfatTruncateInRoot(&vol, "CUT.BIN", 1400), 1400);
            REQUIRE(ExfatRemount(lay, &vol));
            EXPECT_TRUE(ExfatReadAll(&vol, "CUT.BIN") ==
                        std::string(left, 'S') + (append ? more : std::string(1400 - left, '\0')));
            std::string why;
            EXPECT_TRUE(ExfatFsck(lay, &why));
            EXPECT_EQ(why, std::string());
        }
    }
}

// The same growth with every write from the nth on failing: the old file or the
// whole new one, never old disk contents.
void TestFailedGrowIntoSpareClusters()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    REQUIRE(ExfatCreateInRoot(&vol, "CUT.BIN", std::string(1536, 'S').data(), 1536) == 1536);
    REQUIRE(RawPatchStream(lay,
                           [](u8* s)
                           {
                               StoreLe64(s + 0x08u, 300);
                               StoreLe64(s + 0x18u, 300);
                           }));
    const std::vector<u8> base = g_disks[lay.handle].bytes;
    const std::string old_file(300, 'S');
    const std::string new_file = old_file + std::string(1100, '\0');
    g_vcache_handle = lay.handle;
    bool done = false;
    for (long budget = 0; !done && budget < 50; ++budget)
    {
        g_disks[lay.handle].bytes = base;
        REQUIRE(ExfatRemount(lay, &vol));
        g_write_budget = budget;
        done = ExfatTruncateInRoot(&vol, "CUT.BIN", 1400) == 1400;
        g_write_budget = -1;
        REQUIRE(ExfatRemount(lay, &vol));
        const std::string got = ExfatReadAll(&vol, "CUT.BIN");
        EXPECT_TRUE(got == new_file || (!done && got == old_file));
        // The three clusters are still one chain that the file owns.
        EXPECT_EQ(ExfatTruncateInRoot(&vol, "CUT.BIN", 1500), 1500);
    }
    EXPECT_TRUE(done);
}

// The limit for growing (65536 clusters) must not keep a longer file from
// shrinking, and the shrink gives every cluster back. The bitmap has 17
// clusters here.
void TestShrinkOfAVeryLongFile()
{
    constexpr u32 kClusters = 66000;
    constexpr u64 kLong = u64(65800) * 512u;
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, kClusters);
    u8* const bitmap = g_disks[lay.handle].bytes.data() + static_cast<std::size_t>(lay.heap_lba) * lay.bps;
    for (u32 cluster = 4; cluster < 20; ++cluster)
    {
        RawWriteFat(lay, cluster == 4 ? lay.bitmap_cluster : cluster - 1u, cluster);
        RawWriteFat(lay, cluster, 0xFFFFFFFFu);
        bitmap[(cluster - 2u) / 8u] |= static_cast<u8>(1u << ((cluster - 2u) % 8u));
    }
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    REQUIRE(ExfatCreateInRoot(&vol, "LONG.BIN", nullptr, 0) == 0);
    REQUIRE(ExfatTruncateInRoot(&vol, "LONG.BIN", kLong) == static_cast<i64>(kLong));
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "LONG.BIN", 512), 512);
    // Only fits if nothing leaked.
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "LONG.BIN", kLong), static_cast<i64>(kLong));
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "LONG.BIN", 0), 0);
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "LONG.BIN", kLong), static_cast<i64>(kLong));
}

// A full directory with a cluster the bitmap calls free does not grow: that
// cluster would be linked behind itself, and its entries wiped.
void TestDirectoryGrowthRefusesFreeCluster()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 0, 32);
    RawWriteFat(lay, 3, 4);
    RawWriteFat(lay, 4, 0xFFFFFFFFu); // in the chain, not in the bitmap
    for (u32 c : {3u, 4u})
    {
        const std::size_t off = static_cast<std::size_t>(lay.heap_lba + (c - 2u) * lay.spc) * lay.bps;
        for (u32 slot = (c == 3u ? 1u : 0u); slot < 16u; ++slot)
            g_disks[lay.handle].bytes[off + slot * 32u] = 0x83;
    }
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    const std::vector<u8> before = g_disks[lay.handle].bytes;
    EXPECT_EQ(ExfatCreateInRoot(&vol, "EMPTY.TXT", nullptr, 0), -1);
    EXPECT_TRUE(g_disks[lay.handle].bytes == before);
}

// DP-17: bytes past ValidDataLength were never written. They read as zeros
// and stay zeros through append, grow and shrink; the clusters under them
// hold whatever the disk had before (here 'S').
void TestUnwrittenTailReadsAsZeros()
{
    constexpr u32 kSize = 2048;
    for (const u32 valid : {700u, 512u, 0u})
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(9, 0, 64);
        Volume vol{};
        REQUIRE(ExfatRemount(lay, &vol));
        const std::string stale(kSize, 'S');
        REQUIRE(ExfatCreateInRoot(&vol, "VDL.BIN", stale.data(), kSize) == static_cast<i64>(kSize));
        REQUIRE(RawSetValidDataLength(lay, valid));
        const std::vector<u8> base = g_disks[lay.handle].bytes;
        const std::string want = std::string(valid, 'S') + std::string(kSize - valid, '\0');
        std::string why;

        // Whole file, a read across the boundary, one starting past it.
        REQUIRE(ExfatRemount(lay, &vol));
        EXPECT_TRUE(ExfatReadAll(&vol, "VDL.BIN") == want);
        const DirEntry* e = ExfatFindInRoot(&vol, "VDL.BIN");
        REQUIRE(e != nullptr);
        for (const u32 at : {valid > 100u ? valid - 100u : 0u, valid, 1500u, kSize - 1u})
        {
            std::string got(300, 'x');
            const std::size_t n = kSize - at < 300u ? kSize - at : 300u;
            EXPECT_EQ(ExfatReadAt(&vol, e, at, got.data(), 300), static_cast<i64>(n));
            EXPECT_TRUE(got.substr(0, n) == want.substr(at, n));
        }

        // A write that would leave its bytes invisible past the boundary is
        // refused; one inside it works.
        EXPECT_EQ(ExfatWriteInPlace(&vol, e, valid, "zz", 2), -1);
        if (valid != 0)
            EXPECT_EQ(ExfatWriteInPlace(&vol, e, valid - 2u, "SS", 2), 2);

        const std::string tail(600, 'T');
        EXPECT_EQ(ExfatAppendInRoot(&vol, "VDL.BIN", tail.data(), tail.size()), 600);
        REQUIRE(ExfatRemount(lay, &vol));
        EXPECT_TRUE(ExfatReadAll(&vol, "VDL.BIN") == want + tail);
        EXPECT_TRUE(ExfatFsck(lay, &why));

        g_disks[lay.handle].bytes = base;
        REQUIRE(ExfatRemount(lay, &vol));
        EXPECT_EQ(ExfatTruncateInRoot(&vol, "VDL.BIN", 3000), 3000);
        REQUIRE(ExfatRemount(lay, &vol));
        EXPECT_TRUE(ExfatReadAll(&vol, "VDL.BIN") == want + std::string(3000 - kSize, '\0'));
        EXPECT_TRUE(ExfatFsck(lay, &why));

        g_disks[lay.handle].bytes = base;
        REQUIRE(ExfatRemount(lay, &vol));
        EXPECT_EQ(ExfatTruncateInRoot(&vol, "VDL.BIN", 1100), 1100);
        REQUIRE(ExfatRemount(lay, &vol));
        EXPECT_TRUE(ExfatReadAll(&vol, "VDL.BIN") == want.substr(0, 1100));
        EXPECT_TRUE(ExfatFsck(lay, &why));
        EXPECT_EQ(why, std::string());
    }
}

// ---------------------------------------------------------------------------
// Run I/O: file data moves in contiguous runs, not one sector per command
// ---------------------------------------------------------------------------

u8 PatternByte(u64 pos, u32 salt)
{
    return static_cast<u8>((pos * 131u) ^ (pos >> 9) ^ salt);
}

std::vector<u8> PatternBytes(u64 len, u32 salt)
{
    std::vector<u8> out(static_cast<std::size_t>(len));
    for (u64 i = 0; i < len; ++i)
        out[static_cast<std::size_t>(i)] = PatternByte(i, salt);
    return out;
}

// Point a synthetic file at `chain` (raw FAT links, bitmap untouched) and
// write its contents straight to the media; the caller remounts afterwards.
DirEntry PlantRawFile(const ExfatLayout& lay, const std::vector<u32>& chain, const std::vector<u8>& data)
{
    const std::size_t cb = static_cast<std::size_t>(lay.bps) * lay.spc;
    for (std::size_t i = 0; i < chain.size(); ++i)
    {
        RawWriteFat(lay, chain[i], i + 1 < chain.size() ? chain[i + 1] : 0xFFFFFFFFu);
        const std::size_t off = static_cast<std::size_t>(lay.heap_lba + (chain[i] - 2u) * lay.spc) * lay.bps;
        for (std::size_t b = 0; b < cb && i * cb + b < data.size(); ++b)
            g_disks[lay.handle].bytes[off + b] = data[i * cb + b];
    }
    DirEntry e{};
    e.attributes = 0x20;
    e.first_cluster = chain.front();
    e.size_bytes = data.size();
    e.valid_data_len = data.size();
    return e;
}

void TestContiguousTransfersUseRuns()
{
    constexpr u64 kMiB = 1024u * 1024u;
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 3, 1024); // 4 KiB clusters
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    std::vector<u8> data = PatternBytes(kMiB, 1);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "BIG.BIN", data.data(), data.size()), static_cast<i64>(kMiB));
    const DirEntry* found = ExfatFindInRoot(&vol, "BIG.BIN");
    REQUIRE(found != nullptr);
    DirEntry chained = *found;
    DirEntry contiguous = chained;
    contiguous.no_fat_chain = true;

    alignas(8) static u8 out[kMiB];
    for (const DirEntry* e : {&chained, &contiguous})
    {
        std::memset(out, 0, sizeof(out));
        u64 before = g_read_calls;
        EXPECT_EQ(ExfatReadAt(&vol, e, 0, out, kMiB), static_cast<i64>(kMiB));
        const u64 reads = g_read_calls - before;
        EXPECT_TRUE(std::memcmp(out, data.data(), kMiB) == 0);

        data = PatternBytes(kMiB, 7 + e->no_fat_chain);
        before = g_read_calls + g_write_calls;
        EXPECT_EQ(ExfatWriteInPlace(&vol, e, 0, data.data(), kMiB), static_cast<i64>(kMiB));
        const u64 cmds = g_read_calls + g_write_calls - before;
        EXPECT_EQ(ExfatReadAt(&vol, e, 0, out, kMiB), static_cast<i64>(kMiB));
        EXPECT_TRUE(std::memcmp(out, data.data(), kMiB) == 0);
        std::printf("run-io: no_fat_chain=%d 1 MiB read=%llu cmds, in-place write=%llu cmds\n", e->no_fat_chain ? 1 : 0,
                    static_cast<unsigned long long>(reads), static_cast<unsigned long long>(cmds));
        EXPECT_TRUE(reads <= 40u);
        EXPECT_TRUE(cmds <= 40u);
    }

    // Sequential 4 KiB reads do not re-walk the chain from the start.
    const u64 before = g_read_calls;
    for (u64 off = 0; off < kMiB; off += 4096u)
        EXPECT_EQ(ExfatReadAt(&vol, &chained, off, out + off, 4096u), 4096);
    const u64 seq = g_read_calls - before;
    std::printf("run-io: 256 sequential 4 KiB reads=%llu cmds\n", static_cast<unsigned long long>(seq));
    EXPECT_TRUE(seq <= 256u + 8u);
    EXPECT_TRUE(std::memcmp(out, data.data(), kMiB) == 0);

    // The chain position a read left behind must not outlive a chain change:
    // shrink, let another file take the tail, grow the first one again.
    REQUIRE(ExfatRemount(lay, &vol));
    chained = *ExfatFindInRoot(&vol, "BIG.BIN");
    EXPECT_EQ(ExfatReadAt(&vol, &chained, kMiB - 4096u, out, 4096u), 4096);
    EXPECT_EQ(ExfatTruncateInRoot(&vol, "BIG.BIN", 8192), 8192);
    const std::vector<u8> other = PatternBytes(64u * 1024u, 99);
    EXPECT_EQ(ExfatCreateInRoot(&vol, "OTHER.BIN", other.data(), other.size()), static_cast<i64>(other.size()));
    const std::vector<u8> tail = PatternBytes(kMiB - 8192u, 55);
    EXPECT_EQ(ExfatAppendInRoot(&vol, "BIG.BIN", tail.data(), tail.size()), static_cast<i64>(tail.size()));
    chained = *ExfatFindInRoot(&vol, "BIG.BIN");
    EXPECT_EQ(ExfatReadAt(&vol, &chained, kMiB - 4096u, out, 4096u), 4096);
    EXPECT_TRUE(std::memcmp(out, tail.data() + tail.size() - 4096u, 4096u) == 0);
    EXPECT_EQ(ExfatReadAt(&vol, ExfatFindInRoot(&vol, "OTHER.BIN"), 0, out, other.size()),
              static_cast<i64>(other.size()));
    EXPECT_TRUE(std::memcmp(out, other.data(), other.size()) == 0);
}

// Byte-exact against a plain model for every sector size, over a chain that
// mixes runs, single clusters and backward jumps, at unaligned offsets,
// lengths and buffer addresses.
void TestRunTransfersAreByteExact()
{
    for (const u32 bps_shift : {9u, 12u})
    {
        for (const u32 cmd_limit : {0u, 8u, 1u})
        {
            ResetDisks();
            const ExfatLayout lay = BuildExfatDisk(bps_shift, 1, 256);
            const u32 cb = lay.bps * lay.spc;
            std::vector<u32> chain;
            for (u32 c = 40; c < 60; ++c)
                chain.push_back(c);
            for (u32 c = 30; c > 24; --c)
                chain.push_back(c);
            for (u32 c = 100; c < 180; ++c)
                chain.push_back(c);
            chain.push_back(10);
            std::vector<u8> model = PatternBytes(static_cast<u64>(chain.size()) * cb - 77u, 3);
            const DirEntry e = PlantRawFile(lay, chain, model);
            Volume vol{};
            REQUIRE(ExfatRemount(lay, &vol));
            g_max_cmd_sectors = cmd_limit;

            const u64 size = model.size();
            std::vector<u8> buf(static_cast<std::size_t>(size) + 64u);
            u64 rng = 0x9E3779B97F4A7C15ull + bps_shift;
            auto next = [&rng](u64 bound)
            {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                return rng % bound;
            };
            for (u32 iter = 0; iter < 400u; ++iter)
            {
                const u64 off = next(4) == 0 ? next(size / lay.bps) * lay.bps : next(size);
                u64 len = 1u + (next(3) == 0 ? next(size) : next(3u * cb));
                const std::size_t skew = static_cast<std::size_t>(next(9));
                u8* p = buf.data() + skew;
                if (iter % 2u == 0u)
                {
                    std::memset(buf.data(), 0xEE, buf.size());
                    const u64 want = len < size - off ? len : size - off; // clamped at EOF
                    REQUIRE(ExfatReadAt(&vol, &e, off, p, want) == static_cast<i64>(want));
                    REQUIRE(std::memcmp(p, model.data() + off, static_cast<std::size_t>(want)) == 0);
                    REQUIRE(p[want] == 0xEE); // nothing past the request
                    REQUIRE(skew == 0 || p[-1] == 0xEE);
                }
                else
                {
                    if (len > size - off)
                        len = size - off;
                    for (u64 i = 0; i < len; ++i)
                        p[i] = PatternByte(off + i, iter);
                    REQUIRE(ExfatWriteInPlace(&vol, &e, off, p, len) == static_cast<i64>(len));
                    std::memcpy(model.data() + off, p, static_cast<std::size_t>(len));
                }
            }
            // EOF: a read past the end is clamped, one at the end is empty, a
            // write past it is refused.
            EXPECT_EQ(ExfatReadAt(&vol, &e, size - 5u, buf.data(), 50u), 5);
            EXPECT_EQ(ExfatReadAt(&vol, &e, size, buf.data(), 1u), 0);
            EXPECT_EQ(ExfatWriteInPlace(&vol, &e, size - 5u, buf.data(), 6u), -1);
            // The media holds exactly the model, and the slack after EOF is
            // untouched (zero).
            for (std::size_t i = 0; i < chain.size(); ++i)
            {
                const std::size_t at = static_cast<std::size_t>(lay.heap_lba + (chain[i] - 2u) * lay.spc) * lay.bps;
                for (u32 b = 0; b < cb; ++b)
                {
                    const std::size_t pos = i * cb + b;
                    REQUIRE(g_disks[lay.handle].bytes[at + b] == (pos < model.size() ? model[pos] : 0u));
                }
            }
        }
    }
}

// Error semantics: a bad sector fails the call; a write leaves everything
// before that sector written and everything from it on untouched. A chain
// shorter than the size fails the read instead of looking like EOF.
void TestRunTransferErrors()
{
    ResetDisks();
    const ExfatLayout lay = BuildExfatDisk(9, 3, 256);
    std::vector<u32> chain;
    for (u32 c = 20; c < 60; ++c)
        chain.push_back(c);
    const std::vector<u8> old_data = PatternBytes(static_cast<u64>(chain.size()) * 4096u, 3);
    DirEntry e = PlantRawFile(lay, chain, old_data);
    Volume vol{};
    REQUIRE(ExfatRemount(lay, &vol));
    std::vector<u8> buf(old_data.size() + 4096u);

    const u64 base_lba = lay.heap_lba + (20u - 2u) * lay.spc;
    g_bad_read_lba = base_lba + 133u;
    EXPECT_EQ(ExfatReadAt(&vol, &e, 0, buf.data(), old_data.size()), -1);
    EXPECT_EQ(ExfatReadAt(&vol, &e, 0, buf.data(), 133u * 512u), 133 * 512);
    EXPECT_EQ(ExfatReadAt(&vol, &e, 134u * 512u, buf.data(), 512u), 512);
    g_bad_read_lba = ~0ull;

    g_bad_write_lba = base_lba + 133u;
    const std::vector<u8> new_data = PatternBytes(old_data.size(), 200);
    EXPECT_EQ(ExfatWriteInPlace(&vol, &e, 0, new_data.data(), new_data.size()), -1);
    g_bad_write_lba = ~0ull;
    REQUIRE(ExfatReadAt(&vol, &e, 0, buf.data(), old_data.size()) == static_cast<i64>(old_data.size()));
    EXPECT_TRUE(std::memcmp(buf.data(), new_data.data(), 133u * 512u) == 0);
    EXPECT_TRUE(std::memcmp(buf.data() + 133u * 512u, old_data.data() + 133u * 512u, old_data.size() - 133u * 512u) ==
                0);

    e.size_bytes = old_data.size() + 4096u; // one cluster more than the chain holds
    e.valid_data_len = e.size_bytes;        // and written, so not a tail of zeros
    EXPECT_EQ(ExfatReadAt(&vol, &e, 0, buf.data(), e.size_bytes), -1);
    EXPECT_EQ(ExfatReadAt(&vol, &e, 4096u, buf.data(), 4096u), 4096);
    // A contiguous stream may not run off the end of the volume.
    e.no_fat_chain = true;
    e.first_cluster = 255u; // clusters 255..257 exist, the size needs more
    EXPECT_EQ(ExfatReadAt(&vol, &e, 0, buf.data(), 5u * 4096u), -1);
}

// DP-17 on the run path: a read that crosses ValidDataLength takes the written
// part in runs and never touches the disk past it; an append zeroes the old
// unwritten tail in runs too, over a chain that jumps, on a controller with any
// transfer limit.
void TestUnwrittenTailOnRunPath()
{
    constexpr u32 kSize = 1024u * 1024u;
    for (const u32 bps_shift : {9u, 12u})
    {
        ResetDisks();
        const ExfatLayout lay = BuildExfatDisk(bps_shift, 12u - bps_shift, 1024); // 4 KiB clusters
        std::vector<u32> chain;
        for (u32 c = 20; c < 20u + kSize / 4096u; ++c)
            chain.push_back(c);
        const std::vector<u8> stale = PatternBytes(kSize, 11);
        DirEntry chained = PlantRawFile(lay, chain, stale);
        const u32 valid = 40u * 4096u + 100u;
        chained.valid_data_len = valid;
        DirEntry contiguous = chained;
        contiguous.no_fat_chain = true;
        Volume vol{};
        REQUIRE(ExfatRemount(lay, &vol));
        std::vector<u8> want(stale.begin(), stale.begin() + valid);
        want.resize(kSize, 0);

        std::vector<u8> out(kSize + 8u);
        // The first sector that holds no written byte must not be read.
        g_bad_read_lba = lay.heap_lba + (20u - 2u) * lay.spc + valid / lay.bps + 1u;
        for (const DirEntry* e : {&chained, &contiguous})
        {
            for (const std::size_t skew : {0u, 1u})
            {
                std::memset(out.data(), 0xEE, out.size());
                const u64 before = g_read_calls;
                EXPECT_EQ(ExfatReadAt(&vol, e, 0, out.data() + skew, kSize), static_cast<i64>(kSize));
                if (skew == 0)
                    EXPECT_TRUE(g_read_calls - before <= 8u); // 3 data runs, the partial sector, the FAT
                EXPECT_TRUE(std::memcmp(out.data() + skew, want.data(), kSize) == 0);
                EXPECT_EQ(static_cast<u32>(out[kSize + skew]), 0xEEu);
            }
            const u64 before = g_read_calls;
            EXPECT_EQ(ExfatReadAt(&vol, e, valid, out.data(), kSize), static_cast<i64>(kSize - valid));
            EXPECT_EQ(g_read_calls, before);
        }
        g_bad_read_lba = ~0ull;

        for (const u32 cmd_limit : {0u, 1u})
        {
            // Two files grown in turns: A.BIN's chain jumps every 64 KiB.
            ResetDisks();
            const ExfatLayout mix = BuildExfatDisk(bps_shift, 12u - bps_shift, 1024);
            REQUIRE(ExfatRemount(mix, &vol));
            constexpr u32 kPiece = 64u * 1024u;
            // The last cluster keeps some room: the short tail fits without an
            // allocation (which needs 4 KiB commands), the long one does not.
            constexpr u32 kOld = kSize - 3000u;
            REQUIRE(ExfatCreateInRoot(&vol, "A.BIN", stale.data(), kPiece) == static_cast<i64>(kPiece));
            REQUIRE(ExfatCreateInRoot(&vol, "B.BIN", stale.data(), kPiece) == static_cast<i64>(kPiece));
            for (u32 at = kPiece; at < kSize; at += kPiece)
            {
                const u32 n = kOld - at < kPiece ? kOld - at : kPiece;
                REQUIRE(ExfatAppendInRoot(&vol, "A.BIN", stale.data() + at, n) == static_cast<i64>(n));
                REQUIRE(ExfatAppendInRoot(&vol, "B.BIN", stale.data() + at, n) == static_cast<i64>(n));
            }
            REQUIRE(RawSetValidDataLength(mix, valid));
            REQUIRE(ExfatRemount(mix, &vol));
            g_max_cmd_sectors = cmd_limit;
            const std::vector<u8> tail = PatternBytes(cmd_limit == 0 ? 5000 : 2000, 77);
            const u64 before = g_write_calls;
            EXPECT_EQ(ExfatAppendInRoot(&vol, "A.BIN", tail.data(), tail.size()), static_cast<i64>(tail.size()));
            if (cmd_limit == 0)
                EXPECT_TRUE(g_write_calls - before <= (kSize - valid) / 4096u + 32u);
            g_max_cmd_sectors = 0;
            REQUIRE(ExfatRemount(mix, &vol));
            const std::string a = ExfatReadAll(&vol, "A.BIN");
            REQUIRE(a.size() == kOld + tail.size());
            EXPECT_TRUE(std::memcmp(a.data(), want.data(), kOld) == 0);
            EXPECT_TRUE(std::memcmp(a.data() + kOld, tail.data(), tail.size()) == 0);
            const std::string b = ExfatReadAll(&vol, "B.BIN");
            EXPECT_TRUE(b.size() == kOld && std::memcmp(b.data(), stale.data(), kOld) == 0);
            std::string why;
            EXPECT_TRUE(ExfatFsck(mix, &why));
            EXPECT_EQ(why, std::string());
        }
    }
}

int main()
{
    TestPureSlotAndChecksumHelpers();
    TestStraddlingDirentSetMultiSectorCluster();
    TestLongFilenamesExceedingOneSector();
    TestMultiClusterRootGrowthAndBeyondSnapshotCap();
    TestDeletedInteriorSlotReuseAcrossBoundary();
    TestHostileImagesAndSafetyInvariants();
    TestPartialMultiClusterRollbackAndHardening();
    TestShrinkSurvivesVolatileCache();
    TestGrowthSurvivesVolatileCache();
    TestFailedPostLinkFlushPublishesNothing();
    TestLandedFailedPublishLeaks(/*mkdir=*/false);
    TestLandedFailedPublishLeaks(/*mkdir=*/true);
    TestNoFlushDeviceProceeds();
    TestUnwrittenTailReadsAsZeros();
    TestResizeRefusesDamagedFile();
    TestGrowUsesClustersBehindTheSize();
    TestFailedGrowIntoSpareClusters();
    TestShrinkOfAVeryLongFile();
    TestDirectoryGrowthRefusesFreeCluster();
    TestContiguousTransfersUseRuns();
    TestRunTransfersAreByteExact();
    TestRunTransferErrors();
    TestUnwrittenTailOnRunPath();
    return ::duetos_host_test::finish_main("exfat_multisector");
}

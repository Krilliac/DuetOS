/*
 * Hosted unit + integration tests for DuetOS scoped NTFS write engine
 * (`kernel/fs/ntfs.cpp`, `kernel/fs/ntfs_write.cpp`, `kernel/fs/ntfs_rust`).
 *
 * Exercises:
 *   1. Hardware safety / ownership gate (`kDuetOsVolumeSerial`, read-only
 *      block devices, foreign NTFS read-only interop + write refusal,
 *      `BlockOwnedRegionAdd` registered ONLY on owned writable volumes).
 *   2. Create, lookup, resident read/write/overwrite, promotion to multi-run
 *      non-resident `$DATA`, and past-EOF gap zero-fill across 512 B and 4 KiB
 *      cluster/sector geometries.
 *   3. `NtfsTruncateFile`: grow with zero-fill, shrink releasing tail clusters
 *      to `$Bitmap`, and shrink-to-resident demotion (including `new_size = 0`)
 *      with zero leaked clusters.
 *   4. `NtfsDeleteFile`: empty regular files/dirs, slot reclamation, refusal on
 *      `/`, system records `< 24`, and non-empty directories.
 *   5. `NtfsRename`: in-dir (including case-only rename), cross-dir move,
 *      regular-file overwrite with old resource cleanup, dir-into-descendant
 *      cycle refusal, and cross-kind collision refusal.
 *   6. Large directory `$I30` spill from resident `$INDEX_ROOT` into
 *      `$INDEX_ALLOCATION` INDX blocks (multi-block growth, empty block 0
 *      retention while block 1 remains occupied, reclaim + slot reuse).
 *   7. `$LogFile` (record 2) circular `RCRD`/`DLOG` commit records & LSN/USN
 *      progression, disk-full (`OutOfMemory`) & write-error (`IoError`)
 *      cluster rollback with zero leaked `$Bitmap` bits.
 */

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/ntfs.h"
#include "fs/ntfs_rust/include/ntfs_rust.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "page_cache_identity_probe.h"
#include "sched/sched.h"
#include "util/unicode.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::fs::ntfs;

struct HostDisk
{
    std::vector<u8> bytes;
    u32 sector_size = 512;
    u64 sector_count = 0;
    bool writable = true;
    bool active = false;
    u32 flush_count = 0;
    u32 write_calls = 0;
    u32 fail_write_at_call = 0xFFFFFFFFu;
    u32 generation = 1; // goes up when the disk is replaced
    const char* name = "ram0";
};

struct OwnedRegionRecord
{
    u32 handle;
    u64 first_lba;
    u64 count;
    const char* tag;
};

constexpr u32 kMaxHostDisks = 16;
HostDisk g_disks[kMaxHostDisks];
u32 g_disk_count = 0;
std::vector<OwnedRegionRecord> g_owned_regions;
std::uintptr_t g_main_stack_top = 0;
bool g_dma_on_stack_detected = false;

void ResetHostEnv()
{
    NtfsResetRegistry();
    for (u32 i = 0; i < kMaxHostDisks; ++i)
        g_disks[i] = HostDisk{};
    g_disk_count = 0;
    g_owned_regions.clear();
    g_dma_on_stack_detected = false;
}

bool HasOwnedRegionFor(u32 handle)
{
    for (const auto& rec : g_owned_regions)
    {
        if (rec.handle == handle)
            return true;
    }
    return false;
}

void CheckDmaBufferNotOnStack(const void* buf)
{
    const u8 local_probe = 0;
    const auto p = reinterpret_cast<std::uintptr_t>(buf);
    const auto local_addr = reinterpret_cast<std::uintptr_t>(&local_probe);
    if (g_main_stack_top != 0)
    {
        const std::uintptr_t lo = (local_addr < g_main_stack_top) ? local_addr : g_main_stack_top;
        const std::uintptr_t hi = (local_addr > g_main_stack_top) ? local_addr : g_main_stack_top;
        if (p >= lo && p <= hi)
            g_dma_on_stack_detected = true;
    }
    const std::uintptr_t dist = (p > local_addr) ? (p - local_addr) : (local_addr - p);
    if (dist < 4096u)
        g_dma_on_stack_detected = true;
}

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
    for (u32 i = 0; i < 8; ++i)
        p[i] = static_cast<u8>((v >> (i * 8)) & 0xFFu);
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

u64 LoadLe64(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8; ++i)
        v |= static_cast<u64>(p[i]) << (i * 8);
    return v;
}

// Create a minimal foreign NTFS disk image directly in g_disks (`volume_serial`
// != kDuetOsVolumeSerial) with one root entry `hello.txt` in MFT record 24.
u32 CreateForeignNtfsDisk(u64 volume_serial, bool device_writable)
{
    const u32 h = g_disk_count++;
    HostDisk& d = g_disks[h];
    d.sector_size = 512;
    d.sector_count = 256;
    d.writable = device_writable;
    d.active = true;
    d.name = "foreign0";
    d.bytes.assign(static_cast<std::size_t>(d.sector_count) * 512u, 0);

    // Boot sector @ LBA 0.
    u8* bs = &d.bytes[0];
    bs[0] = 0xEB;
    bs[1] = 0x52;
    bs[2] = 0x90;
    std::memcpy(bs + 3, "NTFS    ", 8);
    StoreLe16(bs + 0x0B, 512);
    bs[0x0D] = 1;
    bs[0x15] = 0xF8;
    StoreLe64(bs + 0x28, d.sector_count);
    StoreLe64(bs + 0x30, 4);  // $MFT LCN 4 (LBA 4)
    StoreLe64(bs + 0x38, 60); // $MFTMirr
    bs[0x40] = static_cast<u8>(static_cast<i8>(-10));
    bs[0x44] = 1;
    StoreLe64(bs + 0x48, volume_serial);
    bs[510] = 0x55;
    bs[511] = 0xAA;

    // Helper: write one MFT record into $MFT with USA fixup.
    auto put_mft = [&](u32 rec_idx, const u8* rec_data)
    {
        std::size_t off = (4u + static_cast<std::size_t>(rec_idx) * 2u) * 512u;
        std::memcpy(&d.bytes[off], rec_data, 1024);
        EXPECT_TRUE(duetos_ntfs_stamp_usa(&d.bytes[off], 1024, 512, 0x30, 1));
    };

    // Root directory record 5 with resident `$INDEX_ROOT` containing `hello.txt` -> record 24.
    {
        u8 rec[1024] = {};
        StoreLe32(rec + 0, kFileRecordMagic);
        StoreLe16(rec + 0x14, 0x38);
        StoreLe16(rec + 0x16, 0x0003);
        const char kName[] = "hello.txt";
        constexpr u32 kUnits = 9;
        constexpr u32 kKeyLen = 0x42 + kUnits * 2;
        constexpr u32 kEntryLen = 0x10 + ((kKeyLen + 7u) & ~7u);
        u32 attr = 0x38;
        u32 val = attr + 0x18;
        u32 ihdr = val + 0x10;
        u32 ent = ihdr + 0x10;
        StoreLe64(rec + ent + 0x00, 24);
        StoreLe16(rec + ent + 0x08, static_cast<u16>(kEntryLen));
        StoreLe16(rec + ent + 0x0A, static_cast<u16>(kKeyLen));
        StoreLe16(rec + ent + 0x0C, 0);
        rec[ent + 0x10 + 0x40] = kUnits;
        for (u32 i = 0; i < kUnits; ++i)
            rec[ent + 0x10 + 0x42 + i * 2] = static_cast<u8>(kName[i]);
        u32 last = ent + kEntryLen;
        StoreLe16(rec + last + 0x08, 0x10);
        StoreLe16(rec + last + 0x0C, 0x0002);
        u32 used_end = last + 0x10;
        u32 val_len = used_end - val;
        StoreLe32(rec + ihdr + 0x00, 0x10);
        StoreLe32(rec + ihdr + 0x04, used_end - ihdr);
        StoreLe32(rec + ihdr + 0x08, used_end - ihdr);
        StoreLe32(rec + attr + 0x00, kAttrTypeIndexRoot);
        StoreLe32(rec + attr + 0x04, 0x18 + val_len);
        StoreLe32(rec + attr + 0x10, val_len);
        StoreLe16(rec + attr + 0x14, 0x18);
        StoreLe32(rec + used_end, kAttrTypeEnd);
        put_mft(5, rec);
    }

    // Record 24 (`hello.txt` with resident payload "FOREIGN").
    {
        u8 rec[1024] = {};
        StoreLe32(rec + 0, kFileRecordMagic);
        StoreLe16(rec + 0x14, 0x38);
        StoreLe16(rec + 0x16, 0x0001);
        const char kPayload[] = "FOREIGN";
        u32 attr = 0x38;
        StoreLe32(rec + attr + 0x00, kAttrTypeData);
        StoreLe32(rec + attr + 0x04, 0x20);
        StoreLe32(rec + attr + 0x10, 7);
        StoreLe16(rec + attr + 0x14, 0x18);
        std::memcpy(rec + attr + 0x18, kPayload, 7);
        StoreLe32(rec + attr + 0x20, kAttrTypeEnd);
        put_mft(24, rec);
    }

    return h;
}

u64 CountFreeClustersFromDiskBitmap(const Volume& v)
{
    u8 rec6[kMaxMftRecordSize] = {};
    if (!NtfsReadMftRecord(v, kMftRecordBitmap, rec6))
        return 0;
    DataLocation bm{};
    if (!NtfsResolveData(v, rec6, &bm) || !bm.valid || bm.resident)
        return 0;
    u64 free_cnt = 0;
    const u64 bpc = static_cast<u64>(v.bytes_per_sector) * v.sectors_per_cluster;
    const u64 total_clusters = (v.total_sectors * v.bytes_per_sector) / bpc;
    for (u64 byte_off = 0; byte_off < bm.size_bytes; byte_off += 4096)
    {
        u64 chunk = bm.size_bytes - byte_off;
        if (chunk > 4096)
            chunk = 4096;
        u8 buf[4096] = {};
        u64 got = 0;
        if (!NtfsReadFile(v, rec6, bm, byte_off, buf, chunk, &got) || got != chunk)
            return 0;
        for (u64 i = 0; i < chunk; ++i)
        {
            for (u32 b = 0; b < 8; ++b)
            {
                const u64 abs_bit = (byte_off + i) * 8u + b;
                if (abs_bit >= total_clusters)
                    return free_cnt;
                if ((buf[i] & (1u << b)) == 0)
                    ++free_cnt;
            }
        }
    }
    return free_cnt;
}

void ReadAndAssertFileEquals(const Volume& v, u64 mft_ref, const std::vector<u8>& expected)
{
    u8 rec[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(v, mft_ref, rec)));
    DataLocation data{};
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(v, rec, &data)));
    EXPECT_TRUE(data.valid);
    EXPECT_EQ(data.size_bytes, expected.size());
    std::vector<u8> actual(expected.size() + 32u, 0xCCu);
    u64 nread = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsReadFile(v, rec, data, 0, actual.data(), expected.size() + 32u, &nread)));
    EXPECT_EQ(nread, expected.size());
    if (!expected.empty())
        EXPECT_EQ(std::memcmp(actual.data(), expected.data(), expected.size()), 0);
}

void TestOwnershipGateAndForeignReadOnlyRefusal()
{
    ResetHostEnv();

    // Case A: foreign serial on WRITABLE disk must still remain strictly RO.
    const u32 h_foreign = CreateForeignNtfsDisk(0x1122334455667788ULL, true);
    auto pr_f = NtfsProbe(h_foreign);
    EXPECT_TRUE(static_cast<bool>(pr_f));
    EXPECT_FALSE(HasOwnedRegionFor(h_foreign));

    Volume* vf = NtfsVolumeByHandleMutable(h_foreign);
    EXPECT_TRUE(vf != nullptr);
    EXPECT_FALSE(NtfsVolumeIsDuetOsOwned(vf));
    EXPECT_FALSE(NtfsVolumeIsWritable(vf));
    EXPECT_TRUE(vf->read_only);

    // Foreign read interop works!
    DirEntry de{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*vf, "/hello.txt", &de)));
    EXPECT_EQ(de.mft_reference, 24u);
    ReadAndAssertFileEquals(*vf, 24, {'F', 'O', 'R', 'E', 'I', 'G', 'N'});

    // Every mutating API returns PermissionDenied without modifying disk bytes.
    const std::vector<u8> snap = g_disks[h_foreign].bytes;
    u64 dummy = 0;
    EXPECT_EQ(NtfsCreateFile(*vf, "/bad.txt", false, &dummy).error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(NtfsWriteFile(*vf, 24, 0, "X", 1, &dummy).error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(NtfsTruncateFile(*vf, 24, 1).error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(NtfsDeleteFile(*vf, "/hello.txt").error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(NtfsRename(*vf, "/hello.txt", "/moved.txt").error(), core::ErrorCode::PermissionDenied);
    u8 fake_rec[1024] = {};
    StoreLe32(fake_rec, kFileRecordMagic);
    StoreLe16(fake_rec + 0x14, 0x38);
    EXPECT_EQ(NtfsWriteMftRecord(*vf, 24, fake_rec).error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(g_disks[h_foreign].bytes, snap);

    // Case B: DuetOS-owned serial on a READ-ONLY block device must stay RO.
    const u32 h_owned_ro = CreateForeignNtfsDisk(kDuetOsVolumeSerial, false);
    EXPECT_TRUE(static_cast<bool>(NtfsProbe(h_owned_ro)));
    EXPECT_FALSE(HasOwnedRegionFor(h_owned_ro));
    Volume* vro = NtfsVolumeByHandleMutable(h_owned_ro);
    EXPECT_TRUE(NtfsVolumeIsDuetOsOwned(vro));
    EXPECT_FALSE(NtfsVolumeIsWritable(vro));
    EXPECT_EQ(NtfsCreateFile(*vro, "/ro.txt", false, &dummy).error(), core::ErrorCode::PermissionDenied);

    // Case C: DuetOS-owned WRITABLE volume registers owned region and allows writes.
    auto rw_res = NtfsCreateOwnedVolumeInRam("owned-rw", 512, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(rw_res));
    const u32 h_rw = rw_res.value();
    EXPECT_TRUE(HasOwnedRegionFor(h_rw));
    Volume* vrw = NtfsVolumeByHandleMutable(h_rw);
    EXPECT_TRUE(NtfsVolumeIsDuetOsOwned(vrw));
    EXPECT_TRUE(NtfsVolumeIsWritable(vrw));
    EXPECT_FALSE(vrw->read_only);
}

void TestCreateLookupWritePromoteAndGapZeroFill()
{
    const u16 sec_sizes[2] = {512u, 4096u};
    const u8 spcs[2] = {1u, 1u};
    const u32 rec_sizes[2] = {1024u, 4096u};
    const u64 sec_counts[2] = {1024u, 256u};

    for (u32 g = 0; g < 2; ++g)
    {
        ResetHostEnv();
        auto r = NtfsCreateOwnedVolumeInRam("geom", sec_counts[g], sec_sizes[g], spcs[g], rec_sizes[g], rec_sizes[g]);
        EXPECT_TRUE(static_cast<bool>(r));
        Volume* v = NtfsVolumeByHandleMutable(r.value());
        EXPECT_TRUE(v != nullptr);

        EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/docs", true, nullptr)));
        u64 file_ref = 0;
        EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/docs/readme.txt", false, &file_ref)));
        EXPECT_TRUE(file_ref >= kFirstUserMftRecord);

        DirEntry de{};
        EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/docs/readme.txt", &de)));
        EXPECT_EQ(de.mft_reference, file_ref);
        EXPECT_FALSE(de.is_directory);

        // Resident write + in-place overwrite.
        std::vector<u8> expect = {'H', 'e', 'l', 'l', 'o', ' ', 'W', 'o', 'r', 'l', 'd'};
        u64 nw = 0;
        EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, file_ref, 0, expect.data(), expect.size(), &nw)));
        EXPECT_EQ(nw, expect.size());
        ReadAndAssertFileEquals(*v, file_ref, expect);

        EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, file_ref, 6, "NTFS!", 5, &nw)));
        std::memcpy(expect.data() + 6, "NTFS!", 5);
        ReadAndAssertFileEquals(*v, file_ref, expect);

        // Promote resident -> multi-cluster non-resident + gap zero-fill past EOF.
        std::vector<u8> big(6000);
        for (u32 i = 0; i < 6000; ++i)
            big[i] = static_cast<u8>((i * 29u + 7u) & 0xFFu);
        EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, file_ref, 0, big.data(), big.size(), &nw)));
        EXPECT_EQ(nw, big.size());

        // Write past EOF leaving a 2500-byte zero-filled gap.
        const u64 tail_off = 8500;
        const char tail_str[] = "TAIL-MARKER";
        EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, file_ref, tail_off, tail_str, 11, &nw)));
        EXPECT_EQ(nw, 11u);

        std::vector<u8> full_expect(tail_off + 11u, 0);
        std::memcpy(full_expect.data(), big.data(), big.size());
        std::memcpy(full_expect.data() + tail_off, tail_str, 11);
        ReadAndAssertFileEquals(*v, file_ref, full_expect);

        u8 rec[kMaxMftRecordSize] = {};
        DataLocation loc{};
        EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, file_ref, rec)));
        EXPECT_TRUE(static_cast<bool>(NtfsResolveData(*v, rec, &loc)));
        EXPECT_FALSE(loc.resident);
    }
}

void TestTruncateGrowShrinkDemoteAndClusterLeakCheck()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("trunc", 1024, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);

    const u64 initial_free = CountFreeClustersFromDiskBitmap(*v);
    EXPECT_TRUE(initial_free > 100);

    u64 fref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/shrink.bin", false, &fref)));

    // Resident grow via truncate.
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, fref, 20)));
    ReadAndAssertFileEquals(*v, fref, std::vector<u8>(20, 0));

    // Grow non-resident to 5000 bytes, write pattern, then shrink non-resident -> 2048.
    std::vector<u8> pat(5000);
    for (u32 i = 0; i < 5000; ++i)
        pat[i] = static_cast<u8>((i * 13u + 3u) & 0xFFu);
    u64 nw = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 0, pat.data(), pat.size(), &nw)));
    const u64 free_at_5000 = CountFreeClustersFromDiskBitmap(*v);
    EXPECT_EQ(initial_free - free_at_5000, 10u); // ceil(5000 / 512) = 10 clusters

    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, fref, 2048)));
    const u64 free_at_2048 = CountFreeClustersFromDiskBitmap(*v);
    EXPECT_EQ(initial_free - free_at_2048, 4u); // 2048 / 512 = 4 clusters
    ReadAndAssertFileEquals(*v, fref, std::vector<u8>(pat.begin(), pat.begin() + 2048));

    // Shrink small enough to demote back to resident `$DATA`, releasing all 4 clusters.
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, fref, 19)));
    EXPECT_EQ(CountFreeClustersFromDiskBitmap(*v), initial_free);
    u8 rec[kMaxMftRecordSize] = {};
    DataLocation loc{};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, fref, rec)));
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(*v, rec, &loc)));
    EXPECT_TRUE(loc.resident);
    ReadAndAssertFileEquals(*v, fref, std::vector<u8>(pat.begin(), pat.begin() + 19));

    // Grow again non-resident then truncate to 0.
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, fref, 4096)));
    EXPECT_EQ(initial_free - CountFreeClustersFromDiskBitmap(*v), 8u);
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, fref, 0)));
    EXPECT_EQ(CountFreeClustersFromDiskBitmap(*v), initial_free);
    ReadAndAssertFileEquals(*v, fref, {});
}

void TestDeleteAndSystemRecordProtections()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("del", 1024, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);

    const u64 free0 = CountFreeClustersFromDiskBitmap(*v);

    EXPECT_EQ(NtfsDeleteFile(*v, "/").error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(NtfsDeleteFile(*v, "/missing.txt").error(), core::ErrorCode::NotFound);
    u64 nw = 0;
    EXPECT_EQ(NtfsWriteFile(*v, 0, 0, "x", 1, &nw).error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(NtfsTruncateFile(*v, 6, 0).error(), core::ErrorCode::PermissionDenied);
    EXPECT_EQ(NtfsWriteMftRecord(*v, 0, nullptr).error(), core::ErrorCode::InvalidArgument);

    // Inject a synthetic root entry pointing to system MFT record 4 ($AttrDef) and
    // confirm NtfsDeleteFile refuses deleting system records < 24.
    {
        u8 root_rec[kMaxMftRecordSize] = {};
        EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, kMftRecordRoot, root_rec)));
        u32 ir_off = 0x38;
        while (ir_off < v->mft_record_size && LoadLe32(root_rec + ir_off) != kAttrTypeIndexRoot)
            ir_off += LoadLe32(root_rec + ir_off + 4);
        const u16 val_off = static_cast<u16>(static_cast<u16>(root_rec[ir_off + 0x14]) |
                                             (static_cast<u16>(root_rec[ir_off + 0x15]) << 8));
        const u32 ihdr = ir_off + val_off + 0x10;
        const u32 ent = ihdr + 0x10;
        constexpr u32 kUnits = 8;
        constexpr u32 kKeyLen = 0x42 + kUnits * 2;
        constexpr u32 kEntLen = 0x10 + ((kKeyLen + 7u) & ~7u);
        const char kSysName[] = "$AttrDef";
        u8 ent_buf[kEntLen] = {};
        StoreLe64(ent_buf, kMftRecordAttrDef);
        StoreLe16(ent_buf + 0x08, static_cast<u16>(kEntLen));
        StoreLe16(ent_buf + 0x0A, static_cast<u16>(kKeyLen));
        ent_buf[0x10 + 0x40] = kUnits;
        for (u32 i = 0; i < kUnits; ++i)
            ent_buf[0x10 + 0x42 + i * 2] = static_cast<u8>(kSysName[i]);
        std::memcpy(root_rec + ent, ent_buf, kEntLen);
        StoreLe16(root_rec + ent + kEntLen + 0x08, 0x10);
        StoreLe16(root_rec + ent + kEntLen + 0x0C, 0x0002);
        StoreLe32(root_rec + ihdr + 0x04, 0x10 + kEntLen + 0x10);
        StoreLe32(root_rec + ihdr + 0x08, 0x10 + kEntLen + 0x10);
        const u32 new_ir_len = ((static_cast<u32>(val_off) + 0x10u + 0x10u + kEntLen + 0x10u) + 7u) & ~7u;
        StoreLe32(root_rec + ir_off + 4, new_ir_len);
        StoreLe32(root_rec + ir_off + 0x10, 0x10 + 0x10 + kEntLen + 0x10);
        StoreLe32(root_rec + ir_off + new_ir_len, kAttrTypeEnd);
        EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, kMftRecordRoot, root_rec)));
        EXPECT_EQ(NtfsDeleteFile(*v, "/$AttrDef").error(), core::ErrorCode::PermissionDenied);
        // Restore clean empty root record before continuing user file delete tests.
        StoreLe32(root_rec + ihdr + 0x04, 0x20);
        StoreLe32(root_rec + ihdr + 0x08, 0x20);
        StoreLe16(root_rec + ent + 0x08, 0x10);
        StoreLe16(root_rec + ent + 0x0C, 0x0002);
        StoreLe32(root_rec + ir_off + 4, 0x50);
        StoreLe32(root_rec + ir_off + 0x10, 0x30);
        StoreLe32(root_rec + ir_off + 0x50, kAttrTypeEnd);
        EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, kMftRecordRoot, root_rec)));
    }

    u64 dir_ref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/dir", true, &dir_ref)));
    u64 fref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/dir/item.dat", false, &fref)));
    const std::vector<u8> data(2048, 0x5Au);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 0, data.data(), data.size(), &nw)));

    // Refuse deleting non-empty directory.
    EXPECT_EQ(NtfsDeleteFile(*v, "/dir").error(), core::ErrorCode::BadState);

    // Delete file, then recreate immediately to verify exact file slot reuse; then
    // delete both file & empty dir and verify all clusters freed.
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/dir/item.dat")));
    u64 fref_reused = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/reused.txt", false, &fref_reused)));
    EXPECT_EQ(fref_reused, fref);
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/reused.txt")));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/dir")));
    EXPECT_EQ(CountFreeClustersFromDiskBitmap(*v), free0);

    DirEntry miss{};
    EXPECT_EQ(NtfsLookupPath(*v, "/dir", &miss).error(), core::ErrorCode::NotFound);
}

// Fix A3: a deleted MFT record reused by a new file carries a new sequence
// number; the page-cache identity is the full 64-bit reference, so a mapping
// of the old file never aliases the new one (the 32-bit record alone did).
void TestReusedRecordSequenceDoesNotAlias()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("seq", 1024, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;
    const u32 handle = r.value();

    u64 old_ref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/old.txt", false, &old_ref)));
    DirEntry old_de{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/old.txt", &old_de)));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/old.txt")));

    u64 new_ref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/new.txt", false, &new_ref)));
    EXPECT_EQ(new_ref, old_ref); // the record was reused
    DirEntry new_de{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/new.txt", &new_de)));

    const u16 old_seq = a3probe::NtfsSequenceOf(old_de);
    const u16 new_seq = a3probe::NtfsSequenceOf(new_de);
    EXPECT_TRUE(old_seq != new_seq);
    EXPECT_FALSE(a3probe::IdEq(a3probe::NtfsId(handle, old_ref, old_seq), a3probe::NtfsId(handle, new_ref, new_seq)));
    // Same incarnation: the identity is stable.
    EXPECT_TRUE(a3probe::IdEq(a3probe::NtfsId(handle, new_ref, new_seq), a3probe::NtfsId(handle, new_ref, new_seq)));
}

void TestRenameCrossDirCaseOverwriteAndCycleRefusal()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("ren", 1024, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);

    const u64 free0 = CountFreeClustersFromDiskBitmap(*v);
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/a", true, nullptr)));
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/a/sub", true, nullptr)));
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/b", true, nullptr)));

    u64 f1 = 0;
    u64 f2 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/a/alpha.txt", false, &f1)));
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/b/victim.txt", false, &f2)));

    u64 nw = 0;
    const std::vector<u8> payload1(1600, 0x31u);
    const std::vector<u8> payload2(2100, 0x77u);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, f1, 0, payload1.data(), payload1.size(), &nw)));
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, f2, 0, payload2.data(), payload2.size(), &nw)));

    // Case-only in-dir rename preserves MFT ref and content.
    EXPECT_TRUE(static_cast<bool>(NtfsRename(*v, "/a/alpha.txt", "/a/ALPHA.TXT")));
    DirEntry de{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/a/ALPHA.TXT", &de)));
    EXPECT_EQ(de.mft_reference, f1);
    EXPECT_EQ(std::strcmp(de.name, "ALPHA.TXT"), 0);

    // Cycle / descendant move refusals for directories + exact self-rename no-op.
    EXPECT_EQ(NtfsRename(*v, "/a", "/a/sub/loop").error(), core::ErrorCode::InvalidArgument);
    EXPECT_EQ(NtfsRename(*v, "/a", "/a/into_self").error(), core::ErrorCode::InvalidArgument);
    EXPECT_TRUE(static_cast<bool>(NtfsRename(*v, "/a", "/a")));
    // Verify old-case lookup misses after case-only rename while colliding case insert is rejected.
    EXPECT_EQ(NtfsLookupPath(*v, "/a/alpha.txt", &de).error(), core::ErrorCode::NotFound);
    EXPECT_EQ(NtfsCreateFile(*v, "/a/alpha.txt", false, nullptr).error(), core::ErrorCode::AlreadyExists);

    // Cross-kind collision refusal.
    EXPECT_EQ(NtfsRename(*v, "/a/ALPHA.TXT", "/b").error(), core::ErrorCode::AlreadyExists);
    EXPECT_EQ(NtfsRename(*v, "/b", "/a/ALPHA.TXT").error(), core::ErrorCode::AlreadyExists);

    // Regular-file overwrite frees overwritten target's clusters!
    EXPECT_TRUE(static_cast<bool>(NtfsRename(*v, "/a/ALPHA.TXT", "/b/victim.txt")));
    EXPECT_EQ(NtfsLookupPath(*v, "/a/ALPHA.TXT", &de).error(), core::ErrorCode::NotFound);
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/b/victim.txt", &de)));
    EXPECT_EQ(de.mft_reference, f1);
    ReadAndAssertFileEquals(*v, f1, payload1);

    // Directory move updates descendant lookup paths cleanly.
    EXPECT_TRUE(static_cast<bool>(NtfsRename(*v, "/b", "/b_moved")));
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/b_moved/victim.txt", &de)));
    EXPECT_EQ(de.mft_reference, f1);

    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/b_moved/victim.txt")));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/b_moved")));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/a/sub")));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/a")));
    EXPECT_EQ(CountFreeClustersFromDiskBitmap(*v), free0);
}

void TestDirectoryI30SpillToIndxBlocksAndDeleteReclaim()
{
    ResetHostEnv();
    // 2048 sectors = 1 MiB, 32 initial MFT slots growing via GrowMftTable -> 40+ slots!
    auto r = NtfsCreateOwnedVolumeInRam("bigdir", 2048, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);

    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/many", true, nullptr)));

    constexpr u32 kCount = 35;
    for (u32 i = 0; i < kCount; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/many/entry_%02u.bin", i);
        EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, path, false, nullptr)));
    }

    DirEntry many_de{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/many", &many_de)));

    DirEntry listed[64];
    u32 list_count = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsEnumerateDir(*v, many_de.mft_reference, listed, 64, &list_count)));
    EXPECT_EQ(list_count, kCount);

    // Lookup first and last entries across multi-block INDX directory, and
    // confirm case-colliding duplicate creation is rejected cleanly.
    DirEntry hit{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/many/entry_00.bin", &hit)));
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/many/entry_34.bin", &hit)));
    EXPECT_EQ(NtfsCreateFile(*v, "/many/ENTRY_00.BIN", false, nullptr).error(), core::ErrorCode::AlreadyExists);

    // Delete ALL early entries (clearing INDX block 0 entries) while keeping later
    // entries in INDX block 1+: lookups for remaining entries MUST STILL succeed!
    for (u32 i = 0; i < 15; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/many/entry_%02u.bin", i);
        EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, path)));
    }
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/many/entry_34.bin", &hit)));
    EXPECT_EQ(NtfsLookupPath(*v, "/many/entry_00.bin", &hit).error(), core::ErrorCode::NotFound);

    // Re-create entries (reusing freed block 0 / MFT slots) and clean up everything.
    for (u32 i = 0; i < 15; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/many/entry_%02u.bin", i);
        EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, path, false, nullptr)));
    }
    EXPECT_TRUE(static_cast<bool>(NtfsEnumerateDir(*v, many_de.mft_reference, listed, 64, &list_count)));
    EXPECT_EQ(list_count, kCount);
    for (u32 i = 0; i < kCount; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/many/entry_%02u.bin", i);
        EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, path)));
    }
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/many")));
}

void TestLogFileJournalAndRollbackOnErrors()
{
    ResetHostEnv();
    // Small volume (256 sectors = 128 KiB) to exercise $LogFile + ENOSPC rollback.
    auto r = NtfsCreateOwnedVolumeInRam("jrn", 256, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    const u32 h = r.value();
    Volume* v = NtfsVolumeByHandleMutable(h);
    EXPECT_TRUE(v != nullptr);

    u64 fref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/logtest.bin", false, &fref)));
    u64 nw = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 0, "JOURNAL-OK", 10, &nw)));

    // Inspect `$LogFile` record 2 `$DATA` stream directly.
    u8 rec2[kMaxMftRecordSize] = {};
    DataLocation log_loc{};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, kMftRecordLogFile, rec2)));
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(*v, rec2, &log_loc)));
    u8 hdr[64] = {};
    u64 got = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsReadFile(*v, rec2, log_loc, 0, hdr, sizeof(hdr), &got)));
    EXPECT_EQ(LoadLe32(hdr + 0x00), 0x44524352u); // "RCRD"
    const u64 hdr_lsn = LoadLe64(hdr + 0x08);
    EXPECT_TRUE(hdr_lsn >= 3u);
    const u64 last_slot_off = LoadLe64(hdr + 0x20);
    EXPECT_TRUE(last_slot_off >= 64u && last_slot_off + 64u <= log_loc.size_bytes);
    u8 dlog[64] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadFile(*v, rec2, log_loc, last_slot_off, dlog, sizeof(dlog), &got)));
    EXPECT_EQ(LoadLe32(dlog + 0x00), 0x474F4C44u); // "DLOG"
    EXPECT_EQ(LoadLe64(dlog + 0x08), hdr_lsn);
    EXPECT_EQ(LoadLe64(dlog + 0x18), fref);

    // ENOSPC rollback check: trying to write 512 KiB onto a 128 KiB disk MUST
    // fail with OutOfMemory without leaking any `$Bitmap` clusters.
    const u64 free_before = CountFreeClustersFromDiskBitmap(*v);
    std::vector<u8> huge(512u * 1024u, 0xEEu);
    auto oom = NtfsWriteFile(*v, fref, 0, huge.data(), huge.size(), &nw);
    EXPECT_EQ(oom.error(), core::ErrorCode::OutOfMemory);
    EXPECT_EQ(CountFreeClustersFromDiskBitmap(*v), free_before);
    ReadAndAssertFileEquals(*v, fref, {'J', 'O', 'U', 'R', 'N', 'A', 'L', '-', 'O', 'K'});

    // Simulated transient BlockDeviceWrite failure mid-payload write must fail with
    // IoError AND roll back allocated clusters back into `$Bitmap` (call 0 = bitmap
    // alloc write, call 1 = ZeroRunStreamBytes, call 2 = payload cluster write).
    g_disks[h].write_calls = 0;
    g_disks[h].fail_write_at_call = 2;
    std::vector<u8> medium(2048, 0xABu);
    auto ioe = NtfsWriteFile(*v, fref, 0, medium.data(), medium.size(), &nw);
    g_disks[h].fail_write_at_call = 0xFFFFFFFFu;
    EXPECT_EQ(ioe.error(), core::ErrorCode::IoError);
    EXPECT_EQ(CountFreeClustersFromDiskBitmap(*v), free_before);
    ReadAndAssertFileEquals(*v, fref, {'J', 'O', 'U', 'R', 'N', 'A', 'L', '-', 'O', 'K'});
}

void TestWriteFileNoHoleRefusesPastLiveEof()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("nohole", 256, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    const u32 h = r.value();
    Volume* v = NtfsVolumeByHandleMutable(h);
    EXPECT_TRUE(v != nullptr);

    u64 fref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/nohole.bin", false, &fref)));

    u64 nw = 99;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFileNoHole(*v, fref, 0, "abcdef", 6, &nw)));
    EXPECT_EQ(nw, 6u);

    // Exact-EOF append is permitted (no hole).
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFileNoHole(*v, fref, 6, "GH", 2, &nw)));
    EXPECT_EQ(nw, 2u);
    ReadAndAssertFileEquals(*v, fref, {'a', 'b', 'c', 'd', 'e', 'f', 'G', 'H'});

    // Past live EOF (non-empty and zero-length): refused with InvalidArgument, no hole.
    nw = 99;
    auto past = NtfsWriteFileNoHole(*v, fref, 10, "Z", 1, &nw);
    EXPECT_FALSE(static_cast<bool>(past));
    if (!static_cast<bool>(past))
        EXPECT_EQ(past.error(), core::ErrorCode::InvalidArgument);
    EXPECT_EQ(nw, 0u);
    auto past_zero = NtfsWriteFileNoHole(*v, fref, 10, nullptr, 0, &nw);
    EXPECT_FALSE(static_cast<bool>(past_zero));
    if (!static_cast<bool>(past_zero))
        EXPECT_EQ(past_zero.error(), core::ErrorCode::InvalidArgument);
    ReadAndAssertFileEquals(*v, fref, {'a', 'b', 'c', 'd', 'e', 'f', 'G', 'H'});

    // Shrink to 3, then positional write at old offset 5 must fail without creating a hole.
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, fref, 3)));
    nw = 99;
    auto after_shrink = NtfsWriteFileNoHole(*v, fref, 5, "Q", 1, &nw);
    EXPECT_FALSE(static_cast<bool>(after_shrink));
    if (!static_cast<bool>(after_shrink))
        EXPECT_EQ(after_shrink.error(), core::ErrorCode::InvalidArgument);
    EXPECT_EQ(nw, 0u);
    ReadAndAssertFileEquals(*v, fref, {'a', 'b', 'c'});

    // Exact new EOF (offset 3) still succeeds.
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFileNoHole(*v, fref, 3, "X", 1, &nw)));
    EXPECT_EQ(nw, 1u);
    ReadAndAssertFileEquals(*v, fref, {'a', 'b', 'c', 'X'});
}

// w3u-bb: NtfsWriteFile reports the $DATA size it read under the driver lock
// before the write changed anything. The Win32 sequential-write path decides
// whether to zero cached pages past the old end from this value, never from a
// size it read before the call (a grow through another handle in between
// would make an overwrite look like an extend and zero that grow in cache).
void TestWriteFileReportsSizeBeforeUnderLock()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("sizebefore", 256, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);

    u64 fref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/sizebefore.bin", false, &fref)));

    constexpr u64 kUnset = ~u64(0);
    u64 nw = 0;
    u64 before = kUnset;
    // Empty file, write extends it: size before is 0.
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 0, "abcd", 4, &nw, &before)));
    EXPECT_EQ(nw, 4u);
    EXPECT_EQ(before, 0u);

    // A caller read size 4, then another handle grew the file to 10 before
    // this caller's write at offset 6 ran: the reported size is the live 10,
    // so the caller sees an overwrite (6 < 10), not an extend past 4.
    const u64 stale_size = 4;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 4, "EFGHIJ", 6, &nw)));
    before = kUnset;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 6, "xy", 2, &nw, &before)));
    EXPECT_EQ(nw, 2u);
    EXPECT_EQ(before, 10u);
    EXPECT_TRUE(6u > stale_size && 6u < before);
    ReadAndAssertFileEquals(*v, fref, {'a', 'b', 'c', 'd', 'E', 'F', 'x', 'y', 'I', 'J'});

    // Sequential write past EOF (zero-filled gap): size before is the old end.
    before = kUnset;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 12, "Z", 1, &nw, &before)));
    EXPECT_EQ(before, 10u);
    ReadAndAssertFileEquals(*v, fref, {'a', 'b', 'c', 'd', 'E', 'F', 'x', 'y', 'I', 'J', 0, 0, 'Z'});

    // Zero-length write still reports the live size; a non-resident file too.
    before = kUnset;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 13, nullptr, 0, &nw, &before)));
    EXPECT_EQ(before, 13u);
    std::vector<u8> big(3000, 0x5Au);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 0, big.data(), big.size(), &nw)));
    before = kUnset;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, fref, 3000, "T", 1, &nw, &before)));
    EXPECT_EQ(before, 3000u);

    // A call refused before the size read leaves the out value alone.
    before = kUnset;
    EXPECT_FALSE(static_cast<bool>(NtfsWriteFile(*v, 0, 0, "x", 1, &nw, &before)));
    EXPECT_EQ(before, kUnset);
}

} // namespace

// =========================================================================
// Minimal hosted kernel shims for ntfs.cpp + ntfs_write.cpp + duetos_ntfs
// =========================================================================

extern "C" void rust_eh_personality() {}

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
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

namespace duetos::sched
{
struct Task;
struct Mutex;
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

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return g_disk_count;
}

const char* BlockDeviceName(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return "<invalid>";
    return g_disks[handle].name;
}

u32 BlockDeviceSectorSize(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return 0;
    return g_disks[handle].sector_size;
}

u64 BlockDeviceSectorCount(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return 0;
    return g_disks[handle].sector_count;
}

bool BlockDeviceIsWritable(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return false;
    return g_disks[handle].writable;
}

i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= g_disk_count || !g_disks[handle].active || buf == nullptr)
        return -1;
    CheckDmaBufferNotOnStack(buf);
    const HostDisk& d = g_disks[handle];
    if (count == 0 || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    const std::size_t bytes = static_cast<std::size_t>(count) * d.sector_size;
    std::memcpy(buf, &d.bytes[static_cast<std::size_t>(lba) * d.sector_size], bytes);
    return 0;
}

i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= g_disk_count || !g_disks[handle].active || buf == nullptr)
        return -1;
    CheckDmaBufferNotOnStack(buf);
    HostDisk& d = g_disks[handle];
    if (!d.writable || count == 0 || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    if (d.write_calls == d.fail_write_at_call)
    {
        ++d.write_calls;
        return -1;
    }
    ++d.write_calls;
    const std::size_t bytes = static_cast<std::size_t>(count) * d.sector_size;
    std::memcpy(&d.bytes[static_cast<std::size_t>(lba) * d.sector_size], buf, bytes);
    return 0;
}

i32 BlockDeviceFlush(u32 handle)
{
    if (handle >= g_disk_count || !g_disks[handle].active)
        return -1;
    ++g_disks[handle].flush_count;
    return 0;
}

u32 RamBlockDeviceCreate(const char* name, u32 sector_size, u64 sector_count)
{
    if (g_disk_count >= kMaxHostDisks || sector_size == 0 || sector_count == 0)
        return kBlockHandleInvalid;
    const u32 h = g_disk_count++;
    HostDisk& d = g_disks[h];
    d.bytes.assign(static_cast<std::size_t>(sector_count) * sector_size, 0);
    d.sector_size = sector_size;
    d.sector_count = sector_count;
    d.writable = true;
    d.active = true;
    d.flush_count = 0;
    d.write_calls = 0;
    d.fail_write_at_call = 0xFFFFFFFFu;
    d.name = (name != nullptr) ? name : "ram";
    return h;
}

void BlockOwnedRegionAdd(u32 handle, u64 first_lba, u64 count, const char* tag)
{
    g_owned_regions.push_back(OwnedRegionRecord{handle, first_lba, count, tag});
}

u32 BlockDeviceGeneration(u32 handle)
{
    return handle < g_disk_count ? g_disks[handle].generation : 0u;
}

// As drivers/storage/block.cpp: expected generation 0 is refused, not "any".
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected, u64 lba, u32 count, void* buf)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceRead(handle, lba, count, buf);
}

i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected, u64 lba, u32 count, const void* buf)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceWrite(handle, lba, count, buf);
}

i32 BlockDeviceFlushForGeneration(u32 handle, u32 expected)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return -1;
    return BlockDeviceFlush(handle);
}

bool BlockOwnedRegionAddForGeneration(u32 handle, u32 expected, u64 first_lba, u64 count, const char* tag)
{
    if (expected == 0u || expected != BlockDeviceGeneration(handle))
        return false;
    BlockOwnedRegionAdd(handle, first_lba, count, tag);
    return true;
}

} // namespace duetos::drivers::storage

// A block handle is a slot number: once the disk behind it was replaced, the
// volume must neither read nor write the new one, whatever is on it.
void TestVolumeStopsAfterDeviceSwap()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("swap", 1024, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;
    u64 ref = 0;
    u64 done = 0;
    std::vector<u8> payload(3000, 0x42);
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/one.txt", false, &ref)));
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, ref, 0, payload.data(), payload.size(), &done)));
    u8 rec[kMaxMftRecordSize] = {};
    DataLocation data{};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, ref, rec)));
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(*v, rec, &data)));

    HostDisk& d = g_disks[r.value()];
    ++d.generation;
    const std::vector<u8> new_disk = d.bytes;
    const u32 writes = d.write_calls;
    const u32 flushes = d.flush_count;
    std::vector<u8> back(payload.size());
    EXPECT_FALSE(static_cast<bool>(NtfsReadFile(*v, rec, data, 0, back.data(), back.size(), &done)));
    EXPECT_FALSE(static_cast<bool>(NtfsReadMftRecord(*v, ref, rec)));
    EXPECT_FALSE(static_cast<bool>(NtfsWriteFile(*v, ref, 0, payload.data(), payload.size(), &done)));
    EXPECT_FALSE(static_cast<bool>(NtfsCreateFile(*v, "/two.txt", false, &ref)));
    EXPECT_FALSE(static_cast<bool>(NtfsDeleteFile(*v, "/one.txt")));
    EXPECT_EQ(d.write_calls, writes);
    EXPECT_EQ(d.flush_count, flushes);
    EXPECT_TRUE(d.bytes == new_disk);
}

int main()
{
    const u8 stack_top_anchor = 0;
    g_main_stack_top = reinterpret_cast<std::uintptr_t>(&stack_top_anchor);

    TestOwnershipGateAndForeignReadOnlyRefusal();
    TestCreateLookupWritePromoteAndGapZeroFill();
    TestTruncateGrowShrinkDemoteAndClusterLeakCheck();
    TestDeleteAndSystemRecordProtections();
    TestReusedRecordSequenceDoesNotAlias();
    TestRenameCrossDirCaseOverwriteAndCycleRefusal();
    TestDirectoryI30SpillToIndxBlocksAndDeleteReclaim();
    TestLogFileJournalAndRollbackOnErrors();
    TestWriteFileNoHoleRefusesPastLiveEof();
    TestWriteFileReportsSizeBeforeUnderLock();
    TestVolumeStopsAfterDeviceSwap();

    EXPECT_FALSE(g_dma_on_stack_detected);
    return duetos_host_test::finish_main("ntfs_write");
}

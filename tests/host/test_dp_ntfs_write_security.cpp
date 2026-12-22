/*
 * Hosted security & correctness regression tests for FIX-dp-fat32-ntfs-route
 * (NTFS write engine surface: kernel/fs/ntfs_write.cpp):
 *   - db:s24:01: Failed NtfsRename overwrite restores the overwritten
 *     destination directory entry when removing the source entry fails.
 *   - gm:s24:00: Resident $INDEX_ROOT splice rejects index_used > val_len and
 *     u32 overflow without reading uninitialized stack or leaking bytes.
 *   - gm:s24:01: SpillIndexRootToAlloc validates $INDEX_ROOT header bounds
 *     before copying from dir_rec.
 *   - gm:s24:02: Large-directory IndexInsertEntry validates resident
 *     $INDEX_ROOT bounds before reading blk_size (no OOB read past parent_rec).
 *   - gm:s24:03: GrowMftTable validates resident $MFT $BITMAP value offset
 *     and length bounds before ByteCopy (no OOB read past sys_rec).
 *   - gm:s24:04: NtfsWriteFile and NtfsTruncateFile (grow, demote-to-resident,
 *     non-resident shrink) never expose stale cluster data when
 *     initialized_size < size_bytes.
 */

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/ntfs.h"
#include "fs/ntfs_rust/include/ntfs_rust.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "util/unicode.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string>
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
    u32 generation = 1;
    bool active = false;
    u64 fail_write_lba = ~u64{0};
    u64 swap_lba = ~u64{0};
    u32 swap_target_read = 0;
    u32 swap_read_hits = 0;
    std::vector<u8> swap_rec;
    const char* name = "ram0";
};

constexpr u32 kMaxHostDisks = 16;
HostDisk g_disks[kMaxHostDisks];
u32 g_disk_count = 0;

void ResetHostEnv()
{
    NtfsResetRegistry();
    for (u32 i = 0; i < kMaxHostDisks; ++i)
        g_disks[i] = HostDisk{};
    g_disk_count = 0;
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

u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(p[0] | (static_cast<u16>(p[1]) << 8));
}

u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

// Compute byte offset of MFT record `rec_idx` in a contiguous $MFT formatted by
// NtfsCreateOwnedVolumeInRam (MFT starts at LCN 2).
u64 MftRecordByteOffset(const Volume& v, u64 rec_idx)
{
    const u64 bpc = u64(v.bytes_per_sector) * u64(v.sectors_per_cluster);
    return v.mft_lcn * bpc + rec_idx * v.mft_record_size;
}

u64 MftRecordFirstLba(const Volume& v, u64 rec_idx)
{
    return MftRecordByteOffset(v, rec_idx) / v.bytes_per_sector;
}

// Find attribute offset in a fixup-applied MFT record buffer.
u32 FindAttrInRec(const u8* rec, u32 rec_size, u32 want_type)
{
    u32 off = LoadLe16(rec + 0x14);
    while (off + 8 <= rec_size)
    {
        const u32 type = LoadLe32(rec + off);
        if (type == kAttrTypeEnd)
            return 0;
        const u32 len = LoadLe32(rec + off + 4);
        if (len < 16 || off + len > rec_size)
            return 0;
        if (type == want_type)
            return off;
        off += len;
    }
    return 0;
}

void StampAndWriteRawMftRec(u32 h, const Volume& v, u64 rec_idx, u8* rec)
{
    const u16 usa_off = LoadLe16(rec + 0x04);
    u16 usn = LoadLe16(rec + usa_off);
    usn = (usn == 0 || usn == 0xFFFFu) ? 1u : static_cast<u16>(usn + 1u);
    EXPECT_TRUE(duetos_ntfs_stamp_usa(rec, v.mft_record_size, v.bytes_per_sector, usa_off, usn));
    const u64 off = MftRecordByteOffset(v, rec_idx);
    std::memcpy(&g_disks[h].bytes[static_cast<std::size_t>(off)], rec, v.mft_record_size);
}

std::string ReadRepoFile(const char* rel)
{
    const std::string full = std::string(DUETOS_SOURCE_DIR) + "/" + rel;
    std::ifstream in(full, std::ios::binary);
    if (!in)
        return {};
    std::ostringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// ---------------------------------------------------------------------------
// 1. db:s24:01 -- Failed NTFS rename-overwrite restores old destination
// ---------------------------------------------------------------------------
void TestRenameOverwriteRestoresDstOnSrcRemoveError()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("ntfs-ren", 512, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    const u32 h = r.value();
    Volume* v = NtfsVolumeByHandleMutable(h);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    u64 src_dir_ref = 0;
    u64 dst_dir_ref = 0;
    u64 src_file_ref = 0;
    u64 dst_file_ref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/sdir", true, &src_dir_ref)));
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/ddir", true, &dst_dir_ref)));
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/sdir/a.txt", false, &src_file_ref)));
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/ddir/b.txt", false, &dst_file_ref)));

    u64 nw = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, src_file_ref, 0, "SRC_DATA", 8, &nw)));
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, dst_file_ref, 0, "DST_OLD!", 8, &nw)));

    // Fail writes specifically to `src_dir`'s MFT record LBA so IndexInsertEntry
    // into `dst_dir` succeeds, then IndexRemoveEntry from `src_dir` fails, while
    // rollback restoring `dst_dir` succeeds!
    g_disks[h].fail_write_lba = MftRecordFirstLba(*v, src_dir_ref);
    auto ren = NtfsRename(*v, "/sdir/a.txt", "/ddir/b.txt");
    EXPECT_FALSE(static_cast<bool>(ren));
    g_disks[h].fail_write_lba = ~u64{0};

    // Old destination MUST remain accessible and hold its original data.
    DirEntry dst_check{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/ddir/b.txt", &dst_check)));
    EXPECT_EQ(dst_check.mft_reference, dst_file_ref);

    u8 rec[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, dst_check.mft_reference, rec)));
    DataLocation dl{};
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(*v, rec, &dl)));
    u8 buf[32] = {};
    u64 got = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsReadFile(*v, rec, dl, 0, buf, 8, &got)));
    EXPECT_EQ(got, 8ull);
    EXPECT_EQ(std::memcmp(buf, "DST_OLD!", 8), 0);

    // Source must also remain intact.
    DirEntry src_check{};
    EXPECT_TRUE(static_cast<bool>(NtfsLookupPath(*v, "/sdir/a.txt", &src_check)));
    EXPECT_EQ(src_check.mft_reference, src_file_ref);
}

// ---------------------------------------------------------------------------
// 2. gm:s24:00 -- Resident $INDEX_ROOT splice rejects out-of-bounds index_used
// ---------------------------------------------------------------------------
void TestResidentIndexRootSpliceBounds()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("ntfs-ir", 512, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    const u32 h = r.value();
    Volume* v = NtfsVolumeByHandleMutable(h);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    // Craft root directory (MFT record 5) with resident $INDEX_ROOT whose
    // index_used exceeds val_len (0x30) so previously list_end = 0x10 + old_used
    // read uninitialized stack bytes past val_len (up to max_ir_val) and could
    // leak stack memory to disk or fail bounds checks.
    u8 rec5[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, 5, rec5)));
    const u32 ir_off = FindAttrInRec(rec5, v->mft_record_size, kAttrTypeIndexRoot);
    EXPECT_TRUE(ir_off != 0);
    const u16 val_off = LoadLe16(rec5 + ir_off + 0x14);
    const u32 ir_val = ir_off + val_off;

    // Case 2a: index_used larger than val_len (0x180 while val_len == 0x30).
    // Inject on the 3rd read of record 5 (IndexInsertEntry:1454, after
    // NtfsFindInDir and NtfsCreateFile:2079) to exercise IndexInsertEntry's
    // own resident $INDEX_ROOT validation directly (hostile-media TOCTOU).
    u8 crafted_a[kMaxMftRecordSize] = {};
    std::memcpy(crafted_a, rec5, v->mft_record_size);
    StoreLe32(crafted_a + ir_val + 0x10 + 0x04, 0x180u);
    {
        const u16 usa_off = LoadLe16(crafted_a + 0x04);
        u16 usn = LoadLe16(crafted_a + usa_off);
        usn = (usn == 0 || usn == 0xFFFFu) ? 1u : static_cast<u16>(usn + 1u);
        EXPECT_TRUE(duetos_ntfs_stamp_usa(crafted_a, v->mft_record_size, v->bytes_per_sector, usa_off, usn));
    }
    g_disks[h].swap_lba = MftRecordFirstLba(*v, 5);
    g_disks[h].swap_target_read = 3u;
    g_disks[h].swap_read_hits = 0u;
    g_disks[h].swap_rec.assign(crafted_a, crafted_a + v->mft_record_size);

    u64 out_ref = 0;
    auto c1 = NtfsCreateFile(*v, "/leak.txt", false, &out_ref);
    EXPECT_FALSE(static_cast<bool>(c1));
    EXPECT_EQ(c1.error(), core::ErrorCode::Corrupt);

    // Case 2b: u32 wrap in 0x10 + old_used (old_used = 0xFFFFFFFC -> wraps to 0x0C < entry_start).
    u8 crafted_b[kMaxMftRecordSize] = {};
    std::memcpy(crafted_b, rec5, v->mft_record_size);
    StoreLe32(crafted_b + ir_val + 0x10 + 0x04, 0xFFFFFFFCu);
    {
        const u16 usa_off = LoadLe16(crafted_b + 0x04);
        u16 usn = LoadLe16(crafted_b + usa_off);
        usn = (usn == 0 || usn == 0xFFFFu) ? 1u : static_cast<u16>(usn + 1u);
        EXPECT_TRUE(duetos_ntfs_stamp_usa(crafted_b, v->mft_record_size, v->bytes_per_sector, usa_off, usn));
    }
    g_disks[h].swap_lba = MftRecordFirstLba(*v, 5);
    g_disks[h].swap_target_read = 3u;
    g_disks[h].swap_read_hits = 0u;
    g_disks[h].swap_rec.assign(crafted_b, crafted_b + v->mft_record_size);

    auto c2 = NtfsCreateFile(*v, "/wrap.txt", false, &out_ref);
    EXPECT_FALSE(static_cast<bool>(c2));
    EXPECT_EQ(c2.error(), core::ErrorCode::Corrupt);

    // Case 2c: entries_off < 0x10 (entry_start < 0x20, overlapping index header).
    u8 crafted_c[kMaxMftRecordSize] = {};
    std::memcpy(crafted_c, rec5, v->mft_record_size);
    StoreLe32(crafted_c + ir_val + 0x10 + 0x00, 0x04u);
    {
        const u16 usa_off = LoadLe16(crafted_c + 0x04);
        u16 usn = LoadLe16(crafted_c + usa_off);
        usn = (usn == 0 || usn == 0xFFFFu) ? 1u : static_cast<u16>(usn + 1u);
        EXPECT_TRUE(duetos_ntfs_stamp_usa(crafted_c, v->mft_record_size, v->bytes_per_sector, usa_off, usn));
    }
    g_disks[h].swap_lba = MftRecordFirstLba(*v, 5);
    g_disks[h].swap_target_read = 3u;
    g_disks[h].swap_read_hits = 0u;
    g_disks[h].swap_rec.assign(crafted_c, crafted_c + v->mft_record_size);

    auto c3 = NtfsCreateFile(*v, "/hdr.txt", false, &out_ref);
    g_disks[h].swap_lba = ~u64{0};
    EXPECT_FALSE(static_cast<bool>(c3));
    EXPECT_EQ(c3.error(), core::ErrorCode::Corrupt);
}

// ---------------------------------------------------------------------------
// 3. gm:s24:01 -- SpillIndexRootToAlloc validates $INDEX_ROOT header bounds
// ---------------------------------------------------------------------------
void TestSpillIndexRootBounds()
{
    // Verify SpillIndexRootToAlloc itself validates resident flag, val_off,
    // val_len, entry_start, and list_end against rec_size (defense-in-depth).
    const std::string src = ReadRepoFile("kernel/fs/ntfs_write.cpp");
    const std::size_t pos = src.find("SpillIndexRootToAlloc(");
    EXPECT_TRUE(pos != std::string::npos);
    if (pos == std::string::npos)
        return;
    const std::size_t end = src.find("Result<void> IndexInsertEntry(", pos);
    EXPECT_TRUE(end != std::string::npos);
    const std::string body = src.substr(pos, end - pos);
    EXPECT_TRUE(body.find("ValidateResidentIndexRoot(") != std::string::npos);
}

// ---------------------------------------------------------------------------
// 4. gm:s24:02 -- Large-dir IndexInsertEntry validates $INDEX_ROOT before blk_size
// ---------------------------------------------------------------------------
void TestLargeDirIndexRootValOffOob()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("ntfs-big", 1024, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    const u32 h = r.value();
    Volume* v = NtfsVolumeByHandleMutable(h);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    u64 dir_ref = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/big", true, &dir_ref)));
    // Insert enough files to spill /big into $INDEX_ALLOCATION.
    for (u32 i = 0; i < 12; ++i)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/big/file_number_%02u.txt", i);
        u64 fref = 0;
        EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, path, false, &fref)));
    }

    u8 dir_rec[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, dir_ref, dir_rec)));
    const u32 ia_off = FindAttrInRec(dir_rec, v->mft_record_size, kAttrTypeIndexAlloc);
    const u32 ir_off = FindAttrInRec(dir_rec, v->mft_record_size, kAttrTypeIndexRoot);
    EXPECT_TRUE(ia_off != 0 && ir_off != 0);

    // Corrupt $INDEX_ROOT val_off to 0xF000 (61 KiB past 4 KiB g_w_parent_rec)
    // on the 3rd read of dir_ref (IndexInsertEntry:1454, after NtfsFindInDir
    // and NtfsCreateFile:2079) so IndexInsertEntry's large-dir path reads it.
    StoreLe16(dir_rec + ir_off + 0x14, 0xF000u);
    {
        const u16 usa_off = LoadLe16(dir_rec + 0x04);
        u16 usn = LoadLe16(dir_rec + usa_off);
        usn = (usn == 0 || usn == 0xFFFFu) ? 1u : static_cast<u16>(usn + 1u);
        EXPECT_TRUE(duetos_ntfs_stamp_usa(dir_rec, v->mft_record_size, v->bytes_per_sector, usa_off, usn));
    }
    g_disks[h].swap_lba = MftRecordFirstLba(*v, dir_ref);
    g_disks[h].swap_target_read = 3u;
    g_disks[h].swap_read_hits = 0u;
    g_disks[h].swap_rec.assign(dir_rec, dir_rec + v->mft_record_size);

    u64 fref = 0;
    auto res = NtfsCreateFile(*v, "/big/trigger_oob.txt", false, &fref);
    g_disks[h].swap_lba = ~u64{0};
    EXPECT_FALSE(static_cast<bool>(res));
    EXPECT_EQ(res.error(), core::ErrorCode::Corrupt);
}

// ---------------------------------------------------------------------------
// 5. gm:s24:03 -- GrowMftTable validates $MFT $BITMAP bounds before ByteCopy
// ---------------------------------------------------------------------------
void TestGrowMftTableBitmapBounds()
{
    ResetHostEnv();
    // 160 sectors (< 192 clusters -> init_mft_records = 32; user records 24..31 = 8 slots).
    auto r = NtfsCreateOwnedVolumeInRam("ntfs-mft", 160, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    const u32 h = r.value();
    Volume* v = NtfsVolumeByHandleMutable(h);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    // Fill records 24..31 so the 9th create enters GrowMftTable.
    for (u32 i = 0; i < 8; ++i)
    {
        char path[32];
        std::snprintf(path, sizeof(path), "/f%u.txt", i);
        u64 fref = 0;
        EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, path, false, &fref)));
    }

    // Corrupt $MFT record 0's resident $BITMAP val_off to 0xF000 (past
    // g_w_sys_rec) on the 2nd read of record 0 (GrowMftTable:747, after
    // AllocMftRecord:855 sees the full bitmap and enters GrowMftTable).
    u8 rec0[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, kMftRecordMft, rec0)));
    const u32 bm_off = FindAttrInRec(rec0, v->mft_record_size, kAttrTypeBitmap);
    EXPECT_TRUE(bm_off != 0);
    StoreLe16(rec0 + bm_off + 0x14, 0xF000u);
    {
        const u16 usa_off = LoadLe16(rec0 + 0x04);
        u16 usn = LoadLe16(rec0 + usa_off);
        usn = (usn == 0 || usn == 0xFFFFu) ? 1u : static_cast<u16>(usn + 1u);
        EXPECT_TRUE(duetos_ntfs_stamp_usa(rec0, v->mft_record_size, v->bytes_per_sector, usa_off, usn));
    }
    g_disks[h].swap_lba = MftRecordFirstLba(*v, kMftRecordMft);
    g_disks[h].swap_target_read = 2u;
    g_disks[h].swap_read_hits = 0u;
    g_disks[h].swap_rec.assign(rec0, rec0 + v->mft_record_size);

    u64 fref = 0;
    auto res = NtfsCreateFile(*v, "/trigger_grow.txt", false, &fref);
    g_disks[h].swap_lba = ~u64{0};
    EXPECT_FALSE(static_cast<bool>(res));
    EXPECT_EQ(res.error(), core::ErrorCode::Corrupt);
}

// ---------------------------------------------------------------------------
// 6. gm:s24:04 -- Write & truncate never expose uninitialized cluster data
// ---------------------------------------------------------------------------
void SetupUninitializedTailFile(u32 h, Volume& v, u64 mft_ref, u64 size_bytes, u64 init_size)
{
    // First write size_bytes of sentinel 0xA5 so backing clusters contain stale data.
    std::vector<u8> stale(static_cast<std::size_t>(size_bytes), 0xA5u);
    for (u64 i = 0; i < init_size && i < size_bytes; ++i)
        stale[static_cast<std::size_t>(i)] = static_cast<u8>('A' + (i % 26u));
    u64 nw = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(v, mft_ref, 0, stale.data(), stale.size(), &nw)));
    EXPECT_EQ(nw, size_bytes);

    // Patch non-resident $DATA header initialized_size (offset 0x38) down to init_size,
    // leaving 0xA5 stale bytes in the backing clusters for [init_size .. size_bytes).
    u8 rec[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(v, mft_ref, rec)));
    const u32 data_off = FindAttrInRec(rec, v.mft_record_size, kAttrTypeData);
    EXPECT_TRUE(data_off != 0 && rec[data_off + 8] == 1);
    StoreLe64(rec + data_off + 0x30, size_bytes);
    StoreLe64(rec + data_off + 0x38, init_size);
    StampAndWriteRawMftRec(h, v, mft_ref, rec);
}

void AssertRegionZero(const Volume& v, u64 mft_ref, u64 start, u64 len)
{
    u8 rec[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(v, mft_ref, rec)));
    DataLocation dl{};
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(v, rec, &dl)));
    std::vector<u8> buf(static_cast<std::size_t>(len), 0xEEu);
    u64 got = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsReadFile(v, rec, dl, start, buf.data(), len, &got)));
    EXPECT_EQ(got, len);
    for (u64 i = 0; i < len; ++i)
    {
        if (buf[static_cast<std::size_t>(i)] != 0u)
        {
            EXPECT_EQ(buf[static_cast<std::size_t>(i)], 0u);
            break;
        }
    }
}

void TestUninitializedClusterDataNotExposed()
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("ntfs-init", 512, 512, 1, 1024, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    const u32 h = r.value();
    Volume* v = NtfsVolumeByHandleMutable(h);
    EXPECT_TRUE(v != nullptr);
    if (v == nullptr)
        return;

    // 6a: Write past initialized_size, strictly inside size_bytes.
    u64 f1 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/u1.bin", false, &f1)));
    SetupUninitializedTailFile(h, *v, f1, 4096, 100);
    u64 nw = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, f1, 2000, "HI", 2, &nw)));
    AssertRegionZero(*v, f1, 100, 1900);
    AssertRegionZero(*v, f1, 2002, 2094);

    // 6b: Write past size_bytes when initialized_size < size_bytes.
    u64 f2 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/u2.bin", false, &f2)));
    SetupUninitializedTailFile(h, *v, f2, 2048, 100);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, f2, 3000, "END", 3, &nw)));
    AssertRegionZero(*v, f2, 100, 2900);

    // 6c: NtfsTruncateFile grow when initialized_size < size_bytes.
    u64 f3 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/u3.bin", false, &f3)));
    SetupUninitializedTailFile(h, *v, f3, 2048, 100);
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, f3, 4096)));
    AssertRegionZero(*v, f3, 100, 3996);

    // 6d: NtfsTruncateFile shrink demoting to resident when initialized_size < new_size.
    u64 f4 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/u4.bin", false, &f4)));
    SetupUninitializedTailFile(h, *v, f4, 2048, 64);
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, f4, 200)));
    AssertRegionZero(*v, f4, 64, 136);

    // 6e: NtfsTruncateFile shrink staying non-resident when initialized_size < new_size.
    u64 f5 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/u5.bin", false, &f5)));
    SetupUninitializedTailFile(h, *v, f5, 4096, 100);
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, f5, 2048)));
    AssertRegionZero(*v, f5, 100, 1948);

    // 6f: nothing written yet (initialized_size == 0): the whole file is zeros,
    // before and after a write inside it and a shrink (DP-17).
    u64 f6 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/u6.bin", false, &f6)));
    SetupUninitializedTailFile(h, *v, f6, 4096, 0);
    AssertRegionZero(*v, f6, 0, 4096);
    AssertRegionZero(*v, f6, 700, 2000);
    EXPECT_TRUE(static_cast<bool>(NtfsTruncateFile(*v, f6, 2048)));
    AssertRegionZero(*v, f6, 0, 2048);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(*v, f6, 1000, "HI", 2, &nw)));
    AssertRegionZero(*v, f6, 0, 1000);
    AssertRegionZero(*v, f6, 1002, 1046);

    // 6g: a record that claims no data but an initialized size has no data.
    u64 f7 = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/u7.bin", false, &f7)));
    SetupUninitializedTailFile(h, *v, f7, 2048, 2048);
    u8 rec[kMaxMftRecordSize] = {};
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, f7, rec)));
    StoreLe64(rec + FindAttrInRec(rec, v->mft_record_size, kAttrTypeData) + 0x30, 0);
    StampAndWriteRawMftRec(h, *v, f7, rec);
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(*v, f7, rec)));
    DataLocation dl{};
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(*v, rec, &dl)));
    EXPECT_EQ(dl.size_bytes, 0ull);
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
    return (handle < g_disk_count && g_disks[handle].active) ? g_disks[handle].sector_size : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return (handle < g_disk_count && g_disks[handle].active) ? g_disks[handle].sector_count : 0u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < g_disk_count && g_disks[handle].active && g_disks[handle].writable;
}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle >= g_disk_count || !g_disks[handle].active || buf == nullptr)
        return -1;
    HostDisk& d = g_disks[handle];
    if (count == 0 || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    const std::size_t nbytes = static_cast<std::size_t>(count) * d.sector_size;
    if (d.swap_lba != ~u64{0} && lba == d.swap_lba && nbytes == d.swap_rec.size())
    {
        ++d.swap_read_hits;
        if (d.swap_read_hits == d.swap_target_read)
        {
            std::memcpy(buf, d.swap_rec.data(), nbytes);
            return 0;
        }
    }
    std::memcpy(buf, &d.bytes[static_cast<std::size_t>(lba) * d.sector_size], nbytes);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle >= g_disk_count || !g_disks[handle].active || buf == nullptr)
        return -1;
    HostDisk& d = g_disks[handle];
    if (!d.writable || count == 0 || lba > d.sector_count || count > d.sector_count - lba)
        return -1;
    if (d.fail_write_lba != ~u64{0} && d.fail_write_lba >= lba && d.fail_write_lba - lba < count)
        return -1;
    std::memcpy(&d.bytes[static_cast<std::size_t>(lba) * d.sector_size], buf,
                static_cast<std::size_t>(count) * d.sector_size);
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    return (handle < g_disk_count && g_disks[handle].active) ? 0 : -1;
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
    d.fail_write_lba = ~u64{0};
    d.name = (name != nullptr) ? name : "ram";
    return h;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}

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

int main(int argc, char** argv)
{
    const char* only = (argc > 1) ? argv[1] : nullptr;
    auto want = [&](const char* name) -> bool { return only == nullptr || std::strcmp(only, name) == 0; };

    if (want("rename_overwrite_rollback"))
        TestRenameOverwriteRestoresDstOnSrcRemoveError();
    if (want("index_root_splice_oob"))
        TestResidentIndexRootSpliceBounds();
    if (want("spill_index_root_oob"))
        TestSpillIndexRootBounds();
    if (want("large_dir_blk_size_oob"))
        TestLargeDirIndexRootValOffOob();
    if (want("grow_mft_bitmap_oob"))
        TestGrowMftTableBitmapBounds();
    if (want("uninitialized_cluster_leak"))
        TestUninitializedClusterDataNotExposed();

    return duetos_host_test::finish_main("dp_ntfs_write_security");
}

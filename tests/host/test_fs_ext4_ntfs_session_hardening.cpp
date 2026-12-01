// test_fs_ext4_ntfs_session_hardening.cpp — ASan+UBSan regression coverage for
// Phase 3 Track 2 filesystem and session-restore security hardening:
//   - kernel/fs/ext4_bounds.h       (probe sector divisibility, geometry, dirent name match)
//   - kernel/fs/ntfs_bounds.h       (device vs VBR sector match, overflow-safe run chunking)
//   - kernel/fs/fat32_write_bounds.h (FAT bounds, alloc data-region cap, dir-run overflow)
//   - kernel/fs/dir_snapshot_core.h (StripDiskPrefix u32 wrap, reservation close/publish race)
//   - kernel/core/session_restore.h (ParseU32/I32/I64 wrap, win.<role> wrap, overlong/NUL lines, imageview.last)
//   - kernel/fs/vfs.h               (VfsPathHasTraversal)

#include "host_test_helper.h"

#include "core/session_restore.h"
#include "fs/dir_snapshot_core.h"
#include "fs/ext4_bounds.h"
#include "fs/fat32_write_bounds.h"
#include "fs/ntfs_bounds.h"
#include "fs/vfs.h"

#include <cstring>

using namespace duetos_host_test;
using duetos::i32;
using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

void TestExt4BoundsHardening()
{
    namespace ext4 = duetos::fs::ext4;

    u32 count = 0;
    EXPECT_TRUE(ext4::ValidateExt4ProbeSectorSize(512u, 2048u, &count));
    EXPECT_EQ(count, 4u);
    EXPECT_TRUE(ext4::ValidateExt4ProbeSectorSize(1024u, 2048u, &count));
    EXPECT_EQ(count, 2u);
    EXPECT_TRUE(ext4::ValidateExt4ProbeSectorSize(2048u, 2048u, &count));
    EXPECT_EQ(count, 1u);

    // Non-divisor sector sizes (e.g. 1536) used to compute ceil(2048/1536)=2
    // sectors = 3072 bytes into a 2048-byte buffer -> BSS overflow!
    EXPECT_FALSE(ext4::ValidateExt4ProbeSectorSize(1536u, 2048u, &count));
    EXPECT_FALSE(ext4::ValidateExt4ProbeSectorSize(4096u, 2048u, &count));
    EXPECT_FALSE(ext4::ValidateExt4ProbeSectorSize(256u, 2048u, &count));
    EXPECT_FALSE(ext4::ValidateExt4ProbeSectorSize(0u, 2048u, &count));
    EXPECT_FALSE(ext4::ValidateExt4ProbeSectorSize(512u, 2048u, nullptr));

    // Block + inode geometry cross-checked against device sector size.
    EXPECT_TRUE(ext4::ValidateExt4BlockGeometry(4096u, 512u, 256u, 4096u));
    EXPECT_TRUE(ext4::ValidateExt4BlockGeometry(1024u, 512u, 128u, 4096u));
    EXPECT_FALSE(ext4::ValidateExt4BlockGeometry(1024u, 2048u, 128u, 4096u)); // block < sector
    EXPECT_FALSE(ext4::ValidateExt4BlockGeometry(4096u, 512u, 64u, 4096u));   // inode_size < 128
    EXPECT_TRUE(ext4::ValidateExt4BlockGeometry(1024u, 512u, 384u, 4096u));   // valid block-straddling inode_size
    EXPECT_FALSE(ext4::ValidateExt4BlockGeometry(8192u, 512u, 256u, 4096u));  // exceeds scratch

    // Dirent name matching: reject truncation aliasing (>= 128 bytes), NUL, and '/'.
    const u8 ok_name[] = {'h', 'e', 'l', 'l', 'o'};
    EXPECT_TRUE(ext4::Ext4DirentNameMatchable(ok_name, 5u, 128u));
    const u8 nul_name[] = {'f', 'o', 'o', 0, 'b'};
    EXPECT_FALSE(ext4::Ext4DirentNameMatchable(nul_name, 5u, 128u));
    const u8 slash_name[] = {'a', '/', 'b'};
    EXPECT_FALSE(ext4::Ext4DirentNameMatchable(slash_name, 3u, 128u));
    u8 long_name[200];
    std::memset(long_name, 'a', sizeof(long_name));
    EXPECT_FALSE(ext4::Ext4DirentNameMatchable(long_name, 128u, 128u));
    EXPECT_FALSE(ext4::Ext4DirentNameMatchable(long_name, 200u, 128u));
    EXPECT_TRUE(ext4::Ext4DirentNameMatchable(long_name, 127u, 128u));
}

void TestNtfsBoundsHardening()
{
    namespace ntfs = duetos::fs::ntfs;

    // VBR bytes_per_sector MUST match underlying device_sector_size.
    EXPECT_TRUE(ntfs::ValidateNtfsSectorGeometry(512u, 512u, 8u, 4096u));
    EXPECT_TRUE(ntfs::ValidateNtfsSectorGeometry(4096u, 4096u, 1u, 4096u));
    // 512B VBR on a 4Kn disk would read 8 * 4096 = 32 KiB into a 4 KiB buffer!
    EXPECT_FALSE(ntfs::ValidateNtfsSectorGeometry(512u, 4096u, 8u, 4096u));
    // 4096B VBR on a 512B disk would read 512B and parse 3584B of stale scratch!
    EXPECT_FALSE(ntfs::ValidateNtfsSectorGeometry(4096u, 512u, 1u, 4096u));
    EXPECT_FALSE(ntfs::ValidateNtfsSectorGeometry(512u, 512u, 0u, 4096u));
    EXPECT_FALSE(ntfs::ValidateNtfsSectorGeometry(512u, 512u, 3u, 4096u));
    EXPECT_FALSE(ntfs::ValidateNtfsSectorGeometry(512u, 512u, 255u, 4096u));

    // ReadRunStreamBytes overflow-safe sector chunking.
    u64 need_sectors = 0;
    EXPECT_TRUE(ntfs::ComputeRunReadChunkSectors(0u, 100u, 512u, 8u, &need_sectors));
    EXPECT_EQ(need_sectors, 1ull);
    EXPECT_TRUE(ntfs::ComputeRunReadChunkSectors(511u, 2u, 512u, 8u, &need_sectors));
    EXPECT_EQ(need_sectors, 2ull);
    // UINT64_MAX left previously wrapped `u64(in_sector) + left`!
    EXPECT_TRUE(ntfs::ComputeRunReadChunkSectors(511u, ~0ull, 512u, 8u, &need_sectors));
    EXPECT_EQ(need_sectors, 8ull);
    EXPECT_TRUE(ntfs::ComputeRunReadChunkSectors(4095u, ~0ull - 10ull, 4096u, 1u, &need_sectors));
    EXPECT_EQ(need_sectors, 1ull);
    EXPECT_FALSE(ntfs::ComputeRunReadChunkSectors(512u, 10u, 512u, 8u, &need_sectors));
    EXPECT_FALSE(ntfs::ComputeRunReadChunkSectors(0u, 0u, 512u, 8u, &need_sectors));
}

void TestFat32WriteBoundsHardening()
{
    namespace fw = duetos::fs::fat32::internal;

    // FAT entry location: reject reserved (<2), past data_clusters, past fat_size_sectors.
    u64 sec_off = 0;
    u32 byte_in_sec = 0;
    EXPECT_TRUE(fw::CheckedFatEntryLocation(2u, 512u, 16u, 100u, &sec_off, &byte_in_sec));
    EXPECT_EQ(sec_off, 0ull);
    EXPECT_EQ(byte_in_sec, 8u);
    EXPECT_FALSE(fw::CheckedFatEntryLocation(0u, 512u, 16u, 100u, &sec_off, &byte_in_sec));
    EXPECT_FALSE(fw::CheckedFatEntryLocation(1u, 512u, 16u, 100u, &sec_off, &byte_in_sec));
    EXPECT_FALSE(fw::CheckedFatEntryLocation(102u, 512u, 16u, 100u, &sec_off, &byte_in_sec));
    EXPECT_FALSE(fw::CheckedFatEntryLocation(2048u, 512u, 16u, 5000u, &sec_off, &byte_in_sec));
    EXPECT_FALSE(fw::CheckedFatEntryLocation(0x0FFFFFF0u, 512u, 16u, 5000u, &sec_off, &byte_in_sec));

    // Alloc cluster cap respects data region even when FAT table is padded larger.
    // total_sectors=100, data_start=36, spc=2 => 32 data clusters => max exclusive entry = 34.
    EXPECT_EQ(fw::CheckedAllocClusterCap(512u, 100u, 100u, 36u, 2u), 34u);
    // When FAT table is smaller than data clusters, FAT table caps it.
    EXPECT_EQ(fw::CheckedAllocClusterCap(512u, 1u, 100000u, 36u, 1u), 128u);
    EXPECT_EQ(fw::CheckedAllocClusterCap(512u, 10u, 36u, 36u, 1u), 0u);

    // DirRunFitsInSector: reject u32 overflow in count * 32 (e.g. 0x08000001 * 32 wraps to 32!).
    EXPECT_TRUE(fw::DirRunFitsInSector(0u, 16u, 512u));
    EXPECT_FALSE(fw::DirRunFitsInSector(0u, 17u, 512u));
    EXPECT_FALSE(fw::DirRunFitsInSector(0u, 0x08000001u, 512u));
    EXPECT_FALSE(fw::DirRunFitsInSector(480u, 2u, 512u));
    EXPECT_TRUE(fw::DirRunFitsInSector(480u, 1u, 512u));
    EXPECT_FALSE(fw::DirRunFitsInSector(0u, 0u, 512u));
}

void TestDirSnapshotHardening()
{
    namespace fs = duetos::fs;
    namespace fat32 = duetos::fs::fat32;

    // StripDiskPrefix must NOT wrap u32 overflow ("4294967296" -> 0)!
    u32 vol = 55u;
    bool is_disk = true;
    EXPECT_STREQ(fs::StripDiskPrefix("/disk/4294967296/etc", vol, is_disk), "/disk/4294967296/etc");
    EXPECT_FALSE(is_disk);
    EXPECT_EQ(vol, 55u);
    EXPECT_STREQ(fs::StripDiskPrefix("/disk/99999999999/", vol, is_disk), "/disk/99999999999/");
    EXPECT_FALSE(is_disk);
    // Exact UINT32_MAX still parses.
    EXPECT_STREQ(fs::StripDiskPrefix("/disk/4294967295/a", vol, is_disk), "a");
    EXPECT_TRUE(is_disk);
    EXPECT_EQ(vol, 0xFFFFFFFFu);

    // Reservation close/publish race: Detach and Rewind must ignore an
    // unpublished slot (`entries == nullptr`) so a concurrent close cannot
    // clear an in-flight open and cause another open to collide on the slot.
    fs::DirSnapshotSlot slots[2]{};
    const i32 s = fs::DirSnapshotSlotReserve(slots, 2u);
    EXPECT_EQ(s, 0);
    EXPECT_EQ(fs::DirSnapshotSlotDetach(slots, 2u, 0u), nullptr);
    EXPECT_TRUE(slots[0].in_use); // reservation survived concurrent close attempt!
    EXPECT_EQ(fs::DirSnapshotSlotRewind(slots, 2u, 0u), -1);

    // Publishing into a valid reservation succeeds once; double-publish fails.
    fat32::DirEntry entries[1]{};
    EXPECT_TRUE(fs::DirSnapshotSlotPublish(slots, 2u, 0u, entries, 1u, "/"));
    EXPECT_FALSE(fs::DirSnapshotSlotPublish(slots, 2u, 0u, entries, 1u, "/"));
    // Publishing into an unreserved slot fails.
    EXPECT_FALSE(fs::DirSnapshotSlotPublish(slots, 2u, 1u, entries, 1u, "/"));
    EXPECT_EQ(fs::DirSnapshotSlotDetach(slots, 2u, 0u), static_cast<void*>(entries));
}

void TestSessionRestoreDeserializationHardening()
{
    namespace core = duetos::core;

    // 1. ParseU32: classic `next < v` bug previously accepted "5000000000" (wrapped to 705032704)!
    u32 u = 0;
    EXPECT_TRUE(core::SessionParseU32("0", 1u, &u));
    EXPECT_EQ(u, 0u);
    EXPECT_TRUE(core::SessionParseU32("4294967295", 10u, &u));
    EXPECT_EQ(u, 0xFFFFFFFFu);
    EXPECT_FALSE(core::SessionParseU32("4294967296", 10u, &u));
    EXPECT_FALSE(core::SessionParseU32("5000000000", 10u, &u));
    EXPECT_FALSE(core::SessionParseU32("99999999999999999999", 20u, &u));

    // 2. ParseI32 bounds including INT32_MIN / INT32_MAX.
    i32 s32 = 0;
    EXPECT_TRUE(core::SessionParseI32("-2147483648", 11u, &s32));
    EXPECT_EQ(s32, static_cast<i32>(0x80000000u));
    EXPECT_TRUE(core::SessionParseI32("2147483647", 10u, &s32));
    EXPECT_EQ(s32, 2147483647);
    EXPECT_FALSE(core::SessionParseI32("-2147483649", 11u, &s32));
    EXPECT_FALSE(core::SessionParseI32("2147483648", 10u, &s32));
    EXPECT_FALSE(core::SessionParseI32("5000000000", 10u, &s32));

    // 3. ParseI64: previously accepted "50000000000000000000" (wrapped to positive i64)!
    i64 s64 = 0;
    EXPECT_TRUE(core::SessionParseI64("9223372036854775807", 19u, &s64));
    EXPECT_EQ(s64, static_cast<i64>(0x7FFFFFFFFFFFFFFFULL));
    EXPECT_TRUE(core::SessionParseI64("-9223372036854775808", 20u, &s64));
    EXPECT_EQ(s64, static_cast<i64>(0x8000000000000000ULL));
    EXPECT_FALSE(core::SessionParseI64("9223372036854775808", 19u, &s64));
    EXPECT_FALSE(core::SessionParseI64("-9223372036854775809", 20u, &s64));
    EXPECT_FALSE(core::SessionParseI64("30000000000000000000", 20u, &s64));
    EXPECT_FALSE(core::SessionParseI64("50000000000000000000", 20u, &s64));

    // 4. win.<role>.<axis>: reject u32 wraparound ("win.4294967296.x" previously wrapped to role 0!).
    u32 role = 99u;
    char axis = 0;
    EXPECT_TRUE(core::SessionParseWinRoleKey("win.0.x", 12u, &role, &axis));
    EXPECT_EQ(role, 0u);
    EXPECT_EQ(axis, 'x');
    EXPECT_FALSE(core::SessionParseWinRoleKey("win.4294967296.x", 12u, &role, &axis));
    EXPECT_FALSE(core::SessionParseWinRoleKey("win.12.x", 12u, &role, &axis));
    EXPECT_FALSE(core::SessionParseWinRoleKey("win.0.z", 12u, &role, &axis));
    EXPECT_FALSE(core::SessionParseWinRoleKey("win.0.xy", 12u, &role, &axis));

    // 5. imageview.last filename validation: reject path traversal, separators, NUL/ctrl, overlong.
    EXPECT_TRUE(core::SessionImageNameValid("PHOTO.BMP"));
    EXPECT_TRUE(core::SessionImageNameValid("shot_0001.tga"));
    EXPECT_FALSE(core::SessionImageNameValid(""));
    EXPECT_FALSE(core::SessionImageNameValid("."));
    EXPECT_FALSE(core::SessionImageNameValid(".."));
    EXPECT_FALSE(core::SessionImageNameValid("../secret.bmp"));
    EXPECT_FALSE(core::SessionImageNameValid("/disk/0/a.bmp"));
    EXPECT_FALSE(core::SessionImageNameValid("a\\b.bmp"));
    EXPECT_FALSE(core::SessionImageNameValid("C:a.bmp"));
    EXPECT_FALSE(core::SessionImageNameValid("bad\x01name.bmp"));

    // 6. SessionForEachLine: discard overlong lines & embedded NUL/control bytes
    //    instead of silently applying a truncated prefix!
    char payload[256];
    std::memset(payload, 0, sizeof(payload));
    u64 pos = 0;
    auto push_str = [&](const char* s, u64 n)
    {
        std::memcpy(payload + pos, s, n);
        pos += n;
    };
    // Valid line #1
    push_str("theme=DARK\n", 11u);
    // Overlong line (> 95 bytes): "mouse.sens=99" padded with 90 '0's -> MUST be discarded!
    push_str("mouse.sens=99", 13u);
    for (u32 i = 0; i < 90u; ++i)
        payload[pos++] = '0';
    payload[pos++] = '\n';
    // Embedded NUL smuggling: "kbd.layout=us\0garbage\n" -> MUST be discarded!
    const char nul_line[] = {'k', 'b', 'd', '.', 'l', 'a', 'y', 'o', 'u', 't', '=', 'u', 's', '\0', 'x', '\n'};
    push_str(nul_line, sizeof(nul_line));
    // Valid line #2
    push_str("sound.volume=50\n", 16u);

    u32 seen = 0;
    bool saw_theme = false;
    bool saw_vol = false;
    bool saw_bad = false;
    core::SessionForEachLine(payload, pos,
                             [&](const char* key, const char* val)
                             {
                                 ++seen;
                                 if (std::strcmp(key, "theme") == 0 && std::strcmp(val, "DARK") == 0)
                                     saw_theme = true;
                                 else if (std::strcmp(key, "sound.volume") == 0 && std::strcmp(val, "50") == 0)
                                     saw_vol = true;
                                 else
                                     saw_bad = true;
                             });
    EXPECT_EQ(seen, 2u);
    EXPECT_TRUE(saw_theme);
    EXPECT_TRUE(saw_vol);
    EXPECT_FALSE(saw_bad);
}

void TestVfsTraversalGuard()
{
    EXPECT_TRUE(duetos::fs::VfsPathHasTraversal("..", 2u));
    EXPECT_TRUE(duetos::fs::VfsPathHasTraversal("/disk/0/../secret", 17u));
    EXPECT_TRUE(duetos::fs::VfsPathHasTraversal("/ext4/a/..", 10u));
    EXPECT_FALSE(duetos::fs::VfsPathHasTraversal("/ext4/a..b/file", 15u));
    EXPECT_FALSE(duetos::fs::VfsPathHasTraversal("/duetfs/./etc/version", 21u));
}

} // namespace

int main()
{
    TestExt4BoundsHardening();
    TestNtfsBoundsHardening();
    TestFat32WriteBoundsHardening();
    TestDirSnapshotHardening();
    TestSessionRestoreDeserializationHardening();
    TestVfsTraversalGuard();
    return finish_main("fs_ext4_ntfs_session_hardening");
}

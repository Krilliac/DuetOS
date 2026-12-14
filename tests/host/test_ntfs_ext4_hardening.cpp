// DuetOS host test — NTFS & ext4 read-path GAP closures and hardening.
//
// Links the real kernel/fs/ntfs.cpp, kernel/fs/ext4.cpp, and the real
// no_std duetos_ntfs + duetos_ext4 Rust crates against the read-only
// host block-device shim (tests/fuzz/host_shim/drivers/storage/block.h)
// under ASan + UBSan.

#include "fs/ext4.h"
#include "fs/ntfs.h"

#include <cstdio>
#include <cstring>
#include <vector>

namespace duetos::fuzz
{
const duetos::u8* g_fuzz_block_img = nullptr;
duetos::u64 g_fuzz_block_len = 0;
} // namespace duetos::fuzz

namespace
{

using duetos::i8;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

int g_failures = 0;

#define EXPECT(cond, msg)                                                                                              \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            std::fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg);                                       \
            ++g_failures;                                                                                              \
        }                                                                                                              \
    } while (0)

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = u8(v & 0xFFu);
    p[1] = u8((v >> 8) & 0xFFu);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = u8(v & 0xFFu);
    p[1] = u8((v >> 8) & 0xFFu);
    p[2] = u8((v >> 16) & 0xFFu);
    p[3] = u8((v >> 24) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8; ++i)
        p[i] = u8((v >> (i * 8)) & 0xFFu);
}

struct ScopedDisk
{
    std::vector<u8>& img;
    explicit ScopedDisk(std::vector<u8>& v) : img(v)
    {
        duetos::fs::ntfs::NtfsResetRegistry();
        duetos::fs::ext4::Ext4ResetRegistry();
        duetos::fuzz::g_fuzz_block_img = img.data();
        duetos::fuzz::g_fuzz_block_len = img.size();
    }
    ~ScopedDisk()
    {
        duetos::fs::ntfs::NtfsResetRegistry();
        duetos::fs::ext4::Ext4ResetRegistry();
        duetos::fuzz::g_fuzz_block_img = nullptr;
        duetos::fuzz::g_fuzz_block_len = 0;
    }
};

// ============================================================================
// NTFS helpers & tests
// ============================================================================

constexpr u32 kNtfsSectorSize = 512;
constexpr u32 kNtfsRecordSize = 1024;
constexpr u64 kNtfsMftLcn = 4;

void StampNtfsUsa(u8* buf, u32 bytes, u16 usa_off)
{
    const u16 sectors = u16(bytes / kNtfsSectorSize);
    constexpr u16 kUsn = 0x0007;
    StoreLe16(buf + 4, usa_off);
    StoreLe16(buf + 6, u16(sectors + 1));
    StoreLe16(buf + usa_off, kUsn);
    for (u32 s = 0; s < sectors; ++s)
    {
        const u32 tail = (s + 1) * kNtfsSectorSize - 2;
        const u32 usa_entry = usa_off + 2 * (s + 1);
        buf[usa_entry] = buf[tail];
        buf[usa_entry + 1] = buf[tail + 1];
        StoreLe16(buf + tail, kUsn);
    }
}

void PutUtf16(u8* dst, const char* s)
{
    for (u32 i = 0; s[i] != '\0'; ++i)
        StoreLe16(dst + i * 2, u16(u8(s[i])));
}

void PutNtfsBootSector(std::vector<u8>& img, u64 total_sectors)
{
    u8* bs = img.data();
    std::memcpy(bs + 3, "NTFS    ", 8);
    StoreLe16(bs + 11, kNtfsSectorSize);
    bs[13] = 1; // 1 sector per cluster = 512 B clusters
    StoreLe64(bs + 0x28, total_sectors);
    StoreLe64(bs + 0x30, kNtfsMftLcn);
    StoreLe64(bs + 0x38, kNtfsMftLcn + 1);
    bs[0x40] = u8(i8(-10)); // 1024-byte MFT records
    bs[0x44] = 2;           // 2 clusters (1024 B) per index block
    StoreLe64(bs + 0x48, 0x123456789ABCDEF0ull);
    bs[510] = 0x55;
    bs[511] = 0xAA;
}

void WriteNtfsRecord(std::vector<u8>& img, u64 record_num, u8* rec)
{
    StampNtfsUsa(rec, kNtfsRecordSize, 0x30);
    const u64 off = (kNtfsMftLcn + record_num * 2) * kNtfsSectorSize;
    std::memcpy(img.data() + off, rec, kNtfsRecordSize);
}

void PutNtfsIndexEntry(u8* buf, u32* cursor, u64 mft_ref, const char* name, bool is_dir, bool has_subnode,
                       u64 subnode_vcn)
{
    const u32 entry = *cursor;
    const u32 key = entry + 0x10;
    const u8 units = u8(std::strlen(name));
    const u32 key_len = 0x42 + u32(units) * 2;
    const u32 entry_len = 0x10 + ((key_len + 7u) & ~7u) + (has_subnode ? 8u : 0u);
    StoreLe64(buf + entry + 0x00, mft_ref);
    StoreLe16(buf + entry + 0x08, u16(entry_len));
    StoreLe16(buf + entry + 0x0A, u16(key_len));
    StoreLe16(buf + entry + 0x0C, has_subnode ? 0x0001u : 0x0000u);
    StoreLe32(buf + key + 0x38, is_dir ? 0x10000000u : 0x00000000u);
    buf[key + 0x40] = units;
    PutUtf16(buf + key + 0x42, name);
    if (has_subnode)
        StoreLe64(buf + entry + entry_len - 8, subnode_vcn);
    *cursor = entry + entry_len;
}

void PutNtfsIndexEnd(u8* buf, u32* cursor, bool has_subnode, u64 subnode_vcn)
{
    const u32 entry = *cursor;
    const u32 entry_len = has_subnode ? 0x18u : 0x10u;
    StoreLe16(buf + entry + 0x08, u16(entry_len));
    StoreLe16(buf + entry + 0x0C, has_subnode ? 0x0003u : 0x0002u);
    if (has_subnode)
        StoreLe64(buf + entry + 0x10, subnode_vcn);
    *cursor = entry + entry_len;
}

void PutNtfsIndxBlockAt(u8* dst, u64 self_vcn, const u8* entries_data, u32 entries_bytes, bool has_subnodes)
{
    std::memset(dst, 0, 1024);
    StoreLe32(dst + 0, duetos::fs::ntfs::kIndxRecordMagic);
    StoreLe64(dst + 0x10, self_vcn);
    constexpr u32 kIhdr = 0x18;
    constexpr u32 kEntriesStart = 0x30;
    std::memcpy(dst + kEntriesStart, entries_data, entries_bytes);
    StoreLe32(dst + kIhdr + 0x00, kEntriesStart - kIhdr);
    StoreLe32(dst + kIhdr + 0x04, (kEntriesStart + entries_bytes) - kIhdr);
    StoreLe32(dst + kIhdr + 0x08, 1024 - kIhdr);
    StoreLe32(dst + kIhdr + 0x0C, has_subnodes ? 1u : 0u);
    StampNtfsUsa(dst, 1024, 0x28);
}

void TestNtfsBTreeAndRunStraddleAndNonResidentBitmap()
{
    using namespace duetos::fs::ntfs;
    // 256 sectors = 128 KiB disk, 512 B clusters.
    // Build a 2-level NTFS B-tree on root record 5:
    //   $INDEX_ROOT key: "middle.txt" (mft 21, subnode VCN=0) + sentinel (subnode VCN=2)
    //   INDX block 0 (VCN 0, clusters 0..1): STRADDLES two 1-cluster runs!
    //     Run 0: 1 cluster @ LCN 60 (first 512 B of block 0)
    //     Run 1: 1 cluster @ LCN 65 (second 512 B of block 0)
    //     Contains leaf entries: "alpha.txt" (mft 20), "beta.txt" (mft 22)
    //   INDX block 1 (VCN 2, clusters 2..3): Run 2 = 2 clusters @ LCN 70
    //     Internal node: key "omega.txt" (mft 25, subnode VCN=4) + sentinel (subnode VCN=6)
    //   INDX block 2 (VCN 4, clusters 4..5): Run 3 = 2 clusters @ LCN 74
    //     Leaf: "needle.txt" (mft 24)
    //   INDX block 3 (VCN 6, clusters 6..7): Run 4 = 2 clusters @ LCN 78
    //     Leaf: "zebra.txt" (mft 26)
    //   INDX block 4 (VCN 8, clusters 8..9): Run 5 = 2 clusters @ LCN 82
    //     Ghost block (FREE in non-resident $BITMAP!): "ghost.txt" (mft 29)
    //   Non-resident $BITMAP at LCN 90: byte 0 = 0x0F (blocks 0..3 in use, block 4 free).
    std::vector<u8> img(256 * kNtfsSectorSize, 0);
    PutNtfsBootSector(img, 256);

    u8 root[kNtfsRecordSize] = {};
    StoreLe32(root + 0, kFileRecordMagic);
    StoreLe16(root + 0x14, 0x38);
    StoreLe16(root + 0x16, 0x0003); // in_use | is_directory

    // $INDEX_ROOT named "$I30"
    u32 attr = 0x38;
    const u32 ir_val = attr + 0x20;
    const u32 ir_hdr = ir_val + 0x10;
    u32 cur = ir_hdr + 0x10;
    PutNtfsIndexEntry(root, &cur, 21, "middle.txt", false, true, 0);
    PutNtfsIndexEnd(root, &cur, true, 2);
    StoreLe32(root + ir_hdr + 0x00, 0x10);
    StoreLe32(root + ir_hdr + 0x04, cur - ir_hdr);
    StoreLe32(root + ir_hdr + 0x08, cur - ir_hdr);
    root[ir_hdr + 0x0C] = 1; // large index
    StoreLe32(root + ir_val + 0x00, kAttrTypeFileName);
    StoreLe32(root + ir_val + 0x04, 1);
    StoreLe32(root + ir_val + 0x08, 1024); // index_block_size = 1024
    root[ir_val + 0x0C] = 2;               // 2 clusters/block
    const u32 ir_val_len = cur - ir_val;
    const u32 ir_len = ((0x20 + ir_val_len) + 7u) & ~7u;
    StoreLe32(root + attr + 0x00, kAttrTypeIndexRoot);
    StoreLe32(root + attr + 0x04, ir_len);
    root[attr + 0x08] = 0;
    root[attr + 0x09] = 4;
    StoreLe16(root + attr + 0x0A, 0x18);
    StoreLe32(root + attr + 0x10, ir_val_len);
    StoreLe16(root + attr + 0x14, 0x20);
    PutUtf16(root + attr + 0x18, "$I30");

    // $INDEX_ALLOCATION named "$I30" with 6 runs (block 0 straddles runs 0 & 1!)
    const u32 ia = attr + ir_len;
    StoreLe64(root + ia + 0x10, 0);
    StoreLe64(root + ia + 0x18, 9);
    StoreLe16(root + ia + 0x20, 0x48);
    StoreLe64(root + ia + 0x28, 5 * 1024);
    StoreLe64(root + ia + 0x30, 5 * 1024);
    StoreLe64(root + ia + 0x38, 5 * 1024);
    PutUtf16(root + ia + 0x40, "$I30");
    u32 mp = ia + 0x48;
    // Run 0: len=1, LCN=+60 -> 60
    root[mp++] = 0x11;
    root[mp++] = 1;
    root[mp++] = 60;
    // Run 1: len=1, LCN=+5 -> 65 (straddles block 0!)
    root[mp++] = 0x11;
    root[mp++] = 1;
    root[mp++] = 5;
    // Run 2: len=2, LCN=+5 -> 70 (block 1, VCN 2)
    root[mp++] = 0x11;
    root[mp++] = 2;
    root[mp++] = 5;
    // Run 3: len=2, LCN=+4 -> 74 (block 2, VCN 4)
    root[mp++] = 0x11;
    root[mp++] = 2;
    root[mp++] = 4;
    // Run 4: len=2, LCN=+4 -> 78 (block 3, VCN 6)
    root[mp++] = 0x11;
    root[mp++] = 2;
    root[mp++] = 4;
    // Run 5: len=2, LCN=+4 -> 82 (block 4, VCN 8, ghost)
    root[mp++] = 0x11;
    root[mp++] = 2;
    root[mp++] = 4;
    root[mp++] = 0x00;
    const u32 ia_len = ((mp - ia) + 7u) & ~7u;
    StoreLe32(root + ia + 0x00, kAttrTypeIndexAlloc);
    StoreLe32(root + ia + 0x04, ia_len);
    root[ia + 0x08] = 1;
    root[ia + 0x09] = 4;
    StoreLe16(root + ia + 0x0A, 0x40);

    // Non-resident $BITMAP named "$I30" at LCN 90 (1 cluster)
    const u32 bm = ia + ia_len;
    StoreLe64(root + bm + 0x10, 0);
    StoreLe64(root + bm + 0x18, 0);
    StoreLe16(root + bm + 0x20, 0x48);
    StoreLe64(root + bm + 0x28, 512);
    StoreLe64(root + bm + 0x30, 1); // 1 byte bitmap
    StoreLe64(root + bm + 0x38, 1);
    PutUtf16(root + bm + 0x40, "$I30");
    u32 bmp = bm + 0x48;
    root[bmp++] = 0x11;
    root[bmp++] = 1;
    root[bmp++] = 90;
    root[bmp++] = 0x00;
    const u32 bm_len = ((bmp - bm) + 7u) & ~7u;
    StoreLe32(root + bm + 0x00, kAttrTypeBitmap);
    StoreLe32(root + bm + 0x04, bm_len);
    root[bm + 0x08] = 1; // non-resident!
    root[bm + 0x09] = 4;
    StoreLe16(root + bm + 0x0A, 0x40);
    StoreLe32(root + bm + bm_len, kAttrTypeEnd);
    WriteNtfsRecord(img, 5, root);

    // Non-resident $BITMAP data at LCN 90: blocks 0..3 used, block 4 free.
    img[90 * kNtfsSectorSize] = 0x0Fu;

    // Build INDX block 0 (VCN 0), split across LCN 60 (first 512 B) and LCN 65 (second 512 B)!
    u8 blk0[1024] = {};
    u8 ebuf[512] = {};
    u32 ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 20, "alpha.txt", false, false, 0);
    PutNtfsIndexEntry(ebuf, &ec, 22, "beta.txt", false, false, 0);
    PutNtfsIndexEnd(ebuf, &ec, false, 0);
    PutNtfsIndxBlockAt(blk0, 0, ebuf, ec, false);
    std::memcpy(img.data() + 60 * kNtfsSectorSize, blk0, 512);
    std::memcpy(img.data() + 65 * kNtfsSectorSize, blk0 + 512, 512);

    // INDX block 1 (VCN 2, internal node @ LCN 70): "omega.txt" (sub VCN 4) + end (sub VCN 6)
    std::memset(ebuf, 0, sizeof(ebuf));
    ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 25, "omega.txt", false, true, 4);
    PutNtfsIndexEnd(ebuf, &ec, true, 6);
    PutNtfsIndxBlockAt(img.data() + 70 * kNtfsSectorSize, 2, ebuf, ec, true);

    // INDX block 2 (VCN 4, leaf @ LCN 74): "needle.txt"
    std::memset(ebuf, 0, sizeof(ebuf));
    ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 24, "needle.txt", false, false, 0);
    PutNtfsIndexEnd(ebuf, &ec, false, 0);
    PutNtfsIndxBlockAt(img.data() + 74 * kNtfsSectorSize, 4, ebuf, ec, false);

    // INDX block 3 (VCN 6, leaf @ LCN 78): "zebra.txt"
    std::memset(ebuf, 0, sizeof(ebuf));
    ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 26, "zebra.txt", false, false, 0);
    PutNtfsIndexEnd(ebuf, &ec, false, 0);
    PutNtfsIndxBlockAt(img.data() + 78 * kNtfsSectorSize, 6, ebuf, ec, false);

    // INDX block 4 (VCN 8, ghost leaf @ LCN 82 — FREE in non-resident $BITMAP!)
    std::memset(ebuf, 0, sizeof(ebuf));
    ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 29, "ghost.txt", false, false, 0);
    PutNtfsIndexEnd(ebuf, &ec, false, 0);
    PutNtfsIndxBlockAt(img.data() + 82 * kNtfsSectorSize, 8, ebuf, ec, false);

    {
        ScopedDisk disk(img);
        auto probed = NtfsProbe(0);
        EXPECT(probed, "NTFS B-tree probe should succeed");
        const Volume* v = NtfsVolumeByIndex(probed.value());
        EXPECT(v != nullptr, "NTFS volume lookup");

        DirEntry de{};
        EXPECT(NtfsFindInRoot(*v, "middle.txt", &de) && de.mft_reference == 21, "find root key middle.txt");
        EXPECT(NtfsFindInRoot(*v, "alpha.txt", &de) && de.mft_reference == 20,
               "find left-leaf alpha.txt across run-straddling INDX block");
        EXPECT(NtfsFindInRoot(*v, "beta.txt", &de) && de.mft_reference == 22, "find left-leaf beta.txt");
        EXPECT(NtfsFindInRoot(*v, "omega.txt", &de) && de.mft_reference == 25, "find level-1 key omega.txt");
        EXPECT(NtfsFindInRoot(*v, "needle.txt", &de) && de.mft_reference == 24, "find level-2 leaf needle.txt");
        EXPECT(NtfsFindInRoot(*v, "zebra.txt", &de) && de.mft_reference == 26, "find level-2 right leaf zebra.txt");
        EXPECT(!NtfsFindInRoot(*v, "ghost.txt", &de), "non-resident $BITMAP must hide ghost.txt");
        EXPECT(!NtfsFindInRoot(*v, "missing.txt", &de), "missing.txt must return NotFound");

        // Enumeration must see all 6 live entries and zero ghosts.
        DirEntry all[16] = {};
        u32 count = 0;
        EXPECT(NtfsEnumerateRoot(*v, all, 16, &count) && count == 6, "enumerate B-tree dir sees 6 live entries");
    }

    // Mutate INDX block 1 to create a VCN cycle (VCN 2 -> VCN 2) and verify Corrupt (no infinite loop!).
    std::memset(ebuf, 0, sizeof(ebuf));
    ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 25, "omega.txt", false, true, 2); // cycle back to VCN 2!
    PutNtfsIndexEnd(ebuf, &ec, true, 6);
    PutNtfsIndxBlockAt(img.data() + 70 * kNtfsSectorSize, 2, ebuf, ec, true);
    {
        ScopedDisk disk(img);
        auto probed = NtfsProbe(0);
        EXPECT(probed, "NTFS cyclic B-tree probe");
        const Volume* v = NtfsVolumeByIndex(probed.value());
        DirEntry de{};
        auto r = NtfsFindInRoot(*v, "needle.txt", &de);
        EXPECT(!r && r.error() == duetos::core::ErrorCode::Corrupt, "cyclic B-tree VCN must return Corrupt");
    }

    // Mutate INDX block 2 self-VCN header to mismatch (99 instead of 4).
    std::memset(ebuf, 0, sizeof(ebuf));
    ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 25, "omega.txt", false, true, 4);
    PutNtfsIndexEnd(ebuf, &ec, true, 6);
    PutNtfsIndxBlockAt(img.data() + 70 * kNtfsSectorSize, 2, ebuf, ec, true);
    std::memset(ebuf, 0, sizeof(ebuf));
    ec = 0;
    PutNtfsIndexEntry(ebuf, &ec, 24, "needle.txt", false, false, 0);
    PutNtfsIndexEnd(ebuf, &ec, false, 0);
    PutNtfsIndxBlockAt(img.data() + 74 * kNtfsSectorSize, 99 /*wrong VCN*/, ebuf, ec, false);
    {
        ScopedDisk disk(img);
        auto probed = NtfsProbe(0);
        const Volume* v = NtfsVolumeByIndex(probed.value());
        DirEntry de{};
        auto r = NtfsFindInRoot(*v, "needle.txt", &de);
        EXPECT(!r && r.error() == duetos::core::ErrorCode::Corrupt, "mismatched INDX self-VCN must return Corrupt");
    }
}

void TestNtfsMultiRunSparseLargeDataAndAdversarialBounds()
{
    using namespace duetos::fs::ntfs;
    // 256 sectors (128 KiB), 512 B clusters.
    // File MFT record 24: 10 KiB (10240 B, > kMaxFileReadBytes = 4096) across 4 runs:
    //   Run 0: 4 clusters (2048 B) @ LCN 60
    //   Run 1: 4 clusters (2048 B) SPARSE (zeroes!)
    //   Run 2: 8 clusters (4096 B) @ LCN 80 (non-contiguous!)
    //   Run 3: 4 clusters (2048 B) @ LCN 100 (initialized_size = 9000 < data_size = 10240!)
    std::vector<u8> img(256 * kNtfsSectorSize, 0);
    PutNtfsBootSector(img, 256);

    auto pattern = [](u32 off) -> u8 { return u8((off * 37u + 13u) & 0xFFu); };
    for (u32 i = 0; i < 2048; ++i)
        img[60 * 512 + i] = pattern(i);
    for (u32 i = 0; i < 4096; ++i)
        img[80 * 512 + i] = pattern(4096 + i);
    for (u32 i = 0; i < 2048; ++i)
        img[100 * 512 + i] = pattern(8192 + i); // bytes [9000..10240) planted non-zero, MUST read as zero!

    u8 rec[kNtfsRecordSize] = {};
    StoreLe32(rec + 0, kFileRecordMagic);
    StoreLe16(rec + 0x14, 0x38);
    StoreLe16(rec + 0x16, 0x0001);
    const u32 a = 0x38;
    StoreLe64(rec + a + 0x10, 0);
    StoreLe64(rec + a + 0x18, 19);
    StoreLe16(rec + a + 0x20, 0x40);
    StoreLe64(rec + a + 0x28, 10240);
    StoreLe64(rec + a + 0x30, 10240); // data_size
    StoreLe64(rec + a + 0x38, 9000);  // initialized_size < data_size
    u32 mp = a + 0x40;
    // Run 0: len=4, LCN=+60 -> 60
    rec[mp++] = 0x11;
    rec[mp++] = 4;
    rec[mp++] = 60;
    // Run 1: sparse len=4 (lcn_bytes=0)
    rec[mp++] = 0x01;
    rec[mp++] = 4;
    // Run 2: len=8, LCN=+20 (from prev_lcn=60 -> 80, sparse did NOT change prev_lcn!)
    rec[mp++] = 0x11;
    rec[mp++] = 8;
    rec[mp++] = 20;
    // Run 3: len=4, LCN=+20 (from prev_lcn=80 -> 100)
    rec[mp++] = 0x11;
    rec[mp++] = 4;
    rec[mp++] = 20;
    rec[mp++] = 0x00;
    const u32 alen = ((mp - a) + 7u) & ~7u;
    StoreLe32(rec + a + 0x00, kAttrTypeData);
    StoreLe32(rec + a + 0x04, alen);
    rec[a + 0x08] = 1; // non-resident
    StoreLe32(rec + a + alen, kAttrTypeEnd);
    WriteNtfsRecord(img, 24, rec);

    // Record 25: compressed $DATA (flag 0x0001) — must fail closed!
    u8 comp[kNtfsRecordSize] = {};
    std::memcpy(comp, rec, kNtfsRecordSize);
    // Rebuild cleanly before USA stamping
    std::memset(comp, 0, sizeof(comp));
    StoreLe32(comp + 0, kFileRecordMagic);
    StoreLe16(comp + 0x14, 0x38);
    StoreLe16(comp + 0x16, 0x0001);
    StoreLe32(comp + 0x38 + 0x00, kAttrTypeData);
    StoreLe32(comp + 0x38 + 0x04, 0x48);
    comp[0x38 + 0x08] = 1;
    StoreLe16(comp + 0x38 + 0x0C, 0x0001); // compressed!
    StoreLe16(comp + 0x38 + 0x20, 0x40);
    comp[0x38 + 0x40] = 0x11;
    comp[0x38 + 0x41] = 1;
    comp[0x38 + 0x42] = 60;
    StoreLe32(comp + 0x38 + 0x48, kAttrTypeEnd);
    WriteNtfsRecord(img, 25, comp);

    // Record 26: truncated $DATA attribute header (len = 16 < 0x18) — must reject without OOB read!
    u8 trunc[kNtfsRecordSize] = {};
    StoreLe32(trunc + 0, kFileRecordMagic);
    StoreLe16(trunc + 0x14, 0x38);
    StoreLe16(trunc + 0x16, 0x0001);
    StoreLe32(trunc + 0x38 + 0x00, kAttrTypeData);
    StoreLe32(trunc + 0x38 + 0x04, 16);
    trunc[0x38 + 0x08] = 0; // resident, but len=16 < 0x18!
    StoreLe32(trunc + 0x38 + 16, kAttrTypeEnd);
    WriteNtfsRecord(img, 26, trunc);

    ScopedDisk disk(img);
    auto probed = NtfsProbe(0);
    EXPECT(probed, "NTFS multi-run probe");
    const Volume* v = NtfsVolumeByIndex(probed.value());

    u8 mft_rec[kNtfsRecordSize] = {};
    EXPECT(NtfsReadMftRecord(*v, 24, mft_rec), "read record 24");
    DataLocation loc{};
    EXPECT(NtfsResolveData(*v, mft_rec, &loc), "resolve 4-run sparse $DATA");
    EXPECT(!loc.resident && loc.run_count == 4 && loc.size_bytes == 10240 && loc.initialized_size == 9000,
           "DataLocation multi-run fields");

    std::vector<u8> out(10240, 0xCC);
    u64 got = 0;
    EXPECT(NtfsReadFile(*v, mft_rec, loc, 0, out.data(), out.size(), &got) && got == 10240,
           "read full 10 KiB multi-run sparse file");
    bool content_ok = true;
    for (u32 i = 0; i < 10240; ++i)
    {
        const u8 expect = (i >= 2048 && i < 4096) ? 0u : (i >= 9000 ? 0u : pattern(i));
        if (out[i] != expect)
        {
            content_ok = false;
            break;
        }
    }
    EXPECT(content_ok, "10 KiB multi-run + sparse hole + uninitialized tail byte-exact");

    // Cross-run partial read spanning end of Run 0 (2000..2048), sparse Run 1 (2048..4096), start of Run 2 (4096..4200)
    u8 slice[2200] = {};
    u64 got2 = 0;
    EXPECT(NtfsReadFile(*v, mft_rec, loc, 2000, slice, sizeof(slice), &got2) && got2 == 2200,
           "cross-run unaligned partial read");
    bool slice_ok = true;
    for (u32 i = 0; i < 2200; ++i)
    {
        const u32 pos = 2000 + i;
        const u8 expect = (pos >= 2048 && pos < 4096) ? 0u : pattern(pos);
        if (slice[i] != expect)
        {
            slice_ok = false;
            break;
        }
    }
    EXPECT(slice_ok, "cross-run partial read byte-exact");

    // Compressed $DATA rejected
    EXPECT(NtfsReadMftRecord(*v, 25, mft_rec), "read compressed record 25");
    DataLocation comp_loc{};
    EXPECT(!NtfsResolveData(*v, mft_rec, &comp_loc), "compressed $DATA must be rejected");

    // Truncated attribute header rejected cleanly under ASan
    EXPECT(NtfsReadMftRecord(*v, 26, mft_rec), "read truncated record 26");
    DataLocation trunc_loc{};
    EXPECT(!NtfsResolveData(*v, mft_rec, &trunc_loc), "short $DATA attr_len must be rejected");

    // Record number overflow rejected cleanly
    EXPECT(!NtfsReadMftRecord(*v, ~0ull, mft_rec), "u64 overflow record_num must be rejected");
}

// ============================================================================
// ext4 helpers & tests
// ============================================================================

constexpr u32 kExt4BlockSize = 1024;

void PutExt4Block(std::vector<u8>& img, u32 blk, const u8* data)
{
    std::memcpy(img.data() + u64(blk) * kExt4BlockSize, data, kExt4BlockSize);
}

void PutExt4Dirent(u8* blk, u32& off, u32 ino, const char* name, u8 ftype, u16 rec_len)
{
    const u8 nlen = u8(std::strlen(name));
    StoreLe32(blk + off + 0, ino);
    StoreLe16(blk + off + 4, rec_len);
    blk[off + 6] = nlen;
    blk[off + 7] = ftype;
    std::memcpy(blk + off + 8, name, nlen);
    off += rec_len;
}

void FillExt4InlineExtent(u8* i_block, u32 logical, u16 len, u32 phys)
{
    std::memset(i_block, 0, 60);
    StoreLe16(i_block + 0, 0xF30Au);
    StoreLe16(i_block + 2, 1);
    StoreLe16(i_block + 4, 4);
    StoreLe16(i_block + 6, 0);
    StoreLe32(i_block + 12, logical);
    StoreLe16(i_block + 16, len);
    StoreLe16(i_block + 18, 0);
    StoreLe32(i_block + 20, phys);
}

// Compute Half-MD4 htree hash (matching Linux fs/ext4/hash.c & ext4.cpp) for test image construction.
u32 TestHalfMd4Hash(const char* name)
{
    const u32 len = u32(std::strlen(name));
    u32 buf[4] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u};
    const u32 pad = len | (len << 8) | (len << 16) | (len << 24);
    u32 in[8] = {};
    u32 val = pad;
    u32 oi = 0;
    for (u32 i = 0; i < len && i < 32; ++i)
    {
        val = u32(int(static_cast<i8>(name[i]))) + (val << 8);
        if ((i % 4u) == 3u)
        {
            in[oi++] = val;
            val = pad;
        }
    }
    if (oi < 8)
        in[oi++] = val;
    while (oi < 8)
        in[oi++] = pad;

    auto rotl = [](u32 x, u32 n) -> u32 { return (x << n) | (x >> (32u - n)); };
    auto f = [](u32 x, u32 y, u32 z) -> u32 { return z ^ (x & (y ^ z)); };
    auto g = [](u32 x, u32 y, u32 z) -> u32 { return (x & y) + ((x ^ y) & z); };
    auto h = [](u32 x, u32 y, u32 z) -> u32 { return x ^ y ^ z; };
    u32 a = buf[0], b = buf[1], c = buf[2], d = buf[3];
    auto r1 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s) { w = rotl(w + f(x, y, z) + k, s); };
    auto r2 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s) { w = rotl(w + g(x, y, z) + k + 0x5A827999u, s); };
    auto r3 = [&](u32& w, u32 x, u32 y, u32 z, u32 k, u32 s) { w = rotl(w + h(x, y, z) + k + 0x6ED9EBA1u, s); };
    r1(a, b, c, d, in[0], 3);
    r1(d, a, b, c, in[1], 7);
    r1(c, d, a, b, in[2], 11);
    r1(b, c, d, a, in[3], 19);
    r1(a, b, c, d, in[4], 3);
    r1(d, a, b, c, in[5], 7);
    r1(c, d, a, b, in[6], 11);
    r1(b, c, d, a, in[7], 19);
    r2(a, b, c, d, in[1], 3);
    r2(d, a, b, c, in[3], 5);
    r2(c, d, a, b, in[5], 9);
    r2(b, c, d, a, in[7], 13);
    r2(a, b, c, d, in[0], 3);
    r2(d, a, b, c, in[2], 5);
    r2(c, d, a, b, in[4], 9);
    r2(b, c, d, a, in[6], 13);
    r3(a, b, c, d, in[3], 3);
    r3(d, a, b, c, in[7], 9);
    r3(c, d, a, b, in[2], 11);
    r3(b, c, d, a, in[6], 15);
    r3(a, b, c, d, in[1], 3);
    r3(d, a, b, c, in[5], 9);
    r3(c, d, a, b, in[0], 11);
    r3(b, c, d, a, in[4], 15);
    buf[1] += b;
    return buf[1] & ~1u;
}

void TestExt4MultiBlock64BitGdtAndStraddlingInode()
{
    using namespace duetos::fs::ext4;
    // 64 blocks (64 KiB), 1 KiB blocks, INCOMPAT_64BIT + s_desc_size=64 (16 descs/GDT block).
    // Group 20 lives in the SECOND GDT block (block 3, desc_in_block = 4 * 64 = 256).
    // s_inode_size = 384 (straddles 1 KiB block boundary on inode 3: offset 2*384 = 768..1152!).
    std::vector<u8> img(64 * kExt4BlockSize, 0);
    u8 blk[kExt4BlockSize] = {};

    // Superblock at block 1
    StoreLe32(blk + 0x00, 512);           // s_inodes_count
    StoreLe32(blk + 0x04, 64);            // s_blocks_count_lo
    StoreLe32(blk + 0x14, 1);             // s_first_data_block
    StoreLe32(blk + 0x18, 0);             // 1 KiB blocks
    StoreLe32(blk + 0x20, 8192);          // blocks_per_group
    StoreLe32(blk + 0x28, 16);            // 16 inodes per group -> group 20 holds inodes 321..336
    StoreLe16(blk + 0x38, 0xEF53u);       // magic
    StoreLe16(blk + 0x3A, 1);             // state
    StoreLe32(blk + 0x4C, 1);             // rev1
    StoreLe16(blk + 0x58, 384);           // inode_size = 384 (causes block straddling!)
    StoreLe32(blk + 0x60, 0x40u | 0x80u); // EXTENTS | 64BIT
    StoreLe16(blk + 0xFE, 64);            // s_desc_size = 64
    PutExt4Block(img, 1, blk);

    // GDT block 0 (block 2): group 0 inode table @ block 6
    std::memset(blk, 0, sizeof(blk));
    StoreLe32(blk + 0x08, 6);
    PutExt4Block(img, 2, blk);

    // GDT block 1 (block 3): group 20 is index 4 within block 3 (offset 4 * 64 = 256), inode table @ block 20
    std::memset(blk, 0, sizeof(blk));
    StoreLe32(blk + 256 + 0x08, 20);
    PutExt4Block(img, 3, blk);

    // Group 0 inode table @ blocks 6..7:
    //   inode 2 (root) @ byte 384..768 (fits in block 6)
    //   inode 3 (straddling file!) @ byte 768..1152 -> [768..1024) in block 6 + [0..128) in block 7!
    u8 itable[2 * kExt4BlockSize] = {};
    // inode 2 (root dir -> block 10)
    u8* r = itable + 384;
    StoreLe16(r + 0x00, 0x41EDu);
    StoreLe32(r + 0x04, kExt4BlockSize);
    StoreLe16(r + 0x1A, 2);
    StoreLe32(r + 0x20, 0x80000u);
    FillExt4InlineExtent(r + 0x28, 0, 1, 10);
    // inode 3 (straddling file -> block 11, body "straddle-ok!")
    u8* s = itable + 768;
    StoreLe16(s + 0x00, 0x81A4u);
    StoreLe32(s + 0x04, 12);
    StoreLe16(s + 0x1A, 1);
    StoreLe32(s + 0x20, 0x80000u);
    FillExt4InlineExtent(s + 0x28, 0, 1, 11);
    PutExt4Block(img, 6, itable);
    PutExt4Block(img, 7, itable + kExt4BlockSize);

    // Group 20 inode table @ block 20: inode 321 (index 0 in group 20) -> block 22, body "group20-64bit!"
    std::memset(blk, 0, sizeof(blk));
    StoreLe16(blk + 0x00, 0x81A4u);
    StoreLe32(blk + 0x04, 14);
    StoreLe16(blk + 0x1A, 1);
    StoreLe32(blk + 0x20, 0x80000u);
    FillExt4InlineExtent(blk + 0x28, 0, 1, 22);
    PutExt4Block(img, 20, blk);

    // Root dir block 10
    std::memset(blk, 0, sizeof(blk));
    u32 off = 0;
    PutExt4Dirent(blk, off, 2, ".", 2, 12);
    PutExt4Dirent(blk, off, 2, "..", 2, 12);
    PutExt4Dirent(blk, off, 3, "straddle.txt", 1, u16(kExt4BlockSize - off));
    PutExt4Block(img, 10, blk);

    std::memset(blk, 0, sizeof(blk));
    std::memcpy(blk, "straddle-ok!", 12);
    PutExt4Block(img, 11, blk);

    std::memset(blk, 0, sizeof(blk));
    std::memcpy(blk, "group20-64bit!", 14);
    PutExt4Block(img, 22, blk);

    ScopedDisk disk(img);
    auto probed = Ext4Probe(0);
    EXPECT(probed, "ext4 64-bit GDT probe");
    const Volume* v = Ext4VolumeByIndex(probed.value());
    EXPECT(v != nullptr && v->desc_size == 64, "ext4 volume desc_size == 64");

    // Read block-straddling inode 3
    InodeInfo ino3{};
    EXPECT(Ext4ReadInode(*v, 3, &ino3) && ino3.size_bytes == 12, "read block-straddling inode 3");
    char buf[32] = {};
    u64 got = 0;
    EXPECT(Ext4ReadFile(*v, ino3, 0, buf, sizeof(buf), &got) && got == 12 && std::memcmp(buf, "straddle-ok!", 12) == 0,
           "read file behind block-straddling inode");

    // Read group 20 inode 321 from 2nd GDT block (64-byte descriptors)
    InodeInfo ino321{};
    EXPECT(Ext4ReadInode(*v, 321, &ino321) && ino321.size_bytes == 14, "read inode 321 from multi-block 64-bit GDT");
    std::memset(buf, 0, sizeof(buf));
    EXPECT(Ext4ReadFile(*v, ino321, 0, buf, sizeof(buf), &got) && got == 14 &&
               std::memcmp(buf, "group20-64bit!", 14) == 0,
           "read file behind multi-block 64-bit GDT inode");
}

void TestExt4ClassicIndirectUnwrittenCyclicHtreeAndSymlinks()
{
    using namespace duetos::fs::ext4;
    // 64 blocks (64 KiB), 1 KiB blocks (256 u32 pointers per indirect block).
    // Inodes in group 0 (block 5, inode_size=128 -> inodes 1..8 fit in block 5):
    //   inode 2: htree root dir (EXT4_INDEX_FL | EXT4_EXTENTS_FL), 2-level dx_root + dx_node + 2 leaves
    //   inode 3: classic ext2/3 file (EXT4_EXTENTS_FL clear!) with direct[0], single-indirect[12], hole at [13], double-indirect[268]
    //   inode 4: unwritten extent file (ee_len = 32768 + 1 -> must read as zeroes despite non-zero disk block!)
    //   inode 5: cyclic extent-tree file (depth=1 pointing to itself with depth=1 -> must reject cleanly!)
    //   inode 6: fast inline symlink ("/usr/bin/app")
    //   inode 7: slow block-backed symlink (80-byte path)
    std::vector<u8> img(64 * kExt4BlockSize, 0);
    u8 blk[kExt4BlockSize] = {};

    // Superblock @ block 1
    StoreLe32(blk + 0x00, 32);
    StoreLe32(blk + 0x04, 64);
    StoreLe32(blk + 0x14, 1);
    StoreLe32(blk + 0x18, 0); // 1 KiB blocks
    StoreLe32(blk + 0x20, 8192);
    StoreLe32(blk + 0x28, 16);
    StoreLe16(blk + 0x38, 0xEF53u);
    StoreLe16(blk + 0x3A, 1);
    StoreLe32(blk + 0x4C, 1);
    StoreLe16(blk + 0x58, 128);
    StoreLe32(blk + 0x60, 0x40u); // EXTENTS
    PutExt4Block(img, 1, blk);

    // GDT @ block 2: inode table @ block 5
    std::memset(blk, 0, sizeof(blk));
    StoreLe32(blk + 0x08, 5);
    PutExt4Block(img, 2, blk);

    // Prepare htree root dir (inode 2): logical blocks 0..3 -> physical blocks 10..13
    //   logical 0 (phys 10): dx_root (Half-MD4, indirect_levels=1) -> dx_node at logical 1
    //   logical 1 (phys 11): dx_node -> entries sorted by Half-MD4 hash of ("apple.txt", "zulu.txt")
    //   logical 2 (phys 12): leaf 0
    //   logical 3 (phys 13): leaf 1
    const u32 h_apple = TestHalfMd4Hash("apple.txt");
    const u32 h_zulu = TestHalfMd4Hash("zulu.txt");
    const char* lo_name = (h_apple <= h_zulu) ? "apple.txt" : "zulu.txt";
    const char* hi_name = (h_apple <= h_zulu) ? "zulu.txt" : "apple.txt";
    const u32 hi_hash = (h_apple <= h_zulu) ? h_zulu : h_apple;

    // Logical 0 (phys 10): dx_root
    std::memset(blk, 0, sizeof(blk));
    u32 off = 0;
    PutExt4Dirent(blk, off, 2, ".", 2, 12);
    PutExt4Dirent(blk, off, 2, "..", 2, u16(kExt4BlockSize - 12));
    StoreLe32(blk + 0x18, 0); // reserved_zero
    blk[0x1C] = 1;            // DX_HASH_HALF_MD4
    blk[0x1D] = 8;            // info_length
    blk[0x1E] = 1;            // indirect_levels = 1
    StoreLe16(blk + 0x20, 120);
    StoreLe16(blk + 0x22, 1); // 1 child dx_node
    StoreLe32(blk + 0x24, 1); // child logical block 1
    PutExt4Block(img, 10, blk);

    // Logical 1 (phys 11): dx_node
    std::memset(blk, 0, sizeof(blk));
    StoreLe32(blk + 0, 0); // fake dirent inode = 0
    StoreLe16(blk + 4, u16(kExt4BlockSize));
    StoreLe16(blk + 8, 120);      // limit
    StoreLe16(blk + 10, 2);       // count = 2 leaves
    StoreLe32(blk + 12, 2);       // entry 0 -> leaf logical block 2
    StoreLe32(blk + 16, hi_hash); // entry 1 hash threshold
    StoreLe32(blk + 20, 3);       // entry 1 -> leaf logical block 3
    PutExt4Block(img, 11, blk);

    // Logical 2 (phys 12): leaf 0 holding lo_name -> inode 3
    std::memset(blk, 0, sizeof(blk));
    off = 0;
    PutExt4Dirent(blk, off, 3, lo_name, 1, u16(kExt4BlockSize));
    PutExt4Block(img, 12, blk);

    // Logical 3 (phys 13): leaf 1 holding hi_name -> inode 4
    std::memset(blk, 0, sizeof(blk));
    off = 0;
    PutExt4Dirent(blk, off, 4, hi_name, 1, u16(kExt4BlockSize));
    PutExt4Block(img, 13, blk);

    // Inode table @ block 5
    u8 itable[kExt4BlockSize] = {};

    // Inode 2: htree root dir (4 blocks = 4096 B)
    {
        u8* p = itable + (2 - 1) * 128;
        StoreLe16(p + 0x00, 0x41EDu);
        StoreLe32(p + 0x04, 4 * kExt4BlockSize);
        StoreLe16(p + 0x1A, 2);
        StoreLe32(p + 0x20, 0x80000u | kInodeFlagIndex); // EXTENTS | INDEX_FL
        FillExt4InlineExtent(p + 0x28, 0, 4, 10);
    }

    // Inode 3: classic ext2/3 file (no EXTENTS flag!)
    //   logical 0 -> phys 20 ("DIRECT0!")
    //   logical 12 -> via single-indirect block 21 -> phys 22 ("SINGLE12")
    //   logical 13 -> 0 (sparse hole!)
    //   logical 268 (12 + 256) -> via double-indirect block 23 -> L1 block 24 -> phys 25 ("DOUBLE!!")
    {
        u8* p = itable + (3 - 1) * 128;
        StoreLe16(p + 0x00, 0x81A4u);
        StoreLe32(p + 0x04, 269 * kExt4BlockSize);
        StoreLe16(p + 0x1A, 1);
        StoreLe32(p + 0x20, 0);           // classic block map (NOT extents!)
        StoreLe32(p + 0x28 + 0 * 4, 20);  // direct[0]
        StoreLe32(p + 0x28 + 12 * 4, 21); // single indirect
        StoreLe32(p + 0x28 + 13 * 4, 23); // double indirect
    }
    std::memset(blk, 0, sizeof(blk));
    std::memcpy(blk, "DIRECT0!", 8);
    PutExt4Block(img, 20, blk);

    std::memset(blk, 0, sizeof(blk));
    StoreLe32(blk + 0, 22); // single[0] = logical 12 -> phys 22
    StoreLe32(blk + 4, 0);  // single[1] = logical 13 -> sparse hole
    PutExt4Block(img, 21, blk);

    std::memset(blk, 0, sizeof(blk));
    std::memcpy(blk, "SINGLE12", 8);
    PutExt4Block(img, 22, blk);

    std::memset(blk, 0, sizeof(blk));
    StoreLe32(blk + 0, 24); // dbl[0] -> L1 block 24
    PutExt4Block(img, 23, blk);

    std::memset(blk, 0, sizeof(blk));
    StoreLe32(blk + 0, 25); // L1[0] = logical 268 -> phys 25
    PutExt4Block(img, 24, blk);

    std::memset(blk, 0, sizeof(blk));
    std::memcpy(blk, "DOUBLE!!", 8);
    PutExt4Block(img, 25, blk);

    // Inode 4: unwritten extent (ee_len = 32768 + 1) pointing at phys 30 (which contains 0xAA garbage!)
    {
        u8* p = itable + (4 - 1) * 128;
        StoreLe16(p + 0x00, 0x81A4u);
        StoreLe32(p + 0x04, 64);
        StoreLe16(p + 0x1A, 1);
        StoreLe32(p + 0x20, 0x80000u);
        FillExt4InlineExtent(p + 0x28, 0, u16(32768 + 1), 30);
    }
    std::memset(blk, 0xAA, sizeof(blk));
    PutExt4Block(img, 30, blk);

    // Inode 5: cyclic extent tree (depth=1 -> phys 31 which ALSO claims depth=1 -> phys 31!)
    {
        u8* p = itable + (5 - 1) * 128;
        StoreLe16(p + 0x00, 0x81A4u);
        StoreLe32(p + 0x04, 64);
        StoreLe16(p + 0x1A, 1);
        StoreLe32(p + 0x20, 0x80000u);
        u8* ib = p + 0x28;
        StoreLe16(ib + 0, 0xF30Au);
        StoreLe16(ib + 2, 1);
        StoreLe16(ib + 4, 4);
        StoreLe16(ib + 6, 1); // depth 1
        StoreLe32(ib + 12, 0);
        StoreLe32(ib + 16, 31);
    }
    std::memset(blk, 0, sizeof(blk));
    StoreLe16(blk + 0, 0xF30Au);
    StoreLe16(blk + 2, 1);
    StoreLe16(blk + 4, 84);
    StoreLe16(blk + 6, 1); // non-decreasing depth 1 -> self cycle!
    StoreLe32(blk + 12, 0);
    StoreLe32(blk + 16, 31);
    PutExt4Block(img, 31, blk);

    // Inode 6: fast inline symlink ("/usr/bin/app")
    {
        u8* p = itable + (6 - 1) * 128;
        StoreLe16(p + 0x00, u16(kInodeModeSymlink | 0x01FFu));
        StoreLe32(p + 0x04, 12);
        StoreLe16(p + 0x1A, 1);
        StoreLe32(p + 0x1C, 0); // blocks_lo == 0 -> fast symlink
        std::memcpy(p + 0x28, "/usr/bin/app", 12);
    }

    // Inode 7: slow block-backed symlink (72 bytes -> phys 32)
    const char* slow_target = "/very/long/symlink/target/path/that/exceeds/sixty/bytes/for/ext4/testing";
    const u32 slow_len = u32(std::strlen(slow_target));
    {
        u8* p = itable + (7 - 1) * 128;
        StoreLe16(p + 0x00, u16(kInodeModeSymlink | 0x01FFu));
        StoreLe32(p + 0x04, slow_len);
        StoreLe16(p + 0x1A, 1);
        StoreLe32(p + 0x1C, 2); // allocated 512B sectors
        StoreLe32(p + 0x20, 0x80000u);
        FillExt4InlineExtent(p + 0x28, 0, 1, 32);
    }
    std::memset(blk, 0, sizeof(blk));
    std::memcpy(blk, slow_target, slow_len);
    PutExt4Block(img, 32, blk);

    PutExt4Block(img, 5, itable);

    ScopedDisk disk(img);
    auto probed = Ext4Probe(0);
    EXPECT(probed, "ext4 htree/classic/symlink probe");
    const Volume* v = Ext4VolumeByIndex(probed.value());
    EXPECT(v != nullptr && v->root_inode_valid, "ext4 root valid");

    // Htree lookups (both leaves + "." + ".." + miss)
    Ext4DirEntry de{};
    EXPECT(Ext4FindInDir(*v, v->root_inode, lo_name, &de) && de.inode == 3, "htree lookup leaf 0");
    EXPECT(Ext4FindInDir(*v, v->root_inode, hi_name, &de) && de.inode == 4, "htree lookup leaf 1");
    EXPECT(Ext4FindInDir(*v, v->root_inode, ".", &de) && de.inode == 2, "htree lookup '.'");
    EXPECT(Ext4FindInDir(*v, v->root_inode, "..", &de) && de.inode == 2, "htree lookup '..'");
    EXPECT(!Ext4FindInDir(*v, v->root_inode, "absent.txt", &de), "htree miss returns NotFound");

    // Classic ext2/3 direct + single-indirect + sparse hole + double-indirect
    InodeInfo ino3{};
    EXPECT(Ext4ReadInode(*v, 3, &ino3) && !ino3.uses_extents, "read classic inode 3");
    u8 rbuf[64] = {};
    u64 got = 0;
    EXPECT(Ext4ReadFile(*v, ino3, 0, rbuf, 8, &got) && got == 8 && std::memcmp(rbuf, "DIRECT0!", 8) == 0,
           "classic direct block 0");
    EXPECT(Ext4ReadFile(*v, ino3, 12ull * kExt4BlockSize, rbuf, 8, &got) && got == 8 &&
               std::memcmp(rbuf, "SINGLE12", 8) == 0,
           "classic single-indirect block 12");
    std::memset(rbuf, 0x55, 8);
    EXPECT(Ext4ReadFile(*v, ino3, 13ull * kExt4BlockSize, rbuf, 8, &got) && got == 8, "classic sparse hole block 13");
    bool hole_zero = true;
    for (u32 i = 0; i < 8; ++i)
        if (rbuf[i] != 0)
            hole_zero = false;
    EXPECT(hole_zero, "classic sparse hole reads as zeroes");
    EXPECT(Ext4ReadFile(*v, ino3, 268ull * kExt4BlockSize, rbuf, 8, &got) && got == 8 &&
               std::memcmp(rbuf, "DOUBLE!!", 8) == 0,
           "classic double-indirect block 268");

    // Unwritten extent MUST return zeroes (never 0xAA stale disk bytes!)
    InodeInfo ino4{};
    EXPECT(Ext4ReadInode(*v, 4, &ino4), "read unwritten-extent inode 4");
    std::memset(rbuf, 0xFF, 64);
    EXPECT(Ext4ReadFile(*v, ino4, 0, rbuf, 64, &got) && got == 64, "read unwritten extent");
    bool unwr_zero = true;
    for (u32 i = 0; i < 64; ++i)
        if (rbuf[i] != 0)
            unwr_zero = false;
    EXPECT(unwr_zero, "unwritten extent must zero-fill instead of leaking stale disk bytes");

    // Cyclic extent tree MUST terminate safely (no spin!) and surface the
    // corruption as a read error - a corrupt map is not a hole to zero-fill.
    InodeInfo ino5{};
    EXPECT(Ext4ReadInode(*v, 5, &ino5), "read cyclic-extent inode 5");
    std::memset(rbuf, 0xEE, 64);
    got = 77;
    EXPECT(!Ext4ReadFile(*v, ino5, 0, rbuf, 64, &got) && got == 0, "cyclic extent tree terminates with an error");

    // Fast + slow symlinks
    InodeInfo ino6{};
    InodeInfo ino7{};
    EXPECT(Ext4ReadInode(*v, 6, &ino6), "read fast symlink inode 6");
    EXPECT(Ext4ReadInode(*v, 7, &ino7), "read slow symlink inode 7");
    char sym[128] = {};
    u64 slen = 0;
    EXPECT(Ext4ReadSymlink(*v, ino6, sym, sizeof(sym), &slen) && slen == 12 && std::strcmp(sym, "/usr/bin/app") == 0,
           "fast inline symlink reads cleanly");
    EXPECT(Ext4ReadSymlink(*v, ino7, sym, sizeof(sym), &slen) && slen == slow_len && std::strcmp(sym, slow_target) == 0,
           "slow block-backed symlink reads cleanly");
    EXPECT(!Ext4ReadSymlink(*v, ino3, sym, sizeof(sym), &slen), "Ext4ReadSymlink rejects regular file inode");
    EXPECT(!Ext4ReadSymlink(*v, ino6, sym, 8, &slen), "Ext4ReadSymlink rejects undersized caller buffer");
}

} // namespace

int main()
{
    TestNtfsBTreeAndRunStraddleAndNonResidentBitmap();
    TestNtfsMultiRunSparseLargeDataAndAdversarialBounds();
    TestExt4MultiBlock64BitGdtAndStraddlingInode();
    TestExt4ClassicIndirectUnwrittenCyclicHtreeAndSymlinks();

    if (g_failures != 0)
    {
        std::fprintf(stderr, "test_ntfs_ext4_hardening: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_ntfs_ext4_hardening: all checks passed\n");
    return 0;
}

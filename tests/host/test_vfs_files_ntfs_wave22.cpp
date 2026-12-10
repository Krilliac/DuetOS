// tests/host/test_vfs_files_ntfs_wave22.cpp
//
// Wave 22 Track 2 host regression tests covering:
//   - kernel/fs/path_limits.h  (kVfsMaxComponentLen=255, kVfsMaxPathLen=1024,
//                               ValidateComponentLength, SplitNextComponentBounded,
//                               ValidatePathComponentsBounded, 128..255 acceptance
//                               and 256-char / >1024-path fail-closed rejection)
//   - kernel/fs/ntfs_bounds.h + kernel/fs/ntfs.h + synthetic in-memory NTFS volume
//     mirroring kernel/fs/ntfs_selftest.cpp:
//       * Non-resident 3-run $DATA with positive (+114, +12) and negative (-6) LCN deltas
//       * Non-resident sparse $DATA runs (lcn_bytes == 0 -> kSparseLcn) mixed with real
//         runs and a negative LCN delta across a sparse hole (verifying prev_lcn retention)
//       * Multi-component directory descent through $INDEX_ALLOCATION (INDX) records
//         including 2-run $BITMAP-gated INDX blocks + B-tree VCN sub-node descent
//       * USA fixup corruption rejection, ghost block gating, and VCN mismatch rejection
//
// Standalone single-TU host test (compiles cleanly under both MSVC /W4 /WX and
// Clang/GCC -Wall -Wextra -Wpedantic -Werror -Wshadow -Wconversion -Wsign-conversion
// with ASan+UBSan).

#include "host_test_helper.h"

#include "fs/ntfs.h"
#include "fs/ntfs_bounds.h"
#include "fs/path_limits.h"

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace
{

using duetos::i32;
using duetos::i64;
using duetos::i8;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

// ============================================================================
// Part 1: VFS path_limits.h tests (128..255 component lift & 256 rejection)
// ============================================================================

void TestPathLimitsConstantsAndHelpers()
{
    using namespace duetos::fs;

    EXPECT_EQ(kVfsMaxComponentLen, 255u);
    EXPECT_EQ(kVfsMaxPathLen, 1024u);
    EXPECT_EQ(kVfsMaxPathDepth, 64u);
    EXPECT_TRUE(sizeof(PathComponentSpan) <= 24u);
    EXPECT_TRUE(kVfsMaxComponentLen + 1u <= 256u);

    // Component length boundaries around old 127 cap and new 255 cap.
    EXPECT_FALSE(ValidateComponentLength(0u));
    EXPECT_TRUE(ValidateComponentLength(1u));
    EXPECT_TRUE(ValidateComponentLength(127u));
    EXPECT_TRUE(ValidateComponentLength(128u));
    EXPECT_TRUE(ValidateComponentLength(200u));
    EXPECT_TRUE(ValidateComponentLength(254u));
    EXPECT_TRUE(ValidateComponentLength(255u));
    EXPECT_FALSE(ValidateComponentLength(256u));
    EXPECT_FALSE(ValidateComponentLength(1024u));
    EXPECT_FALSE(ValidateComponentLength(~0ull));

    // Dot / dot-dot predicates.
    EXPECT_TRUE(IsDotComponent(".", 0u, 1u));
    EXPECT_FALSE(IsDotComponent("..", 0u, 2u));
    EXPECT_FALSE(IsDotComponent(nullptr, 0u, 1u));
    EXPECT_TRUE(IsDotDotComponent("..", 0u, 2u));
    EXPECT_TRUE(IsDotDotComponent("/a/../b", 3u, 2u));
    EXPECT_FALSE(IsDotDotComponent("...", 0u, 3u));
    EXPECT_FALSE(IsDotDotComponent(".a", 0u, 2u));
    EXPECT_FALSE(IsDotDotComponent(nullptr, 0u, 2u));
}

void TestSplitNextComponentBounded()
{
    using namespace duetos::fs;

    // 1. 128-char, 200-char, and exact 255-char components accepted cleanly.
    const std::string c128(128u, 'a');
    const std::string c200(200u, 'm');
    const std::string c255(255u, 'z');
    const std::string path_ok = "///" + c128 + "//" + c200 + "/" + c255 + "///";

    u64 cursor = 0u;
    char buf[kVfsMaxComponentLen + 1u] = {};
    u32 out_len = 0u;

    EXPECT_EQ(SplitNextComponentBounded(path_ok.c_str(), path_ok.size(), &cursor, buf, static_cast<u32>(sizeof(buf)),
                                        &out_len),
              PathSplitStatus::Component);
    EXPECT_EQ(out_len, 128u);
    EXPECT_STREQ(buf, c128.c_str());

    EXPECT_EQ(SplitNextComponentBounded(path_ok.c_str(), path_ok.size(), &cursor, buf, static_cast<u32>(sizeof(buf)),
                                        &out_len),
              PathSplitStatus::Component);
    EXPECT_EQ(out_len, 200u);
    EXPECT_STREQ(buf, c200.c_str());

    EXPECT_EQ(SplitNextComponentBounded(path_ok.c_str(), path_ok.size(), &cursor, buf, static_cast<u32>(sizeof(buf)),
                                        &out_len),
              PathSplitStatus::Component);
    EXPECT_EQ(out_len, 255u);
    EXPECT_STREQ(buf, c255.c_str());

    EXPECT_EQ(SplitNextComponentBounded(path_ok.c_str(), path_ok.size(), &cursor, buf, static_cast<u32>(sizeof(buf)),
                                        &out_len),
              PathSplitStatus::End);
    EXPECT_EQ(out_len, 0u);
    EXPECT_EQ(buf[0], '\0');

    EXPECT_TRUE(ValidatePathComponentsBounded(path_ok.c_str(), path_ok.size(), true));

    // 2. 256-char component MUST fail closed without silent truncation.
    const std::string c256(256u, 'x');
    const std::string path_256 = "/dir/" + c256;
    cursor = 0u;
    EXPECT_EQ(SplitNextComponentBounded(path_256.c_str(), path_256.size(), &cursor, buf, static_cast<u32>(sizeof(buf)),
                                        &out_len),
              PathSplitStatus::Component);
    EXPECT_STREQ(buf, "dir");
    EXPECT_EQ(SplitNextComponentBounded(path_256.c_str(), path_256.size(), &cursor, buf, static_cast<u32>(sizeof(buf)),
                                        &out_len),
              PathSplitStatus::ComponentTooLong);
    EXPECT_EQ(out_len, 0u);
    EXPECT_EQ(buf[0], '\0');
    EXPECT_FALSE(ValidatePathComponentsBounded(path_256.c_str(), path_256.size(), false));

    // 3. Exact kVfsMaxPathLen (1024 bytes: 4 * ('/' + 255 chars) = 1024 bytes) passes!
    const std::string path_1024 = "/" + c255 + "/" + c255 + "/" + c255 + "/" + c255;
    EXPECT_EQ(path_1024.size(), static_cast<size_t>(kVfsMaxPathLen));
    EXPECT_TRUE(ValidatePathComponentsBounded(path_1024.c_str(), 4096u, true));

    // 4. kVfsMaxPathLen + 1 (1025 bytes) fails closed with PathTooLong when path_max > kVfsMaxPathLen.
    const std::string path_1025_slash = path_1024 + "/";
    EXPECT_EQ(path_1025_slash.size(), static_cast<size_t>(kVfsMaxPathLen + 1u));
    EXPECT_FALSE(ValidatePathComponentsBounded(path_1025_slash.c_str(), 4096u, false));

    const std::string path_1025_comp = "/a" + path_1024;
    EXPECT_FALSE(ValidatePathComponentsBounded(path_1025_comp.c_str(), 4096u, false));

    // 5. Explicit caller path_max truncation (VfsSelfTest compatibility: "/etc/version", 4 -> "etc").
    cursor = 0u;
    PathComponentSpan span{};
    EXPECT_EQ(SplitNextComponentBounded("/etc/version", 4u, &cursor, &span), PathSplitStatus::Component);
    EXPECT_TRUE(span.valid);
    EXPECT_EQ(span.offset, 1ull);
    EXPECT_EQ(span.length, 3u);
    EXPECT_EQ(SplitNextComponentBounded("/etc/version", 4u, &cursor, &span), PathSplitStatus::End);

    // 6. Undersized caller output buffer rejects cleanly without truncation.
    cursor = 0u;
    char tiny[5] = {};
    EXPECT_EQ(SplitNextComponentBounded("/hello", 16u, &cursor, tiny, static_cast<u32>(sizeof(tiny)), &out_len),
              PathSplitStatus::ComponentTooLong);
    EXPECT_EQ(out_len, 0u);
    EXPECT_EQ(tiny[0], '\0');

    // 7. Invalid arguments fail closed.
    cursor = 0u;
    EXPECT_EQ(SplitNextComponentBounded(nullptr, 16u, &cursor, &span), PathSplitStatus::InvalidArg);
    EXPECT_EQ(SplitNextComponentBounded("/a", 0u, &cursor, &span), PathSplitStatus::InvalidArg);
    EXPECT_EQ(SplitNextComponentBounded("/a", 16u, nullptr, &span), PathSplitStatus::InvalidArg);
    EXPECT_EQ(SplitNextComponentBounded("/a", 16u, &cursor, nullptr), PathSplitStatus::InvalidArg);
    EXPECT_EQ(SplitNextComponentBounded("/a", 16u, &cursor, tiny, 1u, &out_len), PathSplitStatus::InvalidArg);

    // 8. Dot-dot traversal rejection & depth cap (64 ok, 65 rejected).
    EXPECT_FALSE(ValidatePathComponentsBounded("/a/../b", 64u, true));
    EXPECT_FALSE(ValidatePathComponentsBounded("..", 64u, true));
    EXPECT_TRUE(ValidatePathComponentsBounded("/a/../b", 64u, false));
    EXPECT_TRUE(ValidatePathComponentsBounded("/a/./b", 64u, true));

    std::string depth64;
    for (u32 i = 0; i < kVfsMaxPathDepth; ++i)
        depth64 += "/a";
    EXPECT_TRUE(ValidatePathComponentsBounded(depth64.c_str(), 4096u, true));
    const std::string depth65 = depth64 + "/a";
    EXPECT_FALSE(ValidatePathComponentsBounded(depth65.c_str(), 4096u, true));
}

// ============================================================================
// Part 2: Synthetic in-memory NTFS volume image + decoder/verifier
// (exact on-disk byte layout from kernel/fs/ntfs_selftest.cpp & ntfs.cpp)
// ============================================================================

constexpr u32 kSectorSize = 512u;
constexpr u32 kSectorsPerCluster = 1u;
constexpr u32 kBytesPerCluster = kSectorSize * kSectorsPerCluster;
constexpr u32 kRecordSize = 1024u;
constexpr u32 kSectorsPerRecord = kRecordSize / kSectorSize;
constexpr u32 kIndexBlockSize = 1024u;
constexpr u32 kIndexBlockSectors = kIndexBlockSize / kSectorSize;
constexpr u32 kTotalSectors = 128u;

constexpr u64 kMftLcn = 4ull;
constexpr u64 kRootRecordNum = 5ull;
constexpr u64 kBigDirRecordNum = 27ull;
constexpr u64 kBigFileRecordNum = 28ull;
constexpr u64 kNonResFileRecordNum = 29ull;
constexpr u64 kSparseFileRecordNum = 30ull;
constexpr u64 kNestedDirRecordNum = 31ull;
constexpr u64 kNestedLeafRecordNum = 32ull;

constexpr u32 kIndxBlockCount = 16u;
constexpr u32 kIndxEntriesPerBlock = 7u;
constexpr u32 kIndxBlocksPerRun = 8u;
constexpr u64 kIndxRun1Lcn = 70ull;
constexpr u64 kIndxRun2Lcn = 90ull;
constexpr u64 kNestedIndxLcn = 124ull;

constexpr u64 kNonResRun1Lcn = 114ull;
constexpr u64 kNonResRun1Clusters = 2ull;
constexpr u64 kNonResRun2Lcn = 108ull;
constexpr u64 kNonResRun2Clusters = 2ull;
constexpr u64 kNonResRun3Lcn = 120ull;
constexpr u64 kNonResRun3Clusters = 1ull;
constexpr u32 kNonResFileLen = 2300u;

constexpr u64 kSparseRun1Lcn = 122ull;
constexpr u64 kSparseRun1Clusters = 1ull;
constexpr u64 kSparseRun2Clusters = 2ull;
constexpr u64 kSparseRun3Lcn = 116ull;
constexpr u64 kSparseRun3Clusters = 1ull;
constexpr u64 kSparseRun4Clusters = 1ull;
constexpr u32 kSparseFileLen = 2400u;

constexpr char kBigBody[] = "big dir file\n";
constexpr u32 kBigBodyLen = 13u;
constexpr char kNestedLeafBody[] = "indx nested leaf\n";
constexpr u32 kNestedLeafBodyLen = 17u;

inline u8 NonResPatternByte(u32 offset)
{
    return static_cast<u8>((((offset * 37u) + 0x5Au) & 0xFFu) | 1u);
}

inline u8 SparsePatternByte(u32 offset)
{
    return static_cast<u8>((((offset * 53u) + 0xA3u) & 0xFFu) | 1u);
}

inline u16 LoadLe16(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8));
}

inline u32 LoadLe32(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

inline u64 LoadLe64(const u8* p)
{
    u64 v = 0;
    for (u32 i = 0; i < 8u; ++i)
        v |= static_cast<u64>(p[i]) << (i * 8u);
    return v;
}

inline void StoreLe16(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
}

inline void StoreLe32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24) & 0xFFu);
}

inline void StoreLe64(u8* p, u64 v)
{
    for (u32 i = 0; i < 8u; ++i)
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
}

void PutUtf16(u8* dst, const char* s, u8 units)
{
    for (u8 i = 0; i < units; ++i)
        StoreLe16(dst + static_cast<u32>(i) * 2u, static_cast<u16>(static_cast<u8>(s[i])));
}

void StampUsa(u8* buf, u32 bytes, u16 usa_off)
{
    const u16 sectors = static_cast<u16>(bytes / kSectorSize);
    constexpr u16 kUsn = 0x0001u;
    StoreLe16(buf + 4, usa_off);
    StoreLe16(buf + 6, static_cast<u16>(sectors + 1u));
    StoreLe16(buf + usa_off, kUsn);
    for (u32 s = 0; s < sectors; ++s)
    {
        const u32 tail = (s + 1u) * kSectorSize - 2u;
        const u32 usa_entry = static_cast<u32>(usa_off) + 2u * (s + 1u);
        buf[usa_entry] = buf[tail];
        buf[usa_entry + 1u] = buf[tail + 1u];
        StoreLe16(buf + tail, kUsn);
    }
}

bool ApplyUsaFixup(u8* rec, u32 rec_size, u32 bytes_per_sector)
{
    if (rec_size < 0x18u || !duetos::fs::ntfs::IsNtfsPowerOfTwo(bytes_per_sector) || bytes_per_sector < 256u)
        return false;
    const u16 usa_off = LoadLe16(rec + 4);
    const u16 usa_count = LoadLe16(rec + 6);
    if (usa_off < 0x08u || usa_count < 2u)
        return false;
    const u32 sectors = static_cast<u32>(usa_count) - 1u;
    if (static_cast<u64>(sectors) * bytes_per_sector != rec_size)
        return false;
    const u64 usa_end = static_cast<u64>(usa_off) + static_cast<u64>(usa_count) * 2ull;
    if (usa_end > rec_size || usa_end > bytes_per_sector - 2u)
        return false;
    const u16 usn = LoadLe16(rec + usa_off);
    for (u32 s = 0; s < sectors; ++s)
    {
        const u32 tail = (s + 1u) * bytes_per_sector - 2u;
        if (LoadLe16(rec + tail) != usn)
            return false;
        const u32 usa_entry = static_cast<u32>(usa_off) + 2u * (s + 1u);
        rec[tail] = rec[usa_entry];
        rec[tail + 1u] = rec[usa_entry + 1u];
    }
    return true;
}

void PutIndexEntry(u8* rec, u32* cursor, u64 mft_ref, const char* name, u8 units, bool is_dir, bool has_subnode = false,
                   u64 subnode_vcn = 0ull)
{
    const u32 entry = *cursor;
    const u32 key = entry + 0x10u;
    const u32 key_len = 0x42u + static_cast<u32>(units) * 2u;
    const u32 entry_len = 0x10u + ((key_len + 7u) & ~7u) + (has_subnode ? 8u : 0u);
    StoreLe64(rec + entry + 0x00u, mft_ref);
    StoreLe16(rec + entry + 0x08u, static_cast<u16>(entry_len));
    StoreLe16(rec + entry + 0x0Au, static_cast<u16>(key_len));
    StoreLe16(rec + entry + 0x0Cu, has_subnode ? static_cast<u16>(0x0001u) : static_cast<u16>(0x0000u));
    StoreLe32(rec + key + 0x38u, is_dir ? 0x10000000u : 0x00000000u);
    rec[key + 0x40u] = units;
    PutUtf16(rec + key + 0x42u, name, units);
    if (has_subnode)
        StoreLe64(rec + entry + entry_len - 8u, subnode_vcn);
    *cursor = entry + entry_len;
}

u8 FormatBigName(u32 n, char* out)
{
    out[0] = 'f';
    out[1] = 'i';
    out[2] = 'l';
    out[3] = 'e';
    out[4] = static_cast<char>('0' + (n / 100u) % 10u);
    out[5] = static_cast<char>('0' + (n / 10u) % 10u);
    out[6] = static_cast<char>('0' + n % 10u);
    out[7] = '.';
    out[8] = 't';
    out[9] = 'x';
    out[10] = 't';
    out[11] = '\0';
    return 11u;
}

u64 IndxBlockLba(u32 b)
{
    if (b < kIndxBlocksPerRun)
        return kIndxRun1Lcn * kSectorsPerCluster + static_cast<u64>(b) * kIndexBlockSectors;
    return kIndxRun2Lcn * kSectorsPerCluster + static_cast<u64>(b - kIndxBlocksPerRun) * kIndexBlockSectors;
}

struct SyntheticNtfsImage
{
    std::vector<u8> disk;

    SyntheticNtfsImage() : disk(static_cast<size_t>(kTotalSectors) * kSectorSize, 0u) {}

    void WriteSectors(u64 lba, u32 count, const u8* src)
    {
        const size_t off = static_cast<size_t>(lba * kSectorSize);
        const size_t len = static_cast<size_t>(count) * kSectorSize;
        std::memcpy(disk.data() + off, src, len);
    }

    bool ReadSectors(u64 lba, u32 count, u8* dst) const
    {
        if (lba + count > kTotalSectors)
            return false;
        const size_t off = static_cast<size_t>(lba * kSectorSize);
        const size_t len = static_cast<size_t>(count) * kSectorSize;
        std::memcpy(dst, disk.data() + off, len);
        return true;
    }

    void PutRecord(u64 record_num, u8* rec)
    {
        StampUsa(rec, kRecordSize, 0x30u);
        WriteSectors(kMftLcn * kSectorsPerCluster + record_num * kSectorsPerRecord, kSectorsPerRecord, rec);
    }

    bool ReadMftRecord(u64 record_num, u8* out) const
    {
        if (!ReadSectors(kMftLcn * kSectorsPerCluster + record_num * kSectorsPerRecord, kSectorsPerRecord, out))
            return false;
        if (LoadLe32(out) != duetos::fs::ntfs::kFileRecordMagic)
            return false;
        return ApplyUsaFixup(out, kRecordSize, kSectorSize);
    }

    void BuildAll()
    {
        using namespace duetos::fs::ntfs;

        // 1. Boot sector @ LBA 0.
        u8 bs[kSectorSize] = {};
        std::memcpy(bs + 3, "NTFS    ", 8u);
        StoreLe16(bs + 11, static_cast<u16>(kSectorSize));
        bs[13] = static_cast<u8>(kSectorsPerCluster);
        StoreLe64(bs + 0x28, kTotalSectors);
        StoreLe64(bs + 0x30, kMftLcn);
        StoreLe64(bs + 0x38, kMftLcn + 1ull);
        bs[0x40] = static_cast<u8>(static_cast<i8>(-10)); // 1024 B MFT records
        bs[0x44] = 0x01u;
        StoreLe64(bs + 0x48, 0xCAFEBABEull);
        bs[510] = 0x55u;
        bs[511] = 0xAAu;
        WriteSectors(0ull, 1u, bs);

        // 2. $Root (record 5): big, nonres.bin, sparse.bin.
        {
            u8 rec[kRecordSize] = {};
            StoreLe32(rec + 0, kFileRecordMagic);
            StoreLe16(rec + 0x16, 0x0003u);
            StoreLe16(rec + 0x14, 0x38u);
            const u32 attr = 0x38u;
            const u32 value = attr + 0x18u;
            const u32 hdr = value + 0x10u;
            u32 cursor = hdr + 0x10u;
            PutIndexEntry(rec, &cursor, kBigDirRecordNum, "big", 3u, true);
            PutIndexEntry(rec, &cursor, kNonResFileRecordNum, "nonres.bin", 10u, false);
            PutIndexEntry(rec, &cursor, kSparseFileRecordNum, "sparse.bin", 10u, false);
            StoreLe16(rec + cursor + 0x08u, 0x10u);
            StoreLe16(rec + cursor + 0x0Cu, 0x02u);
            const u32 list_end = cursor + 0x10u;
            StoreLe32(rec + hdr + 0x00u, 0x10u);
            StoreLe32(rec + hdr + 0x04u, list_end - hdr);
            StoreLe32(rec + hdr + 0x08u, list_end - hdr);
            StoreLe32(rec + value + 0x00u, kAttrTypeFileName);
            StoreLe32(rec + value + 0x04u, 1u);
            StoreLe32(rec + value + 0x08u, kBytesPerCluster);
            rec[value + 0x0Cu] = 1u;
            const u32 val_len = list_end - value;
            const u32 attr_len = ((0x18u + val_len) + 7u) & ~7u;
            StoreLe32(rec + attr + 0x00u, kAttrTypeIndexRoot);
            StoreLe32(rec + attr + 0x04u, attr_len);
            StoreLe32(rec + attr + 0x10u, val_len);
            StoreLe16(rec + attr + 0x14u, 0x18u);
            StoreLe32(rec + attr + attr_len, kAttrTypeEnd);
            PutRecord(kRootRecordNum, rec);
        }

        // 3. "big" directory (record 27): empty $INDEX_ROOT + 2-run $INDEX_ALLOCATION + $BITMAP.
        {
            u8 rec[kRecordSize] = {};
            StoreLe32(rec + 0, kFileRecordMagic);
            StoreLe16(rec + 0x16, 0x0003u);
            StoreLe16(rec + 0x14, 0x38u);
            const u32 ir = 0x38u;
            const u32 ir_value = ir + 0x20u;
            const u32 ir_hdr = ir_value + 0x10u;
            const u32 ir_entry = ir_hdr + 0x10u;
            StoreLe16(rec + ir_entry + 0x08u, 0x18u);
            StoreLe16(rec + ir_entry + 0x0Cu, 0x03u);
            StoreLe64(rec + ir_entry + 0x10u, 0ull);
            const u32 ir_list_end = ir_entry + 0x18u;
            StoreLe32(rec + ir_hdr + 0x00u, 0x10u);
            StoreLe32(rec + ir_hdr + 0x04u, ir_list_end - ir_hdr);
            StoreLe32(rec + ir_hdr + 0x08u, ir_list_end - ir_hdr);
            rec[ir_hdr + 0x0Cu] = 1u;
            StoreLe32(rec + ir_value + 0x00u, kAttrTypeFileName);
            StoreLe32(rec + ir_value + 0x04u, 1u);
            StoreLe32(rec + ir_value + 0x08u, kIndexBlockSize);
            rec[ir_value + 0x0Cu] = static_cast<u8>(kIndexBlockSize / kBytesPerCluster);
            const u32 ir_val_len = ir_list_end - ir_value;
            const u32 ir_len = ((0x20u + ir_val_len) + 7u) & ~7u;
            StoreLe32(rec + ir + 0x00u, kAttrTypeIndexRoot);
            StoreLe32(rec + ir + 0x04u, ir_len);
            rec[ir + 0x09u] = 4u;
            StoreLe16(rec + ir + 0x0Au, 0x18u);
            StoreLe32(rec + ir + 0x10u, ir_val_len);
            StoreLe16(rec + ir + 0x14u, 0x20u);
            PutUtf16(rec + ir + 0x18u, "$I30", 4u);

            const u32 ia = ir + ir_len;
            constexpr u32 kStreamBytes = kIndxBlockCount * kIndexBlockSize;
            constexpr u32 kRunClusters = (kIndxBlocksPerRun * kIndexBlockSize) / kBytesPerCluster;
            StoreLe64(rec + ia + 0x10u, 0ull);
            StoreLe64(rec + ia + 0x18u, static_cast<u64>(2u * kRunClusters) - 1ull);
            StoreLe16(rec + ia + 0x20u, 0x48u);
            StoreLe64(rec + ia + 0x28u, kStreamBytes);
            StoreLe64(rec + ia + 0x30u, kStreamBytes);
            StoreLe64(rec + ia + 0x38u, kStreamBytes);
            PutUtf16(rec + ia + 0x40u, "$I30", 4u);
            u32 mp = ia + 0x48u;
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kRunClusters);
            rec[mp++] = static_cast<u8>(kIndxRun1Lcn);
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kRunClusters);
            rec[mp++] = static_cast<u8>(kIndxRun2Lcn - kIndxRun1Lcn);
            rec[mp++] = 0x00u;
            const u32 ia_len = ((mp - ia) + 7u) & ~7u;
            StoreLe32(rec + ia + 0x00u, kAttrTypeIndexAlloc);
            StoreLe32(rec + ia + 0x04u, ia_len);
            rec[ia + 0x08u] = 1u;
            rec[ia + 0x09u] = 4u;
            StoreLe16(rec + ia + 0x0Au, 0x40u);

            const u32 bm = ia + ia_len;
            const u32 bm_len = ((0x20u + 2u) + 7u) & ~7u;
            StoreLe32(rec + bm + 0x00u, kAttrTypeBitmap);
            StoreLe32(rec + bm + 0x04u, bm_len);
            rec[bm + 0x09u] = 4u;
            StoreLe16(rec + bm + 0x0Au, 0x18u);
            StoreLe32(rec + bm + 0x10u, 2u);
            StoreLe16(rec + bm + 0x14u, 0x20u);
            PutUtf16(rec + bm + 0x18u, "$I30", 4u);
            rec[bm + 0x20u] = 0xFFu;
            rec[bm + 0x21u] = 0x7Fu; // block 15 free (ghost)
            StoreLe32(rec + bm + bm_len, kAttrTypeEnd);
            PutRecord(kBigDirRecordNum, rec);
        }

        // 4. Shared big-dir target file (record 28).
        PutResidentFile(kBigFileRecordNum, kBigBody, kBigBodyLen);

        // 5. Big-dir INDX blocks 0..14 (+ "nested" subdir in block 8) & ghost block 15.
        for (u32 b = 0; b < kIndxBlockCount; ++b)
        {
            u8 blk[kIndexBlockSize] = {};
            StoreLe32(blk + 0, kIndxRecordMagic);
            StoreLe64(blk + 0x10u, static_cast<u64>(b) * (kIndexBlockSize / kBytesPerCluster));
            u32 cursor = 0x30u;
            if (b + 1u == kIndxBlockCount)
            {
                PutIndexEntry(blk, &cursor, kBigFileRecordNum, "ghost.txt", 9u, false);
            }
            else
            {
                for (u32 i = 0; i < kIndxEntriesPerBlock; ++i)
                {
                    char name[12];
                    const u8 units = FormatBigName(b * kIndxEntriesPerBlock + i, name);
                    PutIndexEntry(blk, &cursor, kBigFileRecordNum, name, units, false);
                }
                if (b == kIndxBlocksPerRun)
                {
                    PutIndexEntry(blk, &cursor, kNestedDirRecordNum, "nested", 6u, true);
                }
            }
            StoreLe16(blk + cursor + 0x08u, 0x10u);
            StoreLe16(blk + cursor + 0x0Cu, 0x02u);
            const u32 list_end = cursor + 0x10u;
            StoreLe32(blk + 0x18u, 0x30u - 0x18u);
            StoreLe32(blk + 0x1Cu, list_end - 0x18u);
            StoreLe32(blk + 0x20u, kIndexBlockSize - 0x18u);
            StampUsa(blk, kIndexBlockSize, 0x28u);
            WriteSectors(IndxBlockLba(b), kIndexBlockSectors, blk);
        }

        // 6. "nested" (record 31): B-tree $INDEX_ROOT ("zzz.txt" -> VCN 0) + INDX @ LCN 124 + "leaf.txt" (record 32).
        {
            u8 rec[kRecordSize] = {};
            StoreLe32(rec + 0, kFileRecordMagic);
            StoreLe16(rec + 0x16, 0x0003u);
            StoreLe16(rec + 0x14, 0x38u);
            const u32 ir = 0x38u;
            const u32 ir_value = ir + 0x20u;
            const u32 ir_hdr = ir_value + 0x10u;
            u32 cursor = ir_hdr + 0x10u;
            PutIndexEntry(rec, &cursor, kNestedLeafRecordNum, "zzz.txt", 7u, false, true, 0ull);
            StoreLe16(rec + cursor + 0x08u, 0x10u);
            StoreLe16(rec + cursor + 0x0Cu, 0x02u);
            const u32 ir_list_end = cursor + 0x10u;
            StoreLe32(rec + ir_hdr + 0x00u, 0x10u);
            StoreLe32(rec + ir_hdr + 0x04u, ir_list_end - ir_hdr);
            StoreLe32(rec + ir_hdr + 0x08u, ir_list_end - ir_hdr);
            rec[ir_hdr + 0x0Cu] = 1u;
            StoreLe32(rec + ir_value + 0x00u, kAttrTypeFileName);
            StoreLe32(rec + ir_value + 0x04u, 1u);
            StoreLe32(rec + ir_value + 0x08u, kIndexBlockSize);
            rec[ir_value + 0x0Cu] = static_cast<u8>(kIndexBlockSize / kBytesPerCluster);
            const u32 ir_val_len = ir_list_end - ir_value;
            const u32 ir_len = ((0x20u + ir_val_len) + 7u) & ~7u;
            StoreLe32(rec + ir + 0x00u, kAttrTypeIndexRoot);
            StoreLe32(rec + ir + 0x04u, ir_len);
            rec[ir + 0x09u] = 4u;
            StoreLe16(rec + ir + 0x0Au, 0x18u);
            StoreLe32(rec + ir + 0x10u, ir_val_len);
            StoreLe16(rec + ir + 0x14u, 0x20u);
            PutUtf16(rec + ir + 0x18u, "$I30", 4u);

            const u32 ia = ir + ir_len;
            StoreLe64(rec + ia + 0x10u, 0ull);
            StoreLe64(rec + ia + 0x18u, 1ull);
            StoreLe16(rec + ia + 0x20u, 0x48u);
            StoreLe64(rec + ia + 0x28u, kIndexBlockSize);
            StoreLe64(rec + ia + 0x30u, kIndexBlockSize);
            StoreLe64(rec + ia + 0x38u, kIndexBlockSize);
            PutUtf16(rec + ia + 0x40u, "$I30", 4u);
            u32 mp = ia + 0x48u;
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kIndexBlockSize / kBytesPerCluster);
            rec[mp++] = static_cast<u8>(kNestedIndxLcn);
            rec[mp++] = 0x00u;
            const u32 ia_len = ((mp - ia) + 7u) & ~7u;
            StoreLe32(rec + ia + 0x00u, kAttrTypeIndexAlloc);
            StoreLe32(rec + ia + 0x04u, ia_len);
            rec[ia + 0x08u] = 1u;
            rec[ia + 0x09u] = 4u;
            StoreLe16(rec + ia + 0x0Au, 0x40u);

            const u32 bm = ia + ia_len;
            const u32 bm_len = ((0x20u + 1u) + 7u) & ~7u;
            StoreLe32(rec + bm + 0x00u, kAttrTypeBitmap);
            StoreLe32(rec + bm + 0x04u, bm_len);
            rec[bm + 0x09u] = 4u;
            StoreLe16(rec + bm + 0x0Au, 0x18u);
            StoreLe32(rec + bm + 0x10u, 1u);
            StoreLe16(rec + bm + 0x14u, 0x20u);
            PutUtf16(rec + bm + 0x18u, "$I30", 4u);
            rec[bm + 0x20u] = 0x01u;
            StoreLe32(rec + bm + bm_len, kAttrTypeEnd);
            PutRecord(kNestedDirRecordNum, rec);

            u8 blk[kIndexBlockSize] = {};
            StoreLe32(blk + 0, kIndxRecordMagic);
            StoreLe64(blk + 0x10u, 0ull);
            u32 bc = 0x30u;
            PutIndexEntry(blk, &bc, kNestedLeafRecordNum, "leaf.txt", 8u, false);
            StoreLe16(blk + bc + 0x08u, 0x10u);
            StoreLe16(blk + bc + 0x0Cu, 0x02u);
            const u32 blist_end = bc + 0x10u;
            StoreLe32(blk + 0x18u, 0x30u - 0x18u);
            StoreLe32(blk + 0x1Cu, blist_end - 0x18u);
            StoreLe32(blk + 0x20u, kIndexBlockSize - 0x18u);
            StampUsa(blk, kIndexBlockSize, 0x28u);
            WriteSectors(kNestedIndxLcn * kSectorsPerCluster, kIndexBlockSectors, blk);
            PutResidentFile(kNestedLeafRecordNum, kNestedLeafBody, kNestedLeafBodyLen);
        }

        // 7. "nonres.bin" (record 29): 3 runs with +114, -6, +12 LCN deltas.
        {
            u8 rec[kRecordSize] = {};
            StoreLe32(rec + 0, kFileRecordMagic);
            StoreLe16(rec + 0x16, 0x0001u);
            StoreLe16(rec + 0x14, 0x38u);
            const u32 attr = 0x38u;
            constexpr u64 kTotClus = kNonResRun1Clusters + kNonResRun2Clusters + kNonResRun3Clusters;
            StoreLe64(rec + attr + 0x10u, 0ull);
            StoreLe64(rec + attr + 0x18u, kTotClus - 1ull);
            StoreLe16(rec + attr + 0x20u, 0x40u);
            StoreLe64(rec + attr + 0x28u, kTotClus * kBytesPerCluster);
            StoreLe64(rec + attr + 0x30u, kNonResFileLen);
            StoreLe64(rec + attr + 0x38u, kNonResFileLen);
            u32 mp = attr + 0x40u;
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kNonResRun1Clusters);
            rec[mp++] = static_cast<u8>(kNonResRun1Lcn);
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kNonResRun2Clusters);
            rec[mp++] =
                static_cast<u8>(static_cast<i8>(static_cast<i64>(kNonResRun2Lcn) - static_cast<i64>(kNonResRun1Lcn)));
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kNonResRun3Clusters);
            rec[mp++] =
                static_cast<u8>(static_cast<i8>(static_cast<i64>(kNonResRun3Lcn) - static_cast<i64>(kNonResRun2Lcn)));
            rec[mp++] = 0x00u;
            const u32 attr_len = ((mp - attr) + 7u) & ~7u;
            StoreLe32(rec + attr + 0x00u, kAttrTypeData);
            StoreLe32(rec + attr + 0x04u, attr_len);
            rec[attr + 0x08u] = 1u;
            StoreLe32(rec + attr + attr_len, kAttrTypeEnd);
            PutRecord(kNonResFileRecordNum, rec);

            const u64 lcns[5] = {kNonResRun1Lcn, kNonResRun1Lcn + 1ull, kNonResRun2Lcn, kNonResRun2Lcn + 1ull,
                                 kNonResRun3Lcn};
            for (u32 c = 0; c < 5u; ++c)
            {
                u8 clus[kBytesPerCluster] = {};
                for (u32 b = 0; b < kBytesPerCluster; ++b)
                {
                    const u32 off = c * kBytesPerCluster + b;
                    if (off < kNonResFileLen)
                        clus[b] = NonResPatternByte(off);
                }
                WriteSectors(lcns[c] * kSectorsPerCluster, kSectorsPerCluster, clus);
            }
        }

        // 8. "sparse.bin" (record 30): real @ 122 + sparse(2) + real @ 116 (-6) + sparse(1).
        {
            u8 rec[kRecordSize] = {};
            StoreLe32(rec + 0, kFileRecordMagic);
            StoreLe16(rec + 0x16, 0x0001u);
            StoreLe16(rec + 0x14, 0x38u);
            const u32 attr = 0x38u;
            constexpr u64 kTotClus =
                kSparseRun1Clusters + kSparseRun2Clusters + kSparseRun3Clusters + kSparseRun4Clusters;
            StoreLe64(rec + attr + 0x10u, 0ull);
            StoreLe64(rec + attr + 0x18u, kTotClus - 1ull);
            StoreLe16(rec + attr + 0x20u, 0x40u);
            StoreLe64(rec + attr + 0x28u, kTotClus * kBytesPerCluster);
            StoreLe64(rec + attr + 0x30u, kSparseFileLen);
            StoreLe64(rec + attr + 0x38u, kSparseFileLen);
            u32 mp = attr + 0x40u;
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kSparseRun1Clusters);
            rec[mp++] = static_cast<u8>(kSparseRun1Lcn);
            rec[mp++] = 0x01u; // sparse run: lcn_bytes == 0
            rec[mp++] = static_cast<u8>(kSparseRun2Clusters);
            rec[mp++] = 0x11u;
            rec[mp++] = static_cast<u8>(kSparseRun3Clusters);
            rec[mp++] =
                static_cast<u8>(static_cast<i8>(static_cast<i64>(kSparseRun3Lcn) - static_cast<i64>(kSparseRun1Lcn)));
            rec[mp++] = 0x01u; // sparse run: lcn_bytes == 0
            rec[mp++] = static_cast<u8>(kSparseRun4Clusters);
            rec[mp++] = 0x00u;
            const u32 attr_len = ((mp - attr) + 7u) & ~7u;
            StoreLe32(rec + attr + 0x00u, kAttrTypeData);
            StoreLe32(rec + attr + 0x04u, attr_len);
            rec[attr + 0x08u] = 1u;
            StoreLe32(rec + attr + attr_len, kAttrTypeEnd);
            PutRecord(kSparseFileRecordNum, rec);

            u8 clus[kBytesPerCluster] = {};
            for (u32 b = 0; b < kBytesPerCluster; ++b)
                clus[b] = SparsePatternByte(b);
            WriteSectors(kSparseRun1Lcn * kSectorsPerCluster, kSectorsPerCluster, clus);

            const u32 run3_off = static_cast<u32>((kSparseRun1Clusters + kSparseRun2Clusters) * kBytesPerCluster);
            for (u32 b = 0; b < kBytesPerCluster; ++b)
                clus[b] = SparsePatternByte(run3_off + b);
            WriteSectors(kSparseRun3Lcn * kSectorsPerCluster, kSectorsPerCluster, clus);
        }
    }

  private:
    void PutResidentFile(u64 record_num, const char* body, u32 body_len)
    {
        using namespace duetos::fs::ntfs;
        u8 rec[kRecordSize] = {};
        StoreLe32(rec + 0, kFileRecordMagic);
        StoreLe16(rec + 0x16, 0x0001u);
        StoreLe16(rec + 0x14, 0x38u);
        const u32 attr = 0x38u;
        const u32 value = attr + 0x18u;
        for (u32 i = 0; i < body_len; ++i)
            rec[value + i] = static_cast<u8>(body[i]);
        const u32 attr_len = ((0x18u + body_len) + 7u) & ~7u;
        StoreLe32(rec + attr + 0x00u, kAttrTypeData);
        StoreLe32(rec + attr + 0x04u, attr_len);
        StoreLe32(rec + attr + 0x10u, body_len);
        StoreLe16(rec + attr + 0x14u, 0x18u);
        StoreLe32(rec + attr + attr_len, kAttrTypeEnd);
        PutRecord(record_num, rec);
    }
};

// Mirror of kernel/fs/ntfs.cpp + ntfs_rust runlist decoder.
bool DecodeRunlist(const u8* rec, u32 rec_size, u32 attr, duetos::fs::ntfs::DataRun* out_runs, u32 max_runs,
                   u32* out_count, u64* out_total_bytes)
{
    using namespace duetos::fs::ntfs;
    *out_count = 0u;
    *out_total_bytes = 0ull;
    if (attr + 0x40u > rec_size || rec[attr + 8u] != 1u)
        return false;
    const u32 attr_len = LoadLe32(rec + attr + 4u);
    if (attr_len < 0x40u || static_cast<u64>(attr) + attr_len > rec_size)
        return false;
    const u16 mp_off = LoadLe16(rec + attr + 0x20u);
    if (mp_off < 0x40u || mp_off >= attr_len)
        return false;

    u32 pos = attr + mp_off;
    const u32 end = attr + attr_len;
    u64 prev_lcn = 0ull;
    u32 count = 0u;
    u64 total = 0ull;
    while (pos < end)
    {
        const u8 hdr = rec[pos];
        if (hdr == 0u)
            break;
        const u32 len_bytes = hdr & 0x0Fu;
        const u32 lcn_bytes = (hdr >> 4) & 0x0Fu;
        if (len_bytes == 0u || len_bytes > 8u || lcn_bytes > 8u || pos + 1u + len_bytes + lcn_bytes > end)
            return false;
        u64 length = 0ull;
        for (u32 i = 0; i < len_bytes; ++i)
            length |= static_cast<u64>(rec[pos + 1u + i]) << (i * 8u);
        if (length == 0ull || count >= max_runs)
            return false;
        if (lcn_bytes == 0u)
        {
            out_runs[count].lcn = kSparseLcn;
            out_runs[count].clusters = length;
        }
        else
        {
            u64 delta_u = 0ull;
            for (u32 i = 0; i < lcn_bytes; ++i)
                delta_u |= static_cast<u64>(rec[pos + 1u + len_bytes + i]) << (i * 8u);
            i64 delta = 0;
            if (lcn_bytes < 8u)
            {
                const u32 bits = lcn_bytes * 8u;
                const u64 sign_bit = 1ull << (bits - 1u);
                delta = ((delta_u & sign_bit) != 0ull) ? static_cast<i64>(delta_u | (~0ull << bits))
                                                       : static_cast<i64>(delta_u);
            }
            else
            {
                delta = static_cast<i64>(delta_u);
            }
            const i64 next_signed = static_cast<i64>(prev_lcn) + delta;
            if (next_signed < 0)
                return false;
            const u64 next_lcn = static_cast<u64>(next_signed);
            out_runs[count].lcn = next_lcn;
            out_runs[count].clusters = length;
            prev_lcn = next_lcn;
        }
        total += length * kBytesPerCluster;
        ++count;
        pos += 1u + len_bytes + lcn_bytes;
    }
    if (count == 0u)
        return false;
    *out_count = count;
    *out_total_bytes = total;
    return true;
}

u32 FindAttr(const u8* rec, u32 rec_size, u32 want_type, bool match_i30)
{
    u32 off = LoadLe16(rec + 0x14u);
    while (off + 8u <= rec_size)
    {
        const u32 ty = LoadLe32(rec + off);
        if (ty == duetos::fs::ntfs::kAttrTypeEnd)
            return 0u;
        const u32 len = LoadLe32(rec + off + 4u);
        if (len < 0x10u || off + len > rec_size)
            return 0u;
        const u8 name_len = rec[off + 9u];
        if (ty == want_type)
        {
            if (name_len == 0u)
                return off;
            if (match_i30 && name_len == 4u)
            {
                const u16 noff = LoadLe16(rec + off + 0x0Au);
                const char i30[4] = {'$', 'I', '3', '0'};
                bool eq = true;
                for (u32 i = 0; i < 4u; ++i)
                {
                    if (LoadLe16(rec + off + noff + i * 2u) != static_cast<u16>(static_cast<u8>(i30[i])))
                        eq = false;
                }
                if (eq)
                    return off;
            }
        }
        off += len;
    }
    return 0u;
}

bool ReadRunStream(const SyntheticNtfsImage& img, const duetos::fs::ntfs::DataRun* runs, u32 run_count, u64 stream_off,
                   u64 len, u8* dst, bool allow_sparse)
{
    u64 produced = 0ull;
    u64 run_start = 0ull;
    for (u32 r = 0; r < run_count && produced < len; ++r)
    {
        const u64 run_bytes = runs[r].clusters * kBytesPerCluster;
        const u64 run_end = run_start + run_bytes;
        const u64 cur = stream_off + produced;
        if (cur >= run_end)
        {
            run_start = run_end;
            continue;
        }
        u64 take = run_end - cur;
        if (take > len - produced)
            take = len - produced;
        if (runs[r].lcn == duetos::fs::ntfs::kSparseLcn)
        {
            if (!allow_sparse)
                return false;
            std::memset(dst + produced, 0, static_cast<size_t>(take));
            produced += take;
            run_start = run_end;
            continue;
        }
        u64 run_cursor = cur - run_start;
        u64 left = take;
        while (left > 0ull)
        {
            const u64 sec_idx = run_cursor / kSectorSize;
            const u32 in_sec = static_cast<u32>(run_cursor % kSectorSize);
            u64 need_secs = 0ull;
            if (!duetos::fs::ntfs::ComputeRunReadChunkSectors(in_sec, left, kSectorSize, 8u, &need_secs))
                return false;
            u8 window[8u * kSectorSize] = {};
            if (!img.ReadSectors(runs[r].lcn * kSectorsPerCluster + sec_idx, static_cast<u32>(need_secs), window))
                return false;
            u64 avail = need_secs * kSectorSize - in_sec;
            if (avail > left)
                avail = left;
            std::memcpy(dst + produced, window + in_sec, static_cast<size_t>(avail));
            produced += avail;
            run_cursor += avail;
            left -= avail;
        }
        run_start = run_end;
    }
    return produced == len;
}

bool ResolveData(const u8* rec, duetos::fs::ntfs::DataLocation* out)
{
    using namespace duetos::fs::ntfs;
    *out = DataLocation{};
    const u32 off = FindAttr(rec, kRecordSize, kAttrTypeData, false);
    if (off == 0u)
        return false;
    if (rec[off + 8u] == 0u)
    {
        out->valid = true;
        out->resident = true;
        out->size_bytes = LoadLe32(rec + off + 0x10u);
        out->initialized_size = out->size_bytes;
        out->resident_offset = off + LoadLe16(rec + off + 0x14u);
        return true;
    }
    u32 rc = 0u;
    u64 tot = 0ull;
    if (!DecodeRunlist(rec, kRecordSize, off, out->runs, kMaxDataRuns, &rc, &tot))
        return false;
    out->valid = true;
    out->resident = false;
    out->size_bytes = LoadLe64(rec + off + 0x30u);
    out->initialized_size = LoadLe64(rec + off + 0x38u);
    out->run_count = rc;
    out->first_lcn = (out->runs[0].lcn == kSparseLcn) ? 0ull : out->runs[0].lcn;
    out->run_clusters = out->runs[0].clusters;
    return true;
}

bool ReadFileData(const SyntheticNtfsImage& img, const u8* rec, const duetos::fs::ntfs::DataLocation& data, u64 offset,
                  u8* buf, u64 len, u64* out_read)
{
    *out_read = 0ull;
    if (!data.valid)
        return false;
    if (offset >= data.size_bytes || len == 0ull)
        return true;
    u64 rem = data.size_bytes - offset;
    if (len < rem)
        rem = len;
    if (data.resident)
    {
        std::memcpy(buf, rec + data.resident_offset + offset, static_cast<size_t>(rem));
        *out_read = rem;
        return true;
    }
    const u64 init_lim = (data.initialized_size != 0ull && data.initialized_size < data.size_bytes)
                             ? data.initialized_size
                             : data.size_bytes;
    u64 from_runs = 0ull;
    if (offset < init_lim)
    {
        from_runs = init_lim - offset;
        if (from_runs > rem)
            from_runs = rem;
        if (!ReadRunStream(img, data.runs, data.run_count, offset, from_runs, buf, true))
            return false;
    }
    if (from_runs < rem)
        std::memset(buf + from_runs, 0, static_cast<size_t>(rem - from_runs));
    *out_read = rem;
    return true;
}

i32 CompareCollation(const char* target, const u8* utf16, u32 units)
{
    auto up = [](u16 c) -> u16 { return (c >= 'a' && c <= 'z') ? static_cast<u16>(c - 32u) : c; };
    u32 i = 0u;
    while (target[i] != '\0' && i < units)
    {
        const u16 tc = up(static_cast<u16>(static_cast<u8>(target[i])));
        const u16 ec = up(LoadLe16(utf16 + i * 2u));
        if (tc != ec)
            return (tc < ec) ? -1 : 1;
        ++i;
    }
    if (target[i] == '\0' && i == units)
        return 0;
    return (target[i] == '\0') ? -1 : 1;
}

bool SearchIndexEntries(const u8* buf, u32 entry, u32 list_end, const char* target, u64* out_ref, bool* out_is_dir,
                        bool* found, bool* have_sub, u64* sub_vcn, bool* saw_keys)
{
    *found = false;
    *have_sub = false;
    *sub_vcn = 0ull;
    *saw_keys = false;
    while (entry + 0x10u <= list_end)
    {
        const u16 elen = LoadLe16(buf + entry + 0x08u);
        const u16 klen = LoadLe16(buf + entry + 0x0Au);
        const u16 flags = LoadLe16(buf + entry + 0x0Cu);
        if (elen < 0x10u || entry + elen > list_end)
            return false;
        const bool has_sub = (flags & 0x0001u) != 0u && elen >= 0x18u;
        const u64 cvcn = has_sub ? LoadLe64(buf + entry + elen - 8u) : 0ull;
        if ((flags & 0x0002u) != 0u)
        {
            if (has_sub)
            {
                *have_sub = true;
                *sub_vcn = cvcn;
            }
            return true;
        }
        const u32 key = entry + 0x10u;
        const u8 nlen = buf[key + 0x40u];
        if (klen < 0x42u + static_cast<u32>(nlen) * 2u)
            return false;
        *saw_keys = true;
        char decoded[128] = {};
        for (u32 i = 0; i < nlen && i + 1u < sizeof(decoded); ++i)
            decoded[i] = static_cast<char>(LoadLe16(buf + key + 0x42u + i * 2u) & 0x7Fu);
        if (std::strcmp(decoded, target) == 0)
        {
            *out_ref = LoadLe64(buf + entry) & 0x0000FFFFFFFFFFFFull;
            *out_is_dir = (LoadLe32(buf + key + 0x38u) & 0x10000000u) != 0u;
            *found = true;
            return true;
        }
        if (CompareCollation(target, buf + key + 0x42u, nlen) < 0)
        {
            if (has_sub)
            {
                *have_sub = true;
                *sub_vcn = cvcn;
            }
            return true;
        }
        entry += elen;
    }
    return true;
}

bool FindInDir(const SyntheticNtfsImage& img, u64 dir_rec_num, const char* name, u64* out_ref, bool* out_is_dir)
{
    using namespace duetos::fs::ntfs;
    u8 rec[kRecordSize] = {};
    if (!img.ReadMftRecord(dir_rec_num, rec))
        return false;
    const u32 ir = FindAttr(rec, kRecordSize, kAttrTypeIndexRoot, true);
    if (ir == 0u)
        return false;
    const u32 value = ir + LoadLe16(rec + ir + 0x14u);
    const u32 hdr = value + 0x10u;
    const u32 root_entry = hdr + LoadLe32(rec + hdr + 0x00u);
    const u32 root_end = hdr + LoadLe32(rec + hdr + 0x04u);

    bool found = false, have_sub = false, root_keys = false;
    u64 sub_vcn = 0ull;
    if (!SearchIndexEntries(rec, root_entry, root_end, name, out_ref, out_is_dir, &found, &have_sub, &sub_vcn,
                            &root_keys))
        return false;
    if (found)
        return true;

    const u32 ia = FindAttr(rec, kRecordSize, kAttrTypeIndexAlloc, true);
    if (ia == 0u)
        return false;
    DataRun runs[kMaxIndexRuns] = {};
    u32 run_count = 0u;
    u64 total_bytes = 0ull;
    if (!DecodeRunlist(rec, kRecordSize, ia, runs, kMaxIndexRuns, &run_count, &total_bytes))
        return false;

    const u32 bm = FindAttr(rec, kRecordSize, kAttrTypeBitmap, true);
    const u8* bitmap = (bm != 0u) ? (rec + bm + LoadLe16(rec + bm + 0x14u)) : nullptr;
    const u32 bm_len = (bm != 0u) ? LoadLe32(rec + bm + 0x10u) : 0u;
    auto bm_in_use = [&](u64 bidx) -> bool
    {
        if (bitmap == nullptr)
            return true;
        if (bidx / 8ull >= bm_len)
            return false;
        return (bitmap[bidx / 8ull] & (1u << static_cast<u32>(bidx % 8ull))) != 0u;
    };

    // Phase 2: B-tree VCN descent (with self-VCN & bitmap gating).
    u64 visited[kMaxIndexBTreeDepth] = {};
    u32 visited_n = 0u;
    bool saw_internal = false;
    while (have_sub && visited_n < kMaxIndexBTreeDepth)
    {
        for (u32 i = 0; i < visited_n; ++i)
        {
            if (visited[i] == sub_vcn)
                return false; // cycle
        }
        visited[visited_n++] = sub_vcn;
        const u64 byte_off = sub_vcn * kBytesPerCluster;
        const u64 bidx = byte_off / kIndexBlockSize;
        if (byte_off + kIndexBlockSize > total_bytes || !bm_in_use(bidx))
            return false;
        u8 blk[kIndexBlockSize] = {};
        if (!ReadRunStream(img, runs, run_count, byte_off, kIndexBlockSize, blk, false))
            return false;
        if (LoadLe32(blk) != kIndxRecordMagic || !ApplyUsaFixup(blk, kIndexBlockSize, kSectorSize))
            return false;
        if (LoadLe64(blk + 0x10u) != sub_vcn)
            return false;
        const u32 be = 0x18u + LoadLe32(blk + 0x18u);
        const u32 bend = 0x18u + LoadLe32(blk + 0x1Cu);
        bool node_keys = false;
        have_sub = false;
        if (!SearchIndexEntries(blk, be, bend, name, out_ref, out_is_dir, &found, &have_sub, &sub_vcn, &node_keys))
            return false;
        if (found)
            return true;
        if (have_sub)
            saw_internal = true;
    }

    // Phase 3: flat INDX fallback when $INDEX_ROOT has 0 separator keys.
    if (!root_keys && !saw_internal)
    {
        const u32 total_blocks = static_cast<u32>(total_bytes / kIndexBlockSize);
        for (u32 b = 0; b < total_blocks; ++b)
        {
            if (!bm_in_use(b))
                continue;
            u8 blk[kIndexBlockSize] = {};
            if (!ReadRunStream(img, runs, run_count, static_cast<u64>(b) * kIndexBlockSize, kIndexBlockSize, blk,
                               false))
                return false;
            if (LoadLe32(blk) != kIndxRecordMagic || !ApplyUsaFixup(blk, kIndexBlockSize, kSectorSize))
                return false;
            const u32 be = 0x18u + LoadLe32(blk + 0x18u);
            const u32 bend = 0x18u + LoadLe32(blk + 0x1Cu);
            bool dummy_sub = false, dummy_keys = false;
            u64 dummy_vcn = 0ull;
            if (SearchIndexEntries(blk, be, bend, name, out_ref, out_is_dir, &found, &dummy_sub, &dummy_vcn,
                                   &dummy_keys) &&
                found)
                return true;
        }
    }
    return false;
}

bool LookupPath(const SyntheticNtfsImage& img, const char* path, u64* out_ref, bool* out_is_dir)
{
    using namespace duetos::fs;
    if (!ValidatePathComponentsBounded(path, kVfsMaxPathLen, true))
        return false;
    u64 cur_dir = kRootRecordNum;
    bool cur_is_dir = true;
    u64 cursor = 0u;
    char comp[kVfsMaxComponentLen + 1u] = {};
    u32 comp_len = 0u;
    for (;;)
    {
        const PathSplitStatus st =
            SplitNextComponentBounded(path, kVfsMaxPathLen, &cursor, comp, static_cast<u32>(sizeof(comp)), &comp_len);
        if (st == PathSplitStatus::End)
            break;
        if (st != PathSplitStatus::Component || !cur_is_dir)
            return false;
        if (!FindInDir(img, cur_dir, comp, &cur_dir, &cur_is_dir))
            return false;
    }
    *out_ref = cur_dir;
    *out_is_dir = cur_is_dir;
    return true;
}

void TestNtfsSyntheticNonResSparseAndIndx()
{
    using namespace duetos::fs::ntfs;

    SyntheticNtfsImage img;
    img.BuildAll();

    // Boot sector geometry check via real ntfs_bounds.h helper.
    EXPECT_TRUE(ValidateNtfsSectorGeometry(LoadLe16(img.disk.data() + 11), kSectorSize, img.disk[13], 4096u));
    EXPECT_EQ(std::memcmp(img.disk.data() + 3, "NTFS    ", 8u), 0);
    EXPECT_EQ(img.disk[510], static_cast<u8>(0x55u));
    EXPECT_EQ(img.disk[511], static_cast<u8>(0xAAu));

    // 1. Non-resident 3-run $DATA ("nonres.bin") with +114, -6, +12 LCN deltas.
    {
        u64 ref = 0ull;
        bool is_dir = true;
        EXPECT_TRUE(LookupPath(img, "/nonres.bin", &ref, &is_dir));
        EXPECT_EQ(ref, kNonResFileRecordNum);
        EXPECT_FALSE(is_dir);

        u8 rec[kRecordSize] = {};
        EXPECT_TRUE(img.ReadMftRecord(ref, rec));
        DataLocation loc{};
        EXPECT_TRUE(ResolveData(rec, &loc));
        EXPECT_TRUE(loc.valid);
        EXPECT_FALSE(loc.resident);
        EXPECT_EQ(loc.run_count, 3u);
        EXPECT_EQ(loc.runs[0].lcn, kNonResRun1Lcn);
        EXPECT_EQ(loc.runs[0].clusters, kNonResRun1Clusters);
        EXPECT_EQ(loc.runs[1].lcn, kNonResRun2Lcn); // negative delta -6!
        EXPECT_EQ(loc.runs[1].clusters, kNonResRun2Clusters);
        EXPECT_EQ(loc.runs[2].lcn, kNonResRun3Lcn); // positive delta +12!
        EXPECT_EQ(loc.runs[2].clusters, kNonResRun3Clusters);
        EXPECT_EQ(loc.size_bytes, static_cast<u64>(kNonResFileLen));

        // Cross negative-delta boundary @ 1024.
        u8 buf[128] = {};
        std::memset(buf, 0xCC, sizeof(buf));
        u64 got = 0ull;
        EXPECT_TRUE(ReadFileData(img, rec, loc, 1000ull, buf, 64ull, &got));
        EXPECT_EQ(got, 64ull);
        for (u32 i = 0; i < 64u; ++i)
            EXPECT_EQ(buf[i], NonResPatternByte(1000u + i));

        // Cross positive-delta boundary @ 2048.
        std::memset(buf, 0xCC, sizeof(buf));
        EXPECT_TRUE(ReadFileData(img, rec, loc, 2020ull, buf, 64ull, &got));
        EXPECT_EQ(got, 64ull);
        for (u32 i = 0; i < 64u; ++i)
            EXPECT_EQ(buf[i], NonResPatternByte(2020u + i));

        // EOF clamp @ 2300.
        EXPECT_TRUE(ReadFileData(img, rec, loc, 2250ull, buf, 128ull, &got));
        EXPECT_EQ(got, 50ull);
        for (u32 i = 0; i < 50u; ++i)
            EXPECT_EQ(buf[i], NonResPatternByte(2250u + i));

        // Past-EOF read returns 0 bytes cleanly.
        got = 99ull;
        EXPECT_TRUE(ReadFileData(img, rec, loc, kNonResFileLen, buf, 16ull, &got));
        EXPECT_EQ(got, 0ull);
    }

    // 2. Non-resident SPARSE $DATA ("sparse.bin"): real + sparse + neg-delta real + sparse.
    {
        u64 ref = 0ull;
        bool is_dir = true;
        EXPECT_TRUE(LookupPath(img, "/sparse.bin", &ref, &is_dir));
        EXPECT_EQ(ref, kSparseFileRecordNum);
        EXPECT_FALSE(is_dir);

        u8 rec[kRecordSize] = {};
        EXPECT_TRUE(img.ReadMftRecord(ref, rec));
        DataLocation loc{};
        EXPECT_TRUE(ResolveData(rec, &loc));
        EXPECT_TRUE(loc.valid);
        EXPECT_FALSE(loc.resident);
        EXPECT_EQ(loc.run_count, 4u);
        EXPECT_EQ(loc.runs[0].lcn, kSparseRun1Lcn);
        EXPECT_EQ(loc.runs[1].lcn, kSparseLcn);
        EXPECT_EQ(loc.runs[1].clusters, kSparseRun2Clusters);
        EXPECT_EQ(loc.runs[2].lcn, kSparseRun3Lcn); // -6 delta preserved across sparse run!
        EXPECT_EQ(loc.runs[3].lcn, kSparseLcn);
        EXPECT_EQ(loc.size_bytes, static_cast<u64>(kSparseFileLen));

        // Real Run 1 -> Sparse Run 2 @ 512.
        u8 buf[512] = {};
        std::memset(buf, 0xCC, sizeof(buf));
        u64 got = 0ull;
        EXPECT_TRUE(ReadFileData(img, rec, loc, 480ull, buf, 64ull, &got));
        EXPECT_EQ(got, 64ull);
        for (u32 i = 0; i < 32u; ++i)
            EXPECT_EQ(buf[i], SparsePatternByte(480u + i));
        for (u32 i = 32u; i < 64u; ++i)
            EXPECT_EQ(buf[i], static_cast<u8>(0u));

        // Strictly inside Sparse Run 2 -> active zero-fill over 0xCC.
        std::memset(buf, 0xCC, sizeof(buf));
        EXPECT_TRUE(ReadFileData(img, rec, loc, 700ull, buf, 128ull, &got));
        EXPECT_EQ(got, 128ull);
        for (u32 i = 0; i < 128u; ++i)
            EXPECT_EQ(buf[i], static_cast<u8>(0u));

        // Sparse Run 2 -> Real Run 3 (LCN 116) @ 1536.
        std::memset(buf, 0xCC, sizeof(buf));
        EXPECT_TRUE(ReadFileData(img, rec, loc, 1504ull, buf, 64ull, &got));
        EXPECT_EQ(got, 64ull);
        for (u32 i = 0; i < 32u; ++i)
            EXPECT_EQ(buf[i], static_cast<u8>(0u));
        for (u32 i = 32u; i < 64u; ++i)
            EXPECT_EQ(buf[i], SparsePatternByte(1504u + i));

        // Real Run 3 -> Sparse Run 4 -> EOF clamp @ 2400.
        std::memset(buf, 0xCC, sizeof(buf));
        EXPECT_TRUE(ReadFileData(img, rec, loc, 2016ull, buf, 512ull, &got));
        EXPECT_EQ(got, 384ull);
        for (u32 i = 0; i < 32u; ++i)
            EXPECT_EQ(buf[i], SparsePatternByte(2016u + i));
        for (u32 i = 32u; i < 384u; ++i)
            EXPECT_EQ(buf[i], static_cast<u8>(0u));

        // Non-sparse streams (allow_sparse=false, e.g. INDX) MUST reject sparse runs.
        EXPECT_FALSE(ReadRunStream(img, loc.runs, loc.run_count, 512ull, 64ull, buf, false));

        // Uninitialized tail (initialized_size < size_bytes) must zero-fill.
        DataLocation partial_init = loc;
        partial_init.initialized_size = 100ull;
        std::memset(buf, 0xCC, sizeof(buf));
        EXPECT_TRUE(ReadFileData(img, rec, partial_init, 80ull, buf, 40ull, &got));
        EXPECT_EQ(got, 40ull);
        for (u32 i = 0; i < 20u; ++i)
            EXPECT_EQ(buf[i], SparsePatternByte(80u + i));
        for (u32 i = 20u; i < 40u; ++i)
            EXPECT_EQ(buf[i], static_cast<u8>(0u));
    }

    // 3. Multi-component directory descent through $INDEX_ALLOCATION INDX blocks.
    {
        u64 ref = 0ull;
        bool is_dir = false;
        EXPECT_TRUE(LookupPath(img, "/big/file000.txt", &ref, &is_dir));
        EXPECT_EQ(ref, kBigFileRecordNum);
        EXPECT_FALSE(is_dir);

        EXPECT_TRUE(LookupPath(img, "/big/file104.txt", &ref, &is_dir));
        EXPECT_EQ(ref, kBigFileRecordNum);

        // Ghost block 15 is free in $BITMAP -> must NEVER be found.
        EXPECT_FALSE(LookupPath(img, "/big/ghost.txt", &ref, &is_dir));

        // Descend root -> "big" (INDX block 8 in Run 2) -> "nested" (B-tree VCN 0 INDX) -> "leaf.txt".
        EXPECT_TRUE(LookupPath(img, "/big/nested", &ref, &is_dir));
        EXPECT_EQ(ref, kNestedDirRecordNum);
        EXPECT_TRUE(is_dir);

        EXPECT_TRUE(LookupPath(img, "/big/nested/leaf.txt", &ref, &is_dir));
        EXPECT_EQ(ref, kNestedLeafRecordNum);
        EXPECT_FALSE(is_dir);

        EXPECT_FALSE(LookupPath(img, "/big/nested/absent.txt", &ref, &is_dir));

        u8 leaf_rec[kRecordSize] = {};
        EXPECT_TRUE(img.ReadMftRecord(ref, leaf_rec));
        DataLocation leaf_loc{};
        EXPECT_TRUE(ResolveData(leaf_rec, &leaf_loc));
        u8 leaf_buf[64] = {};
        u64 leaf_got = 0ull;
        EXPECT_TRUE(ReadFileData(img, leaf_rec, leaf_loc, 0ull, leaf_buf, sizeof(leaf_buf), &leaf_got));
        EXPECT_EQ(leaf_got, static_cast<u64>(kNestedLeafBodyLen));
        EXPECT_EQ(std::memcmp(leaf_buf, kNestedLeafBody, kNestedLeafBodyLen), 0);
    }

    // 4. Corruption fail-closed checks: torn USA tail word & mismatched INDX self-VCN.
    {
        SyntheticNtfsImage corrupt = img;
        // Corrupt sector 1 tail USN word of record 29 -> USA fixup MUST fail.
        const size_t rec29_tail =
            static_cast<size_t>((kMftLcn + kNonResFileRecordNum * 2ull) * kSectorSize + kRecordSize - 2u);
        corrupt.disk[rec29_tail] ^= 0xFFu;
        u8 rec[kRecordSize] = {};
        EXPECT_FALSE(corrupt.ReadMftRecord(kNonResFileRecordNum, rec));

        // Corrupt self-VCN of "nested"'s INDX block (0 -> 99) -> B-tree lookup MUST fail.
        SyntheticNtfsImage bad_vcn = img;
        const size_t nested_blk_off = static_cast<size_t>(kNestedIndxLcn * kSectorSize);
        u8 blk[kIndexBlockSize] = {};
        std::memcpy(blk, bad_vcn.disk.data() + nested_blk_off, kIndexBlockSize);
        EXPECT_TRUE(ApplyUsaFixup(blk, kIndexBlockSize, kSectorSize));
        StoreLe64(blk + 0x10u, 99ull);
        StampUsa(blk, kIndexBlockSize, 0x28u);
        std::memcpy(bad_vcn.disk.data() + nested_blk_off, blk, kIndexBlockSize);
        u64 ref = 0ull;
        bool is_dir = false;
        EXPECT_FALSE(LookupPath(bad_vcn, "/big/nested/leaf.txt", &ref, &is_dir));
    }
}

} // namespace

int main()
{
    TestPathLimitsConstantsAndHelpers();
    TestSplitNextComponentBounded();
    TestNtfsSyntheticNonResSparseAndIndx();
    return duetos_host_test::finish_main("vfs_files_ntfs_wave22");
}

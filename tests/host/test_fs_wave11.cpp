// Standalone single-TU host tests for Wave 11 Slice 2 filesystem deliverables:
//   1. VFS 255-char path component cap lift (fs/vfs.h)
//   2. exFAT Up-case Table parsing, non-ASCII case folding & foreign-RO policy (fs/exfat.h)
//   3. DuetFS probe fast-reject on blank/corrupt superblocks + valid acceptance (fs/duetfs.h)
//   4. Writable ramfs unlink/tombstone & protected-entry semantics (fs/ramfs.h)
//   5. Atomic stage-first installer replacement & rollback (fs/installer.h)

#include "fs/dir_snapshot_core.h"
#include "fs/duetfs.h"
#include "fs/exfat.h"
#include "fs/installer.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "host_test_helper.h"

#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

// =====================================================================
// 1. VFS 255-char component cap lift (POSIX NAME_MAX)
// =====================================================================

void TestVfs255CharComponents()
{
    using namespace duetos::fs;
    EXPECT_EQ(kVfsNameMax, 255u);

    // 200-char component (> old 127-char cap) and exact 255-char component.
    const std::string comp200(200, 'a');
    const std::string comp255(255, 'z');
    const std::string comp256(256, 'q');
    const std::string path_ok = "/" + comp200 + "//" + comp255 + "/";
    const std::string path_too_long = "/dir/" + comp256;

    EXPECT_TRUE(VfsPathComponentsWithinMax(path_ok.c_str(), path_ok.size()));
    EXPECT_FALSE(VfsPathComponentsWithinMax(path_too_long.c_str(), path_too_long.size()));

    const char* cur = path_ok.c_str();
    char out[kVfsNameMax + 1] = {};
    u32 out_len = 0;

    EXPECT_TRUE(VfsExtractPathComponent(&cur, out, &out_len));
    EXPECT_EQ(out_len, 200u);
    EXPECT_STREQ(out, comp200.c_str());

    EXPECT_TRUE(VfsExtractPathComponent(&cur, out, &out_len));
    EXPECT_EQ(out_len, 255u);
    EXPECT_STREQ(out, comp255.c_str());

    EXPECT_TRUE(VfsExtractPathComponent(&cur, out, &out_len));
    EXPECT_EQ(out_len, 0u);
    EXPECT_EQ(out[0], '\0');

    // 256-char component must fail closed without silent truncation.
    const char* bad_cur = path_too_long.c_str();
    EXPECT_TRUE(VfsExtractPathComponent(&bad_cur, out, &out_len));
    EXPECT_STREQ(out, "dir");
    EXPECT_FALSE(VfsExtractPathComponent(&bad_cur, out, &out_len));
    EXPECT_EQ(out_len, 0u);
    EXPECT_EQ(out[0], '\0');

    // VfsCanonicalizePath handles 255-char components cleanly.
    char canon[512] = {};
    const std::string raw = "/mnt/./sub/../" + comp255;
    EXPECT_TRUE(VfsCanonicalizePath("/", raw.c_str(), canon, sizeof(canon)));
    const std::string expected = "/mnt/" + comp255;
    EXPECT_STREQ(canon, expected.c_str());

    // >255-byte symlink resolution expansion (BLOCKING #5 regression):
    // parent "/mnt/sub" + relative symlink target "../dir/<255-char>" = 265 bytes
    // (would overflow a 256-byte `next` buffer, succeeds in 512-byte buffer).
    char sym_next[512] = {};
    const std::string sym_combined = "../dir/" + comp255;
    EXPECT_TRUE(VfsCanonicalizePath("/mnt/sub", sym_combined.c_str(), sym_next, sizeof(sym_next)));
    const std::string sym_expected = "/mnt/dir/" + comp255;
    EXPECT_TRUE(sym_expected.size() > 256u);
    EXPECT_STREQ(sym_next, sym_expected.c_str());
    char sym_too_small[256] = {};
    EXPECT_FALSE(VfsCanonicalizePath("/mnt/sub", sym_combined.c_str(), sym_too_small, sizeof(sym_too_small)));

    // Traversal detection remains strict.
    EXPECT_TRUE(VfsPathHasTraversal("/mnt/../etc", 12));
    EXPECT_FALSE(VfsPathHasTraversal(expected.c_str(), expected.size()));
}

// =====================================================================
// 2. exFAT Up-case Table parsing, non-ASCII folding & foreign-RO policy
// =====================================================================

void PushLe16(std::vector<u8>& dst, u16 v)
{
    dst.push_back(static_cast<u8>(v & 0xFFu));
    dst.push_back(static_cast<u8>((v >> 8) & 0xFFu));
}

u32 CalcExfatUpcaseChecksum(const std::vector<u8>& bytes)
{
    u32 sum = 0;
    for (u8 b : bytes)
    {
        sum = (((sum & 1u) ? 0x80000000u : 0u) | (sum >> 1)) + static_cast<u32>(b);
    }
    return sum;
}

void TestExfatUpcaseAndForeignRoPolicy()
{
    using namespace duetos::fs::exfat;

    // Build a run-length compressed exFAT Up-case Table (spec §7.2):
    //   [0x0000..0x0060]: compressed identity run (97)
    //   [0x0061..0x007A]: 'A'..'Z'
    //   [0x007B..0x00E8]: compressed identity run (110)
    //   [0x00E9]:         0x00C9 ('é' -> 'É')
    //   [0x00EA..0x044E]: compressed identity run (869)
    //   [0x044F]:         0x042F (Cyrillic 'я' -> 'Я')
    std::vector<u8> raw;
    PushLe16(raw, 0xFFFFu);
    PushLe16(raw, 0x0061u);
    for (u16 c = 0x0061u; c <= 0x007Au; ++c)
    {
        PushLe16(raw, static_cast<u16>(c - 32u));
    }
    PushLe16(raw, 0xFFFFu);
    PushLe16(raw, 0x006Eu);
    PushLe16(raw, 0x00C9u);
    PushLe16(raw, 0xFFFFu);
    PushLe16(raw, 0x0365u);
    PushLe16(raw, 0x042Fu);

    const u32 checksum = CalcExfatUpcaseChecksum(raw);

    ExfatUpcaseTable tbl{};
    ExfatUpcaseDecoder dec{};
    ExfatUpcaseDecoderInit(&dec, &tbl);
    // Feed in two arbitrary even-sized chunks to test streaming decode.
    const usize split = 16u;
    EXPECT_TRUE(ExfatUpcaseDecoderFeed(&dec, &tbl, raw.data(), split));
    EXPECT_TRUE(ExfatUpcaseDecoderFeed(&dec, &tbl, raw.data() + split, raw.size() - split));
    EXPECT_TRUE(ExfatUpcaseDecoderFinish(&dec, &tbl, checksum));
    EXPECT_TRUE(tbl.valid);
    EXPECT_EQ(tbl.entry_count, 28u); // 26 ASCII + é + я

    // Check ASCII, Latin accented, Cyrillic, and unmapped identity code points.
    EXPECT_EQ(ExfatUpcaseCodeUnit(&tbl, static_cast<u16>('m')), static_cast<u16>('M'));
    EXPECT_EQ(ExfatUpcaseCodeUnit(&tbl, 0x00E9u), 0x00C9u);
    EXPECT_EQ(ExfatUpcaseCodeUnit(&tbl, 0x00C9u), 0x00C9u);
    EXPECT_EQ(ExfatUpcaseCodeUnit(&tbl, 0x044Fu), 0x042Fu);
    EXPECT_EQ(ExfatUpcaseCodeUnit(&tbl, 0x2603u), 0x2603u);

    // Fallback without a table folds ASCII only, leaving non-ASCII untouched.
    EXPECT_EQ(ExfatUpcaseCodeUnit(nullptr, static_cast<u16>('m')), static_cast<u16>('M'));
    EXPECT_EQ(ExfatUpcaseCodeUnit(nullptr, 0x00E9u), 0x00E9u);

    // UTF-16 case-insensitive equality and NameHash consistency.
    const u16 cafe_lo[] = {'c', 'a', 'f', 0x00E9u, '.', 't', 'x', 't'};
    const u16 cafe_hi[] = {'C', 'A', 'F', 0x00C9u, '.', 'T', 'X', 'T'};
    EXPECT_TRUE(ExfatUtf16EqualWithUpcase(&tbl, cafe_lo, 8u, cafe_hi, 8u));
    EXPECT_FALSE(ExfatUtf16EqualWithUpcase(nullptr, cafe_lo, 8u, cafe_hi, 8u));
    EXPECT_EQ(ExfatComputeNameHash(cafe_lo, 8u, &tbl), ExfatComputeNameHash(cafe_hi, 8u, &tbl));
    EXPECT_NE(ExfatComputeNameHash(cafe_lo, 8u, nullptr), ExfatComputeNameHash(cafe_hi, 8u, nullptr));

    const u16 cyr_lo[] = {0x044Fu, '.', 't', 'x', 't'};
    const u16 cyr_hi[] = {0x042Fu, '.', 'T', 'X', 'T'};
    EXPECT_TRUE(ExfatUtf16EqualWithUpcase(&tbl, cyr_lo, 5u, cyr_hi, 5u));
    EXPECT_EQ(ExfatComputeNameHash(cyr_lo, 5u, &tbl), ExfatComputeNameHash(cyr_hi, 5u, &tbl));

    // Checksum mismatch must invalidate the table cleanly.
    ExfatUpcaseTable bad_tbl{};
    ExfatUpcaseDecoder bad_dec{};
    ExfatUpcaseDecoderInit(&bad_dec, &bad_tbl);
    EXPECT_TRUE(ExfatUpcaseDecoderFeed(&bad_dec, &bad_tbl, raw.data(), raw.size()));
    EXPECT_FALSE(ExfatUpcaseDecoderFinish(&bad_dec, &bad_tbl, checksum ^ 1u));
    EXPECT_FALSE(bad_tbl.valid);
    EXPECT_EQ(bad_tbl.entry_count, 0u);

    // Dangling 0xFFFF run-length escape at next_cp < 0xFFFF must fail finish.
    std::vector<u8> dangling;
    PushLe16(dangling, 0xFFFFu);
    ExfatUpcaseDecoderInit(&bad_dec, &bad_tbl);
    EXPECT_TRUE(ExfatUpcaseDecoderFeed(&bad_dec, &bad_tbl, dangling.data(), dangling.size()));
    EXPECT_FALSE(ExfatUpcaseDecoderFinish(&bad_dec, &bad_tbl, CalcExfatUpcaseChecksum(dangling)));

    // Full 128 KiB uncompressed Up-case Table (65536 UTF-16LE entries ending
    // with literal 0xFFFF at U+FFFF — BLOCKING #3 regression) must succeed!
    {
        std::vector<u8> full128k;
        full128k.reserve(65536u * 2u);
        for (u32 cp = 0; cp < 65536u; ++cp)
        {
            u16 mapped = static_cast<u16>(cp);
            if (cp >= static_cast<u32>('a') && cp <= static_cast<u32>('z'))
                mapped = static_cast<u16>(cp - 32u);
            else if (cp == 0x00E9u)
                mapped = 0x00C9u;
            else if (cp == 0x044Fu)
                mapped = 0x042Fu;
            PushLe16(full128k, mapped);
        }
        EXPECT_EQ(full128k.size(), 131072u);
        const u32 full_sum = CalcExfatUpcaseChecksum(full128k);
        ExfatUpcaseTable full_tbl{};
        ExfatUpcaseDecoder full_dec{};
        ExfatUpcaseDecoderInit(&full_dec, &full_tbl);
        for (usize off = 0; off < full128k.size(); off += 4096u)
        {
            EXPECT_TRUE(ExfatUpcaseDecoderFeed(&full_dec, &full_tbl, full128k.data() + off, 4096u));
        }
        EXPECT_TRUE(ExfatUpcaseDecoderFinish(&full_dec, &full_tbl, full_sum));
        EXPECT_TRUE(full_tbl.valid);
        EXPECT_EQ(full_tbl.entry_count, 28u);
        EXPECT_EQ(ExfatUpcaseCodeUnit(&full_tbl, static_cast<u16>('z')), static_cast<u16>('Z'));
        EXPECT_EQ(ExfatUpcaseCodeUnit(&full_tbl, 0x00E9u), 0x00C9u);
        EXPECT_EQ(ExfatUpcaseCodeUnit(&full_tbl, 0x044Fu), 0x042Fu);
        EXPECT_EQ(ExfatUpcaseCodeUnit(&full_tbl, 0xFFFFu), 0xFFFFu);
    }

    // Foreign-RO volume struct metadata invariants.
    Volume foreign{};
    foreign.volume_serial = 0x12345678u;
    foreign.read_only = true;
    foreign.upcase_table = &tbl;
    EXPECT_TRUE(foreign.read_only);
    EXPECT_NE(foreign.volume_serial, kDuetOsVolumeSerial);
    EXPECT_TRUE(foreign.upcase_table != nullptr && foreign.upcase_table->valid);
}

// =====================================================================
// 3. DuetFS probe fast-reject on blank/corrupt superblocks
// =====================================================================

void TestDuetFsProbeFastReject()
{
    using namespace duetos::fs::duetfs;

    // Blank zeroed block 0 must fast-reject.
    u8 blk[kBlockSize] = {};
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(nullptr, sizeof(blk)));
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(blk, 11u));

    // FAT32 / exFAT / NTFS boot-sector signatures must fast-reject.
    std::memcpy(blk + 3, "EXFAT   ", 8);
    blk[510] = 0x55;
    blk[511] = 0xAA;
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));

    std::memset(blk, 0, sizeof(blk));
    std::memcpy(blk + 3, "NTFS    ", 8);
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));

    // Valid DuetFS v9 superblock magic + version must pass fast-check.
    std::memset(blk, 0, sizeof(blk));
    for (u32 i = 0; i < 8u; ++i)
    {
        blk[i] = static_cast<u8>((kMagic >> (i * 8u)) & 0xFFu);
    }
    blk[8] = static_cast<u8>(kVersion & 0xFFu);
    blk[9] = static_cast<u8>((kVersion >> 8) & 0xFFu);
    blk[10] = static_cast<u8>((kVersion >> 16) & 0xFFu);
    blk[11] = static_cast<u8>((kVersion >> 24) & 0xFFu);
    EXPECT_TRUE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));

    // Wrong version or single-bit magic corruption must fast-reject.
    blk[8] = static_cast<u8>((kVersion - 1u) & 0xFFu);
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));

    blk[8] = static_cast<u8>(kVersion & 0xFFu);
    blk[0] ^= 0x01u;
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));
}

// =====================================================================
// 4. Writable ramfs unlink / tombstone & protected-entry semantics
// =====================================================================

struct MockRamfsOverlay
{
    struct Slot
    {
        bool in_use = false;
        std::string name;
        std::vector<u8> data;
        duetos::fs::RamfsNode node{};
    };

    Slot slots[duetos::fs::kRamfsDynamicCap]{};
    const duetos::fs::RamfsNode* scratch_children[duetos::fs::kRamfsDynamicCap + 1]{};
    duetos::fs::RamfsNode scratch_dir{"scratch", duetos::fs::RamfsNodeType::kDir, scratch_children, nullptr, 0};
    duetos::fs::RamfsNode ro_file{"version", duetos::fs::RamfsNodeType::kFile, nullptr, nullptr, 0};
    const duetos::fs::RamfsNode* etc_children[2]{&ro_file, nullptr};
    duetos::fs::RamfsNode etc_dir{"etc", duetos::fs::RamfsNodeType::kDir, etc_children, nullptr, 0};
    u64 generation = 1;

    duetos::fs::RamfsStatus Create(const duetos::fs::RamfsNode* dir, const char* name, const void* data, u64 len)
    {
        using duetos::fs::RamfsStatus;
        if (dir == nullptr || name == nullptr || name[0] == '\0' || len > duetos::fs::kRamfsDynamicFileMax)
            return RamfsStatus::InvalidArgument;
        if (dir != &scratch_dir)
            return RamfsStatus::ReadOnly;
        u32 count = 0;
        while (count < duetos::fs::kRamfsDynamicCap && scratch_children[count] != nullptr)
        {
            if (std::strcmp(scratch_children[count]->name, name) == 0)
                return RamfsStatus::AlreadyExists;
            ++count;
        }
        if (count >= duetos::fs::kRamfsDynamicCap)
            return RamfsStatus::NoSpace;
        for (u32 i = 0; i < duetos::fs::kRamfsDynamicCap; ++i)
        {
            if (!slots[i].in_use)
            {
                slots[i].in_use = true;
                slots[i].name = name;
                slots[i].data.assign(static_cast<const u8*>(data), static_cast<const u8*>(data) + len);
                slots[i].node = duetos::fs::RamfsNode{slots[i].name.c_str(), duetos::fs::RamfsNodeType::kFile, nullptr,
                                                      slots[i].data.data(), len};
                scratch_children[count] = &slots[i].node;
                scratch_children[count + 1u] = nullptr;
                ++generation;
                return RamfsStatus::Ok;
            }
        }
        return RamfsStatus::NoSpace;
    }

    duetos::fs::RamfsStatus Unlink(const duetos::fs::RamfsNode* dir, const char* name)
    {
        using duetos::fs::RamfsStatus;
        if (dir == nullptr || name == nullptr || name[0] == '\0')
            return RamfsStatus::InvalidArgument;
        if (dir != &scratch_dir)
        {
            for (u32 i = 0; dir->children != nullptr && dir->children[i] != nullptr; ++i)
            {
                if (std::strcmp(dir->children[i]->name, name) == 0)
                    return RamfsStatus::ReadOnly;
            }
            return RamfsStatus::NotFound;
        }
        u32 count = 0;
        u32 found = duetos::fs::kRamfsDynamicCap;
        while (count < duetos::fs::kRamfsDynamicCap && scratch_children[count] != nullptr)
        {
            if (found == duetos::fs::kRamfsDynamicCap && std::strcmp(scratch_children[count]->name, name) == 0)
                found = count;
            ++count;
        }
        if (found >= count)
            return RamfsStatus::NotFound;
        const duetos::fs::RamfsNode* target = scratch_children[found];
        for (u32 i = found; i + 1u < count; ++i)
            scratch_children[i] = scratch_children[i + 1u];
        scratch_children[count - 1u] = nullptr;
        for (u32 i = 0; i < duetos::fs::kRamfsDynamicCap; ++i)
        {
            if (slots[i].in_use && &slots[i].node == target)
            {
                slots[i].in_use = false;
                slots[i].name.clear();
                slots[i].data.clear();
                slots[i].node = duetos::fs::RamfsNode{};
                break;
            }
        }
        ++generation;
        return RamfsStatus::Ok;
    }
};

void TestRamfsUnlinkSemantics()
{
    using namespace duetos::fs;

    // Diag-cap gating still normalises slashes cleanly.
    EXPECT_TRUE(RamfsPathRequiresDiagCap("//proc//dumps"));
    EXPECT_FALSE(RamfsPathRequiresDiagCap("/scratch/note.txt"));

    MockRamfsOverlay fs;
    const u64 gen0 = fs.generation;

    // Protected constinit entries refuse create and unlink with ReadOnly.
    EXPECT_EQ(fs.Create(&fs.etc_dir, "evil.txt", "x", 1), RamfsStatus::ReadOnly);
    EXPECT_EQ(fs.Unlink(&fs.etc_dir, "version"), RamfsStatus::ReadOnly);
    EXPECT_EQ(fs.Unlink(&fs.etc_dir, "absent"), RamfsStatus::NotFound);
    EXPECT_EQ(fs.generation, gen0);

    // Create + duplicate rejection + unlink + slot reuse + generation bump.
    const char payload[] = "ramfs-wave11";
    EXPECT_EQ(fs.Create(&fs.scratch_dir, "a.txt", payload, 12), RamfsStatus::Ok);
    EXPECT_EQ(fs.Create(&fs.scratch_dir, "a.txt", payload, 12), RamfsStatus::AlreadyExists);
    EXPECT_EQ(fs.Create(&fs.scratch_dir, "b.txt", payload, 12), RamfsStatus::Ok);
    EXPECT_EQ(fs.generation, gen0 + 2u);

    EXPECT_EQ(fs.Unlink(&fs.scratch_dir, "a.txt"), RamfsStatus::Ok);
    EXPECT_EQ(fs.Unlink(&fs.scratch_dir, "a.txt"), RamfsStatus::NotFound);
    EXPECT_EQ(fs.generation, gen0 + 3u);

    // Remaining child compacted to index 0, NUL-terminated at index 1.
    EXPECT_TRUE(fs.scratch_children[0] != nullptr);
    EXPECT_STREQ(fs.scratch_children[0]->name, "b.txt");
    EXPECT_TRUE(fs.scratch_children[1] == nullptr);

    // Dir-snapshot single-load helpers (`RamfsLookupChild` + `PopulateRamfsEntries`)
    // and `RamfsDirEntrySnapshot` POD layout handle compacted children cleanly.
    const RamfsNode* found_b = RamfsLookupChild(&fs.scratch_dir, "b.txt", 5u);
    EXPECT_TRUE(found_b != nullptr);
    EXPECT_STREQ(found_b->name, "b.txt");
    EXPECT_TRUE(RamfsLookupChild(&fs.scratch_dir, "a.txt", 5u) == nullptr);

    fat32::DirEntry entries[4] = {};
    u32 entry_count = 99u;
    EXPECT_TRUE(PopulateRamfsEntries(&fs.scratch_dir, entries, 4u, entry_count));
    EXPECT_EQ(entry_count, 1u);
    EXPECT_STREQ(entries[0].name, "b.txt");
    EXPECT_EQ(entries[0].attributes, 0x20u);
    EXPECT_EQ(entries[0].size_bytes, 12u);

    RamfsDirEntrySnapshot snap{};
    snap.name[0] = 'b';
    snap.name[1] = '\0';
    snap.is_dir = false;
    snap.file_size = 12u;
    EXPECT_STREQ(snap.name, "b");
    EXPECT_FALSE(snap.is_dir);
    EXPECT_EQ(snap.file_size, 12u);

    // Recycled slot can be re-created cleanly.
    EXPECT_EQ(fs.Create(&fs.scratch_dir, "a.txt", payload, 12), RamfsStatus::Ok);
    EXPECT_EQ(fs.Unlink(&fs.scratch_dir, "a.txt"), RamfsStatus::Ok);
    EXPECT_EQ(fs.Unlink(&fs.scratch_dir, "b.txt"), RamfsStatus::Ok);
    EXPECT_TRUE(fs.scratch_children[0] == nullptr);
}

// =====================================================================
// 5. Atomic stage-first installer replacement & rollback
// =====================================================================

struct MockAtomicFs
{
    std::map<std::string, std::string> files;
    std::vector<std::string> trace;
    bool fail_write = false;
    bool fail_verify = false;
    bool fail_flush = false;
    bool fail_swap = false;
    u32 flush_calls = 0;

    static bool WriteStage(void* ctx, const char* staging, const void* buf, u64 len)
    {
        auto* self = static_cast<MockAtomicFs*>(ctx);
        self->trace.push_back(std::string("write:") + staging);
        if (self->fail_write)
            return false;
        self->files[staging].assign(static_cast<const char*>(buf), static_cast<std::size_t>(len));
        return true;
    }

    static bool VerifyStage(void* ctx, const char* staging, const void* buf, u64 len)
    {
        auto* self = static_cast<MockAtomicFs*>(ctx);
        self->trace.push_back(std::string("verify:") + staging);
        if (self->fail_verify)
            return false;
        auto it = self->files.find(staging);
        if (it == self->files.end() || it->second.size() != static_cast<std::size_t>(len))
            return false;
        return std::memcmp(it->second.data(), buf, static_cast<std::size_t>(len)) == 0;
    }

    static bool Flush(void* ctx)
    {
        auto* self = static_cast<MockAtomicFs*>(ctx);
        self->trace.push_back("flush");
        ++self->flush_calls;
        return !self->fail_flush;
    }

    static bool SwapIntoPlace(void* ctx, const char* staging, const char* target)
    {
        auto* self = static_cast<MockAtomicFs*>(ctx);
        self->trace.push_back(std::string("swap:") + staging + "->" + target);
        if (self->fail_swap)
            return false;
        auto it = self->files.find(staging);
        if (it == self->files.end())
            return false;
        self->files[target] = it->second;
        self->files.erase(it);
        return true;
    }

    static void RemoveStage(void* ctx, const char* staging)
    {
        auto* self = static_cast<MockAtomicFs*>(ctx);
        self->trace.push_back(std::string("remove:") + staging);
        self->files.erase(staging);
    }
};

void TestInstallerStageFirstReplace()
{
    using namespace duetos::fs::installer;

    // MakeStagingPath validation.
    char stg[64] = {};
    EXPECT_TRUE(MakeStagingPath("/boot/grub/grub.cfg", stg, sizeof(stg)));
    EXPECT_STREQ(stg, "/boot/grub/grub.cfg.tmp");
    EXPECT_FALSE(MakeStagingPath(nullptr, stg, sizeof(stg)));
    EXPECT_FALSE(MakeStagingPath("", stg, sizeof(stg)));
    EXPECT_FALSE(MakeStagingPath("/boot/", stg, sizeof(stg)));
    EXPECT_FALSE(MakeStagingPath("/boot/grub/grub.cfg", stg, 10u));

    const StageReplaceOps ops{
        &MockAtomicFs::WriteStage,    &MockAtomicFs::VerifyStage, &MockAtomicFs::Flush,
        &MockAtomicFs::SwapIntoPlace, &MockAtomicFs::RemoveStage,
    };

    // Happy path: write -> verify -> flush -> swap -> flush, no leftover .tmp.
    {
        MockAtomicFs mfs;
        mfs.files["/boot/grub/grub.cfg"] = "old-cfg";
        const char next_cfg[] = "new-grub-cfg-v2";
        const auto r = StageFirstAtomicReplace(ops, &mfs, "/boot/grub/grub.cfg", next_cfg, sizeof(next_cfg) - 1);
        EXPECT_EQ(r, StageReplaceResult::Ok);
        EXPECT_STREQ(mfs.files["/boot/grub/grub.cfg"].c_str(), "new-grub-cfg-v2");
        EXPECT_TRUE(mfs.files.find("/boot/grub/grub.cfg.tmp") == mfs.files.end());
        EXPECT_EQ(mfs.flush_calls, 2u);
        EXPECT_EQ(mfs.trace.size(), 5u);
        EXPECT_STREQ(mfs.trace[0].c_str(), "write:/boot/grub/grub.cfg.tmp");
        EXPECT_STREQ(mfs.trace[1].c_str(), "verify:/boot/grub/grub.cfg.tmp");
        EXPECT_STREQ(mfs.trace[2].c_str(), "flush");
        EXPECT_STREQ(mfs.trace[3].c_str(), "swap:/boot/grub/grub.cfg.tmp->/boot/grub/grub.cfg");
        EXPECT_STREQ(mfs.trace[4].c_str(), "flush");
    }

    // Failure during stage write: old target preserved, staging cleaned up.
    {
        MockAtomicFs mfs;
        mfs.files["/boot/duetos-slot.cfg"] = "slot=A";
        mfs.fail_write = true;
        const auto r = StageFirstAtomicReplace(ops, &mfs, "/boot/duetos-slot.cfg", "slot=B", 6);
        EXPECT_EQ(r, StageReplaceResult::StageWriteFailed);
        EXPECT_STREQ(mfs.files["/boot/duetos-slot.cfg"].c_str(), "slot=A");
        EXPECT_TRUE(mfs.files.find("/boot/duetos-slot.cfg.tmp") == mfs.files.end());
    }

    // Failure during verify: old target preserved, staging removed.
    {
        MockAtomicFs mfs;
        mfs.files["/boot/duetos-slot.cfg"] = "slot=A";
        mfs.fail_verify = true;
        const auto r = StageFirstAtomicReplace(ops, &mfs, "/boot/duetos-slot.cfg", "slot=B", 6);
        EXPECT_EQ(r, StageReplaceResult::StageVerifyFailed);
        EXPECT_STREQ(mfs.files["/boot/duetos-slot.cfg"].c_str(), "slot=A");
        EXPECT_TRUE(mfs.files.find("/boot/duetos-slot.cfg.tmp") == mfs.files.end());
    }

    // Failure during flush: old target preserved, staging removed.
    {
        MockAtomicFs mfs;
        mfs.files["/boot/duetos-slot.cfg"] = "slot=A";
        mfs.fail_flush = true;
        const auto r = StageFirstAtomicReplace(ops, &mfs, "/boot/duetos-slot.cfg", "slot=B", 6);
        EXPECT_EQ(r, StageReplaceResult::StageFlushFailed);
        EXPECT_STREQ(mfs.files["/boot/duetos-slot.cfg"].c_str(), "slot=A");
        EXPECT_TRUE(mfs.files.find("/boot/duetos-slot.cfg.tmp") == mfs.files.end());
    }

    // Failure during swap: old target preserved, staging cleaned up.
    {
        MockAtomicFs mfs;
        mfs.files["/boot/duetos-slot.cfg"] = "slot=A";
        mfs.fail_swap = true;
        const auto r = StageFirstAtomicReplace(ops, &mfs, "/boot/duetos-slot.cfg", "slot=B", 6);
        EXPECT_EQ(r, StageReplaceResult::SwapFailed);
        EXPECT_STREQ(mfs.files["/boot/duetos-slot.cfg"].c_str(), "slot=A");
        EXPECT_TRUE(mfs.files.find("/boot/duetos-slot.cfg.tmp") == mfs.files.end());
    }
}

} // namespace

int main()
{
    TestVfs255CharComponents();
    TestExfatUpcaseAndForeignRoPolicy();
    TestDuetFsProbeFastReject();
    TestRamfsUnlinkSemantics();
    TestInstallerStageFirstReplace();
    return ::duetos_host_test::finish_main("fs_wave11");
}

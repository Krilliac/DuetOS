/*
 * Hosted tests: what the NTFS driver accepts as "this file"
 * (kernel/fs/ntfs.cpp, kernel/fs/ntfs_write.cpp).
 *
 * A file is named by a record number plus the sequence number of the record.
 * Record numbers and clusters are reused first-fit, so every use of a
 * reference has to check the sequence and the in-use bit in the same lock hold
 * as the access it allows, and a delete or rename has to act on the directory
 * entry that names exactly that file. The images are damaged on purpose; a
 * refused call must leave the disk byte for byte as it was.
 *
 * The block device is a byte vector. sched::Mutex is a real lock here, so the
 * threaded test is meaningful under the thread sanitizer.
 */

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/ntfs.h"
#include "fs/ntfs_internal.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "util/unicode.h"

#include <atomic>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::fs::ntfs;
using core::ErrorCode;
using internal::LoadLe16;
using internal::LoadLe32;
using internal::LoadLe64;
using internal::StoreLe16;
using internal::StoreLe32;
using internal::StoreLe64;

struct HostDisk
{
    std::vector<u8> bytes;
    u32 sector_size = 0;
};
constexpr u32 kMaxHostDisks = 4;
HostDisk g_disks[kMaxHostDisks];
u32 g_disk_count = 0;

thread_local int t_task_storage = 0;
thread_local bool t_has_task = false;
std::mutex g_big_lock;

void ResetHostEnv()
{
    NtfsResetRegistry();
    for (HostDisk& d : g_disks)
        d = HostDisk{};
    g_disk_count = 0;
}

constexpr u64 kSequenceShift = 48;

u64 FullRef(u64 record, u16 sequence)
{
    return record | (static_cast<u64>(sequence) << kSequenceShift);
}

struct Rec
{
    u8 b[kMaxMftRecordSize] = {};

    [[nodiscard]] u16 Sequence() const { return LoadLe16(b + 0x10); }
    [[nodiscard]] bool InUse() const { return (LoadLe16(b + 0x16) & 1u) != 0; }
};

Rec ReadRec(const Volume& v, u64 record)
{
    Rec r;
    EXPECT_TRUE(static_cast<bool>(NtfsReadMftRecord(v, record, r.b)));
    return r;
}

Volume* MakeVolume(u32* out_handle = nullptr, u64 sectors = 1024, u32 record_size = 1024, u8 cluster_sectors = 1)
{
    ResetHostEnv();
    auto r = NtfsCreateOwnedVolumeInRam("ref", sectors, 512, cluster_sectors, record_size, 1024);
    EXPECT_TRUE(static_cast<bool>(r));
    if (!r)
        return nullptr;
    if (out_handle != nullptr)
        *out_handle = r.value();
    Volume* v = NtfsVolumeByHandleMutable(r.value());
    EXPECT_TRUE(v != nullptr);
    return v;
}

struct FileId
{
    u64 record = 0;
    u16 sequence = 0;
};

FileId Create(Volume& v, const char* path, u8 fill = 0, u64 len = 0, bool is_dir = false)
{
    FileId id;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(v, path, is_dir, &id.record)));
    id.sequence = ReadRec(v, id.record).Sequence();
    EXPECT_TRUE(id.sequence != 0);
    if (len != 0)
    {
        const std::vector<u8> body(static_cast<std::size_t>(len), fill);
        u64 done = 0;
        EXPECT_TRUE(static_cast<bool>(NtfsWriteFile(v, id.record, 0, body.data(), len, &done)));
        EXPECT_EQ(done, len);
    }
    return id;
}

// The read a file handle makes. `between` runs where another CPU could: after
// the caller has found the file and before its bytes are copied. Without a
// one-call driver read this is the sequence the callers used to spell out.
template <typename Vol, typename Between>
core::Result<void> ReadThroughHandle(Vol& v, FileId id, void* buf, u64 len, u64* got, Between between)
{
    *got = 0;
    if constexpr (requires { NtfsReadByReference(v, id.record, id.sequence, 0, buf, len, got); })
    {
        between();
        return NtfsReadByReference(v, id.record, id.sequence, 0, buf, len, got);
    }
    else
    {
        Rec r;
        RESULT_TRY(NtfsReadMftRecord(v, id.record, r.b));
        if (r.Sequence() != id.sequence)
            return core::Err{ErrorCode::NotFound};
        DataLocation data{};
        RESULT_TRY(NtfsResolveData(v, r.b, &data));
        between();
        return NtfsReadFile(v, r.b, data, 0, buf, len, got);
    }
}

template <typename Vol> core::Result<void> WriteThroughHandle(Vol& v, FileId id, const char* text, bool no_hole)
{
    u64 done = 0;
    const u64 len = std::strlen(text);
    if constexpr (requires { NtfsWriteFile(v, id.record, 0, text, len, &done, nullptr, id.sequence); })
    {
        return no_hole ? NtfsWriteFileNoHole(v, id.record, 0, text, len, &done, id.sequence)
                       : NtfsWriteFile(v, id.record, 0, text, len, &done, nullptr, id.sequence);
    }
    else
    {
        return no_hole ? NtfsWriteFileNoHole(v, id.record, 0, text, len, &done)
                       : NtfsWriteFile(v, id.record, 0, text, len, &done);
    }
}

template <typename Vol> core::Result<void> TruncateThroughHandle(Vol& v, FileId id, u64 size)
{
    if constexpr (requires { NtfsTruncateFile(v, id.record, size, id.sequence); })
        return NtfsTruncateFile(v, id.record, size, id.sequence);
    else
        return NtfsTruncateFile(v, id.record, size);
}

bool FileIs(Volume& v, FileId id, u8 fill, u64 len)
{
    std::vector<u8> back(static_cast<std::size_t>(len) + 16u, static_cast<u8>(~fill));
    u64 got = 0;
    if (!ReadThroughHandle(v, id, back.data(), back.size(), &got, [] {}) || got != len)
        return false;
    for (u64 i = 0; i < len; ++i)
    {
        if (back[static_cast<std::size_t>(i)] != fill)
            return false;
    }
    return true;
}

struct RootEntry
{
    std::string name;
    u64 full_ref;
    bool is_dir = false;
};

// Replace every entry of the root directory's resident index.
void SetRootEntries(Volume& v, const std::vector<RootEntry>& entries)
{
    Rec root = ReadRec(v, kMftRecordRoot);
    const u32 ir = internal::FindIndexAttribute(root.b, v.mft_record_size, kAttrTypeIndexRoot);
    EXPECT_TRUE(ir != 0);
    const u32 val = ir + LoadLe16(root.b + ir + 0x14);
    u32 at = val + 0x20;
    std::memset(root.b + at, 0, v.mft_record_size - at);
    for (const RootEntry& e : entries)
    {
        const u32 units = static_cast<u32>(e.name.size());
        const u32 key_len = 0x42u + units * 2u;
        const u32 entry_len = 0x10u + ((key_len + 7u) & ~7u);
        u8* p = root.b + at;
        StoreLe64(p, e.full_ref);
        StoreLe16(p + 0x08, static_cast<u16>(entry_len));
        StoreLe16(p + 0x0A, static_cast<u16>(key_len));
        StoreLe64(p + 0x10, FullRef(kMftRecordRoot, 1));
        StoreLe32(p + 0x10 + 0x38, e.is_dir ? 0x10000000u : 0x20u);
        p[0x10 + 0x40] = static_cast<u8>(units);
        for (u32 i = 0; i < units; ++i)
            p[0x10 + 0x42 + i * 2u] = static_cast<u8>(e.name[i]);
        at += entry_len;
    }
    StoreLe16(root.b + at + 0x08, 0x10);
    StoreLe16(root.b + at + 0x0C, 0x0002);
    at += 0x10;
    StoreLe32(root.b + val + 0x10, 0x10);
    StoreLe32(root.b + val + 0x14, at - (val + 0x10));
    StoreLe32(root.b + val + 0x18, at - (val + 0x10));
    StoreLe32(root.b + ir + 0x10, at - val);
    StoreLe32(root.b + ir + 0x04, at - ir);
    StoreLe32(root.b + at, kAttrTypeEnd);
    EXPECT_TRUE(at + 8u <= v.mft_record_size);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(v, kMftRecordRoot, root.b)));
}

u64 LookupRecord(Volume& v, const char* path)
{
    DirEntry e{};
    return NtfsLookupPath(v, path, &e) ? e.mft_reference : 0;
}

// `op` must fail and must not have written a byte.
template <typename Op> void ExpectRefusedUnwritten(u32 handle, Op op)
{
    const std::vector<u8> before = g_disks[handle].bytes;
    EXPECT_FALSE(static_cast<bool>(op()));
    EXPECT_TRUE(g_disks[handle].bytes == before);
}

void TestDeletedFileIsGoneForItsHandle()
{
    Volume* v = MakeVolume();
    if (v == nullptr)
        return;
    (void)Create(*v, "/e", 'e', 4);
    const FileId f = Create(*v, "/f", 'f', 2048);
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/e")));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/f")));
    const Rec dead = ReadRec(*v, f.record);
    EXPECT_FALSE(dead.InUse());
    EXPECT_TRUE(dead.Sequence() != f.sequence);
    EXPECT_TRUE(dead.Sequence() != 0);

    const FileId g = Create(*v, "/g", 'g', 2048);
    EXPECT_TRUE(g.record != f.record); // the freed record itself is not reused yet
    u8 buf[64] = {};
    u64 got = 0;
    EXPECT_FALSE(static_cast<bool>(ReadThroughHandle(*v, f, buf, sizeof(buf), &got, [] {})));
    EXPECT_EQ(got, 0u);
    // A reference without a sequence does not bring the record back either.
    EXPECT_FALSE(static_cast<bool>(ReadThroughHandle(*v, FileId{f.record, 0}, buf, sizeof(buf), &got, [] {})));
    EXPECT_TRUE(FileIs(*v, g, 'g', 2048));
}

void TestDeleteAtLastSequenceSkipsZero()
{
    Volume* v = MakeVolume();
    if (v == nullptr)
        return;
    FileId f = Create(*v, "/f", 'f', 600);
    Rec r = ReadRec(*v, f.record);
    StoreLe16(r.b + 0x10, 0xFFFFu);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, f.record, r.b)));
    SetRootEntries(*v, {{"f", FullRef(f.record, 0xFFFFu)}});
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/f")));
    EXPECT_EQ(ReadRec(*v, f.record).Sequence(), 1u);
}

void TestReadNeverUsesFreedClusters()
{
    Volume* v = MakeVolume();
    if (v == nullptr)
        return;
    std::vector<u8> buf(2048);
    u64 got = 0;

    FileId f = Create(*v, "/f", 'f', 2048);
    auto truncate_then_reuse = [&]
    {
        EXPECT_TRUE(static_cast<bool>(TruncateThroughHandle(*v, f, 0)));
        (void)Create(*v, "/g", 'g', 2048);
    };
    EXPECT_TRUE(static_cast<bool>(ReadThroughHandle(*v, f, buf.data(), buf.size(), &got, truncate_then_reuse)));
    EXPECT_EQ(got, 0u);
    EXPECT_TRUE(buf[0] != 'g');

    const FileId h = Create(*v, "/h", 'h', 2048);
    auto delete_then_reuse = [&]
    {
        EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/h")));
        (void)Create(*v, "/i", 'i', 2048);
    };
    EXPECT_FALSE(static_cast<bool>(ReadThroughHandle(*v, h, buf.data(), buf.size(), &got, delete_then_reuse)));
    EXPECT_EQ(got, 0u);
    EXPECT_TRUE(buf[0] != 'i');
}

void TestWriteAndTruncateNameOneIncarnation()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    const FileId f = Create(*v, "/f", 'f', 2048);
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/f")));
    // Deleted and not reused.
    ExpectRefusedUnwritten(disk, [&] { return WriteThroughHandle(*v, f, "late", false); });
    ExpectRefusedUnwritten(disk, [&] { return TruncateThroughHandle(*v, f, 1); });

    const FileId h = Create(*v, "/h", 'h', 2048);
    EXPECT_EQ(h.record, f.record);
    EXPECT_TRUE(h.sequence != f.sequence);
    for (const u16 sequence : {f.sequence, static_cast<u16>(0)})
    {
        const FileId stale{f.record, sequence};
        ExpectRefusedUnwritten(disk, [&] { return WriteThroughHandle(*v, stale, "late", false); });
        ExpectRefusedUnwritten(disk, [&] { return WriteThroughHandle(*v, stale, "late", true); });
        ExpectRefusedUnwritten(disk, [&] { return TruncateThroughHandle(*v, stale, 0); });
        ExpectRefusedUnwritten(disk, [&] { return TruncateThroughHandle(*v, stale, 5000); });
    }
    EXPECT_TRUE(FileIs(*v, h, 'h', 2048));
    // The live handle still works.
    EXPECT_TRUE(static_cast<bool>(TruncateThroughHandle(*v, h, 1024)));
    EXPECT_TRUE(FileIs(*v, h, 'h', 1024));
}

void TestCaseTwinsAreNotConfused()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    const FileId a = Create(*v, "/a", 'a', 1500);
    const FileId b = Create(*v, "/b", 'b', 1500);
    const FileId c = Create(*v, "/c", 'c', 1500);
    const std::vector<RootEntry> twins = {{"c", FullRef(c.record, c.sequence)},
                                          {"FOO", FullRef(a.record, a.sequence)},
                                          {"foo", FullRef(b.record, b.sequence)}};
    // Overwriting 'foo' must not take the 'FOO' entry.
    SetRootEntries(*v, twins);
    (void)NtfsRename(*v, "/c", "/foo");
    EXPECT_EQ(LookupRecord(*v, "/FOO"), a.record);
    EXPECT_TRUE(FileIs(*v, a, 'a', 1500));

    v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    (void)Create(*v, "/a", 'a', 1500);
    (void)Create(*v, "/b", 'b', 1500);
    (void)Create(*v, "/c", 'c', 1500);
    SetRootEntries(*v, twins);
    // A case-only rename of 'foo' neither.
    (void)NtfsRename(*v, "/foo", "/Foo");
    EXPECT_EQ(LookupRecord(*v, "/FOO"), a.record);
    SetRootEntries(*v, twins);

    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/foo")));
    EXPECT_EQ(LookupRecord(*v, "/foo"), 0u);
    EXPECT_EQ(LookupRecord(*v, "/FOO"), a.record);
    EXPECT_FALSE(ReadRec(*v, b.record).InUse());
    EXPECT_TRUE(FileIs(*v, a, 'a', 1500));
}

void TestShortAttributeHeader()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk, 2048, 4096);
    if (v == nullptr)
        return;
    const FileId f = Create(*v, "/f", 'f', 5000);

    Rec mft = ReadRec(*v, kMftRecordMft);
    const Rec good = mft;
    const u32 bm = internal::FindAttribute(mft.b, 4096, kAttrTypeBitmap);
    const u32 data = internal::FindAttribute(mft.b, 4096, kAttrTypeData);
    EXPECT_TRUE(bm != 0 && data != 0 && data < bm);

    // $BITMAP value placed inside its own header: a bit there is not a slot.
    StoreLe16(mft.b + bm + 0x14, 0x08);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, kMftRecordMft, mft.b)));
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/f"); });

    // A 16-byte attribute in the last 16 bytes of the record.
    mft = good;
    constexpr u32 kLast = 4080;
    std::memset(mft.b + bm, 0, 4096 - bm);
    StoreLe32(mft.b + data + 4, kLast - data);
    StoreLe32(mft.b + kLast, kAttrTypeBitmap);
    StoreLe32(mft.b + kLast + 4, 0x10);
    EXPECT_EQ(internal::FindAttribute(mft.b, 4096, kAttrTypeBitmap), 0u);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, kMftRecordMft, mft.b)));
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/f"); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsCreateFile(*v, "/new", false, nullptr); });

    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, kMftRecordMft, good.b)));
    EXPECT_TRUE(FileIs(*v, f, 'f', 5000));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/f")));
}

void TestFileWithTwoNames()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    const FileId a = Create(*v, "/a", 'a', 2048);
    const FileId c = Create(*v, "/c", 'c', 2048);
    SetRootEntries(*v, {{"a", FullRef(a.record, a.sequence)},
                        {"b", FullRef(a.record, a.sequence)},
                        {"c", FullRef(c.record, c.sequence)}});
    // The count may be wrong on a damaged volume: 1 with two names, or 2.
    for (const u16 links : {static_cast<u16>(1), static_cast<u16>(2)})
    {
        Rec r = ReadRec(*v, a.record);
        StoreLe16(r.b + 0x12, links);
        EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, a.record, r.b)));
        (void)NtfsRename(*v, "/a", "/b");
        EXPECT_TRUE(ReadRec(*v, a.record).InUse());
        EXPECT_EQ(LookupRecord(*v, "/b"), a.record);
        EXPECT_TRUE(FileIs(*v, a, 'a', 2048));
    }
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/a"); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsRename(*v, "/c", "/b"); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsRename(*v, "/a", "/d"); });
    EXPECT_TRUE(FileIs(*v, a, 'a', 2048));
    EXPECT_TRUE(FileIs(*v, c, 'c', 2048));

    // Two names and a count of 1: the delete is allowed, and the other name
    // must not lead to the file that takes the record next.
    Rec r = ReadRec(*v, a.record);
    StoreLe16(r.b + 0x12, 1);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, a.record, r.b)));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/a")));
    const FileId next = Create(*v, "/next", 'n', 2048);
    EXPECT_EQ(next.record, a.record);
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/b"); });
    EXPECT_TRUE(FileIs(*v, next, 'n', 2048));
}

void TestStaleDirectoryEntry()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    const FileId old_file = Create(*v, "/old", 'o', 2048);
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/old")));
    const FileId fresh = Create(*v, "/new", 'n', 2048);
    EXPECT_EQ(fresh.record, old_file.record);
    const FileId other = Create(*v, "/other", 'x', 700);

    for (const u16 sequence : {old_file.sequence, static_cast<u16>(0)})
    {
        SetRootEntries(*v, {{"new", FullRef(fresh.record, fresh.sequence)},
                            {"old", FullRef(old_file.record, sequence)},
                            {"other", FullRef(other.record, other.sequence)}});
        ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/old"); });
        ExpectRefusedUnwritten(disk, [&] { return NtfsRename(*v, "/old", "/moved"); });
        ExpectRefusedUnwritten(disk, [&] { return NtfsRename(*v, "/other", "/old"); });
        // The stale entry has the record number of the file being renamed. It
        // is still not a second name of it.
        ExpectRefusedUnwritten(disk, [&] { return NtfsRename(*v, "/new", "/old"); });
        EXPECT_EQ(LookupRecord(*v, "/new"), fresh.record);
        EXPECT_TRUE(FileIs(*v, fresh, 'n', 2048));
    }

    // The same through a directory on the way to the file.
    v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    const FileId old_dir = Create(*v, "/olddir", 0, 0, true);
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/olddir")));
    const FileId new_dir = Create(*v, "/newdir", 0, 0, true);
    EXPECT_EQ(new_dir.record, old_dir.record);
    const FileId item = Create(*v, "/newdir/item", 'i', 700);
    SetRootEntries(*v, {{"newdir", FullRef(new_dir.record, new_dir.sequence), true},
                        {"olddir", FullRef(old_dir.record, old_dir.sequence), true}});
    EXPECT_EQ(LookupRecord(*v, "/newdir/item"), item.record);
    EXPECT_EQ(LookupRecord(*v, "/olddir/item"), 0u);
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/olddir/item"); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsCreateFile(*v, "/olddir/x", false, nullptr); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsRename(*v, "/newdir/item", "/olddir/x"); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/olddir"); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsRename(*v, "/newdir", "/olddir"); });
    EXPECT_TRUE(FileIs(*v, item, 'i', 700));
}

// Change index block `number` of the root directory. On the disk the last two
// bytes of each sector are kept in the update sequence array; `edit` sees the
// block without that. For volumes whose cluster is one index block: otherwise a
// block may lie in pieces.
template <typename Edit> void EditRootIndexBlock(u32 disk, u32 number, Edit edit)
{
    constexpr u32 kSector = 512;
    constexpr u32 kBlock = 1024;
    std::vector<u8>& bytes = g_disks[disk].bytes;
    for (std::size_t at = 0; at + kBlock <= bytes.size(); at += kSector)
    {
        u8* const b = bytes.data() + at;
        if (std::memcmp(b, "INDX", 4) != 0 || LoadLe64(b + 0x10) != number)
            continue;
        u8* const usa = b + LoadLe16(b + 0x04);
        for (u32 i = 1; i <= kBlock / kSector; ++i)
            std::memcpy(b + i * kSector - 2u, usa + i * 2u, 2);
        edit(b);
        for (u32 i = 1; i <= kBlock / kSector; ++i)
        {
            std::memcpy(usa + i * 2u, b + i * kSector - 2u, 2);
            std::memcpy(b + i * kSector - 2u, usa, 2);
        }
        return;
    }
    EXPECT_TRUE(false); // no such block
}

// Two entries with the very same name, in different index blocks, for two
// files. The lookup goes down the tree and finds the one in block 1; a removal
// goes through the blocks in order and meets the one in block 0 first.
void TestSameNameInTwoIndexBlocks()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk, 4096, 1024, 2);
    if (v == nullptr)
        return;
    constexpr u32 kFiles = 30;
    FileId files[kFiles];
    for (u32 i = 0; i < kFiles; ++i)
    {
        const std::string path = {'/', 'n', static_cast<char>('0' + i / 10u), static_cast<char>('0' + i % 10u)};
        files[i] = Create(*v, path.c_str(), static_cast<u8>('A' + i), 600);
    }
    const auto first_entry = [](u8* b) { return b + 0x18 + LoadLe32(b + 0x18); };
    u64 kept = 0;    // named by the first entry of block 0
    u64 removed = 0; // named by the first entry of block 1, which gets the same name
    u8 name[6] = {};
    EditRootIndexBlock(disk, 0,
                       [&](u8* b)
                       {
                           kept = LoadLe64(first_entry(b));
                           std::memcpy(name, first_entry(b) + 0x10 + 0x42, sizeof(name));
                       });
    EditRootIndexBlock(disk, 1,
                       [&](u8* b)
                       {
                           removed = LoadLe64(first_entry(b));
                           std::memcpy(first_entry(b) + 0x10 + 0x42, name, sizeof(name));
                       });
    // The root sends every name to block 1, as a tree made elsewhere may.
    Rec root = ReadRec(*v, kMftRecordRoot);
    const u32 ir = internal::FindIndexAttribute(root.b, v->mft_record_size, kAttrTypeIndexRoot);
    const u32 header = ir + LoadLe16(root.b + ir + 0x14) + 0x10;
    u8* const sentinel = root.b + header + LoadLe32(root.b + header);
    EXPECT_EQ(LoadLe16(sentinel + 0x08), 0x18u);
    EXPECT_EQ(LoadLe64(sentinel + 0x10), 0u);
    StoreLe64(sentinel + 0x10, 1);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, kMftRecordRoot, root.b)));

    const std::string path = {'/', static_cast<char>(name[0]), static_cast<char>(name[2]), static_cast<char>(name[4])};
    constexpr u64 kRecordMask = 0x0000FFFFFFFFFFFFull;
    EXPECT_TRUE(kept != removed);
    EXPECT_EQ(LookupRecord(*v, path.c_str()), removed & kRecordMask);
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, path.c_str())));
    EXPECT_FALSE(ReadRec(*v, removed & kRecordMask).InUse());
    // The name now leads to the other file, which is whole.
    EXPECT_EQ(LookupRecord(*v, path.c_str()), kept & kRecordMask);
    for (u32 i = 0; i < kFiles; ++i)
    {
        if (files[i].record == (kept & kRecordMask))
            EXPECT_TRUE(FileIs(*v, files[i], static_cast<u8>('A' + i), 600));
    }
}

void TestClaimedSizeAgainstDevice()
{
    u32 disk = 0;
    if (MakeVolume(&disk) == nullptr)
        return;
    const u64 sectors = drivers::storage::BlockDeviceSectorCount(disk);
    u8* const claimed = g_disks[disk].bytes.data() + 0x28;
    for (const u64 bad : {u64{0}, sectors + 1, u64{1} << 40, ~u64{0}})
    {
        StoreLe64(claimed, bad);
        EXPECT_FALSE(static_cast<bool>(NtfsProbe(disk)));
    }
    // One less than the device is what Windows writes: the last sector holds
    // the copy of the boot sector.
    for (const u64 good : {sectors - 1, sectors})
    {
        StoreLe64(claimed, good);
        EXPECT_TRUE(static_cast<bool>(NtfsProbe(disk)));
    }
}

// A file whose runs add up to more clusters than the volume has.
void TestOverlappingRunsAreNotFreed()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    const FileId f = Create(*v, "/f", 'f', 2048);
    Rec r = ReadRec(*v, f.record);
    const u32 data = internal::FindAttribute(r.b, v->mft_record_size, kAttrTypeData);
    EXPECT_TRUE(data != 0 && r.b[data + 8] == 1);
    const u32 mp = data + LoadLe16(r.b + data + 0x20);
    std::memset(r.b + mp, 0, v->mft_record_size - mp);
    // 900 clusters at cluster 100, then the same 900 again and again.
    u32 at = mp;
    constexpr u32 kRuns = 8;
    for (u32 i = 0; i < kRuns; ++i)
    {
        r.b[at++] = 0x12;
        r.b[at++] = 900 & 0xFF;
        r.b[at++] = 900 >> 8;
        r.b[at++] = (i == 0) ? 100 : 0;
    }
    const u32 end = (at + 1u + 7u) & ~7u;
    StoreLe32(r.b + data + 4, end - data);
    StoreLe64(r.b + data + 0x18, kRuns * 900u - 1u);
    StoreLe32(r.b + end, kAttrTypeEnd);
    EXPECT_TRUE(static_cast<bool>(NtfsWriteMftRecord(*v, f.record, r.b)));
    DataLocation loc{};
    EXPECT_TRUE(static_cast<bool>(NtfsResolveData(*v, r.b, &loc)));
    EXPECT_EQ(loc.run_count, kRuns);
    ExpectRefusedUnwritten(disk, [&] { return NtfsTruncateFile(*v, f.record, 0); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsTruncateFile(*v, f.record, 100); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/f"); });
}

// The by-reference calls at their edges: an empty read, a read at and past the
// end, a length far beyond the file, a directory, and a delete that names the
// record it may remove.
void TestReferenceCallEdges()
{
    u32 disk = 0;
    Volume* v = MakeVolume(&disk);
    if (v == nullptr)
        return;
    const FileId f = Create(*v, "/f", 'f', 1500);
    const FileId empty = Create(*v, "/empty");
    const FileId dir = Create(*v, "/d", 0, 0, true);
    std::vector<u8> buf(4096, 0xEE);
    u64 got = 99;
    u64 size = 99;

    // len 0: only the check and the size; no buffer needed.
    EXPECT_TRUE(static_cast<bool>(NtfsReadByReference(*v, f.record, f.sequence, 0, nullptr, 0, nullptr, &size)));
    EXPECT_EQ(size, 1500u);
    EXPECT_TRUE(static_cast<bool>(NtfsReadByReference(*v, empty.record, empty.sequence, 0, nullptr, 0, &got, &size)));
    EXPECT_EQ(got, 0u);
    EXPECT_EQ(size, 0u);
    // A length without a buffer is refused.
    EXPECT_FALSE(static_cast<bool>(NtfsReadByReference(*v, f.record, f.sequence, 0, nullptr, 8, &got)));
    EXPECT_FALSE(static_cast<bool>(NtfsReadByReference(*v, f.record, f.sequence, 0, buf.data(), 8, nullptr)));

    // More than the file holds, from the last byte, at the end and past it.
    EXPECT_TRUE(static_cast<bool>(NtfsReadByReference(*v, f.record, f.sequence, 0, buf.data(), ~u64{0}, &got)));
    EXPECT_EQ(got, 1500u);
    EXPECT_TRUE(buf[1499] == 'f' && buf[1500] == 0xEE);
    EXPECT_TRUE(static_cast<bool>(NtfsReadByReference(*v, f.record, f.sequence, 1499, buf.data(), 4096, &got)));
    EXPECT_EQ(got, 1u);
    for (const u64 offset : {u64{1500}, u64{1501}, ~u64{0}})
    {
        got = 99;
        EXPECT_TRUE(static_cast<bool>(NtfsReadByReference(*v, f.record, f.sequence, offset, buf.data(), 16, &got)));
        EXPECT_EQ(got, 0u);
    }

    // A directory has no data, a wrong sequence names no file, a record past
    // the table is an error and not a read somewhere else.
    EXPECT_FALSE(static_cast<bool>(NtfsReadByReference(*v, dir.record, dir.sequence, 0, buf.data(), 16, &got)));
    EXPECT_FALSE(static_cast<bool>(
        NtfsReadByReference(*v, f.record, static_cast<u16>(f.sequence + 1u), 0, buf.data(), 16, &got)));
    EXPECT_FALSE(static_cast<bool>(NtfsReadByReference(*v, u64{1} << 40, 1, 0, buf.data(), 16, &got)));
    EXPECT_EQ(got, 0u);

    // Delete only the file the caller created itself.
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/f", f.record + 1u, f.sequence); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/f", f.record, static_cast<u16>(f.sequence + 1u)); });
    ExpectRefusedUnwritten(disk, [&] { return NtfsDeleteFile(*v, "/f", empty.record, empty.sequence); });
    EXPECT_TRUE(FileIs(*v, f, 'f', 1500));
    EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/f", f.record, f.sequence)));
    EXPECT_EQ(LookupRecord(*v, "/f"), 0u);

    // The new file's sequence comes back from the create.
    u64 record = 0;
    u16 sequence = 0;
    EXPECT_TRUE(static_cast<bool>(NtfsCreateFile(*v, "/again", false, &record, &sequence)));
    EXPECT_EQ(record, f.record);
    EXPECT_EQ(sequence, ReadRec(*v, record).Sequence());
    EXPECT_TRUE(sequence != f.sequence && sequence != 0);
    // A failed create reports no sequence.
    sequence = 7;
    EXPECT_FALSE(static_cast<bool>(NtfsCreateFile(*v, "/again", false, &record, &sequence)));
    EXPECT_EQ(sequence, 0u);
}

// One thread reads through a handle while another deletes the file and gives
// its record and clusters to files with other contents.
void TestConcurrentReuse()
{
    Volume* v = MakeVolume();
    if (v == nullptr)
        return;
    std::atomic<u64> current{0};
    std::atomic<bool> stop{false};
    std::atomic<u32> foreign{0};
    std::atomic<u32> reads{0};

    std::thread reader(
        [&]
        {
            t_has_task = true;
            std::vector<u8> buf(1500);
            while (!stop.load())
            {
                const u64 full = current.load();
                if (full == 0)
                    continue;
                const FileId id{full & 0x0000FFFFFFFFFFFFull, static_cast<u16>(full >> kSequenceShift)};
                u64 got = 0;
                if (ReadThroughHandle(*v, id, buf.data(), buf.size(), &got, [] { std::this_thread::yield(); }))
                {
                    for (u64 i = 0; i < got; ++i)
                        foreign += (buf[static_cast<std::size_t>(i)] != 'f') ? 1u : 0u;
                }
                ++reads;
            }
        });

    t_has_task = true;
    for (u32 round = 0; round < 150; ++round)
    {
        const FileId f = Create(*v, "/f", 'f', 1500);
        current = FullRef(f.record, f.sequence);
        const u32 seen = reads.load();
        while (reads.load() < seen + 2u)
            std::this_thread::yield();
        EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/f")));
        (void)Create(*v, "/g", 'g', 1500);
        EXPECT_TRUE(static_cast<bool>(NtfsDeleteFile(*v, "/g")));
    }
    stop = true;
    reader.join();
    t_has_task = false;
    EXPECT_EQ(foreign.load(), 0u);
}

} // namespace

// =========================================================================
// Kernel services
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
Task* CurrentTask()
{
    return t_has_task ? reinterpret_cast<Task*>(&t_task_storage) : nullptr;
}
void MutexLock(Mutex* m)
{
    g_big_lock.lock();
    __atomic_store_n(&m->owner, CurrentTask(), __ATOMIC_RELAXED);
}
void MutexUnlock(Mutex* m)
{
    __atomic_store_n(&m->owner, static_cast<Task*>(nullptr), __ATOMIC_RELAXED);
    g_big_lock.unlock();
}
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
const char* BlockDeviceName(u32)
{
    return "ref";
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle < g_disk_count ? g_disks[handle].sector_size : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle < g_disk_count ? g_disks[handle].bytes.size() / g_disks[handle].sector_size : 0u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < g_disk_count;
}
u32 BlockDeviceGeneration(u32 handle)
{
    return handle < g_disk_count ? 1u : 0u;
}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (count == 0 || lba > sectors || count > sectors - lba)
        return -1;
    const HostDisk& d = g_disks[handle];
    std::memcpy(buf, d.bytes.data() + lba * d.sector_size, static_cast<std::size_t>(count) * d.sector_size);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (count == 0 || lba > sectors || count > sectors - lba)
        return -1;
    HostDisk& d = g_disks[handle];
    std::memcpy(d.bytes.data() + lba * d.sector_size, buf, static_cast<std::size_t>(count) * d.sector_size);
    return 0;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
i32 BlockDeviceReadForGeneration(u32 handle, u32 expected, u64 lba, u32 count, void* buf)
{
    return expected == BlockDeviceGeneration(handle) ? BlockDeviceRead(handle, lba, count, buf) : -1;
}
i32 BlockDeviceWriteForGeneration(u32 handle, u32 expected, u64 lba, u32 count, const void* buf)
{
    return expected == BlockDeviceGeneration(handle) ? BlockDeviceWrite(handle, lba, count, buf) : -1;
}
i32 BlockDeviceFlushForGeneration(u32, u32)
{
    return 0;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
bool BlockOwnedRegionAddForGeneration(u32, u32, u64, u64, const char*)
{
    return true;
}
u32 RamBlockDeviceCreate(const char*, u32 sector_size, u64 sector_count)
{
    if (g_disk_count >= kMaxHostDisks)
        return kBlockHandleInvalid;
    HostDisk& d = g_disks[g_disk_count];
    d.sector_size = sector_size;
    d.bytes.assign(static_cast<std::size_t>(sector_count) * sector_size, 0);
    return g_disk_count++;
}
} // namespace duetos::drivers::storage

int main()
{
    TestDeletedFileIsGoneForItsHandle();
    TestDeleteAtLastSequenceSkipsZero();
    TestReadNeverUsesFreedClusters();
    TestWriteAndTruncateNameOneIncarnation();
    TestCaseTwinsAreNotConfused();
    TestFileWithTwoNames();
    TestStaleDirectoryEntry();
    TestSameNameInTwoIndexBlocks();
    TestClaimedSizeAgainstDevice();
    TestOverlappingRunsAreNotFreed();
    TestReferenceCallEdges();
    TestConcurrentReuse();
    TestShortAttributeHeader();
    return duetos_host_test::finish_main("ntfs_reference_checks");
}

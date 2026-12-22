// Folders are renamed and moved in place on FAT32 (kernel/fs/fat32_create.cpp
// Fat32RenameDirAtPath, kernel/apps/trash.cpp DirMove, the mount-time scan in
// kernel/fs/fat32_write.cpp).
//
// A folder rename used to copy the whole tree and delete the original. Now one
// directory record moves: same clusters, same times, a handful of writes. The
// gate is the crash order. For every power cut and every failed write, the
// next mount must show the old tree or the new tree, complete, with nothing
// cross-linked - also when the power is cut again during that mount's repair.

#include "apps/trash.h"
#include "fat32_sparse_disk.h"
#include "fs/system_volume.h"
#include "host_test_helper.h"

#include <chrono>

namespace duetos::fs::gpt
{
struct Disk;
u32 GptDiskCount()
{
    return 0u;
}
bool GptProbe(u32, u32*)
{
    return false;
}
void GptProbeAllBlockDevices() {}
const Disk* GptDisk(u32)
{
    return nullptr;
}
} // namespace duetos::fs::gpt

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
void RandomFillBytes(void* buf, u64 len)
{
    std::memset(buf, 0x5A, static_cast<std::size_t>(len));
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using apps::trash::DirCopy;
using apps::trash::DirMove;
using apps::trash::DirRemoveTree;
using apps::trash::MoveResult;
using fat32_sparse::CheckVolume;
using fat32_sparse::g_disk;
using fat32_sparse::Media;
using fat32_sparse::RawCheck;
using fat32_sparse::RawList;
using fat32_sparse::RawRecord;
using fat32_sparse::RawVolume;
using Tree = std::map<std::string, std::string>;

#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

const Volume* Mount()
{
    u32 idx = 99u;
    return Fat32Probe(0, &idx) ? Fat32Volume(idx) : nullptr;
}

// Power loss: forget the mount without letting it write.
void DropMount()
{
    ++g_disk.generation;
    (void)Fat32Shutdown();
}

const Volume* FreshVolume()
{
    DropMount();
    fat32_sparse::ResetDisk(1024u * 1024u); // 512 MiB, 4 KiB clusters
    return Fat32Format(0, g_disk.sectors) ? Mount() : nullptr;
}

bool Put(const Volume* v, const std::string& path, const std::string& data)
{
    return Fat32CreateAtPath(v, path.c_str(), data.data(), data.size()) == static_cast<i64>(data.size());
}

const RawRecord* FindRecord(const std::vector<RawRecord>& list, const std::string& name)
{
    for (const RawRecord& r : list)
    {
        if (r.name == name)
            return &r;
    }
    return nullptr;
}

// The tree with every path under `from` renamed to `to`.
Tree Renamed(const Tree& in, const std::string& from, const std::string& to)
{
    Tree out;
    for (const auto& [path, data] : in)
    {
        const bool under = path == from || path.compare(0, from.size() + 1u, from + "/") == 0;
        out[under ? to + path.substr(from.size()) : path] = data;
    }
    return out;
}

// Give the record `name` in the directory at `dir` known times and attribute
// bits (raw edit while nothing is mounted).
void StampRecord(u32 dir, const std::string& name)
{
    const RawVolume raw(g_disk.media);
    const std::vector<RawRecord> list = RawList(raw, dir);
    const RawRecord* const want = FindRecord(list, name);
    REQUIRE(want != nullptr);
    for (u32 c : raw.Chain(dir))
    {
        for (u32 s = 0; s < raw.spc; ++s)
        {
            u8 b[512];
            fat32_sparse::LoadSector(g_disk.media, raw.ClusterLba(c) + s, b);
            for (u32 off = 0; off < 512u; off += 32u)
            {
                if (std::memcmp(b + off, want->raw.data(), 32) != 0)
                    continue;
                b[off + 11] = 0x12;                            // directory + hidden
                b[off + 13] = 0x63;                            // creation, 10 ms units
                fat32_sparse::PutLe(b + off + 14, 0x6B2Du, 2); // creation time
                fat32_sparse::PutLe(b + off + 16, 0x4A21u, 2); // creation date
                fat32_sparse::PutLe(b + off + 18, 0x4B42u, 2); // last access
                fat32_sparse::PutLe(b + off + 22, 0x7C5Fu, 2); // write time
                fat32_sparse::PutLe(b + off + 24, 0x4C63u, 2); // write date
                fat32_sparse::StoreSector(g_disk.media, raw.ClusterLba(c) + s, b);
                return;
            }
        }
    }
    EXPECT_TRUE(false);
}

bool SameTimesAndBits(const RawRecord& a, const RawRecord& b)
{
    return a.attr == b.attr && std::memcmp(&a.raw[13], &b.raw[13], 7) == 0 &&
           std::memcmp(&a.raw[22], &b.raw[22], 4) == 0;
}

// ---- 1. no copy: same clusters, same times, any size ----------------------

void MoveKeepsClustersAndTimes(u32 files)
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    REQUIRE(Fat32MkdirAtPath(v, "SRC"));
    REQUIRE(Fat32MkdirAtPath(v, "SRC/Sub folder"));
    REQUIRE(Fat32MkdirAtPath(v, "DST"));
    for (u32 i = 0; i < files; ++i)
        REQUIRE(Put(v, "SRC/F" + std::to_string(i) + ".TXT", "file " + std::to_string(i)));
    REQUIRE(Put(v, "SRC/Sub folder/deep.txt", "deep"));
    (void)Fat32ForgetVolume(0);
    const u32 root = RawVolume(g_disk.media).root;
    StampRecord(root, "SRC");
    v = Mount();
    REQUIRE(v != nullptr);

    const RawCheck before = CheckVolume(g_disk.media);
    EXPECT_TRUE(before.Sound());
    const std::vector<RawRecord> old_list = RawList(RawVolume(g_disk.media), root);
    const RawRecord* const old_rec = FindRecord(old_list, "SRC");
    REQUIRE(old_rec != nullptr);
    const u32 allocated = RawVolume(g_disk.media).AllocatedClusters();
    DirEntry inside{};
    REQUIRE(Fat32LookupPath(v, "SRC/F7.TXT", &inside));

    const u64 writes = g_disk.write_calls;
    const auto t0 = std::chrono::steady_clock::now();
    const MoveResult rc = DirMove(v, "SRC", nullptr, "Renamed folder");
    const auto us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0);
    std::printf("rename of a %u-file folder: %s, %llu writes, %lld us\n", files,
                rc == MoveResult::Ok ? "ok" : "refused", static_cast<unsigned long long>(g_disk.write_calls - writes),
                static_cast<long long>(us.count()));
    REQUIRE(rc == MoveResult::Ok); // the bug: refused as too big, or copied
    EXPECT_TRUE(g_disk.write_calls - writes <= 8u);
    const std::vector<RawRecord> new_list = RawList(RawVolume(g_disk.media), root);
    const RawRecord* const new_rec = FindRecord(new_list, "Renamed folder");
    REQUIRE(new_rec != nullptr);
    EXPECT_EQ(new_rec->first, old_rec->first);
    EXPECT_TRUE(SameTimesAndBits(*new_rec, *old_rec));
    EXPECT_EQ(RawVolume(g_disk.media).AllocatedClusters(), allocated);
    RawCheck now = CheckVolume(g_disk.media);
    EXPECT_TRUE(now.Sound());
    EXPECT_TRUE(now.entries == Renamed(before.entries, "/SRC", "/Renamed folder"));
    // A program that has a file inside open keeps it: its record did not move.
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "Renamed folder/F7.TXT", &e));
    EXPECT_TRUE(e.slot_pos == inside.slot_pos && e.slot_gen == inside.slot_gen);

    // To another folder and back to the root: ".." follows (CheckVolume).
    EXPECT_TRUE(DirMove(v, "Renamed folder", nullptr, "DST/Moved here") == MoveResult::Ok);
    now = CheckVolume(g_disk.media);
    EXPECT_TRUE(now.Sound());
    EXPECT_TRUE(now.entries == Renamed(before.entries, "/SRC", "/DST/Moved here"));
    EXPECT_TRUE(DirMove(v, "DST/Moved here", nullptr, "SRC") == MoveResult::Ok);
    now = CheckVolume(g_disk.media);
    EXPECT_TRUE(now.Sound());
    EXPECT_TRUE(now.entries == before.entries);
    EXPECT_EQ(RawVolume(g_disk.media).AllocatedClusters(), allocated);
    // The moved folder is an ordinary one.
    EXPECT_TRUE(Put(v, "SRC/After.txt", "after"));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "SRC/After.txt"));
    EXPECT_TRUE(CheckVolume(g_disk.media).entries == before.entries);
}

// ---- 2. power cuts and failed writes --------------------------------------

struct Scenario
{
    const char* name;
    std::function<bool(const Volume*)> setup;
    const char* src; // no leading '/'
    const char* dst;
};

bool FillRoot(const Volume* v, u32 n)
{
    bool ok = true;
    for (u32 i = 0; i < n; ++i)
        ok = ok && Put(v, "PAD" + std::to_string(i) + ".BIN", "p");
    return ok;
}

bool Folder(const Volume* v, const std::string& path)
{
    return Fat32MkdirAtPath(v, path.c_str()) && Put(v, path + "/one.txt", std::string(5000, '1')) &&
           Fat32MkdirAtPath(v, (path + "/Inner").c_str()) && Put(v, path + "/Inner/two.txt", "2");
}

// Windows lets a long-name run cross a sector border; DuetOS does not write one.
// "Docs" (alias DOCS) with its long-name slot last in the root's first sector
// and its 8.3 record first in the second.
bool FolderAcrossASectorBorder(const Volume* v)
{
    const RawVolume raw(g_disk.media);
    const u64 lba = raw.ClusterLba(raw.root);
    u8 first[512];
    u8 second[512];
    bool ok = true;
    fat32_sparse::LoadSector(g_disk.media, lba, first);
    for (u32 i = 0; ok && first[15 * 32] == 0; ++i) // empty files up to the last slot
    {
        ok = Put(v, "PAD" + std::to_string(i) + ".BIN", "");
        fat32_sparse::LoadSector(g_disk.media, lba, first);
    }
    ok = ok && Folder(v, "Docs");
    (void)Fat32ForgetVolume(0);
    fat32_sparse::LoadSector(g_disk.media, lba, first);
    fat32_sparse::LoadSector(g_disk.media, lba + 1, second);
    ok = ok && second[11] == 0x0F && std::memcmp(second + 32, "DOCS~1     ", 11) == 0;
    std::memcpy(second + 32, "DOCS       ", 11); // the alias Windows gives it
    u8 sum = 0;
    for (u32 i = 0; i < 11; ++i)
        sum = static_cast<u8>(((sum & 1u) << 7) + (sum >> 1) + second[32 + i]);
    second[13] = sum;
    std::memcpy(first + 15 * 32, second, 32);
    std::memcpy(second, second + 32, 32);
    second[32] = 0xE5;
    fat32_sparse::StoreSector(g_disk.media, lba, first);
    fat32_sparse::StoreSector(g_disk.media, lba + 1, second);
    return ok && Mount() != nullptr;
}

const std::vector<Scenario>& Scenarios()
{
    static const std::vector<Scenario> all = {
        {"rename, both records in one sector", [](const Volume* v) { return Folder(v, "OLD"); }, "OLD", "NEW"},
        {"rename to a long name in another sector", [](const Volume* v) { return Folder(v, "OLD") && FillRoot(v, 20); },
         "OLD", "A much longer folder name than before"},
        {"root to subfolder", [](const Volume* v)
         { return Folder(v, "OLD") && FillRoot(v, 20) && Fat32MkdirAtPath(v, "PARENT"); }, "OLD", "PARENT/OLD"},
        {"subfolder to root", [](const Volume* v)
         { return FillRoot(v, 20) && Fat32MkdirAtPath(v, "PARENT") && Folder(v, "PARENT/Some folder"); },
         "PARENT/Some folder", "Some folder"},
        {"subfolder to subfolder, new name", [](const Volume* v)
         { return Fat32MkdirAtPath(v, "A") && Fat32MkdirAtPath(v, "B") && Folder(v, "A/OLD"); }, "A/OLD", "B/New name"},
        {"up out of a nested folder",
         [](const Volume* v) { return Fat32MkdirAtPath(v, "A") && Fat32MkdirAtPath(v, "A/B") && Folder(v, "A/B/OLD"); },
         "A/B/OLD", "A/OLD"},
        {"into a full folder that has to grow",
         [](const Volume* v)
         {
             bool ok = Folder(v, "OLD") && Fat32MkdirAtPath(v, "FULL");
             for (u32 i = 0; i < 126u; ++i) // 126 records + 2 dots = one 4 KiB cluster
                 ok = ok && Put(v, "FULL/F" + std::to_string(i), "");
             return ok;
         },
         "OLD", "FULL/OLD"},
        {"letter case, long name to long name", [](const Volume* v) { return Folder(v, "My folder"); }, "My folder",
         "MY Folder"},
        {"letter case, short name to long name", [](const Volume* v) { return Folder(v, "DOCS") && FillRoot(v, 20); },
         "DOCS", "Docs"},
        {"letter case, long name to short name", [](const Volume* v) { return Folder(v, "Docs"); }, "Docs", "DOCS"},
        {"letter case, long name in the sector before", FolderAcrossASectorBorder, "Docs", "DOCS"},
        {"rename to the folder's own 8.3 alias", [](const Volume* v) { return Folder(v, "My folder"); }, "My folder",
         "MYFOLD~1"},
    };
    return all;
}

struct Expected
{
    std::string src;
    std::string dst;
    Tree before;
    Tree after;
};

bool HasPath(const Tree& t, const std::string& path)
{
    return t.count(path) != 0;
}

// `img` after a power loss. Raw: the folder has a name. Mounted: exactly the
// old or the new tree. With `nested`, the power is cut again at every point of
// what that mount writes.
void CheckAfterPowerLoss(const Media& img, const Expected& x, const std::string& what, bool nested, u32* images)
{
    ++*images;
    const RawCheck raw = CheckVolume(img);
    bool ok = HasPath(raw.entries, x.src) || HasPath(raw.entries, x.dst); // never neither
    if (RawVolume(img).CleanBit())
        ok = ok && raw.Sound() && (raw.entries == x.before || raw.entries == x.after);
    if (!ok)
        std::printf("%s: on disk: %s\n", what.c_str(), raw.Text().c_str());
    EXPECT_TRUE(ok);

    DropMount();
    g_disk.media = img;
    g_disk.journal.clear();
    g_disk.journal_on = true;
    const Volume* v = Mount();
    g_disk.journal_on = false;
    REQUIRE(v != nullptr);
    const std::vector<fat32_sparse::JournalWrite> repair = std::move(g_disk.journal);
    g_disk.journal.clear();
    const RawCheck fixed = CheckVolume(g_disk.media);
    // One cluster may be lost (allocated to grow the destination folder).
    const bool good =
        fixed.errors.empty() && fixed.lost <= 1u && (fixed.entries == x.before || fixed.entries == x.after);
    if (!good)
        std::printf("%s: after the next mount: %s\n", what.c_str(), fixed.Text().c_str());
    EXPECT_TRUE(good);
    if (nested && !repair.empty())
    {
        fat32_sparse::PowerCutImages(img, repair, [&](const Media& again, const std::string& w)
                                     { CheckAfterPowerLoss(again, x, what + " / repair " + w, false, images); });
    }
}

bool Prepare(const Scenario& s, const Volume** v, Expected* x)
{
    *v = FreshVolume();
    if (*v == nullptr || !s.setup(*v))
        return false;
    (void)Fat32ForgetVolume(0); // clean unmount
    *v = Mount();
    x->src = std::string("/") + s.src;
    x->dst = std::string("/") + s.dst;
    x->before = CheckVolume(g_disk.media).entries;
    x->after = Renamed(x->before, x->src, x->dst);
    return *v != nullptr && CheckVolume(g_disk.media).Sound() && RawVolume(g_disk.media).CleanBit();
}

void PowerCutLeavesOldOrNew(const Scenario& s)
{
    const Volume* v = nullptr;
    Expected x;
    REQUIRE(Prepare(s, &v, &x));
    const Media before = g_disk.media;
    g_disk.journal_on = true;
    const MoveResult rc = DirMove(v, s.src, nullptr, s.dst);
    (void)Fat32ForgetVolume(0);
    g_disk.journal_on = false;
    EXPECT_TRUE(rc == MoveResult::Ok);
    const RawCheck done = CheckVolume(g_disk.media);
    EXPECT_TRUE(done.Sound());
    EXPECT_TRUE(done.entries == x.after);
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
    const std::vector<fat32_sparse::JournalWrite> journal = g_disk.journal;
    u32 images = 0;
    fat32_sparse::PowerCutImages(before, journal, [&](const Media& img, const std::string& what)
                                 { CheckAfterPowerLoss(img, x, std::string(s.name) + ": " + what, true, &images); });
    std::printf("%s: %zu sector writes, %u power-cut images\n", s.name, journal.size(), images);
}

// The device reports one failed write or flush, then works again. The write
// may have reached the media all the same.
void DeviceErrorLeavesOldOrNew(const Scenario& s)
{
    for (u32 kind = 0; kind < 3u; ++kind) // 0 write lost, 1 write landed, 2 flush
    {
        bool failed = true;
        for (u32 n = 1; failed; ++n)
        {
            const Volume* v = nullptr;
            Expected x;
            REQUIRE(Prepare(s, &v, &x));
            u32& at = kind == 2u ? g_disk.fail_flush_at : g_disk.fail_write_at;
            g_disk.fail_write_lands = kind == 1u;
            at = n;
            const MoveResult rc = DirMove(v, s.src, nullptr, s.dst);
            failed = at == 0u;
            at = 0;
            REQUIRE(n < 40u);
            const std::string what =
                std::string(s.name) + ": error kind " + std::to_string(kind) + " at " + std::to_string(n);
            // Whatever it reported, the running system still reads one of the
            // names, and nothing it does next may hurt the folder.
            DirEntry e{};
            EXPECT_TRUE(Fat32LookupPath(v, s.src, &e) || Fat32LookupPath(v, s.dst, &e));
            if (rc == MoveResult::Ok)
                EXPECT_TRUE(CheckVolume(g_disk.media).entries == x.after);
            u32 images = 0;
            CheckAfterPowerLoss(g_disk.media, x, what, true, &images);
        }
    }
}

// ---- 3. refusals ----------------------------------------------------------

void RefusalsChangeNothing()
{
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    REQUIRE(Folder(v, "SRC") && Folder(v, "TAKEN") && Put(v, "FILE.TXT", "f") && Fat32MkdirAtPath(v, "TRASH"));
    const Media before = g_disk.media;
    const u64 writes = g_disk.write_calls;
    EXPECT_TRUE(DirMove(v, "SRC", nullptr, "SRC/Inner/SRC") == MoveResult::IntoItself);
    EXPECT_TRUE(DirMove(v, "SRC", nullptr, "SRC/New") == MoveResult::IntoItself);
    EXPECT_TRUE(DirMove(v, "SRC", nullptr, "SRC") == MoveResult::IntoItself);
    EXPECT_TRUE(DirMove(v, "SRC", nullptr, "TAKEN") == MoveResult::Collision);
    EXPECT_TRUE(DirMove(v, "SRC", nullptr, "FILE.TXT") == MoveResult::Collision);
    EXPECT_TRUE(DirMove(v, "SRC", nullptr, "NOWHERE/SRC") == MoveResult::Failed);
    EXPECT_TRUE(DirMove(v, "FILE.TXT", nullptr, "F2") == MoveResult::Failed);
    EXPECT_TRUE(DirMove(v, "TRASH", nullptr, "BIN") == MoveResult::Blocked);
    EXPECT_TRUE(DirMove(v, "/", nullptr, "X") == MoveResult::Failed);
    EXPECT_TRUE(DirMove(v, "SRC", nullptr, "boot") == MoveResult::Failed); // system-reserved name
    EXPECT_TRUE(g_disk.media == before);
    EXPECT_EQ(g_disk.write_calls, writes);
}

// The guards against moving or copying a folder into itself, and against
// moving or deleting /TRASH, look paths up. One failed read there must refuse
// the call, not switch the guard off.
void ReadErrorNeverSwitchesAGuardOff()
{
    struct Call
    {
        const char* name;
        std::function<bool(const Volume*)> run; // true = the volume took the change
    };
    const std::vector<Call> calls = {
        {"rename into itself", [](const Volume* v) { return Fat32RenameDirAtPath(v, "A/SRC", "/A/SRC/Inner/NEW"); }},
        {"rename into itself, other spelling",
         [](const Volume* v) { return Fat32RenameDirAtPath(v, "/a/src", "A/SRC/Inner/NEW"); }},
        {"move into itself",
         [](const Volume* v) { return DirMove(v, "A/SRC", nullptr, "/A/SRC/Inner/NEW") == MoveResult::Ok; }},
        {"copy into itself",
         [](const Volume* v) { return DirCopy(v, "A/SRC", nullptr, "/A/SRC/Inner/NEW") == MoveResult::Ok; }},
        {"move the trash", [](const Volume* v) { return DirMove(v, "/TRASH", nullptr, "/BIN2") == MoveResult::Ok; }},
        {"delete the trash", [](const Volume* v) { return DirRemoveTree(v, "/TRASH", nullptr) == MoveResult::Ok; }},
    };
    const Volume* v = FreshVolume();
    REQUIRE(v != nullptr);
    REQUIRE(Fat32MkdirAtPath(v, "A") && Folder(v, "A/SRC") && Folder(v, "TRASH"));
    (void)Fat32ForgetVolume(0);
    const Media before = g_disk.media;
    for (const Call& c : calls)
    {
        u32 n = 0;
        for (bool fired = true; fired;)
        {
            ++n;
            REQUIRE(n < 200u);
            DropMount(); // nothing cached
            g_disk.media = before;
            v = Mount();
            REQUIRE(v != nullptr);
            const u64 writes = g_disk.write_calls;
            g_disk.fail_read_at = n;
            const bool changed = c.run(v);
            fired = g_disk.fail_read_at == 0u;
            g_disk.fail_read_at = 0;
            if (changed || g_disk.write_calls != writes)
                std::printf("%s: went ahead when read %u failed\n", c.name, n);
            EXPECT_FALSE(changed);
            EXPECT_EQ(g_disk.write_calls, writes);
        }
        std::printf("%s: refused with each of %u reads failing\n", c.name, n - 1u);
        EXPECT_TRUE(n > 1u);
    }
    DropMount();
    g_disk.media = before;
}

} // namespace

int main()
{
    MoveKeepsClustersAndTimes(100);
    MoveKeepsClustersAndTimes(200);
    MoveKeepsClustersAndTimes(1000);
    for (const Scenario& s : Scenarios())
    {
        PowerCutLeavesOldOrNew(s);
        DeviceErrorLeavesOldOrNew(s);
    }
    RefusalsChangeNothing();
    ReadErrorNeverSwitchesAGuardOff();
    EXPECT_EQ(g_disk.bad_transfers, 0u);
    return ::duetos_host_test::finish_main("fat32_dir_move");
}

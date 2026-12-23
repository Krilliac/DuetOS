// Growing a FAT32 file reserves its clusters in one pass.
//
// Create, append, write past the end and growing truncate took about 11 disk
// commands per cluster: search, mark both FAT copies, zero, link both copies,
// write. This test counts commands, and checks that fewer of them did not cost
// safety: a power cut after any write, or one failed write or flush, leaves the
// old or the new file (never old disk contents, a cross-link or a size past the
// chain), and the file can still be grown afterwards. The free clusters hold
// 0xDD bytes, so any that reach a file show up.

#include "fat32_sparse_volume.h"

#include <algorithm>
#include <functional>
#include <random>

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using fat32_sparse::CheckVolume;
using fat32_sparse::FreshVolume;
using fat32_sparse::g_disk;
using fat32_sparse::JournalWrite;
using fat32_sparse::Media;
using fat32_sparse::Mount;
using fat32_sparse::Pattern;
using fat32_sparse::PokeFat;
using fat32_sparse::RawCheck;
using fat32_sparse::RawVolume;
using Bytes = std::vector<u8>;
using Tree = std::map<std::string, std::string>;

constexpr u64 kMiB = 1024u * 1024u;

// Contents of `path` on the media ("<missing>" when it is not there).
std::string OnDisk(const RawCheck& c, const std::string& path)
{
    const auto it = c.entries.find(path);
    return it == c.entries.end() ? "<missing>" : it->second;
}

std::string Str(const Bytes& b)
{
    return std::string(b.begin(), b.end());
}

// Fill clusters [first, last) with old disk contents.
void Litter(u32 first, u32 last)
{
    const RawVolume raw(g_disk.media);
    const Bytes junk(512, 0xDD);
    for (u64 lba = raw.ClusterLba(first); lba < raw.ClusterLba(last); ++lba)
        fat32_sparse::StoreSector(g_disk.media, lba, junk.data());
}

i64 Append(const Volume* v, const char* path, const Bytes& data)
{
    return Fat32AppendAtPath(v, path, data.data(), data.size());
}

i64 Create(const Volume* v, const char* path, const Bytes& data)
{
    return Fat32CreateAtPath(v, path, data.empty() ? nullptr : data.data(), data.size());
}

// ---- 1. command counts ----------------------------------------------------

void MebibyteTakesFewCommands(u32 spc)
{
    const Volume* v = FreshVolume(512u * 2048u, spc);
    REQUIRE(v != nullptr);
    const Bytes data = Pattern(kMiB, 4);
    REQUIRE(Create(v, "WARM.BIN", Pattern(10, 1)) == 10); // the mount's first write marks it dirty
    REQUIRE(Create(v, "EMPTY.BIN", {}) == 0);
    REQUIRE(Create(v, "TRUNC.BIN", Pattern(700, 1)) == 700);
    const auto count = [&](const char* what, const std::function<void()>& op)
    {
        const u64 r = g_disk.read_calls;
        const u64 w = g_disk.write_calls;
        op();
        const u64 reads = g_disk.read_calls - r;
        const u64 writes = g_disk.write_calls - w;
        std::printf("%-16s 1 MiB, %3u sectors per cluster: %llu commands (%llu reads, %llu writes)\n", what, spc,
                    static_cast<unsigned long long>(reads + writes), static_cast<unsigned long long>(reads),
                    static_cast<unsigned long long>(writes));
        EXPECT_TRUE(reads + writes < 100u);
    };
    const i64 n = static_cast<i64>(kMiB);
    count("create", [&] { EXPECT_EQ(Create(v, "NEW.BIN", data), n); });
    count("append", [&] { EXPECT_EQ(Append(v, "WARM.BIN", data), n); });
    count("append to empty", [&] { EXPECT_EQ(Append(v, "EMPTY.BIN", data), n); });
    count("write past end", [&] { EXPECT_EQ(Fat32WriteAtPath(v, "EMPTY.BIN", kMiB - 5u, data.data(), kMiB), n); });
    count("overwrite", [&] { EXPECT_EQ(Fat32WriteAtPath(v, "NEW.BIN", 0, data.data(), kMiB), n); });
    count("truncate up", [&] { EXPECT_EQ(Fat32TruncateAtPath(v, "TRUNC.BIN", kMiB), n); });
    Tree now = CheckVolume(g_disk.media).entries;
    EXPECT_TRUE(now["/NEW.BIN"] == Str(data));
    EXPECT_TRUE(now["/WARM.BIN"] == Str(Pattern(10, 1)) + Str(data));
    EXPECT_TRUE(now["/EMPTY.BIN"] == Str(data).substr(0, kMiB - 5u) + Str(data));
    EXPECT_TRUE(now["/TRUNC.BIN"] == Str(Pattern(700, 1)) + std::string(kMiB - 700u, '\0'));
    EXPECT_TRUE(CheckVolume(g_disk.media).Sound());
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

// ---- 2. power cuts and device errors --------------------------------------

struct Scenario
{
    const char* name;
    u32 spc;
    std::function<void()> layout; // raw FAT edits on the empty volume, or empty
    std::function<bool(const Volume*)> setup;
    std::function<bool(const Volume*)> op; // grows /F.BIN; true = reported success
};

// The volume goes away without a clean unmount.
void DropMount()
{
    ++g_disk.generation;
    (void)Fat32ForgetVolume(0);
}

bool Prepare(const Scenario& s, const Volume** v)
{
    if (FreshVolume(48u * 2048u, s.spc) == nullptr)
        return false;
    Litter(3, 500);
    if (s.layout)
        s.layout();
    *v = Mount();
    return *v != nullptr && Create(*v, "OTHER.BIN", Pattern(3000, 77)) == 3000 && s.setup(*v);
}

// `img` holds the old or the new tree, and /F.BIN can be grown after a mount.
void CheckImage(const Media& img, const Tree& before, const Tree& after, u32 lost_ok, const std::string& what)
{
    const RawCheck raw = CheckVolume(img);
    const bool is_old = raw.entries == before;
    const bool good = raw.errors.empty() && (is_old || raw.entries == after);
    if (!good)
        std::printf("%s: %s\n", what.c_str(), raw.Text().c_str());
    EXPECT_TRUE(good);

    DropMount();
    g_disk.media = img;
    const Volume* v = Mount();
    REQUIRE(v != nullptr);
    if (is_old && before.count("/F.BIN") == 0)
        return;
    const Bytes more = Pattern(1300, 99);
    EXPECT_EQ(Append(v, "F.BIN", more), i64{1300});
    EXPECT_EQ(Create(v, "LATER.BIN", more), i64{1300});
    Tree want = is_old ? before : after;
    want["/F.BIN"] += Str(more);
    want["/LATER.BIN"] = Str(more);
    const RawCheck grown = CheckVolume(g_disk.media);
    const bool grown_ok = grown.errors.empty() && grown.entries == want && grown.lost <= lost_ok;
    if (!grown_ok)
        std::printf("%s: grown after the mount: %s\n", what.c_str(), grown.Text().c_str());
    EXPECT_TRUE(grown_ok);
}

void PowerCutLeavesOldOrNew(const Scenario& s)
{
    const Volume* v = nullptr;
    REQUIRE(Prepare(s, &v));
    const Media start = g_disk.media;
    const RawCheck before = CheckVolume(start);
    EXPECT_TRUE(before.errors.empty());
    g_disk.journal_on = true;
    EXPECT_TRUE(s.op(v));
    g_disk.journal_on = false;
    const RawCheck after = CheckVolume(g_disk.media);
    EXPECT_TRUE(after.errors.empty());
    EXPECT_EQ(after.lost, before.lost);
    EXPECT_TRUE(after.entries != before.entries);
    const std::vector<JournalWrite> journal = std::move(g_disk.journal);
    g_disk.journal.clear();
    u32 images = 0;
    fat32_sparse::PowerCutImages(start, journal,
                                 [&](const Media& img, const std::string& what)
                                 {
                                     ++images;
                                     CheckImage(img, before.entries, after.entries, ~0u,
                                                std::string(s.name) + ": " + what);
                                 });
    std::printf("%s: %zu sector writes, %u power-cut images\n", s.name, journal.size(), images);
}

// One write (lost, or landed but reported failed) or flush fails.
void DeviceErrorLeavesOldOrNew(const Scenario& s)
{
    for (u32 kind = 0; kind < 3u; ++kind) // 0 write lost, 1 write landed, 2 flush
    {
        bool failed = true;
        for (u32 n = 1; failed; ++n)
        {
            const Volume* v = nullptr;
            REQUIRE(Prepare(s, &v));
            const RawCheck before = CheckVolume(g_disk.media);
            const Media start = g_disk.media;
            REQUIRE(s.op(v));
            const Tree after = CheckVolume(g_disk.media).entries;
            DropMount();
            g_disk.media = start;
            v = Mount();
            REQUIRE(v != nullptr);
            REQUIRE(Create(v, "WARM.BIN", {}) == 0 && Fat32DeleteAtPath(v, "WARM.BIN"));

            u32& at = kind == 2u ? g_disk.fail_flush_at : g_disk.fail_write_at;
            g_disk.fail_write_lands = kind == 1u;
            at = n;
            const bool ok = s.op(v);
            failed = at == 0u;
            at = 0;
            REQUIRE(n < 400u);
            const std::string what =
                std::string(s.name) + ": error kind " + std::to_string(kind) + " at " + std::to_string(n);
            EXPECT_TRUE(ok || failed);
            EXPECT_TRUE(!ok || CheckVolume(g_disk.media).entries == after);
            // Clusters may leak, but then the volume must ask for an fsck.
            const Media img = g_disk.media;
            (void)Fat32ForgetVolume(0);
            const u32 lost = CheckVolume(g_disk.media).lost;
            const bool told = lost == before.lost || !RawVolume(g_disk.media).CleanBit();
            if (!told)
                std::printf("%s: lost %u clusters on a clean volume\n", what.c_str(), lost);
            EXPECT_TRUE(told);
            CheckImage(img, before.entries, after, ~0u, what);
        }
    }
}

// Used clusters with gaps of `gap` free ones from cluster 3 on.
void Fragment(u32 gap, u32 until)
{
    for (u32 c = 3; c < until; c += gap + 1u)
        PokeFat(c, 0x0FFFFFFFu);
}

std::vector<Scenario> Scenarios()
{
    const auto grow = [](std::size_t n)
    { return [n](const Volume* v) { return Append(v, "F.BIN", Pattern(n, 21)) == static_cast<i64>(n); }; };
    const auto file = [](std::size_t n)
    { return [n](const Volume* v) { return Create(v, "F.BIN", Pattern(n, 20)) == static_cast<i64>(n); }; };
    const auto none = std::function<void()>();
    const auto absent = [](const Volume*) { return true; };
    return {
        {"create", 1, none, absent, file(5000)},
        {"create, fragmented", 1, [] { Fragment(2, 90); }, absent, file(12'000)},
        {"append inside the last cluster", 8, none, file(100), grow(900)},
        {"append past a cluster", 1, none, file(700), grow(3000)},
        {"append at a cluster border", 8, none, file(8192), grow(5000)},
        {"append to an empty file", 1, none, file(0), grow(2100)},
        // The tail's FAT entry is in the first FAT sector, the new ones in the second.
        {"append across FAT sectors", 1, none, file(4000),
         [](const Volume* v)
         {
             *internal::VolumeAllocRover(v) = 126;
             return Append(v, "F.BIN", Pattern(4000, 21)) == 4000;
         }},
        {"append, fragmented", 1, [] { Fragment(3, 400); }, file(900), grow(14'000)},
        {"write past the end", 1, none, file(1024),
         [](const Volume* v)
         {
             const Bytes b = Pattern(3000, 23);
             return Fat32WriteAtPath(v, "F.BIN", 1024, b.data(), b.size()) == static_cast<i64>(b.size());
         }},
        {"truncate up", 1, none, file(300),
         [](const Volume* v) { return Fat32TruncateAtPath(v, "F.BIN", 4000) == 4000; }},
    };
}

// ---- 3. clusters behind the end of the file -------------------------------

// A power cut between the link and the size leaves clusters behind the size.
// The next append must go to the end of the file, not to the last cluster.
void AppendUsesClustersBehindTheEnd()
{
    for (u32 size : {100u, 512u, 700u, 1024u})
    {
        const Volume* v = FreshVolume(48u * 2048u, 1);
        REQUIRE(v != nullptr);
        Litter(3, 500);
        const Bytes base = Pattern(size, 31);
        REQUIRE(Create(v, "F.BIN", base) == static_cast<i64>(size));
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "F.BIN", &e));
        const std::vector<u32> chain = RawVolume(g_disk.media).Chain(e.first_cluster);
        PokeFat(chain.back(), 60);
        PokeFat(60, 61);
        PokeFat(61, 62);
        PokeFat(62, 0x0FFFFFFFu);
        v = Mount();
        REQUIRE(v != nullptr);
        std::string want = Str(base);
        for (std::size_t n : {std::size_t{10}, std::size_t{600}, std::size_t{2000}})
        {
            const Bytes more = Pattern(n, 40);
            EXPECT_EQ(Append(v, "F.BIN", more), static_cast<i64>(n));
            want += Str(more);
            const RawCheck now = CheckVolume(g_disk.media);
            EXPECT_TRUE(now.Sound());
            EXPECT_TRUE(OnDisk(now, "/F.BIN") == want);
        }
    }
}

// A tail that leads back into the kept part must not be freed: the file would
// go on using free clusters.
void ShrinkRefusesALoop()
{
    for (u64 keep : {u64{1000}, u64{1200}})
    {
        const Volume* v = FreshVolume(48u * 2048u, 1);
        REQUIRE(v != nullptr);
        REQUIRE(Create(v, "F.BIN", Pattern(1536, 31)) == 1536);
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "F.BIN", &e));
        const std::vector<u32> chain = RawVolume(g_disk.media).Chain(e.first_cluster);
        REQUIRE(chain.size() == 3u);
        PokeFat(chain[1], chain[0]);
        v = Mount();
        REQUIRE(v != nullptr);
        const Media before = g_disk.media;
        EXPECT_EQ(Fat32TruncateAtPath(v, "F.BIN", keep), -1);
        EXPECT_TRUE(g_disk.media == before);
    }
}

// ---- 4. full volume, full heap, many sizes --------------------------------

void FullVolumeChangesNothing()
{
    const Volume* v = FreshVolume(48u * 2048u, 8);
    REQUIRE(v != nullptr);
    REQUIRE(Create(v, "F.BIN", Pattern(5000, 50)) == 5000);
    REQUIRE(Create(v, "EMPTY.BIN", {}) == 0);
    // Leave 30 free clusters, in pieces.
    const RawVolume raw(g_disk.media);
    u32 left = 30;
    for (u32 c = raw.Clusters() + 1u; c >= 2u; --c)
    {
        if (raw.Fat(c) != 0)
            continue;
        if (left != 0 && c % 3u != 0)
            --left;
        else
            PokeFat(c, 0x0FFFFFFFu);
    }
    v = Mount();
    REQUIRE(v != nullptr);
    const RawCheck before = CheckVolume(g_disk.media);
    const Bytes big = Pattern(40u * 4096u, 51);
    EXPECT_EQ(Append(v, "F.BIN", big), i64{-1});
    EXPECT_EQ(Append(v, "EMPTY.BIN", big), i64{-1});
    EXPECT_EQ(Create(v, "NEW.BIN", big), i64{-1});
    EXPECT_TRUE(Fat32TruncateAtPath(v, "F.BIN", big.size()) < 0);
    EXPECT_TRUE(Fat32WriteAtPath(v, "F.BIN", 5000, big.data(), big.size()) < 0);
    const RawCheck after = CheckVolume(g_disk.media);
    EXPECT_TRUE(after.errors.empty());
    EXPECT_TRUE(after.entries == before.entries);
    EXPECT_EQ(after.lost, before.lost);
    // Exactly what is left still fits.
    const Bytes fits = Pattern(30u * 4096u, 52);
    EXPECT_EQ(Create(v, "FITS.BIN", fits), static_cast<i64>(fits.size()));
    EXPECT_TRUE(OnDisk(CheckVolume(g_disk.media), "/FITS.BIN") == Str(fits));
    EXPECT_EQ(Append(v, "FITS.BIN", Pattern(1, 1)), i64{-1});
}

// Taking back a failed create must reach every cluster it took, also past
// 65536 of them (32 MiB in 512-byte clusters), and must not hold the volume for
// hundreds of thousands of commands.
void LongRollbackLosesNothing()
{
    const Volume* v = FreshVolume(72'000u, 1);
    REQUIRE(v != nullptr);
    const RawVolume raw(g_disk.media);
    const u32 free_before = raw.Clusters() - raw.AllocatedClusters();
    REQUIRE(free_before > 65'536u + 1000u);
    REQUIRE(Create(v, "F.BIN", Pattern(700, 60)) == 700);
    // One cluster more than there is: every free cluster is taken first.
    const Bytes big(std::size_t{raw.Clusters()} * 512u - 700u, 0x77);
    for (const bool create : {true, false})
    {
        const u64 commands = g_disk.read_calls + g_disk.write_calls;
        if (create)
            EXPECT_EQ(Create(v, "BIG.BIN", big), i64{-1});
        else
            EXPECT_TRUE(Fat32WriteAtPath(v, "F.BIN", 700, big.data(), big.size()) < 0);
        const u64 used = g_disk.read_calls + g_disk.write_calls - commands;
        const RawCheck now = CheckVolume(g_disk.media);
        std::printf("failed %s of 35 MiB: %u clusters lost, %llu commands\n", create ? "create" : "write", now.lost,
                    static_cast<unsigned long long>(used));
        EXPECT_TRUE(now.Sound()); // the bug: everything after 65536 clusters stayed allocated
        EXPECT_TRUE(OnDisk(now, "/F.BIN") == Str(Pattern(700, 60)));
        EXPECT_TRUE(used < 5000u);
    }
    // And the space is usable again.
    const Bytes fits(std::size_t{free_before - 2u} * 512u, 0x78);
    EXPECT_EQ(Create(v, "FITS.BIN", fits), static_cast<i64>(fits.size()));
    EXPECT_TRUE(Fat32ForgetVolume(0));
    EXPECT_TRUE(RawVolume(g_disk.media).CleanBit());
}

// A device error while a failed create is taken back: a cluster may be lost,
// but then the volume must not be marked clean at the unmount.
void BrokenRollbackIsNotMarkedClean(bool lands)
{
    u32 leaks = 0;
    for (u32 n = 1; n < 400u; ++n)
    {
        const Volume* v = FreshVolume(48u * 2048u, 8);
        REQUIRE(v != nullptr);
        // 200 free clusters, in pieces of two: several rounds, several batches.
        const RawVolume raw(g_disk.media);
        u32 left = 200;
        for (u32 c = raw.Clusters() + 1u; c >= 2u; --c)
        {
            if (raw.Fat(c) != 0)
                continue;
            if (left != 0 && c % 3u != 0)
                --left;
            else
                PokeFat(c, 0x0FFFFFFFu);
        }
        v = Mount();
        REQUIRE(v != nullptr);
        const u32 lost = CheckVolume(g_disk.media).lost;
        g_disk.fail_write_lands = lands;
        g_disk.fail_write_at = n;
        EXPECT_EQ(Create(v, "BIG.BIN", Bytes(std::size_t{300} * 4096u, 0x79)), i64{-1});
        const bool failed = g_disk.fail_write_at == 0u;
        g_disk.fail_write_at = 0;
        EXPECT_TRUE(Fat32ForgetVolume(0));
        const RawCheck after = CheckVolume(g_disk.media);
        EXPECT_TRUE(after.errors.empty());
        const bool leaked = after.lost > lost;
        leaks += leaked ? 1u : 0u;
        if (leaked && RawVolume(g_disk.media).CleanBit())
        {
            std::printf("write %u fails: %u clusters lost, marked clean\n", n, after.lost - lost);
            EXPECT_TRUE(false);
        }
        if (!failed)
        {
            EXPECT_EQ(after.lost, lost);
            EXPECT_TRUE(n > 10u);
            EXPECT_TRUE(leaks != 0u); // the errors did reach the rollback
            return;
        }
    }
    EXPECT_TRUE(false); // never ran out of writes to fail
}

void RandomGrowthMatchesAModel(u32 spc, bool heap)
{
    const Volume* v = FreshVolume(256u * 2048u, spc);
    REQUIRE(v != nullptr);
    Litter(3, 700);
    std::mt19937 rng(spc * 2u + (heap ? 1u : 0u));
    for (u32 c = 5; c < 2000u; c += 2u + static_cast<u32>(rng() % 25u))
        PokeFat(c, 0x0FFFFFFFu);
    v = Mount();
    REQUIRE(v != nullptr);
    const u32 lost = CheckVolume(g_disk.media).lost;
    g_disk.fail_kmalloc = !heap;
    REQUIRE(Create(v, "A.BIN", {}) == 0 && Create(v, "B.BIN", {}) == 0);
    std::string model[2];
    for (u32 i = 0; i < 60u; ++i)
    {
        const u32 f = rng() % 2u;
        const char* path = f == 0u ? "A.BIN" : "B.BIN";
        std::string& m = model[f];
        const std::size_t n = 1u + rng() % (i % 3u == 0u ? 60'000u : 3000u);
        const Bytes data = Pattern(n, i + 1u);
        switch (rng() % 4u)
        {
        case 0:
        case 1:
            EXPECT_EQ(Append(v, path, data), static_cast<i64>(n));
            m += Str(data);
            break;
        case 2:
        {
            const std::size_t at = m.empty() ? 0u : rng() % (m.size() + 1u);
            EXPECT_EQ(Fat32WriteAtPath(v, path, at, data.data(), n), static_cast<i64>(n));
            if (m.size() < at + n)
                m.resize(at + n);
            m.replace(at, n, Str(data));
            break;
        }
        default:
        {
            const std::size_t to = rng() % 2u == 0u ? m.size() + n : m.size() / 2u;
            EXPECT_EQ(Fat32TruncateAtPath(v, path, to), static_cast<i64>(to));
            m.resize(to);
            break;
        }
        }
        const RawCheck now = CheckVolume(g_disk.media);
        EXPECT_TRUE(now.errors.empty());
        EXPECT_EQ(now.lost, lost);
        REQUIRE(OnDisk(now, "/A.BIN") == model[0] && OnDisk(now, "/B.BIN") == model[1]);
    }
    g_disk.fail_kmalloc = false;
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

// The end of the last new cluster is zero, not old disk contents.
void SlackIsZero(u32 spc)
{
    const Volume* v = FreshVolume(256u * 2048u, spc);
    REQUIRE(v != nullptr);
    Litter(3, 60);
    REQUIRE(Create(v, "F.BIN", Pattern(10, 1)) == 10);
    REQUIRE(Append(v, "F.BIN", Pattern(spc * 512u, 2)) == static_cast<i64>(spc * 512u));
    REQUIRE(Fat32TruncateAtPath(v, "F.BIN", spc * 1024u + 1u) == static_cast<i64>(spc * 1024u + 1u));
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "F.BIN", &e));
    const Bytes all = RawVolume(g_disk.media).ReadChain(e.first_cluster);
    EXPECT_EQ(all.size(), std::size_t{spc} * 512u * 3u);
    EXPECT_TRUE(std::all_of(all.begin() + 10 + spc * 512, all.end(), [](u8 b) { return b == 0; }));
}

} // namespace

int main()
{
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    MebibyteTakesFewCommands(1);
    MebibyteTakesFewCommands(8);
    MebibyteTakesFewCommands(32);
    MebibyteTakesFewCommands(128);
    AppendUsesClustersBehindTheEnd();
    ShrinkRefusesALoop();
    FullVolumeChangesNothing();
    LongRollbackLosesNothing();
    BrokenRollbackIsNotMarkedClean(false);
    BrokenRollbackIsNotMarkedClean(true);
    for (u32 spc : {1u, 8u, 64u})
    {
        SlackIsZero(spc);
        RandomGrowthMatchesAModel(spc, true);
        RandomGrowthMatchesAModel(spc, false);
    }
    for (const Scenario& s : Scenarios())
    {
        PowerCutLeavesOldOrNew(s);
        DeviceErrorLeavesOldOrNew(s);
    }
    return ::duetos_host_test::finish_main("fat32_batched_append");
}

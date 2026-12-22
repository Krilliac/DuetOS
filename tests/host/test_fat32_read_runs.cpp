// FAT32 file reads fetch a contiguous run of clusters with one disk command.
//
// Every read path used one command per 4 KiB, so a contiguous 1 MiB file took
// 256 commands plus one per FAT sector. The fake disk (fat32_sparse_disk.h)
// counts commands and refuses a transfer over 64 KiB, and one over 4 KiB that
// does not target the driver's own KMalloc block (caller memory is never a DMA
// target). Contents are compared with a model for contiguous and fragmented
// files, unaligned ranges, damaged chains, bad sectors and a full kernel heap.

#include "fat32_sparse_volume.h"

#include <algorithm>
#include <random>

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using fat32_sparse::FreshVolume;
using fat32_sparse::g_disk;
using fat32_sparse::Mount;
using fat32_sparse::Pattern;
using fat32_sparse::PokeFat;
using fat32_sparse::RawVolume;

constexpr u64 kMiB = 1024u * 1024u;
constexpr u64 kVolumeSectors = 512u * 2048u; // 512 MiB

struct Commands
{
    u64 all = 0;
    u64 data = 0;    // commands that touch the data area
    u64 longest = 0; // sectors in the longest of those
};

template <typename Fn> Commands Count(Fn&& fn)
{
    const u64 data_start = RawVolume(g_disk.media).data_start;
    g_disk.read_trace.clear();
    g_disk.trace_on = true;
    fn();
    g_disk.trace_on = false;
    Commands c;
    for (const auto& [lba, count] : g_disk.read_trace)
    {
        ++c.all;
        if (lba < data_start)
            continue;
        ++c.data;
        c.longest = std::max(c.longest, u64{count});
    }
    return c;
}

struct StreamSink
{
    std::vector<u8> bytes;
    u64 longest = 0;
    u64 stop_after = ~u64{0};
};

bool Collect(const u8* data, u64 len, void* ctx)
{
    auto* s = static_cast<StreamSink*>(ctx);
    s->bytes.insert(s->bytes.end(), data, data + len);
    s->longest = std::max(s->longest, len);
    return s->bytes.size() < s->stop_after;
}

void Report(const char* what, u32 spc, u64 bytes, const Commands& c)
{
    std::printf("%-14s %3u sectors per cluster: %llu read commands for %llu KiB (%llu in the data area)\n", what, spc,
                static_cast<unsigned long long>(c.all), static_cast<unsigned long long>(bytes / 1024u),
                static_cast<unsigned long long>(c.data));
}

void ContiguousFileTakesOneCommandPerRun(u32 spc)
{
    const Volume* v = FreshVolume(kVolumeSectors, spc);
    REQUIRE(v != nullptr);
    const std::vector<u8> want = Pattern(kMiB, 3);
    REQUIRE(Fat32CreateAtPath(v, "BIG.BIN", want.data(), want.size()) == static_cast<i64>(want.size()));
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "BIG.BIN", &e));

    // The FAT comes in 4 KiB windows, each good for 1024 clusters.
    const u64 fat = spc == 1u ? 3u : 1u;
    std::vector<u8> got(want.size());
    internal::Fat32InvalidateFatCache(v);
    Commands c = Count([&] { EXPECT_EQ(Fat32ReadFile(v, &e, got.data(), got.size()), static_cast<i64>(got.size())); });
    Report("Fat32ReadFile", spc, got.size(), c);
    EXPECT_TRUE(got == want);
    // 16 runs of 64 KiB, plus the directory record it checks the entry against.
    EXPECT_TRUE(c.data <= 17u);
    EXPECT_TRUE(c.all <= 17u + fat);

    std::fill(got.begin(), got.end(), u8{0});
    internal::Fat32InvalidateFatCache(v);
    c = Count([&] { EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), got.size()), static_cast<i64>(got.size())); });
    Report("Fat32ReadAt", spc, got.size(), c);
    EXPECT_TRUE(got == want);
    EXPECT_TRUE(c.data <= 16u);
    EXPECT_TRUE(c.all <= 16u + fat);

    StreamSink sink;
    internal::Fat32InvalidateFatCache(v);
    c = Count([&] { EXPECT_TRUE(Fat32ReadFileStream(v, &e, &Collect, &sink)); });
    Report("ReadFileStream", spc, sink.bytes.size(), c);
    EXPECT_TRUE(sink.bytes == want);
    EXPECT_TRUE(sink.longest <= 4096u); // the callback contract (fat32.h)
    EXPECT_TRUE(c.data <= 16u);
    EXPECT_TRUE(c.all <= 16u + fat);

    // A syscall-sized read in the middle of the file is one command.
    c = Count([&] { EXPECT_EQ(Fat32ReadAt(v, &e, 512u * 1024u, got.data(), 65536u), i64{65536}); });
    EXPECT_EQ(c.data, u64{1});
    // A small one transfers only the sectors that hold it.
    c = Count([&] { EXPECT_EQ(Fat32ReadAt(v, &e, 300'000, got.data(), 2), i64{2}); });
    EXPECT_EQ(c.data, u64{1});
    EXPECT_EQ(c.longest, u64{1});
    EXPECT_TRUE(got[0] == want[300'000] && got[1] == want[300'001]);
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

// Every range of a fragmented file reads back exactly, with and without heap.
void FragmentedFilesReadBackExactly(u32 spc)
{
    const Volume* v = FreshVolume(kVolumeSectors, spc);
    REQUIRE(v != nullptr);
    std::mt19937 rng(spc);
    // Holes of 1..20 clusters between used ones.
    for (u32 c = 10; c < 3000u; c += 2u + static_cast<u32>(rng() % 20u))
        PokeFat(c, 0x0FFFFFFFu);
    internal::Fat32InvalidateFatCache(v);
    const std::vector<u8> want = Pattern(700'001, 9);
    REQUIRE(Fat32CreateAtPath(v, "FRAG.BIN", want.data(), want.size()) == static_cast<i64>(want.size()));
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "FRAG.BIN", &e));
    const std::vector<u32> chain = RawVolume(g_disk.media).Chain(e.first_cluster);
    u32 breaks = 0;
    for (std::size_t i = 1; i < chain.size(); ++i)
        breaks += chain[i] != chain[i - 1u] + 1u ? 1u : 0u;
    EXPECT_TRUE(breaks >= 1u);

    for (bool heap : {true, false})
    {
        g_disk.fail_kmalloc = !heap;
        std::vector<u8> got(want.size() + 100u, 0xEE);
        EXPECT_EQ(Fat32ReadFile(v, &e, got.data(), got.size()), static_cast<i64>(want.size()));
        EXPECT_TRUE(std::equal(want.begin(), want.end(), got.begin()));
        EXPECT_TRUE(std::all_of(got.begin() + static_cast<std::ptrdiff_t>(want.size()), got.end(),
                                [](u8 b) { return b == 0xEE; })); // nothing past the end
        StreamSink sink;
        EXPECT_TRUE(Fat32ReadFileStream(v, &e, &Collect, &sink));
        EXPECT_TRUE(sink.bytes == want);
        EXPECT_TRUE(sink.longest <= 4096u);
        for (u32 i = 0; i < 400u; ++i)
        {
            const std::size_t off = rng() % want.size();
            const std::size_t len = 1u + rng() % (i % 2u == 0u ? 5000u : 200'000u);
            const std::size_t n = std::min(len, want.size() - off);
            std::vector<u8> part(len + 1u, 0xEE);
            EXPECT_EQ(Fat32ReadAt(v, &e, off, part.data(), len), static_cast<i64>(n));
            EXPECT_TRUE(std::equal(part.begin(), part.begin() + static_cast<std::ptrdiff_t>(n),
                                   want.begin() + static_cast<std::ptrdiff_t>(off)));
            EXPECT_EQ(u32{part[n]}, 0xEEu);
        }
        EXPECT_EQ(Fat32ReadAt(v, &e, want.size(), got.data(), 10), i64{0});
    }
    g_disk.fail_kmalloc = false;
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

// The checks that were made per cluster still cover every cluster of a run.
void DamagedChainsAreCaughtInsideARun()
{
    const Volume* v = FreshVolume(kVolumeSectors, 8);
    REQUIRE(v != nullptr);
    const std::vector<u8> want = Pattern(40u * 4096u, 5);
    REQUIRE(Fat32CreateAtPath(v, "F.BIN", want.data(), want.size()) == static_cast<i64>(want.size()));
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "F.BIN", &e));
    const RawVolume raw(g_disk.media);
    const std::vector<u32> chain = raw.Chain(e.first_cluster);
    REQUIRE(chain.size() == 40u && chain[39] == chain[0] + 39u);
    std::vector<u8> got(want.size());

    // A free, reserved or bad link, or one past the volume, at any place.
    for (u32 at : {0u, 1u, 7u, 15u, 16u, 38u})
    {
        for (u32 bad : {0u, 1u, 0x0FFFFFF7u, raw.Clusters() + 2u})
        {
            PokeFat(chain[at], bad);
            internal::Fat32InvalidateFatCache(v);
            EXPECT_EQ(Fat32ReadFile(v, &e, got.data(), got.size()), i64{-1});
            EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), got.size()), i64{-1});
            StreamSink sink;
            EXPECT_FALSE(Fat32ReadFileStream(v, &e, &Collect, &sink));
            // What lies before the damage is still readable.
            const u64 before = u64(at + 1u) * 4096u;
            EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), before), static_cast<i64>(before));
            EXPECT_TRUE(std::equal(got.begin(), got.begin() + static_cast<std::ptrdiff_t>(before), want.begin()));
        }
        PokeFat(chain[at], chain[at + 1u]);
    }

    // A chain that ends early gives a short read of exactly its clusters.
    PokeFat(chain[20], 0x0FFFFFFFu);
    internal::Fat32InvalidateFatCache(v);
    EXPECT_EQ(Fat32ReadFile(v, &e, got.data(), got.size()), i64{21 * 4096});
    EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), got.size()), i64{21 * 4096});
    // A loop: bounded by the size, each lap reads the same clusters again.
    PokeFat(chain[20], chain[4]);
    internal::Fat32InvalidateFatCache(v);
    EXPECT_EQ(Fat32ReadFile(v, &e, got.data(), got.size()), static_cast<i64>(got.size()));
    EXPECT_TRUE(std::equal(got.begin(), got.begin() + 21 * 4096, want.begin()));
    EXPECT_TRUE(std::equal(got.begin() + 21 * 4096, got.begin() + 38 * 4096, want.begin() + 4 * 4096));
    PokeFat(chain[20], chain[21]);
    internal::Fat32InvalidateFatCache(v);

    // One bad sector fails the reads that need it, and no other.
    g_disk.fail_read_lba = raw.ClusterLba(chain[18]) + 3u;
    EXPECT_EQ(Fat32ReadFile(v, &e, got.data(), got.size()), i64{-1});
    EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), got.size()), i64{-1});
    EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), 18u * 4096u), i64{18 * 4096});
    EXPECT_EQ(Fat32ReadAt(v, &e, 19u * 4096u, got.data(), 21u * 4096u), i64{21 * 4096});
    EXPECT_TRUE(std::equal(got.begin(), got.begin() + 21 * 4096, want.begin() + 19 * 4096));
    // The same for a FAT sector: a neighbour that cannot be read is no reason
    // to fail a chain that does not use it.
    const u64 fat_lba = raw.reserved + (u64(chain[0]) * 4u) / 512u;
    REQUIRE((u64(chain[39]) * 4u) / 512u == (u64(chain[0]) * 4u) / 512u);
    g_disk.fail_read_lba = fat_lba + 1u;
    internal::Fat32InvalidateFatCache(v);
    EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), got.size()), static_cast<i64>(got.size()));
    EXPECT_TRUE(got == want);
    g_disk.fail_read_lba = fat_lba;
    internal::Fat32InvalidateFatCache(v);
    EXPECT_EQ(Fat32ReadAt(v, &e, 0, got.data(), got.size()), i64{-1});
    g_disk.fail_read_lba = ~u64{0};
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

struct Reentrant
{
    const Volume* v;
    std::vector<u8> bytes;
    bool ok = true;
};

// The trash copies a file like this: each chunk is written to another file.
bool AppendElsewhere(const u8* data, u64 len, void* ctx)
{
    auto* r = static_cast<Reentrant*>(ctx);
    const std::vector<u8> chunk(data, data + len);
    r->ok = r->ok && Fat32AppendAtPath(r->v, "COPY.BIN", chunk.data(), len) == static_cast<i64>(len);
    r->bytes.insert(r->bytes.end(), chunk.begin(), chunk.end());
    return r->ok;
}

void StreamCallbackMayUseTheVolume()
{
    const Volume* v = FreshVolume(kVolumeSectors, 8);
    REQUIRE(v != nullptr);
    const std::vector<u8> want = Pattern(150'000, 6);
    REQUIRE(Fat32CreateAtPath(v, "SRC.BIN", want.data(), want.size()) == static_cast<i64>(want.size()));
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "SRC.BIN", &e));
    for (bool heap : {true, false})
    {
        g_disk.fail_kmalloc = !heap;
        (void)Fat32DeleteAtPath(v, "COPY.BIN");
        REQUIRE(Fat32CreateAtPath(v, "COPY.BIN", nullptr, 0) == 0);
        Reentrant r{v, {}, true};
        EXPECT_TRUE(Fat32ReadFileStream(v, &e, &AppendElsewhere, &r));
        EXPECT_TRUE(r.ok);
        EXPECT_TRUE(r.bytes == want);
        DirEntry copy{};
        REQUIRE(Fat32LookupPath(v, "COPY.BIN", &copy));
        std::vector<u8> back(want.size());
        EXPECT_EQ(Fat32ReadFile(v, &copy, back.data(), back.size()), static_cast<i64>(back.size()));
        EXPECT_TRUE(back == want);
    }
    g_disk.fail_kmalloc = false;
    // A callback that stops ends the stream without an error.
    StreamSink sink;
    sink.stop_after = 8192;
    EXPECT_TRUE(Fat32ReadFileStream(v, &e, &Collect, &sink));
    EXPECT_EQ(sink.bytes.size(), std::size_t{8192});
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

} // namespace

int main()
{
    ContiguousFileTakesOneCommandPerRun(8);
    ContiguousFileTakesOneCommandPerRun(1);
    ContiguousFileTakesOneCommandPerRun(32);
    ContiguousFileTakesOneCommandPerRun(128);
    FragmentedFilesReadBackExactly(1);
    FragmentedFilesReadBackExactly(8);
    FragmentedFilesReadBackExactly(64);
    DamagedChainsAreCaughtInsideARun();
    StreamCallbackMayUseTheVolume();
    return ::duetos_host_test::finish_main("fat32_read_runs");
}

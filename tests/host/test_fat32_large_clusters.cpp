// FAT32 volumes with clusters over 4 KiB (kernel/fs/fat32*.cpp).
//
// Fat32Format picks 8, 16 or 32 KiB clusters above 8 GiB, but the mount path
// refused every cluster larger than the 4 KiB I/O scratch. The installer
// therefore formatted a disk over about 8.5 GiB and then stopped, with the
// old contents already gone.
//
// The disk is sparse (fat32_sparse_disk.h), so 16 GiB and larger volumes are
// formatted and mounted for real. Contents are checked against an independent
// reader of the on-disk format. Every transfer longer than the driver's
// scratch is refused and counted (g_disk.bad_transfers), and the scratch itself
// is a heap block of exactly kScratchBytes, so under ASan any copy past its end
// is a crash (inside the driver's own volume table it would go unnoticed).
//
// With an argument the test writes the image it built to that path:
//   test_fat32_large_clusters <image> <GiB>
// so fsck.fat and mtools can judge it.

#include "fat32_sparse_disk.h"
#include "fs/system_volume.h"
#include "host_test_helper.h"

#include <algorithm>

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
using fat32_sparse::g_disk;
using fat32_sparse::RawList;
using fat32_sparse::RawRecord;
using fat32_sparse::RawVolume;

constexpr u64 kGiB = 1024ull * 1024ull * 1024ull / 512ull; // sectors

// Stop the current test on a failed precondition (counted as a failure).
#define REQUIRE(cond)                                                                                                  \
    do                                                                                                                 \
    {                                                                                                                  \
        if (!(cond))                                                                                                   \
        {                                                                                                              \
            EXPECT_TRUE(cond);                                                                                         \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

std::vector<u8> Pattern(std::size_t n, u32 seed)
{
    std::vector<u8> v(n);
    u32 x = seed * 2654435761u + 12345u;
    for (std::size_t i = 0; i < n; ++i)
    {
        x = x * 1664525u + 1013904223u;
        v[i] = static_cast<u8>(x >> 24);
    }
    return v;
}

const Volume* Mount()
{
    (void)Fat32ForgetVolume(0);
    u32 idx = 99u;
    return Fat32Probe(0, &idx) ? Fat32Volume(idx) : nullptr;
}

// Rewrite the sectors-per-cluster byte of a freshly formatted, still empty
// volume. The FAT stays larger than needed, which the format allows.
void PatchSectorsPerCluster(u32 spc)
{
    for (u64 lba : {u64{0}, u64{6}})
    {
        u8 b[512];
        fat32_sparse::LoadSector(g_disk.media, lba, b);
        b[13] = static_cast<u8>(spc);
        fat32_sparse::StoreSector(g_disk.media, lba, b);
    }
}

const RawRecord* Find(const std::vector<RawRecord>& list, const char* name)
{
    for (const RawRecord& r : list)
    {
        if (r.name == name)
            return &r;
    }
    return nullptr;
}

// The file's bytes as the media holds them.
std::vector<u8> RawFile(const char* root_name)
{
    const RawVolume raw(g_disk.media);
    const std::vector<RawRecord> root = RawList(raw, raw.root);
    const RawRecord* r = Find(root, root_name);
    if (r == nullptr)
        return {};
    std::vector<u8> bytes = r->first >= 2 ? raw.ReadChain(r->first) : std::vector<u8>{};
    if (bytes.size() < r->size)
        return {};
    // A file owns exactly the clusters its size needs.
    EXPECT_EQ(bytes.size(), (std::size_t(r->size) + raw.ClusterBytes() - 1u) / raw.ClusterBytes() * raw.ClusterBytes());
    bytes.resize(r->size);
    return bytes;
}

std::vector<u8> DriverFile(const Volume* v, const char* path)
{
    DirEntry e{};
    if (!Fat32LookupPath(v, path, &e))
        return {};
    std::vector<u8> out(e.size_bytes);
    if (!out.empty() && Fat32ReadFile(v, &e, out.data(), out.size()) != static_cast<i64>(out.size()))
        return {};
    return out;
}

bool CollectChunk(const u8* data, u64 len, void* ctx)
{
    auto* out = static_cast<std::vector<u8>*>(ctx);
    out->insert(out->end(), data, data + len);
    return true;
}

// Create, read (all three read paths), overwrite, append, shrink and delete
// files whose sizes and offsets straddle sectors, 4 KiB pieces and clusters.
void RoundTrip(const Volume* v)
{
    const u32 cb = v->sectors_per_cluster * v->bytes_per_sector;
    const RawVolume raw(g_disk.media);
    const u32 allocated_before = raw.AllocatedClusters();

    const std::size_t sizes[] = {1, 511, 512, 4095, 4096, 4097, cb - 1u, cb, cb + 1u, 3u * cb + 777u};
    u32 seed = 1;
    for (std::size_t n : sizes)
    {
        const std::vector<u8> want = Pattern(n, seed++);
        EXPECT_EQ(Fat32CreateAtPath(v, "FILE.BIN", want.data(), n), static_cast<i64>(n));
        EXPECT_TRUE(RawFile("FILE.BIN") == want);
        EXPECT_TRUE(DriverFile(v, "FILE.BIN") == want);
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "FILE.BIN", &e));
        std::vector<u8> streamed;
        EXPECT_TRUE(Fat32ReadFileStream(v, &e, &CollectChunk, &streamed));
        EXPECT_TRUE(streamed == want);
        EXPECT_TRUE(Fat32DeleteAtPath(v, "FILE.BIN"));
    }
    EXPECT_EQ(RawVolume(g_disk.media).AllocatedClusters(), allocated_before);

    // The slack of a new file's last cluster is zero, not old disk content.
    {
        const std::vector<u8> dirty = Pattern(cb, 90);
        EXPECT_EQ(Fat32CreateAtPath(v, "DIRTY.BIN", dirty.data(), dirty.size()), static_cast<i64>(dirty.size()));
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "DIRTY.BIN", &e));
        EXPECT_TRUE(Fat32DeleteAtPath(v, "DIRTY.BIN"));
        *internal::VolumeAllocRover(v) = e.first_cluster; // take the same cluster again
        const u8 one = 0x77;
        EXPECT_EQ(Fat32CreateAtPath(v, "SLACK.BIN", &one, 1), i64{1});
        DirEntry s{};
        REQUIRE(Fat32LookupPath(v, "SLACK.BIN", &s));
        EXPECT_EQ(s.first_cluster, e.first_cluster);
        const std::vector<u8> cluster = RawVolume(g_disk.media).ReadChain(s.first_cluster);
        REQUIRE(cluster.size() == cb);
        EXPECT_EQ(u32{cluster[0]}, 0x77u);
        EXPECT_TRUE(std::all_of(cluster.begin() + 1, cluster.end(), [](u8 b) { return b == 0; }));
        EXPECT_TRUE(Fat32DeleteAtPath(v, "SLACK.BIN"));
    }

    // Grow one file by appends of awkward lengths; compare with a model.
    std::vector<u8> model;
    EXPECT_EQ(Fat32CreateAtPath(v, "GROW.BIN", nullptr, 0), i64{0});
    const std::size_t steps[] = {1, 700, 4096, 3395, 1, cb, cb - 5u, 9000, 5, 2u * cb + 3u};
    for (std::size_t n : steps)
    {
        const std::vector<u8> add = Pattern(n, seed++);
        EXPECT_EQ(Fat32AppendAtPath(v, "GROW.BIN", add.data(), n), static_cast<i64>(n));
        model.insert(model.end(), add.begin(), add.end());
    }
    EXPECT_TRUE(RawFile("GROW.BIN") == model);

    // Overwrite inside it, across piece and cluster borders.
    const std::pair<std::size_t, std::size_t> spans[] = {
        {0, 1},
        {4095, 2},
        {511, 514},
        {4096, 4096},
        {cb - 1u, 2},
        {cb - 100u, 5000},
        {1000, cb + 9000u},
        {2u * cb + 17u, 8192},
        {model.size() - 3u, 3},
    };
    for (const auto& [off, n] : spans)
    {
        const std::vector<u8> put = Pattern(n, seed++);
        DirEntry e{};
        REQUIRE(Fat32LookupPath(v, "GROW.BIN", &e));
        EXPECT_EQ(Fat32WriteInPlace(v, &e, off, put.data(), n), static_cast<i64>(n));
        std::copy(put.begin(), put.end(), model.begin() + static_cast<std::ptrdiff_t>(off));
        EXPECT_TRUE(RawFile("GROW.BIN") == model);
        std::vector<u8> got(n + 40u);
        const std::size_t from = off < 20u ? 0u : off - 20u;
        const std::size_t len = std::min(got.size(), model.size() - from);
        EXPECT_EQ(Fat32ReadAt(v, &e, from, got.data(), len), static_cast<i64>(len));
        EXPECT_TRUE(std::equal(got.begin(), got.begin() + static_cast<std::ptrdiff_t>(len),
                               model.begin() + static_cast<std::ptrdiff_t>(from)));
    }

    // Fat32WriteAtPath: overwrite and extend in one call.
    {
        const std::vector<u8> put = Pattern(cb + 6000u, seed++);
        const std::size_t off = model.size() - 1234u;
        EXPECT_EQ(Fat32WriteAtPath(v, "GROW.BIN", off, put.data(), put.size()), static_cast<i64>(put.size()));
        model.resize(off);
        model.insert(model.end(), put.begin(), put.end());
        EXPECT_TRUE(RawFile("GROW.BIN") == model);
    }

    // Shrink to inside a cluster, to a cluster border, and grow back (zeros).
    for (std::size_t n : {std::size_t{2u * cb + 5000u}, std::size_t{2u * cb}, std::size_t{4097}})
    {
        EXPECT_EQ(Fat32TruncateAtPath(v, "GROW.BIN", n), static_cast<i64>(n));
        model.resize(n);
        EXPECT_TRUE(RawFile("GROW.BIN") == model);
    }
    EXPECT_EQ(Fat32TruncateAtPath(v, "GROW.BIN", cb + 4500u), static_cast<i64>(cb + 4500u));
    model.resize(4097);
    model.resize(cb + 4500u, 0);
    EXPECT_TRUE(DriverFile(v, "GROW.BIN") == model);
    EXPECT_TRUE(Fat32DeleteAtPath(v, "GROW.BIN"));
    EXPECT_EQ(RawVolume(g_disk.media).AllocatedClusters(), allocated_before);
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

// A directory whose records run past the first 4 KiB of its cluster: every
// lookup, listing and mutation must see the later pieces.
void WideDirectory(const Volume* v)
{
    constexpr u32 kFiles = 300; // 2 slots each: 19 KiB of records
    REQUIRE(Fat32MkdirAtPath(v, "WIDE"));
    for (u32 i = 0; i < kFiles; ++i)
    {
        const std::string path = "WIDE/file" + std::to_string(i) + ".txt";
        EXPECT_EQ(Fat32CreateAtPath(v, path.c_str(), "x", 1), i64{1});
    }
    DirEntry dir{};
    REQUIRE(Fat32LookupPath(v, "WIDE", &dir));
    std::vector<DirEntry> list(kFiles + 8u);
    u32 n = 0;
    EXPECT_TRUE(Fat32ListDirByClusterChecked(v, dir.first_cluster, list.data(), static_cast<u32>(list.size()), &n));
    EXPECT_EQ(n, kFiles);
    // The windowed listing resumes inside a cluster.
    u32 seen = 0;
    u64 slot = 0;
    bool end = false;
    while (!end)
    {
        DirEntry win[7];
        const i64 got = Fat32ListDirWindow(v, dir.first_cluster, slot, win, 7, &slot, &end);
        REQUIRE(got >= 0);
        for (i64 k = 0; k < got; ++k)
            EXPECT_TRUE(std::string(win[k].name) == "file" + std::to_string(seen + static_cast<u32>(k)) + ".txt");
        seen += static_cast<u32>(got);
        REQUIRE(seen <= kFiles);
    }
    EXPECT_EQ(seen, kFiles);
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "WIDE/file299.txt", &e));
    EXPECT_TRUE(Fat32RenameAtPath(v, "WIDE/file299.txt", "WIDE/renamed.txt"));
    EXPECT_FALSE(Fat32LookupPath(v, "WIDE/file299.txt", &e));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "WIDE/renamed.txt"));
    EXPECT_FALSE(Fat32RmdirAtPath(v, "WIDE")); // still 299 files

    // The strict root lookup behind the sealed files, past the root's first 4 KiB.
    for (u32 i = 0; i < 160; ++i)
    {
        char name[16];
        std::snprintf(name, sizeof(name), "R%05u.DAT", i);
        EXPECT_EQ(Fat32CreateAtPath(v, name, "r", 1), i64{1});
    }
    DirEntry r{};
    EXPECT_TRUE(fs::SystemVolumeLookupRootFile(v, "R00159.DAT", &r) == fs::SystemFileLookup::Found);
    EXPECT_TRUE(fs::SystemVolumeLookupRootFile(v, "NOPE.DAT", &r) == fs::SystemFileLookup::Absent);
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

void FormatAndUse(u64 sectors, u32 want_spc, u32 patch_spc = 0)
{
    std::printf("volume %llu MiB, %u sectors per cluster\n", static_cast<unsigned long long>(sectors / 2048u),
                patch_spc != 0 ? patch_spc : want_spc);
    fat32_sparse::ResetDisk(sectors);
    REQUIRE(Fat32Format(0, sectors));
    EXPECT_EQ(RawVolume(g_disk.media).spc, want_spc);
    if (patch_spc != 0)
        PatchSectorsPerCluster(patch_spc);
    const Volume* v = Mount();
    REQUIRE(v != nullptr); // the bug: "BPB failed ValidateGeometry"
    RoundTrip(v);
    WideDirectory(v);
    // The volume survives an unmount and mounts clean.
    g_disk.log.clear();
    v = Mount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "WIDE/file298.txt", &e));
    EXPECT_TRUE(g_disk.log.empty());
}

// The FAT limit is 2 MiB per directory (65536 records). A full directory of
// that size must refuse to grow: one cluster more and every walk of it fails,
// so all its files would become unreachable.
void FullDirectoryNeverGrowsPastTheLimit(u32 spc)
{
    const u64 sectors = 16u * kGiB;
    fat32_sparse::ResetDisk(sectors);
    REQUIRE(Fat32Format(0, sectors));
    PatchSectorsPerCluster(spc);
    const Volume* v = Mount();
    REQUIRE(v != nullptr);
    REQUIRE(Fat32MkdirAtPath(v, "BIG"));
    DirEntry dir{};
    REQUIRE(Fat32LookupPath(v, "BIG", &dir));
    (void)Fat32ForgetVolume(0);

    // Plant the records and the chain: 2 MiB / cluster size clusters.
    const RawVolume raw(g_disk.media);
    const u32 clusters = 2u * 1024u * 1024u / raw.ClusterBytes();
    constexpr u32 kBase = 5000;
    const auto set_fat = [&](u32 c, u32 value)
    {
        for (u32 copy = 0; copy < raw.num_fats; ++copy)
        {
            u8 b[512];
            const u64 lba = raw.reserved + u64(copy) * raw.fat_size + (u64(c) * 4u) / 512u;
            fat32_sparse::LoadSector(g_disk.media, lba, b);
            fat32_sparse::PutLe(b + (c * 4u) % 512u, value, 4);
            fat32_sparse::StoreSector(g_disk.media, lba, b);
        }
    };
    u32 serial = 0;
    for (u32 i = 0; i < clusters; ++i)
    {
        const u32 c = i == 0 ? dir.first_cluster : kBase + i;
        set_fat(c, i + 1u == clusters ? 0x0FFFFFFFu : kBase + i + 1u);
        for (u32 s = 0; s < raw.spc; ++s)
        {
            u8 b[512];
            fat32_sparse::LoadSector(g_disk.media, raw.ClusterLba(c) + s, b);
            for (u32 off = (i == 0 && s == 0) ? 64u : 0u; off < 512u; off += 32u)
            {
                std::memset(b + off, 0, 32);
                char name[12];
                std::snprintf(name, sizeof(name), "F%07uBIN", serial++);
                std::memcpy(b + off, name, 11);
                b[off + 11] = 0x20;
            }
            fat32_sparse::StoreSector(g_disk.media, raw.ClusterLba(c) + s, b);
        }
    }
    EXPECT_EQ(serial, 65534u);

    v = Mount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    EXPECT_TRUE(Fat32LookupPath(v, "BIG/F0065533.BIN", &e));
    EXPECT_TRUE(Fat32CreateAtPath(v, "BIG/ONEMORE.BIN", "x", 1) < 0);
    EXPECT_FALSE(Fat32MkdirAtPath(v, "BIG/ONEDIR"));
    internal::Fat32InvalidatePathCache(v);
    EXPECT_TRUE(Fat32LookupPath(v, "BIG/F0065533.BIN", &e));
    EXPECT_TRUE(Fat32LookupPath(v, "BIG/F0000000.BIN", &e));
    EXPECT_EQ(RawVolume(g_disk.media).Chain(dir.first_cluster).size(), std::size_t{clusters});
    // A freed slot is still usable (create looks for one in the first 64
    // clusters of a directory).
    EXPECT_TRUE(Fat32DeleteAtPath(v, "BIG/F0000000.BIN"));
    EXPECT_EQ(Fat32CreateAtPath(v, "BIG/ONEMORE.BIN", "x", 1), i64{1});
}

// A create that needs a cluster to grow its directory reports a full volume as
// NoSpace, whatever the cluster size: programs see "disk full", not an I/O error.
void FullVolumeSaysNoSpace(u32 spc)
{
    fat32_sparse::ResetDisk(8u * kGiB);
    REQUIRE(Fat32Format(0, g_disk.sectors));
    PatchSectorsPerCluster(spc);
    const Volume* v = Mount();
    REQUIRE(v != nullptr);
    REQUIRE(Fat32MkdirAtPath(v, "FULL"));
    REQUIRE(Fat32CreateAtPath(v, "ONE.BIN", "x", 1) == 1); // owns the cluster freed below
    DirEntry dir{};
    REQUIRE(Fat32LookupPath(v, "FULL", &dir));
    (void)Fat32ForgetVolume(0);

    // Fill the directory's only cluster with empty files, then mark every free
    // cluster of the volume as used.
    const RawVolume raw(g_disk.media);
    u32 serial = 0;
    u8 b[512];
    for (u32 s = 0; s < raw.spc; ++s)
    {
        fat32_sparse::LoadSector(g_disk.media, raw.ClusterLba(dir.first_cluster) + s, b);
        for (u32 off = s == 0 ? 64u : 0u; off < 512u; off += 32u)
        {
            std::memset(b + off, 0, 32);
            char name[12];
            std::snprintf(name, sizeof(name), "F%07uBIN", serial++);
            std::memcpy(b + off, name, 11);
            b[off + 11] = 0x20;
        }
        fat32_sparse::StoreSector(g_disk.media, raw.ClusterLba(dir.first_cluster) + s, b);
    }
    for (u64 lba = 0; lba < u64(raw.num_fats) * raw.fat_size; ++lba)
    {
        fat32_sparse::LoadSector(g_disk.media, raw.reserved + lba, b);
        for (u32 off = 0; off < 512u; off += 4u)
        {
            const u8* const p = b + off;
            if ((p[0] | p[1] | p[2] | (p[3] & 0x0F)) == 0)
                fat32_sparse::PutLe(b + off, 0x0FFFFFFFu, 4);
        }
        fat32_sparse::StoreSector(g_disk.media, raw.reserved + lba, b);
    }

    v = Mount();
    REQUIRE(v != nullptr);
    DirEntry e{};
    EXPECT_TRUE(Fat32CreateEmptyAtPath(v, "FULL/NEW.TXT", &e) == Fat32CreateStatus::NoSpace);
    // One free cluster is enough: the full volume was the only reason.
    EXPECT_TRUE(Fat32DeleteAtPath(v, "ONE.BIN"));
    EXPECT_TRUE(Fat32CreateEmptyAtPath(v, "FULL/NEW.TXT", &e) == Fat32CreateStatus::Created);
}

// Whatever Fat32Format accepts, the driver can mount; what it cannot mount is
// refused before the first write.
void FormatAcceptsOnlyWhatMounts()
{
    for (u64 mib : {u64{33}, u64{260}, u64{261}, u64{8192}, u64{8193}, u64{16385}, u64{32769}, u64{2u * 1024u * 1024u},
                    u64{3u * 1024u * 1024u}})
    {
        const u64 sectors = mib * 2048u;
        fat32_sparse::ResetDisk(sectors);
        const bool formatted = Fat32Format(0, sectors);
        EXPECT_TRUE(formatted);
        EXPECT_TRUE(!formatted || Mount() != nullptr);
    }
    // 4096-byte logical sectors: the formatter lays out 512-byte sectors only.
    fat32_sparse::ResetDisk(16u * kGiB);
    g_disk.sector_bytes = 4096u;
    EXPECT_FALSE(Fat32Format(0, 2u * kGiB));
    EXPECT_EQ(g_disk.write_calls, u64{0});
}

u8* HeapScratch(const Volume*)
{
    static u8* const buf = static_cast<u8*>(std::malloc(internal::kScratchBytes));
    return buf;
}

int DumpFor(const char* path, u64 gib)
{
    fat32_sparse::ResetDisk(gib * kGiB);
    if (!Fat32Format(0, g_disk.sectors))
        return 2;
    const Volume* v = Mount();
    if (v == nullptr)
        return 3;
    const std::vector<u8> data = Pattern(200'000, 7);
    WideDirectory(v);
    const bool ok = Fat32CreateAtPath(v, "BIG.BIN", data.data(), data.size()) == static_cast<i64>(data.size()) &&
                    Fat32CreateAtPath(v, "WIDE/A long name.bin", data.data(), 70'001) == 70'001 &&
                    Fat32MkdirAtPath(v, "WIDE/Sub folder");
    (void)Fat32ForgetVolume(0); // unmount: marks the volume clean
    if (!ok || !fat32_sparse::DumpImage(path))
        return 4;
    return ::duetos_host_test::finish_main("fat32_large_clusters (image)");
}

// HUGE.BIN has `size` bytes in one run of adjacent clusters. The clusters are
// all zero, which the sparse disk does not store, so 4 GiB files are cheap.
void ExpectOneRun(const Volume* v, u32 size)
{
    const u64 cb = u64(v->sectors_per_cluster) * v->bytes_per_sector;
    DirEntry e{};
    REQUIRE(Fat32LookupPath(v, "HUGE.BIN", &e));
    EXPECT_EQ(e.size_bytes, size);
    const std::vector<u32> chain = RawVolume(g_disk.media).Chain(e.first_cluster);
    REQUIRE(!chain.empty());
    EXPECT_EQ(chain.size(), static_cast<std::size_t>((size + cb - 1u) / cb));
    EXPECT_EQ(chain.back() - chain.front(), static_cast<u32>(chain.size() - 1u));
    u8 tail[5] = {1, 1, 1, 1, 1};
    const std::size_t n = size < sizeof(tail) ? size : sizeof(tail);
    EXPECT_EQ(Fat32ReadAt(v, &e, size - n, tail, n), static_cast<i64>(n));
    EXPECT_TRUE(std::all_of(tail, tail + n, [](u8 b) { return b == 0; }));
}

// Rewrite the size in HUGE.BIN's record, keeping its chain.
const Volume* ShrinkRecordOnly(u32 size)
{
    (void)Fat32ForgetVolume(0);
    const RawVolume raw(g_disk.media);
    u8 b[512];
    fat32_sparse::LoadSector(g_disk.media, raw.ClusterLba(raw.root), b);
    for (u32 off = 0; off < 512u; off += 32u)
    {
        if (std::memcmp(b + off, "HUGE    BIN", 11) == 0)
            fat32_sparse::PutLe(b + off + 28, size, 4);
    }
    fat32_sparse::StoreSector(g_disk.media, raw.ClusterLba(raw.root), b);
    return Mount();
}

// A new file takes adjacent clusters on an empty volume; with 64 KiB clusters a
// file close to 4 GiB is a run of exactly 2^32 bytes.
void GrowCloseToFourGiB()
{
    for (u32 size : {0x40000000u, 0x40000001u, 0xFFFF0000u, 0xFFFF0001u, 0xFFFFFFFFu})
    {
        std::printf("grow to 0x%x\n", size);
        fat32_sparse::ResetDisk(5u * kGiB);
        REQUIRE(Fat32Format(0, g_disk.sectors));
        PatchSectorsPerCluster(128);
        const Volume* v = Mount();
        REQUIRE(v != nullptr);
        REQUIRE(Fat32CreateAtPath(v, "HUGE.BIN", nullptr, 0) == 0);
        EXPECT_EQ(Fat32TruncateAtPath(v, "HUGE.BIN", size), static_cast<i64>(size));
        ExpectOneRun(v, size);
    }
    // The same run already in the file's chain, to be filled in place (a chain
    // longer than the size, as a cut append leaves it).
    const Volume* v = ShrinkRecordOnly(1);
    REQUIRE(v != nullptr);
    EXPECT_EQ(Fat32TruncateAtPath(v, "HUGE.BIN", 0xFFFFFFFFu), i64{0xFFFFFFFF});
    ExpectOneRun(v, 0xFFFFFFFFu);
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}

// With 512-byte clusters the run cap is only 8 MiB: a longer file is several
// runs on the way in, on the way out and when it is overwritten in place.
void RunsLongerThanTheCap()
{
    fat32_sparse::ResetDisk(64u * 2048u);
    REQUIRE(Fat32Format(0, g_disk.sectors));
    PatchSectorsPerCluster(1);
    const Volume* v = Mount();
    REQUIRE(v != nullptr);
    for (std::size_t n : {std::size_t{16384u * 512u}, std::size_t{16384u * 512u + 1u}, std::size_t{40000u * 512u + 7u}})
    {
        const std::vector<u8> first = Pattern(n, 11);
        const std::vector<u8> second = Pattern(n, 12);
        EXPECT_EQ(Fat32CreateAtPath(v, "RUNS.BIN", first.data(), n), static_cast<i64>(n));
        EXPECT_TRUE(RawFile("RUNS.BIN") == first);
        EXPECT_EQ(Fat32WriteAtPath(v, "RUNS.BIN", 0, second.data(), n), static_cast<i64>(n));
        EXPECT_TRUE(RawFile("RUNS.BIN") == second);
        EXPECT_TRUE(DriverFile(v, "RUNS.BIN") == second);
        EXPECT_TRUE(Fat32DeleteAtPath(v, "RUNS.BIN"));
    }
    EXPECT_EQ(g_disk.bad_transfers, 0u);
}
} // namespace

int main(int argc, char** argv)
{
    internal::g_host_volume_ops.scratch = &HeapScratch;
    if (argc == 3)
        return DumpFor(argv[1], static_cast<u64>(std::atoi(argv[2])));
    FormatAndUse(4u * kGiB, 8);        // 4 KiB clusters: the size that always worked
    FormatAndUse(16u * kGiB, 16);      // 8 KiB
    FormatAndUse(20u * kGiB, 32);      // 16 KiB: the installer smoke's disk
    FormatAndUse(64u * kGiB, 64);      // 32 KiB
    FormatAndUse(64u * kGiB, 64, 128); // 64 KiB, as another OS may format it
    FullDirectoryNeverGrowsPastTheLimit(16);
    FullDirectoryNeverGrowsPastTheLimit(64);
    FullDirectoryNeverGrowsPastTheLimit(128);
    for (u32 spc : {8u, 16u, 64u, 128u})
        FullVolumeSaysNoSpace(spc);
    FormatAcceptsOnlyWhatMounts();
    GrowCloseToFourGiB();
    RunsLongerThanTheCap();
    return ::duetos_host_test::finish_main("fat32_large_clusters");
}

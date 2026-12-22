#pragma once

// Sparse fake block device plus the kernel stubs a FAT32 host test links
// against the real fat32*.cpp. It DEFINES the block-layer, allocator and log
// functions, so include it from exactly one translation unit per test target.
//
//   - Any size: absent sectors read as zeros, so a 16 GiB disk costs only the
//     sectors a test writes.
//   - Every transfer is checked: the driver stages its I/O through its
//     kScratchBytes scratch, or through one KMalloc block of at most
//     kMaxTransferBytes. A longer transfer, or one over 4 KiB that is not
//     inside a live KMalloc block (caller memory, or past the end of the
//     scratch), is refused and counted in `bad_transfers`.
//   - Every write is journalled with the flush epoch it was issued in, so a
//     test can rebuild what a power cut leaves behind (PowerCutImages).

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <array>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace fat32_sparse
{

using duetos::i32;
using duetos::u32;
using duetos::u64;
using duetos::u8;

inline constexpr u32 kSectorBytes = 512u;
// Longest single command the driver may issue (the block layer's bounce chunk
// and the NVMe staging buffer are this long).
inline constexpr u64 kMaxTransferBytes = 64u * 1024u;
using Sector = std::array<u8, kSectorBytes>;
using Media = std::unordered_map<u64, Sector>;

struct JournalWrite
{
    u64 lba;
    u32 epoch; // number of flushes issued before this write
    Sector data;
};

struct Disk
{
    u64 sectors = 0;
    u32 sector_bytes = kSectorBytes; // what the device reports (512 for every real test)
    u32 generation = 1;
    bool writable = true;
    Media media;
    u32 epoch = 0;
    bool journal_on = false;
    std::vector<JournalWrite> journal;
    u64 read_calls = 0;
    u64 write_calls = 0;
    u64 sectors_written = 0;
    bool trace_on = false; // record every read command as (lba, sectors)
    std::vector<std::pair<u64, u32>> read_trace;
    u64 fail_read_lba = ~u64{0}; // every read that covers this sector fails
    u32 fail_read_at = 0;        // the n-th read from now fails (0 = none)
    bool fail_kmalloc = false;   // KMalloc returns nullptr
    u32 bad_transfers = 0;
    std::string log;               // every WARN / ERROR line, newline separated
    u32 fail_flush_at = 0;         // the n-th flush from now fails (0 = none)
    u32 fail_write_at = 0;         // the n-th write from now reports an error (0 = none)
    bool fail_write_lands = false; // ... but reaches the media all the same (a lost completion)
};

inline Disk g_disk;

inline void StoreSector(Media& m, u64 lba, const u8* data)
{
    // memcmp, not a byte loop: a test writes gigabytes of zeros, under the sanitizers too.
    static constexpr Sector kZero{};
    if (std::memcmp(data, kZero.data(), kSectorBytes) == 0)
    {
        m.erase(lba);
        return;
    }
    std::memcpy(m[lba].data(), data, kSectorBytes);
}

inline void LoadSector(const Media& m, u64 lba, u8* out)
{
    const auto it = m.find(lba);
    if (it == m.end())
        std::memset(out, 0, kSectorBytes);
    else
        std::memcpy(out, it->second.data(), kSectorBytes);
}

// Blank disk of `sectors` sectors under a new device generation.
inline void ResetDisk(u64 sectors)
{
    const u32 gen = g_disk.generation + 1u;
    g_disk = Disk{};
    g_disk.sectors = sectors;
    g_disk.generation = gen;
}

inline u32 Le(const u8* p, u32 n)
{
    u32 v = 0;
    for (u32 i = 0; i < n; ++i)
        v |= static_cast<u32>(p[i]) << (8u * i);
    return v;
}

inline void PutLe(u8* p, u32 v, u32 n)
{
    for (u32 i = 0; i < n; ++i)
        p[i] = static_cast<u8>(v >> (8u * i));
}

// An independent reader of the on-disk format: the tests check the driver
// against this, never against the driver's own read path.
struct RawVolume
{
    const Media* media = nullptr;
    u32 spc = 0;
    u32 reserved = 0;
    u32 num_fats = 0;
    u32 fat_size = 0;
    u32 total = 0;
    u32 root = 0;
    u64 data_start = 0;

    explicit RawVolume(const Media& m) : media(&m)
    {
        u8 b[kSectorBytes];
        LoadSector(m, 0, b);
        spc = b[13];
        reserved = Le(b + 14, 2);
        num_fats = b[16];
        total = Le(b + 32, 4);
        fat_size = Le(b + 36, 4);
        root = Le(b + 44, 4);
        data_start = u64(reserved) + u64(num_fats) * fat_size;
    }
    u32 ClusterBytes() const { return spc * kSectorBytes; }
    u32 Clusters() const { return spc == 0 ? 0u : static_cast<u32>((total - data_start) / spc); }
    u64 ClusterLba(u32 c) const { return data_start + u64(c - 2u) * spc; }
    u32 Fat(u32 c, u32 copy = 0) const
    {
        u8 b[kSectorBytes];
        LoadSector(*media, reserved + u64(copy) * fat_size + (u64(c) * 4u) / kSectorBytes, b);
        return Le(b + (c * 4u) % kSectorBytes, 4) & 0x0FFFFFFFu;
    }
    bool CleanBit(u32 copy = 0) const
    {
        u8 b[kSectorBytes];
        LoadSector(*media, reserved + u64(copy) * fat_size, b);
        return (Le(b + 4, 4) & 0x08000000u) != 0;
    }
    // The chain from `first`; empty on a broken or cyclic chain.
    std::vector<u32> Chain(u32 first) const
    {
        std::vector<u32> out;
        for (u32 c = first; c >= 2u && c < 0x0FFFFFF7u;)
        {
            out.push_back(c);
            if (out.size() > 1'000'000u || c >= Clusters() + 2u)
                return {};
            const u32 next = Fat(c);
            if (next >= 0x0FFFFFF8u)
                return out;
            c = next;
        }
        return {};
    }
    std::vector<u8> ReadChain(u32 first) const
    {
        std::vector<u8> out;
        for (u32 c : Chain(first))
        {
            const std::size_t at = out.size();
            out.resize(at + ClusterBytes());
            for (u32 s = 0; s < spc; ++s)
                LoadSector(*media, ClusterLba(c) + s, out.data() + at + std::size_t(s) * kSectorBytes);
        }
        return out;
    }
    // Allocated entries in the first FAT copy (cluster 2 up).
    u32 AllocatedClusters() const
    {
        u32 n = 0;
        for (const auto& [lba, sec] : *media)
        {
            if (lba < reserved || lba >= u64(reserved) + fat_size)
                continue;
            for (u32 off = 0; off < kSectorBytes; off += 4)
            {
                const u64 c = (lba - reserved) * (kSectorBytes / 4u) + off / 4u;
                if (c >= 2u && c < u64(Clusters()) + 2u && (Le(sec.data() + off, 4) & 0x0FFFFFFFu) != 0)
                    ++n;
            }
        }
        return n;
    }
};

struct RawRecord
{
    std::string name; // long name when its run is valid, else the 8.3 name
    u8 attr = 0;
    u32 first = 0;
    u32 size = 0;
    std::array<u8, 32> raw{};
};

inline u8 SfnSum(const u8* sfn)
{
    u8 sum = 0;
    for (u32 i = 0; i < 11; ++i)
        sum = static_cast<u8>(((sum & 1u) << 7) + (sum >> 1) + sfn[i]);
    return sum;
}

// Live records of the directory whose chain starts at `first` (dots included).
inline std::vector<RawRecord> RawList(const RawVolume& v, u32 first)
{
    std::vector<RawRecord> out;
    const std::vector<u8> bytes = v.ReadChain(first);
    static constexpr u32 kOffs[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    std::string pending;
    int pending_sum = -1;
    for (std::size_t off = 0; off + 32u <= bytes.size(); off += 32u)
    {
        const u8* e = bytes.data() + off;
        if (e[0] == 0x00)
            break;
        if (e[0] == 0xE5)
        {
            pending_sum = -1;
            continue;
        }
        if (e[11] == 0x0F)
        {
            if ((e[0] & 0x40u) != 0)
            {
                pending.clear();
                pending_sum = e[13];
            }
            std::string piece;
            for (u32 o : kOffs)
            {
                if (e[o] == 0 && e[o + 1u] == 0)
                    break;
                piece.push_back(static_cast<char>(e[o]));
            }
            if (pending_sum == e[13])
                pending = piece + pending;
            continue;
        }
        RawRecord r;
        std::memcpy(r.raw.data(), e, 32);
        if (pending_sum == SfnSum(e))
        {
            r.name = pending;
        }
        else
        {
            for (u32 i = 0; i < 8 && e[i] != ' '; ++i)
                r.name.push_back(static_cast<char>(e[i]));
            if (e[8] != ' ')
                r.name.push_back('.');
            for (u32 i = 8; i < 11 && e[i] != ' '; ++i)
                r.name.push_back(static_cast<char>(e[i]));
        }
        pending_sum = -1;
        r.attr = e[11];
        r.first = (Le(e + 26, 2) | (Le(e + 20, 2) << 16)) & 0x0FFFFFFFu;
        r.size = Le(e + 28, 4);
        if ((r.attr & 0x08u) == 0)
            out.push_back(r);
    }
    return out;
}

// A small read-only file system check, independent of the driver.
struct RawCheck
{
    std::vector<std::string> errors;            // broken chains, cross-links, bad dot records, duplicate names
    u32 lost = 0;                               // allocated clusters no record reaches
    std::map<std::string, std::string> entries; // path -> "d" or the file contents

    bool Sound() const { return errors.empty() && lost == 0; }
    std::string Text() const
    {
        std::string out;
        for (const std::string& e : errors)
            out += e + "; ";
        return out + "lost clusters " + std::to_string(lost);
    }
};

inline RawCheck CheckVolume(const Media& media)
{
    RawCheck out;
    const RawVolume v(media);
    std::map<u32, std::string> owner; // cluster -> path
    const auto claim = [&](u32 first, const std::string& path)
    {
        const std::vector<u32> chain = v.Chain(first);
        if (chain.empty())
            out.errors.push_back("broken chain: " + path);
        for (u32 c : chain)
        {
            const auto [it, fresh] = owner.emplace(c, path);
            if (!fresh)
            {
                out.errors.push_back("cross-link: " + path + " and " + it->second);
                return false;
            }
        }
        return !chain.empty();
    };
    struct Dir
    {
        std::string path;
        u32 first;
        u32 parent;
    };
    std::vector<Dir> queue;
    if (claim(v.root, "/"))
        queue.push_back({"/", v.root, 0});
    for (std::size_t q = 0; q < queue.size(); ++q)
    {
        const Dir dir = queue[q];
        bool dot = dir.path == "/";
        bool dotdot = dot;
        for (const RawRecord& r : RawList(v, dir.first))
        {
            if (r.name == "." || r.name == ".." || r.raw[0] == '.')
            {
                const bool up = r.raw[1] == '.';
                (up ? dotdot : dot) = true;
                if (r.first != (up ? dir.parent : dir.first))
                    out.errors.push_back(std::string(up ? "wrong .. in " : "wrong . in ") + dir.path);
                continue;
            }
            const std::string path = dir.path + r.name;
            const bool is_dir = (r.attr & 0x10u) != 0;
            if (out.entries.count(path) != 0)
                out.errors.push_back("duplicate name: " + path);
            if (is_dir)
            {
                out.entries[path] = "d";
                if (claim(r.first, path))
                    queue.push_back({path + "/", r.first, dir.first == v.root ? 0u : dir.first});
                continue;
            }
            std::vector<u8> bytes;
            if (r.first != 0 && claim(r.first, path))
                bytes = v.ReadChain(r.first);
            if (bytes.size() < r.size || (r.size == 0) != (r.first == 0))
                out.errors.push_back("size and chain disagree: " + path);
            bytes.resize(r.size);
            out.entries[path] = std::string(bytes.begin(), bytes.end());
        }
        if (!dot || !dotdot)
            out.errors.push_back("missing dot record in " + dir.path);
    }
    const u32 allocated = v.AllocatedClusters();
    out.lost = allocated > owner.size() ? allocated - static_cast<u32>(owner.size()) : 0u;
    return out;
}

// Call `check(image, what)` for what a power cut can leave on the media while
// the journalled writes were in flight: `before` plus every write of the
// epochs already flushed, plus a subset of the current epoch (a write cache
// persists its content in any order, one sector at a time). Up to 6 writes
// per epoch every subset is built; above that, every prefix, every single
// write, and every single omission.
inline void PowerCutImages(const Media& before, const std::vector<JournalWrite>& journal,
                           const std::function<void(const Media&, const std::string&)>& check)
{
    Media base = before;
    std::size_t at = 0;
    while (at < journal.size())
    {
        std::size_t end = at;
        while (end < journal.size() && journal[end].epoch == journal[at].epoch)
            ++end;
        const std::size_t n = end - at;
        const auto emit = [&](const std::function<bool(std::size_t)>& keep, const std::string& what)
        {
            Media img = base;
            for (std::size_t i = 0; i < n; ++i)
            {
                if (keep(i))
                    StoreSector(img, journal[at + i].lba, journal[at + i].data.data());
            }
            check(img, "epoch " + std::to_string(journal[at].epoch) + " " + what);
        };
        if (n <= 6u)
        {
            for (std::size_t mask = 0; mask < (std::size_t{1} << n); ++mask)
                emit([mask](std::size_t i) { return ((mask >> i) & 1u) != 0; }, "subset " + std::to_string(mask));
        }
        else
        {
            for (std::size_t k = 0; k <= n; ++k)
                emit([k](std::size_t i) { return i < k; }, "prefix " + std::to_string(k));
            for (std::size_t k = 0; k < n; ++k)
            {
                emit([k](std::size_t i) { return i == k; }, "only " + std::to_string(k));
                emit([k](std::size_t i) { return i != k; }, "all but " + std::to_string(k));
            }
        }
        for (; at < end; ++at)
            StoreSector(base, journal[at].lba, journal[at].data.data());
    }
    check(base, "complete");
}

// Write the media as a sparse image file (for fsck.fat / mtools).
inline bool DumpImage(const char* path)
{
    std::FILE* f = std::fopen(path, "wb");
    if (f == nullptr)
        return false;
    bool ok = true;
    for (const auto& [lba, sec] : g_disk.media)
    {
        ok = ok && fseeko(f, static_cast<off_t>(lba * kSectorBytes), SEEK_SET) == 0 &&
             std::fwrite(sec.data(), 1, kSectorBytes, f) == kSectorBytes;
    }
    const u8 zero = 0;
    if (g_disk.media.find(g_disk.sectors - 1u) == g_disk.media.end())
    {
        ok = ok && fseeko(f, static_cast<off_t>(g_disk.sectors * kSectorBytes - 1u), SEEK_SET) == 0 &&
             std::fwrite(&zero, 1, 1, f) == 1;
    }
    return std::fclose(f) == 0 && ok;
}

// Live KMalloc blocks (address -> bytes).
inline std::map<const u8*, u64> g_heap_blocks;
inline std::mutex g_heap_lock;

// The transfer must fit one of the driver's staging buffers.
inline bool TransferFits(const void* buf, u32 count)
{
    const u64 bytes = u64(count) * kSectorBytes;
    if (count == 0 || buf == nullptr || bytes > kMaxTransferBytes)
        return false;
    if (bytes <= duetos::fs::fat32::internal::kScratchBytes)
        return true;
    const std::lock_guard<std::mutex> lock(g_heap_lock);
    auto it = g_heap_blocks.upper_bound(static_cast<const u8*>(buf));
    if (it == g_heap_blocks.begin())
        return false;
    --it;
    const u64 at = static_cast<u64>(static_cast<const u8*>(buf) - it->first);
    return at < it->second && bytes <= it->second - at;
}

} // namespace fat32_sparse

namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1u;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle == 0u ? fat32_sparse::g_disk.sector_bytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle == 0u ? fat32_sparse::g_disk.sectors : 0u;
}
u32 BlockDeviceGeneration(u32 handle)
{
    return handle == 0u ? fat32_sparse::g_disk.generation : 0u;
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle == 0u && fat32_sparse::g_disk.sectors != 0;
}
bool BlockDeviceIsRamBacked(u32)
{
    return false;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle == 0u && fat32_sparse::g_disk.writable;
}
bool BlockDeviceIsPartition(u32)
{
    return false;
}
bool BlockDevicePartitionOf(u32, u32*, u64*)
{
    return false;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    using namespace fat32_sparse;
    if (handle != 0u || buf == nullptr || lba > g_disk.sectors || count > g_disk.sectors - lba)
        return -1;
    if (!TransferFits(buf, count))
    {
        ++g_disk.bad_transfers;
        return -1;
    }
    if (g_disk.trace_on)
        g_disk.read_trace.emplace_back(lba, count);
    ++g_disk.read_calls;
    if (g_disk.fail_read_lba >= lba && g_disk.fail_read_lba - lba < count)
        return -1;
    if (g_disk.fail_read_at != 0u && --g_disk.fail_read_at == 0u)
        return -1;
    for (u32 i = 0; i < count; ++i)
        LoadSector(g_disk.media, lba + i, static_cast<u8*>(buf) + std::size_t(i) * kSectorBytes);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    using namespace fat32_sparse;
    if (handle != 0u || buf == nullptr || lba > g_disk.sectors || count > g_disk.sectors - lba)
        return -1;
    if (!TransferFits(buf, count))
    {
        ++g_disk.bad_transfers;
        return -1;
    }
    const bool fail = g_disk.fail_write_at != 0u && --g_disk.fail_write_at == 0u;
    if (fail && !g_disk.fail_write_lands)
        return -1;
    ++g_disk.write_calls;
    g_disk.sectors_written += count;
    for (u32 i = 0; i < count; ++i)
    {
        const u8* src = static_cast<const u8*>(buf) + std::size_t(i) * kSectorBytes;
        StoreSector(g_disk.media, lba + i, src);
        if (g_disk.journal_on)
        {
            JournalWrite w{lba + i, g_disk.epoch, {}};
            std::memcpy(w.data.data(), src, kSectorBytes);
            g_disk.journal.push_back(w);
        }
    }
    return fail ? -1 : 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    using fat32_sparse::g_disk;
    if (handle != 0u || (g_disk.fail_flush_at != 0u && --g_disk.fail_flush_at == 0u))
        return -1;
    ++g_disk.epoch;
    return 0;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
    return -1;
}
} // namespace duetos::drivers::storage

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (fat32_sparse::g_disk.fail_kmalloc)
        return nullptr;
    void* const p = std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
    const std::lock_guard<std::mutex> lock(fat32_sparse::g_heap_lock);
    fat32_sparse::g_heap_blocks[static_cast<const u8*>(p)] = bytes;
    return p;
}
void KFree(void* ptr)
{
    {
        const std::lock_guard<std::mutex> lock(fat32_sparse::g_heap_lock);
        fat32_sparse::g_heap_blocks.erase(static_cast<const u8*>(ptr));
    }
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::core
{
inline void SparseDiskNote(LogLevel level, const char* message)
{
    if (level >= LogLevel::Warn && message != nullptr)
        fat32_sparse::g_disk.log.append(message).append("\n");
}
void Log(LogLevel level, const char*, const char* message, const char*, u32)
{
    SparseDiskNote(level, message);
}
void LogWithValue(LogLevel level, const char*, const char* message, u64, const char*, u32)
{
    SparseDiskNote(level, message);
}
void LogWithString(LogLevel level, const char*, const char* message, const char*, const char*, const char*, u32)
{
    SparseDiskNote(level, message);
}
void LogWith2Values(LogLevel level, const char*, const char* message, const char*, u64, const char*, u64, const char*,
                    u32)
{
    SparseDiskNote(level, message);
}
void LogA(LogLevel level, LogArea, const char*, const char* message, const char*, u32)
{
    SparseDiskNote(level, message);
}
void LogAWithValue(LogLevel level, LogArea, const char*, const char* message, u64, const char*, u32)
{
    SparseDiskNote(level, message);
}
void LogAWithString(LogLevel level, LogArea, const char*, const char* message, const char*, const char*, const char*,
                    u32)
{
    SparseDiskNote(level, message);
}
void LogAWith2Values(LogLevel level, LogArea, const char*, const char* message, const char*, u64, const char*, u64,
                     const char*, u32)
{
    SparseDiskNote(level, message);
}
} // namespace duetos::core

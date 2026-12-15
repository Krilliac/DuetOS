// w2f (D-S14): the privileged `duetos.fs.write` executor must replace, never
// delete-first, and must survive a crash at any point (kernel/web/priv_fs_write.cpp).
//
// Before the fix ExecFsWrite deleted the existing file (ignoring the result)
// and then created the new one, so a create that failed (disk full, I/O error,
// out of memory) lost the old contents. The executor now writes a header-
// verified staging copy beside the target, under the volume lock, before
// touching the old name; the next write (or PrivFsRecover) rolls an
// interrupted replace forward from that copy, and an unverifiable copy with no
// target is quarantined, never deleted. TestCrashAtEveryWrite cuts the power
// after every disk write (and again inside the recovery) and requires old-or-
// new contents afterwards.
//
// Runs against a real FAT32 image (fat32*.cpp) on a hosted RAM disk.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_write_internal.h"
// RED build only: HEAD block.h predates kBlockFlushUnsupported. Qualified lookup
// prefers block.h's direct declaration, so this is inert once it exists.
#ifndef DUETOS_FLUSH_RESULT_FALLBACK_DEFINED
#define DUETOS_FLUSH_RESULT_FALLBACK_DEFINED
namespace duetos::drivers::storage
{
namespace flush_result_fallback
{
inline constexpr i32 kBlockFlushUnsupported = 1;
} // namespace flush_result_fallback
using namespace flush_result_fallback;
} // namespace duetos::drivers::storage
#endif
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/privilege/scope.h"
#include "web/priv_fs_write.h"
#include "volatile_cache_model.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kFormatSectors = 70000ull; // >= 65525 data clusters (FAT32 minimum)

std::vector<duetos::u8> g_disk;
duetos::u64 g_sectors = 0;

// Crash model: g_write_budget < 0 is unlimited; otherwise it is the number of
// BlockDeviceWrite calls still allowed to reach the disk, after which every
// write and flush fails. The disk then holds exactly the first N writes of an
// uninterrupted run: what a power cut after write N leaves behind (writes are
// treated as atomic per call; the driver's directory entries and FAT entries
// are single-sector writes). Every applied sector is undo-logged, so a test
// can rewind the image to any earlier checkpoint cheaply.
long g_write_budget = -1;
duetos::u64 g_write_calls = 0;
struct UndoSector
{
    duetos::u64 lba;
    std::vector<duetos::u8> old;
};
std::vector<UndoSector> g_undo;
int g_warn_logs = 0;

// Volatile write-cache model (volatile_cache_model.h): while g_cache.on,
// writes land in the cache, reads see the newest cached version, a flush
// commits. Discard (only when g_discard_supported) is a write of 0xDD
// filler, cached like any write. g_fail_write_lba fails every write to one
// sector (an I/O error, not a power cut). g_flush_calls counts flushes.
vcm::Cache g_cache;
bool g_discard_supported = false;
duetos::u64 g_fail_write_lba = ~duetos::u64{0};
// The write with this g_write_calls index is applied but reports failure (a
// timed-out write that still reached the media).
duetos::u64 g_land_fail_write_call = ~duetos::u64{0};
duetos::u64 g_flush_calls = 0;
// Device without flush support: BlockDeviceFlush reports kBlockFlushUnsupported.
bool g_flush_unsupported = false;
int g_no_flush_warns = 0;

void ApplyDurable(duetos::u64 lba, const duetos::u8* src)
{
    duetos::u8* sector = &g_disk[static_cast<std::size_t>(lba) * kSectorBytes];
    g_undo.push_back(UndoSector{lba, std::vector<duetos::u8>(sector, sector + kSectorBytes)});
    std::memcpy(sector, src, kSectorBytes);
}

std::size_t Checkpoint()
{
    return g_undo.size();
}

void Rewind(std::size_t cp)
{
    while (g_undo.size() > cp)
    {
        const UndoSector& u = g_undo.back();
        std::memcpy(&g_disk[static_cast<std::size_t>(u.lba) * kSectorBytes], u.old.data(), kSectorBytes);
        g_undo.pop_back();
    }
}

} // namespace

// Hosted shims for kernel/drivers/storage/block.h, mm/kheap.h, log/klog.h.
namespace duetos::drivers::storage
{
u32 BlockDeviceCount()
{
    return 1u;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle == 0u ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle == 0u ? g_sectors : 0u;
}
// fat32.cpp keys the system-volume selection on the device generation.
u32 BlockDeviceGeneration(u32)
{
    return 1u;
}
bool BlockDeviceIsAlive(u32)
{
    return true;
}
bool BlockDeviceIsRamBacked(u32)
{
    return false;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle == 0u && g_sectors > 0;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    if (handle != 0u || buf == nullptr || lba > g_sectors || count > g_sectors - lba)
        return -1;
    std::memcpy(buf, &g_disk[static_cast<std::size_t>(lba) * kSectorBytes],
                static_cast<std::size_t>(count) * kSectorBytes);
    for (u32 i = 0; i < count; ++i)
    {
        if (const u8* cached = g_cache.Newest(lba + i))
            std::memcpy(static_cast<u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes, cached, kSectorBytes);
    }
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle != 0u || buf == nullptr || lba > g_sectors || count > g_sectors - lba)
        return -1;
    if (g_write_budget == 0)
        return -1;
    if (g_fail_write_lba >= lba && g_fail_write_lba - lba < count)
        return -1;
    if (g_write_budget > 0)
        --g_write_budget;
    ++g_write_calls;
    for (u32 i = 0; i < count; ++i)
    {
        const u8* src = static_cast<const u8*>(buf) + static_cast<std::size_t>(i) * kSectorBytes;
        if (g_cache.on)
            g_cache.Write(lba + i, src);
        else
            ApplyDurable(lba + i, src);
    }
    if (g_write_calls == g_land_fail_write_call + 1u)
        return -1;
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    if (handle != 0u || g_write_budget == 0)
        return -1;
    if (g_flush_unsupported)
        return ::duetos::drivers::storage::kBlockFlushUnsupported;
    ++g_flush_calls;
    for (const auto& [lba, versions] : g_cache.dirty)
        ApplyDurable(lba, versions.back().bytes.data());
    g_cache.Clear();
    return 0;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return g_discard_supported;
}
i32 BlockDeviceDiscard(u32 handle, u64 lba, u32 count)
{
    if (handle != 0u || lba > g_sectors || count > g_sectors - lba || g_write_budget == 0)
        return -1;
    std::vector<u8> filler(kSectorBytes, 0xDD);
    for (u32 i = 0; i < count; ++i)
    {
        if (g_cache.on)
            g_cache.Write(lba + i, filler.data());
        else
            ApplyDurable(lba + i, filler.data());
    }
    return 0;
}
} // namespace duetos::drivers::storage

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::core
{
void Log(LogLevel level, const char*, const char* msg, const char*, u32)
{
    if (level == LogLevel::Warn && msg != nullptr && std::strstr(msg, "no flush support") != nullptr)
        ++g_no_flush_warns;
}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel level, const char*, const char*, const char*, const char*, const char*, u32)
{
    if (level == LogLevel::Warn)
        ++g_warn_logs;
}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel, LogArea, const char*, const char*, const char*, u32) {}
void LogAWithValue(LogLevel, LogArea, const char*, const char*, u64, const char*, u32) {}
void LogAWithString(LogLevel, LogArea, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using duetos::web::priv::PrivFsRecover;
using duetos::web::priv::PrivFsRecoverStatus;
using duetos::web::priv::PrivFsWriteReplace;
using duetos::web::priv::PrivFsWriteStatus;

const Volume* Mount()
{
    (void)Fat32Shutdown();
    g_write_budget = -1;
    g_sectors = kFormatSectors;
    g_disk.assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    g_undo.clear();
    g_cache.on = false;
    g_cache.Clear();
    EXPECT_TRUE(Fat32Format(0u, kFormatSectors));
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    const Volume* v = Fat32Volume(idx);
    EXPECT_TRUE(v != nullptr);
    if (v != nullptr)
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/data"));
    return v;
}

security::privilege::Roots DataRoot()
{
    security::privilege::Roots r;
    r.root[0] = "/data";
    r.count = 1;
    return r;
}

std::string ReadAll(const Volume* v, const char* path)
{
    DirEntry e{};
    if (!Fat32LookupPath(v, path, &e))
        return std::string("<absent>");
    std::string out(e.size_bytes, '\0');
    if (e.size_bytes == 0)
        return out;
    const i64 n = Fat32ReadFile(v, &e, out.data(), e.size_bytes);
    if (n != static_cast<i64>(e.size_bytes))
        return std::string("<read error>");
    return out;
}

bool Exists(const Volume* v, const char* path)
{
    DirEntry e{};
    return Fat32LookupPath(v, path, &e);
}

PrivFsWriteStatus Write(const Volume* v, const char* canon, const security::privilege::Roots& roots,
                        const std::string& bytes)
{
    return PrivFsWriteReplace(v, canon, roots, bytes.data(), static_cast<u32>(bytes.size()));
}

constexpr const char kTarget[] = "/data/cfg.txt";
constexpr const char kStaging[] = "/data/cfg.txt.~pwtmp";
constexpr const char kOther[] = "/data/other.bin";

// Create and overwrite (shorter, then longer) commit and leave no staging file.
void TestReplaceCommits()
{
    const Volume* v = Mount();
    const auto roots = DataRoot();
    EXPECT_TRUE(Write(v, kTarget, roots, "first version of the file") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("first version of the file"));
    EXPECT_TRUE(Write(v, kTarget, roots, "v2") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("v2"));
    const std::string big(3000, 'x');
    EXPECT_TRUE(Write(v, kTarget, roots, big) == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), big);
    EXPECT_TRUE(Write(v, kTarget, roots, "") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string(""));
    EXPECT_FALSE(Exists(v, kStaging));
}

// The core regression: the volume is full, so the new bytes cannot be
// written. Delete-first lost the old file here; replace must keep it.
// Fill every remaining cluster with /FILLnnnn.BIN files, largest first (the
// last ones are one sector each). Returns how many were made.
u32 FillVolume(const Volume* v)
{
    std::vector<u8> fill(1u << 20, 0xAB);
    u32 n = 0;
    for (u32 sz = 1u << 20; sz >= kSectorBytes; sz /= 2)
    {
        for (;;)
        {
            char name[32];
            std::snprintf(name, sizeof(name), "/FILL%04u.BIN", n);
            if (Fat32CreateAtPath(v, name, fill.data(), sz) != static_cast<i64>(sz))
            {
                if (Exists(v, name))
                    (void)Fat32DeleteAtPath(v, name);
                break;
            }
            ++n;
        }
    }
    return n;
}

void TestDiskFullKeepsOldContents()
{
    const Volume* v = Mount();
    const auto roots = DataRoot();
    const std::string old_bytes(4096, 'O');
    EXPECT_TRUE(Write(v, kTarget, roots, old_bytes) == PrivFsWriteStatus::Ok);

    const u32 n = FillVolume(v);
    EXPECT_TRUE(n > 0u);

    // Larger than the old file plus whatever free space is left.
    const std::string new_bytes(16384, 'N');
    const PrivFsWriteStatus st = Write(v, kTarget, roots, new_bytes);
    EXPECT_TRUE(st != PrivFsWriteStatus::Ok);
    EXPECT_TRUE(st == PrivFsWriteStatus::OldPreserved);
    EXPECT_EQ(ReadAll(v, kTarget), old_bytes);
    EXPECT_FALSE(Exists(v, kStaging));
}

// A single-file root does not cover the staging name: fail closed, touching
// nothing outside the scope and keeping the old file.
void TestStagingMustBeInScope()
{
    const Volume* v = Mount();
    EXPECT_TRUE(Write(v, kTarget, DataRoot(), "keep me") == PrivFsWriteStatus::Ok);
    security::privilege::Roots single;
    single.root[0] = kTarget;
    single.count = 1;
    EXPECT_TRUE(Write(v, kTarget, single, "replacement") == PrivFsWriteStatus::BadPath);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("keep me"));
    EXPECT_FALSE(Exists(v, kStaging));
}

// A directory at the target is refused before any staging file is made.
void TestDirectoryTargetRefused()
{
    const Volume* v = Mount();
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/data/sub"));
    EXPECT_TRUE(Write(v, "/data/sub", DataRoot(), "x") == PrivFsWriteStatus::NotFile);
    EXPECT_FALSE(Exists(v, "/data/sub.~pwtmp"));
}

// An unverified staging file next to a live target (a write interrupted in
// step 1) is removed - and the removal is logged - before the write commits.
void TestStaleStagingBesideLiveTarget()
{
    const Volume* v = Mount();
    const auto roots = DataRoot();
    EXPECT_TRUE(Write(v, kTarget, roots, "live") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(Fat32CreateAtPath(v, kStaging, "stale!", 6), 6);
    const int warns = g_warn_logs;
    EXPECT_TRUE(Write(v, kTarget, roots, "fresh") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("fresh"));
    EXPECT_FALSE(Exists(v, kStaging));
    EXPECT_TRUE(g_warn_logs > warns);
}

// Write a staging file the way step 1 does (header + payload).
void PlantVerifiedStaging(const Volume* v, const std::string& payload)
{
    std::vector<u8> file(duetos::web::priv::kPrivFsStagingHeaderBytes + payload.size());
    EXPECT_TRUE(
        duetos::web::priv::PrivFsEncodeStagingHeader(payload.data(), static_cast<u32>(payload.size()), file.data()));
    std::memcpy(file.data() + duetos::web::priv::kPrivFsStagingHeaderBytes, payload.data(), payload.size());
    EXPECT_EQ(Fat32CreateAtPath(v, kStaging, file.data(), file.size()), static_cast<i64>(file.size()));
}

// With no target an unverifiable staging file may be all that is left: it is
// never deleted, only renamed aside, and later writes are not blocked.
void TestOrphanUnverifiedStagingQuarantined()
{
    const Volume* v = Mount();
    EXPECT_EQ(Fat32CreateAtPath(v, kStaging, "recovery", 8), 8);
    EXPECT_TRUE(Write(v, kTarget, DataRoot(), "other bytes") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("other bytes"));
    EXPECT_EQ(ReadAll(v, "/data/cfg.txt.~pwbad0"), std::string("recovery"));
    EXPECT_FALSE(Exists(v, kStaging));
    // A second orphan takes the next quarantine slot.
    EXPECT_TRUE(Fat32DeleteAtPath(v, kTarget));
    EXPECT_EQ(Fat32CreateAtPath(v, kStaging, "again", 5), 5);
    EXPECT_TRUE(PrivFsRecover(v, kTarget, DataRoot()) == PrivFsRecoverStatus::Quarantined);
    EXPECT_EQ(ReadAll(v, "/data/cfg.txt.~pwbad1"), std::string("again"));
}

// A verified staging copy is promoted whether the target is missing (crash
// after step 2) or still holds other bytes (crash before step 2 completed),
// and removed when the target already matches it (crash before step 4).
void TestVerifiedStagingRecovery()
{
    const Volume* v = Mount();
    const auto roots = DataRoot();
    PlantVerifiedStaging(v, "promoted bytes");
    EXPECT_TRUE(PrivFsRecover(v, kTarget, roots) == PrivFsRecoverStatus::Promoted);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("promoted bytes"));
    EXPECT_FALSE(Exists(v, kStaging));

    PlantVerifiedStaging(v, "newer");
    EXPECT_TRUE(PrivFsRecover(v, kTarget, roots) == PrivFsRecoverStatus::Promoted);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("newer"));

    PlantVerifiedStaging(v, "newer");
    EXPECT_TRUE(PrivFsRecover(v, kTarget, roots) == PrivFsRecoverStatus::StaleRemoved);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("newer"));
    EXPECT_FALSE(Exists(v, kStaging));
    EXPECT_TRUE(PrivFsRecover(v, kTarget, roots) == PrivFsRecoverStatus::Clean);

    // A later write of different bytes is no longer blocked by a staging copy.
    PlantVerifiedStaging(v, "pending");
    EXPECT_TRUE(Fat32DeleteAtPath(v, kTarget));
    EXPECT_TRUE(Write(v, kTarget, roots, "latest") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("latest"));
}

// Power cut: the disk keeps what reached it, the driver's memory is lost.
const Volume* Remount()
{
    g_write_budget = 0; // nothing the shutdown path writes may land
    (void)Fat32Shutdown();
    g_write_budget = -1;
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
        return nullptr;
    return Fat32Volume(idx);
}

// Run fn with a budget of `budget` disk writes (-1 = unlimited) and return
// how many writes it issued.
template <typename Fn> u64 WithBudget(long budget, Fn fn)
{
    const u64 before = g_write_calls;
    g_write_budget = budget;
    fn();
    g_write_budget = -1;
    return g_write_calls - before;
}

// Cut the power after every disk write of a replace, remount, let ANOTHER
// writer allocate (the rover restarts at cluster 2, so it takes any clusters
// the torn step freed), then recover - cutting that recovery after each of its
// writes too. Require the target to hold the old bytes or the new bytes -
// never neither - with no staging copy left behind, and the other writer's
// file intact. Old and new span several clusters so the torn cluster-chain
// states are exercised too.
void TestCrashAtEveryWrite(bool target_exists)
{
    const std::string old_bytes = target_exists ? std::string(9000, 'o') : std::string("<absent>");
    const std::string new_bytes(6000, 'n');
    std::string other_bytes(7000, '\0');
    for (std::size_t i = 0; i < other_bytes.size(); ++i)
        other_bytes[i] = static_cast<char>('A' + (i * 7) % 26);
    const auto roots = DataRoot();
    const Volume* v = Mount();
    if (target_exists)
        EXPECT_TRUE(Write(v, kTarget, roots, old_bytes) == PrivFsWriteStatus::Ok);
    (void)Fat32Shutdown();
    const std::size_t base = Checkpoint();

    v = Remount();
    const u64 total =
        WithBudget(-1, [&] { EXPECT_TRUE(Write(v, kTarget, roots, new_bytes) == PrivFsWriteStatus::Ok); });
    EXPECT_TRUE(total > 4u);

    u32 bad = 0;
    u64 cases = 0;
    for (u64 n = 0; n < total; ++n)
    {
        Rewind(base);
        v = Remount();
        (void)WithBudget(static_cast<long>(n), [&] { (void)Write(v, kTarget, roots, new_bytes); });
        v = Remount();
        EXPECT_EQ(Fat32CreateAtPath(v, kOther, other_bytes.data(), other_bytes.size()),
                  static_cast<i64>(other_bytes.size()));
        (void)Fat32Shutdown();
        const std::size_t crashed = Checkpoint();

        // Measure the clean recovery, then cut it after each of its writes.
        v = Remount();
        const u64 rec_writes = WithBudget(-1, [&] { (void)PrivFsRecover(v, kTarget, roots); });
        for (u64 m = 0; m <= rec_writes; ++m)
        {
            Rewind(crashed);
            v = Remount();
            if (m < rec_writes)
            {
                (void)WithBudget(static_cast<long>(m), [&] { (void)PrivFsRecover(v, kTarget, roots); });
                v = Remount();
            }
            const PrivFsRecoverStatus rs = PrivFsRecover(v, kTarget, roots);
            const std::string got = ReadAll(v, kTarget);
            ++cases;
            if ((got != old_bytes && got != new_bytes) || Exists(v, kStaging) || ReadAll(v, kOther) != other_bytes ||
                rs == PrivFsRecoverStatus::Failed || PrivFsRecover(v, kTarget, roots) != PrivFsRecoverStatus::Clean)
            {
                if (bad++ < 4)
                    std::fprintf(stderr, "crash after write %llu (recovery cut at %llu): target=%s staging=%d\n",
                                 static_cast<unsigned long long>(n), static_cast<unsigned long long>(m),
                                 got.size() > 16 ? got.substr(0, 16).c_str() : got.c_str(), Exists(v, kStaging));
            }
        }
        // A later write of the same bytes always succeeds from any crash state.
        Rewind(crashed);
        v = Remount();
        EXPECT_TRUE(Write(v, kTarget, roots, new_bytes) == PrivFsWriteStatus::Ok);
        EXPECT_EQ(ReadAll(v, kTarget), new_bytes);
        EXPECT_EQ(ReadAll(v, kOther), other_bytes);
    }
    std::fprintf(stderr, "crash matrix (target_exists=%d): %llu writes, %llu cases, %u bad\n", target_exists,
                 static_cast<unsigned long long>(total), static_cast<unsigned long long>(cases), bad);
    EXPECT_EQ(bad, 0u);
    Rewind(base);
}

std::string Pattern(std::size_t n, char seed)
{
    std::string out(n, '\0');
    for (std::size_t i = 0; i < n; ++i)
        out[i] = static_cast<char>(static_cast<std::size_t>(static_cast<unsigned char>(seed)) + (i * 5) % 23);
    return out;
}

// FAT32 driver (fat32_create.cpp DeleteInDir, fat32_write.cpp TruncateAtLoc):
// a delete or shrink torn at ANY write, then another writer allocating after
// the remount, then a delete of the victim, must never touch the other file.
// With the old order (free the chain, then update the record) a torn op left
// the record over freed clusters; the new file took them (the allocation
// rover restarts at cluster 2 on mount) and the victim's delete zeroed the
// other file's chain. `shrink_to` < 0 means delete.
void TestTornReleaseNeverCrossLinks(long shrink_to)
{
    const std::string victim = Pattern(5000, 'a');
    const std::string other = Pattern(5000, 'K');
    const char* kVictim = "/data/victim.bin";
    auto op = [&](const Volume* vol)
    {
        if (shrink_to < 0)
            return Fat32DeleteAtPath(vol, kVictim);
        return Fat32TruncateAtPath(vol, kVictim, static_cast<u64>(shrink_to)) == shrink_to;
    };
    const std::string after =
        (shrink_to < 0) ? std::string("<absent>") : victim.substr(0, static_cast<std::size_t>(shrink_to));
    const Volume* v = Mount();
    EXPECT_EQ(Fat32CreateAtPath(v, kVictim, victim.data(), victim.size()), static_cast<i64>(victim.size()));
    (void)Fat32Shutdown();
    const std::size_t base = Checkpoint();
    v = Remount();
    const u64 total = WithBudget(-1, [&] { EXPECT_TRUE(op(v)); });
    EXPECT_TRUE(total >= 2u);
    u32 bad = 0;
    for (u64 n = 0; n < total; ++n)
    {
        Rewind(base);
        v = Remount();
        (void)WithBudget(static_cast<long>(n), [&] { (void)op(v); });
        v = Remount();
        const std::string seen = ReadAll(v, kVictim);
        // A shrink may land as old, new, or new size over a longer chain
        // (the record commits first); never a record over freed clusters.
        const bool victim_ok = seen == victim || seen == after;
        EXPECT_EQ(Fat32CreateAtPath(v, kOther, other.data(), other.size()), static_cast<i64>(other.size()));
        if (Exists(v, kVictim))
            (void)Fat32DeleteAtPath(v, kVictim);
        v = Remount();
        const bool other_ok = ReadAll(v, kOther) == other;
        if ((!victim_ok || !other_ok) && bad++ < 3)
            std::fprintf(stderr, "torn release(%ld) after write %llu: victim=%s other intact=%d\n", shrink_to,
                         static_cast<unsigned long long>(n), victim_ok ? "ok" : "torn", other_ok);
    }
    std::fprintf(stderr, "torn release(%ld) matrix: %llu writes, %u bad\n", shrink_to,
                 static_cast<unsigned long long>(total), bad);
    EXPECT_EQ(bad, 0u);
    Rewind(base);
}

// A quarantine rename torn after planting the quarantine record leaves the
// staging and quarantine records owning one chain. Recovery must finish the
// rename (dropping the staging record without freeing) instead of renaming it
// to a second quarantine slot or deleting it, either of which leaves the
// surviving quarantine copy over freed clusters once another writer runs.
void TestTornQuarantineRename(bool target_appears)
{
    const std::string junk = Pattern(3000, 'j');
    const std::string other = Pattern(4000, 'Q');
    const auto roots = DataRoot();
    const Volume* v = Mount();
    EXPECT_EQ(Fat32CreateAtPath(v, kStaging, junk.data(), junk.size()), static_cast<i64>(junk.size()));
    (void)Fat32Shutdown();
    const std::size_t base = Checkpoint();
    v = Remount();
    const u64 total =
        WithBudget(-1, [&] { EXPECT_TRUE(PrivFsRecover(v, kTarget, roots) == PrivFsRecoverStatus::Quarantined); });
    u32 bad = 0;
    for (u64 n = 0; n < total; ++n)
    {
        Rewind(base);
        v = Remount();
        (void)WithBudget(static_cast<long>(n), [&] { (void)PrivFsRecover(v, kTarget, roots); });
        v = Remount();
        if (target_appears)
            EXPECT_EQ(Fat32CreateAtPath(v, kTarget, "t", 1), 1);
        const PrivFsRecoverStatus rs = PrivFsRecover(v, kTarget, roots);
        EXPECT_EQ(Fat32CreateAtPath(v, kOther, other.data(), other.size()), static_cast<i64>(other.size()));
        // Removing the quarantine copy must not disturb anything else.
        const std::string q0 = ReadAll(v, "/data/cfg.txt.~pwbad0");
        (void)Fat32DeleteAtPath(v, "/data/cfg.txt.~pwbad0");
        v = Remount();
        const bool ok = rs != PrivFsRecoverStatus::Failed && !Exists(v, kStaging) &&
                        !Exists(v, "/data/cfg.txt.~pwbad1") && ReadAll(v, kOther) == other &&
                        (q0 == junk || (target_appears && q0 == "<absent>"));
        if (!ok && bad++ < 3)
            std::fprintf(stderr, "torn quarantine (target=%d) after write %llu: q0=%s q1=%d staging=%d other=%d\n",
                         target_appears, static_cast<unsigned long long>(n),
                         q0 == junk ? "junk" : q0.substr(0, 8).c_str(), Exists(v, "/data/cfg.txt.~pwbad1"),
                         Exists(v, kStaging), ReadAll(v, kOther) == other);
    }
    std::fprintf(stderr, "torn quarantine matrix (target=%d): %llu writes, %u bad\n", target_appears,
                 static_cast<unsigned long long>(total), bad);
    EXPECT_EQ(bad, 0u);
    Rewind(base);
}

// Step 0 commits a pending earlier write, then step 1 for the new bytes fails
// (disk full): the target changed in this call, so the write must not claim
// OldPreserved.
void TestPromotedThenStageFailIsNotOldPreserved()
{
    const Volume* v = Mount();
    const std::string pending(512, 'P');
    PlantVerifiedStaging(v, pending);
    const u32 n = FillVolume(v);
    EXPECT_TRUE(n >= 2u);
    // Free two fillers: room to promote `pending`, nowhere near enough to
    // stage 64 KiB (the fill can leave a few clusters a directory slot
    // could not use).
    char name[32];
    std::snprintf(name, sizeof(name), "/FILL%04u.BIN", n - 1);
    EXPECT_TRUE(Fat32DeleteAtPath(v, name));
    std::snprintf(name, sizeof(name), "/FILL%04u.BIN", n - 2);
    EXPECT_TRUE(Fat32DeleteAtPath(v, name));
    const PrivFsWriteStatus st = Write(v, kTarget, DataRoot(), std::string(65536, 'N'));
    EXPECT_TRUE(st == PrivFsWriteStatus::Failed);
    EXPECT_EQ(ReadAll(v, kTarget), pending);
    EXPECT_FALSE(Exists(v, kStaging));
}

// fs.write may not forge a staging copy or overwrite a quarantined one.
void TestReservedNamesRefused()
{
    const Volume* v = Mount();
    EXPECT_TRUE(Write(v, kStaging, DataRoot(), "forged") == PrivFsWriteStatus::BadPath);
    EXPECT_TRUE(Write(v, "/data/cfg.txt.~pwbad0", DataRoot(), "x") == PrivFsWriteStatus::BadPath);
    EXPECT_FALSE(Exists(v, kStaging));

    // FAT lookup folds case: case variants reach the real recovery copies,
    // so the refusal is case-insensitive.
    PlantVerifiedStaging(v, "pending");
    EXPECT_TRUE(Exists(v, "/data/CFG.TXT.~PWTMP"));
    EXPECT_TRUE(Write(v, "/data/CFG.TXT.~PWTMP", DataRoot(), "forged") == PrivFsWriteStatus::BadPath);
    EXPECT_TRUE(Write(v, "/data/cfg.txt.~PwBad0", DataRoot(), "x") == PrivFsWriteStatus::BadPath);
    EXPECT_TRUE(PrivFsRecover(v, "/data/cfg.txt.~PWTMP", DataRoot()) == PrivFsRecoverStatus::BadPath);

    // Lookup matches long names only: the staging copy's generated 8.3 alias
    // (basis "CFGTXT" + "~1", extension "~PW") does not resolve, so writing
    // that name can never reach the staging copy.
    DirEntry e{};
    EXPECT_FALSE(Fat32LookupPath(v, "/data/CFGTXT~1.~PW", &e));
    // ...although the alias is on disk: a plain 8.3 create of it collides.
    EXPECT_TRUE(Fat32CreateAtPath(v, "/data/CFGTXT~1.~PW", "z", 1) < 0);
    EXPECT_TRUE(Write(v, "/data/CFGTXT~1.~PW", DataRoot(), "alias") != PrivFsWriteStatus::Ok);
    std::vector<u8> expect(duetos::web::priv::kPrivFsStagingHeaderBytes + 7);
    EXPECT_TRUE(duetos::web::priv::PrivFsEncodeStagingHeader("pending", 7, expect.data()));
    std::memcpy(expect.data() + duetos::web::priv::kPrivFsStagingHeaderBytes, "pending", 7);
    EXPECT_EQ(ReadAll(v, kStaging), std::string(expect.begin(), expect.end()));
}

// The sequence runs under the volume lock: while another thread holds it the
// write reports Busy (within the bounded wait) and changes nothing. The write
// runs on its own thread so a writer that blocks on the lock instead of
// giving up fails this check rather than hanging the test.
void TestHeldVolumeLockReportsBusy()
{
    const Volume* v = Mount();
    const auto roots = DataRoot();
    EXPECT_TRUE(Write(v, kTarget, roots, "before") == PrivFsWriteStatus::Ok);

    std::mutex mu;
    std::condition_variable cv;
    bool held = false;
    bool release = false;
    bool write_done = false;
    PrivFsWriteStatus during = PrivFsWriteStatus::Ok;
    std::thread holder(
        [&]()
        {
            const bool got = Fat32BeginBestEffortForVolume(v, 0u);
            {
                std::lock_guard<std::mutex> lk(mu);
                held = true;
            }
            cv.notify_all();
            EXPECT_TRUE(got);
            std::unique_lock<std::mutex> lk(mu);
            cv.wait(lk, [&]() { return release; });
            lk.unlock();
            if (got)
                Fat32EndBestEffortForVolume(v);
        });
    {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait(lk, [&]() { return held; });
    }
    std::thread writer(
        [&]()
        {
            const PrivFsWriteStatus st = Write(v, kTarget, roots, "during");
            std::lock_guard<std::mutex> lk(mu);
            during = st;
            write_done = true;
            cv.notify_all();
        });
    bool finished_while_held = false;
    {
        std::unique_lock<std::mutex> lk(mu);
        finished_while_held = cv.wait_for(lk, std::chrono::seconds(5), [&]() { return write_done; });
        release = true;
    }
    cv.notify_all();
    holder.join();
    writer.join();
    EXPECT_TRUE(finished_while_held);
    EXPECT_TRUE(during == PrivFsWriteStatus::Busy);
    if (finished_while_held)
        EXPECT_EQ(ReadAll(v, kTarget), std::string("before"));
    EXPECT_TRUE(Write(v, kTarget, roots, "after") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("after"));
}

// ---------------------------------------------------------------------------
// w2f2: durable ordering under a volatile write cache (volatile_cache_model.h)
// ---------------------------------------------------------------------------

u32 Le32At(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
           (static_cast<u32>(p[3]) << 24);
}

u32 Le16At(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8);
}

// O2: an independent check of the DURABLE image (no driver code). Every
// record's chain is allocated end to end, no cluster has two owners (the
// root chain counts as an owner), and a file's size fits its chain. Leaked
// clusters (allocated, unowned) are allowed.
bool FsckImage(std::string* why)
{
    const u8* d = g_disk.data();
    const u32 bps = Le16At(d + 11);
    const u32 spc = d[13];
    const u32 reserved = Le16At(d + 14);
    const u32 nfats = d[16];
    const u32 total = Le32At(d + 32);
    const u32 fatsz = Le32At(d + 36);
    const u32 root = Le32At(d + 44);
    const u64 data_start = reserved + static_cast<u64>(nfats) * fatsz;
    if (bps != kSectorBytes || spc == 0 || total <= data_start)
    {
        *why = "fsck: bad BPB";
        return false;
    }
    const u32 nclusters = static_cast<u32>((total - data_start) / spc) + 2u;
    const u64 cluster_bytes = static_cast<u64>(bps) * spc;
    auto fat = [&](u32 c) -> u32
    { return Le32At(d + static_cast<std::size_t>(reserved) * bps + c * 4u) & 0x0FFFFFFFu; };
    std::vector<u32> owner(nclusters, 0u);
    u32 next_id = 1;
    auto claim = [&](u32 first, const char* name, u64* count_out) -> bool
    {
        const u32 id = next_id++;
        u64 count = 0;
        for (u32 c = first; c >= 2u && c < 0x0FFFFFF8u; c = fat(c))
        {
            if (c >= nclusters || count > nclusters)
            {
                *why = std::string("fsck: chain out of range or cyclic: ") + name;
                return false;
            }
            if (fat(c) == 0u)
            {
                *why = std::string("fsck: record over a FREE cluster: ") + name;
                return false;
            }
            if (owner[c] != 0u)
            {
                *why = std::string("fsck: cluster owned twice: ") + name;
                return false;
            }
            owner[c] = id;
            ++count;
        }
        *count_out = count;
        return true;
    };
    u64 root_count = 0;
    if (!claim(root, "<root>", &root_count))
        return false;
    std::vector<u32> dirs{root};
    while (!dirs.empty())
    {
        const u32 dir = dirs.back();
        dirs.pop_back();
        bool end = false;
        for (u32 c = dir; !end && c >= 2u && c < 0x0FFFFFF8u && c < nclusters; c = fat(c))
        {
            const std::size_t base = static_cast<std::size_t>(data_start + static_cast<u64>(c - 2u) * spc) * bps;
            for (u32 off = 0; off + 32u <= cluster_bytes; off += 32u)
            {
                const u8* e = d + base + off;
                if (e[0] == 0x00)
                {
                    end = true;
                    break;
                }
                if (e[0] == 0xE5 || e[11] == 0x0F || (e[11] & 0x08) != 0 || e[0] == '.')
                    continue;
                char name[12];
                std::memcpy(name, e, 11);
                name[11] = 0;
                const u32 first = Le16At(e + 26) | (Le16At(e + 20) << 16);
                const u32 size = Le32At(e + 28);
                const bool is_dir = (e[11] & 0x10) != 0;
                if (first < 2u)
                {
                    if (!is_dir && size != 0)
                    {
                        *why = std::string("fsck: size without a chain: ") + name;
                        return false;
                    }
                    continue;
                }
                u64 n = 0;
                if (!claim(first, name, &n))
                    return false;
                if (is_dir)
                    dirs.push_back(first);
                else if (size > n * cluster_bytes)
                {
                    *why = std::string("fsck: size past the end of the chain: ") + name;
                    return false;
                }
            }
        }
    }
    return true;
}

// Power cut with no driver writes landing, and nothing mounted afterwards.
void PowerOff()
{
    g_write_budget = 0;
    (void)Fat32Shutdown();
    g_write_budget = -1;
    g_cache.on = false;
    g_cache.Clear();
}

const std::string kOtherBytes = Pattern(1500, 'K');

struct CrashOp
{
    const char* label;
    std::function<void(const Volume*)> setup;               // fresh volume, before the base checkpoint
    std::function<void(const Volume*)> op;                  // the operation the power cut tears
    std::function<bool(const Volume*, std::string*)> state; // O1: allowed post-remount states (exact bytes)
    std::vector<const char*> names;                         // removed after the second writer (O3)
    bool discard = true;                                    // device advertises discard
};

// One crash outcome, already applied to the durable image: remount (the
// probe runs the shared-chain scan when the volume is dirty), O1, O2, then a
// second writer allocates and the torn files are removed; the second
// writer's file must survive and O2 must still hold (O3).
bool CheckCrashState(const CrashOp& c, std::string* why)
{
    u32 idx = 99u;
    if (!Fat32Probe(0u, &idx))
    {
        *why = "remount failed";
        return false;
    }
    const Volume* v = Fat32Volume(idx);
    bool ok = c.state(v, why) && FsckImage(why);
    if (ok)
    {
        if (Fat32CreateAtPath(v, kOther, kOtherBytes.data(), kOtherBytes.size()) !=
            static_cast<i64>(kOtherBytes.size()))
        {
            *why = "O3: second writer could not create its file";
            ok = false;
        }
        for (const char* name : c.names)
        {
            if (ok && Exists(v, name))
                (void)Fat32DeleteAtPath(v, name);
        }
        if (ok)
        {
            PowerOff();
            idx = 99u;
            v = Fat32Probe(0u, &idx) ? Fat32Volume(idx) : nullptr;
            if (v == nullptr || ReadAll(v, kOther) != kOtherBytes)
            {
                *why = "O3: second writer's file corrupted after the torn files were removed";
                ok = false;
            }
            else if (!FsckImage(why))
            {
                *why = "O3: " + *why;
                ok = false;
            }
        }
    }
    PowerOff();
    return ok;
}

// Cut the power after every write `op` issues; at each cut try the cache
// outcomes vcm::Enumerate picks. Returns the number of bad outcomes.
u32 RunCrashMatrix(const CrashOp& c)
{
    const bool discard_was = g_discard_supported;
    g_discard_supported = c.discard; // exercise the discard leg of every release too
    const Volume* v = Mount();
    c.setup(v);
    (void)Fat32Shutdown(); // clean: FAT[1] says cleanly unmounted
    const std::size_t base = Checkpoint();

    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    v = Fat32Volume(idx);
    g_cache.Clear();
    g_cache.on = true;
    const u64 total = WithBudget(-1, [&] { c.op(v); });
    PowerOff();

    u32 bad = 0;
    u64 states = 0;
    std::map<std::string, u32> reasons;
    vcm::g_sampled_points = 0;
    for (u64 n = 0; n <= total; ++n)
    {
        Rewind(base);
        idx = 99u;
        EXPECT_TRUE(Fat32Probe(0u, &idx));
        v = Fat32Volume(idx);
        g_cache.Clear();
        g_cache.on = true;
        (void)WithBudget(static_cast<long>(n), [&] { c.op(v); });
        g_cache.on = false;
        const vcm::Cache crash = g_cache;
        PowerOff();
        const std::size_t cp = Checkpoint();
        states += vcm::Enumerate(crash, 0xC0FFEEu + static_cast<u32>(n),
                                 [&](const vcm::Choice& ch)
                                 {
                                     Rewind(cp);
                                     vcm::Apply(crash, ch, ApplyDurable);
                                     std::string why;
                                     if (CheckCrashState(c, &why))
                                         return;
                                     ++reasons[why];
                                     if (bad++ < 3)
                                         std::fprintf(stderr, "[%s] power cut after write %llu, cache {%s}: %s\n",
                                                      c.label, static_cast<unsigned long long>(n),
                                                      vcm::Describe(crash, ch).c_str(), why.c_str());
                                 });
        Rewind(cp);
    }
    Rewind(base);
    g_discard_supported = discard_was;
    std::fprintf(stderr, "volatile crash matrix [%s]: %llu writes, %llu states, %u bad", c.label,
                 static_cast<unsigned long long>(total), static_cast<unsigned long long>(states), bad);
    if (vcm::g_sampled_points != 0)
        std::fprintf(stderr,
                     " (SAMPLED at %llu of %llu cut points: prefixes + every single-drop + every "
                     "single-survive + 256 random; exhaustive elsewhere)",
                     static_cast<unsigned long long>(vcm::g_sampled_points),
                     static_cast<unsigned long long>(total + 1));
    std::fprintf(stderr, "\n");
    for (const auto& [why, count] : reasons)
        std::fprintf(stderr, "    %u x %s\n", count, why.c_str());
    return bad;
}

bool Expect(const Volume* v, const char* path, const std::string& want, std::string* why)
{
    const std::string got = ReadAll(v, path);
    if (got == want)
        return true;
    *why = std::string("O1: ") + path + (got == "<absent>" ? " lost" : " holds unexpected bytes");
    return false;
}

const std::string kVictimBytes = Pattern(1500, 'a'); // 3 clusters
constexpr const char kVictim[] = "/data/victim.bin";

void CreateVictim(const Volume* v)
{
    EXPECT_EQ(Fat32CreateAtPath(v, kVictim, kVictimBytes.data(), kVictimBytes.size()),
              static_cast<i64>(kVictimBytes.size()));
}

// Finding 1 (delete), truncate-to-0 and shrink: I2.
void TestVolatileCrashReleases()
{
    // Without discard the torn delete's data still reads back, so the
    // record-over-freed-clusters state is caught by O2 / O3, not O1.
    EXPECT_EQ(RunCrashMatrix(CrashOp{"delete-no-discard",
                                     CreateVictim,
                                     [](const Volume* v) { (void)Fat32DeleteAtPath(v, kVictim); },
                                     [](const Volume* v, std::string* why)
                                     { return !Exists(v, kVictim) || Expect(v, kVictim, kVictimBytes, why); },
                                     {kVictim},
                                     /*discard=*/false}),
              0u);
    EXPECT_EQ(RunCrashMatrix(CrashOp{"delete",
                                     CreateVictim,
                                     [](const Volume* v) { (void)Fat32DeleteAtPath(v, kVictim); },
                                     [](const Volume* v, std::string* why)
                                     { return !Exists(v, kVictim) || Expect(v, kVictim, kVictimBytes, why); },
                                     {kVictim}}),
              0u);
    EXPECT_EQ(RunCrashMatrix(CrashOp{"truncate-to-0",
                                     CreateVictim,
                                     [](const Volume* v) { (void)Fat32TruncateAtPath(v, kVictim, 0); },
                                     [](const Volume* v, std::string* why)
                                     { return ReadAll(v, kVictim).empty() || Expect(v, kVictim, kVictimBytes, why); },
                                     {kVictim}}),
              0u);
    EXPECT_EQ(RunCrashMatrix(CrashOp{"shrink-to-700",
                                     CreateVictim,
                                     [](const Volume* v) { (void)Fat32TruncateAtPath(v, kVictim, 700); },
                                     [](const Volume* v, std::string* why) {
                                         return ReadAll(v, kVictim) == kVictimBytes.substr(0, 700) ||
                                                Expect(v, kVictim, kVictimBytes, why);
                                     },
                                     {kVictim}}),
              0u);
}

// The create rule (I1): create and append publish only durable clusters.
void TestVolatileCrashPublishes()
{
    EXPECT_EQ(RunCrashMatrix(CrashOp{"create",
                                     [](const Volume*) {},
                                     [](const Volume* v)
                                     { (void)Fat32CreateAtPath(v, kVictim, kVictimBytes.data(), kVictimBytes.size()); },
                                     [](const Volume* v, std::string* why)
                                     { return !Exists(v, kVictim) || Expect(v, kVictim, kVictimBytes, why); },
                                     {kVictim}}),
              0u);
    const std::string head = kVictimBytes.substr(0, 700);
    const std::string tail = Pattern(1500, 't');
    // Hoisted out of EXPECT_EQ: the setup lambda's own EXPECT_EQ would
    // otherwise shadow the outer expansion's locals (GCC -Wshadow).
    const auto append_failures = RunCrashMatrix(CrashOp{
        "append",
        [&](const Volume* v) { EXPECT_EQ(Fat32CreateAtPath(v, kVictim, head.data(), head.size()), 700); },
        [&](const Volume* v) { (void)Fat32AppendAtPath(v, kVictim, tail.data(), tail.size()); },
        [&](const Volume* v, std::string* why)
        { return ReadAll(v, kVictim) == head || Expect(v, kVictim, head + tail, why); },
        {kVictim}});
    EXPECT_EQ(append_failures, 0u);
    // WriteInDir growth (Fat32WriteAtPath across the old end, past the last
    // cluster). An in-place overwrite is not atomic (no data journal), so the
    // contract is: the untouched prefix survives, overwritten bytes hold old
    // or new, and the size is old or new - with every byte the new size
    // exposes past the old end holding the NEW data (never stale bytes or a
    // chain the FAT calls free).
    const std::string patch = Pattern(900, 'w');
    EXPECT_EQ(RunCrashMatrix(CrashOp{
                  "write-grow",
                  CreateVictim,
                  [&](const Volume* v) { (void)Fat32WriteAtPath(v, kVictim, 1200, patch.data(), patch.size()); },
                  [&](const Volume* v, std::string* why)
                  {
                      const std::string got = ReadAll(v, kVictim);
                      const std::size_t old_size = kVictimBytes.size();
                      bool ok = (got.size() == old_size || got.size() == 1200 + patch.size()) &&
                                got.compare(0, 1200, kVictimBytes, 0, 1200) == 0;
                      for (std::size_t i = 1200; ok && i < got.size(); ++i)
                      {
                          const bool is_new = got[i] == patch[i - 1200];
                          ok = is_new || (i < old_size && got[i] == kVictimBytes[i]);
                      }
                      if (!ok)
                          *why = "O1: /data/victim.bin holds bytes outside old-or-new (or stale past the old end)";
                      return ok;
                  },
                  {kVictim}}),
              0u);
}

// A failed write may still reach the media: when the record write that
// publishes a new file's chain reports failure after landing, the chain must
// be leaked, never freed under the live record (finding: rollback frees).
bool CleanBitSet(); // FAT[1] clean-shutdown bit of the image (defined below)

void TestLandedFailedRecordWriteLeaks()
{
    const Volume* v = Mount();
    const std::size_t base = Checkpoint();
    const u64 before = g_write_calls;
    EXPECT_EQ(Fat32CreateAtPath(v, kVictim, kVictimBytes.data(), kVictimBytes.size()),
              static_cast<i64>(kVictimBytes.size()));
    const u64 writes = g_write_calls - before;
    (void)Fat32Shutdown();
    Rewind(base);
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    v = Fat32Volume(idx);
    // The record write is the create's last write.
    g_land_fail_write_call = g_write_calls + writes - 1u;
    EXPECT_EQ(Fat32CreateAtPath(v, kVictim, kVictimBytes.data(), kVictimBytes.size()), -1);
    g_land_fail_write_call = ~u64{0};
    std::string why;
    EXPECT_TRUE(FsckImage(&why));
    if (!why.empty())
        std::fprintf(stderr, "landed failed record write: fsck: %s\n", why.c_str());
    (void)Fat32Shutdown();
    // The leak keeps the volume dirty: no clean unmount until an fsck.
    EXPECT_FALSE(CleanBitSet());
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    v = Fat32Volume(idx);
    EXPECT_EQ(ReadAll(v, kVictim), kVictimBytes); // the landed record names a durable chain
}

// Rename (sequence 5) and rename-over (sequence 6): never neither name.
void TestVolatileCrashRenames()
{
    constexpr const char kSrc[] = "/data/src.bin";
    constexpr const char kDstOtherDir[] = "/data2/dst.bin";
    constexpr const char kDstSameDir[] = "/data/dst.bin";
    const std::string old_dst = Pattern(1000, 'd');
    auto setup = [&](const Volume* v, bool with_dst, const char* dst)
    {
        EXPECT_TRUE(Fat32MkdirAtPath(v, "/data2"));
        EXPECT_EQ(Fat32CreateAtPath(v, kSrc, kVictimBytes.data(), kVictimBytes.size()),
                  static_cast<i64>(kVictimBytes.size()));
        if (with_dst)
            EXPECT_EQ(Fat32CreateAtPath(v, dst, old_dst.data(), old_dst.size()), static_cast<i64>(old_dst.size()));
    };
    auto one_of = [&](const Volume* v, const char* dst, bool dst_may_hold_old, std::string* why)
    {
        const std::string s = ReadAll(v, kSrc);
        const std::string d = ReadAll(v, dst);
        if (s == kVictimBytes && (d == "<absent>" || (dst_may_hold_old && d == old_dst)))
            return true;
        if (s == "<absent>" && d == kVictimBytes)
            return true;
        if (s == "<absent>" && d == "<absent>")
            *why = "O1: rename lost the file (neither name)";
        else if (s == kVictimBytes && d == kVictimBytes)
            *why = "O1: both names survive the remount (twin not settled)";
        else
            *why = "O1: rename left unexpected bytes";
        return false;
    };
    for (const char* dst : {kDstOtherDir, kDstSameDir})
    {
        EXPECT_EQ(RunCrashMatrix(CrashOp{dst == kDstOtherDir ? "rename-across-dirs" : "rename-same-dir",
                                         [&](const Volume* v) { setup(v, false, dst); },
                                         [&](const Volume* v) { (void)Fat32RenameAtPath(v, kSrc, dst); },
                                         [&](const Volume* v, std::string* why) { return one_of(v, dst, false, why); },
                                         {kSrc, dst}}),
                  0u);
    }
    EXPECT_EQ(
        RunCrashMatrix(CrashOp{"rename-overwrite",
                               [&](const Volume* v) { setup(v, true, kDstOtherDir); },
                               [&](const Volume* v) { (void)Fat32RenameAtPathOverwrite(v, kSrc, kDstOtherDir); },
                               [&](const Volume* v, std::string* why) { return one_of(v, kDstOtherDir, true, why); },
                               {kSrc, kDstOtherDir}}),
        0u);
}

// The privileged replace end to end (A.9): after any power cut and the next
// recovery, the target holds the old or the new bytes and no staging copy.
void TestVolatileCrashPrivilegedReplace()
{
    const std::string old_bytes = Pattern(1500, 'o');
    const std::string new_bytes = Pattern(1300, 'n');
    EXPECT_EQ(RunCrashMatrix(CrashOp{"privileged-replace",
                                     [&](const Volume* v) {
                                         EXPECT_TRUE(Write(v, kTarget, DataRoot(), old_bytes) == PrivFsWriteStatus::Ok);
                                     },
                                     [&](const Volume* v) { (void)Write(v, kTarget, DataRoot(), new_bytes); },
                                     [&](const Volume* v, std::string* why)
                                     {
                                         if (PrivFsRecover(v, kTarget, DataRoot()) == PrivFsRecoverStatus::Failed)
                                         {
                                             *why = "O1: recovery failed";
                                             return false;
                                         }
                                         if (Exists(v, kStaging))
                                         {
                                             *why = "O1: staging copy left after recovery";
                                             return false;
                                         }
                                         return ReadAll(v, kTarget) == old_bytes || Expect(v, kTarget, new_bytes, why);
                                     },
                                     {kTarget, "/data/cfg.txt.~pwbad0"}}),
              0u);
}

// Finding 2: a delete whose directory write FAILS on a file that is still
// referenced must leave no tracking state behind. Before the fix the orphan
// row was created (and the slot generation bumped) before the write; when the
// holder went away the reaper freed the chain of a record that was still
// live, and a remount handed those clusters to the next file.
std::atomic<u64> g_held_pos{0};
std::atomic<u64> g_held_gen{0};

bool HeldIdentity(u64 pos, u64 gen)
{
    return pos != 0 && pos == g_held_pos.load() && gen == g_held_gen.load();
}

void TestFailedDeleteOfReferencedFileTouchesNothing()
{
    static const bool registered = Fat32RegisterIdentityProbe(&HeldIdentity);
    EXPECT_TRUE(registered);
    const Volume* v = Mount();
    CreateVictim(v);
    DirEntry before{};
    EXPECT_TRUE(Fat32LookupPath(v, kVictim, &before));
    g_held_pos = before.slot_pos;
    g_held_gen = before.slot_gen;
    g_fail_write_lba = before.slot_pos / kSectorBytes;
    EXPECT_FALSE(Fat32DeleteAtPath(v, kVictim));
    g_fail_write_lba = ~u64{0};
    g_held_pos = 0;
    g_held_gen = 0;
    Fat32ReapUnreferenced(v);
    DirEntry after{};
    EXPECT_TRUE(Fat32LookupPath(v, kVictim, &after));
    EXPECT_EQ(after.slot_gen, before.slot_gen);
    (void)Fat32Shutdown();
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    v = Fat32Volume(idx);
    EXPECT_EQ(Fat32CreateAtPath(v, kOther, kOtherBytes.data(), kOtherBytes.size()),
              static_cast<i64>(kOtherBytes.size()));
    EXPECT_EQ(ReadAll(v, kVictim), kVictimBytes);
    EXPECT_EQ(ReadAll(v, kOther), kOtherBytes);
    std::string why;
    const bool fsck_ok = FsckImage(&why);
    if (!fsck_ok)
        std::fprintf(stderr, "failed delete of a referenced file: %s\n", why.c_str());
    EXPECT_TRUE(fsck_ok);
}

// Byte offset of `path`'s SFN record in the image (slot_pos is absolute).
u64 SlotPosOf(const Volume* v, const char* path)
{
    DirEntry e{};
    return Fat32LookupPath(v, path, &e) ? e.slot_pos : 0;
}

// Set / clear the FAT[1] clean-shutdown bit (bit 27) in both FAT copies of
// the durable image (nothing mounted).
void SetCleanBit(bool clean)
{
    u8* d = g_disk.data();
    const u32 reserved = Le16At(d + 14);
    const u32 nfats = d[16];
    const u32 fatsz = Le32At(d + 36);
    for (u32 copy = 0; copy < nfats; ++copy)
    {
        u8* p = d + (static_cast<std::size_t>(reserved) + static_cast<std::size_t>(copy) * fatsz) * kSectorBytes + 4;
        u32 e = Le32At(p);
        e = clean ? (e | 0x08000000u) : (e & ~0x08000000u);
        for (u32 i = 0; i < 4; ++i)
            p[i] = static_cast<u8>(e >> (8u * i));
    }
}

bool CleanBitSet()
{
    const u8* d = g_disk.data();
    return (Le32At(d + static_cast<std::size_t>(Le16At(d + 14)) * kSectorBytes + 4) & 0x08000000u) != 0;
}

// Make /data/b.bin's record name /data/a.bin's chain with `size` bytes (and
// a's attributes), as a torn rename (size == a's) or a cross-link (size
// differs) would. Returns a's bytes.
std::string CraftSharedPair(const Volume** v, u32 b_size, bool dirty)
{
    *v = Mount();
    const std::string a_bytes = kVictimBytes;
    EXPECT_EQ(Fat32CreateAtPath(*v, "/data/a.bin", a_bytes.data(), a_bytes.size()), static_cast<i64>(a_bytes.size()));
    EXPECT_EQ(Fat32CreateAtPath(*v, "/data/b.bin", "b", 1), 1);
    const u64 a_pos = SlotPosOf(*v, "/data/a.bin");
    const u64 b_pos = SlotPosOf(*v, "/data/b.bin");
    EXPECT_TRUE(a_pos != 0 && b_pos != 0);
    (void)Fat32Shutdown();
    EXPECT_TRUE(CleanBitSet());
    const u8* a = &g_disk[static_cast<std::size_t>(a_pos)];
    u8* b = &g_disk[static_cast<std::size_t>(b_pos)];
    b[11] = a[11];
    std::memcpy(b + 20, a + 20, 2);
    std::memcpy(b + 26, a + 26, 2);
    for (u32 i = 0; i < 4; ++i)
        b[28 + i] = static_cast<u8>(b_size >> (8u * i));
    SetCleanBit(!dirty);
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    *v = Fat32Volume(idx);
    return a_bytes;
}

void TestTwinsAndSharedChains()
{
    std::string why;
    // (a) An exact twin pair on a volume that was not cleanly unmounted (a
    // torn rename): the mount retires one record without freeing; the other
    // keeps the file, and deleting it later frees the chain exactly once.
    {
        const Volume* v = nullptr;
        const std::string bytes = CraftSharedPair(&v, static_cast<u32>(kVictimBytes.size()), /*dirty=*/true);
        const bool has_a = Exists(v, "/data/a.bin");
        const bool has_b = Exists(v, "/data/b.bin");
        EXPECT_TRUE(has_a != has_b);
        const char* survivor = has_a ? "/data/a.bin" : "/data/b.bin";
        EXPECT_EQ(ReadAll(v, survivor), bytes);
        EXPECT_TRUE(FsckImage(&why));
        EXPECT_TRUE(Fat32DeleteAtPath(v, has_a ? "/data/b.bin" : "/data/a.bin") == false);
        EXPECT_TRUE(Fat32DeleteAtPath(v, survivor));
        EXPECT_EQ(Fat32CreateAtPath(v, kOther, kOtherBytes.data(), kOtherBytes.size()),
                  static_cast<i64>(kOtherBytes.size()));
        EXPECT_EQ(ReadAll(v, kOther), kOtherBytes);
        EXPECT_TRUE(FsckImage(&why));
    }
    // (b) A mismatched pair (sizes differ) is a cross-link, not a twin: the
    // mount keeps both records, the chain is frozen (no truncate, no append,
    // no rename completion, never freed), and the volume stays dirty.
    {
        const Volume* v = nullptr;
        const std::string bytes = CraftSharedPair(&v, 100u, /*dirty=*/true);
        EXPECT_EQ(ReadAll(v, "/data/a.bin"), bytes);
        EXPECT_EQ(ReadAll(v, "/data/b.bin"), bytes.substr(0, 100));
        EXPECT_TRUE(Fat32TruncateAtPath(v, "/data/a.bin", 10) < 0);
        EXPECT_TRUE(Fat32AppendAtPath(v, "/data/b.bin", "x", 1) < 0);
        EXPECT_FALSE(Fat32RenameAtPath(v, "/data/a.bin", "/data/b.bin"));
        EXPECT_FALSE(Fat32RenameAtPathOverwrite(v, "/data/a.bin", "/data/b.bin"));
        EXPECT_TRUE(Exists(v, "/data/a.bin"));
        EXPECT_TRUE(Fat32DeleteAtPath(v, "/data/b.bin"));
        EXPECT_EQ(Fat32CreateAtPath(v, kOther, kOtherBytes.data(), kOtherBytes.size()),
                  static_cast<i64>(kOtherBytes.size()));
        EXPECT_EQ(ReadAll(v, "/data/a.bin"), bytes);
        EXPECT_EQ(ReadAll(v, kOther), kOtherBytes);
        const bool fsck_ok = FsckImage(&why);
        if (!fsck_ok)
            std::fprintf(stderr, "mismatched pair: %s\n", why.c_str());
        EXPECT_TRUE(fsck_ok);
        (void)Fat32Shutdown();
        EXPECT_FALSE(CleanBitSet());
    }
    // (c) Finding 3 without the scan (clean volume): a rename onto a record
    // that shares the source's chain but differs is refused, not "finished".
    {
        const Volume* v = nullptr;
        const std::string bytes = CraftSharedPair(&v, 100u, /*dirty=*/false);
        EXPECT_FALSE(Fat32RenameAtPath(v, "/data/a.bin", "/data/b.bin"));
        EXPECT_EQ(ReadAll(v, "/data/a.bin"), bytes);
        EXPECT_EQ(ReadAll(v, "/data/b.bin"), bytes.substr(0, 100));
    }
}

// A device with no flush (virtio-blk without F_FLUSH): every operation still
// works in issue order, frees are NOT inhibited (a deleted file's clusters are
// reused), and the "no flush support" WARN fires once per mount.
void TestNoFlushDeviceProceeds()
{
    const Volume* v = Mount();
    (void)Fat32Shutdown();
    g_flush_unsupported = true;
    g_no_flush_warns = 0;
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    v = Fat32Volume(idx);
    CreateVictim(v);
    EXPECT_EQ(Fat32AppendAtPath(v, kVictim, "tail", 4), 4);
    EXPECT_EQ(Fat32TruncateAtPath(v, kVictim, 700), 700);
    EXPECT_TRUE(Fat32RenameAtPath(v, kVictim, "/data/moved.bin"));
    EXPECT_EQ(ReadAll(v, "/data/moved.bin"), kVictimBytes.substr(0, 700));
    EXPECT_TRUE(Write(v, kTarget, DataRoot(), "via fs.write") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("via fs.write"));
    DirEntry moved{};
    EXPECT_TRUE(Fat32LookupPath(v, "/data/moved.bin", &moved));
    EXPECT_TRUE(Fat32DeleteAtPath(v, "/data/moved.bin"));
    EXPECT_EQ(g_no_flush_warns, 1);
    (void)Fat32Shutdown();
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    v = Fat32Volume(idx);
    // The rover restarts at cluster 2 on mount: a freed chain is handed out again.
    EXPECT_EQ(Fat32CreateAtPath(v, "/data/again.bin", kOtherBytes.data(), kOtherBytes.size()),
              static_cast<i64>(kOtherBytes.size()));
    DirEntry again{};
    EXPECT_TRUE(Fat32LookupPath(v, "/data/again.bin", &again));
    EXPECT_EQ(again.first_cluster, moved.first_cluster);
    EXPECT_EQ(g_no_flush_warns, 2); // once per mount
    EXPECT_TRUE(Fat32SyncStatus(v) == Fat32SyncResult::NoBarrier);
    EXPECT_TRUE(Fat32Sync(v));
    g_flush_unsupported = false;
    EXPECT_TRUE(Fat32SyncStatus(v) == Fat32SyncResult::Durable);
    EXPECT_TRUE(Fat32SyncStatus(nullptr) == Fat32SyncResult::Failed);
    std::string why;
    EXPECT_TRUE(FsckImage(&why));
}

// The staging copy's 8.3 alias resolves once its LFN run fails the checksum
// (fat32_dir.cpp falls back to the SFN): fs.write must refuse that name too.
void TestStagingAliasRefused()
{
    const Volume* v = Mount();
    PlantVerifiedStaging(v, "pending");
    const u64 pos = SlotPosOf(v, kStaging);
    EXPECT_TRUE(pos >= 32u);
    (void)Fat32Shutdown();
    u8* lfn = &g_disk[static_cast<std::size_t>(pos - 32u)];
    EXPECT_EQ(lfn[11], 0x0F);
    lfn[13] = static_cast<u8>(lfn[13] ^ 0xFFu);
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    v = Fat32Volume(idx);
    constexpr const char kAlias[] = "/data/CFGTXT~1.~PW";
    std::vector<u8> expect(duetos::web::priv::kPrivFsStagingHeaderBytes + 7);
    EXPECT_TRUE(duetos::web::priv::PrivFsEncodeStagingHeader("pending", 7, expect.data()));
    std::memcpy(expect.data() + duetos::web::priv::kPrivFsStagingHeaderBytes, "pending", 7);
    const std::string staged(expect.begin(), expect.end());
    EXPECT_EQ(ReadAll(v, kAlias), staged);
    EXPECT_TRUE(Write(v, kAlias, DataRoot(), "alias") == PrivFsWriteStatus::BadPath);
    EXPECT_TRUE(PrivFsRecover(v, kAlias, DataRoot()) == PrivFsRecoverStatus::BadPath);
    EXPECT_EQ(ReadAll(v, kAlias), staged);
}

// Flushes issued per operation as implemented (reported, and pinned loosely
// so a lost barrier shows up): no discard, then discard.
void TestFlushCountsPerOp()
{
    for (bool discard : {false, true})
    {
        g_discard_supported = discard;
        const Volume* v = Mount();
        (void)Fat32Shutdown();
        u32 idx = 99u;
        EXPECT_TRUE(Fat32Probe(0u, &idx));
        v = Fat32Volume(idx);
        auto count = [&](const char* label, auto fn)
        {
            const u64 before = g_flush_calls;
            fn();
            const u64 n = g_flush_calls - before;
            std::fprintf(stderr, "flushes (discard=%d) %-18s %llu\n", discard, label,
                         static_cast<unsigned long long>(n));
            return n;
        };
        count("first mutation", [&] { EXPECT_TRUE(Fat32MkdirAtPath(v, "/m")); });
        const u64 create = count("create 3 clusters", [&] { CreateVictim(v); });
        const u64 append = count("append 3 clusters",
                                 [&] { EXPECT_EQ(Fat32AppendAtPath(v, kVictim, kVictimBytes.data(), 1500), 1500); });
        const u64 shrink = count("shrink", [&] { EXPECT_EQ(Fat32TruncateAtPath(v, kVictim, 700), 700); });
        const u64 trunc0 = count("truncate to 0", [&] { EXPECT_EQ(Fat32TruncateAtPath(v, kVictim, 0), 0); });
        EXPECT_EQ(Fat32AppendAtPath(v, kVictim, kVictimBytes.data(), 1500), 1500);
        const u64 ren = count("rename across dirs", [&] { EXPECT_TRUE(Fat32RenameAtPath(v, kVictim, "/m/v.bin")); });
        const u64 del = count("delete", [&] { EXPECT_TRUE(Fat32DeleteAtPath(v, "/m/v.bin")); });
        const u64 replace = count("privileged replace",
                                  [&]
                                  {
                                      EXPECT_TRUE(Write(v, kTarget, DataRoot(), kVictimBytes) == PrivFsWriteStatus::Ok);
                                      EXPECT_TRUE(Write(v, kTarget, DataRoot(), kOtherBytes) == PrivFsWriteStatus::Ok);
                                  });
        EXPECT_TRUE(create >= 1u);
        EXPECT_TRUE(append >= 1u);
        EXPECT_TRUE(shrink >= 3u);
        EXPECT_TRUE(trunc0 >= 2u);
        EXPECT_TRUE(ren >= 2u);
        EXPECT_TRUE(del >= (discard ? 3u : 2u));
        EXPECT_TRUE(replace >= 4u);
    }
    g_discard_supported = false;
}

void TestStagingPathShape()
{
    char out[64];
    EXPECT_TRUE(duetos::web::priv::PrivFsStagingPath("/data/a.txt", out, sizeof(out)));
    EXPECT_STREQ(out, "/data/a.txt.~pwtmp");
    EXPECT_FALSE(duetos::web::priv::PrivFsStagingPath("/", out, sizeof(out)));
    EXPECT_FALSE(duetos::web::priv::PrivFsStagingPath("/data/", out, sizeof(out)));
    EXPECT_FALSE(duetos::web::priv::PrivFsStagingPath("/data/a.txt", out, 12));
    EXPECT_TRUE(PrivFsWriteReplace(nullptr, kTarget, DataRoot(), "x", 1) == PrivFsWriteStatus::NoVolume);
}

} // namespace

int main()
{
    TestStagingPathShape();
    TestReplaceCommits();
    TestStagingMustBeInScope();
    TestDirectoryTargetRefused();
    TestStaleStagingBesideLiveTarget();
    TestOrphanUnverifiedStagingQuarantined();
    TestVerifiedStagingRecovery();
    TestReservedNamesRefused();
    TestTornReleaseNeverCrossLinks(/*delete*/ -1);
    TestTornReleaseNeverCrossLinks(/*truncate to*/ 0);
    TestTornReleaseNeverCrossLinks(/*shrink to*/ 700);
    TestTornQuarantineRename(/*target_appears=*/false);
    TestTornQuarantineRename(/*target_appears=*/true);
    TestPromotedThenStageFailIsNotOldPreserved();
    TestCrashAtEveryWrite(/*target_exists=*/true);
    TestCrashAtEveryWrite(/*target_exists=*/false);
    TestHeldVolumeLockReportsBusy();
    TestDiskFullKeepsOldContents();
    TestStagingAliasRefused();
    TestNoFlushDeviceProceeds();
    TestTwinsAndSharedChains();
    TestFailedDeleteOfReferencedFileTouchesNothing();
    TestFlushCountsPerOp();
    TestVolatileCrashReleases();
    TestVolatileCrashPublishes();
    TestVolatileCrashRenames();
    TestVolatileCrashPrivilegedReplace();
    TestLandedFailedRecordWriteLeaks();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("web_priv_fs_write_w2f");
}

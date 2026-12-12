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
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/privilege/scope.h"
#include "web/priv_fs_write.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    if (handle != 0u || buf == nullptr || lba > g_sectors || count > g_sectors - lba)
        return -1;
    if (g_write_budget == 0)
        return -1;
    if (g_write_budget > 0)
        --g_write_budget;
    ++g_write_calls;
    for (u32 i = 0; i < count; ++i)
    {
        u8* sector = &g_disk[static_cast<std::size_t>(lba + i) * kSectorBytes];
        g_undo.push_back(UndoSector{lba + i, std::vector<u8>(sector, sector + kSectorBytes)});
    }
    std::memcpy(&g_disk[static_cast<std::size_t>(lba) * kSectorBytes], buf,
                static_cast<std::size_t>(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    return (handle == 0u && g_write_budget != 0) ? 0 : -1;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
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
void Log(LogLevel, const char*, const char*, const char*, u32) {}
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
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("web_priv_fs_write_w2f");
}

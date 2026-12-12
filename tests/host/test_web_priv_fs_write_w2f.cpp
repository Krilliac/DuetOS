// w2f (D-S14): the privileged `duetos.fs.write` executor must replace, never
// delete-first (kernel/web/priv_fs_write.cpp).
//
// Before the fix ExecFsWrite deleted the existing file (ignoring the result)
// and then created the new one, so a create that failed (disk full, I/O error,
// out of memory) lost the old contents. The executor now stages and verifies
// the new bytes beside the target, under the volume lock, before touching the
// old name, and the staging name must itself lie inside the armed roots.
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
    std::memcpy(&g_disk[static_cast<std::size_t>(lba) * kSectorBytes], buf,
                static_cast<std::size_t>(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceFlush(u32 handle)
{
    return handle == 0u ? 0 : -1;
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
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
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
using duetos::web::priv::PrivFsWriteReplace;
using duetos::web::priv::PrivFsWriteStatus;

const Volume* Mount()
{
    (void)Fat32Shutdown();
    g_sectors = kFormatSectors;
    g_disk.assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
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
void TestDiskFullKeepsOldContents()
{
    const Volume* v = Mount();
    const auto roots = DataRoot();
    const std::string old_bytes(4096, 'O');
    EXPECT_TRUE(Write(v, kTarget, roots, old_bytes) == PrivFsWriteStatus::Ok);

    // Fill every remaining cluster with filler files, largest first.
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

// A stale staging file next to a live target (left by an interrupted
// earlier write) is dropped and the write commits.
void TestStaleStagingBesideLiveTarget()
{
    const Volume* v = Mount();
    const auto roots = DataRoot();
    EXPECT_TRUE(Write(v, kTarget, roots, "live") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(Fat32CreateAtPath(v, kStaging, "stale!", 6), 6);
    EXPECT_TRUE(Write(v, kTarget, roots, "fresh") == PrivFsWriteStatus::Ok);
    EXPECT_EQ(ReadAll(v, kTarget), std::string("fresh"));
    EXPECT_FALSE(Exists(v, kStaging));
}

// With no live target a non-matching staging file may be the only copy of
// the previous write: it is never clobbered.
void TestOrphanStagingNotClobbered()
{
    const Volume* v = Mount();
    EXPECT_EQ(Fat32CreateAtPath(v, kStaging, "recovery", 8), 8);
    EXPECT_TRUE(Write(v, kTarget, DataRoot(), "other bytes") == PrivFsWriteStatus::Failed);
    EXPECT_EQ(ReadAll(v, kStaging), std::string("recovery"));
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
    TestOrphanStagingNotClobbered();
    TestHeldVolumeLockReportsBusy();
    TestDiskFullKeepsOldContents();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("web_priv_fs_write_w2f");
}

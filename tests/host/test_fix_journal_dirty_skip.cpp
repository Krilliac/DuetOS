// The 1 Hz tick rewrites KERNEL.FIX only when the journal changed since the
// last write, and every change a reader can see counts: a new record, a
// repeat-count bump, and `dfix mark-done` setting the audited bit.
//
// Links the real kernel/diag/fix_journal.cpp and fix_journal_persist.cpp over
// an in-memory FAT32 stand-in that counts the writes.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "cpu/percpu.h"
#include "debug/probes.h"
#include "diag/fix_journal.h"
#include "diag/fix_journal_persist.h"
#include "drivers/storage/nvme.h"
#include "fs/fat32.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"
#include "time/timekeeper.h"
#include "util/string.h"
#include "util/symbols.h"

#include <cstdlib>
#include <cstring>
#include <map>
#include <string>
#include <vector>

using namespace duetos;

namespace
{
fs::fat32::Volume g_vol{};
std::map<std::string, std::vector<u8>> g_files;
u32 g_writes = 0;
bool g_fail_writes = false;
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
SerialLineGuard::SerialLineGuard() {}
SerialLineGuard::~SerialLineGuard() {}
} // namespace duetos::arch

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
} // namespace duetos::core

namespace duetos::core
{
// util/string.h's checked wrappers panic through this; nothing here overruns.
void BoundsCheckedFailed(const char*, duetos::usize, duetos::usize)
{
    std::abort();
}
} // namespace duetos::core

// Every record here carries its own pin, and the trap mailbox is never used.
namespace duetos::core
{
bool ResolveAddress(u64, SymbolResolution*)
{
    return false;
}
} // namespace duetos::core

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return 0;
}
} // namespace duetos::cpu

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::time
{
u64 MonotonicNs()
{
    return 0;
}
} // namespace duetos::time

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
void AdaptiveMutexLock(AdaptiveMutex&) {}
void AdaptiveMutexUnlock(AdaptiveMutex&) {}
} // namespace duetos::sync

namespace duetos::sched
{
Task* CurrentTask()
{
    return nullptr;
}
void MutexLock(Mutex*) {}
void MutexUnlock(Mutex*) {}
} // namespace duetos::sched

namespace duetos::drivers::storage
{
bool NvmeAvailable()
{
    return false;
}
bool NvmePanicWriteFixJournal(const u8*, u64)
{
    return false;
}
} // namespace duetos::drivers::storage

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32 idx)
{
    return (idx == 0) ? &g_vol : nullptr;
}
bool Fat32LookupPath(const Volume*, const char* path, DirEntry* out)
{
    const auto it = g_files.find(path);
    if (it == g_files.end())
        return false;
    if (out != nullptr)
    {
        *out = DirEntry{};
        out->size_bytes = static_cast<u32>(it->second.size());
    }
    return true;
}
i64 Fat32ReadAt(const Volume*, const DirEntry*, u64, void*, u64)
{
    return -1;
}
bool Fat32DeleteAtPath(const Volume*, const char* path)
{
    return g_files.erase(path) > 0;
}
bool Fat32RenameAtPath(const Volume*, const char* src, const char* dst)
{
    const auto it = g_files.find(src);
    if (it == g_files.end())
        return false;
    g_files[dst] = std::move(it->second);
    g_files.erase(it);
    return true;
}
Fat32ReplaceStatus Fat32ReplaceAtPathPreservingOld(const Volume*, const char* final_path, const char*, const void* buf,
                                                   u64 len)
{
    if (g_fail_writes)
        return Fat32ReplaceStatus::OldPreserved;
    ++g_writes;
    const auto* src = static_cast<const u8*>(buf);
    g_files[final_path] = std::vector<u8>(src, src + len);
    return Fat32ReplaceStatus::Committed;
}
} // namespace duetos::fs::fat32

namespace
{

constexpr u64 kHeaderBytes = 16;

u64 PersistedCount()
{
    const auto& f = g_files["KERNEL.FIX"];
    return (f.size() < kHeaderBytes) ? 0 : (f.size() - kHeaderBytes) / sizeof(diag::FixRecord);
}

// Records are oldest-first on disk.
diag::FixRecord Persisted(u64 i)
{
    diag::FixRecord r{};
    const auto& f = g_files["KERNEL.FIX"];
    if (f.size() >= kHeaderBytes + (i + 1u) * sizeof(r))
        std::memcpy(&r, f.data() + kHeaderBytes + i * sizeof(r), sizeof(r));
    return r;
}

// Writes made by `ticks` periodic ticks.
u32 Tick(u32 ticks = 1)
{
    const u32 before = g_writes;
    for (u32 i = 0; i < ticks; ++i)
        diag::FixJournalPersistPeriodicTick();
    return g_writes - before;
}

bool Record(const char* pin)
{
    return diag::FixJournalRecord(diag::FixDetector::GapMarker, pin, "h", 0, 0).has_value();
}

void TestDirtySkip()
{
    diag::FixJournalInit();
    EXPECT_TRUE(Record("pin.a"));
    EXPECT_TRUE(diag::FixJournalPersistInstall());
    diag::FixJournalPersistEnablePeriodic();
    EXPECT_EQ(PersistedCount(), 1u);

    // Idle: no disk writes at all.
    EXPECT_EQ(Tick(5), 0u);

    // A new record is written once, then idle again.
    EXPECT_TRUE(Record("pin.b"));
    EXPECT_EQ(Tick(3), 1u);
    EXPECT_EQ(PersistedCount(), 2u);

    // A repeat of a known record changes its count on disk.
    EXPECT_TRUE(Record("pin.a"));
    EXPECT_EQ(Tick(3), 1u);
    EXPECT_EQ(Persisted(0).repeat_count, 2u);

    // A write that fails leaves the journal dirty.
    EXPECT_TRUE(Record("pin.c"));
    g_fail_writes = true;
    EXPECT_EQ(Tick(), 0u);
    g_fail_writes = false;
    EXPECT_EQ(Tick(3), 1u);
    EXPECT_EQ(PersistedCount(), 3u);

    // An explicit flush always writes, changed or not.
    const u32 before = g_writes;
    EXPECT_TRUE(diag::FixJournalPersistFlush());
    EXPECT_EQ(g_writes, before + 1u);
    EXPECT_EQ(Tick(3), 0u);
}

void TestAuditedMarkReachesDisk()
{
    // wiki/security/Fix-Journal.md: the audited bit persists into the next
    // FAT32 flush.
    const diag::FixRecord first = Persisted(0);
    EXPECT_EQ(first.flags & diag::kFixFlagAudited, 0);
    EXPECT_TRUE(diag::FixJournalMarkAudited(first.seq).has_value());
    EXPECT_EQ(Tick(3), 1u);
    EXPECT_EQ(Persisted(0).flags & diag::kFixFlagAudited, diag::kFixFlagAudited);

    // Marking it again, or a sequence that does not exist, changes nothing.
    EXPECT_TRUE(diag::FixJournalMarkAudited(first.seq).has_value());
    EXPECT_FALSE(diag::FixJournalMarkAudited(9999u).has_value());
    EXPECT_EQ(Tick(3), 0u);
}

} // namespace

int main()
{
    TestDirtySkip();
    TestAuditedMarkReachesDisk();
    return duetos_host_test::finish_main("fix_journal_dirty_skip");
}

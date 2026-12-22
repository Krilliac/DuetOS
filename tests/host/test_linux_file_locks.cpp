/*
 * Hosted test: kernel/fs/locks.{h,cpp} pure rules + global lock table TSan
 * stress, linux_file_locks.h LinuxPosixLockRange, and linux_ofd_pool.h
 * monotonic lock_gen OFD final-release callback.
 */

#include "host_test_helper.h"

#include "fs/locks.h"
#include "proc/linux_ofd_pool.h"
#include "subsystems/linux/linux_file_locks.h"

#include <atomic>
#include <thread>
#include <vector>

using duetos::i64;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::fs::locks;
using duetos::subsystems::linux::internal::kEINVAL;
using duetos::subsystems::linux::internal::kEOVERFLOW;
using duetos::subsystems::linux::internal::LinuxPosixLockRange;

namespace
{

constexpr FileLockKey kFile{3, 42};
constexpr FileLockKey kOther{3, 43};
constexpr u64 kOfdA = 0x1001;
constexpr u64 kOfdB = 0x2002;
constexpr u64 kPidA = 10;
constexpr u64 kPidB = 11;

FileLockTable g_t{};

bool Flock(const FileLockKey& k, u64 ofd, u8 type, LockResult want)
{
    return FlockApply(g_t, k, ofd, type) == want;
}

bool Posix(u64 owner, u8 type, u64 s, u64 e, LockResult want)
{
    u64 holder = 0;
    return PosixSet(g_t, kFile, owner, type, s, e, &holder) == want;
}

void TestFlockTwoOfds()
{
    g_t = FileLockTable{};
    EXPECT_TRUE(Flock(kFile, kOfdA, kLockWrite, LockResult::Ok));
    EXPECT_TRUE(Flock(kFile, kOfdB, kLockWrite, LockResult::Conflict));
    EXPECT_TRUE(Flock(kFile, kOfdB, kLockRead, LockResult::Conflict));
    EXPECT_TRUE(Flock(kOther, kOfdB, kLockWrite, LockResult::Ok));
    EXPECT_TRUE(Flock(kFile, kOfdA, kLockWrite, LockResult::Ok));
    EXPECT_TRUE(Flock(kFile, kOfdA, kLockUnlock, LockResult::Ok));
    EXPECT_TRUE(Flock(kFile, kOfdB, kLockWrite, LockResult::Ok));
    LockReleaseOwner(g_t, LockFlavor::Flock, kOfdB);
    EXPECT_TRUE(Flock(kFile, kOfdA, kLockWrite, LockResult::Ok));
    EXPECT_TRUE(Flock(kFile, kOfdB, kLockUnlock, LockResult::Ok));
}

void TestFlockSharedAndConversion()
{
    g_t = FileLockTable{};
    EXPECT_TRUE(Flock(kFile, kOfdA, kLockRead, LockResult::Ok));
    EXPECT_TRUE(Flock(kFile, kOfdB, kLockRead, LockResult::Ok));
    // Upgrade drops old lock first (Linux flock_lock_inode).
    EXPECT_TRUE(Flock(kFile, kOfdA, kLockWrite, LockResult::Conflict));
    EXPECT_TRUE(Flock(kFile, kOfdB, kLockWrite, LockResult::Ok));
}

void TestFlavoursIndependent()
{
    g_t = FileLockTable{};
    EXPECT_TRUE(Flock(kFile, kOfdA, kLockWrite, LockResult::Ok));
    EXPECT_TRUE(Posix(kPidB, kLockWrite, 0, kLockOffsetMax, LockResult::Ok));
}

void TestPosixRanges()
{
    g_t = FileLockTable{};
    EXPECT_TRUE(Posix(kPidA, kLockWrite, 0, 99, LockResult::Ok));
    EXPECT_TRUE(Posix(kPidA, kLockRead, 50, 60, LockResult::Ok));
    EXPECT_TRUE(Posix(kPidB, kLockWrite, 100, 199, LockResult::Ok));
    EXPECT_TRUE(Posix(kPidB, kLockRead, 55, 55, LockResult::Ok));
    EXPECT_TRUE(Posix(kPidB, kLockRead, 40, 40, LockResult::Conflict));
    const FileLock* c = PosixFindConflict(g_t, kFile, kPidB, kLockWrite, 10, 10);
    EXPECT_TRUE(c != nullptr && c->owner == kPidA && c->start == 0 && c->end == 49);
    EXPECT_TRUE(Posix(kPidA, kLockUnlock, 20, 29, LockResult::Ok));
    EXPECT_TRUE(Posix(kPidB, kLockWrite, 20, 29, LockResult::Ok));
    EXPECT_TRUE(Posix(kPidB, kLockWrite, 19, 19, LockResult::Conflict));
    EXPECT_TRUE(Posix(kPidB, kLockWrite, 30, 30, LockResult::Conflict));
    PosixReleaseOwnerFile(g_t, kFile, kPidA);
    EXPECT_TRUE(PosixFindConflict(g_t, kFile, kPidB, kLockWrite, 0, 99) == nullptr);
    EXPECT_TRUE(PosixFindConflict(g_t, kFile, kPidA, kLockWrite, 20, 20) != nullptr);
}

void TestPosixNoSpaceIsAtomic()
{
    g_t = FileLockTable{};
    for (u32 i = 0; i < kFileLockCap; ++i)
        EXPECT_TRUE(Posix(100 + i, kLockRead, i * 10, i * 10 + 9, LockResult::Ok));
    EXPECT_EQ(LockFreeCount(g_t), 0u);
    EXPECT_TRUE(Posix(999, kLockRead, 5000, 5000, LockResult::NoSpace));
    EXPECT_TRUE(Posix(100, kLockUnlock, 4, 5, LockResult::NoSpace));
    EXPECT_TRUE(PosixFindConflict(g_t, kFile, 999, kLockWrite, 4, 4) != nullptr);
    EXPECT_TRUE(Posix(100, kLockWrite, 0, 9, LockResult::Ok));
    LockReleaseOwner(g_t, LockFlavor::Posix, 101);
    EXPECT_TRUE(Posix(999, kLockRead, 5000, 5000, LockResult::Ok));
}

void TestPosixLockRange()
{
    u64 s = 0;
    u64 e = 0;
    EXPECT_EQ(LinuxPosixLockRange(0, 0, 0, &s, &e), 0);
    EXPECT_EQ(s, 0u);
    EXPECT_EQ(e, kLockOffsetMax);
    EXPECT_EQ(LinuxPosixLockRange(100, 10, 5, &s, &e), 0);
    EXPECT_EQ(s, 110u);
    EXPECT_EQ(e, 114u);
    EXPECT_EQ(LinuxPosixLockRange(0, 10, -4, &s, &e), 0);
    EXPECT_EQ(s, 6u);
    EXPECT_EQ(e, 9u);
    EXPECT_EQ(LinuxPosixLockRange(0, 2, -4, &s, &e), kEINVAL);
    EXPECT_EQ(LinuxPosixLockRange(0, -1, 1, &s, &e), kEINVAL);
    EXPECT_EQ(LinuxPosixLockRange(10, static_cast<i64>(kLockOffsetMax), 1, &s, &e), kEOVERFLOW);
    EXPECT_EQ(LinuxPosixLockRange(0, static_cast<i64>(kLockOffsetMax) - 1, 3, &s, &e), kEOVERFLOW);
}

u64 g_last_released_ofd_key = 0;
u32 g_release_calls = 0;

void RecordOfdRelease(u64 lock_key)
{
    g_last_released_ofd_key = lock_key;
    ++g_release_calls;
    ReleaseFlockOwner(lock_key);
}

void TestOfdFinalReleaseHookAndRecycledSlot()
{
    using namespace duetos::core::linux_ofd;
    constexpr u32 kCap = 2;
    OpenFileDescription pool[kCap]{};
    duetos::sync::SpinLock lock{};
    g_last_released_ofd_key = 0;
    g_release_calls = 0;

    // Allocate OFD slot 1 with lock_gen=101, take a flock lock, dup (retain).
    const u16 ofd1 = OfdAllocLocked(pool, kCap, 0, 2, 0, 0, 0, 0, 0, 0, 101);
    EXPECT_EQ(ofd1, 1u);
    EXPECT_TRUE(OfdRetainLocked(pool, kCap, ofd1));
    EXPECT_TRUE(FlockApplyGlobal(kFile, 101, kLockWrite) == LockResult::Ok);
    EXPECT_TRUE(FlockApplyGlobal(kFile, 999, kLockWrite) == LockResult::Conflict);

    // Non-last close (dup remains): hook must NOT fire, lock must persist.
    OfdReleaseAndReap(pool, kCap, lock, ofd1, &RecordOfdRelease);
    EXPECT_EQ(g_release_calls, 0u);
    EXPECT_TRUE(FlockApplyGlobal(kFile, 999, kLockWrite) == LockResult::Conflict);

    // Last close: hook MUST fire with lock_gen=101 and release the lock.
    OfdReleaseAndReap(pool, kCap, lock, ofd1, &RecordOfdRelease);
    EXPECT_EQ(g_release_calls, 1u);
    EXPECT_EQ(g_last_released_ofd_key, 101ull);
    EXPECT_TRUE(FlockApplyGlobal(kFile, 999, kLockWrite) == LockResult::Ok);

    // Recycled slot gets a fresh lock_gen=102 and does not alias 101.
    const u16 ofd_reused = OfdAllocLocked(pool, kCap, 0, 2, 0, 0, 0, 0, 0, 0, 102);
    EXPECT_EQ(ofd_reused, ofd1);
    EXPECT_TRUE(FlockApplyGlobal(kFile, 102, kLockWrite) == LockResult::Conflict);
    ReleaseFlockOwner(999);
    EXPECT_TRUE(FlockApplyGlobal(kFile, 102, kLockWrite) == LockResult::Ok);
    OfdReleaseAndReap(pool, kCap, lock, ofd_reused, &RecordOfdRelease);
    EXPECT_EQ(g_release_calls, 2u);
    EXPECT_EQ(g_last_released_ofd_key, 102ull);
}

void TestGlobalLockTableTsanStress()
{
    constexpr int kThreads = 4;
    constexpr int kIters = 2000;
    std::atomic<u64> ex_holders{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < kThreads; ++t)
    {
        threads.emplace_back(
            [t, &ex_holders]
            {
                const u64 ofd_key = 5000ull + static_cast<u64>(t);
                const u64 pid = 500ull + static_cast<u64>(t);
                const FileLockKey key{99, 77};
                for (int i = 0; i < kIters; ++i)
                {
                    if (FlockApplyGlobal(key, ofd_key, kLockWrite) == LockResult::Ok)
                    {
                        const u64 prev = ex_holders.fetch_add(1, std::memory_order_acq_rel);
                        EXPECT_EQ(prev, 0ull);
                        ex_holders.fetch_sub(1, std::memory_order_acq_rel);
                        ReleaseFlockOwner(ofd_key);
                    }
                    u64 holder = 0;
                    const u64 s = static_cast<u64>(i % 8) * 16ull;
                    (void)PosixSetGlobal(key, pid, kLockRead, s, s + 7, &holder);
                    if ((i & 7) == 0)
                        ReleasePosixOwnerFile(key, pid);
                }
                ReleaseFlockOwner(ofd_key);
                ReleasePosixOwner(pid);
            });
    }
    for (auto& th : threads)
        th.join();
    EXPECT_EQ(ex_holders.load(), 0ull);
}

} // namespace

// Host shims: real ticket spinlock semantics for TSan, plus unused FAT32/log symbols.
namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& l)
{
    const u32 ticket = __atomic_fetch_add(&l.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&l.now_serving, __ATOMIC_ACQUIRE) != ticket)
        std::this_thread::yield();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock& l, IrqFlags)
{
    __atomic_fetch_add(&l.now_serving, 1u, __ATOMIC_RELEASE);
}
} // namespace duetos::sync

namespace duetos::core
{
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::fs
{
void RamVolNodeRelease(u64) {} // no RamVol file here: ram_node_ref stays 0
} // namespace duetos::fs

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
void Fat32ReapUnreferenced(const Volume*) {}
} // namespace duetos::fs::fat32

void TestLockRekey()
{
    g_t = FileLockTable{};
    constexpr FileLockKey kPending{1ull << 32, 0x8000'0000'0000'1234ull};
    constexpr FileLockKey kCommitted{1ull << 32, 0x0000'0077'0000'0055ull};
    EXPECT_TRUE(Flock(kPending, kOfdA, kLockWrite, LockResult::Ok));
    u64 holder = 0;
    EXPECT_TRUE(PosixSet(g_t, kPending, kPidA, kLockWrite, 0, 9, &holder) == LockResult::Ok);
    EXPECT_TRUE(Flock(kOther, kOfdB, kLockWrite, LockResult::Ok));
    // Rekey to self is a no-op.
    LockRekey(g_t, kPending, kPending);
    EXPECT_TRUE(Flock(kPending, kOfdB, kLockWrite, LockResult::Conflict));
    // Rekey moves both flock and POSIX rows and leaves unrelated keys intact.
    LockRekey(g_t, kPending, kCommitted);
    EXPECT_TRUE(Flock(kPending, kOfdB, kLockWrite, LockResult::Ok));
    EXPECT_TRUE(Flock(kPending, kOfdB, kLockUnlock, LockResult::Ok));
    EXPECT_TRUE(Flock(kCommitted, kOfdB, kLockWrite, LockResult::Conflict));
    EXPECT_TRUE(Flock(kCommitted, kOfdA, kLockUnlock, LockResult::Ok));
    EXPECT_TRUE(Flock(kCommitted, kOfdB, kLockWrite, LockResult::Ok));
    EXPECT_TRUE(PosixFindConflict(g_t, kCommitted, kPidB, kLockWrite, 5, 5) != nullptr);
    EXPECT_TRUE(PosixFindConflict(g_t, kPending, kPidB, kLockWrite, 5, 5) == nullptr);
    EXPECT_TRUE(Flock(kOther, kOfdA, kLockWrite, LockResult::Conflict));
    // Conflicting pre-existing row on new_key blocks overwriting exclusion.
    EXPECT_TRUE(Flock(kPending, kOfdA, kLockWrite, LockResult::Ok));
    LockRekey(g_t, kPending, kCommitted);
    EXPECT_TRUE(Flock(kPending, kOfdB, kLockWrite, LockResult::Conflict));
    EXPECT_TRUE(Flock(kCommitted, kOfdA, kLockWrite, LockResult::Conflict));
}

int main()
{
    TestFlockTwoOfds();
    TestFlockSharedAndConversion();
    TestFlavoursIndependent();
    TestPosixRanges();
    TestPosixNoSpaceIsAtomic();
    TestPosixLockRange();
    TestLockRekey();
    TestOfdFinalReleaseHookAndRecycledSlot();
    TestGlobalLockTableTsanStress();
    return duetos_host_test::finish_main("linux_file_locks");
}

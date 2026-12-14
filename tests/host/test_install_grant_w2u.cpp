// w2u: the install grant on the block write guard (kernel/drivers/storage/
// block.cpp + install_grant.h), driven through the real BlockDeviceWrite.
//
//  - Under Deny, a write to the protective MBR / GPT header of a whole disk
//    is refused for everyone WITHOUT a grant (the boot-sector protection that
//    must stay intact).
//  - While a BlockInstallGrant is held for disk A, writes to A's guarded LBAs
//    pass; disk B (another device) stays refused; unguarded LBAs are
//    unaffected either way.
//  - The grant ends with its scope (RAII): the same write is refused again.
//  - One grant system-wide; a partition view cannot hold one; a detached or
//    reused slot cannot inherit one (generation bound).
//  - The health checker's hook (BlockInstallAuthorizedHashTake, consumed by
//    the install window's re-baseline) yields only the exact sector a
//    SUCCESSFUL grant write left: a failed write leaves no mark, a mark dies
//    with the grant, a reinstall that rewrites an identical PMBR cannot
//    launder a later tamper, and a sector that differs from the authorized
//    one is reported.
//  - The grant is bound to the task that took it: another task's write to
//    the bound disk's LBA 0/1 during the grant is refused and leaves no mark
//    (Mythos B1). A device whose sectors are not 512 bytes is never waived.
//  - The grant refuses a slot whose generation moved since validation, and
//    never waives a non-boot-sector rule.
//  - A discard of a guarded LBA is never exempted by the grant.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "drivers/storage/install_grant.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"
#include "util/saturating.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes == 0 ? nullptr : std::malloc(static_cast<std::size_t>(bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
bool TryVirtToPhys(uptr, PhysAddr*)
{
    return false;
}
} // namespace duetos::mm

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock& lock)
{
    const u32 ticket = __atomic_fetch_add(&lock.next_ticket, 1u, __ATOMIC_RELAXED);
    while (__atomic_load_n(&lock.now_serving, __ATOMIC_ACQUIRE) != ticket)
    {
    }
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock& lock, IrqFlags)
{
    __atomic_fetch_add(&lock.now_serving, 1u, __ATOMIC_RELEASE);
}
} // namespace duetos::sync

// The block layer asks the scheduler who is writing; the test plays tasks.
namespace
{
duetos::u64 g_fake_task = 100;
}
namespace duetos::sched
{
u64 CurrentTaskId()
{
    return g_fake_task;
}
} // namespace duetos::sched

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64 val)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s val=0x%llx\n", sub ? sub : "", msg ? msg : "",
                 static_cast<unsigned long long>(val));
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
TraceScope::TraceScope(const char*, const char*) : m_subsystem(nullptr), m_name(nullptr), m_enter_us(0), m_slot(-1) {}
TraceScope::~TraceScope() {}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage;

struct FakeDisk
{
    std::vector<u8> media;
    u32 writes = 0;
    u32 discards = 0;
    bool fail_writes = false;
};

i32 FakeRead(void* c, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    std::memcpy(buf, d->media.data() + lba * 512, u64(count) * 512);
    return 0;
}

i32 FakeWrite(void* c, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<FakeDisk*>(c);
    ++d->writes;
    if (d->fail_writes)
        return -1;
    std::memcpy(d->media.data() + lba * 512, buf, u64(count) * 512);
    return 0;
}

i32 FakeDiscard(void* c, u64, u32)
{
    ++static_cast<FakeDisk*>(c)->discards;
    return 0;
}

constinit const BlockOps kFakeOps = {&FakeRead, &FakeWrite, nullptr, &FakeDiscard};

constexpr u64 kSectors = 4096;

u32 RegisterFake(FakeDisk& d, const char* name, u32 sector_size = 512)
{
    d.media.assign(kSectors * sector_size, 0);
    BlockDesc desc{};
    desc.name = name;
    desc.ops = &kFakeOps;
    desc.cookie = &d;
    desc.sector_size = sector_size;
    desc.sector_count = kSectors;
    return BlockDeviceRegister(desc);
}

u8 g_sector[512];

i32 WriteLbaPattern(u32 h, u64 lba, u8 pattern)
{
    std::memset(g_sector, pattern, sizeof(g_sector));
    return BlockDeviceWrite(h, lba, 1, g_sector);
}

i32 WriteLba(u32 h, u64 lba)
{
    return WriteLbaPattern(h, lba, 0xA5);
}

u64 DiskHash(FakeDisk& d, u32 lba)
{
    return InstallGrantHashSector(d.media.data() + u64(lba) * 512);
}

// True when a grant mark exists for (h, lba) AND it equals `now_hash`; the
// mark is consumed either way.
bool TakeMatches(u32 h, u32 lba, u64 now_hash)
{
    u64 marked = 0;
    return BlockInstallAuthorizedHashTake(h, lba, &marked) && marked == now_hash;
}

// The checker side, as diag/runtime_checker.cpp runs it. Inside the install
// window (RebaselineInstallGrantSectorsLocked): a mark whose hash equals the
// disk moves the baseline; a mark that differs is a report. Outside it
// (CheckBootSectors): any change from the baseline is a report.
bool WindowRebaselineReports(FakeDisk& d, u32 h, u32 lba, u64& baseline)
{
    u64 marked = 0;
    if (!BlockInstallAuthorizedHashTake(h, lba, &marked))
        return false;
    if (DiskHash(d, lba) != marked)
        return true;
    baseline = marked;
    return false;
}

bool ScanReports(FakeDisk& d, u32 lba, u64 baseline)
{
    return DiskHash(d, lba) != baseline;
}

void ArmGuard(u32 h)
{
    BlockWriteGuardAddRule(h, 0, 1, "MBR / protective MBR");
    BlockWriteGuardAddRule(h, 1, 1, "GPT primary header");
}

void TestGrantScopesTheGuard()
{
    FakeDisk da, db;
    const u32 a = RegisterFake(da, "nvme0n1");
    const u32 b = RegisterFake(db, "nvme1n1");
    EXPECT_TRUE(a != kBlockHandleInvalid && b != kBlockHandleInvalid && a != b);
    ArmGuard(a);
    ArmGuard(b);
    BlockWriteGuardSetMode(WriteGuardMode::Deny);

    // No grant: the boot sector of every disk is refused.
    EXPECT_TRUE(WriteLba(a, 0) < 0);
    EXPECT_TRUE(WriteLba(a, 1) < 0);
    EXPECT_TRUE(WriteLba(b, 0) < 0);
    EXPECT_EQ(da.writes, 0u);
    EXPECT_FALSE(TakeMatches(a, 0, DiskHash(da, 0)));

    const u64 denies_before = BlockWriteGuardDenyCount();
    u64 hash0 = 0;
    {
        BlockInstallGrant grant(a, BlockDeviceGeneration(a));
        EXPECT_TRUE(grant.Held());
        EXPECT_TRUE(WriteLba(a, 0) == 0);
        EXPECT_TRUE(WriteLba(a, 1) == 0);
        EXPECT_TRUE(WriteLba(a, 100) == 0); // not a guarded LBA anyway
        EXPECT_EQ(da.writes, 3u);
        hash0 = DiskHash(da, 0);
        // The other disk keeps its protection while the grant is live.
        EXPECT_TRUE(WriteLba(b, 0) < 0);
        EXPECT_TRUE(WriteLba(b, 1) < 0);
        EXPECT_EQ(db.writes, 0u);
        // A discard is a different primitive: still guarded under the grant.
        EXPECT_TRUE(BlockDeviceDiscard(a, 0, 1) < 0);
        EXPECT_EQ(da.discards, 0u);
        // A second grant cannot be taken while one is live.
        BlockInstallGrant second(b, BlockDeviceGeneration(b));
        EXPECT_FALSE(second.Held());
        EXPECT_TRUE(WriteLba(b, 0) < 0);
        // Inside the scope the checker accepts exactly the authorized sectors.
        EXPECT_TRUE(TakeMatches(a, 0, hash0));
        EXPECT_FALSE(TakeMatches(a, 0, hash0)); // consumed
        EXPECT_FALSE(TakeMatches(b, 0, hash0));
        EXPECT_FALSE(TakeMatches(a, 2, hash0));
    }
    // 3 refusals on b (2 + 1 under `second`) and the refused discard.
    EXPECT_EQ(BlockWriteGuardDenyCount() - denies_before, 4u);

    // Grant gone with its scope: the very same writes are refused again.
    EXPECT_TRUE(WriteLba(a, 0) < 0);
    EXPECT_TRUE(WriteLba(a, 1) < 0);
    EXPECT_EQ(da.writes, 3u);

    // A new grant needs a new object; it works for b, not for a.
    {
        BlockInstallGrant again(b, BlockDeviceGeneration(b));
        EXPECT_TRUE(again.Held());
        EXPECT_TRUE(WriteLba(b, 0) == 0);
        EXPECT_TRUE(WriteLba(a, 0) < 0);
    }
    EXPECT_TRUE(WriteLba(b, 0) < 0);
}

// Review BLOCKING: the authorized mark must not launder a later tamper.
void TestMarkCannotLaunderTamper()
{
    FakeDisk d;
    const u32 h = RegisterFake(d, "nvme3n1");
    ArmGuard(h);
    BlockWriteGuardSetMode(WriteGuardMode::Deny);

    // First install: PMBR pattern P lands; the checker baselines it.
    u64 baseline = DiskHash(d, 0);
    {
        BlockInstallGrant g(h, BlockDeviceGeneration(h));
        EXPECT_TRUE(g.Held());
        EXPECT_TRUE(WriteLbaPattern(h, 0, 0x55) == 0);
        EXPECT_FALSE(WindowRebaselineReports(d, h, 0, baseline)); // authorized, re-baselined
    }
    EXPECT_EQ(baseline, DiskHash(d, 0));

    // Reinstall: the very same PMBR is written again, and the grant ends
    // without the window consuming the mark. The mark must die with the grant.
    {
        BlockInstallGrant g(h, BlockDeviceGeneration(h));
        EXPECT_TRUE(g.Held());
        EXPECT_TRUE(WriteLbaPattern(h, 0, 0x55) == 0);
        EXPECT_FALSE(ScanReports(d, 0, baseline)); // unchanged
    }
    // Out-of-band tamper of LBA 0 after the install: REPORTED, not laundered.
    std::memset(d.media.data(), 0xEE, 512);
    EXPECT_TRUE(ScanReports(d, 0, baseline));
    EXPECT_FALSE(WindowRebaselineReports(d, h, 0, baseline)); // no mark left
    EXPECT_TRUE(ScanReports(d, 0, baseline));
}

void TestFailedWriteLeavesNoMark()
{
    FakeDisk d;
    const u32 h = RegisterFake(d, "nvme4n1");
    ArmGuard(h);
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    {
        BlockInstallGrant g(h, BlockDeviceGeneration(h));
        EXPECT_TRUE(g.Held());
        d.fail_writes = true;
        EXPECT_TRUE(WriteLba(h, 0) < 0);
        d.fail_writes = false;
        // Whatever hash the sector had (the failed write's buffer included),
        // no mark exists.
        std::memset(g_sector, 0xA5, sizeof(g_sector));
        EXPECT_FALSE(TakeMatches(h, 0, InstallGrantHashSector(g_sector)));
        EXPECT_FALSE(TakeMatches(h, 0, DiskHash(d, 0)));
    }
}

void TestMarkDiesWithGrantAndHashMustMatch()
{
    FakeDisk d;
    const u32 h = RegisterFake(d, "nvme5n1");
    ArmGuard(h);
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    u64 authorized = 0;
    {
        BlockInstallGrant g(h, BlockDeviceGeneration(h));
        EXPECT_TRUE(WriteLbaPattern(h, 1, 0x11) == 0);
        authorized = DiskHash(d, 1);
        // Someone rewrites LBA 1 out of band before the checker looks: the
        // changed sector does not match what the grant authorized.
        std::memset(d.media.data() + 512, 0x99, 512);
        u64 baseline = 0;
        EXPECT_TRUE(WindowRebaselineReports(d, h, 1, baseline)); // reported
        EXPECT_EQ(baseline, 0u);                                 // not moved
    }
    {
        BlockInstallGrant g(h, BlockDeviceGeneration(h));
        EXPECT_TRUE(WriteLbaPattern(h, 0, 0x22) == 0);
    } // released without a scan: the mark must be gone
    EXPECT_FALSE(TakeMatches(h, 0, DiskHash(d, 0)));
    EXPECT_FALSE(TakeMatches(h, 1, authorized));
}

void TestGenerationAndRuleScope()
{
    FakeDisk d;
    const u32 h = RegisterFake(d, "nvme6n1");
    ArmGuard(h);
    BlockWriteGuardAddRule(h, 5, 1, "not a boot sector");
    BlockWriteGuardSetMode(WriteGuardMode::Deny);

    // IMPORTANT 1: the generation validated by the caller is what binds.
    const u32 gen = BlockDeviceGeneration(h);
    {
        BlockInstallGrant stale(h, gen + 1u);
        EXPECT_FALSE(stale.Held());
        BlockInstallGrant fresh(h, gen);
        EXPECT_TRUE(fresh.Held());
        // NIT: a write that also covers a non-boot-sector rule is not waived,
        // but one confined to LBA 0/1 is.
        u8 buf[512 * 6];
        std::memset(buf, 0x33, sizeof(buf));
        EXPECT_TRUE(BlockDeviceWrite(h, 0, 6, buf) < 0);
        EXPECT_TRUE(BlockDeviceWrite(h, 0, 2, buf) == 0);
    }
}

void TestGrantRefusals()
{
    FakeDisk da;
    const u32 a = RegisterFake(da, "nvme2n1");
    BlockInstallGrant bad(0xFFFFu, 1);
    EXPECT_FALSE(bad.Held());
    BlockInstallGrant bad2(kBlockHandleInvalid, 1);
    EXPECT_FALSE(bad2.Held());

    const u32 view = PartitionBlockDeviceCreate("part", a, 64, 2047);
    EXPECT_TRUE(view != kBlockHandleInvalid);
    BlockInstallGrant on_view(view, BlockDeviceGeneration(view));
    EXPECT_FALSE(on_view.Held());

    // A detached slot's grant dies with it and a re-registered device in the
    // same slot does not inherit it (generation bound).
    {
        BlockInstallGrant g(a, BlockDeviceGeneration(a));
        EXPECT_TRUE(g.Held());
        EXPECT_TRUE(BlockDeviceUnregister(a));
        FakeDisk dn;
        const u32 reused = BlockDeviceReattach(a, BlockDesc{"nvme2n1b", &kFakeOps, &dn, 512, kSectors});
        dn.media.assign(kSectors * 512, 0);
        BlockWriteGuardAddRule(reused, 0, 1, "MBR / protective MBR");
        BlockWriteGuardSetMode(WriteGuardMode::Deny);
        EXPECT_EQ(reused, a);
        EXPECT_TRUE(WriteLba(reused, 0) < 0);
        BlockDeviceUnregister(reused);
    }
}

// Mythos B1: the grant is bound to the task that acquired it. Another
// task's write to the bound disk's LBA 0/1 during the grant (e.g. `mkfs
// <target> ERASE` typed on another console, a RAID member write) is refused
// under Deny and leaves no mark; the owner's own write still passes.
void TestGrantIsTaskBound()
{
    FakeDisk d;
    const u32 h = RegisterFake(d, "nvme7n1");
    ArmGuard(h);
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    g_fake_task = 100;
    {
        BlockInstallGrant g(h, BlockDeviceGeneration(h));
        EXPECT_TRUE(g.Held());
        g_fake_task = 200;
        EXPECT_TRUE(WriteLbaPattern(h, 0, 0x77) < 0);
        EXPECT_TRUE(WriteLbaPattern(h, 1, 0x77) < 0);
        EXPECT_EQ(d.writes, 0u);
        std::memset(g_sector, 0x77, sizeof(g_sector));
        EXPECT_FALSE(TakeMatches(h, 0, InstallGrantHashSector(g_sector)));
        // Advisory lets the other task's write through (that is what
        // Advisory means), but it is still not marked as authorized.
        BlockWriteGuardSetMode(WriteGuardMode::Advisory);
        EXPECT_TRUE(WriteLbaPattern(h, 0, 0x78) == 0);
        u64 marked = 0;
        EXPECT_FALSE(BlockInstallAuthorizedHashTake(h, 0, &marked));
        BlockWriteGuardSetMode(WriteGuardMode::Deny);
        // The owner task's write passes and is marked.
        g_fake_task = 100;
        EXPECT_TRUE(WriteLbaPattern(h, 0, 0x79) == 0);
        EXPECT_TRUE(TakeMatches(h, 0, DiskHash(d, 0)));
    }
    // No current task: no grant.
    g_fake_task = kInstallGrantNoTask;
    {
        BlockInstallGrant g(h, BlockDeviceGeneration(h));
        EXPECT_FALSE(g.Held());
    }
    g_fake_task = 100;
}

// NIT: a grant never waives a write it could not mark (non-512 sectors).
void TestNon512SectorNotWaived()
{
    FakeDisk d;
    const u32 h = RegisterFake(d, "nvme8n1", 4096);
    ArmGuard(h);
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    BlockInstallGrant g(h, BlockDeviceGeneration(h));
    EXPECT_TRUE(g.Held());
    std::vector<u8> sector(4096, 0x44);
    EXPECT_TRUE(BlockDeviceWrite(h, 0, 1, sector.data()) < 0);
    EXPECT_EQ(d.writes, 0u);
    u64 marked = 0;
    EXPECT_FALSE(BlockInstallAuthorizedHashTake(h, 0, &marked));
}

void TestStateMachine()
{
    InstallGrantState s;
    EXPECT_FALSE(s.Covers(1, 1, 9));
    EXPECT_FALSE(s.Acquire(1, 0, 0, 9));                   // generation 0 = never registered
    EXPECT_FALSE(s.Acquire(64, 1, 1, 9));                  // out of table
    EXPECT_FALSE(s.Acquire(1, 6, 7, 9));                   // validated generation moved
    EXPECT_FALSE(s.Acquire(1, 7, 7, kInstallGrantNoTask)); // no owner task
    EXPECT_TRUE(s.Acquire(1, 7, 7, 9));
    EXPECT_FALSE(s.Acquire(2, 1, 1, 9));
    EXPECT_TRUE(s.Covers(1, 7, 9));
    EXPECT_FALSE(s.Covers(1, 7, 10)); // another task
    EXPECT_FALSE(s.Covers(1, 8, 9));
    EXPECT_FALSE(s.Covers(2, 7, 9));
    u64 out = 0;
    s.NoteAuthorizedHash(1, 8, 9, 0, 42);  // wrong generation: ignored
    s.NoteAuthorizedHash(1, 7, 10, 0, 42); // wrong task: ignored
    EXPECT_FALSE(s.TakeMark(1, 0, &out));
    s.NoteAuthorizedHash(1, 7, 9, 0, 42);
    s.NoteAuthorizedHash(1, 7, 9, 2, 42); // not a guarded LBA: ignored
    EXPECT_FALSE(s.TakeMark(1, 0, nullptr));
    EXPECT_TRUE(s.TakeMark(1, 0, &out));
    EXPECT_EQ(out, 42u);
    EXPECT_FALSE(s.TakeMark(1, 0, &out)); // consumed
    EXPECT_FALSE(s.TakeMark(1, 2, &out));
    s.NoteAuthorizedHash(1, 7, 9, 1, 7);
    s.Release(); // marks die with the grant
    EXPECT_FALSE(s.Covers(1, 7, 9));
    EXPECT_FALSE(s.TakeMark(1, 1, &out));
    s.NoteAuthorizedHash(1, 7, 9, 1, 7); // no covering grant: ignored
    EXPECT_FALSE(s.TakeMark(1, 1, &out));
    EXPECT_TRUE(s.Acquire(3, 2, 2, 9));
    EXPECT_TRUE(s.InvalidateHandle(3));
    EXPECT_FALSE(s.Covers(3, 2, 9));
    // FNV-1a sanity: one flipped byte changes the hash.
    u8 z[512] = {};
    const u64 h0 = InstallGrantHashSector(z);
    z[511] = 1;
    EXPECT_TRUE(InstallGrantHashSector(z) != h0);
}

} // namespace

int main()
{
    TestStateMachine();
    TestGrantScopesTheGuard();
    TestMarkCannotLaunderTamper();
    TestFailedWriteLeavesNoMark();
    TestMarkDiesWithGrantAndHashMustMatch();
    TestGenerationAndRuleScope();
    TestGrantRefusals();
    TestGrantIsTaskBound();
    TestNon512SectorNotWaived();
    return ::duetos_host_test::finish_main("install_grant_w2u");
}

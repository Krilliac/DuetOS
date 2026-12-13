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
//  - The health checker's hook (BlockInstallAuthorizedWriteTake) sees only
//    grant-authorized writes, once, per LBA.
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

u32 RegisterFake(FakeDisk& d, const char* name)
{
    d.media.assign(kSectors * 512, 0);
    BlockDesc desc{};
    desc.name = name;
    desc.ops = &kFakeOps;
    desc.cookie = &d;
    desc.sector_size = 512;
    desc.sector_count = kSectors;
    return BlockDeviceRegister(desc);
}

u8 g_sector[512];

i32 WriteLba(u32 h, u64 lba)
{
    std::memset(g_sector, 0xA5, sizeof(g_sector));
    return BlockDeviceWrite(h, lba, 1, g_sector);
}

void TestGrantScopesTheGuard()
{
    FakeDisk da, db;
    const u32 a = RegisterFake(da, "nvme0n1");
    const u32 b = RegisterFake(db, "nvme1n1");
    EXPECT_TRUE(a != kBlockHandleInvalid && b != kBlockHandleInvalid && a != b);

    // Production-style arming, exactly what the health checker does per disk.
    BlockWriteGuardAddRule(a, 0, 1, "MBR / protective MBR");
    BlockWriteGuardAddRule(a, 1, 1, "GPT primary header");
    BlockWriteGuardAddRule(b, 0, 1, "MBR / protective MBR");
    BlockWriteGuardAddRule(b, 1, 1, "GPT primary header");
    BlockWriteGuardSetMode(WriteGuardMode::Deny);

    // No grant: the boot sector of every disk is refused.
    EXPECT_TRUE(WriteLba(a, 0) < 0);
    EXPECT_TRUE(WriteLba(a, 1) < 0);
    EXPECT_TRUE(WriteLba(b, 0) < 0);
    EXPECT_EQ(da.writes, 0u);
    EXPECT_FALSE(BlockInstallAuthorizedWriteTake(a, 0));

    const u64 denies_before = BlockWriteGuardDenyCount();
    {
        BlockInstallGrant grant(a);
        EXPECT_TRUE(grant.Held());
        // Allowed on the bound device only.
        EXPECT_TRUE(WriteLba(a, 0) == 0);
        EXPECT_TRUE(WriteLba(a, 1) == 0);
        EXPECT_TRUE(WriteLba(a, 100) == 0); // not a guarded LBA anyway
        EXPECT_EQ(da.writes, 3u);
        // The other disk keeps its protection while the grant is live.
        EXPECT_TRUE(WriteLba(b, 0) < 0);
        EXPECT_TRUE(WriteLba(b, 1) < 0);
        EXPECT_EQ(db.writes, 0u);
        // A discard is a different primitive: still guarded under the grant.
        EXPECT_TRUE(BlockDeviceDiscard(a, 0, 1) < 0);
        EXPECT_EQ(da.discards, 0u);
        // A second grant cannot be taken while one is live.
        BlockInstallGrant second(b);
        EXPECT_FALSE(second.Held());
        EXPECT_TRUE(WriteLba(b, 0) < 0);
    }
    // Grant-authorized writes never counted as denials; the 3 refusals on b
    // and the refused discard did.
    EXPECT_EQ(BlockWriteGuardDenyCount() - denies_before, 4u);

    // Health-checker hook: LBA 0 and 1 were rewritten under the grant, once.
    EXPECT_TRUE(BlockInstallAuthorizedWriteTake(a, 0));
    EXPECT_FALSE(BlockInstallAuthorizedWriteTake(a, 0));
    EXPECT_TRUE(BlockInstallAuthorizedWriteTake(a, 1));
    EXPECT_FALSE(BlockInstallAuthorizedWriteTake(b, 0));
    EXPECT_FALSE(BlockInstallAuthorizedWriteTake(a, 2));

    // Grant gone with its scope: the very same writes are refused again.
    EXPECT_TRUE(WriteLba(a, 0) < 0);
    EXPECT_TRUE(WriteLba(a, 1) < 0);
    EXPECT_FALSE(BlockInstallAuthorizedWriteTake(a, 0)); // refused write is not authorized
    EXPECT_EQ(da.writes, 3u);

    // The grant is reusable for a NEW install only by constructing a new one.
    {
        BlockInstallGrant again(b);
        EXPECT_TRUE(again.Held());
        EXPECT_TRUE(WriteLba(b, 0) == 0);
        EXPECT_TRUE(WriteLba(a, 0) < 0);
    }
    EXPECT_TRUE(WriteLba(b, 0) < 0);
}

void TestGrantRefusals()
{
    FakeDisk da;
    const u32 a = RegisterFake(da, "nvme2n1");
    BlockInstallGrant bad(0xFFFFu);
    EXPECT_FALSE(bad.Held());
    BlockInstallGrant bad2(kBlockHandleInvalid);
    EXPECT_FALSE(bad2.Held());

    const u32 view = PartitionBlockDeviceCreate("part", a, 64, 2047);
    EXPECT_TRUE(view != kBlockHandleInvalid);
    BlockInstallGrant on_view(view);
    EXPECT_FALSE(on_view.Held());

    // A detached slot's grant dies with it and a re-registered device in the
    // same slot does not inherit it (generation bound).
    u32 reused = kBlockHandleInvalid;
    {
        BlockInstallGrant g(a);
        EXPECT_TRUE(g.Held());
        EXPECT_TRUE(BlockDeviceUnregister(a));
        FakeDisk dn;
        reused = BlockDeviceReattach(a, BlockDesc{"nvme2n1b", &kFakeOps, &dn, 512, kSectors});
        dn.media.assign(kSectors * 512, 0);
        BlockWriteGuardAddRule(reused, 0, 1, "MBR / protective MBR");
        BlockWriteGuardSetMode(WriteGuardMode::Deny);
        EXPECT_EQ(reused, a);
        EXPECT_TRUE(WriteLba(reused, 0) < 0);
        BlockDeviceUnregister(reused);
    }
}

void TestStateMachine()
{
    InstallGrantState s;
    EXPECT_FALSE(s.Covers(1, 1));
    EXPECT_FALSE(s.Acquire(1, 0));  // generation 0 = never registered
    EXPECT_FALSE(s.Acquire(64, 1)); // out of table
    EXPECT_TRUE(s.Acquire(1, 7));
    EXPECT_FALSE(s.Acquire(2, 1));
    EXPECT_TRUE(s.Covers(1, 7));
    EXPECT_FALSE(s.Covers(1, 8));
    EXPECT_FALSE(s.Covers(2, 7));
    s.NoteAuthorizedWrite(1, 0, 34); // PMBR + header + entries span
    EXPECT_TRUE(s.TakeAuthorized(1, 0));
    EXPECT_TRUE(s.TakeAuthorized(1, 1));
    s.NoteAuthorizedWrite(1, 2, 32); // entries only: neither guarded LBA
    EXPECT_FALSE(s.TakeAuthorized(1, 0));
    EXPECT_FALSE(s.TakeAuthorized(1, 1));
    s.NoteAuthorizedWrite(1, ~0ull - 1, 100); // end-of-range overflow must not wrap onto LBA 0
    EXPECT_FALSE(s.TakeAuthorized(1, 0));
    s.Release();
    EXPECT_FALSE(s.Covers(1, 7));
    EXPECT_TRUE(s.Acquire(3, 2));
    EXPECT_TRUE(s.InvalidateHandle(3));
    EXPECT_FALSE(s.Covers(3, 2));
}

} // namespace

int main()
{
    TestStateMachine();
    TestGrantScopesTheGuard();
    TestGrantRefusals();
    return ::duetos_host_test::finish_main("install_grant_w2u");
}

// SPDX-License-Identifier: MIT
//
// Boot-sector baseline check vs RAM-backed block devices.
//
// The exFAT boot self-test creates the RAM disk "ramexfat" and keeps its FAT
// at LBA 1. When a heartbeat scan landed between RamBlockDeviceCreate and the
// first FAT write, the runtime checker had already baselined LBA 0/1 of that
// disk, so the next scan printed "[health] boot sector modified" (and the
// blockguard logged advisories for the self-test's own writes).
//
// A volatile RAM disk has nothing a bootkit could persist into, so
// CaptureMissingDiskBaselines (no baseline, no blockguard rule) and
// CheckBootSectors (no comparison) skip BlockDeviceIsRamBacked handles.
//
// Both functions are compiled verbatim from kernel/diag/runtime_checker.cpp
// (host_kernel_function) against the real block layer (block.cpp). Pins:
//   - a RAM-backed whole disk gets no baseline and no guard rule: writing its
//     LBA 0/1 succeeds under Deny, and a later scan reports nothing;
//   - a non-RAM whole disk is still baselined, guarded (Deny refuses the
//     write) and a modification is still reported (the check still bites);
//   - a RAM disk and a real disk coexisting: only the real disk is reported.

#include "host_test_helper.h"

#include "arch/x86_64/hypervisor.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "diag/runtime_checker.h"
#include "drivers/storage/block.h"
#include "drivers/storage/install_grant.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/saturating.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace
{
std::vector<void*> g_host_kmalloc_ptrs;
}

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    if (bytes == 0)
        return nullptr;
    void* p = std::malloc(static_cast<std::size_t>(bytes));
    if (p != nullptr)
        g_host_kmalloc_ptrs.push_back(p);
    return p;
}
void KFree(void* ptr)
{
    if (ptr == nullptr)
        return;
    auto it = std::find(g_host_kmalloc_ptrs.begin(), g_host_kmalloc_ptrs.end(), ptr);
    if (it != g_host_kmalloc_ptrs.end())
        g_host_kmalloc_ptrs.erase(it);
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
bool IsEmulator()
{
    return false;
}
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

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 100;
}
u64 SchedNowTicks()
{
    return 0;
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
} // namespace duetos::core

// ---- the unit under test: verbatim from kernel/diag/runtime_checker.cpp ----
namespace
{
int g_boot_sector_reports = 0;
}

namespace duetos::core
{
namespace
{
constinit bool g_scan_from_heartbeat = false;
constexpr u64 kMaxBlockDevicesForHealth = 32;
constinit u64 g_baseline_disk_hash[kMaxBlockDevicesForHealth][2] = {};
constinit bool g_baseline_disk_valid[kMaxBlockDevicesForHealth][2] = {};
constinit bool g_baseline_disk_attempted[kMaxBlockDevicesForHealth][2] = {};
[[maybe_unused]] constinit u32 g_baseline_disk_gen[kMaxBlockDevicesForHealth] = {};
alignas(16) constinit u8 g_health_scratch[4096] = {};

void Report(HealthIssue issue)
{
    if (issue == HealthIssue::BootSectorModified)
        ++g_boot_sector_reports;
}

#include "rdbs_hash_sector.inc"
#include "rdbs_capture_missing_disk_baselines.inc"
#include "rdbs_rebaseline_install_grant_sectors_locked.inc"
#include "rdbs_check_boot_sectors.inc"
} // namespace

// Test-side entry points into the anonymous-namespace functions above.
void RdbsCapture()
{
    CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/true);
}
bool RdbsCheck()
{
    return CheckBootSectors();
}
void RdbsRebaselineInstallGrant(u32 handle)
{
    RebaselineInstallGrantSectorsLocked(handle);
}
bool RdbsBaselineValid(u32 handle, u32 lba)
{
    if (handle >= kMaxBlockDevicesForHealth || lba >= 2u)
        return false;
    return g_baseline_disk_valid[handle][lba];
}
u32 RdbsBaselineGen(u32 handle)
{
    if (handle >= kMaxBlockDevicesForHealth)
        return 0;
    return g_baseline_disk_gen[handle];
}
void RdbsSetBaselineGenForTest(u32 handle, u32 gen)
{
    if (handle < kMaxBlockDevicesForHealth)
        g_baseline_disk_gen[handle] = gen;
}
} // namespace duetos::core

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage;

struct FakeDisk
{
    std::vector<u8> media;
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
    std::memcpy(d->media.data() + lba * 512, buf, u64(count) * 512);
    return 0;
}

constinit const BlockOps kFakeOps = {&FakeRead, &FakeWrite, nullptr, nullptr};

constexpr u64 kSectors = 64;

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

i32 WriteLba(u32 h, u64 lba, u8 pattern)
{
    std::memset(g_sector, pattern, sizeof(g_sector));
    return BlockDeviceWrite(h, lba, 1, g_sector);
}

// The race the bug needed, made deterministic: the scan runs between the RAM
// disk's creation and the self-test's first FAT write at LBA 1.
void TestRamDiskIsNotBaselinedOrGuarded()
{
    const u32 ram = RamBlockDeviceCreate("ramexfat", 512, kSectors);
    EXPECT_TRUE(ram != kBlockHandleInvalid);
    EXPECT_TRUE(BlockDeviceIsRamBacked(ram));
    EXPECT_FALSE(BlockDeviceIsPartition(ram));
    EXPECT_TRUE(ram < 32u);

    core::RdbsCapture(); // heartbeat scan lands before the first FAT write
    EXPECT_FALSE(core::RdbsBaselineValid(ram, 0));
    EXPECT_FALSE(core::RdbsBaselineValid(ram, 1));

    // Under Deny a guard rule would refuse these; no rule means they land.
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    EXPECT_TRUE(WriteLba(ram, 1, 0xA5) == 0);
    EXPECT_TRUE(WriteLba(ram, 0, 0x5A) == 0);
    BlockWriteGuardSetMode(WriteGuardMode::Advisory);

    const int before = g_boot_sector_reports;
    EXPECT_TRUE(core::RdbsCheck()); // the next scan
    EXPECT_EQ(g_boot_sector_reports, before);
    BlockWriteGuardSetMode(WriteGuardMode::Off);
}

// The check still bites on a real (non-RAM) whole disk, next to a RAM disk.
void TestRealDiskStillDetected()
{
    FakeDisk disk;
    const u32 real = RegisterFake(disk, "nvme0n1");
    EXPECT_TRUE(real != kBlockHandleInvalid);
    EXPECT_FALSE(BlockDeviceIsRamBacked(real));
    EXPECT_TRUE(real < 32u);
    const u32 ram = RamBlockDeviceCreate("ramexfat2", 512, kSectors);
    EXPECT_TRUE(ram != kBlockHandleInvalid && ram < 32u);

    core::RdbsCapture();
    EXPECT_TRUE(core::RdbsBaselineValid(real, 0));
    EXPECT_TRUE(core::RdbsBaselineValid(real, 1));
    EXPECT_FALSE(core::RdbsBaselineValid(ram, 0));
    EXPECT_FALSE(core::RdbsBaselineValid(ram, 1));

    // The real disk's boot sectors are guarded: Deny refuses a write.
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    EXPECT_TRUE(WriteLba(real, 1, 0x11) < 0);
    // The RAM disk next to it is not guarded.
    EXPECT_TRUE(WriteLba(ram, 1, 0x11) == 0);

    // Clean scan: nothing changed on the real disk.
    BlockWriteGuardSetMode(WriteGuardMode::Advisory);
    int before = g_boot_sector_reports;
    EXPECT_TRUE(core::RdbsCheck());
    EXPECT_EQ(g_boot_sector_reports, before);

    // A bootkit rewrites LBA 1 of the real disk (Advisory lets it land).
    EXPECT_TRUE(WriteLba(real, 1, 0xEE) == 0);
    EXPECT_TRUE(WriteLba(ram, 1, 0xEE) == 0);
    before = g_boot_sector_reports;
    EXPECT_FALSE(core::RdbsCheck());
    EXPECT_EQ(g_boot_sector_reports, before + 1); // the real disk only
    BlockWriteGuardSetMode(WriteGuardMode::Off);
}

// Slot reuse: a handle is a slot. Unregister A, reattach a different disk B
// into the same slot. B must get its own baseline and guard rule (no false
// BootSectorModified from A's stale baseline, no missed baseline), tampering B
// is reported exactly once, and A's old rule does not block B's other LBAs.
void TestSlotReuseRebaselines()
{
    // Retire every device earlier tests left alive (their LBA 1 was tampered).
    for (u32 h = 0; h < BlockDeviceCount(); ++h)
    {
        if (BlockDeviceIsAlive(h))
            EXPECT_TRUE(BlockDeviceUnregister(h));
    }

    FakeDisk a;
    const u32 ha = RegisterFake(a, "nvme-a");
    EXPECT_TRUE(ha != kBlockHandleInvalid && ha < 32u);
    std::memset(a.media.data(), 0xA0, 512);
    std::memset(a.media.data() + 512, 0xA1, 512);
    core::RdbsCapture();
    EXPECT_TRUE(core::RdbsBaselineValid(ha, 0));
    EXPECT_TRUE(core::RdbsBaselineValid(ha, 1));
    EXPECT_TRUE(BlockDeviceUnregister(ha));

    FakeDisk b;
    b.media.assign(kSectors * 512, 0);
    std::memset(b.media.data(), 0xB0, 512);
    std::memset(b.media.data() + 512, 0xB1, 512);
    BlockDesc desc{};
    desc.name = "nvme-b";
    desc.ops = &kFakeOps;
    desc.cookie = &b;
    desc.sector_size = 512;
    desc.sector_count = kSectors;
    const u32 hb = BlockDeviceReattach(ha, desc);
    EXPECT_EQ(hb, ha); // the slot was reused

    // First scan after the swap: no false positive against A's baseline.
    int before = g_boot_sector_reports;
    core::RdbsCapture();
    EXPECT_TRUE(core::RdbsCheck());
    EXPECT_EQ(g_boot_sector_reports, before);

    // B is baselined and guarded: Deny refuses LBA 0/1, accepts other LBAs
    // (A's stale rule, if any, must not cover them either).
    EXPECT_TRUE(core::RdbsBaselineValid(hb, 0));
    EXPECT_TRUE(core::RdbsBaselineValid(hb, 1));
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    EXPECT_TRUE(WriteLba(hb, 1, 0x11) < 0);
    EXPECT_TRUE(WriteLba(hb, 0, 0x11) < 0);
    EXPECT_TRUE(WriteLba(hb, 2, 0x22) == 0);
    EXPECT_TRUE(WriteLba(hb, 5, 0x55) == 0);

    // Tampering B (Advisory lets it land) is detected exactly once.
    BlockWriteGuardSetMode(WriteGuardMode::Advisory);
    EXPECT_TRUE(WriteLba(hb, 1, 0xEE) == 0);
    before = g_boot_sector_reports;
    EXPECT_FALSE(core::RdbsCheck());
    EXPECT_EQ(g_boot_sector_reports, before + 1);
    BlockWriteGuardSetMode(WriteGuardMode::Off);
}

void RetireAllAlive()
{
    for (u32 h = 0; h < BlockDeviceCount(); ++h)
    {
        if (BlockDeviceIsAlive(h))
            EXPECT_TRUE(BlockDeviceUnregister(h));
    }
}

struct SwapOnReadDisk
{
    std::vector<u8> media;
    u32 self_handle = kBlockHandleInvalid;
    u64 trigger_lba = ~0ULL;
    bool fired = false;
    bool reattach_replacement = true;
    i32 return_rc = 0;
    BlockDesc replacement_desc{};
};

i32 SwapOnReadRead(void* c, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<SwapOnReadDisk*>(c);
    std::memcpy(buf, d->media.data() + lba * 512, u64(count) * 512);
    if (!d->fired && lba == d->trigger_lba)
    {
        d->fired = true;
        EXPECT_TRUE(BlockDeviceUnregister(d->self_handle));
        if (d->reattach_replacement)
        {
            const u32 nh = BlockDeviceReattach(d->self_handle, d->replacement_desc);
            EXPECT_EQ(nh, d->self_handle);
        }
        return d->return_rc;
    }
    return 0;
}

i32 SwapOnReadWrite(void* c, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<SwapOnReadDisk*>(c);
    std::memcpy(d->media.data() + lba * 512, buf, u64(count) * 512);
    return 0;
}

constinit const BlockOps kSwapOnReadOps = {&SwapOnReadRead, &SwapOnReadWrite, nullptr, nullptr};

// Mid-read generation change on both lba=0 and lba=1 (rc==0 and rc!=0):
// CaptureMissingDiskBaselines must clear BOTH LBAs and reset gen=0 (no stale
// valid[0] left behind when lba=1 rotates), and must not install a stale rule
// onto the new occupant; the next capture baselines and guards the replacement.
void TestMidReadGenerationChangeClearsSlot()
{
    for (int mode = 0; mode < 3; ++mode)
    {
        // mode 0: swap on lba=0 (rc=0)
        // mode 1: swap on lba=1 (rc=0) after lba=0 already baselined
        // mode 2: swap on lba=1 (rc=-1) after lba=0 already baselined
        RetireAllAlive();

        FakeDisk b;
        b.media.assign(kSectors * 512, 0);
        std::memset(b.media.data(), 0xB0, 512);
        std::memset(b.media.data() + 512, 0xB1, 512);

        SwapOnReadDisk a;
        a.media.assign(kSectors * 512, 0);
        std::memset(a.media.data(), 0xA0, 512);
        std::memset(a.media.data() + 512, 0xA1, 512);
        a.trigger_lba = (mode == 0) ? 0u : 1u;
        a.return_rc = (mode == 2) ? -1 : 0;
        a.replacement_desc.name = "nvme-b-mid";
        a.replacement_desc.ops = &kFakeOps;
        a.replacement_desc.cookie = &b;
        a.replacement_desc.sector_size = 512;
        a.replacement_desc.sector_count = kSectors;

        BlockDesc da{};
        da.name = "nvme-a-mid";
        da.ops = &kSwapOnReadOps;
        da.cookie = &a;
        da.sector_size = 512;
        da.sector_count = kSectors;
        const u32 h = BlockDeviceRegister(da);
        EXPECT_TRUE(h != kBlockHandleInvalid && h < 32u);
        a.self_handle = h;

        core::RdbsCapture();
        EXPECT_TRUE(a.fired);
        // Both LBAs and the generation must be cleared (never valid[0] with gen==0).
        EXPECT_FALSE(core::RdbsBaselineValid(h, 0));
        EXPECT_FALSE(core::RdbsBaselineValid(h, 1));
        EXPECT_EQ(core::RdbsBaselineGen(h), 0u);

        // Next capture baselines and guards B cleanly.
        core::RdbsCapture();
        EXPECT_TRUE(core::RdbsBaselineValid(h, 0));
        EXPECT_TRUE(core::RdbsBaselineValid(h, 1));
        EXPECT_EQ(core::RdbsBaselineGen(h), BlockDeviceGeneration(h));

        const int before = g_boot_sector_reports;
        EXPECT_TRUE(core::RdbsCheck());
        EXPECT_EQ(g_boot_sector_reports, before);

        BlockWriteGuardSetMode(WriteGuardMode::Deny);
        EXPECT_TRUE(WriteLba(h, 0, 0x11) < 0);
        EXPECT_TRUE(WriteLba(h, 1, 0x11) < 0);
        BlockWriteGuardSetMode(WriteGuardMode::Off);
    }
}

// Install-grant rebaselining generation identity (security audit BLOCKING #1):
// (a) If a slot detaches and is reused by Disk B with identical LBA 0 (or with
//     read-back failure rc != 0) during RebaselineInstallGrantSectorsLocked,
//     the checker must NOT stamp B's generation onto A's stale LBA 1 hash —
//     it must clear the slot so CaptureMissingDiskBaselines baselines and guards
//     Disk B's LBA 0 and LBA 1.
// (b) If g_baseline_disk_gen[h] differs from a valid mark's generation, both
//     LBAs are cleared first so a single-LBA grant write cannot pair mark_gen
//     with an older occupant's sibling LBA hash.
void TestRebaselineInstallGrantGenMismatchAndSiblingReset()
{
    for (int read_rc : {0, -1})
    {
        RetireAllAlive();

        FakeDisk b;
        b.media.assign(kSectors * 512, 0);
        std::memset(b.media.data(), 0xCC, 512); // identical LBA 0 to A's authorized write
        std::memset(b.media.data() + 512, 0xB1, 512);

        SwapOnReadDisk a;
        a.media.assign(kSectors * 512, 0);
        std::memset(a.media.data(), 0xA0, 512);
        std::memset(a.media.data() + 512, 0xA1, 512);
        a.trigger_lba = ~0ULL; // armed only for the rebaseline read-back below
        a.return_rc = read_rc;
        a.replacement_desc.name = "nvme-b-grant";
        a.replacement_desc.ops = &kFakeOps;
        a.replacement_desc.cookie = &b;
        a.replacement_desc.sector_size = 512;
        a.replacement_desc.sector_count = kSectors;

        BlockDesc da{};
        da.name = "nvme-a-grant";
        da.ops = &kSwapOnReadOps;
        da.cookie = &a;
        da.sector_size = 512;
        da.sector_count = kSectors;
        const u32 h = BlockDeviceRegister(da);
        EXPECT_TRUE(h != kBlockHandleInvalid && h < 32u);
        a.self_handle = h;

        core::RdbsCapture();
        EXPECT_TRUE(core::RdbsBaselineValid(h, 0));
        EXPECT_TRUE(core::RdbsBaselineValid(h, 1));
        const u32 gen_a = BlockDeviceGeneration(h);

        BlockWriteGuardSetMode(WriteGuardMode::Deny);
        {
            BlockInstallGrant grant(h, gen_a);
            EXPECT_TRUE(grant.Held());
            EXPECT_EQ(WriteLba(h, 0, 0xCC), 0); // leaves authorized mark for (h, lba=0, gen_a)

            // Trigger detach + reattach of B inside RebaselineInstallGrantSectorsLocked's read-back.
            a.trigger_lba = 0u;
            core::RdbsRebaselineInstallGrant(h);
            EXPECT_TRUE(a.fired);
        }

        // Slot must be cleared (NOT stamped with gen_b + A's stale valid[1]).
        EXPECT_FALSE(core::RdbsBaselineValid(h, 0));
        EXPECT_FALSE(core::RdbsBaselineValid(h, 1));
        EXPECT_EQ(core::RdbsBaselineGen(h), 0u);

        // Subsequent capture must baseline AND guard Disk B's LBA 0 and LBA 1.
        core::RdbsCapture();
        EXPECT_TRUE(core::RdbsBaselineValid(h, 0));
        EXPECT_TRUE(core::RdbsBaselineValid(h, 1));
        EXPECT_EQ(core::RdbsBaselineGen(h), BlockDeviceGeneration(h));

        const int before = g_boot_sector_reports;
        EXPECT_TRUE(core::RdbsCheck());
        EXPECT_EQ(g_boot_sector_reports, before);

        BlockWriteGuardSetMode(WriteGuardMode::Deny);
        EXPECT_TRUE(WriteLba(h, 0, 0x22) < 0);
        EXPECT_TRUE(WriteLba(h, 1, 0x22) < 0);
        BlockWriteGuardSetMode(WriteGuardMode::Off);
    }

    // Sibling-LBA reset when g_baseline_disk_gen[h] != mark_gen on a valid mark.
    RetireAllAlive();
    FakeDisk d;
    const u32 h = RegisterFake(d, "nvme-sib");
    EXPECT_TRUE(h != kBlockHandleInvalid && h < 32u);
    core::RdbsCapture();
    const u32 gen = BlockDeviceGeneration(h);
    EXPECT_TRUE(core::RdbsBaselineValid(h, 0));
    EXPECT_TRUE(core::RdbsBaselineValid(h, 1));

    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    {
        BlockInstallGrant grant(h, gen);
        EXPECT_TRUE(grant.Held());
        EXPECT_EQ(WriteLba(h, 0, 0xDD), 0);
        // Simulate baseline slot still holding a different non-zero generation while valid[1] is true.
        core::RdbsSetBaselineGenForTest(h, gen + 1u);
        core::RdbsRebaselineInstallGrant(h);
    }
    EXPECT_EQ(core::RdbsBaselineGen(h), gen);
    EXPECT_TRUE(core::RdbsBaselineValid(h, 0));
    EXPECT_FALSE(core::RdbsBaselineValid(h, 1)); // sibling LBA cleared, not paired with gen
    BlockWriteGuardSetMode(WriteGuardMode::Off);
}

// BlockWriteGuardAddRuleForGeneration: generation-atomic + deduplicating.
void TestWriteGuardAddRuleForGenerationAtomicAndDedup()
{
    RetireAllAlive();
    FakeDisk d1, d2;
    const u32 h1 = RegisterFake(d1, "nvme-gen1");
    const u32 h2 = RegisterFake(d2, "nvme-gen2");
    EXPECT_TRUE(h1 != kBlockHandleInvalid && h2 != kBlockHandleInvalid);
    const u32 gen1 = BlockDeviceGeneration(h1);
    const u32 gen2 = BlockDeviceGeneration(h2);

    // Wrong generation is refused and installs no rule.
    EXPECT_FALSE(BlockWriteGuardAddRuleForGeneration(h1, gen1 + 1u, 0, 1, "stale"));
    EXPECT_FALSE(BlockWriteGuardAddRuleForGeneration(h1, 0u, 0, 1, "zero"));
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    EXPECT_EQ(WriteLba(h1, 0, 0x11), 0);

    // Repeating the same (handle, first_lba, count) 80 times deduplicates and
    // never fills the 64-entry rule table.
    for (int i = 0; i < 80; ++i)
        EXPECT_TRUE(BlockWriteGuardAddRuleForGeneration(h1, gen1, 0, 1, "MBR / protective MBR"));
    EXPECT_TRUE(BlockWriteGuardAddRuleForGeneration(h2, gen2, 0, 1, "MBR / protective MBR"));
    EXPECT_TRUE(WriteLba(h1, 0, 0x22) < 0);
    EXPECT_TRUE(WriteLba(h2, 0, 0x22) < 0);

    // Unregistered handle is refused and installs no rule on future reattach.
    EXPECT_TRUE(BlockDeviceUnregister(h1));
    EXPECT_FALSE(BlockWriteGuardAddRuleForGeneration(h1, gen1, 0, 1, "dead"));
    BlockWriteGuardSetMode(WriteGuardMode::Off);
}

// Real disk -> RAM disk slot reuse under Deny on LBA 0/1 directly proves
// stale rules are cleared and never re-attached onto a RAM disk.
void TestSlotReuseRealDiskToRamDiskUnderDeny()
{
    RetireAllAlive();
    FakeDisk real_disk;
    const u32 h = RegisterFake(real_disk, "nvme-to-ram");
    EXPECT_TRUE(h != kBlockHandleInvalid && h < 32u);
    core::RdbsCapture();
    EXPECT_TRUE(core::RdbsBaselineValid(h, 0));
    EXPECT_TRUE(core::RdbsBaselineValid(h, 1));
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    EXPECT_TRUE(WriteLba(h, 0, 0x11) < 0);
    EXPECT_TRUE(WriteLba(h, 1, 0x11) < 0);

    EXPECT_TRUE(BlockDeviceUnregister(h));

    FakeDisk ram_backing;
    ram_backing.media.assign(kSectors * 512, 0);
    BlockDesc ram_desc{};
    ram_desc.name = "ram-reused";
    ram_desc.ops = &kFakeOps;
    ram_desc.cookie = &ram_backing;
    ram_desc.sector_size = 512;
    ram_desc.sector_count = kSectors;
    ram_desc.is_ram_backed = true;
    const u32 hr = BlockDeviceReattach(h, ram_desc);
    EXPECT_EQ(hr, h);
    EXPECT_TRUE(BlockDeviceIsRamBacked(hr));

    core::RdbsCapture();
    // Writes to LBA 0 and LBA 1 of the RAM disk must succeed under Deny.
    EXPECT_EQ(WriteLba(hr, 0, 0x5A), 0);
    EXPECT_EQ(WriteLba(hr, 1, 0xA5), 0);
    const int before = g_boot_sector_reports;
    EXPECT_TRUE(core::RdbsCheck());
    EXPECT_EQ(g_boot_sector_reports, before);
    BlockWriteGuardSetMode(WriteGuardMode::Off);
}

// BlockDeviceRegister dead-slot reclaim at kBlockMaxDevices (64):
// filling all 64 slots, unregistering a slot < 32, and calling
// BlockDeviceRegister reclaims that slot with a bumped generation and gets
// baselined and guarded afresh.
void TestRegisterDeadSlotReclaimAtMaxDevices()
{
    RetireAllAlive();
    std::vector<FakeDisk> fillers(kBlockMaxDevices);
    std::vector<u32> handles;
    for (u32 i = 0; i < kBlockMaxDevices; ++i)
    {
        const u32 h = RegisterFake(fillers[i], "fill");
        EXPECT_TRUE(h != kBlockHandleInvalid);
        handles.push_back(h);
    }
    // Table full: a 65th register fails.
    FakeDisk overflow;
    EXPECT_EQ(RegisterFake(overflow, "overflow"), kBlockHandleInvalid);

    // Baseline slot 0 (guaranteed alive and < 32), unregister it, and reclaim via BlockDeviceRegister.
    const u32 victim = 0u;
    EXPECT_TRUE(BlockDeviceIsAlive(victim));
    core::RdbsCapture();
    const u32 old_gen = BlockDeviceGeneration(victim);
    EXPECT_TRUE(BlockDeviceUnregister(victim));

    FakeDisk reclaimed;
    reclaimed.media.assign(kSectors * 512, 0x77);
    BlockDesc desc{};
    desc.name = "reclaimed-at-max";
    desc.ops = &kFakeOps;
    desc.cookie = &reclaimed;
    desc.sector_size = 512;
    desc.sector_count = kSectors;
    const u32 h_new = BlockDeviceRegister(desc);
    EXPECT_EQ(h_new, victim);
    EXPECT_NE(BlockDeviceGeneration(h_new), old_gen);

    core::RdbsCapture();
    EXPECT_EQ(core::RdbsBaselineGen(h_new), BlockDeviceGeneration(h_new));
    EXPECT_TRUE(core::RdbsBaselineValid(h_new, 0));
    EXPECT_TRUE(core::RdbsBaselineValid(h_new, 1));
    BlockWriteGuardSetMode(WriteGuardMode::Deny);
    EXPECT_TRUE(WriteLba(h_new, 0, 0x33) < 0);
    BlockWriteGuardSetMode(WriteGuardMode::Off);
    RetireAllAlive();
}

// 4Kn (4096-byte sector) full-sector hashing (security audit IMPORTANT #1):
// modifying byte 2048 (past byte 512) of LBA 0 must be detected by RdbsCheck().
struct FakeDisk4K
{
    std::vector<u8> media;
};

i32 FakeRead4K(void* c, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<FakeDisk4K*>(c);
    std::memcpy(buf, d->media.data() + lba * 4096u, u64(count) * 4096u);
    return 0;
}

i32 FakeWrite4K(void* c, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<FakeDisk4K*>(c);
    std::memcpy(d->media.data() + lba * 4096u, buf, u64(count) * 4096u);
    return 0;
}

constinit const BlockOps kFakeOps4K = {&FakeRead4K, &FakeWrite4K, nullptr, nullptr};

void Test4KnFullSectorHash()
{
    RetireAllAlive();
    FakeDisk4K d4k;
    d4k.media.assign(16u * 4096u, 0x44);
    BlockDesc desc{};
    desc.name = "nvme-4kn";
    desc.ops = &kFakeOps4K;
    desc.cookie = &d4k;
    desc.sector_size = 4096;
    desc.sector_count = 16;
    const u32 h = BlockDeviceRegister(desc);
    EXPECT_TRUE(h != kBlockHandleInvalid && h < 32u);

    core::RdbsCapture();
    EXPECT_TRUE(core::RdbsBaselineValid(h, 0));
    EXPECT_TRUE(core::RdbsBaselineValid(h, 1));
    int before = g_boot_sector_reports;
    EXPECT_TRUE(core::RdbsCheck());
    EXPECT_EQ(g_boot_sector_reports, before);

    // Flip byte 2048 of LBA 0 (well past the first 512 bytes).
    d4k.media[2048] ^= 0xFFu;
    before = g_boot_sector_reports;
    EXPECT_FALSE(core::RdbsCheck());
    EXPECT_EQ(g_boot_sector_reports, before + 1);
    BlockWriteGuardSetMode(WriteGuardMode::Off);
    RetireAllAlive();
}

} // namespace

int main()
{
    // Sanity-check bounds on RdbsBaselineValid (NIT #1).
    EXPECT_FALSE(core::RdbsBaselineValid(32u, 0u));
    EXPECT_FALSE(core::RdbsBaselineValid(0u, 2u));

    TestRamDiskIsNotBaselinedOrGuarded();
    TestRealDiskStillDetected();
    TestSlotReuseRebaselines();
    TestMidReadGenerationChangeClearsSlot();
    TestRebaselineInstallGrantGenMismatchAndSiblingReset();
    TestWriteGuardAddRuleForGenerationAtomicAndDedup();
    TestSlotReuseRealDiskToRamDiskUnderDeny();
    TestRegisterDeadSlotReclaimAtMaxDevices();
    Test4KnFullSectorHash();
    RetireAllAlive();
    for (void* p : g_host_kmalloc_ptrs)
        std::free(p);
    g_host_kmalloc_ptrs.clear();
    return ::duetos_host_test::finish_main("runtime_checker_ram_bootsector");
}

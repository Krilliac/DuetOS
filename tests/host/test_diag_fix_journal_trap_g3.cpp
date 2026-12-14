// SPDX-License-Identifier: MIT
//
// Hosted regression test for deep-pass finding U19 (kernel/diag/fix_journal.cpp,
// kernel/diag/fix_journal_persist.cpp): trap-context fix-journal records were
// parked in one global slot that nothing ever drained.
//
//   1. FixJournalPersistPeriodicTick (the 1 Hz housekeeping hook) must drain
//      the trap records every tick, even while the KERNEL.FIX sink is not yet
//      enabled. Before the fix FixJournalDrainTrapPending had no caller.
//   2. Two CPUs trapping before a drain must both reach the journal. Before
//      the fix one global slot held a single record, so the second CPU's post
//      overwrote the first's.
//   3. Promotion keeps each record's fields together (no torn pairing).
//
// FixJournalPersistPeriodicTick, FixJournalRecordFromTrap2,
// FixJournalDrainTrapPending, PostTrapPending and PromoteTrapPending are
// compiled verbatim from the kernel sources (host_kernel_function).
// RecordCommon, the FAT32 volume and the CPU id are recording fakes.

#include "host_test_helper.h"

#include "diag/fix_journal.h"
#include "diag/trap_mailbox.h"
#include "util/types.h"

#include <cstring>

namespace
{
duetos::u32 g_fake_cpu = 0;
int g_drain_calls = 0;
bool g_fake_volume_present = false;
int g_writes = 0;
int g_writes_unlocked = 0;
bool g_write_result = true;

struct Promoted
{
    duetos::u64 detector;
    duetos::u64 ctx_a;
    duetos::u64 ctx_b;
    duetos::u64 rip;
};
Promoted g_promoted[64];
int g_promoted_count = 0;
} // namespace

#define KLOG_WARN(subsys, msg) ((void)(subsys), (void)(msg))

namespace duetos::cpu
{
u32 CurrentCpuIdOrBsp()
{
    return g_fake_cpu;
}
} // namespace duetos::cpu

namespace duetos::fs::fat32
{
struct Volume
{
    int unused;
};
Volume g_volume{};
const Volume* Fat32Volume(u32)
{
    // No FAT32 volume unless a test mounts one: the tick must still drain.
    return g_fake_volume_present ? &g_volume : nullptr;
}
} // namespace duetos::fs::fat32

// ---- part 1: the periodic tick ---------------------------------------------
namespace duetos::diag
{
void FixJournalDrainTrapPending();

namespace periodic
{
void FixJournalDrainTrapPending()
{
    ++g_drain_calls;
}
constinit bool g_periodic_enabled = false;
constinit bool g_installed = false;
constinit u32 g_consecutive_failures = 0;
constexpr u32 kMaxConsecutiveFailures = 3;
constinit bool g_back_off_logged = false;
int g_flush_lock_depth = 0;
struct FlushLockScope
{
    FlushLockScope() { ++g_flush_lock_depth; }
    ~FlushLockScope() { --g_flush_lock_depth; }
};
// B48: the periodic rewrite of KERNEL.FIX (and the back-off counters it
// updates) runs under g_flush_mutex, serialised against the explicit flush.
bool WriteRingSnapshot(const fs::fat32::Volume*)
{
    ++g_writes;
    if (g_flush_lock_depth != 1)
        ++g_writes_unlocked;
    return g_write_result;
}
#include "w3eg3_fj_periodic_tick.inc"
} // namespace periodic

// ---- part 2: the trap path of fix_journal.cpp -------------------------------
namespace
{
constinit FixJournalStats g_stats = {};

::duetos::core::Result<void> RecordCommon(FixDetector detector, const char*, const char*, u64 ctx_a, u64 ctx_b, u16,
                                          u64 caller_rip)
{
    if (g_promoted_count < 64)
    {
        g_promoted[g_promoted_count++] = Promoted{static_cast<u64>(detector), ctx_a, ctx_b, caller_rip};
    }
    return {};
}

struct TrapPending
{
    u64 detector;
    u64 ctx_a;
    u64 ctx_b;
    u64 caller_rip;
};
constexpr u32 kTrapSlots = 16;
constinit TrapMailbox<TrapPending> g_trap_slots[kTrapSlots] = {};

#include "w3eg3_fj_post_trap_pending.inc"
} // namespace

#include "w3eg3_fj_record_from_trap2.inc"

namespace
{
#include "w3eg3_fj_promote_trap_pending.inc"
} // namespace

#include "w3eg3_fj_drain_trap_pending.inc"
} // namespace duetos::diag

namespace
{
using namespace duetos;
using namespace duetos::diag;

void ResetPromoted()
{
    g_promoted_count = 0;
    std::memset(g_promoted, 0, sizeof(g_promoted));
}

void TestTickDrainsWithoutSink()
{
    g_drain_calls = 0;
    periodic::g_periodic_enabled = false; // boot: sink not enabled yet
    periodic::FixJournalPersistPeriodicTick();
    EXPECT_EQ(g_drain_calls, 1);

    periodic::g_periodic_enabled = true; // enabled, but no volume / sink offline
    periodic::FixJournalPersistPeriodicTick();
    EXPECT_EQ(g_drain_calls, 2);
}

// B48: the periodic flush holds the flush lock across the rewrite and the
// failure back-off, and drops it on every exit.
void TestPeriodicFlushHoldsFlushLock()
{
    periodic::g_periodic_enabled = true;
    periodic::g_installed = true;
    periodic::g_consecutive_failures = 0;
    g_fake_volume_present = true;
    g_writes = 0;
    g_writes_unlocked = 0;
    g_write_result = false;
    for (u32 i = 0; i < periodic::kMaxConsecutiveFailures + 2; ++i)
        periodic::FixJournalPersistPeriodicTick();
    EXPECT_EQ(g_writes, static_cast<int>(periodic::kMaxConsecutiveFailures)); // then quiesced
    EXPECT_TRUE(periodic::g_back_off_logged);
    periodic::g_consecutive_failures = 0;
    periodic::g_back_off_logged = false;
    g_write_result = true;
    periodic::FixJournalPersistPeriodicTick();
    EXPECT_EQ(g_writes, static_cast<int>(periodic::kMaxConsecutiveFailures) + 1);
    EXPECT_EQ(g_writes_unlocked, 0);
    EXPECT_EQ(periodic::g_flush_lock_depth, 0);
    g_fake_volume_present = false;
    periodic::g_installed = false;
    periodic::g_periodic_enabled = false;
}

void TestTwoCpusBothReachJournal()
{
    ResetPromoted();
    g_fake_cpu = 0;
    FixJournalRecordFromTrap2(FixDetector::TrapCapture, (14ull << 32) | 2u, 0xA000u, 0x1111u);
    g_fake_cpu = 1;
    FixJournalRecordFromTrap2(FixDetector::TrapCapture, (13ull << 32) | 0u, 0xB000u, 0x2222u);
    FixJournalDrainTrapPending();

    EXPECT_EQ(g_promoted_count, 2);
    bool saw_a = false;
    bool saw_b = false;
    for (int i = 0; i < g_promoted_count; ++i)
    {
        const Promoted& p = g_promoted[i];
        if (p.rip == 0x1111u)
            saw_a = p.ctx_a == ((14ull << 32) | 2u) && p.ctx_b == 0xA000u;
        if (p.rip == 0x2222u)
            saw_b = p.ctx_a == ((13ull << 32) | 0u) && p.ctx_b == 0xB000u;
    }
    EXPECT_TRUE(saw_a);
    EXPECT_TRUE(saw_b);

    // Drained once: a second drain promotes nothing.
    ResetPromoted();
    FixJournalDrainTrapPending();
    EXPECT_EQ(g_promoted_count, 0);
}

void TestSameCpuLatestWins()
{
    ResetPromoted();
    g_fake_cpu = 3;
    FixJournalRecordFromTrap2(FixDetector::UserFault, (6ull << 32), 0x1u, 0x3333u);
    FixJournalRecordFromTrap2(FixDetector::UserFault, (0ull << 32), 0x2u, 0x4444u);
    FixJournalDrainTrapPending();
    EXPECT_EQ(g_promoted_count, 1);
    EXPECT_EQ(g_promoted[0].rip, 0x4444u);
    EXPECT_EQ(g_promoted[0].ctx_b, 0x2u);
    EXPECT_EQ(g_promoted[0].detector, static_cast<u64>(FixDetector::UserFault));
}

} // namespace

int main()
{
    TestTickDrainsWithoutSink();
    TestPeriodicFlushHoldsFlushLock();
    TestTwoCpusBothReachJournal();
    TestSameCpuLatestWins();
    return duetos_host_test::finish_main("diag_fix_journal_trap_g3");
}

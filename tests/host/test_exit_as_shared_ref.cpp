// SPDX-License-Identifier: MIT
//
// Process exit while somebody else holds a short reference on the address
// space. A shrinking truncate retains every address space that maps the file
// (mm/page_cache.cpp), so the exiting process can meet a second reference that
// is about to go away -- or one that stays, because the thread that holds it was
// suspended inside the kernel. The address-space step of
// TeardownProcessRuntimeResources and the reaper's own steps around it run here
// with the production mm/address_space.cpp.

#include "mm_as_host_world.h"

#include "ipc/kwait_list.h"
#include "proc/process.h"
#include "subsystems/win32/section.h"

using namespace duetos;
using namespace mm_world;
using namespace as_world;

namespace
{
u64 g_destroyed_at_boot = 0;
u32 g_section_releases = 0;
u32 g_memfd_drops = 0;
u32 g_early_releases = 0; // borrowed frames given up under a live page table

void NoteBorrowedRelease()
{
    if (mm::AddressSpaceStatsRead().destroyed == g_destroyed_at_boot)
    {
        ++g_early_releases;
    }
}
} // namespace

namespace duetos::subsystems::win32::section
{
void SectionRelease(SectionKey)
{
    ++g_section_releases;
    NoteBorrowedRelease();
}
} // namespace duetos::subsystems::win32::section

namespace duetos::subsystems::linux::internal
{
void MemfdDropProcessClaimsAfterAsDestroy(core::Process*)
{
    ++g_memfd_drops;
    NoteBorrowedRelease();
}
} // namespace duetos::subsystems::linux::internal

namespace duetos::core
{
u32 g_completed_exits = 0;
u32 g_exit_waiter_wakes = 0;
int g_process_refs = 0; // retains minus releases

void TraceRelease(const char*) {} // a breadcrumb for the serial trace

#undef DUETOS_HOST_TEST // the kernel's own branches, memfd claims included
void AddressSpaceStep(Process* p)
{
    const bool observable_exit = true;
    const bool memfd_torn_down = false;
    constexpr u32 deferred_view_release_count = 1;
    subsystems::win32::section::SectionKey deferred_view_releases[1]{};
#include "eas_teardown_as_step.inc"
}

// The rest of a process exit does not matter here.
void ProcessCompleteExitFromReaper(Process* process)
{
    AddressSpaceStep(process);
    ++g_completed_exits;
}
void ProcessRetain(Process*)
{
    ++g_process_refs;
}
void ProcessRelease(Process*)
{
    --g_process_refs;
}
} // namespace duetos::core

namespace duetos::ipc
{
void KWaitListSignal(KWaitList*)
{
    ++core::g_exit_waiter_wakes;
}
} // namespace duetos::ipc

namespace duetos::core
{
Process* g_deferred_exits = nullptr;
#include "eas_defer_exit.inc"
#include "eas_retry_exits.inc"
} // namespace duetos::core

namespace duetos::sched
{
// ReaperMain, from the top of its loop until it blocks for the next dead task.
sync::SpinLock g_sched_lock{};
Task* g_zombies = nullptr;
WaitQueue g_reaper_wq{};
bool g_reaper_blocked = false;
bool DriveServiceRuntimeMaintenance()
{
    return false;
}
void WaitQueueBlockCurrentLocked(WaitQueue*)
{
    g_reaper_blocked = true;
}
void ScheduleLockedHandoff(sync::IrqFlags flags)
{
    sync::SpinLockRelease(g_sched_lock, flags);
}
void ReaperUntilIdle()
{
    while (!g_reaper_blocked)
    {
#include "eas_reaper_pass.inc"
        (void)drained;
        core::Panic("test", "there are no zombies here");
    }
}

// ... and what it does with the last task of a process.
void ReapLastTask(core::Process* dead_process)
{
    const bool dead_was_last_process_task = true;
#include "eas_reaper_completion.inc"
}
} // namespace duetos::sched

namespace
{
u64 Logged()
{
    return mm_world::LogLines().load();
}
u64 Fired()
{
    return mm_world::ProbeFires().load();
}

core::Process* Proc(u32 which)
{
    alignas(core::Process) static unsigned char bytes[2][sizeof(core::Process)]{};
    return reinterpret_cast<core::Process*>(bytes[which]);
}

core::Process* WithAddressSpace(u32 which, mm::AddressSpace* as)
{
    core::Process* p = Proc(which);
    p->pid = 40 + which;
    p->as = as;
    auto frame = mm::AllocateFrame();
    EXPECT_TRUE(mm::AddressSpaceMapUserPage(as, 0x50000000ULL, frame.value(), kUserRw));
    return p;
}

core::Process* Exiting()
{
    core::Process* p = WithAddressSpace(0, BootAddressSpace());
    g_destroyed_at_boot = mm::AddressSpaceStatsRead().destroyed;
    return p;
}

void ExpectGone(const core::Process* p)
{
    EXPECT_TRUE(p->as == nullptr);
    EXPECT_EQ(mm::AddressSpaceStatsRead().destroyed, g_destroyed_at_boot + 1);
    EXPECT_EQ(g_section_releases, 1u);
    EXPECT_EQ(g_memfd_drops, 1u);
    EXPECT_EQ(g_early_releases, 0u);
}

void TestSoleOwner()
{
    core::Process* p = Exiting();
    core::AddressSpaceStep(p); // waiting would panic: nobody else runs
    ExpectGone(p);
}

void TestExitMeetsATruncate()
{
    core::Process* p = Exiting();
    mm::AddressSpace* as = p->as;
    EXPECT_TRUE(mm::AddressSpaceTryRetain(as));
    int turns = 0;
    OnTaskWaits() = [&]
    {
        // The next truncate gets no new reference: the exit cannot be held up
        // by a program that keeps truncating.
        EXPECT_FALSE(mm::AddressSpaceTryRetain(as));
        if (++turns == 3)
        {
            mm::AddressSpaceRelease(as);
        }
    };
    const u64 logged = Logged();
    core::AddressSpaceStep(p);
    EXPECT_EQ(turns, 3);
    EXPECT_EQ(Logged(), logged); // an ordinary overlap is not news
    ExpectGone(p);
}

// A reference that does not go away is reported, not waited for in silence.
void TestALongWaitIsReported()
{
    core::Process* p = Exiting();
    mm::AddressSpace* as = p->as;
    EXPECT_TRUE(mm::AddressSpaceTryRetain(as));
    const u64 logged = Logged();
    int turns = 0;
    OnTaskWaits() = [&]
    {
        ++turns;
        if (turns == 50)
        {
            EXPECT_EQ(Logged(), logged);
            EXPECT_EQ(Fired(), u64{0});
        }
        if (turns == 200)
        {
            EXPECT_EQ(Logged(), logged + 1);
            EXPECT_EQ(Fired(), u64{1});
        }
        if (turns == 5000)
        {
            EXPECT_EQ(Logged(), logged + 2); // again, but rarely
            mm::AddressSpaceRelease(as);
        }
    };
    core::AddressSpaceStep(p);
    EXPECT_EQ(turns, 5000);
    ExpectGone(p);
}

// The one reaper serves every process. A thread that was suspended while it
// held a reference on one address space may hold up that exit, not the others.
void TestASuspendedHolderHoldsUpOnlyItsExit()
{
    core::Process* p = Exiting();
    auto other_as = mm::AddressSpaceCreate(mm::kFrameBudgetTrusted);
    EXPECT_TRUE(other_as.has_value());
    core::Process* other = WithAddressSpace(1, other_as.value());
    mm::AddressSpace* as = p->as;
    EXPECT_TRUE(mm::AddressSpaceTryRetain(as));
    core::g_process_refs = 2; // each dead task's own reference

    sched::ReapLastTask(p); // the holder does not run: waiting here would panic
    EXPECT_EQ(core::g_completed_exits, 0u);
    EXPECT_TRUE(p->as == as);
    EXPECT_EQ(core::g_process_refs, 2); // kept alive for the retry
    EXPECT_FALSE(mm::AddressSpaceTryRetain(as));

    sched::ReapLastTask(other);
    EXPECT_EQ(core::g_completed_exits, 1u);
    EXPECT_TRUE(other->as == nullptr);
    EXPECT_EQ(core::g_process_refs, 1);

    // The reaper comes back for it by itself, and says so when it takes long.
    g_section_releases = g_memfd_drops = 0;
    g_destroyed_at_boot = mm::AddressSpaceStatsRead().destroyed;
    const u32 wakes = core::g_exit_waiter_wakes;
    const u64 logged = Logged();
    int turns = 0;
    OnTaskWaits() = [&]
    {
        EXPECT_EQ(core::g_completed_exits, 1u);
        if (++turns == 200)
        {
            EXPECT_EQ(Logged(), logged + 1);
            EXPECT_EQ(Fired(), u64{1});
            mm::AddressSpaceRelease(as); // resumed
        }
    };
    sched::ReaperUntilIdle();
    EXPECT_EQ(turns, 200);
    EXPECT_EQ(core::g_completed_exits, 2u);
    EXPECT_EQ(core::g_exit_waiter_wakes, wakes + 1);
    EXPECT_EQ(core::g_process_refs, 0);
    ExpectGone(p);
}
} // namespace

int main()
{
    RunIsolated("exit as the sole owner", TestSoleOwner);
    RunIsolated("exit while a truncate holds a reference", TestExitMeetsATruncate);
    RunIsolated("a long wait is reported", TestALongWaitIsReported);
    RunIsolated("a suspended holder holds up only its exit", TestASuspendedHolderHoldsUpOnlyItsExit);
    return duetos_host_test::finish_main("test_exit_as_shared_ref");
}

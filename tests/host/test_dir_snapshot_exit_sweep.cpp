// The exit sweep over a process's directory snapshots and the last release of
// a descriptor's KFile elsewhere can meet on one slot. Its entries are freed
// once. The real close and sweep functions of fs/dir_snapshot.cpp.

#include "dirfd_owner_rig.h"

#include "fs/dir_snapshot.h"

namespace duetos::fs
{
// clang-format off
#include "des_free_entries.inc"
#include "des_detach_locked.inc"
#include "des_close.inc"
#include "des_close_all.inc"
// clang-format on
} // namespace duetos::fs

using namespace dirfd_rig;

namespace
{
constexpr u32 kDirectorySlot = 2; // OpenDirectory's
constexpr u32 kPlainSlot = 5;

void* g_watched = nullptr;
u32 g_watched_frees = 0;
ipc::KObject* g_holder = nullptr;

// The other holder lets go exactly while the sweep frees the entries.
bool ReleaseHolderDuringFree(void* ptr)
{
    if (ptr != g_watched)
        return true;
    const bool first = ++g_watched_frees == 1;
    ipc::KObject* holder = g_holder;
    g_holder = nullptr;
    ipc::KObjectRelease(holder);
    return first;
}

void TestSweepMeetsTheLastRelease()
{
    Reset();
    TestProcess owner;
    g_processes[0] = &owner;
    ipc::KObject* file = OpenDirectory(owner, 3);
    EXPECT_TRUE(ipc::KObjectAcquire(file));
    CloseFd(owner, 3);

    g_watched = owner.process->win32_dirs[kDirectorySlot].entries;
    g_watched_frees = 0;
    g_holder = file;
    g_free_hook = &ReleaseHolderDuringFree;
    fs::DirSnapshotCloseAll(owner.Get());
    g_free_hook = nullptr;

    EXPECT_EQ(g_watched_frees, 1u);
    EXPECT_EQ(g_snapshot_closes, 1u);
    EXPECT_TRUE(owner.process->win32_dirs[kDirectorySlot].entries == nullptr);
    Exit(owner);
    EXPECT_TRUE(Ended(owner));
}

void TestSweepClosesPlainSnapshots()
{
    Reset();
    TestProcess owner;
    g_processes[0] = &owner;
    for (const u32 slot : {0u, kPlainSlot, static_cast<u32>(core::Process::kWin32DirCap) - 1})
    {
        owner.process->win32_dirs[slot].in_use = true;
        owner.process->win32_dirs[slot].entries = mm::KMalloc(64);
    }
    fs::DirSnapshotCloseAll(owner.Get());
    for (const auto& dir : owner.process->win32_dirs)
    {
        EXPECT_TRUE(dir.entries == nullptr);
        EXPECT_FALSE(dir.in_use);
    }
    fs::DirSnapshotCloseAll(owner.Get());
    Exit(owner);
}
} // namespace

int main()
{
    TestSweepMeetsTheLastRelease();
    TestSweepClosesPlainSnapshots();
    return ::duetos_host_test::finish_main("test_dir_snapshot_exit_sweep");
}

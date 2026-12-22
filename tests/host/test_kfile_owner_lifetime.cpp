// A KFile whose release callback works on its owner keeps that owner alive,
// whoever holds the last reference, and the owner still ends when its own
// descriptors are the only holders.

#include "dirfd_owner_rig.h"

using namespace dirfd_rig;

namespace
{
void TestHolderOutlivesOwner()
{
    Reset();
    TestProcess owner;
    g_processes[0] = &owner;
    ipc::KObject* file = OpenDirectory(owner, 3);
    EXPECT_TRUE(ipc::KObjectAcquire(file)); // a holder outside the owner's fd table

    Exit(owner);
    EXPECT_EQ(g_snapshot_closes, 0u);
    EXPECT_FALSE(Ended(owner));

    ipc::KObjectRelease(file);
    EXPECT_EQ(g_snapshot_closes, 1u);
    EXPECT_EQ(g_snapshot_closes_on_dead, 0u);
    EXPECT_TRUE(owner.process->win32_dirs[2].entries == nullptr);
    EXPECT_TRUE(Ended(owner));
}

void TestOwnDescriptorDoesNotKeepAnExitedProcess()
{
    Reset();
    TestProcess owner;
    g_processes[0] = &owner;
    OpenDirectory(owner, 3);
    Exit(owner);
    EXPECT_EQ(g_snapshot_closes, 1u);
    EXPECT_EQ(g_snapshot_closes_on_dead, 0u);
    EXPECT_TRUE(Ended(owner));
}

void TestCloseGivesTheReferenceBack()
{
    Reset();
    TestProcess owner;
    g_processes[0] = &owner;
    OpenDirectory(owner, 3);
    CloseFd(owner, 3);
    EXPECT_EQ(g_snapshot_closes, 1u);
    EXPECT_EQ(owner.process->refcount, 1u);
    Exit(owner);
}

void TestRefusedCreationTakesNoReference()
{
    Reset();
    TestProcess owner;
    g_processes[0] = &owner;
    EXPECT_FALSE(
        ipc::KFileCreateWithOwner(ipc::KFileKind::Pidfd, 0, &CloseSnapshot, owner.Get(), nullptr, 0).has_value());
    EXPECT_FALSE(
        ipc::KFileCreateWithOwner(ipc::KFileKind::DirSnapshot, 0, &CloseSnapshot, nullptr, nullptr, 0).has_value());
    EXPECT_EQ(owner.process->refcount, 1u);
    Exit(owner);
}
} // namespace

int main()
{
    TestHolderOutlivesOwner();
    TestOwnDescriptorDoesNotKeepAnExitedProcess();
    TestCloseGivesTheReferenceBack();
    TestRefusedCreationTakesNoReference();
    return ::duetos_host_test::finish_main("test_kfile_owner_lifetime");
}

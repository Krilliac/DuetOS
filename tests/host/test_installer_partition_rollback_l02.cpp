// Hosted test, fleet lane L02 item 4: Install() created the ESP / system /
// crash-dump partition block devices and then returned on any later failure
// (third create failing, a format, a probe, boot-artifact staging, a mount)
// without unregistering them, leaking registry slots and leaving FAT32 volumes
// and mounts bound to handles nobody owned. kernel/fs/installer_rollback.h is
// the RAII guard InstallWithArtifacts arms right after the creates.
//
//   1. The guard, compiled verbatim, tears down in order: mounts, then FAT32
//      volumes, then devices (reverse of creation); skips ids that were never
//      created; does nothing once Commit()ed.
//   2. installer.cpp wires it: the guard is armed before the first failure
//      branch after the creates, records both mounts, and is committed next to
//      the owned-region guard (a source-shape scan, because InstallWithArtifacts
//      itself needs the whole GPT / auth / scheduler stack).

#include "host_test_helper.h"

#include "fs/installer_rollback.h"

#include <cstdio>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

#ifndef DUETOS_SOURCE_DIR
#error "DUETOS_SOURCE_DIR must be defined by tests/host/CMakeLists.txt"
#endif

namespace
{
std::vector<std::string> g_calls;

std::string Tag(const char* what, duetos::u32 id)
{
    return std::string(what) + ":" + std::to_string(id);
}
} // namespace

namespace duetos::drivers::storage
{
bool BlockDeviceUnregister(u32 handle)
{
    g_calls.push_back(Tag("unregister", handle));
    return true;
}
} // namespace duetos::drivers::storage

namespace duetos::fs
{
bool VfsUmount(MountId id)
{
    g_calls.push_back(Tag("umount", id));
    return true;
}
namespace fat32
{
bool Fat32ForgetVolume(u32 block_handle)
{
    g_calls.push_back(Tag("forget", block_handle));
    return true;
}
} // namespace fat32
} // namespace duetos::fs

namespace
{
using duetos::fs::installer::InstallPartitionRollback;
using duetos::drivers::storage::kBlockHandleInvalid;
using duetos::fs::kInvalidMountId;

void TestThirdCreateFailedRollsBackTheFirstTwo()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, kBlockHandleInvalid);
    }
    const std::vector<std::string> want = {"forget:10", "forget:11", "unregister:11", "unregister:10"};
    EXPECT_TRUE(g_calls == want);
}

void TestFullRollbackOrder()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, 12);
        guard.mounts[0] = 5;
        guard.mounts[1] = 6;
    }
    const std::vector<std::string> want = {"umount:6",     "umount:5",      "forget:10",     "forget:11",
                                           "unregister:12", "unregister:11", "unregister:10"};
    EXPECT_TRUE(g_calls == want);
}

void TestPartialMountRollsBackOnlyTheMountedOne()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, 12);
        guard.mounts[0] = 5;
        EXPECT_EQ(guard.mounts[1], kInvalidMountId);
    }
    EXPECT_EQ(g_calls.size(), 6u);
    EXPECT_TRUE(!g_calls.empty() && g_calls[0] == "umount:5");
}

void TestCommittedGuardDoesNothing()
{
    g_calls.clear();
    {
        InstallPartitionRollback guard(10, 11, 12);
        guard.mounts[0] = 5;
        guard.mounts[1] = 6;
        guard.Commit();
    }
    EXPECT_TRUE(g_calls.empty());
}

std::string ReadSource(const char* rel)
{
    std::ifstream in(std::string(DUETOS_SOURCE_DIR) + "/" + rel, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

std::size_t Find(const std::string& hay, const char* needle, std::size_t from = 0)
{
    return hay.find(needle, from);
}

void TestInstallWiresTheGuard()
{
    const std::string src = ReadSource("kernel/fs/installer.cpp");
    EXPECT_TRUE(!src.empty());
    const std::size_t install = Find(src, "Status InstallWithArtifacts(");
    EXPECT_TRUE(install != std::string::npos);
    const std::size_t third_create = Find(src, "\"install_crash\"", install);
    const std::size_t guard = Find(src, "InstallPartitionRollback part_guard(", install);
    const std::size_t first_fail = Find(src, "return Status::PartitionRegisterFailed;", install);
    const std::size_t esp_mount = Find(src, "part_guard.mounts[0] = esp_mount;", install);
    const std::size_t sys_mount = Find(src, "part_guard.mounts[1] = sys_mount;", install);
    const std::size_t commit = Find(src, "part_guard.Commit();", install);
    const std::size_t owned_commit = Find(src, "owned_guard.Commit();", install);
    EXPECT_TRUE(third_create != std::string::npos && guard != std::string::npos);
    EXPECT_TRUE(third_create < guard);  // armed after the creates ...
    EXPECT_TRUE(guard < first_fail);    // ... and before the first failure branch
    EXPECT_TRUE(esp_mount != std::string::npos && esp_mount < sys_mount);
    EXPECT_TRUE(commit != std::string::npos && commit < owned_commit);
    // The guard is destroyed before the owned-region guard rolls back.
    EXPECT_TRUE(Find(src, "OwnedRegionRollbackGuard owned_guard", install) < guard);
}
} // namespace

int main()
{
    TestThirdCreateFailedRollsBackTheFirstTwo();
    TestFullRollbackOrder();
    TestPartialMountRollsBackOnlyTheMountedOne();
    TestCommittedGuardDoesNothing();
    TestInstallWiresTheGuard();
    return duetos_host_test::finish_main("installer_partition_rollback_l02");
}

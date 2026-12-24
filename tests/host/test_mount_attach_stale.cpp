// b1-install: `mount -t` keeps its own table of the mounts it made, and
// `install --replace` unmounts whatever lives on the disk it erases. A row
// whose mount is gone must neither block its path nor let `mount -u` drop the
// mount that took the path afterwards. Links the real shell_netfs_mount.cpp
// against a small mount table with the rules of fs/mount.cpp.

#include "host_test_helper.h"

#include "drivers/video/console.h"
#include "fs/exfat.h"
#include "fs/fat32.h"
#include "fs/mount.h"
#include "net/nfs.h"
#include "net/nfs_transport.h"
#include "net/smb2.h"
#include "net/smb2_tcp.h"
#include "shell/shell_internal.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

namespace
{
using namespace duetos;
using fs::FsType;
using fs::MountEntry;
using fs::MountId;

MountEntry g_table[fs::kMaxMounts] = {};
u32 g_seq = 0; // never reused, as in fs/mount.cpp
std::string g_out;
// A claim given back to the backend: volume index and incarnation.
struct Claim
{
    u32 index;
    u64 incarnation;
};
std::vector<Claim> g_fat32_released;
std::vector<Claim> g_exfat_released;

MountId Mount(const char* point, FsType type, u32 key)
{
    MountId slot = fs::kInvalidMountId;
    for (u32 i = 0; i < fs::kMaxMounts; ++i)
    {
        if (g_table[i].in_use && std::strcmp(g_table[i].mount_point, point) == 0)
            return fs::kInvalidMountId;
        if (!g_table[i].in_use && slot == fs::kInvalidMountId)
            slot = i;
    }
    if (slot == fs::kInvalidMountId)
        return slot;
    std::snprintf(g_table[slot].mount_point, sizeof(g_table[slot].mount_point), "%s", point);
    g_table[slot].fs_type = type;
    g_table[slot].block_handle = key;
    g_table[slot].mount_seq = ++g_seq;
    g_table[slot].expected_mount_incarnation = 700 + g_seq;
    g_table[slot].in_use = true;
    return slot;
}

MountId IdOf(const char* point)
{
    for (u32 i = 0; i < fs::kMaxMounts; ++i)
        if (g_table[i].in_use && std::strcmp(g_table[i].mount_point, point) == 0)
            return i;
    return fs::kInvalidMountId;
}

// Runs one `mount ...` line and returns what it printed.
std::string Run(std::vector<std::string> words)
{
    words.insert(words.begin(), "mount");
    std::vector<char*> argv;
    for (std::string& w : words)
        argv.push_back(w.data());
    g_out.clear();
    core::shell::internal::CmdMountAttach(static_cast<u32>(argv.size()), argv.data());
    return g_out;
}

bool Has(const std::string& text, const char* part)
{
    if (text.find(part) != std::string::npos)
        return true;
    std::fprintf(stderr, "'%s' is missing in: %s\n", part, text.c_str());
    return false;
}

void Reset()
{
    for (MountEntry& e : g_table)
        e = MountEntry{};
    g_fat32_released.clear();
    g_exfat_released.clear();
}

void TestDetachOfALiveMount()
{
    Reset();
    EXPECT_TRUE(Has(Run({"-t", "fat32", "3", "/mnt/a"}), "type=fat32"));
    EXPECT_TRUE(Has(Run({"-t", "fat32", "3", "/mnt/a"}), "already attached"));
    const u64 incarnation = g_table[IdOf("/mnt/a")].expected_mount_incarnation;
    EXPECT_TRUE(Has(Run({"-u", "/mnt/a"}), "detached /mnt/a"));
    EXPECT_TRUE(IdOf("/mnt/a") == fs::kInvalidMountId);
    EXPECT_EQ(g_fat32_released.size(), 1u);
    EXPECT_TRUE(g_fat32_released.size() == 1 && g_fat32_released[0].index == 3u &&
                g_fat32_released[0].incarnation == incarnation);
    EXPECT_TRUE(Has(Run({"-u", "/mnt/a"}), "not attached"));
}

// `install D --replace` took the mount away and put its own on the path.
void TestInstallersMountIsNotDetached()
{
    Reset();
    EXPECT_TRUE(Has(Run({"-t", "fat32", "3", "/esp"}), "type=fat32"));
    EXPECT_TRUE(fs::VfsUmount(IdOf("/esp")));
    EXPECT_TRUE(Mount("/esp", FsType::Fat32, 5) != fs::kInvalidMountId);
    const u32 seq = g_table[IdOf("/esp")].mount_seq;

    EXPECT_TRUE(Has(Run({"-t", "fat32", "4", "/esp"}), "refused"));
    EXPECT_TRUE(Has(Run({"-u", "/esp"}), "not attached"));
    EXPECT_TRUE(IdOf("/esp") != fs::kInvalidMountId);
    EXPECT_TRUE(IdOf("/esp") != fs::kInvalidMountId && g_table[IdOf("/esp")].mount_seq == seq);
}

// The path is free again, and lost rows do not fill the table up.
void TestVanishedMountFreesItsRow()
{
    Reset();
    for (u32 round = 0; round < 20; ++round)
    {
        const std::string point = "/mnt/r" + std::to_string(round % 10);
        EXPECT_TRUE(Has(Run({"-t", "fat32", "3", point}), "type=fat32"));
        EXPECT_TRUE(fs::VfsUmount(IdOf(point.c_str())));
    }
}

// Nobody else gives back the claim of a mount that was taken away.
void TestVanishedExfatMountReleasesItsVolume()
{
    Reset();
    EXPECT_TRUE(Has(Run({"-t", "exfat", "3", "/mnt/x"}), "type=exfat"));
    const u64 incarnation = g_table[IdOf("/mnt/x")].expected_mount_incarnation;
    EXPECT_TRUE(fs::VfsUmount(IdOf("/mnt/x")));
    EXPECT_TRUE(Has(Run({"-u", "/mnt/x"}), "not attached"));
    EXPECT_EQ(g_exfat_released.size(), 1u);
    EXPECT_TRUE(g_exfat_released.size() == 1 && g_exfat_released[0].index == 3u &&
                g_exfat_released[0].incarnation == incarnation);
}
} // namespace

namespace duetos::drivers::video
{
void ConsoleWrite(const char* s)
{
    g_out += s;
}
void ConsoleWriteln(const char* s)
{
    g_out += s;
    g_out += '\n';
}
} // namespace duetos::drivers::video

namespace duetos::fs
{
MountId VfsMountForeignFat32ReadOnly(const char* point, u32 handle, u32*)
{
    return Mount(point, FsType::Fat32, handle); // volume index == handle here
}
MountId VfsMountForeignExfatReadOnly(const char* point, u32 handle, u32*)
{
    return Mount(point, FsType::Exfat, handle + 1); // exFAT names index + 1
}
bool VfsUmount(MountId id)
{
    if (id >= kMaxMounts || !g_table[id].in_use)
        return false;
    g_table[id] = MountEntry{};
    return true;
}
void VfsMountEnumerate(VfsMountEnumCb cb, void* cookie)
{
    for (u32 i = 0; i < kMaxMounts; ++i)
        if (g_table[i].in_use && !cb(g_table[i], i, cookie))
            return;
}
const MountEntry* VfsMountFind(const char* point)
{
    const MountId id = IdOf(point);
    return id == kInvalidMountId ? nullptr : &g_table[id];
}
const MountEntry* VfsMountEntryById(MountId id, u32 seq)
{
    if (id >= kMaxMounts || !g_table[id].in_use || (seq != 0 && g_table[id].mount_seq != seq))
        return nullptr;
    return &g_table[id];
}
} // namespace duetos::fs

namespace duetos::fs::fat32
{
bool Fat32ReleaseForeignVolume(u32 index, u64 incarnation)
{
    g_fat32_released.push_back({index, incarnation});
    return true;
}
} // namespace duetos::fs::fat32

namespace duetos::fs::exfat
{
bool ExfatReleaseForeignVolume(u32 index, u64 epoch)
{
    g_exfat_released.push_back({index, epoch});
    return true;
}
} // namespace duetos::fs::exfat

// Network mounts are compiled out of the attach side of a host build.
namespace duetos::net::nfs
{
bool NfsUnregisterMount(u32)
{
    return true;
}
void NfsSocketSessionClose(NfsSocketSession*) {}
} // namespace duetos::net::nfs

namespace duetos::net::smb2
{
bool Smb2UnregisterMount(u32)
{
    return true;
}
void Smb2TcpClose(Smb2TcpSession*) {}
} // namespace duetos::net::smb2

int main()
{
    TestDetachOfALiveMount();
    TestInstallersMountIsNotDetached();
    TestVanishedMountFreesItsRow();
    TestVanishedExfatMountReleasesItsVolume();
    return ::duetos_host_test::finish_main("mount_attach_stale");
}

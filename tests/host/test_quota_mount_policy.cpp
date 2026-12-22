// tests/host/test_quota_mount_policy.cpp
//
// LG-13: a disk quota can be switched on for a mounted volume, is applied by
// the mount registry itself, survives a reboot and stops a user at the limit.
//
// The mount / unmount bodies are sliced verbatim from kernel/fs/mount.cpp;
// quota_policy.cpp, quota_bridge.cpp and quota.cpp are the real TUs. Writes go
// through `QuotaHookCharge`, the call the Win32 routes make.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/exfat.h"
#include "fs/ext4.h"
#include "fs/fat32.h"
#include "fs/mount.h"
#include "fs/quota.h"
#include "fs/quota_bridge.h"
#include "fs/quota_hooks.h"
#include "fs/quota_policy.h"
#include "net/nfs.h"
#include "net/smb2.h"
#include "sync/spinlock.h"
#include "util/string.h"

#include <cstring>
#include <string>

#ifdef KLOG_INFO_S
#undef KLOG_INFO_S
#endif
#define KLOG_INFO_S(...) ((void)0)

using duetos::u32;
using duetos::u64;
using duetos::u8;
using namespace duetos::fs::quota;
namespace dfs = duetos::fs;

namespace
{
u32 g_uid = 1000u;
u64 g_now = 100u;         // scheduler ticks, restart at each boot
u64 g_wall = 1800000000u; // wall-clock seconds, keeps going across boots

// What another task does right after the mount table lock is dropped, once.
void (*g_after_table_unlock)() = nullptr;
// What another task does while a mount report counts orphan blocks, once.
void (*g_during_count)() = nullptr;
} // namespace

// ----- kernel services the sliced mount code and the policy need -------------

namespace duetos::fs::quota
{
u32 QuotaPolicyCallerUid()
{
    return g_uid;
}
u64 QuotaPolicyNow()
{
    return g_now;
}
u64 QuotaPolicyWallSeconds()
{
    return g_wall;
}
u32 QuotaPolicyFat32Index(const void*)
{
    return 0u;
}
bool QuotaPolicySystemWrite(const void*)
{
    return false;
}
u64 QuotaPolicyOrphanBlocks(u32, u32)
{
    if (void (*other)() = g_during_count)
    {
        g_during_count = nullptr;
        other();
    }
    return 0u;
}
} // namespace duetos::fs::quota

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    if (void (*other)() = g_after_table_unlock)
    {
        g_after_table_unlock = nullptr;
        other();
    }
}
} // namespace duetos::sync

namespace duetos::fs::fat32
{
const Volume* Fat32Volume(u32)
{
    return nullptr;
}
bool Fat32VolumeMatchesIdentity(const Volume*, u32, u32, u64)
{
    return false;
}
u64 Fat32VolumeMountIncarnation(const Volume*)
{
    return 0u;
}
bool Fat32VolumeIsReadOnly(const Volume*)
{
    return false;
}
} // namespace duetos::fs::fat32

namespace duetos::drivers::storage
{
u32 BlockDeviceGeneration(u32)
{
    return 0u;
}
bool BlockDeviceIsAlive(u32)
{
    return false;
}
} // namespace duetos::drivers::storage

namespace duetos::fs::ext4
{
const Volume* Ext4VolumeByHandle(u32)
{
    return nullptr;
}
bool Ext4IsWritable(const Volume&)
{
    return false;
}
} // namespace duetos::fs::ext4

namespace duetos::fs::exfat
{
bool ExfatVolumeInfo(u32, u64, VolumeInfo*)
{
    return false;
}
const Volume* ExfatVolumeByIndex(u32)
{
    return nullptr;
}
} // namespace duetos::fs::exfat

namespace duetos::net::smb2
{
bool Smb2MountReadOnly(u32, bool*)
{
    return false;
}
} // namespace duetos::net::smb2

namespace duetos::net::nfs
{
const NfsMountInfo* NfsGetMount(u32)
{
    return nullptr;
}
} // namespace duetos::net::nfs

namespace duetos::fs
{
namespace
{
sync::SpinLock g_mount_table_lock = {};
MountEntry g_mounts[kMaxMounts] = {};
u32 g_mount_count = 0;
u32 g_mount_seq = 1;
using duetos::core::StrEqual;
using duetos::core::StrLen;

#include "qmp_str_copy_capped.inc"
#include "qmp_valid_mount_point.inc"
#include "qmp_mount_pinned_impl.inc"
} // namespace

#include "qmp_vfs_umount.inc"
} // namespace duetos::fs

namespace
{

dfs::MountId Mount(const char* mp, dfs::FsType type, u32 handle)
{
    return dfs::MountPinnedImpl(mp, type, handle, 0u, 0u, false);
}

// A reboot: the engine, the bindings, the policy and the mount table all go.
void Reboot()
{
    QuotaPolicyResetAll();
    QuotaBridgeResetAll();
    QuotaResetAll();
    for (auto& m : dfs::g_mounts)
    {
        m = dfs::MountEntry{};
    }
    dfs::g_mount_count = 0;
    g_uid = 1000u;
    g_now = 100u;
    QuotaPolicyInit();
}

// Grow a file on the volume from `old_bytes` to `new_bytes`.
bool Write(QuotaHookBackend backend, u32 handle, u64 old_bytes, u64 new_bytes)
{
    return QuotaHookCharge({backend, handle, nullptr}, 0u, old_bytes, new_bytes);
}

u64 BlocksUsed(u32 uid)
{
    QuotaPolicyMount m{};
    for (u32 i = 0; QuotaPolicyGet(i, &m); ++i)
    {
        for (u32 j = 0; j < m.user_count; ++j)
        {
            if (m.users[j].uid == uid)
            {
                return m.users[j].blocks_used;
            }
        }
    }
    return 0u;
}

// The acceptance case: a small limit set up before the mount stops the write
// that passes it.
void TestMountAppliesQuota()
{
    Reboot();
    EXPECT_EQ(QuotaPolicyEnable("/run"), QuotaPolicyStatus::Ok);
    EXPECT_EQ(QuotaPolicySetLimit("/run", 1000u, 0u, 8192u, 0u, 0u), QuotaPolicyStatus::Ok);
    const dfs::MountId id = Mount("/run", dfs::FsType::RamVol, 0u);
    EXPECT_TRUE(id != dfs::kInvalidMountId);

    EXPECT_TRUE(Write(QuotaHookBackend::RamVol, 0u, 0u, 8192u));
    EXPECT_FALSE(Write(QuotaHookBackend::RamVol, 0u, 8192u, 8193u));
    // Rewriting what is already charged is never refused.
    EXPECT_TRUE(Write(QuotaHookBackend::RamVol, 0u, 8192u, 8192u));
    // Another user has no limit.
    g_uid = 2000u;
    EXPECT_TRUE(Write(QuotaHookBackend::RamVol, 0u, 0u, 65536u));
    g_uid = 1000u;

    EXPECT_TRUE(dfs::VfsUmount(id));
    EXPECT_TRUE(Write(QuotaHookBackend::RamVol, 0u, 0u, 65536u));
}

void MountOtherVolume()
{
    EXPECT_TRUE(Mount("/disk/0", dfs::FsType::Fat32, 1u) != dfs::kInvalidMountId);
}
void UnmountFirst()
{
    EXPECT_TRUE(dfs::VfsUmount(0u));
}

void Remount()
{
    UnmountFirst();
    MountOtherVolume();
}
u32 g_older_seq = 0u;
void ReportOlderMount()
{
    QuotaPolicyOnMount("/disk/0", dfs::FsType::Fat32, 0u, g_older_seq);
}

// A mount point is unmounted and mounted again by two tasks at once: the
// policy hears of the changes in the wrong order and must still end up on the
// volume that is mounted.
void TestRemountRace()
{
    Reboot();
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 1000u, 0u, 4096u, 0u, 0u), QuotaPolicyStatus::Ok);
    const dfs::MountId id = Mount("/disk/0", dfs::FsType::Fat32, 0u);
    EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 0u, 0u, 4097u));
    // The new mount is reported before the old mount's removal.
    g_after_table_unlock = &MountOtherVolume;
    EXPECT_TRUE(dfs::VfsUmount(id));
    EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 1u, 0u, 4097u));
    EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 0u, 65536u));

    // The removal is reported before the mount it removes.
    Reboot();
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    g_after_table_unlock = &UnmountFirst;
    (void)Mount("/disk/0", dfs::FsType::Fat32, 0u);
    EXPECT_EQ(QuotaBridgeMountCount(), 0u);

    // Unmounted and mounted again in the middle of the first mount's report.
    Reboot();
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 1000u, 0u, 4096u, 0u, 0u), QuotaPolicyStatus::Ok);
    g_during_count = &Remount;
    (void)Mount("/disk/0", dfs::FsType::Fat32, 0u);
    EXPECT_TRUE(g_during_count == nullptr);
    EXPECT_EQ(QuotaBridgeMountCount(), 1u);
    EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 1u, 0u, 4097u));
    EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 0u, 65536u));

    // The replaced mount is reported in the middle of the newer one's report,
    // also when the mount numbers wrap in between (0 is never used).
    for (const u32 older : {5u, 0xFFFFFFFFu})
    {
        const u32 newer = (older == 5u) ? 6u : 1u;
        Reboot();
        EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
        EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 1000u, 0u, 4096u, 0u, 0u), QuotaPolicyStatus::Ok);
        g_older_seq = older;
        g_during_count = &ReportOlderMount;
        QuotaPolicyOnMount("/disk/0", dfs::FsType::Fat32, 1u, newer);
        EXPECT_TRUE(g_during_count == nullptr);
        QuotaPolicyOnUmount("/disk/0", older);
        EXPECT_EQ(QuotaBridgeMountCount(), 1u);
        EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 1u, 0u, 4097u));
        EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 0u, 65536u));
    }
}

void TestDefaultOff()
{
    Reboot();
    EXPECT_TRUE(Mount("/tmp", dfs::FsType::RamVol, 0u) != dfs::kInvalidMountId);
    EXPECT_EQ(QuotaBridgeMountCount(), 0u);
    EXPECT_TRUE(Write(QuotaHookBackend::RamVol, 0u, 0u, 1ull << 30));
    EXPECT_EQ(QuotaPolicySetLimit("/tmp", 1000u, 0u, 4096u, 0u, 0u), QuotaPolicyStatus::NotEnabled);
}

void TestEnableAfterMountAndDisable()
{
    Reboot();
    EXPECT_TRUE(Mount("/disk/0", dfs::FsType::Fat32, 0u) != dfs::kInvalidMountId);
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 1000u, 0u, 4096u, 0u, 0u), QuotaPolicyStatus::Ok);
    EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 0u, 0u, 4097u));
    EXPECT_EQ(QuotaPolicyDisable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 0u, 4097u));
    EXPECT_EQ(QuotaPolicyDisable("/disk/0"), QuotaPolicyStatus::NotEnabled);
}

void TestUnsupportedBackendRefused()
{
    Reboot();
    EXPECT_TRUE(Mount("/duet", dfs::FsType::DuetFs, 5u) != dfs::kInvalidMountId);
    EXPECT_EQ(QuotaPolicyEnable("/duet"), QuotaPolicyStatus::Unsupported);
    EXPECT_EQ(QuotaBridgeMountCount(), 0u);
}

void TestSurvivesReboot()
{
    Reboot();
    EXPECT_TRUE(Mount("/disk/0", dfs::FsType::Fat32, 0u) != dfs::kInvalidMountId);
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 1000u, 4096u, 8192u, 3u, 5u), QuotaPolicyStatus::Ok);
    EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 0u, 4096u));

    static char text[kQuotaPolicyTextCap];
    const u32 len = QuotaPolicySerialize(text, sizeof(text));
    EXPECT_TRUE(len != 0u);
    const std::string saved(text, len);
    EXPECT_STREQ(saved.c_str(), "DQ1\nv /disk/0\nu 1000 1 2 3 5 1 0 0 0\n");

    Reboot();
    EXPECT_TRUE(QuotaPolicyParse(text, len));
    EXPECT_TRUE(Mount("/disk/0", dfs::FsType::Fat32, 0u) != dfs::kInvalidMountId);
    EXPECT_EQ(BlocksUsed(1000u), 1u);
    EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 0u, 4096u));
    EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 0u, 0u, 1u));

    // A RamVol's files do not survive a reboot, so neither does its usage.
    Reboot();
    const char ram[] = "DQ1\nv /run\nu 1000 0 2 0 0 2 1 0 0\n";
    EXPECT_TRUE(QuotaPolicyParse(ram, sizeof(ram) - 1));
    EXPECT_TRUE(Mount("/run", dfs::FsType::RamVol, 0u) != dfs::kInvalidMountId);
    EXPECT_EQ(BlocksUsed(1000u), 0u);
    EXPECT_TRUE(Write(QuotaHookBackend::RamVol, 0u, 0u, 8192u));
}

// A soft limit's grace period runs across reboots: it ends seven days after
// the limit was first passed, however often the machine restarts.
void TestGraceSurvivesReboot()
{
    constexpr u64 kDay = 24u * 3600u;
    static char text[kQuotaPolicyTextCap];
    static char again[kQuotaPolicyTextCap];
    Reboot();
    EXPECT_TRUE(Mount("/disk/0", dfs::FsType::Fat32, 0u) != dfs::kInvalidMountId);
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    EXPECT_EQ(QuotaPolicySetLimit("/disk/0", 1000u, 4096u, 1u << 20, 0u, 0u), QuotaPolicyStatus::Ok);
    EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 0u, 8192u)); // over soft: the clock starts
    const u32 len = QuotaPolicySerialize(text, sizeof(text));
    EXPECT_TRUE(len != 0u);
    // Unchanged state serialises to unchanged text, so the flush task stays idle.
    g_now += 500u;
    g_wall += 5u;
    EXPECT_EQ(QuotaPolicySerialize(again, sizeof(again)), len);
    EXPECT_EQ(std::memcmp(text, again, len), 0);

    // One day on, after a reboot, six days remain.
    Reboot();
    g_wall += kDay;
    EXPECT_TRUE(QuotaPolicyParse(text, len));
    EXPECT_TRUE(Mount("/disk/0", dfs::FsType::Fat32, 0u) != dfs::kInvalidMountId);
    EXPECT_TRUE(Write(QuotaHookBackend::Fat32, 0u, 8192u, 12288u));
    g_now += 6u * kDay * 100u;
    EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 0u, 12288u, 16384u));

    // Eight days on, the period is already over at boot.
    Reboot();
    g_wall += 8u * kDay;
    EXPECT_TRUE(QuotaPolicyParse(text, len));
    EXPECT_TRUE(Mount("/disk/0", dfs::FsType::Fat32, 0u) != dfs::kInvalidMountId);
    EXPECT_FALSE(Write(QuotaHookBackend::Fat32, 0u, 8192u, 12288u));
}

void TestMalformedFileRefused()
{
    Reboot();
    EXPECT_EQ(QuotaPolicyEnable("/disk/0"), QuotaPolicyStatus::Ok);
    const char* bad[] = {
        "",
        "DQ2\n",
        "DQ1\nu 1 0 0 0 0 0 0 0 0\n",                // user before any volume
        "DQ1\nv relative\n",                         // not a mount point
        "DQ1\nv /a\nu 1 0 0 0 0 0 0 0\n",            // short row
        "DQ1\nv /a\nu 1 9 2 0 0 0 0 0 0\n",          // soft above hard
        "DQ1\nv /a\nu 4294967295 0 0 0 0 0 0 0 0\n", // reserved uids
        "DQ1\nv /a\nu 4294967294 0 0 0 0 0 0 0 0\n",
        "DQ1\nv /a\nu 1 99999999999999999999 0 0 0 0 0 0 0\n",
        "DQ1\nv /a",
    };
    for (const char* text : bad)
    {
        EXPECT_FALSE(QuotaPolicyParse(text, static_cast<u32>(std::strlen(text))));
    }
    QuotaPolicyMount m{};
    EXPECT_TRUE(QuotaPolicyGet(0u, &m));
    EXPECT_STREQ(m.mount_point, "/disk/0");
    // The same row without a fault is accepted.
    const char good[] = "DQ1\nv /a\nu 1 2 9 0 0 0 0 0 0\n";
    EXPECT_TRUE(QuotaPolicyParse(good, sizeof(good) - 1));
}

void TestCreateChargeAndRefund()
{
    Reboot();
    EXPECT_TRUE(Mount("/run", dfs::FsType::RamVol, 0u) != dfs::kInvalidMountId);
    EXPECT_EQ(QuotaPolicyEnable("/run"), QuotaPolicyStatus::Ok);
    EXPECT_EQ(QuotaPolicySetLimit("/run", 1000u, 0u, 8192u, 0u, 1u), QuotaPolicyStatus::Ok);
    const QuotaHookTarget run{QuotaHookBackend::RamVol, 0u, nullptr};
    {
        QuotaHookReservation failed(run, 1u, 0u, 4096u);
        EXPECT_TRUE(failed.Ok());
    } // not kept: refunded
    QuotaHookReservation kept(run, 1u, 0u, 8192u);
    EXPECT_TRUE(kept.Ok());
    kept.KeepUpTo(100u); // short write: one block stays
    QuotaHookReservation second(run, 1u, 0u, 0u);
    EXPECT_FALSE(second.Ok());
    EXPECT_EQ(BlocksUsed(1000u), 1u);

    // Refunding more than was charged (a file older than the quota) stops at 0.
    QuotaHookRelease(run, kQuotaCallerUid, 5u, 1u << 20, 0u);
    EXPECT_EQ(BlocksUsed(1000u), 0u);
    EXPECT_TRUE(Write(QuotaHookBackend::RamVol, 0u, 0u, 8192u));
}

} // namespace

int main()
{
    TestMountAppliesQuota();
    TestRemountRace();
    TestDefaultOff();
    TestEnableAfterMountAndDisable();
    TestUnsupportedBackendRefused();
    TestSurvivesReboot();
    TestGraceSurvivesReboot();
    TestMalformedFileRefused();
    TestCreateChargeAndRefund();
    return duetos_host_test::finish_main("quota_mount_policy");
}

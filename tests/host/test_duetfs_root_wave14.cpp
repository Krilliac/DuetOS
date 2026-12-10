// Standalone single-TU host tests for Wave 14 DuetFS root-boot & selftest
// deliverables (kernel/fs/duetfs.h):
//   1. ResolveRootPivotTargetFromRegistry — root=duetfs, root=/duetfs,
//      root=/disks/duetfsN, precedence, fail-closed rejection, buffer bounds
//   2. DiskMountRegistry & FormatDiskMountPath — kMaxDiskMounts cap, dedup,
//      sentinel rejection, lookup, Clear()
//   3. SelfTestScratch — off-stack layout, alignment, and capacity invariants

#include "fs/duetfs.h"
#include "host_test_helper.h"

#include <cstdint>
#include <cstring>
#include <memory>
#include <string>

namespace
{

using duetos::u32;
using duetos::u8;
using duetos::usize;

void TestFormatDiskMountPath()
{
    using namespace duetos::fs::duetfs;

    char buf[kDiskMountPathCap] = {};
    EXPECT_TRUE(FormatDiskMountPath(0u, buf, sizeof(buf)));
    EXPECT_STREQ(buf, "/disks/duetfs0");

    EXPECT_TRUE(FormatDiskMountPath(7u, buf, sizeof(buf)));
    EXPECT_STREQ(buf, "/disks/duetfs7");

    EXPECT_TRUE(FormatDiskMountPath(123u, buf, sizeof(buf)));
    EXPECT_STREQ(buf, "/disks/duetfs123");

    // Exact capacity ("/disks/duetfs0" = 14 chars + NUL = 15).
    char exact[15] = {};
    EXPECT_TRUE(FormatDiskMountPath(0u, exact, sizeof(exact)));
    EXPECT_STREQ(exact, "/disks/duetfs0");

    // One byte short must fail closed and NUL-terminate buf[0].
    char short_buf[14] = {'X', 'X', '\0'};
    EXPECT_FALSE(FormatDiskMountPath(0u, short_buf, sizeof(short_buf)));
    EXPECT_EQ(short_buf[0], '\0');

    EXPECT_FALSE(FormatDiskMountPath(0u, nullptr, 32u));
    EXPECT_FALSE(FormatDiskMountPath(0u, buf, 0u));
}

void TestDiskMountRegistryContracts()
{
    using namespace duetos::fs::duetfs;

    DiskMountRegistry reg{};
    EXPECT_EQ(reg.Count(), 0u);
    EXPECT_EQ(reg.Handle(0u), kBootHandleSentinel);
    EXPECT_TRUE(reg.MountPoint(0u) == nullptr);
    EXPECT_FALSE(reg.ContainsHandle(0u));

    // Sentinel handle must never be accepted as an on-disk volume.
    char out_path[kDiskMountPathCap] = {};
    EXPECT_FALSE(reg.Register(kBootHandleSentinel, out_path, sizeof(out_path)));
    EXPECT_EQ(reg.Count(), 0u);
    EXPECT_EQ(out_path[0], '\0');

    // Too-small output buffer must fail atomically without registering the handle.
    char tiny_buf[4] = {'A', 'B', 'C', '\0'};
    EXPECT_FALSE(reg.Register(5u, tiny_buf, sizeof(tiny_buf)));
    EXPECT_EQ(tiny_buf[0], '\0');
    EXPECT_EQ(reg.Count(), 0u);
    EXPECT_FALSE(reg.ContainsHandle(5u));
    EXPECT_EQ(reg.Handle(0u), kBootHandleSentinel);

    // Non-null output buffer with 0 capacity must also fail without registering.
    EXPECT_FALSE(reg.Register(5u, tiny_buf, 0u));
    EXPECT_EQ(reg.Count(), 0u);
    EXPECT_FALSE(reg.ContainsHandle(5u));

    // Fill to kMaxDiskMounts (8) and check every entry + duplicate rejection.
    for (u32 i = 0; i < kMaxDiskMounts; ++i)
    {
        char next_mp[kDiskMountPathCap] = {};
        EXPECT_TRUE(reg.NextMountPath(next_mp, sizeof(next_mp)));

        const u32 h = 10u + i;
        EXPECT_TRUE(reg.Register(h, out_path, sizeof(out_path)));
        EXPECT_STREQ(out_path, next_mp);
        EXPECT_EQ(reg.Count(), i + 1u);
        EXPECT_TRUE(reg.ContainsHandle(h));
        EXPECT_EQ(reg.Handle(i), h);
        EXPECT_STREQ(reg.MountPoint(i), next_mp);

        u32 found = kBootHandleSentinel;
        EXPECT_TRUE(reg.FindByPath(next_mp, std::strlen(next_mp), &found));
        EXPECT_EQ(found, h);

        // Duplicate handle must be rejected without consuming another slot.
        EXPECT_FALSE(reg.Register(h, out_path, sizeof(out_path)));
        EXPECT_EQ(reg.Count(), i + 1u);
    }

    // Registry is full: NextMountPath and Register must fail closed.
    char overflow_mp[kDiskMountPathCap] = {'Z', '\0'};
    EXPECT_FALSE(reg.NextMountPath(overflow_mp, sizeof(overflow_mp)));
    EXPECT_EQ(overflow_mp[0], '\0');
    EXPECT_FALSE(reg.Register(99u, overflow_mp, sizeof(overflow_mp)));
    EXPECT_EQ(reg.Count(), kMaxDiskMounts);

    // Out-of-range accessors fail closed.
    EXPECT_EQ(reg.Handle(kMaxDiskMounts), kBootHandleSentinel);
    EXPECT_TRUE(reg.MountPoint(kMaxDiskMounts) == nullptr);

    // Clear resets all state cleanly.
    reg.Clear();
    EXPECT_EQ(reg.Count(), 0u);
    EXPECT_FALSE(reg.ContainsHandle(10u));
    EXPECT_EQ(reg.Handle(0u), kBootHandleSentinel);
    EXPECT_TRUE(reg.MountPoint(0u) == nullptr);
}

void TestResolveRootPivotTargetPositive()
{
    using namespace duetos::fs::duetfs;

    DiskMountRegistry empty_reg{};
    u32 handle = 0;
    char mount_path[kDiskMountPathCap] = {};

    // 1. root=duetfs with no on-disk volumes selects RAM /duetfs.
    EXPECT_TRUE(ResolveRootPivotTargetFromRegistry("quiet root=duetfs selftests=full", true, empty_reg, &handle,
                                                   mount_path, sizeof(mount_path)));
    EXPECT_EQ(handle, kBootHandleSentinel);
    EXPECT_STREQ(mount_path, "/duetfs");

    // 2. root=/duetfs explicitly selects RAM /duetfs.
    handle = 123u;
    EXPECT_TRUE(
        ResolveRootPivotTargetFromRegistry("root=/duetfs", true, empty_reg, &handle, mount_path, sizeof(mount_path)));
    EXPECT_EQ(handle, kBootHandleSentinel);
    EXPECT_STREQ(mount_path, "/duetfs");

    // 3. Populate two on-disk DuetFS volumes (/disks/duetfs0 -> h=4, /disks/duetfs1 -> h=7).
    DiskMountRegistry disk_reg{};
    EXPECT_TRUE(disk_reg.Register(4u));
    EXPECT_TRUE(disk_reg.Register(7u));

    // root=duetfs prefers the first on-disk volume when present.
    EXPECT_TRUE(
        ResolveRootPivotTargetFromRegistry("\troot=duetfs\n", true, disk_reg, &handle, mount_path, sizeof(mount_path)));
    EXPECT_EQ(handle, 4u);
    EXPECT_STREQ(mount_path, "/disks/duetfs0");

    // root=duetfs still works via on-disk volume even if RAM /duetfs is unmounted.
    EXPECT_TRUE(
        ResolveRootPivotTargetFromRegistry("root=duetfs", false, disk_reg, &handle, mount_path, sizeof(mount_path)));
    EXPECT_EQ(handle, 4u);
    EXPECT_STREQ(mount_path, "/disks/duetfs0");

    // Explicit root=/duetfs stays on RAM /duetfs even when on-disk volumes exist.
    EXPECT_TRUE(ResolveRootPivotTargetFromRegistry("console=ttyS0 root=/duetfs", true, disk_reg, &handle, mount_path,
                                                   sizeof(mount_path)));
    EXPECT_EQ(handle, kBootHandleSentinel);
    EXPECT_STREQ(mount_path, "/duetfs");

    // Explicit root=/disks/duetfs0 and root=/disks/duetfs1 select exact handles.
    EXPECT_TRUE(ResolveRootPivotTargetFromRegistry("root=/disks/duetfs0", true, disk_reg, &handle, mount_path,
                                                   sizeof(mount_path)));
    EXPECT_EQ(handle, 4u);
    EXPECT_STREQ(mount_path, "/disks/duetfs0");

    EXPECT_TRUE(ResolveRootPivotTargetFromRegistry("root=/disks/duetfs1", true, disk_reg, &handle, mount_path,
                                                   sizeof(mount_path)));
    EXPECT_EQ(handle, 7u);
    EXPECT_STREQ(mount_path, "/disks/duetfs1");

    // Last root= token wins on cmdline override.
    EXPECT_TRUE(ResolveRootPivotTargetFromRegistry("root=ext4 root=/disks/duetfs1", true, disk_reg, &handle, mount_path,
                                                   sizeof(mount_path)));
    EXPECT_EQ(handle, 7u);
    EXPECT_STREQ(mount_path, "/disks/duetfs1");

    // Exact-fit output buffers succeed without off-by-one rejection.
    char exact_ram[8] = {}; // "/duetfs" + NUL
    EXPECT_TRUE(
        ResolveRootPivotTargetFromRegistry("root=/duetfs", true, disk_reg, &handle, exact_ram, sizeof(exact_ram)));
    EXPECT_STREQ(exact_ram, "/duetfs");

    char exact_disk[15] = {}; // "/disks/duetfs0" + NUL
    EXPECT_TRUE(ResolveRootPivotTargetFromRegistry("root=/disks/duetfs0", true, disk_reg, &handle, exact_disk,
                                                   sizeof(exact_disk)));
    EXPECT_STREQ(exact_disk, "/disks/duetfs0");
}

void TestResolveRootPivotTargetFailClosed()
{
    using namespace duetos::fs::duetfs;

    DiskMountRegistry disk_reg{};
    EXPECT_TRUE(disk_reg.Register(4u));

    u32 handle = 0;
    char mount_path[kDiskMountPathCap] = {};

    const char* const kRejectedCmdlines[] = {
        "",
        "   \t\r\n  ",
        "quiet selftests=full",
        "myroot=duetfs",
        "not_root=/duetfs",
        "root=",
        "root=ext4",
        "root=fat32",
        "root=ramfs",
        "root=DUETFS",
        "root=duetfs0",
        "root=/duetfs/",
        "root=/duetfs/etc",
        "root=/disks/duetfs",
        "root=/disks/duetfs0/",
        "root=/disks/duetfs0/etc",
        "root=/disks/duetfs-1",
        "root=/disks/duetfs0a",
        "root=/disks/duetfs00",
        "root=/disks/duetfs1", // not mounted in disk_reg
        "root=/disks/duetfs9",
        "root=/disks/duetfs/../etc",
        "root=duetfs root=ext4", // last root= invalid
        "root=/duetfs root=",    // last root= empty
    };

    for (const char* cmd : kRejectedCmdlines)
    {
        mount_path[0] = 'X';
        mount_path[1] = '\0';
        handle = 99u;
        EXPECT_FALSE(ResolveRootPivotTargetFromRegistry(cmd, true, disk_reg, &handle, mount_path, sizeof(mount_path)));
        EXPECT_EQ(mount_path[0], '\0');
        EXPECT_EQ(handle, kBootHandleSentinel);
    }

    // Unmounted boot volume: root=/duetfs and root=duetfs (with empty disk reg) fail closed.
    DiskMountRegistry empty_reg{};
    EXPECT_FALSE(
        ResolveRootPivotTargetFromRegistry("root=/duetfs", false, disk_reg, &handle, mount_path, sizeof(mount_path)));
    EXPECT_FALSE(
        ResolveRootPivotTargetFromRegistry("root=duetfs", false, empty_reg, &handle, mount_path, sizeof(mount_path)));

    // Null / zero-cap arguments fail closed.
    EXPECT_FALSE(ResolveRootPivotTargetFromRegistry(nullptr, true, disk_reg, &handle, mount_path, sizeof(mount_path)));
    EXPECT_FALSE(
        ResolveRootPivotTargetFromRegistry("root=duetfs", true, disk_reg, nullptr, mount_path, sizeof(mount_path)));
    EXPECT_FALSE(ResolveRootPivotTargetFromRegistry("root=duetfs", true, disk_reg, &handle, nullptr, 32u));
    EXPECT_FALSE(ResolveRootPivotTargetFromRegistry("root=duetfs", true, disk_reg, &handle, mount_path, 0u));

    // Buffer overflow by 1 byte fails closed without truncation.
    char tiny_ram[7] = {'Q', '\0'}; // needs 8 for "/duetfs\0"
    EXPECT_FALSE(
        ResolveRootPivotTargetFromRegistry("root=/duetfs", true, disk_reg, &handle, tiny_ram, sizeof(tiny_ram)));
    EXPECT_EQ(tiny_ram[0], '\0');

    char tiny_disk[14] = {'Q', '\0'}; // needs 15 for "/disks/duetfs0\0"
    EXPECT_FALSE(ResolveRootPivotTargetFromRegistry("root=/disks/duetfs0", true, disk_reg, &handle, tiny_disk,
                                                    sizeof(tiny_disk)));
    EXPECT_EQ(tiny_disk[0], '\0');

    // Overlong cmdline (> 4096 chars) fails closed.
    std::string huge_cmd(5000u, 'a');
    huge_cmd += " root=duetfs";
    EXPECT_FALSE(
        ResolveRootPivotTargetFromRegistry(huge_cmd.c_str(), true, disk_reg, &handle, mount_path, sizeof(mount_path)));
    EXPECT_EQ(mount_path[0], '\0');
}

void TestSelfTestScratchContract()
{
    using namespace duetos::fs::duetfs;

    EXPECT_EQ(sizeof(SelfTestScratch::buf_a), kSelfTestBigBytes);
    EXPECT_EQ(sizeof(SelfTestScratch::buf_b), kSelfTestBigBytes);
    EXPECT_EQ(sizeof(SelfTestScratch::block_c), static_cast<usize>(kBlockSize));
    EXPECT_EQ(sizeof(SelfTestScratch::block_d), static_cast<usize>(kBlockSize));
    EXPECT_EQ(sizeof(SelfTestScratch::block_e), static_cast<usize>(kBlockSize));
    EXPECT_TRUE(kSelfTestLz4CompressCap <= sizeof(SelfTestScratch::buf_a));
    EXPECT_TRUE(kSelfTestLz4PayloadBytes == static_cast<usize>(kBlockSize));

    auto scratch = std::make_unique<SelfTestScratch>();
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(scratch->buf_a) % 16u, 0u);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(scratch->buf_b) % 16u, 0u);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(scratch->block_c) % 16u, 0u);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(scratch->block_d) % 16u, 0u);
    EXPECT_EQ(reinterpret_cast<std::uintptr_t>(scratch->block_e) % 16u, 0u);

    std::memset(scratch.get(), 0, sizeof(SelfTestScratch));
    for (usize i = 0; i < kSelfTestBigBytes; ++i)
    {
        scratch->buf_a[i] = static_cast<u8>((i * 7u + 13u) & 0xFFu);
        scratch->buf_b[i] = scratch->buf_a[i];
    }
    EXPECT_EQ(std::memcmp(scratch->buf_a, scratch->buf_b, kSelfTestBigBytes), 0);
}

void TestSuperblockMagicCheckSanity()
{
    using namespace duetos::fs::duetfs;

    u8 blk[16] = {};
    EXPECT_FALSE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));
    for (u32 i = 0; i < 8u; ++i)
    {
        blk[i] = static_cast<u8>((kMagic >> (i * 8u)) & 0xFFu);
    }
    blk[8] = static_cast<u8>(kVersion & 0xFFu);
    blk[9] = static_cast<u8>((kVersion >> 8) & 0xFFu);
    blk[10] = static_cast<u8>((kVersion >> 16) & 0xFFu);
    blk[11] = static_cast<u8>((kVersion >> 24) & 0xFFu);
    EXPECT_TRUE(DuetFsSuperblockMagicCheck(blk, sizeof(blk)));
}

} // namespace

int main()
{
    TestFormatDiskMountPath();
    TestDiskMountRegistryContracts();
    TestResolveRootPivotTargetPositive();
    TestResolveRootPivotTargetFailClosed();
    TestSelfTestScratchContract();
    TestSuperblockMagicCheckSanity();
    return duetos_host_test::finish_main("duetfs_root_wave14");
}

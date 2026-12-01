// Hosted ASan+UBSan regression tests for Pentest Audit #5 hardening across
// kernel/fs/{file_route,tmpfs,ramfs,vfs,exfat}.h and kernel/loader/image_patch.h:
//   - C1: kernel-private RamVol path deny (/run/guard-allowed)
//   - C2: RamVolWrite / RamVolTruncate u64-wrap & u32-truncation guards +
//         RamEnsureFrames doubling-cap termination
//   - H1: PE SizeOfHeaders <= SizeOfImage range bound
//   - H2: /proc/{dumps,boottrace,fixjournal,kstat} kCapDiag gate predicate
//   - H4: VFS mounted-path `..` traversal rejection & RamVol `.` / `..` name deny
//   - M2 / L1: exFAT in-place wraparound, growth cluster truncation, and
//              probe sector-size cross-check.

#include "host_test_helper.h"

#include "fs/exfat.h"
#include "fs/file_route.h"
#include "fs/ramfs.h"
#include "fs/tmpfs.h"
#include "fs/vfs.h"
#include "loader/image_patch.h"

#include <cstring>

namespace
{

void TestKernelPrivateRamVolPath()
{
    using duetos::fs::routing::IsKernelPrivateRamVolPath;

    // Must deny canonical and normalised spelling variants of /run/guard-allowed.
    EXPECT_TRUE(IsKernelPrivateRamVolPath("/run/guard-allowed"));
    EXPECT_TRUE(IsKernelPrivateRamVolPath("//run//guard-allowed"));
    EXPECT_TRUE(IsKernelPrivateRamVolPath("/RUN/GUARD-ALLOWED"));
    EXPECT_TRUE(IsKernelPrivateRamVolPath("/run/guard-allowed/"));
    EXPECT_TRUE(IsKernelPrivateRamVolPath("/run/guard-allowed/sub"));
    EXPECT_TRUE(IsKernelPrivateRamVolPath("run/guard-allowed"));

    // Must allow ordinary /run service paths and unrelated prefixes.
    EXPECT_FALSE(IsKernelPrivateRamVolPath(nullptr));
    EXPECT_FALSE(IsKernelPrivateRamVolPath(""));
    EXPECT_FALSE(IsKernelPrivateRamVolPath("/run"));
    EXPECT_FALSE(IsKernelPrivateRamVolPath("/run/lock/app.pid"));
    EXPECT_FALSE(IsKernelPrivateRamVolPath("/run/guard-allowed-extra"));
    EXPECT_FALSE(IsKernelPrivateRamVolPath("/tmp/guard-allowed"));
    EXPECT_FALSE(IsKernelPrivateRamVolPath("/run2/guard-allowed"));
}

void TestRamVolBoundsAndCap()
{
    using duetos::fs::kRamVolFrameBytes;
    using duetos::fs::kRamVolMaxFrames;
    using duetos::fs::RamVolCheckedNextCap;
    using duetos::fs::RamVolCheckedWriteRange;

    constexpr duetos::u64 kQuota64M = 64ULL * 1024ULL * 1024ULL;
    duetos::u32 need = 0;
    duetos::u64 end = 0;

    // C2 regression #1: 16 TiB offset previously truncated (end+4095)/4096
    // from 0x100000001ULL to u32(1) and indexed f->frames[0x100000000ULL].
    EXPECT_FALSE(RamVolCheckedWriteRange(0x100000000000ULL, 1ULL, kQuota64M, &need, &end));
    EXPECT_FALSE(RamVolCheckedWriteRange(0x100000000000ULL, 1ULL, ~duetos::u64(0), &need, &end));

    // C2 regression #2: offset + len u64 wraparound to 0.
    EXPECT_FALSE(RamVolCheckedWriteRange(~duetos::u64(0) - 4095ULL, 4096ULL, kQuota64M, &need, &end));
    EXPECT_FALSE(RamVolCheckedWriteRange(~duetos::u64(0), 1ULL, kQuota64M, &need, &end));

    // C2 regression #3: RamVolTruncate at 16 TiB previously truncated need -> 0.
    EXPECT_FALSE(RamVolCheckedWriteRange(0ULL, 0x100000000000ULL, kQuota64M, &need, &end));
    EXPECT_FALSE(RamVolCheckedWriteRange(0ULL, 0x100000000000ULL, ~duetos::u64(0), &need, &end));

    // Quota boundary checks.
    EXPECT_FALSE(RamVolCheckedWriteRange(kQuota64M, 1ULL, kQuota64M, &need, &end));
    EXPECT_TRUE(RamVolCheckedWriteRange(kQuota64M - 1ULL, 1ULL, kQuota64M, &need, &end));
    EXPECT_EQ(need, static_cast<duetos::u32>(kQuota64M / kRamVolFrameBytes));
    EXPECT_EQ(end, kQuota64M);

    // Zero-length and page-straddle happy paths.
    EXPECT_TRUE(RamVolCheckedWriteRange(0ULL, 0ULL, kQuota64M, &need, &end));
    EXPECT_EQ(need, 0U);
    EXPECT_EQ(end, 0ULL);

    EXPECT_TRUE(RamVolCheckedWriteRange(4095ULL, 2ULL, kQuota64M, &need, &end));
    EXPECT_EQ(need, 2U);
    EXPECT_EQ(end, 4097ULL);

    // Null output pointers fail closed.
    EXPECT_FALSE(RamVolCheckedWriteRange(0ULL, 1ULL, kQuota64M, nullptr, &end));
    EXPECT_FALSE(RamVolCheckedWriteRange(0ULL, 1ULL, kQuota64M, &need, nullptr));

    // C2 regression #4: RamEnsureFrames doubling loop must never wrap u32.
    duetos::u32 cap = 0;
    EXPECT_FALSE(RamVolCheckedNextCap(0u, 0x80000001u, kRamVolMaxFrames, &cap));
    EXPECT_FALSE(RamVolCheckedNextCap(0u, kRamVolMaxFrames + 1u, kRamVolMaxFrames, &cap));
    EXPECT_TRUE(RamVolCheckedNextCap(0u, kRamVolMaxFrames, kRamVolMaxFrames, &cap));
    EXPECT_EQ(cap, kRamVolMaxFrames);
    EXPECT_TRUE(RamVolCheckedNextCap(0u, kRamVolMaxFrames - 1u, kRamVolMaxFrames, &cap));
    EXPECT_TRUE(cap >= kRamVolMaxFrames - 1u);
    EXPECT_TRUE(cap <= kRamVolMaxFrames);
    EXPECT_TRUE(RamVolCheckedNextCap(0u, 1u, kRamVolMaxFrames, &cap));
    EXPECT_EQ(cap, 8U);
    EXPECT_TRUE(RamVolCheckedNextCap(8u, 17u, kRamVolMaxFrames, &cap));
    EXPECT_EQ(cap, 32U);
}

void TestProcDiagCapGate()
{
    using duetos::fs::RamfsPathRequiresDiagCap;

    EXPECT_TRUE(RamfsPathRequiresDiagCap("/proc/dumps"));
    EXPECT_TRUE(RamfsPathRequiresDiagCap("/proc/boottrace"));
    EXPECT_TRUE(RamfsPathRequiresDiagCap("/proc/fixjournal"));
    EXPECT_TRUE(RamfsPathRequiresDiagCap("/proc/kstat"));
    EXPECT_TRUE(RamfsPathRequiresDiagCap("//proc//dumps"));
    EXPECT_TRUE(RamfsPathRequiresDiagCap("proc/boottrace/"));
    EXPECT_TRUE(RamfsPathRequiresDiagCap("/proc/kstat///"));

    EXPECT_FALSE(RamfsPathRequiresDiagCap(nullptr));
    EXPECT_FALSE(RamfsPathRequiresDiagCap(""));
    EXPECT_FALSE(RamfsPathRequiresDiagCap("/etc/version"));
    EXPECT_FALSE(RamfsPathRequiresDiagCap("/welcome.txt"));
    EXPECT_FALSE(RamfsPathRequiresDiagCap("/proc/cpuhist"));
    EXPECT_FALSE(RamfsPathRequiresDiagCap("/proc/abi/native"));
    EXPECT_FALSE(RamfsPathRequiresDiagCap("/proc/dumps2"));
    EXPECT_FALSE(RamfsPathRequiresDiagCap("/proc/dumps/extra"));
}

void TestTraversalAndRamVolNames()
{
    using duetos::fs::kRamVolNameMax;
    using duetos::fs::RamVolNameValid;
    using duetos::fs::VfsPathHasTraversal;

    // H4: VfsPathHasTraversal detects every `..` component shape.
    EXPECT_TRUE(VfsPathHasTraversal("..", 16));
    EXPECT_TRUE(VfsPathHasTraversal("/..", 16));
    EXPECT_TRUE(VfsPathHasTraversal("../etc/version", 32));
    EXPECT_TRUE(VfsPathHasTraversal("/mnt/ext4/sub/../..", 32));
    EXPECT_TRUE(VfsPathHasTraversal("/disk/0/a/..", 32));
    EXPECT_TRUE(VfsPathHasTraversal("//mnt//..//secret", 32));
    EXPECT_TRUE(VfsPathHasTraversal("/a/b/..", 32));

    // Benign dot-bearing filenames must stay allowed.
    EXPECT_FALSE(VfsPathHasTraversal(nullptr, 16));
    EXPECT_FALSE(VfsPathHasTraversal("", 16));
    EXPECT_FALSE(VfsPathHasTraversal("/", 16));
    EXPECT_FALSE(VfsPathHasTraversal("/disk/0/foo..bar", 32));
    EXPECT_FALSE(VfsPathHasTraversal("/mnt/ext4/..hidden", 32));
    EXPECT_FALSE(VfsPathHasTraversal("/mnt/ext4/file.", 32));
    EXPECT_FALSE(VfsPathHasTraversal("/mnt/ext4/a/b/c", 32));

    // Must honor path_max strictly without reading past the slice (ASan check).
    const char unterminated[6] = {'/', 'a', '/', '.', '.', 'x'};
    EXPECT_TRUE(VfsPathHasTraversal(unterminated, 5));  // "/a/.." -> traversal
    EXPECT_FALSE(VfsPathHasTraversal(unterminated, 6)); // "/a/..x" -> literal name

    // H4: RamVolNameValid must reject "." and "..".
    EXPECT_FALSE(RamVolNameValid(".", 1));
    EXPECT_FALSE(RamVolNameValid("..", 2));
    EXPECT_FALSE(RamVolNameValid(nullptr, 1));
    EXPECT_FALSE(RamVolNameValid("", 0));
    EXPECT_FALSE(RamVolNameValid("a/b", 3));
    const char embedded_nul[3] = {'a', '\0', 'b'};
    EXPECT_FALSE(RamVolNameValid(embedded_nul, 3));
    char too_long[kRamVolNameMax + 1];
    std::memset(too_long, 'a', sizeof(too_long));
    EXPECT_FALSE(RamVolNameValid(too_long, kRamVolNameMax));

    EXPECT_TRUE(RamVolNameValid(".hidden", 7));
    EXPECT_TRUE(RamVolNameValid("..file", 6));
    EXPECT_TRUE(RamVolNameValid("file..", 6));
    EXPECT_TRUE(RamVolNameValid("guard.pid", 9));
}

void TestExfatBoundsAndProbe()
{
    using duetos::fs::exfat::ExfatCheckedGrowthClusters;
    using duetos::fs::exfat::ExfatCheckedInPlaceSpan;
    using duetos::fs::exfat::ExfatValidateProbeSectorSize;

    // M2: ExfatWriteInPlace wraparound rejection.
    EXPECT_FALSE(ExfatCheckedInPlaceSpan(~duetos::u64(0) - 10ULL, 20ULL, 1024ULL));
    EXPECT_FALSE(ExfatCheckedInPlaceSpan(1025ULL, 0ULL, 1024ULL));
    EXPECT_FALSE(ExfatCheckedInPlaceSpan(100ULL, 925ULL, 1024ULL));
    EXPECT_TRUE(ExfatCheckedInPlaceSpan(100ULL, 924ULL, 1024ULL));
    EXPECT_TRUE(ExfatCheckedInPlaceSpan(1024ULL, 0ULL, 1024ULL));

    // M2: ExfatAppend/Create/Truncate overflow & u64->u32 truncation rejection.
    duetos::u64 new_sz = 0;
    duetos::u32 add_cl = 0;
    EXPECT_FALSE(ExfatCheckedGrowthClusters(~duetos::u64(0) - 10ULL, 20ULL, 4096ULL, 1000u, &new_sz, &add_cl));
    EXPECT_FALSE(ExfatCheckedGrowthClusters(0ULL, 4096ULL, 0ULL, 1000u, &new_sz, &add_cl));
    // Exact u32 truncation trap: (2^32 + 1) clusters would truncate to 1 without check.
    const duetos::u64 trap_len = ((duetos::u64(1) << 32) + 1ULL) * 4096ULL;
    EXPECT_FALSE(ExfatCheckedGrowthClusters(0ULL, trap_len, 4096ULL, 1000u, &new_sz, &add_cl));
    EXPECT_FALSE(ExfatCheckedGrowthClusters(0ULL, 4096ULL * 1001ULL, 4096ULL, 1000u, &new_sz, &add_cl));

    EXPECT_TRUE(ExfatCheckedGrowthClusters(4095ULL, 1ULL, 4096ULL, 1000u, &new_sz, &add_cl));
    EXPECT_EQ(new_sz, 4096ULL);
    EXPECT_EQ(add_cl, 0U);

    EXPECT_TRUE(ExfatCheckedGrowthClusters(4096ULL, 1ULL, 4096ULL, 1000u, &new_sz, &add_cl));
    EXPECT_EQ(new_sz, 4097ULL);
    EXPECT_EQ(add_cl, 1U);

    // L1: ExfatProbe sector-size cross-check.
    EXPECT_TRUE(ExfatValidateProbeSectorSize(512u, 512u, 4096u));
    EXPECT_TRUE(ExfatValidateProbeSectorSize(4096u, 4096u, 4096u));
    EXPECT_FALSE(ExfatValidateProbeSectorSize(4096u, 512u, 4096u));
    EXPECT_FALSE(ExfatValidateProbeSectorSize(512u, 4096u, 4096u));
    EXPECT_FALSE(ExfatValidateProbeSectorSize(8192u, 8192u, 4096u));
    EXPECT_FALSE(ExfatValidateProbeSectorSize(256u, 256u, 4096u));
    EXPECT_FALSE(ExfatValidateProbeSectorSize(512u, 0u, 4096u));
}

void TestPeHeaderBounds()
{
    using duetos::loader::ImageRangeInBounds;

    // H1: SizeOfHeaders > SizeOfImage must be rejected before MapHeaders.
    EXPECT_FALSE(ImageRangeInBounds(0ULL, 0x2000ULL, 0x1000ULL));
    EXPECT_FALSE(ImageRangeInBounds(0ULL, 0x50000ULL, 0x1000ULL));
    EXPECT_TRUE(ImageRangeInBounds(0ULL, 0x1000ULL, 0x1000ULL));
    EXPECT_TRUE(ImageRangeInBounds(0ULL, 0x400ULL, 0x1000ULL));
}

} // namespace

int main()
{
    TestKernelPrivateRamVolPath();
    TestRamVolBoundsAndCap();
    TestProcDiagCapGate();
    TestTraversalAndRamVolNames();
    TestExfatBoundsAndProbe();
    TestPeHeaderBounds();
    return duetos_host_test::finish_main("fs_loader_security");
}

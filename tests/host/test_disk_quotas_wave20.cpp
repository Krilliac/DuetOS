// tests/host/test_disk_quotas_wave20.cpp
//
// Wave 20 Track 2 host regression tests covering `kernel/fs/quota.{h,cpp}`:
//   - Volume init/teardown, invalid argument & capacity (kQuotaMaxVolumes) limits
//   - Per-UID soft limits, grace period start/preservation/expiration (EDQUOT),
//     zero-grace immediate enforcement, and grace clear on drop below soft limit
//   - Per-UID hard limits (EDQUOT) for blocks and inodes
//   - Volume-level ENOSPC across multiple UIDs
//   - Atomic check+commit charge rollback (blocks pass, inodes fail -> zero mutation)
//   - Underflow (UnderflowBlocked) and UINT64_MAX overflow rejection
//   - Atomic UID ownership transfer (chown) with fail-closed target preflight
//   - Entry table saturation (kQuotaMaxEntries = 128)
//   - Concurrent spinlock safety under multi-threaded charge/release/transfer
//   - Boot self-test `QuotaSelfTest()` PASS verification in `g_crypto_serial`

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "fs/quota.h"

#include <cstdint>
#include <string>
#include <thread>
#include <vector>

namespace
{

using duetos::u32;
using duetos::u64;
using namespace duetos::fs::quota;

constexpr u64 kMaxU64 = UINT64_MAX;

void TestVolumeInitAndTeardown()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaVolumeCount(), 0u);
    EXPECT_EQ(QuotaEntryCount(), 0u);

    // Reject invalid volume ID and zero capacities.
    EXPECT_EQ(QuotaInitVolume(kQuotaInvalidVolumeId, 100ull, 10ull, 10ull, 10ull), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaInitVolume(0u, 0ull, 10ull, 10ull, 10ull), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaInitVolume(0u, 100ull, 0ull, 10ull, 10ull), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaVolumeCount(), 0u);

    // Volume ID 0 is valid (mirrors MountId 0).
    EXPECT_EQ(QuotaInitVolume(0u, 500ull, 50ull, 100ull, 200ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaVolumeCount(), 1u);

    // Duplicate registration fails closed.
    EXPECT_EQ(QuotaInitVolume(0u, 500ull, 50ull, 100ull, 200ull), QuotaStatus::InvalidArg);

    QuotaVolume vol{};
    EXPECT_EQ(QuotaQueryVolume(0u, nullptr), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaQueryVolume(0u, &vol), QuotaStatus::Ok);
    EXPECT_EQ(vol.volume_id, 0u);
    EXPECT_EQ(vol.total_blocks, 500ull);
    EXPECT_EQ(vol.total_inodes, 50ull);
    EXPECT_EQ(vol.used_blocks, 0ull);
    EXPECT_EQ(vol.used_inodes, 0ull);
    EXPECT_EQ(vol.block_grace_ticks, 100ull);
    EXPECT_EQ(vol.inode_grace_ticks, 200ull);
    EXPECT_TRUE(vol.active);

    // Fill all kQuotaMaxVolumes slots; the next must fail with TableFull.
    for (u32 vid = 1u; vid < kQuotaMaxVolumes; ++vid)
    {
        EXPECT_EQ(QuotaInitVolume(vid, 100ull, 20ull, 10ull, 10ull), QuotaStatus::Ok);
    }
    EXPECT_EQ(QuotaVolumeCount(), kQuotaMaxVolumes);
    EXPECT_EQ(QuotaInitVolume(kQuotaMaxVolumes, 100ull, 20ull, 10ull, 10ull), QuotaStatus::TableFull);

    // Attach entries on volume 0 and verify QuotaRemoveVolume purges them cleanly.
    EXPECT_EQ(QuotaSetLimit(0u, 1000u, 10ull, 20ull, 5ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(0u, 1001u, 15ull, 30ull, 5ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(0u, 1000u, 8ull, 2ull, 1ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaEntryCount(), 2u);

    EXPECT_EQ(QuotaRemoveVolume(0u), QuotaStatus::Ok);
    EXPECT_EQ(QuotaVolumeCount(), kQuotaMaxVolumes - 1u);
    EXPECT_EQ(QuotaEntryCount(), 0u);
    EXPECT_EQ(QuotaRemoveVolume(0u), QuotaStatus::NotTracked);

    QuotaEntry entry{};
    EXPECT_EQ(QuotaQuery(0u, 1000u, &entry), QuotaStatus::NotTracked);
    EXPECT_EQ(QuotaQueryVolume(0u, &vol), QuotaStatus::NotTracked);

    // Re-init volume 0 starts with zero usage and no stale entries.
    EXPECT_EQ(QuotaInitVolume(0u, 250ull, 25ull, 50ull, 50ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQueryVolume(0u, &vol), QuotaStatus::Ok);
    EXPECT_EQ(vol.used_blocks, 0ull);
    EXPECT_EQ(vol.used_inodes, 0ull);
    EXPECT_EQ(QuotaQuery(0u, 1000u, &entry), QuotaStatus::NotTracked);
}

void TestSoftLimitAndGraceExpiration()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaInitVolume(1u, 1000ull, 200ull, 200ull, 300ull), QuotaStatus::Ok);

    // Reject soft > hard when both are non-zero.
    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 51ull, 50ull, 0ull, 0ull), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 0ull, 0ull, 11ull, 10ull), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaSetLimit(99u, 1000u, 10ull, 20ull, 5ull, 10ull), QuotaStatus::NotTracked);
    EXPECT_EQ(QuotaQuery(1u, 1000u, nullptr), QuotaStatus::InvalidArg);

    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 20ull, 50ull, 5ull, 15ull), QuotaStatus::Ok);

    // Exact soft limit does NOT start grace timer.
    EXPECT_EQ(QuotaCharge(1u, 1000u, 20ull, 5ull, 1000ull), QuotaStatus::Ok);
    QuotaEntry e{};
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 20ull);
    EXPECT_EQ(e.inodes_used, 5ull);
    EXPECT_FALSE(e.block_grace_active);
    EXPECT_FALSE(e.inode_grace_active);
    EXPECT_FALSE(QuotaIsOverBlockSoft(e));
    EXPECT_FALSE(QuotaIsOverInodeSoft(e));

    // Crossing block soft limit starts block grace deadline = 1000 + 200 = 1200.
    EXPECT_EQ(QuotaCharge(1u, 1000u, 5ull, 0ull, 1000ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 25ull);
    EXPECT_TRUE(e.block_grace_active);
    EXPECT_EQ(e.block_grace_deadline, 1200ull);
    EXPECT_TRUE(QuotaIsOverBlockSoft(e));
    EXPECT_FALSE(e.inode_grace_active);

    // Another block charge before deadline succeeds and does NOT extend deadline.
    EXPECT_EQ(QuotaCharge(1u, 1000u, 5ull, 0ull, 1199ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 30ull);
    EXPECT_TRUE(e.block_grace_active);
    EXPECT_EQ(e.block_grace_deadline, 1200ull);

    // At and past deadline -> EdquotGraceExpired, zero mutation.
    EXPECT_EQ(QuotaCheckAlloc(1u, 1000u, 1ull, 0ull, 1200ull), QuotaStatus::EdquotGraceExpired);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 1ull, 0ull, 1200ull), QuotaStatus::EdquotGraceExpired);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 1ull, 0ull, 1500ull), QuotaStatus::EdquotGraceExpired);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 30ull);

    // Expired block grace must NOT block an inode-only allocation.
    EXPECT_EQ(QuotaCharge(1u, 1000u, 0ull, 2ull, 1500ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.inodes_used, 7ull);
    EXPECT_TRUE(e.inode_grace_active);
    EXPECT_EQ(e.inode_grace_deadline, 1800ull);
    EXPECT_TRUE(QuotaIsOverInodeSoft(e));
    EXPECT_EQ(QuotaCharge(1u, 1000u, 0ull, 1ull, 1800ull), QuotaStatus::EdquotGraceExpired);

    // Partial release still above block_soft (30 - 5 = 25 > 20) keeps expired grace active.
    EXPECT_EQ(QuotaRelease(1u, 1000u, 5ull, 0ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 25ull);
    EXPECT_TRUE(e.block_grace_active);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 1ull, 0ull, 1500ull), QuotaStatus::EdquotGraceExpired);

    // Release dropping to exact block_soft (25 - 5 = 20 <= 20) clears block grace.
    EXPECT_EQ(QuotaRelease(1u, 1000u, 5ull, 2ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 20ull);
    EXPECT_EQ(e.inodes_used, 5ull);
    EXPECT_FALSE(e.block_grace_active);
    EXPECT_EQ(e.block_grace_deadline, 0ull);
    EXPECT_FALSE(e.inode_grace_active);
    EXPECT_EQ(e.inode_grace_deadline, 0ull);

    // Re-crossing soft limit after recovery starts a fresh grace window.
    EXPECT_EQ(QuotaCharge(1u, 1000u, 1ull, 0ull, 2000ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_TRUE(e.block_grace_active);
    EXPECT_EQ(e.block_grace_deadline, 2200ull);

    // Raising soft limit >= used via QuotaSetLimit preserves usage and clears grace.
    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 25ull, 50ull, 5ull, 15ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 21ull);
    EXPECT_FALSE(e.block_grace_active);
    EXPECT_EQ(e.block_grace_deadline, 0ull);

    // Zero-grace volume immediately blocks crossing soft limit.
    EXPECT_EQ(QuotaInitVolume(2u, 100ull, 100ull, 0ull, 0ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(2u, 1000u, 10ull, 50ull, 3ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(2u, 1000u, 10ull, 3ull, 50ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(2u, 1000u, 1ull, 0ull, 50ull), QuotaStatus::EdquotGraceExpired);
    EXPECT_EQ(QuotaCharge(2u, 1000u, 0ull, 1ull, 50ull), QuotaStatus::EdquotGraceExpired);
    EXPECT_EQ(QuotaQuery(2u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 10ull);
    EXPECT_EQ(e.inodes_used, 3ull);

    // Grace deadline saturates at UINT64_MAX instead of wrapping around.
    EXPECT_EQ(QuotaInitVolume(3u, 100ull, 100ull, 100ull, 100ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(3u, 1000u, 5ull, 50ull, 0ull, 0ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(3u, 1000u, 6ull, 0ull, kMaxU64 - 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(3u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_TRUE(e.block_grace_active);
    EXPECT_EQ(e.block_grace_deadline, kMaxU64);
}

void TestHardLimitsAndEnospc()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaInitVolume(1u, 100ull, 10ull, 50ull, 50ull), QuotaStatus::Ok);

    // Hard-only (soft == 0) for UID 1000.
    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 0ull, 60ull, 0ull, 6ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 60ull, 6ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCheckAlloc(1u, 1000u, 1ull, 0ull, 10ull), QuotaStatus::EdquotHard);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 1ull, 0ull, 10ull), QuotaStatus::EdquotHard);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 0ull, 1ull, 10ull), QuotaStatus::EdquotHard);

    // UID 1001 has generous quota (90 blocks, 9 inodes), but volume only has 40 blocks & 4 inodes left.
    EXPECT_EQ(QuotaSetLimit(1u, 1001u, 0ull, 90ull, 0ull, 9ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCheckAlloc(1u, 1001u, 41ull, 0ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCharge(1u, 1001u, 41ull, 0ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCheckAlloc(1u, 1001u, 0ull, 5ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCharge(1u, 1001u, 40ull, 4ull, 10ull), QuotaStatus::Ok);

    // Volume is now 100% full; even an unquoted UID 2000 gets ENOSPC.
    EXPECT_EQ(QuotaCheckAlloc(1u, 2000u, 1ull, 0ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCharge(1u, 2000u, 0ull, 1ull, 10ull), QuotaStatus::Enospc);

    // Releasing blocks from UID 1000 restores volume capacity for UID 2000.
    EXPECT_EQ(QuotaRelease(1u, 1000u, 10ull, 1ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(1u, 2000u, 10ull, 1ull, 10ull), QuotaStatus::Ok);

    QuotaVolume vol{};
    EXPECT_EQ(QuotaQueryVolume(1u, &vol), QuotaStatus::Ok);
    EXPECT_EQ(vol.used_blocks, 100ull);
    EXPECT_EQ(vol.used_inodes, 10ull);
}

void TestAtomicChargeRollback()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaInitVolume(1u, 100ull, 10ull, 50ull, 50ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 10ull, 40ull, 2ull, 4ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 8ull, 3ull, 100ull), QuotaStatus::Ok);

    // Case 1: blocks pass (8 + 5 = 13 <= 40, would cross soft 10), inodes exceed hard (3 + 2 = 5 > 4).
    // Must fail with EdquotHard and leave blocks, inodes, grace, and volume counters untouched!
    EXPECT_EQ(QuotaCharge(1u, 1000u, 5ull, 2ull, 100ull), QuotaStatus::EdquotHard);

    QuotaEntry e{};
    QuotaVolume vol{};
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQueryVolume(1u, &vol), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 8ull);
    EXPECT_EQ(e.inodes_used, 3ull);
    EXPECT_FALSE(e.block_grace_active);
    EXPECT_EQ(e.block_grace_deadline, 0ull);
    EXPECT_EQ(vol.used_blocks, 8ull);
    EXPECT_EQ(vol.used_inodes, 3ull);

    // Case 2: inode grace expires at 150; blocks pass (would cross soft), inodes fail grace.
    EXPECT_TRUE(e.inode_grace_active);
    EXPECT_EQ(e.inode_grace_deadline, 150ull);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 5ull, 1ull, 150ull), QuotaStatus::EdquotGraceExpired);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 8ull);
    EXPECT_EQ(e.inodes_used, 3ull);
    EXPECT_FALSE(e.block_grace_active);

    // Case 3: blocks pass, inodes exceed volume ENOSPC (3 + 8 = 11 > 10).
    EXPECT_EQ(QuotaCharge(1u, 1000u, 2ull, 8ull, 110ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 8ull);
    EXPECT_EQ(e.inodes_used, 3ull);
}

void TestUnderflowAndOverflowRejection()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaInitVolume(1u, 1000ull, 100ull, 50ull, 50ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 20ull, 500ull, 10ull, 50ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 15ull, 4ull, 10ull), QuotaStatus::Ok);

    // Underflow on blocks alone, inodes alone, or mixed valid-blocks + underflow-inodes.
    EXPECT_EQ(QuotaRelease(1u, 1000u, 16ull, 0ull), QuotaStatus::UnderflowBlocked);
    EXPECT_EQ(QuotaRelease(1u, 1000u, 0ull, 5ull), QuotaStatus::UnderflowBlocked);
    EXPECT_EQ(QuotaRelease(1u, 1000u, 5ull, 5ull), QuotaStatus::UnderflowBlocked);
    EXPECT_EQ(QuotaRelease(1u, 2000u, 1ull, 0ull), QuotaStatus::UnderflowBlocked);
    EXPECT_EQ(QuotaRelease(99u, 1000u, 1ull, 0ull), QuotaStatus::NotTracked);

    // Verify zero partial mutation after underflow rejections.
    QuotaEntry e{};
    QuotaVolume vol{};
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQueryVolume(1u, &vol), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 15ull);
    EXPECT_EQ(e.inodes_used, 4ull);
    EXPECT_EQ(vol.used_blocks, 15ull);
    EXPECT_EQ(vol.used_inodes, 4ull);

    // UINT64_MAX wrap-around attack (15 + UINT64_MAX wraps to 14 if unchecked!).
    EXPECT_EQ(QuotaCheckAlloc(1u, 1000u, kMaxU64, 0ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCharge(1u, 1000u, kMaxU64, 0ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCheckAlloc(1u, 1000u, kMaxU64 - 14ull, 0ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 0ull, kMaxU64, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCharge(1u, 1000u, 0ull, kMaxU64 - 3ull, 10ull), QuotaStatus::Enospc);

    // Verify counters remained untouched after overflow rejections.
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 15ull);
    EXPECT_EQ(e.inodes_used, 4ull);

    // Huge volume (total == UINT64_MAX) still enforces hard limit & catches overflow cleanly.
    EXPECT_EQ(QuotaInitVolume(2u, kMaxU64, kMaxU64, 10ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(2u, 1000u, 0ull, 100ull, 0ull, 100ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCheckAlloc(2u, 1000u, kMaxU64, 0ull, 10ull), QuotaStatus::EdquotHard);
    EXPECT_EQ(QuotaCharge(2u, 1000u, 10ull, 10ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCheckAlloc(2u, 1000u, kMaxU64, 0ull, 10ull), QuotaStatus::Enospc);
    EXPECT_EQ(QuotaCheckAlloc(2u, 1000u, 0ull, kMaxU64, 10ull), QuotaStatus::Enospc);
}

void TestUidTransferChown()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaInitVolume(1u, 50ull, 10ull, 100ull, 100ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(1u, 1000u, 20ull, 50ull, 5ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(1u, 1001u, 15ull, 30ull, 3ull, 5ull), QuotaStatus::Ok);

    // Fill the volume 100% under UID 1000 (50 blocks, 10 inodes; crosses soft limits).
    EXPECT_EQ(QuotaCharge(1u, 1000u, 50ull, 10ull, 100ull), QuotaStatus::Ok);
    QuotaEntry src{};
    QuotaEntry dst{};
    EXPECT_EQ(QuotaQuery(1u, 1000u, &src), QuotaStatus::Ok);
    EXPECT_TRUE(src.block_grace_active);
    EXPECT_TRUE(src.inode_grace_active);

    // Fail-closed preflight: transferring 31 blocks exceeds UID 1001 hard limit (30).
    // Source UID 1000 MUST NOT be debited!
    EXPECT_EQ(QuotaTransferUid(1u, 1000u, 1001u, 31ull, 1ull, 110ull), QuotaStatus::EdquotHard);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &src), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1001u, &dst), QuotaStatus::Ok);
    EXPECT_EQ(src.blocks_used, 50ull);
    EXPECT_EQ(src.inodes_used, 10ull);
    EXPECT_EQ(dst.blocks_used, 0ull);
    EXPECT_EQ(dst.inodes_used, 0ull);

    // Atomic rollback on mixed transfer: blocks (20 <= 30) pass, inodes (6 > 5) fail.
    EXPECT_EQ(QuotaTransferUid(1u, 1000u, 1001u, 20ull, 6ull, 110ull), QuotaStatus::EdquotHard);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &src), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1001u, &dst), QuotaStatus::Ok);
    EXPECT_EQ(src.blocks_used, 50ull);
    EXPECT_EQ(src.inodes_used, 10ull);
    EXPECT_EQ(dst.blocks_used, 0ull);
    EXPECT_EQ(dst.inodes_used, 0ull);
    EXPECT_FALSE(dst.block_grace_active);

    // Valid transfer EVEN WHEN VOLUME IS 100% FULL (chown doesn't allocate new disk space).
    // Transfer 30 blocks + 5 inodes -> UID 1000 drops to (20, 5) == soft limits (grace cleared!);
    // UID 1001 jumps to (30, 5) > soft limits (15, 3) -> grace timers started at 110 + 100 = 210!
    EXPECT_EQ(QuotaTransferUid(1u, 1000u, 1001u, 30ull, 5ull, 110ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &src), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 1001u, &dst), QuotaStatus::Ok);
    EXPECT_EQ(src.blocks_used, 20ull);
    EXPECT_EQ(src.inodes_used, 5ull);
    EXPECT_FALSE(src.block_grace_active);
    EXPECT_FALSE(src.inode_grace_active);
    EXPECT_EQ(dst.blocks_used, 30ull);
    EXPECT_EQ(dst.inodes_used, 5ull);
    EXPECT_TRUE(dst.block_grace_active);
    EXPECT_EQ(dst.block_grace_deadline, 210ull);
    EXPECT_TRUE(dst.inode_grace_active);
    EXPECT_EQ(dst.inode_grace_deadline, 210ull);

    // Volume totals stay invariant.
    QuotaVolume vol{};
    EXPECT_EQ(QuotaQueryVolume(1u, &vol), QuotaStatus::Ok);
    EXPECT_EQ(vol.used_blocks, 50ull);
    EXPECT_EQ(vol.used_inodes, 10ull);

    // Target with expired grace blocks incoming transfer without debiting source.
    EXPECT_EQ(QuotaSetLimit(1u, 1001u, 15ull, 40ull, 3ull, 8ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaTransferUid(1u, 1000u, 1001u, 5ull, 0ull, 210ull), QuotaStatus::EdquotGraceExpired);
    EXPECT_EQ(QuotaQuery(1u, 1000u, &src), QuotaStatus::Ok);
    EXPECT_EQ(src.blocks_used, 20ull);

    // Transfer to previously untracked UID 2002 allocates an entry and succeeds.
    EXPECT_EQ(QuotaTransferUid(1u, 1000u, 2002u, 5ull, 2ull, 210ull), QuotaStatus::Ok);
    QuotaEntry fresh{};
    EXPECT_EQ(QuotaQuery(1u, 2002u, &fresh), QuotaStatus::Ok);
    EXPECT_EQ(fresh.blocks_used, 5ull);
    EXPECT_EQ(fresh.inodes_used, 2ull);

    // Source underflow and self-transfer checks.
    EXPECT_EQ(QuotaTransferUid(1u, 2002u, 1000u, 6ull, 0ull, 210ull), QuotaStatus::UnderflowBlocked);
    EXPECT_EQ(QuotaTransferUid(1u, 2002u, 2002u, 5ull, 2ull, 210ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaTransferUid(1u, 2002u, 2002u, 6ull, 0ull, 210ull), QuotaStatus::UnderflowBlocked);
}

void TestEntryTableSaturation()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaInitVolume(1u, 10000ull, 10000ull, 50ull, 50ull), QuotaStatus::Ok);

    for (u32 i = 0u; i < kQuotaMaxEntries; ++i)
    {
        EXPECT_EQ(QuotaSetLimit(1u, 1000u + i, 10ull, 20ull, 5ull, 10ull), QuotaStatus::Ok);
    }
    EXPECT_EQ(QuotaEntryCount(), kQuotaMaxEntries);

    // 129th UID fails closed across SetLimit, CheckAlloc, Charge, and TransferUid.
    const u32 overflow_uid = 1000u + kQuotaMaxEntries;
    EXPECT_EQ(QuotaSetLimit(1u, overflow_uid, 10ull, 20ull, 5ull, 10ull), QuotaStatus::TableFull);
    EXPECT_EQ(QuotaCheckAlloc(1u, overflow_uid, 1ull, 1ull, 1ull), QuotaStatus::TableFull);
    EXPECT_EQ(QuotaCharge(1u, overflow_uid, 1ull, 1ull, 1ull), QuotaStatus::TableFull);

    // Charge an existing UID, then try transferring to the 129th UID -> TableFull, zero debit.
    EXPECT_EQ(QuotaCharge(1u, 1000u, 4ull, 1ull, 1ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaTransferUid(1u, 1000u, overflow_uid, 2ull, 1ull, 1ull), QuotaStatus::TableFull);
    QuotaEntry e{};
    EXPECT_EQ(QuotaQuery(1u, 1000u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 4ull);
    EXPECT_EQ(e.inodes_used, 1ull);
}

void TestConcurrentSpinlockIntegrity()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaInitVolume(7u, 100000ull, 100000ull, 500ull, 500ull), QuotaStatus::Ok);

    constexpr u32 kThreads = 4u;
    constexpr u32 kIters = 250u;
    for (u32 t = 0u; t < kThreads; ++t)
    {
        EXPECT_EQ(QuotaSetLimit(7u, 5000u + t, 0ull, 50000ull, 0ull, 50000ull), QuotaStatus::Ok);
    }

    u32 thread_failures[kThreads] = {};
    std::vector<std::thread> workers;
    workers.reserve(kThreads);
    for (u32 t = 0u; t < kThreads; ++t)
    {
        workers.emplace_back(
            [t, &thread_failures]()
            {
                const u32 my_uid = 5000u + t;
                const u32 peer_uid = 5000u + ((t + 1u) % kThreads);
                u32 local_failures = 0u;
                for (u32 i = 0u; i < kIters; ++i)
                {
                    const u64 tick = static_cast<u64>(i) + 1ull;
                    if (QuotaCharge(7u, my_uid, 4ull, 2ull, tick) != QuotaStatus::Ok)
                    {
                        ++local_failures;
                    }
                    if (QuotaTransferUid(7u, my_uid, peer_uid, 1ull, 1ull, tick) != QuotaStatus::Ok)
                    {
                        ++local_failures;
                    }
                    if (QuotaRelease(7u, my_uid, 2ull, 1ull) != QuotaStatus::Ok)
                    {
                        ++local_failures;
                    }
                }
                thread_failures[t] = local_failures;
            });
    }

    for (auto& w : workers)
    {
        w.join();
    }

    for (u32 t = 0u; t < kThreads; ++t)
    {
        EXPECT_EQ(thread_failures[t], 0u);
    }

    // Each iteration across the ring adds net (+4 - 2) = +2 blocks and (+2 - 1) = +1 inode.
    u64 sum_blocks = 0ull;
    u64 sum_inodes = 0ull;
    for (u32 t = 0u; t < kThreads; ++t)
    {
        QuotaEntry e{};
        EXPECT_EQ(QuotaQuery(7u, 5000u + t, &e), QuotaStatus::Ok);
        sum_blocks += e.blocks_used;
        sum_inodes += e.inodes_used;
    }

    QuotaVolume vol{};
    EXPECT_EQ(QuotaQueryVolume(7u, &vol), QuotaStatus::Ok);
    const u64 expected_blocks = static_cast<u64>(kThreads) * static_cast<u64>(kIters) * 2ull;
    const u64 expected_inodes = static_cast<u64>(kThreads) * static_cast<u64>(kIters) * 1ull;
    EXPECT_EQ(sum_blocks, expected_blocks);
    EXPECT_EQ(sum_inodes, expected_inodes);
    EXPECT_EQ(vol.used_blocks, expected_blocks);
    EXPECT_EQ(vol.used_inodes, expected_inodes);
}

void TestQuotaSelfTestAndHelpers()
{
    QuotaResetAll();

    // Seed an unrelated volume to prove QuotaSelfTest does not disturb existing volumes.
    EXPECT_EQ(QuotaInitVolume(42u, 1234ull, 56ull, 10ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(42u, 777u, 10ull, 20ull, 2ull, 5ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(42u, 777u, 7ull, 1ull, 1ull), QuotaStatus::Ok);

    const u32 vols_before = QuotaVolumeCount();
    const u32 entries_before = QuotaEntryCount();

    g_crypto_serial.clear();
    QuotaSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[quota-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    EXPECT_EQ(QuotaVolumeCount(), vols_before);
    EXPECT_EQ(QuotaEntryCount(), entries_before);

    QuotaEntry preserved{};
    EXPECT_EQ(QuotaQuery(42u, 777u, &preserved), QuotaStatus::Ok);
    EXPECT_EQ(preserved.blocks_used, 7ull);
    EXPECT_EQ(preserved.inodes_used, 1ull);

    // Status helpers return valid names & ErrorCode mappings.
    EXPECT_STREQ(QuotaStatusName(QuotaStatus::Ok), "Ok");
    EXPECT_STREQ(QuotaStatusName(QuotaStatus::EdquotHard), "EdquotHard");
    EXPECT_STREQ(QuotaStatusName(QuotaStatus::EdquotGraceExpired), "EdquotGraceExpired");
    EXPECT_STREQ(QuotaStatusName(QuotaStatus::Enospc), "Enospc");
    EXPECT_STREQ(QuotaStatusName(QuotaStatus::UnderflowBlocked), "UnderflowBlocked");
    EXPECT_EQ(QuotaStatusToErrorCode(QuotaStatus::Ok), duetos::core::ErrorCode::Ok);
    EXPECT_EQ(QuotaStatusToErrorCode(QuotaStatus::NotTracked), duetos::core::ErrorCode::NotFound);
    EXPECT_EQ(QuotaStatusToErrorCode(QuotaStatus::InvalidArg), duetos::core::ErrorCode::InvalidArgument);
}

} // namespace

// The capped release: the exact part is strict, the rest stops at what the uid
// is still charged, and a uid without an entry gets nothing back.
void TestReleaseCapped()
{
    QuotaResetAll();
    EXPECT_EQ(QuotaReleaseCapped(1u, 10u, 0ull, 1ull, 0ull), QuotaStatus::NotTracked);
    EXPECT_EQ(QuotaInitVolume(1u, 100ull, 100ull, 60ull, 60ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaReleaseCapped(1u, 10u, 0ull, 5ull, 5ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaReleaseCapped(1u, 10u, 1ull, 0ull, 0ull), QuotaStatus::UnderflowBlocked);
    EXPECT_EQ(QuotaCharge(1u, 10u, 4ull, 2ull, 1ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(1u, 11u, 7ull, 1ull, 1ull), QuotaStatus::Ok);

    // More exact blocks than charged: nothing moves, whatever the capped part.
    EXPECT_EQ(QuotaReleaseCapped(1u, 10u, 5ull, 1ull, 1ull), QuotaStatus::UnderflowBlocked);
    QuotaEntry e{};
    EXPECT_EQ(QuotaQuery(1u, 10u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 4ull);
    EXPECT_EQ(e.inodes_used, 2ull);

    // The largest capped part neither wraps nor touches the other uid.
    EXPECT_EQ(QuotaReleaseCapped(1u, 10u, 3ull, ~0ull, ~0ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(1u, 10u, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0ull);
    EXPECT_EQ(e.inodes_used, 0ull);
    QuotaVolume v{};
    EXPECT_EQ(QuotaQueryVolume(1u, &v), QuotaStatus::Ok);
    EXPECT_EQ(v.used_blocks, 7ull);
    EXPECT_EQ(v.used_inodes, 1ull);
    QuotaResetAll();
}

int main()
{
    TestVolumeInitAndTeardown();
    TestSoftLimitAndGraceExpiration();
    TestHardLimitsAndEnospc();
    TestAtomicChargeRollback();
    TestUnderflowAndOverflowRejection();
    TestUidTransferChown();
    TestEntryTableSaturation();
    TestConcurrentSpinlockIntegrity();
    TestQuotaSelfTestAndHelpers();
    TestReleaseCapped();
    return duetos_host_test::finish_main("disk_quotas_wave20");
}

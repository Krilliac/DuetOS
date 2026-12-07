// tests/host/test_quota_bridge_wave21.cpp
//
// Wave 21 Track 2 host regression tests covering `kernel/fs/quota_bridge.{h,cpp}`:
//   - Mount binding / unbinding registry (`VfsBackend` & `FsType`, capacity, lookup, enforced toggle)
//   - Two-phase `QuotaPreWrite` / `QuotaCommitWrite` / `QuotaAbortWrite` (short writes, I/O abort rollback,
//     extra-growth reconciliation, unenforced bypass)
//   - Shrink / truncate release without charging when shrinking or expired
//   - Two-phase `QuotaPreCreate` / `QuotaCommitCreate` / `QuotaAbortCreate` & `QuotaOnUnlink`
//   - Atomic `QuotaOnChown` UID ownership transfer and fail-closed rejection
//   - `quota` / `quota -v` deterministic CLI report and volume summary formatting
//   - Overflow edges (`UINT64_MAX`, `UINT32_MAX`, `block_size == 0`) & errno mapping
//   - Boot self-test `QuotaBridgeSelfTest()` PASS verification in `g_crypto_serial` with state isolation

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "fs/quota_bridge.h"

#include <cstdint>
#include <cstring>
#include <string>

namespace
{

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::fs::FsType;
using duetos::fs::VfsBackend;
using namespace duetos::fs::quota;

constexpr u64 kMaxU64 = UINT64_MAX;
constexpr u32 kMaxU32 = UINT32_MAX;

void ResetBoth()
{
    QuotaBridgeResetAll();
    QuotaResetAll();
}

void TestMountBindingRegistry()
{
    ResetBoth();
    EXPECT_EQ(QuotaBridgeMountCount(), 0u);

    // Reject invalid arguments fail-closed.
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::Invalid, 1u, 1u, 4096u, true, "/bad"), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::DuetFs, 1u, kQuotaInvalidVolumeId, 4096u, true, "/bad"),
              QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::DuetFs, 1u, 1u, 0u, true, "/bad"), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaBridgeMountCount(), 0u);

    // Register DuetFS (explicit label), FAT32 (auto-label), and exFAT (via FsType overload).
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::DuetFs, 10u, 100u, 4096u, true, "/duetfs"), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeRegisterMount(FsType::Fat32, 2u, 101u, 512u, true, nullptr), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeRegisterMount(FsType::Exfat, 3u, 102u, 32768u, false, "/mnt/sd"), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeMountCount(), 3u);

    // Duplicate (backend, handle) or duplicate volume_id rejected.
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::DuetFs, 10u, 199u, 4096u, true, "/dup"), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaBridgeRegisterMount(FsType::Fat32, 2u, 199u, 512u, true, "/dup"), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::RamVol, 99u, 100u, 4096u, true, "/dupvol"), QuotaStatus::InvalidArg);

    // Bidirectional lookups via VfsBackend and FsType.
    u32 bs = 0u;
    bool enf = false;
    EXPECT_EQ(QuotaBridgeLookupVolumeId(FsType::DuetFs, 10u, &bs, &enf), 100u);
    EXPECT_EQ(bs, 4096u);
    EXPECT_TRUE(enf);

    EXPECT_EQ(QuotaBridgeLookupVolumeId(VfsBackend::Exfat, 3u, &bs, &enf), 102u);
    EXPECT_EQ(bs, 32768u);
    EXPECT_FALSE(enf);

    // Miss zeroes outputs and returns kQuotaInvalidVolumeId.
    bs = 1234u;
    enf = true;
    EXPECT_EQ(QuotaBridgeLookupVolumeId(VfsBackend::Fat32, 99u, &bs, &enf), kQuotaInvalidVolumeId);
    EXPECT_EQ(bs, 0u);
    EXPECT_FALSE(enf);
    EXPECT_EQ(QuotaBridgeLookupVolumeId(VfsBackend::Invalid, 0u, &bs, &enf), kQuotaInvalidVolumeId);

    // Full struct snapshots and auto-synthesized label check.
    QuotaMountBinding binding{};
    EXPECT_EQ(QuotaBridgeLookupByVolumeId(101u, nullptr), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaBridgeLookupByVolumeId(101u, &binding), QuotaStatus::Ok);
    EXPECT_EQ(binding.backend, VfsBackend::Fat32);
    EXPECT_EQ(binding.fs_type, FsType::Fat32);
    EXPECT_EQ(binding.handle, 2u);
    EXPECT_EQ(binding.block_size, 512u);
    EXPECT_TRUE(binding.enforced);
    EXPECT_STREQ(binding.mount_label, "fat32:2");

    EXPECT_EQ(QuotaBridgeLookupBinding(VfsBackend::DuetFs, 10u, &binding), QuotaStatus::Ok);
    EXPECT_STREQ(binding.mount_label, "/duetfs");

    // Toggle enforcement flag.
    EXPECT_EQ(QuotaBridgeSetEnforced(102u, true), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeLookupVolumeId(VfsBackend::Exfat, 3u, &bs, &enf), 102u);
    EXPECT_TRUE(enf);
    EXPECT_EQ(QuotaBridgeSetEnforced(999u, false), QuotaStatus::NotTracked);

    // Fill remaining capacity up to kQuotaMaxVolumes, then expect TableFull.
    for (u32 slot = 3u; slot < kQuotaMaxVolumes; ++slot)
    {
        EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::RamVol, 100u + slot, 200u + slot, 4096u, true), QuotaStatus::Ok);
    }
    EXPECT_EQ(QuotaBridgeMountCount(), kQuotaMaxVolumes);
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::RamVol, 999u, 999u, 4096u, true), QuotaStatus::TableFull);

    // Unregister via backend, FsType, and volume_id; verify reuse.
    EXPECT_EQ(QuotaBridgeUnregisterMount(VfsBackend::DuetFs, 10u), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeUnregisterMount(VfsBackend::DuetFs, 10u), QuotaStatus::NotTracked);
    EXPECT_EQ(QuotaBridgeUnregisterMount(FsType::Fat32, 2u), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeUnregisterVolume(102u), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeUnregisterVolume(102u), QuotaStatus::NotTracked);
    EXPECT_EQ(QuotaBridgeMountCount(), kQuotaMaxVolumes - 3u);

    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::DuetFs, 10u, 100u, 4096u, true, "/rebound"), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeLookupVolumeId(VfsBackend::DuetFs, 10u), 100u);
}

void TestPreWriteCommitAbortAndUnenforced()
{
    ResetBoth();
    constexpr u32 kVol = 1u;
    constexpr u32 kUid = 1000u;
    constexpr u32 kBs = 4096u;

    EXPECT_EQ(QuotaInitVolume(kVol, 50ull, 20ull, 100ull, 100ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::DuetFs, 1u, kVol, kBs, true, "/data"), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(kVol, kUid, 8ull, 12ull, 5ull, 10ull), QuotaStatus::Ok);

    // Invalid arg checks.
    QuotaReservation res{};
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 0ull, 4096ull, kBs, 10ull, nullptr), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 0ull, 4096ull, 0u, 10ull, &res), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaCommitWrite(nullptr, 4096ull, 0ull, kBs, 10ull), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaAbortWrite(nullptr), QuotaStatus::InvalidArg);
    EXPECT_EQ(QuotaPreWrite(999u, kUid, 0ull, 4096ull, kBs, 10ull, &res), QuotaStatus::NotTracked);

    // 1. Exact growth commit: 0 -> 12288 B (3 blocks).
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 0ull, 12288ull, kBs, 10ull, &res), QuotaStatus::Ok);
    EXPECT_TRUE(res.active);
    EXPECT_EQ(res.reserved_blocks, 3ull);
    EXPECT_EQ(res.reserved_inodes, 0ull);
    EXPECT_EQ(QuotaCommitWrite(&res, 12288ull, 0ull, kBs, 10ull), QuotaStatus::Ok);
    EXPECT_FALSE(res.active);

    QuotaEntry e{};
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 3ull);

    // 2. Short write: reserve +7 blocks (12288 -> 40960 B = 10 blocks), actual write lands at 20480 B (5 blocks).
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 12288ull, 40960ull, kBs, 20ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(res.reserved_blocks, 7ull);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 10ull);
    EXPECT_TRUE(e.block_grace_active);

    EXPECT_EQ(QuotaCommitWrite(&res, 20480ull, 12288ull, kBs, 20ull), QuotaStatus::Ok);
    EXPECT_FALSE(res.active);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 5ull);
    EXPECT_FALSE(e.block_grace_active); // Dropped back below soft limit (8).

    // 3. Sub-block overwrite/append inside same block (17000 B -> 20000 B, both 5 blocks): zero charge.
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 17000ull, 20000ull, kBs, 30ull, &res), QuotaStatus::Ok);
    EXPECT_TRUE(res.active);
    EXPECT_EQ(res.reserved_blocks, 0ull);
    EXPECT_EQ(QuotaCommitWrite(&res, 20000ull, 17000ull, kBs, 30ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 5ull);

    // 4. Backend I/O failure -> QuotaAbortWrite must leave ZERO leaked quota!
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 20480ull, 45056ull, kBs, 40ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(res.reserved_blocks, 6ull);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 11ull);

    EXPECT_EQ(QuotaAbortWrite(&res), QuotaStatus::Ok);
    EXPECT_FALSE(res.active);
    EXPECT_EQ(res.reserved_blocks, 0ull);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 5ull);
    EXPECT_FALSE(e.block_grace_active);

    // Double abort is a safe idempotent no-op.
    EXPECT_EQ(QuotaAbortWrite(&res), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 5ull);

    // 5. Hard limit rejection: 5 + 8 = 13 > hard(12) -> EdquotHard, zero mutation.
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 20480ull, 53248ull, kBs, 50ull, &res), QuotaStatus::EdquotHard);
    EXPECT_FALSE(res.active);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 5ull);

    // 6. Extra growth on commit beyond initial reservation (pre-write +1, actual +2 -> charges extra +1).
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 20480ull, 24576ull, kBs, 60ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(res.reserved_blocks, 1ull);
    EXPECT_EQ(QuotaCommitWrite(&res, 28672ull, 20480ull, kBs, 60ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 7ull);

    // 7. Unenforced mount bypasses quota enforcement cleanly.
    EXPECT_EQ(QuotaBridgeSetEnforced(kVol, false), QuotaStatus::Ok);
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 28672ull, 409600ull, kBs, 70ull, &res), QuotaStatus::Ok);
    EXPECT_FALSE(res.active);
    EXPECT_EQ(res.reserved_blocks, 0ull);
    EXPECT_EQ(QuotaCommitWrite(&res, 409600ull, 28672ull, kBs, 70ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaAbortWrite(&res), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 7ull);
}

void TestShrinkAndTruncateRelease()
{
    ResetBoth();
    constexpr u32 kVol = 2u;
    constexpr u32 kUid = 1001u;
    constexpr u32 kBs = 4096u;

    EXPECT_EQ(QuotaInitVolume(kVol, 100ull, 20ull, 50ull, 50ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(kVol, kUid, 4ull, 10ull, 5ull, 10ull), QuotaStatus::Ok);

    // Charge 6 blocks (24576 B) -> crosses soft=4 at tick 100, deadline = 150.
    QuotaReservation res{};
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 0ull, 24576ull, kBs, 100ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCommitWrite(&res, 24576ull, 0ull, kBs, 100ull), QuotaStatus::Ok);

    // Verify growth is blocked after grace expiration (tick 200 >= 150).
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 24576ull, 28672ull, kBs, 200ull, &res), QuotaStatus::EdquotGraceExpired);

    // Truncate/shrink MUST succeed even while grace is expired!
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 24576ull, 8192ull, kBs, 200ull, &res), QuotaStatus::Ok);
    EXPECT_TRUE(res.active);
    EXPECT_EQ(res.reserved_blocks, 0ull);
    EXPECT_EQ(QuotaCommitWrite(&res, 8192ull, 24576ull, kBs, 200ull), QuotaStatus::Ok);
    EXPECT_FALSE(res.active);

    QuotaEntry e{};
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 2ull);
    EXPECT_FALSE(e.block_grace_active);

    // Pre-write reserves +3 blocks (2 -> 5), then backend instead truncates to 1 block (4096 B).
    // Commit must release both reserved (3) + shrunk (1) = 4 blocks -> net 1 block.
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 8192ull, 20480ull, kBs, 210ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(res.reserved_blocks, 3ull);
    EXPECT_EQ(QuotaCommitWrite(&res, 4096ull, 8192ull, kBs, 210ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 1ull);

    // Truncate to 0 bytes releases final block.
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 4096ull, 0ull, kBs, 220ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCommitWrite(&res, 0ull, 4096ull, kBs, 220ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0ull);
}

void TestPreCreateCommitAbortAndUnlink()
{
    ResetBoth();
    constexpr u32 kVol = 3u;
    constexpr u32 kUid = 1002u;
    constexpr u32 kBs = 4096u;

    EXPECT_EQ(QuotaInitVolume(kVol, 50ull, 10ull, 20ull, 20ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(kVol, kUid, 5ull, 6ull, 2ull, 2ull), QuotaStatus::Ok);

    // 1. Pre-create + abort rollback: charges 2 blocks + 1 inode, abort releases both cleanly.
    QuotaReservation res{};
    EXPECT_EQ(QuotaPreCreate(kVol, kUid, 5000ull, kBs, 10ull, &res), QuotaStatus::Ok);
    EXPECT_TRUE(res.active);
    EXPECT_EQ(res.reserved_blocks, 2ull);
    EXPECT_EQ(res.reserved_inodes, 1ull);

    QuotaEntry e{};
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 2ull);
    EXPECT_EQ(e.inodes_used, 1ull);

    EXPECT_EQ(QuotaAbortCreate(&res), QuotaStatus::Ok);
    EXPECT_FALSE(res.active);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0ull);
    EXPECT_EQ(e.inodes_used, 0ull);

    // 2. Commit two files: file A (0 B, 1 inode) and file B (12288 B = 3 blocks, 1 inode).
    EXPECT_EQ(QuotaPreCreate(kVol, kUid, 0ull, kBs, 10ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(res.reserved_blocks, 0ull);
    EXPECT_EQ(res.reserved_inodes, 1ull);
    EXPECT_EQ(QuotaCommitCreate(&res), QuotaStatus::Ok);
    EXPECT_FALSE(res.active);

    EXPECT_EQ(QuotaPreCreate(kVol, kUid, 12288ull, kBs, 10ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(res.reserved_blocks, 3ull);
    EXPECT_EQ(res.reserved_inodes, 1ull);
    EXPECT_EQ(QuotaCommitCreate(&res), QuotaStatus::Ok);

    // 3. Third file fails inode hard limit (2) atomically -> zero extra blocks charged!
    EXPECT_EQ(QuotaPreCreate(kVol, kUid, 8192ull, kBs, 10ull, &res), QuotaStatus::EdquotHard);
    EXPECT_FALSE(res.active);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 3ull);
    EXPECT_EQ(e.inodes_used, 2ull);

    // 4. Unlink file B releases 3 blocks + 1 inode; unlink file A releases 0 blocks + 1 inode.
    EXPECT_EQ(QuotaOnUnlink(kVol, kUid, 12288ull, kBs), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0ull);
    EXPECT_EQ(e.inodes_used, 1ull);

    EXPECT_EQ(QuotaOnUnlink(kVol, kUid, 0ull, kBs), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUid, &e), QuotaStatus::Ok);
    EXPECT_EQ(e.blocks_used, 0ull);
    EXPECT_EQ(e.inodes_used, 0ull);

    // Extra unlink blocked by underflow guard.
    EXPECT_EQ(QuotaOnUnlink(kVol, kUid, 0ull, kBs), QuotaStatus::UnderflowBlocked);
}

void TestOnChownTransfer()
{
    ResetBoth();
    constexpr u32 kVol = 4u;
    constexpr u32 kBs = 4096u;
    constexpr u32 kUidA = 2000u;
    constexpr u32 kUidB = 2001u;
    constexpr u32 kUidC = 2002u;

    EXPECT_EQ(QuotaInitVolume(kVol, 100ull, 20ull, 50ull, 50ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(kVol, kUidA, 10ull, 20ull, 5ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(kVol, kUidB, 10ull, 10ull, 5ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(kVol, kUidC, 2ull, 2ull, 5ull, 10ull), QuotaStatus::Ok);

    // Create a 16384 B (4 blocks, 1 inode) file owned by kUidA.
    QuotaReservation res{};
    EXPECT_EQ(QuotaPreCreate(kVol, kUidA, 16384ull, kBs, 10ull, &res), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCommitCreate(&res), QuotaStatus::Ok);

    // Fail-closed transfer to kUidC (hard block limit = 2 < 4): kUidA keeps full ownership.
    EXPECT_EQ(QuotaOnChown(kVol, kUidA, kUidC, 16384ull, kBs, 20ull), QuotaStatus::EdquotHard);
    QuotaEntry ea{};
    QuotaEntry eb{};
    QuotaEntry ec{};
    EXPECT_EQ(QuotaQuery(kVol, kUidA, &ea), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUidC, &ec), QuotaStatus::Ok);
    EXPECT_EQ(ea.blocks_used, 4ull);
    EXPECT_EQ(ea.inodes_used, 1ull);
    EXPECT_EQ(ec.blocks_used, 0ull);
    EXPECT_EQ(ec.inodes_used, 0ull);

    // Same-UID chown is a no-op.
    EXPECT_EQ(QuotaOnChown(kVol, kUidA, kUidA, 16384ull, kBs, 20ull), QuotaStatus::Ok);

    // Successful transfer to kUidB.
    EXPECT_EQ(QuotaOnChown(kVol, kUidA, kUidB, 16384ull, kBs, 30ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUidA, &ea), QuotaStatus::Ok);
    EXPECT_EQ(QuotaQuery(kVol, kUidB, &eb), QuotaStatus::Ok);
    EXPECT_EQ(ea.blocks_used, 0ull);
    EXPECT_EQ(ea.inodes_used, 0ull);
    EXPECT_EQ(eb.blocks_used, 4ull);
    EXPECT_EQ(eb.inodes_used, 1ull);

    // Volume totals stay invariant across chown.
    QuotaVolume vol{};
    EXPECT_EQ(QuotaQueryVolume(kVol, &vol), QuotaStatus::Ok);
    EXPECT_EQ(vol.used_blocks, 4ull);
    EXPECT_EQ(vol.used_inodes, 1ull);

    // Underflow check when transferring more bytes than source holds.
    EXPECT_EQ(QuotaOnChown(kVol, kUidB, kUidA, 32768ull, kBs, 40ull), QuotaStatus::UnderflowBlocked);
}

void TestCliFormatReportAndVolumeSummary()
{
    ResetBoth();
    constexpr u32 kVol = 5u;
    constexpr u32 kUid = 3000u;

    EXPECT_EQ(QuotaInitVolume(kVol, 200ull, 40ull, 60ull, 60ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::DuetFs, 7u, kVol, 4096u, true, "/duetfs"), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(kVol, kUid, 10ull, 15ull, 4ull, 8ull), QuotaStatus::Ok);

    char buf[512];

    // 1. Healthy usage below soft limit -> OK.
    EXPECT_EQ(QuotaCharge(kVol, kUid, 6ull, 2ull, 100ull), QuotaStatus::Ok);
    u32 len = QuotaFormatReport(kVol, kUid, false, buf, static_cast<u32>(sizeof(buf)), 100ull);
    EXPECT_TRUE(len > 0u);
    std::string rep_ok(buf);
    EXPECT_TRUE(rep_ok.find("Filesystem") != std::string::npos);
    EXPECT_TRUE(rep_ok.find("blocks") != std::string::npos);
    EXPECT_TRUE(rep_ok.find("soft") != std::string::npos);
    EXPECT_TRUE(rep_ok.find("hard") != std::string::npos);
    EXPECT_TRUE(rep_ok.find("grace") != std::string::npos);
    EXPECT_TRUE(rep_ok.find("inodes") != std::string::npos);
    EXPECT_TRUE(rep_ok.find("/duetfs 6 10 15 - 2 4 8 - OK") != std::string::npos);
    EXPECT_TRUE(rep_ok.find("volume=") == std::string::npos); // non-verbose omits footer

    // 2. Cross soft limit (6 -> 12 blocks at tick 100, deadline = 160). At tick 130 -> 30t left, [OVER_SOFT].
    EXPECT_EQ(QuotaCharge(kVol, kUid, 6ull, 0ull, 100ull), QuotaStatus::Ok);
    len = QuotaFormatReport(kVol, kUid, true, buf, static_cast<u32>(sizeof(buf)), 130ull);
    EXPECT_TRUE(len > 0u);
    std::string rep_soft(buf);
    EXPECT_TRUE(rep_soft.find("/duetfs 12 10 15 30t 2 4 8 - [OVER_SOFT]") != std::string::npos);
    EXPECT_TRUE(rep_soft.find("[GRACE_EXPIRED]") == std::string::npos);
    EXPECT_TRUE(rep_soft.find("[HARD_AT_LIMIT]") == std::string::npos);
    EXPECT_TRUE(
        rep_soft.find("volume=5 backend=duetfs block_size=4096 enforced=yes vol_blocks=12/200 vol_inodes=2/40") !=
        std::string::npos);

    // 3. Reach hard limit (12 -> 15 blocks at tick 140) and inspect at tick 160 -> all three tags!
    EXPECT_EQ(QuotaCharge(kVol, kUid, 3ull, 0ull, 140ull), QuotaStatus::Ok);
    len = QuotaFormatReport(kVol, kUid, true, buf, static_cast<u32>(sizeof(buf)), 160ull);
    EXPECT_TRUE(len > 0u);
    std::string rep_all(buf);
    EXPECT_TRUE(rep_all.find("/duetfs 15 10 15 expired 2 4 8 - [OVER_SOFT] [GRACE_EXPIRED] [HARD_AT_LIMIT]") !=
                std::string::npos);

    // 4. Volume summary formatting.
    len = QuotaFormatVolumeSummary(kVol, buf, static_cast<u32>(sizeof(buf)));
    EXPECT_TRUE(len > 0u);
    std::string summary(buf);
    EXPECT_TRUE(summary.find("Filesystem=/duetfs volume=5 backend=duetfs block_size=4096 enforced=yes "
                             "blocks=15/200 inodes=2/40 grace=60/60") != std::string::npos);

    // 5. Boundary buffer sizes & invalid inputs never overflow.
    EXPECT_EQ(QuotaFormatReport(kVol, kUid, true, nullptr, 64u, 160ull), 0u);
    EXPECT_EQ(QuotaFormatReport(kVol, kUid, true, buf, 0u, 160ull), 0u);
    EXPECT_EQ(QuotaFormatReport(999u, kUid, true, buf, static_cast<u32>(sizeof(buf)), 160ull), 0u);

    char tiny[12];
    std::memset(tiny, 'X', sizeof(tiny));
    const u32 tiny_len = QuotaFormatReport(kVol, kUid, true, tiny, static_cast<u32>(sizeof(tiny)), 160ull);
    EXPECT_EQ(tiny_len, 11u);
    EXPECT_EQ(tiny[11], '\0');

    char one[1];
    one[0] = 'Z';
    EXPECT_EQ(QuotaFormatVolumeSummary(kVol, one, 1u), 0u);
    EXPECT_EQ(one[0], '\0');
}

void TestOverflowAndErrnoMapping()
{
    ResetBoth();

    // Overflow-safe QuotaBytesToBlocks across extreme values.
    EXPECT_EQ(QuotaBytesToBlocks(0ull, 4096u), 0ull);
    EXPECT_EQ(QuotaBytesToBlocks(1ull, 4096u), 1ull);
    EXPECT_EQ(QuotaBytesToBlocks(4095ull, 4096u), 1ull);
    EXPECT_EQ(QuotaBytesToBlocks(4096ull, 4096u), 1ull);
    EXPECT_EQ(QuotaBytesToBlocks(4097ull, 4096u), 2ull);
    EXPECT_EQ(QuotaBytesToBlocks(kMaxU64, 1u), kMaxU64);
    EXPECT_EQ(QuotaBytesToBlocks(kMaxU64, 2u), 0x8000000000000000ull);
    EXPECT_EQ(QuotaBytesToBlocks(kMaxU64, 512u), 0x0080000000000000ull);
    EXPECT_EQ(QuotaBytesToBlocks(kMaxU64, 4096u), 0x0010000000000000ull);
    EXPECT_EQ(QuotaBytesToBlocks(kMaxU64, kMaxU32), 0x0000000100000001ull);
    EXPECT_EQ(QuotaBytesToBlocks(kMaxU64, 0u), 0ull);

    // Errno mapping checks.
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::Ok), 0);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::NotTracked), kQuotaErrNoEnt);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::EdquotHard), kQuotaErrDquot);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::EdquotGraceExpired), kQuotaErrDquot);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::Enospc), kQuotaErrNoSpc);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::InvalidArg), kQuotaErrInval);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::TableFull), kQuotaErrNoMem);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::UnderflowBlocked), kQuotaErrRange);
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::EdquotHard), static_cast<i64>(-122));
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::Enospc), static_cast<i64>(-28));
    EXPECT_EQ(QuotaMapStatusToErr(QuotaStatus::InvalidArg), static_cast<i64>(-22));

    // Chokepoint overflow edges with UINT64_MAX.
    constexpr u32 kVol = 6u;
    constexpr u32 kUid = 4000u;
    EXPECT_EQ(QuotaInitVolume(kVol, 1000ull, 100ull, 50ull, 50ull), QuotaStatus::Ok);

    QuotaReservation res{};
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 0ull, kMaxU64, 1u, 10ull, &res), QuotaStatus::Enospc);
    EXPECT_FALSE(res.active);
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, 4096ull, kMaxU64, 4096u, 10ull, &res), QuotaStatus::Enospc);
    EXPECT_FALSE(res.active);

    // Same UINT64_MAX size or shrink from UINT64_MAX -> zero delta, never overflows or charges.
    EXPECT_EQ(QuotaPreWrite(kVol, kUid, kMaxU64, kMaxU64, 4096u, 10ull, &res), QuotaStatus::Ok);
    EXPECT_TRUE(res.active);
    EXPECT_EQ(res.reserved_blocks, 0ull);
    EXPECT_EQ(QuotaAbortWrite(&res), QuotaStatus::Ok);

    EXPECT_EQ(QuotaPreWrite(kVol, kUid, kMaxU64, 4096ull, 4096u, 10ull, &res), QuotaStatus::Ok);
    EXPECT_TRUE(res.active);
    EXPECT_EQ(res.reserved_blocks, 0ull);
    EXPECT_EQ(QuotaAbortWrite(&res), QuotaStatus::Ok);

    // Pre-create with UINT64_MAX bytes fails cleanly with zero inode leak.
    EXPECT_EQ(QuotaPreCreate(kVol, kUid, kMaxU64, 1u, 10ull, &res), QuotaStatus::Enospc);
    EXPECT_FALSE(res.active);
    QuotaVolume vol{};
    EXPECT_EQ(QuotaQueryVolume(kVol, &vol), QuotaStatus::Ok);
    EXPECT_EQ(vol.used_blocks, 0ull);
    EXPECT_EQ(vol.used_inodes, 0ull);

    // Unlink and chown with UINT64_MAX reject underflow cleanly.
    EXPECT_EQ(QuotaOnUnlink(kVol, kUid, kMaxU64, 1u), QuotaStatus::UnderflowBlocked);
    EXPECT_EQ(QuotaOnChown(kVol, kUid, kUid + 1u, kMaxU64, 1u, 10ull), QuotaStatus::UnderflowBlocked);
}

void TestBridgeSelfTestIsolationAndPass()
{
    ResetBoth();

    // Seed an unrelated active volume + bridge mount to prove QuotaBridgeSelfTest isolates cleanly.
    EXPECT_EQ(QuotaInitVolume(77u, 500ull, 50ull, 10ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaBridgeRegisterMount(VfsBackend::Fat32, 3u, 77u, 512u, true, "/disk/3"), QuotaStatus::Ok);
    EXPECT_EQ(QuotaSetLimit(77u, 555u, 20ull, 40ull, 5ull, 10ull), QuotaStatus::Ok);
    EXPECT_EQ(QuotaCharge(77u, 555u, 9ull, 2ull, 1ull), QuotaStatus::Ok);

    const u32 vols_before = QuotaVolumeCount();
    const u32 entries_before = QuotaEntryCount();
    const u32 mounts_before = QuotaBridgeMountCount();

    g_crypto_serial.clear();
    QuotaBridgeSelfTest();

    EXPECT_TRUE(g_crypto_serial.find("[quota-bridge-selftest] PASS (") != std::string::npos);
    EXPECT_TRUE(g_crypto_serial.find("FAIL") == std::string::npos);
    EXPECT_EQ(QuotaVolumeCount(), vols_before);
    EXPECT_EQ(QuotaEntryCount(), entries_before);
    EXPECT_EQ(QuotaBridgeMountCount(), mounts_before);

    QuotaEntry preserved{};
    EXPECT_EQ(QuotaQuery(77u, 555u, &preserved), QuotaStatus::Ok);
    EXPECT_EQ(preserved.blocks_used, 9ull);
    EXPECT_EQ(preserved.inodes_used, 2ull);
    EXPECT_EQ(QuotaBridgeLookupVolumeId(VfsBackend::Fat32, 3u), 77u);
}

} // namespace

int main()
{
    TestMountBindingRegistry();
    TestPreWriteCommitAbortAndUnenforced();
    TestShrinkAndTruncateRelease();
    TestPreCreateCommitAbortAndUnlink();
    TestOnChownTransfer();
    TestCliFormatReportAndVolumeSummary();
    TestOverflowAndErrnoMapping();
    TestBridgeSelfTestIsolationAndPass();
    return duetos_host_test::finish_main("quota_bridge_wave21");
}

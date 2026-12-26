// Hosted coverage for kernel/drivers/storage/owned_write_registry.h.
//
// Exercises the exact allow-list containment, straddle rejection,
// overflow rejection, deduplication, wildcard matching, and Deny-mode
// refusal logic used by the kernel block-layer write chokepoint.

#include "drivers/storage/owned_write_registry.h"
#include "host_test_helper.h"

using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::drivers::storage::kMaxOwnedRegions;
using duetos::drivers::storage::kOwnedWildcardHandle;
using duetos::drivers::storage::OwnedWriteRegistry;
using duetos::drivers::storage::OwnedWriteVerdict;

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

int main()
{
    constexpr u32 kDisk = 3u;
    constexpr u32 kOtherDisk = 4u;
    constexpr u32 kPart = 9u;
    constexpr u8 kModeOff = 0u;
    constexpr u8 kModeAdvisory = 1u;
    constexpr u8 kModeDeny = 2u;

    // ---- Empty registry rejects everything.
    {
        OwnedWriteRegistry reg{};
        EXPECT_FALSE(reg.IsOwned(kDisk, 0, 1));
        EXPECT_FALSE(reg.IsOwned(kDisk, 100, 10));
        reg.mode = kModeOff;
        EXPECT_EQ(reg.CheckWrite(kDisk, 0, 1), OwnedWriteVerdict::Allowed); // Off mode
        reg.mode = kModeAdvisory;
        EXPECT_EQ(reg.CheckWrite(kDisk, 0, 1), OwnedWriteVerdict::AdvisoryUnowned);
        EXPECT_EQ(static_cast<u64>(reg.deny_count), 0ull);
        reg.mode = kModeDeny;
        EXPECT_EQ(reg.CheckWrite(kDisk, 0, 1), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(static_cast<u64>(reg.deny_count), 1ull);
    }

    // ---- Exact containment, interior, boundaries, straddles, and wrong handle.
    {
        OwnedWriteRegistry reg{};
        EXPECT_TRUE(reg.Add(kDisk, 100, 50, "fat32-system")); // owns [100, 150)

        // Exact & interior hits.
        EXPECT_TRUE(reg.IsOwned(kDisk, 100, 50));
        EXPECT_TRUE(reg.IsOwned(kDisk, 100, 1));
        EXPECT_TRUE(reg.IsOwned(kDisk, 149, 1));
        EXPECT_TRUE(reg.IsOwned(kDisk, 120, 10));

        // Adjacent misses (off-by-one below and above).
        EXPECT_FALSE(reg.IsOwned(kDisk, 99, 1));
        EXPECT_FALSE(reg.IsOwned(kDisk, 150, 1));

        // Straddles (low, high, and enclosing superset) MUST be rejected.
        EXPECT_FALSE(reg.IsOwned(kDisk, 99, 2));
        EXPECT_FALSE(reg.IsOwned(kDisk, 90, 20));
        EXPECT_FALSE(reg.IsOwned(kDisk, 149, 2));
        EXPECT_FALSE(reg.IsOwned(kDisk, 145, 20));
        EXPECT_FALSE(reg.IsOwned(kDisk, 50, 200));

        // Wrong handle MUST be rejected even for the exact LBA range.
        EXPECT_FALSE(reg.IsOwned(kOtherDisk, 100, 50));
        EXPECT_FALSE(reg.IsOwned(kOtherDisk, 120, 10));

        // Deny-mode enforces containment and counts only denied writes.
        reg.mode = kModeDeny;
        EXPECT_EQ(reg.CheckWrite(kDisk, 100, 50), OwnedWriteVerdict::Allowed);
        EXPECT_EQ(static_cast<u64>(reg.deny_count), 0ull);
        EXPECT_EQ(reg.CheckWrite(kDisk, 99, 2), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kDisk, 149, 2), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kOtherDisk, 120, 10), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(static_cast<u64>(reg.deny_count), 3ull);
    }

    // ---- Zero-length and u64-overflow inputs fail closed.
    {
        OwnedWriteRegistry reg{};
        EXPECT_FALSE(reg.Add(kDisk, 100, 0, "empty"));
        EXPECT_FALSE(reg.Add(kDisk, ~0ULL - 5, 10, "wrap-add"));
        EXPECT_EQ(reg.region_count, 0ull);

        EXPECT_TRUE(reg.Add(kDisk, 0, 1000, "low-region"));
        EXPECT_FALSE(reg.IsOwned(kDisk, 10, 0));
        // lba + count would wrap u64 past 0 into [0, 1000) without overflow guard!
        EXPECT_FALSE(reg.IsOwned(kDisk, ~0ULL, 1));
        EXPECT_FALSE(reg.IsOwned(kDisk, ~0ULL - 4, 10));
        EXPECT_FALSE(reg.IsOwned(kDisk, ~0ULL - 10, 500));

        // Exact non-overflowing top-of-u64 region works cleanly.
        EXPECT_TRUE(reg.Add(kOtherDisk, ~0ULL - 10, 10, "top-edge"));
        EXPECT_TRUE(reg.IsOwned(kOtherDisk, ~0ULL - 10, 10));
        EXPECT_FALSE(reg.IsOwned(kOtherDisk, ~0ULL - 10, 11));
    }

    // ---- Partition + parent dual registration (installer / FAT32 / crash-dump shape).
    {
        OwnedWriteRegistry reg{};
        // Simulate a crash-dump partition [2048, 2048 + 8192) on kDisk exposed as kPart [0, 8192).
        EXPECT_TRUE(reg.Add(kPart, 0, 8192, "gpt-crashdump"));
        EXPECT_TRUE(reg.Add(kDisk, 2048, 8192, "gpt-crashdump"));

        reg.mode = kModeDeny;
        // Partition-facing write succeeds, parent-translated write succeeds.
        EXPECT_EQ(reg.CheckWrite(kPart, 0, 8), OwnedWriteVerdict::Allowed);
        EXPECT_EQ(reg.CheckWrite(kDisk, 2048, 8), OwnedWriteVerdict::Allowed);
        // Primary GPT (LBA 0..33) and backup GPT past 2048+8192 on parent stay denied!
        EXPECT_EQ(reg.CheckWrite(kDisk, 0, 1), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kDisk, 1, 1), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kDisk, 2048 + 8192, 1), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kDisk, 2048 + 8190, 4), OwnedWriteVerdict::DeniedUnowned);
    }

    // ---- Wildcard handle + rollback.
    {
        OwnedWriteRegistry reg{};
        EXPECT_TRUE(reg.Add(kDisk, 10, 20, "prod"));
        const u64 snap = reg.next_serial;
        EXPECT_TRUE(reg.Add(kOwnedWildcardHandle, 0, 1000, "any"));
        EXPECT_TRUE(reg.IsOwned(kOtherDisk, 500, 10));
        reg.Rollback(snap, kOwnedWildcardHandle);
        EXPECT_EQ(reg.region_count, 1ull);
        EXPECT_FALSE(reg.IsOwned(kOtherDisk, 500, 10));
        EXPECT_TRUE(reg.IsOwned(kDisk, 10, 20));
    }

    // ---- Deduplication prevents installer + post-format probe from exhausting slots.
    {
        OwnedWriteRegistry reg{};
        EXPECT_TRUE(reg.Add(kDisk, 0, 100000, "installer-target"));
        EXPECT_EQ(reg.region_count, 1ull);
        EXPECT_TRUE(reg.Add(kDisk, 0, 100000, "fat32-system"));
        EXPECT_EQ(reg.region_count, 1ull);
        EXPECT_TRUE(reg.Add(kDisk, 34, 65536, "sub-partition"));
        EXPECT_EQ(reg.region_count, 1ull);
    }

    // ---- Capacity ceiling fails closed without out-of-bounds writes.
    {
        OwnedWriteRegistry reg{};
        for (u64 i = 0; i < kMaxOwnedRegions; ++i)
        {
            EXPECT_TRUE(reg.Add(static_cast<u32>(i + 100u), 0, 16, "slot"));
        }
        EXPECT_EQ(reg.region_count, kMaxOwnedRegions);
        EXPECT_FALSE(reg.Add(999u, 0, 16, "overflow"));
        EXPECT_EQ(reg.region_count, kMaxOwnedRegions);
        EXPECT_FALSE(reg.IsOwned(999u, 0, 16));
    }

    // ---- Installer-style multi-region snapshot & rollback on failure.
    {
        OwnedWriteRegistry reg{};
        reg.mode = kModeDeny;
        constexpr u32 kPreExisting = 1u;
        constexpr u32 kTargetDisk = 10u;
        constexpr u32 kEspPart = 11u;
        constexpr u32 kSysPart = 12u;
        constexpr u32 kCrashPart = 13u;

        EXPECT_TRUE(reg.Add(kPreExisting, 0, 2048, "boot-ram"));
        const u64 snap = reg.next_serial;

        // Speculative installer registrations (whole disk + 3 partitions).
        EXPECT_TRUE(reg.Add(kTargetDisk, 0, 204800, "installer-target"));
        EXPECT_TRUE(reg.Add(kEspPart, 0, 65536, "installer-esp"));
        EXPECT_TRUE(reg.Add(kSysPart, 0, 100000, "installer-system"));
        EXPECT_TRUE(reg.Add(kCrashPart, 0, 32768, "installer-crashdump"));
        EXPECT_EQ(reg.CheckWrite(kTargetDisk, 0, 1), OwnedWriteVerdict::Allowed);
        EXPECT_EQ(reg.CheckWrite(kEspPart, 0, 1), OwnedWriteVerdict::Allowed);

        // Simulated Install() failure: roll back to snapshot.
        reg.Rollback(snap, kOwnedWildcardHandle);
        EXPECT_EQ(reg.region_count, 1ull);
        // Pre-existing region remains intact; all speculative regions are denied.
        EXPECT_EQ(reg.CheckWrite(kPreExisting, 0, 1), OwnedWriteVerdict::Allowed);
        EXPECT_EQ(reg.CheckWrite(kTargetDisk, 0, 1), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kEspPart, 0, 1), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kSysPart, 0, 1), OwnedWriteVerdict::DeniedUnowned);
        EXPECT_EQ(reg.CheckWrite(kCrashPart, 0, 1), OwnedWriteVerdict::DeniedUnowned);
        // Nothing registered since the mark: a no-op.
        reg.Rollback(reg.next_serial, kOwnedWildcardHandle);
        EXPECT_EQ(reg.region_count, 1ull);
        EXPECT_TRUE(reg.IsOwned(kPreExisting, 0, 2048));
    }

    // ---- A region in a reused slot is rolled back; one of another device, one
    // that is older, and one that covered the new region already all stay.
    {
        OwnedWriteRegistry reg{};
        EXPECT_TRUE(reg.Add(kPart, 0, 16, "unplugged"));
        EXPECT_TRUE(reg.Add(kDisk, 100, 50, "older"));
        EXPECT_EQ(reg.InvalidateHandle(kPart), 1ull);
        const u64 snap = reg.next_serial;
        EXPECT_TRUE(reg.Add(kDisk, 0, 1000, "installer-target")); // takes slot 0
        EXPECT_TRUE(reg.Add(kOtherDisk, 0, 16, "plugged in meanwhile"));
        EXPECT_TRUE(reg.Add(kDisk, 110, 10, "covered"));
        EXPECT_EQ(reg.region_count, 3ull);
        reg.Rollback(snap, kDisk);
        EXPECT_FALSE(reg.IsOwned(kDisk, 0, 1));
        EXPECT_TRUE(reg.IsOwned(kDisk, 100, 50));
        EXPECT_TRUE(reg.IsOwned(kOtherDisk, 0, 16));
    }

    return duetos_host_test::finish_main("owned_write_registry");
}

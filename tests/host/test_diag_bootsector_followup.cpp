// SPDX-License-Identifier: MIT
//
// Behavioral host regression test for FL-bootsector-slot-reuse-followup:
//   1. CaptureMissingDiskBaselines (verbatim from kernel/diag/runtime_checker.cpp)
//      samples BlockDeviceGeneration(i) BEFORE IsPartition / IsRamBacked / IsAlive /
//      SectorSize and re-checks it afterwards so a concurrent hotplug swap cannot
//      pair an old occupant's attributes with a replacement occupant's generation.
//   2. attack_sim.cpp (verbatim g_attack_scratch + IsBootSectorTarget +
//      PrecheckBootSector + AttackBootSector + RestoreBootSector) widens
//      g_attack_scratch to 4096 bytes while keeping 512-byte target selection so a
//      hypothetical mid-call 512B -> 4Kn swap cannot overflow the scratch buffer.

#include "host_test_helper.h"

#include "util/types.h"

#include <cstring>
#include <vector>

namespace duetos::drivers::storage
{

enum class WriteGuardMode : u8
{
    Off = 0,
    Advisory = 1,
    Deny = 2,
};

struct MockSlot
{
    bool alive = false;
    bool is_partition = false;
    bool is_ram = false;
    u32 sector_size = 512;
    u32 gen = 0;
    std::vector<u8> media;
};

struct MockBlockState
{
    MockSlot slots[32];
    u32 count = 1;
    WriteGuardMode guard_mode = WriteGuardMode::Off;

    enum class SwapAt : u8
    {
        None = 0,
        OnIsRamBacked,
        OnSectorSize,
        OnRead4K,
    };
    SwapAt swap_at = SwapAt::None;
    u32 swap_skip = 0;
    bool swap_fired = false;
    MockSlot swap_target{};

    u32 reads = 0;
    u32 writes = 0;
    u32 guard_rules_added = 0;
    u32 promote_calls = 0;
    u32 last_read_bytes = 0;
};

MockBlockState g_blk{};

void MaybeSwap(MockBlockState::SwapAt where, u32 h)
{
    if (h == 0u && !g_blk.swap_fired && g_blk.swap_at == where)
    {
        if (g_blk.swap_skip > 0u)
        {
            --g_blk.swap_skip;
            return;
        }
        g_blk.swap_fired = true;
        g_blk.slots[0] = g_blk.swap_target;
    }
}

u64 InstallGrantHashBytes(const u8* p, u32 len)
{
    u64 h = 14695981039346656037ULL;
    for (u32 i = 0; i < len; ++i)
    {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

u32 BlockDeviceCount()
{
    return g_blk.count;
}

bool BlockDeviceIsPartition(u32 h)
{
    return (h < 32u) ? g_blk.slots[h].is_partition : false;
}

bool BlockDeviceIsRamBacked(u32 h)
{
    MaybeSwap(MockBlockState::SwapAt::OnIsRamBacked, h);
    return (h < 32u) ? g_blk.slots[h].is_ram : false;
}

bool BlockDeviceIsAlive(u32 h)
{
    return (h < 32u) ? g_blk.slots[h].alive : false;
}

u32 BlockDeviceSectorSize(u32 h)
{
    MaybeSwap(MockBlockState::SwapAt::OnSectorSize, h);
    return (h < 32u) ? g_blk.slots[h].sector_size : 0u;
}

u32 BlockDeviceGeneration(u32 h)
{
    return (h < 32u) ? g_blk.slots[h].gen : 0u;
}

i32 BlockDeviceRead(u32 h, u64 lba, u32 count, void* buf)
{
    ++g_blk.reads;
    MaybeSwap(MockBlockState::SwapAt::OnRead4K, h);
    if (h >= 32u || !g_blk.slots[h].alive)
        return -1;
    const u32 ss = g_blk.slots[h].sector_size;
    const u64 bytes = static_cast<u64>(count) * ss;
    g_blk.last_read_bytes = static_cast<u32>(bytes);
    if (lba * ss + bytes > g_blk.slots[h].media.size())
        return -1;
    std::memcpy(buf, g_blk.slots[h].media.data() + lba * ss, static_cast<size_t>(bytes));
    return 0;
}

i32 BlockDeviceWrite(u32 h, u64 lba, u32 count, const void* buf)
{
    ++g_blk.writes;
    if (h >= 32u || !g_blk.slots[h].alive)
        return -1;
    if (g_blk.guard_mode == WriteGuardMode::Deny && lba < 2u)
        return -13;
    const u32 ss = g_blk.slots[h].sector_size;
    const u64 bytes = static_cast<u64>(count) * ss;
    if (lba * ss + bytes > g_blk.slots[h].media.size())
        return -1;
    std::memcpy(g_blk.slots[h].media.data() + lba * ss, buf, static_cast<size_t>(bytes));
    return 0;
}

bool BlockWriteGuardAddRuleForGeneration(u32 h, u32 expected_gen, u64, u64, const char*)
{
    if (h >= 32u || !g_blk.slots[h].alive || g_blk.slots[h].gen != expected_gen)
        return false;
    ++g_blk.guard_rules_added;
    return true;
}

bool BlockWriteGuardPromoteOffToAdvisory()
{
    ++g_blk.promote_calls;
    if (g_blk.guard_mode == WriteGuardMode::Off)
        g_blk.guard_mode = WriteGuardMode::Advisory;
    return true;
}

WriteGuardMode BlockWriteGuardMode()
{
    return g_blk.guard_mode;
}

void BlockWriteGuardSetMode(WriteGuardMode m)
{
    g_blk.guard_mode = m;
}

} // namespace duetos::drivers::storage

namespace duetos::core
{

namespace
{

constexpr u64 kMaxBlockDevicesForHealth = 32;
constinit u64 g_baseline_disk_hash[kMaxBlockDevicesForHealth][2] = {};
constinit bool g_baseline_disk_valid[kMaxBlockDevicesForHealth][2] = {};
constinit bool g_baseline_disk_attempted[kMaxBlockDevicesForHealth][2] = {};
constinit u32 g_baseline_disk_gen[kMaxBlockDevicesForHealth] = {};
alignas(16) constinit u8 g_health_scratch[4096] = {};

#include "dbf_hash_sector.inc"
#include "dbf_capture_missing_disk_baselines.inc"

void ResetBaselineState()
{
    std::memset(g_baseline_disk_hash, 0, sizeof(g_baseline_disk_hash));
    std::memset(g_baseline_disk_valid, 0, sizeof(g_baseline_disk_valid));
    std::memset(g_baseline_disk_attempted, 0, sizeof(g_baseline_disk_attempted));
    std::memset(g_baseline_disk_gen, 0, sizeof(g_baseline_disk_gen));
}

} // namespace

void RuntimeCheckerCaptureMissingDiskBaselines()
{
    CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/false);
}

} // namespace duetos::core

namespace duetos::security
{

namespace
{

#include "dbf_attack_scratch.inc"
#include "dbf_attack_bootsector_block.inc"

void ResetAttackState()
{
    g_boot_dev = 0xFFFFFFFFu;
    g_boot_dev_gen = 0;
    g_boot_saved_byte = 0;
    std::memset(g_attack_scratch, 0, sizeof(g_attack_scratch));
}

} // namespace

} // namespace duetos::security

namespace
{

using namespace duetos;
using namespace duetos::drivers::storage;

MockSlot MakeDisk(u32 gen, u32 sector_size, u8 fill, bool is_ram = false, bool is_part = false)
{
    MockSlot s{};
    s.alive = true;
    s.is_ram = is_ram;
    s.is_partition = is_part;
    s.sector_size = sector_size;
    s.gen = gen;
    s.media.assign(4u * sector_size, fill);
    return s;
}

void TestCapturePreAndPostGenRecheck()
{
    // Case A: Slot 0 swaps from 512B real disk (gen=1) to 4Kn real disk (gen=2)
    // inside BlockDeviceSectorSize(0). Without sampling gen BEFORE the metadata
    // checks and re-checking AFTER, CaptureMissingDiskBaselines would pair
    // sector_size=512 with gen=2 and baseline/guard the 4Kn disk using 512B hashes.
    g_blk = MockBlockState{};
    duetos::core::ResetBaselineState();
    g_blk.slots[0] = MakeDisk(/*gen=*/1u, /*sector_size=*/512u, 0xA1);
    g_blk.swap_at = MockBlockState::SwapAt::OnSectorSize;
    g_blk.swap_target = MakeDisk(/*gen=*/2u, /*sector_size=*/4096u, 0xB2);

    duetos::core::CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/false);
    EXPECT_TRUE(g_blk.swap_fired);
    EXPECT_EQ(g_blk.reads, 0u);
    EXPECT_EQ(g_blk.guard_rules_added, 0u);
    EXPECT_FALSE(duetos::core::g_baseline_disk_valid[0][0]);
    EXPECT_FALSE(duetos::core::g_baseline_disk_valid[0][1]);
    EXPECT_EQ(duetos::core::g_baseline_disk_gen[0], 0u);

    // Case B: Slot 0 swaps from real disk (gen=1) to RAM disk (gen=2) inside
    // BlockDeviceIsRamBacked(0) (which returns the post-swap `true` or suppose a
    // reverse swap RAM->real happens): verify a swap during IsRamBacked (real->real
    // with gen=2) is ALSO rejected by the post-metadata gen re-check!
    g_blk = MockBlockState{};
    duetos::core::ResetBaselineState();
    g_blk.slots[0] = MakeDisk(/*gen=*/1u, /*sector_size=*/512u, 0xC3);
    g_blk.swap_at = MockBlockState::SwapAt::OnIsRamBacked;
    g_blk.swap_target = MakeDisk(/*gen=*/2u, /*sector_size=*/512u, 0xD4);

    duetos::core::CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/false);
    EXPECT_TRUE(g_blk.swap_fired);
    EXPECT_EQ(g_blk.reads, 0u);
    EXPECT_EQ(g_blk.guard_rules_added, 0u);
    EXPECT_EQ(duetos::core::g_baseline_disk_gen[0], 0u);

    // Case C: Stable slot (gen=2 throughout) baselines cleanly on the next scan.
    g_blk.swap_at = MockBlockState::SwapAt::None;
    duetos::core::CaptureMissingDiskBaselines(/*ensure_advisory_mode=*/false);
    EXPECT_EQ(g_blk.reads, 2u);
    EXPECT_EQ(g_blk.guard_rules_added, 2u);
    EXPECT_TRUE(duetos::core::g_baseline_disk_valid[0][0]);
    EXPECT_TRUE(duetos::core::g_baseline_disk_valid[0][1]);
    EXPECT_EQ(duetos::core::g_baseline_disk_gen[0], 2u);
}

void TestAttackSimScratch4096And512Target()
{
    EXPECT_EQ(sizeof(duetos::security::g_attack_scratch), 4096u);

    // 1. Target selection keeps 512-byte whole disks even though scratch is 4096 bytes.
    g_blk = MockBlockState{};
    g_blk.count = 5;
    g_blk.slots[0] = MakeDisk(1u, 512u, 0x55);
    g_blk.slots[1] = MakeDisk(1u, 4096u, 0x66);
    g_blk.slots[2] = MakeDisk(1u, 512u, 0x77, /*is_ram=*/true);
    g_blk.slots[3] = MakeDisk(1u, 512u, 0x88, /*is_ram=*/false, /*is_part=*/true);
    g_blk.slots[4] = MockSlot{}; // dead
    EXPECT_TRUE(duetos::security::IsBootSectorTarget(0u));
    EXPECT_FALSE(duetos::security::IsBootSectorTarget(1u));
    EXPECT_FALSE(duetos::security::IsBootSectorTarget(2u));
    EXPECT_FALSE(duetos::security::IsBootSectorTarget(3u));
    EXPECT_FALSE(duetos::security::IsBootSectorTarget(4u));
    EXPECT_FALSE(duetos::security::IsBootSectorTarget(32u));

    // 2. Hypothetical 512B -> 4Kn swap INSIDE PrecheckBootSector's BlockDeviceRead:
    //    BlockDeviceRead writes all 4096 bytes into g_attack_scratch without ASan OOB.
    g_blk = MockBlockState{};
    g_blk.count = 1;
    g_blk.slots[0] = MakeDisk(1u, 512u, 0x12);
    g_blk.swap_at = MockBlockState::SwapAt::OnRead4K;
    g_blk.swap_target = MakeDisk(2u, 4096u, 0x34);
    EXPECT_TRUE(duetos::security::PrecheckBootSector());
    EXPECT_TRUE(g_blk.swap_fired);
    EXPECT_EQ(g_blk.last_read_bytes, 4096u);

    // 3. Hypothetical 512B -> 4Kn swap INSIDE AttackBootSector's BlockDeviceRead:
    //    4096-byte read does not overflow g_attack_scratch, and generation/sector-size
    //    re-checks abort without writing or recording g_boot_dev.
    g_blk = MockBlockState{};
    duetos::core::ResetBaselineState();
    duetos::security::ResetAttackState();
    g_blk.count = 1;
    g_blk.slots[0] = MakeDisk(1u, 512u, 0x42);
    // Pre-baseline slot 0 first so RuntimeCheckerCaptureMissingDiskBaselines doesn't trip the swap.
    duetos::core::CaptureMissingDiskBaselines(false);
    g_blk.reads = 0;
    g_blk.writes = 0;
    g_blk.swap_at = MockBlockState::SwapAt::OnRead4K;
    g_blk.swap_target = MakeDisk(2u, 4096u, 0x99);
    duetos::security::AttackBootSector();
    EXPECT_TRUE(g_blk.swap_fired);
    EXPECT_EQ(g_blk.last_read_bytes, 4096u);
    EXPECT_EQ(g_blk.writes, 0u);
    EXPECT_EQ(duetos::security::g_boot_dev, 0xFFFFFFFFu);

    // 4. Generation swap inside IsBootSectorTarget's BlockDeviceSectorSize aborts before read.
    g_blk = MockBlockState{};
    duetos::core::ResetBaselineState();
    duetos::security::ResetAttackState();
    g_blk.count = 1;
    g_blk.slots[0] = MakeDisk(1u, 512u, 0x42);
    duetos::core::CaptureMissingDiskBaselines(false);
    g_blk.reads = 0;
    g_blk.writes = 0;
    g_blk.swap_at = MockBlockState::SwapAt::OnSectorSize;
    g_blk.swap_skip = 1u; // skip the call inside RuntimeCheckerCaptureMissingDiskBaselines; fire in IsBootSectorTarget
    g_blk.swap_target = MakeDisk(2u, 512u, 0x99);
    duetos::security::AttackBootSector();
    EXPECT_TRUE(g_blk.swap_fired);
    EXPECT_EQ(g_blk.reads, 0u);
    EXPECT_EQ(g_blk.writes, 0u);
    EXPECT_EQ(duetos::security::g_boot_dev, 0xFFFFFFFFu);

    // 5. Normal 512B AttackBootSector + RestoreBootSector under Deny mode flips and restores byte 0.
    g_blk = MockBlockState{};
    duetos::core::ResetBaselineState();
    duetos::security::ResetAttackState();
    g_blk.count = 1;
    g_blk.slots[0] = MakeDisk(3u, 512u, 0x5A);
    g_blk.guard_mode = WriteGuardMode::Deny;
    duetos::security::AttackBootSector();
    EXPECT_EQ(duetos::security::g_boot_dev, 0u);
    EXPECT_EQ(duetos::security::g_boot_dev_gen, 3u);
    EXPECT_EQ(g_blk.slots[0].media[0], static_cast<u8>(~u8{0x5A}));
    EXPECT_EQ(g_blk.guard_mode, WriteGuardMode::Deny);
    duetos::security::RestoreBootSector();
    EXPECT_EQ(g_blk.slots[0].media[0], 0x5Au);
    EXPECT_EQ(g_blk.guard_mode, WriteGuardMode::Deny);
    EXPECT_EQ(duetos::security::g_boot_dev, 0xFFFFFFFFu);
}

} // namespace

int main()
{
    TestCapturePreAndPostGenRecheck();
    TestAttackSimScratch4096And512Target();
    return ::duetos_host_test::finish_main("diag_bootsector_followup");
}

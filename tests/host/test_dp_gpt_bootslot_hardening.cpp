// SPDX-License-Identifier: MIT
//
// Hosted regression tests for FIX-dp-storage-virtio GPT and boot_slot findings:
//   - gm:s23:03: GptProbe must reject non-power-of-two sector sizes (e.g. 513,
//     4095) instead of overflowing static u8 entries[16384].
//   - db:s23:01: GptFindCrashDumpRegion must validate the handle's live
//     generation (panic-safe, lock-free) and stop at the newest disk record
//     without falling through to an older disk's crash-dump partition.
//   - db:s23:02: reprobing an already-probed GPT handle must retire prior disk
//     records and unregister their live partition views so no duplicate live
//     views remain and repeated reprobes never exhaust kMaxDisks.
//   - gm:s21:02 (boot_slot.h/cpp scope): strict parsing (reject duplicate keys
//     and malformed values), anti-downgrade guard in BeginInstallWithEpoch, and
//     HMAC-SHA256 authenticated serialisation / parsing APIs.

#include "host_test_helper.h"

#include "core/boot_safety_policy.h"
#include "core/panic.h"
#include "drivers/storage/block.h"
#include "fs/boot_slot.h"
#include "fs/gpt.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "sync/spinlock.h"
#include "util/crc32.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return bytes ? std::malloc(static_cast<std::size_t>(bytes)) : nullptr;
}
void KFree(void* ptr)
{
    std::free(ptr);
}
bool TryVirtToPhys(uptr, PhysAddr*)
{
    return false;
}
bool DmaDeviceIsolated(const DmaDevice&)
{
    return false;
}
bool DmaRangeIsMapped(const DmaDevice&, PhysAddr, u64)
{
    return true;
}
core::Result<DmaBuffer> AllocDmaCoherent(DmaDevice&, u64, Zone)
{
    return core::Err{core::ErrorCode::OutOfMemory};
}
void FreeDmaCoherent(const DmaBuffer&) {}
} // namespace duetos::mm

namespace duetos::util
{
void SatLogClamp(const char*, u64, u64, void*) {}
} // namespace duetos::util

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::sched
{
u64 CurrentTaskId()
{
    return 1;
}
} // namespace duetos::sched

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

namespace duetos::core
{
[[noreturn]] void Panic(const char* sub, const char* msg)
{
    std::fprintf(stderr, "Panic(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
[[noreturn]] void PanicWithValue(const char* sub, const char* msg, u64)
{
    std::fprintf(stderr, "PanicWithValue(%s): %s\n", sub ? sub : "", msg ? msg : "");
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace
{
using namespace duetos;
using namespace duetos::drivers::storage;

struct FakeDisk
{
    u32 sector_size = 512u;
    std::vector<u8> media;
};

i32 FakeRead(void* cookie, u64 lba, u32 count, void* buf)
{
    auto* d = static_cast<FakeDisk*>(cookie);
    const u64 off = lba * d->sector_size;
    const u64 n = static_cast<u64>(count) * d->sector_size;
    if (off + n > d->media.size())
        return -1;
    std::memcpy(buf, d->media.data() + off, static_cast<std::size_t>(n));
    return 0;
}

i32 FakeWrite(void* cookie, u64 lba, u32 count, const void* buf)
{
    auto* d = static_cast<FakeDisk*>(cookie);
    const u64 off = lba * d->sector_size;
    const u64 n = static_cast<u64>(count) * d->sector_size;
    if (off + n > d->media.size())
        return -1;
    std::memcpy(d->media.data() + off, buf, static_cast<std::size_t>(n));
    return 0;
}

const BlockOps kFakeOps = {&FakeRead, &FakeWrite, nullptr, nullptr};

u32 LivePartitionsOf(u32 parent)
{
    u32 n = 0;
    for (u32 h = 0; h < BlockDeviceCount(); ++h)
    {
        if (!BlockDeviceIsAlive(h) || !BlockDeviceIsPartition(h))
            continue;
        u32 p = kBlockHandleInvalid;
        u64 first = 0;
        if (BlockDevicePartitionOf(h, &p, &first) && p == parent)
            ++n;
    }
    return n;
}

struct [[gnu::packed]] RawGptHeader
{
    u64 signature;
    u32 revision;
    u32 header_size;
    u32 header_crc32;
    u32 reserved;
    u64 my_lba;
    u64 alternate_lba;
    u64 first_usable_lba;
    u64 last_usable_lba;
    u8 disk_guid[16];
    u64 partition_entry_lba;
    u32 num_partition_entries;
    u32 partition_entry_size;
    u32 partition_entries_crc32;
};

// Craft a minimal valid PMBR + GPT header on a non-power-of-two sector_size
// device so GptProbe reaches the partition entry array read unless guarded.
void BuildOddSectorGptImage(FakeDisk* disk, u32 ss, u64 sectors)
{
    disk->sector_size = ss;
    disk->media.assign(static_cast<std::size_t>(sectors * ss), 0u);
    // Protective MBR at LBA 0.
    disk->media[446u + 4u] = 0xEEu;
    disk->media[510u] = 0x55u;
    disk->media[511u] = 0xAAu;

    const u64 array_sectors = (16384ULL + ss - 1ULL) / ss;
    RawGptHeader hdr{};
    hdr.signature = 0x5452415020494645ULL;
    hdr.revision = 0x00010000u;
    hdr.header_size = 92u;
    hdr.my_lba = 1u;
    hdr.alternate_lba = sectors - 1u;
    hdr.first_usable_lba = 2u + array_sectors;
    hdr.last_usable_lba = sectors - 2u - array_sectors;
    hdr.partition_entry_lba = 2u;
    hdr.num_partition_entries = 128u;
    hdr.partition_entry_size = 128u;
    std::vector<u8> zeros(16384u, 0u);
    hdr.partition_entries_crc32 = duetos::util::Crc32(zeros.data(), zeros.size());
    hdr.header_crc32 = 0u;
    hdr.header_crc32 = duetos::util::Crc32(reinterpret_cast<const u8*>(&hdr), sizeof(hdr));
    std::memcpy(disk->media.data() + ss, &hdr, sizeof(hdr));
}

// gm:s23:03: GptProbe must refuse non-power-of-two sector sizes (513 and 4095)
// cleanly rather than overflowing static u8 entries[16384] in .bss.
void TestGptProbeRejectsNonPowerOfTwoSectorSize()
{
    for (u32 bad_ss : {513u, 4095u})
    {
        FakeDisk disk;
        BuildOddSectorGptImage(&disk, bad_ss, 128u);

        BlockDesc d{};
        d.name = "oddss";
        d.ops = &kFakeOps;
        d.cookie = &disk;
        d.sector_size = bad_ss;
        d.sector_count = 128u;
        d.is_ram_backed = true;
        const u32 h = BlockDeviceRegister(d);
        EXPECT_NE(h, kBlockHandleInvalid);

        u32 idx = 99u;
        EXPECT_FALSE(fs::gpt::GptProbe(h, &idx));
        EXPECT_TRUE(BlockDeviceUnregister(h));
    }
}

// db:s23:01: GptFindCrashDumpRegion must match the handle's live generation
// and stop at the newest disk record (never falling through to a prior disk).
void TestGptCrashDumpLookupChecksLiveGenerationAndNoFallthrough()
{
    constexpr u64 kSectors = 1024u;
    FakeDisk disk_with_dump;
    disk_with_dump.sector_size = 512u;
    disk_with_dump.media.assign(kSectors * 512u, 0u);

    FakeDisk disk_without_dump;
    disk_without_dump.sector_size = 512u;
    disk_without_dump.media.assign(kSectors * 512u, 0u);

    BlockDesc da{};
    da.name = "dumpdisk_a";
    da.ops = &kFakeOps;
    da.cookie = &disk_with_dump;
    da.sector_size = 512u;
    da.sector_count = kSectors;
    da.is_ram_backed = true;

    const u32 h = BlockDeviceRegister(da);
    EXPECT_NE(h, kBlockHandleInvalid);

    static const u8 kU1[16] = {1, 2, 3, 4};
    static const u8 kDataType[16] = {9, 9, 9, 9};
    static const u8 kName[72] = {'D', 0, 'm', 0, 'p', 0};
    const fs::gpt::PartitionSpec dump_spec{fs::gpt::kDuetCrashDumpTypeGuid, kU1, 40u, 300u, 0u, kName};
    EXPECT_TRUE(fs::gpt::GptInitDisk(h, kSectors, kU1, &dump_spec, 1u));
    u32 idx_a = 0u;
    EXPECT_TRUE(fs::gpt::GptProbe(h, &idx_a));

    u64 first = 0u;
    u64 count = 0u;
    EXPECT_TRUE(fs::gpt::GptFindCrashDumpRegion(h, &first, &count));
    EXPECT_EQ(first, 40u);
    EXPECT_EQ(count, 261u);

    // Case 1: handle unregistered (detached) -> panic lookup MUST return false.
    EXPECT_TRUE(BlockDeviceUnregister(h));
    EXPECT_FALSE(fs::gpt::GptFindCrashDumpRegion(h, &first, &count));

    // Case 2: foreign replacement disk reattaches to same handle WITHOUT probing ->
    // stale generation must be rejected!
    BlockDesc db = da;
    db.name = "dumpdisk_b";
    db.cookie = &disk_without_dump;
    EXPECT_EQ(BlockDeviceReattach(h, db), h);
    EXPECT_FALSE(fs::gpt::GptFindCrashDumpRegion(h, &first, &count));

    // Case 3: replacement disk IS probed and has NO crash-dump partition ->
    // lookup must stop at the newest record and NEVER fall through to disk A!
    static const u8 kU2[16] = {5, 6, 7, 8};
    const fs::gpt::PartitionSpec data_spec{kDataType, kU2, 40u, 300u, 0u, kName};
    EXPECT_TRUE(fs::gpt::GptInitDisk(h, kSectors, kU2, &data_spec, 1u));
    u32 idx_b = 0u;
    EXPECT_TRUE(fs::gpt::GptProbe(h, &idx_b));
    EXPECT_FALSE(fs::gpt::GptFindCrashDumpRegion(h, &first, &count));

    EXPECT_TRUE(BlockDeviceUnregister(h));
}

// db:s23:02: reprobing the same live GPT handle must retire old partition views
// and reuse the disk's slot so no duplicate views remain and 10 reprobes never
// exhaust kMaxDisks (8).
void TestGptReprobeRetiresOldViewsAndDoesNotDuplicate()
{
    constexpr u64 kSectors = 1024u;
    FakeDisk disk;
    disk.sector_size = 512u;
    disk.media.assign(kSectors * 512u, 0u);

    BlockDesc d{};
    d.name = "reprobe0";
    d.ops = &kFakeOps;
    d.cookie = &disk;
    d.sector_size = 512u;
    d.sector_count = kSectors;
    d.is_ram_backed = true;
    const u32 h = BlockDeviceRegister(d);
    EXPECT_NE(h, kBlockHandleInvalid);

    static const u8 kType[16] = {2, 3, 5, 7, 11};
    static const u8 kU0[16] = {10};
    static const u8 kU1[16] = {11};
    static const u8 kU2[16] = {12};
    static const u8 kName[72] = {'P', 0};

    const fs::gpt::PartitionSpec two_parts[2] = {
        {kType, kU0, 34u, 199u, 0u, kName},
        {kType, kU1, 200u, 399u, 0u, kName},
    };
    EXPECT_TRUE(fs::gpt::GptInitDisk(h, kSectors, kU0, two_parts, 2u));
    u32 idx0 = 0u;
    EXPECT_TRUE(fs::gpt::GptProbe(h, &idx0));
    EXPECT_EQ(LivePartitionsOf(h), 2u);
    u32 old_view0 = kBlockHandleInvalid;
    EXPECT_TRUE(fs::gpt::GptPartitionBlockHandle(idx0, 0u, &old_view0));
    const u32 old_view0_gen = BlockDeviceGeneration(old_view0);
    const u32 count_after_first = fs::gpt::GptDiskCount();

    // Repartition and reprobe the SAME live handle with 3 partitions.
    const fs::gpt::PartitionSpec three_parts[3] = {
        {kType, kU0, 34u, 149u, 0u, kName},
        {kType, kU1, 150u, 299u, 0u, kName},
        {kType, kU2, 300u, 499u, 0u, kName},
    };
    EXPECT_TRUE(fs::gpt::GptInitDisk(h, kSectors, kU1, three_parts, 3u));
    u32 idx1 = 0u;
    EXPECT_TRUE(fs::gpt::GptProbe(h, &idx1));
    EXPECT_EQ(LivePartitionsOf(h), 3u);
    EXPECT_EQ(fs::gpt::GptDiskCount(), count_after_first);
    // Old view handle/generation must no longer be live.
    EXPECT_TRUE(!BlockDeviceIsAlive(old_view0) || BlockDeviceGeneration(old_view0) != old_view0_gen);

    // 10 consecutive reprobes (> kMaxDisks == 8) must all succeed with exactly
    // 3 live partition views and bounded GptDiskCount().
    for (u32 rep = 0u; rep < 10u; ++rep)
    {
        u32 idx = 99u;
        EXPECT_TRUE(fs::gpt::GptProbe(h, &idx));
        EXPECT_EQ(LivePartitionsOf(h), 3u);
        EXPECT_TRUE(fs::gpt::GptDiskCount() <= fs::gpt::kMaxDisks);
    }

    EXPECT_TRUE(BlockDeviceUnregister(h));
    EXPECT_EQ(LivePartitionsOf(h), 0u);
}

// gm:s21:02 (boot_slot.{h,cpp} scope): strict parse validation, anti-downgrade
// guard in BeginInstallWithEpoch, and HMAC-SHA256 authenticated serialisation
// and verification.
void TestBootSlotStrictParseAndAuthMac()
{
    namespace bs = duetos::fs::boot_slot;

    // 1. Duplicate keys and malformed numeric fields must fail closed.
    const char* dup_active =
        "# duetos boot-slot state v1\nactive=a\nactive=b\npending=?\ntries_remaining=3\nlast_healthy=a\n";
    bs::State out{};
    EXPECT_FALSE(bs::Parse(reinterpret_cast<const u8*>(dup_active), std::strlen(dup_active), &out));
    EXPECT_FALSE(out.valid);

    const char* bad_epoch =
        "# duetos boot-slot state v1\nactive=a\npending=?\ntries_remaining=3\nlast_healthy=a\nepoch=notanumber\n";
    EXPECT_FALSE(bs::Parse(reinterpret_cast<const u8*>(bad_epoch), std::strlen(bad_epoch), &out));
    EXPECT_FALSE(out.valid);

    const char* bad_tries = "# duetos boot-slot state v1\nactive=a\npending=?\ntries_remaining=xyz\nlast_healthy=a\n";
    EXPECT_FALSE(bs::Parse(reinterpret_cast<const u8*>(bad_tries), std::strlen(bad_tries), &out));
    EXPECT_FALSE(out.valid);

    // 2. BeginInstallWithEpoch must refuse staging an epoch below installed_epoch.
    bs::State cur = bs::Default();
    cur.installed_epoch = 10u;
    const bs::State downgrade = bs::BeginInstallWithEpoch(cur, bs::Slot::kB, 5u);
    EXPECT_FALSE(downgrade.valid);

    // Equal or higher epoch stays valid.
    const bs::State upgrade = bs::BeginInstallWithEpoch(cur, bs::Slot::kB, 11u);
    EXPECT_TRUE(upgrade.valid);
    EXPECT_EQ(upgrade.pending_epoch, 11u);

    // 3. Authenticated serialisation & verification (HMAC-SHA256).
#ifndef DUETOS_BOOT_SLOT_HAS_AUTH_MAC
    const bool has_auth_mac_api = false;
    EXPECT_TRUE(has_auth_mac_api);
#else
    const u8 key[bs::kAuthKeyBytes] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
    };
    u8 wrong_key[bs::kAuthKeyBytes];
    std::memcpy(wrong_key, key, sizeof(key));
    wrong_key[0] ^= 0x01u;

    bs::State st = bs::BeginInstallWithEpoch(cur, bs::Slot::kB, 12u);
    u8 buf[bs::kAuthRecordCapacity] = {};
    const u64 n = bs::SerialiseAuthenticated(st, key, sizeof(key), buf, sizeof(buf));
    EXPECT_TRUE(n > 0u);
    EXPECT_TRUE(n < sizeof(buf));

    bs::State verified{};
    EXPECT_TRUE(bs::ParseAuthenticated(buf, n, key, sizeof(key), &verified));
    EXPECT_TRUE(verified.valid);
    EXPECT_EQ(verified.active, st.active);
    EXPECT_EQ(verified.pending, st.pending);
    EXPECT_EQ(verified.installed_epoch, 10u);
    EXPECT_EQ(verified.pending_epoch, 12u);

    // Wrong key must reject.
    EXPECT_FALSE(bs::ParseAuthenticated(buf, n, wrong_key, sizeof(wrong_key), &verified));
    EXPECT_FALSE(verified.valid);

    // Tampering with slot or epoch bytes must reject.
    u8 tampered[bs::kAuthRecordCapacity];
    std::memcpy(tampered, buf, static_cast<std::size_t>(n));
    for (u64 i = 0u; i + 7u < n; ++i)
    {
        if (std::memcmp(tampered + i, "active=a", 8u) == 0)
        {
            tampered[i + 7u] = 'b';
            break;
        }
    }
    EXPECT_FALSE(bs::ParseAuthenticated(tampered, n, key, sizeof(key), &verified));
    EXPECT_FALSE(verified.valid);

    // Unsigned plain record must be rejected by ParseAuthenticated.
    u8 plain[256] = {};
    const u64 pn = bs::Serialise(st, plain, sizeof(plain));
    EXPECT_TRUE(pn > 0u);
    EXPECT_FALSE(bs::ParseAuthenticated(plain, pn, key, sizeof(key), &verified));
    EXPECT_FALSE(verified.valid);
#endif
}

} // namespace

int main()
{
    TestGptCrashDumpLookupChecksLiveGenerationAndNoFallthrough();
    TestGptReprobeRetiresOldViewsAndDoesNotDuplicate();
    TestBootSlotStrictParseAndAuthMac();
    TestGptProbeRejectsNonPowerOfTwoSectorSize();
    return ::duetos_host_test::finish_main("dp_gpt_bootslot_hardening");
}

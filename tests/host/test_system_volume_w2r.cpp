// Hosted test for system-volume selection from install records
// (fs/system_volume.{h,cpp}) and the narrowed reserved-path gate, over the
// real FAT32 driver on in-memory disks. Wave-2 sealing lane w2r, slice 2.
//
// Problem it pins: guard.cpp / tpm_baseline_boot.cpp took the FIRST
// DuetOS-owned volume as the system volume, so any stick carrying the public
// marker (serial 0xCAFEBABE + label) that probed first supplied GUARD.DAT /
// TPMBASE.DAT. Selection is now by the GPT partition GUID recorded at
// install (SYSVOL.DAT), never by probe order or removable / fixed:
//   1. Record encode / decode round-trips; a bad magic / CRC / role / kind
//      is rejected.
//   2. Identity: a GPT partition view resolves to its partition GUID; a
//      whole-device volume is NoPartitionTable.
//   3. A fresh install (split ESP + system, and ESP-only for a DuetFS
//      system partition) is selected whatever the probe order.
//   4. A marker stick carrying a COPY of the system record is ignored
//      (GUID mismatch); a stick with a self-consistent forged record makes
//      selection ambiguous: none selected (denial, never takeover).
//   5. Records present but none matching: none selected, no migration.
//   6. Legacy (no record anywhere): first owned volume adopted once,
//      records written, the next boot selects them as recorded.
//   7. Non-GPT media: selected by the record alone; a copied record makes
//      it ambiguous (the documented spoofability).
//   8. A read-only owned volume is never selected; the probe-pass hook
//      runs selection once and latches.
//   9. The narrowed gate: a foreign (non-marker) writable volume's /EFI is
//      writable, the selected ESP's is not, even through a Volume copy with
//      the marker stripped.
//  Review fix round (Mythos FAIL on slices 2-3):
//  10. A marker stick with its own self-consistent record next to an
//      unrecorded legacy install selects NONE, in both probe orders.
//  11. Late devices: an unresolved decision is re-made when a device is
//      adopted later (a late system volume / ESP is selected); a selection
//      contradicted by a later volume is revoked, never re-pointed; legacy
//      adoption waits for a probe-all pass.
//  12. A selected device replaced behind the same block handle (generation
//      bump) no longer resolves; a RAM disk is never a candidate.
//  13. Trailing dots / spaces ("/EFI.", "/boot ") are reserved shapes.

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/gpt.h"
#include "fs/system_reserved.h"
#include "fs/system_volume.h"
#include "host_test_helper.h"
#include "log/klog.h"
#include "mm/kheap.h"

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kFormatSectors = 70000ull;
// Handles 0..2: GPT partitions (0, 1 on disk A = kParentA; 2 on disk B =
// kParentB). Handles 3, 4: whole-device FAT32 (no partition table). Handles
// 5..24: dynamic hotplug slots enabled only during the >kMaxVolumes sweep test.
constexpr duetos::u32 kBaseDisks = 5u;
constexpr duetos::u32 kDisks = 25u;
constexpr duetos::u32 kParentA = 40u;
constexpr duetos::u32 kParentB = 41u;

std::vector<duetos::u8> g_disk[kDisks];
std::atomic<duetos::u32> g_active_disk_count{kBaseDisks};
std::atomic<bool> g_alive[kDisks] = {};
std::atomic<bool> g_read_only[kDisks] = {};
std::atomic<duetos::u32> g_generation[kDisks] = {};
std::atomic<bool> g_ram_backed[kDisks] = {};
std::atomic<duetos::u64> g_read_calls[kDisks] = {};
std::atomic<duetos::u64> g_write_calls[kDisks] = {};
std::atomic<int> g_warns{0};
// Storage-pass serialisation probe: GPT scans in flight at once (the real
// GptProbe uses static scratch, so more than one is a bug).
std::atomic<int> g_gpt_in_flight{0};
std::atomic<int> g_gpt_max_in_flight{0};
std::atomic<int> g_gpt_calls{0};
std::atomic<int> g_gpt_full_calls{0};
void GptScanBody()
{
    const int now = ++g_gpt_in_flight;
    int seen = g_gpt_max_in_flight.load();
    while (now > seen && !g_gpt_max_in_flight.compare_exchange_weak(seen, now))
    {
    }
    ++g_gpt_calls;
    std::this_thread::sleep_for(std::chrono::microseconds(200));
    --g_gpt_in_flight;
}

} // namespace

namespace duetos::drivers::storage
{

u32 BlockDeviceCount()
{
    return g_active_disk_count.load();
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return (handle < kDisks && g_alive[handle].load()) ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return (handle < kDisks && g_alive[handle].load()) ? g_disk[handle].size() / kSectorBytes : 0u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < kDisks && g_alive[handle].load() && !g_disk[handle].empty() && !g_read_only[handle].load();
}
u32 BlockDeviceGeneration(u32 handle)
{
    return handle < kDisks ? g_generation[handle].load() : 0u;
}
bool BlockDeviceIsRamBacked(u32 handle)
{
    return handle < kDisks && g_ram_backed[handle].load();
}
bool BlockDeviceIsAlive(u32 handle)
{
    return handle < kDisks && g_alive[handle].load();
}
bool BlockDeviceIsPartition(u32 handle)
{
    return handle <= 2u;
}
bool BlockDevicePartitionOf(u32 handle, u32* parent_out, u64* first_lba_out)
{
    if (handle > 2u)
        return false;
    *parent_out = (handle == 2u) ? kParentB : kParentA;
    *first_lba_out = (handle == 1u) ? 4096u : 2048u;
    return true;
}
void BlockOwnedRegionAdd(u32, u64, u64, const char*) {}
i32 BlockDeviceRead(u32 handle, u64 lba, u32 count, void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (handle >= kDisks || buf == nullptr || lba > sectors || count > sectors - lba)
        return -1;
    g_read_calls[handle].fetch_add(1u, std::memory_order_relaxed);
    std::memcpy(buf, &g_disk[handle][static_cast<std::size_t>(lba) * kSectorBytes], std::size_t(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (handle >= kDisks || buf == nullptr || lba > sectors || count > sectors - lba)
        return -1;
    g_write_calls[handle].fetch_add(1u, std::memory_order_relaxed);
    std::memcpy(&g_disk[handle][static_cast<std::size_t>(lba) * kSectorBytes], buf, std::size_t(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceFlush(u32)
{
    return 0;
}
bool BlockDeviceSupportsDiscard(u32)
{
    return false;
}
i32 BlockDeviceDiscard(u32, u64, u32)
{
    return 0;
}

} // namespace duetos::drivers::storage

namespace duetos::fs::gpt
{

namespace
{
Disk g_gpt[2] = {};
} // namespace

u32 GptDiskCount()
{
    return 2u;
}
bool GptProbe(u32, u32*)
{
    GptScanBody();
    return false;
}
void GptProbeAllBlockDevices()
{
    ++g_gpt_full_calls;
    GptScanBody();
}
const Disk* GptDisk(u32 index)
{
    return index < 2u ? &g_gpt[index] : nullptr;
}

} // namespace duetos::fs::gpt

namespace duetos::mm
{
void* KMalloc(u64 bytes)
{
    return std::malloc(static_cast<std::size_t>(bytes == 0 ? 1 : bytes));
}
void KFree(void* ptr)
{
    std::free(ptr);
}
} // namespace duetos::mm

namespace duetos::arch
{
void SerialWrite(const char*) {}
} // namespace duetos::arch

namespace duetos::core
{
[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC %s: %s\n", subsystem, message);
    std::abort();
}
void RandomFillBytes(void* buf, u64 len)
{
    static u8 counter = 0x40;
    auto* p = static_cast<u8*>(buf);
    for (u64 i = 0; i < len; ++i)
        p[i] = ++counter;
}
void Log(LogLevel l, const char*, const char*, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogWithValue(LogLevel l, const char*, const char*, u64, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void LogA(LogLevel l, LogArea, const char*, const char*, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogAWithValue(LogLevel l, LogArea, const char*, const char*, u64, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogAWithString(LogLevel l, LogArea, const char*, const char*, const char*, const char*, const char*, u32)
{
    if (l == LogLevel::Warn)
        ++g_warns;
}
void LogAWith2Values(LogLevel, LogArea, const char*, const char*, const char*, u64, const char*, u64, const char*, u32)
{
}
} // namespace duetos::core

// ---------------------------------------------------------------------------
// Fixture
// ---------------------------------------------------------------------------

namespace
{

using namespace duetos;
using namespace duetos::fs::fat32;
using duetos::fs::SystemFileWriteScope;
using duetos::fs::SystemVolumeIdKind;
using duetos::fs::SystemVolumeRecord;
using duetos::fs::SystemVolumeSelectResult;

const u8 kGuidA1[16] = {0xA1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
const u8 kGuidA2[16] = {0xA2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
const u8 kGuidB1[16] = {0xB1, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
const char kPayload[] = "payload";

void SetupGpt()
{
    using duetos::fs::gpt::g_gpt;
    g_gpt[0] = {};
    g_gpt[0].block_handle = kParentA;
    g_gpt[0].partition_count = 2;
    g_gpt[0].partitions[0].first_lba = 2048;
    g_gpt[0].partitions[1].first_lba = 4096;
    std::memcpy(g_gpt[0].partitions[0].unique_guid, kGuidA1, 16);
    std::memcpy(g_gpt[0].partitions[1].unique_guid, kGuidA2, 16);
    g_gpt[1] = {};
    g_gpt[1].block_handle = kParentB;
    g_gpt[1].partition_count = 1;
    g_gpt[1].partitions[0].first_lba = 2048;
    std::memcpy(g_gpt[1].partitions[0].unique_guid, kGuidB1, 16);
}

// Fresh boot: drop the registry (and the selection latch), wipe all disks.
void Reset()
{
    (void)Fat32Shutdown();
    g_active_disk_count.store(kBaseDisks);
    for (u32 h = 0; h < kDisks; ++h)
    {
        g_disk[h].clear();
        g_disk[h].shrink_to_fit();
        g_alive[h].store(h < kBaseDisks);
        g_read_only[h].store(false);
        g_generation[h].store(1u);
        g_ram_backed[h].store(false);
        g_read_calls[h].store(0u);
        g_write_calls[h].store(0u);
    }
    SetupGpt();
}

void Format(u32 handle)
{
    g_alive[handle].store(true);
    g_disk[handle].assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    EXPECT_TRUE(Fat32Format(handle, kFormatSectors));
}

const Volume* Probe(u32 handle)
{
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(handle, &idx));
    return Fat32Volume(idx);
}

// "Reboot": keep the disks, drop the registry, probe in the given order.
void Reboot(std::initializer_list<u32> order)
{
    (void)Fat32Shutdown();
    for (u32 h : order)
        (void)Probe(h);
}

const Volume* VolumeOn(u32 handle)
{
    for (u32 i = 0; i < Fat32VolumeCount(); ++i)
    {
        const Volume* v = Fat32Volume(i);
        if (v != nullptr && v->block_handle == handle)
            return v;
    }
    return nullptr;
}

u32 HandleOf(const Volume* v)
{
    return v == nullptr ? 0xFFFFu : v->block_handle;
}

void PutBootSlot(const Volume* v)
{
    SystemFileWriteScope scope(v);
    EXPECT_TRUE(Fat32MkdirAtPath(v, "/boot"));
    EXPECT_EQ(Fat32CreateAtPath(v, "/boot/duetos-slot.cfg", kPayload, sizeof(kPayload) - 1u),
              static_cast<i64>(sizeof(kPayload) - 1u));
}

std::vector<u8> ReadRecordBytes(const Volume* v)
{
    DirEntry e{};
    if (!Fat32LookupPath(v, duetos::fs::kSystemVolumeRecordPath, &e))
        return {};
    std::vector<u8> out(e.size_bytes);
    EXPECT_EQ(Fat32ReadAt(v, &e, 0, out.data(), out.size()), static_cast<i64>(out.size()));
    return out;
}

void WriteRecordBytes(const Volume* v, const u8* bytes, u64 len)
{
    SystemFileWriteScope scope(v);
    (void)Fat32DeleteAtPath(v, duetos::fs::kSystemVolumeRecordPath);
    EXPECT_EQ(Fat32CreateAtPath(v, duetos::fs::kSystemVolumeRecordPath, bytes, len), static_cast<i64>(len));
}

bool DecodeOn(const Volume* v, SystemVolumeRecord* rec)
{
    const std::vector<u8> b = ReadRecordBytes(v);
    return duetos::fs::SystemVolumeRecordDecode(b.data(), b.size(), rec);
}

} // namespace

// ---------------------------------------------------------------------------
// Cases
// ---------------------------------------------------------------------------

namespace
{

void TestRecordCodec()
{
    SystemVolumeRecord rec{};
    rec.roles = duetos::fs::kSystemVolumeRoleSystem;
    rec.identity.kind = SystemVolumeIdKind::GptPartition;
    std::memcpy(rec.identity.id, kGuidA2, 16);
    for (u32 i = 0; i < 16; ++i)
        rec.install_id[i] = static_cast<u8>(0x70 + i);
    u8 buf[duetos::fs::kSystemVolumeRecordBytes];
    duetos::fs::SystemVolumeRecordEncode(rec, buf);
    SystemVolumeRecord back{};
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordDecode(buf, sizeof(buf), &back));
    EXPECT_EQ(back.roles, rec.roles);
    EXPECT_TRUE(back.identity.kind == SystemVolumeIdKind::GptPartition);
    EXPECT_EQ(std::memcmp(back.identity.id, kGuidA2, 16), 0);
    EXPECT_EQ(std::memcmp(back.install_id, rec.install_id, 16), 0);

    u8 bad[sizeof(buf)];
    std::memcpy(bad, buf, sizeof(buf));
    bad[30] ^= 1u; // inside the id: CRC mismatch
    EXPECT_FALSE(duetos::fs::SystemVolumeRecordDecode(bad, sizeof(bad), &back));
    std::memcpy(bad, buf, sizeof(buf));
    bad[0] = 'X'; // magic
    EXPECT_FALSE(duetos::fs::SystemVolumeRecordDecode(bad, sizeof(bad), &back));
    EXPECT_FALSE(duetos::fs::SystemVolumeRecordDecode(buf, sizeof(buf) - 1u, &back));
    SystemVolumeRecord no_roles = rec;
    no_roles.roles = 0;
    duetos::fs::SystemVolumeRecordEncode(no_roles, bad);
    EXPECT_FALSE(duetos::fs::SystemVolumeRecordDecode(bad, sizeof(bad), &back));
    SystemVolumeRecord bad_kind = rec;
    bad_kind.identity.kind = static_cast<SystemVolumeIdKind>(7);
    duetos::fs::SystemVolumeRecordEncode(bad_kind, bad);
    EXPECT_FALSE(duetos::fs::SystemVolumeRecordDecode(bad, sizeof(bad), &back));
}

void TestIdentity()
{
    Reset();
    for (u32 h = 0; h < kDisks; ++h)
        Format(h);
    const Volume* v0 = Probe(0);
    const Volume* v1 = Probe(1);
    const Volume* v2 = Probe(2);
    const Volume* v3 = Probe(3);
    auto id0 = duetos::fs::SystemVolumeIdentityOf(v0);
    auto id1 = duetos::fs::SystemVolumeIdentityOf(v1);
    auto id2 = duetos::fs::SystemVolumeIdentityOf(v2);
    auto id3 = duetos::fs::SystemVolumeIdentityOf(v3);
    EXPECT_TRUE(id0.kind == SystemVolumeIdKind::GptPartition);
    EXPECT_EQ(std::memcmp(id0.id, kGuidA1, 16), 0);
    EXPECT_EQ(std::memcmp(id1.id, kGuidA2, 16), 0);
    EXPECT_EQ(std::memcmp(id2.id, kGuidB1, 16), 0);
    EXPECT_TRUE(id3.kind == SystemVolumeIdKind::NoPartitionTable);
    // A partition view no GPT record describes cannot be identified.
    duetos::fs::gpt::g_gpt[1].partition_count = 0;
    EXPECT_TRUE(duetos::fs::SystemVolumeIdentityOf(v2).kind == SystemVolumeIdKind::None);
    SetupGpt();
}

// Fresh split install (ESP on handle 0, FAT32 system on handle 1): selected
// whatever the probe order, including a marker stick (handle 2) that probes
// first and carries a byte-for-byte copy of the system record.
void TestInstallSelectedAnyOrder()
{
    Reset();
    Format(0);
    Format(1);
    Format(2);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), Probe(1)));
    SystemVolumeRecord esp_rec{};
    SystemVolumeRecord sys_rec{};
    EXPECT_TRUE(DecodeOn(VolumeOn(0), &esp_rec));
    EXPECT_TRUE(DecodeOn(VolumeOn(1), &sys_rec));
    EXPECT_EQ(esp_rec.roles, duetos::fs::kSystemVolumeRoleEsp);
    EXPECT_EQ(sys_rec.roles, duetos::fs::kSystemVolumeRoleSystem);
    EXPECT_EQ(std::memcmp(esp_rec.install_id, sys_rec.install_id, 16), 0);

    for (auto order : {std::initializer_list<u32>{0, 1, 2}, std::initializer_list<u32>{2, 1, 0},
                       std::initializer_list<u32>{2, 0, 1}})
    {
        Reboot(order);
        EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Selected);
        EXPECT_EQ(HandleOf(Fat32SystemVolume()), 1u);
        EXPECT_EQ(HandleOf(Fat32EspVolume()), 0u);
    }

    // The stick copies the system record verbatim: its GUID differs, so it
    // is ignored (and the copy is visible as a WARN).
    const std::vector<u8> sys_bytes = ReadRecordBytes(VolumeOn(1));
    WriteRecordBytes(VolumeOn(2), sys_bytes.data(), sys_bytes.size());
    Reboot({2, 0, 1});
    const int warns = g_warns.load();
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Selected);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 1u);
    EXPECT_TRUE(g_warns.load() > warns);
}

// The stick forges a record that names ITS OWN partition GUID: two
// self-consistent system records. Nothing is selected (denial of
// persistence), never the stick.
void TestForgedSelfConsistentStickIsAmbiguous()
{
    Reset();
    Format(0);
    Format(1);
    Format(2);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), Probe(1)));
    const Volume* stick = Probe(2);
    SystemVolumeRecord forged{};
    forged.roles = duetos::fs::kSystemVolumeRoleSystem | duetos::fs::kSystemVolumeRoleEsp;
    forged.identity = duetos::fs::SystemVolumeIdentityOf(stick);
    u8 buf[duetos::fs::kSystemVolumeRecordBytes];
    duetos::fs::SystemVolumeRecordEncode(forged, buf);
    WriteRecordBytes(stick, buf, sizeof(buf));
    Reboot({2, 0, 1});
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Ambiguous);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);
    // Every marker volume keeps its reserved paths gated meanwhile.
    EXPECT_FALSE(Fat32DeleteAtPath(VolumeOn(1), duetos::fs::kSystemVolumeRecordPath));
    EXPECT_EQ(Fat32CreateInRoot(VolumeOn(0), "GUARD.DAT", kPayload, 3), -1);
}

void TestRecordsButNoMatch()
{
    Reset();
    Format(0);
    Format(1);
    const Volume* v0 = Probe(0);
    const Volume* v1 = Probe(1);
    SystemVolumeRecord wrong{};
    wrong.roles = duetos::fs::kSystemVolumeRoleSystem;
    wrong.identity.kind = SystemVolumeIdKind::GptPartition;
    std::memcpy(wrong.identity.id, kGuidB1, 16); // not handle 1's GUID
    u8 buf[duetos::fs::kSystemVolumeRecordBytes];
    duetos::fs::SystemVolumeRecordEncode(wrong, buf);
    WriteRecordBytes(v1, buf, sizeof(buf));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::NoMatch);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(ReadRecordBytes(v0).empty()); // no migration onto another volume
}

// A foreign read-only mount of the block handle that also backs the RW system
// volume (slot 0) is torn down by slot, never by handle: the by-handle forget
// scans from slot 0 and would retract the system volume instead.
void TestForeignForgetLeavesSystemSlot()
{
    Reset();
    Format(0);
    u32 i0 = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &i0));
    EXPECT_EQ(i0, 0u);
    u32 k = 99u;
    u64 inc = 0;
    EXPECT_TRUE(Fat32MountForeignReadOnly(0u, &k, &inc));
    EXPECT_TRUE(k >= 1u);
    const Volume* sys = Fat32Volume(0u);
    EXPECT_TRUE(sys != nullptr && !sys->read_only);
    EXPECT_TRUE(Fat32Volume(k) != nullptr && Fat32Volume(k)->read_only);

    // The release refuses slot 0 (RW), a free slot, an out-of-range index and
    // another mount's incarnation.
    EXPECT_FALSE(Fat32ReleaseForeignVolume(0u, sys->mount_incarnation));
    EXPECT_FALSE(Fat32ReleaseForeignVolume(k + 1u, inc));
    EXPECT_FALSE(Fat32ReleaseForeignVolume(1000u, inc));
    EXPECT_FALSE(Fat32ReleaseForeignVolume(k, inc + 1u));
    EXPECT_FALSE(Fat32ReleaseForeignVolume(k, 0u));
    EXPECT_TRUE(Fat32Volume(k) != nullptr);
    EXPECT_TRUE(Fat32Volume(0u) == sys);

    EXPECT_TRUE(Fat32ReleaseForeignVolume(k, inc));
    EXPECT_TRUE(Fat32Volume(k) == nullptr);
    EXPECT_TRUE(Fat32Volume(0u) == sys); // slot 0 intact
    EXPECT_TRUE(!sys->read_only && HandleOf(sys) == 0u);
    EXPECT_FALSE(Fat32ReleaseForeignVolume(k, inc)); // already gone
    (void)Fat32Shutdown();
}

// A writable volume that was turned read-only later (shutdown freeze, a folder
// move that could not be finished) is not a foreign mount: the foreign calls
// must neither hand out its slot nor drop it.
void TestFrozenVolumeIsNotAForeignMount()
{
    Reset();
    Format(0);
    Format(1);
    u32 i0 = 99u;
    u32 i1 = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &i0));
    EXPECT_TRUE(Fat32Probe(1u, &i1));
    EXPECT_EQ(i1, 1u);
    (void)Fat32FreezeForShutdown();
    const Volume* own = Fat32Volume(i1);
    EXPECT_TRUE(own != nullptr && own->read_only);
    EXPECT_FALSE(Fat32ReleaseForeignVolume(i1, own->mount_incarnation));
    EXPECT_TRUE(Fat32Volume(i1) == own);
    u32 k = 99u;
    u64 inc = 0;
    EXPECT_TRUE(Fat32MountForeignReadOnly(1u, &k, &inc));
    EXPECT_TRUE(k != i1);
    EXPECT_TRUE(Fat32ReleaseForeignVolume(k, inc));
    u32 again = 99u;
    EXPECT_TRUE(Fat32Probe(1u, &again));
    EXPECT_EQ(again, i1);
    (void)Fat32Shutdown();
}

} // namespace

namespace
{

// Legacy installs predate SYSVOL.DAT: adopt once, record, then select as
// recorded on the next boot.
void TestLegacyMigration()
{
    // (a) One volume holds both roles (legacy ESP carried GUARD.DAT).
    Reset();
    Format(0);
    Format(1);
    PutBootSlot(Probe(0));
    (void)Probe(1);
    const int warns = g_warns.load();
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Migrated);
    EXPECT_TRUE(g_warns.load() > warns); // loud
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    EXPECT_EQ(HandleOf(Fat32EspVolume()), 0u);
    SystemVolumeRecord rec{};
    EXPECT_TRUE(DecodeOn(VolumeOn(0), &rec));
    EXPECT_EQ(rec.roles, duetos::fs::kSystemVolumeRoleSystem | duetos::fs::kSystemVolumeRoleEsp);
    EXPECT_TRUE(ReadRecordBytes(VolumeOn(1)).empty());
    Reboot({1, 0});
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Selected);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    EXPECT_EQ(HandleOf(Fat32EspVolume()), 0u);

    // (b) The first owned volume is plain, the slot record lives on another.
    Reset();
    Format(0);
    Format(1);
    (void)Probe(0);
    PutBootSlot(Probe(1));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Migrated);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    EXPECT_EQ(HandleOf(Fat32EspVolume()), 1u);
    SystemVolumeRecord sys_rec{};
    SystemVolumeRecord esp_rec{};
    EXPECT_TRUE(DecodeOn(VolumeOn(0), &sys_rec));
    EXPECT_TRUE(DecodeOn(VolumeOn(1), &esp_rec));
    EXPECT_EQ(std::memcmp(sys_rec.install_id, esp_rec.install_id, 16), 0);
    Reboot({1, 0});
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Selected);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    EXPECT_EQ(HandleOf(Fat32EspVolume()), 1u);
}

// Whole-device (no partition table) media: selected by the record alone; a
// copied record is indistinguishable, so selection turns ambiguous.
void TestNoPartitionTableMedia()
{
    Reset();
    Format(3);
    Format(4);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(3), nullptr));
    (void)Probe(4);
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Selected);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 3u);
    EXPECT_EQ(HandleOf(Fat32EspVolume()), 3u);
    const std::vector<u8> bytes = ReadRecordBytes(VolumeOn(3));
    WriteRecordBytes(VolumeOn(4), bytes.data(), bytes.size());
    Reboot({4, 3});
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Ambiguous);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
}

std::atomic<int> g_hook_calls{0};
void CountingHook(bool full_pass)
{
    ++g_hook_calls;
    (void)duetos::fs::SystemVolumeSelect(full_pass);
}

using duetos::fs::fat32::internal::Fat32SelectionState;
using duetos::fs::fat32::internal::Fat32SelectionStateNow;

void TestReadOnlyAndHookLatch()
{
    // A read-only owned volume with a valid record is never selected.
    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    (void)Fat32Shutdown();
    g_read_only[0].store(true);
    EXPECT_TRUE(Fat32VolumeIsReadOnly(Probe(0)));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::NoOwnedVolumes);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Unresolved);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    g_read_only[0].store(false);

    // The probe-pass hook runs selection once per registry change.
    (void)Fat32Shutdown();
    duetos::fs::fat32::internal::Fat32SetSelectionHook(&CountingHook);
    g_hook_calls.store(0);
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(g_hook_calls.load(), 1);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Selected);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(g_hook_calls.load(), 1); // nothing changed: no re-run
    // Forget + re-mount of the same device (same handle, same generation)
    // resolves to it again.
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(g_hook_calls.load(), 2);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    // Forgotten and gone at the next run: revoked for good, even when it
    // comes back.
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    std::vector<u8> saved;
    saved.swap(g_disk[0]);
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    saved.swap(g_disk[0]);
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    duetos::fs::fat32::internal::Fat32SetSelectionHook(nullptr);
}

// Coordinator rule: the gate covers marker volumes and the selected
// system volume / ESP, not a user's foreign FAT32 stick.
void TestForeignVolumeEfiWritable()
{
    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Selected);
    const Volume* esp = Fat32EspVolume();
    EXPECT_TRUE(esp != nullptr);

    // A foreign FAT32 stick: same format, serial changed (no marker).
    Format(2);
    g_disk[2][67] = 0x78;
    g_disk[2][68] = 0x56;
    g_disk[2][69] = 0x34;
    g_disk[2][70] = 0x12;
    u32 idx = 99u;
    EXPECT_FALSE(Fat32Probe(2u, &idx));
    EXPECT_TRUE(Fat32MountForeignReadOnly(2u, &idx));
    const Volume* ro = Fat32Volume(idx);
    EXPECT_TRUE(ro != nullptr && !Fat32VolumeIsDuetOsOwned(ro));
    // A writable foreign mount (what a future rw interop mount would be).
    static Volume foreign;
    foreign = *ro;
    foreign.read_only = false;
    EXPECT_TRUE(Fat32MkdirAtPath(&foreign, "/EFI"));
    EXPECT_TRUE(Fat32MkdirAtPath(&foreign, "/EFI/BOOT"));
    EXPECT_EQ(Fat32CreateAtPath(&foreign, "/EFI/BOOT/BOOTX64.EFI", kPayload, 7), 7);
    EXPECT_TRUE(Fat32DeleteAtPath(&foreign, "/EFI/BOOT/BOOTX64.EFI"));

    // The selected ESP: refused, also through a copy with the marker gone
    // (the gate keys the selected volumes on their block handle).
    EXPECT_FALSE(Fat32MkdirAtPath(esp, "/EFI"));
    static Volume stripped;
    stripped = *esp;
    stripped.volume_id = 0x12345678u;
    stripped.volume_label[0] = 'X';
    EXPECT_FALSE(Fat32VolumeIsDuetOsOwned(&stripped));
    EXPECT_FALSE(Fat32MkdirAtPath(&stripped, "/EFI"));
    EXPECT_EQ(Fat32CreateInRoot(&stripped, "SYSVOL.DAT", kPayload, 7), -1);
    EXPECT_TRUE(duetos::fs::IsSystemReservedPath(0u, "/EFI/BOOT/BOOTX64.EFI"));
}

} // namespace

namespace
{

// A self-consistent record naming the volume's own identity (what a crafted
// stick would carry).
void ForgeOwnRecord(const Volume* v)
{
    SystemVolumeRecord forged{};
    forged.roles = duetos::fs::kSystemVolumeRoleSystem | duetos::fs::kSystemVolumeRoleEsp;
    forged.identity = duetos::fs::SystemVolumeIdentityOf(v);
    u8 buf[duetos::fs::kSystemVolumeRecordBytes];
    duetos::fs::SystemVolumeRecordEncode(forged, buf);
    WriteRecordBytes(v, buf, sizeof(buf));
}

void PutRootFile(const Volume* v, const char* name)
{
    SystemFileWriteScope scope(v);
    EXPECT_EQ(Fat32CreateInRoot(v, name, kPayload, 3), 3);
}

// BLOCKING 1: an unrecorded legacy install (disk A) next to a marker stick
// (disk B) carrying its own record selects none, whatever the probe order,
// and nothing is written to the legacy disk.
void TestRecordedStickBesideLegacyInstall()
{
    Reset();
    Format(0);
    Format(2);
    PutBootSlot(Probe(0));
    ForgeOwnRecord(Probe(2));
    for (auto order : {std::initializer_list<u32>{0, 2}, std::initializer_list<u32>{2, 0}})
    {
        Reboot(order);
        EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Ambiguous);
        EXPECT_TRUE(Fat32SystemVolume() == nullptr);
        EXPECT_TRUE(Fat32EspVolume() == nullptr);
        EXPECT_TRUE(ReadRecordBytes(VolumeOn(0)).empty());
    }
    // Other legacy evidence counts the same (a GUARD.DAT, no slot record).
    Reset();
    Format(0);
    Format(2);
    PutRootFile(Probe(0), "GUARD.DAT");
    ForgeOwnRecord(Probe(2));
    Reboot({2, 0});
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Ambiguous);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    // What an install that failed on a second disk may leave there: the kernels
    // and directories, but neither the note, a slot record nor its own install
    // record. Each of the three takes the system volume away from the healthy
    // install; test_installer_target_refused checks that the installer leaves none.
    for (const char* left : {"/boot/duetos-kernel.elf", "/boot/.duetos-installed", "/boot/duetos-slot.cfg", "record"})
    {
        Reset();
        Format(0);
        Format(2);
        const Volume* half = Probe(0);
        if (std::strcmp(left, "record") == 0)
            ForgeOwnRecord(half);
        else
        {
            SystemFileWriteScope scope(half);
            EXPECT_TRUE(Fat32MkdirAtPath(half, "/boot"));
            EXPECT_EQ(Fat32CreateAtPath(half, left, kPayload, 3), 3);
        }
        ForgeOwnRecord(Probe(2)); // the healthy, recorded install
        Reboot({2, 0});
        const bool harmless = std::strcmp(left, "/boot/duetos-kernel.elf") == 0;
        EXPECT_TRUE(duetos::fs::SystemVolumeSelect() ==
                    (harmless ? SystemVolumeSelectResult::Selected : SystemVolumeSelectResult::Ambiguous));
        EXPECT_TRUE((Fat32SystemVolume() != nullptr) == harmless);
        EXPECT_TRUE((Fat32EspVolume() != nullptr) == harmless);
    }
    // Legacy evidence on two disks and no record anywhere: none adopted.
    Reset();
    Format(0);
    Format(2);
    PutBootSlot(Probe(0));
    PutBootSlot(Probe(2));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Ambiguous);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(ReadRecordBytes(VolumeOn(0)).empty() && ReadRecordBytes(VolumeOn(2)).empty());
}

// IMPORTANT 5: devices that enumerate after the first pass.
void TestLateDevices()
{
    duetos::fs::fat32::internal::Fat32SetSelectionHook(&CountingHook);

    // (a) Record selection waits for a probe-all pass, like legacy adoption:
    // a self-consistent stick probing alone is never selected, so the real
    // (legacy) disk probing next makes the pass Ambiguous, not revoked-after-
    // a-wrong-selection.
    Reset();
    Format(0);
    Format(2);
    PutBootSlot(Probe(0));
    ForgeOwnRecord(Probe(2));
    (void)Fat32Shutdown();
    (void)Probe(2);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Unresolved);
    (void)Probe(0);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Unresolved);
    // The stick alone at the probe-all pass is selected; the real disk that
    // registers later revokes it, never re-pointed.
    (void)Fat32Shutdown();
    std::vector<u8> real;
    real.swap(g_disk[0]);
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 2u);
    real.swap(g_disk[0]);
    (void)Probe(0);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);

    // (b) A recorded split install whose system volume enumerates late: the
    // ESP alone is NoMatch (unresolved); the late system volume probing alone
    // defers to the next probe-all pass, which selects both.
    Reset();
    Format(0);
    Format(1);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), Probe(1)));
    (void)Fat32Shutdown();
    (void)Probe(0);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Unresolved);
    (void)Probe(1);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 1u);
    EXPECT_EQ(HandleOf(Fat32EspVolume()), 0u);
    // ...and in the other order the late ESP completes the selection.
    (void)Fat32Shutdown();
    std::vector<u8> esp;
    esp.swap(g_disk[0]);
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 1u);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);
    esp.swap(g_disk[0]);
    (void)Probe(0);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 1u);
    EXPECT_EQ(HandleOf(Fat32EspVolume()), 0u);
    // A selected ESP that vanishes revokes the selection; it is never
    // refilled, even by the same volume coming back.
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    esp.swap(g_disk[0]);
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);
    esp.swap(g_disk[0]);
    (void)Probe(0);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);

    // (c) Legacy adoption never happens from one device probing alone: it
    // waits for a probe-all pass, which sees every registered device.
    Reset();
    Format(0);
    PutBootSlot(Probe(0));
    (void)Fat32Shutdown();
    (void)Probe(0);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(ReadRecordBytes(VolumeOn(0)).empty());
    Format(2);
    PutBootSlot(Probe(2)); // a second legacy-looking disk
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr); // evidence on two disks
    EXPECT_TRUE(ReadRecordBytes(VolumeOn(0)).empty());

    // (d) Provisional legacy adoption is revoked when a conflicting legacy
    // disk appears later in the same boot.
    Reset();
    Format(0);
    Format(2);
    PutBootSlot(Probe(2));
    std::vector<u8> late;
    late.swap(g_disk[2]); // disk B not present yet
    (void)Fat32Shutdown();
    PutBootSlot(Probe(0));
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Provisional);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    late.swap(g_disk[2]);
    (void)Probe(2);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);

    // (e) Boot's late storage pass (Fat32ProbeNewBlockDevices): a device
    // that registers after the probe-all pass (here: re-registered with a
    // new generation and a real recorded install on it) is probed and runs
    // a full selection pass, which revokes the stick selected meanwhile.
    Reset();
    Format(0);
    Format(2);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    ForgeOwnRecord(Probe(2));
    (void)Fat32Shutdown();
    std::vector<u8> usb_root;
    usb_root.swap(g_disk[0]); // not registered yet
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 2u);
    g_hook_calls.store(0);
    Fat32ProbeNewBlockDevices(); // nothing new: no probe, no selection run
    EXPECT_EQ(g_hook_calls.load(), 0);
    usb_root.swap(g_disk[0]);
    g_generation[0].store(2u); // registered
    Fat32ProbeNewBlockDevices();
    EXPECT_TRUE(VolumeOn(0) != nullptr);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);

    duetos::fs::fat32::internal::Fat32SetSelectionHook(nullptr);
}

// Last round, items 1-3 + NIT: the settle window, one storage pass at a
// time, revoke hooks, and the verdict forgotten with the registry.
std::atomic<int> g_revoke_calls{0};
void CountingRevokeHook()
{
    ++g_revoke_calls;
}
void NoopRevokeHook() {}

void TestSettleSerialiseRevoke()
{
    using duetos::fs::kSystemVolumeSettleMaxTicks;
    using duetos::fs::kSystemVolumeSettleQuietTicks;
    using duetos::fs::SystemVolumeSettleOpen;
    // Open until 30 s after the last change, never past 5 min.
    EXPECT_TRUE(SystemVolumeSettleOpen(100, 100, 100));
    EXPECT_TRUE(SystemVolumeSettleOpen(100, 100, 100 + kSystemVolumeSettleQuietTicks - 1));
    EXPECT_FALSE(SystemVolumeSettleOpen(100, 100, 100 + kSystemVolumeSettleQuietTicks));
    EXPECT_TRUE(SystemVolumeSettleOpen(100, 5000, 5000 + kSystemVolumeSettleQuietTicks - 1));
    EXPECT_FALSE(SystemVolumeSettleOpen(0, kSystemVolumeSettleMaxTicks - 1, kSystemVolumeSettleMaxTicks));

    // Late passes (settle task) and full passes (deferred volume waits)
    // from different tasks never scan GPT at the same time.
    duetos::fs::fat32::internal::Fat32SetSelectionHook(&CountingHook);
    Reset();
    Fat32ProbeAllBlockDevices();
    g_gpt_in_flight.store(0);
    g_gpt_max_in_flight.store(0);
    g_gpt_calls.store(0);
    g_gpt_full_calls.store(0);
    std::thread late(
        []
        {
            for (int i = 0; i < 40; ++i)
            {
                g_generation[3].fetch_add(1u); // handle 3 "re-registered": scanned again
                duetos::fs::SystemVolumeLateStoragePass();
            }
        });
    std::thread full(
        []
        {
            for (int i = 0; i < 20; ++i)
                duetos::fs::SystemVolumeStorageProbeAll();
        });
    late.join();
    full.join();
    // A full pass may mark handle 3 seen right after a bump, so not every
    // late iteration scans; the late iterations after the full thread ends
    // always do.
    EXPECT_EQ(g_gpt_full_calls.load(), 20);
    EXPECT_TRUE(g_gpt_calls.load() > g_gpt_full_calls.load());
    EXPECT_EQ(g_gpt_max_in_flight.load(), 1);
    // A late pass with nothing new scans nothing.
    g_gpt_calls.store(0);
    duetos::fs::SystemVolumeLateStoragePass();
    EXPECT_EQ(g_gpt_calls.load(), 0);

    // Revoke hooks run once per revoke, not on an undecided (never
    // selected) registry; registration is bounded.
    EXPECT_FALSE(duetos::fs::SystemVolumeOnRevoke(nullptr));
    EXPECT_TRUE(duetos::fs::SystemVolumeOnRevoke(&CountingRevokeHook));
    g_revoke_calls.store(0);
    Reset();
    Format(0);
    Format(2);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    ForgeOwnRecord(Probe(2));
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices(); // both present: undecided
    EXPECT_EQ(g_revoke_calls.load(), 0);
    (void)Fat32Shutdown();
    std::vector<u8> stick;
    stick.swap(g_disk[2]);
    Fat32ProbeAllBlockDevices(); // recorded install selected
    stick.swap(g_disk[2]);
    (void)Probe(2); // contradicts it
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_EQ(g_revoke_calls.load(), 1);
    Fat32ProbeAllBlockDevices(); // stays revoked, no second call
    EXPECT_EQ(g_revoke_calls.load(), 1);
    u32 extra = 0;
    while (duetos::fs::SystemVolumeOnRevoke(&NoopRevokeHook))
        ++extra;
    EXPECT_EQ(extra, duetos::fs::kSystemVolumeMaxRevokeHooks - 1u);

    // The verdict is forgotten when the registry empties: an undecided
    // registry reads unavailable, an empty one does not.
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(duetos::fs::SystemVolumeUnavailable());
    (void)Fat32Shutdown();
    EXPECT_FALSE(duetos::fs::SystemVolumeUnavailable());
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(duetos::fs::SystemVolumeUnavailable());
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(Fat32ForgetVolume(2u));
    EXPECT_FALSE(duetos::fs::SystemVolumeUnavailable());

    // A selected device that vanishes (unregistered: new generation, no
    // media) adopts nothing; the settle pass still notices and revokes, and
    // the revoke hooks run.
    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    g_revoke_calls.store(0);
    g_disk[0].clear();
    g_generation[0].fetch_add(1u);
    Fat32ProbeNewBlockDevices();
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_EQ(g_revoke_calls.load(), 1);

    duetos::fs::fat32::internal::Fat32SetSelectionHook(nullptr);
}

// Round B item 2: consumers must tell "no DuetOS volume" (no baseline) from
// "DuetOS volumes, none trustworthy" (unavailable, possible tampering).
void TestUnavailable()
{
    duetos::fs::fat32::internal::Fat32SetSelectionHook(&CountingHook);
    using duetos::fs::SystemVolumeUnavailable;

    Reset(); // no volumes at all
    Fat32ProbeAllBlockDevices();
    EXPECT_FALSE(SystemVolumeUnavailable());

    Reset(); // a recorded install: selected
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    EXPECT_FALSE(SystemVolumeUnavailable());

    Format(2); // a self-consistent stick beside it: ambiguous
    ForgeOwnRecord(Probe(2));
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(SystemVolumeUnavailable());

    (void)Fat32Shutdown(); // selected, then contradicted: revoked
    std::vector<u8> stick;
    stick.swap(g_disk[2]);
    Fat32ProbeAllBlockDevices();
    EXPECT_FALSE(SystemVolumeUnavailable());
    stick.swap(g_disk[2]);
    (void)Probe(2);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_TRUE(SystemVolumeUnavailable());

    Reset(); // records exist but none matches (copied record): unavailable
    Format(0);
    Format(3);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    const std::vector<u8> copied = ReadRecordBytes(VolumeOn(0));
    WriteRecordBytes(Probe(3), copied.data(), copied.size());
    (void)Fat32Shutdown();
    g_disk[0].clear();
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(SystemVolumeUnavailable());

    duetos::fs::fat32::internal::Fat32SetSelectionHook(nullptr);
}

// IMPORTANT 2: the selection is bound to the block device generation; a RAM
// disk is never a candidate.
void TestGenerationAndRamDisk()
{
    duetos::fs::fat32::internal::Fat32SetSelectionHook(&CountingHook);
    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    // Unplug + replace behind the same handle (generation bumps twice); the
    // FAT32 volume itself is not forgotten.
    g_generation[0].store(3u);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);
    EXPECT_TRUE(VolumeOn(0) != nullptr);
    Format(1);
    (void)Probe(1); // any later adoption re-checks: revoked, not re-pointed
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    g_generation[0].store(1u);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    duetos::fs::fat32::internal::Fat32SetSelectionHook(nullptr);

    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    g_ram_backed[0].store(true);
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::NoOwnedVolumes);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
}

// NIT: trailing dots / spaces name the same directory on Windows / UEFI.
void TestTrailingDotSpaceReserved()
{
    using duetos::fs::PathIsSystemReservedShape;
    EXPECT_TRUE(PathIsSystemReservedShape("/EFI."));
    EXPECT_TRUE(PathIsSystemReservedShape("/EFI./BOOT/BOOTX64.EFI"));
    EXPECT_TRUE(PathIsSystemReservedShape("/boot "));
    EXPECT_TRUE(PathIsSystemReservedShape("/boot . /grub.cfg"));
    EXPECT_TRUE(PathIsSystemReservedShape("/GUARD.DAT. "));
    EXPECT_FALSE(PathIsSystemReservedShape("/EFIX."));
    EXPECT_FALSE(PathIsSystemReservedShape("/..."));
    EXPECT_FALSE(PathIsSystemReservedShape("/docs/EFI."));

    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect() == SystemVolumeSelectResult::Selected);
    const Volume* esp = Fat32EspVolume();
    EXPECT_FALSE(Fat32MkdirAtPath(esp, "/EFI."));
    EXPECT_FALSE(Fat32MkdirAtPath(esp, "/boot "));
    EXPECT_EQ(Fat32CreateAtPath(esp, "/EFI. ", kPayload, 3), -1);
    EXPECT_TRUE(Fat32MkdirAtPath(esp, "/EFIX"));
}

// L15 (#33 BLOCKING #6): replacing a disk behind the same block handle bumps
// its generation. Stale Volume* handles must fail closed with zero writes to
// the replacement disk, and re-probing the handle must retire the stale slot
// (without reaping/writing to the replacement disk) and mount the new disk
// cleanly.
void TestFat32SameHandleReplacementRetiresStaleVolume()
{
    Reset();
    Format(0);
    const Volume* v_old = Probe(0);
    EXPECT_TRUE(v_old != nullptr);
    EXPECT_EQ(v_old->block_generation, 1u);
    const char kOldData[] = "old-disk-payload";
    EXPECT_EQ(Fat32CreateInRoot(v_old, "OLD.TXT", kOldData, sizeof(kOldData) - 1u),
              static_cast<i64>(sizeof(kOldData) - 1u));
    DirEntry old_ent{};
    EXPECT_TRUE(Fat32LookupPath(v_old, "/OLD.TXT", &old_ent));
    EXPECT_TRUE(Fat32FindInRoot(v_old, "OLD.TXT") != nullptr);
    const Volume stale_copy = *v_old;

    // Build a distinct formatted FAT32 disk image on scratch handle 4 with NEW.TXT.
    Format(4);
    const Volume* v_tmp = Probe(4);
    const char kNewData[] = "replacement-disk";
    EXPECT_EQ(Fat32CreateInRoot(v_tmp, "NEW.TXT", kNewData, sizeof(kNewData) - 1u),
              static_cast<i64>(sizeof(kNewData) - 1u));
    EXPECT_TRUE(Fat32ForgetVolume(4u));

    // Swap replacement disk onto handle 0 and bump generation without calling
    // Fat32ForgetVolume(0).
    g_disk[0] = g_disk[4];
    g_generation[0].store(3u);
    g_read_calls[0].store(0u);
    g_write_calls[0].store(0u);

    // Before re-probe, every read/lookup/write/sync through the stale slot must
    // fail closed and perform ZERO writes on the replacement disk.
    char buf[32] = {};
    EXPECT_TRUE(Fat32FindInRoot(v_old, "OLD.TXT") == nullptr);
    EXPECT_FALSE(Fat32LookupPath(v_old, "/OLD.TXT", &old_ent));
    EXPECT_EQ(Fat32ReadFile(v_old, &old_ent, buf, sizeof(buf)), -1);
    EXPECT_EQ(Fat32ReadAt(v_old, &old_ent, 0, buf, sizeof(buf)), -1);
    EXPECT_EQ(Fat32CreateInRoot(v_old, "CLOBBER.TXT", kOldData, 4), -1);
    EXPECT_FALSE(Fat32DeleteAtPath(v_old, "/OLD.TXT"));
    EXPECT_TRUE(Fat32SyncStatus(v_old) == Fat32SyncResult::Failed);
    EXPECT_EQ(g_write_calls[0].load(), 0u);

    // Re-probing handle 0 retires the stale slot cleanly (no orphan reap writes
    // to the replacement disk) and mounts the new disk at generation 3.
    u32 idx = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx));
    const Volume* v_new = Fat32Volume(idx);
    EXPECT_TRUE(v_new != nullptr);
    EXPECT_EQ(v_new->block_generation, 3u);
    EXPECT_EQ(g_write_calls[0].load(), 0u);
    DirEntry new_ent{};
    EXPECT_FALSE(Fat32LookupPath(v_new, "/OLD.TXT", &new_ent));
    EXPECT_TRUE(Fat32LookupPath(v_new, "/NEW.TXT", &new_ent));
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Fat32ReadFile(v_new, &new_ent, buf, sizeof(buf)), static_cast<i64>(sizeof(kNewData) - 1u));
    EXPECT_EQ(std::memcmp(buf, kNewData, sizeof(kNewData) - 1u), 0);

    // The saved stale Volume snapshot (gen 1) still fails closed with 0 writes.
    g_write_calls[0].store(0u);
    EXPECT_EQ(Fat32CreateInRoot(&stale_copy, "STALE.TXT", kOldData, 4), -1);
    EXPECT_EQ(Fat32ReadAt(&stale_copy, &old_ent, 0, buf, sizeof(buf)), -1);
    EXPECT_EQ(g_write_calls[0].load(), 0u);

    // Replacing handle 0 with a non-FAT blank disk at gen 5 and re-probing
    // retires the old volume instead of falsely returning AlreadyMounted.
    g_disk[0].assign(static_cast<std::size_t>(kFormatSectors) * kSectorBytes, 0u);
    g_generation[0].store(5u);
    EXPECT_FALSE(Fat32Probe(0u, &idx));
    EXPECT_TRUE(VolumeOn(0u) == nullptr);
}

// L15 r3 (B7): Reusing the EXACT same FAT32 registry slot (`&g_volumes[idx]`)
// for a replacement disk must reject any DirEntry resolved from the retired
// mount incarnation with zero I/O reaching the replacement media, while a fresh
// lookup on that same `Volume*` reads the replacement cleanly.
void TestFat32SameSlotReuseRejectsStaleEntry()
{
    Reset();
    Format(0);
    u32 idx_old = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx_old));
    const Volume* const v_slot = Fat32Volume(idx_old);
    EXPECT_TRUE(v_slot != nullptr);
    const u64 inc_old = v_slot->mount_incarnation;
    EXPECT_NE(inc_old, 0u);

    constexpr char kOldData[] = "OLD-MEDIA-PAYLOAD";
    constexpr char kNewData[] = "NEW-SECRET-MEDIA!";
    EXPECT_EQ(Fat32CreateInRoot(v_slot, "OLD.TXT", kOldData, sizeof(kOldData) - 1u),
              static_cast<i64>(sizeof(kOldData) - 1u));
    DirEntry old_ent{};
    EXPECT_TRUE(Fat32LookupPath(v_slot, "/OLD.TXT", &old_ent));
    EXPECT_EQ(old_ent.mount_incarnation, inc_old);

    // Prepare a completely separate replacement FAT32 image on handle 4, then
    // swap it onto handle 0 at generation 3 and re-probe so the EXACT same
    // registry slot pointer (`v_slot`) is reused for the replacement media.
    Format(4);
    const Volume* v_prep = Probe(4);
    EXPECT_TRUE(v_prep != nullptr);
    EXPECT_EQ(Fat32CreateInRoot(v_prep, "NEW.TXT", kNewData, sizeof(kNewData) - 1u),
              static_cast<i64>(sizeof(kNewData) - 1u));
    EXPECT_TRUE(Fat32ForgetVolume(4u));

    g_disk[0] = g_disk[4];
    g_generation[0].store(3u);
    u32 idx_new = 99u;
    EXPECT_TRUE(Fat32Probe(0u, &idx_new));
    EXPECT_EQ(idx_new, idx_old);
    EXPECT_EQ(Fat32Volume(idx_new), v_slot);
    EXPECT_NE(v_slot->mount_incarnation, 0u);
    EXPECT_NE(v_slot->mount_incarnation, inc_old);

    // Every read/write entry point using the stale `old_ent` against the reused
    // `v_slot` pointer must fail closed with ZERO I/O on the replacement disk.
    g_read_calls[0].store(0u);
    g_write_calls[0].store(0u);
    char buf[64] = {};
    EXPECT_EQ(Fat32ReadAt(v_slot, &old_ent, 0, buf, sizeof(buf)), -1);
    EXPECT_EQ(Fat32ReadFile(v_slot, &old_ent, buf, sizeof(buf)), -1);
    u32 stream_chunks = 0u;
    auto count_cb = [](const u8*, u64, void* ctx) -> bool
    {
        ++(*static_cast<u32*>(ctx));
        return true;
    };
    EXPECT_FALSE(Fat32ReadFileStream(v_slot, &old_ent, count_cb, &stream_chunks));
    EXPECT_EQ(stream_chunks, 0u);
    EXPECT_EQ(Fat32WriteInPlace(v_slot, &old_ent, 0, "XXXX", 4u), -1);
    EXPECT_EQ(g_read_calls[0].load(), 0u);
    EXPECT_EQ(g_write_calls[0].load(), 0u);

    // Fresh lookup against the reused slot carries the new mount incarnation
    // and reads the replacement file cleanly.
    DirEntry new_ent{};
    EXPECT_TRUE(Fat32LookupPath(v_slot, "/NEW.TXT", &new_ent));
    EXPECT_EQ(new_ent.mount_incarnation, v_slot->mount_incarnation);
    std::memset(buf, 0, sizeof(buf));
    EXPECT_EQ(Fat32ReadAt(v_slot, &new_ent, 0, buf, sizeof(buf)), static_cast<i64>(sizeof(kNewData) - 1u));
    EXPECT_EQ(std::memcmp(buf, kNewData, sizeof(kNewData) - 1u), 0);
}

// L15 r3 (I3): Plugging and removing > kMaxVolumes (16) distinct block handles
// must sweep removed mounts on every changed-registry pass without hitting
// RegistryFull and without writing orphan cleanup to removed media.
void TestFat32DeadSlotSweepExceedsMaxVolumesWithoutRegistryFull()
{
    Reset();
    g_active_disk_count.store(kDisks);

    // Format one template FAT32 image on handle 0, then copy it into 20 fresh
    // handles (5..24) one cycle at a time, unplugging the previous handle each
    // cycle. That exceeds kMaxVolumes (16) without ever reusing a handle.
    Format(0);
    const std::vector<u8> template_img = g_disk[0];
    g_disk[0].clear();
    g_disk[0].shrink_to_fit();
    g_alive[0].store(false);

    for (u32 h = kBaseDisks; h < kDisks; ++h)
    {
        if (h > kBaseDisks)
        {
            const u32 prev = h - 1u;
            g_write_calls[prev].store(0u);
            g_alive[prev].store(false);
        }
        g_disk[h] = template_img;
        g_generation[h].store(1u);
        g_alive[h].store(true);
        Fat32ProbeNewBlockDevices();
        const Volume* v = VolumeOn(h);
        EXPECT_TRUE(v != nullptr);
        if (h > kBaseDisks)
        {
            const u32 prev = h - 1u;
            EXPECT_TRUE(VolumeOn(prev) == nullptr);
            EXPECT_EQ(g_write_calls[prev].load(), 0u);
            g_disk[prev].clear();
            g_disk[prev].shrink_to_fit();
        }
    }

    // Final unplug-only pass with zero new handles must also sweep the last
    // removed volume.
    const u32 last_h = kDisks - 1u;
    g_write_calls[last_h].store(0u);
    g_alive[last_h].store(false);
    Fat32ProbeNewBlockDevices();
    EXPECT_TRUE(VolumeOn(last_h) == nullptr);
    EXPECT_EQ(g_write_calls[last_h].load(), 0u);
    EXPECT_EQ(Fat32VolumeCount(), 0u);
    Reset();
}

// L15 r3 (I3): PackSelection must use `v->block_generation` (never the live
// replacement generation), Candidate must reject stale mounted volumes, and
// Fat32ForgetVolumeForGeneration must refuse mismatched generations.
void TestPackSelectionAndCandidateRejectStaleMountedGeneration()
{
    Reset();
    Format(0);
    const Volume* v0 = Probe(0);
    EXPECT_TRUE(v0 != nullptr);
    EXPECT_EQ(v0->block_generation, 1u);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(v0, nullptr));

    // Generation-checked forget rejects 0 and mismatched generations.
    EXPECT_FALSE(Fat32ForgetVolumeForGeneration(0u, 0u));
    EXPECT_FALSE(Fat32ForgetVolumeForGeneration(0u, 99u));
    EXPECT_TRUE(VolumeOn(0u) == v0);

    // Simulate a replacement disk appearing on handle 0 (gen moved to 7)
    // BEFORE reprobe/sweep: `v0` still has mounted `block_generation == 1`.
    g_generation[0].store(7u);

    // Publishing `v0` directly must fail closed (never pack live gen 7 under
    // stale mounted geometry).
    duetos::fs::fat32::internal::Fat32SetSelectedVolumes(v0, nullptr,
                                                         duetos::fs::fat32::internal::Fat32SelectionState::Selected);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(duetos::fs::fat32::internal::Fat32SelectionStateNow() ==
                duetos::fs::fat32::internal::Fat32SelectionState::Unresolved);

    // Selection pass must also ignore stale `v0` via Candidate().
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::NoOwnedVolumes);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);

    // Exact generation forget retires the stale volume cleanly.
    EXPECT_TRUE(Fat32ForgetVolumeForGeneration(0u, 1u));
    EXPECT_TRUE(VolumeOn(0u) == nullptr);
}

// L15 r4 (#134 B3 + I3): SystemVolumeLookupRootFile must check volume liveness
// under guard and stamp `mount_incarnation` on the returned DirEntry so
// subsequent Fat32ReadAt succeeds on a healthy mounted registry volume; also
// verifies Fat32FindInRootCopy, Fat32EntryMatchesLiveVolume, and fail-closed
// Fat32VolumeIsReadOnly on a forgotten volume.
void TestSystemVolumeLookupRootFileAndGuardedReaders()
{
    Reset();
    Format(0);
    const Volume* v = Probe(0);
    EXPECT_TRUE(v != nullptr);
    const u64 inc = Fat32VolumeMountIncarnation(v);
    EXPECT_NE(inc, 0u);
    EXPECT_FALSE(Fat32VolumeIsReadOnly(v));

    const u8 payload[16] = {'S', 'E', 'A', 'L', '-', 'O', 'K', '-', '1', '2', '3', '4', '5', '6', '7', '8'};
    EXPECT_EQ(Fat32CreateInRoot(v, "ROOTREAD.BIN", payload, sizeof(payload)), static_cast<i64>(sizeof(payload)));

    DirEntry ent{};
    EXPECT_TRUE(duetos::fs::SystemVolumeLookupRootFile(v, "ROOTREAD.BIN", &ent) == duetos::fs::SystemFileLookup::Found);
    EXPECT_EQ(ent.mount_incarnation, inc);
    EXPECT_NE(ent.slot_pos, 0u);
    u8 out[16] = {};
    EXPECT_EQ(Fat32ReadAt(v, &ent, 0, out, sizeof(out)), static_cast<i64>(sizeof(payload)));
    EXPECT_EQ(std::memcmp(out, payload, sizeof(payload)), 0);

    // Fat32FindInRootCopy stamps mount_incarnation and returns caller-owned copy.
    DirEntry copy{};
    EXPECT_TRUE(Fat32FindInRootCopy(v, "ROOTREAD.BIN", &copy));
    EXPECT_EQ(copy.mount_incarnation, inc);
    EXPECT_TRUE(Fat32EntryMatchesLiveVolume(v, copy));

    // Slotless entry with mount_incarnation == 0 must be rejected on a mounted
    // registry volume (I3: RefreshFat32HandleEntry fails closed).
    DirEntry zero_root{};
    EXPECT_FALSE(Fat32EntryMatchesLiveVolume(v, zero_root));

    // Forgotten volume: Fat32VolumeIsReadOnly fails closed (true) and
    // SystemVolumeLookupRootFile returns Error.
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(Fat32VolumeIsReadOnly(v));
    EXPECT_TRUE(duetos::fs::SystemVolumeLookupRootFile(v, "ROOTREAD.BIN", &ent) == duetos::fs::SystemFileLookup::Error);
}

// L15 r4 (#134 B4): a stale or zero Fat32ProbeForGeneration call must return
// false WITHOUT evicting or mutating a healthy replacement mount on the same
// block handle.
void TestStaleFat32ProbeForGenerationDoesNotEvictReplacement()
{
    Reset();
    Format(0);
    g_generation[0].store(3u);
    u32 idx = 99u;
    u64 inc = 0u;
    EXPECT_TRUE(Fat32ProbeForGeneration(0u, 3u, &idx, &inc));
    EXPECT_NE(inc, 0u);
    const Volume* v = Fat32Volume(idx);
    EXPECT_TRUE(v != nullptr);
    const u8 msg[4] = {'G', 'E', 'N', '3'};
    EXPECT_EQ(Fat32CreateInRoot(v, "LIVE.TXT", msg, sizeof(msg)), 4);

    // Stale old generation (1) and invalid generation (0) must both fail
    // WITHOUT disturbing the healthy gen-3 mount.
    u32 dummy_idx = 99u;
    u64 dummy_inc = 0u;
    EXPECT_FALSE(Fat32ProbeForGeneration(0u, 1u, &dummy_idx, &dummy_inc));
    EXPECT_FALSE(Fat32ProbeForGeneration(0u, 0u, &dummy_idx, &dummy_inc));
    EXPECT_TRUE(Fat32Volume(idx) == v);
    EXPECT_EQ(Fat32VolumeMountIncarnation(v), inc);

    DirEntry live{};
    EXPECT_TRUE(Fat32LookupPath(v, "/LIVE.TXT", &live));
    u8 rd[4] = {};
    EXPECT_EQ(Fat32ReadAt(v, &live, 0, rd, sizeof(rd)), 4);
    EXPECT_EQ(std::memcmp(rd, msg, sizeof(msg)), 0);
}

// L15 r4 (#134 B7 + I1 + I2):
//   - Fat32ListDirWindowAtSlot root cursor uses mount_incarnation and rejects
//     same-slot + same-handle remounts;
//   - Fat32PinnedVolumeGuard & SystemVolumeRecordInstallPinned reject a volume
//     whose slot was recycled to a newer mount_incarnation with 0 disk writes;
//   - Fat32SetSelectedVolumesPinned rejects an outdated mount_incarnation even
//     when the recycled slot now holds another live volume (selection ABA).
void TestIncarnationPinningAcrossRootCursorInstallAndSelection()
{
    Reset();
    Format(0);
    u32 idx1 = 99u;
    u64 inc1 = 0u;
    EXPECT_TRUE(Fat32ProbeForGeneration(0u, 1u, &idx1, &inc1));
    EXPECT_NE(inc1, 0u);
    const Volume* v1 = Fat32Volume(idx1);
    EXPECT_TRUE(v1 != nullptr);

    DirEntry root1{};
    EXPECT_TRUE(Fat32LookupPath(v1, "/", &root1));
    EXPECT_EQ(root1.mount_incarnation, inc1);
    DirEntry wbuf[4]{};
    u64 wnext = 0;
    bool wend = false;
    EXPECT_TRUE(
        Fat32ListDirWindowAtSlot(v1, v1->root_cluster, 0u, root1.mount_incarnation, 0u, wbuf, 4u, &wnext, &wend) >= 0);

    // Verify pinned install record succeeds on matching (handle, gen, inc1).
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstallPinned(v1, 0u, 1u, inc1, nullptr, 0u, 0u, 0u));

    // Replace media behind the EXACT SAME handle (0) and registry slot (idx1).
    EXPECT_TRUE(Fat32ForgetVolumeForGeneration(0u, 1u));
    Format(0);
    g_generation[0].store(2u);
    u32 idx2 = 99u;
    u64 inc2 = 0u;
    EXPECT_TRUE(Fat32ProbeForGeneration(0u, 2u, &idx2, &inc2));
    EXPECT_EQ(idx2, idx1);
    EXPECT_NE(inc2, inc1);
    const Volume* v2 = Fat32Volume(idx2);
    EXPECT_TRUE(v2 == v1);

    // I2: stale root cursor from inc1 is rejected on same-slot/same-handle v2.
    EXPECT_EQ(Fat32ListDirWindowAtSlot(v2, v2->root_cluster, 0u, root1.mount_incarnation, 0u, wbuf, 4u, &wnext, &wend),
              -1);
    EXPECT_TRUE(Fat32ListDirWindowAtSlot(v2, v2->root_cluster, 0u, inc2, 0u, wbuf, 4u, &wnext, &wend) >= 0);

    // B7: Fat32PinnedVolumeGuard and SystemVolumeRecordInstallPinned fail
    // closed against stale inc1 (0 writes to replacement media).
    g_write_calls[0].store(0u);
    {
        Fat32PinnedVolumeGuard stale_pin(v2, 0u, 1u, inc1);
        EXPECT_FALSE(stale_pin.Valid());
    }
    {
        Fat32PinnedVolumeGuard stale_inc_only(v2, 0u, 2u, inc1);
        EXPECT_FALSE(stale_inc_only.Valid());
    }
    EXPECT_FALSE(duetos::fs::SystemVolumeRecordInstallPinned(v2, 0u, 1u, inc1, nullptr, 0u, 0u, 0u));
    EXPECT_EQ(g_write_calls[0].load(), 0u);

    // I1: selection ABA — publishing v2 with stale inc1 from an earlier
    // Decide() must fail closed (Unresolved) instead of publishing v2.
    duetos::fs::fat32::internal::Fat32SetSelectedVolumesPinned(
        v2, inc1, 1u, nullptr, 0u, 0u, duetos::fs::fat32::internal::Fat32SelectionState::Selected);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(duetos::fs::fat32::internal::Fat32SelectionStateNow() ==
                duetos::fs::fat32::internal::Fat32SelectionState::Unresolved);

    // Matching (v2, inc2, 2u) publishes cleanly and resolves via locked ResolveSelection.
    duetos::fs::fat32::internal::Fat32SetSelectedVolumesPinned(
        v2, inc2, 2u, nullptr, 0u, 0u, duetos::fs::fat32::internal::Fat32SelectionState::Selected);
    EXPECT_TRUE(Fat32SystemVolume() == v2);
}

// L15 (gpt-no-reprobe-after-settle): after the settle window the selection
// is frozen. A hot-plugged volume carrying a second matching System record
// must not contradict (revoke) the selection; a selected volume that
// vanishes still revokes. Runs last: the freeze is one-way and process-wide.
void TestFrozenSelectionAfterSettle()
{
    duetos::fs::fat32::internal::Fat32SetSelectionHook(&CountingHook);
    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices();
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);

    duetos::fs::SystemVolumeFreezeSelection();
    EXPECT_TRUE(duetos::fs::SystemVolumeSelectionFrozen());

    // A self-consistent stick plugged in after the window: before the
    // freeze this revoked the selection (denial of persistence by stick).
    Format(2);
    ForgeOwnRecord(Probe(2));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::Selected);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Selected);
    EXPECT_EQ(HandleOf(Fat32SystemVolume()), 0u);
    EXPECT_FALSE(duetos::fs::SystemVolumeUnavailable());

    // The selected device is replaced behind its handle: still revokes.
    g_generation[0].store(5u);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(false) == SystemVolumeSelectResult::Revoked);
    EXPECT_TRUE(Fat32SelectionStateNow() == Fat32SelectionState::Revoked);
    EXPECT_TRUE(duetos::fs::SystemVolumeUnavailable());
    g_generation[0].store(1u);
    duetos::fs::fat32::internal::Fat32SetSelectionHook(nullptr);
}

#if defined(DUETOS_L15_FROZEN_TAMPER)
// L15: an ambiguous (tamper) decision latched before the freeze survives
// it; a post-window volume can neither select nor clear the latch.
void TestFrozenTamperLatchSurvives()
{
    duetos::fs::fat32::internal::Fat32SetSelectionHook(&CountingHook);
    Reset();
    Format(0);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(Probe(0), nullptr));
    Format(2);
    ForgeOwnRecord(Probe(2));
    (void)Fat32Shutdown();
    Fat32ProbeAllBlockDevices();
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(duetos::fs::SystemVolumeUnavailable());

    duetos::fs::SystemVolumeFreezeSelection();
    // The forged stick is forgotten after the window and a new volume
    // probes: without the freeze the next full pass would select disk 0
    // from its record and clear the tamper state.
    EXPECT_TRUE(Fat32ForgetVolume(2u));
    Format(3);
    (void)Probe(3);
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::Ambiguous);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);
    EXPECT_TRUE(duetos::fs::SystemVolumeUnavailable());

    // Emptying the FAT32 registry completely (Fat32ForgetVolume on every
    // remaining volume) AND calling Fat32Shutdown() must NEVER clear the
    // permanently latched post-freeze tamper verdict.
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    EXPECT_TRUE(Fat32ForgetVolume(3u));
    EXPECT_EQ(Fat32VolumeCount(), 0u);
    EXPECT_TRUE(duetos::fs::SystemVolumeUnavailable());
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::Ambiguous);

    (void)Fat32Shutdown();
    EXPECT_TRUE(duetos::fs::SystemVolumeUnavailable());
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::Ambiguous);
    duetos::fs::fat32::internal::Fat32SetSelectionHook(nullptr);
}
#endif // DUETOS_L15_FROZEN_TAMPER

// L15 r5 (#141 B1): Fat32TryAcquireEspVolume must acquire ONLY the actual
// selected ESP's per-volume slot with a bound so kheartbeat never deadlocks
// when a task wedges holding the ESP mutex (even on a non-zero slot where
// slot 0 is uncontended).
void TestTryAcquireEspVolumeBoundedOnNonZeroSlot()
{
    Reset();
    Format(0); // slot 0: system
    Format(1); // slot 1: ESP (non-zero slot!)
    const Volume* sys = Probe(0);
    const Volume* esp = Probe(1);
    EXPECT_TRUE(sys != nullptr && esp != nullptr);
    EXPECT_TRUE(esp != Fat32Volume(0));
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(esp, sys));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::Selected);
    EXPECT_TRUE(Fat32EspVolume() == esp);

    // Hold ONLY the selected ESP's slot mutex (slot 1) on another thread;
    // slot 0 stays completely free.
    std::atomic<bool> holding{false};
    std::atomic<bool> release{false};
    std::thread holder(
        [&]()
        {
            EXPECT_TRUE(Fat32BeginBestEffortForVolume(esp, 50));
            holding.store(true, std::memory_order_release);
            while (!release.load(std::memory_order_acquire))
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            Fat32EndBestEffortForVolume(esp);
        });
    const auto wait_start = std::chrono::steady_clock::now();
    while (!holding.load(std::memory_order_acquire))
    {
        if (std::chrono::steady_clock::now() - wait_start > std::chrono::seconds(5))
            break;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    EXPECT_TRUE(holding.load(std::memory_order_acquire));

    const Volume* acquired = nullptr;
    EXPECT_TRUE(Fat32TryAcquireEspVolume(/*timeout_ticks=*/5u, &acquired) == Fat32TryStatus::Busy);
    EXPECT_TRUE(acquired == nullptr);

    release.store(true, std::memory_order_release);
    holder.join();

    // Once the holder drops slot 1, Fat32TryAcquireEspVolume acquires it cleanly.
    EXPECT_TRUE(Fat32TryAcquireEspVolume(/*timeout_ticks=*/5u, &acquired) == Fat32TryStatus::Ok);
    EXPECT_TRUE(acquired == esp);
    if (acquired != nullptr)
        Fat32EndBestEffortForVolume(acquired);
}

// L15 r5 (#141 I5): SystemVolumeRecordInstallPinned must reject a split
// install whose FAT32 system volume pointer vanished (system_fat32 == nullptr
// with non-zero sys_incarnation) instead of silently writing a combined ESP.
void TestRecordInstallPinnedRejectsMissingSplitSystemVolume()
{
    Reset();
    Format(0);
    Format(1);
    u32 esp_idx = 99u;
    u64 esp_inc = 0u;
    EXPECT_TRUE(Fat32ProbeForGeneration(0u, 1u, &esp_idx, &esp_inc));
    const Volume* esp = Fat32Volume(esp_idx);
    EXPECT_TRUE(esp != nullptr && esp_inc != 0u);

    EXPECT_FALSE(duetos::fs::SystemVolumeRecordInstallPinned(esp, 0u, 1u, esp_inc, /*system_fat32=*/nullptr, 1u, 1u,
                                                             /*sys_incarnation=*/42u));
    // Combined install (DuetFS system: system_fat32 == nullptr && sys_incarnation == 0) still succeeds.
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstallPinned(esp, 0u, 1u, esp_inc, /*system_fat32=*/nullptr, 1u, 1u,
                                                            /*sys_incarnation=*/0u));
}

// L15 r5 (#141 I6): late ESP attachment when the optional ESP vanishes or
// changes incarnation before publication must preserve the valid system
// selection instead of clearing it to Unresolved while reporting Selected.
void TestLateEspAttachPreservesValidSystemOnEspRace()
{
    Reset();
    Format(0);
    Format(1);
    const Volume* sys = Probe(0);
    const Volume* esp = Probe(1);
    EXPECT_TRUE(sys != nullptr && esp != nullptr);
    const u64 sys_inc = Fat32VolumeMountIncarnation(sys);
    const u64 esp_inc = Fat32VolumeMountIncarnation(esp);
    EXPECT_NE(sys_inc, 0u);
    EXPECT_NE(esp_inc, 0u);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(esp, sys));
    // Forget ESP so initial selection picks system-only (no ESP yet).
    EXPECT_TRUE(Fat32ForgetVolume(1u));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::Selected);
    EXPECT_TRUE(Fat32SystemVolume() == sys);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);

    // Re-probe ESP (new incarnation), then simulate stale ESP incarnation race:
    // Fat32TryAttachSelectedEspPinned must return EspUnavailable AND leave the
    // existing valid system selection intact (NEVER Unresolved!).
    const Volume* esp2 = Probe(1);
    EXPECT_TRUE(esp2 != nullptr);
    const u64 esp2_inc = Fat32VolumeMountIncarnation(esp2);
    EXPECT_NE(esp2_inc, esp_inc);
    EXPECT_TRUE(duetos::fs::fat32::internal::Fat32TryAttachSelectedEspPinned(
                    sys, sys_inc, 1u, esp2, /*stale esp_inc=*/esp_inc, 1u,
                    duetos::fs::fat32::internal::Fat32SelectionState::Selected) ==
                duetos::fs::fat32::internal::Fat32EspAttachStatus::EspUnavailable);
    EXPECT_TRUE(Fat32SystemVolume() == sys);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);
    EXPECT_TRUE(duetos::fs::fat32::internal::Fat32SelectionStateNow() ==
                duetos::fs::fat32::internal::Fat32SelectionState::Selected);

    // With the current incarnation, late ESP attaches cleanly.
    EXPECT_TRUE(duetos::fs::fat32::internal::Fat32TryAttachSelectedEspPinned(
                    sys, sys_inc, 1u, esp2, esp2_inc, 1u, duetos::fs::fat32::internal::Fat32SelectionState::Selected) ==
                duetos::fs::fat32::internal::Fat32EspAttachStatus::Attached);
    EXPECT_TRUE(Fat32SystemVolume() == sys);
    EXPECT_TRUE(Fat32EspVolume() == esp2);

    // Stale system incarnation returns SystemUnavailable.
    EXPECT_TRUE(
        duetos::fs::fat32::internal::Fat32TryAttachSelectedEspPinned(
            sys, sys_inc + 99u, 1u, esp2, esp2_inc, 1u, duetos::fs::fat32::internal::Fat32SelectionState::Selected) ==
        duetos::fs::fat32::internal::Fat32EspAttachStatus::SystemUnavailable);

    // L15 r6 N1: Fat32TryAcquireEspVolume with null out_vol must fail closed
    // BEFORE acquiring the volume lock (so a subsequent valid acquire succeeds
    // and is never stranded or falsely Busy).
    EXPECT_TRUE(duetos::fs::fat32::Fat32TryAcquireEspVolume(duetos::fs::fat32::kFat32BestEffortTicks, nullptr) ==
                duetos::fs::fat32::Fat32TryStatus::None);
    const Volume* acquired_esp = nullptr;
    EXPECT_TRUE(duetos::fs::fat32::Fat32TryAcquireEspVolume(duetos::fs::fat32::kFat32BestEffortTicks, &acquired_esp) ==
                duetos::fs::fat32::Fat32TryStatus::Ok);
    EXPECT_TRUE(acquired_esp == esp2);
    duetos::fs::fat32::Fat32EndBestEffortForVolume(acquired_esp);

    // Hold esp's slot lock on a dedicated blocker thread so the main thread
    // never holds esp's slot lock across Fat32ForgetVolume(0u) (which takes
    // Fat32MountGuard -> slot 0; holding slot 1 -> Fat32MountGuard on one
    // thread inverts Fat32Shutdown's lock order and trips TSan).
    auto hold_esp_on_thread =
        [](const Volume* esp_vol, std::atomic<bool>& release, std::atomic<bool>& acquired, std::atomic<bool>& done)
    {
        const bool ok =
            duetos::fs::fat32::Fat32BeginBestEffortForVolume(esp_vol, duetos::fs::fat32::kFat32BestEffortTicks);
        acquired.store(ok, std::memory_order_release);
        done.store(true, std::memory_order_release);
        if (!ok)
            return;
        while (!release.load(std::memory_order_acquire))
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        duetos::fs::fat32::Fat32EndBestEffortForVolume(esp_vol);
    };
    auto wait_esp_held = [](const std::atomic<bool>& done)
    {
        while (!done.load(std::memory_order_acquire))
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };

    // L15 r6/r7 I3: exercise BOTH post-ESP-validation revalidation branches
    // (fat32.cpp:1770-1774 ESP-failure branch AND 1780-1785 pre-publish branch)
    // by holding esp2's slot lock while the worker passes PackSelection(sys)
    // and blocks on PackSelection(esp2), then forgetting sys before releasing
    // esp2's lock.
    // (a) Stale ESP + concurrent system disappearance -> SystemUnavailable (NOT EspUnavailable).
    std::atomic<bool> release_a{false};
    std::atomic<bool> acquired_a{false};
    std::atomic<bool> done_a{false};
    std::thread blocker_a(hold_esp_on_thread, esp2, std::ref(release_a), std::ref(acquired_a), std::ref(done_a));
    wait_esp_held(done_a);
    EXPECT_TRUE(acquired_a.load(std::memory_order_acquire));
    auto attach_st_a = duetos::fs::fat32::internal::Fat32EspAttachStatus::Attached;
    std::thread worker_a(
        [&]()
        {
            attach_st_a = duetos::fs::fat32::internal::Fat32TryAttachSelectedEspPinned(
                sys, sys_inc, 1u, esp2, /*stale esp_inc=*/esp_inc, 1u,
                duetos::fs::fat32::internal::Fat32SelectionState::Selected);
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    release_a.store(true, std::memory_order_release);
    blocker_a.join();
    worker_a.join();
    EXPECT_TRUE(attach_st_a == duetos::fs::fat32::internal::Fat32EspAttachStatus::SystemUnavailable);
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(false) == duetos::fs::SystemVolumeSelectResult::Revoked);
    EXPECT_TRUE(Fat32SystemVolume() == nullptr);

    // (b) Valid ESP + concurrent system disappearance -> SystemUnavailable
    // (pre-publish recheck prevents publishing an already-gone system).
    Reset();
    Format(0);
    Format(1);
    const Volume* sys2 = Probe(0);
    const Volume* esp_init = Probe(1);
    EXPECT_TRUE(sys2 != nullptr && esp_init != nullptr);
    const u64 sys2_inc = Fat32VolumeMountIncarnation(sys2);
    EXPECT_TRUE(duetos::fs::SystemVolumeRecordInstall(esp_init, sys2));
    EXPECT_TRUE(Fat32ForgetVolume(1u));
    EXPECT_TRUE(duetos::fs::SystemVolumeSelect(true) == SystemVolumeSelectResult::Selected);
    const Volume* esp3 = Probe(1);
    EXPECT_TRUE(esp3 != nullptr);
    const u64 esp3_inc = Fat32VolumeMountIncarnation(esp3);
    std::atomic<bool> release_b{false};
    std::atomic<bool> acquired_b{false};
    std::atomic<bool> done_b{false};
    std::thread blocker_b(hold_esp_on_thread, esp3, std::ref(release_b), std::ref(acquired_b), std::ref(done_b));
    wait_esp_held(done_b);
    EXPECT_TRUE(acquired_b.load(std::memory_order_acquire));
    auto attach_st_b = duetos::fs::fat32::internal::Fat32EspAttachStatus::Attached;
    std::thread worker_b(
        [&]()
        {
            attach_st_b = duetos::fs::fat32::internal::Fat32TryAttachSelectedEspPinned(
                sys2, sys2_inc, 1u, esp3, /*valid esp3_inc=*/esp3_inc, 1u,
                duetos::fs::fat32::internal::Fat32SelectionState::Selected);
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT_TRUE(Fat32ForgetVolume(0u));
    release_b.store(true, std::memory_order_release);
    blocker_b.join();
    worker_b.join();
    EXPECT_TRUE(attach_st_b == duetos::fs::fat32::internal::Fat32EspAttachStatus::SystemUnavailable);
    EXPECT_TRUE(Fat32EspVolume() == nullptr);
}

} // namespace

int main()
{
    Reset();
#if defined(DUETOS_L15_FROZEN_TAMPER)
    TestFrozenTamperLatchSurvives();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("system_volume_frozen_tamper_l15");
#endif
    TestRecordCodec();
    TestIdentity();
    TestInstallSelectedAnyOrder();
    TestForgedSelfConsistentStickIsAmbiguous();
    TestRecordsButNoMatch();
    TestLegacyMigration();
    TestNoPartitionTableMedia();
    TestReadOnlyAndHookLatch();
    TestForeignVolumeEfiWritable();
    TestRecordedStickBesideLegacyInstall();
    TestLateDevices();
    TestUnavailable();
    TestSettleSerialiseRevoke();
    TestGenerationAndRamDisk();
    TestTrailingDotSpaceReserved();
    TestForeignForgetLeavesSystemSlot();
    TestFrozenVolumeIsNotAForeignMount();
    TestFat32SameHandleReplacementRetiresStaleVolume();
    TestFat32SameSlotReuseRejectsStaleEntry();
    TestFat32DeadSlotSweepExceedsMaxVolumesWithoutRegistryFull();
    TestPackSelectionAndCandidateRejectStaleMountedGeneration();
    TestSystemVolumeLookupRootFileAndGuardedReaders();
    TestStaleFat32ProbeForGenerationDoesNotEvictReplacement();
    TestIncarnationPinningAcrossRootCursorInstallAndSelection();
    TestTryAcquireEspVolumeBoundedOnNonZeroSlot();
    TestRecordInstallPinnedRejectsMissingSplitSystemVolume();
    TestLateEspAttachPreservesValidSystemOnEspRace();
    TestFrozenSelectionAfterSettle();
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("system_volume_w2r");
}

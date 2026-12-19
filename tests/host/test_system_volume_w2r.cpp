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
#include <string>
#include <thread>
#include <vector>

namespace
{

constexpr duetos::u32 kSectorBytes = 512u;
constexpr duetos::u64 kFormatSectors = 70000ull;
// Handles 0..2: GPT partitions (0, 1 on disk A = handle 10; 2 on disk B =
// handle 11). Handles 3, 4: whole-device FAT32 (no partition table).
constexpr duetos::u32 kDisks = 5u;
constexpr duetos::u32 kParentA = 10u;
constexpr duetos::u32 kParentB = 11u;

std::vector<duetos::u8> g_disk[kDisks];
std::atomic<bool> g_read_only[kDisks] = {};
std::atomic<duetos::u32> g_generation[kDisks] = {};
std::atomic<bool> g_ram_backed[kDisks] = {};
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
    return kDisks;
}
u32 BlockDeviceSectorSize(u32 handle)
{
    return handle < kDisks ? kSectorBytes : 0u;
}
u64 BlockDeviceSectorCount(u32 handle)
{
    return handle < kDisks ? g_disk[handle].size() / kSectorBytes : 0u;
}
bool BlockDeviceIsWritable(u32 handle)
{
    return handle < kDisks && !g_disk[handle].empty() && !g_read_only[handle].load();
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
    return handle < kDisks;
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
    std::memcpy(buf, &g_disk[handle][static_cast<std::size_t>(lba) * kSectorBytes], std::size_t(count) * kSectorBytes);
    return 0;
}
i32 BlockDeviceWrite(u32 handle, u64 lba, u32 count, const void* buf)
{
    const u64 sectors = BlockDeviceSectorCount(handle);
    if (handle >= kDisks || buf == nullptr || lba > sectors || count > sectors - lba)
        return -1;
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
    for (u32 h = 0; h < kDisks; ++h)
    {
        g_disk[h].clear();
        g_read_only[h].store(false);
        g_generation[h].store(1u);
        g_ram_backed[h].store(false);
    }
    SetupGpt();
}

void Format(u32 handle)
{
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
    EXPECT_TRUE(Fat32MountForeignReadOnly(0u, &k));
    EXPECT_TRUE(k >= 1u);
    const Volume* sys = Fat32Volume(0u);
    EXPECT_TRUE(sys != nullptr && !sys->read_only);
    EXPECT_TRUE(Fat32Volume(k) != nullptr && Fat32Volume(k)->read_only);

    // The At-variant refuses slot 0 (RW), a free slot and an out-of-range index.
    EXPECT_FALSE(Fat32ForgetVolumeAt(0u));
    EXPECT_FALSE(Fat32ForgetVolumeAt(k + 1u));
    EXPECT_FALSE(Fat32ForgetVolumeAt(1000u));
    EXPECT_TRUE(Fat32Volume(0u) == sys);

    EXPECT_TRUE(Fat32ForgetVolumeAt(k));
    EXPECT_TRUE(Fat32Volume(k) == nullptr);
    EXPECT_TRUE(Fat32Volume(0u) == sys); // slot 0 intact
    EXPECT_TRUE(!sys->read_only && HandleOf(sys) == 0u);
    EXPECT_FALSE(Fat32ForgetVolumeAt(k)); // already gone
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

} // namespace

int main()
{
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
    (void)Fat32Shutdown();
    return duetos_host_test::finish_main("system_volume_w2r");
}

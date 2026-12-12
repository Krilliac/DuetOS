#include "fs/system_volume.h"

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/gpt.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "util/crc32.h"
#include "util/random.h"
#ifndef DUETOS_HOST_TEST
#include "core/init.h"
#endif

/*
 * System-volume selection from the install records (see system_volume.h).
 *
 * Context: kernel, task context. Runs on the boot thread from
 * Fat32ProbeAllBlockDevices (and from host tests). No locks of its own: the
 * FAT32 calls take the volume guards, the latch lives in fat32.cpp.
 */

namespace duetos::fs
{

namespace
{

constexpr u8 kMagic[8] = {'D', 'U', 'E', 'T', 'S', 'Y', 'S', 'V'};
constexpr char kBootSlotRecordPath[] = "/boot/duetos-slot.cfg";

// Record layout (offsets):
//   0 magic[8]  8 version  12 roles  16 id kind  20 reserved (0)
//   24 id[16]  40 install_id[16]  56 crc32(bytes 0..55)  60 reserved (0)
constexpr u32 kOffVersion = 8;
constexpr u32 kOffRoles = 12;
constexpr u32 kOffKind = 16;
constexpr u32 kOffId = 24;
constexpr u32 kOffInstallId = 40;
constexpr u32 kOffCrc = 56;

void PutU32(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

u32 GetU32(const u8* p)
{
    return u32(p[0]) | (u32(p[1]) << 8) | (u32(p[2]) << 16) | (u32(p[3]) << 24);
}

bool BytesEqual(const u8* a, const u8* b, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (a[i] != b[i])
            return false;
    }
    return true;
}

bool AllZero(const u8* a, u32 n)
{
    for (u32 i = 0; i < n; ++i)
    {
        if (a[i] != 0)
            return false;
    }
    return true;
}

// Does the record's identity name the volume it was read from?
bool IdentityMatches(const SystemVolumeIdentity& recorded, const SystemVolumeIdentity& actual)
{
    if (recorded.kind != actual.kind)
        return false;
    switch (actual.kind)
    {
    case SystemVolumeIdKind::GptPartition:
        return BytesEqual(recorded.id, actual.id, sizeof(actual.id));
    case SystemVolumeIdKind::NoPartitionTable:
        return true; // spoofable by design (see system_volume.h)
    case SystemVolumeIdKind::None:
        break;
    }
    return false;
}

enum class RecordRead : u8
{
    Absent,
    Bad,
    Ok,
};

RecordRead ReadRecord(const fat32::Volume* v, SystemVolumeRecord* out)
{
    fat32::DirEntry e{};
    if (!fat32::Fat32LookupPath(v, kSystemVolumeRecordPath, &e))
        return RecordRead::Absent;
    if ((e.attributes & fat32::internal::kAttrDirectory) != 0 || e.size_bytes != kSystemVolumeRecordBytes)
        return RecordRead::Bad;
    u8 buf[kSystemVolumeRecordBytes] = {};
    if (fat32::Fat32ReadAt(v, &e, 0, buf, sizeof(buf)) != static_cast<i64>(sizeof(buf)))
        return RecordRead::Bad;
    return SystemVolumeRecordDecode(buf, sizeof(buf), out) ? RecordRead::Ok : RecordRead::Bad;
}

bool WriteRecord(const fat32::Volume* v, const SystemVolumeRecord& rec)
{
    u8 buf[kSystemVolumeRecordBytes] = {};
    SystemVolumeRecordEncode(rec, buf);
    // SYSVOL.DAT is system-reserved: this is one of the kernel writers.
    SystemFileWriteScope scope(v);
    return fat32::Fat32ReplaceAtPathPreservingOld(v, kSystemVolumeRecordPath, kSystemVolumeRecordStaging, buf,
                                                  sizeof(buf)) == fat32::Fat32ReplaceStatus::Committed;
}

bool OwnedWritable(const fat32::Volume* v)
{
    return v != nullptr && fat32::Fat32VolumeIsDuetOsOwned(v) && !fat32::Fat32VolumeIsReadOnly(v);
}

bool HoldsBootSlotRecord(const fat32::Volume* v)
{
    fat32::DirEntry e{};
    return fat32::Fat32LookupPath(v, kBootSlotRecordPath, &e) && (e.attributes & fat32::internal::kAttrDirectory) == 0;
}

} // namespace

SystemVolumeIdentity SystemVolumeIdentityOf(const fat32::Volume* v)
{
    SystemVolumeIdentity id{};
    if (v == nullptr)
        return id;
    u32 parent = 0;
    u64 first_lba = 0;
    if (!drivers::storage::BlockDevicePartitionOf(v->block_handle, &parent, &first_lba))
    {
        id.kind = SystemVolumeIdKind::NoPartitionTable;
        return id;
    }
    // Newest disk record first: an install in this session re-probes the
    // disk, and the older record of the same handle describes the old table.
    for (u32 i = gpt::GptDiskCount(); i-- > 0;)
    {
        const gpt::Disk* d = gpt::GptDisk(i);
        if (d == nullptr || d->block_handle != parent)
            continue;
        const u32 count =
            (d->partition_count < gpt::kMaxPartitionsPerDisk) ? d->partition_count : gpt::kMaxPartitionsPerDisk;
        for (u32 p = 0; p < count; ++p)
        {
            const gpt::Partition& part = d->partitions[p];
            if (part.first_lba != first_lba || AllZero(part.unique_guid, gpt::kGuidBytes))
                continue;
            id.kind = SystemVolumeIdKind::GptPartition;
            for (u32 b = 0; b < gpt::kGuidBytes; ++b)
                id.id[b] = part.unique_guid[b];
            return id;
        }
        return id; // newest record of the parent has no such partition
    }
    return id; // a partition view no GPT record describes: unidentifiable
}

void SystemVolumeRecordEncode(const SystemVolumeRecord& rec, u8 out[kSystemVolumeRecordBytes])
{
    for (u32 i = 0; i < kSystemVolumeRecordBytes; ++i)
        out[i] = 0;
    for (u32 i = 0; i < sizeof(kMagic); ++i)
        out[i] = kMagic[i];
    PutU32(out + kOffVersion, kSystemVolumeRecordVersion);
    PutU32(out + kOffRoles, rec.roles);
    PutU32(out + kOffKind, static_cast<u32>(rec.identity.kind));
    for (u32 i = 0; i < 16; ++i)
    {
        out[kOffId + i] = rec.identity.id[i];
        out[kOffInstallId + i] = rec.install_id[i];
    }
    PutU32(out + kOffCrc, util::Crc32(out, kOffCrc));
}

bool SystemVolumeRecordDecode(const u8* buf, u64 len, SystemVolumeRecord* out)
{
    if (buf == nullptr || out == nullptr || len != kSystemVolumeRecordBytes)
        return false;
    if (!BytesEqual(buf, kMagic, sizeof(kMagic)) || GetU32(buf + kOffVersion) != kSystemVolumeRecordVersion)
        return false;
    if (GetU32(buf + kOffCrc) != util::Crc32(buf, kOffCrc))
        return false;
    const u32 roles = GetU32(buf + kOffRoles);
    if (roles == 0 || (roles & ~(kSystemVolumeRoleSystem | kSystemVolumeRoleEsp)) != 0)
        return false;
    const u32 kind = GetU32(buf + kOffKind);
    if (kind != static_cast<u32>(SystemVolumeIdKind::GptPartition) &&
        kind != static_cast<u32>(SystemVolumeIdKind::NoPartitionTable))
        return false;
    SystemVolumeRecord rec{};
    rec.roles = roles;
    rec.identity.kind = static_cast<SystemVolumeIdKind>(kind);
    for (u32 i = 0; i < 16; ++i)
    {
        rec.identity.id[i] = buf[kOffId + i];
        rec.install_id[i] = buf[kOffInstallId + i];
    }
    *out = rec;
    return true;
}

bool SystemVolumeRecordInstall(const fat32::Volume* esp, const fat32::Volume* system_fat32)
{
    if (esp == nullptr)
        return false;
    SystemVolumeRecord esp_rec{};
    esp_rec.identity = SystemVolumeIdentityOf(esp);
    if (esp_rec.identity.kind == SystemVolumeIdKind::None)
        return false;
    core::RandomFillBytes(esp_rec.install_id, sizeof(esp_rec.install_id));
    const bool split = (system_fat32 != nullptr && system_fat32 != esp);
    esp_rec.roles = split ? kSystemVolumeRoleEsp : (kSystemVolumeRoleEsp | kSystemVolumeRoleSystem);
    if (split)
    {
        SystemVolumeRecord sys_rec{};
        sys_rec.identity = SystemVolumeIdentityOf(system_fat32);
        if (sys_rec.identity.kind == SystemVolumeIdKind::None)
            return false;
        sys_rec.roles = kSystemVolumeRoleSystem;
        for (u32 i = 0; i < sizeof(sys_rec.install_id); ++i)
            sys_rec.install_id[i] = esp_rec.install_id[i];
        if (!WriteRecord(system_fat32, sys_rec))
            return false;
    }
    return WriteRecord(esp, esp_rec);
}

namespace
{

// Legacy installs (no record on any owned volume): adopt the first writable
// owned volume as system and the first one holding the boot-slot record as
// ESP, record them, and say so loudly. Trust on first use (system_volume.h).
SystemVolumeSelectResult MigrateLegacy(const fat32::Volume* first_owned)
{
    const fat32::Volume* esp = nullptr;
    const u32 count = fat32::Fat32VolumeCount();
    for (u32 i = 0; i < count && esp == nullptr; ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        if (OwnedWritable(v) && HoldsBootSlotRecord(v))
            esp = v;
    }
    KLOG_WARN("fs/sysvol", "no install record on any DuetOS volume: legacy migration adopts the first owned "
                           "volume as the system volume (trust on first use) and records it");
    SystemVolumeRecord sys_rec{};
    sys_rec.identity = SystemVolumeIdentityOf(first_owned);
    core::RandomFillBytes(sys_rec.install_id, sizeof(sys_rec.install_id));
    sys_rec.roles = kSystemVolumeRoleSystem | (esp == first_owned ? kSystemVolumeRoleEsp : 0u);
    bool recorded = sys_rec.identity.kind != SystemVolumeIdKind::None && WriteRecord(first_owned, sys_rec);
    if (recorded && esp != nullptr && esp != first_owned)
    {
        SystemVolumeRecord esp_rec = sys_rec;
        esp_rec.identity = SystemVolumeIdentityOf(esp);
        esp_rec.roles = kSystemVolumeRoleEsp;
        recorded = esp_rec.identity.kind != SystemVolumeIdKind::None && WriteRecord(esp, esp_rec);
    }
    if (!recorded)
        KLOG_WARN("fs/sysvol", "legacy migration could not write the install record; adopted for this boot only");
    fat32::internal::Fat32SetSelectedVolumes(first_owned, esp);
    return SystemVolumeSelectResult::Migrated;
}

} // namespace

SystemVolumeSelectResult SystemVolumeSelect()
{
    const fat32::Volume* first_owned = nullptr;
    const fat32::Volume* system = nullptr;
    SystemVolumeRecord system_rec{};
    u32 system_matches = 0;
    bool any_record = false;

    const u32 count = fat32::Fat32VolumeCount();
    for (u32 i = 0; i < count; ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        if (!OwnedWritable(v))
            continue;
        if (first_owned == nullptr)
            first_owned = v;
        SystemVolumeRecord rec{};
        const RecordRead rr = ReadRecord(v, &rec);
        if (rr == RecordRead::Absent)
            continue;
        any_record = true;
        if (rr == RecordRead::Bad)
        {
            KLOG_WARN_V("fs/sysvol", "unreadable / malformed install record on volume", i);
            continue;
        }
        if ((rec.roles & kSystemVolumeRoleSystem) == 0)
            continue;
        if (!IdentityMatches(rec.identity, SystemVolumeIdentityOf(v)))
        {
            KLOG_WARN_V("fs/sysvol", "install record does not match the volume it sits on (copied?): volume", i);
            continue;
        }
        ++system_matches;
        system = v;
        system_rec = rec;
    }

    if (first_owned == nullptr)
        return SystemVolumeSelectResult::NoOwnedVolumes; // not latched: probe again later
    if (system_matches > 1)
    {
        KLOG_WARN_V("fs/sysvol", "several volumes claim to be the recorded system volume; selecting none",
                    system_matches);
        fat32::internal::Fat32SetSelectedVolumes(nullptr, nullptr);
        return SystemVolumeSelectResult::Ambiguous;
    }
    if (system_matches == 0)
    {
        if (!any_record)
            return MigrateLegacy(first_owned);
        KLOG_WARN("fs/sysvol", "recorded system volume not found; system files stay RAM-only this boot");
        fat32::internal::Fat32SetSelectedVolumes(nullptr, nullptr);
        return SystemVolumeSelectResult::NoMatch;
    }

    // The ESP of the same install: the system volume itself, or the one
    // matching volume with the Esp role and the same install id.
    const fat32::Volume* esp = nullptr;
    if ((system_rec.roles & kSystemVolumeRoleEsp) != 0)
    {
        esp = system;
    }
    else
    {
        u32 esp_matches = 0;
        for (u32 i = 0; i < count; ++i)
        {
            const fat32::Volume* v = fat32::Fat32Volume(i);
            SystemVolumeRecord rec{};
            if (!OwnedWritable(v) || v == system || ReadRecord(v, &rec) != RecordRead::Ok)
                continue;
            if ((rec.roles & kSystemVolumeRoleEsp) == 0 ||
                !BytesEqual(rec.install_id, system_rec.install_id, sizeof(rec.install_id)) ||
                !IdentityMatches(rec.identity, SystemVolumeIdentityOf(v)))
                continue;
            ++esp_matches;
            esp = v;
        }
        if (esp_matches != 1)
        {
            if (esp_matches > 1)
                KLOG_WARN_V("fs/sysvol", "several volumes claim to be the recorded ESP; selecting none", esp_matches);
            esp = nullptr;
        }
    }
    fat32::internal::Fat32SetSelectedVolumes(system, esp);
    KLOG_INFO("fs/sysvol", "system volume selected from its install record");
    return SystemVolumeSelectResult::Selected;
}

#ifndef DUETOS_HOST_TEST
namespace
{

void SelectionHook()
{
    (void)SystemVolumeSelect();
}

::duetos::core::Result<void> RegisterSystemVolumeSelection()
{
    fat32::internal::Fat32SetSelectionHook(&SelectionHook);
    return {};
}

} // namespace

KERNEL_INITCALL(Vfs, "fs/system_volume", RegisterSystemVolumeSelection)
#endif

} // namespace duetos::fs

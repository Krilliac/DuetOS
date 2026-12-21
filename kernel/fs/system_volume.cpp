#include "fs/system_volume.h"

#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "fs/fat32_internal.h"
#include "fs/fat32_write_bounds.h"
#include "fs/gpt.h"
#include "fs/system_reserved.h"
#include "log/klog.h"
#include "util/crc32.h"
#include "util/random.h"
#include "util/wrap_arith.h"
#ifndef DUETOS_HOST_TEST
#include "arch/x86_64/serial.h"
#include "core/init.h"
#include "sched/sched.h"
#include "sync/adaptive_mutex.h"
#else
#include <mutex>
#endif

/*
 * System-volume selection from the install records (see system_volume.h).
 *
 * Context: kernel, task context. Selection runs from the FAT32 probe paths
 * (serialised by fat32.cpp; the latch lives there too) and from host tests.
 * Locks of its own: the storage-pass mutex (sleeping) around the late /
 * full storage passes, taken with no FAT32 or GPT lock held; the revoke
 * hook table is lock-free (atomic slots).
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

struct CandidateRef
{
    const fat32::Volume* vol = nullptr;
    u64 mount_incarnation = 0;
    u32 block_generation = 0;
    u32 block_handle = 0;

    bool Valid() const { return vol != nullptr && mount_incarnation != 0u && block_generation != 0u; }
    bool SameAs(const CandidateRef& o) const
    {
        return vol == o.vol && mount_incarnation == o.mount_incarnation && block_generation == o.block_generation;
    }
};

// A volume selection may consider: DuetOS-owned, writable, live at its mounted
// block generation (never a detached or replaced handle), and not a RAM disk
// (self-test scratch disks are never the system volume). Takes the volume
// guard before inspecting any Volume field and snapshots its immutable
// `(vol, mount_incarnation, block_generation, block_handle)` identity.
bool Candidate(const fat32::Volume* v, CandidateRef* out = nullptr)
{
    if (out != nullptr)
        *out = CandidateRef{};
    if (v == nullptr)
        return false;
    fat32::internal::Fat32VolumeGuard guard(v);
    if (!fat32::internal::VolumeIsLiveLocked(v) || v->mount_incarnation == 0u || v->read_only ||
        v->block_generation == 0u)
        return false;
    if (!fat32::Fat32VolumeIsDuetOsOwned(v))
        return false;
    const u32 h = v->block_handle;
    const u32 gen = v->block_generation;
    if (!drivers::storage::BlockDeviceIsAlive(h) || drivers::storage::BlockDeviceGeneration(h) != gen ||
        drivers::storage::BlockDeviceIsRamBacked(h))
        return false;
    if (out != nullptr)
    {
        out->vol = v;
        out->mount_incarnation = v->mount_incarnation;
        out->block_generation = gen;
        out->block_handle = h;
    }
    return true;
}

bool HoldsFile(const fat32::Volume* v, const char* path)
{
    fat32::DirEntry e{};
    return fat32::Fat32LookupPath(v, path, &e) && (e.attributes & fat32::internal::kAttrDirectory) == 0;
}

bool HoldsBootSlotRecord(const fat32::Volume* v)
{
    return HoldsFile(v, kBootSlotRecordPath);
}

// Files only an install (or a boot that ran from it) leaves behind. An
// unrecorded volume holding any of them is a legacy install.
bool HoldsLegacyInstallEvidence(const fat32::Volume* v)
{
    return HoldsBootSlotRecord(v) || HoldsFile(v, "/boot/.duetos-installed") || HoldsFile(v, "/GUARD.DAT") ||
           HoldsFile(v, "/TPMBASE.DAT");
}

// The physical disk a volume sits on: the parent of a partition view, else
// the device itself. Uses the snapshotted handle so no unguarded Volume read
// occurs.
u32 DiskOfHandle(u32 block_handle)
{
    u32 parent = 0;
    u64 first_lba = 0;
    return drivers::storage::BlockDevicePartitionOf(block_handle, &parent, &first_lba) ? parent : block_handle;
}

} // namespace

SystemVolumeIdentity SystemVolumeIdentityOf(const fat32::Volume* v)
{
    SystemVolumeIdentity id{};
    if (v == nullptr)
        return id;
    u32 block_handle = 0;
    {
        fat32::internal::Fat32VolumeGuard guard(v);
        if (!fat32::internal::VolumeIsLiveLocked(v))
            return id;
        block_handle = v->block_handle;
    }
    u32 parent = 0;
    u64 first_lba = 0;
    if (!drivers::storage::BlockDevicePartitionOf(block_handle, &parent, &first_lba))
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

bool SystemVolumeReadOwnRecord(const fat32::Volume* v, SystemVolumeRecord* out)
{
    if (v == nullptr || out == nullptr)
        return false;
    SystemVolumeRecord rec{};
    if (ReadRecord(v, &rec) != RecordRead::Ok || (rec.roles & kSystemVolumeRoleSystem) == 0 ||
        !IdentityMatches(rec.identity, SystemVolumeIdentityOf(v)))
        return false;
    *out = rec;
    return true;
}

namespace
{

// The strict root-directory walk behind SystemVolumeLookupRootFile.
//
// fat32::internal::WalkDirChain is not used here because this walk must report a
// distinct Error (not Absent) and runs under its own guard hold with the
// volume scratch. It decodes slots exactly as WalkDirChain does (same
// long-name rules), but only a real 0x00
// end-of-directory slot or a real on-disk end-of-chain marker means
// "the whole directory was read". All of it runs under Fat32VolumeGuard
// and reuses the volume scratch: a cluster is scanned to the end, one
// scratch-sized piece at a time, before the FAT sector for its link is read
// into the same buffer.

// A conservative cap, never past the 2 MiB a FAT directory may hold and
// tighter than that for clusters under 32 KiB: a root longer than this is
// Error, not Absent, even though Fat32LookupPath may still resolve the same
// name (fails closed here).
constexpr u32 kRootChainMaxClusters = 64;

enum class RootLink : u8
{
    Next,       // *next holds the following cluster
    EndOfChain, // an on-disk end-of-chain marker
    Error,      // the FAT read failed, or the link is free / bad / out of range
};

// Read the FAT link of `cluster` straight from the first FAT copy, with no
// FAT sector cache, keeping "read failed" apart from "end of chain".
RootLink ReadRootLink(const fat32::Volume& v, u32 cluster, u32* next)
{
    const u32 data_clusters =
        fat32::internal::VolumeDataClusterCount(v.total_sectors, v.data_start_sector, v.sectors_per_cluster);
    u64 sec_off = 0;
    u32 byte_in_sec = 0;
    if (!fat32::internal::CheckedFatEntryLocation(cluster, v.bytes_per_sector, v.fat_size_sectors, data_clusters,
                                                  &sec_off, &byte_in_sec))
        return RootLink::Error;
    u8* const scratch = fat32::internal::VolumeScratch(&v);
    if (fat32::internal::VolumeBlockRead(v, u64(v.reserved_sectors) + sec_off, 1, scratch) != 0)
        return RootLink::Error;
    const u32 link = fat32::internal::LeU32(scratch + byte_in_sec) & 0x0FFFFFFFu;
    if (link >= 0x0FFFFFF8u)
        return RootLink::EndOfChain;
    // 0 (free), 1 (reserved), 0x0FFFFFF7 (bad) and links past the data
    // region are a broken chain, never an end of the directory.
    if (link < 2u || link == 0x0FFFFFF7u || u64(link - 2u) >= u64(data_clusters))
        return RootLink::Error;
    *next = link;
    return RootLink::Next;
}

// Long-name assembly carried across slots and clusters. Mirrors
// WalkDirChain's pending_long state (ordinal clamp 1..20, one checksum for
// every fragment, matched against the short entry) so this lookup and the
// FAT32 write paths agree on every name.
struct LfnAccumulator
{
    char chars[260];
    u8 checksum;
    bool any;
    bool checksum_set;
    bool consistent;

    void Reset()
    {
        any = false;
        checksum_set = false;
        consistent = true;
    }

    void Feed(const u8* e)
    {
        static_assert((20u - 1u) * 13u + 13u <= sizeof(chars), "LFN ordinal clamp (<=20) must fit chars");
        const u8 ord = static_cast<u8>(e[0] & 0x3F);
        if (ord == 0 || ord > 20)
        {
            Reset();
            return;
        }
        const bool is_last_frag = (e[0] & 0x40) != 0;
        if (is_last_frag || !checksum_set)
        {
            if (is_last_frag)
                fat32::internal::VZero(chars, sizeof(chars));
            checksum = e[13];
            checksum_set = true;
            consistent = true;
        }
        else if (e[13] != checksum)
        {
            consistent = false;
        }
        char frag[13] = {};
        bool terminated = false;
        fat32::internal::DecodeLfnChars(e, frag, &terminated);
        const u32 base = u32(ord - 1) * 13;
        for (u32 i = 0; i < 13; ++i)
            chars[base + i] = frag[i];
        any = true;
    }

    // Replace `decoded`'s 8.3 name with the assembled long name when it
    // belongs to short entry `sfn`, then start over.
    void ApplyTo(const u8* sfn, fat32::DirEntry& decoded)
    {
        if (any && checksum_set && consistent && fat32::internal::ComputeLfnChecksum(sfn) == checksum)
        {
            u32 n = 0;
            while (n + 1 < sizeof(decoded.name) && chars[n] != 0)
            {
                decoded.name[n] = chars[n];
                ++n;
            }
            decoded.name[n] = 0;
        }
        Reset();
        fat32::internal::VZero(chars, sizeof(chars));
    }
};

enum class RootScan : u8
{
    Continue, // no match and no end-of-directory slot in this cluster
    EndOfDir, // a 0x00 slot: the directory ends here
    Found,    // *match filled
};

// Scan the piece ReadClusterPiece just loaded into the volume scratch. The
// caller asks for pieces from offset 0 on, so each starts on a sector and
// holds whole 32-byte records.
RootScan ScanRootPiece(const fat32::Volume& v, const fat32::ClusterPiece& piece, const char* want, LfnAccumulator& lfn,
                       fat32::DirEntry* match)
{
    const u8* const scratch = fat32::internal::VolumeScratch(&v) + piece.skip;
    for (u32 off = 0; off + 32 <= piece.bytes; off += 32)
    {
        const u8* e = scratch + off;
        if (e[0] == 0x00)
            return RootScan::EndOfDir;
        const u8 attr = e[11];
        if (e[0] == 0xE5 || ((attr & fat32::internal::kAttrLongName) != fat32::internal::kAttrLongName &&
                             (attr & fat32::internal::kAttrVolumeId) != 0))
        {
            lfn.Reset(); // deleted slot or volume label
            continue;
        }
        if ((attr & fat32::internal::kAttrLongName) == fat32::internal::kAttrLongName)
        {
            lfn.Feed(e);
            continue;
        }
        fat32::DirEntry decoded;
        fat32::internal::DecodeEntry(e, decoded);
        if (fat32::internal::IsDotEntry(decoded.name))
        {
            lfn.Reset();
            continue;
        }
        lfn.ApplyTo(e, decoded);
        if (!fat32::internal::NameIEqual(decoded.name, want))
            continue;
        decoded.slot_pos =
            fat32::internal::Fat32SlotPosition(v, piece.lba + off / v.bytes_per_sector, off % v.bytes_per_sector);
        decoded.slot_gen = fat32::internal::Fat32SlotGeneration(v, decoded.slot_pos);
        decoded.mount_incarnation = v.mount_incarnation;
        fat32::internal::CopyEntry(*match, decoded);
        return RootScan::Found;
    }
    return RootScan::Continue;
}

} // namespace

SystemFileLookup SystemVolumeLookupRootFile(const fat32::Volume* v, const char* name, fat32::DirEntry* out)
{
    if (v == nullptr || name == nullptr || out == nullptr)
        return SystemFileLookup::Error;
    while (*name == '/')
        ++name;
    if (*name == '\0')
        return SystemFileLookup::Error;
    for (const char* c = name; *c != '\0'; ++c)
    {
        if (*c == '/')
            return SystemFileLookup::Error; // root files only
    }
    fat32::internal::Fat32VolumeGuard guard(v);
    if (!fat32::internal::VolumeIsLiveLocked(v))
        return SystemFileLookup::Error;
    LfnAccumulator lfn{};
    fat32::DirEntry match{};
    u32 cluster = v->root_cluster;
    // A sector fits the 4 KiB scratch (ReadRootLink relies on it).
    if (!fat32::ValidateGeometry(*v))
        return SystemFileLookup::Error;
    const u32 cluster_bytes = v->sectors_per_cluster * v->bytes_per_sector;
    const u32 limit_clusters = fat32::internal::kMaxDirBytes / cluster_bytes;
    const u32 max_clusters = (limit_clusters < kRootChainMaxClusters) ? limit_clusters : kRootChainMaxClusters;
    for (u32 step = 0; step < max_clusters; ++step)
    {
        RootScan scan = RootScan::Continue;
        for (u32 off = 0; off < cluster_bytes && scan == RootScan::Continue;)
        {
            // Rejects a cluster outside the volume.
            fat32::ClusterPiece piece{};
            if (!fat32::internal::ReadClusterPiece(*v, cluster, off, cluster_bytes - off, &piece))
                return SystemFileLookup::Error;
            scan = ScanRootPiece(*v, piece, name, lfn, &match);
            off += piece.bytes;
        }
        if (scan == RootScan::Found)
        {
            if ((match.attributes & fat32::internal::kAttrDirectory) != 0)
                return SystemFileLookup::Error;
            fat32::internal::CopyEntry(*out, match);
            return SystemFileLookup::Found;
        }
        if (scan == RootScan::EndOfDir)
            return SystemFileLookup::Absent;
        u32 next = 0;
        const RootLink link = ReadRootLink(*v, cluster, &next);
        if (link == RootLink::EndOfChain)
            return SystemFileLookup::Absent;
        if (link == RootLink::Error)
            return SystemFileLookup::Error;
        cluster = next;
    }
    return SystemFileLookup::Error; // longer than the cap: the rest was never read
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

bool SystemVolumeRecordInstallPinned(const fat32::Volume* esp, u32 esp_handle, u32 esp_gen, u64 esp_incarnation,
                                     const fat32::Volume* system_fat32, u32 sys_handle, u32 sys_gen,
                                     u64 sys_incarnation)
{
    if (esp == nullptr)
        return false;
    // Reject split-install requests whose FAT32 system volume pointer vanished
    // before call time: never silently downgrade a pinned split install into a
    // combined ESP+system install.
    if (system_fat32 == nullptr && sys_incarnation != 0u)
        return false;
    SystemVolumeRecord esp_rec{};
    {
        fat32::Fat32PinnedVolumeGuard esp_pin(esp, esp_handle, esp_gen, esp_incarnation);
        if (!esp_pin.Valid())
            return false;
        esp_rec.identity = SystemVolumeIdentityOf(esp);
        if (esp_rec.identity.kind == SystemVolumeIdKind::None)
            return false;
    }
    core::RandomFillBytes(esp_rec.install_id, sizeof(esp_rec.install_id));
    const bool split = (system_fat32 != nullptr && system_fat32 != esp);
    esp_rec.roles = split ? kSystemVolumeRoleEsp : (kSystemVolumeRoleEsp | kSystemVolumeRoleSystem);
    if (split)
    {
        fat32::Fat32PinnedVolumeGuard sys_pin(system_fat32, sys_handle, sys_gen, sys_incarnation);
        if (!sys_pin.Valid())
            return false;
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
    {
        fat32::Fat32PinnedVolumeGuard esp_pin(esp, esp_handle, esp_gen, esp_incarnation);
        if (!esp_pin.Valid())
            return false;
        return WriteRecord(esp, esp_rec);
    }
}

namespace
{

using fat32::internal::Fat32SelectionState;

// What the current registry says, computed without writing anything. Carries
// the immutable (vol, mount_incarnation, block_generation) identity captured
// while inspecting each candidate so slot recycling between Decide() and
// Fat32SetSelectedVolumesPinned() fails closed instead of publishing a
// replacement volume.
struct Decision
{
    SystemVolumeSelectResult result = SystemVolumeSelectResult::NoOwnedVolumes;
    CandidateRef system{};
    CandidateRef esp{};
};

// The ESP of the install whose system record is `system_rec` on `system`:
// the system volume itself, or the one matching Esp-role volume with the
// same install id (empty CandidateRef when none or several).
CandidateRef RecordedEsp(const CandidateRef& system, const SystemVolumeRecord& system_rec)
{
    if ((system_rec.roles & kSystemVolumeRoleEsp) != 0)
        return system;
    CandidateRef esp{};
    u32 esp_matches = 0;
    const u32 count = fat32::Fat32VolumeCount();
    for (u32 i = 0; i < count; ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        CandidateRef cand{};
        SystemVolumeRecord rec{};
        if (!Candidate(v, &cand) || cand.vol == system.vol || ReadRecord(v, &rec) != RecordRead::Ok)
            continue;
        if ((rec.roles & kSystemVolumeRoleEsp) == 0 ||
            !BytesEqual(rec.install_id, system_rec.install_id, sizeof(rec.install_id)) ||
            !IdentityMatches(rec.identity, SystemVolumeIdentityOf(v)))
            continue;
        if (!fat32::Fat32VolumeMatchesIdentity(v, cand.block_handle, cand.block_generation, cand.mount_incarnation))
            continue;
        ++esp_matches;
        esp = cand;
    }
    if (esp_matches > 1)
        KLOG_WARN_V("fs/sysvol", "several volumes claim to be the recorded ESP; selecting none", esp_matches);
    return esp_matches == 1 ? esp : CandidateRef{};
}

// Legacy decision (no record on any candidate). Volumes holding install
// evidence must all sit on one disk; the system volume is the first
// unrecorded candidate on that disk, the ESP the first one there holding
// the boot-slot record. With no evidence anywhere, the first candidate.
//
// GAP: trust-on-first-use window for installs with no record anywhere. The
// attacker needs physical access, a FAT32 stick with the public DuetOS
// marker (serial 0xCAFEBABE + label) carrying a crafted GUARD.DAT /
// TPMBASE.DAT, and a machine whose real install predates SYSVOL.DAT AND
// whose real disk enumerates only after the first probe-all pass (a
// late-attaching AHCI / NVMe / SD device; were it present, evidence on two
// disks selects nothing). The stick is then adopted Provisional: until the
// real disk appears (which revokes the selection), guard reads the
// attacker's exception allowlist and the TPM baseline comes from the stick,
// and the stick gains a record, so later boots with both present select
// nothing (denial). If the real disk never appears, GRUB loaded the kernel
// from the stick itself and the attacker already controls the boot. No
// cheap close: the kernel learns nothing that names its boot volume (GRUB
// finds it by fs-uuid / sentinel file, both shared by every DuetOS volume;
// the Multiboot2 boot-device tag is BIOS-only). Revisit when the installer
// passes the ESP partition GUID on the kernel cmdline, or when sealing
// slice 4 binds the identity into the sealed key blob.
Decision DecideLegacy(const CandidateRef& first_candidate, u32 evidence_count, u32 evidence_disk,
                      bool evidence_on_several_disks)
{
    Decision d{};
    if (evidence_on_several_disks)
    {
        KLOG_WARN("fs/sysvol", "legacy install evidence on more than one disk; selecting none");
        d.result = SystemVolumeSelectResult::Ambiguous;
        return d;
    }
    const u32 count = fat32::Fat32VolumeCount();
    for (u32 i = 0; i < count; ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        CandidateRef cand{};
        if (!Candidate(v, &cand) || (evidence_count != 0 && DiskOfHandle(cand.block_handle) != evidence_disk))
            continue;
        if (!d.system.Valid())
            d.system = cand;
        if (!d.esp.Valid() && HoldsBootSlotRecord(v) &&
            fat32::Fat32VolumeMatchesIdentity(v, cand.block_handle, cand.block_generation, cand.mount_incarnation))
            d.esp = cand;
    }
    if (!d.system.Valid())
        d.system = first_candidate;
    d.result = SystemVolumeSelectResult::Migrated;
    return d;
}

Decision Decide()
{
    CandidateRef first_candidate{};
    CandidateRef system{};
    SystemVolumeRecord system_rec{};
    u32 system_matches = 0;
    bool any_record = false;
    u32 evidence_count = 0; // unrecorded candidates holding install evidence
    u32 evidence_disk = 0;
    bool evidence_on_several_disks = false;

    const u32 count = fat32::Fat32VolumeCount();
    for (u32 i = 0; i < count; ++i)
    {
        const fat32::Volume* v = fat32::Fat32Volume(i);
        CandidateRef cand{};
        if (!Candidate(v, &cand))
            continue;
        if (!first_candidate.Valid())
            first_candidate = cand;
        SystemVolumeRecord rec{};
        const RecordRead rr = ReadRecord(v, &rec);
        if (rr == RecordRead::Absent)
        {
            if (HoldsLegacyInstallEvidence(v))
            {
                const u32 disk = DiskOfHandle(cand.block_handle);
                if (evidence_count != 0 && disk != evidence_disk)
                    evidence_on_several_disks = true;
                evidence_disk = disk;
                ++evidence_count;
            }
            continue;
        }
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
        if (!fat32::Fat32VolumeMatchesIdentity(v, cand.block_handle, cand.block_generation, cand.mount_incarnation))
            continue;
        ++system_matches;
        system = cand;
        system_rec = rec;
    }

    Decision d{};
    if (!first_candidate.Valid())
        return d; // NoOwnedVolumes
    if (system_matches > 1)
    {
        // Two real installs (two disks each with a recorded DuetOS system
        // volume) land here every boot: say it as the configuration problem
        // it usually is, while still selecting none (a forged stick looks
        // the same).
        KLOG_WARN_V("fs/sysvol",
                    "several DuetOS installs present; system volume undecided (keep one install "
                    "attached, or a stick forges a record); selecting none",
                    system_matches);
        d.result = SystemVolumeSelectResult::Ambiguous;
        return d;
    }
    if (system_matches == 1 && evidence_count != 0)
    {
        // A recorded volume next to an unrecorded legacy install: a stick
        // carrying its own record must not win over a real install that
        // predates records (it would supply GUARD.DAT / TPMBASE.DAT).
        KLOG_WARN_V("fs/sysvol", "recorded system volume next to an unrecorded legacy install; selecting none",
                    evidence_count);
        d.result = SystemVolumeSelectResult::Ambiguous;
        return d;
    }
    if (system_matches == 1)
    {
        d.result = SystemVolumeSelectResult::Selected;
        d.system = system;
        d.esp = RecordedEsp(system, system_rec);
        return d;
    }
    if (any_record)
    {
        KLOG_WARN("fs/sysvol", "recorded system volume not found; system files stay RAM-only for now");
        d.result = SystemVolumeSelectResult::NoMatch;
        return d;
    }
    return DecideLegacy(first_candidate, evidence_count, evidence_disk, evidence_on_several_disks);
}

bool DeleteRecord(const fat32::Volume* v)
{
    SystemFileWriteScope scope(v);
    return fat32::Fat32DeleteAtPath(v, kSystemVolumeRecordPath);
}

// Write the legacy adoption's records (system first, then a separate ESP);
// all or nothing: a failed ESP write removes the system record again, so a
// half-recorded install can never turn into a permanent NoMatch.
bool RecordLegacyAdoption(const CandidateRef& system, const CandidateRef& esp)
{
    if (!system.Valid())
        return false;
    SystemVolumeRecord sys_rec{};
    {
        fat32::Fat32PinnedVolumeGuard sys_pin(system.vol, system.block_handle, system.block_generation,
                                              system.mount_incarnation);
        if (!sys_pin.Valid())
            return false;
        sys_rec.identity = SystemVolumeIdentityOf(system.vol);
        if (sys_rec.identity.kind == SystemVolumeIdKind::None)
            return false;
        core::RandomFillBytes(sys_rec.install_id, sizeof(sys_rec.install_id));
        sys_rec.roles = kSystemVolumeRoleSystem | (esp.vol == system.vol ? kSystemVolumeRoleEsp : 0u);
        if (!WriteRecord(system.vol, sys_rec))
            return false;
    }
    if (!esp.Valid() || esp.vol == system.vol)
        return true;
    {
        fat32::Fat32PinnedVolumeGuard esp_pin(esp.vol, esp.block_handle, esp.block_generation, esp.mount_incarnation);
        if (esp_pin.Valid())
        {
            SystemVolumeRecord esp_rec = sys_rec;
            esp_rec.identity = SystemVolumeIdentityOf(esp.vol);
            esp_rec.roles = kSystemVolumeRoleEsp;
            if (esp_rec.identity.kind != SystemVolumeIdKind::None && WriteRecord(esp.vol, esp_rec))
                return true;
        }
    }
    {
        fat32::Fat32PinnedVolumeGuard sys_pin(system.vol, system.block_handle, system.block_generation,
                                              system.mount_incarnation);
        if (!sys_pin.Valid() || !DeleteRecord(system.vol))
            KLOG_WARN("fs/sysvol", "could not roll back the half-written legacy install record");
    }
    return false;
}

constinit SystemVolumeRevokeHook g_revoke_hooks[kSystemVolumeMaxRevokeHooks] = {};

// Serializes SystemVolumeSelect() against SystemVolumeFreezeSelection() so a
// selection pass running across the settle boundary cannot race the freeze
// snapshot or overwrite the post-freeze verdict. Lock order:
// g_storage_pass_mutex -> g_selection_mutex -> kLockClassFat32.
#ifndef DUETOS_HOST_TEST
constinit sync::AdaptiveMutex g_selection_mutex = {};
#else
std::mutex g_selection_mutex;
#endif

class SelectionLockGuard
{
  public:
    SelectionLockGuard()
    {
#ifndef DUETOS_HOST_TEST
        sync::AdaptiveMutexLock(g_selection_mutex);
#else
        g_selection_mutex.lock();
#endif
    }
    ~SelectionLockGuard()
    {
#ifndef DUETOS_HOST_TEST
        sync::AdaptiveMutexUnlock(g_selection_mutex);
#else
        g_selection_mutex.unlock();
#endif
    }
    SelectionLockGuard(const SelectionLockGuard&) = delete;
    SelectionLockGuard& operator=(const SelectionLockGuard&) = delete;
};

// One-way freeze latch set once when the settle window closes
// (SystemVolumeFreezeSelection). Owned permanently by system_volume.cpp so
// emptying the FAT32 registry (Fat32ForgetVolume / Fat32Shutdown) can never
// clear a post-freeze tamper verdict (Ambiguous / NoMatch / Revoked).
constinit bool g_selection_frozen = false;
constinit u8 g_frozen_state = static_cast<u8>(Fat32SelectionState::Unresolved);
constinit u8 g_frozen_verdict = static_cast<u8>(SystemVolumeSelectResult::NoOwnedVolumes);
constinit bool g_frozen_had_esp = false;
constinit bool g_frozen_revoked = false;

// Consumers that read the system files before the revoke re-publish their
// status (system_volume.h SystemVolumeOnRevoke).
void RunRevokeHooks()
{
    for (SystemVolumeRevokeHook& slot : g_revoke_hooks)
    {
        const SystemVolumeRevokeHook fn = fat32::internal::AtomicLoadAcquire(&slot);
        if (fn != nullptr)
            fn();
    }
}

// A selection exists: keep it while the registry still agrees, else revoke
// it for the rest of this registry generation (never re-point it).
SystemVolumeSelectResult Recheck(Fat32SelectionState state, bool* run_revoke_hooks_out)
{
    CandidateRef current{};
    const bool have_current = fat32::internal::Fat32SelectedSystemIdentity(&current.vol, &current.mount_incarnation,
                                                                           &current.block_generation);
    const Decision d = have_current ? Decide() : Decision{};
    bool same = have_current && d.system.SameAs(current) &&
                (d.result == SystemVolumeSelectResult::Selected ||
                 (state == Fat32SelectionState::Provisional && d.result == SystemVolumeSelectResult::Migrated));
    // A selected ESP is held like the system volume: it vanishing (forgotten,
    // device replaced) or the registry now naming another one revokes, it is
    // never refilled.
    const bool had_esp = fat32::internal::Fat32SelectionHasEsp();
    if (same && had_esp)
    {
        CandidateRef cur_esp{};
        const bool have_esp = fat32::internal::Fat32SelectedEspIdentity(&cur_esp.vol, &cur_esp.mount_incarnation,
                                                                        &cur_esp.block_generation);
        if (!have_esp || !d.esp.SameAs(cur_esp))
            same = false;
    }
    if (!same)
    {
        KLOG_WARN("fs/sysvol", "selected system volume / ESP gone or contradicted by a later volume; selecting none "
                               "for the rest of this boot");
        fat32::internal::Fat32SetSelectedVolumes(nullptr, nullptr, Fat32SelectionState::Revoked);
        if (run_revoke_hooks_out != nullptr)
            *run_revoke_hooks_out = true;
        return SystemVolumeSelectResult::Revoked;
    }
    // A missing ESP that appears later may complete the selection
    // (none -> some, never some -> other). If the optional ESP vanishes or
    // changes incarnation before publication, preserve the valid system
    // selection untouched; if the system volume itself vanished, revoke.
    if (!had_esp && d.esp.Valid())
    {
        const auto attach_rc = fat32::internal::Fat32TryAttachSelectedEspPinned(
            current.vol, current.mount_incarnation, current.block_generation, d.esp.vol, d.esp.mount_incarnation,
            d.esp.block_generation, state);
        if (attach_rc == fat32::internal::Fat32EspAttachStatus::SystemUnavailable)
        {
            KLOG_WARN("fs/sysvol", "selected system volume vanished during late ESP attach; revoking selection");
            fat32::internal::Fat32SetSelectedVolumes(nullptr, nullptr, Fat32SelectionState::Revoked);
            if (run_revoke_hooks_out != nullptr)
                *run_revoke_hooks_out = true;
            return SystemVolumeSelectResult::Revoked;
        }
    }
    return state == Fat32SelectionState::Provisional ? SystemVolumeSelectResult::Migrated
                                                     : SystemVolumeSelectResult::Selected;
}

// Selection after the settle window (SystemVolumeFreezeSelection): a new
// volume can never select, contradict or fill the ESP. A selected system
// volume / ESP that vanished (forgotten, or its block generation moved)
// still revokes -- fail-closed, and no plugged-in device can cause it. Any
// other state returns the permanently latched decision unchanged, so
// SystemVolumeUnavailable() (tamper state) is never cleared by a post-window
// volume, Fat32ForgetVolume, or Fat32Shutdown. Caller holds SelectionLockGuard.
SystemVolumeSelectResult FrozenSelectLocked(bool* run_revoke_hooks_out)
{
    if (fat32::internal::AtomicLoadAcquire(&g_frozen_revoked))
        return SystemVolumeSelectResult::Revoked;
    const auto state = static_cast<Fat32SelectionState>(fat32::internal::AtomicLoadRelaxed(&g_frozen_state));
    if (state == Fat32SelectionState::Selected || state == Fat32SelectionState::Provisional)
    {
        const bool system_gone = fat32::Fat32SystemVolume() == nullptr;
        const bool esp_gone =
            fat32::internal::AtomicLoadRelaxed(&g_frozen_had_esp) && fat32::Fat32EspVolume() == nullptr;
        if (system_gone || esp_gone)
        {
            KLOG_WARN("fs/sysvol", "selected system volume / ESP vanished after the settle window; selecting none "
                                   "for the rest of this boot");
            fat32::internal::AtomicStoreRelaxed(&g_frozen_verdict, static_cast<u8>(SystemVolumeSelectResult::Revoked));
            fat32::internal::AtomicStoreRelease(&g_frozen_revoked, true);
            fat32::internal::Fat32SetSelectedVolumes(nullptr, nullptr, Fat32SelectionState::Revoked);
            fat32::internal::Fat32SelectionSetVerdict(static_cast<u8>(SystemVolumeSelectResult::Revoked));
            if (run_revoke_hooks_out != nullptr)
                *run_revoke_hooks_out = true;
            return SystemVolumeSelectResult::Revoked;
        }
        return state == Fat32SelectionState::Provisional ? SystemVolumeSelectResult::Migrated
                                                         : SystemVolumeSelectResult::Selected;
    }
    return static_cast<SystemVolumeSelectResult>(fat32::internal::AtomicLoadRelaxed(&g_frozen_verdict));
}

SystemVolumeSelectResult SelectImpl(bool full_pass, bool* run_revoke_hooks_out)
{
    const Fat32SelectionState state = fat32::internal::Fat32SelectionStateNow();
    if (state == Fat32SelectionState::Revoked)
        return SystemVolumeSelectResult::Revoked;
    if (state == Fat32SelectionState::Selected || state == Fat32SelectionState::Provisional)
        return Recheck(state, run_revoke_hooks_out);

    const Decision d = Decide();
    switch (d.result)
    {
    case SystemVolumeSelectResult::Selected:
        if (!full_pass)
        {
            // Record selection waits for a pass over every registered
            // device too: a self-consistent stick probing alone must not be
            // selected before the real install's volumes are seen.
            fat32::internal::Fat32SelectionRequestPass();
            return SystemVolumeSelectResult::Deferred;
        }
        fat32::internal::Fat32SetSelectedVolumesPinned(d.system.vol, d.system.mount_incarnation,
                                                       d.system.block_generation, d.esp.vol, d.esp.mount_incarnation,
                                                       d.esp.block_generation, Fat32SelectionState::Selected);
        if (fat32::internal::Fat32SelectionStateNow() != Fat32SelectionState::Selected)
            return SystemVolumeSelectResult::NoMatch;
        KLOG_INFO("fs/sysvol", "system volume selected from its install record");
        return d.result;
    case SystemVolumeSelectResult::Migrated:
        if (!full_pass)
        {
            // A single late device: adopt only from a pass over every
            // registered device, so one volume probing alone cannot be
            // adopted before its siblings appear.
            fat32::internal::Fat32SelectionRequestPass();
            return SystemVolumeSelectResult::Deferred;
        }
        KLOG_WARN("fs/sysvol", "no install record on any DuetOS volume: legacy migration adopts the system volume "
                               "(trust on first use) and records it");
        if (!RecordLegacyAdoption(d.system, d.esp))
            KLOG_WARN("fs/sysvol", "legacy migration could not write the install record; adopted for this boot only");
        fat32::internal::Fat32SetSelectedVolumesPinned(d.system.vol, d.system.mount_incarnation,
                                                       d.system.block_generation, d.esp.vol, d.esp.mount_incarnation,
                                                       d.esp.block_generation, Fat32SelectionState::Provisional);
        if (fat32::internal::Fat32SelectionStateNow() != Fat32SelectionState::Provisional)
            return SystemVolumeSelectResult::NoMatch;
        return d.result;
    case SystemVolumeSelectResult::NoOwnedVolumes:
    case SystemVolumeSelectResult::Ambiguous:
    case SystemVolumeSelectResult::NoMatch:
    case SystemVolumeSelectResult::Deferred:
    case SystemVolumeSelectResult::Revoked:
        break;
    }
    // Unresolved: nothing selected; a later probe of another device decides again.
    fat32::internal::Fat32SetSelectedVolumes(nullptr, nullptr, Fat32SelectionState::Unresolved);
    return d.result;
}

} // namespace

void SystemVolumeFreezeSelection()
{
    SelectionLockGuard lock;
    if (fat32::internal::AtomicLoadRelaxed(&g_selection_frozen))
        return;
    const Fat32SelectionState state = fat32::internal::Fat32SelectionStateNow();
    u8 verdict = fat32::internal::Fat32SelectionVerdict();
    if (verdict == fat32::internal::kFat32NoSelectionVerdict)
        verdict = static_cast<u8>(SystemVolumeSelectResult::NoOwnedVolumes);
    fat32::internal::AtomicStoreRelaxed(&g_frozen_state, static_cast<u8>(state));
    fat32::internal::AtomicStoreRelaxed(&g_frozen_verdict, verdict);
    fat32::internal::AtomicStoreRelaxed(&g_frozen_had_esp, fat32::internal::Fat32SelectionHasEsp());
    fat32::internal::AtomicStoreRelaxed(&g_frozen_revoked, state == Fat32SelectionState::Revoked);
    fat32::internal::AtomicStoreRelease(&g_selection_frozen, true);
}

bool SystemVolumeSelectionFrozen()
{
    return fat32::internal::AtomicLoadAcquire(&g_selection_frozen);
}

SystemVolumeSelectResult SystemVolumeSelect(bool full_pass)
{
    bool run_revoke_hooks = false;
    SystemVolumeSelectResult r = SystemVolumeSelectResult::NoOwnedVolumes;
    {
        SelectionLockGuard lock;
        if (SystemVolumeSelectionFrozen())
        {
            r = FrozenSelectLocked(&run_revoke_hooks);
        }
        else
        {
            r = SelectImpl(full_pass, &run_revoke_hooks);
            fat32::internal::Fat32SelectionSetVerdict(static_cast<u8>(r)); // forgotten when the registry empties
        }
    }
    if (run_revoke_hooks)
        RunRevokeHooks();
    return r;
}

bool SystemVolumeUnavailable()
{
    if (SystemVolumeSelectionFrozen())
    {
        if (fat32::internal::AtomicLoadAcquire(&g_frozen_revoked))
            return true;
        const auto frozen_state = static_cast<Fat32SelectionState>(fat32::internal::AtomicLoadRelaxed(&g_frozen_state));
        if (frozen_state == Fat32SelectionState::Selected || frozen_state == Fat32SelectionState::Provisional)
        {
            const bool system_gone = fat32::Fat32SystemVolume() == nullptr;
            const bool esp_gone =
                fat32::internal::AtomicLoadRelaxed(&g_frozen_had_esp) && fat32::Fat32EspVolume() == nullptr;
            return system_gone || esp_gone;
        }
        const u8 frozen_verdict = fat32::internal::AtomicLoadRelaxed(&g_frozen_verdict);
        return frozen_verdict == static_cast<u8>(SystemVolumeSelectResult::Ambiguous) ||
               frozen_verdict == static_cast<u8>(SystemVolumeSelectResult::NoMatch) ||
               frozen_verdict == static_cast<u8>(SystemVolumeSelectResult::Revoked);
    }
    if (fat32::Fat32SystemVolume() != nullptr)
        return false;
    const Fat32SelectionState state = fat32::internal::Fat32SelectionStateNow();
    if (state != Fat32SelectionState::Unresolved)
        return true; // revoked, or a selected volume that vanished
    const u8 last = fat32::internal::Fat32SelectionVerdict();
    return last == static_cast<u8>(SystemVolumeSelectResult::Ambiguous) ||
           last == static_cast<u8>(SystemVolumeSelectResult::NoMatch);
}

bool SystemVolumeOnRevoke(SystemVolumeRevokeHook fn)
{
    if (fn == nullptr)
        return false;
    for (SystemVolumeRevokeHook& slot : g_revoke_hooks)
    {
        SystemVolumeRevokeHook expected = nullptr;
        if (__atomic_compare_exchange_n(&slot, &expected, fn, /*weak=*/false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return true;
    }
    return false;
}

namespace
{

// One storage pass at a time: GptProbe scans with static scratch, and the
// settle task and the deferred volume waits run in different tasks.
#ifndef DUETOS_HOST_TEST
constinit sync::AdaptiveMutex g_storage_pass_mutex = {};
#else
std::mutex g_storage_pass_mutex;
#endif

} // namespace

SystemVolumeStoragePassScope::SystemVolumeStoragePassScope()
{
#ifndef DUETOS_HOST_TEST
    sync::AdaptiveMutexLock(g_storage_pass_mutex);
#else
    g_storage_pass_mutex.lock();
#endif
}

SystemVolumeStoragePassScope::~SystemVolumeStoragePassScope()
{
#ifndef DUETOS_HOST_TEST
    sync::AdaptiveMutexUnlock(g_storage_pass_mutex);
#else
    g_storage_pass_mutex.unlock();
#endif
}

void SystemVolumeStorageProbeAll()
{
    SystemVolumeStoragePassScope guard;
    gpt::GptProbeAllBlockDevices();
    fat32::Fat32ProbeAllBlockDevices();
}

void SystemVolumeLateStoragePass()
{
    SystemVolumeStoragePassScope guard;
    // GPT-probe whole disks registered (or replaced) since the last probe-all
    // pass, so their partition views exist for the FAT32 probe below. Not
    // GptProbeAllBlockDevices: it would also probe the partition views and
    // RAM disks created after its own pass, warning "not GPT" for each.
    const u32 count = drivers::storage::BlockDeviceCount();
    for (u32 h = 0; h < count; ++h)
    {
        if (fat32::internal::Fat32ProbeAllSaw(h) || !drivers::storage::BlockDeviceIsAlive(h) ||
            drivers::storage::BlockDeviceIsRamBacked(h) || drivers::storage::BlockDeviceIsPartition(h))
            continue;
        bool known = false;
        for (u32 d = 0; d < gpt::GptDiskCount() && !known; ++d)
        {
            const gpt::Disk* disk = gpt::GptDisk(d);
            known = disk != nullptr && disk->block_handle == h;
        }
        u32 disk_index = 0;
        if (!known)
            (void)gpt::GptProbe(h, &disk_index);
    }
    fat32::Fat32ProbeNewBlockDevices();
}

#ifndef DUETOS_HOST_TEST
namespace
{

// Changes when a non-RAM block device registers, detaches or is replaced
// (device generations), so the settle window restarts.
DUETOS_NO_SANITIZE_UWRAP u64 BlockRegistryFingerprint()
{
    const u32 count = drivers::storage::BlockDeviceCount();
    u64 fp = count;
    for (u32 h = 0; h < count; ++h)
    {
        if (drivers::storage::BlockDeviceIsRamBacked(h))
            continue;
        fp = fp * 1000003u + (static_cast<u64>(h) << 32) + drivers::storage::BlockDeviceGeneration(h);
    }
    return fp;
}

// GAP: hot-plugged volumes join the FAT32 registry and get GPT partition
// views but are not yet auto-mounted under /disk/N (g_mount_table_lock landed
// in L15; post-settle auto-mount wiring and /disk/N slot naming remain) --
// revisit when hotplug auto-mount policy is wired.
// Post-settle storage watcher (system_volume.h): one late storage pass
// whenever the non-RAM block registry changed. Never returns.
[[noreturn]] void HotplugWatch(u64 seen)
{
    for (;;)
    {
        sched::SchedSleepTicks(kSystemVolumeHotplugPollTicks);
        const u64 now_fp = BlockRegistryFingerprint();
        if (now_fp == seen)
            continue;
        // Sampled BEFORE the pass: a device registering mid-pass moves the
        // fingerprint again and earns one more pass.
        seen = now_fp;
        KLOG_DEBUG_V("fs/sysvol", "hotplug storage pass, registry fingerprint", now_fp);
        SystemVolumeLateStoragePass();
    }
}

// Periodic late storage passes for a bounded window after the last block
// registration (system_volume.h), then the hotplug watcher. The only
// periodic owner of the pass.
void SettleTask(void*)
{
    const u64 start = sched::SchedNowTicks();
    u64 last_change = start;
    u64 fingerprint = BlockRegistryFingerprint();
    for (;;)
    {
        sched::SchedSleepTicks(kSystemVolumeSettlePeriodTicks);
        const u64 now_fp = BlockRegistryFingerprint();
        if (now_fp != fingerprint)
            last_change = sched::SchedNowTicks();
        // Checked after the sleep, right before each pass, so no pass
        // starts past the window. Advance `fingerprint` only when we actually
        // run the pass: if a device arrived right at the 5-minute deadline,
        // leaving `fingerprint` at the last probed state ensures HotplugWatch
        // discovers it on its first poll instead of skipping it.
        if (!SystemVolumeSettleOpen(start, last_change, sched::SchedNowTicks()))
            break;
        fingerprint = now_fp;
        SystemVolumeLateStoragePass();
    }
    KLOG_DEBUG_V("fs/sysvol", "storage settle window closed after ticks", sched::SchedNowTicks() - start);
    // Settle window closed: freeze new-volume transitions and keep
    // discovering hot-plugged storage (system_volume.h). Raw serial on
    // purpose: storage-hotplug smokes grep this sentinel.
    SystemVolumeFreezeSelection();
    arch::SerialWrite("[sysvol] hotplug watcher armed\n");
    HotplugWatch(fingerprint);
}

} // namespace

void SystemVolumeSettleStart()
{
    SystemVolumeLateStoragePass();
    if (!sched::SchedCreate(&SettleTask, nullptr, "sysvol-settle").created)
    {
        KLOG_WARN("fs/sysvol", "could not start the storage settle task; freezing selection now (fail-closed)");
        SystemVolumeFreezeSelection();
    }
}

namespace
{

void SelectionHook(bool full_pass)
{
    (void)SystemVolumeSelect(full_pass);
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

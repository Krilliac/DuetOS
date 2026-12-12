/*
 * DuetOS - FAT32 filesystem driver: system-reserved path enforcement.
 *
 * The gate every public FAT32 mutator runs (with the volume guard held,
 * before it modifies anything) so no front-end - Linux syscalls, the native /
 * Win32 `/disk/<idx>/` routes, the kernel shell, in-kernel apps - can rewrite
 * the boot chain or the persisted trust state on the system volume. The only
 * way through is a fs::SystemFileWriteScope (fs/system_reserved.h), which the
 * kernel's own system-file writers take.
 *
 * State (all here so every TU set that links the mutators links it too):
 *   - the published system volume (fat32.cpp republishes it on every
 *     registry change; nullptr = nothing is reserved anywhere);
 *   - one scope depth per volume slot, written by SystemFileWriteScope with
 *     that slot's volume lock held and read by the mutators under the same
 *     lock, so only the scope's own task can ever see a non-zero depth.
 *
 * Context: kernel, task context, caller holds the volume guard.
 */

#include "fs/fat32.h"

#include "fs/fat32_internal.h"
#include "fs/fat32_write_internal.h"
#include "fs/system_reserved.h"
#include "log/klog.h"

namespace duetos::fs::fat32
{

namespace internal
{

namespace
{

constinit const Volume* g_system_volume = nullptr;
constinit u32 g_system_write_depth[kMaxVolumes] = {};

} // namespace

void Fat32PublishSystemVolume(const Volume* v)
{
    AtomicStoreRelease(&g_system_volume, v);
}

const Volume* Fat32PublishedSystemVolume()
{
    return AtomicLoadAcquire(&g_system_volume);
}

void Fat32SystemWriteEnter(u32 slot)
{
    if (slot >= kMaxVolumes)
        return;
    AtomicStoreRelaxed(&g_system_write_depth[slot], AtomicLoadRelaxed(&g_system_write_depth[slot]) + 1u);
}

void Fat32SystemWriteLeave(u32 slot)
{
    if (slot >= kMaxVolumes)
        return;
    const u32 depth = AtomicLoadRelaxed(&g_system_write_depth[slot]);
    if (depth != 0)
        AtomicStoreRelaxed(&g_system_write_depth[slot], depth - 1u);
}

bool Fat32SystemWriteActive(const Volume& v)
{
    const u32 slot = VolumeSlotIndex(&v);
    return slot < kMaxVolumes && AtomicLoadRelaxed(&g_system_write_depth[slot]) != 0;
}

} // namespace internal

using namespace internal;

namespace internal_write
{

namespace
{

// Upper bound on FAT hops when testing chain membership (a corrupt cyclic
// chain terminates here; same bound RecordInRootDir uses).
constexpr u32 kMaxChainHops = 65536;
// Directories of the /boot subtree visited per check. The installer lays
// down two (/boot, /boot/grub); a tree past this fails closed.
constexpr u32 kMaxBootDirs = 64;

// Refusals all happen on the one system volume under its lock, so a plain
// counter is race-free. WARN on the 1st, 2nd, 4th, 8th, ... refusal: a guest
// hammering a reserved file cannot flood the log, an operator still sees it.
constinit u64 g_refusals = 0;

bool ShouldLogRefusal()
{
    ++g_refusals;
    return (g_refusals & (g_refusals - 1u)) == 0;
}

bool IsSystemVolume(const Volume& v)
{
    const Volume* sys = Fat32PublishedSystemVolume();
    return sys != nullptr && sys == &v;
}

bool ChainHolds(const Volume& v, u32 first_cluster, u32 target)
{
    u32 c = first_cluster;
    for (u32 hop = 0; hop < kMaxChainHops && c >= 2 && c < 0x0FFFFFF8u; ++hop)
    {
        if (c == target)
            return true;
        c = ReadFatEntry(v, c);
    }
    return false;
}

struct RootNameCtx
{
    u64 want_pos;
    bool found;
    char name[sizeof(DirEntry::name)];
};

bool RootNameVisitor(const DirEntry& e, void* cx)
{
    auto* c = static_cast<RootNameCtx*>(cx);
    if (e.slot_pos != c->want_pos)
        return true;
    for (u32 i = 0; i < sizeof(c->name); ++i)
        c->name[i] = e.name[i];
    c->name[sizeof(c->name) - 1] = '\0';
    c->found = true;
    return false;
}

struct SubdirCtx
{
    u32* queue;
    u32* tail;
    bool overflow;
};

bool SubdirVisitor(const DirEntry& e, void* cx)
{
    auto* c = static_cast<SubdirCtx*>(cx);
    if ((e.attributes & kAttrDirectory) == 0 || (e.attributes & kAttrVolumeId) != 0 || e.first_cluster < 2)
        return true;
    if (*c->tail >= kMaxBootDirs)
    {
        c->overflow = true;
        return false;
    }
    c->queue[(*c->tail)++] = e.first_cluster;
    return true;
}

// Is cluster `target` part of the /boot directory or any directory below it?
// Breadth-first over directory chains only (files are never read). Children
// are collected by one complete WalkDirChain before the next walk starts, so
// the shared volume scratch is never reused mid-walk. An I/O error or a tree
// wider / deeper than kMaxBootDirs (or a directory cycle) fails closed (true).
bool ClusterInBootTree(const Volume& v, u32 boot_first_cluster, u32 target)
{
    u32 queue[kMaxBootDirs];
    u32 head = 0;
    u32 tail = 0;
    queue[tail++] = boot_first_cluster;
    while (head < tail)
    {
        const u32 dir = queue[head++];
        if (ChainHolds(v, dir, target))
            return true;
        SubdirCtx ctx{queue, &tail, false};
        if (!WalkDirChain(v, dir, &SubdirVisitor, &ctx) || ctx.overflow)
            return true;
    }
    return false;
}

// Is the live directory record at `loc` (on-disk, not an orphan) a
// system-reserved object? Fails closed (true) on I/O errors and on records
// the walkers cannot see.
bool SlotRecordReserved(const Volume& v, const RecordLoc& loc)
{
    if (v.sectors_per_cluster == 0 || v.bytes_per_sector == 0 || loc.lba < v.data_start_sector)
        return true;
    const u64 cluster64 = (loc.lba - v.data_start_sector) / v.sectors_per_cluster + 2u;
    if (cluster64 >= 0x0FFFFFF8u)
        return true;
    const u32 cluster = static_cast<u32>(cluster64);

    if (ChainHolds(v, v.root_cluster, cluster))
    {
        // A root record: reserved iff its (long) name is. "boot" itself is
        // the /boot directory record.
        RootNameCtx ctx{};
        ctx.want_pos = Fat32SlotPosition(v, loc.lba, loc.off);
        if (!WalkDirChain(v, v.root_cluster, &RootNameVisitor, &ctx) || !ctx.found)
            return true;
        return PathIsSystemReservedShape(ctx.name);
    }

    DirEntry boot{};
    if (!FindInDirByName(v, v.root_cluster, kSystemReservedBootDir, &boot) || (boot.attributes & kAttrDirectory) == 0 ||
        boot.first_cluster < 2)
        return false; // no /boot on this volume: a non-root record is never reserved
    return ClusterInBootTree(v, boot.first_cluster, cluster);
}

} // namespace

bool Fat32ReservedPathRefused(const Volume& v, const char* path)
{
    if (!IsSystemVolume(v) || !PathIsSystemReservedShape(path) || Fat32SystemWriteActive(v))
        return false;
    if (ShouldLogRefusal())
        KLOG_WARN_AS(::duetos::core::LogArea::FS, "fs/fat32",
                     "refused system-reserved mutation (no SystemFileWriteScope)", "path", path);
    return true;
}

bool Fat32ReservedSlotRefused(const Volume& v, const RecordLoc& loc)
{
    if (!IsSystemVolume(v) || loc.orphan != kNoOrphan || Fat32SystemWriteActive(v))
        return false;
    if (!SlotRecordReserved(v, loc))
        return false;
    if (ShouldLogRefusal())
        KLOG_WARN_AV(::duetos::core::LogArea::FS, "fs/fat32",
                     "refused system-reserved write by identity (no SystemFileWriteScope): slot",
                     Fat32SlotPosition(v, loc.lba, loc.off));
    return true;
}

bool Fat32ReservedUnidentifiedRefused(const Volume& v)
{
    if (!IsSystemVolume(v) || Fat32SystemWriteActive(v))
        return false;
    if (ShouldLogRefusal())
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32",
                    "refused unidentified in-place write on the system volume (no slot identity)");
    return true;
}

} // namespace internal_write

} // namespace duetos::fs::fat32

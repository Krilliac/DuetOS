/*
 * DuetOS - FAT32 filesystem driver: system-reserved path enforcement.
 *
 * The gate every public FAT32 mutator runs (with the volume guard held,
 * before it modifies anything) so no front-end - Linux syscalls, the native /
 * Win32 `/disk/<idx>/` routes, the kernel shell, in-kernel apps - can rewrite
 * the boot chain (/boot and /EFI, recursively) or the persisted trust state (GUARD.DAT,
 * TPMBASE.DAT, ...). The only way through is a fs::SystemFileWriteScope
 * (fs/system_reserved.h), which the kernel's own system-file writers take.
 *
 * Gated volumes: every volume that carries the DuetOS ownership marker
 * (read from the volume's own BPB fields, so it holds for any Volume copy),
 * plus the selected system volume and ESP (by block handle, so a copy with
 * altered marker fields is still gated). That covers every volume DuetOS
 * formats or boots from without depending on which of them selection
 * picked; a foreign writable volume (a user's ordinary FAT32 stick being
 * turned into a boot stick) is not DuetOS's boot chain and stays writable.
 *
 * State (all here so every TU set that links the mutators links it too):
 *   - one scope depth per volume slot, written by SystemFileWriteScope with
 *     that slot's volume lock held and read by the mutators under the same
 *     lock, so only the scope's own task can ever see a non-zero depth;
 *   - one identity-verdict cache per volume slot (see VerdictCache), also
 *     only touched under that slot's lock, plus a namespace generation that
 *     invalidates it.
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

constinit u32 g_system_write_depth[kMaxVolumes] = {};

// Identity-verdict cache: "is the live directory record at (lba, off) on
// this volume a reserved object?" Answering it costs a root-chain walk plus a
// bounded BFS of the reserved directory trees, and the fd write / append /
// truncate / mmap-writeback paths ask it on every call, so a definite answer
// is cached until the volume's namespace changes. `ns_gen` is bumped by every
// path-addressed mutation that proceeds (create, delete, rename, mkdir,
// rmdir, replace, append/write/truncate-at-path: the only operations that
// can move a record or change a directory chain) and by every registry
// change; an entry is valid only while its `gen` equals `ns_gen`.
// Fail-closed answers (I/O error, oversize tree) are never cached.
// Direct-mapped, 16 entries per slot (~512 B / slot).
constexpr u32 kVerdictWays = 16;

struct VerdictEntry
{
    u64 lba;
    u64 gen; // 0 = empty
    u32 off;
    u32 block_handle;
    bool reserved;
};

struct VerdictCache
{
    u64 ns_gen;
    VerdictEntry e[kVerdictWays];
};

constinit VerdictCache g_verdicts[kMaxVolumes] = {};

// Block handles of the selected system volume / ESP (fat32.cpp's
// Fat32SetSelectedVolumes publishes them; kNoSelectedHandle = none).
constinit u32 g_selected_handles[2] = {kNoSelectedHandle, kNoSelectedHandle};

} // namespace

void Fat32ReservedSetSelectedHandles(u32 system_handle, u32 esp_handle)
{
    AtomicStoreRelease(&g_selected_handles[0], system_handle);
    AtomicStoreRelease(&g_selected_handles[1], esp_handle);
}

bool Fat32IsSelectedHandle(u32 block_handle)
{
    if (block_handle == kNoSelectedHandle)
        return false;
    return AtomicLoadAcquire(&g_selected_handles[0]) == block_handle ||
           AtomicLoadAcquire(&g_selected_handles[1]) == block_handle;
}

void Fat32ReservedRegistryChanged()
{
    for (u32 i = 0; i < kMaxVolumes; ++i)
        (void)AtomicBumpNonZeroGen(&g_verdicts[i].ns_gen);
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

// The public ownership-marker predicate (fat32.h). Lives here, next to the
// gate that keys on it, so every TU set that links the mutators has it.
namespace
{
// Out-of-band ownership registry (fat32.h Fat32OwnedRegistry*). Collision-free
// 64-slot table keyed by (block_handle, device generation); generation 0 =
// empty. Protected by an atomic spinlock using fat32_internal.h primitives so
// this TU keeps zero external block/sync link dependencies.
constexpr u32 kOwnedRegistryCap = 64u;

struct OwnedRegistryEntry
{
    u32 block_handle;
    u32 generation; // 0 = empty
};

constinit bool g_owned_reg_lock = false;
constinit OwnedRegistryEntry g_owned_registry[kOwnedRegistryCap] = {};
constinit u32 g_owned_enforced = 0;
constinit Fat32GenerationFn g_owned_gen_fn = nullptr;

void OwnedRegistryLock()
{
    while (AtomicExchangeAcqRel(&g_owned_reg_lock, true))
    {
    }
}

void OwnedRegistryUnlock()
{
    AtomicStoreRelease(&g_owned_reg_lock, false);
}
} // namespace

void Fat32OwnedRegistrySetGenerationSource(Fat32GenerationFn fn)
{
    AtomicStoreRelease(&g_owned_gen_fn, fn);
}

void Fat32OwnedRegistrySetEnforced(bool on)
{
    AtomicStoreRelease(&g_owned_enforced, on ? 1u : 0u);
}

bool Fat32OwnedRegistryEnforced()
{
    return AtomicLoadAcquire(&g_owned_enforced) != 0;
}

bool Fat32OwnedRegistryAdd(u32 block_handle)
{
    const Fat32GenerationFn fn = AtomicLoadAcquire(&g_owned_gen_fn);
    const u32 gen = (fn != nullptr) ? fn(block_handle) : 0u;
    if (gen == 0)
        return false;
    OwnedRegistryLock();
    u32 free_slot = kOwnedRegistryCap;
    for (u32 i = 0; i < kOwnedRegistryCap; ++i)
    {
        if (g_owned_registry[i].generation != 0 && g_owned_registry[i].block_handle == block_handle)
        {
            g_owned_registry[i].generation = gen;
            OwnedRegistryUnlock();
            return true;
        }
        if (g_owned_registry[i].generation == 0 && free_slot == kOwnedRegistryCap)
            free_slot = i;
    }
    if (free_slot == kOwnedRegistryCap)
    {
        // Reclaim the first slot whose recorded generation is already stale
        // (hot-unplugged or replaced device) before reporting full.
        for (u32 i = 0; i < kOwnedRegistryCap; ++i)
        {
            if (fn(g_owned_registry[i].block_handle) != g_owned_registry[i].generation)
            {
                free_slot = i;
                break;
            }
        }
    }
    if (free_slot >= kOwnedRegistryCap)
    {
        OwnedRegistryUnlock();
        return false;
    }
    g_owned_registry[free_slot].block_handle = block_handle;
    g_owned_registry[free_slot].generation = gen;
    OwnedRegistryUnlock();
    return true;
}

void Fat32OwnedRegistryRemove(u32 block_handle)
{
    OwnedRegistryLock();
    for (u32 i = 0; i < kOwnedRegistryCap; ++i)
    {
        if (g_owned_registry[i].generation != 0 && g_owned_registry[i].block_handle == block_handle)
        {
            g_owned_registry[i].block_handle = 0;
            g_owned_registry[i].generation = 0;
        }
    }
    OwnedRegistryUnlock();
}

bool Fat32OwnedRegistryContains(u32 block_handle)
{
    const Fat32GenerationFn fn = AtomicLoadAcquire(&g_owned_gen_fn);
    if (fn == nullptr)
        return false;
    const u32 cur_gen = fn(block_handle);
    if (cur_gen == 0)
        return false;
    OwnedRegistryLock();
    bool found = false;
    for (u32 i = 0; i < kOwnedRegistryCap; ++i)
    {
        if (g_owned_registry[i].generation != 0 && g_owned_registry[i].block_handle == block_handle &&
            g_owned_registry[i].generation == cur_gen)
        {
            found = true;
            break;
        }
    }
    OwnedRegistryUnlock();
    return found;
}

bool Fat32VolumeIsDuetOsOwned(const Volume* v)
{
    if (v == nullptr)
        return false;
    if (v->volume_id != kDuetOsVolumeId)
        return false;
    // Second factor (S14): the markers are forgeable, so with enforcement on
    // the device must also be in the kernel's own RAM registry.
    if (Fat32OwnedRegistryEnforced() && !Fat32OwnedRegistryContains(v->block_handle))
        return false;
    u32 i = 0;
    for (; kDuetOsVolumeLabel[i] != '\0'; ++i)
    {
        if (v->volume_label[i] != kDuetOsVolumeLabel[i])
            return false;
    }
    for (; i < 11; ++i)
    {
        const char c = v->volume_label[i];
        if (c != ' ' && c != '\0')
            return false;
    }
    return true;
}


namespace internal_write
{

namespace
{

// Upper bound on FAT hops when testing chain membership (a corrupt cyclic
// chain terminates here; same bound RecordInRootDir uses).
constexpr u32 kMaxChainHops = 65536;
// Directories of the reserved trees visited per check. The installer lays
// down four (/boot, /boot/grub, /EFI, /EFI/BOOT); a tree past this fails
// closed.
constexpr u32 kMaxReservedDirs = 64;

// Refusals are rare and each one happens under some volume lock; a relaxed
// atomic counter keeps the rate limiter race-free across volumes. WARN on the
// 1st, 2nd, 4th, 8th, ... refusal: a guest hammering a reserved file cannot
// flood the log, an operator still sees it.
constinit u64 g_refusals = 0;

bool ShouldLogRefusal()
{
    const u64 n = AtomicLoadRelaxed(&g_refusals) + 1u;
    AtomicStoreRelaxed(&g_refusals, n);
    return (n & (n - 1u)) == 0;
}

enum class Verdict : u8
{
    Free,
    Reserved,
    Unknown, // I/O error / oversize tree: refuse, never cache
};

// Does the chain from `first_cluster` hold `target`? Reserved = yes, Free =
// no, Unknown = a link could not be read (or is invalid): the gate fails
// closed instead of answering "not in this chain" from a truncated walk.
Verdict ChainHolds(const Volume& v, u32 first_cluster, u32 target)
{
    u32 c = first_cluster;
    for (u32 hop = 0; hop < kMaxChainHops && c >= 2 && c < 0x0FFFFFF8u; ++hop)
    {
        if (c == target)
            return Verdict::Reserved;
        u32 next = 0;
        const FatLink link = ReadFatLink(v, c, &next);
        if (link == FatLink::Error)
            return Verdict::Unknown;
        if (link == FatLink::End)
            return Verdict::Free;
        c = next;
    }
    // Loop exit: `c` was not a data cluster (Free), or the hop bound ran out
    // (a cycle: no directory chain is that long) - fail closed.
    return (c >= 2 && c < 0x0FFFFFF8u) ? Verdict::Unknown : Verdict::Free;
}

struct RootNameCtx
{
    u64 want_pos;
    bool found;
    char name[sizeof(DirEntry::name)];
};

bool RootNameVisitor(u64, u32, const u8*, const DirEntry& e, void* cx)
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

// Collects the first clusters of the reserved top directories (root pass) or
// of every subdirectory (tree pass) into the BFS queue.
struct SubdirCtx
{
    u32* queue;
    u32* tail;
    bool overflow;
    bool root_pass;
};

bool SubdirVisitor(u64, u32, const u8*, const DirEntry& e, void* cx)
{
    auto* c = static_cast<SubdirCtx*>(cx);
    if ((e.attributes & kAttrDirectory) == 0 || (e.attributes & kAttrVolumeId) != 0 || e.first_cluster < 2)
        return true;
    if (c->root_pass && !PathIsSystemReservedShape(e.name))
        return true;
    if (*c->tail >= kMaxReservedDirs)
    {
        c->overflow = true;
        return false;
    }
    c->queue[(*c->tail)++] = e.first_cluster;
    return true;
}

// Is cluster `target` part of a reserved top directory (/boot, /EFI) or any
// directory below one? Breadth-first over directory chains only (files are
// never read). Children are collected by one complete WalkDirOnDisk before the
// next walk starts, so the shared volume scratch is never reused mid-walk.
// Every walk here is WalkDirOnDisk (the whole chain, bounded by the 2 MiB FAT32
// directory limit; a longer or cyclic chain fails the walk, so the verdict is
// never answered from a partial listing).
Verdict ClusterInReservedTree(const Volume& v, u32 target)
{
    u32 queue[kMaxReservedDirs];
    u32 head = 0;
    u32 tail = 0;
    SubdirCtx roots{queue, &tail, false, true};
    if (!WalkDirOnDisk(v, v.root_cluster, &SubdirVisitor, &roots) || roots.overflow)
        return Verdict::Unknown;
    while (head < tail)
    {
        const u32 dir = queue[head++];
        const Verdict held = ChainHolds(v, dir, target);
        if (held != Verdict::Free)
            return held; // Reserved, or Unknown (fail closed)
        SubdirCtx ctx{queue, &tail, false, false};
        if (!WalkDirOnDisk(v, dir, &SubdirVisitor, &ctx) || ctx.overflow)
            return Verdict::Unknown; // also a directory cycle: fail closed
    }
    return Verdict::Free;
}

// Is the live directory record at `loc` (on-disk, not an orphan) a
// system-reserved object?
Verdict ComputeSlotVerdict(const Volume& v, const RecordLoc& loc)
{
    if (v.sectors_per_cluster == 0 || v.bytes_per_sector == 0 || loc.lba < v.data_start_sector)
        return Verdict::Unknown;
    const u64 cluster64 = (loc.lba - v.data_start_sector) / v.sectors_per_cluster + 2u;
    if (cluster64 >= 0x0FFFFFF8u)
        return Verdict::Unknown;
    const u32 cluster = static_cast<u32>(cluster64);

    const Verdict in_root = ChainHolds(v, v.root_cluster, cluster);
    if (in_root == Verdict::Unknown)
        return Verdict::Unknown;
    if (in_root == Verdict::Reserved)
    {
        // A root record: reserved iff its (long) name is. "boot" / "EFI"
        // themselves are the reserved directory records.
        RootNameCtx ctx{};
        ctx.want_pos = Fat32SlotPosition(v, loc.lba, loc.off);
        if (!WalkDirOnDisk(v, v.root_cluster, &RootNameVisitor, &ctx) || !ctx.found)
            return Verdict::Unknown;
        return PathIsSystemReservedShape(ctx.name) ? Verdict::Reserved : Verdict::Free;
    }
    return ClusterInReservedTree(v, cluster);
}

// Cached front of ComputeSlotVerdict (caller holds the volume guard, which
// serialises every access to this slot's cache).
bool VolumeIsGated(const Volume& v)
{
    return Fat32VolumeIsDuetOsOwned(&v) || Fat32IsSelectedHandle(v.block_handle);
}

bool SlotRecordReserved(const Volume& v, const RecordLoc& loc)
{
    const u32 slot = VolumeSlotIndex(&v);
    if (slot >= kMaxVolumes)
        return true;
    VerdictCache& cache = g_verdicts[slot];
    const u64 gen = AtomicLoadAcquire(&cache.ns_gen);
    VerdictEntry& e = cache.e[(loc.lba * 16u + loc.off / 32u) % kVerdictWays];
    if (gen != 0 && e.gen == gen && e.lba == loc.lba && e.off == loc.off && e.block_handle == v.block_handle)
        return e.reserved;
    const Verdict verdict = ComputeSlotVerdict(v, loc);
    if (verdict == Verdict::Unknown)
        return true;
    e.lba = loc.lba;
    e.off = loc.off;
    e.block_handle = v.block_handle;
    e.reserved = (verdict == Verdict::Reserved);
    e.gen = gen;
    return e.reserved;
}

} // namespace

bool Fat32ReservedPathRefused(const Volume& v, const char* path)
{
    if (!VolumeIsGated(v) || !PathIsSystemReservedShape(path) || Fat32SystemWriteActive(v))
    {
        // The mutation proceeds and may move records or grow a directory:
        // retire every cached identity verdict for this volume slot.
        const u32 slot = VolumeSlotIndex(&v);
        if (slot < kMaxVolumes)
            (void)AtomicBumpNonZeroGen(&g_verdicts[slot].ns_gen);
        return false;
    }
    if (ShouldLogRefusal())
        KLOG_WARN_AS(::duetos::core::LogArea::FS, "fs/fat32",
                     "refused system-reserved mutation (no SystemFileWriteScope)", "path", path);
    return true;
}

bool Fat32ReservedSlotRefused(const Volume& v, const RecordLoc& loc)
{
    if (!VolumeIsGated(v) || loc.orphan != kNoOrphan || Fat32SystemWriteActive(v))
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
    if (!VolumeIsGated(v) || Fat32SystemWriteActive(v))
        return false;
    if (ShouldLogRefusal())
        KLOG_WARN_A(::duetos::core::LogArea::FS, "fs/fat32",
                    "refused unidentified in-place write (no slot identity, no SystemFileWriteScope)");
    return true;
}

} // namespace internal_write

} // namespace duetos::fs::fat32

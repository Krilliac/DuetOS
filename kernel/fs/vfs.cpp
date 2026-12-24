#include "fs/vfs.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/mount.h"
#include "fs/tmpfs.h"
#include "log/klog.h"
#include "core/panic.h"
#include "net/nfs.h"
#include "net/smb2.h"
#include "fs/quota_bridge.h"
#include "proc/credentials.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/tick.h"
#include "util/saturating.h"
#include "util/compiler.h"

namespace duetos::fs
{

namespace
{

// Byte-wise NUL-terminated string compare with a hard length cap.
// Returns true iff both strings are identical and both terminate
// (either via NUL on `a` within `alen`, or on `b`).
bool StrEqN(const char* a, u64 alen, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    for (u64 i = 0; i < alen; ++i)
    {
        if (b[i] == '\0')
        {
            return false; // b is shorter than a's len
        }
        if (a[i] != b[i])
        {
            return false;
        }
    }
    // a's first `alen` bytes matched. Require b's next byte to be NUL
    // so the strings are actually the same length.
    return b[alen] == '\0';
}


u32 CStrLen(const char* s)
{
    u32 n = 0;
    if (s != nullptr)
    {
        while (s[n] != '\0')
        {
            ++n;
        }
    }
    return n;
}

bool CStrLenBounded(const char* s, u64 max, u32* out_len)
{
    if (s == nullptr || out_len == nullptr || max == 0)
    {
        return false;
    }
    u64 n = 0;
    while (n < max && s[n] != '\0')
    {
        ++n;
    }
    if (n > 0xFFFFFFFFULL)
    {
        return false;
    }
    *out_len = static_cast<u32>(n);
    return true;
}

bool MountPrefixMatch(const char* path, u32 path_len, const char* mount_point, u32 mount_len)
{
    if (path == nullptr || mount_point == nullptr || mount_len == 0 || mount_len > path_len)
    {
        return false;
    }
    for (u32 i = 0; i < mount_len; ++i)
    {
        if (path[i] != mount_point[i])
        {
            return false;
        }
    }
    if (mount_len == path_len)
    {
        return true;
    }
    return path[mount_len] == '\0' || path[mount_len] == '/';
}

// Dentry cache. Maps (parent, component_name) → child (or
// not-found) for ramfs directory lookups. The ramfs trees are
// constexpr / `.rodata` so we can't store hash links inside the
// nodes themselves; this is a side table.
//
// Both positive (resolved) AND negative (component-not-found)
// results are memoized. Negative caching is what kills the
// repeated-probe storm: loader / DLL-search / shell-completion
// callers probe the same absent name under the same parent over
// and over, and every miss was paying the full O(children)
// linear scan. The FAT32 path cache memoizes negatives for the
// identical reason; this brings the ramfs layer to parity.
//
// CONTRACT — cache coherence with mutable ramfs (`/scratch`):
// `RamfsGeneration()` increments atomically on every `RamfsCreateFile`,
// `RamfsUnlink`, or `RamfsTeardown`. Before every cache probe or insert
// under `g_dentry_cache_lock`, we compare `g_dentry_cache_gen` against
// `RamfsGeneration()` and flush the table when they diverge, so neither
// stale positive nor stale negative entries can survive a topology change.
//
// Size: 128 slots × ~88 B = ~11 KiB. Single-bucket open
// addressing — on collision the older entry is overwritten,
// keeping eviction trivial. A negative entry stores the probed
// name inline (positives recover it from `child->name`); names
// longer than the inline cap simply aren't negatively cached
// (still correct, just an uncached re-scan), mirroring the FAT32
// path cache's key-length degradation.
constexpr u32 kDentryCacheSize = 128;
static_assert((kDentryCacheSize & (kDentryCacheSize - 1)) == 0, "dentry cache size must be a power of two");

// Inline storage for a negatively-cached component name. Generous
// vs. real ramfs component names ("boottrace", "syscalls", …).
constexpr u32 kDentryNegNameCap = 64;

struct DentryCacheEntry
{
    // Slot state is encoded by (parent, child):
    //   parent == nullptr               → empty slot
    //   parent != nullptr, child != null → positive (verify via child->name)
    //   parent != nullptr, child == null → negative (verify via neg_name)
    const RamfsNode* parent;
    const RamfsNode* child;
    u32 name_hash;                    ///< Full hash; quick tiebreaker against same-bucket misses.
    char neg_name[kDentryNegNameCap]; ///< NUL-terminated; meaningful only for negative entries.
};

// IRQ-safe spinlock serialising g_dentry_cache probes and updates under SMP
// so concurrent lookups never observe torn (parent, child, neg_name) slots.
constinit sync::SpinLock g_dentry_cache_lock = {};
constinit DentryCacheEntry g_dentry_cache[kDentryCacheSize] = {};
constinit u64 g_dentry_cache_gen = 0;
// Lifetime cache stats — saturating per class BB. Reported by
// inspect / shell; never used for modular arithmetic.
constinit util::SatU64 g_dentry_cache_hits = 0;
// Atomic: counted after g_dentry_cache_lock is dropped.
constinit util::SatAtomicU64 g_dentry_cache_misses = 0;

void DentryCacheSyncGenLocked()
{
    const u64 cur_gen = RamfsGeneration();
    if (g_dentry_cache_gen != cur_gen)
    {
        for (u32 i = 0; i < kDentryCacheSize; ++i)
        {
            g_dentry_cache[i] = DentryCacheEntry{};
        }
        g_dentry_cache_gen = cur_gen;
    }
}

DUETOS_NO_SANITIZE_WRAP inline u32 DentryHash(const RamfsNode* parent, const char* name, u64 name_len)
{
    // Mix the parent pointer into the seed so identical component
    // names under different parents land in different buckets.
    u32 h = static_cast<u32>(reinterpret_cast<uptr>(parent) >> 4);
    for (u64 i = 0; i < name_len; ++i)
    {
        h = h * 131u + static_cast<u32>(static_cast<u8>(name[i]));
    }
    return h;
}

enum class DentryProbe
{
    Miss,     ///< not in cache — caller must scan
    Positive, ///< resolved; *out_child set
    Negative, ///< cached not-found; caller returns nullptr without scanning
};

// Tri-state cache probe. A negative hit short-circuits the
// O(children) scan exactly like a positive one, so it counts as a
// cache hit for stats purposes.
DentryProbe DentryCacheProbe(const RamfsNode* parent, const char* name, u64 name_len, const RamfsNode** out_child)
{
    const u32 hash = DentryHash(parent, name, name_len);
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dentry_cache_lock);
    DentryCacheSyncGenLocked();
    const DentryCacheEntry& e = g_dentry_cache[hash & (kDentryCacheSize - 1)];
    DentryProbe verdict = DentryProbe::Miss;
    if (e.parent == parent && e.name_hash == hash)
    {
        // hash + parent equality is necessary but not sufficient
        // (32-bit hash collisions exist) — verify the name bytes.
        if (e.child != nullptr)
        {
            if (StrEqN(name, name_len, e.child->name))
            {
                ++g_dentry_cache_hits;
                *out_child = e.child;
                verdict = DentryProbe::Positive;
            }
        }
        else if (StrEqN(name, name_len, e.neg_name))
        {
            ++g_dentry_cache_hits;
            verdict = DentryProbe::Negative;
        }
    }
    sync::SpinLockRelease(g_dentry_cache_lock, flags);
    return verdict;
}

void DentryCacheInsert(const RamfsNode* parent, const RamfsNode* child)
{
    if (parent == nullptr || child == nullptr || child->name == nullptr)
    {
        return;
    }
    const u64 name_len = CStrLen(child->name);
    const u32 hash = DentryHash(parent, child->name, name_len);
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dentry_cache_lock);
    DentryCacheSyncGenLocked();
    DentryCacheEntry& e = g_dentry_cache[hash & (kDentryCacheSize - 1)];
    e.parent = parent;
    e.child = child;
    e.name_hash = hash;
    sync::SpinLockRelease(g_dentry_cache_lock, flags);
}

void DentryCacheInsertNegative(const RamfsNode* parent, const char* name, u64 name_len)
{
    if (parent == nullptr || name == nullptr || name_len >= kDentryNegNameCap)
    {
        return; // un-cacheable: lookups still correct, just an uncached re-scan
    }
    const u32 hash = DentryHash(parent, name, name_len);
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dentry_cache_lock);
    DentryCacheSyncGenLocked();
    DentryCacheEntry& e = g_dentry_cache[hash & (kDentryCacheSize - 1)];
    e.parent = parent;
    e.child = nullptr; // negative marker
    e.name_hash = hash;
    for (u64 i = 0; i < name_len; ++i)
    {
        e.neg_name[i] = name[i];
    }
    e.neg_name[name_len] = '\0';
    sync::SpinLockRelease(g_dentry_cache_lock, flags);
}

// Locate a child named [name, name+name_len) inside `dir`. Mutable `/scratch`
// lookups bypass `g_dentry_cache` and execute under `g_ramfs_mut_lock` via
// `RamfsFindWritableChild` (bounded to 32 slots), preventing SMP compaction
// races and stale positive/negative cache poisoning. Immutable constinit
// directories hit the dentry cache first, then fall through to linear scan.
const RamfsNode* FindChild(const RamfsNode* dir, const char* name, u64 name_len)
{
    if (!RamfsIsDir(dir) || dir->children == nullptr)
    {
        return nullptr;
    }
    if (dir == RamfsWritableDir())
    {
        return RamfsFindWritableChild(name, name_len);
    }
    const RamfsNode* hit = nullptr;
    switch (DentryCacheProbe(dir, name, name_len, &hit))
    {
    case DentryProbe::Positive:
        return hit;
    case DentryProbe::Negative:
        return nullptr;
    case DentryProbe::Miss:
        break;
    }
    ++g_dentry_cache_misses;
    for (u64 i = 0; dir->children[i] != nullptr; ++i)
    {
        const RamfsNode* c = dir->children[i];
        if (StrEqN(name, name_len, c->name))
        {
            DentryCacheInsert(dir, c);
            return c;
        }
    }
    DentryCacheInsertNegative(dir, name, name_len);
    return nullptr;
}

} // namespace

const RamfsNode* VfsLookup(const RamfsNode* root, const char* path, u64 path_max)
{
    if (root == nullptr || path == nullptr || path_max == 0)
    {
        return nullptr;
    }

    const RamfsNode* cur = root;

    u64 i = 0;
    while (i < path_max && path[i] != '\0')
    {
        // Skip any run of '/'. Treats "/a//b", "//a/b", "a/b/"
        // identically to "/a/b".
        while (i < path_max && path[i] == '/')
        {
            ++i;
        }
        if (i >= path_max || path[i] == '\0')
        {
            break;
        }

        // Extract the next component [i .. j).
        u64 j = i;
        while (j < path_max && path[j] != '/' && path[j] != '\0')
        {
            ++j;
        }
        const u64 component_len = j - i;
        if (component_len > kVfsNameMax)
        {
            return nullptr;
        }

        // "." — stay. ".." — REJECTED (would escape a jail; see
        // the header comment for rationale).
        if (component_len == 1 && path[i] == '.')
        {
            i = j;
            continue;
        }
        if (component_len == 2 && path[i] == '.' && path[i + 1] == '.')
        {
            return nullptr;
        }

        // Cannot walk through a file.
        if (!RamfsIsDir(cur))
        {
            return nullptr;
        }

        const RamfsNode* next = FindChild(cur, path + i, component_len);
        if (next == nullptr)
        {
            return nullptr;
        }
        cur = next;

        i = j;
    }

    return cur;
}

bool VfsFormatDiskMountPoint(u32 idx, char* dst, u64 dst_cap)
{
    if (dst == nullptr || dst_cap == 0)
    {
        return false;
    }
    dst[0] = '\0';

    constexpr const char prefix[] = "/disk/";
    u64 pos = 0;
    for (; pos < sizeof(prefix) - 1; ++pos)
    {
        if (pos + 1 >= dst_cap)
        {
            dst[0] = '\0';
            return false;
        }
        dst[pos] = prefix[pos];
    }

    char digits[10] = {};
    u32 n = idx;
    u32 count = 0;
    do
    {
        digits[count++] = static_cast<char>('0' + (n % 10));
        n /= 10;
    } while (n != 0 && count < sizeof(digits));

    if (pos + count >= dst_cap)
    {
        dst[0] = '\0';
        return false;
    }
    while (count > 0)
    {
        dst[pos++] = digits[--count];
    }
    dst[pos] = '\0';
    return true;
}

bool VfsMountVisibleFromRoot(const RamfsNode* root, const char* mount_point)
{
    if (root == nullptr || mount_point == nullptr || mount_point[0] != '/')
    {
        return false;
    }

    // v0 policy: the trusted boot namespace owns the global mount
    // table. Sandboxed / custom roots must opt in by materialising
    // the mount point as a ramfs directory in their own tree. This
    // keeps today's immutable ramfs small while preserving the shape
    // needed for future non-ramfs process roots.
    if (root == RamfsTrustedRoot())
    {
        return true;
    }

    const RamfsNode* graft = VfsLookup(root, mount_point, 64);
    return RamfsIsDir(graft);
}

namespace
{

struct VisibleMountResolveState
{
    const RamfsNode* root;
    const char* path;
    u32 path_len;
    MountEntry best_copy;
    MountId best_id;
    bool has_best;
    u32 best_len;
};

bool ConsiderVisibleMount(const MountEntry& entry, MountId id, void* cookie)
{
    auto* st = static_cast<VisibleMountResolveState*>(cookie);
    if (!entry.in_use || entry.mount_point[0] != '/')
    {
        return true;
    }
    const u32 mount_len = CStrLen(entry.mount_point);
    if (entry.fs_type == FsType::Ramfs || mount_len <= st->best_len)
    {
        return true;
    }
    if (!MountPrefixMatch(st->path, st->path_len, entry.mount_point, mount_len))
    {
        return true;
    }
    if (!VfsMountVisibleFromRoot(st->root, entry.mount_point))
    {
        return true;
    }
    st->best_copy = entry;
    st->best_id = id;
    st->has_best = true;
    st->best_len = mount_len;
    return true;
}

} // namespace

bool VfsMountResolveVisibleCopy(const RamfsNode* root, const char* path, u64 path_max, MountEntry* out_entry,
                                const char** out_subpath)
{
    if (out_subpath != nullptr)
    {
        *out_subpath = nullptr;
    }
    if (out_entry != nullptr)
    {
        *out_entry = MountEntry{};
    }
    if (root == nullptr || path == nullptr || path[0] != '/' || path_max == 0)
    {
        return false;
    }

    VisibleMountResolveState st{};
    st.root = root;
    st.path = path;
    st.best_id = kInvalidMountId;
    if (!CStrLenBounded(path, path_max, &st.path_len))
    {
        return false;
    }
    // Reject any `..` traversal component BEFORE mount dispatch so mounted
    // backends (ext4, FAT32, NTFS, exFAT, DuetFS, RamVol) never receive
    // parent-directory escape components that bypass VfsLookup's check.
    if (VfsPathHasTraversal(path, st.path_len))
    {
        return false;
    }
    VfsMountEnumerate(ConsiderVisibleMount, &st);
    if (!st.has_best)
    {
        return false;
    }
    if (out_entry != nullptr)
    {
        *out_entry = st.best_copy;
    }
    if (out_subpath != nullptr)
    {
        if (st.best_len == st.path_len)
        {
            *out_subpath = "/";
        }
        else
        {
            const char* tail = path + st.best_len;
            *out_subpath = (tail[0] == '\0') ? "/" : tail;
        }
    }
    return true;
}

const MountEntry* VfsMountResolveVisible(const RamfsNode* root, const char* path, u64 path_max,
                                         const char** out_subpath)
{
    if (out_subpath != nullptr)
    {
        *out_subpath = nullptr;
    }
    if (root == nullptr || path == nullptr || path[0] != '/' || path_max == 0)
    {
        return nullptr;
    }

    VisibleMountResolveState st{};
    st.root = root;
    st.path = path;
    st.best_id = kInvalidMountId;
    if (!CStrLenBounded(path, path_max, &st.path_len))
    {
        return nullptr;
    }
    if (VfsPathHasTraversal(path, st.path_len))
    {
        return nullptr;
    }
    VfsMountEnumerate(ConsiderVisibleMount, &st);
    if (!st.has_best)
    {
        return nullptr;
    }
    const MountEntry* entry_ptr = VfsMountEntryById(st.best_id, st.best_copy.mount_seq);
    if (entry_ptr == nullptr)
    {
        return nullptr;
    }
    if (out_subpath != nullptr)
    {
        if (st.best_len == st.path_len)
        {
            *out_subpath = "/";
        }
        else
        {
            const char* tail = path + st.best_len;
            *out_subpath = (tail[0] == '\0') ? "/" : tail;
        }
    }
    return entry_ptr;
}

namespace
{

constinit sync::SpinLock g_global_root_lock = {};
constinit VfsNode g_global_root_override = {};
constinit bool g_has_global_root_override = false;
constinit bool g_global_root_allow_embedded_fallback = false;

bool FsTypeForVfsBackend(VfsBackend b, FsType* out_ft)
{
    if (out_ft == nullptr)
    {
        return false;
    }
    switch (b)
    {
    case VfsBackend::Fat32:
        *out_ft = FsType::Fat32;
        return true;
    case VfsBackend::DuetFs:
        *out_ft = FsType::DuetFs;
        return true;
    case VfsBackend::RamVol:
        *out_ft = FsType::RamVol;
        return true;
    case VfsBackend::Ext4:
        *out_ft = FsType::Ext4;
        return true;
    case VfsBackend::Ntfs:
        *out_ft = FsType::Ntfs;
        return true;
    case VfsBackend::Exfat:
        *out_ft = FsType::Exfat;
        return true;
    case VfsBackend::Smb2:
        *out_ft = FsType::Smb2;
        return true;
    case VfsBackend::Nfs3:
        *out_ft = FsType::Nfs3;
        return true;
    case VfsBackend::Ramfs:
    case VfsBackend::Invalid:
    default:
        return false;
    }
}

bool FillTargetFromMount(const MountEntry* me, const char* sub, VfsBackendTarget* out_target)
{
    if (me == nullptr || sub == nullptr || out_target == nullptr)
    {
        return false;
    }
    *out_target = VfsBackendTarget{};
    out_target->read_only = me->read_only;
    out_target->custom_root = false;

    switch (me->fs_type)
    {
    case FsType::Fat32:
        if (me->expected_mount_incarnation != 0u || me->expected_block_generation != 0u)
        {
            const fat32::Volume* vol = fat32::Fat32Volume(me->block_handle);
            const u64 inc = (me->expected_mount_incarnation != 0u) ? me->expected_mount_incarnation
                                                                   : fat32::Fat32VolumeMountIncarnation(vol);
            if (vol == nullptr || inc == 0u ||
                !fat32::Fat32VolumeMatchesIdentity(vol, drivers::storage::kBlockHandleInvalid,
                                                   me->expected_block_generation, inc))
            {
                return false;
            }
        }
        out_target->backend = VfsBackend::Fat32;
        out_target->handle = me->block_handle;
        out_target->expected_block_generation = me->expected_block_generation;
        out_target->expected_mount_incarnation = me->expected_mount_incarnation;
        return VfsJoinSubtreePath("/", sub, 4096u, out_target->backend_path, sizeof(out_target->backend_path));
    case FsType::DuetFs:
        if (me->expected_block_generation != 0u && me->block_handle != duetfs::kBootHandleSentinel)
        {
            if (!drivers::storage::BlockDeviceIsAlive(me->block_handle) ||
                drivers::storage::BlockDeviceGeneration(me->block_handle) != me->expected_block_generation)
            {
                return false;
            }
        }
        out_target->backend = VfsBackend::DuetFs;
        out_target->handle = me->block_handle;
        out_target->expected_block_generation = me->expected_block_generation;
        return VfsJoinSubtreePath("/", sub, 4096u, out_target->backend_path, sizeof(out_target->backend_path));
    case FsType::RamVol:
        out_target->backend = VfsBackend::RamVol;
        out_target->handle = 0;
        return VfsJoinSubtreePath(me->mount_point, sub, 4096u, out_target->backend_path,
                                  sizeof(out_target->backend_path));
    case FsType::Ext4:
        out_target->backend = VfsBackend::Ext4;
        out_target->handle = me->block_handle;
        return VfsJoinSubtreePath("/", sub, 4096u, out_target->backend_path, sizeof(out_target->backend_path));
    case FsType::Ntfs:
        out_target->backend = VfsBackend::Ntfs;
        out_target->handle = me->block_handle;
        return VfsJoinSubtreePath("/", sub, 4096u, out_target->backend_path, sizeof(out_target->backend_path));
    case FsType::Exfat:
        if (me->block_handle == 0)
        {
            return false;
        }
        if (me->expected_mount_incarnation != 0u &&
            exfat::ExfatVolumeEpoch(me->block_handle - 1u) != me->expected_mount_incarnation)
        {
            return false;
        }
        out_target->backend = VfsBackend::Exfat;
        out_target->handle = me->block_handle - 1u;
        out_target->read_only = true;
        out_target->expected_mount_incarnation = me->expected_mount_incarnation;
        return VfsJoinSubtreePath("/", sub, 4096u, out_target->backend_path, sizeof(out_target->backend_path));
    case FsType::Smb2:
        if (me->block_handle == net::smb2::kSmb2InvalidHandle)
        {
            return false;
        }
        out_target->backend = VfsBackend::Smb2;
        out_target->handle = me->block_handle;
        return VfsJoinSubtreePath("/", sub, 4096u, out_target->backend_path, sizeof(out_target->backend_path));
    case FsType::Nfs3:
        if (me->block_handle == net::nfs::kNfsInvalidHandle)
        {
            return false;
        }
        out_target->backend = VfsBackend::Nfs3;
        out_target->handle = me->block_handle;
        return VfsJoinSubtreePath("/", sub, 4096u, out_target->backend_path, sizeof(out_target->backend_path));
    case FsType::Ramfs:
    default:
        return false;
    }
}

} // namespace

// =====================================================
// Generic VfsNode helpers + cross-mount resolver.
// =====================================================

bool VfsNodeIsValid(const VfsNode& n)
{
    return n.backend != VfsBackend::Invalid;
}

bool VfsNodeIsDir(const VfsNode& n)
{
    if (n.backend == VfsBackend::Ramfs)
    {
        return RamfsIsDir(n.ramfs);
    }
    if (n.backend == VfsBackend::Fat32)
    {
        return (n.fat32_entry.attributes & 0x10) != 0;
    }
    if (n.backend == VfsBackend::DuetFs)
    {
        return n.duetfs_kind == 2; // duetfs::kKindDir
    }
    if (n.backend == VfsBackend::RamVol)
    {
        bool is_dir = false;
        return RamVolStat(n.ramvol_path, nullptr, &is_dir, nullptr) && is_dir;
    }
    if (n.backend == VfsBackend::Ext4)
    {
        return n.ext4_is_dir;
    }
    if (n.backend == VfsBackend::Ntfs)
    {
        return n.ntfs_is_dir;
    }
    if (n.backend == VfsBackend::Exfat)
    {
        return (n.exfat_entry.attributes & 0x10) != 0;
    }
    if (n.backend == VfsBackend::Smb2)
    {
        return n.smb2_is_dir;
    }
    if (n.backend == VfsBackend::Nfs3)
    {
        return n.nfs_is_dir;
    }
    return false;
}

bool VfsNodeIsFile(const VfsNode& n)
{
    if (n.backend == VfsBackend::Ramfs)
    {
        return n.ramfs != nullptr && n.ramfs->type == RamfsNodeType::kFile;
    }
    if (n.backend == VfsBackend::Fat32)
    {
        return (n.fat32_entry.attributes & 0x10) == 0;
    }
    if (n.backend == VfsBackend::DuetFs)
    {
        return n.duetfs_kind == 1; // duetfs::kKindFile
    }
    if (n.backend == VfsBackend::RamVol)
    {
        bool is_dir = true;
        return RamVolStat(n.ramvol_path, nullptr, &is_dir, nullptr) && !is_dir;
    }
    if (n.backend == VfsBackend::Ext4)
    {
        return !n.ext4_is_dir;
    }
    if (n.backend == VfsBackend::Ntfs)
    {
        return !n.ntfs_is_dir;
    }
    if (n.backend == VfsBackend::Exfat)
    {
        return (n.exfat_entry.attributes & 0x10) == 0;
    }
    if (n.backend == VfsBackend::Smb2)
    {
        return !n.smb2_is_dir;
    }
    if (n.backend == VfsBackend::Nfs3)
    {
        return !n.nfs_is_dir;
    }
    return false;
}

u64 VfsNodeSize(const VfsNode& n)
{
    if (n.backend == VfsBackend::Ramfs)
    {
        return n.ramfs != nullptr ? n.ramfs->file_size : 0;
    }
    if (n.backend == VfsBackend::Fat32)
    {
        return n.fat32_entry.size_bytes;
    }
    if (n.backend == VfsBackend::DuetFs)
    {
        return n.duetfs_size_bytes;
    }
    if (n.backend == VfsBackend::RamVol)
    {
        u64 sz = 0;
        return RamVolStat(n.ramvol_path, &sz, nullptr, nullptr) ? sz : 0;
    }
    if (n.backend == VfsBackend::Ext4)
    {
        return n.ext4_is_dir ? 0 : n.ext4_size_bytes;
    }
    if (n.backend == VfsBackend::Ntfs)
    {
        return n.ntfs_is_dir ? 0 : n.ntfs_size_bytes;
    }
    if (n.backend == VfsBackend::Exfat)
    {
        return n.exfat_entry.size_bytes;
    }
    if (n.backend == VfsBackend::Smb2)
    {
        return n.smb2_is_dir ? 0 : n.smb2_size_bytes;
    }
    if (n.backend == VfsBackend::Nfs3)
    {
        return n.nfs_is_dir ? 0 : n.nfs_size_bytes;
    }
    return 0;
}

i32 VfsListDir(const VfsNode& dir_node, VfsDirEntry* out_entries, u32 max_entries)
{
    if (!VfsNodeIsValid(dir_node) || !VfsNodeIsDir(dir_node))
    {
        return -1;
    }
    if (max_entries > 0u && out_entries == nullptr)
    {
        return -1;
    }
    if (dir_node.backend == VfsBackend::Ramfs)
    {
        if (dir_node.ramfs == nullptr || dir_node.ramfs->children == nullptr)
        {
            return 0;
        }
        u32 written = 0u;
        for (u32 i = 0; dir_node.ramfs->children[i] != nullptr && written < max_entries; ++i)
        {
            const RamfsNode* c = dir_node.ramfs->children[i];
            VfsDirEntry& dst = out_entries[written++];
            dst = VfsDirEntry{};
            u32 k = 0u;
            if (c->name != nullptr)
            {
                while (c->name[k] != '\0' && k < kVfsNameMax)
                {
                    dst.name[k] = c->name[k];
                    ++k;
                }
            }
            dst.name[k] = '\0';
            dst.is_dir = RamfsIsDir(c);
            dst.size_bytes = dst.is_dir ? 0u : c->file_size;
        }
        return static_cast<i32>(written);
    }
    if (dir_node.backend == VfsBackend::Smb2)
    {
        if (dir_node.backend_path[0] != '/')
        {
            return -1;
        }
        const char* subpath = dir_node.backend_path;
        struct Smb2CollectCtx
        {
            VfsDirEntry* out;
            u32 cap;
            u32 count;
        };
        Smb2CollectCtx ctx{out_entries, max_entries, 0u};
        auto cb = [](const net::smb2::Smb2DirEntry& e, void* cookie) -> bool
        {
            auto* c = static_cast<Smb2CollectCtx*>(cookie);
            if (c->count >= c->cap)
            {
                return false;
            }
            VfsDirEntry& dst = c->out[c->count++];
            dst = VfsDirEntry{};
            u32 k = 0u;
            while (e.name[k] != '\0' && k < kVfsNameMax)
            {
                dst.name[k] = e.name[k];
                ++k;
            }
            dst.name[k] = '\0';
            dst.size_bytes = e.size_bytes;
            dst.is_dir = e.is_dir;
            return c->count < c->cap;
        };
        const i32 rc = net::smb2::Smb2ListDirStream(dir_node.smb2_mount_handle, subpath, cb, &ctx);
        return (rc < 0) ? -1 : static_cast<i32>(ctx.count);
    }
    if (dir_node.backend == VfsBackend::Nfs3)
    {
        if (dir_node.backend_path[0] != '/')
        {
            return -1;
        }
        const char* subpath = dir_node.backend_path;
        struct NfsCollectCtx
        {
            VfsDirEntry* out;
            u32 cap;
            u32 count;
        };
        NfsCollectCtx ctx{out_entries, max_entries, 0u};
        auto cb = [](const net::nfs::NfsDirEntry& e, void* cookie) -> bool
        {
            auto* c = static_cast<NfsCollectCtx*>(cookie);
            if (c->count >= c->cap)
            {
                return false;
            }
            VfsDirEntry& dst = c->out[c->count++];
            dst = VfsDirEntry{};
            u32 k = 0u;
            while (e.name[k] != '\0' && k < kVfsNameMax)
            {
                dst.name[k] = e.name[k];
                ++k;
            }
            dst.name[k] = '\0';
            dst.size_bytes = e.size_bytes;
            dst.is_dir = e.is_dir;
            return c->count < c->cap;
        };
        const i32 rc = net::nfs::NfsListDirStream(dir_node.nfs_mount_handle, subpath, cb, &ctx);
        return (rc < 0) ? -1 : static_cast<i32>(ctx.count);
    }
    return -1;
}

i32 VfsListDir(const RamfsNode* root, const char* path, u64 path_max, VfsDirEntry* out_entries, u32 max_entries)
{
    const VfsNode node = VfsResolve(root, path, path_max);
    return VfsListDir(node, out_entries, max_entries);
}

i64 VfsReadNode(const VfsNode& file_node, u64 offset, u8* out_buf, usize max_bytes)
{
    if (!VfsNodeIsValid(file_node) || !VfsNodeIsFile(file_node))
    {
        return -1;
    }
    if (max_bytes > 0u && out_buf == nullptr)
    {
        return -1;
    }
    if (file_node.backend == VfsBackend::Ramfs)
    {
        if (file_node.ramfs == nullptr)
        {
            return -1;
        }
        if (offset >= file_node.ramfs->file_size)
        {
            return 0;
        }
        const u64 avail = file_node.ramfs->file_size - offset;
        const usize take = (max_bytes < avail) ? max_bytes : static_cast<usize>(avail);
        if (take > 0u && file_node.ramfs->file_bytes == nullptr)
        {
            return -1;
        }
        for (usize i = 0; i < take; ++i)
        {
            out_buf[i] = file_node.ramfs->file_bytes[offset + i];
        }
        return static_cast<i64>(take);
    }
    if (file_node.backend == VfsBackend::Smb2)
    {
        if (file_node.backend_path[0] != '/')
        {
            return -1;
        }
        return net::smb2::Smb2ReadFile(file_node.smb2_mount_handle, file_node.backend_path, offset, out_buf, max_bytes);
    }
    if (file_node.backend == VfsBackend::Nfs3)
    {
        if (file_node.backend_path[0] != '/')
        {
            return -1;
        }
        return net::nfs::NfsReadFile(file_node.nfs_mount_handle, file_node.backend_path, offset, out_buf, max_bytes);
    }
    return -1;
}

namespace
{
constexpr u32 kVfsQuotaLockBuckets = 16u;
constexpr sched::Mutex MakeVfsQuotaMutex()
{
    sched::Mutex m{};
    m.class_id = sync::kLockClassVfsQuota;
    return m;
}
constinit sched::Mutex g_vfs_quota_locks[kVfsQuotaLockBuckets] = {
    MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(),
    MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(),
    MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(),
    MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(), MakeVfsQuotaMutex(),
};
} // namespace

bool VfsQuotaIsEnforced(VfsBackend backend, u32 handle)
{
    u32 q_bs = 0u;
    bool q_enforced = false;
    const u32 q_vol = quota::QuotaBridgeLookupVolumeId(backend, handle, &q_bs, &q_enforced);
    return q_vol != quota::kQuotaInvalidVolumeId && q_enforced;
}

bool VfsQuotaLockForWrite(VfsBackend backend, u32 handle, VfsQuotaWriteState* out_state)
{
    if (out_state == nullptr)
    {
        return false;
    }
    *out_state = VfsQuotaWriteState{};
    u32 q_bs = 0u;
    bool q_enforced = false;
    u32 q_vol = quota::QuotaBridgeLookupVolumeId(backend, handle, &q_bs, &q_enforced);
    if (q_vol == quota::kQuotaInvalidVolumeId || !q_enforced)
    {
        return false;
    }
    const u32 slot = q_vol % kVfsQuotaLockBuckets;
    sched::MutexLock(&g_vfs_quota_locks[slot]);
    // Re-check under the mutation lock in case the binding was removed or
    // switched to unenforced (or rebound to a different slot) while waiting.
    q_bs = 0u;
    q_enforced = false;
    q_vol = quota::QuotaBridgeLookupVolumeId(backend, handle, &q_bs, &q_enforced);
    if (q_vol == quota::kQuotaInvalidVolumeId || !q_enforced || (q_vol % kVfsQuotaLockBuckets) != slot)
    {
        sched::MutexUnlock(&g_vfs_quota_locks[slot]);
        if (q_vol != quota::kQuotaInvalidVolumeId && q_enforced)
        {
            const u32 retry_slot = q_vol % kVfsQuotaLockBuckets;
            sched::MutexLock(&g_vfs_quota_locks[retry_slot]);
            q_bs = 0u;
            q_enforced = false;
            const u32 q_vol2 = quota::QuotaBridgeLookupVolumeId(backend, handle, &q_bs, &q_enforced);
            if (q_vol2 == quota::kQuotaInvalidVolumeId || !q_enforced || (q_vol2 % kVfsQuotaLockBuckets) != retry_slot)
            {
                sched::MutexUnlock(&g_vfs_quota_locks[retry_slot]);
                return false;
            }
            out_state->volume_id = q_vol2;
            out_state->block_size = q_bs;
            out_state->lock_slot = retry_slot;
            out_state->lock_held = true;
            return true;
        }
        return false;
    }
    out_state->volume_id = q_vol;
    out_state->block_size = q_bs;
    out_state->lock_slot = slot;
    out_state->lock_held = true;
    return true;
}

i64 VfsQuotaReserveLocked(const core::Process* proc, u64 old_size_bytes, u64 new_size_bytes, VfsQuotaWriteState* state)
{
    if (state == nullptr)
    {
        return quota::QuotaMapStatusToErr(quota::QuotaStatus::InvalidArg);
    }
    if (!state->lock_held || state->volume_id == quota::kQuotaInvalidVolumeId || state->block_size == 0u)
    {
        return 0;
    }
    if (proc == nullptr)
    {
        return 0; // a kernel task is never charged (fs/quota_hooks.h)
    }
    // GAP: RamVol and FAT32 carry no per-file owner UID, so quota charges and
    // releases bill the calling process's fs_uid (uid 0 when unavailable).
    u32 uid = 0u;
    core::CredentialSnapshot cred{};
    if (core::CredentialInspectExact(proc->credentials, &cred))
    {
        uid = cred.security.fs_uid;
    }
    const u64 now_tick = time::TickCount();
    quota::QuotaReservation q_res{};
    const auto qst = quota::QuotaPreWrite(state->volume_id, uid, old_size_bytes, new_size_bytes, state->block_size,
                                          now_tick, &q_res);
    if (qst != quota::QuotaStatus::Ok)
    {
        return quota::QuotaMapStatusToErr(qst);
    }
    state->uid = q_res.uid;
    state->reserved_blocks = q_res.reserved_blocks;
    state->reserved_inodes = q_res.reserved_inodes;
    state->now_tick = now_tick;
    state->active = q_res.active;
    return 0;
}

i64 VfsQuotaFinishWrite(VfsQuotaWriteState* state, bool succeeded, u64 final_size_bytes, u64 old_size_bytes)
{
    if (state == nullptr)
    {
        return 0;
    }
    i64 rc = 0;
    if (state->active)
    {
        quota::QuotaReservation q_res{};
        q_res.volume_id = state->volume_id;
        q_res.uid = state->uid;
        q_res.reserved_blocks = state->reserved_blocks;
        q_res.reserved_inodes = state->reserved_inodes;
        q_res.active = true;
        quota::QuotaStatus qst = quota::QuotaStatus::Ok;
        if (!succeeded)
        {
            qst = quota::QuotaAbortWrite(&q_res);
            if (qst != quota::QuotaStatus::Ok)
            {
                KLOG_WARN_V("fs/vfs", "quota abort failed, status", static_cast<u64>(qst));
                rc = quota::QuotaMapStatusToErr(qst);
            }
        }
        else
        {
            qst = quota::QuotaCommitWrite(&q_res, final_size_bytes, old_size_bytes, state->block_size, state->now_tick);
            if (qst != quota::QuotaStatus::Ok)
            {
                KLOG_WARN_V("fs/vfs", "quota commit failed, status", static_cast<u64>(qst));
                rc = quota::QuotaMapStatusToErr(qst);
            }
        }
        state->active = false;
        state->reserved_blocks = 0u;
        state->reserved_inodes = 0u;
    }
    if (state->lock_held)
    {
        const u32 slot = state->lock_slot % kVfsQuotaLockBuckets;
        state->lock_held = false;
        sched::MutexUnlock(&g_vfs_quota_locks[slot]);
    }
    return rc;
}

i64 VfsWriteNode(const VfsNode& file_node, u64 offset, const u8* data, usize len)
{
    if (!VfsNodeIsValid(file_node) || !VfsNodeIsFile(file_node))
    {
        return -1;
    }
    if (len > 0u && data == nullptr)
    {
        return -1;
    }
    const u64 ulen = static_cast<u64>(len);
    if (ulen > (~0ULL - offset))
    {
        return -1;
    }
    u32 backend_handle = 0u;
    if (file_node.backend == VfsBackend::Smb2)
    {
        if (file_node.backend_path[0] != '/' || file_node.smb2_read_only)
        {
            return -1;
        }
        backend_handle = file_node.smb2_mount_handle;
    }
    else if (file_node.backend == VfsBackend::Nfs3)
    {
        if (file_node.backend_path[0] != '/' || file_node.nfs_read_only)
        {
            return -1;
        }
        backend_handle = file_node.nfs_mount_handle;
    }
    else
    {
        return -1;
    }

    const u64 write_end = offset + ulen;
    VfsQuotaWriteGuard q_guard{};
    u64 old_sz = 0u;
    if (q_guard.Lock(file_node.backend, backend_handle))
    {
        old_sz = VfsNodeSize(file_node);
        const u64 end_sz = (write_end > old_sz) ? write_end : old_sz;
        const i64 q_err = q_guard.Reserve(core::CurrentProcess(), old_sz, end_sz);
        if (q_err < 0)
        {
            return q_err;
        }
    }

    const i64 rc =
        (file_node.backend == VfsBackend::Smb2)
            ? net::smb2::Smb2WriteFile(file_node.smb2_mount_handle, file_node.backend_path, offset, data, len, false)
            : net::nfs::NfsWriteFile(file_node.nfs_mount_handle, file_node.backend_path, offset, data, len, false);
    if (rc < 0)
    {
        (void)q_guard.Abort();
    }
    else
    {
        const u64 actual_end = offset + static_cast<u64>(rc);
        (void)q_guard.Commit((actual_end > old_sz) ? actual_end : old_sz, old_sz);
    }
    return rc;
}

VfsNode VfsResolve(const RamfsNode* root, const char* path, u64 path_max)
{
    VfsNode out{};
    out.backend = VfsBackend::Invalid;
    if (path == nullptr || path_max == 0 || VfsPathHasTraversal(path, path_max))
    {
        return out;
    }

    // Mount-registry dispatch only fires when the path is absolute
    // (a leading '/'). Relative paths are always ramfs-from-root —
    // sandbox roots stay sandbox roots. The mount registry is a
    // global namespace; relative paths are anchored to the caller
    // and must not climb out of it.
    if (path[0] == '/')
    {
        const char* sub = nullptr;
        MountEntry me{};
        if (VfsMountResolveVisibleCopy(root, path, path_max, &me, &sub) && sub != nullptr)
        {
            if (me.fs_type == FsType::RamVol)
            {
                // Multi-mount RamVol resolution (/run, /tmp, ...): build the
                // in-volume absolute path from the matched mount_point + sub.
                char abspath[sizeof(out.ramvol_path)];
                u32 w = 0;
                const char* mp = me.mount_point;
                while (mp[w] != '\0' && w + 1 < sizeof(abspath))
                {
                    abspath[w] = mp[w];
                    ++w;
                }
                if (mp[w] == '\0')
                {
                    bool sub_fit = true;
                    if (!(sub[0] == '/' && sub[1] == '\0'))
                    {
                        u32 s = 0;
                        while (sub[s] != '\0' && w + 1 < sizeof(abspath))
                        {
                            abspath[w++] = sub[s++];
                        }
                        sub_fit = (sub[s] == '\0');
                    }
                    abspath[w] = '\0';
                    if (sub_fit && RamVolStat(abspath, nullptr, nullptr, nullptr))
                    {
                        out.backend = VfsBackend::RamVol;
                        out.ramfs = nullptr;
                        out.fat32_volume_idx = 0;
                        for (u32 i = 0; i <= w; ++i)
                        {
                            out.ramvol_path[i] = abspath[i];
                            out.backend_path[i] = abspath[i];
                        }
                        return out;
                    }
                }
                out.backend = VfsBackend::Invalid;
                return out;
            }
            if (VfsMountLookupEntry(me, sub, &out))
            {
                if (me.fs_type == FsType::Smb2 && out.backend == VfsBackend::Smb2)
                {
                    out.smb2_read_only = out.smb2_read_only || me.read_only;
                }
                else if (me.fs_type == FsType::Nfs3 && out.backend == VfsBackend::Nfs3)
                {
                    out.nfs_read_only = out.nfs_read_only || me.read_only;
                }
                return out;
            }
            // A visible mount matched, but lookup missed / no backend
            // is wired. Falling through to ramfs here would let a
            // ramfs node pierce a mounted subtree.
            out.backend = VfsBackend::Invalid;
            return out;
        }
    }

    // Global root pivot override (e.g. DuetFS root-boot): applies ONLY to
    // the trusted global namespace (`RamfsTrustedRoot()`). Sandboxed and custom
    // ramfs roots stay strictly confined to their own ramfs tree.
    if (root == RamfsTrustedRoot())
    {
        VfsNode pivoted_root{};
        bool allow_fallback = false;
        if (VfsGetGlobalRootOverride(&pivoted_root, &allow_fallback))
        {
            VfsNode pivoted = VfsResolveFromNode(pivoted_root, path, path_max);
            if (VfsNodeIsValid(pivoted))
            {
                return pivoted;
            }
            if (!(allow_fallback && VfsIsEmbeddedFallbackPath(path, path_max)))
            {
                out.backend = VfsBackend::Invalid;
                return out;
            }
        }
    }

    // Ramfs fall-through: the explicit `root` arg is authoritative.
    const RamfsNode* n = VfsLookup(root, path, path_max);
    if (n == nullptr)
    {
        return out;
    }
    out.backend = VfsBackend::Ramfs;
    out.ramfs = n;
    (void)VfsJoinSubtreePath("/", path, path_max, out.backend_path, sizeof(out.backend_path));
    return out;
}

VfsNode VfsResolveFromNode(const VfsNode& root_node, const char* path, u64 path_max)
{
    VfsNode out{};
    out.backend = VfsBackend::Invalid;
    if (!VfsNodeIsValid(root_node) || !VfsNodeIsDir(root_node))
    {
        return out;
    }
    if (path == nullptr || path_max == 0 || VfsPathHasTraversal(path, path_max) ||
        !VfsPathComponentsWithinMax(path, path_max))
    {
        return out;
    }

    if (root_node.backend == VfsBackend::Ramfs)
    {
        if (root_node.ramfs == nullptr)
        {
            return out;
        }
        // Only the trusted boot root consults the global mount table / pivot;
        // every other ramfs root (sandbox or custom subdir) stays strictly inside
        // its own ramfs subtree without traversing global mounts.
        if (root_node.ramfs == RamfsTrustedRoot())
        {
            return VfsResolve(root_node.ramfs, path, path_max);
        }
        const RamfsNode* n = VfsLookup(root_node.ramfs, path, path_max);
        if (n == nullptr)
        {
            return out;
        }
        out.backend = VfsBackend::Ramfs;
        out.ramfs = n;
        (void)VfsJoinSubtreePath("/", path, path_max, out.backend_path, sizeof(out.backend_path));
        return out;
    }

    FsType ft = FsType::Ramfs;
    if (!FsTypeForVfsBackend(root_node.backend, &ft))
    {
        return out;
    }
    const VfsBackendOps* ops = VfsBackendForFsType(ft);
    if (ops == nullptr || ops->lookup_from_node == nullptr)
    {
        return out;
    }
    if (ops->lookup_from_node(&root_node, path, path_max, &out))
    {
        return out;
    }
    out.backend = VfsBackend::Invalid;
    return out;
}

namespace
{

// Mount point plus a full backend path.
constexpr u32 kGrantGlobalPathCap = sizeof(MountEntry::mount_point) + sizeof(VfsBackendTarget::backend_path);

// Map `path` for a sandboxed process through its path grants
// (proc/path_grants.h): the FAT32 mount is looked up in the global namespace,
// which the process's own root hides, and the result counts only when a grant
// covers it. Paths below the Win32 profile folders fall back to the app's data
// folder. `out_target` is read-only unless a write grant covers the path;
// `out_global_path` gets the same place as a path of the trusted namespace.
bool MapPathThroughGrant(const core::Process* proc, const char* path, u64 path_max, VfsBackendTarget* out_target,
                         char (&out_global_path)[kGrantGlobalPathCap])
{
    if (proc->path_grants.count == 0 || path[0] != '/')
    {
        return false;
    }
    const char* sub = nullptr;
    MountEntry me{};
    VfsBackendTarget target{};
    if (!VfsMountResolveVisibleCopy(RamfsTrustedRoot(), path, path_max, &me, &sub) || sub == nullptr ||
        me.fs_type != FsType::Fat32 || !FillTargetFromMount(&me, sub, &target))
    {
        return false;
    }
    const u64 live = fat32::Fat32VolumeMountIncarnation(fat32::Fat32Volume(target.handle));
    core::PathGrantAccess access = core::PathGrantLookup(proc->path_grants, target.handle, live, target.backend_path);
    if (access == core::PathGrantAccess::None)
    {
        char redirected[sizeof(target.backend_path)];
        if (!core::PathGrantRedirectProfile(proc->path_grants, target.backend_path, redirected, sizeof(redirected)))
        {
            return false;
        }
        access = core::PathGrantLookup(proc->path_grants, target.handle, live, redirected);
        if (access == core::PathGrantAccess::None)
        {
            return false;
        }
        for (u32 i = 0; i < sizeof(redirected); ++i)
        {
            target.backend_path[i] = redirected[i];
            if (redirected[i] == '\0')
            {
                break;
            }
        }
    }
    if (access == core::PathGrantAccess::ReadFiles)
    {
        // A neighbour's folder in /APPS: no stat, no listing. Anything that is
        // not surely a file is refused.
        fat32::DirEntry entry{};
        if (!fat32::Fat32LookupPath(fat32::Fat32Volume(target.handle), target.backend_path, &entry) ||
            (entry.attributes & 0x10) != 0) // ATTR_DIRECTORY
        {
            return false;
        }
    }
    target.read_only = target.read_only || access != core::PathGrantAccess::Write;
    target.expected_mount_incarnation = live; // pinned even when the mount itself is not

    u32 o = 0;
    for (u32 i = 0; me.mount_point[i] != '\0'; ++i)
    {
        out_global_path[o++] = me.mount_point[i];
    }
    for (u32 i = 0; target.backend_path[i] != '\0'; ++i)
    {
        out_global_path[o++] = target.backend_path[i];
    }
    out_global_path[o] = '\0';
    *out_target = target;
    return true;
}

} // namespace

bool VfsRootForProcess(const core::Process* proc, VfsNode* out_node, const RamfsNode** out_ramfs)
{
    return core::ProcessSnapshotVfsRoot(proc, out_node, nullptr, out_ramfs);
}

VfsNode VfsResolveForProcess(const core::Process* proc, const char* path, u64 path_max)
{
    VfsNode out{};
    out.backend = VfsBackend::Invalid;
    if (proc == nullptr || path == nullptr || path_max == 0)
    {
        return out;
    }
    VfsNode root_node{};
    bool has_custom = false;
    const RamfsNode* ramfs_root = nullptr;
    if (!core::ProcessSnapshotVfsRoot(proc, &root_node, &has_custom, &ramfs_root))
    {
        return out;
    }
    if (has_custom)
    {
        return VfsResolveFromNode(root_node, path, path_max);
    }
    VfsBackendTarget granted{};
    char global_path[kGrantGlobalPathCap];
    if (MapPathThroughGrant(proc, path, path_max, &granted, global_path))
    {
        const VfsNode node = VfsResolve(RamfsTrustedRoot(), global_path, sizeof(global_path));
        // The mount table may have changed since the match: only the granted
        // volume counts.
        if (node.backend == VfsBackend::Fat32 && node.fat32_volume_idx == granted.handle &&
            node.expected_mount_incarnation == granted.expected_mount_incarnation)
        {
            return node;
        }
        return out;
    }
    return VfsResolve(ramfs_root, path, path_max);
}

bool VfsMapPathFromNode(const VfsNode& root_node, const char* path, u64 path_max, VfsBackendTarget* out_target)
{
    if (out_target == nullptr || path == nullptr || path_max == 0)
    {
        return false;
    }
    *out_target = VfsBackendTarget{};
    if (!VfsNodeIsValid(root_node) || !VfsNodeIsDir(root_node))
    {
        return false;
    }
    if (VfsPathHasTraversal(path, path_max) || !VfsPathComponentsWithinMax(path, path_max))
    {
        return false;
    }

    if (root_node.backend == VfsBackend::Ramfs)
    {
        if (root_node.ramfs == nullptr)
        {
            return false;
        }
        if (root_node.ramfs == RamfsTrustedRoot())
        {
            if (path[0] == '/')
            {
                const char* sub = nullptr;
                MountEntry me{};
                if (VfsMountResolveVisibleCopy(root_node.ramfs, path, path_max, &me, &sub) && sub != nullptr)
                {
                    return FillTargetFromMount(&me, sub, out_target);
                }
            }
            VfsNode pivoted_root{};
            if (VfsGetGlobalRootOverride(&pivoted_root, nullptr))
            {
                if (!VfsMapPathFromNode(pivoted_root, path, path_max, out_target))
                {
                    return false;
                }
                out_target->custom_root = false;
                return true;
            }
        }
        out_target->backend = VfsBackend::Ramfs;
        out_target->handle = 0;
        out_target->read_only = true;
        out_target->custom_root = (root_node.ramfs != RamfsTrustedRoot());
        return VfsJoinSubtreePath("/", path, path_max, out_target->backend_path, sizeof(out_target->backend_path));
    }

    out_target->backend = root_node.backend;
    out_target->custom_root = true;

    if (root_node.backend == VfsBackend::RamVol)
    {
        if (root_node.ramvol_path[0] != '/')
        {
            return false;
        }
        out_target->handle = 0;
        out_target->read_only = false;
        return VfsJoinSubtreePath(root_node.ramvol_path, path, path_max, out_target->backend_path,
                                  sizeof(out_target->backend_path));
    }
    if (root_node.backend == VfsBackend::Fat32)
    {
        const fat32::Volume* vol = fat32::Fat32Volume(root_node.fat32_volume_idx);
        if (vol == nullptr)
        {
            return false;
        }
        if (root_node.expected_mount_incarnation != 0u || root_node.expected_block_generation != 0u)
        {
            const u64 inc = (root_node.expected_mount_incarnation != 0u) ? root_node.expected_mount_incarnation
                                                                         : fat32::Fat32VolumeMountIncarnation(vol);
            if (inc == 0u || !fat32::Fat32VolumeMatchesIdentity(vol, drivers::storage::kBlockHandleInvalid,
                                                                root_node.expected_block_generation, inc))
            {
                return false;
            }
        }
        const char* base = (root_node.backend_path[0] == '/') ? root_node.backend_path : nullptr;
        if (base == nullptr)
        {
            // The root entry is copied together with its mount, under the
            // volume lock: an unmount may be rewriting `*vol` right now.
            fat32::DirEntry vol_root{};
            if (fat32::Fat32LookupPath(vol, "/", &vol_root) &&
                vol_root.first_cluster == root_node.fat32_entry.first_cluster &&
                (root_node.expected_mount_incarnation == 0u ||
                 vol_root.mount_incarnation == root_node.expected_mount_incarnation))
            {
                base = "/";
            }
        }
        if (base == nullptr)
        {
            return false;
        }
        out_target->handle = root_node.fat32_volume_idx;
        out_target->read_only = fat32::Fat32VolumeIsReadOnly(vol);
        out_target->expected_block_generation = root_node.expected_block_generation;
        out_target->expected_mount_incarnation = root_node.expected_mount_incarnation;
        return VfsJoinSubtreePath(base, path, path_max, out_target->backend_path, sizeof(out_target->backend_path));
    }
    if (root_node.backend == VfsBackend::DuetFs)
    {
        if (root_node.expected_block_generation != 0u && root_node.duetfs_block_handle != duetfs::kBootHandleSentinel)
        {
            if (!drivers::storage::BlockDeviceIsAlive(root_node.duetfs_block_handle) ||
                drivers::storage::BlockDeviceGeneration(root_node.duetfs_block_handle) !=
                    root_node.expected_block_generation)
            {
                return false;
            }
        }
        const char* base = (root_node.backend_path[0] == '/')
                               ? root_node.backend_path
                               : ((root_node.duetfs_node_id == duetfs::kRootNodeId) ? "/" : nullptr);
        if (base == nullptr)
        {
            return false;
        }
        out_target->handle = root_node.duetfs_block_handle;
        out_target->read_only = false;
        out_target->expected_block_generation = root_node.expected_block_generation;
        return VfsJoinSubtreePath(base, path, path_max, out_target->backend_path, sizeof(out_target->backend_path));
    }
    if (root_node.backend == VfsBackend::Exfat)
    {
        exfat::VolumeInfo info{};
        if (root_node.expected_mount_incarnation == 0u ||
            !exfat::ExfatVolumeInfo(root_node.exfat_volume_idx, root_node.expected_mount_incarnation, &info))
        {
            return false;
        }
        const char* base = (root_node.backend_path[0] == '/')
                               ? root_node.backend_path
                               : ((root_node.exfat_entry.first_cluster == info.first_cluster_of_root) ? "/" : nullptr);
        if (base == nullptr)
        {
            return false;
        }
        out_target->handle = root_node.exfat_volume_idx;
        out_target->read_only = true;
        out_target->expected_mount_incarnation = root_node.expected_mount_incarnation;
        return VfsJoinSubtreePath(base, path, path_max, out_target->backend_path, sizeof(out_target->backend_path));
    }
    if (root_node.backend == VfsBackend::Ext4)
    {
        constexpr u32 kExt4RootInode = 2u;
        const char* base = (root_node.backend_path[0] == '/')
                               ? root_node.backend_path
                               : ((root_node.ext4_inode == kExt4RootInode) ? "/" : nullptr);
        if (base == nullptr)
        {
            return false;
        }
        out_target->handle = root_node.ext4_block_handle;
        out_target->read_only = true;
        return VfsJoinSubtreePath(base, path, path_max, out_target->backend_path, sizeof(out_target->backend_path));
    }
    if (root_node.backend == VfsBackend::Ntfs)
    {
        constexpr u64 kNtfsRootMftRef = 5ull;
        const char* base = (root_node.backend_path[0] == '/')
                               ? root_node.backend_path
                               : ((root_node.ntfs_mft_reference == kNtfsRootMftRef) ? "/" : nullptr);
        if (base == nullptr)
        {
            return false;
        }
        out_target->handle = root_node.ntfs_block_handle;
        out_target->read_only = false;
        return VfsJoinSubtreePath(base, path, path_max, out_target->backend_path, sizeof(out_target->backend_path));
    }
    if (root_node.backend == VfsBackend::Smb2)
    {
        if (root_node.backend_path[0] != '/')
        {
            return false;
        }
        const net::smb2::Smb2MountInfo* m = net::smb2::Smb2GetMount(root_node.smb2_mount_handle);
        if (m == nullptr)
        {
            return false;
        }
        out_target->handle = root_node.smb2_mount_handle;
        out_target->read_only = root_node.smb2_read_only || m->read_only;
        return VfsJoinSubtreePath(root_node.backend_path, path, path_max, out_target->backend_path,
                                  sizeof(out_target->backend_path));
    }
    if (root_node.backend == VfsBackend::Nfs3)
    {
        if (root_node.backend_path[0] != '/')
        {
            return false;
        }
        const net::nfs::NfsMountInfo* m = net::nfs::NfsGetMount(root_node.nfs_mount_handle);
        if (m == nullptr)
        {
            return false;
        }
        out_target->handle = root_node.nfs_mount_handle;
        out_target->read_only = root_node.nfs_read_only || m->read_only;
        return VfsJoinSubtreePath(root_node.backend_path, path, path_max, out_target->backend_path,
                                  sizeof(out_target->backend_path));
    }
    return false;
}

namespace
{

// The mapping a process's root alone gives; VfsMapPathForProcess has checked
// the arguments.
bool MapPathByRoot(const core::Process* proc, const char* path, u64 path_max, VfsBackendTarget* out_target)
{
    VfsNode root_node{};
    bool has_custom = false;
    const RamfsNode* ramfs_root = nullptr;
    if (!core::ProcessSnapshotVfsRoot(proc, &root_node, &has_custom, &ramfs_root))
    {
        return false;
    }
    if (has_custom)
    {
        if (!VfsMapPathFromNode(root_node, path, path_max, out_target))
        {
            return false;
        }
        if (!(root_node.backend == VfsBackend::Ramfs && root_node.ramfs == RamfsTrustedRoot()))
        {
            out_target->custom_root = true;
        }
        return true;
    }

    // Legacy ramfs-rooted process: check visible global mounts first.
    if (path[0] == '/')
    {
        const char* sub = nullptr;
        MountEntry me{};
        if (VfsMountResolveVisibleCopy(ramfs_root, path, path_max, &me, &sub) && sub != nullptr)
        {
            return FillTargetFromMount(&me, sub, out_target);
        }
    }

    // Global root pivot override applies only to RamfsTrustedRoot().
    if (ramfs_root == RamfsTrustedRoot())
    {
        VfsNode pivoted_root{};
        if (VfsGetGlobalRootOverride(&pivoted_root, nullptr))
        {
            if (!VfsMapPathFromNode(pivoted_root, path, path_max, out_target))
            {
                return false;
            }
            out_target->custom_root = false;
            return true;
        }
    }

    out_target->backend = VfsBackend::Ramfs;
    out_target->handle = 0;
    out_target->read_only = true;
    out_target->custom_root = false;
    return VfsJoinSubtreePath("/", path, path_max, out_target->backend_path, sizeof(out_target->backend_path));
}

} // namespace

bool VfsMapPathForProcess(const core::Process* proc, const char* path, u64 path_max, VfsBackendTarget* out_target)
{
    if (proc == nullptr || path == nullptr || path_max == 0 || out_target == nullptr)
    {
        return false;
    }
    *out_target = VfsBackendTarget{};
    if (VfsPathHasTraversal(path, path_max) || !VfsPathComponentsWithinMax(path, path_max))
    {
        return false;
    }
    char global_path[kGrantGlobalPathCap];
    // The count first: most processes have no grant and need not take the root lock here.
    if (proc->path_grants.count != 0 && !core::ProcessHasCustomVfsRoot(proc) &&
        MapPathThroughGrant(proc, path, path_max, out_target, global_path))
    {
        return true;
    }
    if (!MapPathByRoot(proc, path, path_max, out_target))
    {
        return false;
    }
    // The syscall gate lets a process with a write grant past kCapFsWrite
    // (syscall/cap_gate.cpp), so nothing outside the grant may look writable.
    if (core::ProcessWritesLimitedToGrants(proc))
    {
        out_target->read_only = true;
    }
    return true;
}

bool VfsPivotGlobalRoot(const VfsNode& new_root, bool allow_embedded_fallback)
{
    // Validate outside g_global_root_lock (VfsNodeIsDir on RamVol acquires its own lock).
    if (!VfsNodeIsValid(new_root) || !VfsNodeIsDir(new_root))
    {
        return false;
    }
    if (new_root.backend == VfsBackend::Ramfs && new_root.ramfs == RamfsSandboxRoot())
    {
        return false;
    }
    if (new_root.backend == VfsBackend::Ramfs && new_root.ramfs == RamfsTrustedRoot())
    {
        VfsResetGlobalRoot();
        return true;
    }

    const sync::IrqFlags flags = sync::SpinLockAcquire(g_global_root_lock);
    g_global_root_override = new_root;
    g_has_global_root_override = true;
    g_global_root_allow_embedded_fallback = allow_embedded_fallback;
    sync::SpinLockRelease(g_global_root_lock, flags);

    KLOG_INFO_V("fs/vfs", "global root pivoted to backend", static_cast<u64>(new_root.backend));
    return true;
}

void VfsResetGlobalRoot()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_global_root_lock);
    g_global_root_override = VfsNode{};
    g_has_global_root_override = false;
    g_global_root_allow_embedded_fallback = false;
    sync::SpinLockRelease(g_global_root_lock, flags);
}

bool VfsHasGlobalRootOverride()
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_global_root_lock);
    const bool active = g_has_global_root_override && VfsNodeIsValid(g_global_root_override);
    sync::SpinLockRelease(g_global_root_lock, flags);
    return active;
}

bool VfsGetGlobalRootOverride(VfsNode* out_root, bool* out_allow_embedded_fallback)
{
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_global_root_lock);
    const bool active = g_has_global_root_override && VfsNodeIsValid(g_global_root_override);
    const VfsNode snap = g_global_root_override;
    const bool fallback = g_global_root_allow_embedded_fallback;
    sync::SpinLockRelease(g_global_root_lock, flags);

    if (!active)
    {
        if (out_root != nullptr)
        {
            *out_root = VfsNode{};
        }
        if (out_allow_embedded_fallback != nullptr)
        {
            *out_allow_embedded_fallback = false;
        }
        return false;
    }
    if (out_root != nullptr)
    {
        *out_root = snap;
    }
    if (out_allow_embedded_fallback != nullptr)
    {
        *out_allow_embedded_fallback = fallback;
    }
    return true;
}

bool VfsResolvePathFollowingSymlinks(const RamfsNode* root, const char* cwd, const char* raw_path,
                                     char* resolved_path_out, u64 resolved_path_cap, bool follow_final, u32 max_depth,
                                     bool* out_loop)
{
    if (out_loop != nullptr)
    {
        *out_loop = false;
    }
    if (root == nullptr || raw_path == nullptr || resolved_path_out == nullptr || resolved_path_cap < 2)
    {
        return false;
    }
    if (max_depth == 0 || max_depth > 8)
    {
        max_depth = 8;
    }

    constexpr u32 kSymlinkPathBuf = 512;
    char cur[kSymlinkPathBuf];
    if (!VfsCanonicalizePath(cwd, raw_path, cur, sizeof(cur)))
    {
        return false;
    }

    auto probe_symlink = [&](const char* candidate, char* target_out, u64 target_cap) -> bool
    {
        const char* sub = nullptr;
        MountEntry me{};
        if (!VfsMountResolveVisibleCopy(root, candidate, kSymlinkPathBuf, &me, &sub) || sub == nullptr)
        {
            if (root == RamfsTrustedRoot())
            {
                VfsNode pivoted_root{};
                if (VfsGetGlobalRootOverride(&pivoted_root, nullptr))
                {
                    VfsBackendTarget mapped{};
                    if (!VfsMapPathFromNode(pivoted_root, candidate, kSymlinkPathBuf, &mapped))
                    {
                        return false;
                    }
                    if (mapped.backend == VfsBackend::RamVol)
                    {
                        return RamVolReadlink(mapped.backend_path, target_out, target_cap) >= 0;
                    }
                    if (mapped.backend == VfsBackend::DuetFs)
                    {
                        const VfsNode node = VfsResolveFromNode(pivoted_root, candidate, kSymlinkPathBuf);
                        if (node.backend != VfsBackend::DuetFs || node.duetfs_kind != duetfs::kKindSymlink ||
                            node.duetfs_block_handle != mapped.handle ||
                            node.expected_block_generation != mapped.expected_block_generation)
                        {
                            return false;
                        }
                        const auto dev =
                            duetfs::DeviceForMountHandleForGeneration(mapped.handle, mapped.expected_block_generation);
                        if (dev.read == nullptr)
                        {
                            return false;
                        }
                        usize copied = 0;
                        if (duetfs_readlink(&dev, node.duetfs_node_id, target_out, target_cap - 1, &copied) !=
                            duetfs::kStatusOk)
                        {
                            return false;
                        }
                        if (copied >= target_cap)
                        {
                            copied = target_cap - 1;
                        }
                        target_out[copied] = '\0';
                        return true;
                    }
                }
            }
            return false;
        }
        if (me.fs_type == FsType::RamVol)
        {
            return RamVolReadlink(candidate, target_out, target_cap) >= 0;
        }
        if (me.fs_type == FsType::DuetFs)
        {
            const auto dev = duetfs::DeviceForMountHandleForGeneration(me.block_handle, me.expected_block_generation);
            if (dev.read == nullptr)
            {
                return false;
            }
            u64 sub_len = 0;
            while (sub[sub_len] != '\0' && sub_len < kSymlinkPathBuf)
            {
                ++sub_len;
            }
            duetfs::LookupResult res{};
            if (duetfs_lookup(&dev, reinterpret_cast<const u8*>(sub), sub_len + 1, &res) != duetfs::kStatusOk)
            {
                return false;
            }
            if (res.kind != duetfs::kKindSymlink)
            {
                return false;
            }
            usize copied = 0;
            if (duetfs_readlink(&dev, res.node_id, target_out, target_cap - 1, &copied) != duetfs::kStatusOk)
            {
                return false;
            }
            if (copied >= target_cap)
            {
                copied = target_cap - 1;
            }
            target_out[copied] = '\0';
            return true;
        }
        return false;
    };

    u32 hops = 0;
    while (true)
    {
        bool expanded = false;
        u64 cur_len = 0;
        while (cur[cur_len] != '\0' && cur_len < sizeof(cur))
        {
            ++cur_len;
        }
        // Walk each component prefix of `cur` (starting after leading '/').
        u64 pos = 1;
        while (pos < cur_len)
        {
            while (pos < cur_len && cur[pos] != '/')
            {
                ++pos;
            }
            const bool is_final = (pos == cur_len);
            if (is_final && !follow_final)
            {
                break;
            }
            if (pos >= kSymlinkPathBuf)
            {
                return false;
            }
            char prefix[kSymlinkPathBuf];
            for (u64 k = 0; k < pos; ++k)
            {
                prefix[k] = cur[k];
            }
            prefix[pos] = '\0';

            char target[kSymlinkPathBuf];
            if (probe_symlink(prefix, target, sizeof(target)))
            {
                if (hops >= max_depth)
                {
                    if (out_loop != nullptr)
                    {
                        *out_loop = true;
                    }
                    return false;
                }
                ++hops;

                // Determine parent directory of `prefix` for relative symlink targets.
                char parent[kSymlinkPathBuf];
                u64 last_slash = 0;
                for (u64 k = 0; k < pos; ++k)
                {
                    if (prefix[k] == '/')
                    {
                        last_slash = k;
                    }
                }
                if (last_slash == 0)
                {
                    parent[0] = '/';
                    parent[1] = '\0';
                }
                else
                {
                    for (u64 k = 0; k < last_slash; ++k)
                    {
                        parent[k] = prefix[k];
                    }
                    parent[last_slash] = '\0';
                }

                // Combine target + remaining suffix of `cur`.
                char combined[kSymlinkPathBuf];
                u64 ci = 0;
                for (u64 k = 0; target[k] != '\0' && ci + 1 < sizeof(combined); ++k)
                {
                    combined[ci++] = target[k];
                }
                for (u64 k = pos; k < cur_len && ci + 1 < sizeof(combined); ++k)
                {
                    combined[ci++] = cur[k];
                }
                if (ci + 1 >= sizeof(combined))
                {
                    return false;
                }
                combined[ci] = '\0';

                char next[kSymlinkPathBuf];
                if (!VfsCanonicalizePath((target[0] == '/') ? "/" : parent, combined, next, sizeof(next)))
                {
                    return false;
                }
                u64 ni = 0;
                while (next[ni] != '\0' && ni + 1 < sizeof(cur))
                {
                    cur[ni] = next[ni];
                    ++ni;
                }
                cur[ni] = '\0';
                expanded = true;
                break;
            }
            if (pos < cur_len && cur[pos] == '/')
            {
                ++pos;
            }
        }
        if (!expanded)
        {
            break;
        }
    }

    u64 final_len = 0;
    while (cur[final_len] != '\0')
    {
        ++final_len;
    }
    if (final_len + 1 > resolved_path_cap)
    {
        return false;
    }
    for (u64 i = 0; i <= final_len; ++i)
    {
        resolved_path_out[i] = cur[i];
    }
    return true;
}

bool VfsResolvePathFollowingSymlinksForProcess(const core::Process* proc, const char* cwd, const char* raw_path,
                                               char* resolved_path_out, u64 resolved_path_cap, bool follow_final,
                                               u32 max_depth, bool* out_loop)
{
    if (out_loop != nullptr)
    {
        *out_loop = false;
    }
    if (proc == nullptr || raw_path == nullptr || resolved_path_out == nullptr || resolved_path_cap < 2)
    {
        return false;
    }
    if (!core::ProcessHasCustomVfsRoot(proc) && !VfsHasGlobalRootOverride())
    {
        return VfsResolvePathFollowingSymlinks(proc->root, cwd, raw_path, resolved_path_out, resolved_path_cap,
                                               follow_final, max_depth, out_loop);
    }
    if (max_depth == 0 || max_depth > 8)
    {
        max_depth = 8;
    }

    constexpr u32 kSymlinkPathBuf = 512;
    char cur[kSymlinkPathBuf];
    if (!VfsCanonicalizePath(cwd, raw_path, cur, sizeof(cur)))
    {
        return false;
    }

    auto probe_symlink = [&](const char* candidate, char* target_out, u64 target_cap) -> bool
    {
        VfsBackendTarget mapped{};
        if (!VfsMapPathForProcess(proc, candidate, kSymlinkPathBuf, &mapped))
        {
            return false;
        }
        if (mapped.backend == VfsBackend::RamVol)
        {
            return RamVolReadlink(mapped.backend_path, target_out, target_cap) >= 0;
        }
        if (mapped.backend == VfsBackend::DuetFs)
        {
            const VfsNode node = VfsResolveForProcess(proc, candidate, kSymlinkPathBuf);
            if (node.backend != VfsBackend::DuetFs || node.duetfs_kind != duetfs::kKindSymlink ||
                node.duetfs_block_handle != mapped.handle ||
                node.expected_block_generation != mapped.expected_block_generation)
            {
                return false;
            }
            const auto dev = duetfs::DeviceForMountHandleForGeneration(mapped.handle, mapped.expected_block_generation);
            if (dev.read == nullptr)
            {
                return false;
            }
            usize copied = 0;
            if (duetfs_readlink(&dev, node.duetfs_node_id, target_out, target_cap - 1, &copied) != duetfs::kStatusOk)
            {
                return false;
            }
            if (copied >= target_cap)
            {
                copied = target_cap - 1;
            }
            target_out[copied] = '\0';
            return true;
        }
        return false;
    };

    u32 hops = 0;
    while (true)
    {
        bool expanded = false;
        u64 cur_len = 0;
        while (cur[cur_len] != '\0' && cur_len < sizeof(cur))
        {
            ++cur_len;
        }
        u64 pos = 1;
        while (pos < cur_len)
        {
            while (pos < cur_len && cur[pos] != '/')
            {
                ++pos;
            }
            const bool is_final = (pos == cur_len);
            if (is_final && !follow_final)
            {
                break;
            }
            if (pos >= kSymlinkPathBuf)
            {
                return false;
            }
            char prefix[kSymlinkPathBuf];
            for (u64 k = 0; k < pos; ++k)
            {
                prefix[k] = cur[k];
            }
            prefix[pos] = '\0';

            char target[kSymlinkPathBuf];
            if (probe_symlink(prefix, target, sizeof(target)))
            {
                if (hops >= max_depth)
                {
                    if (out_loop != nullptr)
                    {
                        *out_loop = true;
                    }
                    return false;
                }
                ++hops;

                char parent[kSymlinkPathBuf];
                u64 last_slash = 0;
                for (u64 k = 0; k < pos; ++k)
                {
                    if (prefix[k] == '/')
                    {
                        last_slash = k;
                    }
                }
                if (last_slash == 0)
                {
                    parent[0] = '/';
                    parent[1] = '\0';
                }
                else
                {
                    for (u64 k = 0; k < last_slash; ++k)
                    {
                        parent[k] = prefix[k];
                    }
                    parent[last_slash] = '\0';
                }

                char combined[kSymlinkPathBuf];
                u64 ci = 0;
                for (u64 k = 0; target[k] != '\0' && ci + 1 < sizeof(combined); ++k)
                {
                    combined[ci++] = target[k];
                }
                for (u64 k = pos; k < cur_len && ci + 1 < sizeof(combined); ++k)
                {
                    combined[ci++] = cur[k];
                }
                if (ci + 1 >= sizeof(combined))
                {
                    return false;
                }
                combined[ci] = '\0';

                char next[kSymlinkPathBuf];
                if (!VfsCanonicalizePath((target[0] == '/') ? "/" : parent, combined, next, sizeof(next)))
                {
                    return false;
                }
                u64 ni = 0;
                while (next[ni] != '\0' && ni + 1 < sizeof(cur))
                {
                    cur[ni] = next[ni];
                    ++ni;
                }
                cur[ni] = '\0';
                expanded = true;
                break;
            }
            if (pos < cur_len && cur[pos] == '/')
            {
                ++pos;
            }
        }
        if (!expanded)
        {
            break;
        }
    }

    u64 final_len = 0;
    while (cur[final_len] != '\0')
    {
        ++final_len;
    }
    if (final_len + 1 > resolved_path_cap)
    {
        return false;
    }
    for (u64 i = 0; i <= final_len; ++i)
    {
        resolved_path_out[i] = cur[i];
    }
    return true;
}

namespace
{

void Expect(bool cond, const char* what)
{
    if (cond)
    {
        return;
    }
    ::duetos::arch::SerialWrite("[fs/vfs-selftest] FAIL ");
    ::duetos::arch::SerialWrite(what);
    ::duetos::arch::SerialWrite("\n");
    ::duetos::core::Panic("fs/vfs", "VfsSelfTest assertion failed");
}

} // namespace

void VfsSelfTest()
{
    KLOG_TRACE_SCOPE("fs/vfs", "VfsSelfTest");
    arch::SerialWrite("[fs/vfs] self-test start\n");

    const RamfsNode* trusted = RamfsTrustedRoot();
    const RamfsNode* sandbox = RamfsSandboxRoot();
    Expect(trusted != nullptr, "RamfsTrustedRoot non-null");
    Expect(sandbox != nullptr, "RamfsSandboxRoot non-null");
    Expect(RamfsIsDir(trusted), "trusted root is a directory");
    Expect(RamfsIsDir(sandbox), "sandbox root is a directory");

    // ----- Null / zero-length guard rails -----
    Expect(VfsLookup(nullptr, "/etc/version", 64) == nullptr, "null root rejected");
    Expect(VfsLookup(trusted, nullptr, 64) == nullptr, "null path rejected");
    Expect(VfsLookup(trusted, "/etc/version", 0) == nullptr, "path_max=0 rejected");

    // ----- Empty / root-only paths return the root unchanged -----
    Expect(VfsLookup(trusted, "", 64) == trusted, "empty string resolves to root");
    Expect(VfsLookup(trusted, "/", 64) == trusted, "single slash resolves to root");
    Expect(VfsLookup(trusted, "//", 64) == trusted, "double slash resolves to root");
    Expect(VfsLookup(trusted, "///", 64) == trusted, "triple slash resolves to root");
    Expect(VfsLookup(trusted, ".", 64) == trusted, "single dot resolves to root");
    Expect(VfsLookup(trusted, "./", 64) == trusted, "dot-slash resolves to root");
    Expect(VfsLookup(trusted, "/./", 64) == trusted, "slash-dot-slash resolves to root");
    Expect(VfsLookup(trusted, "././.", 64) == trusted, "multiple dots resolve to root");

    // ----- Positive lookups against the trusted tree -----
    const RamfsNode* etc = VfsLookup(trusted, "/etc", 64);
    Expect(etc != nullptr && RamfsIsDir(etc), "/etc resolves to a directory");
    const RamfsNode* version = VfsLookup(trusted, "/etc/version", 64);
    Expect(version != nullptr, "/etc/version resolves");
    Expect(!RamfsIsDir(version), "/etc/version is a file");
    Expect(version->file_size > 0, "/etc/version has bytes");
    Expect(VfsLookup(trusted, "/bin/hello", 64) != nullptr, "/bin/hello resolves");
    Expect(VfsLookup(trusted, "/bin/exit.elf", 64) != nullptr, "/bin/exit.elf resolves");
    Expect(VfsLookup(trusted, "/bin/hello.exe", 64) != nullptr, "/bin/hello.exe resolves");
    Expect(VfsLookup(trusted, "/etc/motd", 64) != nullptr, "/etc/motd resolves");
    Expect(VfsLookup(trusted, "/etc/profile", 64) != nullptr, "/etc/profile resolves");
    Expect(VfsLookup(trusted, "/etc/man/ls", 64) != nullptr, "/etc/man/ls resolves (3-deep)");
    Expect(VfsLookup(trusted, "/etc/man/cat", 64) != nullptr, "/etc/man/cat resolves");
    Expect(VfsMountVisibleFromRoot(trusted, "/disk/0"), "trusted root sees /disk/0 mount");
    Expect(VfsMountVisibleFromRoot(trusted, "/duetfs"), "trusted root sees /duetfs mount");
    Expect(VfsMountVisibleFromRoot(trusted, "/disks/duetfs0"), "trusted root sees /disks/duetfs0 mount");

    // ----- Relative lookups (no leading slash) start from root -----
    Expect(VfsLookup(trusted, "etc/version", 64) == version, "relative path matches absolute");
    Expect(VfsLookup(trusted, "bin/hello", 64) != nullptr, "relative /bin/hello resolves");

    // ----- Trailing slash tolerated on both file and dir -----
    Expect(VfsLookup(trusted, "/etc/version/", 64) == version, "trailing slash on file");
    Expect(VfsLookup(trusted, "/etc/", 64) == etc, "trailing slash on directory");
    Expect(VfsLookup(trusted, "/etc//", 64) == etc, "trailing double slash on directory");

    // ----- Empty components / consecutive slashes -----
    Expect(VfsLookup(trusted, "//etc//version", 64) != nullptr, "double-slash mid-path tolerated");
    Expect(VfsLookup(trusted, "///etc///version///", 64) != nullptr, "triple-slash mid-path tolerated");

    // ----- "." mid-path stays put -----
    Expect(VfsLookup(trusted, "/etc/./version", 64) == version, "dot mid-path preserved");
    Expect(VfsLookup(trusted, "/./etc/./version", 64) == version, "dots throughout preserved");

    // ----- ".." rejected at every position (jail invariant) -----
    Expect(VfsLookup(trusted, "..", 64) == nullptr, "bare .. rejected");
    Expect(VfsLookup(trusted, "/..", 64) == nullptr, "/.. rejected");
    Expect(VfsLookup(trusted, "/etc/..", 64) == nullptr, "/etc/.. rejected");
    Expect(VfsLookup(trusted, "/etc/../bin/hello", 64) == nullptr, "/etc/../bin/hello rejected");
    Expect(VfsLookup(trusted, "/etc/man/..", 64) == nullptr, "deep .. rejected");

    // ----- Cannot walk through a file -----
    Expect(VfsLookup(trusted, "/etc/version/foo", 64) == nullptr, "walk through file rejected");
    Expect(VfsLookup(trusted, "/bin/hello/x", 64) == nullptr, "walk through /bin/hello rejected");

    // ----- Missing components fail -----
    Expect(VfsLookup(trusted, "/nope", 64) == nullptr, "missing top-level rejected");
    Expect(VfsLookup(trusted, "/etc/nope", 64) == nullptr, "missing leaf rejected");
    Expect(VfsLookup(trusted, "/nope/version", 64) == nullptr, "missing intermediate rejected");

    // ----- Negative dentry cache: a memoized not-found stays
    // not-found, and must not poison a real sibling under the same
    // parent (StrEqN verification guards same-bucket collisions).
    // The first probe seeds the negative entry; the second is the
    // cached path; the interleaved real lookups prove the negative
    // entry doesn't shadow a true child.
    Expect(VfsLookup(trusted, "/etc/absent", 64) == nullptr, "neg-cache: first miss");
    Expect(VfsLookup(trusted, "/etc/absent", 64) == nullptr, "neg-cache: cached miss still missing");
    Expect(VfsLookup(trusted, "/etc/version", 64) == version, "neg-cache: real sibling unaffected after miss");
    Expect(VfsLookup(trusted, "/etc/absent", 64) == nullptr, "neg-cache: miss survives a real lookup");
    Expect(VfsLookup(trusted, "/absent_top", 64) == nullptr, "neg-cache: top-level first miss");
    Expect(VfsLookup(trusted, "/absent_top", 64) == nullptr, "neg-cache: top-level cached miss");
    Expect(VfsLookup(trusted, "/etc", 64) == etc, "neg-cache: real top-level unaffected");

    // ----- path_max truncation: a short cap stops the scan early -----
    // "/etc/version" = 12 bytes; cap at 4 chars sees "/etc" only and resolves to the dir.
    Expect(VfsLookup(trusted, "/etc/version", 4) == etc, "path_max truncates at /etc");
    // Cap at 1 sees only the leading slash → root.
    Expect(VfsLookup(trusted, "/etc/version", 1) == trusted, "path_max=1 stops at root");

    // ----- Sandbox root: jail containment -----
    const RamfsNode* welcome = VfsLookup(sandbox, "/welcome.txt", 64);
    Expect(welcome != nullptr, "/welcome.txt resolves in sandbox");
    Expect(!RamfsIsDir(welcome), "/welcome.txt is a file");
    Expect(VfsLookup(sandbox, "welcome.txt", 64) == welcome, "relative welcome.txt resolves");
    Expect(VfsLookup(sandbox, "/etc/version", 64) == nullptr, "JAIL: sandbox cannot see /etc/version");
    Expect(VfsLookup(sandbox, "/bin/hello", 64) == nullptr, "JAIL: sandbox cannot see /bin/hello");
    Expect(VfsLookup(sandbox, "/bin", 64) == nullptr, "JAIL: sandbox cannot see /bin");
    Expect(VfsLookup(sandbox, "/etc", 64) == nullptr, "JAIL: sandbox cannot see /etc");
    Expect(!VfsMountVisibleFromRoot(sandbox, "/disk/0"), "JAIL: sandbox cannot see /disk/0 mount");
    Expect(!VfsMountVisibleFromRoot(sandbox, "/duetfs"), "JAIL: sandbox cannot see /duetfs mount");
    Expect(VfsLookup(sandbox, "..", 64) == nullptr, "JAIL: sandbox .. rejected");
    Expect(VfsLookup(sandbox, "/welcome.txt/..", 64) == nullptr, "JAIL: sandbox file/.. rejected");

    // ----- Cross-mount resolver (Stage 6 second slice) -----
    //
    // VfsResolve falls back to ramfs when no non-ramfs mount is in
    // the registry; the Fat32-mount path is exercised by the
    // routing self-test that runs after FAT32 auto-mount lands.
    // Here we just verify the ramfs-fall-through and Invalid-miss
    // shapes so a regression in the resolver shows up at this
    // level rather than only at the routing layer above.
    {
        VfsNode r = VfsResolve(trusted, "/etc/version", 64);
        Expect(VfsNodeIsValid(r), "VfsResolve /etc/version valid");
        Expect(r.backend == VfsBackend::Ramfs, "VfsResolve /etc/version is ramfs");
        Expect(r.ramfs == version, "VfsResolve /etc/version matches VfsLookup");
        Expect(VfsNodeIsFile(r), "VfsResolve /etc/version is file");
        Expect(VfsNodeSize(r) == version->file_size, "VfsResolve /etc/version size matches");

        VfsNode d = VfsResolve(trusted, "/etc", 64);
        Expect(VfsNodeIsValid(d), "VfsResolve /etc valid");
        Expect(VfsNodeIsDir(d), "VfsResolve /etc is dir");

        VfsNode m = VfsResolve(trusted, "/nope", 64);
        Expect(!VfsNodeIsValid(m), "VfsResolve /nope misses");
        Expect(m.backend == VfsBackend::Invalid, "VfsResolve /nope backend=Invalid");

        // Sandbox jail still applies to ramfs fall-through.
        VfsNode s = VfsResolve(sandbox, "/etc/version", 64);
        Expect(!VfsNodeIsValid(s), "VfsResolve sandbox-jail still rejects /etc/version");
        VfsNode sd = VfsResolve(sandbox, "/disk/0/HELLO.TXT", 64);
        Expect(!VfsNodeIsValid(sd), "VfsResolve sandbox-jail rejects hidden disk mount");

        // ".." rejection survives the resolver wrapping.
        VfsNode dd = VfsResolve(trusted, "/etc/..", 64);
        Expect(!VfsNodeIsValid(dd), "VfsResolve /etc/.. rejected");

        // Default-constructed node behaves correctly.
        VfsNode z{};
        Expect(!VfsNodeIsValid(z), "default VfsNode invalid");
        Expect(!VfsNodeIsDir(z), "default VfsNode not dir");
        Expect(!VfsNodeIsFile(z), "default VfsNode not file");
        Expect(VfsNodeSize(z) == 0, "default VfsNode size=0");
    }

    // RamVol mount (/run) end-to-end: mount-resolve -> RamVolLookup
    // -> the RamVol arms of VfsNodeIsDir/Size. The /run + /run/lock
    // skeleton is created by RamVolInit before this runs.
    {
        VfsNode run = VfsResolve(trusted, "/run", 64);
        Expect(VfsNodeIsValid(run), "VfsResolve /run valid");
        Expect(run.backend == VfsBackend::RamVol, "VfsResolve /run is ramvol");
        Expect(VfsNodeIsDir(run), "/run is a directory");
        VfsNode lock = VfsResolve(trusted, "/run/lock", 64);
        Expect(VfsNodeIsValid(lock) && lock.backend == VfsBackend::RamVol, "VfsResolve /run/lock is ramvol");
        Expect(VfsNodeIsDir(lock), "/run/lock is a directory");
        VfsNode miss = VfsResolve(trusted, "/run/definitely-absent", 64);
        Expect(!VfsNodeIsValid(miss), "VfsResolve /run miss returns invalid (no ramfs pierce-through)");

        // Stage 6 subtree root confinement on RamVol (/run/lock):
        // "/" resolves to /run/lock; ".." rejected; global /etc and /run cannot escape.
        VfsNode sub_self = VfsResolveFromNode(lock, "/", 64);
        Expect(VfsNodeIsValid(sub_self) && sub_self.backend == VfsBackend::RamVol,
               "VfsResolveFromNode RamVol / resolves to jail root");
        VfsNode sub_esc = VfsResolveFromNode(lock, "/../lock", 64);
        Expect(!VfsNodeIsValid(sub_esc), "VfsResolveFromNode rejects .. escape");
        VfsNode sub_etc = VfsResolveFromNode(lock, "/etc/version", 64);
        Expect(!VfsNodeIsValid(sub_etc), "VfsResolveFromNode custom root does not see global /etc");

        // Stage 6 global root pivot round-trip (strict mode + clean restore).
        VfsNode invalid_node{};
        Expect(!VfsPivotGlobalRoot(invalid_node), "VfsPivotGlobalRoot rejects invalid node");
        Expect(!VfsPivotGlobalRoot(VfsNodeFromRamfs(version)), "VfsPivotGlobalRoot rejects regular file");
        Expect(!VfsHasGlobalRootOverride(), "VfsHasGlobalRootOverride false before pivot");
        Expect(VfsPivotGlobalRoot(run, false), "VfsPivotGlobalRoot accepts RamVol dir");
        Expect(VfsHasGlobalRootOverride(), "VfsHasGlobalRootOverride true after pivot");
        VfsNode piv_lock = VfsResolve(trusted, "/lock", 64);
        Expect(VfsNodeIsValid(piv_lock) && piv_lock.backend == VfsBackend::RamVol,
               "pivoted global root resolves /lock on /run");
        VfsNode piv_miss = VfsResolve(trusted, "/etc/version", 64);
        Expect(!VfsNodeIsValid(piv_miss), "strict global pivot blocks ramfs /etc/version pierce-through");
        // Sandbox root MUST stay unaffected by global root pivot.
        VfsNode sb_wel = VfsResolve(sandbox, "/welcome.txt", 64);
        Expect(VfsNodeIsValid(sb_wel) && sb_wel.backend == VfsBackend::Ramfs,
               "sandbox root unaffected by global root pivot");
        VfsResetGlobalRoot();
        Expect(!VfsHasGlobalRootOverride(), "VfsResetGlobalRoot clears override");
        VfsNode restored = VfsResolve(trusted, "/etc/version", 64);
        Expect(VfsNodeIsValid(restored) && restored.backend == VfsBackend::Ramfs,
               "restored global root resolves /etc/version");
    }

    arch::SerialWrite("[fs/vfs] self-test OK (lookup + jail + .. + path_max + VfsResolve)\n");
}

void VfsResolveCrossMountSelfTest()
{
    arch::SerialWrite("[fs/vfs] cross-mount self-test\n");

    if (fat32::Fat32VolumeCount() == 0)
    {
        arch::SerialWrite("[fs/vfs] cross-mount self-test SKIP (no fat32 volume)\n");
        return;
    }

    // Find any FAT32 mount actually present in the registry. The
    // auto-mount loop in main.cpp skips volume 0 silently (its
    // block_handle == 0 is rejected by `VfsMount` — that's a
    // legacy invariant the routing layer covers via a hardcoded
    // `/disk/<N>` fallback parser). The cross-mount resolver
    // tests against whatever IS in the registry so this stays
    // green regardless of which volume index ended up mountable.
    struct DiscoverState
    {
        char mount_point[64];
        u32 block_handle;
        bool found;
    };
    DiscoverState st{};
    st.found = false;

    auto pick_first_fat32 = [](const MountEntry& entry, MountId, void* cookie) -> bool
    {
        auto* s = static_cast<DiscoverState*>(cookie);
        if (entry.fs_type != FsType::Fat32)
        {
            return true; // keep walking
        }
        for (u32 i = 0; i < sizeof(s->mount_point); ++i)
            s->mount_point[i] = 0;
        for (u32 i = 0; i < sizeof(s->mount_point) - 1 && entry.mount_point[i] != 0; ++i)
            s->mount_point[i] = entry.mount_point[i];
        s->block_handle = entry.block_handle;
        s->found = true;
        return false; // stop
    };
    VfsMountEnumerate(pick_first_fat32, &st);

    if (!st.found)
    {
        arch::SerialWrite("[fs/vfs] cross-mount self-test SKIP (no fat32 mount in registry)\n");
        return;
    }

    {
        arch::SerialLineGuard line;
        arch::SerialWrite("[fs/vfs] cross-mount self-test using mount=\"");
        arch::SerialWrite(st.mount_point);
        arch::SerialWrite("\" block_handle=");
        arch::SerialWriteHex(st.block_handle);
        arch::SerialWrite("\n");
    }

    const RamfsNode* root = RamfsTrustedRoot();

    // Resolve the discovered mount-point path itself. The FAT32
    // root is synthesised by `Fat32LookupPath` whenever the
    // volume mounts (attributes = 0x10), so a successful resolve
    // proves the dispatch + backend wiring without depending on
    // any specific seeded file.
    VfsNode rootdir = VfsResolve(root, st.mount_point, sizeof(st.mount_point));
    Expect(VfsNodeIsValid(rootdir), "cross-mount: mount-point resolves");
    Expect(rootdir.backend == VfsBackend::Fat32, "cross-mount: mount-point lands on fat32 backend");
    Expect(VfsNodeIsDir(rootdir), "cross-mount: mount-point is dir");
    Expect(rootdir.fat32_volume_idx == st.block_handle, "cross-mount: volume idx matches mount entry");

    // Negative case: a path under the same mount that obviously
    // doesn't exist must return Invalid (proves the lookup is
    // running through the FAT32 backend rather than papering over
    // misses with a stale ramfs node).
    char miss_path[80];
    for (u32 i = 0; i < sizeof(miss_path); ++i)
        miss_path[i] = 0;
    u32 mi = 0;
    constexpr u32 kMountPointCapacity = 64;
    for (; mi < kMountPointCapacity && mi < sizeof(miss_path) - 1 && st.mount_point[mi] != 0; ++mi)
        miss_path[mi] = st.mount_point[mi];
    const char suffix[] = "/_NONE_TEST_NOT_THERE_.X";
    for (u32 j = 0; mi + 1 < sizeof(miss_path) && suffix[j] != 0; ++j, ++mi)
        miss_path[mi] = suffix[j];
    VfsNode miss = VfsResolve(root, miss_path, sizeof(miss_path));
    Expect(!VfsNodeIsValid(miss), "cross-mount: missing fat32 file returns Invalid");
    Expect(miss.backend == VfsBackend::Invalid, "cross-mount: miss has Invalid backend");

    arch::SerialWrite("[fs/vfs] cross-mount self-test OK\n");
}

} // namespace duetos::fs

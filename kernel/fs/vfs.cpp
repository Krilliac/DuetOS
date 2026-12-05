#include "fs/vfs.h"

#include "arch/x86_64/serial.h"
#include "fs/duetfs.h"
#include "fs/duetfs/include/duetfs.h"
#include "fs/mount.h"
#include "fs/tmpfs.h"
#include "log/klog.h"
#include "core/panic.h"
#include "sync/spinlock.h"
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
constinit util::SatU64 g_dentry_cache_misses = 0;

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
    const MountEntry* best;
    u32 best_len;
};

bool ConsiderVisibleMount(const MountEntry& entry, MountId, void* cookie)
{
    auto* st = static_cast<VisibleMountResolveState*>(cookie);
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
    st->best = &entry;
    st->best_len = mount_len;
    return true;
}

} // namespace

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
    if (!CStrLenBounded(path, path_max, &st.path_len))
    {
        return nullptr;
    }
    // Reject any `..` traversal component BEFORE mount dispatch so mounted
    // backends (ext4, FAT32, NTFS, exFAT, DuetFS, RamVol) never receive
    // parent-directory escape components that bypass VfsLookup's check.
    if (VfsPathHasTraversal(path, st.path_len))
    {
        return nullptr;
    }
    VfsMountEnumerate(ConsiderVisibleMount, &st);
    if (st.best == nullptr)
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
    return st.best;
}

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
    return 0;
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
        const MountEntry* me = VfsMountResolveVisible(root, path, path_max, &sub);
        if (me != nullptr && sub != nullptr)
        {
            if (me->fs_type == FsType::RamVol)
            {
                // Multi-mount RamVol resolution (/run, /tmp, ...): build the
                // in-volume absolute path from the matched mount_point + sub.
                char abspath[sizeof(out.ramvol_path)];
                u32 w = 0;
                const char* mp = me->mount_point;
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
                        }
                        return out;
                    }
                }
                out.backend = VfsBackend::Invalid;
                return out;
            }
            const VfsBackendOps* ops = VfsBackendForFsType(me->fs_type);
            if (ops != nullptr && ops->lookup != nullptr)
            {
                if (ops->lookup(me->block_handle, sub, &out))
                {
                    return out;
                }
            }
            // A visible mount matched, but lookup missed / no backend
            // is wired. Falling through to ramfs here would let a
            // ramfs node pierce a mounted subtree.
            out.backend = VfsBackend::Invalid;
            return out;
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
    return out;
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
        const MountEntry* me = VfsMountResolveVisible(root, candidate, kSymlinkPathBuf, &sub);
        if (me == nullptr || sub == nullptr)
        {
            return false;
        }
        if (me->fs_type == FsType::RamVol)
        {
            return RamVolReadlink(candidate, target_out, target_cap) >= 0;
        }
        if (me->fs_type == FsType::DuetFs)
        {
            const auto dev = duetfs::DeviceForMountHandle(me->block_handle);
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

    arch::SerialWrite("[fs/vfs] cross-mount self-test using mount=\"");
    arch::SerialWrite(st.mount_point);
    arch::SerialWrite("\" block_handle=");
    arch::SerialWriteHex(st.block_handle);
    arch::SerialWrite("\n");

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

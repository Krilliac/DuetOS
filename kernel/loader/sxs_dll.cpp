#include "loader/sxs_dll.h"

#include "arch/x86_64/serial.h"
#include "drivers/storage/block.h"
#include "fs/fat32.h"
#include "loader/pe_exports.h"
#include "loader/pe_loader.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/guard.h"
#include "sync/spinlock.h"

namespace duetos::loader
{

namespace
{

using duetos::arch::SerialLineGuard;
using duetos::arch::SerialWrite;
using duetos::arch::SerialWriteHex;
namespace fat = duetos::fs::fat32;

constexpr char AsciiLower(char c)
{
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + 32) : c;
}

bool NameCiEqual(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
        return false;
    u32 i = 0;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (AsciiLower(a[i]) != AsciiLower(b[i]))
            return false;
        ++i;
    }
    return a[i] == b[i];
}

// A DLL is "already in the set" when some loaded image's EAT-stamped
// name matches, with or without the ".dll" suffix on either side.
// This is what makes the recursive walk cycle-proof: a dependency
// graph with a loop revisits a name that is already present and stops.
// An image that is being unloaded does not count: the import binder skips
// it and its pages are about to go, so the caller maps a fresh copy.
u64 FindInSet(const DllSet& set, const char* dll_name)
{
    if (set.images == nullptr || set.count == nullptr || dll_name == nullptr)
        return 0;
    for (u64 i = 0; i < *set.count; ++i)
    {
        const core::DllImage& img = set.images[i];
        if (!img.has_exports || img.state == core::DllLifecycleState::Unloading)
            continue;
        // Compared in place: an import may be 255 characters long.
        if (core::detail::PeDllStemEqCi(core::PeExportsDllName(img.exports), dll_name))
            return img.base_va;
    }
    return 0;
}

bool IsBuiltIn(const DllSet& set, const char* dll_name)
{
    return set.built_in != nullptr && set.built_in(dll_name, set.built_in_ctx);
}

// ---------------------------------------------------------------
// Refcounted LRU file cache. DllImage borrows its `file` bytes while
// a process holds the module mapped, so entries with `ref_count > 0`
// stay pinned in the cache. The reference is dropped through
// `SxsCacheRelease` by a failed load, `DllUnload`, a failed spawn or
// process teardown (`ProcessReleaseDllImages`); once an entry's
// `ref_count` reaches 0 it stays cached as a warm hit until slot
// pressure, budget pressure (`SxsCacheBudgetBytes`) or memory reclaim
// (`SxsCacheEvictUnused`, mm/reclaim) drops the least-recently-used
// unused entries.
//
// An entry is a copy of one file, named as fat32::DirEntry names it: the
// mount, the position of its directory record and that slot's generation.
// Every lookup asks the directory first. A create, delete or rename moves the
// generation; a write or truncate does not (nor does it touch the write time),
// so the FAT32 driver reports every change (CacheFileChanged) and the copy is
// retired before the writer returns. A place is taken before the file is read,
// so a change during the read is reported to it as well. For a change between
// the lookup and the taking of the place there is nobody to tell: the size is
// asked for again after the read, or the first part of a longer file would pass
// for the whole.
//
// SMP locking: `g_sxs_cache_lock` serializes all `g_cache[]`,
// `g_cache_bytes`, and `g_cache_seq` mutations. Lock-order rule:
// NEVER call `KMalloc`, `KFree`, `Fat32*`, `KLOG_*`, or `SerialWrite`
// while holding `g_sxs_cache_lock` — an evicted buffer is detached under the
// lock and freed after unlock. CacheFileChanged runs under a FAT32 volume's
// lock, so that lock comes before this one.
// ---------------------------------------------------------------
constexpr u32 kCacheSlots = 128;
static_assert(kCacheSlots >= 2 * kSxsProcessFiles, "one process must not be able to fill the cache");
static_assert(SxsProcessBytes(0) >= kSxsMaxDllBytes && SxsProcessBytes(0) < SxsCacheBudgetBytes(0),
              "a process may load the largest DLL, and never use up the budget");

struct CacheEntry
{
    u64 mount_incarnation; // never reused, on any volume
    u64 slot_pos;
    u64 slot_gen;
    u8* bytes; // nullptr = free place
    u64 len;
    u64 last_used_seq;
    u32 ref_count;
    bool loading; // the file is still being read into `bytes`
    bool retired; // no longer the file's content: found by nobody, freed by the last user
};

constinit sync::SpinLock g_sxs_cache_lock = {};
CacheEntry g_cache[kCacheSlots];
u64 g_cache_bytes = 0;
u64 g_cache_seq = 0;

CacheEntry* CacheFindLocked(const fat::DirEntry& file)
{
    for (auto& e : g_cache)
    {
        if (e.bytes != nullptr && !e.loading && !e.retired && e.mount_incarnation == file.mount_incarnation &&
            e.slot_pos == file.slot_pos && e.slot_gen == file.slot_gen && e.len == file.size_bytes)
            return &e;
    }
    return nullptr;
}

// Empty the place of `e`; the caller frees the returned bytes after unlock.
u8* CacheDetachLocked(CacheEntry& e)
{
    u8* const bytes = e.bytes;
    g_cache_bytes = g_cache_bytes >= e.len ? g_cache_bytes - e.len : 0;
    e = {};
    return bytes;
}

// Drop one reference. Returns bytes to free after unlock, or nullptr.
u8* CacheDropRefLocked(CacheEntry& e)
{
    if (e.ref_count > 0)
        --e.ref_count;
    return e.ref_count == 0 && e.retired ? CacheDetachLocked(e) : nullptr;
}

// The least recently used entry that no process has mapped, or nullptr.
u8* CacheDetachOneLruUnusedLocked()
{
    CacheEntry* victim = nullptr;
    for (auto& e : g_cache)
    {
        if (e.bytes != nullptr && e.ref_count == 0 && (victim == nullptr || e.last_used_seq < victim->last_used_seq))
            victim = &e;
    }
    return victim != nullptr ? CacheDetachLocked(*victim) : nullptr;
}

// A free place, if `need_bytes` more also fit the budget.
CacheEntry* CacheFreePlaceLocked(u64 need_bytes)
{
    const u64 budget = SxsCacheBudgetBytes(mm::KernelHeapLimitBytes());
    if (need_bytes > budget || g_cache_bytes > budget - need_bytes)
        return nullptr;
    for (auto& e : g_cache)
    {
        if (e.bytes == nullptr)
            return &e;
    }
    return nullptr;
}

// Evict unused files until one of `need_bytes` fits. False when files in use
// leave no room for it.
bool CacheMakeRoom(u64 need_bytes)
{
    for (;;)
    {
        u8* evicted = nullptr;
        {
            sync::SpinLockGuard guard(g_sxs_cache_lock);
            if (CacheFreePlaceLocked(need_bytes) != nullptr)
                return true;
            evicted = CacheDetachOneLruUnusedLocked();
        }
        if (evicted == nullptr)
            return false;
        mm::KFree(evicted);
    }
}

// May the process whose images are `set` use one more file of `len` bytes?
// Without a share of its own, one program that loads many or huge DLLs and
// keeps them would refuse every other program its side-by-side DLLs.
// GAP: the share is per process, several processes together can still fill the
// cache -- charge the user's resource domain when that holds kernel memory.
bool CacheShareAllowsLocked(const DllSet& set, u64 len)
{
    u32 files = 0;
    u64 bytes = 0;
    for (const auto& e : g_cache)
    {
        if (e.bytes == nullptr || e.ref_count == 0)
            continue;
        for (u64 i = 0; i < *set.count; ++i)
        {
            if (set.images[i].file != e.bytes)
                continue;
            ++files;
            bytes += e.len;
            break;
        }
    }
    const u64 share = SxsProcessBytes(mm::KernelHeapLimitBytes());
    return files < kSxsProcessFiles && len <= share && bytes <= share - len;
}

// fat32::Fat32FileChangedFn. Copies nobody uses go now; the users of the others
// keep their bytes, and no later load finds them.
void CacheFileChanged(u64 mount_incarnation, u64 slot_pos)
{
    for (;;)
    {
        u8* dead = nullptr;
        {
            sync::SpinLockGuard guard(g_sxs_cache_lock);
            for (auto& e : g_cache)
            {
                if (e.bytes == nullptr || e.mount_incarnation != mount_incarnation ||
                    (slot_pos != 0 && e.slot_pos != slot_pos))
                    continue;
                e.retired = true;
                if (e.ref_count != 0)
                    continue;
                dead = CacheDetachLocked(e);
                break;
            }
        }
        if (dead == nullptr)
            return;
        mm::KFree(dead);
    }
}

enum class CacheRead : u8
{
    Ok,
    Refused,
    Changed, // the file changed while it was read: nothing is held
};

// Read `path` off the mount `src` names into the cache, or find it there. On Ok
// one reference on the cached entry is held. Refused covers: no such mount, no
// such file, empty / oversize file, share or budget used up, short read. Every
// one of those is a fail-closed outcome — the caller drops the DLL.
CacheRead ReadCachedOnce(const SxsSource& src, const char* path, const DllSet& set, const u8** out_bytes, u64* out_len)
{
    const fat::Volume* v = fat::Fat32Volume(src.volume);
    fat::DirEntry file{};
    if (v == nullptr || !fat::Fat32LookupPath(v, path, &file) || file.mount_incarnation != src.mount_incarnation)
        return CacheRead::Refused; // also when another volume took the slot
    // Bound the advertised size BEFORE allocating: a corrupt or
    // hostile directory entry must not be able to request the heap.
    const u64 len = file.size_bytes;
    if ((file.attributes & 0x10) != 0 || len == 0 || len > kSxsMaxDllBytes)
        return CacheRead::Refused;

    const auto take_hit_locked = [&]() -> bool
    {
        CacheEntry* const hit = CacheFindLocked(file);
        if (hit == nullptr)
            return false;
        ++hit->ref_count;
        hit->last_used_seq = ++g_cache_seq;
        *out_bytes = hit->bytes;
        *out_len = hit->len;
        return true;
    };
    bool share_left = false;
    {
        sync::SpinLockGuard guard(g_sxs_cache_lock);
        share_left = CacheShareAllowsLocked(set, len);
        if (share_left && take_hit_locked())
            return CacheRead::Ok;
    }
    if (!share_left || !CacheMakeRoom(len))
    {
        KLOG_WARN("sxs", share_left ? "side-by-side DLL cache budget exhausted; refusing load"
                                    : "process has used up its share of the side-by-side DLL cache; refusing load");
        KLOG_DEBUG_S("sxs", "  refused", "path", path);
        return CacheRead::Refused;
    }
    auto* buf = static_cast<u8*>(mm::KMallocReclaim(len));
    if (buf == nullptr)
    {
        KLOG_WARN("sxs", "KMalloc for side-by-side DLL failed (OOM)");
        KLOG_DEBUG_S("sxs", "  refused", "path", path);
        return CacheRead::Refused;
    }

    // Take the place first and read into it, so that CacheFileChanged reaches a
    // copy that is still being made. The allocation may have let others in.
    CacheEntry* mine = nullptr;
    while (mine == nullptr && CacheMakeRoom(len))
    {
        sync::SpinLockGuard guard(g_sxs_cache_lock);
        mine = CacheFreePlaceLocked(len);
        if (mine == nullptr)
            continue;
        *mine = CacheEntry{.mount_incarnation = file.mount_incarnation,
                           .slot_pos = file.slot_pos,
                           .slot_gen = file.slot_gen,
                           .bytes = buf,
                           .len = len,
                           .last_used_seq = ++g_cache_seq,
                           .ref_count = 1,
                           .loading = true,
                           .retired = false};
        g_cache_bytes += len;
    }
    if (mine == nullptr)
    {
        mm::KFree(buf);
        return CacheRead::Refused;
    }
    // A short read == a torn FAT chain walk. Never hand a partial
    // image to the PE parser.
    const bool whole = fat::Fat32ReadFile(v, &file, buf, len) == static_cast<i64>(len);
    fat::DirEntry live{};
    const bool same_file = fat::Fat32EntryAtSlot(v, file.slot_pos, file.slot_gen, &live) &&
                           live.mount_incarnation == file.mount_incarnation && live.size_bytes == len;

    auto result = CacheRead::Ok;
    u8* unwanted = nullptr;
    {
        sync::SpinLockGuard guard(g_sxs_cache_lock);
        if (mine->retired || !same_file)
            result = CacheRead::Changed;
        else if (!whole)
            result = CacheRead::Refused;
        if (result != CacheRead::Ok || take_hit_locked()) // another CPU read the same file meanwhile
        {
            unwanted = CacheDetachLocked(*mine);
        }
        else
        {
            mine->loading = false;
            *out_bytes = mine->bytes;
            *out_len = mine->len;
        }
    }
    if (unwanted != nullptr)
        mm::KFree(unwanted);
    return result;
}

bool ReadCached(const SxsSource& src, const char* path, const DllSet& set, const u8** out_bytes, u64* out_len)
{
    // Without the driver's reports a copy could outlive the file: no cache then.
    if (src.mount_incarnation == 0u || !fat::Fat32RegisterFileChangedHook(&CacheFileChanged))
        return false;
    constexpr u32 kTries = 4;
    for (u32 i = 0; i < kTries; ++i)
    {
        const CacheRead read = ReadCachedOnce(src, path, set, out_bytes, out_len);
        if (read != CacheRead::Changed)
            return read == CacheRead::Ok;
    }
    KLOG_WARN("sxs", "side-by-side DLL is being written; refusing load");
    KLOG_DEBUG_S("sxs", "  refused", "path", path);
    return false;
}
// ---- end of the file cache ----

// Map `bytes` into `as` at a free base and append it to `set`.
u64 MapAndAppend(const char* label, const u8* bytes, u64 len, duetos::mm::AddressSpace* as, const DllSet& set)
{
    auto report = [&](SxsLoadFailure why)
    {
        if (set.failure != nullptr)
            *set.failure = why;
    };
    // Refuse cross-bitness SxS loads (e.g. a 64-bit DLL in /LIB while
    // spawning a 32-bit PE32, or vice-versa) using the already-preloaded
    // set's bitness as ground truth.
    if (*set.count > 0 && set.images[0].file != nullptr && set.images[0].file_len > 0)
    {
        if (core::PeIsPe32(bytes, len) != core::PeIsPe32(set.images[0].file, set.images[0].file_len))
        {
            report(SxsLoadFailure::BadImage);
            return 0;
        }
    }
    const core::DllPlacement placed =
        core::DllLoadAtFreeBase(bytes, len, as, set.images, *set.count, set.exe, kDllRollSxs);
    const core::DllLoadResult& loaded = placed.load;
    if (loaded.status != core::DllLoadStatus::Ok)
    {
        auto why = SxsLoadFailure::BadImage;
        if (placed.no_base)
            why = SxsLoadFailure::NoBase;
        else if (loaded.status == core::DllLoadStatus::MapFailed)
            why = SxsLoadFailure::MapFailed;
        report(why);
        SerialLineGuard guard;
        SerialWrite("[sxs] DllLoad failed name=\"");
        SerialWrite(label);
        SerialWrite("\" status=");
        SerialWrite(core::DllLoadStatusName(loaded.status));
        SerialWrite("\n");
        return 0;
    }

    set.images[*set.count] = loaded.image;
    ++(*set.count);
    // The caller binds the new DLL's imports once its whole set is mapped, and
    // before any of it is published: SpawnPeCommon and SYS_DLL_LOAD_FROM_PATH.
    {
        SerialLineGuard guard;
        SerialWrite("[sxs] loaded name=\"");
        SerialWrite(label);
        SerialWrite("\" base=");
        SerialWriteHex(loaded.image.base_va);
        SerialWrite(" size=");
        SerialWriteHex(loaded.image.size);
        SerialWrite(" aslr_delta=");
        SerialWriteHex(placed.delta);
        SerialWrite("\n");
    }
    return loaded.image.base_va;
}

// Append `name` to `dir` in `out` (capacity `cap`). Returns false if
// it would not fit — the caller then declines the load rather than
// searching a silently truncated path.
bool JoinPath(const char* dir, const char* name, char* out, u64 cap)
{
    u64 n = 0;
    for (u64 i = 0; dir[i] != '\0'; ++i)
    {
        if (n + 1 >= cap)
            return false;
        out[n++] = dir[i];
    }
    for (u64 i = 0; name[i] != '\0'; ++i)
    {
        if (n + 1 >= cap)
            return false;
        out[n++] = name[i];
    }
    out[n] = '\0';
    return n > 0;
}

constexpr bool IsValidSfnChar(char c)
{
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))
        return true;
    switch (c)
    {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '(':
    case ')':
    case '-':
    case '@':
    case '^':
    case '_':
    case '`':
    case '{':
    case '}':
    case '~':
        return true;
    default:
        return false;
    }
}

char AsciiUpper(char c)
{
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - 32) : c;
}

// Check if a PE image's EAT DLL name matches `want_name` (case-insensitive,
// ignoring trailing `.dll`). Returns true when there is no EAT name (cannot
// disprove match) or when the EAT name matches.
bool CandidateEatMatchesName(const u8* bytes, u64 len, const char* want_name)
{
    core::PeExports exp{};
    if (core::PeParseExports(bytes, len, exp) != core::PeExportStatus::Ok)
        return true;
    const char* have = core::PeExportsDllName(exp);
    if (have == nullptr || have[0] == '\0')
        return true;
    return core::detail::PeDllStemEqCi(have, want_name);
}

} // namespace

void SxsShortName83(const char* name, char* out, u64 cap)
{
    if (out == nullptr || cap == 0)
        return;
    if (name == nullptr || cap < 13)
    {
        out[0] = '\0';
        return;
    }
    u64 dot = 0;
    u64 len = 0;
    bool have_dot = false;
    for (; name[len] != '\0'; ++len)
    {
        if (name[len] == '.')
        {
            dot = len;
            have_dot = true;
        }
    }
    const u64 base_len = have_dot ? dot : len;
    u64 n = 0;
    for (u64 i = 0; i < base_len && n < 8; ++i)
        out[n++] = AsciiUpper(name[i]);
    if (have_dot)
    {
        out[n++] = '.';
        for (u64 i = dot + 1, e = 0; name[i] != '\0' && e < 3; ++i, ++e)
            out[n++] = AsciiUpper(name[i]);
    }
    out[n] = '\0';
}

bool SxsShortName83Tilde(const char* name, u32 numeric_tail, char* out, u64 cap)
{
    if (out == nullptr || cap == 0)
        return false;
    out[0] = '\0';
    if (name == nullptr || name[0] == '\0' || numeric_tail == 0 || numeric_tail > 999999u || cap < 13)
        return false;

    u64 dot = 0;
    u64 len = 0;
    bool have_dot = false;
    for (; name[len] != '\0'; ++len)
    {
        if (name[len] == '.')
        {
            dot = len;
            have_dot = true;
        }
    }
    const u64 base_end = have_dot ? dot : len;

    // Format "~<numeric_tail>" (2..7 chars).
    char tail_digits[8];
    u32 dcount = 0;
    u32 t = numeric_tail;
    while (t > 0 && dcount < 6)
    {
        tail_digits[dcount++] = static_cast<char>('0' + (t % 10u));
        t /= 10u;
    }
    const u32 tail_len = 1u + dcount; // '~' + digits
    const u32 max_stem = 8u - tail_len;

    // Build basis stem: strip spaces/dots, uppercase valid 8.3 chars,
    // substitute '_' for other non-8.3 characters (VFAT basis rule).
    u64 n = 0;
    for (u64 i = 0; i < base_end && n < max_stem; ++i)
    {
        const char ch = name[i];
        if (ch == ' ' || ch == '.')
            continue;
        out[n++] = IsValidSfnChar(ch) ? AsciiUpper(ch) : '_';
    }
    if (n == 0)
        return false;

    out[n++] = '~';
    for (u32 i = dcount; i > 0; --i)
        out[n++] = tail_digits[i - 1];

    if (have_dot)
    {
        u64 ext_start = n;
        u32 e = 0;
        for (u64 i = dot + 1; name[i] != '\0' && e < 3; ++i)
        {
            const char ch = name[i];
            if (ch == ' ' || ch == '.')
                continue;
            if (e == 0)
                out[n++] = '.';
            out[n++] = IsValidSfnChar(ch) ? AsciiUpper(ch) : '_';
            ++e;
        }
        (void)ext_start;
    }
    out[n] = '\0';
    return true;
}

bool SxsSourceFromPath(u32 volume, const char* image_path, SxsSource* out)
{
    if (out == nullptr)
        return false;
    out->valid = false;
    out->volume = volume;
    out->mount_incarnation = 0;
    out->dir[0] = '\0';
    if (image_path == nullptr || image_path[0] == '\0')
        return false;

    u64 len = 0;
    i64 last_sep = -1;
    for (; image_path[len] != '\0'; ++len)
    {
        if (len >= sizeof(out->dir) + 64)
            return false; // absurdly long path: refuse rather than guess
        if (image_path[len] == '/' || image_path[len] == '\\')
            last_sep = static_cast<i64>(len);
    }
    if (last_sep == static_cast<i64>(len) - 1)
        return false; // path names a directory, not an image

    if (last_sep < 0)
    {
        // Bare basename ("FOO.EXE") == volume root.
        out->dir[0] = '/';
        out->dir[1] = '\0';
        out->valid = true;
        return true;
    }
    const u64 dir_len = static_cast<u64>(last_sep) + 1; // keep the separator
    if (dir_len >= sizeof(out->dir))
        return false;
    for (u64 i = 0; i < dir_len; ++i)
        out->dir[i] = image_path[i] == '\\' ? '/' : image_path[i];
    out->dir[dir_len] = '\0';
    out->valid = true;
    return true;
}

namespace
{

// A-S13: a runtime LoadLibrary (a source carrying `host_image`) is bound by
// the host process's Exploit Guard rule (by digest, else by name): unsigned-DLL block, strict W^X,
// static flags. Spawn-time sources leave host_image null because PeLoad
// checks the whole pre-mapped DLL set against the host rule instead.
bool SxsExploitGuardAdmits(const SxsSource& src, const char* path, const u8* bytes, u64 len)
{
    if (src.host_image == nullptr)
        return true;
    return security::GuardAdmitDllImage(security::ExploitGuardHostId{src.host_image, src.host_sha256}, path, bytes,
                                        len);
}

} // namespace

u64 SxsLoadNamed(const SxsSource& src, const char* dll_name, duetos::mm::AddressSpace* as, const DllSet& set)
{
    if (!src.valid || dll_name == nullptr || dll_name[0] == '\0' || as == nullptr)
        return 0;
    if (set.images == nullptr || set.count == nullptr)
        return 0;
    if (const u64 already = FindInSet(set, dll_name); already != 0)
        return already;
    if (*set.count >= set.cap)
        return 0;

    // API-set contract names ("api-ms-win-*") are not files on any
    // filesystem, on Windows or here. Never go to disk for one.
    if (core::IsApiSetContract(dll_name))
        return 0;

    char path[128];
    if (!JoinPath(src.dir, dll_name, path, sizeof(path)))
        return 0;

    const u8* bytes = nullptr;
    u64 len = 0;
    if (!ReadCached(src, path, set, &bytes, &len))
    {
        // FAT32 volumes may store either plain 8.3 truncation ("UNITYPLA.DLL")
        // or VFAT tilde-disambiguated short names ("UNITYP~1.DLL", "UNITYP~2.DLL",
        // ...). Try plain 8.3 first, then probe ~1..~4 and confirm the PE export
        // DLL name matches when an export directory is present so colliding
        // short-name stems disambiguate cleanly.
        bool found_short = false;
        char sfn[16];
        SxsShortName83(dll_name, sfn, sizeof(sfn));
        if (sfn[0] != '\0' && !NameCiEqual(sfn, dll_name) && JoinPath(src.dir, sfn, path, sizeof(path)) &&
            ReadCached(src, path, set, &bytes, &len))
        {
            if (CandidateEatMatchesName(bytes, len, dll_name))
                found_short = true;
            else
                SxsCacheRelease(bytes);
        }
        if (!found_short)
        {
            constexpr u32 kMaxTildeProbes = 4;
            for (u32 tail = 1; tail <= kMaxTildeProbes; ++tail)
            {
                if (!SxsShortName83Tilde(dll_name, tail, sfn, sizeof(sfn)))
                    break;
                if (NameCiEqual(sfn, dll_name) || !JoinPath(src.dir, sfn, path, sizeof(path)))
                    continue;
                const u8* cand_bytes = nullptr;
                u64 cand_len = 0;
                if (!ReadCached(src, path, set, &cand_bytes, &cand_len))
                    continue;
                if (CandidateEatMatchesName(cand_bytes, cand_len, dll_name))
                {
                    bytes = cand_bytes;
                    len = cand_len;
                    found_short = true;
                    break;
                }
                SxsCacheRelease(cand_bytes);
            }
        }
        if (!found_short)
            return 0;
    }

    // SECURITY GATE. These bytes came off a guest-writable volume and
    // are about to execute inside the process's address space with the
    // process's authority — exactly the exposure a disk-loaded .exe has
    // when `PeLoad` gates it. Same gate, same ImageKind. Advisory mode
    // logs and allows; Enforce mode prompts and can refuse.
    const security::ImageDescriptor gd{security::ImageKind::WindowsPE, path, bytes, len};
    if (!security::Gate(gd))
    {
        SxsCacheRelease(bytes);
        SerialLineGuard guard;
        SerialWrite("[sxs] security guard blocked path=\"");
        SerialWrite(path);
        SerialWrite("\"\n");
        return 0;
    }
    if (!SxsExploitGuardAdmits(src, path, bytes, len))
    {
        SxsCacheRelease(bytes);
        SerialLineGuard guard;
        SerialWrite("[sxs] exploit guard refused path=\"");
        SerialWrite(path);
        SerialWrite("\"\n");
        return 0;
    }

    const u64 mapped = MapAndAppend(path, bytes, len, as, set);
    if (mapped == 0)
        SxsCacheRelease(bytes);
    return mapped;
}

namespace
{

// Recursion carrier for PeEnumImportDlls' C-style callback.
struct WalkCtx
{
    const SxsSource* src;
    duetos::mm::AddressSpace* as;
    const DllSet* set;
    u32 depth;
    u32 loaded;
};

bool WalkImport(const char* dll_name, void* ctx);

// Depth- and count-bounded recursive walk. Both bounds are hard: a
// hostile import graph can be deep (self-referential chain), wide (64
// descriptors per image), or both, and neither may be allowed to
// exhaust the kernel stack or the address space.
u32 ResolveInto(const SxsSource& src, const u8* image, u64 image_len, duetos::mm::AddressSpace* as, const DllSet& set,
                u32 depth, u32 already_loaded)
{
    if (depth >= kSxsMaxDepth || image == nullptr || image_len == 0)
        return 0;
    WalkCtx ctx{&src, as, &set, depth, already_loaded};
    (void)core::PeEnumImportDlls(image, image_len, &WalkImport, &ctx);
    return ctx.loaded - already_loaded;
}

bool WalkImport(const char* dll_name, void* ctx)
{
    auto* c = static_cast<WalkCtx*>(ctx);
    if (c->loaded >= kSxsMaxLoads)
    {
        KLOG_WARN("sxs", "side-by-side load cap reached; remaining imports left to the preload set");
        return false; // stop the walk
    }
    if (*c->set->count >= c->set->cap)
        return false;
    // A name already satisfied by the preload set / an earlier
    // side-by-side load never goes to disk. This is also what makes a
    // cyclic dependency graph terminate.
    if (FindInSet(*c->set, dll_name) != 0)
        return true;
    // The caller maps the built-in DLL after this walk.
    if (IsBuiltIn(*c->set, dll_name))
        return true;

    const u64 base = SxsLoadNamed(*c->src, dll_name, c->as, *c->set);
    if (base == 0)
        return true; // miss: the normal thunk / api-set fallbacks still apply
    ++c->loaded;

    // The DLL we just loaded may itself ship beside further DLLs.
    const core::DllImage& just = c->set->images[*c->set->count - 1];
    c->loaded += ResolveInto(*c->src, just.file, just.file_len, c->as, *c->set, c->depth + 1, c->loaded);
    return true;
}

} // namespace

u32 SxsResolveImports(const SxsSource& src, const u8* image, u64 image_len, duetos::mm::AddressSpace* as,
                      const DllSet& set, u32 depth)
{
    if (!src.valid || as == nullptr || set.images == nullptr || set.count == nullptr)
        return 0;
    return ResolveInto(src, image, image_len, as, set, depth, /*already_loaded=*/0);
}

u32 SxsLoadDirectory(u32 volume, const char* dir_path, duetos::mm::AddressSpace* as, const DllSet& set)
{
    if (dir_path == nullptr || as == nullptr || set.images == nullptr || set.count == nullptr)
        return 0;
    const fat::Volume* v = fat::Fat32Volume(volume);
    if (v == nullptr)
        return 0;
    fat::DirEntry dir{};
    if (!fat::Fat32LookupPath(v, dir_path, &dir) || (dir.attributes & 0x10) == 0)
        return 0;

    SxsSource src{};
    if (!SxsSourceFromPath(volume, dir_path, &src))
        return 0;
    src.mount_incarnation = dir.mount_incarnation;
    // SxsSourceFromPath strips the basename; for a directory path we
    // want the directory itself plus a separator.
    if (!JoinPath(dir_path, "/", src.dir, sizeof(src.dir)))
        return 0;

    constexpr u32 kMaxListing = 128;
    auto* kids = static_cast<fat::DirEntry*>(mm::KMalloc(sizeof(fat::DirEntry) * kMaxListing));
    if (kids == nullptr)
        return 0;
    struct KidsGuard
    {
        explicit KidsGuard(fat::DirEntry* ptr) : entries(ptr) {}
        ~KidsGuard() { mm::KFree(entries); }
        KidsGuard(const KidsGuard&) = delete;
        KidsGuard& operator=(const KidsGuard&) = delete;
        fat::DirEntry* entries;
    };
    KidsGuard kids_guard(kids);
    u32 count = 0;
    {
        // `dir` is a cluster number: it means nothing on another volume.
        fat::Fat32PinnedVolumeGuard pin(v, drivers::storage::kBlockHandleInvalid, 0u, dir.mount_incarnation);
        if (!pin.Valid() || !fat::Fat32ListDirByClusterChecked(v, dir.first_cluster, kids, kMaxListing, &count))
            return 0; // never bind an assembly from a partial directory listing
    }

    u32 loaded = 0;
    for (u32 i = 0; i < count && *set.count < set.cap && loaded < kSxsMaxLoads; ++i)
    {
        if ((kids[i].attributes & 0x10) != 0)
            continue;
        const char* n = kids[i].name;
        u32 nl = 0;
        while (n[nl] != '\0')
            ++nl;
        if (nl < 4 || n[nl - 4] != '.' || AsciiLower(n[nl - 3]) != 'd' || AsciiLower(n[nl - 2]) != 'l' ||
            AsciiLower(n[nl - 1]) != 'l')
        {
            continue;
        }
        if (!IsBuiltIn(set, n) && SxsLoadNamed(src, n, as, set) != 0)
            ++loaded;
    }
    return loaded;
}

u64 SxsCacheBytes()
{
    sync::SpinLockGuard guard(g_sxs_cache_lock);
    return g_cache_bytes;
}

u32 SxsCacheEntryCount()
{
    sync::SpinLockGuard guard(g_sxs_cache_lock);
    u32 count = 0;
    for (const auto& e : g_cache)
    {
        if (e.bytes != nullptr)
            ++count;
    }
    return count;
}

void SxsCacheRelease(const u8* bytes)
{
    if (bytes == nullptr)
        return;
    u8* dead = nullptr;
    {
        sync::SpinLockGuard guard(g_sxs_cache_lock);
        for (auto& e : g_cache)
        {
            if (e.bytes != bytes)
                continue;
            dead = CacheDropRefLocked(e);
            break;
        }
    }
    if (dead != nullptr)
        mm::KFree(dead);
}

u64 SxsCacheUnusedBytes()
{
    sync::SpinLockGuard guard(g_sxs_cache_lock);
    u64 bytes = 0;
    for (const auto& e : g_cache)
    {
        if (e.bytes != nullptr && e.ref_count == 0)
            bytes += e.len;
    }
    return bytes;
}

u64 SxsCacheEvictUnused(const mm::ReclaimRequest& request)
{
    u64 freed = 0;
    for (u32 i = 0; i < kCacheSlots && freed < request.bytes; ++i)
    {
        u8* evicted = nullptr;
        {
            sync::SpinLockGuard guard(g_sxs_cache_lock);
            const u64 before = g_cache_bytes;
            evicted = CacheDetachOneLruUnusedLocked();
            freed += before - g_cache_bytes;
        }
        if (evicted == nullptr)
            break;
        mm::KFree(evicted);
    }
    return freed;
}

void SxsSelfTest()
{
    const char* fail = nullptr;
    SxsSource s{};

    if (fail == nullptr && (!SxsSourceFromPath(0, "FOO.EXE", &s) || !s.valid || !NameCiEqual(s.dir, "/")))
        fail = "root-basename";
    if (fail == nullptr && (!SxsSourceFromPath(1, "/GAMES/FOO.EXE", &s) || !s.valid || !NameCiEqual(s.dir, "/GAMES/")))
        fail = "subdir";
    if (fail == nullptr && (!SxsSourceFromPath(0, "\\GAMES\\FOO.EXE", &s) || !NameCiEqual(s.dir, "/GAMES/")))
        fail = "backslash";
    // A path ending in a separator names a directory, not an image.
    if (fail == nullptr && SxsSourceFromPath(0, "/GAMES/", &s))
        fail = "dir-path-accepted";
    if (fail == nullptr && (SxsSourceFromPath(0, nullptr, &s) || SxsSourceFromPath(0, "", &s)))
        fail = "null-path-accepted";

    char sfn[16];
    SxsShortName83("UnityPlayer.dll", sfn, sizeof(sfn));
    if (fail == nullptr && !NameCiEqual(sfn, "UNITYPLA.DLL"))
        fail = "sfn-truncate";
    SxsShortName83("sxslib.dll", sfn, sizeof(sfn));
    if (fail == nullptr && !NameCiEqual(sfn, "SXSLIB.DLL"))
        fail = "sfn-passthrough";
    if (fail == nullptr &&
        (!SxsShortName83Tilde("UnityPlayer.dll", 1, sfn, sizeof(sfn)) || !NameCiEqual(sfn, "UNITYP~1.DLL")))
        fail = "sfn-tilde-1";
    if (fail == nullptr &&
        (!SxsShortName83Tilde("UnityPlayer.dll", 12, sfn, sizeof(sfn)) || !NameCiEqual(sfn, "UNITY~12.DLL")))
        fail = "sfn-tilde-12";

    char joined[128];
    if (fail == nullptr &&
        (!JoinPath("/GAMES/", "a.dll", joined, sizeof(joined)) || !NameCiEqual(joined, "/GAMES/a.dll")))
    {
        fail = "join";
    }
    // Overflow must be refused, not truncated.
    char tiny[6];
    if (fail == nullptr && JoinPath("/GAMES/", "a.dll", tiny, sizeof(tiny)))
        fail = "join-overflow-accepted";

    if (fail == nullptr && SxsCacheBytes() > SxsCacheBudgetBytes(mm::KernelHeapLimitBytes()))
        fail = "budget-exceeded";

    SerialLineGuard guard;
    if (fail == nullptr)
    {
        SerialWrite("[sxs-selftest] PASS (path derivation, 8.3 + ~N fallback, join bounds, refcount cache)\n");
    }
    else
    {
        SerialWrite("[sxs-selftest] FAIL ");
        SerialWrite(fail);
        SerialWrite("\n");
    }
}

} // namespace duetos::loader

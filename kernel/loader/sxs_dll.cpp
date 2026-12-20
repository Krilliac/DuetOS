#include "loader/sxs_dll.h"

#include "arch/x86_64/serial.h"
#include "fs/fat32.h"
#include "loader/pe_exports.h"
#include "loader/pe_loader.h"
#include "log/klog.h"
#include "mm/kheap.h"
#include "security/guard.h"
#include "sync/spinlock.h"
#include "util/random.h"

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
u64 FindInSet(const DllSet& set, const char* dll_name)
{
    if (set.images == nullptr || set.count == nullptr || dll_name == nullptr)
        return 0;
    // Strip a trailing ".dll" from the wanted name once.
    char want[64];
    u32 n = 0;
    while (dll_name[n] != '\0' && n < sizeof(want) - 1)
    {
        want[n] = dll_name[n];
        ++n;
    }
    want[n] = '\0';
    if (n >= 4 && want[n - 4] == '.' && AsciiLower(want[n - 3]) == 'd' && AsciiLower(want[n - 2]) == 'l' &&
        AsciiLower(want[n - 1]) == 'l')
    {
        want[n - 4] = '\0';
    }

    for (u64 i = 0; i < *set.count; ++i)
    {
        const core::DllImage& img = set.images[i];
        if (!img.has_exports)
            continue;
        const char* have = core::PeExportsDllName(img.exports);
        if (have == nullptr)
            continue;
        char other[64];
        u32 m = 0;
        while (have[m] != '\0' && m < sizeof(other) - 1)
        {
            other[m] = have[m];
            ++m;
        }
        other[m] = '\0';
        if (m >= 4 && other[m - 4] == '.' && AsciiLower(other[m - 3]) == 'd' && AsciiLower(other[m - 2]) == 'l' &&
            AsciiLower(other[m - 1]) == 'l')
        {
            other[m - 4] = '\0';
        }
        if (NameCiEqual(want, other))
            return img.base_va;
    }
    return 0;
}

// ---------------------------------------------------------------
// Refcounted LRU file cache. DllImage borrows its `file` bytes while
// a process holds the module mapped, so entries with `ref_count > 0`
// stay pinned in the cache. Callers drop their reference via
// `SxsCacheRelease` on failed loads or unload/teardown; once an
// entry's `ref_count` reaches 0 it stays cached as a warm hit until
// slot pressure, budget pressure (`kSxsCacheBudgetBytes`), or an
// explicit `SxsCacheEvictUnused()` reclaims the least-recently-used
// unused entries.
//
// SMP locking: `g_sxs_cache_lock` serializes all `g_cache[]`,
// `g_cache_bytes`, and `g_cache_seq` mutations. Lock-order rule:
// NEVER call `KMalloc`, `KFree`, `Fat32*`, `KLOG_*`, or `SerialWrite`
// while holding `g_sxs_cache_lock` — evicted buffers are detached
// into a caller-local array under the lock and freed after unlock.
// ---------------------------------------------------------------
constexpr u32 kCacheSlots = 48;

struct CacheEntry
{
    u32 volume;
    char path[128];
    u8* bytes;
    u64 len;
    u32 ref_count;
    u64 last_used_seq;
};

constinit sync::SpinLock g_sxs_cache_lock = {};
CacheEntry g_cache[kCacheSlots];
u64 g_cache_bytes = 0;
u64 g_cache_seq = 0;

CacheEntry* CacheFindLocked(u32 volume, const char* path)
{
    for (auto& e : g_cache)
    {
        if (e.bytes == nullptr || e.volume != volume)
            continue;
        if (NameCiEqual(e.path, path))
            return &e;
    }
    return nullptr;
}

bool CacheDetachOneLruUnusedLocked(u8** out_freed)
{
    u32 victim = kCacheSlots;
    u64 oldest = ~u64(0);
    for (u32 i = 0; i < kCacheSlots; ++i)
    {
        if (g_cache[i].bytes == nullptr || g_cache[i].ref_count != 0)
            continue;
        if (g_cache[i].last_used_seq < oldest)
        {
            oldest = g_cache[i].last_used_seq;
            victim = i;
        }
    }
    if (victim >= kCacheSlots)
        return false;
    *out_freed = g_cache[victim].bytes;
    if (g_cache_bytes >= g_cache[victim].len)
        g_cache_bytes -= g_cache[victim].len;
    else
        g_cache_bytes = 0;
    g_cache[victim] = {};
    return true;
}

bool CacheDetachRoomLocked(u64 need_bytes, u8* (&to_free)[kCacheSlots], u32& free_count)
{
    if (need_bytes > kSxsCacheBudgetBytes)
        return false;
    while (g_cache_bytes > kSxsCacheBudgetBytes - need_bytes)
    {
        u8* detached = nullptr;
        if (!CacheDetachOneLruUnusedLocked(&detached))
            return false;
        if (detached != nullptr && free_count < kCacheSlots)
            to_free[free_count++] = detached;
    }
    for (const auto& e : g_cache)
    {
        if (e.bytes == nullptr)
            return true;
    }
    u8* detached = nullptr;
    if (!CacheDetachOneLruUnusedLocked(&detached))
        return false;
    if (detached != nullptr && free_count < kCacheSlots)
        to_free[free_count++] = detached;
    return true;
}

bool CachePlaceLocked(u32 volume, const char* path, u8* bytes, u64 len)
{
    for (auto& e : g_cache)
    {
        if (e.bytes != nullptr)
            continue;
        u32 i = 0;
        while (path[i] != '\0' && i + 1 < sizeof(e.path))
        {
            e.path[i] = path[i];
            ++i;
        }
        e.path[i] = '\0';
        e.volume = volume;
        e.bytes = bytes;
        e.len = len;
        e.ref_count = 1;
        e.last_used_seq = ++g_cache_seq;
        g_cache_bytes += len;
        return true;
    }
    return false;
}

void FreeDetachedBuffers(u8* const* ptrs, u32 count)
{
    for (u32 i = 0; i < count; ++i)
    {
        if (ptrs[i] != nullptr)
            mm::KFree(ptrs[i]);
    }
}

// Read `path` off `volume` into the refcounted LRU file cache.
// On success returns true and holds +1 refcount on the cached entry.
// Returns false on any of: no such volume, no such file, empty /
// oversize file, cache full, budget exhausted, short read. Every one
// of those is a fail-closed outcome — the caller drops the DLL.
bool ReadCached(u32 volume, const char* path, const u8** out_bytes, u64* out_len)
{
    {
        sync::SpinLockGuard guard(g_sxs_cache_lock);
        if (auto* hit = CacheFindLocked(volume, path); hit != nullptr)
        {
            ++hit->ref_count;
            hit->last_used_seq = ++g_cache_seq;
            *out_bytes = hit->bytes;
            *out_len = hit->len;
            return true;
        }
    }

    const fat::Volume* v = fat::Fat32Volume(volume);
    if (v == nullptr)
        return false;
    fat::DirEntry entry{};
    if (!fat::Fat32LookupPath(v, path, &entry))
        return false;
    if ((entry.attributes & 0x10) != 0)
        return false; // directory
    // Bound the advertised size BEFORE allocating: a corrupt or
    // hostile directory entry must not be able to request the heap.
    if (entry.size_bytes == 0 || entry.size_bytes > kSxsMaxDllBytes)
        return false;

    {
        u8* pre_free[kCacheSlots] = {};
        u32 pre_free_count = 0;
        bool has_room = false;
        {
            sync::SpinLockGuard guard(g_sxs_cache_lock);
            has_room = CacheDetachRoomLocked(entry.size_bytes, pre_free, pre_free_count);
        }
        FreeDetachedBuffers(pre_free, pre_free_count);
        if (!has_room)
        {
            KLOG_WARN("sxs", "side-by-side DLL cache budget exhausted; refusing load");
            KLOG_DEBUG_S("sxs", "  refused", "path", path);
            return false;
        }
    }

    auto* buf = static_cast<u8*>(mm::KMalloc(entry.size_bytes));
    if (buf == nullptr)
    {
        KLOG_WARN("sxs", "KMalloc for side-by-side DLL failed (OOM)");
        KLOG_DEBUG_S("sxs", "  refused", "path", path);
        return false;
    }
    const i64 got = fat::Fat32ReadFile(v, &entry, buf, entry.size_bytes);
    if (got != static_cast<i64>(entry.size_bytes))
    {
        // Short read == a torn FAT chain walk. Never hand a partial
        // image to the PE parser.
        mm::KFree(buf);
        return false;
    }

    u8* post_free[kCacheSlots] = {};
    u32 post_free_count = 0;
    u8* discard_buf = nullptr;
    bool inserted_or_hit = false;
    {
        sync::SpinLockGuard guard(g_sxs_cache_lock);
        // Re-check after unlocked FAT32 I/O: if a concurrent loader already
        // populated (volume, path), reuse its entry and free our duplicate
        // buffer after releasing the lock.
        if (auto* hit = CacheFindLocked(volume, path); hit != nullptr)
        {
            ++hit->ref_count;
            hit->last_used_seq = ++g_cache_seq;
            *out_bytes = hit->bytes;
            *out_len = hit->len;
            discard_buf = buf;
            inserted_or_hit = true;
        }
        else if (CacheDetachRoomLocked(entry.size_bytes, post_free, post_free_count) &&
                 CachePlaceLocked(volume, path, buf, entry.size_bytes))
        {
            *out_bytes = buf;
            *out_len = entry.size_bytes;
            inserted_or_hit = true;
        }
        else
        {
            discard_buf = buf;
        }
    }
    FreeDetachedBuffers(post_free, post_free_count);
    if (discard_buf != nullptr)
        mm::KFree(discard_buf);
    return inserted_or_hit;
}

// Map `bytes` into `as` with a collision-avoiding ASLR roll and
// append it to `set`. Mirrors the roll loop the preload path in
// spawn.cpp uses — two DLLs whose preferred bases are close would
// otherwise land on top of each other after jitter, and the LATER
// load silently overwrites the EARLIER one's pages.
u64 MapAndAppend(const char* label, const u8* bytes, u64 len, duetos::mm::AddressSpace* as, const DllSet& set)
{
    // Refuse cross-bitness SxS loads (e.g. a 64-bit DLL in /LIB while
    // spawning a 32-bit PE32, or vice-versa) using the already-preloaded
    // set's bitness as ground truth.
    if (*set.count > 0 && set.images[0].file != nullptr && set.images[0].file_len > 0)
    {
        if (core::PeIsPe32(bytes, len) != core::PeIsPe32(set.images[0].file, set.images[0].file_len))
            return 0;
    }
    const bool dyn = core::PeIsDynamicBase(bytes, len);
    const u64 size = core::PeImageSizeOf(bytes, len);
    const u64 pref = core::PePreferredBaseOf(bytes, len);
    u64 delta = 0;
    core::DllLoadResult loaded{};
    loaded.status = core::DllLoadStatus::HeaderParseFailed;
    constexpr u32 kMaxRolls = 32;
    constexpr u64 kSubsysStart = 0x50000000ull; // Win32 heap/stubs/proc-env/TEB/stack block
    constexpr u64 kSubsysEnd = 0x80000000ull;
    const u64 limit = core::PeIsPe32(bytes, len) ? 0x100000000ull : 0x00007FFF00000000ull;
    // Return base if the complete image fits, the next candidate on a
    // collision, or limit if there is no room left in user space.
    auto next_candidate = [&](u64 base) -> u64
    {
        if (base >= limit || size > limit - base)
            return limit;
        const u64 end = base + size;
        if (kSubsysStart < end && base < kSubsysEnd)
            return kSubsysEnd;
        for (u64 j = 0; j < *set.count; ++j)
        {
            const u64 a_start = set.images[j].base_va;
            if (a_start >= end)
                continue;
            if (set.images[j].size > limit - a_start)
                return limit;
            const u64 a_end = a_start + set.images[j].size;
            if (base < a_end)
                return (a_end + 0xFFFFull) & ~0xFFFFull; // limit is 64 KiB aligned
        }
        return base;
    };
    if (size == 0 || pref == 0)
    {
        // Unparseable extents — let DllLoad re-detect and reject.
        delta = dyn ? (core::RandomU64() & 0x3FFu) * 0x10000ull : 0ull;
        loaded = core::DllLoad(bytes, len, as, delta);
    }
    else if (!dyn)
    {
        delta = 0;
        if (pref < limit && next_candidate(pref) == pref)
            loaded = core::DllLoad(bytes, len, as, delta);
        else
            loaded.status = core::DllLoadStatus::MapFailed;
    }
    else
    {
        bool found = false;
        const u64 span_mask = 0x3FFu; // up to 64 MiB in 64 KiB steps
        for (u32 attempt = 0; attempt < kMaxRolls; ++attempt)
        {
            const u64 trial = (core::RandomU64() & span_mask) * 0x10000ull;
            if (pref < limit && trial < limit - pref && next_candidate(pref + trial) == pref + trial)
            {
                delta = trial;
                found = true;
                break;
            }
        }
        if (!found)
        {
            // Deterministic fallback scan past occupied images & subsystem band.
            u64 cand = pref;
            while (cand < limit)
            {
                const u64 next_cand = next_candidate(cand);
                if (next_cand == cand)
                {
                    delta = cand - pref;
                    found = true;
                    break;
                }
                cand = next_cand;
            }
        }
        if (found)
            loaded = core::DllLoad(bytes, len, as, delta);
        else
            loaded.status = core::DllLoadStatus::MapFailed;
    }
    if (loaded.status != core::DllLoadStatus::Ok)
    {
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
    // Bind the new DLL's own IAT against everything loaded so far.
    // Without this its exports call through unpatched slots and the
    // first indirect call from inside it faults.
    (void)core::PeResolveImportsForLoadedImage(loaded.image.file, loaded.image.file_len, as, loaded.image.base_va,
                                               set.images, *set.count - 1);
    {
        SerialLineGuard guard;
        SerialWrite("[sxs] loaded name=\"");
        SerialWrite(label);
        SerialWrite("\" base=");
        SerialWriteHex(loaded.image.base_va);
        SerialWrite(" size=");
        SerialWriteHex(loaded.image.size);
        SerialWrite(" aslr_delta=");
        SerialWriteHex(delta);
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
    auto strip_dll = [](const char* src, char(&dst)[64])
    {
        u32 n = 0;
        while (src[n] != '\0' && n < sizeof(dst) - 1)
        {
            dst[n] = src[n];
            ++n;
        }
        dst[n] = '\0';
        if (n >= 4 && dst[n - 4] == '.' && AsciiLower(dst[n - 3]) == 'd' && AsciiLower(dst[n - 2]) == 'l' &&
            AsciiLower(dst[n - 1]) == 'l')
        {
            dst[n - 4] = '\0';
        }
    };
    char a[64];
    char b[64];
    strip_dll(have, a);
    strip_dll(want_name, b);
    return NameCiEqual(a, b);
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
    if (!ReadCached(src.volume, path, &bytes, &len))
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
            ReadCached(src.volume, path, &bytes, &len))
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
                if (!ReadCached(src.volume, path, &cand_bytes, &cand_len))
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
    if (!fat::Fat32ListDirByClusterChecked(v, dir.first_cluster, kids, kMaxListing, &count))
        return 0; // never bind an assembly from a partial directory listing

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
        if (SxsLoadNamed(src, n, as, set) != 0)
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
    sync::SpinLockGuard guard(g_sxs_cache_lock);
    for (auto& e : g_cache)
    {
        if (e.bytes == bytes)
        {
            if (e.ref_count > 0)
                --e.ref_count;
            return;
        }
    }
}

u32 SxsCacheEvictUnused()
{
    u8* to_free[kCacheSlots] = {};
    u32 evicted = 0;
    {
        sync::SpinLockGuard guard(g_sxs_cache_lock);
        u8* detached = nullptr;
        while (evicted < kCacheSlots && CacheDetachOneLruUnusedLocked(&detached))
        {
            to_free[evicted++] = detached;
            detached = nullptr;
        }
    }
    FreeDetachedBuffers(to_free, evicted);
    return evicted;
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

    if (fail == nullptr && SxsCacheBytes() > kSxsCacheBudgetBytes)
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

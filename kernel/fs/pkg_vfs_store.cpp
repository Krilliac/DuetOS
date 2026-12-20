#include "fs/pkg_vfs_store.h"

#include "arch/x86_64/serial.h"
#include "crypto/hmac.h"
#include "crypto/sha256.h"
#include "crypto/wipe.h"
#include "debug/probes.h"
#include "util/crc32.h"

#if defined(DUETOS_HOST_TEST)
#include <mutex>
#else
#include "fs/tmpfs.h"
#include "sync/adaptive_mutex.h"
#endif

namespace duetos::fs::pkg
{

namespace
{

#if defined(_MSC_VER) && !defined(__clang__)
#define W22_NOINLINE __declspec(noinline)
#else
#define W22_NOINLINE __attribute__((noinline))
#endif

// ===========================================================================
// Synchronization & BSS scratch buffers (zero > 2 KiB stack allocations).
// Uses sleeping AdaptiveMutex in kernel builds (IRQs remain enabled across
// RamVol allocations, SHA-256/HMAC-SHA256, and callbacks).
// Lock order: g_ops_mutex -> g_io_scratch_mutex -> (RamVol / host VFS lock).
// Never call SerialWrite / ConsoleWrite / KLOG while holding any lock.
// Callers must not re-enter GlobalPkg*/GlobalRdp* from callbacks.
// ===========================================================================

#if defined(DUETOS_HOST_TEST)
std::mutex g_ops_mutex;
std::mutex g_io_scratch_mutex;
std::mutex g_host_vfs_lock;

struct OpsLockGuard
{
    OpsLockGuard() : guard(g_ops_mutex) {}
    std::lock_guard<std::mutex> guard;
};

struct IoScratchLockGuard
{
    IoScratchLockGuard() : guard(g_io_scratch_mutex) {}
    std::lock_guard<std::mutex> guard;
};

struct HostVfsLockGuard
{
    HostVfsLockGuard() : guard(g_host_vfs_lock) {}
    std::lock_guard<std::mutex> guard;
};
#else
constinit sync::AdaptiveMutex g_ops_mutex{};
constinit sync::AdaptiveMutex g_io_scratch_mutex{};

class OpsLockGuard
{
  public:
    OpsLockGuard() noexcept { sync::AdaptiveMutexLock(g_ops_mutex); }
    ~OpsLockGuard() noexcept { sync::AdaptiveMutexUnlock(g_ops_mutex); }
    OpsLockGuard(const OpsLockGuard&) = delete;
    OpsLockGuard& operator=(const OpsLockGuard&) = delete;
};

class IoScratchLockGuard
{
  public:
    IoScratchLockGuard() noexcept { sync::AdaptiveMutexLock(g_io_scratch_mutex); }
    ~IoScratchLockGuard() noexcept { sync::AdaptiveMutexUnlock(g_io_scratch_mutex); }
    IoScratchLockGuard(const IoScratchLockGuard&) = delete;
    IoScratchLockGuard& operator=(const IoScratchLockGuard&) = delete;
};
#endif

// BSS transfer buffers (guarded by g_io_scratch_lock).
constinit u8 g_payload_scratch[kPkgVfsMaxPayloadBytes] = {};
constinit u8 g_db_io_scratch[kPkgDbMaxSerializedBytes] = {};

// Global kernel ops bridge state in BSS (guarded by g_ops_lock).
constinit PkgDatabase g_pkg_db{};
constinit security::session::SessionManager g_ops_session_mgr{};
// GAP: one global RDP session, so the TCP listener serves one client at a time and an admin must `rdp init` + `rdp bind` before a client can activate -- revisit with per-connection sessions
constinit net::rdp::RdpServerSession g_rdp_session{};
constinit PkgVfsStore g_pkg_vfs_store{};
constinit PkgIndex g_ops_index_scratch{};
constinit PkgInstallPlan g_ops_plan_scratch{};
// GlobalPkgRemove's planned post-removal database (guarded by g_ops_lock).
constinit PkgDatabase g_ops_remove_scratch{};
constinit u32 g_rdp_bound_sid = security::session::kInvalidSessionId;
constinit bool g_ops_initialized = false;

// ===========================================================================
// Freestanding string / byte / LE encoding helpers
// ===========================================================================

usize LocalStrLen(const char* s)
{
    if (s == nullptr)
    {
        return 0u;
    }
    usize n = 0u;
    while (s[n] != '\0')
    {
        ++n;
    }
    return n;
}

bool LocalStrEq(const char* a, const char* b)
{
    if (a == nullptr || b == nullptr)
    {
        return false;
    }
    usize i = 0u;
    while (a[i] != '\0' && b[i] != '\0')
    {
        if (a[i] != b[i])
        {
            return false;
        }
        ++i;
    }
    return a[i] == b[i];
}

void CopyMem(u8* dst, const u8* src, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = src[i];
    }
}

void ZeroMem(u8* dst, usize n)
{
    for (usize i = 0u; i < n; ++i)
    {
        dst[i] = 0u;
    }
}

void CopyCstrBounded(char* dst, usize dst_cap, const char* src)
{
    if (dst == nullptr || dst_cap == 0u)
    {
        return;
    }
    if (src == nullptr)
    {
        dst[0] = '\0';
        return;
    }
    usize i = 0u;
    while (i + 1u < dst_cap && src[i] != '\0')
    {
        dst[i] = src[i];
        ++i;
    }
    for (; i < dst_cap; ++i)
    {
        dst[i] = '\0';
    }
}

bool JoinPathWithLeafPrefix(const char* dir, const char* leaf_prefix, const char* leaf, char* out, u32 out_cap)
{
    if (dir == nullptr || leaf == nullptr || out == nullptr || out_cap == 0u)
    {
        return false;
    }
    const usize dlen = LocalStrLen(dir);
    const usize plen = (leaf_prefix != nullptr) ? LocalStrLen(leaf_prefix) : 0u;
    const usize llen = LocalStrLen(leaf);
    if (dlen == 0u || llen == 0u)
    {
        return false;
    }
    // "<dir>/<leaf_prefix><leaf>\0"
    const usize total = dlen + 1u + plen + llen + 1u;
    if (total > static_cast<usize>(out_cap))
    {
        return false;
    }
    usize pos = 0u;
    for (usize i = 0u; i < dlen; ++i)
    {
        out[pos++] = dir[i];
    }
    out[pos++] = '/';
    for (usize i = 0u; i < plen; ++i)
    {
        out[pos++] = leaf_prefix[i];
    }
    for (usize i = 0u; i < llen; ++i)
    {
        out[pos++] = leaf[i];
    }
    out[pos] = '\0';
    return true;
}

void WriteU16Le(u8* p, u16 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
}

void WriteU32Le(u8* p, u32 v)
{
    p[0] = static_cast<u8>(v & 0xFFu);
    p[1] = static_cast<u8>((v >> 8u) & 0xFFu);
    p[2] = static_cast<u8>((v >> 16u) & 0xFFu);
    p[3] = static_cast<u8>((v >> 24u) & 0xFFu);
}

void WriteU64Le(u8* p, u64 v)
{
    for (u32 i = 0u; i < 8u; ++i)
    {
        p[i] = static_cast<u8>((v >> (i * 8u)) & 0xFFu);
    }
}

u16 ReadU16Le(const u8* p)
{
    return static_cast<u16>(static_cast<u16>(p[0]) | (static_cast<u16>(p[1]) << 8u));
}

u32 ReadU32Le(const u8* p)
{
    return static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8u) | (static_cast<u32>(p[2]) << 16u) |
           (static_cast<u32>(p[3]) << 24u);
}

u64 ReadU64Le(const u8* p)
{
    u64 v = 0ull;
    for (u32 i = 0u; i < 8u; ++i)
    {
        v |= static_cast<u64>(p[i]) << (i * 8u);
    }
    return v;
}

bool IsValidPkgNameBytes(const u8* bytes, u32 len)
{
    if (bytes == nullptr || len == 0u || len >= kMaxPkgNameLen)
    {
        return false;
    }
    const char c0 = static_cast<char>(bytes[0]);
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= '0' && c0 <= '9')))
    {
        return false;
    }
    for (u32 i = 1u; i < len; ++i)
    {
        const char c = static_cast<char>(bytes[i]);
        const bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
        if (!ok)
        {
            return false;
        }
    }
    return true;
}

bool ConstantTimeDigestEq(const u8 a[crypto::kSha256DigestBytes], const u8 b[crypto::kSha256DigestBytes])
{
    u8 diff = 0u;
    for (u32 i = 0u; i < crypto::kSha256DigestBytes; ++i)
    {
        diff |= static_cast<u8>(a[i] ^ b[i]);
    }
    return diff == 0u;
}

void HexEncodeDigest(const u8 digest[crypto::kSha256DigestBytes], char out_hex[65])
{
    static constexpr char kHex[] = "0123456789abcdef";
    for (u32 i = 0u; i < crypto::kSha256DigestBytes; ++i)
    {
        out_hex[i * 2u] = kHex[(digest[i] >> 4u) & 0x0Fu];
        out_hex[i * 2u + 1u] = kHex[digest[i] & 0x0Fu];
    }
    out_hex[64] = '\0';
}

bool AppendText(char* dst, u32* pos, u32 cap, const char* src)
{
    if (dst == nullptr || pos == nullptr || src == nullptr)
    {
        return false;
    }
    for (usize i = 0u; src[i] != '\0'; ++i)
    {
        if (*pos + 1u >= cap)
        {
            return false;
        }
        dst[(*pos)++] = src[i];
    }
    dst[*pos] = '\0';
    return true;
}

bool AppendU32Dec(char* dst, u32* pos, u32 cap, u32 value)
{
    char tmp[12] = {};
    u32 n = 0u;
    if (value == 0u)
    {
        tmp[n++] = '0';
    }
    else
    {
        u32 v = value;
        while (v > 0u)
        {
            tmp[n++] = static_cast<char>('0' + (v % 10u));
            v /= 10u;
        }
    }
    for (u32 i = 0u; i < n; ++i)
    {
        if (*pos + 1u >= cap)
        {
            return false;
        }
        dst[(*pos)++] = tmp[n - 1u - i];
    }
    dst[*pos] = '\0';
    return true;
}

// ===========================================================================
// Built-in RamVol VFS backend (kernel) & bounded BSS VFS backend (host tests)
// ===========================================================================

#if !defined(DUETOS_HOST_TEST)

bool RamVolEnsureParentDirs(const char* path)
{
    if (path == nullptr || path[0] != '/')
    {
        return false;
    }
    char prefix[kPkgVfsPathMax] = {};
    usize i = 1u;
    while (path[i] != '\0')
    {
        if (path[i] == '/')
        {
            if (i >= kPkgVfsPathMax)
            {
                return false;
            }
            for (usize k = 0u; k < i; ++k)
            {
                prefix[k] = path[k];
            }
            prefix[i] = '\0';

            bool is_dir = false;
            if (duetos::fs::RamVolStat(prefix, nullptr, &is_dir, nullptr))
            {
                if (!is_dir)
                {
                    return false;
                }
            }
            else
            {
                if (!duetos::fs::RamVolMkdir(prefix))
                {
                    // Re-check in case another CPU created it concurrently.
                    if (!duetos::fs::RamVolStat(prefix, nullptr, &is_dir, nullptr) || !is_dir)
                    {
                        return false;
                    }
                }
            }
        }
        ++i;
    }
    return true;
}

bool FormatTempSiblingPath(const char* path, char* out, u32 out_cap)
{
    if (path == nullptr || path[0] != '/' || out == nullptr || out_cap == 0u)
    {
        return false;
    }
    const usize len = LocalStrLen(path);
    if (len < 2u)
    {
        return false;
    }
    usize last_slash = 0u;
    for (usize i = 0u; i < len; ++i)
    {
        if (path[i] == '/')
        {
            last_slash = i;
        }
    }
    const usize leaf_len = len - (last_slash + 1u);
    static constexpr char kTmpPrefix[] = ".tmp-";
    static constexpr usize kTmpPrefixLen = sizeof(kTmpPrefix) - 1u;
    if (leaf_len == 0u || kTmpPrefixLen + leaf_len >= static_cast<usize>(duetos::fs::kRamVolNameMax))
    {
        return false;
    }
    const usize total = (last_slash + 1u) + kTmpPrefixLen + leaf_len + 1u;
    if (total > static_cast<usize>(out_cap))
    {
        return false;
    }
    usize pos = 0u;
    for (usize i = 0u; i <= last_slash; ++i)
    {
        out[pos++] = path[i];
    }
    for (usize i = 0u; i < kTmpPrefixLen; ++i)
    {
        out[pos++] = kTmpPrefix[i];
    }
    for (usize i = last_slash + 1u; i < len; ++i)
    {
        out[pos++] = path[i];
    }
    out[pos] = '\0';
    return true;
}

bool RamVolBackendWriteFile(const char* path, const u8* data, u32 len, void*)
{
    if (path == nullptr || path[0] != '/')
    {
        return false;
    }
    if (len > 0u && data == nullptr)
    {
        return false;
    }
    if (!RamVolEnsureParentDirs(path))
    {
        return false;
    }
    char tmp_path[kPkgVfsPathMax] = {};
    if (!FormatTempSiblingPath(path, tmp_path, kPkgVfsPathMax))
    {
        return false;
    }
    // Atomic temp-sibling write + RamVolRename: never truncate the live target
    // in place so OOM / quota exhaustion leaves the existing file untouched.
    (void)duetos::fs::RamVolUnlink(tmp_path);
    if (!duetos::fs::RamVolCreate(tmp_path))
    {
        return false;
    }
    if (len > 0u)
    {
        const i64 written = duetos::fs::RamVolWrite(tmp_path, 0u, data, static_cast<u64>(len));
        if (written != static_cast<i64>(len))
        {
            (void)duetos::fs::RamVolUnlink(tmp_path);
            return false;
        }
    }
    if (!duetos::fs::RamVolRename(tmp_path, path))
    {
        (void)duetos::fs::RamVolUnlink(tmp_path);
        return false;
    }
    return true;
}

bool RamVolBackendReadFile(const char* path, u8* out_buf, u32 out_cap, u32* out_len, void*)
{
    if (path == nullptr || path[0] != '/' || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;
    u64 fsize = 0u;
    bool is_dir = false;
    if (!duetos::fs::RamVolStat(path, &fsize, &is_dir, nullptr) || is_dir)
    {
        return false;
    }
    if (fsize > static_cast<u64>(out_cap))
    {
        return false;
    }
    if (fsize == 0u)
    {
        *out_len = 0u;
        return true;
    }
    if (out_buf == nullptr)
    {
        return false;
    }
    const i64 n = duetos::fs::RamVolRead(path, 0u, out_buf, fsize);
    if (n < 0 || static_cast<u64>(n) != fsize)
    {
        return false;
    }
    *out_len = static_cast<u32>(n);
    return true;
}

bool RamVolBackendRemoveFile(const char* path, void*)
{
    if (path == nullptr || path[0] != '/')
    {
        return false;
    }
    return duetos::fs::RamVolUnlink(path);
}

#else

inline constexpr u32 kHostVfsMaxFiles = 48u;
inline constexpr u32 kHostVfsMaxFileBytes = kPkgDbMaxSerializedBytes;

struct HostVfsSlot
{
    bool in_use;
    char path[kPkgVfsPathMax];
    u32 len;
    u8 data[kHostVfsMaxFileBytes];
};

constinit HostVfsSlot g_host_vfs[kHostVfsMaxFiles] = {};

bool HostVfsWriteFile(const char* path, const u8* data, u32 len, void*)
{
    if (path == nullptr || path[0] != '/' || len > kHostVfsMaxFileBytes)
    {
        return false;
    }
    if (len > 0u && data == nullptr)
    {
        return false;
    }
    if (LocalStrLen(path) >= kPkgVfsPathMax)
    {
        return false;
    }

    HostVfsLockGuard lock;
    u32 free_slot = kHostVfsMaxFiles;
    for (u32 i = 0u; i < kHostVfsMaxFiles; ++i)
    {
        if (g_host_vfs[i].in_use && LocalStrEq(g_host_vfs[i].path, path))
        {
            g_host_vfs[i].len = len;
            if (len > 0u)
            {
                CopyMem(g_host_vfs[i].data, data, static_cast<usize>(len));
            }
            return true;
        }
        if (!g_host_vfs[i].in_use && free_slot == kHostVfsMaxFiles)
        {
            free_slot = i;
        }
    }
    if (free_slot >= kHostVfsMaxFiles)
    {
        return false;
    }
    g_host_vfs[free_slot].in_use = true;
    CopyCstrBounded(g_host_vfs[free_slot].path, kPkgVfsPathMax, path);
    g_host_vfs[free_slot].len = len;
    if (len > 0u)
    {
        CopyMem(g_host_vfs[free_slot].data, data, static_cast<usize>(len));
    }
    return true;
}

bool HostVfsReadFile(const char* path, u8* out_buf, u32 out_cap, u32* out_len, void*)
{
    if (path == nullptr || path[0] != '/' || out_len == nullptr)
    {
        return false;
    }
    *out_len = 0u;
    HostVfsLockGuard lock;
    for (u32 i = 0u; i < kHostVfsMaxFiles; ++i)
    {
        if (g_host_vfs[i].in_use && LocalStrEq(g_host_vfs[i].path, path))
        {
            if (g_host_vfs[i].len > out_cap)
            {
                return false;
            }
            if (g_host_vfs[i].len > 0u)
            {
                if (out_buf == nullptr)
                {
                    return false;
                }
                CopyMem(out_buf, g_host_vfs[i].data, static_cast<usize>(g_host_vfs[i].len));
            }
            *out_len = g_host_vfs[i].len;
            return true;
        }
    }
    return false;
}

bool HostVfsRemoveFile(const char* path, void*)
{
    if (path == nullptr || path[0] != '/')
    {
        return false;
    }
    HostVfsLockGuard lock;
    for (u32 i = 0u; i < kHostVfsMaxFiles; ++i)
    {
        if (g_host_vfs[i].in_use && LocalStrEq(g_host_vfs[i].path, path))
        {
            g_host_vfs[i].in_use = false;
            g_host_vfs[i].len = 0u;
            g_host_vfs[i].path[0] = '\0';
            return true;
        }
    }
    return false;
}

#endif

// ===========================================================================
// PkgStoreOps adapter callbacks backed by PkgVfsStore
// ===========================================================================

bool StoreBackendReady(const PkgVfsStore* store)
{
    return store != nullptr && store->backend.write_file != nullptr && store->backend.read_file != nullptr &&
           store->backend.remove_file != nullptr;
}

bool VfsStageWrite(const PkgEntry& entry, const u8* payload, u32 payload_len, void* ctx)
{
    auto* store = static_cast<PkgVfsStore*>(ctx);
    if (!StoreBackendReady(store) || !IsValidPkgVfsName(entry.name))
    {
        return false;
    }
    if (store->staged_count >= kMaxPkgEntries || payload_len > kPkgVfsMaxPayloadBytes)
    {
        return false;
    }
    if (payload_len > 0u && payload == nullptr)
    {
        return false;
    }

    char stage_path[kPkgVfsPathMax] = {};
    if (!FormatPkgStagePath(entry.name, stage_path, kPkgVfsPathMax))
    {
        return false;
    }
    if (!store->backend.write_file(stage_path, payload, payload_len, store->backend.ctx))
    {
        return false;
    }

    const u32 slot = store->staged_count;
    CopyCstrBounded(store->staged_names[slot], kMaxPkgNameLen, entry.name);
    CopyMem(store->staged_sha256[slot], entry.sha256, crypto::kSha256DigestBytes);
    store->staged_lens[slot] = payload_len;
    store->had_prev_db[slot] = false;
    ++store->staged_count;
    ++store->total_stages;
    return true;
}

bool VfsCommit(void* ctx)
{
    auto* store = static_cast<PkgVfsStore*>(ctx);
    if (!StoreBackendReady(store))
    {
        return false;
    }

    IoScratchLockGuard io_lock;
    store->touched_count = 0u;

    for (u32 i = 0u; i < store->staged_count; ++i)
    {
        char stage_path[kPkgVfsPathMax] = {};
        char db_path[kPkgVfsPathMax] = {};
        char bak_path[kPkgVfsPathMax] = {};
        if (!FormatPkgStagePath(store->staged_names[i], stage_path, kPkgVfsPathMax) ||
            !FormatPkgDbPath(store->staged_names[i], db_path, kPkgVfsPathMax) ||
            !FormatPkgBackupPath(store->staged_names[i], bak_path, kPkgVfsPathMax))
        {
            return false;
        }

        // Preserve any pre-existing committed package payload under a leading-dot
        // backup name (`.bak-<name>`) so rollback can restore it losslessly and
        // backups can never collide with any valid staged package name.
        u32 prev_len = 0u;
        if (store->backend.read_file(db_path, g_payload_scratch, kPkgVfsMaxPayloadBytes, &prev_len, store->backend.ctx))
        {
            if (!store->backend.write_file(bak_path, g_payload_scratch, prev_len, store->backend.ctx))
            {
                return false;
            }
            store->had_prev_db[i] = true;
        }
        else
        {
            store->had_prev_db[i] = false;
        }

        u32 staged_len = 0u;
        if (!store->backend.read_file(stage_path, g_payload_scratch, kPkgVfsMaxPayloadBytes, &staged_len,
                                      store->backend.ctx) ||
            staged_len != store->staged_lens[i])
        {
            return false;
        }

        // Re-verify the staged payload's SHA-256 digest before touching `/var/pkg/db/`.
        u8 staged_digest[crypto::kSha256DigestBytes] = {};
        crypto::Sha256Hash(g_payload_scratch, staged_len, staged_digest);
        if (!ConstantTimeDigestEq(staged_digest, store->staged_sha256[i]))
        {
            return false;
        }

        // Mark slot `i` as potentially mutated BEFORE invoking `write_file` so
        // `VfsRollback` always restores slot `i` (or removes any orphan partial
        // file) if the backend fails mid-write.
        store->touched_count = i + 1u;
        if (!store->backend.write_file(db_path, g_payload_scratch, staged_len, store->backend.ctx))
        {
            return false;
        }
    }

    // Cleanup staging & backup artifacts after all entries committed cleanly.
    for (u32 i = 0u; i < store->staged_count; ++i)
    {
        char stage_path[kPkgVfsPathMax] = {};
        if (FormatPkgStagePath(store->staged_names[i], stage_path, kPkgVfsPathMax))
        {
            (void)store->backend.remove_file(stage_path, store->backend.ctx);
        }
        if (store->had_prev_db[i])
        {
            char bak_path[kPkgVfsPathMax] = {};
            if (FormatPkgBackupPath(store->staged_names[i], bak_path, kPkgVfsPathMax))
            {
                (void)store->backend.remove_file(bak_path, store->backend.ctx);
            }
        }
        store->staged_names[i][0] = '\0';
        ZeroMem(store->staged_sha256[i], crypto::kSha256DigestBytes);
        store->staged_lens[i] = 0u;
        store->had_prev_db[i] = false;
    }

    store->staged_count = 0u;
    store->touched_count = 0u;
    ++store->total_commits;
    return true;
}

void VfsRollback(void* ctx)
{
    auto* store = static_cast<PkgVfsStore*>(ctx);
    if (!StoreBackendReady(store))
    {
        return;
    }

    IoScratchLockGuard io_lock;
    bool bak_restored[kMaxPkgEntries] = {};

    // Undo any committed or partially-written slots in reverse order.
    for (u32 k = store->touched_count; k > 0u; --k)
    {
        const u32 i = k - 1u;
        char db_path[kPkgVfsPathMax] = {};
        char bak_path[kPkgVfsPathMax] = {};
        if (!FormatPkgDbPath(store->staged_names[i], db_path, kPkgVfsPathMax))
        {
            continue;
        }
        if (store->had_prev_db[i] && FormatPkgBackupPath(store->staged_names[i], bak_path, kPkgVfsPathMax))
        {
            u32 bak_len = 0u;
            if (store->backend.read_file(bak_path, g_payload_scratch, kPkgVfsMaxPayloadBytes, &bak_len,
                                         store->backend.ctx))
            {
                u8 bak_digest[crypto::kSha256DigestBytes] = {};
                crypto::Sha256Hash(g_payload_scratch, bak_len, bak_digest);
                if (store->backend.write_file(db_path, g_payload_scratch, bak_len, store->backend.ctx))
                {
                    bak_restored[i] = true;
                    (void)store->backend.remove_file(bak_path, store->backend.ctx);
                }
                else
                {
                    // If the atomic write failed before mutating `db_path`, the live
                    // file already matches the backup byte-for-byte; safe to drop `.bak`.
                    u32 cur_len = 0u;
                    if (store->backend.read_file(db_path, g_payload_scratch, kPkgVfsMaxPayloadBytes, &cur_len,
                                                 store->backend.ctx) &&
                        cur_len == bak_len)
                    {
                        u8 cur_digest[crypto::kSha256DigestBytes] = {};
                        crypto::Sha256Hash(g_payload_scratch, cur_len, cur_digest);
                        if (ConstantTimeDigestEq(cur_digest, bak_digest))
                        {
                            bak_restored[i] = true;
                            (void)store->backend.remove_file(bak_path, store->backend.ctx);
                        }
                    }
                }
            }
            // If restore failed and `db_path` differs from backup, retain `bak_path`.
        }
        else
        {
            (void)store->backend.remove_file(db_path, store->backend.ctx);
        }
    }

    // Remove all staged files, plus backups for untouched slots only (touched
    // slots keep their backup if restoration failed).
    for (u32 i = 0u; i < store->staged_count; ++i)
    {
        char stage_path[kPkgVfsPathMax] = {};
        if (FormatPkgStagePath(store->staged_names[i], stage_path, kPkgVfsPathMax))
        {
            (void)store->backend.remove_file(stage_path, store->backend.ctx);
        }
        if (store->had_prev_db[i] && i >= store->touched_count && !bak_restored[i])
        {
            char bak_path[kPkgVfsPathMax] = {};
            if (FormatPkgBackupPath(store->staged_names[i], bak_path, kPkgVfsPathMax))
            {
                (void)store->backend.remove_file(bak_path, store->backend.ctx);
            }
        }
        store->staged_names[i][0] = '\0';
        ZeroMem(store->staged_sha256[i], crypto::kSha256DigestBytes);
        store->staged_lens[i] = 0u;
        store->had_prev_db[i] = false;
    }

    store->staged_count = 0u;
    store->touched_count = 0u;
    ++store->total_rollbacks;
}

bool VfsErase(const char* pkg_name, void* ctx)
{
    auto* store = static_cast<PkgVfsStore*>(ctx);
    if (!StoreBackendReady(store) || !IsValidPkgVfsName(pkg_name))
    {
        return false;
    }
    char db_path[kPkgVfsPathMax] = {};
    if (!FormatPkgDbPath(pkg_name, db_path, kPkgVfsPathMax))
    {
        return false;
    }
    if (!store->backend.remove_file(db_path, store->backend.ctx))
    {
        return false;
    }
    ++store->total_erases;
    return true;
}

// ===========================================================================
// Binary DB serialization helpers (recompute refcounts on load)
// ===========================================================================

void RecomputeDbRefcounts(PkgDatabase& db)
{
    u32 total = 0u;
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        db.entries[i].refcount = 0u;
        if (db.entries[i].installed)
        {
            ++total;
        }
    }
    db.count = total;

    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (!db.entries[i].installed)
        {
            continue;
        }
        for (u32 d = 0u; d < db.entries[i].dep_count; ++d)
        {
            for (u32 j = 0u; j < kMaxPkgEntries; ++j)
            {
                if (j != i && db.entries[j].installed && LocalStrEq(db.entries[j].name, db.entries[i].deps[d].name))
                {
                    ++db.entries[j].refcount;
                    break;
                }
            }
        }
    }
}

bool SerializeDepList(const PkgDep* deps, u32 count, u8* out, u32 out_cap, u32* pos)
{
    if (*pos > out_cap || 1u > out_cap - *pos)
    {
        return false;
    }
    out[(*pos)++] = static_cast<u8>(count);
    for (u32 i = 0u; i < count; ++i)
    {
        const usize nlen = LocalStrLen(deps[i].name);
        if (nlen == 0u || nlen >= kMaxPkgNameLen)
        {
            return false;
        }
        const u32 need = 1u + static_cast<u32>(nlen) + 1u + 12u;
        if (need > out_cap - *pos)
        {
            return false;
        }
        out[(*pos)++] = static_cast<u8>(nlen);
        CopyMem(out + *pos, reinterpret_cast<const u8*>(deps[i].name), nlen);
        *pos += static_cast<u32>(nlen);
        out[(*pos)++] = static_cast<u8>(deps[i].constraint.op);
        WriteU32Le(out + *pos, deps[i].constraint.version.major);
        *pos += 4u;
        WriteU32Le(out + *pos, deps[i].constraint.version.minor);
        *pos += 4u;
        WriteU32Le(out + *pos, deps[i].constraint.version.patch);
        *pos += 4u;
    }
    return true;
}

bool ValidateDepList(const u8* data, u32 body_end, u32 max_count, u32* pos)
{
    if (*pos > body_end || 1u > body_end - *pos)
    {
        return false;
    }
    const u32 count = static_cast<u32>(data[(*pos)++]);
    if (count > max_count)
    {
        return false;
    }
    for (u32 i = 0u; i < count; ++i)
    {
        if (1u > body_end - *pos)
        {
            return false;
        }
        const u32 nlen = static_cast<u32>(data[(*pos)++]);
        if (nlen == 0u || nlen >= kMaxPkgNameLen)
        {
            return false;
        }
        const u32 tail_need = nlen + 13u;
        if (tail_need > body_end - *pos)
        {
            return false;
        }
        if (!IsValidPkgNameBytes(data + *pos, nlen))
        {
            return false;
        }
        *pos += nlen;
        const u8 op = data[(*pos)++];
        if (op > static_cast<u8>(ConstraintOp::Tilde))
        {
            return false;
        }
        *pos += 12u; // major, minor, patch
    }
    return true;
}

void DecodeDepList(const u8* data, u32* pos, PkgDep* out_deps, u32* out_count)
{
    const u32 count = static_cast<u32>(data[(*pos)++]);
    *out_count = count;
    for (u32 i = 0u; i < count; ++i)
    {
        const u32 nlen = static_cast<u32>(data[(*pos)++]);
        ZeroMem(reinterpret_cast<u8*>(out_deps[i].name), kMaxPkgNameLen);
        CopyMem(reinterpret_cast<u8*>(out_deps[i].name), data + *pos, static_cast<usize>(nlen));
        out_deps[i].name[nlen] = '\0';
        *pos += nlen;
        out_deps[i].constraint.op = static_cast<ConstraintOp>(data[(*pos)++]);
        out_deps[i].constraint.version.major = ReadU32Le(data + *pos);
        *pos += 4u;
        out_deps[i].constraint.version.minor = ReadU32Le(data + *pos);
        *pos += 4u;
        out_deps[i].constraint.version.patch = ReadU32Le(data + *pos);
        *pos += 4u;
    }
}

// ===========================================================================
// Demo signed package seed helpers (real SHA-256 + HMAC-SHA256 verification)
// ===========================================================================

struct DemoPkgSpec
{
    const char* name;
    const char* version;
    const char* deps;
    const char* payload;
    u32 payload_len;
};

constexpr DemoPkgSpec kDemoPkgs[3] = {
    {"duet-base", "1.0.0", "", "DUETOS-BASE-1.0.0\n", 18u},
    {"duet-libc", "1.2.0", " dep=duet-base:^1.0.0", "DUETOS-LIBC-1.2.0\n", 18u},
    {"duet-tools", "1.1.0", " dep=duet-libc:^1.2.0 dep=duet-base:>=1.0.0", "DUETOS-TOOLS-1.1.0\n", 19u},
};

bool DemoPayloadProvider(const PkgEntry& entry, const u8** out_data, u32* out_len, void*)
{
    for (u32 i = 0u; i < 3u; ++i)
    {
        if (LocalStrEq(entry.name, kDemoPkgs[i].name))
        {
            *out_data = reinterpret_cast<const u8*>(kDemoPkgs[i].payload);
            *out_len = kDemoPkgs[i].payload_len;
            return true;
        }
    }
    return false;
}

bool BuildDemoSignedIndex(char* out_buf, u32 out_cap, u32* out_len, const u8* key, u32 key_len,
                          u8 out_hmac[crypto::kSha256DigestBytes])
{
    u32 pos = 0u;
    out_buf[0] = '\0';
    for (u32 i = 0u; i < 3u; ++i)
    {
        u8 digest[crypto::kSha256DigestBytes] = {};
        crypto::Sha256Hash(reinterpret_cast<const u8*>(kDemoPkgs[i].payload), kDemoPkgs[i].payload_len, digest);
        char hex[65] = {};
        HexEncodeDigest(digest, hex);

        if (!AppendText(out_buf, &pos, out_cap, "pkg ") || !AppendText(out_buf, &pos, out_cap, kDemoPkgs[i].name) ||
            !AppendText(out_buf, &pos, out_cap, " ") || !AppendText(out_buf, &pos, out_cap, kDemoPkgs[i].version) ||
            !AppendText(out_buf, &pos, out_cap, " ") || !AppendText(out_buf, &pos, out_cap, hex) ||
            !AppendText(out_buf, &pos, out_cap, " size=") ||
            !AppendU32Dec(out_buf, &pos, out_cap, kDemoPkgs[i].payload_len) ||
            !AppendText(out_buf, &pos, out_cap, kDemoPkgs[i].deps) || !AppendText(out_buf, &pos, out_cap, "\n"))
        {
            return false;
        }
    }
    *out_len = pos;
    return ComputePkgIndexHmac(reinterpret_cast<const u8*>(out_buf), pos, key, key_len, out_hmac);
}

// ===========================================================================
// Internal locked init for the global bridge (caller MUST hold g_ops_lock)
// ===========================================================================

void ResetGlobalOpsLocked(const PkgVfsBackendOps* custom_backend, bool seed_default_session)
{
    InitPkgDatabase(g_pkg_db);
    security::session::InitSessionManager(g_ops_session_mgr);
    g_rdp_session.Close();
    g_rdp_bound_sid = security::session::kInvalidSessionId;

    const PkgVfsBackendOps backend = (custom_backend != nullptr) ? *custom_backend : GetDefaultPkgVfsBackend();
    InitPkgVfsStore(&g_pkg_vfs_store, backend);

    if (seed_default_session)
    {
        using namespace duetos::security::session;
        const u64 all_caps = kCapNet | kCapFsWrite | kCapPkgInstall | kCapRemoteDesktop | kCapSessionSwitch | kCapAdmin;
        u32 sid = kInvalidSessionId;
        (void)CreateSession(g_ops_session_mgr, 0u, 0u, "admin", all_caps, all_caps, 1u, &sid);
    }

    g_ops_initialized = true;
}

void EnsureGlobalOpsInitLocked()
{
    if (!g_ops_initialized)
    {
        ResetGlobalOpsLocked(nullptr, /*seed_default_session=*/true);
        // Best-effort restore of persisted DB if one already exists on RamVol.
        (void)LoadPkgDatabase(&g_pkg_db, g_pkg_vfs_store.backend, kPkgInstalledDbPath);
    }
}

// ===========================================================================
// Wave 22 Self-Test helpers (all large objects static/BSS, noinline)
// ===========================================================================

struct SelfTestProviderCtx
{
    bool tamper_second;
};

bool SelfTestPayloadProvider(const PkgEntry& entry, const u8** out_data, u32* out_len, void* ctx)
{
    static constexpr u8 kBadPayload[4] = {'B', 'A', 'D', '!'};
    auto* st = static_cast<SelfTestProviderCtx*>(ctx);
    if (st != nullptr && st->tamper_second && LocalStrEq(entry.name, "duet-libc"))
    {
        *out_data = kBadPayload;
        *out_len = sizeof(kBadPayload);
        return true;
    }
    return DemoPayloadProvider(entry, out_data, out_len, nullptr);
}

W22_NOINLINE bool SelfTestPkgVfsAndDb()
{
    using namespace duetos::security::session;

    static PkgDatabase db_a{};
    static PkgDatabase db_b{};
    static PkgIndex idx{};
    static PkgInstallPlan plan{};
    static SessionManager mgr{};
    static PkgVfsStore store{};
    static u8 blob[kPkgDbMaxSerializedBytes] = {};

    InitPkgDatabase(db_a);
    InitPkgDatabase(db_b);
    InitSessionManager(mgr);

    u32 sid = kInvalidSessionId;
    const u64 caps = kCapPkgInstall | kCapFsWrite | kCapNet;
    if (CreateSession(mgr, 0u, 0u, "admin", caps, caps, 1u, &sid) != SessionStatus::Ok)
    {
        return false;
    }

    const PkgVfsBackendOps backend = GetDefaultPkgVfsBackend();
    InitPkgVfsStore(&store, backend);
    const PkgStoreOps ops = MakePkgStoreOps(&store);

    static constexpr u8 kKey[16] = {
        0xA1u, 0xB2u, 0xC3u, 0xD4u, 0xE5u, 0xF6u, 0x07u, 0x18u, 0x29u, 0x3Au, 0x4Bu, 0x5Cu, 0x6Du, 0x7Eu, 0x8Fu, 0x90u,
    };
    char idx_text[512] = {};
    u32 idx_len = 0u;
    u8 mac[crypto::kSha256DigestBytes] = {};
    if (!BuildDemoSignedIndex(idx_text, sizeof(idx_text), &idx_len, kKey, sizeof(kKey), mac))
    {
        return false;
    }
    if (ParseSignedPkgIndex(reinterpret_cast<const u8*>(idx_text), idx_len, kKey, sizeof(kKey), mac, &idx) !=
        PkgParseStatus::Ok)
    {
        return false;
    }
    if (PkgPlanInstallSingle(idx, "duet-tools", &plan) != PkgPlanStatus::Ok || plan.count != 3u)
    {
        return false;
    }

    // 1. Tampered payload triggers DigestMismatch + rollback, zero committed files.
    SelfTestProviderCtx pctx{true};
    if (InstallFromPlan(db_a, mgr, idx, plan, &SelfTestPayloadProvider, &pctx, &ops) != PkgMgrStatus::DigestMismatch ||
        CountInstalledPkgs(db_a) != 0u || store.total_rollbacks != 1u || store.total_commits != 0u)
    {
        return false;
    }

    // 2. Clean install commits all 3 packages into VFS backend and verifies SHA-256.
    pctx.tamper_second = false;
    if (InstallFromPlan(db_a, mgr, idx, plan, &SelfTestPayloadProvider, &pctx, &ops) != PkgMgrStatus::Ok ||
        CountInstalledPkgs(db_a) != 3u || store.total_commits != 1u)
    {
        return false;
    }
    if (SetPkgPinned(db_a, mgr, "duet-base", true) != PkgMgrStatus::Ok)
    {
        return false;
    }
    const InstalledPkg* base_pkg = FindInstalledPkg(db_a, "duet-base");
    const InstalledPkg* tools_pkg = FindInstalledPkg(db_a, "duet-tools");
    if (base_pkg == nullptr || tools_pkg == nullptr || !VerifyPkgFileInStore(store, *base_pkg) ||
        !VerifyPkgFileInStore(store, *tools_pkg))
    {
        return false;
    }

    // 3. SavePkgDatabase -> LoadPkgDatabase round-trip parity.
    if (SavePkgDatabase(db_a, backend, kPkgInstalledDbPath) != PkgDbIoStatus::Ok)
    {
        return false;
    }
    if (LoadPkgDatabase(&db_b, backend, kPkgInstalledDbPath) != PkgDbIoStatus::Ok)
    {
        return false;
    }
    const InstalledPkg* base_loaded = FindInstalledPkg(db_b, "duet-base");
    if (CountInstalledPkgs(db_b) != 3u || db_b.tx_generation != db_a.tx_generation || base_loaded == nullptr ||
        !base_loaded->pinned || base_loaded->refcount != 2u ||
        !ConstantTimeDigestEq(base_loaded->sha256, base_pkg->sha256))
    {
        return false;
    }

    // 4. CRC-32 tamper & truncation fail closed without mutating target DB.
    u32 blob_len = 0u;
    if (SerializePkgDatabase(db_a, blob, sizeof(blob), &blob_len) != PkgDbIoStatus::Ok || blob_len <= kPkgDbHeaderBytes)
    {
        return false;
    }
    blob[blob_len / 2u] ^= 0x5Au;
    if (DeserializePkgDatabase(blob, blob_len, &db_b) != PkgDbIoStatus::CrcMismatch || CountInstalledPkgs(db_b) != 3u)
    {
        return false;
    }
    blob[blob_len / 2u] ^= 0x5Au;
    if (DeserializePkgDatabase(blob, blob_len - 5u, &db_b) != PkgDbIoStatus::Truncated ||
        CountInstalledPkgs(db_b) != 3u)
    {
        return false;
    }

    // 5. Unpin + cascade removal cleans all VFS files; remove test DB file.
    if (SetPkgPinned(db_a, mgr, "duet-base", false) != PkgMgrStatus::Ok)
    {
        return false;
    }
    u32 removed = 0u;
    if (RemovePackage(db_a, mgr, "duet-base", true, &ops, &removed) != PkgMgrStatus::Ok || removed != 3u ||
        CountInstalledPkgs(db_a) != 0u)
    {
        return false;
    }
    (void)backend.remove_file(kPkgInstalledDbPath, backend.ctx);
    return true;
}

W22_NOINLINE bool SelfTestGlobalRdpBridge()
{
    using namespace duetos::net::rdp;

    GlobalPkgRdpOpsReset(nullptr, /*seed_default_session=*/true);

    if (GlobalRdpInit(1024u, 768u, RdpPixelFormat::Bgra32) != RdpServerStatus::Ok)
    {
        return false;
    }
    if (GlobalRdpBind(1u, false) != RdpServerStatus::AuthRequired)
    {
        return false;
    }
    if (GlobalRdpBind(1u, true) != RdpServerStatus::Ok)
    {
        return false;
    }
    const RdpStatusSnapshot snap_bound = GlobalRdpStatus();
    if (snap_bound.desktop_width != 1024u || snap_bound.desktop_height != 768u || snap_bound.bound_sid != 1u ||
        snap_bound.suspended || snap_bound.live_access_status != RdpServerStatus::Ok)
    {
        return false;
    }

    if (GlobalRdpLock() != RdpServerStatus::Ok)
    {
        return false;
    }
    const RdpStatusSnapshot snap_locked = GlobalRdpStatus();
    if (!snap_locked.suspended || snap_locked.live_access_status != RdpServerStatus::AuthRequired)
    {
        return false;
    }
    if (GlobalRdpBind(1u, true) != RdpServerStatus::AuthRequired)
    {
        return false;
    }
    if (GlobalRdpUnlock(1u, false) != RdpServerStatus::AuthRequired)
    {
        return false;
    }
    if (GlobalRdpUnlock(1u, true) != RdpServerStatus::Ok || GlobalRdpBind(1u, true) != RdpServerStatus::Ok)
    {
        return false;
    }

    GlobalRdpClose();
    if (GlobalRdpStatus().state != RdpServerState::Closed)
    {
        return false;
    }

    // Leave global bridge in a clean initialized state for interactive shell use.
    GlobalPkgRdpOpsReset(nullptr, /*seed_default_session=*/true);
    return true;
}

} // namespace

// ===========================================================================
// Public API implementations
// ===========================================================================

bool IsValidPkgVfsName(const char* name)
{
    if (name == nullptr)
    {
        return false;
    }
    const usize len = LocalStrLen(name);
    if (len == 0u || len >= kMaxPkgNameLen)
    {
        return false;
    }
    return IsValidPkgNameBytes(reinterpret_cast<const u8*>(name), static_cast<u32>(len));
}

bool FormatPkgStagePath(const char* pkg_name, char* out_path, u32 out_cap)
{
    if (!IsValidPkgVfsName(pkg_name))
    {
        return false;
    }
    return JoinPathWithLeafPrefix(kPkgStageDir, "", pkg_name, out_path, out_cap);
}

bool FormatPkgBackupPath(const char* pkg_name, char* out_path, u32 out_cap)
{
    if (!IsValidPkgVfsName(pkg_name))
    {
        return false;
    }
    return JoinPathWithLeafPrefix(kPkgStageDir, ".bak-", pkg_name, out_path, out_cap);
}

bool FormatPkgDbPath(const char* pkg_name, char* out_path, u32 out_cap)
{
    if (!IsValidPkgVfsName(pkg_name))
    {
        return false;
    }
    return JoinPathWithLeafPrefix(kPkgDbDir, "", pkg_name, out_path, out_cap);
}

#if !defined(DUETOS_HOST_TEST)
PkgVfsBackendOps GetRamVolPkgBackend()
{
    return PkgVfsBackendOps{
        &RamVolBackendWriteFile,
        &RamVolBackendReadFile,
        &RamVolBackendRemoveFile,
        nullptr,
    };
}
#endif

PkgVfsBackendOps GetDefaultPkgVfsBackend()
{
#if !defined(DUETOS_HOST_TEST)
    return GetRamVolPkgBackend();
#else
    return PkgVfsBackendOps{
        &HostVfsWriteFile,
        &HostVfsReadFile,
        &HostVfsRemoveFile,
        nullptr,
    };
#endif
}

void InitPkgVfsStore(PkgVfsStore* store, const PkgVfsBackendOps& backend)
{
    if (store == nullptr)
    {
        return;
    }
    crypto::VolatileZero(store, sizeof(*store));
    store->backend = backend;
}

PkgStoreOps MakePkgStoreOps(PkgVfsStore* store)
{
    return PkgStoreOps{
        &VfsStageWrite, &VfsCommit, &VfsRollback, &VfsErase, store,
    };
}

bool VerifyPkgFileInStore(const PkgVfsStore& store, const InstalledPkg& pkg)
{
    if (!pkg.installed || !StoreBackendReady(&store) || !IsValidPkgVfsName(pkg.name))
    {
        return false;
    }
    char db_path[kPkgVfsPathMax] = {};
    if (!FormatPkgDbPath(pkg.name, db_path, kPkgVfsPathMax))
    {
        return false;
    }

    IoScratchLockGuard io_lock;
    u32 read_len = 0u;
    if (!store.backend.read_file(db_path, g_payload_scratch, kPkgVfsMaxPayloadBytes, &read_len, store.backend.ctx))
    {
        return false;
    }
    if (pkg.payload_size != 0u && read_len != pkg.payload_size)
    {
        return false;
    }
    u8 digest[crypto::kSha256DigestBytes] = {};
    crypto::Sha256Hash(g_payload_scratch, read_len, digest);
    return ConstantTimeDigestEq(digest, pkg.sha256);
}

PkgDbIoStatus SerializePkgDatabase(const PkgDatabase& db, u8* out_buf, u32 out_cap, u32* out_len)
{
    if (out_buf == nullptr || out_len == nullptr)
    {
        return PkgDbIoStatus::InvalidArgs;
    }
    *out_len = 0u;
    if (out_cap < kPkgDbHeaderBytes + kPkgDbTrailerBytes)
    {
        return PkgDbIoStatus::BufferTooSmall;
    }

    const u32 body_cap = out_cap - kPkgDbTrailerBytes;
    u32 pos = kPkgDbHeaderBytes;
    u32 entry_count = 0u;

    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (!db.entries[i].installed)
        {
            continue;
        }
        const InstalledPkg& e = db.entries[i];
        const usize nlen = LocalStrLen(e.name);
        if (nlen == 0u || nlen >= kMaxPkgNameLen || !IsValidPkgVfsName(e.name))
        {
            return PkgDbIoStatus::CorruptPayload;
        }
        if (e.dep_count > kMaxDepsPerPkg || e.conflict_count > kMaxConflictsPerPkg)
        {
            return PkgDbIoStatus::CorruptPayload;
        }

        // Fixed per-entry prefix: name_len(1) + name(nlen) + ver(12) + sha256(32) + payload_size(4) + flags(1)
        const u32 fixed_need = 1u + static_cast<u32>(nlen) + 12u + crypto::kSha256DigestBytes + 4u + 1u;
        if (fixed_need > body_cap - pos)
        {
            return PkgDbIoStatus::BufferTooSmall;
        }

        out_buf[pos++] = static_cast<u8>(nlen);
        CopyMem(out_buf + pos, reinterpret_cast<const u8*>(e.name), nlen);
        pos += static_cast<u32>(nlen);

        WriteU32Le(out_buf + pos, e.version.major);
        pos += 4u;
        WriteU32Le(out_buf + pos, e.version.minor);
        pos += 4u;
        WriteU32Le(out_buf + pos, e.version.patch);
        pos += 4u;

        CopyMem(out_buf + pos, e.sha256, crypto::kSha256DigestBytes);
        pos += crypto::kSha256DigestBytes;

        WriteU32Le(out_buf + pos, e.payload_size);
        pos += 4u;

        out_buf[pos++] = e.pinned ? 0x01u : 0x00u;

        if (!SerializeDepList(e.deps, e.dep_count, out_buf, body_cap, &pos))
        {
            return PkgDbIoStatus::BufferTooSmall;
        }
        if (!SerializeDepList(e.conflicts, e.conflict_count, out_buf, body_cap, &pos))
        {
            return PkgDbIoStatus::BufferTooSmall;
        }

        ++entry_count;
    }

    const u32 body_bytes = pos - kPkgDbHeaderBytes;
    WriteU32Le(out_buf + 0u, kPkgDbMagic);
    WriteU16Le(out_buf + 4u, kPkgDbFormatVersion);
    WriteU16Le(out_buf + 6u, 0u); // reserved flags
    WriteU32Le(out_buf + 8u, entry_count);
    WriteU64Le(out_buf + 12u, db.tx_generation);
    WriteU32Le(out_buf + 20u, body_bytes);

    const u32 crc = util::Crc32(out_buf, static_cast<u64>(pos));
    WriteU32Le(out_buf + pos, crc);
    pos += kPkgDbTrailerBytes;

    *out_len = pos;
    return PkgDbIoStatus::Ok;
}

PkgDbIoStatus DeserializePkgDatabase(const u8* data, u32 len, PkgDatabase* out_db)
{
    if (data == nullptr || out_db == nullptr)
    {
        return PkgDbIoStatus::InvalidArgs;
    }
    if (len > kPkgDbMaxSerializedBytes)
    {
        return PkgDbIoStatus::CorruptPayload;
    }
    if (len < kPkgDbHeaderBytes + kPkgDbTrailerBytes)
    {
        return PkgDbIoStatus::Truncated;
    }

    const u32 magic = ReadU32Le(data + 0u);
    if (magic != kPkgDbMagic)
    {
        return PkgDbIoStatus::BadMagic;
    }
    const u16 version = ReadU16Le(data + 4u);
    if (version != kPkgDbFormatVersion)
    {
        return PkgDbIoStatus::UnsupportedVersion;
    }
    const u16 reserved = ReadU16Le(data + 6u);
    if (reserved != 0u)
    {
        return PkgDbIoStatus::CorruptPayload;
    }

    const u32 entry_count = ReadU32Le(data + 8u);
    const u64 tx_generation = ReadU64Le(data + 12u);
    const u32 body_bytes = ReadU32Le(data + 20u);

    if (entry_count > kMaxPkgEntries)
    {
        return PkgDbIoStatus::CorruptPayload;
    }
    if (body_bytes > len - (kPkgDbHeaderBytes + kPkgDbTrailerBytes))
    {
        return PkgDbIoStatus::Truncated;
    }
    const u32 expected_total = kPkgDbHeaderBytes + body_bytes + kPkgDbTrailerBytes;
    if (len != expected_total)
    {
        return PkgDbIoStatus::CorruptPayload;
    }

    const u32 crc_offset = kPkgDbHeaderBytes + body_bytes;
    const u32 stored_crc = ReadU32Le(data + crc_offset);
    const u32 computed_crc = util::Crc32(data, static_cast<u64>(crc_offset));
    if (stored_crc != computed_crc)
    {
        return PkgDbIoStatus::CrcMismatch;
    }

    // Pass 1 (dry-run validation): verify every entry & check duplicate names
    // BEFORE mutating `*out_db` (fail-closed, zero large stack temporaries).
    u32 name_offs[kMaxPkgEntries] = {};
    u8 name_lens[kMaxPkgEntries] = {};
    u32 pos = kPkgDbHeaderBytes;
    const u32 body_end = crc_offset;

    for (u32 i = 0u; i < entry_count; ++i)
    {
        if (1u > body_end - pos)
        {
            return PkgDbIoStatus::Truncated;
        }
        const u32 nlen = static_cast<u32>(data[pos++]);
        if (nlen == 0u || nlen >= kMaxPkgNameLen)
        {
            return PkgDbIoStatus::CorruptPayload;
        }
        const u32 fixed_tail = nlen + 12u + crypto::kSha256DigestBytes + 4u + 1u;
        if (fixed_tail > body_end - pos)
        {
            return PkgDbIoStatus::Truncated;
        }
        if (!IsValidPkgNameBytes(data + pos, nlen))
        {
            return PkgDbIoStatus::CorruptPayload;
        }
        // Reject duplicate package names.
        for (u32 j = 0u; j < i; ++j)
        {
            if (name_lens[j] == static_cast<u8>(nlen))
            {
                bool same = true;
                for (u32 k = 0u; k < nlen; ++k)
                {
                    if (data[name_offs[j] + k] != data[pos + k])
                    {
                        same = false;
                        break;
                    }
                }
                if (same)
                {
                    return PkgDbIoStatus::CorruptPayload;
                }
            }
        }
        name_offs[i] = pos;
        name_lens[i] = static_cast<u8>(nlen);

        pos += nlen + 12u + crypto::kSha256DigestBytes + 4u;
        const u8 flags = data[pos++];
        if ((flags & ~0x01u) != 0u)
        {
            return PkgDbIoStatus::CorruptPayload;
        }
        if (!ValidateDepList(data, body_end, kMaxDepsPerPkg, &pos) ||
            !ValidateDepList(data, body_end, kMaxConflictsPerPkg, &pos))
        {
            return PkgDbIoStatus::CorruptPayload;
        }
    }

    if (pos != body_end)
    {
        return PkgDbIoStatus::CorruptPayload;
    }

    // Pass 2 (infallible commit into `*out_db`).
    InitPkgDatabase(*out_db);
    pos = kPkgDbHeaderBytes;
    for (u32 i = 0u; i < entry_count; ++i)
    {
        InstalledPkg& dst = out_db->entries[i];
        const u32 nlen = static_cast<u32>(data[pos++]);
        CopyMem(reinterpret_cast<u8*>(dst.name), data + pos, static_cast<usize>(nlen));
        dst.name[nlen] = '\0';
        pos += nlen;

        dst.version.major = ReadU32Le(data + pos);
        pos += 4u;
        dst.version.minor = ReadU32Le(data + pos);
        pos += 4u;
        dst.version.patch = ReadU32Le(data + pos);
        pos += 4u;

        CopyMem(dst.sha256, data + pos, crypto::kSha256DigestBytes);
        pos += crypto::kSha256DigestBytes;

        dst.payload_size = ReadU32Le(data + pos);
        pos += 4u;

        dst.pinned = (data[pos++] & 0x01u) != 0u;
        DecodeDepList(data, &pos, dst.deps, &dst.dep_count);
        DecodeDepList(data, &pos, dst.conflicts, &dst.conflict_count);
        dst.installed = true;
    }

    out_db->tx_generation = tx_generation;
    RecomputeDbRefcounts(*out_db);
    return PkgDbIoStatus::Ok;
}

PkgDbIoStatus SavePkgDatabase(const PkgDatabase& db, const PkgVfsBackendOps& backend, const char* path)
{
    if (backend.write_file == nullptr || path == nullptr || path[0] != '/')
    {
        return PkgDbIoStatus::InvalidArgs;
    }
    IoScratchLockGuard io_lock;
    u32 serialized_len = 0u;
    const PkgDbIoStatus st = SerializePkgDatabase(db, g_db_io_scratch, kPkgDbMaxSerializedBytes, &serialized_len);
    if (st != PkgDbIoStatus::Ok)
    {
        return st;
    }
    if (!backend.write_file(path, g_db_io_scratch, serialized_len, backend.ctx))
    {
        return PkgDbIoStatus::BackendWriteFailed;
    }
    return PkgDbIoStatus::Ok;
}

PkgDbIoStatus LoadPkgDatabase(PkgDatabase* out_db, const PkgVfsBackendOps& backend, const char* path)
{
    if (out_db == nullptr || backend.read_file == nullptr || path == nullptr || path[0] != '/')
    {
        return PkgDbIoStatus::InvalidArgs;
    }
    IoScratchLockGuard io_lock;
    u32 read_len = 0u;
    if (!backend.read_file(path, g_db_io_scratch, kPkgDbMaxSerializedBytes, &read_len, backend.ctx))
    {
        return PkgDbIoStatus::BackendReadFailed;
    }
    return DeserializePkgDatabase(g_db_io_scratch, read_len, out_db);
}

const char* PkgDbIoStatusName(PkgDbIoStatus st)
{
    switch (st)
    {
    case PkgDbIoStatus::Ok:
        return "Ok";
    case PkgDbIoStatus::InvalidArgs:
        return "InvalidArgs";
    case PkgDbIoStatus::BufferTooSmall:
        return "BufferTooSmall";
    case PkgDbIoStatus::BackendReadFailed:
        return "BackendReadFailed";
    case PkgDbIoStatus::BackendWriteFailed:
        return "BackendWriteFailed";
    case PkgDbIoStatus::Truncated:
        return "Truncated";
    case PkgDbIoStatus::BadMagic:
        return "BadMagic";
    case PkgDbIoStatus::UnsupportedVersion:
        return "UnsupportedVersion";
    case PkgDbIoStatus::CrcMismatch:
        return "CrcMismatch";
    case PkgDbIoStatus::CorruptPayload:
        return "CorruptPayload";
    default:
        return "Unknown";
    }
}

const char* PkgMgrStatusName(PkgMgrStatus st)
{
    switch (st)
    {
    case PkgMgrStatus::Ok:
        return "Ok";
    case PkgMgrStatus::InvalidArgs:
        return "InvalidArgs";
    case PkgMgrStatus::CapDenied:
        return "CapDenied";
    case PkgMgrStatus::IndexNotVerified:
        return "IndexNotVerified";
    case PkgMgrStatus::DatabaseFull:
        return "DatabaseFull";
    case PkgMgrStatus::NotFound:
        return "NotFound";
    case PkgMgrStatus::AlreadyInstalled:
        return "AlreadyInstalled";
    case PkgMgrStatus::PayloadFetchFailed:
        return "PayloadFetchFailed";
    case PkgMgrStatus::DigestMismatch:
        return "DigestMismatch";
    case PkgMgrStatus::StoreStageFailed:
        return "StoreStageFailed";
    case PkgMgrStatus::StoreCommitFailed:
        return "StoreCommitFailed";
    case PkgMgrStatus::HasDependents:
        return "HasDependents";
    case PkgMgrStatus::Pinned:
        return "Pinned";
    case PkgMgrStatus::PlanFailed:
        return "PlanFailed";
    case PkgMgrStatus::ConflictInstalled:
        return "ConflictInstalled";
    case PkgMgrStatus::DowngradeRejected:
        return "DowngradeRejected";
    case PkgMgrStatus::LabOnly:
        return "LabOnly";
    default:
        return "Unknown";
    }
}

const char* RdpServerStateName(net::rdp::RdpServerState st)
{
    using net::rdp::RdpServerState;
    switch (st)
    {
    case RdpServerState::Disconnected:
        return "Disconnected";
    case RdpServerState::X224Negotiated:
        return "X224Negotiated";
    case RdpServerState::McsConnected:
        return "McsConnected";
    case RdpServerState::ChannelsJoined:
        return "ChannelsJoined";
    case RdpServerState::Active:
        return "Active";
    case RdpServerState::Closed:
        return "Closed";
    default:
        return "Unknown";
    }
}

const char* RdpServerStatusName(net::rdp::RdpServerStatus st)
{
    using net::rdp::RdpServerStatus;
    switch (st)
    {
    case RdpServerStatus::Ok:
        return "Ok";
    case RdpServerStatus::InvalidArgs:
        return "InvalidArgs";
    case RdpServerStatus::InvalidState:
        return "InvalidState";
    case RdpServerStatus::MalformedPdu:
        return "MalformedPdu";
    case RdpServerStatus::BufferTooSmall:
        return "BufferTooSmall";
    case RdpServerStatus::AuthRequired:
        return "AuthRequired";
    case RdpServerStatus::CapDenied:
        return "CapDenied";
    case RdpServerStatus::ChannelMismatch:
        return "ChannelMismatch";
    case RdpServerStatus::SinkRejected:
        return "SinkRejected";
    default:
        return "Unknown";
    }
}

// ===========================================================================
// Global kernel-synchronized bridge implementations
// ===========================================================================

void GlobalPkgRdpOpsInit()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
}

void GlobalPkgRdpOpsReset(const PkgVfsBackendOps* custom_backend, bool seed_default_session)
{
    OpsLockGuard lock;
    ResetGlobalOpsLocked(custom_backend, seed_default_session);
}

security::session::SessionStatus GlobalOpsCreateSession(u32 uid, u32 gid, const char* username, u64 cap_mask,
                                                        u64 cap_ceiling, u32 desktop_id, u32* out_sid)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return security::session::CreateSession(g_ops_session_mgr, uid, gid, username, cap_mask, cap_ceiling, desktop_id,
                                            out_sid);
}

security::session::SessionStatus GlobalOpsSwitchSession(u32 target_sid, bool auth_token_verified)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const auto st = security::session::SwitchToSession(g_ops_session_mgr, target_sid, auth_token_verified);
    (void)g_rdp_session.CheckSessionAccess();
    return st;
}

security::session::SessionStatus GlobalOpsLockActiveSession()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const auto st = security::session::LockActiveSession(g_ops_session_mgr);
    (void)g_rdp_session.CheckSessionAccess();
    return st;
}

security::session::SessionStatus GlobalOpsLowerCapCeiling(u32 sid, u64 new_ceiling)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const auto st = security::session::LowerCapCeiling(g_ops_session_mgr, sid, new_ceiling);
    (void)g_rdp_session.CheckSessionAccess();
    return st;
}

bool GlobalOpsHasActiveCapability(u64 required_caps)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return security::session::HasActiveCapability(g_ops_session_mgr, required_caps);
}

u32 GlobalOpsActiveSessionId()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return security::session::ActiveSessionId(g_ops_session_mgr);
}

u32 GlobalPkgCount()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return CountInstalledPkgs(g_pkg_db);
}

bool GlobalPkgGetInstalledAt(u32 ordinal, InstalledPkg* out_pkg)
{
    if (out_pkg == nullptr)
    {
        return false;
    }
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    u32 seen = 0u;
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (g_pkg_db.entries[i].installed)
        {
            if (seen == ordinal)
            {
                *out_pkg = g_pkg_db.entries[i];
                return true;
            }
            ++seen;
        }
    }
    return false;
}

bool GlobalPkgFind(const char* name, InstalledPkg* out_pkg)
{
    if (name == nullptr || out_pkg == nullptr)
    {
        return false;
    }
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const InstalledPkg* found = FindInstalledPkg(g_pkg_db, name);
    if (found == nullptr)
    {
        return false;
    }
    *out_pkg = *found;
    return true;
}

bool GlobalPkgVerify(const char* name, bool* out_found)
{
    if (out_found != nullptr)
    {
        *out_found = false;
    }
    if (name == nullptr)
    {
        return false;
    }
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const InstalledPkg* found = FindInstalledPkg(g_pkg_db, name);
    if (found == nullptr)
    {
        return false;
    }
    if (out_found != nullptr)
    {
        *out_found = true;
    }
    return VerifyPkgFileInStore(g_pkg_vfs_store, *found);
}

PkgMgrStatus GlobalPkgSetPinned(const char* name, bool pinned)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const InstalledPkg* existing = FindInstalledPkg(g_pkg_db, name);
    const bool prev_pinned = (existing != nullptr) ? existing->pinned : false;
    const PkgMgrStatus st = SetPkgPinned(g_pkg_db, g_ops_session_mgr, name, pinned);
    if (st != PkgMgrStatus::Ok)
    {
        return st;
    }
    if (SavePkgDatabase(g_pkg_db, g_pkg_vfs_store.backend, kPkgInstalledDbPath) != PkgDbIoStatus::Ok)
    {
        (void)SetPkgPinned(g_pkg_db, g_ops_session_mgr, name, prev_pinned);
        return PkgMgrStatus::StoreCommitFailed;
    }
    return PkgMgrStatus::Ok;
}

PkgMgrStatus GlobalPkgRemove(const char* name, bool force_cascade, u32* out_removed, u32* out_orphaned_payloads)
{
    if (out_removed != nullptr)
    {
        *out_removed = 0u;
    }
    if (out_orphaned_payloads != nullptr)
    {
        *out_orphaned_payloads = 0u;
    }
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    // installed.db must never name an erased payload (triage B46). Erasing
    // first and saving after left one behind whenever the cascade stopped at
    // a failed erase (no save at all) or the save failed (the payloads were
    // gone, the on-disk db still named them, memory already disagreed with
    // disk). So: plan the removal on a copy (pins and dependents checked, no
    // store), persist that copy, publish it, and only then erase payloads. A
    // failed save changes nothing; a failed erase leaves a payload no db
    // entry names (an orphan, counted for the caller, overwritten by a later
    // install of that package), never a db entry without its payload.
    g_ops_remove_scratch = g_pkg_db;
    u32 removed = 0u;
    const PkgMgrStatus st =
        RemovePackage(g_ops_remove_scratch, g_ops_session_mgr, name, force_cascade, /*store=*/nullptr, &removed);
    if (st != PkgMgrStatus::Ok)
    {
        return st;
    }
    if (SavePkgDatabase(g_ops_remove_scratch, g_pkg_vfs_store.backend, kPkgInstalledDbPath) != PkgDbIoStatus::Ok)
    {
        return PkgMgrStatus::StoreCommitFailed;
    }
    // RemovePackage only zeroes slots (never compacts), so slot i names the
    // same package in both copies.
    const PkgStoreOps ops = MakePkgStoreOps(&g_pkg_vfs_store);
    u32 orphaned = 0u;
    for (u32 i = 0u; i < kMaxPkgEntries; ++i)
    {
        if (!g_pkg_db.entries[i].installed || g_ops_remove_scratch.entries[i].installed)
        {
            continue;
        }
        if (!ops.erase(g_pkg_db.entries[i].name, ops.ctx))
        {
            ++orphaned;
        }
    }
    g_pkg_db = g_ops_remove_scratch;
    if (out_removed != nullptr)
    {
        *out_removed = removed;
    }
    if (out_orphaned_payloads != nullptr)
    {
        *out_orphaned_payloads = orphaned;
    }
    return PkgMgrStatus::Ok;
}

PkgMgrStatus GlobalPkgInstallFromSignedIndex(const u8* index_data, u32 index_len, const u8 key_id[kPkgIndexKeyIdBytes],
                                             const u8 sig[kPkgIndexSigBytes], const char* target_name,
                                             PkgPayloadProvider provider, void* provider_ctx, u32* out_installed_count)
{
    if (out_installed_count != nullptr)
    {
        *out_installed_count = 0u;
    }
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();

    if (!security::session::HasActiveCapability(g_ops_session_mgr, security::session::kCapPkgInstall))
    {
        return PkgMgrStatus::CapDenied;
    }

    // The trust anchor is the kernel's compiled-in Package-domain release key table, never a
    // caller-supplied key: whoever supplies the index cannot also supply the key that vouches for it.
    if (ParseEd25519SignedPkgIndex(index_data, index_len, key_id, sig, &g_ops_index_scratch) != PkgParseStatus::Ok)
    {
        return PkgMgrStatus::IndexNotVerified;
    }
    if (PkgPlanInstallSingle(g_ops_index_scratch, target_name, &g_ops_plan_scratch) != PkgPlanStatus::Ok)
    {
        return PkgMgrStatus::PlanFailed;
    }

    const PkgStoreOps ops = MakePkgStoreOps(&g_pkg_vfs_store);
    const PkgMgrStatus st = InstallFromPlan(g_pkg_db, g_ops_session_mgr, g_ops_index_scratch, g_ops_plan_scratch,
                                            provider, provider_ctx, &ops);
    if (st != PkgMgrStatus::Ok)
    {
        return st;
    }
    if (SavePkgDatabase(g_pkg_db, g_pkg_vfs_store.backend, kPkgInstalledDbPath) != PkgDbIoStatus::Ok)
    {
        return PkgMgrStatus::StoreCommitFailed;
    }
    if (out_installed_count != nullptr)
    {
        *out_installed_count = g_ops_plan_scratch.count;
    }
    return PkgMgrStatus::Ok;
}

#if defined(DUETOS_LAB_BUILD) && DUETOS_LAB_BUILD
// STUB: demo-seed self-signs with a kernel-embedded HMAC key; lab builds only. A release image
// carries neither this key nor this path; real installs verify the Ed25519 Package key table
// (GlobalPkgInstallFromSignedIndex).
PkgMgrStatus GlobalPkgDemoSeed(u32* out_installed_count)
{
    if (out_installed_count != nullptr)
    {
        *out_installed_count = 0u;
    }
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();

    if (!security::session::HasActiveCapability(g_ops_session_mgr, security::session::kCapPkgInstall))
    {
        return PkgMgrStatus::CapDenied;
    }

    static constexpr u8 kDemoKey[16] = {
        0x44u, 0x55u, 0x45u, 0x54u, 0x50u, 0x4Bu, 0x47u, 0x32u, 0x32u, 0x53u, 0x45u, 0x45u, 0x44u, 0x4Bu, 0x45u, 0x59u,
    };

    char idx_buf[512] = {};
    u32 idx_len = 0u;
    u8 mac[crypto::kSha256DigestBytes] = {};
    if (!BuildDemoSignedIndex(idx_buf, sizeof(idx_buf), &idx_len, kDemoKey, sizeof(kDemoKey), mac))
    {
        return PkgMgrStatus::InvalidArgs;
    }
    if (ParseSignedPkgIndex(reinterpret_cast<const u8*>(idx_buf), idx_len, kDemoKey, sizeof(kDemoKey), mac,
                            &g_ops_index_scratch) != PkgParseStatus::Ok)
    {
        return PkgMgrStatus::IndexNotVerified;
    }
    if (PkgPlanInstallSingle(g_ops_index_scratch, "duet-tools", &g_ops_plan_scratch) != PkgPlanStatus::Ok)
    {
        return PkgMgrStatus::PlanFailed;
    }

    const PkgStoreOps ops = MakePkgStoreOps(&g_pkg_vfs_store);
    const PkgMgrStatus st = InstallFromPlan(g_pkg_db, g_ops_session_mgr, g_ops_index_scratch, g_ops_plan_scratch,
                                            &DemoPayloadProvider, nullptr, &ops);
    if (st != PkgMgrStatus::Ok)
    {
        return st;
    }
    if (SavePkgDatabase(g_pkg_db, g_pkg_vfs_store.backend, kPkgInstalledDbPath) != PkgDbIoStatus::Ok)
    {
        return PkgMgrStatus::StoreCommitFailed;
    }
    if (out_installed_count != nullptr)
    {
        *out_installed_count = g_ops_plan_scratch.count;
    }
    return PkgMgrStatus::Ok;
}
#else
PkgMgrStatus GlobalPkgDemoSeed(u32* out_installed_count)
{
    if (out_installed_count != nullptr)
    {
        *out_installed_count = 0u;
    }
    // Release image: no demo key, no self-signing path.
    return PkgMgrStatus::LabOnly;
}
#endif

PkgDbIoStatus GlobalPkgSaveDb()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return SavePkgDatabase(g_pkg_db, g_pkg_vfs_store.backend, kPkgInstalledDbPath);
}

PkgDbIoStatus GlobalPkgLoadDb()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return LoadPkgDatabase(&g_pkg_db, g_pkg_vfs_store.backend, kPkgInstalledDbPath);
}

RdpStatusSnapshot GlobalRdpStatus()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();

    const net::rdp::RdpServerStatus live_st = g_rdp_session.CheckSessionAccess();
    RdpStatusSnapshot snap{};
    snap.state = g_rdp_session.State();
    snap.suspended = g_rdp_session.IsSuspended();
    snap.desktop_width = g_rdp_session.DesktopWidth();
    snap.desktop_height = g_rdp_session.DesktopHeight();
    snap.pixel_format = g_rdp_session.PixelFormat();
    snap.bound_sid = g_rdp_bound_sid;
    snap.active_sid = security::session::ActiveSessionId(g_ops_session_mgr);
    snap.foreground_sid = security::session::ForegroundSessionId(g_ops_session_mgr);
    snap.live_sessions = security::session::CountLiveSessions(g_ops_session_mgr);
    snap.pdus_processed = g_rdp_session.PdusProcessed();
    snap.tiles_sent = g_rdp_session.TilesSent();
    snap.input_events_forwarded = g_rdp_session.InputEventsForwarded();
    snap.frame_exports_blocked = g_rdp_session.FrameExportsBlocked();
    snap.live_access_status = live_st;
    return snap;
}

net::rdp::RdpServerStatus GlobalRdpInit(u16 width, u16 height, net::rdp::RdpPixelFormat fmt)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const auto st = g_rdp_session.Init(width, height, fmt);
    if (st == net::rdp::RdpServerStatus::Ok)
    {
        g_rdp_bound_sid = security::session::kInvalidSessionId;
    }
    return st;
}

net::rdp::RdpServerStatus GlobalRdpBind(u32 sid, bool auth_verified)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const auto st = g_rdp_session.BindSession(&g_ops_session_mgr, sid, auth_verified);
    if (st == net::rdp::RdpServerStatus::Ok)
    {
        g_rdp_bound_sid = sid;
    }
    else if (st != net::rdp::RdpServerStatus::InvalidState)
    {
        g_rdp_bound_sid = security::session::kInvalidSessionId;
    }
    return st;
}

net::rdp::RdpServerStatus GlobalRdpLock()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    const auto lock_st = security::session::LockActiveSession(g_ops_session_mgr);
    (void)g_rdp_session.CheckSessionAccess();
    if (lock_st == security::session::SessionStatus::Ok)
    {
        return net::rdp::RdpServerStatus::Ok;
    }
    if (lock_st == security::session::SessionStatus::NotFound)
    {
        return net::rdp::RdpServerStatus::AuthRequired;
    }
    return net::rdp::RdpServerStatus::InvalidState;
}

net::rdp::RdpServerStatus GlobalRdpUnlock(u32 sid, bool auth_verified)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    if (!auth_verified)
    {
        return net::rdp::RdpServerStatus::AuthRequired;
    }
    const u32 target =
        (sid != security::session::kInvalidSessionId) ? sid : security::session::ForegroundSessionId(g_ops_session_mgr);
    if (target == security::session::kInvalidSessionId)
    {
        return net::rdp::RdpServerStatus::AuthRequired;
    }
    const auto sw_st = security::session::SwitchToSession(g_ops_session_mgr, target, /*auth_token_verified=*/true);
    (void)g_rdp_session.CheckSessionAccess();
    if (sw_st == security::session::SessionStatus::Ok)
    {
        return net::rdp::RdpServerStatus::Ok;
    }
    if (sw_st == security::session::SessionStatus::NotFound || sw_st == security::session::SessionStatus::AuthRequired)
    {
        return net::rdp::RdpServerStatus::AuthRequired;
    }
    return net::rdp::RdpServerStatus::InvalidState;
}

void GlobalRdpClose()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    g_rdp_session.Close();
    g_rdp_bound_sid = security::session::kInvalidSessionId;
}

net::rdp::RdpServerStatus GlobalRdpCheckAccess()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return g_rdp_session.CheckSessionAccess();
}

net::rdp::RdpServerStatus GlobalRdpProcessPdu(const u8* in_pdu, usize in_len, u8* out_resp, usize out_cap,
                                              usize* out_len)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return g_rdp_session.ProcessClientPdu(in_pdu, in_len, out_resp, out_cap, out_len);
}

net::rdp::RdpServerStatus GlobalRdpActivate()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return g_rdp_session.Activate();
}

void GlobalRdpTransportBegin()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    g_rdp_session.SetPlainTransportOnly(true);
    g_rdp_session.ResetTransport();
}

void GlobalRdpSetInputSink(net::rdp::RdpInputSink sink, void* ctx)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    g_rdp_session.SetInputSink(sink, ctx);
}

net::rdp::RdpServerState GlobalRdpState()
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return g_rdp_session.State();
}

net::rdp::RdpServerStatus GlobalRdpScanTiles(u8* prev_fb, const u8* curr_fb, u16 fb_w, u16 fb_h, u32 fb_stride_bytes,
                                             net::rdp::RdpTileSink sink, void* sink_ctx)
{
    OpsLockGuard lock;
    EnsureGlobalOpsInitLocked();
    return g_rdp_session.ScanAndEncodeDirtyTiles(prev_fb, curr_fb, fb_w, fb_h, fb_stride_bytes,
                                                 net::rdp::kRdpDefaultTileDim, /*use_rle=*/true, sink, sink_ctx);
}

void PkgRdpOpsSelfTest()
{
    if (!SelfTestPkgVfsAndDb())
    {
        arch::SerialWrite("[pkg-rdp-ops-selftest] FAIL (pkg-vfs-db)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2207u);
        return;
    }
    if (!SelfTestGlobalRdpBridge())
    {
        arch::SerialWrite("[pkg-rdp-ops-selftest] FAIL (rdp-bridge)\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2207u);
        return;
    }
    arch::SerialWrite("[pkg-rdp-ops-selftest] PASS (vfs-store,db-crc32,rollback,rdp-bridge)\n");
}

} // namespace duetos::fs::pkg

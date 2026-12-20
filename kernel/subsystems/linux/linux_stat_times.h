#pragma once

/*
 * DuetOS -- Linux ABI: file timestamps (st_atim / st_mtim / st_ctim).
 *
 * WHAT
 *   Header-only helpers that connect the Linux stat family, utimensat /
 *   utimes / utime, and the file-modifying syscalls to the kernel's one
 *   timestamp store, fs::file_times (fs/file_times.h). The pure parts
 *   (FILETIME <-> timespec, stat-buffer time fields, utimensat request
 *   resolution) touch no kernel state; the store helpers go through
 *   fs::file_times, whose table is spinlock-guarded.
 *
 * KEYING
 *   A row is keyed {kKindLinuxPath, root identity, canonical Linux path}.
 *   The canonical path is the root-jailed string the open / stat path
 *   already resolved (preserved on open descriptors in LinuxFd::times_path
 *   when LinuxFd::path stores a backend-relative string such as a FAT32 leaf).
 *   The root identity (LinuxFileTimesRootId) hashes Process::root or, for a
 *   custom VFS root, Process::root_node's backing identity under
 *   Process::vfs_root_lock — never PID — so parent and forked child sharing a
 *   custom root share one timestamp namespace while distinct roots stay
 *   isolated.
 *   GAP: hard links keep one row per name, open descriptors retain their
 *   open-time canonical path across rename, and a file reached through two
 *   roots keeps one row per root -- revisit when a backend object key can
 *   be built from a canonical Linux path (see fs/file_times.h kKindLinuxPath).
 *
 * ROW FIELDS (kKindLinuxPath rows)
 *   creation    = ctime (set to "now" on every store, write and create)
 *   last_access = atime
 *   last_write  = mtime
 *
 * Thread affinity: any task context; no allocation, no blocking.
 */

#include "fs/file_times.h"
#include "proc/process.h"
#include "subsystems/linux/syscall_internal.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

inline constexpr u64 kLinuxFiletimeUnixDeltaSec = 11644473600ULL; // 1601-01-01 -> 1970-01-01
inline constexpr u64 kLinuxFiletimeTicksPerSec = 10000000ULL;     // 100 ns ticks
inline constexpr i64 kLinuxUtimeNow = (i64{1} << 30) - 1;
inline constexpr i64 kLinuxUtimeOmit = (i64{1} << 30) - 2;

// Byte offsets of the three timespecs in the 144-byte x86_64 struct stat.
inline constexpr u32 kLinuxStatAtimeOff = 72;
inline constexpr u32 kLinuxStatMtimeOff = 88;
inline constexpr u32 kLinuxStatCtimeOff = 104;

// Unix-epoch nanoseconds -> FILETIME (100 ns ticks since 1601). Saturates.
inline u64 LinuxUnixNsToFiletime(u64 unix_ns)
{
    const u64 sec = unix_ns / 1000000000ULL;
    const u64 ticks = (unix_ns % 1000000000ULL) / 100ULL;
    const u64 max_sec = (~0ULL / kLinuxFiletimeTicksPerSec) - kLinuxFiletimeUnixDeltaSec - 1;
    if (sec >= max_sec)
        return ~0ULL - 1;
    return (sec + kLinuxFiletimeUnixDeltaSec) * kLinuxFiletimeTicksPerSec + ticks;
}

// Current CLOCK_REALTIME as a FILETIME: the one "now" every timestamp stamped
// by the Linux ABI uses (vDSO-coherent, see LinuxRealtimeVdsoNowNs).
inline u64 LinuxNowFiletime()
{
    return LinuxUnixNsToFiletime(LinuxRealtimeVdsoNowNs());
}

// (sec, nsec) since the Unix epoch -> FILETIME. A time before 1601 clamps to
// 1 (the smallest non-sentinel value: 0 means "unchanged" to file_times::Set),
// one past the u64 range saturates. nsec must already be in [0, 1e9).
// Uses pure unsigned arithmetic after negative handling so sec = INT64_MAX /
// INT64_MIN never invokes signed integer overflow UB.
inline u64 LinuxTimespecToFiletime(i64 sec, i64 nsec)
{
    constexpr i64 kMinSec = -static_cast<i64>(kLinuxFiletimeUnixDeltaSec);
    if (sec < kMinSec)
        return 1;
    u64 whole = 0;
    if (sec >= 0)
    {
        const u64 pos = static_cast<u64>(sec);
        if (pos > (~0ULL - kLinuxFiletimeUnixDeltaSec))
            return ~0ULL - 1;
        whole = pos + kLinuxFiletimeUnixDeltaSec;
    }
    else
    {
        // Avoids negating INT64_MIN (already filtered by sec < kMinSec, and
        // -(sec + 1) is guaranteed in [0, kLinuxFiletimeUnixDeltaSec - 1]).
        whole = kLinuxFiletimeUnixDeltaSec - static_cast<u64>(-(sec + 1)) - 1ULL;
    }
    constexpr u64 kMaxFiletime = ~0ULL - 1ULL;
    if (whole > kMaxFiletime / kLinuxFiletimeTicksPerSec)
        return kMaxFiletime;
    const u64 base_ft = whole * kLinuxFiletimeTicksPerSec;
    const u64 ticks = static_cast<u64>(nsec) / 100ULL;
    if (ticks > kMaxFiletime - base_ft)
        return kMaxFiletime;
    const u64 ft = base_ft + ticks;
    return ft == 0 ? 1 : ft;
}

// FILETIME -> (sec, nsec) since the Unix epoch. 0 (no time known) reads as
// 0 / 0; representable pre-1970 FILETIMEs (1601..1969) convert to normalized
// negative seconds with nonnegative nanoseconds in [0, 1e9).
inline void LinuxFiletimeToTimespec(u64 ft, i64* sec, i64* nsec)
{
    if (ft == 0)
    {
        *sec = 0;
        *nsec = 0;
        return;
    }
    const u64 unix_start = kLinuxFiletimeUnixDeltaSec * kLinuxFiletimeTicksPerSec;
    if (ft >= unix_start)
    {
        const u64 since = ft - unix_start;
        *sec = static_cast<i64>(since / kLinuxFiletimeTicksPerSec);
        *nsec = static_cast<i64>((since % kLinuxFiletimeTicksPerSec) * 100ULL);
        return;
    }
    const u64 before = unix_start - ft;
    const u64 whole_back = before / kLinuxFiletimeTicksPerSec;
    const u64 rem_ticks = before % kLinuxFiletimeTicksPerSec;
    if (rem_ticks == 0)
    {
        *sec = -static_cast<i64>(whole_back);
        *nsec = 0;
    }
    else
    {
        *sec = -static_cast<i64>(whole_back + 1ULL);
        *nsec = static_cast<i64>((kLinuxFiletimeTicksPerSec - rem_ticks) * 100ULL);
    }
}

inline void LinuxStatPutI64(u8* st, u32 off, i64 v)
{
    const u64 u = static_cast<u64>(v);
    for (u32 i = 0; i < 8; ++i)
        st[off + i] = static_cast<u8>(u >> (i * 8));
}

inline i64 LinuxStatGetI64(const u8* st, u32 off)
{
    u64 u = 0;
    for (u32 i = 0; i < 8; ++i)
        u |= static_cast<u64>(st[off + i]) << (i * 8);
    return static_cast<i64>(u);
}

inline void LinuxStatPutFiletime(u8* st, u32 off, u64 ft)
{
    i64 sec = 0;
    i64 nsec = 0;
    LinuxFiletimeToTimespec(ft, &sec, &nsec);
    LinuxStatPutI64(st, off, sec);
    LinuxStatPutI64(st, off + 8, nsec);
}

inline u64 LinuxStatGetFiletime(const u8* st, u32 off)
{
    const i64 sec = LinuxStatGetI64(st, off);
    const i64 nsec = LinuxStatGetI64(st, off + 8);
    if (sec == 0 && nsec == 0)
        return 0;
    return LinuxTimespecToFiletime(sec, nsec);
}

// Write atime / mtime / ctime (row last_access / last_write / creation).
inline void LinuxStatPutTimes(u8* st, const fs::file_times::FileTimes& t)
{
    LinuxStatPutFiletime(st, kLinuxStatAtimeOff, t.last_access);
    LinuxStatPutFiletime(st, kLinuxStatMtimeOff, t.last_write);
    LinuxStatPutFiletime(st, kLinuxStatCtimeOff, t.creation);
}

// Read the stat buffer's current times (the untimed fill's FAT write time,
// or zeros) as the base a fresh row starts from.
inline fs::file_times::FileTimes LinuxStatGetTimes(const u8* st)
{
    fs::file_times::FileTimes t{};
    t.last_access = LinuxStatGetFiletime(st, kLinuxStatAtimeOff);
    t.last_write = LinuxStatGetFiletime(st, kLinuxStatMtimeOff);
    t.creation = LinuxStatGetFiletime(st, kLinuxStatCtimeOff);
    return t;
}

// What a utimensat / utimes / utime call asks for, resolved against "now".
struct LinuxUtimeRequest
{
    bool set_atime;
    bool set_mtime;
    u64 atime_ft;
    u64 mtime_ft;
};

// utimensat's times: `have_times` false is the NULL array ("now" for both).
// Otherwise ts is {atime.sec, atime.nsec, mtime.sec, mtime.nsec}; a tv_nsec
// of UTIME_NOW is `now_ft`, UTIME_OMIT leaves the time alone, anything
// outside [0, 1e9) is invalid. False means EINVAL.
inline bool LinuxUtimeRequestFromTimespec(bool have_times, const i64 ts[4], u64 now_ft, LinuxUtimeRequest* out)
{
    *out = LinuxUtimeRequest{true, true, now_ft, now_ft};
    if (!have_times)
        return true;
    for (u32 i = 0; i < 2; ++i)
    {
        const i64 sec = ts[i * 2];
        const i64 nsec = ts[i * 2 + 1];
        bool set = true;
        u64 ft = now_ft;
        if (nsec == kLinuxUtimeOmit)
        {
            set = false;
        }
        else if (nsec != kLinuxUtimeNow)
        {
            if (nsec < 0 || nsec >= 1000000000)
                return false;
            ft = LinuxTimespecToFiletime(sec, nsec);
        }
        if (i == 0)
        {
            out->set_atime = set;
            out->atime_ft = ft;
        }
        else
        {
            out->set_mtime = set;
            out->mtime_ft = ft;
        }
    }
    return true;
}

// utimes / futimesat: tv is {atime.sec, atime.usec, mtime.sec, mtime.usec};
// tv_usec outside [0, 1e6) is invalid (False -> EINVAL).
inline bool LinuxUtimeRequestFromTimeval(bool have_times, const i64 tv[4], u64 now_ft, LinuxUtimeRequest* out)
{
    *out = LinuxUtimeRequest{true, true, now_ft, now_ft};
    if (!have_times)
        return true;
    if (tv[1] < 0 || tv[1] >= 1000000 || tv[3] < 0 || tv[3] >= 1000000)
        return false;
    out->atime_ft = LinuxTimespecToFiletime(tv[0], tv[1] * 1000);
    out->mtime_ft = LinuxTimespecToFiletime(tv[2], tv[3] * 1000);
    return true;
}

// utime(path, struct utimbuf*): {actime, modtime} whole seconds; NULL is now.
inline LinuxUtimeRequest LinuxUtimeRequestFromUtimbuf(bool have_times, const i64 buf[2], u64 now_ft)
{
    LinuxUtimeRequest r{true, true, now_ft, now_ft};
    if (have_times)
    {
        r.atime_ft = LinuxTimespecToFiletime(buf[0], 0);
        r.mtime_ft = LinuxTimespecToFiletime(buf[1], 0);
    }
    return r;
}

// Root identity folded into the key's `volume`. Synchronized under
// `p->vfs_root_lock` and derived from the root object's backing identity (not
// PID), so parent and forked child sharing a custom VFS root share the same
// timestamp namespace while distinct custom roots stay isolated.
inline u32 LinuxFileTimesRootId(const core::Process* p)
{
    u64 h = 0xCBF29CE484222325ULL;
    auto mix = [&](u64 val)
    {
        h ^= val;
        h *= 0x100000001B3ULL;
    };
    const sync::IrqFlags flags = sync::SpinLockAcquire(p->vfs_root_lock);
    const bool custom = p->has_custom_vfs_root;
    const fs::RamfsNode* ramfs_root = p->root;
    const fs::VfsNode node = p->root_node;
    sync::SpinLockRelease(p->vfs_root_lock, flags);

    if (!custom)
    {
        mix(0x1ULL);
        mix(static_cast<u64>(reinterpret_cast<uptr>(ramfs_root)));
    }
    else
    {
        mix(0x2ULL);
        mix(static_cast<u64>(node.backend));
        switch (node.backend)
        {
        case fs::VfsBackend::Ramfs:
            mix(static_cast<u64>(reinterpret_cast<uptr>(node.ramfs)));
            break;
        case fs::VfsBackend::Fat32:
            mix(node.fat32_volume_idx);
            mix(node.fat32_entry.first_cluster);
            break;
        case fs::VfsBackend::DuetFs:
            mix(node.duetfs_block_handle);
            mix(node.duetfs_node_id);
            break;
        case fs::VfsBackend::RamVol:
            for (u32 i = 0; i < sizeof(node.ramvol_path) && node.ramvol_path[i] != '\0'; ++i)
                mix(static_cast<u8>(node.ramvol_path[i]));
            break;
        case fs::VfsBackend::Ext4:
            mix(node.ext4_block_handle);
            mix(node.ext4_inode);
            break;
        case fs::VfsBackend::Ntfs:
            mix(node.ntfs_block_handle);
            mix(node.ntfs_mft_reference);
            mix(node.ntfs_sequence);
            break;
        case fs::VfsBackend::Exfat:
            mix(node.exfat_volume_idx);
            mix(node.exfat_entry.first_cluster);
            for (u32 i = 0; i < sizeof(node.backend_path) && node.backend_path[i] != '\0'; ++i)
                mix(static_cast<u8>(node.backend_path[i]));
            break;
        case fs::VfsBackend::Smb2:
            mix(node.smb2_mount_handle);
            for (u32 i = 0; i < sizeof(node.backend_path) && node.backend_path[i] != '\0'; ++i)
                mix(static_cast<u8>(node.backend_path[i]));
            break;
        case fs::VfsBackend::Nfs3:
            mix(node.nfs_mount_handle);
            for (u32 i = 0; i < sizeof(node.backend_path) && node.backend_path[i] != '\0'; ++i)
                mix(static_cast<u8>(node.backend_path[i]));
            break;
        default:
            for (u32 i = 0; i < sizeof(node.backend_path) && node.backend_path[i] != '\0'; ++i)
                mix(static_cast<u8>(node.backend_path[i]));
            break;
        }
    }
    return static_cast<u32>(h ^ (h >> 32));
}

// Canonical root-jailed Linux timestamp key path for an open Linux fd.
// Prefers `times_path` (populated by open on backends whose `path` holds a
// volume-relative or backend-translated string like FAT32 or custom-root
// RamVol) and falls back to `path` when `path` is already canonical.
inline const char* LinuxFdTimesPath(const core::Process::LinuxFd& snap)
{
    if (snap.times_path[0] == '/')
        return snap.times_path;
    if (snap.path[0] == '/')
        return snap.path;
    return nullptr;
}

// Build the row key for canonical path `canon` seen from `p`. False for a
// null process, a relative or empty path, or one too long for a row.
inline bool LinuxFileTimesKey(const core::Process* p, const char* canon, fs::file_times::FileTimesKey* out)
{
    if (p == nullptr || canon == nullptr || canon[0] != '/')
        return false;
    out->kind = fs::file_times::kKindLinuxPath;
    out->volume = LinuxFileTimesRootId(p);
    out->id = 0;
    u32 i = 0;
    for (; canon[i] != '\0'; ++i)
    {
        if (i + 1 >= fs::file_times::kFileTimesPathCap)
            return false;
        out->path[i] = canon[i];
    }
    for (u32 j = i; j < fs::file_times::kFileTimesPathCap; ++j)
        out->path[j] = '\0';
    return true;
}

// Overlay the stored times for `canon` onto a filled stat buffer. True when
// a row existed.
inline bool LinuxFileTimesApplyToStat(const core::Process* p, const char* canon, u8* st)
{
    fs::file_times::FileTimesKey key;
    fs::file_times::FileTimes t{};
    if (!LinuxFileTimesKey(p, canon, &key) || !fs::file_times::Get(key, &t))
        return false;
    LinuxStatPutTimes(st, t);
    return true;
}

// utimensat & co: store the requested times; ctime becomes `now_ft`. `base`
// seeds a new row (the untimed stat's times) so an omitted time keeps its
// current value. False when the path cannot be keyed.
inline bool LinuxFileTimesStoreRequest(const core::Process* p, const char* canon, const LinuxUtimeRequest& req,
                                       u64 now_ft, const fs::file_times::FileTimes& base)
{
    fs::file_times::FileTimesKey key;
    if (!LinuxFileTimesKey(p, canon, &key))
        return false;
    fs::file_times::FileTimes in{};
    in.creation = now_ft != 0 ? now_ft : fs::file_times::kKeep;
    in.last_access = req.set_atime ? req.atime_ft : fs::file_times::kKeep;
    in.last_write = req.set_mtime ? req.mtime_ft : fs::file_times::kKeep;
    return fs::file_times::Set(key, in, base);
}

// A successful content change (write, truncate, O_TRUNC): mtime and ctime
// become `now_ft`, preserving existing atime; a new row starts with every time
// at `now_ft`.
inline void LinuxFileTimesNoteWrite(const core::Process* p, const char* canon, u64 now_ft)
{
    fs::file_times::FileTimesKey key;
    if (now_ft == 0 || !LinuxFileTimesKey(p, canon, &key))
        return;
    const fs::file_times::FileTimes base{now_ft, now_ft, now_ft};
    (void)fs::file_times::Set(key, fs::file_times::FileTimes{now_ft, fs::file_times::kKeep, now_ft}, base);
}

// A successful metadata change (chmod / fchmod): ctime becomes `now_ft`,
// preserving existing atime and mtime (seeded from `base` if no row exists).
inline void LinuxFileTimesNoteCtime(const core::Process* p, const char* canon, u64 now_ft,
                                    const fs::file_times::FileTimes& base)
{
    fs::file_times::FileTimesKey key;
    if (now_ft == 0 || !LinuxFileTimesKey(p, canon, &key))
        return;
    (void)fs::file_times::Set(key, fs::file_times::FileTimes{now_ft, fs::file_times::kKeep, fs::file_times::kKeep},
                              base);
}

// The path was removed (unlink / rmdir): drop its row.
inline void LinuxFileTimesForget(const core::Process* p, const char* canon)
{
    fs::file_times::FileTimesKey key;
    if (LinuxFileTimesKey(p, canon, &key))
        fs::file_times::Forget(key);
}

// open(O_CREAT), mkdir, mknod, or symlink created a new entry: atomically
// replace any stale row with atime / mtime / ctime = now under one lock hold.
inline void LinuxFileTimesNoteCreate(const core::Process* p, const char* canon, u64 now_ft)
{
    fs::file_times::FileTimesKey key;
    if (now_ft == 0 || !LinuxFileTimesKey(p, canon, &key))
        return;
    const fs::file_times::FileTimes all{now_ft, now_ft, now_ft};
    (void)fs::file_times::Replace(key, all);
}

// rename: atomically move (or exchange under RENAME_EXCHANGE) the rows under
// one table lock hold; ctime of the moved object becomes `now_ft`.
inline void LinuxFileTimesRename(const core::Process* p, const char* from, const char* to, bool exchange, u64 now_ft)
{
    fs::file_times::FileTimesKey from_key;
    fs::file_times::FileTimesKey to_key;
    if (!LinuxFileTimesKey(p, from, &from_key) || !LinuxFileTimesKey(p, to, &to_key))
        return;
    fs::file_times::Rename(from_key, to_key, exchange, now_ft);
}

} // namespace duetos::subsystems::linux::internal

/*
 * Linux inotify(7) v0 engine. Sibling TU of syscall.cpp.
 *
 * Wired in:
 *   - syscall.cpp dispatch table flips the inotify_init / init1 /
 *     add_watch / rm_watch calls to InotifyInit / InotifyInit1 /
 *     DoInotifyAddWatch / DoInotifyRmWatch in this TU.
 *   - syscall_io.cpp's DoRead state==10 arm calls InotifyRead.
 *   - syscall_file.cpp's DoClose state==10 arm calls InotifyRelease.
 *   - syscall_clone.cpp's DoFork state==10 arm calls InotifyRetain.
 *   - FS-mutation paths publish canonical `fs::FsWatchMask` events via
 *     `duetos::fs::FsWatchPublish`; `InotifyFsWatchInit` registers
 *     `InotifyPublish` as a sink to translate and fan them out to
 *     Linux inotify and fanotify subscribers.
 */

#include "subsystems/linux/inotify.h"
#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/syscall_internal.h"

#include "arch/x86_64/serial.h"
#include "fs/fs_watch.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "util/nospec.h"

namespace duetos::subsystems::linux::internal
{

void LinuxPollEventWake();

namespace
{

constexpr u32 kInotifyPoolCap = 8;
constexpr u32 kInotifyPerProcessCap = 4;
constexpr u32 kInotifyWatchCap = 16;
constexpr u32 kInotifyRingCap = 32;
constexpr u32 kInotifyPathCap = 64;
// Watch keys are backend paths (VfsBackendTarget::backend_path, 256 bytes):
// a deep jail prefix plus the watched path must fit without truncation.
constexpr u32 kInotifyWatchPathCap = 256;

// struct inotify_event — Linux-stable layout. Header is 16 bytes;
// name follows (NUL-terminated, padded to 4-byte multiple).
struct InotifyEvent
{
    i32 wd;
    u32 mask;
    u32 cookie;
    u32 name_len; // bytes including NUL + padding
    char name[kInotifyPathCap];
};

// The watch key is (`volume`, `path`) in the publishers' namespace: the
// backend and backend path the caller's own open() would reach
// (VfsMapPathForProcess), never the raw string the caller passed. Backend
// paths are volume-relative for FAT32 / DuetFS / NTFS ("/x" exists on every
// volume, and a mount-root watch is keyed "/"), so an event only matches a
// watch on the same volume. `matchable` is false when the path lies in the
// immutable embedded ramfs, which publishes no events: such a watch must
// never match, because its namespace-relative spelling ("/tmp" inside a
// sandbox root) can collide with a global backend path.
struct InotifyWatch
{
    bool in_use;
    bool matchable;
    u8 _pad[2];
    i32 wd;
    u32 mask;
    fs::FsWatchVolume volume;
    char path[kInotifyWatchPathCap];
};

struct InotifyInstance
{
    bool in_use;
    bool closing;
    u8 _pad[2];
    u32 refs;
    u32 pins;
    i32 next_wd;
    u32 _pad2;
    u64 owner_pid;
    InotifyWatch watches[kInotifyWatchCap];
    InotifyEvent ring[kInotifyRingCap];
    u32 head;
    u32 tail;
    u32 count;
    u32 _pad3;
    u64 generation;
    u64 read_sequence;
    sched::WaitQueue read_wq;
};

InotifyInstance g_inotify_pool[kInotifyPoolCap];
constinit sync::SpinLock g_inotify_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

struct InotifyPin
{
    u32 idx;
    u64 generation;
    InotifyInstance* instance;

    explicit InotifyPin(u32 value, u64 expected_generation = 0) : idx(value), generation(0), instance(nullptr)
    {
        if (value >= kInotifyPoolCap)
            return;
        sync::SpinLockGuard guard(g_inotify_lock);
        InotifyInstance& inst = g_inotify_pool[value];
        if (inst.in_use && !inst.closing && inst.pins != ~0U &&
            (expected_generation == 0 || inst.generation == expected_generation))
        {
            ++inst.pins;
            generation = inst.generation;
            instance = &inst;
        }
    }

    ~InotifyPin()
    {
        if (instance == nullptr)
            return;
        sync::SpinLockGuard guard(g_inotify_lock);
        InotifyInstance& inst = g_inotify_pool[idx];
        if (inst.pins > 0)
            --inst.pins;
        if (inst.pins == 0 && inst.refs == 0)
        {
            inst.in_use = false;
            inst.closing = false;
            inst.owner_pid = 0;
            inst.count = 0;
            inst.head = 0;
            inst.tail = 0;
        }
    }

    explicit operator bool() const { return instance != nullptr; }
};

bool PathEqual(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

void AdvanceReadSequenceLocked(InotifyInstance& inst)
{
    const u64 previous = __atomic_load_n(&inst.read_sequence, __ATOMIC_RELAXED);
    if (previous != ~u64{0})
        __atomic_store_n(&inst.read_sequence, previous + 1, __ATOMIC_RELEASE);
}

sched::WaitQueueBlockResult WaitForReadSequence(InotifyInstance& inst, u64 observed_sequence)
{
    if (observed_sequence == ~u64{0})
        return sched::WaitQueueBlockTimeoutCancellable(&inst.read_wq, 1);
    return sched::WaitQueueBlockIfSequenceUnchangedCancellable(&inst.read_wq, &inst.read_sequence, observed_sequence);
}

void WakeReadWaiters(InotifyInstance& inst)
{
    // WaitQueueWakeAll acquires g_sched_lock with IRQ-save internally and
    // restores the caller's RFLAGS.IF on release.
    sched::WaitQueueWakeAll(&inst.read_wq);
}

template <u32 N> void CopyPath(const char* src, char (&dst)[N])
{
    u32 i = 0;
    for (; i < N - 1 && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

bool PathHasParentTraversal(const char* path)
{
    if (path == nullptr)
        return true;
    for (u32 i = 0; path[i] != '\0'; ++i)
    {
        if (path[i] == '.' && path[i + 1] == '.')
        {
            const bool start_ok = (i == 0 || path[i - 1] == '/');
            const bool end_ok = (path[i + 2] == '\0' || path[i + 2] == '/');
            if (start_ok && end_ok)
                return true;
        }
    }
    return false;
}

// Resolve an inotify_add_watch path exactly the way the caller's open()
// does (syscall_file.cpp DoOpenat): canonicalize against its cwd and
// expand symlinks inside its namespace root (CopyAndCanonicalizeLinuxPath),
// then map through its root / visible mounts (VfsMapPathForProcess). The
// result is the backend path FS-mutation publishers emit, so a sandboxed
// watcher of "/tmp" is keyed on its own jail's backend path and no longer
// matches global "/tmp/..." events. IN_DONT_FOLLOW keeps a final symlink
// unexpanded, as on Linux. As on Linux the watched path must exist
// (-ENOENT otherwise). Returns 0 or a negative Linux errno.
i64 ResolveWatchPath(core::Process* p, u64 user_path, u32 mask, char (&out)[kInotifyWatchPathCap],
                     fs::FsWatchVolume* out_volume, bool* out_matchable)
{
    constexpr u32 kInDontFollow = 0x02000000;
    out[0] = '\0';
    *out_volume = fs::FsWatchVolume{fs::kFsWatchBackendUnknown, 0};
    *out_matchable = false;
    char canon[256];
    const i64 rc = CopyAndCanonicalizeLinuxPath(p, user_path, canon, (mask & kInDontFollow) == 0);
    if (rc < 0)
        return rc;
    fs::VfsBackendTarget target{};
    if (!fs::VfsMapPathForProcess(p, canon, sizeof(canon), &target))
        return kENOENT;
    if (!fs::VfsNodeIsValid(fs::VfsResolveForProcess(p, canon, sizeof(canon))))
        return kENOENT;
    u32 len = 0;
    while (len < sizeof(target.backend_path) && target.backend_path[len] != '\0')
        ++len;
    if (len == 0 || len >= sizeof(target.backend_path))
        return kEINVAL;
    static_assert(sizeof(target.backend_path) <= kInotifyWatchPathCap, "watch key must hold any backend path");
    CopyPath(target.backend_path, out);
    *out_volume = fs::FsWatchVolume{static_cast<u32>(target.backend), target.handle};
    *out_matchable = (target.backend != fs::VfsBackend::Ramfs && target.backend != fs::VfsBackend::Invalid);
    return 0;
}

i32 InotifyAlloc(u64 owner_pid)
{
    bool quota_exceeded = false;
    {
        sync::SpinLockGuard guard(g_inotify_lock);
        u32 owned = 0;
        for (u32 i = 0; i < kInotifyPoolCap; ++i)
        {
            if (g_inotify_pool[i].in_use && !g_inotify_pool[i].closing && g_inotify_pool[i].owner_pid == owner_pid)
                ++owned;
        }
        if (owned >= kInotifyPerProcessCap)
        {
            quota_exceeded = true;
        }
        else
        {
            for (u32 i = 0; i < kInotifyPoolCap; ++i)
            {
                if (!g_inotify_pool[i].in_use && g_inotify_pool[i].generation != ~u64{0})
                {
                    InotifyInstance& inst = g_inotify_pool[i];
                    ++inst.generation;
                    AdvanceReadSequenceLocked(inst);
                    inst.in_use = true;
                    inst.closing = false;
                    inst.refs = 1;
                    inst.pins = 0;
                    inst.next_wd = 1;
                    inst.owner_pid = owner_pid;
                    for (u32 w = 0; w < kInotifyWatchCap; ++w)
                        inst.watches[w].in_use = false;
                    inst.head = 0;
                    inst.tail = 0;
                    inst.count = 0;
                    return static_cast<i32>(i);
                }
            }
        }
    }
    // Emit outside g_inotify_lock so klog never nests underneath a subsystem
    // spinlock.
    if (!quota_exceeded)
        KLOG_ONCE_WARN("subsystems/linux/inotify", "instance pool exhausted");
    return -1;
}

// Caller holds g_inotify_lock. `with_name` is true when the watch is
// on the parent directory of `path` (Linux reports the child's leaf
// name) and false when the watch is on `path` itself (len 0, no name).
//
// Overflow follows Linux fsnotify_add_event(): ordinary events may use
// kInotifyRingCap - 1 slots; the first event that finds them full is
// replaced by a single IN_Q_OVERFLOW event (wd -1, no name) in the
// reserved last slot, and events arriving while that marker is still
// queued are dropped. Queued events are never discarded, so a reader
// always learns that it lost events.
void RingPushLocked(InotifyInstance& inst, i32 wd, u32 mask, const char* path, bool with_name, u32 cookie)
{
    // Linux fsnotify merges an event identical to the newest unread one (same
    // wd, mask, cookie and name). Without it a burst of IN_MODIFY writes would
    // fill the ring and push every later IN_CREATE / IN_MOVED_* / IN_DELETE
    // into overflow, hiding which file changed. The overflow marker has wd -1,
    // so it never equals a real event.
    if (inst.count > 0)
    {
        const InotifyEvent& last = inst.ring[(inst.head + kInotifyRingCap - 1) % kInotifyRingCap];
        if (last.wd == wd && last.mask == mask && last.cookie == cookie)
        {
            const char* leaf = path;
            for (const char* p = path; *p != '\0'; ++p)
                if (*p == '/')
                    leaf = p + 1;
            if (!with_name)
                leaf = "";
            u32 i = 0;
            while (i < kInotifyPathCap - 1 && leaf[i] != '\0' && leaf[i] == last.name[i])
                ++i;
            // Stored names are the leaf truncated to kInotifyPathCap - 1.
            const bool same_name = (i == kInotifyPathCap - 1 || leaf[i] == '\0') && last.name[i] == '\0';
            if (same_name)
                return;
        }
    }
    if (inst.count >= kInotifyRingCap)
        return; // IN_Q_OVERFLOW already occupies the reserved slot.
    const bool overflow = inst.count == kInotifyRingCap - 1;
    InotifyEvent& e = inst.ring[inst.head];
    e.wd = overflow ? -1 : wd;
    e.mask = overflow ? kInQOverflow : mask;
    e.cookie = overflow ? 0 : cookie;
    for (u32 j = 0; j < kInotifyPathCap; ++j)
        e.name[j] = '\0';
    e.name_len = 0;
    if (!overflow && with_name)
    {
        // name = leaf component of `path` (everything after the last '/').
        const char* leaf = path;
        for (const char* p = path; *p != '\0'; ++p)
            if (*p == '/')
                leaf = p + 1;
        u32 i = 0;
        for (; i < kInotifyPathCap - 1 && leaf[i] != '\0'; ++i)
            e.name[i] = leaf[i];
        e.name[i] = '\0';
        // Linux pads name_len up to a 4-byte multiple including NUL.
        u32 nlen = i + 1;
        nlen = (nlen + 3) & ~3u;
        if (nlen > kInotifyPathCap)
            nlen = kInotifyPathCap;
        e.name_len = nlen;
    }
    inst.head = (inst.head + 1) % kInotifyRingCap;
    ++inst.count;
    AdvanceReadSequenceLocked(inst);
}

u32 FsWatchMaskToInotify(u32 watch_mask)
{
    u32 out = 0;
    if ((watch_mask & fs::FsWatchMask::kCreate) != 0)
        out |= kInCreate;
    if ((watch_mask & fs::FsWatchMask::kModify) != 0)
        out |= kInModify;
    if ((watch_mask & fs::FsWatchMask::kDelete) != 0)
        out |= kInDelete;
    if ((watch_mask & fs::FsWatchMask::kMovedFrom) != 0)
        out |= kInMovedFrom;
    if ((watch_mask & fs::FsWatchMask::kMovedTo) != 0)
        out |= kInMovedTo;
    if ((watch_mask & fs::FsWatchMask::kAttrib) != 0)
        out |= kInAttrib;
    if ((watch_mask & fs::FsWatchMask::kCloseWrite) != 0)
        out |= kInCloseWrite;
    if ((watch_mask & fs::FsWatchMask::kIsDir) != 0)
        out |= kInIsDir;
    return out;
}

bool SameVolume(fs::FsWatchVolume a, fs::FsWatchVolume b)
{
    return a.backend == b.backend && a.handle == b.handle;
}

// Volume-aware fs_watch sink. An event matches a watch only on the watch's
// own volume. Events from legacy path-only publishers carry
// kFsWatchBackendUnknown and still match on path alone.
void InotifyPublish(fs::FsWatchVolume volume, const char* path, u32 watch_mask)
{
    if (path == nullptr || path[0] == '\0' || watch_mask == 0)
        return;
    const u32 mask = FsWatchMaskToInotify(watch_mask);
    if (mask == 0)
        return;
    // Only the two halves of a rename carry a cookie (inotify(7)); the volume
    // field is 0 for every other event, but never trust it for them.
    const u32 event_cookie = ((mask & (kInMovedFrom | kInMovedTo)) != 0) ? volume.cookie : 0;
    u32 wake_mask = 0;
    auto lock_flags = sync::SpinLockAcquire(g_inotify_lock);
    for (u32 i = 0; i < kInotifyPoolCap; ++i)
    {
        InotifyInstance& inst = g_inotify_pool[i];
        if (!inst.in_use)
            continue;
        bool published = false;
        // Fan out: any watch whose path is EITHER the full event
        // path OR the parent directory of the event path matches.
        // inotify(7) is not recursive, so deeper ancestors are
        // deliberately not visited: a watcher on "/foo" gets events
        // for "/foo/bar" but not for "/foo/bar/baz".
        for (u32 w = 0; w < kInotifyWatchCap; ++w)
        {
            InotifyWatch& watch = inst.watches[w];
            if (!watch.in_use || !watch.matchable)
                continue;
            if (volume.backend != fs::kFsWatchBackendUnknown && !SameVolume(watch.volume, volume))
                continue;
            if ((watch.mask & mask) == 0)
                continue;
            if (PathEqual(watch.path, path))
            {
                RingPushLocked(inst, watch.wd, mask, path, /*with_name=*/false, event_cookie);
                published = true;
                continue;
            }
            // Parent-of check: does watch.path == parent(path)?
            // Find the last '/' in `path`; compare prefix.
            const char* last_slash = nullptr;
            for (const char* p = path; *p != '\0'; ++p)
                if (*p == '/')
                    last_slash = p;
            if (last_slash == nullptr)
                continue;
            const u32 parent_len = static_cast<u32>(last_slash - path);
            // Special case: parent is "" → represents "/" .
            if (parent_len == 0)
            {
                if (watch.path[0] == '/' && watch.path[1] == '\0')
                {
                    RingPushLocked(inst, watch.wd, mask, path, /*with_name=*/true, event_cookie);
                    published = true;
                }
                continue;
            }
            // Normal case: watch.path must equal path[0..parent_len]
            // exactly and have a NUL at parent_len.
            u32 ci = 0;
            bool match = true;
            while (ci < parent_len)
            {
                if (watch.path[ci] != path[ci])
                {
                    match = false;
                    break;
                }
                ++ci;
            }
            if (match && watch.path[parent_len] == '\0')
            {
                RingPushLocked(inst, watch.wd, mask, path, /*with_name=*/true, event_cookie);
                published = true;
            }
        }
        if (published)
            wake_mask |= (1U << i);
    }
    sync::SpinLockRelease(g_inotify_lock, lock_flags);
    for (u32 i = 0; i < kInotifyPoolCap; ++i)
    {
        if ((wake_mask & (1U << i)) != 0)
            WakeReadWaiters(g_inotify_pool[i]);
    }
    if (wake_mask != 0)
        LinuxPollEventWake();
    // Fan the same event out to fanotify subscribers with volume identity.
    // Lives outside g_inotify_lock because fanotify owns its own lock.
    FanotifyPublishFromInotify(volume, path, mask);
}

} // namespace

void InotifyFsWatchInit()
{
    (void)::duetos::fs::FsWatchRegisterVolumeSink(&InotifyPublish);
}

void InotifyRetain(u32 idx)
{
    if (idx >= kInotifyPoolCap)
        return;
    sync::SpinLockGuard guard(g_inotify_lock);
    InotifyInstance& inst = g_inotify_pool[idx];
    if (inst.in_use && !inst.closing)
        ++inst.refs;
}

void InotifyRelease(u32 idx)
{
    if (idx >= kInotifyPoolCap)
        return;
    bool wake = false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_inotify_lock);
    InotifyInstance& inst = g_inotify_pool[idx];
    if (!inst.in_use || inst.refs == 0)
    {
        sync::SpinLockRelease(g_inotify_lock, flags);
        return;
    }
    --inst.refs;
    if (inst.refs == 0)
    {
        inst.closing = true;
        AdvanceReadSequenceLocked(inst);
        wake = true;
        for (u32 w = 0; w < kInotifyWatchCap; ++w)
            inst.watches[w].in_use = false;
        if (inst.pins == 0)
        {
            inst.in_use = false;
            inst.closing = false;
            inst.owner_pid = 0;
            inst.count = 0;
            inst.head = 0;
            inst.tail = 0;
        }
    }
    sync::SpinLockRelease(g_inotify_lock, flags);
    if (wake)
    {
        WakeReadWaiters(inst);
        LinuxPollEventWake();
    }
}

u64 InotifyBytesReady(u32 idx)
{
    if (idx >= kInotifyPoolCap)
        return 0;
    u64 bytes = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_inotify_lock);
    const InotifyInstance& inst = g_inotify_pool[idx];
    if (inst.in_use && !inst.closing)
    {
        for (u32 i = 0; i < inst.count; ++i)
            bytes += 16 + inst.ring[(inst.tail + i) % kInotifyRingCap].name_len;
    }
    sync::SpinLockRelease(g_inotify_lock, flags);
    return bytes;
}

i64 InotifyRead(u32 idx, u64 user_dst, u64 len, bool nonblocking)
{
    if (idx >= kInotifyPoolCap)
        return kEINVAL;
    if (len < 16)
        return kEINVAL;
    u64 expected_generation = 0;
    while (true)
    {
        u64 observed_sequence = 0;
        bool should_wait = false;
        {
            InotifyPin pin(idx, expected_generation);
            if (!pin)
                return 0;
            if (expected_generation == 0)
                expected_generation = pin.generation;

            const sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_inotify_lock);
            InotifyInstance& inst = *pin.instance;
            if (!inst.in_use || inst.closing || inst.generation != expected_generation)
            {
                sync::SpinLockRelease(g_inotify_lock, lock_flags);
                return 0;
            }
            observed_sequence = __atomic_load_n(&inst.read_sequence, __ATOMIC_ACQUIRE);
            if (inst.count == 0)
            {
                sync::SpinLockRelease(g_inotify_lock, lock_flags);
                if (nonblocking)
                    return kEAGAIN;
                should_wait = true;
            }
            else
            {
                // Copy as many events as fit in the user buffer.
                u8 stage[256];
                u64 emitted = 0;
                while (inst.count > 0)
                {
                    const InotifyEvent& e = inst.ring[inst.tail];
                    const u64 record = 16 + e.name_len;
                    if (emitted + record > sizeof(stage) || emitted + record > len)
                        break;
                    u8* p = stage + emitted;
                    const i32 wd = e.wd;
                    const u32 mask = e.mask;
                    const u32 cookie = e.cookie;
                    const u32 name_len = e.name_len;
                    for (u32 i = 0; i < 4; ++i)
                        p[i] = static_cast<u8>((wd >> (i * 8)) & 0xFF);
                    for (u32 i = 0; i < 4; ++i)
                        p[4 + i] = static_cast<u8>((mask >> (i * 8)) & 0xFF);
                    for (u32 i = 0; i < 4; ++i)
                        p[8 + i] = static_cast<u8>((cookie >> (i * 8)) & 0xFF);
                    for (u32 i = 0; i < 4; ++i)
                        p[12 + i] = static_cast<u8>((name_len >> (i * 8)) & 0xFF);
                    for (u32 i = 0; i < name_len; ++i)
                        p[16 + i] = (i < kInotifyPathCap && e.name[i] != '\0') ? static_cast<u8>(e.name[i]) : 0;
                    emitted += record;
                    inst.tail = (inst.tail + 1) % kInotifyRingCap;
                    --inst.count;
                }
                sync::SpinLockRelease(g_inotify_lock, lock_flags);
                if (emitted == 0)
                    return kEINVAL; // Linux inotify(7): buffer too small for next event
                if (!mm::CopyToUser(reinterpret_cast<void*>(user_dst), stage, emitted))
                    return kEFAULT;
                return static_cast<i64>(emitted);
            }
        }

        if (should_wait)
        {
            InotifyInstance& inst = g_inotify_pool[idx];
            if (WaitForReadSequence(inst, observed_sequence) == sched::WaitQueueBlockResult::Cancelled)
                return kEINTR;
        }
    }
}

bool InotifyPollState(u32 idx, u64* token)
{
    *token = 0;
    if (idx >= kInotifyPoolCap)
        return false;
    sync::SpinLockGuard guard(g_inotify_lock);
    const InotifyInstance& inst = g_inotify_pool[idx];
    // One read returns at most a staging buffer of records, so the ring tail
    // is part of the token: a reader that stops early hears of the rest.
    *token = inst.read_sequence * kInotifyRingCap + inst.tail;
    return inst.in_use && !inst.closing && inst.count > 0;
}

// =========================================================
// Syscall handlers
// =========================================================

i64 InotifyInit()
{
    return InotifyInit1(/*flags=*/0);
}

i64 InotifyInit1(u64 flags)
{
    constexpr u64 kIN_CLOEXEC = 0x80000;
    constexpr u64 kIN_NONBLOCK = 0x800;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    const i32 idx = InotifyAlloc(p->pid);
    if (idx < 0)
        return kENFILE;

    auto kfile_result = ipc::KFileCreate(ipc::KFileKind::Inotify, static_cast<u32>(idx), &InotifyRelease, nullptr, 0);
    if (!kfile_result.has_value())
    {
        InotifyRelease(static_cast<u32>(idx));
        return kENOMEM;
    }

    core::Process::LinuxFd payload{};
    payload.state = 10;
    payload.first_cluster = static_cast<u32>(idx);
    core::LinuxFdPrepared prepared{};
    const u32 status_flags = static_cast<u32>(flags & kIN_NONBLOCK);
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, status_flags))
    {
        ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kIN_CLOEXEC) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    arch::SerialWrite("[linux/inotify] init fd=");
    arch::SerialWriteHex(static_cast<u64>(fd));
    arch::SerialWrite(" pool_idx=");
    arch::SerialWriteHex(static_cast<u64>(idx));
    arch::SerialWrite("\n");
    return static_cast<i64>(fd);
}

i64 DoInotifyAddWatch(u64 fd, u64 user_path, u64 mask)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    if (!core::ProcessHasCap(p, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return kEACCES;
    }
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 10, &acquired))
        return kEBADF;
    const u32 idx = acquired.snapshot.first_cluster;
    if (idx >= kInotifyPoolCap)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    char path[kInotifyWatchPathCap];
    fs::FsWatchVolume volume{};
    bool matchable = false;
    const i64 resolve_rc = ResolveWatchPath(p, user_path, static_cast<u32>(mask), path, &volume, &matchable);
    if (resolve_rc < 0)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return resolve_rc;
    }
    // Defence in depth: the resolved key is canonical, so a ".." component
    // here means a resolver bug; never store it as a watch key.
    if (PathHasParentTraversal(path))
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    InotifyPin pin(idx);
    core::LinuxFdAcquiredRelease(&acquired);
    if (!pin)
        return kEBADF;
    sync::SpinLockGuard guard(g_inotify_lock);
    InotifyInstance& inst = *pin.instance;
    if (!inst.in_use)
    {
        return kEBADF;
    }
    // IN_MASK_ADD (= 0x20000000): if a watch already exists on
    // path, OR the new mask in.
    constexpr u32 kInMaskAdd = 0x20000000;
    for (u32 w = 0; w < kInotifyWatchCap; ++w)
    {
        if (inst.watches[w].in_use && inst.watches[w].matchable == matchable &&
            SameVolume(inst.watches[w].volume, volume) && PathEqual(inst.watches[w].path, path))
        {
            if ((mask & kInMaskAdd) != 0)
                inst.watches[w].mask |= static_cast<u32>(mask);
            else
                inst.watches[w].mask = static_cast<u32>(mask);
            const i32 wd = inst.watches[w].wd;
            return static_cast<i64>(wd);
        }
    }
    for (u32 w = 0; w < kInotifyWatchCap; ++w)
    {
        if (!inst.watches[w].in_use)
        {
            inst.watches[w].in_use = true;
            inst.watches[w].matchable = matchable;
            inst.watches[w].volume = volume;
            inst.watches[w].wd = inst.next_wd++;
            inst.watches[w].mask = static_cast<u32>(mask);
            CopyPath(path, inst.watches[w].path);
            const i32 wd = inst.watches[w].wd;
            return static_cast<i64>(wd);
        }
    }
    return kENOMEM;
}

i64 DoInotifyRmWatch(u64 fd, u64 wd_arg)
{
    const i32 wd = static_cast<i32>(static_cast<i64>(wd_arg));
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // Spectre v1 nospec — see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 10, &acquired))
        return kEBADF;
    const u32 idx = acquired.snapshot.first_cluster;
    if (idx >= kInotifyPoolCap)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    InotifyPin pin(idx);
    core::LinuxFdAcquiredRelease(&acquired);
    if (!pin)
        return kEBADF;
    sync::SpinLockGuard guard(g_inotify_lock);
    InotifyInstance& inst = *pin.instance;
    if (!inst.in_use)
    {
        return kEBADF;
    }
    for (u32 w = 0; w < kInotifyWatchCap; ++w)
    {
        if (inst.watches[w].in_use && inst.watches[w].wd == wd)
        {
            inst.watches[w].in_use = false;
            return 0;
        }
    }
    return kEINVAL;
}

} // namespace duetos::subsystems::linux::internal

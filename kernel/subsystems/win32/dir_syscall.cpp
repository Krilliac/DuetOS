/*
 * Win32 directory enumeration — SYS_DIR_OPEN + SYS_DIR_NEXT +
 * SYS_DIR_NOTIFY.
 *
 * Backs Win32 FindFirstFileW / FindNextFileW / NtQueryDirectoryFile
 * (one ABI surface, two front-ends). The kernel-side responsibility
 * here is "translate path to a stable directory snapshot, expose a
 * cursor via SYS_DIR_NEXT". WIN32_FIND_DATA marshalling stays in
 * the user-mode kernel32 thunks — keeps the kernel ABI minimal.
 *
 * Routing:
 *   - "/disk/<idx>/<rest>" → FAT32 lookup on volume idx, snapshot
 *     entries via Fat32ListDirByCluster.
 *   - everything else → Ramfs lookup against Process::root, walk
 *     children into the snapshot.
 *
 * Snapshot semantics: entries are copied at OPEN time and stay
 * stable for the lifetime of the handle. Mutations after open
 * don't perturb the iterator (matches POSIX getdents).
 */

#include "subsystems/win32/dir_syscall.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "fs/dir_snapshot.h"
#include "fs/fs_watch.h"
#include "log/klog.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/dir_notify_quota.h"
#include "sync/spinlock.h"
#include "syscall/syscall.h"
#include "util/string.h"

namespace duetos::subsystems::win32
{

namespace
{

constinit sync::SpinLock g_dir_notify_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

// Caller holds proc->win32_file_lock. The helper acquires the notify lock in
// that fixed order, marks exact subscriptions terminal, publishes their
// sequences, and wakes them before returning.
void CancelDirNotifyForHandleLocked(core::Process* proc, u32 dir_slot);

} // namespace

i64 SysDirOpen(u64 user_path)
{
    // kCapFsRead is gated centrally by `SyscallGate`
    // (cap_table.def) — SYS_DIR_OPEN never reaches this handler
    // without it.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return -1;
    char path[256];
    if (!mm::CopyUserCString(path, sizeof(path), reinterpret_cast<const void*>(user_path)).ok())
        return -1;
    const i32 slot = fs::DirSnapshotOpen(proc, path);
    if (slot < 0)
        return -1;
    return static_cast<i64>(slot) + static_cast<i64>(core::Process::kWin32DirBase);
}

i64 SysDirNext(u64 handle, u64 user_report)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return -1;
    if (handle < core::Process::kWin32DirBase || handle >= core::Process::kWin32DirBase + core::Process::kWin32DirCap)
        return -1;
    const u32 slot = static_cast<u32>(handle - core::Process::kWin32DirBase);

    fs::DirSnapshotEntry entry{};
    u32 expected_index = 0;
    void* expected_entries = nullptr;
    const i32 peek = fs::DirSnapshotPeek(proc, slot, &entry, &expected_index, &expected_entries);
    if (peek <= 0)
        return peek;

    core::Win32DirEntryReport report{};
    for (u32 i = 0; i < sizeof(report.name); ++i)
        report.name[i] = 0;
    u32 ci = 0;
    while (entry.name[ci] != '\0' && ci + 1 < sizeof(report.name))
    {
        report.name[ci] = entry.name[ci];
        ++ci;
    }
    report.attributes = entry.attributes;
    report._pad = 0;
    report.size_bytes = entry.size_bytes;
    for (u32 i = 0; i < sizeof(report._reserved); ++i)
        report._reserved[i] = 0;

    if (!mm::CopyToUser(reinterpret_cast<void*>(user_report), &report, sizeof(report)))
        return -1;
    if (!fs::DirSnapshotCommitAdvance(proc, slot, expected_index, expected_entries))
        return -1;
    return 1;
}

i64 SysDirRewind(u64 handle)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return -1;
    if (handle < core::Process::kWin32DirBase || handle >= core::Process::kWin32DirBase + core::Process::kWin32DirCap)
        return -1;
    const u32 slot = static_cast<u32>(handle - core::Process::kWin32DirBase);
    return fs::DirSnapshotRewind(proc, slot);
}

void SysDirClose(core::Process* proc, u64 handle)
{
    if (proc == nullptr)
        return;
    if (handle < core::Process::kWin32DirBase || handle >= core::Process::kWin32DirBase + core::Process::kWin32DirCap)
        return;
    const u32 slot = static_cast<u32>(handle - core::Process::kWin32DirBase);
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
    void* const detached_entries = fs::DirSnapshotDetachLocked(proc, slot);
    CancelDirNotifyForHandleLocked(proc, slot);
    sync::SpinLockRelease(proc->win32_file_lock, flags);
    fs::DirSnapshotFreeEntries(detached_entries);
}

// =====================================================
// Win32 dir-notify engine — backs NtNotifyChangeDirectoryFile.
// =====================================================
//
// 8-slot global subscriber pool. Each subscription pins a path,
// the FILE_NOTIFY_CHANGE_* filter, and a WaitQueue the caller
// blocks on. Win32DirNotifyInit registers Win32DirNotifyPublish as
// a sink with kernel/fs/fs_watch for every FS-mutation event; it
// walks the subscription pool and wakes any matching subscriber,
// recording the event's leaf name + ACTION code into the slot.

namespace
{

struct DirNotifySub
{
    bool in_use;
    bool subtree;
    bool closed;
    u8 _pad;
    u32 filter;      // FILE_NOTIFY_CHANGE_* bits
    u32 last_action; // FILE_ACTION_*
    u32 dir_slot;
    u64 generation;
    u64 event_sequence;
    core::Process* owner;
    char path[64];
    char last_name[64]; // leaf of the published event
    sched::WaitQueue wq;
};

DirNotifySub g_dir_notify_pool[kDirNotifyPoolCap];

constexpr u64 kSaturatedNotifySequence = ~u64(0);

u64 DirNotifySequenceSnapshot(const DirNotifySub& sub)
{
    return __atomic_load_n(&sub.event_sequence, __ATOMIC_ACQUIRE);
}

void AdvanceDirNotifySequenceLocked(DirNotifySub& sub)
{
    u64 observed = __atomic_load_n(&sub.event_sequence, __ATOMIC_RELAXED);
    while (observed != kSaturatedNotifySequence)
    {
        if (__atomic_compare_exchange_n(&sub.event_sequence, &observed, observed + 1, false, __ATOMIC_RELEASE,
                                        __ATOMIC_RELAXED))
        {
            return;
        }
    }
}

bool DirPathEqual(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

// Kernel FsWatchMask -> Win32 FILE_ACTION_*
constexpr u32 kFileActionAdded = 0x1;
constexpr u32 kFileActionRemoved = 0x2;
constexpr u32 kFileActionModified = 0x3;
constexpr u32 kFileActionRenamedOldName = 0x4;
constexpr u32 kFileActionRenamedNewName = 0x5;

// FILE_NOTIFY_CHANGE_* filter bits -> which FsWatchMask events match.
constexpr u32 kFncFileName = 0x1;
constexpr u32 kFncDirName = 0x2;
constexpr u32 kFncAttributes = 0x4;
constexpr u32 kFncSize = 0x8;
constexpr u32 kFncLastWrite = 0x10;

bool MaskMatchesFilter(u32 watch_mask, u32 filter)
{
    using namespace ::duetos::fs::FsWatchMask;
    const u32 base = watch_mask & ~kIsDir;
    if ((base & (kCreate | kDelete | kMovedFrom | kMovedTo)) != 0)
    {
        if ((watch_mask & kIsDir) != 0)
            return (filter & kFncDirName) != 0;
        return (filter & kFncFileName) != 0;
    }
    if ((base & kModify) != 0)
        return (filter & (kFncSize | kFncLastWrite)) != 0;
    if ((base & kAttrib) != 0)
        return (filter & kFncAttributes) != 0;
    return false;
}

u32 WatchMaskToFileAction(u32 watch_mask)
{
    using namespace ::duetos::fs::FsWatchMask;
    if ((watch_mask & kCreate) != 0)
        return kFileActionAdded;
    if ((watch_mask & kDelete) != 0)
        return kFileActionRemoved;
    if ((watch_mask & kMovedFrom) != 0)
        return kFileActionRenamedOldName;
    if ((watch_mask & kMovedTo) != 0)
        return kFileActionRenamedNewName;
    if ((watch_mask & kModify) != 0)
        return kFileActionModified;
    return kFileActionModified;
}

// Strip leading '/' chars, then return the leaf component.
const char* PathLeaf(const char* path)
{
    const char* leaf = path;
    for (const char* p = path; *p != '\0'; ++p)
        if (*p == '/')
            leaf = p + 1;
    return leaf;
}

bool PathParentMatches(const char* watch_path, const char* event_path)
{
    // True iff watch_path equals the parent directory of event_path.
    const char* last_slash = nullptr;
    for (const char* q = event_path; *q != '\0'; ++q)
        if (*q == '/')
            last_slash = q;
    if (last_slash == nullptr)
        return false;
    const u32 parent_len = static_cast<u32>(last_slash - event_path);
    if (parent_len == 0)
        return watch_path[0] == '/' && watch_path[1] == '\0';
    u32 ci = 0;
    while (ci < parent_len)
    {
        if (watch_path[ci] != event_path[ci])
            return false;
        ++ci;
    }
    return watch_path[parent_len] == '\0';
}

} // namespace

namespace
{

void CancelDirNotifyForHandleLocked(core::Process* proc, u32 dir_slot)
{
    const sync::IrqFlags notify_flags = sync::SpinLockAcquire(g_dir_notify_lock);
    for (u32 i = 0; i < kDirNotifyPoolCap; ++i)
    {
        DirNotifySub& sub = g_dir_notify_pool[i];
        if (!sub.in_use || sub.owner != proc || sub.dir_slot != dir_slot)
            continue;
        sub.closed = true;
        AdvanceDirNotifySequenceLocked(sub);
        sched::WaitQueueWakeAll(&sub.wq);
    }
    sync::SpinLockRelease(g_dir_notify_lock, notify_flags);
}

void Win32DirNotifyPublish(const char* path, u32 watch_mask)
{
    if (path == nullptr || path[0] == '\0' || watch_mask == 0)
        return;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_dir_notify_lock);
    for (u32 i = 0; i < kDirNotifyPoolCap; ++i)
    {
        DirNotifySub& s = g_dir_notify_pool[i];
        if (!s.in_use || s.closed)
            continue;
        if (!MaskMatchesFilter(watch_mask, s.filter))
            continue;
        bool match = DirPathEqual(s.path, path);
        if (!match && s.subtree)
            match = PathParentMatches(s.path, path);
        if (!match)
            continue;
        // One-shot subscription: keep the FIRST pending record. A later publish (a
        // write right after a create or rename) must not overwrite it, or the
        // ADDED / RENAMED record would be lost before the waiter consumes it.
        if (s.last_action != 0)
            continue;
        // Record event into the slot (single-event-per-call v0).
        const char* leaf = PathLeaf(path);
        u32 li = 0;
        for (; li < sizeof(s.last_name) - 1 && leaf[li] != '\0'; ++li)
            s.last_name[li] = leaf[li];
        s.last_name[li] = '\0';
        s.last_action = WatchMaskToFileAction(watch_mask);
        AdvanceDirNotifySequenceLocked(s);
        sched::WaitQueueWakeOne(&s.wq);
    }
    sync::SpinLockRelease(g_dir_notify_lock, flags);
}

} // namespace

void Win32DirNotifyInit()
{
    (void)::duetos::fs::FsWatchRegisterSink(&Win32DirNotifyPublish);
}

i64 SysDirNotify(u64 handle, u64 filter, u64 watch_subtree, u64 user_buf, u64 buf_len)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
        return -1;
    if (handle < core::Process::kWin32DirBase || handle >= core::Process::kWin32DirBase + core::Process::kWin32DirCap)
        return -1;
    const u32 slot = static_cast<u32>(handle - core::Process::kWin32DirBase);
    if (buf_len < 24) // FILE_NOTIFY_INFORMATION header (12) + 1 wide-char (2) + min padding
        return -1;

    // File-row -> notify-pool is the sole lock order. Close marks the row
    // unavailable and terminates matching subscriptions under that same order,
    // so close/reopen cannot strand a waiter on an ABA-reused directory slot.
    const sync::IrqFlags file_flags = sync::SpinLockAcquire(proc->win32_file_lock);
    auto& dh = proc->win32_dirs[slot];
    if (!dh.in_use || dh.entries == nullptr)
    {
        sync::SpinLockRelease(proc->win32_file_lock, file_flags);
        return -1;
    }

    const sync::IrqFlags notify_flags = sync::SpinLockAcquire(g_dir_notify_lock);
    i32 sub_idx = -1;
    u64 sub_generation = 0;
    // Per-owner quota plus a reserve for owners with no subscription yet, so one
    // process cannot hold every slot while blocked (deep-pass B-S23).
    u32 owned_slots = 0;
    u32 free_slots = 0;
    DirNotifyCount(g_dir_notify_pool, kDirNotifyPoolCap, proc, &owned_slots, &free_slots);
    const bool admitted = DirNotifyAdmit(owned_slots, free_slots);
    for (u32 i = 0; admitted && i < kDirNotifyPoolCap; ++i)
    {
        if (!g_dir_notify_pool[i].in_use && g_dir_notify_pool[i].generation != kSaturatedNotifySequence)
        {
            sub_idx = static_cast<i32>(i);
            DirNotifySub& s = g_dir_notify_pool[i];
            ++s.generation;
            sub_generation = s.generation;
            s.in_use = true;
            s.subtree = (watch_subtree != 0);
            s.closed = false;
            s._pad = 0;
            s.filter = static_cast<u32>(filter);
            s.last_action = 0;
            s.dir_slot = slot;
            s.owner = proc;
            for (u32 j = 0; j < sizeof(s.path); ++j)
                s.path[j] = 0;
            for (u32 j = 0; j < sizeof(s.last_name); ++j)
                s.last_name[j] = 0;
            for (u32 j = 0; j < sizeof(dh.path) && j < sizeof(s.path) - 1 && dh.path[j] != '\0'; ++j)
                s.path[j] = dh.path[j];
            break;
        }
    }
    sync::SpinLockRelease(g_dir_notify_lock, notify_flags);
    sync::SpinLockRelease(proc->win32_file_lock, file_flags);
    if (sub_idx < 0)
        return -1;

    // Block until any publisher records an event into this slot.
    u32 action = 0;
    char name[64] = {};
    while (true)
    {
        const sync::IrqFlags inspect_flags = sync::SpinLockAcquire(g_dir_notify_lock);
        DirNotifySub& s = g_dir_notify_pool[sub_idx];
        if (!s.in_use || s.generation != sub_generation)
        {
            sync::SpinLockRelease(g_dir_notify_lock, inspect_flags);
            return -1;
        }
        if (s.closed)
        {
            s.in_use = false;
            s.owner = nullptr;
            sync::SpinLockRelease(g_dir_notify_lock, inspect_flags);
            return -1;
        }
        if (s.last_action != 0)
        {
            action = s.last_action;
            for (u32 j = 0; j < sizeof(name); ++j)
                name[j] = s.last_name[j];
            s.in_use = false;
            s.owner = nullptr;
            sync::SpinLockRelease(g_dir_notify_lock, inspect_flags);
            break;
        }

        const u64 observed_sequence = DirNotifySequenceSnapshot(s);
        sched::WaitQueue* const waiters = &s.wq;
        sync::SpinLockRelease(g_dir_notify_lock, inspect_flags);

        const sched::WaitQueueBlockResult wait_result =
            observed_sequence == kSaturatedNotifySequence
                ? sched::WaitQueueBlockTimeoutCancellable(waiters, 1)
                : sched::WaitQueueBlockIfSequenceUnchangedCancellable(
                      waiters, &g_dir_notify_pool[sub_idx].event_sequence, observed_sequence);
        if (wait_result != sched::WaitQueueBlockResult::Cancelled)
            continue;

        const sync::IrqFlags cancel_flags = sync::SpinLockAcquire(g_dir_notify_lock);
        DirNotifySub& cancelled = g_dir_notify_pool[sub_idx];
        if (cancelled.in_use && cancelled.generation == sub_generation)
        {
            cancelled.in_use = false;
            cancelled.owner = nullptr;
        }
        sync::SpinLockRelease(g_dir_notify_lock, cancel_flags);
        return -1;
    }

    // Build a single FILE_NOTIFY_INFORMATION record:
    //   u32 NextEntryOffset  = 0
    //   u32 Action
    //   u32 FileNameLength   (bytes, NOT counting NUL)
    //   wchar_t FileName[]
    u32 name_chars = 0;
    while (name_chars < sizeof(name) && name[name_chars] != '\0')
        ++name_chars;
    const u32 name_bytes = name_chars * 2;
    const u32 needed = 12 + name_bytes;
    if (needed > buf_len)
        return -1;
    u8 stage[256];
    if (needed > sizeof(stage))
        return -1;
    for (u32 i = 0; i < needed; ++i)
        stage[i] = 0;
    auto put32 = [&](u32 off, u32 v)
    {
        for (u32 i = 0; i < 4; ++i)
            stage[off + i] = static_cast<u8>((v >> (i * 8)) & 0xFF);
    };
    put32(0, 0); // NextEntryOffset
    put32(4, action);
    put32(8, name_bytes);
    for (u32 i = 0; i < name_chars; ++i)
    {
        stage[12 + i * 2] = static_cast<u8>(name[i]);
        stage[12 + i * 2 + 1] = 0;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), stage, needed))
        return -1;
    return static_cast<i64>(needed);
}

} // namespace duetos::subsystems::win32

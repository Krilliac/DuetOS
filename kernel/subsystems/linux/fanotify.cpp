/*
 * Linux fanotify(7) — v0.
 *
 * Sister to inotify(7) but with permission-event-style metadata.
 * v0 implementation reuses the same FS-mutation publish-subscribe
 * pipeline (`InotifyPublish` from `inotify.cpp`) — a fanotify mark
 * subscribes to the same publish path, but each event lands in the
 * fanotify pool's per-instance ring with the fanotify wire format.
 *
 *   fanotify_init(flags, event_f_flags) → LinuxFd state 15
 *   fanotify_mark(fd, flags, mask, dirfd, path) → record a mark
 *   read(fd) → drain `struct fanotify_event_metadata` records
 *
 * Wire format (32 bytes per event, no permission-event payload yet):
 *   u32 event_len
 *   u8  vers       (= 3, FANOTIFY_METADATA_VERSION)
 *   u8  reserved
 *   u16 metadata_len  (= 24)
 *   u64 mask
 *   i32 fd
 *   u32 pid
 *
 * Sub-GAPs:
 *   - No permission events (FAN_OPEN_PERM / FAN_ACCESS_PERM)
 *     — would require a blocking userland response loop.
 *   - The reported `fd` is always -1 (FAN_NOFD); a real fanotify
 *     opens a fresh fd on the affected file in the reader's fd table
 *     at read(2) time (honouring event_f_flags). That needs an
 *     open-by-path into another process's fd table from inside
 *     FanotifyRead plus Linux's partial-read-on-EMFILE handling; it
 *     is not built. v0 callers that want the path can derive it from
 *     the watch they registered.
 *   - FAN_REPORT_FID / FAN_REPORT_DIR_FID metadata variants not
 *     emitted (always the v3 base struct).
 */

#include "subsystems/linux/fanotify.h"
#include "subsystems/linux/fanotify_validate.h"
#include "subsystems/linux/inotify.h"
#include "subsystems/linux/syscall_internal.h"

#include "arch/x86_64/serial.h"
#include "fs/vfs.h"
#include "ipc/kfile.h"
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

constexpr u32 kFanotifyPoolCap = 4;
constexpr u32 kFanotifyPerProcessCap = 2;
constexpr u32 kFanotifyMarkCap = 16;
constexpr u32 kFanotifyRingCap = 32;
constexpr u32 kFanotifyPathCap = 256;

// Linux fanotify mask bits we honour (subset).
constexpr u64 kFanAccess = 0x00000001;
constexpr u64 kFanModify = 0x00000002;
constexpr u64 kFanCloseWrite = 0x00000008;
constexpr u64 kFanOpen = 0x00000020;
constexpr u64 kFanCreate = 0x00000100;
constexpr u64 kFanDelete = 0x00000200;
constexpr u64 kFanMovedFrom = 0x00000040;
constexpr u64 kFanMovedTo = 0x00000080;
constexpr u64 kFanOnDir = 0x40000000;

struct FanMark
{
    bool in_use;
    bool matchable;
    u8 _pad[2];
    fs::FsWatchVolume volume;
    u64 mask;
    char path[kFanotifyPathCap];
};

struct FanEvent
{
    u32 event_len; // FAN_EVENT_METADATA_LEN aligned
    u64 mask;
    u32 pid;
    char name[kFanotifyPathCap]; // for fan-out diagnostics, NOT in wire format
};

struct FanInstance
{
    bool in_use;
    bool closing;
    u8 _pad[2];
    u32 refs;
    u32 pins;
    u64 owner_pid;
    FanMark marks[kFanotifyMarkCap];
    FanEvent ring[kFanotifyRingCap];
    u32 head;
    u32 tail;
    u32 count;
    u32 _pad2;
    u64 generation;
    u64 read_sequence;
    sched::WaitQueue read_wq;
};

FanInstance g_fan_pool[kFanotifyPoolCap];
constinit sync::SpinLock g_fan_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

struct FanPin
{
    u32 idx;
    u64 generation;
    FanInstance* instance;

    explicit FanPin(u32 value, u64 expected_generation = 0) : idx(value), generation(0), instance(nullptr)
    {
        if (value >= kFanotifyPoolCap)
            return;
        sync::SpinLockGuard guard(g_fan_lock);
        FanInstance& inst = g_fan_pool[value];
        if (inst.in_use && !inst.closing && inst.pins != ~0U &&
            (expected_generation == 0 || inst.generation == expected_generation))
        {
            ++inst.pins;
            generation = inst.generation;
            instance = &inst;
        }
    }

    ~FanPin() { Release(); }

    void Release()
    {
        if (instance == nullptr)
            return;
        sync::SpinLockGuard guard(g_fan_lock);
        FanInstance& inst = g_fan_pool[idx];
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
        generation = 0;
        instance = nullptr;
    }

    explicit operator bool() const { return instance != nullptr; }
};

bool FanPathEqual(const char* a, const char* b)
{
    while (*a != '\0' && *b != '\0' && *a == *b)
    {
        ++a;
        ++b;
    }
    return *a == '\0' && *b == '\0';
}

void AdvanceReadSequenceLocked(FanInstance& inst)
{
    const u64 previous = __atomic_load_n(&inst.read_sequence, __ATOMIC_RELAXED);
    if (previous != ~u64{0})
        __atomic_store_n(&inst.read_sequence, previous + 1, __ATOMIC_RELEASE);
}

sched::WaitQueueBlockResult WaitForReadSequence(FanInstance& inst, u64 observed_sequence)
{
    if (observed_sequence == ~u64{0})
        return sched::WaitQueueBlockTimeoutCancellable(&inst.read_wq, 1);
    return sched::WaitQueueBlockIfSequenceUnchangedCancellable(&inst.read_wq, &inst.read_sequence, observed_sequence);
}

void WakeReadWaiters(FanInstance& inst)
{
    // WaitQueueWakeAll acquires g_sched_lock with IRQ-save internally and
    // restores the caller's RFLAGS.IF on release.
    sched::WaitQueueWakeAll(&inst.read_wq);
}

void FanCopyPath(const char* src, char (&dst)[kFanotifyPathCap])
{
    u32 i = 0;
    for (; i < kFanotifyPathCap - 1 && src[i] != '\0'; ++i)
        dst[i] = src[i];
    dst[i] = '\0';
}

// Translate inotify mask → fanotify mask bits. Crude but enough
// for the v0 "Linux server probes fanotify, sees real events" path.
u64 MaskInotifyToFan(u32 in_mask)
{
    u64 out = 0;
    if (in_mask & 0x001)
        out |= kFanAccess;
    if (in_mask & 0x002)
        out |= kFanModify;
    if (in_mask & 0x008)
        out |= kFanCloseWrite;
    if (in_mask & 0x020)
        out |= kFanOpen;
    if (in_mask & 0x100)
        out |= kFanCreate;
    if (in_mask & 0x200)
        out |= kFanDelete;
    if (in_mask & 0x040)
        out |= kFanMovedFrom;
    if (in_mask & 0x080)
        out |= kFanMovedTo;
    if (in_mask & 0x40000000u)
        out |= kFanOnDir;
    return out;
}

bool FanPathHasParentTraversal(const char* path)
{
    if (path == nullptr)
        return false;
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

i32 FanAlloc(u64 owner_pid)
{
    sync::SpinLockGuard guard(g_fan_lock);
    u32 owned = 0;
    for (u32 i = 0; i < kFanotifyPoolCap; ++i)
    {
        if (g_fan_pool[i].in_use && !g_fan_pool[i].closing && g_fan_pool[i].owner_pid == owner_pid)
            ++owned;
    }
    if (owned >= kFanotifyPerProcessCap)
        return -1;
    for (u32 i = 0; i < kFanotifyPoolCap; ++i)
    {
        if (!g_fan_pool[i].in_use && g_fan_pool[i].generation != ~u64{0})
        {
            FanInstance& inst = g_fan_pool[i];
            ++inst.generation;
            AdvanceReadSequenceLocked(inst);
            inst.in_use = true;
            inst.closing = false;
            inst.refs = 1;
            inst.pins = 0;
            inst.owner_pid = owner_pid;
            for (u32 m = 0; m < kFanotifyMarkCap; ++m)
                inst.marks[m].in_use = false;
            inst.head = 0;
            inst.tail = 0;
            inst.count = 0;
            return static_cast<i32>(i);
        }
    }
    return -1;
}

} // namespace

// =====================================================
// Public surface — called from inotify.cpp's publish hook
// =====================================================

void FanotifyPublishFromInotify(fs::FsWatchVolume volume, const char* path, u32 in_mask)
{
    if (path == nullptr || path[0] == '\0' || in_mask == 0 || volume.backend == fs::kFsWatchBackendUnknown)
        return;
    const u64 fan_mask = MaskInotifyToFan(in_mask);
    // FsWatchPublish runs the sinks synchronously in the context of the
    // task performing the filesystem mutation, so the current process is
    // the event's originator (Linux reports its tgid). Kernel-internal
    // mutations (no current process) report 0.
    const ::duetos::core::Process* publisher = ::duetos::core::CurrentProcess();
    const u32 publisher_pid = publisher != nullptr ? static_cast<u32>(publisher->pid) : 0u;
    u32 wake_mask = 0;
    auto lock_flags = sync::SpinLockAcquire(g_fan_lock);
    for (u32 i = 0; i < kFanotifyPoolCap; ++i)
    {
        FanInstance& inst = g_fan_pool[i];
        if (!inst.in_use)
            continue;
        bool published = false;
        for (u32 m = 0; m < kFanotifyMarkCap; ++m)
        {
            FanMark& mk = inst.marks[m];
            if (!mk.in_use || !mk.matchable)
                continue;
            if (mk.volume.backend != volume.backend || mk.volume.handle != volume.handle)
                continue;
            if ((mk.mask & fan_mask) == 0)
                continue;
            // Match: exact path OR parent-of-path (one-level
            // subtree, same shape as inotify).
            bool match = FanPathEqual(mk.path, path);
            if (!match)
            {
                // Parent-of-path test.
                const char* last_slash = nullptr;
                for (const char* q = path; *q != '\0'; ++q)
                    if (*q == '/')
                        last_slash = q;
                if (last_slash != nullptr)
                {
                    const u32 parent_len = static_cast<u32>(last_slash - path);
                    if (parent_len == 0)
                    {
                        if (mk.path[0] == '/' && mk.path[1] == '\0')
                            match = true;
                    }
                    else
                    {
                        u32 ci = 0;
                        bool eq = true;
                        while (ci < parent_len)
                        {
                            if (mk.path[ci] != path[ci])
                            {
                                eq = false;
                                break;
                            }
                            ++ci;
                        }
                        if (eq && mk.path[parent_len] == '\0')
                            match = true;
                    }
                }
            }
            if (!match)
                continue;
            // Push event. Drop oldest on overflow.
            if (inst.count == kFanotifyRingCap)
            {
                inst.tail = (inst.tail + 1) % kFanotifyRingCap;
                --inst.count;
            }
            FanEvent& e = inst.ring[inst.head];
            e.event_len = 24; // FAN_EVENT_METADATA_LEN
            e.mask = fan_mask;
            e.pid = publisher_pid;
            FanCopyPath(path, e.name);
            inst.head = (inst.head + 1) % kFanotifyRingCap;
            ++inst.count;
            AdvanceReadSequenceLocked(inst);
            published = true;
        }
        if (published)
            wake_mask |= (1U << i);
    }
    sync::SpinLockRelease(g_fan_lock, lock_flags);
    for (u32 i = 0; i < kFanotifyPoolCap; ++i)
    {
        if ((wake_mask & (1U << i)) != 0)
            WakeReadWaiters(g_fan_pool[i]);
    }
    if (wake_mask != 0)
        LinuxPollEventWake();
}

void FanotifyRetain(u32 idx)
{
    if (idx >= kFanotifyPoolCap)
        return;
    sync::SpinLockGuard guard(g_fan_lock);
    if (g_fan_pool[idx].in_use && !g_fan_pool[idx].closing)
        ++g_fan_pool[idx].refs;
}

void FanotifyRelease(u32 idx)
{
    if (idx >= kFanotifyPoolCap)
        return;
    bool wake = false;
    const sync::IrqFlags flags = sync::SpinLockAcquire(g_fan_lock);
    FanInstance& inst = g_fan_pool[idx];
    if (!inst.in_use || inst.refs == 0)
    {
        sync::SpinLockRelease(g_fan_lock, flags);
        return;
    }
    --inst.refs;
    if (inst.refs == 0)
    {
        inst.closing = true;
        AdvanceReadSequenceLocked(inst);
        wake = true;
        for (u32 m = 0; m < kFanotifyMarkCap; ++m)
            inst.marks[m].in_use = false;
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
    sync::SpinLockRelease(g_fan_lock, flags);
    if (wake)
    {
        WakeReadWaiters(inst);
        LinuxPollEventWake();
    }
}

bool FanotifyPollState(u32 idx, u64* token)
{
    *token = 0;
    if (idx >= kFanotifyPoolCap)
        return false;
    sync::SpinLockGuard guard(g_fan_lock);
    const FanInstance& inst = g_fan_pool[idx];
    // As in InotifyPollState: the ring tail makes a partial read a change too.
    *token = inst.read_sequence * kFanotifyRingCap + inst.tail;
    return inst.in_use && !inst.closing && inst.count > 0;
}

i64 FanotifyRead(u32 idx, u64 user_dst, u64 len, bool nonblocking)
{
    if (idx >= kFanotifyPoolCap)
        return kEINVAL;
    if (len < 24)
        return kEINVAL; // smaller than struct fanotify_event_metadata
    u64 expected_generation = 0;
    while (true)
    {
        FanPin pin(idx, expected_generation);
        if (!pin)
            return 0;
        if (expected_generation == 0)
            expected_generation = pin.generation;
        auto lock_flags = sync::SpinLockAcquire(g_fan_lock);
        FanInstance& inst = *pin.instance;
        if (!inst.in_use || inst.closing || inst.generation != expected_generation)
        {
            sync::SpinLockRelease(g_fan_lock, lock_flags);
            return 0;
        }
        if (inst.count == 0)
        {
            const u64 observed_sequence = __atomic_load_n(&inst.read_sequence, __ATOMIC_ACQUIRE);
            sync::SpinLockRelease(g_fan_lock, lock_flags);
            if (nonblocking)
                return kEAGAIN;
            pin.Release();
            if (WaitForReadSequence(inst, observed_sequence) == sched::WaitQueueBlockResult::Cancelled)
                return kEINTR;
            continue;
        }
        u8 stage[256];
        u64 emitted = 0;
        while (inst.count > 0)
        {
            const FanEvent& e = inst.ring[inst.tail];
            constexpr u32 kRecord = 24;
            if (emitted + kRecord > sizeof(stage) || emitted + kRecord > len)
                break;
            u8* p = stage + emitted;
            const u32 event_len = e.event_len;
            for (u32 i = 0; i < 4; ++i)
                p[i] = static_cast<u8>((event_len >> (i * 8)) & 0xFF);
            p[4] = 3; // FANOTIFY_METADATA_VERSION
            p[5] = 0; // reserved
            p[6] = 24;
            p[7] = 0; // metadata_len = 24
            for (u32 i = 0; i < 8; ++i)
                p[8 + i] = static_cast<u8>((e.mask >> (i * 8)) & 0xFF);
            // fd = -1 (FAN_NOFD) -- sub-GAP, see the file header.
            for (u32 i = 0; i < 4; ++i)
                p[16 + i] = 0xFF;
            for (u32 i = 0; i < 4; ++i)
                p[20 + i] = static_cast<u8>((e.pid >> (i * 8)) & 0xFF);
            emitted += kRecord;
            inst.tail = (inst.tail + 1) % kFanotifyRingCap;
            --inst.count;
        }
        sync::SpinLockRelease(g_fan_lock, lock_flags);
        if (emitted == 0)
            return kEINVAL;
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_dst), stage, emitted))
            return kEFAULT;
        return static_cast<i64>(emitted);
    }
}

// =====================================================
// Syscall handlers
// =====================================================

i64 DoFanotifyInit(u64 flags, u64 event_f_flags)
{
    constexpr u64 kFAN_CLOEXEC = 0x1;
    constexpr u64 kFAN_NONBLOCK = 0x2;
    constexpr u64 kONonblock = 0x800;
    // v0 emits FAN_NOFD metadata, so event_f_flags has no file descriptor to
    // apply to yet. FAN_NONBLOCK controls the notification-group fd itself.
    (void)event_f_flags;
    // Permission classes promise a blocking allow/deny loop v0 does not have:
    // refuse them rather than hand back a group that can never gate anything.
    if (!FanotifyInitClassSupported(flags))
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // Linux requires CAP_SYS_ADMIN for fanotify_init(2) because fanotify
    // observes global filesystem activity across the entire volume.
    // debug-access: not-required (filesystem-event privilege; no foreign process involved)
    if (!core::ProcessHasCap(p, core::kCapDebug))
    {
        core::RecordSandboxDenial(core::kCapDebug);
        return kEPERM;
    }
    const i32 idx = FanAlloc(p->pid);
    if (idx < 0)
        return kENFILE;

    auto kfile_result = ipc::KFileCreate(ipc::KFileKind::Fanotify, static_cast<u32>(idx), &FanotifyRelease, nullptr, 0);
    if (!kfile_result.has_value())
    {
        FanotifyRelease(static_cast<u32>(idx));
        return kENOMEM;
    }

    core::Process::LinuxFd payload{};
    payload.state = 15;
    payload.first_cluster = static_cast<u32>(idx);
    core::LinuxFdPrepared prepared{};
    const u32 status_flags = (flags & kFAN_NONBLOCK) != 0 ? kONonblock : 0;
    if (!core::LinuxFdPrepare(&prepared, payload, &kfile_result.value()->base, status_flags))
    {
        ipc::KObjectRelease(&kfile_result.value()->base);
        return kENFILE;
    }
    const i32 fd = core::LinuxFdBindLowest(p, 3, &prepared, (flags & kFAN_CLOEXEC) != 0);
    if (fd < 0)
    {
        core::LinuxFdPreparedRelease(&prepared);
        return kEMFILE;
    }
    arch::SerialWrite("[linux/fanotify] init fd=");
    arch::SerialWriteHex(static_cast<u64>(fd));
    arch::SerialWrite(" idx=");
    arch::SerialWriteHex(static_cast<u64>(idx));
    arch::SerialWrite("\n");
    return static_cast<i64>(fd);
}

i64 DoFanotifyMark(u64 fd, u64 flags, u64 mask, u64 dirfd, u64 user_path)
{
    constexpr u64 kFanMarkAdd = 0x01;
    constexpr u64 kFanMarkRemove = 0x02;
    constexpr u64 kFanMarkFlush = 0x80;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr || fd >= 16)
        return kEBADF;
    // debug-access: not-required (filesystem-event privilege; no foreign process involved)
    if (!core::ProcessHasCap(p, core::kCapDebug))
    {
        core::RecordSandboxDenial(core::kCapDebug);
        return kEPERM;
    }
    if (!core::ProcessHasCap(p, core::kCapFsRead))
    {
        core::RecordSandboxDenial(core::kCapFsRead);
        return kEACCES;
    }
    // Permission-event bits in a mark would be accepted yet never enforced.
    if (!FanotifyMarkMaskSupported(mask))
        return kEINVAL;
    // Spectre v1 nospec -- see syscall_io.cpp DoWrite for rationale.
    fd = util::MaskedIndex(fd, 16);
    core::LinuxFdAcquired acquired{};
    if (!core::LinuxFdAcquire(p, static_cast<u32>(fd), 15, &acquired))
        return kEBADF;
    const u32 idx = acquired.snapshot.first_cluster;
    if (idx >= kFanotifyPoolCap)
    {
        core::LinuxFdAcquiredRelease(&acquired);
        return kEINVAL;
    }
    char path[kFanotifyPathCap] = {};
    fs::FsWatchVolume mark_volume{};
    bool mark_matchable = false;
    if ((flags & kFanMarkFlush) == 0)
    {
        if (user_path == 0)
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEFAULT;
        }
        char canon[256] = {};
        const i64 canon_rc = CopyAndCanonicalizeLinuxPathAt(p, static_cast<i64>(dirfd), user_path, canon, true);
        if (canon_rc < 0)
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return canon_rc;
        }
        if (FanPathHasParentTraversal(canon))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEINVAL;
        }
        fs::VfsBackendTarget target{};
        if (!fs::VfsMapPathForProcess(p, canon, sizeof(canon), &target))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kENOENT;
        }
        if (!fs::VfsNodeIsValid(fs::VfsResolveForProcess(p, canon, sizeof(canon))))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kENOENT;
        }
        u32 blen = 0;
        while (blen < sizeof(target.backend_path) && target.backend_path[blen] != '\0')
            ++blen;
        if (blen == 0 || blen >= sizeof(target.backend_path))
        {
            core::LinuxFdAcquiredRelease(&acquired);
            return kEINVAL;
        }
        static_assert(sizeof(target.backend_path) <= kFanotifyPathCap, "fanotify mark must hold any backend path");
        FanCopyPath(target.backend_path, path);
        mark_volume = fs::FsWatchVolume{static_cast<u32>(target.backend), target.handle};
        mark_matchable = (target.backend != fs::VfsBackend::Ramfs && target.backend != fs::VfsBackend::Invalid);
    }
    FanPin pin(idx);
    core::LinuxFdAcquiredRelease(&acquired);
    if (!pin)
        return kEBADF;
    sync::SpinLockGuard guard(g_fan_lock);
    FanInstance& inst = *pin.instance;
    if (!inst.in_use)
    {
        return kEBADF;
    }
    if (flags & kFanMarkFlush)
    {
        for (u32 m = 0; m < kFanotifyMarkCap; ++m)
            inst.marks[m].in_use = false;
        return 0;
    }
    if (flags & kFanMarkRemove)
    {
        for (u32 m = 0; m < kFanotifyMarkCap; ++m)
        {
            if (inst.marks[m].in_use && inst.marks[m].volume.backend == mark_volume.backend &&
                inst.marks[m].volume.handle == mark_volume.handle && FanPathEqual(inst.marks[m].path, path))
            {
                inst.marks[m].in_use = false;
            }
        }
        return 0;
    }
    if ((flags & kFanMarkAdd) == 0 && flags != 0)
    {
        return kEINVAL;
    }
    // Add path (default behaviour when neither REMOVE nor FLUSH set).
    for (u32 m = 0; m < kFanotifyMarkCap; ++m)
    {
        if (inst.marks[m].in_use && inst.marks[m].volume.backend == mark_volume.backend &&
            inst.marks[m].volume.handle == mark_volume.handle && FanPathEqual(inst.marks[m].path, path))
        {
            inst.marks[m].mask |= mask;
            inst.marks[m].matchable = mark_matchable;
            return 0;
        }
    }
    for (u32 m = 0; m < kFanotifyMarkCap; ++m)
    {
        if (!inst.marks[m].in_use)
        {
            inst.marks[m].in_use = true;
            inst.marks[m].matchable = mark_matchable;
            inst.marks[m].volume = mark_volume;
            inst.marks[m].mask = mask;
            FanCopyPath(path, inst.marks[m].path);
            return 0;
        }
    }
    return kENOMEM;
}

} // namespace duetos::subsystems::linux::internal

/*
 * SysV IPC (shared memory + semaphores) — v0.
 *
 * Two engines in one TU because both share the same name+key
 * pool-allocator pattern and POSIX permission stubbing:
 *
 *   shmget / shmat / shmdt / shmctl — named shared memory.
 *     8-segment global pool. Each segment owns N physical frames
 *     (max 256 pages = 1 MiB / segment). Attach maps every frame
 *     into the caller's AS via AddressSpaceMapBorrowedRange at a
 *     bump-allocated VA in the per-process SHM arena. Detach
 *     reverses. Refcount = one allocation reference + active
 *     attaches; IPC_RMID drops the allocation reference and frees frames
 *     only when refcount hits zero.
 *
 *   semget / semop / semctl / semtimedop — named semaphore sets.
 *     8-set global pool, 16 semaphores per set. Each semaphore
 *     has a value + WaitQueue. semop runs a vector of operations
 *     atomically under the subsystem lock or blocks through a stable
 *     sequence bridge; supports
 *     the increment / decrement-with-wait / wait-on-zero shapes
 *     that real userland exercises.
 *
 * Sub-GAPs documented inline.
 */

#include "subsystems/linux/linux_ipc_scope.h"
#include "subsystems/linux/signal_deliver.h"
#include "subsystems/linux/syscall_internal.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/kheap.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "mm/uaccess_bounds.h"
#include "proc/process.h"
#include "proc/resource_domain.h"
#include "sched/sched.h"
#include "sync/spinlock.h"
#include "time/tick.h"

namespace duetos::subsystems::linux::internal
{

ipc::NamedKObjectScope LinuxIpcRequesterScope(const core::Process* process)
{
    if (core::ResourceDomainKeyIsValid(process->resource_domain))
        return ipc::MakeDomainNamedScope(process->resource_domain.slot, process->resource_domain.generation);
    return ipc::MakeProcessFallbackNamedScope(process->process_identity);
}

namespace
{

static_assert(LinuxIpcAccessErrno(LinuxIpcAccess::Hidden) == kEINVAL, "Hidden must look like a missing id");
static_assert(LinuxIpcAccessErrno(LinuxIpcAccess::Denied) == kEACCES, "Denied is -EACCES");

// A Hidden refusal is a probe for another scope's object: feed the sandbox
// denial counter (after every IPC lock is dropped) so id brute force trips
// kSandboxDenialKillThreshold like any other denied cap.
void LinuxIpcNoteHidden(bool hidden)
{
    // debug-access: not-required (denial accounting for a refused cross-scope IPC probe)
    if (hidden)
        (void)core::RecordSandboxDenial(core::kCapDebug);
}

constexpr u32 kShmPoolCap = 8;
constexpr u32 kShmMaxPages = 256; // 1 MiB / segment cap
constexpr i32 kShmAllocBusy = -2;
constexpr i32 kShmAllocScopeFull = -3;

constexpr u32 kSemPoolCap = 8;
constexpr u32 kSemPerSet = 16;
static_assert(kShmPoolCap == kSysvIpcIdPoolCapacity);
static_assert(kSemPoolCap == kSysvIpcIdPoolCapacity);

// IPC flag bits
constexpr u64 kIpcCreat = 0x200;
constexpr u64 kIpcExcl = 0x400;
constexpr u64 kIpcNowait = 0x800; // semop SEM_NOWAIT

// shmat flag bits
constexpr u64 kShmRdonly = 0x1000; // SHM_RDONLY — attach read-only

// IPC commands
constexpr u64 kIpcRmid = 0;
constexpr u64 kIpcSet = 1;
constexpr u64 kIpcStat = 2;
constexpr u64 kIpcInfo = 3;
constexpr u64 kIpc64 = 0x100;
constexpr u64 kSemGetval = 12;
constexpr u64 kSemSetval = 16;

i64 CurrentUnixSeconds()
{
    return static_cast<i64>(NowNs() / 1'000'000'000ULL);
}

// Linux page size
constexpr u64 kPage = 4096ull;

struct ShmSegment
{
    bool in_use;
    bool marked_destroy;
    bool initializing;
    u8 _pad;
    u32 refcount; // initial allocation reference + active attaches
    u64 incarnation;
    i32 key; // SysV key passed by the caller (IPC_PRIVATE = 0)
    u32 page_count;
    // Creating process. For IPC_PRIVATE (key == 0) segments — which carry no
    // sharing token — DoShmat refuses attach from any other pid so a
    // co-resident ELF cannot use a discovered private shmid to map another
    // process's segment. Keyed segments (key != 0) are shareable inside
    // `scope` (the creator's ResourceDomain); another scope needs kCapDebug
    // plus 'other' mode bits (linux_ipc_scope.h).
    u64 owner_pid;
    // Creator's namespace. Key lookup sees only this scope.
    // GAP: a ResourceDomain is a spawn tree, not a trust boundary: a reduced-cap child (SYS_PROCESS_SPAWN least-privilege, SYS_SPAWN) shares its launcher's scope with owner-class access - revisit when spawn can mint a fresh domain for reduced-cap children
    // GAP: SysV/POSIX IPC mode bits are not enforced inside one ResourceDomain (every Linux caller is uid 0, root semantics) - revisit when Linux credentials carry non-root uids
    ipc::NamedKObjectScope scope;
    u64 size_bytes;
    u32 uid;
    u32 gid;
    u32 cuid;
    u32 cgid;
    u32 mode;
    i32 lpid;
    i64 atime;
    i64 dtime;
    i64 ctime;
    mm::PhysAddr* frames; // KMalloc'd page_count entries
};

struct Semaphore
{
    i32 value;
    sched::WaitQueue wq;
};

struct SemSet
{
    bool in_use;
    bool marked_destroy;
    u8 _pad[2];
    i32 key;
    u32 nsems;
    u32 uid;
    u32 gid;
    u32 cuid;
    u32 cgid;
    u32 mode;
    u64 incarnation;
    u64 wait_sequence;
    // Creating process. Only the owner (or a kCapDebug holder) may
    // RMID / SETVAL the set, so a co-resident ELF cannot use a discovered
    // semid to destroy or poison another process's semaphores.
    u64 owner_pid;
    ipc::NamedKObjectScope scope; // creator's ResourceDomain namespace
    i64 otime;
    i64 ctime;
    Semaphore sems[kSemPerSet];
};

ShmSegment g_shm_pool[kShmPoolCap];
sync::SpinLock g_shm_lock{};
SemSet g_sem_pool[kSemPoolCap];
constinit sync::SpinLock g_sem_lock = {
    .next_ticket = 0, .now_serving = 0, .owner_cpu = 0xFFFFFFFFu, .class_id = sync::kLockClassUnclassified};

// =========================================================
// SHM helpers
// =========================================================

// The Process VM transaction is the sole lock for this per-Process ledger.
// Keep the transient states fail-closed (`in_use == true`) so exec and final
// teardown never mistake an in-flight attach/detach for an empty row:
//
//   Free -> Reserved -> Published -> Claimed -> Free
//                       ^              |
//                       +--- Restore --+
//
// A reserved row has only `in_use` set. A claimed row has shmid == 0 while
// retaining the exact published base/page tuple. The Process VM mutex excludes
// peer syscalls, so an exact tuple is sufficient here; there is no callback or
// deferred worker that can outlive the transaction and require a generation.
struct ShmAttachReservation
{
    u32 slot{static_cast<u32>(core::Process::kLinuxShmAttachCap)};
};

struct ShmAttachClaim
{
    u32 slot{static_cast<u32>(core::Process::kLinuxShmAttachCap)};
    core::Process::LinuxShmAttach published{};
};

bool ShmAttachRowReserved(const core::Process::LinuxShmAttach& row)
{
    return row.in_use && row.shmid == 0 && row.base_va == 0 && row.page_count == 0;
}

bool ShmAttachRowClaimed(const core::Process::LinuxShmAttach& row, const ShmAttachClaim& claim)
{
    return row.in_use && row.shmid == 0 && row.base_va == claim.published.base_va &&
           row.page_count == claim.published.page_count;
}

bool ShmAttachReserve(core::Process* process, ShmAttachReservation* reservation)
{
    if (process == nullptr || reservation == nullptr)
        return false;
    for (u32 slot = 0; slot < core::Process::kLinuxShmAttachCap; ++slot)
    {
        auto& row = process->linux_shm_attaches[slot];
        if (row.in_use)
            continue;
        row = {};
        row.in_use = true;
        reservation->slot = slot;
        return true;
    }
    return false;
}

bool ShmAttachAbort(core::Process* process, const ShmAttachReservation& reservation)
{
    if (process == nullptr || reservation.slot >= core::Process::kLinuxShmAttachCap)
        return false;
    auto& row = process->linux_shm_attaches[reservation.slot];
    if (!ShmAttachRowReserved(row))
        return false;
    row = {};
    return true;
}

bool ShmAttachPublish(core::Process* process, const ShmAttachReservation& reservation, u32 shmid, u64 base_va,
                      u32 page_count)
{
    if (process == nullptr || reservation.slot >= core::Process::kLinuxShmAttachCap || shmid == 0 || base_va == 0 ||
        page_count == 0)
    {
        return false;
    }
    auto& row = process->linux_shm_attaches[reservation.slot];
    if (!ShmAttachRowReserved(row))
        return false;
    row.shmid = shmid;
    row.base_va = base_va;
    row.page_count = page_count;
    return true;
}

bool ShmAttachClaimByBase(core::Process* process, u64 base_va, ShmAttachClaim* claim)
{
    if (process == nullptr || claim == nullptr || base_va == 0)
        return false;
    for (u32 slot = 0; slot < core::Process::kLinuxShmAttachCap; ++slot)
    {
        auto& row = process->linux_shm_attaches[slot];
        if (!row.in_use || row.shmid == 0 || row.base_va != base_va || row.page_count == 0)
            continue;
        claim->slot = slot;
        claim->published = row;
        row = {};
        row.in_use = true;
        row.base_va = claim->published.base_va;
        row.page_count = claim->published.page_count;
        return true;
    }
    return false;
}

bool ShmAttachRestore(core::Process* process, const ShmAttachClaim& claim)
{
    if (process == nullptr || claim.slot >= core::Process::kLinuxShmAttachCap)
        return false;
    auto& row = process->linux_shm_attaches[claim.slot];
    if (!ShmAttachRowClaimed(row, claim))
        return false;
    row = claim.published;
    return true;
}

bool ShmAttachFinish(core::Process* process, const ShmAttachClaim& claim)
{
    if (process == nullptr || claim.slot >= core::Process::kLinuxShmAttachCap)
        return false;
    auto& row = process->linux_shm_attaches[claim.slot];
    if (!ShmAttachRowClaimed(row, claim))
        return false;
    row = {};
    return true;
}

// Caller holds g_shm_lock for the complete lookup.
i32 ShmFindByKeyLocked(i32 key, const ipc::NamedKObjectScope& scope)
{
    if (key == 0) // IPC_PRIVATE
        return -1;
    for (u32 i = 0; i < kShmPoolCap; ++i)
        if (g_shm_pool[i].in_use && !g_shm_pool[i].initializing && !g_shm_pool[i].marked_destroy &&
            g_shm_pool[i].key == key && LinuxIpcKeyVisible(g_shm_pool[i].scope, scope))
            return static_cast<i32>(i);
    return -1;
}

struct ShmRetiredFrames
{
    mm::PhysAddr* frames{};
    u32 count{};
};

// Clear reusable SHM state without resetting the public-id generation. The
// static slot retires permanently once that generation reaches the bounded
// positive-int namespace maximum.
void ShmClearSlotLocked(ShmSegment& segment)
{
    const u64 incarnation = segment.incarnation;
    segment = {};
    segment.incarnation = incarnation;
}

// Caller holds g_shm_lock. Detach ownership only; physical release is a
// separate post-lock phase because FreeFrame/KFree are never spin-safe.
ShmRetiredFrames ShmRetireIfReadyLocked(ShmSegment& segment)
{
    if (!segment.in_use || segment.initializing || segment.refcount != 0 || !segment.marked_destroy)
        return {};
    ShmRetiredFrames retired{segment.frames, segment.page_count};
    ShmClearSlotLocked(segment);
    return retired;
}

void ShmReleaseRetiredFrames(const ShmRetiredFrames& retired)
{
    if (retired.frames == nullptr)
    {
        KASSERT(retired.count == 0, "linux/shm", "retired frame count without vector");
        return;
    }
    for (u32 page = 0; page < retired.count; ++page)
        mm::FreeFrame(retired.frames[page]);
    mm::KFree(retired.frames);
}

bool ShmDropReference(u32 slot, u64 expected_incarnation)
{
    if (slot >= kShmPoolCap)
        return false;
    ShmRetiredFrames retired{};
    bool dropped = false;
    const sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
    ShmSegment& segment = g_shm_pool[slot];
    if (segment.in_use && !segment.initializing && segment.incarnation == expected_incarnation && segment.refcount > 0)
    {
        --segment.refcount;
        retired = ShmRetireIfReadyLocked(segment);
        dropped = true;
    }
    sync::SpinLockRelease(g_shm_lock, lock_flags);
    ShmReleaseRetiredFrames(retired);
    return dropped;
}

// Hidden (another scope, no kCapDebug) is reported as -EINVAL exactly like a
// stale id and sets *out_hidden so the caller feeds the denial counter after
// the lock is dropped; Denied (kCapDebug, mode bits refuse) is -EACCES.
i64 ShmValidateAttachIngress(u32 slot, u64 expected_incarnation, u64 requester_pid,
                             const ipc::NamedKObjectScope& requester_scope, bool requester_has_debug, u32 want,
                             bool* out_hidden)
{
    *out_hidden = false;
    if (slot >= kShmPoolCap)
        return kEINVAL;
    const sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
    const ShmSegment& segment = g_shm_pool[slot];
    i64 result = 0;
    if (!segment.in_use || segment.initializing || segment.marked_destroy ||
        segment.incarnation != expected_incarnation || segment.frames == nullptr || segment.page_count == 0)
    {
        result = kEINVAL;
    }
    else
    {
        const LinuxIpcAccess access =
            LinuxIpcCheckAccess(segment.scope, segment.mode, requester_scope, requester_has_debug, want);
        if (access != LinuxIpcAccess::Allowed)
        {
            *out_hidden = access == LinuxIpcAccess::Hidden;
            result = LinuxIpcAccessErrno(access);
        }
        else if (segment.key == 0 && segment.owner_pid != requester_pid)
        {
            result = kEACCES;
        }
    }
    sync::SpinLockRelease(g_shm_lock, lock_flags);
    return result;
}

i64 ShmAlloc(i32 key, u64 size, u64 owner_pid, const ipc::NamedKObjectScope& scope, u32 mode)
{
    if (size == 0 || size > static_cast<u64>(kShmMaxPages) * kPage)
        return -1;
    const u64 page_count = (size + kPage - 1) / kPage;
    if (page_count == 0 || page_count > kShmMaxPages)
        return -1;
    const i64 now_sec = CurrentUnixSeconds();

    u32 slot = kShmPoolCap;
    sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
    // Duplicate-key detection and the per-scope slot share look only at this
    // scope's segments: the same key in another domain is an unrelated object.
    u32 live_in_scope = 0;
    for (u32 i = 0; i < kShmPoolCap; ++i)
    {
        const ShmSegment& segment = g_shm_pool[i];
        if (!segment.in_use || !LinuxIpcKeyVisible(segment.scope, scope))
            continue;
        ++live_in_scope;
        if (key != 0 && !segment.marked_destroy && segment.key == key)
        {
            sync::SpinLockRelease(g_shm_lock, lock_flags);
            return kShmAllocBusy;
        }
    }
    if (!LinuxIpcScopeHasRoom(live_in_scope))
    {
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        return kShmAllocScopeFull;
    }
    for (u32 i = 0; i < kShmPoolCap; ++i)
    {
        if (g_shm_pool[i].in_use || g_shm_pool[i].incarnation >= kSysvIpcIdGenerationMax)
            continue;
        ShmSegment& segment = g_shm_pool[i];
        ShmClearSlotLocked(segment);
        ++segment.incarnation;
        segment.in_use = true;
        segment.initializing = true;
        segment.refcount = 1; // shmget owns the initial reference
        segment.key = key;
        segment.owner_pid = owner_pid;
        segment.scope = scope;
        segment.page_count = static_cast<u32>(page_count);
        segment.size_bytes = size;
        segment.uid = 0;
        segment.gid = 0;
        segment.cuid = 0;
        segment.cgid = 0;
        segment.mode = mode & kLinuxIpcModeMask;
        segment.lpid = 0;
        segment.atime = 0;
        segment.dtime = 0;
        segment.ctime = now_sec;
        slot = i;
        break;
    }
    sync::SpinLockRelease(g_shm_lock, lock_flags);
    if (slot == kShmPoolCap)
        return -1;

    // All fallible allocation and zero-fill work happens after the slot is
    // marked Initializing and after the global metadata lock is released.
    auto* frames = static_cast<mm::PhysAddr*>(mm::KMalloc(sizeof(mm::PhysAddr) * page_count));
    u32 allocated = 0;
    if (frames != nullptr)
    {
        for (; allocated < page_count; ++allocated)
        {
            const mm::PhysAddr frame = mm::AllocateUserFrame().value_or(mm::kNullFrame);
            if (frame == mm::kNullFrame)
                break;
            volatile u8* page = reinterpret_cast<u8*>(mm::PhysToVirt(frame));
            for (u32 byte = 0; byte < kPage; ++byte)
                page[byte] = 0;
            frames[allocated] = frame;
        }
    }

    const bool allocation_ok = frames != nullptr && allocated == page_count;
    bool published = false;
    u32 published_id = 0;
    lock_flags = sync::SpinLockAcquire(g_shm_lock);
    ShmSegment& segment = g_shm_pool[slot];
    if (segment.in_use && segment.initializing && segment.frames == nullptr && segment.key == key &&
        segment.owner_pid == owner_pid && segment.scope == scope && segment.page_count == page_count)
    {
        if (allocation_ok)
        {
            segment.frames = frames;
            segment.initializing = false;
            published_id = SysvIpcEncodeId(SysvIpcIdFamily::SharedMemory, slot, segment.incarnation);
            KASSERT(published_id != 0, "linux/shm", "published segment has unencodable id");
            published = true;
        }
        else
        {
            ShmClearSlotLocked(segment);
        }
    }
    sync::SpinLockRelease(g_shm_lock, lock_flags);

    if (!published)
    {
        for (u32 page = 0; page < allocated; ++page)
            mm::FreeFrame(frames[page]);
        if (frames != nullptr)
            mm::KFree(frames);
        return -1;
    }
    return published_id;
}


} // namespace

// =========================================================
// shmget / shmat / shmdt / shmctl
// =========================================================

i64 DoShmget(u64 key, u64 size, u64 shmflg)
{
    core::Process* process = core::CurrentProcess();
    if (process == nullptr)
        return -22;
    const i32 ikey = static_cast<i32>(key);
    const bool create = (shmflg & kIpcCreat) != 0;
    const bool excl = (shmflg & kIpcExcl) != 0;
    // Computed before any IPC lock: no capability lock nests under g_shm_lock.
    const ipc::NamedKObjectScope scope = LinuxIpcRequesterScope(process);

    // A concurrent creator leaves a short-lived Initializing row. Yield
    // outside the spin lock until its synchronous allocator publishes or
    // rolls back, preserving Linux key semantics without duplicate segments
    // or a transient EAGAIN result.
    while (true)
    {
        if (ikey != 0)
        {
            bool initializing = false;
            sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
            const i32 existing = ShmFindByKeyLocked(ikey, scope);
            if (existing >= 0)
            {
                if (create && excl)
                {
                    sync::SpinLockRelease(g_shm_lock, lock_flags);
                    return -17; // -EEXIST
                }
                const ShmSegment& segment = g_shm_pool[static_cast<u32>(existing)];
                if (size > segment.size_bytes)
                {
                    sync::SpinLockRelease(g_shm_lock, lock_flags);
                    return -22; // -EINVAL: existing segment is smaller than requested
                }
                const u32 id =
                    SysvIpcEncodeId(SysvIpcIdFamily::SharedMemory, static_cast<u32>(existing), segment.incarnation);
                KASSERT(id != 0, "linux/shm", "key lookup found unencodable segment id");
                sync::SpinLockRelease(g_shm_lock, lock_flags);
                return id;
            }
            for (u32 slot = 0; slot < kShmPoolCap; ++slot)
            {
                const ShmSegment& segment = g_shm_pool[slot];
                if (segment.in_use && segment.initializing && !segment.marked_destroy && segment.key == ikey &&
                    LinuxIpcKeyVisible(segment.scope, scope))
                {
                    initializing = true;
                    break;
                }
            }
            sync::SpinLockRelease(g_shm_lock, lock_flags);
            if (initializing)
            {
                sched::SchedYield();
                continue;
            }
            if (!create)
                return -2; // -ENOENT
        }

        if (size == 0 || size > static_cast<u64>(kShmMaxPages) * kPage)
            return kEINVAL;

        const i64 id = ShmAlloc(ikey, size, process->pid, scope, static_cast<u32>(shmflg & kLinuxIpcModeMask));
        if (id == kShmAllocBusy)
        {
            sched::SchedYield();
            continue;
        }
        if (id < 0)
            return -28; // -ENOSPC (pool full, or this scope's share of it is used up)
        arch::SerialWrite("[linux/shm] alloc id=");
        arch::SerialWriteHex(static_cast<u64>(id));
        arch::SerialWrite(" key=");
        arch::SerialWriteHex(static_cast<u64>(ikey));
        arch::SerialWrite(" size=");
        arch::SerialWriteHex(size);
        arch::SerialWrite("\n");
        return id;
    }
}

i64 DoShmat(u64 shmid, u64 shmaddr, u64 shmflg)
{
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(shmid, SysvIpcIdFamily::SharedMemory, &decoded))
        return -22; // -EINVAL
    const u32 idx = decoded.index;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -22;
    // Scope, cap and requested access are derived before any IPC lock.
    const ipc::NamedKObjectScope requester_scope = LinuxIpcRequesterScope(p);
    // debug-access: not-required (cross-scope attach is gated by mode bits only the creating scope can set; IPC_SET across scopes is refused)
    const bool requester_has_debug = core::ProcessHasCap(p, core::kCapDebug);
    const u32 want = ((shmflg & kShmRdonly) != 0) ? kLinuxIpcWantRead : (kLinuxIpcWantRead | kLinuxIpcWantWrite);
    bool ingress_hidden = false;
    const i64 ingress_result = ShmValidateAttachIngress(idx, decoded.generation, p->pid, requester_scope,
                                                        requester_has_debug, want, &ingress_hidden);
    LinuxIpcNoteHidden(ingress_hidden);
    if (ingress_result != 0)
        return ingress_result;

    // Outermost transaction: attach-row selection, VA selection, borrowed
    // PTE commit, and row/cursor publication are one Process operation.
    core::ScopedProcessVmTransaction vm_transaction(p);

    // Pick a base VA. shmaddr == 0 → bump-allocate from arena.
    u64 base = (shmaddr == 0) ? p->linux_shm_cursor : shmaddr;
    if ((base & (kPage - 1)) != 0)
        return -22; // misaligned

    // Reject attach targets in the kernel half — without this an
    // attacker holding a SysV shm key can pass shmaddr =
    // 0xFFFFFFFF80000000 and drive AddressSpaceMapBorrowedRange past
    // its kUserMax PanicAs gate (kernel DoS via mm/address_space.cpp).
    constexpr u64 kShmUserMaxExclusive = ::duetos::mm::kUserVaTopExclusive;
    if (base >= kShmUserMaxExclusive)
        return -22; // -EINVAL

    // Reserve a fail-closed ledger row before pinning frames or touching PTEs.
    // Every failure below aborts this exact row before the VM lock is dropped.
    ShmAttachReservation reservation{};
    if (!ShmAttachReserve(p, &reservation))
        return -24; // -EMFILE

    // Pin the segment under the IRQ-safe global metadata lock, then release
    // that lock before page-table allocation or TLB work. The retained
    // reference keeps `frames` stable through map or rollback.
    sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
    auto& seg = g_shm_pool[idx];
    const bool exact_identity =
        seg.in_use && !seg.initializing && !seg.marked_destroy && seg.incarnation == decoded.generation;
    const LinuxIpcAccess scope_access =
        exact_identity ? LinuxIpcCheckAccess(seg.scope, seg.mode, requester_scope, requester_has_debug, want)
                       : LinuxIpcAccess::Allowed;
    const bool denied_private = exact_identity && seg.key == 0 && seg.owner_pid != p->pid;
    const bool ref_saturated = exact_identity && seg.refcount == ~u32{0};
    i64 pin_error = 0;
    if (!exact_identity)
        pin_error = kEIDRM;
    else if (scope_access != LinuxIpcAccess::Allowed)
        pin_error = LinuxIpcAccessErrno(scope_access);
    else if (denied_private)
        pin_error = kEACCES;
    else if (ref_saturated)
        pin_error = -24; // -EMFILE
    else if (seg.frames == nullptr || seg.page_count == 0)
        pin_error = kEINVAL;
    if (pin_error != 0)
    {
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        LinuxIpcNoteHidden(scope_access == LinuxIpcAccess::Hidden);
        const bool aborted = ShmAttachAbort(p, reservation);
        KASSERT(aborted, "linux/shm", "segment revalidation lost reserved attach row");
        return pin_error;
    }
    // Snapshot and retain the exact frame vector in one locked step.
    mm::PhysAddr* const frames = seg.frames;
    const u32 pages = seg.page_count;
    ++seg.refcount;
    seg.lpid = static_cast<i32>(p->pid);
    sync::SpinLockRelease(g_shm_lock, lock_flags);
    {
        const i64 now_sec = CurrentUnixSeconds();
        const sync::IrqFlags ts_flags = sync::SpinLockAcquire(g_shm_lock);
        if (seg.in_use && seg.incarnation == decoded.generation)
            seg.atime = now_sec;
        sync::SpinLockRelease(g_shm_lock, ts_flags);
    }

    // Check the VA range against the pinned page count. A page past
    // the user half would trip AddressSpaceMapBorrowedRange's
    // PanicAs gate (kernel halt) rather than fail gracefully.
    if (base >= kShmUserMaxExclusive || static_cast<u64>(pages) * kPage > (kShmUserMaxExclusive - base))
    {
        const bool dropped = ShmDropReference(idx, decoded.generation);
        KASSERT(dropped, "linux/shm", "range rejection lost segment reference");
        const bool aborted = ShmAttachAbort(p, reservation);
        KASSERT(aborted, "linux/shm", "range rejection lost reserved attach row");
        return -22; // -EINVAL
    }

    // SHM_RDONLY drops the writable bit so a read-only attach can't be used to
    // mutate the segment. Default (no flag) keeps the writable mapping.
    const u64 kFlags = (shmflg & kShmRdonly) != 0
                           ? (mm::kPagePresent | mm::kPageUser | mm::kPageNoExecute)
                           : (mm::kPagePresent | mm::kPageWritable | mm::kPageUser | mm::kPageNoExecute);
    // Atomic range mapping either publishes every PTE or none of them. The
    // segment reference above keeps the frame vector alive while this sleeps.
    if (!mm::AddressSpaceMapBorrowedRange(p->as, base, frames, pages, kFlags))
    {
        const bool dropped = ShmDropReference(idx, decoded.generation);
        KASSERT(dropped, "linux/shm", "map refusal lost segment reference");
        const bool aborted = ShmAttachAbort(p, reservation);
        KASSERT(aborted, "linux/shm", "map refusal lost reserved attach row");
        return -12; // -ENOMEM
    }
    // refcount already bumped above (segment pinned); attach recorded below.

    if (!ShmAttachPublish(p, reservation, static_cast<u32>(shmid), base, pages))
    {
        // Restore ownership before releasing the segment reference. Exact
        // expected-frame unmap cannot clear a newer borrowed view at this VA.
        const bool unmapped = mm::AddressSpaceUnmapBorrowedRangeExpected(p->as, base, frames, pages);
        KASSERT(unmapped, "linux/shm", "attach publish rollback mismatched borrowed frames");
        const bool aborted = ShmAttachAbort(p, reservation);
        KASSERT(aborted, "linux/shm", "attach publish rollback lost reserved row");
        const bool dropped = ShmDropReference(idx, decoded.generation);
        KASSERT(dropped, "linux/shm", "publish rollback lost segment reference");
        return -12;
    }
    if (shmaddr == 0)
        p->linux_shm_cursor = base + pages * kPage;

    arch::SerialWrite("[linux/shm] attach pid=");
    arch::SerialWriteHex(p->pid);
    arch::SerialWrite(" shmid=");
    arch::SerialWriteHex(shmid);
    arch::SerialWrite(" va=");
    arch::SerialWriteHex(base);
    arch::SerialWrite(" pages=");
    arch::SerialWriteHex(pages);
    arch::SerialWrite("\n");
    return static_cast<i64>(base);
}

i64 DoShmdt(u64 shmaddr)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -22;

    core::ScopedProcessVmTransaction vm_transaction(p);
    ShmAttachClaim claim{};
    if (!ShmAttachClaimByBase(p, shmaddr, &claim))
        return -22;

    // shmdt unmaps the attachment, so a sealed (mseal(2)) range refuses it
    // exactly as munmap does.
    if (LinuxIsRangeSealed(p->pid, claim.published.base_va, static_cast<u64>(claim.published.page_count) * kPage))
    {
        const bool restored = ShmAttachRestore(p, claim);
        KASSERT(restored, "linux/shm", "sealed detach row could not be restored");
        return -1; // -EPERM
    }

    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(claim.published.shmid, SysvIpcIdFamily::SharedMemory, &decoded))
    {
        const bool restored = ShmAttachRestore(p, claim);
        KASSERT(restored, "linux/shm", "invalid detach row could not be restored");
        return -22;
    }
    const u32 idx = decoded.index;

    // Snapshot the pinned segment vector under the metadata critical section,
    // then drop it before the sleepable AddressSpace transaction.
    mm::PhysAddr* frames = nullptr;
    const sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
    ShmSegment& seg = g_shm_pool[idx];
    if (seg.in_use && !seg.initializing && seg.incarnation == decoded.generation && seg.frames != nullptr &&
        seg.page_count == claim.published.page_count && seg.refcount > 0)
    {
        frames = seg.frames;
    }
    sync::SpinLockRelease(g_shm_lock, lock_flags);
    if (frames == nullptr)
    {
        const bool restored = ShmAttachRestore(p, claim);
        KASSERT(restored, "linux/shm", "segment mismatch could not restore claimed attach row");
        return -22;
    }

    if (!mm::AddressSpaceUnmapBorrowedRangeExpected(p->as, claim.published.base_va, frames, claim.published.page_count))
    {
        const bool restored = ShmAttachRestore(p, claim);
        KASSERT(restored, "linux/shm", "failed exact unmap could not restore claimed attach row");
        return -22;
    }

    const bool finished = ShmAttachFinish(p, claim);
    KASSERT(finished, "linux/shm", "successful exact unmap lost claimed attach row");

    // Only after the PTEs and ledger row are gone may the attach reference
    // release the frame vector.
    {
        const i64 now_sec = CurrentUnixSeconds();
        const sync::IrqFlags ts_flags = sync::SpinLockAcquire(g_shm_lock);
        if (seg.in_use && seg.incarnation == decoded.generation)
        {
            seg.dtime = now_sec;
            seg.lpid = static_cast<i32>(p->pid);
        }
        sync::SpinLockRelease(g_shm_lock, ts_flags);
    }
    const bool dropped = ShmDropReference(idx, decoded.generation);
    KASSERT(dropped, "linux/shm", "successful detach lost segment reference");
    return 0;
}

void LinuxShmDrainProcess(core::Process* p)
{
    // Release every SHM attachment this process still holds at exit.
    //
    // DoShmat pins the segment with ++refcount and records the attach in
    // p->linux_shm_attaches[]. Before this drain existed, the only path that
    // dropped that reference was an explicit shmdt(2) — so a process that
    // exited while still attached, normally or by fault, leaked the reference
    // permanently. ShmRetireIfReadyLocked retires only at refcount == 0,
    // so the segment could never be collected and its pool slot never
    // returned. With kShmPoolCap == 8, eight such exits exhaust SysV SHM for
    // the rest of the boot, along with the backing frames.
    //
    // ProcessRelease calls this with no competing syscall and before releasing
    // the sole AddressSpace reference. Exact unmap precedes every attach-ref
    // drop, so no borrowed PTE can name a frame returned to the allocator.
    if (p == nullptr)
        return;
    for (u32 i = 0; i < core::Process::kLinuxShmAttachCap; ++i)
    {
        auto& att = p->linux_shm_attaches[i];
        if (!att.in_use)
            continue;
        SysvIpcDecodedId decoded{};
        if (!SysvIpcDecodeId(att.shmid, SysvIpcIdFamily::SharedMemory, &decoded))
        {
            att = {};
            continue;
        }
        const u32 idx = decoded.index;

        // Keep the attach reference live while taking an exact frame snapshot
        // and unmapping. If an invariant mismatch occurs, leak the reference
        // rather than free frames beneath a surviving borrowed PTE; AS teardown
        // immediately after this drain will still remove that PTE.
        mm::PhysAddr* frames = nullptr;
        const sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
        ShmSegment& segment = g_shm_pool[idx];
        if (segment.in_use && !segment.initializing && segment.incarnation == decoded.generation &&
            segment.frames != nullptr && segment.refcount > 0 && segment.page_count == att.page_count)
        {
            frames = segment.frames;
        }
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        if (frames == nullptr || p->as == nullptr ||
            !mm::AddressSpaceUnmapBorrowedRangeExpected(p->as, att.base_va, frames, att.page_count))
        {
            arch::SerialWrite("[linux/shm] drain kept ref after exact-unmap mismatch pid=");
            arch::SerialWriteHex(p->pid);
            arch::SerialWrite(" va=");
            arch::SerialWriteHex(att.base_va);
            arch::SerialWrite("\n");
            continue;
        }

        att = {};
        const bool dropped = ShmDropReference(idx, decoded.generation);
        KASSERT(dropped, "linux/shm", "drain exact unmap lost segment reference");
    }
}

i64 DoShmctl(u64 shmid, u64 cmd, u64 user_buf)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -22;
    cmd &= ~kIpc64;
    if (cmd == kIpcInfo)
    {
        // Linux treats shmid as an ignored nonnegative int for IPC_INFO and
        // returns the highest occupied raw table index (zero when empty).
        if (shmid > kSysvIpcIdMax)
            return kEINVAL;
        u32 highest_index = 0;
        const ipc::NamedKObjectScope info_scope = LinuxIpcRequesterScope(p);
        sync::IrqFlags info_lock_flags = sync::SpinLockAcquire(g_shm_lock);
        for (u32 slot = 0; slot < kShmPoolCap; ++slot)
        {
            const ShmSegment& segment = g_shm_pool[slot];
            // Other scopes' segments count as absent, so the table index
            // cannot enumerate another domain's objects.
            if (segment.in_use && !segment.initializing && LinuxIpcKeyVisible(segment.scope, info_scope))
                highest_index = slot;
        }
        sync::SpinLockRelease(g_shm_lock, info_lock_flags);
        return highest_index;
    }
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(shmid, SysvIpcIdFamily::SharedMemory, &decoded))
        return -22;
    const u32 idx = decoded.index;
    // debug-access: not-required (ipc object ownership override; segment lifetime/stat only, attach never uses it)
    const bool has_debug =
        cmd == kIpcRmid ? core::ProcessHasCap(p, core::kCapServiceControl) : core::ProcessHasCap(p, core::kCapDebug);
    // Cross-scope destroy (IPC_RMID) needs kCapServiceControl, not bare kCapDebug: a debug
    // holder must not be able to destroy another domain's object (DoS).
    const ipc::NamedKObjectScope requester_scope = LinuxIpcRequesterScope(p);
    // Mutating ctl needs the owner scope or kCapDebug (mode is moot, want 0);
    // everything else reads the object's metadata.
    const u32 want = cmd == kIpcSet ? kLinuxIpcWantSet : (cmd == kIpcRmid ? 0u : kLinuxIpcWantRead);
    sync::IrqFlags lock_flags = sync::SpinLockAcquire(g_shm_lock);
    ShmSegment& seg = g_shm_pool[idx];
    if (!seg.in_use || seg.initializing || seg.marked_destroy || seg.incarnation != decoded.generation)
    {
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        return -22;
    }
    const LinuxIpcAccess scope_access = LinuxIpcCheckAccess(seg.scope, seg.mode, requester_scope, has_debug, want);
    if (scope_access != LinuxIpcAccess::Allowed)
    {
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        LinuxIpcNoteHidden(scope_access == LinuxIpcAccess::Hidden);
        return LinuxIpcAccessErrno(scope_access);
    }
    // IPC_RMID / IPC_SET mutate shared state — only the creating
    // process (or a kCapDebug holder) may. Without this a co-resident
    // ELF could RMID a segment it never created, dropping the owner's
    // initial reference (a second RMID then frees the frames while a
    // peer still has them mapped — a cross-process UAF).
    const bool is_owner = (seg.owner_pid == p->pid) || has_debug;
    if ((cmd == kIpcRmid || cmd == kIpcSet) && !is_owner)
    {
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        return -1; // -EPERM
    }
    if (cmd == kIpcRmid)
    {
        seg.marked_destroy = true;
        if (seg.refcount > 0)
            --seg.refcount; // drop the shmget initial reference
        const ShmRetiredFrames retired = ShmRetireIfReadyLocked(seg);
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        ShmReleaseRetiredFrames(retired);
        return 0;
    }
    if (cmd == kIpcStat)
    {
        if (seg.key == 0 && !is_owner)
        {
            sync::SpinLockRelease(g_shm_lock, lock_flags);
            return kEACCES;
        }
        if (user_buf == 0)
        {
            sync::SpinLockRelease(g_shm_lock, lock_flags);
            return kEFAULT;
        }
        const u64 nattch = (!seg.marked_destroy && seg.refcount > 0) ? (seg.refcount - 1u) : seg.refcount;
        LinuxShmid64Ds ds{};
        LinuxFillShmid64Ds(&ds, seg.key, seg.uid, seg.gid, seg.cuid, seg.cgid, seg.mode,
                           static_cast<u16>(seg.incarnation & 0xFFFFu), seg.size_bytes, seg.atime, seg.dtime, seg.ctime,
                           static_cast<i32>(seg.owner_pid), seg.lpid, nattch);
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), &ds, sizeof(ds)))
            return kEFAULT;
        return 0;
    }
    if (cmd == kIpcSet)
    {
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        if (user_buf == 0)
            return kEFAULT;
        LinuxShmid64Ds in_ds{};
        if (!mm::CopyFromUser(&in_ds, reinterpret_cast<const void*>(user_buf), sizeof(in_ds)))
            return kEFAULT;
        const i64 now_sec = CurrentUnixSeconds();
        lock_flags = sync::SpinLockAcquire(g_shm_lock);
        if (!seg.in_use || seg.initializing || seg.marked_destroy || seg.incarnation != decoded.generation)
        {
            sync::SpinLockRelease(g_shm_lock, lock_flags);
            return kEIDRM;
        }
        if (!((seg.owner_pid == p->pid) || has_debug))
        {
            sync::SpinLockRelease(g_shm_lock, lock_flags);
            return kEPERM;
        }
        LinuxApplyIpcPermSet(&seg.uid, &seg.gid, &seg.mode, in_ds.shm_perm);
        seg.ctime = now_sec;
        sync::SpinLockRelease(g_shm_lock, lock_flags);
        return 0;
    }
    sync::SpinLockRelease(g_shm_lock, lock_flags);
    return -22;
}

// =========================================================
// semget / semop / semctl / semtimedop
// =========================================================

namespace
{

constexpr i64 kSemVmx = 32767;
constexpr u64 kMaxRelativeWaitTicks = ~u64{0} >> 1;

void SemWaitSequencePublishLocked(u64* sequence)
{
    const u64 observed = __atomic_load_n(sequence, __ATOMIC_RELAXED);
    if (observed != ~u64{0})
        __atomic_store_n(sequence, observed + 1, __ATOMIC_RELEASE);
}

u64 SemWaitSequenceSnapshotLocked(const u64* sequence)
{
    return __atomic_load_n(sequence, __ATOMIC_ACQUIRE);
}

struct SemDeadline
{
    bool finite;
    u64 deadline_tick;
};

bool SemDeadlineReached(u64 now, u64 deadline)
{
    return static_cast<i64>(now - deadline) >= 0;
}

i64 LoadSemDeadline(u64 user_timeout, SemDeadline* deadline)
{
    deadline->finite = user_timeout != 0;
    deadline->deadline_tick = 0;
    if (!deadline->finite)
        return 0;

    struct
    {
        i64 tv_sec;
        i64 tv_nsec;
    } ts;
    if (!mm::CopyFromUser(&ts, reinterpret_cast<const void*>(user_timeout), sizeof(ts)))
        return kEFAULT;
    if (ts.tv_sec < 0 || ts.tv_nsec < 0 || ts.tv_nsec >= 1'000'000'000)
        return kEINVAL;

    const u64 period_ns = ::duetos::time::TickPeriodNs();
    if (period_ns == 0)
        return kEINVAL;

    constexpr u64 kMax = ~u64{0};
    const u64 sec = static_cast<u64>(ts.tv_sec);
    const u64 nsec = static_cast<u64>(ts.tv_nsec);
    u64 relative_ticks = kMaxRelativeWaitTicks;
    if (sec <= (kMax - nsec) / 1'000'000'000ull)
    {
        const u64 relative_ns = sec * 1'000'000'000ull + nsec;
        relative_ticks =
            relative_ns > kMax - (period_ns - 1) ? kMaxRelativeWaitTicks : (relative_ns + (period_ns - 1)) / period_ns;
        if (relative_ticks > kMaxRelativeWaitTicks)
            relative_ticks = kMaxRelativeWaitTicks;
    }
    deadline->deadline_tick = sched::SchedNowTicks() + relative_ticks;
    return 0;
}

i64 SemWaitCancellable(sched::WaitQueue* wq, const u64* sequence, u64 observed_sequence, const SemDeadline& deadline)
{
    const u64 now = sched::SchedNowTicks();

    sched::WaitQueueBlockResult result;
    if (!deadline.finite && observed_sequence != ~u64{0})
    {
        result = sched::WaitQueueBlockIfSequenceUnchangedCancellable(wq, sequence, observed_sequence);
    }
    else
    {
        // A zero-tick scheduler call still classifies cancellation and a
        // concurrent sequence publication before reporting timeout.
        u64 wait_ticks =
            deadline.finite ? (SemDeadlineReached(now, deadline.deadline_tick) ? 0 : deadline.deadline_tick - now) : 1;
        if (observed_sequence == ~u64{0} && wait_ticks > 1)
            wait_ticks = 1;
        result =
            sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(wq, sequence, observed_sequence, wait_ticks);
    }

    if (result == sched::WaitQueueBlockResult::Cancelled)
        return kEINTR;
    if (result == sched::WaitQueueBlockResult::TimedOut)
    {
        if (!deadline.finite)
            return 0;
        if (observed_sequence == ~u64{0} && !SemDeadlineReached(sched::SchedNowTicks(), deadline.deadline_tick))
            return 0;
        return kEAGAIN;
    }
    return 0;
}

i32 SemFindByKeyLocked(i32 key, const ipc::NamedKObjectScope& scope)
{
    if (key == 0)
        return -1;
    for (u32 i = 0; i < kSemPoolCap; ++i)
        if (g_sem_pool[i].in_use && !g_sem_pool[i].marked_destroy && g_sem_pool[i].key == key &&
            LinuxIpcKeyVisible(g_sem_pool[i].scope, scope))
            return static_cast<i32>(i);
    return -1;
}

i32 SemAllocLocked(i32 key, u32 nsems, u64 owner_pid, const ipc::NamedKObjectScope& scope, u32 mode, i64 now_sec)
{
    if (nsems == 0 || nsems > kSemPerSet)
        return -1;
    // One scope may hold only its share of the pool (-ENOSPC for the caller).
    u32 live_in_scope = 0;
    for (u32 i = 0; i < kSemPoolCap; ++i)
        if (g_sem_pool[i].in_use && LinuxIpcKeyVisible(g_sem_pool[i].scope, scope))
            ++live_in_scope;
    if (!LinuxIpcScopeHasRoom(live_in_scope))
        return -1;
    for (u32 i = 0; i < kSemPoolCap; ++i)
    {
        if (g_sem_pool[i].in_use || g_sem_pool[i].incarnation >= kSysvIpcIdGenerationMax)
            continue;
        SemSet& s = g_sem_pool[i];
        ++s.incarnation;
        s.in_use = true;
        s.marked_destroy = false;
        s.key = key;
        s.nsems = nsems;
        s.uid = 0;
        s.gid = 0;
        s.cuid = 0;
        s.cgid = 0;
        s.mode = mode & kLinuxIpcModeMask;
        s.owner_pid = owner_pid;
        s.scope = scope;
        s.otime = 0;
        s.ctime = now_sec;
        for (u32 j = 0; j < kSemPerSet; ++j)
            s.sems[j].value = 0;
        // WaitQueue links are persistent static-slot state. At a saturated
        // epoch, a removed incarnation's one-tick fallback may still be
        // scheduler-linked while this slot is reused, so never reset them
        // outside g_sched_lock.
        SemWaitSequencePublishLocked(&s.wait_sequence);
        return static_cast<i32>(i);
    }
    return -1;
}

} // namespace

i64 DoSemget(u64 key, u64 nsems, u64 semflg)
{
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return -22;
    const i32 ikey = static_cast<i32>(key);
    const bool create = (semflg & kIpcCreat) != 0;
    const bool excl = (semflg & kIpcExcl) != 0;
    const i64 now_sec = CurrentUnixSeconds();
    // Computed before g_sem_lock: no capability lock nests under it.
    const ipc::NamedKObjectScope scope = LinuxIpcRequesterScope(p);
    auto lock_flags = sync::SpinLockAcquire(g_sem_lock);
    if (ikey != 0)
    {
        const i32 existing = SemFindByKeyLocked(ikey, scope);
        if (existing >= 0)
        {
            if (create && excl)
            {
                sync::SpinLockRelease(g_sem_lock, lock_flags);
                return -17;
            }
            const SemSet& set = g_sem_pool[static_cast<u32>(existing)];
            if (nsems > set.nsems)
            {
                sync::SpinLockRelease(g_sem_lock, lock_flags);
                return kEINVAL;
            }
            const u32 id = SysvIpcEncodeId(SysvIpcIdFamily::Semaphore, static_cast<u32>(existing), set.incarnation);
            KASSERT(id != 0, "linux/sem", "key lookup found unencodable semaphore id");
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return id;
        }
        if (!create)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return -2;
        }
    }
    if (nsems == 0 || nsems > kSemPerSet)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return kEINVAL;
    }
    const i32 idx = SemAllocLocked(ikey, static_cast<u32>(nsems), p->pid, scope,
                                   static_cast<u32>(semflg & kLinuxIpcModeMask), now_sec);
    u32 id = 0;
    if (idx >= 0)
    {
        const SemSet& set = g_sem_pool[static_cast<u32>(idx)];
        id = SysvIpcEncodeId(SysvIpcIdFamily::Semaphore, static_cast<u32>(idx), set.incarnation);
        KASSERT(id != 0, "linux/sem", "published semaphore set has unencodable id");
    }
    sync::SpinLockRelease(g_sem_lock, lock_flags);
    if (idx < 0)
        return -28;
    arch::SerialWrite("[linux/sem] alloc id=");
    arch::SerialWriteHex(id);
    arch::SerialWrite(" key=");
    arch::SerialWriteHex(static_cast<u64>(ikey));
    arch::SerialWrite(" nsems=");
    arch::SerialWriteHex(nsems);
    arch::SerialWrite("\n");
    return id;
}

namespace
{

struct SemBuf
{
    u16 sem_num;
    i16 sem_op;
    i16 sem_flg;
};

enum class SemApplyResult : u8
{
    Applied,
    WouldBlock,
    Invalid,
    OutOfRange,
};

// Validate and apply the complete vector while g_sem_lock is held. No state is
// changed unless every operation can complete.
SemApplyResult SemTryApplyLocked(SemSet& s, const SemBuf* ops, u32 nops, u32* block_idx_out, bool* block_nowait_out)
{
    // Linux evaluates a vector in order and rolls every provisional change
    // back if a later operation blocks. Stage all values so repeated sem_num
    // entries observe earlier operations without mutating the live set.
    i64 staged[kSemPerSet]{};
    for (u32 i = 0; i < s.nsems; ++i)
        staged[i] = s.sems[i].value;

    for (u32 i = 0; i < nops; ++i)
    {
        const u32 sn = ops[i].sem_num;
        if (sn >= s.nsems)
            return SemApplyResult::Invalid;
        const i32 op = ops[i].sem_op;
        if (op == 0)
        {
            if (staged[sn] != 0)
            {
                *block_idx_out = sn;
                *block_nowait_out = (static_cast<u64>(static_cast<u16>(ops[i].sem_flg)) & kIpcNowait) != 0;
                return SemApplyResult::WouldBlock;
            }
            continue;
        }

        const i64 next = staged[sn] + op;
        if (next < 0)
        {
            *block_idx_out = sn;
            *block_nowait_out = (static_cast<u64>(static_cast<u16>(ops[i].sem_flg)) & kIpcNowait) != 0;
            return SemApplyResult::WouldBlock;
        }
        if (next > kSemVmx)
            return SemApplyResult::OutOfRange;
        staged[sn] = next;
    }

    for (u32 i = 0; i < s.nsems; ++i)
        s.sems[i].value = static_cast<i32>(staged[i]);
    return SemApplyResult::Applied;
}

// Publishes wait_sequence under g_sem_lock, then releases g_sem_lock BEFORE
// waking waiters so g_sched_lock is never nested underneath g_sem_lock.
void SemPublishMutationLocked(SemSet& s, const SemBuf* ops, u32 nops, sync::IrqFlags lock_flags)
{
    bool changed = false;
    bool touched[kSemPerSet]{};
    const u32 nsems = s.nsems;
    for (u32 i = 0; i < nops; ++i)
    {
        if (ops[i].sem_op != 0)
        {
            changed = true;
            touched[ops[i].sem_num] = true;
        }
    }
    if (!changed)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return;
    }

    SemWaitSequencePublishLocked(&s.wait_sequence);
    sync::SpinLockRelease(g_sem_lock, lock_flags);
    for (u32 i = 0; i < nsems; ++i)
        if (touched[i])
            sched::WaitQueueWakeAll(&s.sems[i].wq);
}

// Who is operating on a semaphore set: derived before g_sem_lock is taken.
struct SemRequester
{
    u64 pid;
    ipc::NamedKObjectScope scope;
    bool has_debug;
};

// semop reads and (usually) alters the set: another scope needs read+write.
constexpr u32 kSemopWant = kLinuxIpcWantRead | kLinuxIpcWantWrite;

i64 SemValidateIngress(u32 idx, u64 expected_incarnation, const SemRequester& rq, bool* out_hidden)
{
    SemSet& s = g_sem_pool[idx];
    *out_hidden = false;
    auto lock_flags = sync::SpinLockAcquire(g_sem_lock);
    if (!s.in_use || s.marked_destroy || s.incarnation != expected_incarnation)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return kEINVAL;
    }
    const LinuxIpcAccess access = LinuxIpcCheckAccess(s.scope, s.mode, rq.scope, rq.has_debug, kSemopWant);
    if (access != LinuxIpcAccess::Allowed)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        *out_hidden = access == LinuxIpcAccess::Hidden;
        return LinuxIpcAccessErrno(access);
    }
    // IPC_PRIVATE (key == 0) semaphore sets belong solely to the creating
    // process (or a kCapDebug holder); prevent cross-process semop tampering.
    if (s.key == 0 && s.owner_pid != rq.pid && !rq.has_debug)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return kEACCES;
    }
    sync::SpinLockRelease(g_sem_lock, lock_flags);
    return 0;
}

i64 SemOperate(u32 idx, u64 expected_incarnation, const SemBuf* ops, u32 nops, const SemDeadline& deadline,
               const SemRequester& rq)
{
    SemSet& s = g_sem_pool[idx];

    while (true)
    {
        const i64 now_sec = CurrentUnixSeconds();
        auto lock_flags = sync::SpinLockAcquire(g_sem_lock);
        if (!s.in_use || s.marked_destroy || s.incarnation != expected_incarnation)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEIDRM;
        }
        // The id was validated at ingress; the scope is immutable per
        // incarnation, so this re-check cannot flip, but the in-lock id match
        // is where an unscoped path would leak, so it is enforced here too.
        if (LinuxIpcCheckAccess(s.scope, s.mode, rq.scope, rq.has_debug, kSemopWant) != LinuxIpcAccess::Allowed)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEIDRM;
        }
        if (s.key == 0 && s.owner_pid != rq.pid && !rq.has_debug)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEACCES;
        }

        u32 block_idx = 0;
        bool block_nowait = false;
        const SemApplyResult apply = SemTryApplyLocked(s, ops, nops, &block_idx, &block_nowait);
        if (apply == SemApplyResult::Applied)
        {
            s.otime = now_sec;
            SemPublishMutationLocked(s, ops, nops, lock_flags);
            return 0;
        }
        if (apply == SemApplyResult::Invalid)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEINVAL;
        }
        if (apply == SemApplyResult::OutOfRange)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kERANGE;
        }
        if (block_nowait)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEAGAIN;
        }

        sched::WaitQueue* wq = &s.sems[block_idx].wq;
        const u64 observed_sequence = SemWaitSequenceSnapshotLocked(&s.wait_sequence);
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        const i64 wait_result = SemWaitCancellable(wq, &s.wait_sequence, observed_sequence, deadline);
        if (wait_result != 0)
        {
            // Revalidate after every terminal scheduler outcome. RMID that is
            // already visible wins over both cancellation and timeout; if it
            // linearizes later, this operation retains its prior outcome.
            lock_flags = sync::SpinLockAcquire(g_sem_lock);
            const bool removed = !s.in_use || s.marked_destroy || s.incarnation != expected_incarnation;
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            if (removed)
                return kEIDRM;
            return wait_result;
        }
    }
}

} // namespace

i64 DoSemop(u64 semid, u64 user_ops, u64 nops)
{
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(semid, SysvIpcIdFamily::Semaphore, &decoded))
        return kEINVAL;
    if (nops == 0 || nops > kSemPerSet)
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // debug-access: not-required (sync-object override on a private set; no foreign process memory)
    const SemRequester rq{p->pid, LinuxIpcRequesterScope(p), core::ProcessHasCap(p, core::kCapDebug)};

    const u32 idx = decoded.index;
    const u64 expected_incarnation = decoded.generation;
    bool hidden = false;
    const i64 validation_result = SemValidateIngress(idx, expected_incarnation, rq, &hidden);
    LinuxIpcNoteHidden(hidden);
    if (validation_result != 0)
        return validation_result;

    SemBuf ops[kSemPerSet];
    if (!mm::CopyFromUser(ops, reinterpret_cast<const void*>(user_ops), sizeof(SemBuf) * nops))
        return kEFAULT;

    const SemDeadline deadline{.finite = false, .deadline_tick = 0};
    return SemOperate(idx, expected_incarnation, ops, static_cast<u32>(nops), deadline, rq);
}

i64 DoSemtimedop(u64 semid, u64 user_ops, u64 nops, u64 user_timeout)
{
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(semid, SysvIpcIdFamily::Semaphore, &decoded))
        return kEINVAL;
    if (nops == 0 || nops > kSemPerSet)
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEPERM;
    // debug-access: not-required (sync-object override on a private set; no foreign process memory)
    const SemRequester rq{p->pid, LinuxIpcRequesterScope(p), core::ProcessHasCap(p, core::kCapDebug)};

    const u32 idx = decoded.index;
    const u64 expected_incarnation = decoded.generation;
    bool hidden = false;
    const i64 validation_result = SemValidateIngress(idx, expected_incarnation, rq, &hidden);
    LinuxIpcNoteHidden(hidden);
    if (validation_result != 0)
        return validation_result;

    SemBuf ops[kSemPerSet];
    if (!mm::CopyFromUser(ops, reinterpret_cast<const void*>(user_ops), sizeof(SemBuf) * nops))
        return kEFAULT;
    SemDeadline deadline{};
    const i64 deadline_result = LoadSemDeadline(user_timeout, &deadline);
    if (deadline_result != 0)
        return deadline_result;
    return SemOperate(idx, expected_incarnation, ops, static_cast<u32>(nops), deadline, rq);
}

i64 DoSemctl(u64 semid, u64 semnum, u64 cmd, u64 arg)
{
    SysvIpcDecodedId decoded{};
    if (!SysvIpcDecodeId(semid, SysvIpcIdFamily::Semaphore, &decoded))
        return kEINVAL;
    core::Process* p = core::CurrentProcess();
    if (p == nullptr)
        return kEINVAL;
    cmd &= ~kIpc64;
    const u32 idx = decoded.index;
    // debug-access: not-required (ipc object ownership override; semaphore set lifetime/value only)
    const bool has_debug =
        cmd == kIpcRmid ? core::ProcessHasCap(p, core::kCapServiceControl) : core::ProcessHasCap(p, core::kCapDebug);
    // Cross-scope destroy (IPC_RMID) needs kCapServiceControl, not bare kCapDebug: a debug
    // holder must not be able to destroy another domain's object (DoS).
    const ipc::NamedKObjectScope requester_scope = LinuxIpcRequesterScope(p);
    // Mutating ctl needs the owner scope or kCapDebug (want 0); reads need
    // the read bit when crossing scopes.
    const u32 want = cmd == kIpcSet      ? kLinuxIpcWantSet
                     : cmd == kSemSetval ? kLinuxIpcWantWrite
                     : cmd == kIpcRmid   ? 0u
                                         : kLinuxIpcWantRead;
    const i64 now_sec = CurrentUnixSeconds();
    auto lock_flags = sync::SpinLockAcquire(g_sem_lock);
    SemSet& s = g_sem_pool[idx];
    if (!s.in_use || s.incarnation != decoded.generation)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return kEINVAL;
    }
    const LinuxIpcAccess scope_access = LinuxIpcCheckAccess(s.scope, s.mode, requester_scope, has_debug, want);
    if (scope_access != LinuxIpcAccess::Allowed)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        LinuxIpcNoteHidden(scope_access == LinuxIpcAccess::Hidden);
        return LinuxIpcAccessErrno(scope_access);
    }
    // Mutating ops (RMID / SETVAL / IPC_SET) require ownership; IPC_PRIVATE
    // (key == 0) sets also forbid cross-process reads (GETVAL / IPC_STAT).
    const bool is_owner = (s.owner_pid == p->pid) || has_debug;
    const bool is_mutating = (cmd == kIpcRmid || cmd == kSemSetval || cmd == kIpcSet);
    if (is_mutating && !is_owner)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return kEPERM;
    }
    if (s.key == 0 && !is_owner)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return kEACCES;
    }
    if (cmd == kIpcRmid)
    {
        const u32 nsems = s.nsems;
        s.marked_destroy = true;
        s.in_use = false;
        SemWaitSequencePublishLocked(&s.wait_sequence);
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        // Wake every waiter outside g_sem_lock only after removal and its
        // epoch are visible. Each blocked operation retains the old
        // incarnation and returns -EIDRM even if this static slot is reused.
        for (u32 i = 0; i < nsems; ++i)
            sched::WaitQueueWakeAll(&s.sems[i].wq);
        return 0;
    }
    if (cmd == kSemGetval)
    {
        if (semnum >= s.nsems)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEINVAL;
        }
        const i32 val = s.sems[semnum].value;
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return val;
    }
    if (cmd == kSemSetval)
    {
        if (semnum >= s.nsems)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEINVAL;
        }
        // Clamp to Linux SEMVMX (32767). `arg` is a raw guest u64; an
        // unchecked static_cast<i32> lets a guest set the kernel
        // semaphore value to e.g. INT32_MIN, after which a peer's
        // semop `cur + op` arithmetic in SemTryApplyLocked signed-
        // overflows (UB) and the set is permanently wedged.
        if (arg > static_cast<u64>(kSemVmx))
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kERANGE;
        }
        s.sems[semnum].value = static_cast<i32>(arg);
        s.ctime = now_sec;
        SemWaitSequencePublishLocked(&s.wait_sequence);
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        sched::WaitQueueWakeAll(&s.sems[semnum].wq);
        return 0;
    }
    if (cmd == kIpcStat)
    {
        if (arg == 0)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEFAULT;
        }
        LinuxSemid64Ds ds{};
        LinuxFillSemid64Ds(&ds, s.key, s.uid, s.gid, s.cuid, s.cgid, s.mode, static_cast<u16>(s.incarnation & 0xFFFFu),
                           s.otime, s.ctime, s.nsems);
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        if (!mm::CopyToUser(reinterpret_cast<void*>(arg), &ds, sizeof(ds)))
            return kEFAULT;
        return 0;
    }
    if (cmd == kIpcSet)
    {
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        if (arg == 0)
            return kEFAULT;
        LinuxSemid64Ds in_ds{};
        if (!mm::CopyFromUser(&in_ds, reinterpret_cast<const void*>(arg), sizeof(in_ds)))
            return kEFAULT;
        const i64 set_sec = CurrentUnixSeconds();
        lock_flags = sync::SpinLockAcquire(g_sem_lock);
        if (!s.in_use || s.marked_destroy || s.incarnation != decoded.generation)
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEIDRM;
        }
        if (!((s.owner_pid == p->pid) || has_debug))
        {
            sync::SpinLockRelease(g_sem_lock, lock_flags);
            return kEPERM;
        }
        LinuxApplyIpcPermSet(&s.uid, &s.gid, &s.mode, in_ds.sem_perm);
        s.ctime = set_sec;
        sync::SpinLockRelease(g_sem_lock, lock_flags);
        return 0;
    }
    sync::SpinLockRelease(g_sem_lock, lock_flags);
    return kEINVAL;
}

// =========================================================
// Boot self-test: per-ResourceDomain SysV shm / sem namespaces
// =========================================================

namespace
{

// Retire a self-test segment the way IPC_RMID does.
void ShmSelfTestRmid(u32 slot)
{
    sync::IrqFlags flags = sync::SpinLockAcquire(g_shm_lock);
    ShmSegment& seg = g_shm_pool[slot];
    seg.marked_destroy = true;
    if (seg.refcount > 0)
        --seg.refcount;
    const ShmRetiredFrames retired = ShmRetireIfReadyLocked(seg);
    sync::SpinLockRelease(g_shm_lock, flags);
    ShmReleaseRetiredFrames(retired);
}

void SemSelfTestRmid(u32 idx)
{
    auto flags = sync::SpinLockAcquire(g_sem_lock);
    SemSet& s = g_sem_pool[idx];
    s.marked_destroy = true;
    s.in_use = false;
    SemWaitSequencePublishLocked(&s.wait_sequence);
    sync::SpinLockRelease(g_sem_lock, flags);
}

} // namespace

void LinuxIpcScopeSelfTestSysv()
{
    // Synthetic domain slots far above any real ResourceDomain slot.
    const ipc::NamedKObjectScope d1 = ipc::MakeDomainNamedScope(0xFFFFFFF0u, 0x51u);
    const ipc::NamedKObjectScope d2 = ipc::MakeDomainNamedScope(0xFFFFFFF1u, 0x52u);
    constexpr i32 kKey = 0x5EC7E57;
    constexpr u32 kRw = kLinuxIpcWantRead | kLinuxIpcWantWrite;
    u32 fail = 0;

    // --- shm: key scope, Hidden vs Denied, same-scope owner access ---
    const i64 id1 = ShmAlloc(kKey, 4096, 0, d1, 0600);
    if (id1 <= 0)
    {
        arch::SerialWrite("[linux-ipc-scope-selftest] shm SKIP (pool full)\n");
    }
    else
    {
        SysvIpcDecodedId decoded{};
        if (!SysvIpcDecodeId(static_cast<u64>(id1), SysvIpcIdFamily::SharedMemory, &decoded))
        {
            fail |= 0x01;
        }
        else
        {
            const u32 slot = decoded.index;
            const u64 inc = decoded.generation;
            {
                const sync::IrqFlags f = sync::SpinLockAcquire(g_shm_lock);
                if (ShmFindByKeyLocked(kKey, d2) != -1)
                    fail |= 0x02; // another scope must not resolve the key
                if (ShmFindByKeyLocked(kKey, d1) != static_cast<i32>(slot))
                    fail |= 0x04; // the creating scope must
                sync::SpinLockRelease(g_shm_lock, f);
            }
            bool hidden = false;
            if (ShmValidateAttachIngress(slot, inc, 0, d2, false, kRw, &hidden) != kEINVAL || !hidden)
                fail |= 0x08; // no debug cap: looks like a missing id
            if (ShmValidateAttachIngress(slot, inc, 0, d2, true, kRw, &hidden) != kEACCES || hidden)
                fail |= 0x10; // debug cap but mode 0600: denied
            if (ShmValidateAttachIngress(slot, inc, 0, d1, false, kRw, &hidden) != 0)
                fail |= 0x20; // same scope: owner class
            // IPC_SET leg: a cross-scope debug holder is refused the chmod that would unlock the attach above.
            if (LinuxIpcCheckAccess(d1, 0600, d2, true, kLinuxIpcWantSet) != LinuxIpcAccess::Denied ||
                LinuxIpcCheckAccess(d1, 0600, d1, false, kLinuxIpcWantSet) != LinuxIpcAccess::Allowed)
                fail |= 0x1000000;
            // The same key in another scope is a different object, not EEXIST.
            const i64 id2 = ShmAlloc(kKey, 4096, 0, d2, 0600);
            if (id2 > 0)
            {
                SysvIpcDecodedId decoded2{};
                if (!SysvIpcDecodeId(static_cast<u64>(id2), SysvIpcIdFamily::SharedMemory, &decoded2) ||
                    decoded2.index == slot)
                    fail |= 0x40;
                else
                    ShmSelfTestRmid(decoded2.index);
            }
            else if (id2 == kShmAllocBusy)
            {
                fail |= 0x80; // cross-scope duplicate-key detection leaked
            }
            ShmSelfTestRmid(slot);
        }
    }

    // --- shm: a scope may hold only its share of the pool ---
    u32 quota_slots[kLinuxIpcPerScopeObjectCap + 1]{};
    u32 quota_made = 0;
    for (u32 i = 0; i < kLinuxIpcPerScopeObjectCap + 1; ++i)
    {
        const i64 id = ShmAlloc(0, 4096, 0, d1, 0600);
        if (id == kShmAllocScopeFull)
        {
            if (quota_made != kLinuxIpcPerScopeObjectCap)
                fail |= 0x100;
            break;
        }
        if (id <= 0)
            break; // pool exhausted by other users: nothing to prove
        SysvIpcDecodedId decoded{};
        if (!SysvIpcDecodeId(static_cast<u64>(id), SysvIpcIdFamily::SharedMemory, &decoded))
        {
            fail |= 0x200;
            break;
        }
        quota_slots[quota_made++] = decoded.index;
        if (quota_made == kLinuxIpcPerScopeObjectCap + 1)
            fail |= 0x400; // the extra object must have been refused
    }
    for (u32 i = 0; i < quota_made; ++i)
        ShmSelfTestRmid(quota_slots[i]);

    // --- sem: key scope, Hidden vs Denied ---
    {
        const i64 now_sec = CurrentUnixSeconds();
        auto flags = sync::SpinLockAcquire(g_sem_lock);
        const i32 idx = SemAllocLocked(kKey, 1, 0, d1, 0600, now_sec);
        if (idx < 0)
        {
            sync::SpinLockRelease(g_sem_lock, flags);
            arch::SerialWrite("[linux-ipc-scope-selftest] sem SKIP (pool full)\n");
        }
        else
        {
            const u64 inc = g_sem_pool[static_cast<u32>(idx)].incarnation;
            const bool d2_sees = SemFindByKeyLocked(kKey, d2) >= 0;
            const bool d1_sees = SemFindByKeyLocked(kKey, d1) == idx;
            sync::SpinLockRelease(g_sem_lock, flags);
            if (d2_sees)
                fail |= 0x1000;
            if (!d1_sees)
                fail |= 0x2000;
            bool hidden = false;
            if (SemValidateIngress(static_cast<u32>(idx), inc, SemRequester{0, d2, false}, &hidden) != kEINVAL ||
                !hidden)
                fail |= 0x4000;
            if (SemValidateIngress(static_cast<u32>(idx), inc, SemRequester{0, d2, true}, &hidden) != kEACCES || hidden)
                fail |= 0x8000;
            if (SemValidateIngress(static_cast<u32>(idx), inc, SemRequester{0, d1, false}, &hidden) != 0)
                fail |= 0x10000;
            SemSelfTestRmid(static_cast<u32>(idx));
        }
    }

    if (fail != 0)
    {
        arch::SerialWrite("[linux-ipc-scope-selftest] FAIL sysv mask=");
        arch::SerialWriteHex(fail);
        arch::SerialWrite("\n");
        KBP_PROBE_V(duetos::debug::ProbeId::kBootSelftestFail, 0x2220u);
        return;
    }
    arch::SerialWrite("[linux-ipc-scope-selftest] sysv PASS (key-scope+hidden+debug-mode+quota)\n");
}


} // namespace duetos::subsystems::linux::internal

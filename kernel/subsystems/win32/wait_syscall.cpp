/*
 * SYS_WAIT_MULTI: classify the handles, wait, translate the result. See
 * wait_syscall.h for the ABI and ipc/kwait_multi.h for the wait rules.
 */

#include "subsystems/win32/wait_syscall.h"

#include "arch/x86_64/traps.h"
#include "ipc/handle_table.h"
#include "ipc/kwait_multi.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/apc_syscall.h"
#include "subsystems/win32/custom.h"
#include "syscall/syscall.h"
#include "util/nospec.h"

namespace duetos::subsystems::win32
{

namespace
{

using core::Process;

constexpr u64 kWaitFailed = static_cast<u64>(-1);
constexpr u64 kWaitAbandoned0 = 0x80;
constexpr u64 kWaitUserApc = 0xC0;
constexpr u64 kWaitAlerted = 0x101;
constexpr u64 kWaitTimeout = 0x102;
constexpr u64 kInfiniteMs = 0xFFFFFFFFu;
constexpr u64 kMsPerTick = 10; // scheduler runs at 100 Hz

static_assert(core::kSyscallWaitMultiMax == ipc::kMultiWaitMax);

/// The items of one call plus the references that keep them alive. At
/// most one of `objects[i]` and `processes[i]` is set.
struct WaitSet
{
    ipc::KWaitItem items[ipc::kMultiWaitMax];
    ipc::KObject* objects[ipc::kMultiWaitMax];
    Process* processes[ipc::kMultiWaitMax];
    u32 mutex_slots[ipc::kMultiWaitMax];
    u32 count;

    WaitSet() : items{}, objects{}, processes{}, mutex_slots{}, count(0) {}
    ~WaitSet()
    {
        for (u32 i = 0; i < count; ++i)
        {
            if (objects[i] != nullptr)
                ipc::KObjectRelease(objects[i]);
            core::ProcessRelease(processes[i]);
        }
    }
    WaitSet(const WaitSet&) = delete;
    WaitSet& operator=(const WaitSet&) = delete;
};

bool ReadyAlways(void*, u64)
{
    return true;
}

bool ReadyNever(void*, u64)
{
    return false;
}

/// `key` is a scheduler TID of a thread this process created. Rows are
/// recycled only after the thread has exited, so a row that is gone or
/// belongs to somebody else means the same as `exited`.
bool ReadyLocalThread(void* context, u64 key)
{
    auto* process = static_cast<Process*>(context);
    sync::SpinLockGuard guard(process->win32_thread_lock);
    for (const auto& row : process->win32_threads)
        if (row.in_use && row.tid == key)
            return row.exited;
    return true;
}

bool ReadyForeignThread(void*, u64 key)
{
    return !sched::SchedThreadExistsByTid(key);
}

bool ReadyProcess(void* context, u64)
{
    return core::ProcessLifecycleLoad(static_cast<const Process*>(context)) == core::ProcessLifecycleState::Exited;
}

bool ReadyConsoleInput(void* context, u64)
{
    return core::ProcessStdinHasInput(static_cast<Process*>(context));
}

ipc::KWaitItem Latch(bool (*ready)(void*, u64), void* context, u64 key, ipc::KWaitList* list)
{
    ipc::KWaitItem item{};
    item.kind = ipc::KWaitKind::Latch;
    item.ready = ready;
    item.context = context;
    item.key = key;
    item.list = list;
    return item;
}

/// Event, semaphore or mutex. False when the handle is in none of the
/// three bands; `*valid` then stays untouched.
bool ClassifyKObject(Process* process, u64 handle, WaitSet& set, u32 i, bool* valid)
{
    struct Band
    {
        u64 base;
        ipc::KObjectType type;
        ipc::KWaitKind kind;
    };
    static constexpr Band kBands[] = {
        {Process::kWin32EventBase, ipc::KObjectType::Event, ipc::KWaitKind::Event},
        {Process::kWin32SemaphoreBase, ipc::KObjectType::Semaphore, ipc::KWaitKind::Semaphore},
        {Process::kWin32MutexBase, ipc::KObjectType::Mutex, ipc::KWaitKind::Mutex},
    };
    for (const Band& band : kBands)
    {
        ipc::Handle decoded = ipc::kHandleInvalid;
        if (!ipc::HandleDecodeTagged(handle, static_cast<u32>(band.base), &decoded))
            continue;
        set.objects[i] = ipc::HandleTableLookupRef(process->kobj_handles, decoded, band.type, ipc::kHandleRightWait);
        set.items[i].kind = band.kind;
        set.items[i].object = set.objects[i];
        set.mutex_slots[i] = ipc::HandleSlotIndex(decoded);
        *valid = set.objects[i] != nullptr;
        return true;
    }
    return false;
}

/// Fill `set.items[i]` and take the reference it needs. False for a handle
/// that is stale or cannot be waited on.
bool Classify(Process* process, u64 handle, WaitSet& set, u32 i)
{
    bool valid = false;
    if (ClassifyKObject(process, handle, set, i, &valid))
        return valid;

    ipc::KWaitItem& item = set.items[i];

    if (handle >= Process::kWin32ThreadBase && handle < Process::kWin32ThreadBase + Process::kWin32ThreadCap)
    {
        const u64 slot = util::MaskedIndex(handle - Process::kWin32ThreadBase, Process::kWin32ThreadCap);
        sync::SpinLockGuard guard(process->win32_thread_lock);
        const auto& row = process->win32_threads[slot];
        if (!row.in_use || !row.handle_open || row.creating || row.tid == 0)
            return false;
        item = Latch(&ReadyLocalThread, process, row.tid, &process->exit_waiters);
        return true;
    }

    if (handle >= Process::kWin32ForeignThreadBase &&
        handle < Process::kWin32ForeignThreadBase + Process::kWin32ForeignThreadCap)
    {
        const u64 slot = util::MaskedIndex(handle - Process::kWin32ForeignThreadBase, Process::kWin32ForeignThreadCap);
        u64 tid = 0;
        {
            sync::SpinLockGuard guard(process->win32_thread_lock);
            const auto& row = process->win32_foreign_threads[slot];
            // Tid 0: a suspended spawn holds the row but has no thread yet.
            if (!row.in_use || row.tid == 0)
                return false;
            tid = row.tid;
        }
        // No owner any more means the thread is gone, which is the signaled
        // state; TIDs are never reused, so it stays that way.
        Process* owner = sched::SchedFindProcessByTidRetained(tid);
        set.processes[i] = owner;
        item = Latch(&ReadyForeignThread, nullptr, tid, owner != nullptr ? &owner->exit_waiters : nullptr);
        return true;
    }

    // debug-access: not-required (handle from spawn or kCapDebug-gated SYS_PROCESS_OPEN; a wait only shows the exit)
    if (Process* target = core::ProcessLookupWin32ProcessHandleRetained(process, handle))
    {
        set.processes[i] = target;
        item = Latch(&ReadyProcess, target, 0, &target->exit_waiters);
        return true;
    }

    // GetCurrentProcess() and GetCurrentThread(): neither can end while the
    // caller is still here to see it. PE32 passes the low 32 bits only.
    if (handle == ~u64{0} || handle == ~u64{1} || handle == 0xFFFFFFFFULL || handle == 0xFFFFFFFEULL)
    {
        item = Latch(&ReadyNever, nullptr, handle, nullptr);
        return true;
    }

    // GetStdHandle() pseudo-handles. Input is ready when a key is waiting.
    constexpr u64 kStdInput = 0xFFFFFFF6ULL;
    constexpr u64 kStdOutput = 0xFFFFFFF5ULL;
    constexpr u64 kStdError = 0xFFFFFFF4ULL;
    if (handle == kStdInput)
    {
        core::ProcessClaimStdinFocus(process);
        item = Latch(&ReadyConsoleInput, process, 0, &process->stdin_ring.wait_list);
        return true;
    }
    if (handle == kStdOutput || handle == kStdError)
    {
        item = Latch(&ReadyAlways, nullptr, handle, nullptr);
        return true;
    }

    // File I/O completes inside the call that starts it, so a file is always
    // in the "last operation finished" state that a wait looks for.
    if (core::IsWin32FileHandle(handle))
    {
        item = Latch(&ReadyAlways, nullptr, handle, nullptr);
        return true;
    }
    return false;
}

struct AlertContext
{
    bool alerted; ///< NtAlertThread, as opposed to a queued APC.
};

bool CheckAlert(void* context)
{
    auto* alert = static_cast<AlertContext*>(context);
    alert->alerted = sched::SchedTaskTestAndClearAlert();
    return alert->alerted || HasPendingUserApcForCurrentTask();
}

} // namespace

void DoWaitMulti(arch::TrapFrame* frame)
{
    const u64 count = frame->rdi;
    const u64 user_handles = frame->rsi;
    const u64 mode = frame->rdx & 0xFFFFFFFFu;
    // The timeout is a DWORD. Without the mask a sign-extended INFINITE
    // would miss the comparison and wrap to a tiny tick count below.
    const u64 timeout_ms = frame->r10 & 0xFFFFFFFFu;
    const bool alertable = (mode & ~u64{1}) == kWaitModeAlertable;
    const bool wait_all = alertable ? (mode & 1) != 0 : mode != 0;

    Process* process = core::CurrentProcess();
    frame->rax = kWaitFailed;
    if (process == nullptr || count > core::kSyscallWaitMultiMax || (count == 0 && !alertable))
        return;

    WaitSet set;
    const u64 width = process->user_is_pe32 ? sizeof(u32) : sizeof(u64);
    for (u32 i = 0; i < count; ++i)
    {
        const u64 offset = i * width;
        u64 handle = 0;
        if (user_handles > ~u64{0} - offset ||
            core::ProcessCopyUserAbiWordFrom(process, reinterpret_cast<const void*>(user_handles + offset), &handle) !=
                core::UserAbiWordStatus::Ok)
            return;
        // Counted before the check so that a reference taken by a failing
        // Classify is still dropped.
        ++set.count;
        if (!Classify(process, handle, set, i))
            return;
    }

    AlertContext alert{false};
    ipc::KMultiWaitRequest request{};
    request.items = set.items;
    request.count = set.count;
    request.wait_all = wait_all;
    request.infinite = timeout_ms == kInfiniteMs;
    request.ticks = (timeout_ms + (kMsPerTick - 1)) / kMsPerTick;
    // With no object this is a sleep, which may be late but never early: one
    // more tick covers the partly elapsed current one, as in SYS_SLEEP_MS.
    if (count == 0 && request.ticks != 0)
        ++request.ticks;
    if (alertable)
    {
        request.alerted = &CheckAlert;
        request.alert_context = &alert;
        request.alert_list = &process->alert_waiters;
    }

    const ipc::KMultiWaitResult result = ipc::KMultiWait(request);
    switch (result.status)
    {
    case ipc::KMultiWaitStatus::Signaled:
    case ipc::KMultiWaitStatus::Abandoned:
        for (u32 i = 0; i < set.count; ++i)
            if (set.items[i].kind == ipc::KWaitKind::Mutex && (wait_all || i == result.index))
                custom::OnMutexAcquire(process, set.mutex_slots[i]);
        frame->rax = (result.status == ipc::KMultiWaitStatus::Abandoned ? kWaitAbandoned0 : 0) + result.index;
        return;
    case ipc::KMultiWaitStatus::TimedOut:
        frame->rax = kWaitTimeout;
        return;
    case ipc::KMultiWaitStatus::Alerted:
        frame->rax = alert.alerted ? kWaitAlerted : kWaitUserApc;
        return;
    case ipc::KMultiWaitStatus::Cancelled:
        // Never seen by ring 3: the dispatcher ends the task on return.
    case ipc::KMultiWaitStatus::Invalid:
        return;
    }
}

} // namespace duetos::subsystems::win32

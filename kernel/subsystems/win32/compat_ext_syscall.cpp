/*
 * SYS_WIN32_EXT_OP (240) -- see compat_ext_syscall.h for the ABI.
 *
 * Ownership / lifetime: every op borrows only state that is either
 * immutable (rodata keymaps), snapshotted under its owner's lock
 * (window title / owner ids, file-row snapshot via fs::routing), or held
 * through a counted KObject reference for the duration of the op. No
 * pointer to kernel state escapes to userland.
 *
 * Thread affinity: runs in the calling task's syscall context. Blocking
 * happens only in kWin32ExtSignalAndWait, with no spinlock held.
 */

#include "subsystems/win32/compat_ext_syscall.h"

#include "drivers/input/ps2kbd.h"
#include "drivers/video/gui_message_queue.h"
#include "drivers/video/widget.h"
#include "fs/file_route.h"
#include "fs/file_times.h"
#include "fs/win32_file_access.h"
#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "ipc/kevent.h"
#include "ipc/kmutex.h"
#include "ipc/kobject.h"
#include "ipc/pipe_pool.h"
#include "ipc/ksemaphore.h"
#include "mm/kheap.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "sched/sched.h"
#include "subsystems/win32/custom.h"
#include "subsystems/win32/file_iocp.h"
#include "subsystems/win32/iocp_syscall.h"
#include "subsystems/win32/named_pipe_syscall.h"
#include "syscall/syscall.h"
#include "time/timekeeper.h"
#include "util/nospec.h"

namespace duetos::subsystems::win32
{

namespace
{

constexpr u64 kFail = static_cast<u64>(-1);
constexpr u64 kWaitObject0 = 0;
constexpr u64 kWaitAbandoned0 = 0x80;
constexpr u64 kWaitTimeout = 0x102;
constexpr u64 kSignalFailed = 0x12A; // ERROR_TOO_MANY_POSTS / not-owner: nothing waited
constexpr u64 kInfiniteMs = 0xFFFFFFFFu;
constexpr u64 kMsPerTick = 10; // scheduler runs at 100 Hz
constexpr i64 kI64Max = static_cast<i64>(~0ULL >> 1);

// ---------------------------------------------------------------------
// File ops
// ---------------------------------------------------------------------

u64 OpPipeState(core::Process* proc, u64 handle, u64 user_out, u64 user_buf, u64 cap)
{
    constexpr u32 kFileTypeDisk = 1;
    constexpr u32 kFileTypeChar = 2;
    constexpr u32 kFileTypePipe = 3;
    if (user_out == 0)
        return kFail;
    // The pipe's bytes are copied under its lock, so they go through a kernel
    // buffer; most callers only ask for the state and do not need one.
    const u32 peek_cap = user_buf == 0 ? 0 : static_cast<u32>(cap < ipc::kPipeBufBytes ? cap : ipc::kPipeBufBytes);
    u8* staging = nullptr;
    if (peek_cap != 0)
    {
        staging = static_cast<u8*>(mm::KMalloc(peek_cap));
        if (staging == nullptr)
            return kFail;
    }
    fs::routing::HandleStreamState state{};
    bool ok = fs::routing::StreamStateForProcess(proc, handle, staging, peek_cap, &state);
    if (ok && state.pipe_copied != 0)
        ok = mm::CopyToUser(reinterpret_cast<void*>(user_buf), staging, state.pipe_copied);
    if (staging != nullptr)
        mm::KFree(staging);
    if (!ok)
        return kFail;
    using Kind = fs::routing::HandleStreamState::Kind;
    const u32 out[4] = {
        state.kind == Kind::Pipe ? kFileTypePipe : (state.kind == Kind::Terminal ? kFileTypeChar : kFileTypeDisk),
        (state.pipe_write_end ? kWin32ExtPipeWriteEnd : 0) | (state.pipe_other_gone ? kWin32ExtPipeOtherGone : 0),
        state.pipe_available, state.pipe_copied};
    return mm::CopyToUser(reinterpret_cast<void*>(user_out), out, sizeof(out)) ? 0 : kFail;
}

u64 OpFileSeek64(core::Process* proc, u64 handle, u64 user_inout, u64 whence)
{
    if (user_inout == 0 || whence > 2)
        return kFail;
    i64 distance = 0;
    if (!mm::CopyFromUser(&distance, reinterpret_cast<const void*>(user_inout), sizeof(distance)))
        return kFail;
    // Win32 rejects a move that lands before offset 0 (ERROR_NEGATIVE_
    // SEEK) instead of clamping; resolve the anchor so the check is
    // exact, then issue an absolute seek.
    u64 anchor = 0;
    if (whence == 1)
    {
        anchor = fs::routing::SeekForProcess(proc, handle, 0, 1);
        if (anchor == kFail)
            return kFail;
    }
    else if (whence == 2)
    {
        if (fs::routing::FstatForProcess(proc, handle, &anchor) != 0)
            return kFail;
    }
    if (anchor > static_cast<u64>(kI64Max))
        return kFail;
    const i64 base = static_cast<i64>(anchor);
    if ((distance > 0 && base > kI64Max - distance) || (distance < 0 && base + distance < 0))
        return kFail;
    const i64 target = base + distance;
    const u64 pos = fs::routing::SeekForProcess(proc, handle, target, 0);
    if (pos == kFail)
        return kFail;
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_inout), &pos, sizeof(pos)))
        return kFail;
    return 0;
}

// Stable stand-in for "no stored time": the wall clock at the first
// query of this boot. Racing first callers may each store a slightly
// different sample; any of them is an equally valid answer and every
// later caller sees the winner.
u64 DefaultFiletime()
{
    static constinit u64 s_default = 0;
    u64 v = __atomic_load_n(&s_default, __ATOMIC_ACQUIRE);
    if (v != 0)
        return v;
    u64 expected = 0;
    const u64 now = time::RealtimeFiletime();
    if (__atomic_compare_exchange_n(&s_default, &expected, now, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return now;
    return expected;
}

u64 OpFileGetTimes(core::Process* proc, u64 handle, u64 user_out)
{
    if (user_out == 0)
        return kFail;
    fs::file_times::FileTimesKey key{};
    fs::file_times::FileTimes times{};
    if (!fs::routing::FileTimesForProcess(proc, handle, &key, &times, 0))
        return kFail;
    if (times.creation == 0)
        times.creation = DefaultFiletime();
    if (times.last_access == 0)
        times.last_access = DefaultFiletime();
    if (times.last_write == 0)
        times.last_write = DefaultFiletime();
    const u64 out[3] = {times.creation, times.last_access, times.last_write};
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), out, sizeof(out)))
        return kFail;
    return 0;
}

u64 OpFileSetTimes(core::Process* proc, u64 handle, u64 user_in)
{
    if (!core::ProcessHasCap(proc, core::kCapFsWrite))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return kFail;
    }
    if (user_in == 0)
        return kFail;
    u64 in[3] = {0, 0, 0};
    if (!mm::CopyFromUser(in, reinterpret_cast<const void*>(user_in), sizeof(in)))
        return kFail;
    fs::file_times::FileTimesKey key{};
    fs::file_times::FileTimes current{};
    if (!fs::routing::FileTimesForProcess(proc, handle, &key, &current, fs::kWin32FileNeedSetTimes))
        return kFail;
    // A backend with no stored time starts the row at "now" so the
    // untouched fields read as a plausible time rather than 1601.
    const u64 now = DefaultFiletime();
    if (current.creation == 0)
        current.creation = now;
    if (current.last_access == 0)
        current.last_access = now;
    if (current.last_write == 0)
        current.last_write = now;
    const fs::file_times::FileTimes request{in[0], in[1], in[2]};
    return fs::file_times::Set(key, request, current) ? 0 : kFail;
}

// ---------------------------------------------------------------------
// Window ops
// ---------------------------------------------------------------------

struct WindowSnapshot
{
    u64 owner_pid;
    u64 owner_tid;
    u32 title_len;
    char title[drivers::video::kWindowTitleStorage];
};

// Snapshot a live ring-3 window under the compositor lock. Kernel-owned
// boot windows (owner pid 0) are never reported.
bool SnapshotWindow(u64 hwnd, WindowSnapshot* out)
{
    using namespace drivers::video;
    bool ok = false;
    CompositorLock();
    const WindowHandle h = WindowResolvePublicHandle(hwnd);
    if (h != kWindowInvalid && WindowIsAlive(h))
    {
        out->owner_pid = WindowOwnerPid(h);
        out->owner_tid = WindowOwnerTid(h);
        out->title_len = 0;
        const char* title = WindowTitle(h);
        if (title != nullptr)
        {
            while (out->title_len + 1 < kWindowTitleStorage && title[out->title_len] != '\0')
            {
                out->title[out->title_len] = title[out->title_len];
                ++out->title_len;
            }
        }
        out->title[out->title_len] = '\0';
        ok = out->owner_pid != 0;
    }
    CompositorUnlock();
    return ok;
}

// Policy for answering about a window: own windows always; a foreign
// window only for kCapDebug holders or a process in the same
// ResourceDomain (a launcher and the children it spawned).
bool WindowVisibleToCaller(const core::Process* caller, u64 owner_pid)
{
    if (owner_pid == caller->pid)
        return true;
    if (core::ProcessHasCap(caller, core::kCapDebug))
        return true;
    if (!core::ResourceDomainKeyIsValid(caller->resource_domain))
        return false;
    core::Process* owner = sched::SchedFindProcessByPidRetained(owner_pid);
    if (owner == nullptr)
        return false;
    const bool same = owner->resource_domain.slot == caller->resource_domain.slot &&
                      owner->resource_domain.generation == caller->resource_domain.generation;
    core::ProcessRelease(owner);
    return same;
}

u64 OpWinOwner(core::Process* proc, u64 hwnd, u64 user_out)
{
    if (user_out == 0)
        return kFail;
    WindowSnapshot snap{};
    if (!SnapshotWindow(hwnd, &snap) || !WindowVisibleToCaller(proc, snap.owner_pid))
        return kFail;
    const u64 out[2] = {snap.owner_pid, snap.owner_tid};
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), out, sizeof(out)))
        return kFail;
    return 0;
}

u64 OpWinGetText(core::Process* proc, u64 hwnd, u64 user_buf, u64 cap)
{
    if (user_buf == 0 || cap == 0)
        return kFail;
    WindowSnapshot snap{};
    if (!SnapshotWindow(hwnd, &snap) || !WindowVisibleToCaller(proc, snap.owner_pid))
        return kFail;
    const u64 copy = (snap.title_len < cap) ? snap.title_len : cap - 1;
    char staged[drivers::video::kWindowTitleStorage];
    for (u64 i = 0; i < copy; ++i)
        staged[i] = snap.title[i];
    staged[copy] = '\0';
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), staged, copy + 1))
        return kFail;
    return snap.title_len;
}

// ---------------------------------------------------------------------
// Thread timers / liveness
// ---------------------------------------------------------------------

u64 OpThreadTimerSet(core::Process* proc, u64 requested_id, u64 interval_ms)
{
    if (interval_ms == 0 || interval_ms > 0xFFFFFFFFu || requested_id > 0x7FFFFFFFu)
        return 0;
    const u64 tid = sched::CurrentTaskId();
    if (tid == 0)
        return 0;
    // WM_TIMER needs a task queue; GetMessage creates it lazily, but a
    // thread may arm a timer before its first pump.
    if (!drivers::video::GuiMessageEnsureQueue(proc->pid, tid))
        return 0;
    drivers::video::CompositorLock();
    const u32 id = drivers::video::WindowThreadTimerSet(proc->pid, tid, static_cast<u32>(requested_id),
                                                        static_cast<u32>(interval_ms));
    drivers::video::CompositorUnlock();
    return id;
}

u64 OpThreadTimerKill(core::Process* proc, u64 id)
{
    if (id == 0 || id > 0x7FFFFFFFu)
        return 0;
    drivers::video::CompositorLock();
    const bool ok = drivers::video::WindowThreadTimerKill(proc->pid, static_cast<u32>(id));
    drivers::video::CompositorUnlock();
    return ok ? 1 : 0;
}

u64 OpThreadAlive(core::Process* proc, u64 tid)
{
    if (tid == 0)
        return 0;
    return sched::SchedTaskBelongsToProcessByTid(tid, proc) ? 1 : 0;
}

u64 OpThreadIdOfHandle(core::Process* proc, u64 handle)
{
    using core::Process;
    u64 tid = 0;
    const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
    if (handle >= Process::kWin32ThreadBase && handle < Process::kWin32ThreadBase + Process::kWin32ThreadCap)
    {
        const auto& row =
            proc->win32_threads[util::MaskedIndex(handle - Process::kWin32ThreadBase, Process::kWin32ThreadCap)];
        if (row.in_use && row.handle_open && !row.creating)
            tid = row.tid;
    }
    else if (handle >= Process::kWin32ForeignThreadBase &&
             handle < Process::kWin32ForeignThreadBase + Process::kWin32ForeignThreadCap)
    {
        const auto& row = proc->win32_foreign_threads[util::MaskedIndex(handle - Process::kWin32ForeignThreadBase,
                                                                        Process::kWin32ForeignThreadCap)];
        if (row.in_use)
            tid = row.tid;
    }
    sync::SpinLockRelease(proc->win32_thread_lock, flags);
    return tid;
}

// ---------------------------------------------------------------------
// Keyboard layout
// ---------------------------------------------------------------------

u32 KlidForLayout(drivers::input::KeyboardLayout layout)
{
    using drivers::input::KeyboardLayout;
    switch (layout)
    {
    case KeyboardLayout::UK:
        return 0x00000809u; // en-GB
    case KeyboardLayout::Dvorak:
        return 0x00010409u; // United States-Dvorak
    case KeyboardLayout::DE:
        return 0x00000407u; // de-DE
    case KeyboardLayout::FR:
        return 0x0000040Cu; // fr-FR
    case KeyboardLayout::Colemak:
        // Not a shipped Windows layout; MSKLC-style custom KLID over
        // the en-US language id.
        return 0xA0000409u;
    case KeyboardLayout::ES:
        return 0x0000040Au; // es-ES
    case KeyboardLayout::US:
    default:
        return 0x00000409u; // en-US
    }
}

u64 OpKbdLayout(u64 selector, u64 user_out, u64 cap)
{
    using drivers::input::KeyboardLayout;
    if (user_out == 0 || cap < sizeof(Win32ExtKbdLayout))
        return kFail;
    KeyboardLayout layout;
    if (selector == kWin32ExtKbdLayoutActive)
        layout = drivers::input::Ps2KeyboardLayout();
    else if (selector <= 0xFF)
        layout = static_cast<KeyboardLayout>(static_cast<u8>(selector));
    else
        return kFail;
    const char* lower = nullptr;
    const char* upper = nullptr;
    if (!drivers::input::Ps2KeyboardLayoutMaps(layout, &lower, &upper))
        return kFail;
    Win32ExtKbdLayout out{};
    out.layout_id = static_cast<u32>(layout);
    out.klid = KlidForLayout(layout);
    for (u32 i = 0; i < 128; ++i)
    {
        out.lower[i] = static_cast<u8>(lower[i]);
        out.upper[i] = static_cast<u8>(upper[i]);
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), &out, sizeof(out)))
        return kFail;
    return out.layout_id;
}

// ---------------------------------------------------------------------
// SignalObjectAndWait
// ---------------------------------------------------------------------

struct KobjRef
{
    ipc::KObject* obj;
    ipc::KObjectType type;
    u32 slot; // handle-table slot (mutex bookkeeping)
};

// Resolve a Win32 mutex / event / semaphore handle of `proc` with the
// requested per-handle right. Returns obj == nullptr on any failure.
KobjRef ResolveKobj(core::Process* proc, u64 handle, u64 right)
{
    KobjRef ref{nullptr, ipc::KObjectType::Mutex, 0};
    struct Band
    {
        u64 base;
        ipc::KObjectType type;
    };
    static constexpr Band kBands[] = {
        {core::Process::kWin32MutexBase, ipc::KObjectType::Mutex},
        {core::Process::kWin32EventBase, ipc::KObjectType::Event},
        {core::Process::kWin32SemaphoreBase, ipc::KObjectType::Semaphore},
    };
    for (const Band& band : kBands)
    {
        ipc::Handle decoded = ipc::kHandleInvalid;
        if (!ipc::HandleDecodeTagged(handle, static_cast<u32>(band.base), &decoded))
            continue;
        ipc::KObject* obj = ipc::HandleTableLookupRef(proc->kobj_handles, decoded, band.type, right);
        if (obj == nullptr)
            return ref;
        ref.obj = obj;
        ref.type = band.type;
        ref.slot = ipc::HandleSlotIndex(decoded);
        return ref;
    }
    return ref;
}

u64 OpSignalAndWait(core::Process* proc, u64 signal_handle, u64 wait_handle, u64 timeout_ms_raw)
{
    // Resolve BOTH before any side effect: a bad wait handle must not
    // leave the signal object signalled.
    KobjRef sig = ResolveKobj(proc, signal_handle, ipc::kHandleRightSignal);
    if (sig.obj == nullptr)
        return kFail;
    KobjRef wait = ResolveKobj(proc, wait_handle, ipc::kHandleRightWait);
    if (wait.obj == nullptr)
    {
        ipc::KObjectRelease(sig.obj);
        return kFail;
    }

    const u64 timeout_ms = timeout_ms_raw & 0xFFFFFFFFu;
    const bool infinite = timeout_ms == kInfiniteMs;
    const u64 ticks = infinite ? 0 : (timeout_ms + (kMsPerTick - 1)) / kMsPerTick;

    // Snapshot BEFORE signalling (the atomicity point for pulses).
    u64 epoch = 0;
    if (wait.type == ipc::KObjectType::Event)
        epoch = ipc::KEventSetEpoch(reinterpret_cast<ipc::KEvent*>(wait.obj));

    bool signalled = false;
    switch (sig.type)
    {
    case ipc::KObjectType::Mutex:
        signalled = ipc::KMutexRelease(reinterpret_cast<ipc::KMutex*>(sig.obj));
        break;
    case ipc::KObjectType::Event:
        ipc::KEventSet(reinterpret_cast<ipc::KEvent*>(sig.obj));
        signalled = true;
        break;
    case ipc::KObjectType::Semaphore:
    {
        u32 prev = 0;
        signalled = ipc::KSemaphoreTryRelease(reinterpret_cast<ipc::KSemaphore*>(sig.obj), 1, &prev);
        break;
    }
    default:
        break;
    }
    ipc::KObjectRelease(sig.obj);
    if (!signalled)
    {
        ipc::KObjectRelease(wait.obj);
        return kSignalFailed;
    }

    u64 result = kFail;
    switch (wait.type)
    {
    case ipc::KObjectType::Event:
    {
        const ipc::KEventWaitResult r =
            ipc::KEventWaitTimedSince(reinterpret_cast<ipc::KEvent*>(wait.obj), ticks, infinite, epoch);
        if (r == ipc::KEventWaitResult::Signaled)
            result = kWaitObject0;
        else if (r == ipc::KEventWaitResult::TimedOut)
            result = kWaitTimeout;
        break;
    }
    case ipc::KObjectType::Mutex:
    {
        auto* m = reinterpret_cast<ipc::KMutex*>(wait.obj);
        const ipc::KMutexWaitResult r = infinite ? ipc::KMutexAcquire(m) : ipc::KMutexAcquireTimed(m, ticks);
        if (r == ipc::KMutexWaitResult::Acquired || r == ipc::KMutexWaitResult::Abandoned)
        {
            custom::OnMutexAcquire(proc, wait.slot);
            result = (r == ipc::KMutexWaitResult::Acquired) ? kWaitObject0 : kWaitAbandoned0;
        }
        else if (r == ipc::KMutexWaitResult::TimedOut)
        {
            result = kWaitTimeout;
        }
        break;
    }
    case ipc::KObjectType::Semaphore:
    {
        auto* s = reinterpret_cast<ipc::KSemaphore*>(wait.obj);
        const ipc::KSemaphoreWaitResult r =
            infinite ? ipc::KSemaphoreAcquire(s) : ipc::KSemaphoreAcquireTimed(s, ticks);
        if (r == ipc::KSemaphoreWaitResult::Acquired)
            result = kWaitObject0;
        else if (r == ipc::KSemaphoreWaitResult::TimedOut)
            result = kWaitTimeout;
        break;
    }
    default:
        break;
    }
    ipc::KObjectRelease(wait.obj);
    return result;
}

u64 OpRemoveDirectory(core::Process* proc, u64 user_path, u64 path_len)
{
    // As DoFileUnlink: without the cap a write grant still allows it, and
    // RmdirForProcess then refuses every path outside that grant.
    if (!core::ProcessHasCap(proc, core::kCapFsWrite) && !core::ProcessWritesLimitedToGrants(proc))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        return 0xC0000022ULL; // STATUS_ACCESS_DENIED
    }
    char kpath[core::kSyscallPathMax];
    if (path_len == 0 || path_len >= core::kSyscallPathMax ||
        !mm::CopyUserCString(kpath, path_len + 1, reinterpret_cast<const void*>(user_path)).ok())
        return kFail;
    return fs::routing::RmdirForProcess(proc, kpath) ? 0 : kFail;
}

} // namespace

void DoWin32ExtOp(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kFail;
        return;
    }
    const u64 op = frame->rdi;
    switch (op)
    {
    case kWin32ExtFileSeek64:
        frame->rax = OpFileSeek64(proc, frame->rsi, frame->rdx, frame->r10);
        return;
    case kWin32ExtFileGetTimes:
        frame->rax = OpFileGetTimes(proc, frame->rsi, frame->rdx);
        return;
    case kWin32ExtFileSetTimes:
        frame->rax = OpFileSetTimes(proc, frame->rsi, frame->rdx);
        return;
    case kWin32ExtWinOwner:
        frame->rax = OpWinOwner(proc, frame->rsi, frame->rdx);
        return;
    case kWin32ExtWinGetText:
        frame->rax = OpWinGetText(proc, frame->rsi, frame->rdx, frame->r10);
        return;
    case kWin32ExtThreadTimerSet:
        frame->rax = OpThreadTimerSet(proc, frame->rsi, frame->rdx);
        return;
    case kWin32ExtThreadTimerKill:
        frame->rax = OpThreadTimerKill(proc, frame->rsi);
        return;
    case kWin32ExtKbdLayout:
        frame->rax = OpKbdLayout(frame->rsi, frame->rdx, frame->r10);
        return;
    case kWin32ExtThreadAlive:
        frame->rax = OpThreadAlive(proc, frame->rsi);
        return;
    case kWin32ExtThreadIdOfHandle:
        frame->rax = OpThreadIdOfHandle(proc, frame->rsi);
        return;
    case kWin32ExtSignalAndWait:
        frame->rax = OpSignalAndWait(proc, frame->rsi, frame->rdx, frame->r10);
        return;
    case kWin32ExtIocpCreateEx:
    {
        if (frame->rsi > ipc::IocpPort::kMaxCapacity)
        {
            frame->rax = kFail;
            return;
        }
        const i64 h = IocpCreateForProcess(proc, static_cast<u32>(frame->rsi));
        frame->rax = (h > 0) ? static_cast<u64>(h) : kFail;
        return;
    }
    case kWin32ExtIocpPostEx:
        frame->rax = IocpPostExForProcess(proc, frame->rsi, frame->rdx, frame->r10, frame->r8);
        return;
    case kWin32ExtFileIocpAssociate:
    {
        const i64 rv = FileIocpAssociate(proc, frame->rsi, frame->rdx, frame->r10);
        frame->rax = (rv == 0) ? 0 : (rv == -2) ? kFileIocpQueueFull : (rv == -3) ? kFileIocpAlreadyAssociated : kFail;
        return;
    }
    case kWin32ExtFileIocpComplete:
        frame->rax = FileIocpComplete(proc, frame->rsi, frame->rdx, frame->r10, static_cast<u32>(frame->r8));
        return;
    case kWin32ExtPipeState:
        frame->rax = OpPipeState(proc, frame->rsi, frame->rdx, frame->r10, frame->r8);
        return;
    case kWin32ExtNamedPipeDisconnect:
        frame->rax = fs::routing::NamedPipeDisconnectForProcess(proc, frame->rsi) ? 0 : kFail;
        return;
    case kWin32ExtNamedPipeListed:
    {
        const ipc::NamedPipeAvailability state = NamedPipeQueryForProcess(proc, frame->rsi, frame->rdx);
        frame->rax = state == ipc::NamedPipeAvailability::Missing ? kFail
                     : state == ipc::NamedPipeAvailability::Busy  ? 1
                                                                  : 0;
        return;
    }
    case kWin32ExtPipeFlush:
    {
        const i64 rv = fs::routing::PipeFlushForProcess(proc, frame->rsi);
        frame->rax = rv == ipc::kPipeErrBrokenPipe ? 1 : rv == 0 ? 0 : kFail;
        return;
    }
    case kWin32ExtFileDuplicate:
    {
        const u64 duplicate = fs::routing::DuplicateForChild(proc, frame->rsi, proc);
        frame->rax = (duplicate != 0) ? duplicate : kFail;
        return;
    }
    case kWin32ExtRemoveDirectory:
        frame->rax = OpRemoveDirectory(proc, frame->rsi, frame->rdx);
        return;
    default:
        frame->rax = kFail;
        return;
    }
}

} // namespace duetos::subsystems::win32

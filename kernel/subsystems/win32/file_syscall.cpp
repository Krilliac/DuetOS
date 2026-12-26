#include "subsystems/win32/file_syscall.h"

#include "subsystems/win32/custom.h"
#include "subsystems/win32/dir_syscall.h"
#include "subsystems/win32/iocp_syscall.h"
#include "subsystems/win32/job_syscall.h"
#include "subsystems/win32/registry.h"
#include "subsystems/win32/section.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/service_directory.h"
#include "core/service_runtime.h"
#include "diag/kdbg.h"
#include "ipc/handle_table.h"
#include "ipc/iocp.h"
#include "ipc/kevent.h"
#include "ipc/kmutex.h"
#include "ipc/kobject.h"
#include "ipc/ksemaphore.h"
#include "ipc/pipe_pool.h"
#include "proc/process.h"
#include "syscall/syscall.h"
#include "fs/file_route.h"
#include "fs/win32_file_access.h"
#include "fs/ramfs.h"
#include "fs/vfs.h"
#include "mm/paging.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

namespace duetos::subsystems::win32
{

void DoFileOpen(arch::TrapFrame* frame)
{
    KDBG_2V(Win32Thunk, "win32/file", "DoFileOpen", "user_path", frame->rdi, "path_cap", frame->rsi);
    // Path-based open. Routing (ramfs vs fat32 by /disk/<idx>/
    // prefix) lives in fs::routing — this layer only does the
    // syscall-context work (cap check, user-string copy, rax wiring).
    // Returns an opaque positive generation-tagged file handle on success or
    // u64(-1) on any failure.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr || !core::ProcessHasCap(proc, core::kCapFsRead))
    {
        const u64 pid = (proc != nullptr) ? proc->pid : 0;
        const u64 denial_index = core::RecordSandboxDenial(core::kCapFsRead);
        if (proc != nullptr && core::ShouldLogDenial(denial_index))
        {
            arch::SerialWrite("[sys] denied syscall=SYS_FILE_OPEN pid=");
            arch::SerialWriteHex(pid);
            arch::SerialWrite(" cap=");
            arch::SerialWrite(core::CapName(core::kCapFsRead));
            arch::SerialWrite(" denial_idx=");
            arch::SerialWriteHex(denial_index);
            arch::SerialWrite("\n");
        }
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // rsi bit 31 (fs::kFileOpenAccessPresent) says rdx carries the
    // caller's dwDesiredAccess; without it the caller is legacy and the
    // mask is derived (fs/win32_file_access.h). rsi bit 30
    // (fs::kFileOpenShareModePresent) says r10 carries dwShareMode; without
    // it the handle shares everything (legacy).
    const u32 granted_access = fs::Win32FileAccessFromOpenArgs(frame->rsi, frame->rdx);
    const u32 share_mode = fs::Win32FileShareFromOpenArgs(frame->rsi, frame->r10);
    u64 path_cap = fs::Win32FileOpenPathCap(frame->rsi);
    if (path_cap >= core::kSyscallPathMax)
        path_cap = core::kSyscallPathMax - 1;
    if (path_cap == 0)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    char kpath[core::kSyscallPathMax];
    if (!mm::CopyUserCString(kpath, path_cap + 1, reinterpret_cast<const void*>(frame->rdi)).ok())
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    const u64 handle = fs::routing::OpenForProcess(proc, kpath, granted_access, share_mode);
    if (handle != static_cast<u64>(-1) && handle != 0)
        custom::OnHandleAlloc(proc, handle, static_cast<u32>(core::SYS_FILE_OPEN), frame->rip);
    frame->rax = handle;
}

void DoFileRead(arch::TrapFrame* frame)
{
    KDBG_3V(Win32Thunk, "win32/file", "DoFileRead", "handle", frame->rdi, "buf", frame->rsi, "count", frame->rdx);
    // Read up to rdx bytes from the handle into rsi. Returns
    // bytes copied (0 at EOF) or u64(-1) on bad handle / bad user
    // ptr. Backing dispatch (ramfs direct copy vs fat32 cluster
    // walk) lives in fs::routing; we stage into a kernel buffer
    // and CopyToUser the result.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 handle = frame->rdi;
    u64 cap_bytes = frame->rdx;
    if (cap_bytes == 0)
    {
        frame->rax = 0;
        return;
    }
    // The routing layer owns the per-call staging buffer and the complete
    // snapshot -> backing read -> user delivery -> exact cursor commit
    // transaction while the handle slot operation guard remains held.
    constexpr u64 kStageBytes = 4096;
    if (cap_bytes > kStageBytes)
        cap_bytes = kStageBytes;

    const u64 got = fs::routing::ReadToUserForProcess(proc, handle, reinterpret_cast<void*>(frame->rsi), cap_bytes);
    if (got == u64(-1))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    if (got == 0)
    {
        frame->rax = 0;
        return;
    }
    frame->rax = got;
}

void DoFileClose(arch::TrapFrame* frame)
{
    KDBG_V(Win32Thunk, "win32/file", "DoFileClose handle", frame->rdi);
    // Generic Win32 CloseHandle. Every migrated KObject class uses a
    // generation-tagged opaque handle; malformed or stale handles are a
    // documented no-op.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = 0;
        return;
    }
    const u64 handle = frame->rdi;
    ipc::Handle mutex_ipc_h = ipc::kHandleInvalid;
    ipc::Handle event_ipc_h = ipc::kHandleInvalid;
    ipc::Handle semaphore_ipc_h = ipc::kHandleInvalid;
    ipc::Handle iocp_ipc_h = ipc::kHandleInvalid;
    const bool is_mutex = ipc::HandleDecodeTagged(handle, core::Process::kWin32MutexBase, &mutex_ipc_h);
    const bool is_event = ipc::HandleDecodeTagged(handle, core::Process::kWin32EventBase, &event_ipc_h);
    const bool is_semaphore = ipc::HandleDecodeTagged(handle, core::Process::kWin32SemaphoreBase, &semaphore_ipc_h);
    const bool is_iocp = ipc::HandleDecodeTagged(handle, core::Process::kWin32IocpBase, &iocp_ipc_h);

    // Service endpoints use the HandleTable's raw generation-bearing ABI, not
    // one of the Win32 low-tag bands. Only an exact live endpoint carrying the
    // Destroy right enters this path; malformed, stale, wrong-type, and
    // rights-narrowed values retain the existing CloseHandle no-op policy.
    ipc::Handle service_endpoint_ipc_h = ipc::kHandleInvalid;
    if (handle <= ipc::kHandlePositiveMax)
    {
        service_endpoint_ipc_h = static_cast<ipc::Handle>(handle);
        if (ipc::HandleDecode(service_endpoint_ipc_h, nullptr, nullptr))
        {
            ipc::KObject* endpoint_object =
                ipc::HandleTableLookupRef(proc->kobj_handles, service_endpoint_ipc_h, ipc::KObjectType::ServiceEndpoint,
                                          ipc::kHandleRightDestroy);
            if (endpoint_object != nullptr)
            {
                const core::ProcessKey caller_process = core::ProcessKeySnapshot(proc);
                core::ServiceRuntimeV1* runtime = core::ServiceRuntimeKernelV1();
                if (runtime == nullptr)
                {
                    ipc::KObjectRelease(endpoint_object);
                    frame->rax = static_cast<u64>(-1);
                    return;
                }

                // Accepted server ownership must drain before the table can
                // hide its exact handle. NotFound is the expected client-side
                // case; every other failure leaves the live handle available
                // for a truthful retry.
                const core::ServiceDirectoryReleaseAcceptedResult accepted_release =
                    core::ServiceDirectoryReleaseAcceptedHandle(&runtime->directory, caller_process,
                                                                service_endpoint_ipc_h);
                if (accepted_release.status != core::ServiceDirectoryStatus::Ok &&
                    accepted_release.status != core::ServiceDirectoryStatus::NotFound)
                {
                    ipc::KObjectRelease(endpoint_object);
                    frame->rax = static_cast<u64>(-1);
                    return;
                }

                auto detached = ipc::HandleTableDetach(proc->kobj_handles, service_endpoint_ipc_h,
                                                       ipc::KObjectType::ServiceEndpoint, ipc::kHandleRightDestroy);
                if (!detached.has_value())
                {
                    ipc::KObjectRelease(endpoint_object);
                    frame->rax = static_cast<u64>(-1);
                    return;
                }

                // Both calls above have dropped their locks. Release the
                // retained recognition reference and transferred table owner
                // only after the full directory/table transaction completes.
                ipc::KObjectRelease(endpoint_object);
                ipc::KObjectRelease(detached.value());
                custom::OnHandleClose(proc, handle);
                frame->rax = 0;
                return;
            }
        }
    }

    // Win32 custom: mark this handle as closed in the per-process
    // handle ledger. Anyone reading it later (via the ledger, not
    // via the actual handle table) sees `active=false` and the
    // generation count carries the use-after-close evidence.
    custom::OnHandleClose(proc, handle);
    // IsWin32FileHandle recognizes Process::kWin32HandleBase as the low-tag
    // band while rejecting generation-zero and stale-width encodings.
    if (core::IsWin32FileHandle(handle))
    {
        fs::routing::CloseForProcess(proc, handle);
    }
    else if (is_mutex)
    {
        // Detach transfers the table's reference only when the type,
        // generation, and Destroy right all still match. Closing a handle is
        // not thread ownership release: the holder reference keeps the object
        // alive, and Task teardown publishes abandonment if the owner exits.
        auto detached =
            ipc::HandleTableDetach(proc->kobj_handles, mutex_ipc_h, ipc::KObjectType::Mutex, ipc::kHandleRightDestroy);
        if (detached.has_value())
        {
            ipc::KObjectRelease(detached.value()); // drop transferred table reference
        }
    }
    else if (is_event)
    {
        // Migrated to KEvent + kobj_handles. Map the Win32 handle
        // back to its ipc::Handle slot, type-check via lookup-with-
        // ref so the storage stays alive across the table remove
        // below, then drop the table reference. Any waiters still
        // blocked on the KEvent's condvar carry their own implicit
        // reference (see KEventDestroy comment in kevent.cpp);
        // closing the last handle while a waiter is queued is the
        // future-audit edge documented there, not a regression
        // introduced by this slice.
        auto detached =
            ipc::HandleTableDetach(proc->kobj_handles, event_ipc_h, ipc::KObjectType::Event, ipc::kHandleRightDestroy);
        if (detached.has_value())
        {
            ipc::KObjectRelease(detached.value());
        }
    }
    else if (is_semaphore)
    {
        // Migrated to KSemaphore + kobj_handles. Same shape as the
        // event arm above — type-check, drop the table reference,
        // KSemaphoreDestroy fires when the last reference clears.
        // (Pre-migration: this arm did not exist; CloseHandle
        // silently leaked the legacy Win32SemaphoreHandle slot.
        // Fixed incidentally by routing through the unified
        // handle table.)
        auto detached = ipc::HandleTableDetach(proc->kobj_handles, semaphore_ipc_h, ipc::KObjectType::Semaphore,
                                               ipc::kHandleRightDestroy);
        if (detached.has_value())
        {
            ipc::KObjectRelease(detached.value());
        }
    }
    else if (is_iocp)
    {
        // Route through the shared IOCP close helper so DoFileClose and
        // SysIocpClose share identical duplicated-handle ref-counting:
        // IocpClose (and its waiter wake broadcast) runs only when the last
        // live handle-table reference is detached (`handle_count == 0`).
        (void)CloseIocpHandleForProcess(proc, handle);
    }
    else if (handle >= core::Process::kWin32RegistryBase &&
             handle < core::Process::kWin32RegistryBase + core::Process::kWin32RegistryCap)
    {
        // Registry handles share the CloseHandle / NtClose entry
        // point with file / mutex / event handles. The registry
        // module owns the per-slot bookkeeping, so route through
        // it rather than poking the table directly here.
        (void)registry::ReleaseHandleForCurrentProcess(handle);
    }
    else if (core::IsWin32ProcessHandle(handle))
    {
        // Process handles drop the retained reference on the target.
        // ProcessRelease may free the target if no other holder
        // remains — which is the right Windows-shape semantics:
        // closing the last handle to a dead process actually
        // reaps it.
        (void)core::ProcessCloseWin32ProcessHandle(proc, handle);
    }
    else if (handle >= core::Process::kWin32ThreadBase &&
             handle < core::Process::kWin32ThreadBase + core::Process::kWin32ThreadCap)
    {
        // Local CreateThread handles are metadata references, not
        // ownership of the scheduler Task itself: closing a live
        // handle must hide the handle without terminating the
        // thread. Reclaim the table slot only when the task exits.
        // Serialize against SYS_EXIT publication and the next
        // CreateThread claim so an old task can never publish its
        // exit code into a newly-reused slot. A row in `creating`
        // state is not yet a caller-visible handle, so a guessed
        // close cannot steal the creator's reservation.
        const u64 slot = handle - core::Process::kWin32ThreadBase;
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
        auto& h = proc->win32_threads[slot];
        if (h.in_use && h.handle_open && !h.creating)
        {
            h.handle_open = false;
            if (h.exited)
            {
                // The task no longer needs its fixed per-slot
                // TEB/static-TLS pages. Only now is reuse safe.
                h.in_use = false;
                h.exited = false;
                h.exit_code = 0x103;
                h.tid = 0;
                h.user_stack_va = 0;
            }
        }
        sync::SpinLockRelease(proc->win32_thread_lock, flags);
    }
    else if (handle >= core::Process::kWin32ForeignThreadBase &&
             handle < core::Process::kWin32ForeignThreadBase + core::Process::kWin32ForeignThreadCap)
    {
        // Cross-process thread handles store only an immutable
        // scheduler TID. Serialize close against OpenThread and
        // every lookup snapshot; no Task or Process ownership is
        // carried by the row.
        const u64 slot = handle - core::Process::kWin32ForeignThreadBase;
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_thread_lock);
        auto& h = proc->win32_foreign_threads[slot];
        if (h.in_use)
        {
            h.in_use = false;
            h.spawned_child = false;
            h.tid = 0;
        }
        sync::SpinLockRelease(proc->win32_thread_lock, flags);
    }
    else if (handle >= core::Process::kWin32DirBase &&
             handle < core::Process::kWin32DirBase + core::Process::kWin32DirCap)
    {
        // Directory iteration handles — drop the snapshot + clear
        // the slot. SysDirClose owns the KFree of the entries
        // array; safe on already-closed slots.
        win32::SysDirClose(proc, handle);
    }
    else if (core::IsWin32SectionHandle(handle))
    {
        // Process::kWin32SectionBase remains the low 0x900..0x907 tag, while
        // the public value also carries a process-row generation. Detach the
        // exact identity under the process Section lock, then release the
        // generation-keyed pool reference with no process lock held. Closing
        // the handle deliberately leaves mapped views alive.
        section::SectionKey key{};
        if (core::ProcessDetachWin32SectionHandle(proc, handle, &key))
        {
            section::SectionRelease(key);
        }
    }
    else if (handle >= kJobHandleBase && IsJobHandle(handle))
    {
        // Job-object handles — route to SysJobClose which drops
        // the Job row's open reference. Membership consists only of immutable
        // ProcessKey completion records, so close cannot release ProcessCore.
        win32::SysJobClose(handle);
    }
    frame->rax = 0;
}

void DoFileSeek(arch::TrapFrame* frame)
{
    KDBG_3V(Win32Thunk, "win32/file", "DoFileSeek", "handle", frame->rdi, "offset", frame->rsi, "whence", frame->rdx);
    // SET / CUR / END seeking with clamp to [0, file_size].
    // Dispatch by handle kind lives in fs::routing.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 handle = frame->rdi;
    const i64 offset = static_cast<i64>(frame->rsi);
    const u64 whence = frame->rdx;
    frame->rax = fs::routing::SeekForProcess(proc, handle, offset, static_cast<u32>(whence));
}

void DoFileFstat(arch::TrapFrame* frame)
{
    KDBG_2V(Win32Thunk, "win32/file", "DoFileFstat", "handle", frame->rdi, "out_buf", frame->rsi);
    // Non-destructive size query for an open Win32 handle.
    // GetFileSizeEx maps here directly.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 handle = frame->rdi;
    u64 size = 0;
    if (handle >= core::Process::kWin32DirBase && handle < core::Process::kWin32DirBase + core::Process::kWin32DirCap)
    {
        // Live Win32 directory handles (0xA00..0xA07) are valid targets for
        // handle-liveness queries (e.g. GetOverlappedResultEx after
        // ReadDirectoryChangesW) without perturbing the enumeration cursor.
        const u32 slot = static_cast<u32>(handle - core::Process::kWin32DirBase);
        const sync::IrqFlags flags = sync::SpinLockAcquire(proc->win32_file_lock);
        const bool live = proc->win32_dirs[slot].in_use && proc->win32_dirs[slot].entries != nullptr;
        sync::SpinLockRelease(proc->win32_file_lock, flags);
        if (!live)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }
    else if (fs::routing::FstatForProcess(proc, handle, &size) != 0)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), &size, sizeof(size)))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    frame->rax = 0;
}

void DoFileWrite(arch::TrapFrame* frame)
{
    KDBG_3V(Win32Thunk, "win32/file", "DoFileWrite", "handle", frame->rdi, "buf", frame->rsi, "count", frame->rdx);
    // Write up to rdx bytes from rsi into the handle at its current cursor.
    // Pipe and DevPts stream handles authorize writes by handle possession +
    // granted_access; every filesystem backing dynamically enforces
    // kCapFsWrite, or a write grant that covers the file, inside
    // WriteForProcessSyscall (so least-privilege children
    // without kCapFsWrite can still write to inherited pipes and PTYs).
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 handle = frame->rdi;
    u64 cap_bytes = frame->rdx;
    if (cap_bytes == 0)
    {
        frame->rax = 0;
        return;
    }
    // Per-call on the kernel stack, NOT process-shared static —
    // see DoFileRead: the FS write can block, so a shared buffer
    // would let a concurrent WriteFile from another process inject
    // its bytes between CopyFromUser and WriteForProcess.
    constexpr u64 kStageBytes = 4096;
    if (cap_bytes > kStageBytes)
        cap_bytes = kStageBytes;
    u8 stage[kStageBytes];
    // The copy can sleep; the write belongs to the pipe session of this moment.
    const ipc::PipeMark start = fs::routing::PipeCallStart(proc, handle);
    if (!mm::CopyFromUser(stage, reinterpret_cast<const void*>(frame->rsi), cap_bytes))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 wrote = fs::routing::WriteForProcessSyscall(proc, handle, stage, cap_bytes, start);
    frame->rax = wrote;
}

namespace
{

// SYS_FILE_READ_AT / SYS_FILE_WRITE_AT carry the 64-bit file offset as two
// 32-bit halves (r10 = bits 0..31, r8 = bits 32..63) so a PE32 caller, whose
// `int $0x80` arguments are zero-extended 32-bit registers, can express the
// full range. A set upper half in either register is malformed.
bool DecodeSplitOffset(const arch::TrapFrame* frame, u64* out)
{
    if ((frame->r10 >> 32) != 0 || (frame->r8 >> 32) != 0)
        return false;
    *out = (frame->r8 << 32) | frame->r10;
    return true;
}

} // namespace

void DoFileReadAt(arch::TrapFrame* frame)
{
    KDBG_3V(Win32Thunk, "win32/file", "DoFileReadAt", "handle", frame->rdi, "count", frame->rdx, "off_lo", frame->r10);
    // Positional ReadFile (OVERLAPPED.Offset): same contract as
    // SYS_FILE_READ but at the given offset, and the handle cursor is
    // neither read nor moved, so concurrent overlapped reads on one handle
    // need no seek + read lock in user mode.
    core::Process* proc = core::CurrentProcess();
    u64 position = 0;
    if (proc == nullptr || !DecodeSplitOffset(frame, &position))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    u64 cap_bytes = frame->rdx;
    if (cap_bytes == 0)
    {
        frame->rax = 0;
        return;
    }
    constexpr u64 kStageBytes = 4096;
    if (cap_bytes > kStageBytes)
        cap_bytes = kStageBytes;
    frame->rax =
        fs::routing::ReadToUserAtForProcess(proc, frame->rdi, reinterpret_cast<void*>(frame->rsi), cap_bytes, position);
}

void DoFileWriteAt(arch::TrapFrame* frame)
{
    KDBG_3V(Win32Thunk, "win32/file", "DoFileWriteAt", "handle", frame->rdi, "count", frame->rdx, "off_lo", frame->r10);
    // Positional WriteFile (OVERLAPPED.Offset). kCapFsWrite, or a path grant
    // that covers the target, is checked centrally by `SyscallGate`.
    core::Process* proc = core::CurrentProcess();
    u64 position = 0;
    if (proc == nullptr || !DecodeSplitOffset(frame, &position))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    u64 cap_bytes = frame->rdx;
    if (cap_bytes == 0)
    {
        frame->rax = 0;
        return;
    }
    // Per-call kernel-stack staging (see DoFileWrite).
    constexpr u64 kStageBytes = 4096;
    if (cap_bytes > kStageBytes)
        cap_bytes = kStageBytes;
    u8 stage[kStageBytes];
    if (!mm::CopyFromUser(stage, reinterpret_cast<const void*>(frame->rsi), cap_bytes))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    frame->rax = fs::routing::WriteAtForProcess(proc, frame->rdi, stage, cap_bytes, position);
}

void DoFileTruncate(arch::TrapFrame* frame)
{
    KDBG_2V(Win32Thunk, "win32/file", "DoFileTruncate", "handle", frame->rdi, "new_size", frame->rsi);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 handle = frame->rdi;
    const i64 new_size = static_cast<i64>(frame->rsi);
    frame->rax = fs::routing::TruncateForProcess(proc, handle, new_size);
}

void DoFileCreate(arch::TrapFrame* frame)
{
    // CreateFileW(CREATE_NEW). rdi = path, rsi = path_cap,
    // rdx = init bytes (user pointer, may be 0), r10 = init len.
    // Returns an opaque positive generation-tagged handle or u64(-1).
    // kCapFsWrite (which also implies create privilege; splitting
    // create into its own cap would just bloat the sandbox profile
    // without buying anything today), or a path grant that covers the
    // target, is checked centrally by `SyscallGate`.
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    u64 path_cap = frame->rsi;
    if (path_cap >= core::kSyscallPathMax)
        path_cap = core::kSyscallPathMax - 1;
    if (path_cap == 0)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    char kpath[core::kSyscallPathMax];
    if (!mm::CopyUserCString(kpath, path_cap + 1, reinterpret_cast<const void*>(frame->rdi)).ok())
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }

    // Initial-content payload — optional, capped at 4 KiB for
    // the same staging-buffer reasons as DoFileWrite. Larger
    // initial files would loop SYS_FILE_WRITE after create.
    u64 init_len = frame->r10;
    constexpr u64 kStageBytes = 4096;
    if (init_len > kStageBytes)
    {
        // Reject rather than silently truncate — a Win32 caller
        // expecting a 100 KiB file from a single CreateFile would
        // be surprised to find a 4 KiB stub. The create + N
        // SYS_FILE_WRITE calls path keeps semantics honest.
        frame->rax = static_cast<u64>(-1);
        return;
    }
    // Per-call on the kernel stack, NOT process-shared static —
    // see DoFileRead: CreateForProcess can block, so a shared
    // buffer would let a concurrent CreateFile substitute another
    // process's initial-content payload.
    u8 init_stage[kStageBytes];
    if (init_len > 0)
    {
        if (frame->rdx == 0)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        if (!mm::CopyFromUser(init_stage, reinterpret_cast<const void*>(frame->rdx), init_len))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
    }

    frame->rax = fs::routing::CreateForProcess(proc, kpath, init_len > 0 ? init_stage : nullptr, init_len);
}

void DoFileUnlink(arch::TrapFrame* frame)
{
    // DeleteFileW. rdi = const char* user_path, rsi = path_cap.
    // rax = 0 on success, NTSTATUS on failure.
    KDBG_2V(Win32Thunk, "win32/file", "DoFileUnlink", "user_path", frame->rdi, "path_cap", frame->rsi);
    constexpr u64 kStatusSuccess = 0;
    constexpr u64 kStatusInvalidParameter = 0xC000000DULL;
    constexpr u64 kStatusAccessDenied = 0xC0000022ULL;
    constexpr u64 kStatusObjectNameNotFound = 0xC0000034ULL;
    constexpr u64 kStatusSharingViolation = 0xC0000043ULL;
    core::Process* proc = core::CurrentProcess();
    // Without the cap a write grant still allows it; UnlinkForProcess then
    // refuses every path outside that grant.
    if (proc == nullptr || (!core::ProcessHasCap(proc, core::kCapFsWrite) && !core::ProcessWritesLimitedToGrants(proc)))
    {
        core::RecordSandboxDenial(core::kCapFsWrite);
        frame->rax = kStatusAccessDenied;
        return;
    }
    u64 path_cap = frame->rsi;
    if (path_cap == 0 || path_cap >= core::kSyscallPathMax)
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    char kpath[core::kSyscallPathMax];
    if (!mm::CopyUserCString(kpath, path_cap + 1, reinterpret_cast<const void*>(frame->rdi)).ok())
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    bool sharing_violation = false;
    if (!fs::routing::UnlinkForProcess(proc, kpath, &sharing_violation))
    {
        // Sharing violation: a FAT32 file held by a Win32 handle without
        // FILE_SHARE_DELETE. DeleteFile on a directory is "access denied".
        u64 size = 0;
        bool is_dir = false;
        if (sharing_violation)
            frame->rax = kStatusSharingViolation;
        else if (fs::routing::StatPathForProcess(proc, kpath, &size, &is_dir) && is_dir)
            frame->rax = kStatusAccessDenied;
        else
            frame->rax = kStatusObjectNameNotFound;
        return;
    }
    frame->rax = kStatusSuccess;
}

void DoFileRename(arch::TrapFrame* frame)
{
    // MoveFileW. rdi = src_path, rsi = src_cap,
    // rdx = dst_path, r10 = dst_cap. kCapFsWrite, or a path grant that
    // covers both paths, is checked centrally by `SyscallGate`.
    KDBG_2V(Win32Thunk, "win32/file", "DoFileRename", "user_src", frame->rdi, "user_dst", frame->rdx);
    constexpr u64 kStatusSuccess = 0;
    constexpr u64 kStatusInvalidParameter = 0xC000000DULL;
    constexpr u64 kStatusAccessDenied = 0xC0000022ULL;
    constexpr u64 kStatusObjectNameCollision = 0xC0000035ULL;
    constexpr u64 kStatusSharingViolation = 0xC0000043ULL;
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kStatusAccessDenied;
        return;
    }
    u64 src_cap = frame->rsi;
    u64 dst_cap = frame->r10;
    if (src_cap == 0 || dst_cap == 0 || src_cap >= core::kSyscallPathMax || dst_cap >= core::kSyscallPathMax)
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    char ksrc[core::kSyscallPathMax];
    char kdst[core::kSyscallPathMax];
    if (!mm::CopyUserCString(ksrc, src_cap + 1, reinterpret_cast<const void*>(frame->rdi)).ok() ||
        !mm::CopyUserCString(kdst, dst_cap + 1, reinterpret_cast<const void*>(frame->rdx)).ok())
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    bool sharing_violation = false;
    if (!fs::routing::RenameForProcess(proc, ksrc, kdst, &sharing_violation))
    {
        // A sharing violation (FAT32 source or replaced destination held by
        // a Win32 handle without FILE_SHARE_DELETE) is reported as such.
        // Otherwise the failure could be missing src OR existing dst; we
        // don't disambiguate in v0. Pick the more common misuse (collision)
        // for a simple caller signal.
        frame->rax = sharing_violation ? kStatusSharingViolation : kStatusObjectNameCollision;
        return;
    }
    frame->rax = kStatusSuccess;
}

namespace
{
constexpr u64 kStatusSuccess = 0;
constexpr u64 kStatusInvalidParameter = 0xC000000DULL;
constexpr u64 kStatusObjectNameCollision = 0xC0000035ULL;

bool CopyPathArg(arch::TrapFrame* frame, u64 user_ptr, u64 path_cap, char* dst)
{
    (void)frame;
    if (path_cap == 0 || path_cap >= core::kSyscallPathMax)
        return false;
    return mm::CopyUserCString(dst, path_cap + 1, reinterpret_cast<const void*>(user_ptr)).ok();
}
} // namespace

void DoFileMkdir(arch::TrapFrame* frame)
{
    // rdi = user path, rsi = path_cap (excluding NUL).
    KDBG_2V(Win32Thunk, "win32/file", "DoFileMkdir", "user_path", frame->rdi, "path_cap", frame->rsi);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    char kpath[core::kSyscallPathMax];
    if (!CopyPathArg(frame, frame->rdi, frame->rsi, kpath))
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    frame->rax = fs::routing::MkdirForProcess(proc, kpath) ? kStatusSuccess : kStatusObjectNameCollision;
}

void DoFileSetMode(arch::TrapFrame* frame)
{
    // rdi = user path, rsi = path_cap (excluding NUL), rdx = clear_bits,
    // r10 = set_bits. Returns an NT status.
    KDBG_2V(Win32Thunk, "win32/file", "DoFileSetMode", "user_path", frame->rdi, "path_cap", frame->rsi);
    constexpr u64 kStatusNotSupported = 0xC00000BBULL;
    constexpr u64 kStatusAccessDenied = 0xC0000022ULL;
    constexpr u64 kStatusObjectNameNotFound = 0xC0000034ULL;
    constexpr u64 kStatusUnsuccessful = 0xC0000001ULL;
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    char kpath[core::kSyscallPathMax];
    if (!CopyPathArg(frame, frame->rdi, frame->rsi, kpath) || frame->rdx > 0xFFFFFFFFULL || frame->r10 > 0xFFFFFFFFULL)
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    switch (
        fs::routing::UpdateModeBitsForProcess(proc, kpath, static_cast<u32>(frame->rdx), static_cast<u32>(frame->r10)))
    {
    case fs::routing::ModeUpdateStatus::Ok:
        frame->rax = kStatusSuccess;
        return;
    case fs::routing::ModeUpdateStatus::NotFound:
        frame->rax = kStatusObjectNameNotFound;
        return;
    case fs::routing::ModeUpdateStatus::NotSupported:
        frame->rax = kStatusNotSupported;
        return;
    case fs::routing::ModeUpdateStatus::Denied:
        frame->rax = kStatusAccessDenied;
        return;
    case fs::routing::ModeUpdateStatus::Invalid:
        frame->rax = kStatusInvalidParameter;
        return;
    case fs::routing::ModeUpdateStatus::IoError:
        break;
    }
    frame->rax = kStatusUnsuccessful;
}

void DoFileSymlink(arch::TrapFrame* frame)
{
    // rdi = symlink path, rsi = path_cap, rdx = target, r10 = target_cap.
    KDBG_2V(Win32Thunk, "win32/file", "DoFileSymlink", "user_path", frame->rdi, "user_target", frame->rdx);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    char kpath[core::kSyscallPathMax];
    char ktarget[core::kSyscallPathMax];
    if (!CopyPathArg(frame, frame->rdi, frame->rsi, kpath) || !CopyPathArg(frame, frame->rdx, frame->r10, ktarget))
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    frame->rax = fs::routing::SymlinkForProcess(proc, kpath, ktarget) ? kStatusSuccess : kStatusObjectNameCollision;
}

void DoFileLink(arch::TrapFrame* frame)
{
    // rdi = existing path, rsi = path_cap, rdx = new path, r10 = new path cap.
    KDBG_2V(Win32Thunk, "win32/file", "DoFileLink", "user_existing", frame->rdi, "user_new", frame->rdx);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    char kex[core::kSyscallPathMax];
    char knew[core::kSyscallPathMax];
    if (!CopyPathArg(frame, frame->rdi, frame->rsi, kex) || !CopyPathArg(frame, frame->rdx, frame->r10, knew))
    {
        frame->rax = kStatusInvalidParameter;
        return;
    }
    frame->rax = fs::routing::LinkForProcess(proc, kex, knew) ? kStatusSuccess : kStatusObjectNameCollision;
}

void DoFileReadlink(arch::TrapFrame* frame)
{
    // rdi = path, rsi = path_cap, rdx = user u8* dst, r10 = dst_max.
    KDBG_2V(Win32Thunk, "win32/file", "DoFileReadlink", "user_path", frame->rdi, "user_dst", frame->rdx);
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    char kpath[core::kSyscallPathMax];
    if (!CopyPathArg(frame, frame->rdi, frame->rsi, kpath))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    const u64 dst_max = frame->r10;
    if (dst_max == 0 || dst_max >= core::kSyscallPathMax)
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    char kdst[core::kSyscallPathMax];
    const u64 copied = fs::routing::ReadlinkForProcess(proc, kpath, kdst, dst_max);
    if (copied == static_cast<u64>(-1))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rdx), kdst, copied + 1))
    {
        frame->rax = static_cast<u64>(-1);
        return;
    }
    frame->rax = copied;
}

} // namespace duetos::subsystems::win32

/*
 * DuetOS — native int-0x80 syscall dispatcher: implementation.
 *
 * Companion to syscall.h — see there for the calling convention
 * (rax=number, rdi/rsi/rdx args, rax return), the SYS_* enum, the
 * capability gating contract, and the ABI-stability rules.
 *
 * WHAT
 *   `SyscallDispatch` is the C++ entry point the int-0x80 IDT
 *   vector (0x80, DPL=3) routes into via the shared trap path in
 *   exceptions.S. It pulls the syscall number out of the trap
 *   frame's rax, looks up the handler, runs it inside the calling
 *   task's address space, and writes the return value back into
 *   the frame's rax slot.
 *
 * HOW
 *   Dispatch is a single big `switch (num)` rather than a
 *   function-pointer table. Reasons:
 *     - A dense switch over an enum compiles to a jump table
 *       anyway.
 *     - Every handler shares scratch state and early-exit paths
 *       (klog, capability checks, fault-domain entry/exit)
 *       without per-handler boilerplate.
 *     - SYS_* numbers are ABI; a switch makes "added at the tail,
 *       never reused" visually obvious.
 *
 *   Each case typically: (1) checks the caller's capability
 *   bitmask, (2) translates user pointers through CopyFromUser /
 *   CopyToUser (which trap-fix #PFs), (3) delegates to a
 *   subsystem (vfs, sched, win32::*, mm::*) and maps its
 *   Result<T,E> onto a positive-or-negative-errno return.
 *
 *   Trace tags (`klog::Trace("syscall", ...)`) bracket every
 *   handler. The `loglevel t` shell command turns them on for
 *   live observability without rebuild.
 *
 * WHY THIS FILE IS LARGE
 *   v0 has ~80 syscalls live; each handler is short (10-40 lines)
 *   but they accumulate. Splitting per-subsystem would mean the
 *   dispatch table chases function pointers across TUs at every
 *   syscall — measurable in tight loops, and the indirection
 *   breaks the compiler's jump-table optimisation. Keep handlers
 *   together until profile data argues otherwise.
 */

#include "syscall/cap_gate.h"
#include "syscall/error.h"
#include "syscall/inferred_gap.h"
#include "syscall/service_control_ingress.h"
#include "syscall/service_endpoint_ingress.h"
#include "syscall/syscall.h"
#include "drivers/tty/pty_syscall.h"
#include "drivers/video/cursor.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/video/widget.h"

#include "arch/x86_64/cpu.h"
#include "arch/x86_64/hpet.h"
#include "arch/x86_64/idt.h"
#include "arch/x86_64/rtc.h"
#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "arch/x86_64/user_rflags.h"
#include "debug/bp_syscall.h"
#include "debug/breakpoints.h"
#include "debug/probes.h"
#include "fs/duetfs.h"
#include "fs/fat32.h"
#include "fs/file_route.h"
#include "fs/tmpfs.h"
#include "ipc/handle_table.h"
#include "ipc/kevent.h"
#include "ipc/kobject.h"
#include "ipc/ksemaphore.h"
#include "loader/apiset_static.h"
#include "loader/dll_loader.h"
#include "loader/elf_loader.h"
#include "loader/pe_loader.h"
#include "loader/sxs_dll.h"
#include "util/random.h"
#include "mm/kheap.h"
#include "net/dgram_stage.h"
#include "fs/vfs.h"
#include "mm/address_space.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/paging.h"
#include "net/socket.h"
#include "net/stack.h"
#include "sched/sched.h"
#include "security/guard.h"
#include "security/guard_syscall_checks.h"
#include "subsystems/graphics/graphics.h"
#include "subsystems/translation/translate.h"
#include "subsystems/win32/gdi_dib.h"
#include "subsystems/win32/gdi_objects.h"
#include "subsystems/win32/thunks.h"
#include "subsystems/win32/thunk_retirement_policy.h"
#include "subsystems/win32/heap_syscall.h"
#include "subsystems/win32/vmap_syscall.h"
#include "util/debug_assert.h"
#include "util/defer.h"
#include "util/nospec.h"
#include "subsystems/win32/fiber_syscall.h"
#include "subsystems/win32/tls_syscall.h"
#include "subsystems/win32/dpi_syscall.h"
#include "subsystems/win32/file_syscall.h"
#include "subsystems/win32/thread_syscall.h"
#include "subsystems/win32/mutex_syscall.h"
#include "subsystems/win32/event_syscall.h"
#include "subsystems/win32/waitaddr_syscall.h"
#include "syscall/syscall_vk.h"
#include "subsystems/win32/apc_syscall.h"
#include "subsystems/win32/compat_ext_syscall.h"
#include "subsystems/win32/named_kobj_syscall.h"
#include "subsystems/win32/named_pipe_syscall.h"
#include "subsystems/win32/pipe_syscall.h"
#include "subsystems/win32/semaphore_syscall.h"
#include "core/sys_checkpoint_livepatch.h"
#include "subsystems/graphics/d2d_syscall.h"
#include "subsystems/win32/controls_syscall.h"
#include "subsystems/win32/dir_syscall.h"
#include "subsystems/win32/iocp_syscall.h"
#include "subsystems/win32/sock_iocp.h"
#include "subsystems/win32/job_syscall.h"
#include "subsystems/win32/section.h"
#include "subsystems/win32/spawn_syscall.h"
#include "subsystems/win32/token_syscall.h"
#include "subsystems/win32/window_syscall.h"
#include "subsystems/win32/input_syscall.h"
#include "subsystems/win32/heap.h"
#include "subsystems/win32/custom.h"
#include "subsystems/win32/registry.h"
#include "log/klog.h"
#include "diag/cleanroom_trace.h"
#include "diag/event_trace.h"
#include "diag/fault_inject.h"
#include "diag/fix_journal.h"
#include "diag/kpath.h"
#include "diag/log_names.h"
#include "loader/compat_shim.h"
#include "proc/process.h"
#include "proc/ring3_smoke.h"
#include "proc/spawn.h"
#include "syscall/audio_syscall.h"
#include "syscall/time_syscall.h"
#include "time/tick.h"
#include "time/timekeeper.h"
#include "util/string.h"

// Defined in exceptions.S (via `ISR_NOERR 128`) — the .global label for
// the int-0x80 stub. SyscallInit installs its address into the IDT with
// a DPL=3 gate, which is the only bit that makes the int legal from ring
// 3. The function itself has no C-callable signature; we take its
// address as an opaque u64.
extern "C" void isr_128();

namespace duetos::core
{

namespace
{

constexpr u8 kSyscallVector = 0x80;

// Cap on the maximum bytes a single SYS_WRITE copies out of user
// memory. v0 keeps the kernel-side bounce buffer on-stack, so this
// can't grow without bound. 256 is comfortable for the first
// consumer (a "hello" print from the ring-3 smoke task) and leaves
// plenty of headroom on a 16 KiB kernel stack. Larger writes get
// truncated to this length and the returned byte count reflects
// the truncation — standard POSIX write() semantics.
//
// Bumped 256 -> 4096 for 7za.exe's help-text path: 7-Zip prints
// its full usage block as a single ~3 KiB fputs/fwrite call. With
// the 256-byte cap the help text was truncated mid-line at "  h :
// Calculate hash v". 4 KiB is one page, still bounded, and stays
// well inside the 16 KiB kernel stack budget. Real-world stdio
// rarely exceeds a page in a single call; programs that do (mmap
// dumps, large memcpy-into-stdout) will see correct truncation +
// partial-write semantics from POSIX-style retry loops.
constexpr u64 kSyscallWriteMax = 4096;
// kSyscallPathMax now in syscall.h

// Cross-AS VM transfer direction. Read = target → caller buffer;
// Write = caller buffer → target.
enum class CrossAsDir
{
    Read,
    Write,
};

// Copy `len` bytes between `target_va` (in `target->as`) and
// `caller_buf` (in the active AS — i.e. the syscall caller's).
// Each bounded target chunk is resolved, permission-checked, and
// copied by the AddressSpace transaction API so no raw frame can
// outlive concurrent unmap/protect/remap. Stops at the first fault;
// the count actually moved is returned via `out_bytes`. Returns true
// iff the full requested length was transferred.
//
// Caller-side I/O happens outside the target-AS mutation lock: write
// copies enter the kernel bounce first, and reads leave the target
// transaction before CopyToUser. This prevents user faults from
// recursively taking an AS lock and gives a single lock order.
bool CrossAsTransfer(Process* target, u64 target_va, void* caller_buf, u64 len, CrossAsDir dir, u64* out_bytes)
{
    *out_bytes = 0;
    if (target == nullptr || target->as == nullptr || len == 0)
    {
        return len == 0; // zero-length is trivially full success
    }

    u64 remaining = len;
    u64 t_va = target_va;
    auto* c_byte = static_cast<u8*>(caller_buf);

    while (remaining > 0)
    {
        u8 bounce[256];
        const u64 page_remaining = mm::kPageSize - (t_va & (mm::kPageSize - 1));
        u64 step = (remaining < page_remaining) ? remaining : page_remaining;
        if (step > sizeof(bounce))
        {
            step = sizeof(bounce);
        }

        if (dir == CrossAsDir::Read)
        {
            if (!mm::AddressSpaceReadUserMemory(target->as, t_va, bounce, step) ||
                !mm::CopyToUser(c_byte, bounce, step))
            {
                return false;
            }
        }
        else
        {
            if (!mm::CopyFromUser(bounce, c_byte, step) ||
                !mm::AddressSpaceWriteUserMemory(target->as, t_va, bounce, step))
            {
                return false;
            }
        }

        *out_bytes += step;
        t_va += step;
        c_byte += step;
        remaining -= step;
    }
    return true;
}

// Snapshot a local Win32 thread slot's durable exit state. The
// process lock is required even for a u32: SYS_EXIT can publish on
// another CPU while a waiter polls, and CloseHandle can recycle the
// slot for a later thread.
bool ReadLocalThreadState(Process* process, u64 slot, u32* exit_code, bool* exited)
{
    if (process == nullptr || (exit_code == nullptr && exited == nullptr) || slot >= Process::kWin32ThreadCap)
    {
        return false;
    }
    const sync::IrqFlags flags = sync::SpinLockAcquire(process->win32_thread_lock);
    const bool in_use = process->win32_threads[slot].in_use && process->win32_threads[slot].handle_open &&
                        !process->win32_threads[slot].creating;
    if (in_use)
    {
        if (exit_code != nullptr)
            *exit_code = process->win32_threads[slot].exit_code;
        if (exited != nullptr)
            *exited = process->win32_threads[slot].exited;
    }
    sync::SpinLockRelease(process->win32_thread_lock, flags);
    return in_use;
}

// Resolve a Win32 thread handle to the kernel Task it refers to.
// Accepts BOTH ranges: local thread handles (kWin32ThreadBase +
// idx, returned by CreateThread / SYS_THREAD_CREATE — these
// back the caller's own threads) and foreign thread handles
// (kWin32ForeignThreadBase + idx, returned by NtOpenThread —
// these back a target task in a different process). Rows store
// only immutable, non-reused scheduler TIDs. Returns zero on any
// out-of-range / not-in-use / completed local handle.
//
// Used by SYS_THREAD_SUSPEND / RESUME / GET_CONTEXT /
// SET_CONTEXT — every cross-task thread op flows through here.
u64 LookupThreadHandleTid(Process* caller, u64 handle)
{
    if (caller == nullptr)
    {
        return 0;
    }
    if (handle >= Process::kWin32ThreadBase && handle < Process::kWin32ThreadBase + Process::kWin32ThreadCap)
    {
        // Spectre v1 nospec: the bounds check above is architectural;
        // mask the index so a misprediction can't speculate a load
        // past the win32_threads[] table.
        const u64 idx = util::MaskedIndex(handle - Process::kWin32ThreadBase, Process::kWin32ThreadCap);
        const sync::IrqFlags flags = sync::SpinLockAcquire(caller->win32_thread_lock);
        const auto& row = caller->win32_threads[idx];
        const u64 tid = (row.in_use && row.handle_open && !row.creating && !row.exited) ? row.tid : 0;
        sync::SpinLockRelease(caller->win32_thread_lock, flags);
        return tid;
    }
    if (handle >= Process::kWin32ForeignThreadBase &&
        handle < Process::kWin32ForeignThreadBase + Process::kWin32ForeignThreadCap)
    {
        const u64 idx = util::MaskedIndex(handle - Process::kWin32ForeignThreadBase, Process::kWin32ForeignThreadCap);
        const sync::IrqFlags flags = sync::SpinLockAcquire(caller->win32_thread_lock);
        const u64 tid = caller->win32_foreign_threads[idx].in_use ? caller->win32_foreign_threads[idx].tid : 0;
        sync::SpinLockRelease(caller->win32_thread_lock, flags);
        return tid;
    }
    return 0;
}

// TID behind a foreign-thread handle that the spawn syscall minted for the
// caller's own child; 0 for any other handle. Reads the row and its flag under
// one lock hold so a concurrent close/reopen cannot mix the two.
u64 SpawnedChildThreadTid(Process* caller, u64 handle)
{
    if (caller == nullptr || handle < Process::kWin32ForeignThreadBase ||
        handle >= Process::kWin32ForeignThreadBase + Process::kWin32ForeignThreadCap)
    {
        return 0;
    }
    const u64 idx = util::MaskedIndex(handle - Process::kWin32ForeignThreadBase, Process::kWin32ForeignThreadCap);
    const sync::IrqFlags flags = sync::SpinLockAcquire(caller->win32_thread_lock);
    const auto& row = caller->win32_foreign_threads[idx];
    const u64 tid = (row.in_use && row.spawned_child) ? row.tid : 0;
    sync::SpinLockRelease(caller->win32_thread_lock, flags);
    return tid;
}

// Result of re-checking debug authority over the Process that owns a TID.
//   Allowed - owner is the caller, or ProcessMayDebug(caller, owner) holds.
//   Denied  - owner is live but the subset rule refuses, or the owner is
//             tearing down (runtime access unavailable). Fail closed.
//   Gone    - no live user task holds `tid` (missing, Dead, or a kernel-only
//             task with no Process). TIDs are immutable and never reused, so
//             a Gone TID behind an already-validated handle names a thread
//             that has exited: there is no live authority left to transfer.
//             Consumers must NOT call a scheduler primitive on Gone and must
//             treat it as "not allowed" wherever a new handle is being minted
//             (SYS_THREAD_OPEN), since Gone also covers kernel-only tasks.
enum class ThreadOwnerAccess : u8
{
    Allowed,
    Denied,
    Gone,
};

// Re-evaluate the debug-access subset rule against the Process that owns `tid`
// NOW. Local thread handles resolve to the caller itself (always allowed);
// foreign ones must not outlive the authority that opened them. Fails closed
// (Denied) when the owner is tearing down; reports Gone, distinct from Denied,
// when the TID has no live user owner so an exited thread behind a valid
// handle surfaces as STATUS_INVALID_HANDLE / already-dead rather than as an
// authority denial.
ThreadOwnerAccess ThreadOwnerMayBeDebugged(Process* caller, u64 tid, Process** out_owner = nullptr,
                                           bool own_child = false)
{
    if (out_owner != nullptr)
        *out_owner = nullptr;
    ScopedProcessRef owner_ref(sched::SchedFindProcessByTidRetained(tid));
    Process* owner = owner_ref.Get();
    if (owner == nullptr)
        return ThreadOwnerAccess::Gone;
    if (owner == caller)
    {
        if (out_owner != nullptr)
            *out_owner = owner_ref.Detach();
        return ThreadOwnerAccess::Allowed;
    }
    ScopedProcessRuntimeAccess owner_runtime(owner);
    if (!owner_runtime)
        return ThreadOwnerAccess::Denied;
    // A creator resuming its own child needs the subset rule, not kCapDebug.
    if (!(own_child ? ProcessMayControlChild(caller, owner) : ProcessMayDebug(caller, owner)))
        return ThreadOwnerAccess::Denied;
    if (out_owner != nullptr)
        *out_owner = owner_ref.Detach();
    return ThreadOwnerAccess::Allowed;
}

// Win32 NTSTATUS values used by the cross-process VM family.
// Matches winnt.h conventions for the few statuses we surface.
constexpr u64 kStatusSuccess = 0;
// STATUS_PENDING — request accepted, completion deferred. Still
// SUCCESS-class (< 0x80000000), so NT_SUCCESS() callers behave as
// before, but a caller comparing against STATUS_SUCCESS can tell the
// difference. Used by NtTerminateThread when the kernel could only
// MARK a blocked thread rather than terminate it.
constexpr u64 kStatusPending = 0x00000103ULL;
constexpr u64 kStatusAccessViolation = 0xC0000005ULL;
constexpr u64 kStatusPartialCopy = 0x8000000DULL;
constexpr u64 kStatusInvalidHandle = 0xC0000008ULL;
constexpr u64 kStatusInvalidParameter = 0xC000000DULL;
constexpr u64 kStatusAccessDenied = 0xC0000022ULL;
constexpr u64 kStatusNotImplemented = 0xC0000002ULL;
constexpr u64 kStatusNoMemory = 0xC0000017ULL;
constexpr u64 kStatusConflictingAddresses = 0xC0000018ULL;
constexpr u64 kStatusProcessIsTerminating = 0xC000010AULL;

// Largest range one NT VM call (SYS_VM_ALLOCATE / FREE / PROTECT) walks page
// by page while holding the target's vm_transaction_lock. An untracked range
// is one SYS_VM_ALLOCATE allocation, which this same cap bounds, and Win32
// confines Free/Protect to one allocation, so no legitimate call exceeds it;
// a larger request is refused instead of letting an unprivileged guest spin
// the kernel through up to 2^35 page walks under the lock.
constexpr u64 kNtVmMaxRangeBytes = 0x40000000ULL; // 1 GiB

// Layout the SYS_PROCESS_VM_QUERY caller buffer must conform to.
// Byte-compatible with the prefix of MEMORY_BASIC_INFORMATION
// that v0 actually populates. Each field is the same size and
// offset as the matching Win32 field; the trailing bytes (Type,
// AllocationProtect alignment) are reserved for future growth.
struct Win32MemoryBasicInfo
{
    u64 base_address;       // 4 KiB-aligned page start
    u64 allocation_base;    // == base_address in v0
    u32 allocation_protect; // PAGE_* reflecting the leaf PTE flags
    u32 _pad0;
    u64 region_size; // 4096 in v0 (no coalescing)
    u32 state;       // MEM_COMMIT / MEM_FREE
    u32 protect;     // == allocation_protect
    u32 type;        // MEM_PRIVATE
    u32 _pad1;
};
static_assert(sizeof(Win32MemoryBasicInfo) == 48, "Win32MemoryBasicInfo layout");

constexpr u32 kMemCommit = 0x1000;
constexpr u32 kMemFree = 0x10000;
constexpr u32 kMemPrivate = 0x20000;
// Win32 PAGE_* protection constants (subset VirtualQuery reports).
constexpr u32 kPageNoAccess = 0x01;
constexpr u32 kPageReadOnly = 0x02;
constexpr u32 kPageReadWrite = 0x04;
constexpr u32 kPageExecuteRead = 0x20;
constexpr u32 kPageExecuteReadWrite = 0x40;

// Pretty-printer for boot diagnostics — the Warn path for an
// unrecognised syscall number should be noisy enough to catch during
// bring-up but cheap enough to leave in release builds.
void ReportUnknownSyscall(u64 num, u64 rip)
{
    arch::SerialWrite("[sys] WARN unknown syscall num=");
    arch::SerialWriteHex(num);
    arch::SerialWrite("(");
    arch::SerialWrite(SyscallName(num));
    arch::SerialWrite(") rip=");
    arch::SerialWriteHex(rip);
    arch::SerialWrite("\n");
    KLOG_WARN_2V("syscall", "unknown syscall number", "num", num, "rip", rip);
    KLOG_WARN_S("syscall", "unknown syscall name", "name", SyscallName(num));
}

// SYS_WRITE body. Copies up to `len` bytes from the user buffer,
// truncates to kSyscallWriteMax, and spits them straight at COM1.
// Only fd=1 (stdout) is recognised today — anything else is a
// caller error and returns -EBADF so the pattern is immediately
// auditable. Returns the actual byte count written (possibly
// truncated) or a negative errno on failure.
//
// Cap check: fd=1 requires kCapSerialConsole. A sandboxed process
// with an empty cap set sees -EACCES and nothing reaches the kernel
// serial console. The denial is logged so it's trivially
// auditable — without the log we'd be silently swallowing a
// sandbox policy hit.
i64 DoWrite(u64 fd, const void* user_buf, u64 len)
{
    if (fd != 1)
    {
        return kSysErrnoEBADF;
    }

    Process* proc = CurrentProcess();
    if (proc == nullptr || !ProcessHasCap(proc, kCapSerialConsole))
    {
        // Emit a single-line denial record. Machine-readable format
        // so a future audit tool can grep boot logs: "[sys] denied
        // syscall=N pid=P cap=NAME". pid=0 indicates a caller with
        // no Process (kernel bug — kernel threads shouldn't be
        // issuing SYS_WRITE via the syscall gate).
        const u64 pid = (proc != nullptr) ? proc->pid : 0;
        const u64 denial_index = RecordSandboxDenial(kCapSerialConsole);
        // Rate-limit the log line so a hostile burst doesn't
        // flood COM1. Denial is still counted every time — only
        // the visible print is gated — so the threshold kill
        // still fires at the right count.
        if (proc != nullptr && ShouldLogDenial(denial_index))
        {
            arch::SerialWrite("[sys] denied syscall=SYS_WRITE pid=");
            arch::SerialWriteHex(pid);
            arch::SerialWrite(" cap=");
            arch::SerialWrite(CapName(kCapSerialConsole));
            arch::SerialWrite(" denial_idx=");
            arch::SerialWriteHex(denial_index);
            arch::SerialWrite("\n");
        }
        return kSysErrnoEACCES;
    }

    const u64 to_copy = (len > kSyscallWriteMax) ? kSyscallWriteMax : len;
    if (to_copy == 0)
    {
        return 0;
    }

    // Kernel-stack bounce buffer. The CopyFromUser gate ensures the
    // user pointer is in-range + SMAP-allowed; we never touch the
    // raw user address after the copy, which closes the "TOCTOU
    // between validation and read" class of bugs on its own.
    u8 kbuf[kSyscallWriteMax];
    if (!mm::CopyFromUser(kbuf, user_buf, to_copy))
    {
        return kSysErrnoEFAULT;
    }

    // PE-compat battery tap: while the battery is running, let the
    // aggregator look for "[<spawn-label>] PASS|FAIL" verdict lines
    // in the exact bytes about to hit the wire. One branch when the
    // battery is idle. See kernel/proc/ring3_smoke.cpp.
    PeCompatSmokeObserve(reinterpret_cast<const char*>(kbuf), to_copy);

    // Drive COM1 with one SerialWriteN call — the per-port lock is
    // held for the whole byte run, so no other thread (smoke ticker,
    // klog sink, etc.) can interleave between bytes. The previous
    // per-byte SerialWrite loop would release + re-acquire the lock
    // 256 times for a 256-byte write, and under TCG slowness that
    // window was wide enough for the smoke-ticker thread to insert
    // its `[smoke] tick=...` line mid-write — splitting a single
    // logical user line across two physical lines on the serial
    // log, which signature-grep CI tests can't reassemble. Cost:
    // ~2.2ms of IRQs-off at 115200 baud for a max-size 256-byte
    // write; bounded and acceptable for v0.
    arch::SerialWriteN(reinterpret_cast<const char*>(kbuf), to_copy);
    return static_cast<i64>(to_copy);
}

// Move-only owner of one exact temporary Section operation pin acquired from
// a process handle row. Mapping and user-copy paths have many early returns;
// keeping the pin scoped prevents a stale close from freeing the pool entry
// mid-operation or leaking the temporary retain on an error leg.
class ScopedSectionRef final
{
  public:
    explicit ScopedSectionRef(subsystems::win32::section::SectionKey key) : m_key(key) {}
    ~ScopedSectionRef() { subsystems::win32::section::SectionRelease(m_key); }

    ScopedSectionRef(const ScopedSectionRef&) = delete;
    ScopedSectionRef& operator=(const ScopedSectionRef&) = delete;

    [[nodiscard]] subsystems::win32::section::SectionKey Get() const { return m_key; }

  private:
    subsystems::win32::section::SectionKey m_key;
};

// Roll back a view that was published before a user-result copy faulted. The
// row claim is the exclusive ownership token: exact unmap success consumes the
// view reference and Finish clears the row; mismatch restores the row so exit
// teardown still owns that reference and mapping.
bool RollbackPublishedSectionView(Process* target, const Process::Win32SectionViewReservation& reservation,
                                  subsystems::win32::section::SectionKey key, u64 base_va)
{
    Process::Win32SectionViewClaim claim{};
    if (!ProcessClaimWin32SectionViewExact(target, reservation, key, base_va, &claim))
        return false;

    if (!subsystems::win32::section::SectionUnmapAndReleaseView(claim.key, target->as, claim.base_va))
    {
        const bool restored = ProcessRestoreWin32SectionView(target, claim);
        KASSERT(restored, "syscall", "Section rollback failed to restore claimed view row");
        return false;
    }

    const bool finished = ProcessFinishWin32SectionView(target, claim);
    KASSERT(finished, "syscall", "Section rollback failed to finish consumed view row");
    return true;
}

} // namespace

void SyscallInit()
{
    KLOG_TRACE_SCOPE("syscall", "SyscallInit");
    const ServiceEndpointIngressStatus ingress_status = ServiceEndpointIngressInitializeKernel();
    KASSERT(ingress_status == ServiceEndpointIngressStatus::Ok, "syscall",
            "ServiceEndpoint ingress failed one-shot initialization");
    const ServiceControlIngressStatus service_control_status = ServiceControlIngressInitializeKernel();
    KASSERT(service_control_status == ServiceControlIngressStatus::Ok, "syscall",
            "ServiceControl ingress failed one-shot initialization");
    arch::IdtSetUserGate(kSyscallVector, reinterpret_cast<u64>(&isr_128));
    Log(LogLevel::Info, "sys", "syscall gate online at int 0x80");
    KLOG_INFO_V("syscall", "SyscallInit: int gate installed at vector", kSyscallVector);
}

// L08: Exploit Guard enforcement points on the native syscall path. Both read
// the spawn-time snapshot on the Process (eg_*), so a rule edited after spawn
// does not reach a live process.
namespace
{

// Stack-pivot check at syscall entry: the user RSP must lie in the task's own
// user stack. Allowed stacks are the main-thread reservation (Process::stack) and
// the Win32 thread-stack arena. The main-thread window starts at the stack guard
// region (guard_lo), not reserve_lo, so a stack-overflow handler running in the
// guard pages is not mistaken for a pivot. Fiber tasks switch to heap stacks the
// kernel does not track per task, so they are skipped; ELF/Linux processes never
// set eg_stack_pivot_enforce. Returns true when the process must be terminated.
// GAP: RSP is checked against the process's stack set (main reservation plus the
// whole 128 MiB thread arena), not the calling task's own stack, so a pivot onto
// another thread's stack, or onto arena memory the attacker can map, is not seen -
// revisit with a per-task recorded range.
// GAP: the fiber exemption is per task and sticky. Any thread that calls
// ConvertThreadToFiber (SYS_FIBER_CONVERT) is skipped from then on, so an attacker
// who can issue that call turns the pivot check off for that thread - revisit by
// recording each fiber's own stack range instead of skipping.
bool SyscallEntryStackPivotDenied(const Process* proc, u64 user_rsp)
{
    if (proc == nullptr || !proc->eg_stack_pivot_enforce || proc->stack.top == 0 || sched::CurrentTaskIsFiber())
        return false;
    const ::duetos::security::ExploitGuardHostId host{
        proc->exploit_guard_host, proc->exploit_guard_host_sha256_valid ? proc->exploit_guard_host_sha256 : nullptr};
    const ::duetos::security::ThreadStackBounds bounds = ::duetos::security::SyscallPivotBounds(
        {proc->thread_stack_arena.base, proc->thread_stack_arena.limit, proc->stack.guard_lo, proc->stack.top},
        user_rsp);
    const ::duetos::security::ExploitGuardQueryResult res =
        ::duetos::security::GuardCheckSyscallStackPivot(host, user_rsp, bounds, proc->eg_system_default);
    if (res.allowed)
        return false;
    KLOG_WARN_V("security/guard", "stack pivot at syscall entry (user rsp)", user_rsp);
    return ::duetos::security::GuardMode() == ::duetos::security::Mode::Enforce;
}

// SYS_THREAD_CREATE extension: kernel32!CreateThread enters the new thread through an
// in-module trampoline (rdi) that reads the caller's real start routine from a
// user-mode slot. It passes that real start in r10 and this magic in r8 so the CFG
// check below sees the address the thread will actually run. Same value as
// K32_THREAD_CREATE_REAL_START_MAGIC in userland/libs/kernel32/kernel32_sync.c (the constant
// is security::kThreadCreateRealStartMagic, guard_syscall_checks.h).
// CFG at a user-chosen entry point (thread start, fiber start, APC routine, thread
// context RIP): an address inside the main image must be a GuardCFFunctionTable
// target. Returns true when the request must be refused.
// GAP: only entry addresses inside the main image are validated (not DLL addresses,
// not every indirect call - that needs a user-mode check stub) - revisit with
// per-module tables.
// GAP: the real thread start comes from kernel32's user-mode slot. An attacker who
// can write that slot, or who issues SYS_THREAD_CREATE directly without the r8 magic
// and an rdi outside the main image, is not seen - revisit by having the kernel own
// the start address and enter a kernel-known trampoline.
} // namespace

// Public within duetos::core so Win32 APC delivery (apc_syscall.cpp) and
// syscall handlers can validate entry targets against the TARGET Process's
// GuardCF table (gm:s44:01, gm:s44:02).
bool ThreadStartCfgDenied(const Process* proc, u64 start_va)
{
    if (proc == nullptr || !proc->eg_cfg_enforce)
        return false;
    ::duetos::security::CfgTargetTable table{};
    if (!table.Init(proc->eg_cfg_base, proc->eg_cfg_size, proc->eg_cfg_rvas, proc->eg_cfg_count))
        return false;
    return ::duetos::security::UserEntryCfgDenied(
        proc->eg_cfg_enforce, table, start_va,
        [proc, &table](u64 va)
        {
            const ::duetos::security::ExploitGuardQueryResult res = ::duetos::security::GuardValidateIndirectCallTarget(
                proc->exploit_guard_host,
                proc->exploit_guard_host_sha256_valid ? proc->exploit_guard_host_sha256 : nullptr, &table, va);
            if (res.allowed)
                return false;
            KLOG_WARN_V("security/guard", "CFG: user entry address outside GuardCF table", va);
            return ::duetos::security::GuardMode() == ::duetos::security::Mode::Enforce;
        });
}

namespace
{

// SYS_THREAD_CREATE: validate the address the thread will really run (r10 when kernel32 sent
// its trampoline in rdi), and rdi itself.
bool ThreadCreateCfgDenied(const Process* proc, const arch::TrapFrame* frame)
{
    return ::duetos::security::ThreadCreateCfgDenied(frame->rdi, frame->r10, frame->r8,
                                                     [proc](u64 va) { return ThreadStartCfgDenied(proc, va); });
}

} // namespace

void SyscallDispatch(arch::TrapFrame* frame)
{
    // Defensive: the int-0x80 trap stub can never legitimately
    // hand us a null trap frame, but a future caller (or a
    // mis-routed direct call) could. Refuse loudly instead of
    // dereferencing rax through a null pointer.
    if (frame == nullptr)
    {
        KLOG_ONCE_WARN("syscall", "SyscallDispatch called with null TrapFrame");
        return;
    }
    // Construct first so it destructs last: every handler-local reference,
    // VM transaction, and syscall-trail guard must unwind before a pending
    // task exit can publish Dead and orphan this kernel stack.
    sched::ScopedTaskCancellationDeferral cancellation_guard;
    // cgroup cpu.max return-to-user checkpoint for native/Win32 syscalls;
    // runs after syscall service accounting unwinds and before returning to ring 3.
    struct CgroupThrottleReturnGuard
    {
        ~CgroupThrottleReturnGuard() { ::duetos::sched::SchedCgroupCpuThrottleCheckpoint(); }
    } cgroup_throttle_return_guard;
    // Charge this syscall's CPU time as system time (utime/stime split).
    sched::ScopedSyscallServiceAccounting syscall_accounting;
    const u64 num = frame->rax;
    // KPath: bump the per-syscall hit counter before any handler-
    // specific logic runs. Cheap (single bounds check + relaxed
    // atomic add) and safe from any context the syscall path can
    // be in. Surfaces "which syscalls actually fire on real
    // workloads" in the kpath ledger + KERNEL.KPATH.TSV.
    ::duetos::diag::KPathHitSyscall(num);
    // Capture the syscall args at entry so an RAII guard (below)
    // can push the (nr, args, ret, ts) entry into the calling
    // task's trail ring on every return path. Reading from `frame`
    // directly in the destructor would race with handlers that
    // mutate frame->rdi/rsi/etc. before returning (e.g. SYS_EXIT
    // doesn't touch them but signal-delivery does).
    struct SyscallTrailGuard
    {
        arch::TrapFrame* f;
        u64 num;
        u64 a0, a1, a2, a3;
        ~SyscallTrailGuard()
        {
            ::duetos::sched::SyscallTrailRecord(::duetos::sched::kSyscallAbiNative, static_cast<u32>(num), a0, a1, a2,
                                                a3, f->rax);
            // Phase A dynamic fix-discovery: if this RECOGNIZED syscall handed
            // a guest the not-implemented sentinel, record an InferredGap
            // (dedup per number) — an unimplemented op discovered with no
            // source marker. Runs on every normal return; SYS_EXIT's noreturn
            // SchedExit bypasses this (an exiting task is not a gap), and a
            // cap-denied return carries PermissionDenied (not the sentinel),
            // so it does not record. See
            // docs/superpowers/specs/2026-06-11-dynamic-fix-discovery-design.md
            ::duetos::syscall::InferredGapMaybeRecord(f->rax, num);
        }
    };
    SyscallTrailGuard trail_guard{frame, num, frame->rdi, frame->rsi, frame->rdx, frame->r10};

    // Outer-scope process pointer for the dispatcher header. Renamed
    // away from `proc` so the per-case `Process* proc = ...`
    // declarations in the switch below don't trip -Wshadow.
    const Process* dispatch_proc = CurrentProcess();
    // L08: stack-pivot check at syscall entry (spawn-time snapshot; Enforce terminates).
    if (dispatch_proc != nullptr && dispatch_proc->eg_stack_pivot_enforce &&
        SyscallEntryStackPivotDenied(dispatch_proc, frame->rsp))
    {
        // Whole-process semantics, like NtTerminateProcess(NtCurrentProcess()): a pivot in one
        // thread means the process is corrupted, so every sibling task dies with the caller.
        frame->rax = static_cast<u64>(-1);
        sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation, 0xC0000409u);
        (void)sched::SchedKillByProcess(CurrentProcess(), 0xC0000409u);
        return;
    }
    const u64 dispatch_pid = (dispatch_proc != nullptr) ? dispatch_proc->pid : 0;
    KLOG_TRACE_V("syscall", "SyscallDispatch: enter (number)", num);
    CleanroomTraceRecord("syscall", "native-dispatch", num, dispatch_pid, frame->rip);
    // Event-tracer enter (D2 instrumentation). Tag the event
    // with the syscall number + first arg so a `tracer dump`
    // correlates to the in-flight syscall stream.
    ::duetos::diag::EventTrace(::duetos::diag::kEventSyscallEnter, num, frame->rdi);
    // Win32 custom flight recorder. No-op unless the caller has
    // opted into kPolicyFlightRecorder via SYS_WIN32_CUSTOM. Cheap
    // (one inline policy-bit check) when off. We hand the hook a
    // mutable Process* because the recorder needs to write into the
    // process's lazy-allocated state — but the dispatcher itself
    // never mutates the process struct from this scope.
    subsystems::win32::custom::OnSyscallEntry(const_cast<Process*>(dispatch_proc), num, frame);

    // Centralised capability gate (plan A4). Consults
    // `kSyscallCapTable` for syscalls whose authorisation reduces
    // to a single static cap. Returns Ok for anything not in the
    // table; the per-handler conditional checks (foreign vs self
    // PID, fd=1 vs fd=2, etc.) still live in the switch arms below
    // and remain authoritative for those cases.
    const Result<void> gate_result = SyscallGate(num, dispatch_proc);
    if (!gate_result.has_value())
    {
        KLOG_WARN_2V("syscall", "SyscallDispatch: capability gate denied", "num", num, "pid", dispatch_pid);
        frame->rax = ErrorCodeToNativeSyscallReturn(gate_result.error());
        return;
    }

    switch (num)
    {
    case SYS_EXIT:
    {
        const u64 code = frame->rdi;
        LogWithValue(LogLevel::Info, "sys", "exit rc", code);
        // WoW-climb diagnostic: 0xDEAD0042 is the sentinel the shared 32-bit
        // unresolved-import stub (win32::kWin32Thunks32UnresolvedVa) passes to
        // SYS_EXIT when a PE32 calls an import no _32 companion DLL exports.
        // The stub is bare asm that does not push a frame, so the offending
        // `call [iat_slot]`'s return address is still on top of the caller's
        // 32-bit user stack ([esp] == frame->rsp). Logging it lets a climber
        // map RVA = ret - image_base back to the import call site and name the
        // missing function. Gated on the sentinel so normal boots stay quiet;
        // a genuine ExitProcess(0xDEAD0042) collision is vanishingly unlikely
        // and at worst logs one spurious WARN.
        if (code == 0xDEAD0042ULL)
        {
            u32 ret32 = 0;
            const void* user_sp = reinterpret_cast<const void*>(frame->rsp & 0xFFFFFFFFULL);
            if (mm::CopyFromUser(&ret32, user_sp, sizeof(ret32)))
            {
                LogWithValue(LogLevel::Warn, "win32-32miss", "ret", ret32);
            }
        }
        // The scheduler binds this exact DWORD to the first cancellation
        // reason in one atomic ticket. SchedExit publishes that winner to the
        // Win32 thread row; the last Task also supplies the Process fallback
        // only when no process-wide close selected a result first.
        // Win32 DLL_THREAD_ATTACH / DLL_THREAD_DETACH notifications are
        // dispatched in ring 3 by kernel32 (`CreateThread` trampoline and
        // `ExitThread`) via `SYS_DLL_LIFECYCLE(QueryThreadNotifyList)`,
        // strictly gated on `state == Attached && attached_notified &&
        // !disable_thread_calls`.

        frame->rax = 0;
        sched::SchedRequestCurrentExit(sched::KillReason::ExplicitExit, static_cast<u32>(code));
        return;
    }

    case SYS_GETPID:
    {
        // First syscall that actually exercises the return-value
        // half of the ABI: the dispatcher writes frame->rax and
        // isr_common's pop-all + iretq delivers it to ring 3.
        frame->rax = sched::CurrentTaskId();
        return;
    }

    case SYS_GETPROCID:
    {
        // Process id, as distinct from task (scheduler) id. See
        // the SYS_GETPROCID comment in syscall.h for why the two
        // live in different counters. No caps needed — it's
        // the caller's own pid.
        Process* proc = CurrentProcess();
        frame->rax = (proc != nullptr) ? proc->pid : 0;
        return;
    }

    case SYS_GETLASTERROR:
    {
        // Read the current Task's Win32 last-error slot. Windows
        // LastError is thread-local; keeping it on Task preserves
        // that contract even while the v0 TEB page is still mostly
        // read-only scaffolding. Kernel-only callers defensively see
        // ERROR_SUCCESS.
        frame->rax = u64(sched::CurrentTaskWin32LastError());
        return;
    }

    case SYS_SETLASTERROR:
    {
        // Write rdi (low 32 bits) into the current Task's Win32
        // last-error slot. Win32 SetLastError is void, but we keep
        // returning the previous value in rax for diagnostics and
        // for parity with the historical syscall behavior.
        const u32 new_err = u32(frame->rdi & 0xFFFFFFFFULL);
        frame->rax = u64(sched::SetCurrentTaskWin32LastError(new_err));

        // Win32 custom error-provenance hook — records the RIP that
        // just stamped the error so a debugger can answer "where did
        // this code come from?" in one shot. The provenance record
        // remains process-scoped because it is diagnostic metadata,
        // not the LastError slot itself.
        Process* proc = CurrentProcess();
        if (proc != nullptr)
        {
            subsystems::win32::custom::OnLastErrorSet(proc, new_err, frame->rip, static_cast<u32>(SYS_SETLASTERROR));
        }
        return;
    }

    case SYS_WIN32_CUSTOM:
        subsystems::win32::custom::DoCustom(frame);
        return;

    case SYS_REGISTRY:
        subsystems::win32::registry::DoRegistry(frame);
        return;

    case SYS_PROCESS_OPEN:
    {
        // NtOpenProcess: PID in rdi → kernel handle in rax (or 0 on
        // any failure). Cap-gated on kCapDebug — see syscall.h. The
        // refcount held on the target keeps it alive past its task's
        // exit; CloseHandle drops it.
        Process* caller = CurrentProcess();
        if (caller == nullptr || !ProcessHasCap(caller, kCapDebug))
        {
            const u64 denial_index = RecordSandboxDenial(kCapDebug);
            if (caller != nullptr && ShouldLogDenial(denial_index))
            {
                arch::SerialWrite("[sys] denied syscall=SYS_PROCESS_OPEN pid=");
                arch::SerialWriteHex(caller->pid);
                arch::SerialWrite(" cap=Debug denial_idx=");
                arch::SerialWriteHex(denial_index);
                arch::SerialWrite("\n");
            }
            frame->rax = 0;
            return;
        }
        const u64 target_pid = frame->rdi;
        Process* target = sched::SchedFindProcessByPidRetained(target_pid);
        if (target == nullptr)
        {
            frame->rax = 0;
            return;
        }
        // kCapDebug alone is not enough: write access to `target` transfers its
        // whole authority, so it must be a subset of ours (effective and
        // ceiling). Checked under the target's runtime access so its authority
        // is live. Refused, not a missing-cap denial.
        bool may_debug = false;
        {
            ScopedProcessRuntimeAccess target_runtime(target);
            may_debug = target_runtime && ProcessMayDebug(caller, target);
        }
        if (!may_debug)
        {
            ProcessRelease(target);
            frame->rax = 0;
            return;
        }
        const u64 process_handle = ProcessInstallWin32ProcessHandle(caller, target);
        if (process_handle == 0)
        {
            // No free slot — caller's per-process handle table is
            // saturated. Subsequent OpenProcess calls will keep
            // failing until something closes; surface the first
            // occurrence so an operator can correlate against the
            // misbehaving Win32 app instead of debugging a silent
            // "OpenProcess returns 0" report from user mode.
            KLOG_ONCE_WARN("syscall", "OpenProcess: per-process Win32 handle table full");
            ProcessRelease(target);
            frame->rax = 0; // table full
            return;
        }
        // The handle table adopted the scheduler lookup reference.
        frame->rax = process_handle;
        return;
    }

    case SYS_PROCESS_VM_READ:
    case SYS_PROCESS_VM_WRITE:
    {
        Process* caller = CurrentProcess();
        if (caller == nullptr || !ProcessHasCap(caller, kCapDebug))
        {
            RecordSandboxDenial(kCapDebug);
            frame->rax = kStatusAccessDenied;
            return;
        }
        ScopedProcessRef target_ref(ProcessLookupWin32ProcessHandleRetained(caller, frame->rdi));
        Process* target = target_ref.Get();
        if (target == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        ScopedProcessRuntimeAccess target_runtime(target);
        if (!target_runtime)
        {
            frame->rax = kStatusProcessIsTerminating;
            return;
        }
        if (!ProcessMayDebug(caller, target))
        {
            frame->rax = kStatusAccessDenied;
            return;
        }
        const u64 target_va = frame->rsi;
        void* caller_buf = reinterpret_cast<void*>(frame->rdx);
        const u64 len = frame->r10;
        const u64 bytes_out_va = frame->r8;

        if (len > kSyscallProcessVmMax)
        {
            // The syscall ABI is deliberately bounded; ntdll chunks larger
            // requests. Silently truncating here used to return SUCCESS after
            // moving only the first 16 KiB, which is indistinguishable from a
            // complete transfer to direct/native callers.
            const u64 moved = 0;
            if (bytes_out_va != 0)
                (void)mm::CopyToUser(reinterpret_cast<void*>(bytes_out_va), &moved, sizeof(moved));
            frame->rax = kStatusInvalidParameter;
            return;
        }

        u64 moved = 0;
        const bool ok = CrossAsTransfer(target, target_va, caller_buf, len,
                                        (num == SYS_PROCESS_VM_READ) ? CrossAsDir::Read : CrossAsDir::Write, &moved);

        if (bytes_out_va != 0)
        {
            // Best-effort writeback. If the caller's out-pointer
            // is bogus the transfer status still carries the
            // truth in rax — we don't escalate a writeback miss
            // into a different NTSTATUS.
            mm::CopyToUser(reinterpret_cast<void*>(bytes_out_va), &moved, sizeof(moved));
        }

        frame->rax = ok ? kStatusSuccess : ((moved != 0) ? kStatusPartialCopy : kStatusAccessViolation);
        return;
    }

    case SYS_PROCESS_VM_QUERY:
    {
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusAccessDenied;
            return;
        }
        const u64 handle = frame->rdi;
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        const bool is_self = (handle == kCurrentProcess) || (caller->user_is_pe32 && handle == 0xFFFFFFFFULL);
        ScopedProcessRef target_ref;
        Process* target = caller;
        if (!is_self)
        {
            if (!ProcessHasCap(caller, kCapDebug))
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
            target_ref.Reset(ProcessLookupWin32ProcessHandleRetained(caller, handle));
            target = target_ref.Get();
            if (target == nullptr)
            {
                frame->rax = kStatusInvalidHandle;
                return;
            }
        }
        ScopedProcessRuntimeAccess target_runtime(target);
        if (!target_runtime)
        {
            frame->rax = kStatusProcessIsTerminating;
            return;
        }
        if (!ProcessMayDebug(caller, target))
        {
            frame->rax = kStatusAccessDenied;
            return;
        }
        const u64 probe_va = frame->rsi;
        void* out_user = reinterpret_cast<void*>(frame->rdx);
        if (out_user == nullptr)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }

        const u64 page_va = probe_va & ~0xFFFULL;
        // User-half VAs only. PML4[256..511] (kernel half) is SHARED from the
        // boot PML4 into every address space, so a kernel-half probe would
        // (a) leak the kernel's real leaf-PTE W^X/NX bits — info a native
        // process can't obtain, undercutting KASLR/W^X — and (b) PanicAs on the
        // 2 MiB direct-map PS pages (address_space.cpp), a guest-triggerable
        // halt. Report MEM_FREE without walking. Mirrors the kVmUserMax clamp
        // the sibling SYS_VM_ALLOCATE/FREE/PROTECT handlers already apply.
        const u64 kVmUserMax = mm::UserMaxAddressForMode(target->user_is_pe32);
        if (page_va > kVmUserMax)
        {
            Win32MemoryBasicInfo info{};
            info.base_address = page_va;
            info.allocation_base = page_va;
            info.region_size = mm::kPageSize;
            info.state = kMemFree;
            frame->rax = mm::CopyToUser(out_user, &info, sizeof(info)) ? kStatusSuccess : kStatusAccessViolation;
            return;
        }
        // Probe the leaf PTE directly (returns 0 when not present) so
        // we can report the page's ACTUAL protection rather than a
        // blanket PAGE_READWRITE. Lying RW for an RX code page or an
        // RO data page misleads a PE that introspects protections
        // (JIT W^X guards, stack-guard probes) and undercuts W^X.
        const u64 pte = mm::AddressSpaceProbePteRaw(target->as, page_va);
        Win32MemoryBasicInfo info{};
        info.base_address = page_va;
        info.allocation_base = page_va;
        info.region_size = mm::kPageSize;
        if (pte != 0)
        {
            // Map R/W + NX into the Win32 PAGE_* set. Under our W^X
            // policy a page is never both writable and executable,
            // but map that combo too so the query never lies about an
            // unexpected mapping.
            const bool writable = (pte & mm::kPageWritable) != 0;
            const bool executable = (pte & mm::kPageNoExecute) == 0;
            u32 prot;
            if ((pte & mm::kPagePresent) != 0 && (pte & mm::kPageUser) == 0)
                prot = kPageNoAccess; // supervisor-only no-access leaf (PAGE_NOACCESS / armed PAGE_GUARD)
            else if (writable)
                prot = executable ? kPageExecuteReadWrite : kPageReadWrite;
            else
                prot = executable ? kPageExecuteRead : kPageReadOnly;
            info.state = kMemCommit;
            info.allocation_protect = prot;
            info.protect = prot;
            info.type = kMemPrivate;
        }
        else
        {
            info.state = kMemFree;
            info.allocation_protect = 0;
            info.protect = 0;
            info.type = 0;
        }

        if (!mm::CopyToUser(out_user, &info, sizeof(info)))
        {
            frame->rax = kStatusAccessViolation;
            return;
        }
        frame->rax = kStatusSuccess;
        return;
    }

    // Heap family: handlers live in subsystems/win32/heap_syscall.cpp.
    case SYS_HEAP_ALLOC:
        subsystems::win32::DoHeapAlloc(frame);
        return;
    case SYS_HEAP_FREE:
        subsystems::win32::DoHeapFree(frame);
        return;
    case SYS_HEAP_SIZE:
        subsystems::win32::DoHeapSize(frame);
        return;
    case SYS_HEAP_REALLOC:
        subsystems::win32::DoHeapRealloc(frame);
        return;

    // Time family: handlers live in kernel/syscall/time_syscall.cpp
    // so the dispatcher is a thin router. Same ABI, same rax
    // contract — the extraction only moves code, not behaviour.
    case SYS_PERF_COUNTER:
        DoPerfCounter(frame);
        return;
    case SYS_SYSTEM_PERFORMANCE_INFO:
    {
        if (frame->rdi == 0 || frame->rsi < sizeof(SystemPerformanceInfo))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        const u64 total_frames = mm::TotalFrames();
        const u64 free_frames = mm::FreeFramesCount();
        const u64 used_frames = (total_frames >= free_frames) ? (total_frames - free_frames) : 0;
        const auto sched_stats = sched::SchedStatsRead();

        SystemPerformanceInfo info{};
        info.cb = static_cast<u32>(sizeof(SystemPerformanceInfo));
        info.CommitTotal = used_frames;
        info.CommitLimit = total_frames;
        info.CommitPeak = mm::PeakUsedFrames();
        info.PhysicalTotal = total_frames;
        info.PhysicalAvailable = free_frames;
        // These Windows fields require ledgers DuetOS does not keep yet
        // (cache residency, paged/nonpaged pool, global handle total).
        // Leave them zero rather than publishing fabricated values.
        info.SystemCache = 0;
        info.KernelTotal = 0;
        info.KernelPaged = 0;
        info.KernelNonpaged = 0;
        info.PageSize = mm::kPageSize;
        info.HandleCount = 0;
        info.ProcessCount = static_cast<u32>(ProcessLiveCount());
        info.ThreadCount = static_cast<u32>(sched_stats.tasks_live);

        if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rdi), &info, sizeof(info)))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        frame->rax = 0;
        return;
    }
    case SYS_NAMED_KOBJ_OPEN_OR_CREATE:
        ::duetos::subsystems::win32::DoNamedKObjOpenOrCreate(frame);
        return;
    case SYS_WIN32_CREATE_PIPE:
        ::duetos::subsystems::win32::DoWin32CreatePipe(frame);
        return;
    case SYS_QUEUE_USER_APC:
        // CFG enforcement runs inside DoQueueUserApc against the resolved
        // TARGET Process (not unconditionally against CurrentProcess(), gm:s44:02).
        ::duetos::subsystems::win32::DoQueueUserApc(frame);
        return;
    case SYS_DRAIN_USER_APC:
        ::duetos::subsystems::win32::DoDrainUserApc(frame);
        return;
    case SYS_PRIORITY_CLASS:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        const u64 op = frame->rdi;
        const u32 new_class = static_cast<u32>(frame->rsi);
        if (op == 1) // set
        {
            // Only the six documented Windows priority-class constants
            // are accepted; SchedBandForProcess must never see a value
            // it doesn't recognise. An unknown value is rejected (the
            // current class is left unchanged and round-tripped back).
            const bool known = (new_class == 0x40 ||   // IDLE
                                new_class == 0x4000 || // BELOW_NORMAL
                                new_class == 0x20 ||   // NORMAL
                                new_class == 0x8000 || // ABOVE_NORMAL
                                new_class == 0x80 ||   // HIGH
                                new_class == 0x100);   // REALTIME
            // Raising the band above Normal (ABOVE_NORMAL/HIGH/REALTIME)
            // lets a process preempt the kernel's own Normal-band
            // threads — a starvation/DoS lever. Gate elevation on
            // kCapSchedPriority; lowering and Normal are unprivileged.
            const bool elevates = (new_class == 0x100 || new_class == 0x80 || new_class == 0x8000);
            if (known && elevates && !ProcessHasCap(proc, kCapSchedPriority))
            {
                RecordSandboxDenial(kCapSchedPriority);
                // Leave the current class unchanged — a denied elevation
                // is a no-op, so GetPriorityClass reports the old value
                // and a benign PE that probed HIGH keeps running.
            }
            else if (known)
            {
                proc->win32_priority_class = new_class;
            }
        }
        frame->rax = static_cast<u64>(proc->win32_priority_class);
        return;
    }
    case SYS_PROCESS_SPAWN_EX:
    {
        const i64 rv = ::duetos::subsystems::win32::SysProcessSpawnEx(frame->rdi, frame->rsi, frame->rdx, frame->r10,
                                                                      frame->r8, frame->r9);
        frame->rax = static_cast<u64>(rv);
        return;
    }
    case SYS_GET_INHERITED_STD:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u64 idx = frame->rdi;
        if (idx > 2)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        // Spectre v1 nospec: array length is 3 (stdin/stdout/stderr).
        // Bound the speculative load to the table even if the branch
        // mispredicts.
        const u64 masked_idx = util::MaskedIndex(idx, 3);
        frame->rax = proc->std_handles[masked_idx];
        return;
    }
    case SYS_HEAPEX_CREATE:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        frame->rax = ::duetos::win32::Win32HeapExCreate(proc, frame->rdi);
        return;
    }
    case SYS_HEAPEX_DESTROY:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        frame->rax = ::duetos::win32::Win32HeapExDestroy(proc, frame->rdi) ? 1 : 0;
        return;
    }
    case SYS_HEAPEX_ALLOC:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        ::duetos::win32::Win32HeapBinding b{};
        if (!::duetos::win32::Win32HeapResolveHandle(proc, frame->rdi, &b))
        {
            frame->rax = 0;
            return;
        }
        frame->rax = ::duetos::win32::Win32HeapAllocOnBinding(proc, b, frame->rsi);
        return;
    }
    case SYS_HEAPEX_FREE:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        ::duetos::win32::Win32HeapBinding b{};
        if (!::duetos::win32::Win32HeapResolveHandle(proc, frame->rdi, &b))
        {
            frame->rax = 0;
            return;
        }
        ::duetos::win32::Win32HeapFreeOnBinding(proc, b, frame->rsi);
        frame->rax = 0;
        return;
    }
    case SYS_HEAPEX_SIZE:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        ::duetos::win32::Win32HeapBinding b{};
        if (!::duetos::win32::Win32HeapResolveHandle(proc, frame->rdi, &b))
        {
            frame->rax = 0;
            return;
        }
        frame->rax = ::duetos::win32::Win32HeapSizeOnBinding(proc, b, frame->rsi);
        return;
    }
    case SYS_HEAPEX_REALLOC:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        ::duetos::win32::Win32HeapBinding b{};
        if (!::duetos::win32::Win32HeapResolveHandle(proc, frame->rdi, &b))
        {
            frame->rax = 0;
            return;
        }
        frame->rax = ::duetos::win32::Win32HeapReallocOnBinding(proc, b, frame->rsi, frame->rdx);
        return;
    }
    case SYS_VIRTUAL_ALLOC:
        ::duetos::subsystems::win32::DoVirtualAlloc(frame);
        return;
    case SYS_VIRTUAL_FREE:
        ::duetos::subsystems::win32::DoVirtualFree(frame);
        return;
    case SYS_VIRTUAL_PROTECT:
        ::duetos::subsystems::win32::DoVirtualProtect(frame);
        return;
    case SYS_NAMED_PIPE_CREATE:
        ::duetos::subsystems::win32::DoNamedPipeCreate(frame);
        return;
    case SYS_NAMED_PIPE_OPEN:
        ::duetos::subsystems::win32::DoNamedPipeOpen(frame);
        return;
    case SYS_AUDIO_DEVICE_INFO:
        DoAudioDeviceInfo(frame);
        return;
    case SYS_AUDIO_WRITE:
        DoAudioWrite(frame);
        return;
    case SYS_AUDIO_READ:
        DoAudioRead(frame);
        return;
    case SYS_NOW_NS:
        DoNowNs(frame);
        return;
    case SYS_GETTIME_FT:
        DoGetTimeFt(frame);
        return;
    case SYS_GETTIME_ST:
        DoGetTimeSt(frame);
        return;
    case SYS_ST_TO_FT:
        DoStToFt(frame);
        return;
    case SYS_FT_TO_ST:
        DoFtToSt(frame);
        return;


    case SYS_WIN32_MISS_LOG:
    {
        // rdi = the miss-logger trampoline's own RETURN ADDRESS,
        // i.e. the byte just past the call that reached it. The
        // decode from there back to an IAT slot VA lives here
        // rather than in the trampoline's hand-assembled bytes,
        // because this side can read the call site through the
        // checked user-copy path and can report WHY a decode
        // failed instead of inventing an address.
        //
        // Two call shapes reach an IAT-bound import; MSVC emits
        // both, and which one you get depends on optimisation
        // settings, not on anything the loader controls:
        //
        //   [48] FF 15 <disp32>  call qword [rip+disp32]
        //                        Direct indirect call through the
        //                        IAT. slot = ret_addr + disp32.
        //
        //   E8 <rel32>           call rel32 -> import thunk whose
        //                        body is `[48] FF 25 <rel32_2>`
        //                        (jmp qword [rip+rel32_2]).
        //                        thunk = ret_addr + rel32
        //                        slot  = thunk + len + rel32_2
        //
        // The old decoder implemented only the second shape, only in
        // its 6-byte width, and gated it on one byte
        // (`[ret-5] == 0xE8`). That is wrong twice over: a call site
        // using the first shape lands on a `disp32` byte that reads
        // 0xE8 once every 256 imports and the decode "succeeded"
        // with garbage, and a thunk carrying the redundant REX.W
        // prefix — which is what real MSVC output uses — was
        // rejected outright.
        //
        // Every step below is validated, and a shape we do not
        // recognise is REPORTED as unrecognised. A miss you cannot
        // name is expensive; a miss named wrongly is worse.
        const u64 ret_addr = frame->rdi;
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        ScopedProcessRuntimeAccess runtime_access(proc);
        if (!runtime_access)
        {
            frame->rax = 0;
            return;
        }

        u64 slot_va = 0;
        // Why the decode failed, when it did. Kept as a string so
        // the log line is self-explaining without a decoder ring.
        const char* undecoded = nullptr;

        // Little-endian signed 32-bit immediate out of a byte window.
        auto imm32 = [](const u8* p) -> i64
        {
            const u32 raw = static_cast<u32>(p[0]) | (static_cast<u32>(p[1]) << 8) | (static_cast<u32>(p[2]) << 16) |
                            (static_cast<u32>(p[3]) << 24);
            return static_cast<i64>(static_cast<i32>(raw));
        };

        // Read the 7 bytes ending at the return address. Every call
        // shape below puts its 4-byte immediate in the SAME place
        // within that window — the last four bytes — because they
        // differ only in how many opcode bytes precede it:
        //
        //   w[0] w[1] w[2] w[3..6]
        //   48   FF   15   disp32   call qword [rip+disp32]  (7 bytes)
        //        FF   15   disp32   call qword [rip+disp32]  (6 bytes)
        //             E8   rel32    call rel32               (5 bytes)
        //
        // So the two indirect-call forms need no separate arms: the
        // REX.W prefix is redundant on a 64-bit indirect call and
        // does not move the displacement.
        u8 w[7] = {};
        if (ret_addr < sizeof(w))
        {
            undecoded = "call site below address zero";
        }
        else if (!mm::CopyFromUser(w, reinterpret_cast<const void*>(ret_addr - sizeof(w)), sizeof(w)))
        {
            undecoded = "call site unreadable";
        }
        else if (w[1] == 0xFF && w[2] == 0x15)
        {
            // Direct indirect call through the IAT.
            slot_va = ret_addr + static_cast<u64>(imm32(&w[3]));
        }
        else if (w[2] == 0xE8)
        {
            // call rel32 -> import thunk. MSVC emits the thunk in
            // two widths and BOTH are live in real binaries:
            //
            //   48 FF 25 rel32   rex.W jmp qword [rip+rel32]  (7 bytes)
            //      FF 25 rel32         jmp qword [rip+rel32]  (6 bytes)
            //
            // Only the 6-byte form used to be recognised. Real
            // BattleBit.exe emits the 7-byte one for its single
            // import thunk (`UnityPlayer.dll!UnityMain` at .text+0:
            // `48 ff 25 09 a2 00 00`), so the decode rejected a
            // perfectly good thunk and the miss stayed unnamed. The
            // displacement is relative to the END of the
            // instruction, so the width is what gets added.
            const u64 thunk_va = ret_addr + static_cast<u64>(imm32(&w[3]));
            u8 t[7] = {};
            if (!mm::CopyFromUser(t, reinterpret_cast<const void*>(thunk_va), sizeof(t)))
            {
                undecoded = "call rel32 target unreadable";
            }
            else if (t[0] == 0x48 && t[1] == 0xFF && t[2] == 0x25)
            {
                slot_va = thunk_va + 7u + static_cast<u64>(imm32(&t[3]));
            }
            else if (t[0] == 0xFF && t[1] == 0x25)
            {
                slot_va = thunk_va + 6u + static_cast<u64>(imm32(&t[2]));
            }
            else
            {
                // The 0xE8 was a coincidence, or the callee is a real
                // function rather than an import thunk. Either way
                // there is no IAT slot behind it.
                undecoded = "call rel32 target is not a jmp-indirect import thunk";
            }
        }
        else
        {
            // `call rax`, `call [reg+disp]`, vtable dispatch, or a
            // tail `jmp` through the IAT — in the tail-jmp case the
            // return address belongs to the caller's caller and the
            // slot is simply not recoverable from it.
            undecoded = "no recognised direct-call shape at call site";
        }

        // An IAT slot is a pointer-sized entry in a pointer-aligned
        // table. A decode that lands off-alignment did not find one,
        // whatever the opcodes said.
        if (undecoded == nullptr && (slot_va & 7u) != 0)
        {
            undecoded = "decoded slot is not 8-byte aligned";
            slot_va = 0;
        }

        KBP_PROBE_V(::duetos::debug::ProbeId::kWin32StubMiss, slot_va != 0 ? slot_va : ret_addr);

        const char* name = nullptr;
        if (slot_va != 0)
        {
            for (u64 i = 0; i < proc->win32_iat_miss_count; ++i)
            {
                if (proc->win32_iat_misses[i].slot_va == slot_va)
                {
                    // Owned inline array — never null; an empty first
                    // byte means no name was recorded for this slot.
                    if (proc->win32_iat_misses[i].name[0] != '\0')
                        name = proc->win32_iat_misses[i].name;
                    break;
                }
            }
        }

        // Attribute the call site to a module so the line says WHO
        // called, not just WHAT. `ProcessFindModuleBaseByVa` already
        // owns the EXE + DLL range map used by the SEH frame walk.
        const u64 caller_base = ProcessFindModuleBaseByVa(proc, ret_addr);

        arch::SerialWrite("[win32-miss] fn=\"");
        arch::SerialWrite(name != nullptr ? name : "<unnamed>");
        arch::SerialWrite("\" slot=");
        arch::SerialWriteHex(slot_va);
        arch::SerialWrite(" called-from=");
        arch::SerialWriteHex(ret_addr);
        arch::SerialWrite(" in-module=");
        arch::SerialWriteHex(caller_base);
        if (undecoded != nullptr)
        {
            arch::SerialWrite(" undecoded=\"");
            arch::SerialWrite(undecoded);
            arch::SerialWrite("\"");
        }
        else if (name == nullptr)
        {
            // Decoded cleanly but the slot is in no staged-miss row.
            // The usual cause is that the slot belongs to a DLL whose
            // imports were staged under a different PeLoad, or that
            // the staging buffer overflowed — both are real, and both
            // are invisible if this collapses into "<unmapped>".
            arch::SerialWrite(" note=\"slot decoded but absent from this process's staged-miss table\"");
        }
        arch::SerialWrite("\n");
        // Trampoline zeroes rax itself; set here too for
        // clarity (we overwrite rax anyway via the syscall
        // return value mechanism).
        frame->rax = 0;
        return;
    }

    case SYS_WRITE:
    {
        // rdi = fd, rsi = user buf, rdx = len. DoWrite validates
        // the pointer + length via mm::CopyFromUser, SMAP-gates
        // the actual read, and returns the (possibly truncated)
        // byte count or -1 on failure.
        const i64 rc = DoWrite(frame->rdi, reinterpret_cast<const void*>(frame->rsi), frame->rdx);
        frame->rax = static_cast<u64>(rc);
        return;
    }

    case SYS_YIELD:
    {
        // Cooperative-yield from ring 3. The kernel-side SchedYield
        // briefly cli / Schedule / sti; by the time we return here,
        // either the same task was picked (no-op from ring 3's
        // perspective) or another task ran and eventually switched
        // us back in. Returns 0 — reserved for an "I was preempted"
        // boolean later if any consumer cares.
        sched::SchedYield();
        frame->rax = 0;
        return;
    }

    case SYS_FILE_OPEN:
        subsystems::win32::DoFileOpen(frame);
        return;
    case SYS_FILE_READ:
        subsystems::win32::DoFileRead(frame);
        return;
    case SYS_FILE_CLOSE:
        subsystems::win32::DoFileClose(frame);
        return;
    case SYS_FILE_UNLINK:
        subsystems::win32::DoFileUnlink(frame);
        return;
    case SYS_FILE_RENAME:
        subsystems::win32::DoFileRename(frame);
        return;
    case SYS_FILE_MKDIR:
        subsystems::win32::DoFileMkdir(frame);
        return;
    case SYS_FILE_SYMLINK:
        subsystems::win32::DoFileSymlink(frame);
        return;
    case SYS_FILE_LINK:
        subsystems::win32::DoFileLink(frame);
        return;
    case SYS_FILE_READLINK:
        subsystems::win32::DoFileReadlink(frame);
        return;

    case SYS_PROCESS_TERMINATE:
    {
        // rdi = ProcessHandle (NtCurrentProcess() = -1 for self),
        // rsi = exit status. Self path bypasses the handle table and closes
        // the whole Process through the cooperative scheduler path; foreign
        // termination requires kCapDebug.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 handle = frame->rdi;
        const u32 exit_code = static_cast<u32>(frame->rsi);
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        if (handle == kCurrentProcess)
        {
            // Self-terminate. Whole-process semantics: kill every
            // sibling task in this Process before the calling
            // task requests exit, so a multi-threaded PE that calls
            // NtTerminateProcess(NtCurrentProcess()) actually
            // brings the whole task group down rather than just
            // the caller. The kill return value is intentionally
            // dropped: the outer cancellation boundary exits this task, and
            // any error path through "failed to kill a sibling"
            // would have no caller left to receive it.
            // Same "exit rc" line as SYS_EXIT: ExitProcess and the CRT exit
            // calls arrive here, and boot smokes assert on it.
            LogWithValue(LogLevel::Info, "sys", "exit rc", exit_code);
            sched::SchedRequestCurrentExit(sched::KillReason::ExplicitExit, exit_code);
            (void)sched::SchedKillByProcess(caller, exit_code);
            frame->rax = kStatusSuccess;
            return;
        }
        // The handle CreateProcess returned for the caller's own child needs no
        // debug capability; every other handle does.
        bool creator = false;
        ScopedProcessRef target_ref(ProcessLookupWin32ProcessHandleRetained(caller, handle, &creator));
        if (!creator && !ProcessHasCap(caller, kCapDebug))
        {
            RecordSandboxDenial(kCapDebug);
            frame->rax = kStatusAccessDenied;
            return;
        }
        Process* target = target_ref.Get();
        if (target == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        // Killing a more-privileged process is a privileged effect.
        if (!(creator ? ProcessMayControlChild(caller, target) : ProcessMayDebug(caller, target)))
        {
            frame->rax = kStatusAccessDenied;
            return;
        }
        const u64 killed = sched::SchedKillByProcess(target, exit_code);
        frame->rax = killed; // count of tasks signalled
        return;
    }

    case SYS_THREAD_TERMINATE:
    {
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 handle = frame->rdi;
        const u32 exit_code = static_cast<u32>(frame->rsi);
        constexpr u64 kCurrentThread = static_cast<u64>(-2);
        if (handle == kCurrentThread)
        {
            // Self-thread-exit. Unwind through the same outer boundary as
            // SYS_EXIT instead of abandoning this dispatcher's live guards.
            frame->rax = kStatusSuccess;
            sched::SchedRequestCurrentExit(sched::KillReason::ExplicitExit, exit_code);
            return;
        }
        // LookupThreadHandleTid handles BOTH local thread handles
        // (caller->win32_threads[]) and foreign-process thread
        // handles (caller->win32_foreign_threads[] populated by
        // NtOpenThread). The foreign-handle case requires
        // kCapDebug — same gate NtOpenThread itself imposes.
        if (handle >= Process::kWin32ForeignThreadBase &&
            handle < Process::kWin32ForeignThreadBase + Process::kWin32ForeignThreadCap)
        {
            if (!ProcessHasCap(caller, kCapDebug))
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
        }
        const u64 target_tid = LookupThreadHandleTid(caller, handle);
        if (target_tid == 0)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const ThreadOwnerAccess owner_access = ThreadOwnerMayBeDebugged(caller, target_tid);
        if (owner_access == ThreadOwnerAccess::Gone)
        {
            // Valid handle, thread already exited: Windows treats
            // already-dead as success. Do not reach SchedKillByTid
            // (Gone also matches a live kernel-only task).
            frame->rax = kStatusSuccess;
            return;
        }
        if (owner_access != ThreadOwnerAccess::Allowed)
        {
            frame->rax = kStatusAccessDenied;
            return;
        }
        const sched::KillResult r = sched::SchedKillByTid(target_tid, exit_code);
        if (r == sched::KillResult::Signaled)
        {
            frame->rax = kStatusSuccess;
            return;
        }
        if (r == sched::KillResult::Blocked)
        {
            // The kernel could only MARK this thread. It sits on a
            // WaitQueue and SchedKillByTid has no safe cross-queue
            // detach primitive (see its comment), so it dies on its
            // next wake — which, for an UNTIMED wait whose producer
            // never fires, may be never.
            //
            // Reporting STATUS_SUCCESS here discarded that distinction
            // and told the caller a thread was terminated when it was
            // still running. STATUS_PENDING is the honest answer and
            // the idiomatic NT one for "accepted, completion deferred";
            // it stays SUCCESS-class, so NT_SUCCESS() callers are
            // unaffected while an exact STATUS_SUCCESS check can now
            // observe the truth.
            frame->rax = kStatusPending;
            return;
        }
        if (r == sched::KillResult::AlreadyDead)
        {
            frame->rax = kStatusSuccess; // Windows treats already-dead as success
            return;
        }
        frame->rax = kStatusInvalidHandle;
        return;
    }

    case SYS_PROCESS_QUERY_INFO:
    {
        // rdi = ProcessHandle (-1 for self), rsi = info class,
        // rdx = user buffer, r10 = buffer cap,
        // r8 = user u32* return_length.
        // Implemented classes: 0 (Basic), 4 (Times), 7 (DebugPort),
        //   18 (PriorityClass), 20 (HandleCount), 22 (PriorityBoost),
        //   24 (Session), 26 (Wow64), 27 (ImageFileName),
        //   29 (BreakOnTermination), 30 (DebugObjectHandle),
        //   31 (DebugFlags), 43 (ImageFileNameWin32), 75 (Subsystem).
        // Set-only classes return STATUS_INVALID_INFO_CLASS (as NT does);
        // other query classes return STATUS_NOT_IMPLEMENTED.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 handle = frame->rdi;
        const u64 info_class = frame->rsi;
        const u64 user_buf = frame->rdx;
        const u64 buf_cap = frame->r10;
        const u64 user_retlen = frame->r8;
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        constexpr u64 kProcessBasicInformation = 0;
        constexpr u64 kProcessTimesClass = 4;
        ScopedProcessRef target_ref;
        Process* target = caller;
        bool expose_peb = true;
        if (handle != kCurrentProcess)
        {
            bool creator = false;
            target_ref.Reset(ProcessLookupWin32ProcessHandleRetained(caller, handle, &creator));
            target = target_ref.Get();
            // A creator may always read its child's exit status and times,
            // like the wait: no kCapDebug and no subset rule, so a child
            // elevated after spawn still reports how it ended (the PEB address
            // stays hidden). Every other class and handle keeps the debug gate.
            const bool creator_class =
                creator && (info_class == kProcessBasicInformation || info_class == kProcessTimesClass);
            const bool has_debug = ProcessHasCap(caller, kCapDebug);
            if (!has_debug && !creator_class)
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
            if (target == nullptr)
            {
                frame->rax = kStatusInvalidHandle;
                return;
            }
            const bool may_debug = has_debug && ProcessMayDebug(caller, target);
            if (!may_debug && !creator_class)
            {
                frame->rax = kStatusAccessDenied;
                return;
            }
            expose_peb = may_debug;
        }
        // NT ProcessInformationClass constants.
        constexpr u64 kProcessTimes = 4;
        constexpr u64 kProcessBasePriority = 5;  // set-only
        constexpr u64 kProcessRaisePriority = 6; // set-only
        constexpr u64 kProcessDebugPort = 7;
        constexpr u64 kProcessExceptionPort = 8;              // set-only
        constexpr u64 kProcessAccessToken = 9;                // set-only
        constexpr u64 kProcessUserModeIopl = 16;              // set-only
        constexpr u64 kProcessEnableAlignmentFaultFixup = 17; // set-only
        constexpr u64 kProcessPriorityClass = 18;
        constexpr u64 kProcessHandleCount = 20;
        constexpr u64 kProcessPriorityBoost = 22;
        constexpr u64 kProcessSessionInformation = 24;
        constexpr u64 kProcessForegroundInformation = 25; // set-only
        constexpr u64 kProcessWow64Information = 26;
        constexpr u64 kProcessImageFileName = 27;
        constexpr u64 kProcessBreakOnTermination = 29;
        constexpr u64 kProcessDebugObjectHandle = 30;
        constexpr u64 kProcessDebugFlags = 31;
        constexpr u64 kProcessImageFileNameWin32 = 43;
        constexpr u64 kProcessSubsystemInformation = 75;
        constexpr u64 kStatusInvalidInfoClass = 0xC0000003ULL;
        constexpr u64 kStatusInfoLengthMismatch = 0xC0000004ULL;
        constexpr u64 kStatusPortNotSet = 0xC0000353ULL;

        // Helper: copy a kernel-side buffer to user, set *ReturnLength, and
        // write frame->rax. Calling code returns immediately after.
        // Returns false if the caller must set kStatusAccessViolation
        // (pointer fault) or kStatusInfoLengthMismatch (buf too small).
        auto WriteInfo = [&](const void* src, u32 needed) -> bool
        {
            if (buf_cap < needed)
            {
                if (user_retlen != 0)
                {
                    if (!mm::CopyToUser(reinterpret_cast<void*>(user_retlen), &needed, sizeof(needed)))
                    {
                        // Caller's ReturnLength pointer is bad; prefer
                        // STATUS_ACCESS_VIOLATION over STATUS_INFO_LENGTH_MISMATCH
                        // so the caller can distinguish the two failure modes.
                        frame->rax = kStatusAccessViolation;
                        return false;
                    }
                }
                frame->rax = kStatusInfoLengthMismatch;
                return false;
            }
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf), src, needed))
            {
                frame->rax = kStatusAccessViolation;
                return false;
            }
            if (user_retlen != 0)
            {
                if (!mm::CopyToUser(reinterpret_cast<void*>(user_retlen), &needed, sizeof(needed)))
                {
                    // Main buffer wrote ok but ReturnLength pointer faulted.
                    // NT contract: *ReturnLength is always set on STATUS_SUCCESS,
                    // so a fault here is an access violation on the caller's part.
                    frame->rax = kStatusAccessViolation;
                    return false;
                }
            }
            frame->rax = kStatusSuccess;
            return true;
        };

        switch (info_class)
        {
        case kProcessBasicInformation:
        {
            // PROCESS_BASIC_INFORMATION layout (48 bytes on x64):
            //   PVOID         Reserved1;       // ExitStatus
            //   PVOID         PebBaseAddress;
            //   PVOID         Reserved2[2];    // AffinityMask, BasePriority
            //   ULONG_PTR     UniqueProcessId;
            //   ULONG_PTR     Reserved3;       // InheritedFromUniqueProcessId
            struct ProcessBasicInfo
            {
                u64 exit_status;
                u64 peb_base;
                u64 affinity_mask;
                u64 base_priority;
                u64 unique_pid;
                u64 inherited_from_pid;
            };
            ProcessBasicInfo info{};
            info.exit_status = core::ProcessWin32ExitCodeSnapshot(target);
            info.peb_base = expose_peb ? target->user_gs_base : 0;
            info.affinity_mask = 1; // single-CPU v0
            info.base_priority = 8; // NORMAL_PRIORITY_CLASS midpoint
            info.unique_pid = target->pid;
            info.inherited_from_pid = 0;
            WriteInfo(&info, sizeof(info));
            return;
        }

        case kProcessTimes:
        {
            // KERNEL_USER_TIMES: { CreateTime, ExitTime, KernelTime, UserTime }
            // Each is a LARGE_INTEGER (i64) in 100-nanosecond intervals.
            //
            // CreateTime: Process does not record its spawn wall-clock time in v0;
            //   return 0 (callers that need STILL_ACTIVE detection use ExitTime).
            // ExitTime: 0 while running; strictly positive 100-ns timestamp once
            //   ProcessLifecycleState::Exited is published.
            // KernelTime: ticks_used × (10ms / tick) in 100-ns units.
            //   100 Hz tick → 10ms per tick → 100,000 × 100-ns intervals per tick.
            //   All CPU time is attributed as kernel time in v0; we don't split
            //   ring-0 vs ring-3 accounting yet.
            // UserTime: 0 (sub-GAP; same reason as KernelTime approximation).
            struct KernelUserTimes
            {
                i64 create_time;
                i64 exit_time;
                i64 kernel_time;
                i64 user_time;
            };
            constexpr u64 kHundredNsPerTick = 100'000ULL; // 10ms per 100Hz tick
            KernelUserTimes info{};
            info.create_time = 0;
            info.exit_time = core::ProcessExitTimeSnapshot(target);
            info.kernel_time = static_cast<i64>(ProcessTicksUsedSnapshot(target) * kHundredNsPerTick);
            info.user_time = 0;
            WriteInfo(&info, sizeof(info));
            return;
        }

        case kProcessDebugPort:
        {
            // A PVOID (8 bytes on x64). Non-zero means a debugger is attached.
            // DuetOS v0 has no debug-port infrastructure; facade returns 0.
            u64 port = 0;
            WriteInfo(&port, sizeof(port));
            return;
        }

        case kProcessWow64Information:
        {
            // Class 26 (it was wired to 9 = ProcessAccessToken, which is
            // set-only on NT). A ULONG_PTR (8 bytes on x64). Non-zero = the
            // PEB32 address of a WOW64 process. DuetOS only supports native
            // 64-bit processes through this x64 entry (PE32 processes run in
            // compat mode but are not WOW64 in the NT sense). Return 0.
            u64 wow = 0;
            WriteInfo(&wow, sizeof(wow));
            return;
        }

        case kProcessPriorityClass:
        {
            // PROCESS_PRIORITY_CLASS { BOOLEAN Foreground; UCHAR PriorityClass; }.
            // PriorityClass uses the NT PROCESS_PRIORITY_CLASS_* numbering
            // (IDLE=1, NORMAL=2, HIGH=3, REALTIME=4, BELOW_NORMAL=5,
            // ABOVE_NORMAL=6), translated from the Win32 *_PRIORITY_CLASS
            // value SetPriorityClass stored. 0 (never set) is NORMAL.
            struct ProcessPriorityClassInfo
            {
                u8 foreground;
                u8 priority_class;
            };
            ProcessPriorityClassInfo info{};
            info.foreground = 0;
            switch (__atomic_load_n(&target->win32_priority_class, __ATOMIC_ACQUIRE))
            {
            case 0x40u: // IDLE_PRIORITY_CLASS
                info.priority_class = 1;
                break;
            case 0x80u: // HIGH_PRIORITY_CLASS
                info.priority_class = 3;
                break;
            case 0x100u: // REALTIME_PRIORITY_CLASS
                info.priority_class = 4;
                break;
            case 0x4000u: // BELOW_NORMAL_PRIORITY_CLASS
                info.priority_class = 5;
                break;
            case 0x8000u: // ABOVE_NORMAL_PRIORITY_CLASS
                info.priority_class = 6;
                break;
            default: // NORMAL_PRIORITY_CLASS (0x20) or unset
                info.priority_class = 2;
                break;
            }
            WriteInfo(&info, sizeof(info));
            return;
        }

        case kProcessPriorityBoost:
        {
            // ULONG DisableBoost. The scheduler has no per-process boost
            // opt-out, so dynamic boosting is always enabled: 0.
            u32 disable_boost = 0;
            WriteInfo(&disable_boost, sizeof(disable_boost));
            return;
        }

        case kProcessBreakOnTermination:
        {
            // ULONG: non-zero = critical process (its exit bugchecks).
            // DuetOS has no critical-process marking: 0.
            u32 critical = 0;
            WriteInfo(&critical, sizeof(critical));
            return;
        }

        case kProcessDebugObjectHandle:
        {
            // HANDLE out. No debug-object infrastructure exists (same fact
            // ProcessDebugPort reports as 0), so NT's no-debugger result:
            // a NULL handle and STATUS_PORT_NOT_SET.
            u64 debug_object = 0;
            if (WriteInfo(&debug_object, sizeof(debug_object)))
            {
                frame->rax = kStatusPortNotSet;
            }
            return;
        }

        case kProcessDebugFlags:
        {
            // ULONG: NT returns the inverse of EPROCESS.NoDebugInherit,
            // i.e. 1 when the process is not being debugged. Consistent
            // with ProcessDebugPort = 0 / no debug object above.
            u32 debug_flags = 1;
            WriteInfo(&debug_flags, sizeof(debug_flags));
            return;
        }

        case kProcessSubsystemInformation:
        {
            // SUBSYSTEM_INFORMATION_TYPE (4-byte enum): Win32 = 0, WSL = 1.
            // A Linux-ABI process is DuetOS's analogue of a WSL process.
            u32 subsystem = (target->abi_flavor == kAbiLinux) ? 1u : 0u;
            WriteInfo(&subsystem, sizeof(subsystem));
            return;
        }

        case kProcessBasePriority:
        case kProcessRaisePriority:
        case kProcessExceptionPort:
        case kProcessAccessToken:
        case kProcessUserModeIopl:
        case kProcessEnableAlignmentFaultFixup:
        case kProcessForegroundInformation:
            // Set-only classes: NtQueryInformationProcess rejects them.
            frame->rax = kStatusInvalidInfoClass;
            return;

        case kProcessHandleCount:
        {
            ScopedProcessRuntimeAccess target_runtime(target);
            if (!target_runtime)
            {
                frame->rax = kStatusProcessIsTerminating;
                return;
            }
            // A ULONG (4 bytes). Count of kernel-tracked handles open in this
            // process. We walk the three per-process handle surfaces:
            //   1. kobj_handles (unified KObject table: mutexes, events, sems).
            //   2. win32_handles (file handles).
            //   3. Other per-type arrays counted when in-use.
            u32 count = 0;
            // Unified KObject table.
            count += ::duetos::ipc::HandleTableLiveCount(target->kobj_handles);
            // Published Win32 file handles (generation-valid, table-locked).
            count += ProcessWin32FileHandleCount(target);
            // Win32 process handles (serialized with close/open).
            count += ProcessWin32ProcessHandleCount(target);
            // Win32 registry handles.
            for (u64 i = 0; i < Process::kWin32RegistryCap; ++i)
            {
                if (target->win32_reg_handles[i].in_use)
                    ++count;
            }
            // Win32 directory handles.
            for (u64 i = 0; i < Process::kWin32DirCap; ++i)
            {
                if (target->win32_dirs[i].in_use)
                    ++count;
            }
            // Published Win32 Section handles (generation-valid, table-locked).
            count += ProcessWin32SectionHandleCount(target);
            // Local + foreign thread handles are counted under their
            // shared lifecycle lock.
            count += ProcessWin32ThreadHandleCount(target);
            WriteInfo(&count, sizeof(count));
            return;
        }

        case kProcessSessionInformation:
        {
            // PROCESS_SESSION_INFORMATION: { ULONG SessionId; }
            // DuetOS v0 has one session (session 0 = the console session).
            struct ProcessSessionInfo
            {
                u32 session_id;
            };
            ProcessSessionInfo info{};
            info.session_id = 0;
            WriteInfo(&info, sizeof(info));
            return;
        }

        case kProcessImageFileName:
        case kProcessImageFileNameWin32:
        {
            // Returns a UNICODE_STRING with an inline buffer (the Buffer
            // pointer points into the output allocation immediately after
            // the header). NT layout on x64:
            //   u16 Length;          // byte count of the string, NOT NUL
            //   u16 MaximumLength;
            //   u32 _pad;            // natural alignment to 8 bytes
            //   u64 Buffer;          // pointer to string bytes in user space
            //   u16 chars[...];      // the UTF-16LE string follows inline
            //
            // ProcessImageFileName uses an NT device path prefix:
            //   \Device\DuetOS\<name>
            // ProcessImageFileNameWin32 uses a Win32 path:
            //   C:\<name>
            //
            // Process::name is a short ASCII label (e.g. "winkill.exe").
            // We expand it to UTF-16LE inline; ASCII codepoints map 1:1.
            //
            // Buffer VA in the output: the UNICODE_STRING header is at
            // user_buf; the string bytes follow at user_buf + 12 (packed
            // layout: 2+2+4+... but the Buffer field at offset 8 must be
            // 8-byte-aligned, so the actual header size on x64 is 16 bytes
            // using the natural UNICODE_STRING ABI: u16, u16, u32-pad, u64).
            // NT callers expect the Buffer pointer to be valid in their
            // address space — we set it to user_buf + 16.
            constexpr u32 kUnicodeStringHeaderSize = 16; // 2+2+4(pad)+8
            const char* prefix = (info_class == kProcessImageFileName) ? "\\Device\\DuetOS\\" : "C:\\";

            const char* name = (target->name != nullptr) ? target->name : "";
            const usize prefix_len = StrLen(prefix);
            const usize name_len = StrLen(name);
            const usize total_chars = prefix_len + name_len; // UTF-16 char count
            // Each char is 2 bytes in UTF-16LE; cap at 255 chars to stay
            // well inside a kernel-stack local buffer.
            constexpr usize kMaxChars = 255;
            const usize capped = (total_chars > kMaxChars) ? kMaxChars : total_chars;
            const u16 str_bytes = static_cast<u16>(capped * 2);
            const u32 total_size = kUnicodeStringHeaderSize + static_cast<u32>(str_bytes);

            // Build the full output buffer on the kernel stack.
            // Max: 16 (header) + 255 * 2 (chars) = 526 bytes — well within budget.
            u8 outbuf[kUnicodeStringHeaderSize + kMaxChars * 2]{};

            // UNICODE_STRING header.
            u16* h_length = reinterpret_cast<u16*>(&outbuf[0]);
            u16* h_maxlen = reinterpret_cast<u16*>(&outbuf[2]);
            // pad bytes [4..7] stay zero.
            u64* h_buffer = reinterpret_cast<u64*>(&outbuf[8]);
            *h_length = str_bytes;
            *h_maxlen = str_bytes;
            *h_buffer = user_buf + kUnicodeStringHeaderSize; // user-space VA

            // Write UTF-16LE chars: prefix then name (ASCII → LE wide).
            u16* chars = reinterpret_cast<u16*>(&outbuf[kUnicodeStringHeaderSize]);
            usize ci = 0;
            for (usize i = 0; i < prefix_len && ci < capped; ++i, ++ci)
                chars[ci] = static_cast<u16>(static_cast<u8>(prefix[i]));
            for (usize i = 0; i < name_len && ci < capped; ++i, ++ci)
                chars[ci] = static_cast<u16>(static_cast<u8>(name[i]));

            WriteInfo(outbuf, total_size);
            return;
        }

        default:
            // Query classes with no kernel state behind them yet (e.g.
            // QuotaLimits, IoCounters, VmCounters, DefaultHardErrorMode --
            // kernel32 keeps the error mode in-process -- Cookie,
            // ImageInformation, CycleTime): STATUS_NOT_IMPLEMENTED so the
            // caller falls back instead of trusting fabricated zeros.
            frame->rax = kStatusNotImplemented;
            return;
        }
    }

    case SYS_VM_ALLOCATE:
    {
        // NtAllocateVirtualMemory(handle, *base, *size, type, protect, *out_base).
        // Self path needs no cap; foreign requires kCapDebug.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 handle = frame->rdi;
        const u64 hint_va = frame->rsi;
        const u64 size = frame->rdx;
        const u32 protect = static_cast<u32>(frame->r8);
        const u64 user_out = frame->r9;
        if (size == 0 || size > kNtVmMaxRangeBytes)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        ScopedProcessRef target_ref;
        Process* target = caller;
        if (handle != kCurrentProcess)
        {
            if (!ProcessHasCap(caller, kCapDebug))
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
            target_ref.Reset(ProcessLookupWin32ProcessHandleRetained(caller, handle));
            target = target_ref.Get();
            if (target == nullptr)
            {
                frame->rax = kStatusInvalidHandle;
                return;
            }
            if (!ProcessMayDebug(caller, target))
            {
                frame->rax = kStatusAccessDenied;
                return;
            }
        }
        // Translate PAGE_* protect to AS PTE flags. W^X is silently
        // enforced — RWX/EXECUTE_WRITECOPY downgrade to RW + NX.
        // PAGE_GUARD and unknown upper modifier bits are rejected on untracked
        // allocations (guard arming is tracked-region only). PAGE_EXECUTE /
        // PAGE_EXECUTE_READ require kCapJitCode on caller (and target when
        // foreign) so never-writable untracked allocations cannot bypass the
        // JIT capability gate.
        if ((protect & ~0xFFu) != 0)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        bool is_no_access = false;
        bool wants_exec = false;
        u64 pte_flags = mm::kPageUser | mm::kPageNoExecute;
        switch (protect & 0xFF)
        {
        case 0x01: // PAGE_NOACCESS — mapped RO+NX under reservation, narrowed to !kPageUser before returning
            is_no_access = true;
            break;
        case 0x02: // PAGE_READONLY
            break;
        case 0x04: // PAGE_READWRITE
        case 0x08: // PAGE_WRITECOPY (no COW; treat as RW)
        case 0x40: // PAGE_EXECUTE_READWRITE — W^X downgrade
        case 0x80: // PAGE_EXECUTE_WRITECOPY — same
            pte_flags |= mm::kPageWritable;
            break;
        case 0x10: // PAGE_EXECUTE
        case 0x20: // PAGE_EXECUTE_READ
            wants_exec = true;
            pte_flags &= ~mm::kPageNoExecute;
            break;
        default:
            frame->rax = kStatusInvalidParameter;
            return;
        }
        if (wants_exec)
        {
            if (!ProcessHasCap(caller, kCapJitCode))
            {
                RecordSandboxDenial(kCapJitCode);
                frame->rax = kStatusAccessDenied;
                return;
            }
            if (target != caller && !ProcessHasCap(target, kCapJitCode))
            {
                RecordSandboxDenial(kCapJitCode);
                frame->rax = kStatusAccessDenied;
                return;
            }
        }
        ScopedProcessRuntimeAccess target_runtime(target);
        if (!target_runtime)
        {
            frame->rax = kStatusProcessIsTerminating;
            return;
        }
        const u64 page_size = mm::kPageSize;
        const u64 aligned_size = (size + page_size - 1) & ~(page_size - 1);
        u64 base_va = hint_va;
        if (base_va == 0)
        {
            // Claim before any mapping work. Failed mappings leave a gap, but
            // concurrent VM/Section calls can never receive the same range.
            if (!ProcessReserveMmapRange(target, aligned_size, &base_va))
            {
                frame->rax = kStatusNoMemory;
                return;
            }
        }
        else
        {
            base_va &= ~(page_size - 1);
        }
        // Reject ranges that aren't fully inside the canonical user low
        // half. Without this gate a hostile (or buggy) caller can pass
        // hint_va in kernel-half and drive AddressSpaceMapUserPage into
        // PanicAs — a DoS available to any process even without caps.
        if (aligned_size == 0 || !mm::IsUserAddressRangeForMode(base_va, aligned_size, target->user_is_pe32))
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        // Reserved-but-uncommitted pages of a Win32 VirtualAlloc region are
        // absent from the AS, so the reservation below alone would let a hint
        // map inside them behind the region tracker's back. target_runtime
        // holds the VM lock the tracker query needs.
        if (subsystems::win32::Win32VmapRangeOverlapsTracked(target, base_va, base_va + aligned_size))
        {
            frame->rax = kStatusConflictingAddresses;
            return;
        }
        // Reserve the entire range before installing a frame. The AS-scoped,
        // non-reused token excludes ordinary VM_FREE/remap and makes every
        // failure rollback exact even if sibling tasks race this syscall.
        mm::AddressSpaceReservationToken allocation_token{};
        if (!mm::AddressSpaceReserveUserRange(target->as, base_va, base_va + aligned_size, &allocation_token))
        {
            frame->rax = kStatusConflictingAddresses;
            return;
        }
        for (u64 va = base_va; va < base_va + aligned_size; va += page_size)
        {
            const mm::PhysAddr fp = mm::AllocateFrame().value_or(mm::kNullFrame);
            if (fp == mm::kNullFrame)
            {
                const bool released = mm::AddressSpaceReleaseUserReservation(target->as, allocation_token, base_va,
                                                                             base_va + aligned_size);
                KASSERT(released, "syscall", "VM allocation OOM lost exact reservation");
                frame->rax = kStatusNoMemory;
                return;
            }
            // Zero-fill — Windows guarantees zero-init.
            u8* kva = static_cast<u8*>(mm::PhysToVirt(fp));
            for (u64 i = 0; i < page_size; ++i)
                kva[i] = 0;
            // GS-02 (CWE-401): MapReservedUserPage returns false for recoverable
            // budget/table/page-table resource refusal. The SEC-003
            // pre-screen proved this VA was absent; a failed result means
            // the frame remains caller-owned and the allocation must unwind.
            if (!mm::AddressSpaceMapReservedUserPage(target->as, allocation_token, va, fp,
                                                     mm::kPagePresent | pte_flags))
            {
                mm::FreeFrame(fp);
                const bool released = mm::AddressSpaceReleaseUserReservation(target->as, allocation_token, base_va,
                                                                             base_va + aligned_size);
                KASSERT(released, "syscall", "VM allocation map failure lost exact reservation");
                frame->rax = kStatusNoMemory;
                return;
            }
        }
        if (is_no_access)
        {
            // Commit the reservation first so AddressSpaceProtectUserPageNoAccess
            // can narrow every leaf to supervisor-only (!kPageUser) with confirmed
            // TLB shootdown BEFORE exposing base_va to user_out. target_runtime
            // serializes concurrent VM ops on target; frames were freshly zeroed
            // and mapped RO+NX (never writable).
            if (!mm::AddressSpaceCommitUserReservation(target->as, allocation_token, base_va, base_va + aligned_size))
            {
                const bool released = mm::AddressSpaceReleaseUserReservation(target->as, allocation_token, base_va,
                                                                             base_va + aligned_size);
                KASSERT(released, "syscall", "VM allocation commit lost exact reservation");
                frame->rax = kStatusNoMemory;
                return;
            }
            for (u64 va = base_va; va < base_va + aligned_size; va += page_size)
            {
                if (!mm::AddressSpaceProtectUserPageNoAccess(target->as, va))
                {
                    for (u64 u = base_va; u < base_va + aligned_size; u += page_size)
                        (void)mm::AddressSpaceUnmapUserPage(target->as, u);
                    frame->rax = kStatusNoMemory;
                    return;
                }
            }
            if (user_out != 0)
            {
                const UserAbiWordStatus copy_status =
                    ProcessCopyUserAbiWordTo(caller, reinterpret_cast<void*>(user_out), base_va);
                if (copy_status != UserAbiWordStatus::Ok)
                {
                    for (u64 u = base_va; u < base_va + aligned_size; u += page_size)
                        (void)mm::AddressSpaceUnmapUserPage(target->as, u);
                    frame->rax = copy_status == UserAbiWordStatus::ValueTooWide ? kStatusInvalidParameter
                                                                                : kStatusAccessViolation;
                    return;
                }
            }
            frame->rax = kStatusSuccess;
            return;
        }
        if (user_out != 0)
        {
            const UserAbiWordStatus copy_status =
                ProcessCopyUserAbiWordTo(caller, reinterpret_cast<void*>(user_out), base_va);
            if (copy_status != UserAbiWordStatus::Ok)
            {
                const bool released = mm::AddressSpaceReleaseUserReservation(target->as, allocation_token, base_va,
                                                                             base_va + aligned_size);
                KASSERT(released, "syscall", "VM result delivery lost exact reservation");
                // The ABI-sized result is part of the allocation transaction.
                // If delivery fails, exact unmap above returns every mapped
                // frame instead of stranding an undiscoverable live region.
                frame->rax =
                    copy_status == UserAbiWordStatus::ValueTooWide ? kStatusInvalidParameter : kStatusAccessViolation;
                return;
            }
        }
        if (!mm::AddressSpaceCommitUserReservation(target->as, allocation_token, base_va, base_va + aligned_size))
        {
            const bool released =
                mm::AddressSpaceReleaseUserReservation(target->as, allocation_token, base_va, base_va + aligned_size);
            KASSERT(released, "syscall", "VM allocation commit lost exact reservation");
            frame->rax = kStatusNoMemory;
            return;
        }
        frame->rax = kStatusSuccess;
        return;
    }

    case SYS_VM_FREE:
    {
        // NtFreeVirtualMemory(handle, base, size, FreeType). FreeType is
        // exactly one of MEM_DECOMMIT / MEM_RELEASE (no placeholder
        // support). A base inside a Win32 VirtualAlloc region goes through
        // the region tracker with the full contract (MEM_RELEASE with
        // size 0 frees the whole reservation; MEM_DECOMMIT keeps it), so
        // NtFreeVirtualMemory and VirtualFree share one implementation.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 handle = frame->rdi;
        const u64 base = frame->rsi;
        const u64 size = frame->rdx;
        const u64 free_type = frame->r10;
        constexpr u64 kMemDecommit = 0x4000;
        constexpr u64 kMemRelease = 0x8000;
        if ((free_type != kMemDecommit && free_type != kMemRelease) || base == 0)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        ScopedProcessRef target_ref;
        Process* target = caller;
        if (handle != kCurrentProcess)
        {
            if (!ProcessHasCap(caller, kCapDebug))
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
            target_ref.Reset(ProcessLookupWin32ProcessHandleRetained(caller, handle));
            target = target_ref.Get();
            if (target == nullptr)
            {
                frame->rax = kStatusInvalidHandle;
                return;
            }
            if (!ProcessMayDebug(caller, target))
            {
                frame->rax = kStatusAccessDenied;
                return;
            }
        }
        // Holds target->vm_transaction_lock, the tracker's lock contract.
        ScopedProcessRuntimeAccess target_runtime(target);
        if (!target_runtime)
        {
            frame->rax = kStatusProcessIsTerminating;
            return;
        }
        const subsystems::win32::Win32VmapTrackedResult tracked =
            subsystems::win32::Win32VmapFreeTracked(target, base, size, free_type);
        if (tracked != subsystems::win32::Win32VmapTrackedResult::NotTracked)
        {
            frame->rax =
                tracked == subsystems::win32::Win32VmapTrackedResult::Ok ? kStatusSuccess : kStatusInvalidParameter;
            return;
        }
        // Untracked range (an SYS_VM_ALLOCATE allocation): there is no
        // reservation to keep, so DECOMMIT and RELEASE both unmap.
        // GAP: SYS_VM_ALLOCATE records no allocation extent, so the
        // size-0 whole-reservation form cannot be honoured here — revisit
        // when SYS_VM_ALLOCATE moves onto the Win32 vmap region tracker.
        const u64 page_size = mm::kPageSize;
        // Same gate as SYS_VM_ALLOCATE / SYS_VM_PROTECT — without
        // overflow guards a hostile (or buggy) caller can pass
        // size = UINT64_MAX so `(size + page_size - 1)` wraps to a
        // small value, then march the loop into the kernel half and
        // drive AddressSpaceUnmapUserPage into PanicAs. The loop below has
        // no early exit (absent pages are skipped, not refused), so the page
        // count is bounded by kNtVmMaxRangeBytes, not just the user-half limit.
        const u64 kVmUserMax = mm::UserMaxAddressForMode(target->user_is_pe32);
        if (size == 0 || size > kVmUserMax || size > kNtVmMaxRangeBytes)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        // Every page holding a byte of [base, base + size), as on Windows; the
        // offset term cannot overflow with size <= kNtVmMaxRangeBytes.
        const u64 aligned_base = base & ~(page_size - 1);
        const u64 aligned_size = ((base - aligned_base) + size + page_size - 1) & ~(page_size - 1);
        if (aligned_size == 0 || !mm::IsUserAddressRangeForLimit(aligned_base, aligned_size, kVmUserMax) ||
            subsystems::win32::Win32VmapRangeOverlapsTracked(target, aligned_base, aligned_base + aligned_size))
        {
            // A range straddling a tracked region would unmap its pages
            // behind the tracker's back.
            frame->rax = kStatusInvalidParameter;
            return;
        }
        for (u64 va = aligned_base; va < aligned_base + aligned_size; va += page_size)
        {
            // The UnmapUserPage return is intentionally dropped:
            // VirtualFree/NtFreeVirtualMemory is idempotent over
            // not-present pages (per Win32 docs and POSIX munmap
            // semantics). Returning false here only means "this
            // particular page wasn't mapped", which is allowed —
            // surfacing it would break callers that legitimately
            // call VirtualFree on a partially-decommitted range.
            (void)mm::AddressSpaceUnmapUserPage(target->as, va);
        }
        frame->rax = kStatusSuccess;
        return;
    }

    case SYS_VM_PROTECT:
    {
        // NtProtectVirtualMemory(handle, base, size, new_protect, *old_protect).
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 handle = frame->rdi;
        const u64 base = frame->rsi;
        const u64 size = frame->rdx;
        const u32 protect = static_cast<u32>(frame->r10);
        const u64 user_old = frame->r8;
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        ScopedProcessRef target_ref;
        Process* target = caller;
        if (handle != kCurrentProcess)
        {
            if (!ProcessHasCap(caller, kCapDebug))
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
            target_ref.Reset(ProcessLookupWin32ProcessHandleRetained(caller, handle));
            target = target_ref.Get();
            if (target == nullptr)
            {
                frame->rax = kStatusInvalidHandle;
                return;
            }
            if (!ProcessMayDebug(caller, target))
            {
                frame->rax = kStatusAccessDenied;
                return;
            }
        }
        if ((protect & ~0x1FFu) != 0)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        bool is_no_access = false;
        bool wants_exec = false;
        u64 pte_flags = mm::kPageUser | mm::kPageNoExecute;
        switch (protect & 0xFF)
        {
        case 0x01: // PAGE_NOACCESS — supervisor-only (!kPageUser) leaf
            is_no_access = true;
            break;
        case 0x02:
            break;
        case 0x04:
        case 0x08:
        case 0x40:
        case 0x80:
            pte_flags |= mm::kPageWritable;
            break;
        case 0x10:
        case 0x20:
            wants_exec = true;
            pte_flags &= ~mm::kPageNoExecute;
            break;
        default:
            frame->rax = kStatusInvalidParameter;
            return;
        }
        const u64 page_size = mm::kPageSize;
        // Every page holding a byte of [base, base + size), as on Windows. A
        // size whose rounding would wrap is refused, not wrapped to a small range.
        const u64 aligned_base = base & ~(page_size - 1);
        const u64 offset_in_page = base - aligned_base;
        const bool size_wraps = size > ~u64{0} - offset_in_page - (page_size - 1);
        const u64 aligned_size = size_wraps ? 0 : ((offset_in_page + size + page_size - 1) & ~(page_size - 1));
        // Same gate as SYS_VM_ALLOCATE: AddressSpaceProtectUserPage
        // panics on a kernel-half virt, so refuse out-of-range inputs
        // here instead of letting an unprivileged caller DoS the kernel.
        // A zero length is refused outright, as NtProtectVirtualMemory does
        // (and as the tracked path below does): with an unaligned base the
        // page-cover rounding alone would turn size 0 into one whole page.
        if (size == 0 || aligned_size == 0 ||
            !mm::IsUserAddressRangeForMode(aligned_base, aligned_size, target->user_is_pe32))
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        ScopedProcessRuntimeAccess target_runtime(target);
        if (!target_runtime)
        {
            frame->rax = kStatusProcessIsTerminating;
            return;
        }
        // A Win32 VirtualAlloc region goes through the region tracker, so
        // NtProtectVirtualMemory and VirtualProtect share one implementation
        // (W^X/JIT policy, guard pages, the region's real old protection).
        const subsystems::win32::Win32VmapTrackedResult tracked =
            subsystems::win32::Win32VmapProtectTracked(caller, target, base, size, protect, user_old);
        if (tracked != subsystems::win32::Win32VmapTrackedResult::NotTracked)
        {
            if (tracked == subsystems::win32::Win32VmapTrackedResult::Ok)
                frame->rax = kStatusSuccess;
            else if (tracked == subsystems::win32::Win32VmapTrackedResult::OutFault)
                frame->rax = kStatusAccessViolation; // same as the untracked path below
            else
                frame->rax = kStatusInvalidParameter;
            return;
        }
        constexpr u32 kPageGuard = 0x100;
        if ((protect & kPageGuard) != 0 || aligned_size > kNtVmMaxRangeBytes ||
            subsystems::win32::Win32VmapRangeOverlapsTracked(target, aligned_base, aligned_base + aligned_size))
        {
            // Guard arming is bookkept per tracked region only (the fault
            // path could never un-arm an untracked page), straddling into a
            // tracked region would desynchronise its recorded protection
            // from the live PTEs, and the walk below (one TLB shootdown per
            // page) is bounded like SYS_VM_FREE's.
            frame->rax = kStatusInvalidParameter;
            return;
        }
        if (wants_exec)
        {
            // Untracked executable transitions require kCapJitCode on caller
            // (and target when foreign) in addition to sticky W^X enforcement
            // in AddressSpaceProtectUserPage, closing the never-writable RO->RX
            // privilege escalation gap.
            if (!ProcessHasCap(caller, kCapJitCode))
            {
                RecordSandboxDenial(kCapJitCode);
                frame->rax = kStatusAccessDenied;
                return;
            }
            if (target != caller && !ProcessHasCap(target, kCapJitCode))
            {
                RecordSandboxDenial(kCapJitCode);
                frame->rax = kStatusAccessDenied;
                return;
            }
        }
        // Unlike VirtualFree, NtProtectVirtualMemory is NOT idempotent over
        // not-present pages: Win32 fails the whole call when any page in the
        // range is uncommitted, and changes nothing. Probe every page first,
        // also enforcing sticky W^X across the entire range BEFORE writing
        // *user_old or mutating any PTE, and snapshot prior protections for
        // rollback if a mid-loop protect call fails (e.g. borrowed mapping).
        constexpr u64 kProtectRollbackCapPages = 4096;
        // 2 bits per page (1 KiB on kernel stack):
        //   0 = PAGE_NOACCESS, 1 = PAGE_READONLY, 2 = PAGE_READWRITE, 3 = PAGE_EXECUTE_READ
        u8 prior_prot_bits[kProtectRollbackCapPages / 4] = {};
        u64 first_raw_pte = 0;
        u64 page_idx = 0;
        for (u64 va = aligned_base; va < aligned_base + aligned_size; va += page_size, ++page_idx)
        {
            const u64 raw_pte = mm::AddressSpaceProbePteRaw(target->as, va);
            if ((raw_pte & mm::kPagePresent) == 0)
            {
                frame->rax = kStatusInvalidParameter;
                return;
            }
            if (wants_exec && (raw_pte & (mm::kPageWritable | mm::kPageUserEverWritable)) != 0)
            {
                frame->rax = kStatusInvalidParameter;
                return;
            }
            if (page_idx == 0)
                first_raw_pte = raw_pte;
            if (page_idx < kProtectRollbackCapPages)
            {
                u8 code = 0;
                if ((raw_pte & mm::kPageUser) == 0)
                    code = 0;
                else if ((raw_pte & mm::kPageWritable) != 0)
                    code = 2;
                else if ((raw_pte & mm::kPageNoExecute) == 0)
                    code = 3;
                else
                    code = 1;
                const unsigned shift = static_cast<unsigned>(page_idx & 3u) * 2u;
                prior_prot_bits[page_idx >> 2] |= static_cast<u8>(static_cast<unsigned>(code) << shift);
            }
        }
        if (user_old != 0)
        {
            // *OldProtect is the first page's protection before the change,
            // delivered before anything is modified so a faulting out-pointer
            // leaves the range untouched.
            const u32 first_old_protect = subsystems::win32::Win32ProtFromUserPte(first_raw_pte);
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_old), &first_old_protect, sizeof(first_old_protect)))
            {
                frame->rax = kStatusAccessViolation;
                return;
            }
        }
        u64 failed_idx = ~u64{0};
        u64 idx = 0;
        for (u64 va = aligned_base; va < aligned_base + aligned_size; va += page_size, ++idx)
        {
            const bool ok = is_no_access
                                ? mm::AddressSpaceProtectUserPageNoAccess(target->as, va)
                                : mm::AddressSpaceProtectUserPage(target->as, va, pte_flags | mm::kPagePresent);
            if (!ok)
            {
                failed_idx = idx;
                break;
            }
        }
        if (failed_idx != ~u64{0})
        {
            const u64 rollback_limit = failed_idx < kProtectRollbackCapPages ? failed_idx : kProtectRollbackCapPages;
            for (u64 r = 0; r < rollback_limit; ++r)
            {
                const u64 rva = aligned_base + r * page_size;
                const unsigned shift = static_cast<unsigned>(r & 3u) * 2u;
                const u8 code = static_cast<u8>((static_cast<unsigned>(prior_prot_bits[r >> 2]) >> shift) & 3u);
                if (code == 0)
                {
                    (void)mm::AddressSpaceProtectUserPageNoAccess(target->as, rva);
                }
                else
                {
                    u64 restore_flags = mm::kPagePresent | mm::kPageUser | mm::kPageNoExecute;
                    if (code == 2)
                        restore_flags |= mm::kPageWritable;
                    else if (code == 3)
                        restore_flags &= ~mm::kPageNoExecute;
                    (void)mm::AddressSpaceProtectUserPage(target->as, rva, restore_flags);
                }
            }
            frame->rax = kStatusInvalidParameter;
            return;
        }
        frame->rax = kStatusSuccess;
        return;
    }

    case SYS_EXECVE:
    {
        // In-place image replacement. Read the file, tear down
        // the AS user mappings, ElfLoad into the same AS, reset
        // the trap frame's RIP/RSP. The syscall return path's
        // iretq picks up the new RIP via the trap frame, so we
        // don't return into the caller — we return into the new
        // program.
        // kCapFsRead + kCapSpawnThread are gated centrally by
        // `SyscallGate` (cap_table.def) — a process missing either
        // cap returns -1 from the gate before reaching this handler.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u64 user_path = frame->rdi;
        const u64 path_len = frame->rsi;
        if (path_len == 0 || path_len >= 256)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        char kpath[256];
        if (!mm::CopyUserCString(kpath, path_len + 1, reinterpret_cast<const void*>(user_path)).ok())
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Path lookup — fat32-only (matches §11.18 stat). Parse
        // /disk/<idx>/<rest> inline (the routing-side helper is
        // file-local in fs/file_route.cpp).
        u32 disk_idx = 0;
        const char* leaf = nullptr;
        {
            constexpr const char* kPrefix = "/disk/";
            constexpr u32 kPrefixLen = 6;
            if (path_len <= kPrefixLen)
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
            for (u32 i = 0; i < kPrefixLen; ++i)
            {
                if (kpath[i] != kPrefix[i])
                {
                    frame->rax = static_cast<u64>(-1);
                    return;
                }
            }
            u32 i = kPrefixLen;
            while (i < path_len && kpath[i] >= '0' && kpath[i] <= '9')
            {
                // Saturate so a long decimal run can't silently wrap
                // past kMaxVolumes and re-enter the valid range.
                const u32 digit = static_cast<u32>(kpath[i] - '0');
                if (disk_idx > (0xFFFFFFFFu - digit) / 10)
                {
                    frame->rax = static_cast<u64>(-1);
                    return;
                }
                disk_idx = disk_idx * 10 + digit;
                ++i;
            }
            if (i == kPrefixLen || i >= path_len || kpath[i] != '/')
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
            leaf = &kpath[i + 1];
        }
        if (disk_idx >= fs::fat32::kMaxVolumes)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        char mount_point[16] = {};
        if (!fs::VfsFormatDiskMountPoint(disk_idx, mount_point, sizeof(mount_point)) ||
            !fs::VfsMountVisibleFromRoot(caller->root, mount_point))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        const fs::fat32::Volume* v = fs::fat32::Fat32Volume(disk_idx);
        if (v == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        fs::fat32::DirEntry e;
        if (!fs::fat32::Fat32LookupPath(v, leaf, &e))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        // Cap the image at 1 MiB to bound the kheap allocation.
        // Bigger binaries need a streaming load; sub-GAP.
        constexpr u64 kExecveMaxImage = 1ULL << 20;
        if (e.size_bytes == 0 || e.size_bytes > kExecveMaxImage)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        u8* buf = static_cast<u8*>(mm::KMalloc(e.size_bytes));
        if (buf == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const i64 nread = fs::fat32::Fat32ReadFile(v, &e, buf, e.size_bytes);
        if (nread != static_cast<i64>(e.size_bytes))
        {
            mm::KFree(buf);
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Exclude every VM/Section transaction targeting this Process from
        // the single-task check through new-image publication. A foreign
        // kCapDebug caller can retain the Process while exec runs; without
        // this outer lock it could leave an AS reservation live exactly when
        // AddressSpaceClearUserMappings asserts that none exist.
        ScopedProcessVmTransaction vm_transaction(caller);

        // Refuse exec in a multithreaded process, for EVERY ABI.
        //
        // AddressSpaceClearUserMappings below unmaps the whole user half of
        // an address space sibling tasks may still be executing in. Win32
        // processes are genuinely multithreaded (Process::kWin32ThreadCap
        // == 8; DoThreadCreate spawns real sibling Tasks sharing proc->as),
        // and SYS_EXECVE is a native syscall gated only on kCapFsRead +
        // kCapSpawnThread, not on abi_flavor. So a PE could CreateThread
        // twice and then exec, unmapping the code its siblings were
        // mid-instruction on and remapping arbitrary content at those VAs —
        // a shared-AS use-after-unmap driven entirely from ring 3.
        //
        // Sibling teardown does not exist yet, so fail closed rather than
        // race. Checked before the point of no return, and the read buffer is
        // freed on this path.
        if (!sched::SchedProcessReadyForExec(caller))
        {
            mm::KFree(buf);
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Owned mappings can be replaced in-place, but borrowed Section and
        // SysV SHM PTEs belong to independent lifetime ledgers. The generic AS
        // clear intentionally leaves them mapped. Refuse before the commit
        // point instead of launching a mixed old/new image or orphaning the
        // owner's view/attach records.
        if (ProcessHasBorrowedUserMappings(caller))
        {
            mm::KFree(buf);
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // exec has COMMITTED — close every fd carrying FD_CLOEXEC.
        //
        // The bit was tracked (LinuxFdSetCloexec / LinuxFdGetCloexec),
        // honoured by F_SETFD / O_CLOEXEC / F_DUPFD_CLOEXEC, documented,
        // and even proven correct by a boot self-test — but nothing ever
        // invoked the helper on a REAL exec. Every descriptor therefore
        // survived execve regardless of its cloexec bit (CWE-403), so a
        // process that had opened a privileged file, socket or pipe
        // leaked it straight into the exec'd image. That is precisely
        // the leak FD_CLOEXEC exists to prevent, and the reason a
        // process drops privilege by exec'ing in the first place.
        //
        // Deliberately placed at the point of no return rather than
        // earlier: POSIX closes these only when exec actually SUCCEEDS,
        // and every failure path above still returns with the caller's
        // fd table intact.
        LinuxFdCloseOnExec(caller);

        // Tear down Task-owned stack authority before the generic AS
        // clear. SchedProcessReadyForExec above proves this is the only Task
        // that could own a reservation in the shared AS. The drop
        // makes the descriptor unreachable under the scheduler lock, then
        // releases its exact token outside that spinlock. If ElfLoad fails,
        // SchedExit sees an ownership-free Task and cannot double-release.
        // Native/ELF Tasks have no token, so the operation is a no-op.
        sched::SchedDropCurrentOwnedUserStack();
        caller->stack = {};

        // Tear down the remaining AS user mappings, then ElfLoad into the
        // same AS. Past this point any failure is fatal — the caller's
        // old address space and stack authority are already gone.
        mm::AddressSpaceClearUserMappings(caller->as);
        const core::ElfLoadResult r = core::ElfLoad(buf, e.size_bytes, caller->as);
        mm::KFree(buf);
        if (!r.ok)
        {
            // execve is past the point of no return — the caller's
            // address space has already been torn down. The task
            // gets killed. Route through klog so a post-mortem
            // dmesg replay shows the pid + the failure cause
            // (vs the boot-only serial line that used to scroll
            // past with no ring-buffer record).
            KLOG_ERROR_V("syscall/execve", "ElfLoad failed past point of no return — terminating task (pid)",
                         caller->pid);
            vm_transaction.Unlock();
            frame->rax = static_cast<u64>(-1);
            sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation);
            return;
        }

        const char* default_argv[1] = {kpath};
        u64 rsp_init = 0;
        if (!core::PopulateNativeInitialStack(caller->as, r, default_argv, 1, nullptr, 0, &rsp_init))
        {
            KLOG_ERROR_V("syscall/execve",
                         "PopulateNativeInitialStack failed past point of no return — terminating task (pid)",
                         caller->pid);
            vm_transaction.Unlock();
            frame->rax = static_cast<u64>(-1);
            sched::SchedRequestCurrentExit(sched::KillReason::ProtocolViolation);
            return;
        }

        // Reset the trap frame so iretq lands at the new entry with a valid
        // 16-byte-aligned SysV native initial stack (`argc = 1, argv[0] = kpath`).
        // Sanitise rflags (IF=1, no IOPL/TF/NT) + cs/ss to ring-3 selectors,
        // same shape as §11.7's SetContext path.
        frame->rip = r.entry_va;
        frame->rsp = rsp_init;
        frame->rax = 0;
        frame->rbx = 0;
        frame->rcx = 0;
        frame->rdx = 0;
        frame->rsi = 0;
        frame->rdi = 0;
        frame->rbp = 0;
        frame->r8 = 0;
        frame->r9 = 0;
        frame->r10 = 0;
        frame->r11 = 0;
        frame->r12 = 0;
        frame->r13 = 0;
        frame->r14 = 0;
        frame->r15 = 0;
        // cs/ss/rflags from a known-good user state.
        frame->cs = 0x2B;
        frame->ss = 0x33;
        frame->rflags = 0x202;
        arch::SerialWrite("[execve] task pid=");
        arch::SerialWriteHex(caller->pid);
        arch::SerialWrite(" -> ");
        arch::SerialWrite(kpath);
        arch::SerialWrite(" entry=");
        arch::SerialWriteHex(r.entry_va);
        arch::SerialWrite(" rsp=");
        arch::SerialWriteHex(rsp_init);
        arch::SerialWrite("\n");
        return;
    }

    case SYS_SOCKET_OP:
    {
        // Win32 ws2_32 + native socket userland → kernel socket
        // pool. kCapNet is gated centrally by `SyscallGate`
        // (cap_table.def); a process missing the cap returns -1
        // from the gate before reaching this handler.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = static_cast<u64>(-13); // -EACCES
            return;
        }
        const u64 op = frame->rdi;
        struct LinuxSockaddrIn
        {
            u16 sin_family;
            u16 sin_port_be;
            u8 sin_addr[4];
            u8 sin_zero[8];
        };
        struct WinSockaddrIn6
        {
            u16 sin6_family;
            u16 sin6_port_be;
            u32 sin6_flowinfo;
            u8 sin6_addr[16];
            u32 sin6_scope_id;
        };
        static_assert(sizeof(WinSockaddrIn6) == 28, "sockaddr_in6 must be 28 bytes");
        struct ParsedSockaddr
        {
            bool is_v6 = false;
            ::duetos::net::Ipv4Address ip4{};
            ::duetos::net::Ipv6Address ip6{};
            u16 port = 0;
        };
        auto read_sa = [](u64 user_addr, u64 len, ParsedSockaddr& out) -> bool
        {
            out = {};
            if (len < sizeof(u16))
                return false;
            u16 family = 0;
            if (!mm::CopyFromUser(&family, reinterpret_cast<const void*>(user_addr), sizeof(family)))
                return false;
            if (family == 23 /* Win32 AF_INET6 */ || family == 10 /* Linux AF_INET6 */)
            {
                if (len < sizeof(WinSockaddrIn6))
                    return false;
                WinSockaddrIn6 sa6{};
                if (!mm::CopyFromUser(&sa6, reinterpret_cast<const void*>(user_addr), sizeof(sa6)))
                    return false;
                out.is_v6 = true;
                out.port = static_cast<u16>((static_cast<u16>(sa6.sin6_port_be & 0xFFu) << 8) |
                                            static_cast<u16>(sa6.sin6_port_be >> 8));
                for (u32 i = 0; i < 16; ++i)
                    out.ip6.octets[i] = sa6.sin6_addr[i];
                return true;
            }
            if (family == 2 /* AF_INET */)
            {
                if (len < sizeof(LinuxSockaddrIn))
                    return false;
                LinuxSockaddrIn sa{};
                if (!mm::CopyFromUser(&sa, reinterpret_cast<const void*>(user_addr), sizeof(sa)))
                    return false;
                out.is_v6 = false;
                out.port = static_cast<u16>((static_cast<u16>(sa.sin_port_be & 0xFFu) << 8) |
                                            static_cast<u16>(sa.sin_port_be >> 8));
                for (u32 i = 0; i < 4; ++i)
                    out.ip4.octets[i] = sa.sin_addr[i];
                return true;
            }
            return false;
        };
        auto write_sa = [](u64 user_addr, u64 user_addrlen_ptr, const ParsedSockaddr& addr) -> bool
        {
            if (user_addr == 0)
                return true;
            u32 cap = 0;
            if (user_addrlen_ptr != 0 &&
                !mm::CopyFromUser(&cap, reinterpret_cast<const void*>(user_addrlen_ptr), sizeof(cap)))
                return false;
            if (addr.is_v6)
            {
                if (user_addrlen_ptr == 0)
                    cap = sizeof(WinSockaddrIn6);
                WinSockaddrIn6 sa6{};
                sa6.sin6_family = 23; // Win32 AF_INET6
                sa6.sin6_port_be =
                    static_cast<u16>((static_cast<u16>(addr.port & 0xFFu) << 8) | static_cast<u16>(addr.port >> 8));
                for (u32 i = 0; i < 16; ++i)
                    sa6.sin6_addr[i] = addr.ip6.octets[i];
                const u32 to_write = (cap < sizeof(sa6)) ? cap : static_cast<u32>(sizeof(sa6));
                if (to_write > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_addr), &sa6, to_write))
                    return false;
                if (user_addrlen_ptr != 0)
                {
                    const u32 truth = static_cast<u32>(sizeof(sa6));
                    if (!mm::CopyToUser(reinterpret_cast<void*>(user_addrlen_ptr), &truth, sizeof(truth)))
                        return false;
                }
                return true;
            }
            if (user_addrlen_ptr == 0)
                cap = sizeof(LinuxSockaddrIn);
            LinuxSockaddrIn sa{};
            sa.sin_family = 2;
            sa.sin_port_be =
                static_cast<u16>((static_cast<u16>(addr.port & 0xFFu) << 8) | static_cast<u16>(addr.port >> 8));
            for (u32 i = 0; i < 4; ++i)
                sa.sin_addr[i] = addr.ip4.octets[i];
            const u32 to_write = (cap < sizeof(sa)) ? cap : static_cast<u32>(sizeof(sa));
            if (to_write > 0 && !mm::CopyToUser(reinterpret_cast<void*>(user_addr), &sa, to_write))
                return false;
            if (user_addrlen_ptr != 0)
            {
                const u32 truth = static_cast<u32>(sizeof(sa));
                if (!mm::CopyToUser(reinterpret_cast<void*>(user_addrlen_ptr), &truth, sizeof(truth)))
                    return false;
            }
            return true;
        };
        // The native ABI hands userland the raw pool index. Every op below
        // that names an existing socket resolves it against the caller first
        // (SocketOwnedPin: live + native handle owned by this pid, pinned in
        // one pool-lock transaction) and fails -EBADF otherwise, so one
        // process can never read, write, accept on, or close another
        // process's — or a kernel-owned, or a Linux-fd-held — socket.
        const u64 caller_pid = caller->pid;
        constexpr i64 kSockEbadf = -9;
        i64 rv = -22; // -EINVAL default
        switch (op)
        {
        case kSockOpCreate:
        {
            const u16 dom = static_cast<u16>(frame->rsi);
            u16 alloc_dom = 0;
            if (dom == 2 /* AF_INET */)
                alloc_dom = ::duetos::net::kSocketDomainInet;
            else if (dom == 23 /* Win32 AF_INET6 */ || dom == 10 /* Linux AF_INET6 */)
                alloc_dom = ::duetos::net::kSocketDomainInet6;
            else
            {
                rv = -97; // -EAFNOSUPPORT
                break;
            }
            const i32 idx = ::duetos::net::SocketAlloc(alloc_dom, static_cast<u16>(frame->rdx));
            if (idx >= 0)
            {
                // The creation reference becomes this process's native
                // handle: later ops resolve against it, and process teardown
                // drops it if the process exits without closing.
                ::duetos::net::SocketSetOwner(static_cast<u32>(idx), caller_pid);
            }
            rv = (idx < 0) ? -23 /* -ENFILE */ : static_cast<i64>(idx);
            break;
        }
        case kSockOpBind:
        {
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 idx = owned.index();
            ParsedSockaddr sa{};
            if (!read_sa(frame->rdx, frame->r10, sa))
            {
                rv = -22;
                break;
            }
            const u16 fam = ::duetos::net::SocketFamilyOf(idx);
            if (fam == ::duetos::net::kSocketDomainInet6)
            {
                if (!sa.is_v6)
                {
                    rv = -22;
                    break;
                }
                rv = ::duetos::net::SocketBindV6(idx, sa.ip6, sa.port) ? 0 : -98 /* -EADDRINUSE */;
            }
            else if (sa.is_v6)
            {
                rv = -22;
            }
            else
            {
                rv = ::duetos::net::SocketBind(idx, sa.ip4, sa.port) ? 0 : -98 /* -EADDRINUSE */;
            }
            break;
        }
        case kSockOpConnect:
        {
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 idx = owned.index();
            ParsedSockaddr sa{};
            if (!read_sa(frame->rdx, frame->r10, sa))
            {
                rv = -22;
                break;
            }
            const u16 fam = ::duetos::net::SocketFamilyOf(idx);
            if (fam == ::duetos::net::kSocketDomainInet6)
            {
                if (!sa.is_v6)
                {
                    rv = -22;
                    break;
                }
                rv = ::duetos::net::SocketConnectV6(idx, sa.ip6, sa.port) ? 0 : -100 /* -ENETDOWN */;
            }
            else if (sa.is_v6)
            {
                rv = -22;
            }
            else
            {
                rv = ::duetos::net::SocketConnect(idx, sa.ip4, sa.port) ? 0 : -100 /* -ENETDOWN */;
            }
            break;
        }
        case kSockOpListen:
        {
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            rv = ::duetos::net::SocketListen(owned.index(), static_cast<u32>(frame->rdx)) ? 0 : -22;
            break;
        }
        case kSockOpAccept:
        {
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 listen_idx = owned.index();
            const bool is_v6 = (::duetos::net::SocketFamilyOf(listen_idx) == ::duetos::net::kSocketDomainInet6);
            ParsedSockaddr peer{};
            peer.is_v6 = is_v6;
            const i32 accepted = is_v6 ? ::duetos::net::SocketAcceptV6(listen_idx, &peer.ip6, &peer.port)
                                       : ::duetos::net::SocketAccept(listen_idx, &peer.ip4, &peer.port);
            if (accepted < 0)
            {
                rv = -22;
                break;
            }
            // The accepted child's creation reference becomes the accepting
            // process's native handle, so a server's connections resolve
            // only for it and are reclaimed on its exit.
            ::duetos::net::SocketSetOwner(static_cast<u32>(accepted), caller_pid);
            (void)write_sa(frame->rdx, frame->r10, peer);
            rv = static_cast<i64>(accepted);
            break;
        }
        case kSockOpAcceptFlags:
        {
            const u64 accept_flags = frame->r8;
            if ((accept_flags & ~kSockAcceptNonblock) != 0)
            {
                rv = -22;
                break;
            }
            const bool nonblocking = (accept_flags & kSockAcceptNonblock) != 0;
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 listen_idx = owned.index();
            const bool is_v6 = (::duetos::net::SocketFamilyOf(listen_idx) == ::duetos::net::kSocketDomainInet6);
            ParsedSockaddr peer{};
            peer.is_v6 = is_v6;
            const i32 accepted =
                nonblocking ? (is_v6 ? ::duetos::net::SocketAcceptNonblockingV6(listen_idx, &peer.ip6, &peer.port)
                                     : ::duetos::net::SocketAcceptNonblocking(listen_idx, &peer.ip4, &peer.port))
                            : (is_v6 ? ::duetos::net::SocketAcceptV6(listen_idx, &peer.ip6, &peer.port)
                                     : ::duetos::net::SocketAccept(listen_idx, &peer.ip4, &peer.port));
            if (accepted < 0)
            {
                rv = (nonblocking && accepted == -11) ? -11 : -22;
                break;
            }
            ::duetos::net::SocketSetOwner(static_cast<u32>(accepted), caller_pid);
            (void)write_sa(frame->rdx, frame->r10, peer);
            rv = static_cast<i64>(accepted);
            break;
        }
        case kSockOpSendto:
        {
            // An IP datagram socket may send more than one frame's payload (the stack fragments it);
            // stream sockets keep the 1500-byte staging clamp.
            const u32 pre_idx = static_cast<u32>(frame->rsi);
            const bool ip_dgram = ::duetos::net::SocketTypeOf(pre_idx) == ::duetos::net::kSocketTypeDgram;
            u64 len = frame->r10;
            if (ip_dgram && len > ::duetos::net::kIpv6UdpMaxPayload)
            {
                rv = -90; // -EMSGSIZE
                break;
            }
            const u64 stage_cap = ip_dgram ? ::duetos::net::kIpv6UdpMaxPayload : ::duetos::net::kDgramStageInline;
            if (len > stage_cap)
                len = stage_cap;
            ::duetos::net::DgramStage staging;
            u8* stage = staging.Acquire(len);
            if (stage == nullptr)
            {
                rv = -12; // -ENOMEM
                break;
            }
            if (len > 0 && !mm::CopyFromUser(stage, reinterpret_cast<const void*>(frame->rdx), len))
            {
                rv = -14; // -EFAULT
                break;
            }
            ParsedSockaddr dst{};
            bool has_dst = false;
            if (frame->r8 != 0)
            {
                if (!read_sa(frame->r8, frame->r9, dst))
                {
                    rv = -22;
                    break;
                }
                has_dst = true;
            }
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 idx = owned.index();
            const u16 socket_type = ::duetos::net::SocketTypeOf(idx);
            if (socket_type == 0)
            {
                rv = kSockEbadf;
                break;
            }
            if (socket_type == ::duetos::net::kSocketTypeDgram)
            {
                const u16 fam = ::duetos::net::SocketFamilyOf(idx);
                if (fam == ::duetos::net::kSocketDomainInet6)
                {
                    if (has_dst && !dst.is_v6)
                    {
                        rv = -22;
                        break;
                    }
                    rv = ::duetos::net::SocketSendtoV6(idx, dst.ip6, dst.port, stage, static_cast<u32>(len));
                }
                else if (has_dst && dst.is_v6)
                {
                    rv = -22;
                }
                else
                {
                    rv = ::duetos::net::SocketSendDgram(idx, dst.ip4, dst.port, stage, static_cast<u32>(len));
                }
            }
            else
            {
                rv = ::duetos::net::SocketSendStream(idx, stage, static_cast<u32>(len));
            }
            break;
        }
        case kSockOpRecvfrom:
        {
            constexpr u64 kStageCap = 1500;
            u64 cap = frame->r10;
            if (cap > kStageCap)
                cap = kStageCap;
            u8 stage[kStageCap];
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 idx = owned.index();
            const u16 socket_type = ::duetos::net::SocketTypeOf(idx);
            if (socket_type == 0)
            {
                rv = kSockEbadf;
                break;
            }
            if (socket_type == ::duetos::net::kSocketTypeDgram)
            {
                const bool is_v6 = (::duetos::net::SocketFamilyOf(idx) == ::duetos::net::kSocketDomainInet6);
                ParsedSockaddr src{};
                src.is_v6 = is_v6;
                u32 truth = 0;
                rv = is_v6 ? ::duetos::net::SocketRecvDgramExV6(idx, stage, static_cast<u32>(cap), &truth, &src.ip6,
                                                                &src.port, false)
                           : ::duetos::net::SocketRecvDgram(idx, stage, static_cast<u32>(cap), &truth, &src.ip4,
                                                            &src.port);
                if (rv > 0 && !mm::CopyToUser(reinterpret_cast<void*>(frame->rdx), stage, static_cast<u64>(rv)))
                {
                    rv = -14;
                    break;
                }
                (void)write_sa(frame->r8, frame->r9, src);
            }
            else
            {
                rv = ::duetos::net::SocketRecvStream(idx, stage, static_cast<u32>(cap));
                if (rv > 0 && !mm::CopyToUser(reinterpret_cast<void*>(frame->rdx), stage, static_cast<u64>(rv)))
                    rv = -14;
            }
            break;
        }
        case kSockOpShutdown:
        {
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            rv = ::duetos::net::SocketShutdown(owned.index(), static_cast<u32>(frame->rdx)) ? 0 : -22;
            break;
        }
        case kSockOpClose:
            // Drops only this caller's own native-handle reference; a foreign
            // or repeated close is refused instead of stealing someone else's.
            rv = ::duetos::net::SocketReleaseOwned(static_cast<u32>(frame->rsi), caller_pid) ? 0 : kSockEbadf;
            break;
        case kSockOpGetSock:
        {
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 idx = owned.index();
            ParsedSockaddr sa{};
            sa.is_v6 = (::duetos::net::SocketFamilyOf(idx) == ::duetos::net::kSocketDomainInet6);
            if (sa.is_v6)
                ::duetos::net::SocketGetSockNameV6(idx, &sa.ip6, &sa.port);
            else
                ::duetos::net::SocketGetLocal(idx, &sa.ip4, &sa.port);
            rv = write_sa(frame->rdx, frame->r10, sa) ? 0 : -14;
            break;
        }
        case kSockOpGetPeer:
        {
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 idx = owned.index();
            ParsedSockaddr sa{};
            sa.is_v6 = (::duetos::net::SocketFamilyOf(idx) == ::duetos::net::kSocketDomainInet6);
            if (sa.is_v6)
                ::duetos::net::SocketGetPeerNameV6(idx, &sa.ip6, &sa.port);
            else
                ::duetos::net::SocketGetPeer(idx, &sa.ip4, &sa.port);
            rv = write_sa(frame->rdx, frame->r10, sa) ? 0 : -14;
            break;
        }
        case kSockOpResolveA:
        {
            char host[257] = {};
            const auto host_copy = mm::CopyUserCString(host, sizeof(host), reinterpret_cast<const void*>(frame->rsi));
            if (!host_copy.ok())
            {
                rv = (host_copy.status == mm::UserStringCopyStatus::NoTerminator) ? -36 : -14;
                break;
            }
            u32 iface_index = ::duetos::net::kInvalidNetInterfaceIndex;
            ::duetos::net::Ipv4InterfaceConfig config{};
            if (!::duetos::net::ActiveIpv4ConfigRead(&iface_index, &config, ::duetos::net::Ipv4ConfigRequirement::Dns))
            {
                rv = -100;
                break;
            }
            // Each query carries a receipt (transaction id + this caller's
            // PID) and only that receipt's answer is accepted, so a resolver
            // racing in another process can never hand us its IP. When a
            // later query supersedes ours, re-query (bounded) instead of
            // waiting out the timeout for an answer that will never land.
            constexpr u32 kResolveTickBudget = 300;
            constexpr u32 kResolveMaxAttempts = 4;
            ::duetos::net::DnsResult dns{};
            bool started = false;
            u32 ticks = 0;
            for (u32 attempt = 0; attempt < kResolveMaxAttempts && !dns.resolved && ticks < kResolveTickBudget;
                 ++attempt)
            {
                ::duetos::net::DnsQueryReceipt receipt = ::duetos::net::kInvalidDnsQueryReceipt;
                if (!::duetos::net::NetDnsQueryA(iface_index, config.dns, host, caller_pid, &receipt))
                {
                    // Another query is mid-publication; give it a tick.
                    ::duetos::sched::SchedSleepTicks(1);
                    ++ticks;
                    continue;
                }
                started = true;
                while (ticks < kResolveTickBudget)
                {
                    ::duetos::sched::SchedSleepTicks(1);
                    ++ticks;
                    dns = ::duetos::net::NetDnsResultRead(receipt);
                    if (dns.resolved || dns.superseded)
                        break;
                }
            }
            if (!started)
            {
                rv = -22;
                break;
            }
            if (!dns.resolved)
            {
                rv = -110;
                break;
            }
            const u32 be = (u32(dns.ip.octets[0])) | (u32(dns.ip.octets[1]) << 8) | (u32(dns.ip.octets[2]) << 16) |
                           (u32(dns.ip.octets[3]) << 24);
            if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rdx), &be, sizeof(be)))
            {
                rv = -14;
                break;
            }
            rv = 0;
            break;
        }
        case kSockOpGetLease:
        {
            // Snapshot the kernel's DHCP lease state into the
            // user-supplied SocketLeaseInfo buffer (40 bytes).
            // See syscall.h for the field layout.
            struct SocketLeaseInfo
            {
                u32 valid;
                u32 ip_be;
                u32 netmask_be;
                u32 gateway_be;
                u32 dns_be;
                u32 lease_seconds;
                u8 mac[6];
                u8 iface_index;
                u8 config_source;
                u8 reserved1[8];
            };
            static_assert(sizeof(SocketLeaseInfo) == 40, "SocketLeaseInfo must be 40 bytes");
            const u64 cap = frame->rdx;
            if (cap < sizeof(SocketLeaseInfo))
            {
                rv = -34; // ERANGE
                break;
            }
            SocketLeaseInfo info{};
            const auto pack_be = [](const ::duetos::net::Ipv4Address& a) -> u32 {
                return (u32(a.octets[0])) | (u32(a.octets[1]) << 8) | (u32(a.octets[2]) << 16) |
                       (u32(a.octets[3]) << 24);
            };
            u32 iface_index = ::duetos::net::kInvalidNetInterfaceIndex;
            ::duetos::net::Ipv4InterfaceConfig config{};
            if (::duetos::net::ActiveIpv4ConfigRead(&iface_index, &config))
            {
                info.valid = 1;
                info.ip_be = pack_be(config.address);
                info.gateway_be = pack_be(config.gateway);
                info.dns_be = pack_be(config.dns);
                info.iface_index = static_cast<u8>(iface_index);
                info.config_source = static_cast<u8>(config.source);
                const u8 prefix_length = config.prefix_length;
                const u32 mask_value = prefix_length == 0 ? 0 : 0xFFFFFFFFu << (32 - prefix_length);
                const ::duetos::net::Ipv4Address mask{{static_cast<u8>(mask_value >> 24),
                                                       static_cast<u8>(mask_value >> 16),
                                                       static_cast<u8>(mask_value >> 8), static_cast<u8>(mask_value)}};
                info.netmask_be = pack_be(mask);
                if (config.source == ::duetos::net::Ipv4ConfigSource::Dhcp)
                    info.lease_seconds = ::duetos::net::DhcpLeaseRead(iface_index).lease_secs;
                const auto mac = ::duetos::net::InterfaceMac(iface_index);
                for (u32 i = 0; i < 6; ++i)
                    info.mac[i] = mac.octets[i];
            }
            if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), &info, sizeof(info)))
            {
                rv = -14;
                break;
            }
            rv = 0;
            break;
        }
        case kSockOpPollEvents:
        {
            // rsi = sock idx. Returns FD_* bitmask, 0 on a dead idx or one
            // whose native handle is not the caller's (no foreign readiness
            // leaks; the ABI has no error return for this op).
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            rv = owned ? static_cast<i64>(::duetos::net::SocketPollEvents(owned.index())) : 0;
            break;
        }
        case kSockOpSetOpt:
        case kSockOpGetOpt:
        {
            // rsi = idx, rdx = level, r10 = name, r8 = i32 value. Pin first so a foreign / dead idx is -EBADF.
            const ::duetos::net::SocketOwnedPin owned(static_cast<u32>(frame->rsi), caller_pid);
            if (!owned)
            {
                rv = kSockEbadf;
                break;
            }
            const u32 idx = owned.index();
            constexpr u64 kWinSolSocket = 0xFFFF;
            constexpr u64 kWinIpprotoTcp = 6;
            const u64 level = frame->rdx;
            const u64 name = frame->r10;
            const bool set = (op == kSockOpSetOpt);
            const bool value = (static_cast<u32>(frame->r8) != 0);
            enum class Opt : u8
            {
                None,
                KeepAlive,
                ReuseAddr,
                TcpNodelay,
            } which = Opt::None;
            if (level == kWinSolSocket && name == 0x0008)
                which = Opt::KeepAlive;
            else if (level == kWinSolSocket && name == 0x0004)
                which = Opt::ReuseAddr;
            else if (level == kWinIpprotoTcp && name == 0x0001)
                which = Opt::TcpNodelay;
            // GAP: other options (SO_LINGER, SO_RCVTIMEO, SO_RCVBUF, SIO_KEEPALIVE_VALS, ...) are accepted and
            // ignored; get returns 0.
            rv = 0;
            if (which == Opt::None)
                break;
            if (set)
            {
                if (which == Opt::KeepAlive)
                    ::duetos::net::SocketSetKeepAlive(idx, value);
                else if (which == Opt::ReuseAddr)
                    ::duetos::net::SocketSetReuseAddr(idx, value);
                else
                    ::duetos::net::SocketSetTcpNodelay(idx, value);
            }
            else
            {
                const bool cur = (which == Opt::KeepAlive)   ? ::duetos::net::SocketGetKeepAlive(idx)
                                 : (which == Opt::ReuseAddr) ? ::duetos::net::SocketGetReuseAddr(idx)
                                                             : ::duetos::net::SocketGetTcpNodelay(idx);
                rv = cur ? 1 : 0;
            }
            break;
        }
        default:
            (void)::duetos::subsystems::win32::SockIocpTryDispatch(caller, frame, &rv);
            break;
        }
        // Per-op trace of the winsock surface — DEBUG-gated so it is
        // silent under release defaults but lets a winsock-client
        // bring-up (ftp.exe, telnet.exe, …) be replayed op-by-op when a
        // client exits on an unexpected socket-op return.
        KLOG_DEBUG_V("net/socket", "sockop op", op);
        KLOG_DEBUG_V("net/socket", "  arg1", frame->rsi);
        KLOG_DEBUG_V("net/socket", "  arg2", frame->rdx);
        KLOG_DEBUG_V("net/socket", "  rv", static_cast<u64>(rv));
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_DIR_OPEN:
    {
        const i64 rv = ::duetos::subsystems::win32::SysDirOpen(frame->rdi);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_DIR_NEXT:
    {
        const i64 rv = ::duetos::subsystems::win32::SysDirNext(frame->rdi, frame->rsi);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_DIR_REWIND:
    {
        const i64 rv = ::duetos::subsystems::win32::SysDirRewind(frame->rdi);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_DIR_NOTIFY:
    {
        const i64 rv =
            ::duetos::subsystems::win32::SysDirNotify(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_PROCESS_SPAWN:
    {
        const i64 rv = ::duetos::subsystems::win32::SysProcessSpawn(frame->rdi, frame->rsi, frame->rdx);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_IOCP_CREATE:
        frame->rax = static_cast<u64>(::duetos::subsystems::win32::SysIocpCreate());
        return;
    case SYS_IOCP_SET:
        frame->rax = static_cast<u64>(
            ::duetos::subsystems::win32::SysIocpSet(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8));
        return;
    case SYS_IOCP_REMOVE:
        frame->rax = static_cast<u64>(
            ::duetos::subsystems::win32::SysIocpRemove(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8));
        return;
    case SYS_IOCP_CLOSE:
        frame->rax = static_cast<u64>(::duetos::subsystems::win32::SysIocpClose(frame->rdi));
        return;
    case SYS_IOCP_POST:
        frame->rax =
            static_cast<u64>(::duetos::subsystems::win32::SysIocpPost(frame->rdi, frame->rsi, frame->rdx, frame->r10));
        return;
    case SYS_JOB_CREATE:
        frame->rax = static_cast<u64>(::duetos::subsystems::win32::SysJobCreate());
        return;
    case SYS_JOB_ASSIGN:
        frame->rax = static_cast<u64>(::duetos::subsystems::win32::SysJobAssign(frame->rdi, frame->rsi));
        return;
    case SYS_JOB_IS_IN:
        frame->rax =
            static_cast<u64>(::duetos::subsystems::win32::SysJobIsProcessIn(frame->rdi, frame->rsi, frame->rdx));
        return;
    case SYS_JOB_TERMINATE:
        frame->rax = static_cast<u64>(::duetos::subsystems::win32::SysJobTerminate(frame->rdi, frame->rsi));
        return;
    case SYS_JOB_QUERY:
        frame->rax =
            static_cast<u64>(::duetos::subsystems::win32::SysJobQuery(frame->rdi, frame->rsi, frame->rdx, frame->r10));
        return;
    case SYS_JOB_CLOSE:
        frame->rax = static_cast<u64>(::duetos::subsystems::win32::SysJobClose(frame->rdi));
        return;

    case SYS_TOKEN_ADJUST:
    {
        const i64 rv =
            ::duetos::subsystems::win32::SysTokenAdjust(frame->rdi, frame->rsi, frame->rdx, frame->r10, frame->r8);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_FILE_QUERY_ATTRIBUTES:
    {
        // Path-based file stat. Wires through fs::routing's
        // StatPathForProcess (fat32-only in v0).
        const u64 user_path = frame->rdi;
        const u64 path_len = frame->rsi;
        const u64 user_out = frame->rdx;
        const u64 buf_cap = frame->r10;
        constexpr u64 kFileBasicInfoBytes = 56;
        if (buf_cap < kFileBasicInfoBytes || user_out == 0)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        if (path_len == 0 || path_len >= 256)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        char kpath[256];
        if (!mm::CopyUserCString(kpath, path_len + 1, reinterpret_cast<const void*>(user_path)).ok())
        {
            frame->rax = kStatusAccessViolation;
            return;
        }
        u64 size = 0;
        bool is_dir = false;
        bool read_only = false;
        Process* caller = CurrentProcess();
        if (!fs::routing::StatPathForProcess(caller, kpath, &size, &is_dir, &read_only))
        {
            constexpr u64 kStatusObjectNameNotFound = 0xC0000034ULL;
            frame->rax = kStatusObjectNameNotFound;
            return;
        }
        // Pack FILE_NETWORK_OPEN_INFORMATION (56 bytes):
        //   [0..8)   CreationTime    — 0 (no metadata)
        //   [8..16)  LastAccessTime  — 0
        //   [16..24) LastWriteTime   — 0
        //   [24..32) ChangeTime      — 0
        //   [32..40) AllocationSize  — page-rounded size
        //   [40..48) EndOfFile       — file size
        //   [48..52) FileAttributes  — 0x10 directory; 0x01 read-only for a
        //                              DuetFS file without owner-write
        //                              (mode & 0200 == 0); else 0x80 normal
        //   [52..56) Reserved        — 0
        u8 buf[kFileBasicInfoBytes];
        for (u32 i = 0; i < kFileBasicInfoBytes; ++i)
            buf[i] = 0;
        const u64 alloc_size = (size + 4095) & ~4095ULL;
        for (u32 i = 0; i < 8; ++i)
            buf[32 + i] = static_cast<u8>((alloc_size >> (i * 8)) & 0xFF);
        for (u32 i = 0; i < 8; ++i)
            buf[40 + i] = static_cast<u8>((size >> (i * 8)) & 0xFF);
        const u32 attrs = is_dir ? 0x10u : (read_only ? 0x01u : 0x80u);
        for (u32 i = 0; i < 4; ++i)
            buf[48 + i] = static_cast<u8>((attrs >> (i * 8)) & 0xFF);
        if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), buf, kFileBasicInfoBytes))
        {
            frame->rax = kStatusAccessViolation;
            return;
        }
        frame->rax = kStatusSuccess;
        return;
    }

    case SYS_MUTEX_CREATE:
        subsystems::win32::DoMutexCreate(frame);
        return;
    case SYS_MUTEX_WAIT:
        subsystems::win32::DoMutexWait(frame);
        return;
    case SYS_MUTEX_RELEASE:
        subsystems::win32::DoMutexRelease(frame);
        return;

    case SYS_EVENT_CREATE:
        subsystems::win32::DoEventCreate(frame);
        return;
    case SYS_EVENT_SET:
        subsystems::win32::DoEventSet(frame);
        return;
    case SYS_EVENT_RESET:
        subsystems::win32::DoEventReset(frame);
        return;
    case SYS_EVENT_WAIT:
        subsystems::win32::DoEventWait(frame);
        return;

    case SYS_TLS_ALLOC:
        subsystems::win32::DoTlsAlloc(frame);
        return;
    case SYS_TLS_FREE:
        subsystems::win32::DoTlsFree(frame);
        return;
    case SYS_TLS_GET:
        subsystems::win32::DoTlsGet(frame);
        return;
    case SYS_TLS_SET:
        subsystems::win32::DoTlsSet(frame);
        return;

    case SYS_BP_INSTALL:
        debug::DoBpInstall(frame);
        return;
    case SYS_BP_REMOVE:
        debug::DoBpRemove(frame);
        return;

    case SYS_VMAP:
        subsystems::win32::DoVmap(frame);
        return;
    case SYS_VUNMAP:
        subsystems::win32::DoVunmap(frame);
        return;


    case SYS_FILE_SEEK:
        subsystems::win32::DoFileSeek(frame);
        return;
    case SYS_FILE_FSTAT:
        subsystems::win32::DoFileFstat(frame);
        return;
    case SYS_FILE_WRITE:
        subsystems::win32::DoFileWrite(frame);
        return;
    case SYS_FILE_READ_AT:
        subsystems::win32::DoFileReadAt(frame);
        return;
    case SYS_FILE_WRITE_AT:
        subsystems::win32::DoFileWriteAt(frame);
        return;
    case SYS_PTY_IOCTL:
        drivers::tty::DoPtyIoctl(frame);
        return;
    case SYS_FILE_SET_MODE:
        subsystems::win32::DoFileSetMode(frame);
        return;
    case SYS_WIN32_DPI_AWARENESS:
        subsystems::win32::DoDpiAwareness(frame);
        return;
    case SYS_WIN_SEND_MSG:
        subsystems::win32::DoWinSendMsg(frame);
        return;
    case SYS_FILE_TRUNCATE:
        subsystems::win32::DoFileTruncate(frame);
        return;
    case SYS_FILE_CREATE:
        subsystems::win32::DoFileCreate(frame);
        return;
    case SYS_THREAD_CREATE:
        if (ThreadCreateCfgDenied(CurrentProcess(), frame))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        subsystems::win32::DoThreadCreate(frame, frame->rdx);
        return;

    case SYS_SECTION_CREATE:
    {
        // NtCreateSection(MaximumSize, PageProtection): allocate
        // a pagefile-backed section pool entry + frames + plant
        // a handle in the calling Process. Caller can then
        // NtMapViewOfSection it into self or a foreign target.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = 0;
            return;
        }
        const u64 size_bytes = frame->rdi;
        const u32 page_protect = static_cast<u32>(frame->rsi);
        Process::Win32SectionHandleReservation reservation{};
        if (!ProcessReserveWin32SectionHandle(caller, &reservation))
        {
            frame->rax = 0;
            return;
        }

        subsystems::win32::section::SectionKey key{};
        if (!subsystems::win32::section::SectionCreate(caller->resource_domain, size_bytes, page_protect, &key))
        {
            ProcessAbortWin32SectionHandle(caller, reservation);
            frame->rax = 0;
            return;
        }

        u64 handle = 0;
        if (!ProcessPublishWin32SectionHandle(caller, reservation, key, &handle))
        {
            // Publish did not adopt the freshly-created reference.
            subsystems::win32::section::SectionRelease(key);
            ProcessAbortWin32SectionHandle(caller, reservation);
            frame->rax = 0;
            return;
        }
        frame->rax = handle;
        return;
    }

    case SYS_SECTION_MAP:
    {
        // NtMapViewOfSection(SectionHandle, ProcessHandle,
        //   inout BaseAddress*, inout ViewSize*, ViewProtect)
        // — install a borrowed-page view of `section` into
        // either the caller's AS (process_handle == -1, the
        // NtCurrentProcess pseudo-handle) or a foreign target's
        // AS (cap-gated on kCapDebug).
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 section_handle = frame->rdi;
        const u64 process_handle = frame->rsi;
        const u64 base_user_ptr = frame->rdx;
        const u64 size_user_ptr = frame->r10;
        const u32 view_protect = static_cast<u32>(frame->r8);

        subsystems::win32::section::SectionKey section_key{};
        if (!ProcessAcquireWin32SectionHandle(caller, section_handle, &section_key))
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        ScopedSectionRef section_ref(section_key);

        ScopedProcessRef target_ref;
        Process* target = caller;
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        if (process_handle != kCurrentProcess)
        {
            if (!ProcessHasCap(caller, kCapDebug))
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
            target_ref.Reset(ProcessLookupWin32ProcessHandleRetained(caller, process_handle));
            target = target_ref.Get();
            if (target == nullptr)
            {
                frame->rax = kStatusInvalidHandle;
                return;
            }
            if (!ProcessMayDebug(caller, target))
            {
                frame->rax = kStatusAccessDenied;
                return;
            }
        }

        u64 hint_va = 0;
        if (base_user_ptr != 0 && ProcessCopyUserAbiWordFrom(caller, reinterpret_cast<const void*>(base_user_ptr),
                                                             &hint_va) != UserAbiWordStatus::Ok)
        {
            frame->rax = kStatusAccessViolation;
            return;
        }

        if (hint_va != 0 && (hint_va & (mm::kPageSize - 1)) != 0)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }

        const u64 view_size_pre = subsystems::win32::section::SectionViewSize(section_ref.Get());
        if (view_size_pre == 0 ||
            !subsystems::win32::section::SectionViewProtectionIsCompatible(section_ref.Get(), view_protect))
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }

        ScopedProcessRuntimeAccess target_runtime(target);
        if (!target_runtime)
        {
            frame->rax = kStatusProcessIsTerminating;
            return;
        }

        // A non-zero hint is exact. A zero hint atomically claims a disjoint
        // range from the TARGET process before mapping; later refusal leaves
        // a harmless gap instead of allowing another task to reuse the VA.
        u64 base_va = hint_va;
        if (base_va == 0)
        {
            if (!ProcessReserveMmapRange(target, view_size_pre, &base_va))
            {
                frame->rax = kStatusNoMemory;
                return;
            }
        }

        // Reject out-of-range base_va before SectionMapAndRetainView drives
        // AddressSpaceMapBorrowedRange past its kUserMax panic gate.
        // Without this an unprivileged caller with a section handle
        // could DoS the kernel by passing a kernel-half hint.
        if (!mm::IsUserAddressRangeForMode(base_va, view_size_pre, target->user_is_pe32))
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }

        // Reserve the view record BEFORE installing the mapping.
        // Every retained view must be recorded in the TARGET
        // process, because the reference this map takes on the
        // section pool is dropped by exactly two things:
        // SYS_SECTION_UNMAP, or Process runtime teardown draining this table.
        // An untracked view would strand the section's frames for
        // the rest of the boot — AS teardown cannot see them, since
        // section views are borrowed pages with no AS region entry.
        // Refusing the map is the honest failure: the alternative
        // is a silent, unreclaimable leak out of a global pool of
        // only 8 sections.
        Process::Win32SectionViewReservation view_reservation{};
        if (!ProcessReserveWin32SectionView(target, &view_reservation))
        {
            KLOG_ONCE_WARN("syscall", "NtMapViewOfSection: target's section-view table full");
            frame->rax = kStatusNoMemory;
            return;
        }

        if (!subsystems::win32::section::SectionMapAndRetainView(section_ref.Get(), target->as, base_va, view_protect))
        {
            ProcessAbortWin32SectionView(target, view_reservation);
            frame->rax = kStatusConflictingAddresses;
            return;
        }
        if (!ProcessPublishWin32SectionView(target, view_reservation, section_ref.Get(), base_va))
        {
            // The retained target and private reservation make this
            // unreachable unless the row state is corrupt. Roll back the
            // exact mapping before returning; never release frames under PTEs.
            const bool unmapped =
                subsystems::win32::section::SectionUnmapAndReleaseView(section_ref.Get(), target->as, base_va);
            KASSERT(unmapped, "syscall", "Section view publish failed and exact rollback mismatched");
            ProcessAbortWin32SectionView(target, view_reservation);
            frame->rax = kStatusNoMemory;
            return;
        }

        const u64 view_size = view_size_pre;

        if (base_user_ptr != 0 &&
            ProcessCopyUserAbiWordTo(caller, reinterpret_cast<void*>(base_user_ptr), base_va) != UserAbiWordStatus::Ok)
        {
            // Map installed but caller can't see the base —
            // tear it down so we don't leak the view. The view
            // record has to go with it, or the exit drain would
            // release a second, unmatched reference.
            (void)RollbackPublishedSectionView(target, view_reservation, section_ref.Get(), base_va);
            frame->rax = kStatusAccessViolation;
            return;
        }
        if (size_user_ptr != 0 && ProcessCopyUserAbiWordTo(caller, reinterpret_cast<void*>(size_user_ptr), view_size) !=
                                      UserAbiWordStatus::Ok)
        {
            (void)RollbackPublishedSectionView(target, view_reservation, section_ref.Get(), base_va);
            frame->rax = kStatusAccessViolation;
            return;
        }
        frame->rax = kStatusSuccess;
        return;
    }

    case SYS_SECTION_UNMAP:
    {
        // NtUnmapViewOfSection(ProcessHandle, BaseAddress). The target's view
        // row is authoritative: claim its exact SectionKey + base pair before
        // touching the AS. No VA probing or global pool scan is permitted.
        Process* caller = CurrentProcess();
        if (caller == nullptr)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        const u64 process_handle = frame->rdi;
        const u64 base_va = frame->rsi;
        if ((base_va & 0xFFF) != 0)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }
        ScopedProcessRef target_ref;
        Process* target = caller;
        constexpr u64 kCurrentProcess = static_cast<u64>(-1);
        if (process_handle != kCurrentProcess)
        {
            if (!ProcessHasCap(caller, kCapDebug))
            {
                RecordSandboxDenial(kCapDebug);
                frame->rax = kStatusAccessDenied;
                return;
            }
            target_ref.Reset(ProcessLookupWin32ProcessHandleRetained(caller, process_handle));
            target = target_ref.Get();
            if (target == nullptr)
            {
                frame->rax = kStatusInvalidHandle;
                return;
            }
        }
        ScopedProcessRuntimeAccess target_runtime(target);
        if (!target_runtime)
        {
            frame->rax = kStatusProcessIsTerminating;
            return;
        }
        if (!ProcessMayDebug(caller, target))
        {
            frame->rax = kStatusAccessDenied;
            return;
        }
        Process::Win32SectionViewClaim claim{};
        if (!ProcessClaimWin32SectionView(target, base_va, &claim))
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }

        if (!subsystems::win32::section::SectionUnmapAndReleaseView(claim.key, target->as, claim.base_va))
        {
            const bool restored = ProcessRestoreWin32SectionView(target, claim);
            KASSERT(restored, "syscall", "Section unmap failed to restore claimed view row");
            frame->rax = kStatusInvalidParameter;
            return;
        }

        const bool finished = ProcessFinishWin32SectionView(target, claim);
        KASSERT(finished, "syscall", "Section unmap failed to finish consumed view row");
        frame->rax = kStatusSuccess;
        return;
    }

    case SYS_THREAD_OPEN:
    {
        // NtOpenThread: TID in rdi → kernel handle in rax (or 0
        // on any failure). Cap-gated on kCapDebug — same threat
        // class as NtOpenProcess, since the produced handle
        // unlocks SUSPEND / RESUME / GET / SET_CONTEXT on a
        // task in another process. Refuses kernel-only tasks
        // (target->process == nullptr — those have no NT
        // identity and no Process to refcount).
        Process* caller = CurrentProcess();
        if (caller == nullptr || !ProcessHasCap(caller, kCapDebug))
        {
            if (caller != nullptr)
            {
                RecordSandboxDenial(kCapDebug);
            }
            frame->rax = 0;
            return;
        }
        const u64 target_tid = frame->rdi;
        // Validate inside the scheduler lifetime lock (the owner is retained
        // only for the authority check), then store only the immutable,
        // non-reused TID. A Task* or owning Process reference must never
        // escape into the handle row. kCapDebug alone is not enough: a thread
        // handle unlocks SET_CONTEXT, i.e. the owner's authority.
        if (ThreadOwnerMayBeDebugged(caller, target_tid) != ThreadOwnerAccess::Allowed)
        {
            frame->rax = 0;
            return;
        }
        // Scan + claim under the process-wide handle lock. Local
        // IRQ masking cannot serialize another CPU opening or
        // closing a row in this same process.
        u64 idx = Process::kWin32ForeignThreadCap;
        {
            const sync::IrqFlags flags = sync::SpinLockAcquire(caller->win32_thread_lock);
            for (u64 i = 0; i < Process::kWin32ForeignThreadCap; ++i)
            {
                if (!caller->win32_foreign_threads[i].in_use)
                {
                    idx = i;
                    caller->win32_foreign_threads[idx].in_use = true;
                    caller->win32_foreign_threads[idx].spawned_child = false;
                    caller->win32_foreign_threads[idx].tid = target_tid;
                    break;
                }
            }
            sync::SpinLockRelease(caller->win32_thread_lock, flags);
        }
        if (idx == Process::kWin32ForeignThreadCap)
        {
            frame->rax = 0;
            return;
        }
        frame->rax = Process::kWin32ForeignThreadBase + idx;
        return;
    }

    case SYS_THREAD_SUSPEND:
    case SYS_THREAD_RESUME:
    {
        // Cap-gate: cross-process suspend/resume is the same threat
        // class as cross-AS VM ops and GET/SET_CONTEXT. Without this
        // check a sandboxed PE could freeze any other process's
        // threads via a NtOpenThread-style foreign handle and deny
        // service to the rest of the system. The handle lookup below
        // accepts both local-thread and foreign-thread handles; the
        // foreign-thread path is the dangerous one, but gating on
        // the local-only path is harmless (a process can already
        // self-DoS by other means).
        // Exception: resuming the primary thread of a child the caller spawned
        // (CreateProcess CREATE_SUSPENDED + ResumeThread) needs no kCapDebug.
        Process* caller = CurrentProcess();
        const u64 child_tid = num == SYS_THREAD_RESUME ? SpawnedChildThreadTid(caller, frame->rdi) : 0;
        if (caller == nullptr || (child_tid == 0 && !ProcessHasCap(caller, kCapDebug)))
        {
            if (caller != nullptr)
            {
                RecordSandboxDenial(kCapDebug);
            }
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u64 target_tid = child_tid != 0 ? child_tid : LookupThreadHandleTid(caller, frame->rdi);
        if (target_tid == 0)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        if (ThreadOwnerMayBeDebugged(caller, target_tid, nullptr, child_tid != 0) != ThreadOwnerAccess::Allowed)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        u32 prev_count = 0;
        const sched::SuspendResult rc = (num == SYS_THREAD_SUSPEND) ? sched::SchedSuspendByTid(target_tid, &prev_count)
                                                                    : sched::SchedResumeByTid(target_tid, &prev_count);
        if (rc != sched::SuspendResult::Signaled)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        frame->rax = prev_count;
        return;
    }

    case SYS_THREAD_GET_CONTEXT:
    case SYS_THREAD_SET_CONTEXT:
    {
        // Cap-gate: same threat class as cross-AS VM ops.
        Process* caller = CurrentProcess();
        if (caller == nullptr || !ProcessHasCap(caller, kCapDebug))
        {
            if (caller != nullptr)
            {
                RecordSandboxDenial(kCapDebug);
            }
            frame->rax = kStatusAccessDenied;
            return;
        }
        const u64 target_tid = LookupThreadHandleTid(caller, frame->rdi);
        if (target_tid == 0)
        {
            frame->rax = kStatusInvalidHandle;
            return;
        }
        Process* target_owner_raw = nullptr;
        const ThreadOwnerAccess owner_access = ThreadOwnerMayBeDebugged(caller, target_tid, &target_owner_raw);
        ScopedProcessRef target_owner_ref(target_owner_raw);
        Process* target_owner = target_owner_ref.Get();
        if (owner_access == ThreadOwnerAccess::Gone)
        {
            // Valid handle to an exited thread: same status the
            // scheduler's NotFound/AlreadyDead maps to below.
            frame->rax = kStatusInvalidHandle;
            return;
        }
        if (owner_access != ThreadOwnerAccess::Allowed)
        {
            frame->rax = kStatusAccessDenied;
            return;
        }
        const u64 user_ctx_va = frame->rsi;
        if (user_ctx_va == 0)
        {
            frame->rax = kStatusInvalidParameter;
            return;
        }

        // The caller-supplied flags filter selects which classes
        // the kernel touches. v0 honours INTEGER + CONTROL fully;
        // SEGMENTS partial (we sanitise on SET regardless because
        // a malicious value here is the privilege-escalation path);
        // FLOATING_POINT + DEBUG_REGISTERS deferred. Microsoft's
        // contract is "the kernel only writes the parts you asked
        // for" — we honour that for GET, and on SET we apply the
        // requested classes plus the always-on cs/ss sanitisation.
        const u32 caller_flags = static_cast<u32>(frame->rdx);
        const bool want_integer = (caller_flags & kContextInteger) == kContextInteger;
        const bool want_control = (caller_flags & kContextControl) == kContextControl;
        auto context_status = [](sched::ThreadContextResult result) -> u64
        {
            if (result == sched::ThreadContextResult::Success)
                return kStatusSuccess;
            if (result == sched::ThreadContextResult::NotFound || result == sched::ThreadContextResult::AlreadyDead)
            {
                return kStatusInvalidHandle;
            }
            return kStatusInvalidParameter;
        };

        if (num == SYS_THREAD_GET_CONTEXT)
        {
            arch::TrapFrame task_frame{};
            const auto result = sched::SchedReadUserTrapFrameByTid(target_tid, &task_frame);
            if (result != sched::ThreadContextResult::Success)
            {
                frame->rax = context_status(result);
                return;
            }
            Win32Context ctx;
            __builtin_memset(&ctx, 0, sizeof(ctx));
            ctx.ContextFlags = caller_flags;
            if (want_integer)
            {
                ctx.Rax = task_frame.rax;
                ctx.Rcx = task_frame.rcx;
                ctx.Rdx = task_frame.rdx;
                ctx.Rbx = task_frame.rbx;
                ctx.Rbp = task_frame.rbp;
                ctx.Rsi = task_frame.rsi;
                ctx.Rdi = task_frame.rdi;
                ctx.R8 = task_frame.r8;
                ctx.R9 = task_frame.r9;
                ctx.R10 = task_frame.r10;
                ctx.R11 = task_frame.r11;
                ctx.R12 = task_frame.r12;
                ctx.R13 = task_frame.r13;
                ctx.R14 = task_frame.r14;
                ctx.R15 = task_frame.r15;
            }
            if (want_control)
            {
                ctx.Rip = task_frame.rip;
                ctx.Rsp = task_frame.rsp;
                ctx.EFlags = static_cast<u32>(task_frame.rflags);
                ctx.SegCs = static_cast<u16>(task_frame.cs);
                ctx.SegSs = static_cast<u16>(task_frame.ss);
            }
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_ctx_va), &ctx, sizeof(ctx)))
            {
                frame->rax = kStatusAccessViolation;
                return;
            }
            frame->rax = kStatusSuccess;
            return;
        }

        // SYS_THREAD_SET_CONTEXT
        Win32Context ctx;
        if (!mm::CopyFromUser(&ctx, reinterpret_cast<const void*>(user_ctx_va), sizeof(ctx)))
        {
            frame->rax = kStatusAccessViolation;
            return;
        }
        arch::TrapFrame task_frame{};
        auto result = sched::SchedReadUserTrapFrameByTid(target_tid, &task_frame);
        if (result != sched::ThreadContextResult::Success)
        {
            frame->rax = context_status(result);
            return;
        }
        const bool target_is_compat = (task_frame.cs == 0x3B);
        if (want_control)
        {
            if (!mm::IsUserAddressRangeForMode(ctx.Rip, 1, target_is_compat) ||
                !mm::IsUserAddressRangeForMode(ctx.Rsp, 1, target_is_compat))
            {
                frame->rax = kStatusInvalidParameter;
                return;
            }
            if (ThreadStartCfgDenied(target_owner, ctx.Rip))
            {
                frame->rax = kStatusAccessDenied;
                return;
            }
        }
        if (want_integer)
        {
            const u64 gpr_mask = target_is_compat ? 0xFFFFFFFFULL : ~0ULL;
            task_frame.rax = ctx.Rax & gpr_mask;
            task_frame.rcx = ctx.Rcx & gpr_mask;
            task_frame.rdx = ctx.Rdx & gpr_mask;
            task_frame.rbx = ctx.Rbx & gpr_mask;
            task_frame.rbp = ctx.Rbp & gpr_mask;
            task_frame.rsi = ctx.Rsi & gpr_mask;
            task_frame.rdi = ctx.Rdi & gpr_mask;
            task_frame.r8 = target_is_compat ? 0 : ctx.R8;
            task_frame.r9 = target_is_compat ? 0 : ctx.R9;
            task_frame.r10 = target_is_compat ? 0 : ctx.R10;
            task_frame.r11 = target_is_compat ? 0 : ctx.R11;
            task_frame.r12 = target_is_compat ? 0 : ctx.R12;
            task_frame.r13 = target_is_compat ? 0 : ctx.R13;
            task_frame.r14 = target_is_compat ? 0 : ctx.R14;
            task_frame.r15 = target_is_compat ? 0 : ctx.R15;
        }
        if (want_control)
        {
            task_frame.rip = ctx.Rip;
            task_frame.rsp = ctx.Rsp;
            // RFLAGS: the shared ring-3 allow-list (arch/x86_64/
            // user_rflags.h). The caller's arithmetic flags, DF and
            // RF survive; IF and reserved bit 1 are forced; IOPL,
            // NT, TF, VM, AC and ID are cleared. A clear-list here
            // used to pass VM, AC and ID through to iretq.
            task_frame.rflags = arch::SanitizeUserRflags(static_cast<u64>(ctx.EFlags));
            // Force ring-3 selectors matching the target's execution mode so a
            // caller cannot pass kernel selectors (ring 0) or promote a compat
            // 32-bit thread (0x3B/0x43) into 64-bit long mode (0x2B/0x33).
            task_frame.cs = target_is_compat ? 0x3BULL : 0x2BULL;
            task_frame.ss = target_is_compat ? 0x43ULL : 0x33ULL;
        }
        result = sched::SchedWriteUserTrapFrameByTid(target_tid, &task_frame);
        frame->rax = context_status(result);
        return;
    }

    case SYS_NT_INVOKE:
    {
        // Forward to the NT→Linux translator. The handler reads
        // frame->rdi for the NT number + frame->rsi..r9 for NT-
        // ABI arguments; its return value is the final NTSTATUS
        // that goes back to the caller.
        const auto t = subsystems::translation::NtTranslateToLinux(frame);
        frame->rax = static_cast<u64>(t.rv);
        return;
    }

    case SYS_DEBUG_PRINT:
    {
        // rdi = user ptr to NUL-terminated ASCII string. Cap-gated
        // on kCapSerialConsole (same gate as SYS_WRITE fd=1).
        // Unknown caller / no cap → silent -1 on the first call,
        // then rate-limited denial log like SYS_WRITE.
        Process* proc = CurrentProcess();
        if (proc == nullptr || !ProcessHasCap(proc, kCapSerialConsole))
        {
            const u64 pid = (proc != nullptr) ? proc->pid : 0;
            const u64 denial_index = RecordSandboxDenial(kCapSerialConsole);
            if (proc != nullptr && ShouldLogDenial(denial_index))
            {
                arch::SerialWrite("[sys] denied syscall=SYS_DEBUG_PRINT pid=");
                arch::SerialWriteHex(pid);
                arch::SerialWrite(" cap=");
                arch::SerialWrite(CapName(kCapSerialConsole));
                arch::SerialWrite("\n");
            }
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Bounce buffer on kernel stack, +1 for the hard terminator.
        // This diagnostic ABI is intentionally truncating: we copy at
        // most kSyscallDebugPrintMax bytes and append a kernel NUL, but
        // we do not require the page after a short user string to be
        // mapped just because the ceiling is larger than the string.
        char kbuf[kSyscallDebugPrintMax + 1];
        const auto copy = mm::CopyUserCStringTruncating(kbuf, sizeof(kbuf), reinterpret_cast<const void*>(frame->rdi));
        if (copy.status == mm::UserStringCopyStatus::BadArgument || copy.status == mm::UserStringCopyStatus::Fault)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        arch::SerialWrite("[odbg] ");
        arch::SerialWrite(kbuf);
        // Append newline if the user string didn't end with one — a
        // Win32 OutputDebugString call is one "event" so the serial
        // log should show one line per call.
        u64 len = 0;
        while (len < kSyscallDebugPrintMax && kbuf[len] != '\0')
            ++len;
        if (len == 0 || kbuf[len - 1] != '\n')
            arch::SerialWrite("\n");

        frame->rax = 0;
        return;
    }

    case SYS_MEM_STATUS:
    {
        // rdi = user pointer to a Win32 MEMORYSTATUSEX struct (64
        // bytes). Layout (offsets in bytes):
        //   0x00 DWORD dwLength            — caller-set (must be 64)
        //   0x04 DWORD dwMemoryLoad        — 0..100
        //   0x08 ULONGLONG ullTotalPhys
        //   0x10 ULONGLONG ullAvailPhys
        //   0x18 ULONGLONG ullTotalPageFile
        //   0x20 ULONGLONG ullAvailPageFile
        //   0x28 ULONGLONG ullTotalVirtual
        //   0x30 ULONGLONG ullAvailVirtual
        //   0x38 ULONGLONG ullAvailExtendedVirtual
        struct __attribute__((packed)) MemoryStatusEx
        {
            u32 dwLength;
            u32 dwMemoryLoad;
            u64 ullTotalPhys;
            u64 ullAvailPhys;
            u64 ullTotalPageFile;
            u64 ullAvailPageFile;
            u64 ullTotalVirtual;
            u64 ullAvailVirtual;
            u64 ullAvailExtendedVirtual;
        };
        static_assert(sizeof(MemoryStatusEx) == 64, "MEMORYSTATUSEX must be 64 bytes");

        // Validate dwLength field before filling — Win32 contract
        // says the caller sets dwLength = sizeof(MEMORYSTATUSEX) as
        // a version discriminator. We refuse other sizes so a
        // miscompiled caller gets a deterministic error rather than
        // a partially-populated struct.
        u32 user_len = 0;
        if (!mm::CopyFromUser(&user_len, reinterpret_cast<const void*>(frame->rdi), sizeof(user_len)))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        if (user_len != sizeof(MemoryStatusEx))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        MemoryStatusEx st;
        // Freestanding kernel: no memset, no implicit zero-init via = {}.
        // Byte-loop clear via a volatile write so the optimizer won't
        // convert this back into memset.
        for (u64 i = 0; i < sizeof(st); ++i)
            reinterpret_cast<volatile u8*>(&st)[i] = 0;
        st.dwLength = sizeof(MemoryStatusEx);
        const u64 total_pages = mm::TotalFrames();
        const u64 free_pages = mm::FreeFramesCount();
        const u64 used_pages = (total_pages >= free_pages) ? (total_pages - free_pages) : 0;
        st.ullTotalPhys = total_pages * mm::kPageSize;
        st.ullAvailPhys = free_pages * mm::kPageSize;
        // No pagefile — report same totals (Win32 convention when
        // there's no backing file: total == phys, avail == phys).
        st.ullTotalPageFile = st.ullTotalPhys;
        st.ullAvailPageFile = st.ullAvailPhys;
        // User-virtual range is the canonical lower half (first
        // 128 TiB). Avail is a synthetic figure: total minus the
        // sum of the caller's mapped user regions.
        constexpr u64 kUserVirtualBytes = 1ULL << 47; // 128 TiB
        st.ullTotalVirtual = kUserVirtualBytes;
        u64 mapped_bytes = 0;
        Process* proc = CurrentProcess();
        if (proc != nullptr && proc->as != nullptr)
        {
            mapped_bytes = static_cast<u64>(mm::AddressSpaceUserPageCount(proc->as)) * mm::kPageSize;
        }
        st.ullAvailVirtual = (kUserVirtualBytes >= mapped_bytes) ? (kUserVirtualBytes - mapped_bytes) : 0;
        st.ullAvailExtendedVirtual = 0;
        // Memory load = used/total * 100. Guard against divide-by-zero.
        st.dwMemoryLoad = (total_pages == 0) ? 0 : static_cast<u32>((used_pages * 100) / total_pages);

        if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rdi), &st, sizeof(st)))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        frame->rax = 0;
        return;
    }

    case SYS_SYSTEM_INFO:
    {
        // rdi = user pointer to SYSTEM_INFO (48 bytes).
        struct __attribute__((packed)) SystemInfo
        {
            u16 wProcessorArchitecture;
            u16 wReserved;
            u32 dwPageSize;
            u64 lpMinimumApplicationAddress;
            u64 lpMaximumApplicationAddress;
            u64 dwActiveProcessorMask;
            u32 dwNumberOfProcessors;
            u32 dwProcessorType;
            u32 dwAllocationGranularity;
            u16 wProcessorLevel;
            u16 wProcessorRevision;
        };
        static_assert(sizeof(SystemInfo) == 48, "SYSTEM_INFO must be 48 bytes");

        SystemInfo si;
        for (u64 i = 0; i < sizeof(si); ++i)
            reinterpret_cast<volatile u8*>(&si)[i] = 0;
        si.wProcessorArchitecture = 9; // AMD64
        si.dwPageSize = 4096;
        si.lpMinimumApplicationAddress = 0x10000ULL;
        si.lpMaximumApplicationAddress = 0x7FFFFFFE0000ULL;
        si.dwActiveProcessorMask = 1;
        si.dwNumberOfProcessors = 1;
        si.dwProcessorType = 8664; // PROCESSOR_AMD_X8664
        si.dwAllocationGranularity = 0x10000;
        si.wProcessorLevel = 6;
        si.wProcessorRevision = 0;

        if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rdi), &si, sizeof(si)))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        frame->rax = 0;
        return;
    }

    case SYS_DEBUG_PRINTW:
    {
        // rdi = user ptr to NUL-terminated UTF-16LE string. Cap
        // gate mirrors SYS_DEBUG_PRINT.
        Process* proc = CurrentProcess();
        if (proc == nullptr || !ProcessHasCap(proc, kCapSerialConsole))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Read up to kSyscallDebugPrintMax wide-chars (2 bytes each)
        // with the same truncating/page-boundary semantics as
        // SYS_DEBUG_PRINT.
        u16 wbuf[kSyscallDebugPrintMax + 1];
        const auto copy =
            mm::CopyUserString16Truncating(wbuf, kSyscallDebugPrintMax + 1, reinterpret_cast<const void*>(frame->rdi));
        if (copy.status == mm::UserStringCopyStatus::BadArgument || copy.status == mm::UserStringCopyStatus::Fault)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Strip to ASCII — non-ASCII → '?'. Single-pass, stops at
        // first NUL wide-char.
        char abuf[kSyscallDebugPrintMax + 1];
        u64 n = 0;
        for (; n < kSyscallDebugPrintMax; ++n)
        {
            const u16 w = wbuf[n];
            if (w == 0)
                break;
            abuf[n] = (w < 0x80) ? static_cast<char>(w) : '?';
        }
        abuf[n] = '\0';

        arch::SerialWrite("[odbgw] ");
        arch::SerialWrite(abuf);
        if (n == 0 || abuf[n - 1] != '\n')
            arch::SerialWrite("\n");

        frame->rax = 0;
        return;
    }

    case SYS_SEM_CREATE:
        subsystems::win32::DoSemCreate(frame);
        return;
    case SYS_SEM_RELEASE:
        subsystems::win32::DoSemRelease(frame);
        return;
    case SYS_SEM_WAIT:
        subsystems::win32::DoSemWait(frame);
        return;

    case SYS_THREAD_EXIT_CODE:
    {
        // Invalid or foreign handles must remain distinguishable from
        // a valid running thread. The user-mode kernel32 wrapper maps
        // this negative return to BOOL FALSE; valid slots contain either
        // STILL_ACTIVE or the recorded exit code.
        const u64 handle = frame->rdi;
        Process* proc = CurrentProcess();
        if (proc == nullptr || handle < Process::kWin32ThreadBase ||
            handle >= Process::kWin32ThreadBase + Process::kWin32ThreadCap)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        // Spectre v1 nospec — see LookupThreadHandleTid for the rationale.
        const u64 slot = util::MaskedIndex(handle - Process::kWin32ThreadBase, Process::kWin32ThreadCap);
        u32 exit_code = 0;
        if (!ReadLocalThreadState(proc, slot, &exit_code, nullptr))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        frame->rax = static_cast<u64>(exit_code);
        return;
    }

    case SYS_THREAD_WAIT:
        subsystems::win32::DoThreadWait(frame);
        return;

    case SYS_WAIT_MULTI:
    {
        // rdi = count, rsi = user handle array, rdx = wait_all,
        // r10 = timeout_ms. v0 polls + yields.
        const u64 count = frame->rdi;
        const u64 user_handles_va = frame->rsi;
        const u64 wait_all = frame->rdx;
        // Win32 WaitForMultipleObjects' timeout is u32 (DWORD); the
        // sibling SYS_THREAD_WAIT already masks frame->rsi to 32 bits
        // for the same reason. Without the mask, a caller passing
        // u64-max would slip past the `== kInfinite` check and the
        // downstream `(timeout_ms + 9) / 10` would wrap u64 to a tiny
        // value, producing an immediate timeout instead of an infinite
        // wait.
        const u64 timeout_ms = frame->r10 & 0xFFFFFFFFu;

        if (count == 0 || count > kSyscallWaitMultiMax)
        {
            frame->rax = static_cast<u64>(-1); // WAIT_FAILED
            return;
        }

        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        u64 handles[kSyscallWaitMultiMax];
        for (u64 i = 0; i < kSyscallWaitMultiMax; ++i)
            handles[i] = 0;
        const u64 user_handle_width = proc->user_is_pe32 ? sizeof(u32) : sizeof(u64);
        for (u64 i = 0; i < count; ++i)
        {
            const u64 byte_offset = i * user_handle_width;
            if (user_handles_va > ~0ULL - byte_offset ||
                ProcessCopyUserAbiWordFrom(proc, reinterpret_cast<const void*>(user_handles_va + byte_offset),
                                           &handles[i]) != UserAbiWordStatus::Ok)
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
        }

        // A process exit can be arbitrarily far off, so such waits sleep a
        // tick per poll instead of yield-spinning.
        bool waits_on_process = false;
        for (u64 i = 0; i < count; ++i)
            waits_on_process = waits_on_process || IsWin32ProcessHandle(handles[i]);

        // Poll-and-yield loop. Budget: kMaxIterations iterations of
        // SchedYield for infinite waits, or deadline_ticks for timed
        // waits. 10 ms per tick means a 100-ms wait is ~10 iters.
        constexpr u64 kInfinite = 0xFFFFFFFFULL;
        const u64 now_ticks = sched::SchedNowTicks();
        const u64 deadline = (timeout_ms == kInfinite) ? u64(-1) : now_ticks + ((timeout_ms + 9) / 10); // 10 ms/tick

        for (;;)
        {
            // Poll each handle's signaled state. Supported handle
            // families:
            //   * Events (0x300..): query Process.win32_events[slot].signaled
            //   * Mutexes (0x200..): try a non-blocking acquire
            //   * Threads (0x400..): signaled iff the task is Dead
            //   * Processes (0x700 tag): signaled once exited; a closed or
            //     stale process handle fails the whole wait
            //   * Anything else: never signaled → contributes FALSE
            u64 signaled_count = 0;
            u64 first_signaled = u64(-1);
            for (u64 i = 0; i < count; ++i)
            {
                const u64 h = handles[i];
                bool sig = false;
                if (proc != nullptr)
                {
                    ipc::Handle ipc_h = ipc::kHandleInvalid;
                    if (ipc::HandleDecodeTagged(h, Process::kWin32EventBase, &ipc_h))
                    {
                        // Look up the KEvent through the unified
                        // handle table and peek at signaled state.
                        // Auto-reset: clear only when we're ACTUALLY
                        // going to wake (handled in the consume
                        // pass below, after the whole wait is known
                        // to be satisfied).
                        ipc::KObject* obj = ipc::HandleTableLookupRef(proc->kobj_handles, ipc_h,
                                                                      ipc::KObjectType::Event, ipc::kHandleRightWait);
                        if (obj != nullptr)
                        {
                            auto* e = reinterpret_cast<ipc::KEvent*>(obj);
                            if (ipc::KEventIsSignaled(e))
                                sig = true;
                            ipc::KObjectRelease(obj);
                        }
                    }
                    else if (h >= Process::kWin32ThreadBase && h < Process::kWin32ThreadBase + Process::kWin32ThreadCap)
                    {
                        // Use the durable completion row instead of
                        // resolving scheduler state during the wait.
                        // Spectre v1 nospec — see LookupThreadHandleTid.
                        const u64 slot = util::MaskedIndex(h - Process::kWin32ThreadBase, Process::kWin32ThreadCap);
                        bool exited = false;
                        if (ReadLocalThreadState(proc, slot, nullptr, &exited) && exited)
                            sig = true;
                    }
                    else if (ipc::HandleDecodeTagged(h, Process::kWin32SemaphoreBase, &ipc_h))
                    {
                        // Semaphores are signaled iff count > 0.
                        // Wait-all via poll doesn't consume the
                        // count — a fully race-free multi-wait is
                        // a future slice. Look up via the unified
                        // handle table.
                        ipc::KObject* obj = ipc::HandleTableLookupRef(
                            proc->kobj_handles, ipc_h, ipc::KObjectType::Semaphore, ipc::kHandleRightWait);
                        if (obj != nullptr)
                        {
                            auto* s = reinterpret_cast<ipc::KSemaphore*>(obj);
                            if (ipc::KSemaphoreCount(s) > 0)
                                sig = true;
                            ipc::KObjectRelease(obj);
                        }
                    }
                    else if (IsWin32ProcessHandle(h))
                    {
                        // debug-access: not-required (a wait learns only whether
                        // the process has exited, which is SYNCHRONIZE; the handle
                        // came from spawn or the kCapDebug-gated SYS_PROCESS_OPEN)
                        ScopedProcessRef target(ProcessLookupWin32ProcessHandleRetained(proc, h));
                        if (target.Get() == nullptr)
                        {
                            frame->rax = static_cast<u64>(-1);
                            return;
                        }
                        sig = ProcessExitTimeSnapshot(target.Get()) != 0;
                    }
                    // Mutex handles: v0 doesn't try-acquire here —
                    // would need to thread the owner through. Skip
                    // for now; callers wait on events + threads
                    // (the common pattern).
                }
                if (sig)
                {
                    ++signaled_count;
                    if (first_signaled == u64(-1))
                        first_signaled = i;
                }
            }

            const bool satisfied = (wait_all != 0) ? (signaled_count == count) : (signaled_count > 0);
            if (satisfied)
            {
                // Auto-reset events we're waking on: clear the
                // signal. For wait-any, only the winning handle;
                // for wait-all, every auto-reset event in the set.
                // Manual-reset events stay signaled (Win32 contract)
                // — `KEventClearAutoReset` is a no-op on those.
                if (proc != nullptr)
                {
                    for (u64 i = 0; i < count; ++i)
                    {
                        const u64 h = handles[i];
                        ipc::Handle ipc_h = ipc::kHandleInvalid;
                        if (!ipc::HandleDecodeTagged(h, Process::kWin32EventBase, &ipc_h))
                            continue;
                        if (wait_all == 0 && i != first_signaled)
                            continue;
                        ipc::KObject* obj = ipc::HandleTableLookupRef(proc->kobj_handles, ipc_h,
                                                                      ipc::KObjectType::Event, ipc::kHandleRightWait);
                        if (obj != nullptr)
                        {
                            auto* e = reinterpret_cast<ipc::KEvent*>(obj);
                            ipc::KEventClearAutoReset(e);
                            ipc::KObjectRelease(obj);
                        }
                    }
                }
                frame->rax = (wait_all != 0) ? 0 : first_signaled; // WAIT_OBJECT_0 + i
                return;
            }

            // Check deadline.
            if (timeout_ms != kInfinite && sched::SchedNowTicks() >= deadline)
            {
                frame->rax = 0x102; // WAIT_TIMEOUT
                return;
            }

            // A killed waiter must unwind; an infinite wait never would.
            if (sched::SchedCurrentTaskKillPending())
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }

            // Give up a slice. SchedYield if no timeout pressure;
            // SchedSleepTicks(1) for a timed wait so we don't
            // re-enter the loop faster than the timer tick.
            if (timeout_ms == kInfinite && !waits_on_process)
                sched::SchedYield();
            else
                sched::SchedSleepTicks(1);
        }
    }

    case SYS_SLEEP_MS:
    {
        // rdi = ms. ms == 0 -> equivalent to SchedYield. Otherwise
        // convert to ticks and call SchedSleepTicks. Caller wakes
        // when the timer has advanced past the deadline; spurious
        // early wakes are not a thing in v0.
        //
        // Win32 Sleep contract: "at least N ms, never less". The
        // 100 Hz tick is 10 ms wide, and the request lands at an
        // arbitrary point inside the current tick — so an N-tick
        // sleep can fire as soon as (N - 1) full ticks have elapsed
        // in wall time. Round-up alone (`(ms + 9) / 10`) therefore
        // undershoots for any ms that's already an exact multiple
        // of the tick (Sleep(50) → 5 ticks → wakes in [40, 50) ms).
        // Add one extra tick to absorb the partial first tick and
        // make the bound "at least ms" hold for every input.
        const u64 ms = frame->rdi;
        if (ms == 0)
        {
            sched::SchedYield();
        }
        else
        {
            constexpr u64 kMsPerTick = 10;
            const u64 ticks = (ms + (kMsPerTick - 1)) / kMsPerTick + 1;
            sched::SchedSleepTicks(ticks);
        }
        frame->rax = 0;
        return;
    }

    case SYS_READ:
    {
        // rdi = user pointer to NUL-terminated path.
        // rsi = user pointer to destination buffer.
        // rdx = buffer capacity in bytes.
        // Returns bytes copied on success, -1 on any failure.
        //
        // Same cap + jail composition as SYS_STAT: kCapFsRead is
        // gated centrally by `SyscallGate` (cap_table.def);
        // Process::root bounds what can be named. The leaf-node
        // check also rejects reading a directory — "read a dir
        // entry by entry" is a future getdents-style syscall.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        char kpath[kSyscallPathMax];
        if (!mm::CopyUserCString(kpath, sizeof(kpath), reinterpret_cast<const void*>(frame->rdi)).ok())
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        const fs::VfsNode vnode = fs::VfsResolveForProcess(proc, kpath, kSyscallPathMax);
        if (!fs::VfsNodeIsValid(vnode) ||
            (vnode.backend == fs::VfsBackend::RamVol && fs::routing::IsKernelPrivateRamVolPath(vnode.ramvol_path)))
        {
            arch::SerialWrite("[fs] read miss pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite(" path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = static_cast<u64>(-1);
            return;
        }
        if (!fs::VfsNodeIsFile(vnode))
        {
            arch::SerialWrite("[fs] read not-file pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite(" path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Clamp the copy to whichever is smaller: the caller's
        // buffer capacity or the file size. Short reads are normal
        // — the caller gets the actual bytes-written count back in
        // rax and handles partial reads.
        const u64 file_sz = fs::VfsNodeSize(vnode);
        const u64 cap_bytes = frame->rdx;
        const u64 to_copy = (file_sz < cap_bytes) ? file_sz : cap_bytes;
        if (to_copy == 0)
        {
            frame->rax = 0;
            return;
        }

        if (vnode.backend == fs::VfsBackend::Ramfs)
        {
            if (vnode.ramfs == nullptr || vnode.ramfs->file_bytes == nullptr ||
                !mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), vnode.ramfs->file_bytes, to_copy))
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
        }
        else
        {
            if (to_copy > 16ull * 1024ull * 1024ull)
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
            u8* ktmp = static_cast<u8*>(mm::KMalloc(to_copy));
            if (ktmp == nullptr)
            {
                frame->rax = static_cast<u64>(-1);
                return;
            }
            bool read_ok = false;
            if (vnode.backend == fs::VfsBackend::Fat32)
            {
                const fs::fat32::Volume* vol = fs::fat32::Fat32Volume(vnode.fat32_volume_idx);
                if (vol != nullptr)
                {
                    read_ok =
                        (fs::fat32::Fat32ReadFile(vol, &vnode.fat32_entry, ktmp, to_copy) == static_cast<i64>(to_copy));
                }
            }
            else if (vnode.backend == fs::VfsBackend::DuetFs)
            {
                const auto dev = fs::duetfs::DeviceForMountHandle(vnode.duetfs_block_handle);
                usize got = 0;
                if (dev.read != nullptr &&
                    fs::duetfs::duetfs_read_file(&dev, vnode.duetfs_node_id, 0, ktmp, static_cast<usize>(to_copy),
                                                 &got) == fs::duetfs::kStatusOk &&
                    got == to_copy)
                {
                    read_ok = true;
                }
            }
            else if (vnode.backend == fs::VfsBackend::RamVol)
            {
                read_ok = (!fs::routing::IsKernelPrivateRamVolPath(vnode.ramvol_path) &&
                           fs::RamVolRead(vnode.ramvol_path, 0, ktmp, to_copy) == static_cast<i64>(to_copy));
            }
            if (!read_ok || !mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), ktmp, to_copy))
            {
                mm::KFree(ktmp);
                frame->rax = static_cast<u64>(-1);
                return;
            }
            mm::KFree(ktmp);
        }

        arch::SerialWrite("[fs] read ok pid=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" path=\"");
        arch::SerialWrite(kpath);
        arch::SerialWrite("\" bytes=");
        arch::SerialWriteHex(to_copy);
        arch::SerialWrite("\n");
        frame->rax = to_copy;
        return;
    }

    case SYS_STAT:
    {
        // rdi = user pointer to NUL-terminated path.
        // rsi = user pointer to u64 output slot (receives file size).
        // Returns 0 on success, -1 on any failure.
        //
        // kCapFsRead is gated centrally by `SyscallGate`
        // (cap_table.def) — a process without the cap returns -1
        // from the gate before reaching this handler.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Bounce the user path onto the kernel stack. CopyUserCString
        // validates/probes via the active AS and requires an in-bounds
        // NUL terminator; namespace jail checks happen during lookup.
        char kpath[kSyscallPathMax];
        if (!mm::CopyUserCString(kpath, sizeof(kpath), reinterpret_cast<const void*>(frame->rdi)).ok())
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        const fs::VfsNode vnode = fs::VfsResolveForProcess(proc, kpath, kSyscallPathMax);
        if (!fs::VfsNodeIsValid(vnode) ||
            (vnode.backend == fs::VfsBackend::RamVol && fs::routing::IsKernelPrivateRamVolPath(vnode.ramvol_path)))
        {
            // Lookup miss. Could be: component not found, ".." hit
            // (jail-escape attempt), or a walk-through-file. All
            // surface as -1 to ring 3; the log line says which
            // process tried what, without leaking structure of
            // what exists vs. what's blocked.
            arch::SerialWrite("[fs] stat miss pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite(" path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = static_cast<u64>(-1);
            return;
        }

        // Hit. Write the file size back to the user's output slot.
        // Directories report size=0 — the existence alone is the
        // answer the caller needed.
        const u64 size = fs::VfsNodeIsFile(vnode) ? fs::VfsNodeSize(vnode) : 0;
        if (!mm::CopyToUser(reinterpret_cast<void*>(frame->rsi), &size, sizeof(size)))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }

        arch::SerialWrite("[fs] stat ok pid=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" path=\"");
        arch::SerialWrite(kpath);
        arch::SerialWrite("\" size=");
        arch::SerialWriteHex(size);
        arch::SerialWrite("\n");
        frame->rax = 0;
        return;
    }

    case SYS_SPAWN:
    {
        // rdi = user path pointer, rsi = path length.
        // Inherits caller's caps + namespace root — a sandboxed
        // process spawning a binary gets an equally-sandboxed
        // child. kCapFsRead is gated centrally by `SyscallGate`
        // (cap_table.def): the observable primitive is "the caller
        // named a file path"; without it, even the lookup is not
        // something the process is authorised to perform.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        CapSet child_caps = CapSetEmpty();
        CapSet child_ceiling = CapSetEmpty();
        CapSet spawn_authority = CapSetEmpty();
        const u64 required_caps = RequiredCapMask(SYS_SPAWN);
        if (!ProcessCaptureSpawnAuthority(proc, required_caps, &child_caps, &child_ceiling, &spawn_authority))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        // The child never exceeds the caller: frames clamp to the caller's AS
        // budget and ticks are the caller's REMAINING budget, so a sandboxed
        // process cannot lift its limits by spawning (see proc/spawn_budget.h).
        // GAP: per-AS budgets do not bound a spawn tree's aggregate frames/ticks - revisit when ResourceDomain charges frames and ticks
        u64 child_frame_budget = 0;
        u64 child_tick_budget = 0;
        if (!ProcessDeriveSpawnBudgets(proc, mm::kFrameBudgetTrusted, &child_frame_budget, &child_tick_budget))
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        char kpath[kSyscallPathMax];
        u64 plen = frame->rsi;
        if (plen >= kSyscallPathMax)
        {
            plen = kSyscallPathMax - 1;
        }
        if (plen == 0)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        if (!mm::CopyUserCString(kpath, plen + 1, reinterpret_cast<const void*>(frame->rdi)).ok())
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const fs::VfsNode vnode = fs::VfsResolveForProcess(proc, kpath, kSyscallPathMax);
        if (!fs::VfsNodeIsValid(vnode) || !fs::VfsNodeIsFile(vnode))
        {
            arch::SerialWrite("[sys] spawn miss pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite(" path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = static_cast<u64>(-1);
            return;
        }
        u64 child_pid = 0;
        auto inherit_root_prepare = [](Process* child, void* ctx) -> bool
        {
            const auto* parent = static_cast<const Process*>(ctx);
            return ProcessInheritRoot(child, parent);
        };
        if (vnode.backend == fs::VfsBackend::Ramfs && vnode.ramfs != nullptr)
        {
            // Inherit caps + root (including any custom VfsNode subtree root)
            // + trusted budgets.
            child_pid = SpawnElfFile(kpath, vnode.ramfs->file_bytes, vnode.ramfs->file_size, child_caps, proc->root,
                                     child_frame_budget, child_tick_budget, child_ceiling,
                                     ProcessHasCustomVfsRoot(proc) ? inherit_root_prepare : nullptr, proc);
        }
        else
        {
            const u64 elf_sz = fs::VfsNodeSize(vnode);
            if (elf_sz > 0 && elf_sz <= 16ull * 1024ull * 1024ull)
            {
                u8* elf_buf = static_cast<u8*>(mm::KMalloc(elf_sz));
                if (elf_buf != nullptr)
                {
                    bool loaded = false;
                    if (vnode.backend == fs::VfsBackend::Fat32)
                    {
                        const fs::fat32::Volume* vol = fs::fat32::Fat32Volume(vnode.fat32_volume_idx);
                        loaded = (vol != nullptr && fs::fat32::Fat32ReadFile(vol, &vnode.fat32_entry, elf_buf,
                                                                             elf_sz) == static_cast<i64>(elf_sz));
                    }
                    else if (vnode.backend == fs::VfsBackend::DuetFs)
                    {
                        const auto dev = fs::duetfs::DeviceForMountHandle(vnode.duetfs_block_handle);
                        usize got = 0;
                        loaded =
                            (dev.read != nullptr &&
                             fs::duetfs::duetfs_read_file(&dev, vnode.duetfs_node_id, 0, elf_buf,
                                                          static_cast<usize>(elf_sz), &got) == fs::duetfs::kStatusOk &&
                             got == elf_sz);
                    }
                    else if (vnode.backend == fs::VfsBackend::RamVol)
                    {
                        loaded = (!fs::routing::IsKernelPrivateRamVolPath(vnode.ramvol_path) &&
                                  fs::RamVolRead(vnode.ramvol_path, 0, elf_buf, elf_sz) == static_cast<i64>(elf_sz));
                    }
                    if (loaded)
                    {
                        child_pid = SpawnElfFile(kpath, elf_buf, elf_sz, child_caps, proc->root, child_frame_budget,
                                                 child_tick_budget, child_ceiling,
                                                 ProcessHasCustomVfsRoot(proc) ? inherit_root_prepare : nullptr, proc);
                    }
                    mm::KFree(elf_buf);
                }
            }
        }
        if (child_pid == 0)
        {
            arch::SerialWrite("[sys] spawn fail pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite(" path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = static_cast<u64>(-1);
            return;
        }
        arch::SerialWrite("[sys] spawn ok parent=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" child=");
        arch::SerialWriteHex(child_pid);
        arch::SerialWrite(" path=\"");
        arch::SerialWrite(kpath);
        arch::SerialWrite("\"\n");
        frame->rax = child_pid;
        return;
    }

    case SYS_DROPCAPS:
    {
        // rdi = bitmask of caps to remove. No cap check on this
        // syscall itself — anyone can voluntarily deprivilege.
        // Irreversible: the helper lowers the monotonic ceiling before
        // clearing durable and leased authority, so neither the broker
        // nor any syscall path can restore the bits.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u64 drop_mask = frame->rdi;
        const CapSet before = ProcessCapsDropMask(proc, drop_mask);
        const CapSet after = ProcessCapsSnapshot(proc);
        arch::SerialWrite("[sys] dropcaps pid=");
        arch::SerialWriteHex(proc->pid);
        arch::SerialWrite(" mask=");
        arch::SerialWriteHex(drop_mask);
        arch::SerialWrite("(");
        SerialWriteCapBits(drop_mask);
        arch::SerialWrite(") caps=");
        arch::SerialWriteHex(before.bits);
        arch::SerialWrite("(");
        SerialWriteCapBits(before.bits);
        arch::SerialWrite(")->");
        arch::SerialWriteHex(after.bits);
        arch::SerialWrite("(");
        SerialWriteCapBits(after.bits);
        arch::SerialWrite(")\n");
        frame->rax = 0;
        return;
    }

    // Windowing family — ring-3 bridge to the kernel compositor.
    case SYS_WIN_CREATE:
        subsystems::win32::DoWinCreate(frame);
        return;
    case SYS_WIN_DESTROY:
        subsystems::win32::DoWinDestroy(frame);
        return;
    case SYS_WIN_SHOW:
        subsystems::win32::DoWinShow(frame);
        return;
    case SYS_WIN_MSGBOX:
        subsystems::win32::DoWinMsgBox(frame);
        return;
    case SYS_WIN_PEEK_MSG:
        subsystems::win32::DoWinPeekMsg(frame);
        return;
    case SYS_WIN_GET_MSG:
        subsystems::win32::DoWinGetMsg(frame);
        return;
    case SYS_WIN_POST_MSG:
        subsystems::win32::DoWinPostMsg(frame);
        return;
    case SYS_GDI_FILL_RECT:
        subsystems::win32::DoGdiFillRect(frame);
        return;
    case SYS_GDI_TEXT_OUT:
        subsystems::win32::DoGdiTextOut(frame);
        return;
    case SYS_GDI_RECTANGLE:
        subsystems::win32::DoGdiRectangle(frame);
        return;
    case SYS_GDI_CLEAR:
        subsystems::win32::DoGdiClear(frame);
        return;
    case SYS_WIN_MOVE:
        subsystems::win32::DoWinMove(frame);
        return;
    case SYS_WIN_GET_RECT:
        subsystems::win32::DoWinGetRect(frame);
        return;
    case SYS_WIN_SET_TEXT:
        subsystems::win32::DoWinSetText(frame);
        return;
    case SYS_WIN_TIMER_SET:
        subsystems::win32::DoWinTimerSet(frame);
        return;
    case SYS_WIN_TIMER_KILL:
        subsystems::win32::DoWinTimerKill(frame);
        return;
    case SYS_GDI_LINE:
        subsystems::win32::DoGdiLine(frame);
        return;
    case SYS_GDI_ELLIPSE:
        subsystems::win32::DoGdiEllipse(frame);
        return;
    case SYS_GDI_SET_PIXEL:
        subsystems::win32::DoGdiSetPixel(frame);
        return;
    case SYS_WIN_GET_KEYSTATE:
        subsystems::win32::DoWinGetKeyState(frame);
        return;
    case SYS_WIN_GET_CURSOR:
        subsystems::win32::DoWinGetCursor(frame);
        return;
    case SYS_WIN_GET_MOUSE_DELTA:
        subsystems::win32::DoWinGetMouseDelta(frame);
        return;

    case SYS_STDIN_READ:
    {
        // rdi = user dst buffer, rsi = capacity. Blocks until at
        // least one byte is available; returns the byte count or
        // (u64)-1 on a bad parameter.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u64 user_dst = frame->rdi;
        const u64 cap = frame->rsi;
        if (user_dst == 0 || cap == 0)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const i64 rv = ProcessReadStdinBlocking(proc, reinterpret_cast<void*>(user_dst), cap);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_STDIN_PEEK:
    {
        // rdi = user dst buffer (0 = count-only), rsi = capacity.
        // Non-blocking: returns the buffered byte count without
        // consuming; optionally copies without advancing the tail.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const i64 rv = ProcessPeekStdin(proc, reinterpret_cast<void*>(frame->rdi), frame->rsi);
        frame->rax = static_cast<u64>(rv);
        return;
    }

    case SYS_DLL_BASE_BY_NAME:
    {
        // rdi = user pointer to ASCII name, rsi = name length.
        // Empty / zero-length name returns the EXE image base
        // (Win32 GetModuleHandleW(NULL) semantics).
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        const u64 user_name = frame->rdi;
        const u64 name_len = frame->rsi;
        if (name_len >= 64)
        {
            frame->rax = 0;
            return;
        }
        if (name_len == 0 || user_name == 0)
        {
            // Empty name → EXE base.
            frame->rax = ProcessFindDllBaseByName(proc, "");
            return;
        }
        char kname[64];
        if (!mm::CopyUserCString(kname, name_len + 1, reinterpret_cast<const void*>(user_name)).ok())
        {
            frame->rax = 0;
            return;
        }
        ScopedProcessRuntimeAccess runtime_access(proc);
        if (!runtime_access)
        {
            frame->rax = 0;
            return;
        }
        sched::MutexLock(&proc->dll_load_lock);
        const u64 base = ProcessFindDllBaseByName(proc, kname);
        sched::MutexUnlock(&proc->dll_load_lock);
        frame->rax = base;
        return;
    }

    case SYS_MODULE_BASE_BY_VA:
    {
        // rdi = absolute user VA. Returns the owning module's load
        // base (EXE or preloaded DLL), or 0 if no module matches.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        ScopedProcessRuntimeAccess runtime_access(proc);
        if (!runtime_access)
        {
            frame->rax = 0;
            return;
        }
        sched::MutexLock(&proc->dll_load_lock);
        const u64 base = ProcessFindModuleBaseByVa(proc, frame->rdi);
        sched::MutexUnlock(&proc->dll_load_lock);
        frame->rax = base;
        return;
    }

    case SYS_WAIT_ON_ADDRESS:
        ::duetos::subsystems::win32::DoWaitOnAddress(frame);
        return;

    case SYS_WAKE_BY_ADDRESS:
        ::duetos::subsystems::win32::DoWakeByAddress(frame);
        return;

    case SYS_VK_CALL:
        ::duetos::syscall::DoVkCall(frame);
        return;

    case SYS_RANDOM_BYTES:
    {
        // GS-01 (CWE-338): hand userland the kernel CSPRNG so bcrypt's
        // BCryptGenRandom (and any other guest) gets real entropy instead of
        // an in-DLL LCG on RDRAND-absent CPUs. Ungated — reading entropy is a
        // universally-available primitive (cf. getrandom(2)), so denying it
        // protects nothing a native process couldn't already do. The only
        // security obligation is to write solely into a buffer the caller
        // owns: validate [buf, len) lies in the user half before filling.
        constexpr u64 kRandomBytesMax = 1u << 20; // 1 MiB — bound per-call work
        const u64 user_buf = frame->rdi;
        u64 len = frame->rsi;
        if (user_buf == 0 || len == 0)
        {
            frame->rax = 0;
            return;
        }
        if (len > kRandomBytesMax)
            len = kRandomBytesMax;
        if (!mm::IsUserAddressRange(user_buf, len))
        {
            frame->rax = 0;
            return;
        }
        u8 bounce[256];
        u64 done = 0;
        while (done < len)
        {
            const u64 step = (len - done < sizeof(bounce)) ? (len - done) : sizeof(bounce);
            RandomFillBytes(bounce, step);
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_buf + done), bounce, step))
                break; // partial fill on a faulting buffer — report the short count
            done += step;
        }
        frame->rax = done;
        return;
    }

    case SYS_DLL_LOAD_FROM_PATH:
    {
        // Real LoadLibraryW from disk: look the name up under
        // `/lib/` in the calling process's namespace, hand the
        // bytes to DllLoad, register the resulting DllImage in the
        // process's image table, and return the base VA. Idempotent
        // — a second call with the same name returns the original
        // base.
        // kCapFsRead is enforced centrally by SyscallGate via the
        // cap_table.def row for this number — no in-handler check.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        const u64 user_name = frame->rdi;
        const u64 name_len = frame->rsi;
        constexpr u64 kMaxDllPathBuf = 128;
        if (user_name == 0 || name_len == 0 || name_len >= kMaxDllPathBuf)
        {
            frame->rax = 0;
            return;
        }
        char raw_path[kMaxDllPathBuf];
        if (!mm::CopyUserCString(raw_path, name_len + 1, reinterpret_cast<const void*>(user_name)).ok())
        {
            frame->rax = 0;
            return;
        }
        // Accept either a bare DLL filename ("customdll.dll") or a
        // normalized relative subpath ("MonoBleedingEdge/EmbedRuntime/mono-2.0-bdwgc.dll")
        // for side-by-side resolution on the process's origin volume.
        // Reject backslashes, colons, control chars, leading/trailing '/',
        // empty segments ("//"), and "." / ".." traversal components.
        bool has_subdir = false;
        u64 last_slash = 0;
        u64 seg_start = 0;
        u64 seg_len = 0;
        for (u64 i = 0; i < sizeof(raw_path) && raw_path[i] != '\0'; ++i)
        {
            const char c = raw_path[i];
            const u8 uc = static_cast<u8>(c);
            if (uc < 0x20u || uc == 0x7Fu || c == '\\' || c == ':')
            {
                frame->rax = 0;
                return;
            }
            if (c == '/')
            {
                const bool is_dot = (seg_len == 1 && raw_path[seg_start] == '.');
                const bool is_dotdot = (seg_len == 2 && raw_path[seg_start] == '.' && raw_path[seg_start + 1] == '.');
                if (seg_len == 0 || is_dot || is_dotdot)
                {
                    frame->rax = 0;
                    return;
                }
                has_subdir = true;
                last_slash = i;
                seg_start = i + 1;
                seg_len = 0;
            }
            else
            {
                ++seg_len;
            }
        }
        const bool leaf_is_dot = (seg_len == 1 && raw_path[seg_start] == '.');
        const bool leaf_is_dotdot = (seg_len == 2 && raw_path[seg_start] == '.' && raw_path[seg_start + 1] == '.');
        if (seg_len == 0 || leaf_is_dot || leaf_is_dotdot || seg_len >= 64)
        {
            frame->rax = 0;
            return;
        }
        char kname[64];
        for (u64 i = 0; i < seg_len; ++i)
            kname[i] = raw_path[seg_start + i];
        kname[seg_len] = '\0';

        // Runtime DLL loads mutate both the process address space and its
        // public DLL image table. Serialize the whole lookup/map/bind/publish
        // transaction against sibling LoadLibrary calls and process teardown.
        ScopedProcessRuntimeAccess runtime_access(proc);
        if (!runtime_access)
        {
            frame->rax = 0;
            return;
        }
        sched::MutexLock(&proc->dll_load_lock);
        DUETOS_DEFER(sched::MutexUnlock(&proc->dll_load_lock));
        const u64 caller_tid = sched::CurrentTaskId();
        const u64 active_batch_id = ProcessCurrentLoadBatchId(proc, caller_tid);

        // Idempotent: if the DLL is already in the process's image
        // table (matched by its EAT-stamped DLL name vs the
        // requested basename, both `.dll`-suffix-tolerant), return
        // the existing base. Mirrors Windows: a second
        // LoadLibrary("foo.dll") returns the same HMODULE.
        const u64 existing = ProcessFindDllBaseByName(proc, kname);
        if (existing != 0)
        {
            if (active_batch_id == 0)
                (void)ProcessAddRefOrPinDll(proc, existing, 0u, caller_tid);
            frame->rax = existing;
            return;
        }

        // API-set contracts (`api-ms-win-*` / `ext-ms-win-*`) name a
        // contract, not a file: no such DLL exists on Windows either,
        // and the loader is expected to rewrite the name to the host
        // DLL that actually exports the functions. The IMPORT binder
        // already does this via the same static table; until now the
        // RUNTIME LoadLibrary path did not, so a contract name fell
        // straight through to the ramfs lookup and missed.
        //
        // That divergence is not cosmetic: MSVC's UCRT builds its
        // internal thunk tables at startup by LoadLibrary-ing several
        // contracts (`-core-synch-`, `-core-fibers-`, ...). A miss
        // makes __vcrt_initialize fail, which makes
        // __scrt_initialize_crt fail, and the CRT then aborts with
        // __fastfail(FAST_FAIL_FATAL_APP_EXIT) before main() — so
        // every MSVC-linked binary died in startup for want of a name
        // rewrite the kernel already knew how to do.
        //
        // Resolution order matches Windows: the literal name wins if
        // something by that name is genuinely loaded, and only then
        // does the contract get rewritten to its host.
        if (!has_subdir)
        {
            const char* apiset_host = nullptr;
            if (duetos::loader::ApiSetResolveStatic(kname, &apiset_host) && apiset_host != nullptr)
            {
                const u64 host_base = ProcessFindDllBaseByName(proc, apiset_host);
                if (host_base != 0)
                {
                    // Windows returns the HOST module's handle for a
                    // contract, so a subsequent GetProcAddress on it
                    // resolves against the host's EAT. Matching that
                    // keeps the CRT's probe-then-GetProcAddress pattern
                    // working without a per-contract shim.
                    KLOG_DEBUG_S("dll-load", "api-set contract resolved", "host", apiset_host);
                    frame->rax = host_base;
                    return;
                }
            }
        }

        // Compose `/lib/<name>` and look it up in the trusted ramfs.
        // Nested relative subpaths stay strictly off `/lib/` (flat
        // leaf-only) and resolve only on the process's SxS origin volume.
        char kpath[80];
        kpath[0] = '\0';
        const fs::RamfsNode* n = nullptr;
        if (!has_subdir)
        {
            auto lookup_lib = [&](const char* leaf_name) -> const fs::RamfsNode*
            {
                kpath[0] = '/';
                kpath[1] = 'l';
                kpath[2] = 'i';
                kpath[3] = 'b';
                kpath[4] = '/';
                u64 p = 5;
                for (u64 i = 0; leaf_name[i] != '\0' && p < sizeof(kpath) - 1; ++i, ++p)
                {
                    kpath[p] = leaf_name[i];
                }
                kpath[p] = '\0';
                return fs::VfsLookup(proc->root, kpath, sizeof(kpath));
            };
            auto is_valid_lib_file = [](const fs::RamfsNode* node) -> bool
            {
                return node != nullptr && node->type == fs::RamfsNodeType::kFile && node->file_bytes != nullptr &&
                       node->file_size != 0;
            };
            n = lookup_lib(kname);
            if (!is_valid_lib_file(n))
            {
                // Ramfs `/lib/` entries are stored lowercase with `.dll` (e.g.
                // `d3dcompiler_47.dll`, `shcore.dll`), while Win32 callers pass
                // mixed-case or suffix-less names (`D3DCompiler_47.dll`, `Shcore`).
                char lower_leaf[72];
                u64 li = 0;
                bool has_dot = false;
                for (; kname[li] != '\0' && li + 5 < sizeof(lower_leaf); ++li)
                {
                    const char ch = kname[li];
                    if (ch == '.')
                        has_dot = true;
                    lower_leaf[li] = (ch >= 'A' && ch <= 'Z') ? static_cast<char>(ch + ('a' - 'A')) : ch;
                }
                if (!has_dot && li + 4 < sizeof(lower_leaf))
                {
                    lower_leaf[li++] = '.';
                    lower_leaf[li++] = 'd';
                    lower_leaf[li++] = 'l';
                    lower_leaf[li++] = 'l';
                }
                lower_leaf[li] = '\0';
                n = lookup_lib(lower_leaf);
            }
            if (!is_valid_lib_file(n))
            {
                const char* canon = core::CanonicalizeDllAlias(kname);
                if (canon != nullptr && canon != kname)
                {
                    n = lookup_lib(canon);
                }
            }
        }
        if (n == nullptr || n->type != fs::RamfsNodeType::kFile || n->file_bytes == nullptr || n->file_size == 0)
        {
            // Side-by-side: a DLL shipped beside the process's own
            // .exe (or in a safe normalized subdirectory beneath it).
            // Same resolver, same security gate, and the SAME search
            // directory the import binder used at spawn time
            // (`Process::sxs_dir`) — a bind-time / run-time divergence
            // here is exactly the bug class that has bitten this loader
            // twice already.
            if (proc->sxs_dir[0] != '\0')
            {
                ::duetos::loader::SxsSource exe_src{};
                exe_src.volume = proc->sxs_volume;
                exe_src.valid = true;
                u64 di = 0;
                for (; proc->sxs_dir[di] != '\0' && di + 1 < sizeof(exe_src.dir); ++di)
                    exe_src.dir[di] = proc->sxs_dir[di];
                exe_src.dir[di] = '\0';
                // A-S13: bind this runtime load to the host's Exploit Guard
                // rule, keyed on the identity recorded at spawn (not the
                // display label in proc->name).
                exe_src.host_image = proc->exploit_guard_host;
                exe_src.host_sha256 = proc->exploit_guard_host_sha256_valid ? proc->exploit_guard_host_sha256 : nullptr;

                ::duetos::loader::SxsSource src = exe_src;
                bool subdir_in_src = false;
                if (has_subdir)
                {
                    u64 dst_i = di;
                    const bool need_sep = (dst_i > 0 && src.dir[dst_i - 1] != '/');
                    const u64 rel_dir_len = last_slash + 1;
                    if (dst_i + (need_sep ? 1u : 0u) + rel_dir_len < sizeof(src.dir))
                    {
                        if (need_sep)
                            src.dir[dst_i++] = '/';
                        for (u64 j = 0; j < rel_dir_len; ++j)
                            src.dir[dst_i++] = raw_path[j];
                        src.dir[dst_i] = '\0';
                        subdir_in_src = true;
                    }
                }

                auto* staged = static_cast<DllImage*>(mm::KMalloc(sizeof(DllImage) * Process::kDllImageCap));
                if (staged == nullptr)
                {
                    frame->rax = 0;
                    return;
                }
                DUETOS_DEFER(mm::KFree(staged));
                for (u64 i = 0; i < Process::kDllImageCap; ++i)
                    staged[i] = DllImage{};

                u64 first_new_image = 0;
                {
                    sync::SpinLockGuard dll_guard(proc->dll_image_lock);
                    first_new_image = proc->dll_image_count;
                    if (first_new_image > Process::kDllImageCap)
                        first_new_image = Process::kDllImageCap;
                    for (u64 i = 0; i < first_new_image; ++i)
                        staged[i] = proc->dll_images[i];
                }
                u64 staged_count = first_new_image;
                const ::duetos::loader::DllSet set{staged, &staged_count, Process::kDllImageCap};
                const u64 base = (!has_subdir || subdir_in_src)
                                     ? ::duetos::loader::SxsLoadNamed(src, kname, proc->as, set)
                                     : ::duetos::loader::SxsLoadNamed(exe_src, raw_path, proc->as, set);
                if (base != 0)
                {
                    const DllImage* root_image = nullptr;
                    for (u64 i = first_new_image; i < staged_count; ++i)
                    {
                        if (staged[i].base_va == base)
                        {
                            root_image = &staged[i];
                            break;
                        }
                    }
                    bool imports_ok = root_image != nullptr;
                    if (root_image != nullptr)
                    {
                        (void)::duetos::loader::SxsResolveImports(src, root_image->file, root_image->file_len, proc->as,
                                                                  set, 1);
                        if (has_subdir && subdir_in_src)
                        {
                            const u64 after_sub = staged_count;
                            for (u64 i = first_new_image; i < after_sub; ++i)
                            {
                                (void)::duetos::loader::SxsResolveImports(exe_src, staged[i].file, staged[i].file_len,
                                                                          proc->as, set, 1);
                            }
                        }
                        for (u64 i = first_new_image; i < staged_count; ++i)
                        {
                            const DllImage& image = staged[i];
                            if (!PeResolveImportsForLoadedImage(image.file, image.file_len, proc->as, image.base_va,
                                                                staged, staged_count))
                            {
                                imports_ok = false;
                                break;
                            }
                        }
                        if (imports_ok)
                        {
                            for (u64 i = first_new_image; i < staged_count; ++i)
                            {
                                if (!PeSetupRuntimeDllTls(proc, staged[i]))
                                {
                                    imports_ok = false;
                                    break;
                                }
                            }
                        }
                    }
                    if (!imports_ok)
                    {
                        {
                            sync::SpinLockGuard dll_guard(proc->dll_image_lock);
                            proc->dll_image_count = first_new_image;
                        }
                        for (u64 i = staged_count; i > first_new_image; --i)
                        {
                            DllImage& bad = staged[i - 1];
                            if (bad.has_static_tls)
                                PeRollbackRuntimeDllTls(proc, bad);
                            (void)DllUnload(proc->as, bad);
                        }
                        arch::SerialWrite("[dll-load] side-by-side import bind FAIL name=\"");
                        arch::SerialWrite(has_subdir ? raw_path : kname);
                        arch::SerialWrite("\"\n");
                        frame->rax = 0;
                        return;
                    }
                    for (u64 i = first_new_image; i < staged_count; ++i)
                    {
                        staged[i].runtime_loaded = true;
                        staged[i].state =
                            (active_batch_id != 0) ? DllLifecycleState::PendingAttach : DllLifecycleState::Attached;
                        staged[i].load_batch_id = active_batch_id;
                        staged[i].owner_tid = (active_batch_id != 0) ? caller_tid : 0;
                        staged[i].ref_count = (active_batch_id != 0) ? 0u : 1u;
                        if (staged[i].has_static_tls)
                            staged[i].pinned = true;
                    }
                    // Publish all fully bound SxS rows atomically under
                    // proc->dll_image_lock so lock-only readers (such as
                    // seh_dispatch / ProcessFindModuleBaseByVa) never observe
                    // torn or unbound tentative entries.
                    bool published = false;
                    {
                        sync::SpinLockGuard dll_guard(proc->dll_image_lock);
                        if (proc->dll_image_count == first_new_image && staged_count <= Process::kDllImageCap)
                        {
                            for (u64 i = first_new_image; i < staged_count; ++i)
                            {
                                u32 id = proc->dll_next_module_id == 0 ? 1u : proc->dll_next_module_id;
                                u32 next = id + 1u;
                                if (next == 0)
                                    next = 1u;
                                proc->dll_next_module_id = next;
                                staged[i].module_id = id;
                                proc->dll_images[i] = staged[i];
                            }
                            proc->dll_image_count = staged_count;
                            published = true;
                        }
                    }
                    if (!published)
                    {
                        for (u64 i = staged_count; i > first_new_image; --i)
                        {
                            DllImage& bad = staged[i - 1];
                            if (bad.has_static_tls)
                                PeRollbackRuntimeDllTls(proc, bad);
                            (void)DllUnload(proc->as, bad);
                        }
                        frame->rax = 0;
                        return;
                    }
                    for (u64 i = first_new_image; i < staged_count; ++i)
                        (void)ProcessRecordDllDependencies(proc, staged[i].base_va);
                    if (active_batch_id != 0)
                        ProcessFinalizeBatchDependencyRefcounts(proc, active_batch_id, base);
                    arch::SerialWrite("[dll-load] OK (side-by-side) name=\"");
                    arch::SerialWrite(has_subdir ? raw_path : kname);
                    arch::SerialWrite("\" base=");
                    arch::SerialWriteHex(base);
                    arch::SerialWrite("\n");
                    frame->rax = base;
                    return;
                }
            }
            // An api-set contract that reached here is a DIFFERENT
            // failure from a missing file, and saying "miss path=..."
            // for it invites exactly the wrong fix. `api-ms-win-*`
            // and `ext-ms-win-*` names never exist on disk on Windows
            // either; the loader is supposed to rewrite them to a host
            // DLL, and the table above does that for every contract we
            // actually have a host for. Reaching this point means we
            // ship no implementation behind that contract.
            //
            // Returning 0 here is CORRECT, not a shortfall. A caller
            // probing a contract with LoadLibrary + GetProcAddress is
            // required to handle NULL — that is how the same binary
            // runs on a Windows build that predates the contract. A
            // real BattleBit.exe boot exercises exactly this: the MSVC
            // UCRT's exit path probes
            // `api-ms-win-appmodel-runtime-l1-1-2` for
            // `AppPolicyGetProcessTerminationMethod`, takes the NULL
            // branch, and calls plain `ExitProcess` — the documented
            // non-packaged-app path. Mapping such a contract onto a
            // host DLL that does not export its functions would turn
            // this clean, correct refusal into a confusing
            // "function missing from a DLL that claims to exist".
            const bool is_contract =
                !has_subdir && ((kname[0] == 'a' && kname[1] == 'p' && kname[2] == 'i' && kname[3] == '-' &&
                                 kname[4] == 'm' && kname[5] == 's' && kname[6] == '-') ||
                                (kname[0] == 'e' && kname[1] == 'x' && kname[2] == 't' && kname[3] == '-' &&
                                 kname[4] == 'm' && kname[5] == 's' && kname[6] == '-'));
            if (is_contract)
            {
                // No host ships behind this contract: the caller gets
                // NULL + ERROR_MOD_NOT_FOUND, exactly what Windows
                // returns for a contract its api-set schema does not
                // resolve. A host is added to the table above when a
                // PE is observed to REQUIRE a contract's functions
                // rather than probe for them.
                arch::SerialWrite("[dll-load] api-set contract has no host (returning NULL, as Windows does) name=\"");
                arch::SerialWrite(kname);
                arch::SerialWrite("\"\n");
            }
            else
            {
                arch::SerialWrite("[dll-load] miss path=\"");
                arch::SerialWrite(has_subdir ? raw_path : kpath);
                arch::SerialWrite("\"\n");
            }
            // LoadLibrary's documented failure contract is NULL with the
            // thread's last-error set. kernel32's LoadLibrary* returns
            // this syscall's 0 verbatim and GetLastError reads the Task
            // slot, so stamp ERROR_MOD_NOT_FOUND here; otherwise a caller
            // sees a stale (often ERROR_SUCCESS) code for a failed load.
            constexpr u32 kErrorModNotFound = 126;
            (void)sched::SetCurrentTaskWin32LastError(kErrorModNotFound);
            frame->rax = 0;
            return;
        }

        // Pick an ASLR delta avoiding overlap with already-loaded
        // DLLs in the process. Mirrors the same loop in spawn.cpp's
        // preload path. The check uses `dll_images[]` directly
        // because ProcessRegisterDllImage just appends to that
        // array.
        const u8* bytes = n->file_bytes;
        const u64 len = n->file_size;
        // A-S13: the /lib copy is bound by the host's Exploit Guard rule too,
        // as the same /LIB bytes are at spawn time; keyed on the identity
        // recorded at spawn (not the display label in proc->name).
        if (!::duetos::security::GuardAdmitDllImage({proc->exploit_guard_host, proc->exploit_guard_host_sha256_valid
                                                                                   ? proc->exploit_guard_host_sha256
                                                                                   : nullptr},
                                                    kpath, bytes, len))
        {
            arch::SerialWrite("[dll-load] exploit guard refused path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            constexpr u32 kErrorInvalidImageHash = 577;
            (void)sched::SetCurrentTaskWin32LastError(kErrorInvalidImageHash);
            frame->rax = 0;
            return;
        }
        const bool dyn = PeIsDynamicBase(bytes, len);
        const u64 want_size = PeImageSizeOf(bytes, len);
        const u64 want_pref = PePreferredBaseOf(bytes, len);
        u64 aslr_delta = 0;
        constexpr u32 kMaxRolls = 32;
        for (u32 attempt = 0; attempt < kMaxRolls; ++attempt)
        {
            const u64 entropy = RandomU64();
            const u64 trial = dyn ? (entropy & 0xFF) * 4096ULL : 0ULL;
            if (want_size == 0 || want_pref == 0)
            {
                aslr_delta = trial;
                break;
            }
            const u64 trial_base = want_pref + trial;
            bool collides = false;
            for (u64 j = 0; j < proc->dll_image_count; ++j)
            {
                const u64 a_start = proc->dll_images[j].base_va;
                const u64 a_end = a_start + proc->dll_images[j].size;
                if (a_start < trial_base + want_size && trial_base < a_end)
                {
                    collides = true;
                    break;
                }
            }
            if (collides && dyn && attempt + 1 < kMaxRolls)
                continue;
            aslr_delta = trial;
            break;
        }

        DllLoadResult dl = DllLoad(bytes, len, proc->as, aslr_delta);
        if (dl.status != DllLoadStatus::Ok)
        {
            arch::SerialWrite("[dll-load] DllLoad FAIL status=");
            arch::SerialWrite(DllLoadStatusName(dl.status));
            arch::SerialWrite(" path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = 0;
            return;
        }
        // DllLoad maps sections and parses the EAT only. Patch the DLL's own
        // IAT against the process's already-published DLL set before making
        // this image discoverable through GetModuleHandle/GetProcAddress.
        // Publishing first would let a sibling thread call an export while
        // its imported call slots still contain on-disk placeholders.
        if (!PeResolveImportsForLoadedImage(dl.image.file, dl.image.file_len, proc->as, dl.image.base_va,
                                            proc->dll_images, proc->dll_image_count))
        {
            (void)DllUnload(proc->as, dl.image);
            arch::SerialWrite("[dll-load] import bind FAIL path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = 0;
            return;
        }
        if (!PeSetupRuntimeDllTls(proc, dl.image))
        {
            (void)DllUnload(proc->as, dl.image);
            arch::SerialWrite("[dll-load] static-TLS setup FAIL path=\"");
            arch::SerialWrite(kpath);
            arch::SerialWrite("\"\n");
            frame->rax = 0;
            return;
        }
        dl.image.runtime_loaded = true;
        dl.image.state = (active_batch_id != 0) ? DllLifecycleState::PendingAttach : DllLifecycleState::Attached;
        dl.image.load_batch_id = active_batch_id;
        dl.image.owner_tid = (active_batch_id != 0) ? caller_tid : 0;
        dl.image.ref_count = 1;
        if (!ProcessRegisterDllImage(proc, dl.image))
        {
            if (dl.image.has_static_tls)
                PeRollbackRuntimeDllTls(proc, dl.image);
            (void)DllUnload(proc->as, dl.image);
            arch::SerialWrite("[dll-load] image-table FULL pid=");
            arch::SerialWriteHex(proc->pid);
            arch::SerialWrite("\n");
            frame->rax = 0;
            return;
        }
        (void)ProcessRecordDllDependencies(proc, dl.image.base_va);
        // Atomic scenario oracle: the strict VM profile combines this with
        // module_smoke's imported-export call, proving the slow path actually
        // mapped, bound, and published a DLL instead of taking the preloaded
        // GetModuleHandle fast path.
        arch::SerialWrite("[dll-load] runtime-map PASS\n");
        arch::SerialWrite("[dll-load] OK name=\"");
        arch::SerialWrite(kname);
        arch::SerialWrite("\" base=");
        arch::SerialWriteHex(dl.image.base_va);
        arch::SerialWrite(" size=");
        arch::SerialWriteHex(dl.image.size);
        arch::SerialWrite(" aslr_delta=");
        arch::SerialWriteHex(aslr_delta);
        arch::SerialWrite("\n");
        frame->rax = dl.image.base_va;
        return;
    }

    case SYS_COMPAT_QUERY:
    {
        // Per-process app-compat policy snapshot. Returns the
        // packed `CompatPolicyBits` mask defined in syscall.h.
        // Userland kernel32 / advapi32 / … read once at first
        // call and cache the result — the policy is set by the
        // PE loader before ring-3 entry and never mutates for a
        // process's lifetime.
        //
        // No cap gate: a process is allowed to read its own
        // compat-policy flags, and the kernel doesn't reveal
        // anything beyond the documented bits.
        const Process* proc = CurrentProcess();
        frame->rax = compat::QueryPolicyBits(proc);
        return;
    }

    case SYS_WIN_TRACK_POPUP:
        subsystems::win32::DoWinTrackPopup(frame);
        return;
    case SYS_GDI_SET_CURSOR:
    {
        const u32 req = static_cast<u32>(frame->rdi);
        using duetos::drivers::video::CompositorLock;
        using duetos::drivers::video::CompositorUnlock;
        using duetos::drivers::video::CursorCustomOwnedBy;
        using duetos::drivers::video::CursorGetShape;
        using duetos::drivers::video::CursorSetShape;
        using duetos::drivers::video::CursorSetShapeCustom;
        using duetos::drivers::video::CursorShape;
        using duetos::drivers::video::kCustomCursorIdBase;
        using duetos::drivers::video::kCustomCursorMax;
        using duetos::drivers::video::kWindowInvalid;
        using duetos::drivers::video::WindowActive;
        using duetos::drivers::video::WindowHandle;
        using duetos::drivers::video::WindowIsAlive;
        using duetos::drivers::video::WindowOwnedByProcess;
        using duetos::drivers::video::WindowOwnerPid;
        using duetos::drivers::video::WindowRegistryCount;
        using duetos::drivers::video::WindowSetRequestedCursorShape;

        const Process* proc = CurrentProcess();
        const u64 pid = (proc != nullptr) ? proc->pid : 0;

        CompositorLock();
        const CursorShape prev = CursorGetShape();
        // Custom HCURSOR (slot id >= 256): require CompositorLock, slot
        // ownership, and foreground window ownership (for user processes) so a
        // background/foreign process cannot globally spoof or hide the cursor.
        if (req >= kCustomCursorIdBase && req < kCustomCursorIdBase + kCustomCursorMax)
        {
            const WindowHandle active = WindowActive();
            const bool foreground_ok = (pid == 0) || (active != kWindowInvalid && WindowOwnedByProcess(active, pid));
            if (prev != CursorShape::Wait && CursorCustomOwnedBy(req, pid) && foreground_ok)
            {
                CursorSetShapeCustom(req);
            }
            CompositorUnlock();
            frame->rax = static_cast<u64>(prev);
            return;
        }
        CursorShape want = CursorShape::Arrow;
        switch (req)
        {
        case kGdiCursorIBeam:
            want = CursorShape::IBeam;
            break;
        case kGdiCursorHand:
            want = CursorShape::Hand;
            break;
        case kGdiCursorWait:
            want = CursorShape::Wait;
            break;
        case kGdiCursorResizeNS:
            want = CursorShape::ResizeNS;
            break;
        case kGdiCursorResizeEW:
            want = CursorShape::ResizeEW;
            break;
        case kGdiCursorResizeNESW:
            want = CursorShape::ResizeNESW;
            break;
        case kGdiCursorResizeNWSE:
            want = CursorShape::ResizeNWSE;
            break;
        case kGdiCursorArrow:
        default:
            want = CursorShape::Arrow;
            break;
        }
        if (pid != 0)
        {
            const u32 nwin = WindowRegistryCount();
            for (u32 i = 0; i < nwin; ++i)
            {
                if (WindowIsAlive(i) && WindowOwnerPid(i) == pid)
                {
                    WindowSetRequestedCursorShape(i, static_cast<u8>(want));
                }
            }
        }
        if (prev != CursorShape::Wait && pid == 0)
        {
            CursorSetShape(want);
        }
        CompositorUnlock();
        frame->rax = static_cast<u64>(prev);
        return;
    }
    case SYS_GDI_CREATE_CURSOR:
    {
        // PE registers a custom 12×20 cursor. rdi = mask_ptr,
        // rsi = size (must == 240), rdx packs (y_hot<<8)|x_hot.
        const u64 mask_va = frame->rdi;
        const u32 size = static_cast<u32>(frame->rsi);
        const u64 hot_packed = frame->rdx;
        constexpr u32 kExpected = 12 * 20;
        if (size != kExpected || mask_va == 0)
        {
            frame->rax = 0;
            return;
        }
        u8 mask_buf[kExpected];
        if (!mm::CopyFromUser(mask_buf, reinterpret_cast<const void*>(mask_va), kExpected))
        {
            frame->rax = 0;
            return;
        }
        const Process* proc = CurrentProcess();
        const u64 owner_pid = (proc != nullptr) ? proc->pid : 0;
        const u8 x_hot = static_cast<u8>(hot_packed & 0xFFU);
        const u8 y_hot = static_cast<u8>((hot_packed >> 8) & 0xFFU);
        duetos::drivers::video::CompositorLock();
        const u32 id = duetos::drivers::video::CursorRegisterCustom(mask_buf, x_hot, y_hot, owner_pid);
        duetos::drivers::video::CompositorUnlock();
        frame->rax = id;
        return;
    }
    case SYS_WIN_SET_CURSOR:
        subsystems::win32::DoWinSetCursor(frame);
        return;
    case SYS_WIN_SET_CAPTURE:
        subsystems::win32::DoWinSetCapture(frame);
        return;
    case SYS_WIN_RELEASE_CAPTURE:
        subsystems::win32::DoWinReleaseCapture(frame);
        return;
    case SYS_WIN_GET_CAPTURE:
        subsystems::win32::DoWinGetCapture(frame);
        return;
    case SYS_WIN_CLIP_SET_TEXT:
        subsystems::win32::DoWinClipSetText(frame);
        return;
    case SYS_WIN_CLIP_GET_TEXT:
        subsystems::win32::DoWinClipGetText(frame);
        return;
    case SYS_WIN_GET_LONG:
        subsystems::win32::DoWinGetLong(frame);
        return;
    case SYS_WIN_SET_LONG:
        subsystems::win32::DoWinSetLong(frame);
        return;
    case SYS_WIN_INVALIDATE:
        subsystems::win32::DoWinInvalidate(frame);
        return;
    case SYS_WIN_VALIDATE:
        subsystems::win32::DoWinValidate(frame);
        return;
    case SYS_WIN_GET_ACTIVE:
        subsystems::win32::DoWinGetActive(frame);
        return;
    case SYS_WIN_SET_ACTIVE:
        subsystems::win32::DoWinSetActive(frame);
        return;
    case SYS_WIN_GET_METRIC:
        subsystems::win32::DoWinGetMetric(frame);
        return;
    case SYS_WIN_ENUM:
        subsystems::win32::DoWinEnum(frame);
        return;
    case SYS_WIN_FIND:
        subsystems::win32::DoWinFind(frame);
        return;
    case SYS_WIN_SET_PARENT:
        subsystems::win32::DoWinSetParent(frame);
        return;
    case SYS_WIN_GET_PARENT:
        subsystems::win32::DoWinGetParent(frame);
        return;
    case SYS_WIN_GET_RELATED:
        subsystems::win32::DoWinGetRelated(frame);
        return;
    case SYS_WIN_SET_FOCUS:
        subsystems::win32::DoWinSetFocus(frame);
        return;
    case SYS_WIN_GET_FOCUS:
        subsystems::win32::DoWinGetFocus(frame);
        return;
    case SYS_WIN_CARET:
        subsystems::win32::DoWinCaret(frame);
        return;
    case SYS_WIN_BEEP:
        subsystems::win32::DoWinBeep(frame);
        return;

    case SYS_GDI_BITBLT:
        subsystems::win32::DoGdiBitBlt(frame);
        return;
    case SYS_WIN_BEGIN_PAINT:
        subsystems::win32::DoWinBeginPaint(frame);
        return;
    case SYS_WIN_END_PAINT:
        subsystems::win32::DoWinEndPaint(frame);
        return;
    case SYS_GDI_FILL_RECT_USER:
        subsystems::win32::DoGdiFillRectUser(frame);
        return;
    case SYS_GDI_CREATE_COMPAT_DC:
        subsystems::win32::DoGdiCreateCompatibleDC(frame);
        return;
    case SYS_GDI_CREATE_COMPAT_BITMAP:
        subsystems::win32::DoGdiCreateCompatibleBitmap(frame);
        return;
    case SYS_GDI_CREATE_SOLID_BRUSH:
        subsystems::win32::DoGdiCreateSolidBrush(frame);
        return;
    case SYS_GDI_GET_STOCK_OBJECT:
        subsystems::win32::DoGdiGetStockObject(frame);
        return;
    case SYS_GDI_SELECT_OBJECT:
        subsystems::win32::DoGdiSelectObject(frame);
        return;
    case SYS_GDI_DELETE_DC:
        subsystems::win32::DoGdiDeleteDC(frame);
        return;
    case SYS_GDI_DELETE_OBJECT:
        subsystems::win32::DoGdiDeleteObject(frame);
        return;
    case SYS_GDI_BITBLT_DC:
        subsystems::win32::DoGdiBitBltDC(frame);
        return;
    case SYS_GDI_SET_DIBITS:
        subsystems::win32::DoGdiSetDiBits(frame);
        return;
    case SYS_GDI_GET_DIBITS:
        subsystems::win32::DoGdiGetDiBits(frame);
        return;
    case SYS_GDI_CREATE_CURSOR_RGBA:
    {
        // Destroy mode: rdi == 0 && rsi == 0 && rdx != 0 unregisters a
        // custom cursor slot owned by the calling process.
        if (frame->rdi == 0 && frame->rsi == 0 && frame->rdx != 0)
        {
            const Process* proc = CurrentProcess();
            if (proc == nullptr || frame->rdx > 0xFFFFFFFFULL)
            {
                frame->rax = 0;
                return;
            }
            const u32 custom_id = static_cast<u32>(frame->rdx);
            duetos::drivers::video::CompositorLock();
            const bool ok = duetos::drivers::video::CursorUnregisterCustom(custom_id, proc->pid);
            duetos::drivers::video::CompositorUnlock();
            frame->rax = ok ? 1ULL : 0ULL;
            return;
        }

        // PE registers a custom cursor from an RGBA pixel buffer.
        // rdi = rgba_ptr (u32* user), rsi = (width | height<<16),
        // rdx = (x_hot | y_hot<<8).
        const u64 rgba_va = frame->rdi;
        const u32 w = static_cast<u32>(frame->rsi & 0xFFFFU);
        const u32 h = static_cast<u32>((frame->rsi >> 16) & 0xFFFFU);
        const u64 hot = frame->rdx;
        // Sanity: cap at 256x256 (largest icon Windows defines).
        if (rgba_va == 0 || w == 0 || h == 0 || w > 256 || h > 256)
        {
            frame->rax = 0;
            return;
        }
        const u32 pixel_count = w * h;
        const u32 byte_count = pixel_count * 4;
        // Stack-allocate for small icons; reject oversized.
        if (byte_count > 256u * 256u * 4u)
        {
            frame->rax = 0;
            return;
        }
        // Use a kernel heap allocation for the pixel buffer since
        // 256*256*4 = 256KB can exceed the kernel stack.
        auto* buf = static_cast<u32*>(mm::KMalloc(byte_count));
        if (buf == nullptr)
        {
            frame->rax = 0;
            return;
        }
        if (!mm::CopyFromUser(buf, reinterpret_cast<const void*>(rgba_va), byte_count))
        {
            mm::KFree(buf);
            frame->rax = 0;
            return;
        }
        const Process* proc = CurrentProcess();
        const u64 owner_pid = (proc != nullptr) ? proc->pid : 0;
        const u8 x_hot = static_cast<u8>(hot & 0xFFU);
        const u8 y_hot = static_cast<u8>((hot >> 8) & 0xFFU);
        duetos::drivers::video::CompositorLock();
        const u32 id = duetos::drivers::video::CursorRegisterCustomRgba(buf, w, h, x_hot, y_hot, owner_pid);
        duetos::drivers::video::CompositorUnlock();
        mm::KFree(buf);
        frame->rax = id;
        return;
    }
    case SYS_GDI_STRETCH_BLT_DC:
        subsystems::win32::DoGdiStretchBltDC(frame);
        return;
    case SYS_GDI_CREATE_PEN:
        subsystems::win32::DoGdiCreatePen(frame);
        return;
    case SYS_GDI_MOVE_TO_EX:
        subsystems::win32::DoGdiMoveToEx(frame);
        return;
    case SYS_GDI_LINE_TO:
        subsystems::win32::DoGdiLineTo(frame);
        return;
    case SYS_GDI_DRAW_TEXT_USER:
        subsystems::win32::DoGdiDrawText(frame);
        return;
    case SYS_GDI_RECTANGLE_FILLED:
        subsystems::win32::DoGdiRectangleFilled(frame);
        return;
    case SYS_GDI_ELLIPSE_FILLED:
        subsystems::win32::DoGdiEllipseFilled(frame);
        return;
    case SYS_GDI_PAT_BLT:
        subsystems::win32::DoGdiPatBlt(frame);
        return;
    case SYS_GDI_TEXT_OUT_W:
        subsystems::win32::DoGdiTextOutW(frame);
        return;
    case SYS_GDI_DRAW_TEXT_W:
        subsystems::win32::DoGdiDrawTextW(frame);
        return;
    case SYS_GDI_GET_SYS_COLOR:
        subsystems::win32::DoGdiGetSysColor(frame);
        return;
    case SYS_GDI_GET_SYS_COLOR_BRUSH:
        subsystems::win32::DoGdiGetSysColorBrush(frame);
        return;
    case SYS_GDI_SET_TEXT_COLOR:
        subsystems::win32::DoGdiSetTextColor(frame);
        return;
    case SYS_GDI_SET_BK_COLOR:
        subsystems::win32::DoGdiSetBkColor(frame);
        return;
    case SYS_GDI_SET_BK_MODE:
        subsystems::win32::DoGdiSetBkMode(frame);
        return;
    case SYS_GDI_SET_ROP2:
        subsystems::win32::DoGdiSetRop2(frame);
        return;
    case SYS_GDI_CREATE_FONT:
        subsystems::win32::DoGdiCreateFont(frame);
        return;
    case SYS_GDI_GET_TEXT_METRICS:
        subsystems::win32::DoGdiGetTextMetrics(frame);
        return;

    // Win32 fiber + FLS family.
    case SYS_FIBER_CONVERT:
        subsystems::win32::DoFiberConvert(frame);
        return;
    case SYS_FIBER_CREATE:
        if (ThreadStartCfgDenied(CurrentProcess(), frame->rdi))
        {
            frame->rax = 0;
            return;
        }
        subsystems::win32::DoFiberCreate(frame);
        return;
    case SYS_FIBER_SWITCH:
        subsystems::win32::DoFiberSwitch(frame);
        return;
    case SYS_FIBER_DELETE:
        subsystems::win32::DoFiberDelete(frame);
        return;
    case SYS_FLS_ALLOC:
        subsystems::win32::DoFlsAlloc(frame);
        return;
    case SYS_FLS_FREE:
        subsystems::win32::DoFlsFree(frame);
        return;
    case SYS_FLS_GET:
        subsystems::win32::DoFlsGet(frame);
        return;
    case SYS_FLS_SET:
        subsystems::win32::DoFlsSet(frame);
        return;

    // Gamepad input (kCapInput gated centrally, like the keystate /
    // mouse-delta reads).
    case SYS_GAMEPAD_STATE:
        subsystems::win32::DoGamepadState(frame);
        return;

    case SYS_GAMEPAD_RUMBLE:
    {
        // rdi = slot (0..3), rsi / rdx = left / right motor speed
        // (0..65535). kCapInput is enforced by the central pre-dispatch
        // gate (cap_table.def); it is re-checked here (Layer 2) so a gate
        // regression can never turn this into an unauthenticated USB
        // write path. The driver call dispatches the output report with
        // no spinlock held and may block on the USB transfer, which is
        // fine from syscall (process) context.
        const Process* proc = CurrentProcess();
        if (proc == nullptr || !ProcessHasCap(proc, kCapInput))
        {
            RecordSandboxDenial(kCapInput);
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const u64 slot = frame->rdi;
        const u64 left = frame->rsi;
        const u64 right = frame->rdx;
        if (slot >= drivers::input::kGamepadMaxSlots || left > 0xFFFFu || right > 0xFFFFu)
        {
            frame->rax = static_cast<u64>(-1);
            return;
        }
        const bool ok =
            drivers::input::GamepadSetRumble(static_cast<u32>(slot), static_cast<u16>(left), static_cast<u16>(right));
        frame->rax = ok ? 0 : static_cast<u64>(-1);
        return;
    }

    case SYS_SERVICE_ENDPOINT_OP:
        DoServiceEndpointOp(frame);
        return;

    case SYS_SERVICE_CONTROL:
        DoServiceControl(frame);
        return;

    case SYS_GFX_D3D_STUB:
    {
        // rdi = kind. Forward to the graphics ICD's counter-backed
        // stubs so the `gfx` shell command sees per-API activity;
        // each bumps a counter and returns HRESULT E_FAIL (real DLL
        // implementations ignore this return — the userland DLL
        // produced its own object).
        //
        // Kinds:
        //   1 = D3D11           5 = DInput8
        //   2 = D3D12           6 = XInput
        //   3 = DXGI            7 = XAudio2
        //   4 = D3D9            8 = DSound
        //                       9 = DDraw
        //                      10 = D2D1
        //                      11 = DWrite
        u32 hr = 0;
        switch (frame->rdi)
        {
        case 1:
            hr = subsystems::graphics::D3D11CreateDeviceStub();
            break;
        case 2:
            hr = subsystems::graphics::D3D12CreateDeviceStub();
            break;
        case 3:
            hr = subsystems::graphics::DxgiCreateFactoryStub();
            break;
        case 4:
            hr = subsystems::graphics::D3d9CreateStub();
            break;
        case 5:
            hr = subsystems::graphics::Dinput8CreateStub();
            break;
        case 6:
            hr = subsystems::graphics::XinputCreateStub();
            break;
        case 7:
            hr = subsystems::graphics::Xaudio2CreateStub();
            break;
        case 8:
            hr = subsystems::graphics::DsoundCreateStub();
            break;
        case 9:
            hr = subsystems::graphics::DdrawCreateStub();
            break;
        case 10:
            hr = subsystems::graphics::D2d1CreateStub();
            break;
        case 11:
            hr = subsystems::graphics::DwriteCreateStub();
            break;
        default:
            hr = 0; // bad kind = S_OK surface would confuse callers; leave 0
            break;
        }
        frame->rax = hr;
        return;
    }

    case SYS_DLL_PROC_ADDRESS:
    {
        // rdi = HMODULE (DLL base VA; 0 = any registered DLL).
        // rsi = user VA of NUL-terminated ASCII function name.
        //
        // Returns the exported function's VA on hit, 0 on miss
        // (module not registered, name not exported, forwarder).
        // Returning 0 matches Win32 GetProcAddress's miss
        // semantics exactly.
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        // Bounded copy-in for the function name. 256 chars is
        // comfortably above the longest C++-mangled export name
        // we've seen in MSVCP140 (~180 chars).
        constexpr u64 kDllFuncNameMax = 256;
        char name_buf[kDllFuncNameMax + 1];
        if (frame->rsi == 0 ||
            !mm::CopyUserCString(name_buf, sizeof(name_buf), reinterpret_cast<const void*>(frame->rsi)).ok())
        {
            frame->rax = 0;
            return;
        }
        ScopedProcessRuntimeAccess runtime_access(proc);
        if (!runtime_access)
        {
            frame->rax = 0;
            return;
        }
        sched::MutexLock(&proc->dll_load_lock);
        u64 va = ProcessResolveDllExportByBase(proc, frame->rdi, name_buf);
        const char* module_name = nullptr;
        if (va == 0 && frame->rdi != 0 && !proc->user_is_pe32)
        {
            sync::SpinLockGuard dll_guard(proc->dll_image_lock);
            for (u64 j = 0; j < proc->dll_image_count; ++j)
            {
                const auto& img = proc->dll_images[j];
                if (img.base_va == frame->rdi && img.has_exports)
                {
                    module_name = ::duetos::core::PeExportsDllName(img.exports);
                    break;
                }
            }
        }
        sched::MutexUnlock(&proc->dll_load_lock);

        // Export tables are not the only place DuetOS implements a Win32
        // API. The PE IMPORT binder resolves against the preloaded DLLs'
        // EATs *and* the kernel thunk page; this syscall only ever consulted
        // the EATs. So a function DuetOS genuinely implements — but
        // implements as a thunk rather than a DLL export — was invisible to
        // a runtime GetProcAddress. Measured on stock vulkaninfo.exe: 15
        // misses, 13 of which are live thunk-table entries (FlsAlloc,
        // LCMapStringEx, GetLocaleInfoEx, InitializeCriticalSectionEx, ...).
        // The MSVC UCRT caches those NULLs and later calls through one.
        //
        // ONLY non-no-op thunks are returned. Many thunks are safe-ignore
        // stubs that return a constant without doing the job (the loader
        // already Warns when an IMPORT lands on one). Applications routinely
        // use `GetProcAddress(h, "Foo") != NULL` as a feature/OS-version
        // probe; handing back a no-op stub would turn "this OS lacks Foo,
        // take the fallback path" into "Foo exists" followed by a silent
        // no-op — trading a loud failure for a quiet wrong answer. Keeping
        // the miss for stubs preserves the probe's meaning.
        if (va == 0 && frame->rdi != 0 && !proc->user_is_pe32)
        {
            // PE32 images never get the thunk page mapped (see spawn.cpp),
            // so offering them a thunk VA would hand back an unmapped
            // address — worse than the miss.
            if (module_name != nullptr)
            {
                u64 thunk_va = 0;
                bool is_noop = true;
                bool hit = ::duetos::win32::Win32ThunksLookupKind(module_name, name_buf, &thunk_va, &is_noop);
                // kernelbase.dll is a declared pure forwarder to kernel32
                // (see its .def — every entry forwards). Consulting
                // kernel32's thunks for a kernelbase handle is exactly that
                // forwarding relationship, extended to the thunk-provided
                // subset, and matters because the api-set contracts resolve
                // to kernelbase.
                if (!hit && (::duetos::win32::ThunkRetirementDllEqual(module_name, "kernelbase.dll") ||
                             ::duetos::win32::ThunkRetirementDllEqual(module_name, "kernelbase")))
                {
                    hit = ::duetos::win32::Win32ThunksLookupKind("kernel32.dll", name_buf, &thunk_va, &is_noop);
                }
                if (hit && !is_noop && thunk_va != 0)
                {
                    KLOG_DEBUG_S("dll-load", "GetProcAddress via thunk page", "fn", name_buf);
                    frame->rax = thunk_va;
                    return;
                }
            }
        }

        if (va == 0)
        {
            // Name the miss. Returning 0 is correct GetProcAddress
            // semantics and apps legitimately probe for optional APIs,
            // so this is DEBUG-gated rather than a warning — but a
            // caller that does NOT null-check goes on to `call 0`, and
            // then all the fault handler can report is "access
            // violation at rip=0", with nothing saying which symbol.
            // That exact dead end cost a whole debugging cycle on
            // vulkaninfo.exe; the symbol name is the entire diagnosis.
            KLOG_DEBUG_S("dll-load", "GetProcAddress miss (caller may call 0)", "fn", name_buf);
        }
        frame->rax = va;
        return;
    }

    case SYS_DIAG_FAULT_INJECT:
    {
        // Cap-gated on kCapDiag at the dispatcher's gate (see
        // cap_table.def); reaching here means the caller is
        // authorised. Validate the FaultClass enum value before
        // entering the harness so an out-of-range argument
        // returns -EINVAL rather than tripping a bogus enum
        // assertion deep in the switch.
        const u64 fc_raw = frame->rdi;
        using ::duetos::diag::fault_inject::FaultClass;
        if (fc_raw != static_cast<u64>(FaultClass::NullDeref) && fc_raw != static_cast<u64>(FaultClass::Panic) &&
            fc_raw != static_cast<u64>(FaultClass::OomSlab) && fc_raw != static_cast<u64>(FaultClass::MachineCheck))
        {
            frame->rax = static_cast<u64>(kSysErrnoEINVAL);
            return;
        }
        const auto r = ::duetos::diag::fault_inject::Trigger(static_cast<FaultClass>(fc_raw));
        // Only OomSlab returns; NullDeref and Panic transferred
        // control to the trap / panic path. A returning trigger
        // either succeeded (rax = 0) or surfaced an error code we
        // map onto the standard native-errno space.
        frame->rax = r.has_value() ? 0ULL : ErrorCodeToNativeSyscallReturn(r.error());
        return;
    }

    case SYS_DLL_LIFECYCLE:
    {
        Process* proc = CurrentProcess();
        if (proc == nullptr)
        {
            frame->rax = 0;
            return;
        }
        ScopedProcessRuntimeAccess runtime_access(proc);
        if (!runtime_access)
        {
            frame->rax = 0;
            return;
        }
        const u64 op_raw = frame->rdi;
        const u64 arg1 = frame->rsi;
        const u64 arg2 = frame->rdx;
        const u64 arg3 = frame->r10;
        const u64 caller_tid = sched::CurrentTaskId();

        switch (static_cast<DllLifecycleOp>(op_raw))
        {
        case DllLifecycleOp::BeginLoadBatch:
        {
            frame->rax = ProcessBeginDllLoadBatch(proc, caller_tid);
            return;
        }
        case DllLifecycleOp::QueryPendingBatch:
        {
            const u64 batch_id = arg1;
            const u64 user_out = arg2;
            const u64 max_entries = arg3;
            if (batch_id == 0 || user_out == 0 || max_entries == 0 || max_entries > kDllLifecycleMaxBatchEntries)
            {
                frame->rax = 0;
                return;
            }
            DllLifecycleEntry entries[kDllLifecycleMaxBatchEntries]{};
            const u64 count = ProcessQueryPendingDllBatch(proc, batch_id, caller_tid, entries, max_entries);
            if (count == 0)
            {
                frame->rax = 0;
                return;
            }
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), entries, count * sizeof(DllLifecycleEntry)))
            {
                frame->rax = 0;
                return;
            }
            frame->rax = count;
            return;
        }
        case DllLifecycleOp::QueryTlsCallbacks:
        {
            const u64 base_va = arg1;
            const u64 user_out = arg2;
            const u64 max_cbs = arg3;
            if (base_va == 0 || user_out == 0 || max_cbs == 0 || max_cbs > kTlsMaxCallbacks)
            {
                frame->rax = 0;
                return;
            }
            u64 cbs[kTlsMaxCallbacks]{};
            const u64 count = ProcessQueryDllTlsCallbacks(proc, base_va, cbs, max_cbs);
            if (count == 0)
            {
                frame->rax = 0;
                return;
            }
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), cbs, count * sizeof(u64)))
            {
                frame->rax = 0;
                return;
            }
            frame->rax = count;
            return;
        }
        case DllLifecycleOp::CommitBatch:
        {
            frame->rax = ProcessCommitDllBatch(proc, arg1, caller_tid) ? 1ULL : 0ULL;
            return;
        }
        case DllLifecycleOp::RollbackBatch:
        {
            sched::MutexLock(&proc->dll_load_lock);
            DUETOS_DEFER(sched::MutexUnlock(&proc->dll_load_lock));
            frame->rax = ProcessRollbackDllBatch(proc, arg1, arg2, caller_tid) ? 1ULL : 0ULL;
            return;
        }
        case DllLifecycleOp::AddRefOrPin:
        {
            frame->rax = ProcessAddRefOrPinDll(proc, arg1, static_cast<u32>(arg2), caller_tid);
            return;
        }
        case DllLifecycleOp::DisableThreadLibraryCalls:
        {
            frame->rax = ProcessDisableDllThreadCalls(proc, arg1, caller_tid) ? 1ULL : 0ULL;
            return;
        }
        case DllLifecycleOp::BeginUnload:
        {
            const u64 base_va = arg1;
            const u64 user_out = arg2;
            const u64 max_entries = arg3;
            if (base_va == 0 || user_out == 0 || max_entries == 0 || max_entries > kDllLifecycleMaxBatchEntries)
            {
                frame->rax = 0;
                return;
            }
            DllLifecycleEntry entries[kDllLifecycleMaxBatchEntries]{};
            u64 count = 0;
            if (!ProcessBeginDllUnload(proc, base_va, caller_tid, entries, max_entries, &count))
            {
                frame->rax = 0;
                return;
            }
            const u64 copy_count = count > 0 ? count : 1;
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), entries, copy_count * sizeof(DllLifecycleEntry)))
            {
                frame->rax = 0;
                return;
            }
            frame->rax = count > 0 ? count : 1ULL;
            return;
        }
        case DllLifecycleOp::CompleteUnload:
        {
            sched::MutexLock(&proc->dll_load_lock);
            DUETOS_DEFER(sched::MutexUnlock(&proc->dll_load_lock));
            frame->rax = ProcessCompleteDllUnload(proc, arg1, caller_tid) ? 1ULL : 0ULL;
            return;
        }
        case DllLifecycleOp::QueryThreadNotifyList:
        {
            const bool reverse_order = (arg1 != 0);
            const u64 user_out = arg2;
            const u64 max_entries = arg3;
            if (user_out == 0 || max_entries == 0 || max_entries > kDllLifecycleMaxBatchEntries)
            {
                frame->rax = 0;
                return;
            }
            DllLifecycleEntry entries[kDllLifecycleMaxBatchEntries]{};
            u64 count = 0;
            {
                sync::SpinLockGuard guard(proc->dll_image_lock);
                const u64 total = proc->dll_image_count;
                for (u64 step = 0; step < total && count < max_entries; ++step)
                {
                    const u64 idx = reverse_order ? (total - 1 - step) : step;
                    const DllImage& img = proc->dll_images[idx];
                    if (img.state != DllLifecycleState::Attached || !img.attached_notified ||
                        img.disable_thread_calls || img.base_va == 0 || img.entry_rva == 0)
                    {
                        continue;
                    }
                    DllLifecycleEntry e{};
                    e.base_va = img.base_va;
                    e.entry_va = img.base_va + static_cast<u64>(img.entry_rva);
                    e.batch_id = 0;
                    e.flags = kDllEntryFlagAttachCalled | kDllEntryFlagHasThreadCalls;
                    if (img.pinned)
                        e.flags |= kDllEntryFlagPinned;
                    if (img.has_static_tls)
                        e.flags |= kDllEntryFlagHasStaticTls;
                    e.tls_cb_count = 0;
                    entries[count++] = e;
                }
            }
            if (count == 0)
            {
                frame->rax = 0;
                return;
            }
            if (!mm::CopyToUser(reinterpret_cast<void*>(user_out), entries, count * sizeof(DllLifecycleEntry)))
            {
                frame->rax = 0;
                return;
            }
            frame->rax = count;
            return;
        }
        default:
            frame->rax = 0;
            return;
        }
    }

    case SYS_WIN_CONTROLS_DISPATCH:
        subsystems::win32::controls::DoWinControlsDispatch(frame);
        return;

    case SYS_D2D_CALL:
        frame->rax = subsystems::graphics::d2d::D2dSyscallDispatch(frame->rdi, frame->rsi, frame->rdx);
        return;

    case SYS_CHECKPOINT_OP:
        DoCheckpointOp(frame);
        return;

    case SYS_LIVEPATCH_OP:
        DoLivepatchOp(frame);
        return;
    case SYS_WIN32_EXT_OP:
        subsystems::win32::DoWin32ExtOp(frame);
        return;
    case SYS_GDI_EXT:
        subsystems::win32::DoGdiExt(frame);
        return;

    default:
    {
        // Offer to the translation unit before surfacing the
        // "unknown syscall" warning. The TU may synthesise the
        // call from Linux primitives or route through the Win32
        // subsystem's kernel-side helpers (heap, etc.); its own
        // log lines distinguish success from miss.
        const auto t = subsystems::translation::NativeGapFill(frame);
        if (t.handled)
        {
            frame->rax = static_cast<u64>(t.rv);
            return;
        }
        // Record the gap in the fix journal before logging — dedup
        // collapses repeat hits of the same number, so a workload
        // calling syscall 999 in a tight loop generates one record
        // not thousands. The reviewer wants to know which numbers
        // are getting hit, with a sample caller rip for triage.
        {
            // Encode the syscall number into source_pin so dedup
            // groups by (UnknownSyscall, num). 24 chars max is
            // plenty for "syscall#" + a 16-digit hex.
            char pin[32];
            const char* hex = "0123456789abcdef";
            pin[0] = 's';
            pin[1] = 'y';
            pin[2] = 's';
            pin[3] = 'c';
            pin[4] = 'a';
            pin[5] = 'l';
            pin[6] = 'l';
            pin[7] = '#';
            u64 n = num;
            // Render up to 16 hex nibbles; trim leading zeros.
            char raw[16];
            for (int i = 15; i >= 0; --i)
            {
                raw[i] = hex[(n >> (i * 4)) & 0xF];
            }
            int first = 0;
            while (first < 15 && raw[first] == '0')
                ++first;
            int p = 8;
            for (int i = first; i < 16; ++i)
                pin[p++] = raw[i];
            pin[p] = '\0';
            (void)::duetos::diag::FixJournalRecord(::duetos::diag::FixDetector::UnknownSyscall, pin,
                                                   "implement or route this syscall number", num, frame->rip);
        }
        ReportUnknownSyscall(num, frame->rip);
        // Convention: -ENOSYS back to the caller for a bad syscall
        // number. Two's-complement cast keeps the rax payload
        // machine-visible as a negative errno in rax.
        frame->rax = static_cast<u64>(kSysErrnoENOSYS);
        return;
    }
    }
}

} // namespace duetos::core

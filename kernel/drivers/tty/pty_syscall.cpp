#include "drivers/tty/pty_syscall.h"

#include "arch/x86_64/traps.h"
#include "drivers/tty/devpts_native.h"
#include "fs/file_route.h"
#include "mm/paging.h"
#include "proc/process.h"
#include "syscall/error.h"

/*
 * SYS_PTY_IOCTL handler. Syscall context (the calling task, interrupts on).
 * The argument is staged in a fixed kernel buffer: copied in for "set"
 * requests before the handle operation, copied out for "get" requests after
 * it, so no user memory is touched while the handle slot is held.
 */

namespace duetos::drivers::tty
{

void DoPtyIoctl(arch::TrapFrame* frame)
{
    core::Process* proc = core::CurrentProcess();
    if (proc == nullptr)
    {
        frame->rax = static_cast<u64>(core::kSysErrnoEBADF);
        return;
    }
    const u64 handle = frame->rdi;
    const u64 user_arg = frame->rdx;
    const u64 arg_len = frame->r10;
    if ((frame->rsi >> 32) != 0)
    {
        frame->rax = static_cast<u64>(kDevPtsErrNotty);
        return;
    }
    const u32 request = static_cast<u32>(frame->rsi);

    bool copy_in = false;
    bool copy_out = false;
    const usize want = DevPtsNativeIoctlArgSize(request, &copy_in, &copy_out);
    if (want == 0u)
    {
        frame->rax = static_cast<u64>(kDevPtsErrNotty);
        return;
    }
    if (arg_len != want || want > kDevPtsNativeIoctlArgMax)
    {
        frame->rax = static_cast<u64>(core::kSysErrnoEINVAL);
        return;
    }
    if (user_arg == 0)
    {
        frame->rax = static_cast<u64>(core::kSysErrnoEFAULT);
        return;
    }

    u8 arg[kDevPtsNativeIoctlArgMax] = {};
    if (copy_in && !mm::CopyFromUser(arg, reinterpret_cast<const void*>(user_arg), want))
    {
        frame->rax = static_cast<u64>(core::kSysErrnoEFAULT);
        return;
    }

    const i64 rc = fs::routing::DevPtsIoctlForProcess(proc, handle, request, arg, want);
    if (rc == kDevPtsOk && copy_out && !mm::CopyToUser(reinterpret_cast<void*>(user_arg), arg, want))
    {
        frame->rax = static_cast<u64>(core::kSysErrnoEFAULT);
        return;
    }
    frame->rax = static_cast<u64>(rc);
}

} // namespace duetos::drivers::tty

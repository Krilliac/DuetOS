#pragma once

/*
 * DuetOS -- Linux ABI: io_uring_enter(2) argument decoding.
 *
 * Header-only and freestanding: turns the raw (flags, min_complete, argp,
 * argsz) of io_uring_enter into the wait timespec and sigmask the call
 * needs, reading user memory only through the caller's copy callback. The
 * Linux thunk (extra_syscalls.cpp) passes mm::CopyFromUser; tests/host
 * pass a fake user address space, so every validation rule is exercised
 * without a kernel.
 *
 * Thread affinity: none; no state beyond the caller's output struct.
 */

#include "fs/io_uring.h"
#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

struct IoUringEnterArgs
{
    bool have_ts = false; // IORING_ENTER_EXT_ARG carried a timeout
    fs::IoUringTimespec wait_ts{};
    bool have_mask = false; // a sigmask applies for the duration of the wait
    u64 wait_mask = 0;
};

// Copies `len` bytes from user address `user_src` to `dst`. False = fault.
using IoUringUserCopyFn = bool (*)(void* ctx, void* dst, u64 user_src, u64 len);

/// Decode io_uring_enter's argument pointer (Linux io_get_ext_arg). With
/// IORING_ENTER_EXT_ARG, `user_arg` points at struct io_uring_getevents_arg
/// (`arg_size` must be its 24 bytes, `pad` must be 0) whose `ts` is the wait
/// timeout; otherwise `user_arg` is the sigset itself and `arg_size` its
/// size. A sigmask only applies when the call will wait (GETEVENTS with
/// min_complete > 0) and must be the 8-byte kernel sigset. Returns 0 or a
/// negative Linux errno (-EINVAL / -EFAULT).
inline i64 IoUringDecodeEnterArgs(u64 flags, u64 min_complete, u64 user_arg, u64 arg_size, IoUringUserCopyFn copy,
                                  void* ctx, IoUringEnterArgs* out)
{
    *out = IoUringEnterArgs{};
    u64 sigmask_addr = user_arg;
    u64 sigmask_size = arg_size;
    u64 ts_addr = 0;
    if ((flags & fs::kIoUringEnterExtArg) != 0)
    {
        sigmask_addr = 0;
        sigmask_size = 0;
        if (user_arg != 0)
        {
            if (arg_size != sizeof(fs::IoUringGeteventsArg))
            {
                return fs::kIoUringErrInval;
            }
            fs::IoUringGeteventsArg arg{};
            if (!copy(ctx, &arg, user_arg, sizeof(arg)))
            {
                return fs::kIoUringErrFault;
            }
            if (arg.pad != 0)
            {
                return fs::kIoUringErrInval; // min_wait_usec: IORING_FEAT_MIN_TIMEOUT is not advertised
            }
            sigmask_addr = arg.sigmask;
            sigmask_size = arg.sigmask_sz;
            ts_addr = arg.ts;
        }
    }
    if (ts_addr != 0)
    {
        if (!copy(ctx, &out->wait_ts, ts_addr, sizeof(out->wait_ts)))
        {
            return fs::kIoUringErrFault;
        }
        if (out->wait_ts.tv_sec < 0 || out->wait_ts.tv_nsec < 0 || out->wait_ts.tv_nsec >= 1000000000LL)
        {
            return fs::kIoUringErrInval;
        }
        out->have_ts = true;
    }
    const bool will_wait = (flags & fs::kIoUringEnterGetEvents) != 0 && min_complete != 0;
    if (will_wait && sigmask_addr != 0)
    {
        if (sigmask_size != sizeof(u64))
        {
            return fs::kIoUringErrInval;
        }
        if (!copy(ctx, &out->wait_mask, sigmask_addr, sizeof(out->wait_mask)))
        {
            return fs::kIoUringErrFault;
        }
        out->have_mask = true;
    }
    return 0;
}

} // namespace duetos::subsystems::linux::internal

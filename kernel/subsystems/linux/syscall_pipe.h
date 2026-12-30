#pragma once

/*
 * Cross-TU surface for the Linux eventfd pool.
 *
 * The shared pipe pool previously co-located here now lives in the
 * kernel-owned IPC surface (`kernel/ipc/pipe_pool.h`, `namespace duetos::ipc`)
 * so both Linux and Win32 subsystems route through public kernel APIs
 * without subsystem-to-subsystem coupling (Subsystem Isolation Rule 5).
 */

#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

// Eventfd pool — read/write/release/retain.
// `nonblocking` is O_NONBLOCK of the open file description at the call.
i64 EventfdRead(u32 idx, u64 user_dst, u64 len, bool nonblocking);
i64 EventfdWrite(u32 idx, u64 user_src, u64 len, bool nonblocking);
void EventfdRelease(u32 idx);
void EventfdRetain(u32 idx);

// Non-blocking readiness probe — used by epoll_wait.
// EventfdReady is true when the slot is live and counter > 0.
bool EventfdReady(u32 idx);
// A write of 1 would not wait.
bool EventfdWriteReady(u32 idx);
// `*in` differs from an earlier sample iff the eventfd was written in between, `*out` iff it was read.
void EventfdPollTokens(u32 idx, u64* in, u64* out);

} // namespace duetos::subsystems::linux::internal

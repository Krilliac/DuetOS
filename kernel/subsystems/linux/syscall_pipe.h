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
i64 EventfdRead(u32 idx, u64 user_dst, u64 len);
i64 EventfdWrite(u32 idx, u64 user_src, u64 len);
void EventfdRelease(u32 idx);
void EventfdRetain(u32 idx);

// Non-blocking readiness probe — used by epoll_wait.
// EventfdReady is true when the slot is live and counter > 0.
bool EventfdReady(u32 idx);
// Differs from an earlier sample iff the eventfd was written in between.
u64 EventfdPollToken(u32 idx);

} // namespace duetos::subsystems::linux::internal

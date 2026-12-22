#pragma once

/*
 * DuetOS -- Linux ABI: when an EPOLLET or EPOLLONESHOT watch reports.
 *
 * Header-only pure state for syscall_async_io.cpp. A level-triggered watch
 * (neither flag) never touches it. No kernel state is used here and no lock is
 * taken: the caller guards an EpollTrigger with the lock of its watch table.
 *
 * An edge is seen by comparing change tokens. Every pollable object has two,
 * one for its readable side and one for its writable side; a token differs
 * from an earlier sample exactly when that side changed in between (bytes
 * arrived, space was freed, a timer expired). Readiness alone is not enough:
 * data that arrives while older data is still unread, or between a program's
 * draining read and its next epoll_wait, leaves the ready bits as they were.
 *
 * A transfer that leaves the descriptor ready also changes its token, so a
 * program that made progress is told once more. Linux does not do that, but
 * read / write move at most one staging buffer per call here, so a short count
 * does not mean "drained" or "full" and a program that takes it for that
 * would otherwise never hear of the rest. Without a transfer nothing changes,
 * so an idle connection stays silent.
 */

#include "util/types.h"

namespace duetos::subsystems::linux::internal
{

inline constexpr u32 kEpollIn = 0x001;
inline constexpr u32 kEpollOut = 0x004;
inline constexpr u32 kEpollErr = 0x008;
inline constexpr u32 kEpollHup = 0x010;
inline constexpr u32 kEpollRdHup = 0x2000; // the peer has stopped sending
inline constexpr u32 kEpollExclusive = 1u << 28;
inline constexpr u32 kEpollOneShot = 1u << 30;
inline constexpr u32 kEpollEdge = 1u << 31;

struct EpollTokens
{
    u64 in;
    u64 out;
};

struct EpollTrigger
{
    bool fresh;       // nothing reported since EPOLL_CTL_ADD / MOD
    bool disabled;    // one-shot already reported; EPOLL_CTL_MOD re-arms
    u32 last_ready;   // ready bits of the last look
    u64 epoch;        // changes with every arm and report; unique per instance
    EpollTokens seen; // tokens of the last report
};

enum class EpollVerdict : u8
{
    Quiet,  // nothing to report
    Report, // hand the event out; the trigger is updated
    Lost,   // another waiter reported it, or epoll_ctl changed it: look again
};

// EPOLL_CTL_ADD / MOD: whatever is ready now is news again.
inline EpollTrigger EpollTriggerArmed(u64 epoch)
{
    return {true, false, 0, epoch, {0, 0}};
}

inline bool EpollEdgeFires(const EpollTrigger& trigger, u32 ready, const EpollTokens& tokens)
{
    if (trigger.fresh || (ready & ~trigger.last_ready) != 0)
        return true;
    if ((ready & (kEpollIn | kEpollRdHup)) != 0 && tokens.in != trigger.seen.in)
        return true;
    return (ready & kEpollOut) != 0 && tokens.out != trigger.seen.out;
}

// Decide one look at an EPOLLET / EPOLLONESHOT watch and record it. `epoch` is
// the value the watch had when it was sampled, `tokens` were read before
// `ready`, so a change in between is reported again and never missed.
// `next_epoch` replaces the epoch if the event is reported: of two waiters
// that saw the same event only one gets it.
inline EpollVerdict EpollTriggerTake(EpollTrigger& trigger, u64 epoch, u32 events, u32 ready, const EpollTokens& tokens,
                                     u64 next_epoch)
{
    if (trigger.epoch != epoch)
        return EpollVerdict::Lost;
    if (ready == 0 || ((events & kEpollEdge) != 0 && !EpollEdgeFires(trigger, ready, tokens)))
    {
        trigger.last_ready = ready;
        return EpollVerdict::Quiet;
    }
    trigger = {false, (events & kEpollOneShot) != 0, ready, next_epoch, tokens};
    return EpollVerdict::Report;
}

} // namespace duetos::subsystems::linux::internal

#pragma once

/*
 * DuetOS -- Linux ABI: per-signal siginfo queue and per-thread
 * pending sets (pure data + rules).
 *
 * Linux keeps a `struct sigqueue` per queued signal carrying the
 * sender's siginfo (si_code, si_pid, si_uid, si_value, timer id and
 * overrun). Standard signals (1..31) coalesce: a second send while
 * one is pending adds nothing. Real-time signals (32..64) queue one
 * entry per send, bounded by RLIMIT_SIGPENDING; kill()/tgkill()
 * (si_code >= 0) may exceed the rlimit while sigqueue()-style sends
 * (si_code < 0) fail with -EAGAIN.
 *
 * The process-wide pending *bitmap* stays the publication source of
 * truth (Process::linux_pending_signals, atomic). This queue only
 * carries the info for each pending instance. Thread-directed signals
 * (tgkill, tkill, rt_tgsigqueueinfo, SIGEV_THREAD_ID timers) live in a
 * small per-thread pending table instead of the process bitmap so only
 * the named thread can take them.
 *
 * Everything here is a pure value transform over caller-owned storage;
 * the kernel wraps every call in Process::linux_sigqueue_lock
 * (process.cpp). No allocation, no locks, freestanding, host-testable
 * (tests/host/test_linux_ipc_signal_depth_wave25.cpp).
 *
 * Thread affinity: none (caller serializes).
 */

#include "util/types.h"

namespace duetos::core
{

// si_code values (asm-generic/siginfo.h).
inline constexpr i32 kLinuxSiUserCode = 0;      // SI_USER: kill(), raise()
inline constexpr i32 kLinuxSiKernelCode = 0x80; // SI_KERNEL
inline constexpr i32 kLinuxSiQueueCode = -1;    // SI_QUEUE: sigqueue()
inline constexpr i32 kLinuxSiTimerCode = -2;    // SI_TIMER: POSIX timer expiry
inline constexpr i32 kLinuxSiTkillCode = -6;    // SI_TKILL: tkill()/tgkill()
inline constexpr i32 kLinuxCldExitedCode = 1;   // CLD_EXITED
inline constexpr i32 kLinuxCldKilledCode = 2;   // CLD_KILLED

inline constexpr u32 kLinuxSigRtMin = 32;
inline constexpr u32 kLinuxSigMaxNum = 64;

// Kernel-side record of one queued signal. The union-shaped fields
// mirror the Linux siginfo_t members that share storage:
//   _kill / _rt  : pid = si_pid,   uid = si_uid,     value = si_value
//   _timer       : pid = si_tid (timer id), uid = si_overrun, value = si_value
//   _sigchld     : pid = si_pid,   uid = si_uid,     status = si_status
struct LinuxSigInfo
{
    u32 signo;
    i32 errno_value;
    i32 code;
    i32 pid;
    u32 uid;
    i32 status;
    u64 value;
};

struct LinuxSigQueueEntry
{
    LinuxSigInfo info;
    u64 target_tid; // 0 = process-wide; otherwise the one thread that may take it
};

// Hard ceiling on queued instances per process. RLIMIT_SIGPENDING (the
// soft cap stored in Process::linux_rlimit_sigpending_cur) can only lower
// it. 32 covers every RT signal once plus standard-signal info.
inline constexpr u32 kLinuxSigQueueCap = 32;

struct LinuxSigQueue
{
    LinuxSigQueueEntry entries[kLinuxSigQueueCap]; // FIFO, [0, count) live
    u32 count;
    u32 _pad;
};

// One thread's private pending set. tid == 0 marks a free slot.
struct LinuxThreadSigPending
{
    u64 tid;
    u64 pending;
};
inline constexpr u32 kLinuxThreadSigPendingCap = 16;

inline constexpr bool LinuxSigIsRealtime(u32 signo)
{
    return signo >= kLinuxSigRtMin && signo <= kLinuxSigMaxNum;
}

inline constexpr u64 LinuxSigQueueBit(u32 signo)
{
    return signo >= 1 && signo <= kLinuxSigMaxNum ? (1ULL << (signo - 1U)) : 0;
}

enum class LinuxSigAdmit : u8
{
    Queue,     // append an entry and publish the pending bit
    Coalesced, // standard signal already pending: nothing to add
    NoInfo,    // publish the bit without an entry (queue full, override)
    Again,     // refuse with -EAGAIN (rt sigqueue over RLIMIT_SIGPENDING)
};

// Linux __send_signal()/__sigqueue_alloc() admission. `already_pending`
// is whether `signo` is pending in the destination set (process bitmap
// or the target thread's set). `override_rlimit` is Linux's
// `info->si_code >= 0` (kill/tkill/kernel sources); a negative si_code
// (sigqueue, timers via userspace) must respect the rlimit. An
// RLIMIT_SIGPENDING of 0 refuses every non-override rt send.
inline constexpr LinuxSigAdmit LinuxSigQueueAdmit(const LinuxSigQueue& q, u32 signo, bool already_pending,
                                                  u64 rlimit_sigpending, bool override_rlimit)
{
    if (!LinuxSigIsRealtime(signo) && already_pending)
        return LinuxSigAdmit::Coalesced;
    const bool full = q.count >= kLinuxSigQueueCap;
    const bool over_rlimit = static_cast<u64>(q.count) >= rlimit_sigpending;
    if (full || (over_rlimit && !override_rlimit))
    {
        if (LinuxSigIsRealtime(signo) && !override_rlimit)
            return LinuxSigAdmit::Again;
        return LinuxSigAdmit::NoInfo;
    }
    return LinuxSigAdmit::Queue;
}

inline constexpr bool LinuxSigQueuePush(LinuxSigQueue* q, const LinuxSigQueueEntry& entry)
{
    if (q == nullptr || q->count >= kLinuxSigQueueCap)
        return false;
    q->entries[q->count] = entry;
    ++q->count;
    return true;
}

// Re-insert at the head (rollback of a take whose delivery failed), so
// the restored instance is the next one taken for its signal. Returns
// false, changing nothing, when the queue is full: a rollback never drops
// another queued instance's siginfo to make room (concurrent senders
// filled the slot the take freed). The caller still re-publishes the
// pending bit, so the restored signal is delivered without queued info,
// exactly like a queue-full send.
inline constexpr bool LinuxSigQueuePushFront(LinuxSigQueue* q, const LinuxSigQueueEntry& entry)
{
    if (q == nullptr || q->count >= kLinuxSigQueueCap)
        return false;
    for (u32 i = q->count; i > 0; --i)
        q->entries[i] = q->entries[i - 1U];
    q->entries[0] = entry;
    ++q->count;
    return true;
}

inline constexpr u32 LinuxSigQueueCountFor(const LinuxSigQueue& q, u32 signo, u64 target_tid)
{
    u32 n = 0;
    for (u32 i = 0; i < q.count; ++i)
    {
        if (q.entries[i].info.signo == signo && q.entries[i].target_tid == target_tid)
            ++n;
    }
    return n;
}

struct LinuxSigTakeResult
{
    bool found; // an entry was removed into *out
    bool more;  // another entry for the same (signo, target_tid) remains
};

// Remove the oldest entry for (signo, target_tid). FIFO among the
// matching entries; unrelated entries keep their relative order.
inline constexpr LinuxSigTakeResult LinuxSigQueueTake(LinuxSigQueue* q, u32 signo, u64 target_tid, LinuxSigInfo* out)
{
    LinuxSigTakeResult r{false, false};
    if (q == nullptr)
        return r;
    for (u32 i = 0; i < q->count; ++i)
    {
        const LinuxSigQueueEntry& e = q->entries[i];
        if (e.info.signo != signo || e.target_tid != target_tid)
            continue;
        if (out != nullptr)
            *out = e.info;
        for (u32 j = i + 1U; j < q->count; ++j)
            q->entries[j - 1U] = q->entries[j];
        --q->count;
        q->entries[q->count] = LinuxSigQueueEntry{};
        r.found = true;
        r.more = LinuxSigQueueCountFor(*q, signo, target_tid) != 0;
        return r;
    }
    return r;
}

// Drop every entry for `target_tid` (thread exit: Linux discards a dead
// thread's private pending set). Returns the number removed.
inline constexpr u32 LinuxSigQueueDropThread(LinuxSigQueue* q, u64 target_tid)
{
    if (q == nullptr || target_tid == 0)
        return 0;
    u32 kept = 0;
    u32 dropped = 0;
    for (u32 i = 0; i < q->count; ++i)
    {
        if (q->entries[i].target_tid == target_tid)
        {
            ++dropped;
            continue;
        }
        q->entries[kept++] = q->entries[i];
    }
    for (u32 i = kept; i < q->count; ++i)
        q->entries[i] = LinuxSigQueueEntry{};
    q->count = kept;
    return dropped;
}

// Drop every process-wide and thread-directed entry for `signo`
// (Linux flush_sigqueue_mask when a disposition becomes SIG_IGN).
inline constexpr u32 LinuxSigQueueDropSigno(LinuxSigQueue* q, u32 signo)
{
    if (q == nullptr)
        return 0;
    u32 kept = 0;
    u32 dropped = 0;
    for (u32 i = 0; i < q->count; ++i)
    {
        if (q->entries[i].info.signo == signo)
        {
            ++dropped;
            continue;
        }
        q->entries[kept++] = q->entries[i];
    }
    for (u32 i = kept; i < q->count; ++i)
        q->entries[i] = LinuxSigQueueEntry{};
    q->count = kept;
    return dropped;
}

// ---- per-thread pending table ----

inline constexpr u64 LinuxThreadSigPendingGet(const LinuxThreadSigPending* table, u32 cap, u64 tid)
{
    if (table == nullptr || tid == 0)
        return 0;
    for (u32 i = 0; i < cap; ++i)
    {
        if (table[i].tid == tid)
            return table[i].pending;
    }
    return 0;
}

// OR `bit` into tid's set, allocating a slot on first use. False when
// the table is full (the caller falls back to the process-wide set).
inline constexpr bool LinuxThreadSigPendingSet(LinuxThreadSigPending* table, u32 cap, u64 tid, u64 bit)
{
    if (table == nullptr || tid == 0 || bit == 0)
        return false;
    i64 free_slot = -1;
    for (u32 i = 0; i < cap; ++i)
    {
        if (table[i].tid == tid)
        {
            table[i].pending |= bit;
            return true;
        }
        if (table[i].tid == 0 && free_slot < 0)
            free_slot = static_cast<i64>(i);
    }
    if (free_slot < 0)
        return false;
    table[free_slot].tid = tid;
    table[free_slot].pending = bit;
    return true;
}

// Clear `bit` in tid's set; a slot whose set becomes empty is freed.
// Returns whether the bit was set.
inline constexpr bool LinuxThreadSigPendingClear(LinuxThreadSigPending* table, u32 cap, u64 tid, u64 bit)
{
    if (table == nullptr || tid == 0 || bit == 0)
        return false;
    for (u32 i = 0; i < cap; ++i)
    {
        if (table[i].tid != tid)
            continue;
        const bool was = (table[i].pending & bit) != 0;
        table[i].pending &= ~bit;
        if (table[i].pending == 0)
            table[i].tid = 0;
        return was;
    }
    return false;
}

inline constexpr void LinuxThreadSigPendingRelease(LinuxThreadSigPending* table, u32 cap, u64 tid)
{
    if (table == nullptr || tid == 0)
        return;
    for (u32 i = 0; i < cap; ++i)
    {
        if (table[i].tid == tid)
        {
            table[i].tid = 0;
            table[i].pending = 0;
        }
    }
}

} // namespace duetos::core

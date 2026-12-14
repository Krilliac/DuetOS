#pragma once

/*
 * DuetOS — portable io_uring ring engine (split out of fs/io_uring.h).
 *
 * Freestanding C++23 state machine shared by the kernel (fs/io_uring.cpp)
 * and the host unit tests. It operates on caller-provided page slices and
 * dispatches I/O through `IoUringBackendOps`.
 *
 * Ownership / threading: the engine owns no memory beyond its own members
 * and has no lock. Every mutating call must run under the caller's
 * exclusive-enter ownership (`IoUringExclusiveGuard` in the kernel); it is
 * not safe to call two members concurrently. No member allocates.
 *
 * Completion-queue contract (IORING_FEAT_NODROP):
 *   An SQE is admitted only while the CQ has a free slot and the deferred-
 *   completion backlog is empty; otherwise submission stops
 *   (`LastSubmitBlocked`) and the SQE stays offered. Armed POLL_ADD /
 *   TIMEOUT requests and parked link successors reserve no CQ slot, so an
 *   empty CQ never blocks submission (a POLL_REMOVE can always cancel). A
 *   CQE that meets a full CQ — a deferred completion, or the CQE of the one
 *   synchronous SQE whose slot a deferred completion took — waits in a
 *   bounded FIFO backlog (IORING_SQ_CQ_OVERFLOW set while it is non-empty)
 *   and is flushed in order as user space reaps. Every armed or parked
 *   request yields exactly one CQE and none is created while the backlog is
 *   non-empty, so kIoUringMaxBacklogCqes always suffices. `cq_overflow`
 *   counts only CQEs lost if that bound were ever exceeded.
 *
 * Ordering contract:
 *   IOSQE_IO_LINK / IOSQE_IO_HARDLINK successors of a request that defers
 *   (a POLL_ADD that is not ready yet, a TIMEOUT) are consumed from the SQ
 *   ring into a bounded park and start only after the predecessor posts. A
 *   failed IO_LINK predecessor (res < 0, which includes an expired TIMEOUT's
 *   -ETIME and a POLL_REMOVE's -ECANCELED) cancels them with -ECANCELED.
 *   IOSQE_IO_DRAIN waits, unconsumed in the SQ ring, until nothing is in
 *   flight, and while a drained request is itself in flight nothing after it
 *   starts. SQEs left unconsumed by a drain or by CQ backpressure stay
 *   "offered" and are re-driven by later `DrainAndExecute` / `PollPending`
 *   calls, including an io_uring_enter that passes to_submit = 0.
 */

#include "fs/io_uring.h"

namespace duetos::fs
{

inline constexpr u32 kIoUringMaxParkedSqes = 16;
inline constexpr u8 kIoUringNoPark = 0xFF;

// Deferred-completion backlog: one CQE per request that can be armed or
// parked at once, plus the CQE of the synchronous SQE whose free slot a
// deferred completion took (41 x 16 B = 656 B per ring).
inline constexpr u32 kIoUringMaxBacklogCqes =
    kIoUringMaxPendingPolls + kIoUringMaxPendingTimeouts + kIoUringMaxParkedSqes + 1u;

// How a parked chain reacts to its predecessor's result.
inline constexpr u8 kIoUringChainNone = 0;
inline constexpr u8 kIoUringChainLink = 1;     // res < 0 cancels the successors
inline constexpr u8 kIoUringChainHardlink = 2; // successors run whatever res is

// GETEVENTS re-check period when nothing else bounds a sleep (10 ticks =
// 100 ms at 100 Hz).
// GAP: signal publication does not wake a ring's CQ wait queue, so an idle
// wait notices a signal only at its next `IoUringBackendOps::interrupted`
// re-check — revisit when Linux signal publication can wake foreign queues.
inline constexpr u64 kIoUringWaitRecheckTicks = 10;

struct IoUringMemoryView
{
    u8* ring_pages[kIoUringMaxRingPages] = {};
    u32 ring_page_count = 0;
    u8* sqe_pages[kIoUringMaxSqePages] = {};
    u32 sqe_page_count = 0;
};

struct IoUringPollReq
{
    bool active = false;
    bool drain = false; // IOSQE_IO_DRAIN: later SQEs wait for this CQE
    u8 chain_kind = kIoUringChainNone;
    u8 chain_head = kIoUringNoPark; // first parked successor
    i32 fd = -1;
    u32 events = 0;
    u32 _pad2 = 0;
    u64 user_data = 0;
};

struct IoUringTimeoutReq
{
    bool active = false;
    bool drain = false;
    u8 chain_kind = kIoUringChainNone;
    u8 chain_head = kIoUringNoPark;
    u8 _pad[4] = {};
    u64 deadline_tick = 0;
    u64 target_cqe_total = 0; // 0 = pure timer; >0 = also complete once cqe_posted >= target
    u64 user_data = 0;
};

// One link successor held until its predecessor posts. `next` threads the
// successors of one chain in submission order.
struct IoUringParkedSqe
{
    IoUringSqe sqe{};
    bool used = false;
    u8 next = kIoUringNoPark;
    u8 _pad[6] = {};
};

// Copies `len` bytes of kernel ring state to user ring offset `ring_offset`
// (IORING_SETUP_NO_MMAP publication). False = fault.
using IoUringCopyOutFn = bool (*)(void* ctx, u64 ring_offset, const void* src, u64 len);

// =========================================================================
// GETEVENTS wait planning (pure; the kernel loop executes the plan)
// =========================================================================

enum class IoUringWaitAction : u8
{
    Done,        // min_complete CQEs are ready
    Interrupted, // a deliverable signal is pending: -EINTR
    TimedOut,    // the caller's ext-arg timeout passed: -ETIME
    Sleep,       // block for `ticks` (0 = re-sweep at once) and re-plan
};

struct IoUringWaitInputs
{
    u32 ready = 0;
    u32 min_complete = 0;
    bool interrupted = false;
    u64 now = 0;
    bool has_deadline = false; // caller-supplied timeout
    u64 deadline = 0;
    bool has_polls = false;   // armed POLL_ADD (readiness is probed, not signalled)
    bool has_timeout = false; // armed TIMEOUT SQE
    u64 earliest_timeout = 0;
};

struct IoUringWaitPlan
{
    IoUringWaitAction action = IoUringWaitAction::Done;
    u64 ticks = 0;
};

/// Decide the next step of an io_uring_enter(GETEVENTS) wait. An idle ring
/// keeps waiting (Linux blocks until a CQE, the timeout, or a signal); it
/// never returns early just because nothing is armed.
inline constexpr IoUringWaitPlan IoUringPlanWait(const IoUringWaitInputs& in)
{
    if (in.ready >= in.min_complete)
    {
        return {IoUringWaitAction::Done, 0};
    }
    if (in.interrupted)
    {
        return {IoUringWaitAction::Interrupted, 0};
    }
    if (in.has_deadline && in.now >= in.deadline)
    {
        return {IoUringWaitAction::TimedOut, 0};
    }
    u64 step = in.has_polls ? 1ULL : kIoUringWaitRecheckTicks;
    if (in.has_timeout)
    {
        const u64 rem = (in.earliest_timeout > in.now) ? (in.earliest_timeout - in.now) : 0ULL;
        step = (rem < step) ? rem : step;
    }
    if (in.has_deadline)
    {
        const u64 rem = in.deadline - in.now;
        step = (rem < step) ? rem : step;
    }
    return {IoUringWaitAction::Sleep, step};
}

// =========================================================================
// IoUringEngine
// =========================================================================

class IoUringEngine
{
  public:
    bool Init(u32 sq_entries, u32 cq_entries, const IoUringMemoryView& mem)
    {
        if (sq_entries < kIoUringMinEntries || sq_entries > kIoUringMaxEntries ||
            (sq_entries & (sq_entries - 1u)) != 0 || cq_entries < sq_entries || cq_entries > kIoUringMaxCqEntries ||
            (cq_entries & (cq_entries - 1u)) != 0)
        {
            return false;
        }
        const u32 need_ring = IoUringRingPageCount(cq_entries);
        const u32 need_sqe = IoUringSqePageCount(sq_entries);
        if (mem.ring_page_count < need_ring || mem.sqe_page_count < need_sqe || need_ring > kIoUringMaxRingPages ||
            need_sqe > kIoUringMaxSqePages)
        {
            return false;
        }
        for (u32 i = 0; i < need_ring; ++i)
        {
            if (mem.ring_pages[i] == nullptr)
            {
                return false;
            }
        }
        for (u32 i = 0; i < need_sqe; ++i)
        {
            if (mem.sqe_pages[i] == nullptr)
            {
                return false;
            }
        }

        Reset();
        m_mem = mem;
        m_sq_entries = sq_entries;
        m_cq_entries = cq_entries;

        IoUringRingHeader* hdr = Header();
        *hdr = IoUringRingHeader{};
        hdr->sq_ring_mask = sq_entries - 1u;
        hdr->sq_ring_entries = sq_entries;
        hdr->cq_ring_mask = cq_entries - 1u;
        hdr->cq_ring_entries = cq_entries;
        return true;
    }

    /// Return to the default-constructed state in place (no temporary copy:
    /// the kernel calls this under a spinlock on a pool slot).
    void Reset()
    {
        m_mem = IoUringMemoryView{};
        m_sq_entries = 0;
        m_cq_entries = 0;
        for (u32 i = 0; i < kIoUringMaxRegBuffers; ++i)
        {
            m_reg_buffers[i] = IoUringIovec{};
        }
        m_reg_buffer_count = 0;
        for (u32 i = 0; i < kIoUringMaxRegFiles; ++i)
        {
            m_reg_files[i] = -1;
            m_reg_file_ids[i] = 0;
        }
        m_reg_file_count = 0;
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            m_polls[i] = IoUringPollReq{};
        }
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            m_timeouts[i] = IoUringTimeoutReq{};
        }
        for (u32 i = 0; i < kIoUringMaxParkedSqes; ++i)
        {
            m_park[i] = IoUringParkedSqe{};
        }
        m_parked_count = 0;
        for (u32 i = 0; i < kIoUringMaxBacklogCqes; ++i)
        {
            m_backlog[i] = IoUringCqe{};
        }
        m_backlog_head = 0;
        m_backlog_count = 0;
        m_cqe_posted_total = 0;
        m_sqes_consumed = 0;
        m_offered = 0;
        m_link_failed = false;
        m_submit_blocked = false;
    }

    void PopulateParams(IoUringParams* p, u32 flags) const
    {
        if (p == nullptr)
        {
            return;
        }
        p->sq_entries = m_sq_entries;
        p->cq_entries = m_cq_entries;
        p->flags = flags;
        p->features = kIoUringFeatures;
        p->sq_off = IoSqringOffsets{};
        p->sq_off.head = kHdrSqHead;
        p->sq_off.tail = 4;
        p->sq_off.ring_mask = 8;
        p->sq_off.ring_entries = 12;
        p->sq_off.flags = kHdrSqFlags;
        p->sq_off.dropped = kHdrSqDropped;
        p->sq_off.array = kIoUringSqArrayOffset;
        p->cq_off = IoCqringOffsets{};
        p->cq_off.head = 24;
        p->cq_off.tail = kHdrCqTail;
        p->cq_off.ring_mask = 32;
        p->cq_off.ring_entries = 36;
        p->cq_off.overflow = kHdrCqOverflow;
        p->cq_off.cqes = kIoUringCqesOffset;
        p->cq_off.flags = 44;
    }

    IoUringRingHeader* Header() { return reinterpret_cast<IoUringRingHeader*>(m_mem.ring_pages[0]); }
    const IoUringRingHeader* Header() const { return reinterpret_cast<const IoUringRingHeader*>(m_mem.ring_pages[0]); }

    u32* SqArray() { return reinterpret_cast<u32*>(m_mem.ring_pages[0] + kIoUringSqArrayOffset); }
    const u32* SqArray() const { return reinterpret_cast<const u32*>(m_mem.ring_pages[0] + kIoUringSqArrayOffset); }

    IoUringSqe* SqeAt(u32 idx)
    {
        if (idx >= m_sq_entries)
        {
            return nullptr;
        }
        const u32 pg = idx / kIoUringSqesPerPage;
        const u32 off = (idx % kIoUringSqesPerPage) * static_cast<u32>(sizeof(IoUringSqe));
        return reinterpret_cast<IoUringSqe*>(m_mem.sqe_pages[pg] + off);
    }

    const IoUringSqe* SqeAt(u32 idx) const
    {
        if (idx >= m_sq_entries)
        {
            return nullptr;
        }
        const u32 pg = idx / kIoUringSqesPerPage;
        const u32 off = (idx % kIoUringSqesPerPage) * static_cast<u32>(sizeof(IoUringSqe));
        return reinterpret_cast<const IoUringSqe*>(m_mem.sqe_pages[pg] + off);
    }

    IoUringCqe* CqeAt(u32 idx)
    {
        if (idx >= m_cq_entries)
        {
            return nullptr;
        }
        const u32 pg = 1u + (idx / kIoUringCqesPerPage);
        const u32 off = (idx % kIoUringCqesPerPage) * static_cast<u32>(sizeof(IoUringCqe));
        return reinterpret_cast<IoUringCqe*>(m_mem.ring_pages[pg] + off);
    }

    u32 SqEntries() const { return m_sq_entries; }
    u32 CqEntries() const { return m_cq_entries; }
    u32 CqReadyCount() const
    {
        const IoUringRingHeader* hdr = Header();
        return hdr->cq_tail - hdr->cq_head;
    }
    u32 RegBufferCount() const { return m_reg_buffer_count; }
    u32 RegFileCount() const { return m_reg_file_count; }
    u32 ParkedCount() const { return m_parked_count; }
    u32 OfferedCount() const { return m_offered; }
    /// CQEs waiting for CQ room (IORING_SQ_CQ_OVERFLOW is set while non-zero).
    u32 BacklogCount() const { return m_backlog_count; }
    u64 SqesConsumed() const { return m_sqes_consumed; }
    /// CQEs written into the CQ ring (backlogged ones count when flushed).
    u64 CqePostedTotal() const { return m_cqe_posted_total; }
    /// True when the last DrainAndExecute stopped because the CQ was full.
    bool LastSubmitBlocked() const { return m_submit_blocked; }

    i32 RegisterBuffers(const IoUringIovec* iovs, u32 nr_args)
    {
        if (m_reg_buffer_count != 0)
        {
            return kIoUringErrBusy;
        }
        if (iovs == nullptr || nr_args == 0 || nr_args > kIoUringMaxRegBuffers)
        {
            return kIoUringErrInval;
        }
        for (u32 i = 0; i < nr_args; ++i)
        {
            if (iovs[i].base == 0 || iovs[i].len == 0 || iovs[i].len > kIoUringMaxRegBufBytes ||
                iovs[i].base > (~u64{0} - iovs[i].len))
            {
                return kIoUringErrFault;
            }
        }
        for (u32 i = 0; i < nr_args; ++i)
        {
            m_reg_buffers[i] = iovs[i];
        }
        m_reg_buffer_count = nr_args;
        return 0;
    }

    i32 UnregisterBuffers()
    {
        if (m_reg_buffer_count == 0)
        {
            return kIoUringErrNxio;
        }
        for (u32 i = 0; i < kIoUringMaxRegBuffers; ++i)
        {
            m_reg_buffers[i] = IoUringIovec{};
        }
        m_reg_buffer_count = 0;
        return 0;
    }

    /// `identities[i]` is the IoUringFdIdentityToken of `fds[i]` at
    /// registration; a fixed-file SQE fails with -EBADF once the fd number no
    /// longer names that descriptor. nullptr / 0 = not checked.
    i32 RegisterFiles(const i32* fds, u32 nr_args, const u64* identities = nullptr)
    {
        if (m_reg_file_count != 0)
        {
            return kIoUringErrBusy;
        }
        if (fds == nullptr || nr_args == 0 || nr_args > kIoUringMaxRegFiles)
        {
            return kIoUringErrInval;
        }
        for (u32 i = 0; i < nr_args; ++i)
        {
            m_reg_files[i] = fds[i];
            m_reg_file_ids[i] = (identities != nullptr) ? identities[i] : 0ULL;
        }
        m_reg_file_count = nr_args;
        return 0;
    }

    i32 UnregisterFiles()
    {
        if (m_reg_file_count == 0)
        {
            return kIoUringErrNxio;
        }
        for (u32 i = 0; i < kIoUringMaxRegFiles; ++i)
        {
            m_reg_files[i] = -1;
            m_reg_file_ids[i] = 0;
        }
        m_reg_file_count = 0;
        return 0;
    }

    /// Post one CQE: straight into the CQ when it has room and nothing is
    /// backlogged ahead of it, else at the end of the backlog (completion
    /// order is kept). False only if the backlog bound were exceeded; that
    /// CQE is counted in cq_overflow instead of overwriting anything.
    bool PushCqe(u64 user_data, i32 res, u32 flags = 0)
    {
        IoUringRingHeader* hdr = Header();
        if (m_backlog_count == 0 && CqReadyCount() < m_cq_entries)
        {
            WriteCqe(user_data, res, flags);
            return true;
        }
        if (m_backlog_count >= kIoUringMaxBacklogCqes)
        {
            ++hdr->cq_overflow;
            return false;
        }
        u32 idx = m_backlog_head + m_backlog_count;
        idx = (idx >= kIoUringMaxBacklogCqes) ? (idx - kIoUringMaxBacklogCqes) : idx;
        m_backlog[idx].user_data = user_data;
        m_backlog[idx].res = res;
        m_backlog[idx].flags = flags;
        ++m_backlog_count;
        hdr->sq_flags |= kIoUringSqCqOverflow;
        return true;
    }

    /// Move backlogged CQEs into the CQ, oldest first, while it has room.
    void FlushBacklog()
    {
        while (m_backlog_count != 0 && CqReadyCount() < m_cq_entries)
        {
            const IoUringCqe c = m_backlog[m_backlog_head];
            WriteCqe(c.user_data, c.res, c.flags);
            m_backlog_head = (m_backlog_head + 1u == kIoUringMaxBacklogCqes) ? 0u : m_backlog_head + 1u;
            --m_backlog_count;
        }
        if (m_backlog_count == 0)
        {
            Header()->sq_flags &= ~kIoUringSqCqOverflow;
        }
    }

    bool HasPendingAsync() const { return HasPendingPolls() || ArmedTimeoutCount() != 0; }

    bool HasPendingPolls() const
    {
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            if (m_polls[i].active)
            {
                return true;
            }
        }
        return false;
    }

    bool EarliestTimeoutDeadline(u64* out_tick) const
    {
        bool found = false;
        u64 best = ~u64{0};
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            if (m_timeouts[i].active && (!found || m_timeouts[i].deadline_tick < best))
            {
                best = m_timeouts[i].deadline_tick;
                found = true;
            }
        }
        if (found && out_tick != nullptr)
        {
            *out_tick = best;
        }
        return found;
    }

    /// True when a synchronous CQE can go straight into the CQ.
    bool CqHasRoom() const { return m_backlog_count == 0 && CqReadyCount() < m_cq_entries; }

    /// Flush the backlog into reaped CQ room, evaluate armed POLL_ADD and
    /// TIMEOUT requests (posting CQEs for ready or expired ones and starting
    /// their parked link successors), then re-drive any offered-but-
    /// unconsumed SQEs. Returns the number of armed requests that completed.
    u32 PollPending(const IoUringBackendOps& ops)
    {
        FlushBacklog();
        const u32 completed = SweepAsync(ops);
        if (m_offered != 0)
        {
            (void)DrainAndExecute(0, ops);
        }
        return completed;
    }

    /// Consume up to max(`to_submit`, offered) SQEs in ring order and execute
    /// each via `ops`. Honours IOSQE_IO_LINK (a failure cancels the rest of
    /// the chain with -ECANCELED), IOSQE_IO_HARDLINK, IOSQE_IO_DRAIN and
    /// IOSQE_FIXED_FILE. Stops early, leaving SQEs unconsumed and offered,
    /// when a drain must wait or the CQ is full. Returns the number of
    /// SQEs consumed (sq_array entries naming an invalid SQE are dropped and
    /// not counted).
    u32 DrainAndExecute(u32 to_submit, const IoUringBackendOps& ops)
    {
        IoUringRingHeader* hdr = Header();
        m_submit_blocked = false;
        FlushBacklog();
        const u32 available = hdr->sq_tail - hdr->sq_head;
        u32 limit = (to_submit > m_offered) ? to_submit : m_offered;
        limit = (limit < available) ? limit : available;
        limit = (limit < m_sq_entries) ? limit : m_sq_entries;

        u32 consumed = 0;
        u32 step = 0;
        while (step < limit)
        {
            if (DrainBarrierActive())
            {
                break; // an in-flight IOSQE_IO_DRAIN request holds everything after it
            }
            if (!CqHasRoom())
            {
                m_submit_blocked = true; // reap CQEs, then retry (the CQ is not empty)
                break;
            }
            const u32 sqe_idx = SqArray()[hdr->sq_head & (m_sq_entries - 1u)];
            if (sqe_idx >= m_sq_entries)
            {
                hdr->sq_head = hdr->sq_head + 1u;
                ++hdr->sq_dropped;
                ++step;
                continue;
            }
            const IoUringSqe sqe = *SqeAt(sqe_idx);
            const bool has_link = (sqe.flags & kIoSqeIoLink) != 0;
            const bool continues_chain = has_link || (sqe.flags & kIoSqeIoHardlink) != 0;

            if (!m_link_failed && (sqe.flags & kIoSqeIoDrain) != 0)
            {
                (void)SweepAsync(ops);
                if (HasPendingAsync())
                {
                    break; // the drain starts only once nothing is in flight
                }
                if (!CqHasRoom())
                {
                    // The sweep's CQEs filled the CQ: start nothing new while
                    // the backlog is non-empty (that keeps it bounded).
                    m_submit_blocked = true;
                    break;
                }
            }
            // A request that may defer takes its chain along: if it arms, the
            // successors are parked (they reserve no CQ slot).
            const u32 tail =
                (!m_link_failed && continues_chain && MayDefer(sqe.opcode)) ? CountChainTail(limit - step - 1u) : 0u;

            hdr->sq_head = hdr->sq_head + 1u;
            ++step;
            ++consumed;

            if (m_link_failed)
            {
                (void)PushCqe(sqe.user_data, kIoUringErrCanceled, 0);
                if (!continues_chain)
                {
                    m_link_failed = false;
                }
                continue;
            }

            ArmedRef armed{};
            i32 res = ExecuteOneSqe(sqe, ops, &armed);
            if (armed.kind != kArmedNone)
            {
                if (tail == 0)
                {
                    SetArmedChain(armed, (sqe.flags & kIoSqeIoDrain) != 0, kIoUringChainNone, kIoUringNoPark);
                    m_link_failed = false;
                    continue;
                }
                if (tail <= kIoUringMaxParkedSqes - m_parked_count)
                {
                    const u8 head = ParkFromRing(tail, &step, &consumed);
                    SetArmedChain(armed, (sqe.flags & kIoSqeIoDrain) != 0,
                                  has_link ? kIoUringChainLink : kIoUringChainHardlink, head);
                    m_link_failed = false;
                    continue;
                }
                // GAP: a deferred request whose chain tail does not fit the
                // 16-entry park fails with -ENOMEM (the same limit shape as
                // the 16-entry poll table) — revisit if real workloads build
                // longer chains behind a POLL_ADD / TIMEOUT.
                Disarm(armed);
                res = kIoUringErrNomem;
            }
            (void)PushCqe(sqe.user_data, res, 0);
            if (has_link && res < 0)
            {
                m_link_failed = true;
            }
            else if (!continues_chain)
            {
                m_link_failed = false;
            }
        }

        if (step == limit)
        {
            m_offered = 0;
            m_link_failed = false; // a chain ends with the submission that carried it
        }
        else
        {
            m_offered = limit - step;
        }
        m_sqes_consumed += consumed;
        return consumed;
    }

    /// IORING_SETUP_NO_MMAP publication of kernel ring state to the user
    /// ring: the CQE array first, then only kernel-owned header fields, with
    /// cq_tail last so a reader that sees the new tail sees its CQEs. User-
    /// owned sq_tail, cq_head and cq_flags are never written. `full_header`
    /// (setup only) publishes the whole initial header after the CQEs.
    bool PublishToUser(IoUringCopyOutFn copy_out, void* ctx, bool full_header) const
    {
        if (copy_out == nullptr)
        {
            return false;
        }
        const u64 total_cqe_bytes = static_cast<u64>(m_cq_entries) * sizeof(IoUringCqe);
        u64 copied = 0;
        for (u32 pg = 1; pg < m_mem.ring_page_count && copied < total_cqe_bytes; ++pg)
        {
            u64 chunk = total_cqe_bytes - copied;
            chunk = (chunk > kIoUringPageBytes) ? kIoUringPageBytes : chunk;
            if (!copy_out(ctx, kIoUringCqesOffset + copied, m_mem.ring_pages[pg], chunk))
            {
                return false;
            }
            copied += chunk;
        }
        const IoUringRingHeader* hdr = Header();
        if (full_header)
        {
            return copy_out(ctx, 0, hdr, sizeof(*hdr));
        }
        return copy_out(ctx, kHdrSqHead, &hdr->sq_head, sizeof(u32)) &&
               copy_out(ctx, kHdrSqFlags, &hdr->sq_flags, sizeof(u32)) &&
               copy_out(ctx, kHdrSqDropped, &hdr->sq_dropped, sizeof(u32)) &&
               copy_out(ctx, kHdrCqOverflow, &hdr->cq_overflow, sizeof(u32)) &&
               copy_out(ctx, kHdrCqTail, &hdr->cq_tail, sizeof(u32));
    }

  private:
    // IoUringRingHeader field offsets published by PopulateParams.
    static constexpr u32 kHdrSqHead = 0;
    static constexpr u32 kHdrSqFlags = 16;
    static constexpr u32 kHdrSqDropped = 20;
    static constexpr u32 kHdrCqTail = 28;
    static constexpr u32 kHdrCqOverflow = 40;

    static constexpr u8 kArmedNone = 0;
    static constexpr u8 kArmedPoll = 1;
    static constexpr u8 kArmedTimeout = 2;

    struct ArmedRef
    {
        u8 kind = kArmedNone;
        u8 index = 0;
    };

    static constexpr bool MayDefer(u8 opcode) { return opcode == kIoUringOpPollAdd || opcode == kIoUringOpTimeout; }

    /// Write one CQE at cq_tail (caller checked that the CQ has room).
    void WriteCqe(u64 user_data, i32 res, u32 flags)
    {
        IoUringRingHeader* hdr = Header();
        IoUringCqe* slot = CqeAt(hdr->cq_tail & (m_cq_entries - 1u));
        slot->user_data = user_data;
        slot->res = res;
        slot->flags = flags;
        hdr->cq_tail = hdr->cq_tail + 1u;
        ++m_cqe_posted_total;
    }

    u32 ArmedPollCount() const
    {
        u32 n = 0;
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            n += m_polls[i].active ? 1u : 0u;
        }
        return n;
    }

    u32 ArmedTimeoutCount() const
    {
        u32 n = 0;
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            n += m_timeouts[i].active ? 1u : 0u;
        }
        return n;
    }

    bool DrainBarrierActive() const
    {
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            if (m_polls[i].active && m_polls[i].drain)
            {
                return true;
            }
        }
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            if (m_timeouts[i].active && m_timeouts[i].drain)
            {
                return true;
            }
        }
        return false;
    }

    /// Number of SQ entries after the one at sq_head that belong to its chain,
    /// looking at most `remaining_after` entries ahead. Entries naming an
    /// invalid SQE are counted (they are dropped when consumed) and do not end
    /// the chain.
    u32 CountChainTail(u32 remaining_after) const
    {
        const IoUringRingHeader* hdr = Header();
        u32 n = 0;
        for (u32 j = 1; j <= remaining_after; ++j)
        {
            const u32 sqe_idx = SqArray()[(hdr->sq_head + j) & (m_sq_entries - 1u)];
            ++n;
            if (sqe_idx < m_sq_entries && (SqeAt(sqe_idx)->flags & (kIoSqeIoLink | kIoSqeIoHardlink)) == 0)
            {
                break;
            }
        }
        return n;
    }

    /// Consume `count` SQ entries into the park (caller checked capacity) and
    /// return the first parked node. The parked SQEs are copies, so user space
    /// may reuse their SQ slots at once (IORING_FEAT_SUBMIT_STABLE).
    u8 ParkFromRing(u32 count, u32* step, u32* consumed)
    {
        IoUringRingHeader* hdr = Header();
        u8 head = kIoUringNoPark;
        u8 last = kIoUringNoPark;
        bool failed = false;
        for (u32 k = 0; k < count; ++k)
        {
            const u32 sqe_idx = SqArray()[hdr->sq_head & (m_sq_entries - 1u)];
            hdr->sq_head = hdr->sq_head + 1u;
            ++*step;
            if (sqe_idx >= m_sq_entries)
            {
                ++hdr->sq_dropped;
                continue;
            }
            u8 slot = kIoUringNoPark;
            for (u32 i = 0; !failed && i < kIoUringMaxParkedSqes; ++i)
            {
                if (!m_park[i].used)
                {
                    slot = static_cast<u8>(i);
                    break;
                }
            }
            if (slot == kIoUringNoPark)
            {
                // Unreachable while the caller's capacity check holds; never
                // lose an SQE silently, and never let a later member of the
                // chain run out of order: the rest is canceled.
                (void)PushCqe(SqeAt(sqe_idx)->user_data, failed ? kIoUringErrCanceled : kIoUringErrNomem, 0);
                failed = true;
                ++*consumed;
                continue;
            }
            m_park[slot].sqe = *SqeAt(sqe_idx);
            m_park[slot].used = true;
            m_park[slot].next = kIoUringNoPark;
            ++m_parked_count;
            if (last == kIoUringNoPark)
            {
                head = slot;
            }
            else
            {
                m_park[last].next = slot;
            }
            last = slot;
            ++*consumed;
        }
        return head;
    }

    void SetArmedChain(ArmedRef armed, bool drain, u8 chain_kind, u8 chain_head)
    {
        if (armed.kind == kArmedPoll)
        {
            m_polls[armed.index].drain = drain;
            m_polls[armed.index].chain_kind = chain_kind;
            m_polls[armed.index].chain_head = chain_head;
        }
        else if (armed.kind == kArmedTimeout)
        {
            m_timeouts[armed.index].drain = drain;
            m_timeouts[armed.index].chain_kind = chain_kind;
            m_timeouts[armed.index].chain_head = chain_head;
        }
    }

    void Disarm(ArmedRef armed)
    {
        if (armed.kind == kArmedPoll)
        {
            m_polls[armed.index] = IoUringPollReq{};
        }
        else if (armed.kind == kArmedTimeout)
        {
            m_timeouts[armed.index] = IoUringTimeoutReq{};
        }
    }

    /// Run (or, after a failed IO_LINK predecessor, cancel) a parked chain in
    /// submission order. A member that defers again takes the rest along.
    // GAP: IOSQE_IO_DRAIN on a parked member is not re-applied when its chain
    // resumes (Linux hoists drain to the chain head) — revisit if a workload
    // drains in the middle of a link chain.
    void ResumeChain(u8 node, bool cancel, const IoUringBackendOps& ops)
    {
        bool link_failed = cancel;
        while (node != kIoUringNoPark)
        {
            const IoUringSqe sqe = m_park[node].sqe;
            const u8 next = m_park[node].next;
            m_park[node] = IoUringParkedSqe{};
            --m_parked_count;
            node = next;

            const bool has_link = (sqe.flags & kIoSqeIoLink) != 0;
            const bool continues_chain = has_link || (sqe.flags & kIoSqeIoHardlink) != 0;
            if (link_failed)
            {
                (void)PushCqe(sqe.user_data, kIoUringErrCanceled, 0);
                link_failed = continues_chain;
                continue;
            }
            ArmedRef armed{};
            const i32 res = ExecuteOneSqe(sqe, ops, &armed);
            if (armed.kind != kArmedNone)
            {
                SetArmedChain(armed, false, has_link ? kIoUringChainLink : kIoUringChainHardlink, node);
                return;
            }
            (void)PushCqe(sqe.user_data, res, 0);
            link_failed = has_link && res < 0;
        }
    }

    /// Post an armed request's CQE (into the backlog when the CQ is full),
    /// disarm it, then start / cancel its parked chain.
    void CompletePoll(u32 i, i32 res, const IoUringBackendOps& ops)
    {
        const IoUringPollReq req = m_polls[i];
        m_polls[i] = IoUringPollReq{};
        (void)PushCqe(req.user_data, res, 0);
        ResumeChain(req.chain_head, res < 0 && req.chain_kind == kIoUringChainLink, ops);
    }

    void CompleteTimeout(u32 i, i32 res, const IoUringBackendOps& ops)
    {
        const IoUringTimeoutReq req = m_timeouts[i];
        m_timeouts[i] = IoUringTimeoutReq{};
        (void)PushCqe(req.user_data, res, 0);
        ResumeChain(req.chain_head, res < 0 && req.chain_kind == kIoUringChainLink, ops);
    }

    u32 SweepAsync(const IoUringBackendOps& ops)
    {
        u32 completed = 0;
        for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
        {
            if (!m_polls[i].active || ops.poll_probe == nullptr)
            {
                continue;
            }
            const i64 revents = ops.poll_probe(ops.ctx, m_polls[i].fd, m_polls[i].events);
            if (revents != 0)
            {
                CompletePoll(i, static_cast<i32>(revents), ops);
                ++completed;
            }
        }
        const u64 now = (ops.now_ticks != nullptr) ? ops.now_ticks(ops.ctx) : 0ULL;
        for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
        {
            if (!m_timeouts[i].active)
            {
                continue;
            }
            const bool count_met =
                (m_timeouts[i].target_cqe_total != 0 && m_cqe_posted_total >= m_timeouts[i].target_cqe_total);
            const bool expired = (now >= m_timeouts[i].deadline_tick);
            if (count_met || expired)
            {
                CompleteTimeout(i, count_met ? 0 : kIoUringErrTime, ops);
                ++completed;
            }
        }
        return completed;
    }

    i32 ResolveFd(const IoUringSqe& sqe, const IoUringBackendOps& ops, i32* out_fd) const
    {
        if ((sqe.flags & kIoSqeFixedFile) != 0)
        {
            if (sqe.fd < 0 || static_cast<u32>(sqe.fd) >= m_reg_file_count)
            {
                return kIoUringErrBadf;
            }
            const i32 mapped = m_reg_files[static_cast<u32>(sqe.fd)];
            if (mapped < 0)
            {
                return kIoUringErrBadf;
            }
            // GAP: a registered file is checked by descriptor identity, not
            // retained: it does not outlive close() of its fd (Linux keeps it
            // open), and the backend still re-resolves the fd number, leaving
            // a window against a concurrent close+reopen between this check
            // and the I/O — revisit when Linux I/O can be issued against a
            // retained open-file description.
            const u64 identity = m_reg_file_ids[static_cast<u32>(sqe.fd)];
            if (identity != 0 && (ops.fd_identity == nullptr || ops.fd_identity(ops.ctx, mapped) != identity))
            {
                return kIoUringErrBadf;
            }
            *out_fd = mapped;
            return 0;
        }
        *out_fd = sqe.fd;
        return 0;
    }

    using IoUringRwFn = i64 (*)(void* ctx, i32 fd, u64 addr, u32 len, u64 off);

    /// READ / WRITE / READV / WRITEV and the *_FIXED forms (`fixed`: the
    /// buffer must lie inside registered buffer sqe.buf_index).
    i32 ExecuteRw(const IoUringSqe& sqe, const IoUringBackendOps& ops, IoUringRwFn fn, bool fixed) const
    {
        i32 fd = -1;
        const i32 rrc = ResolveFd(sqe, ops, &fd);
        if (rrc < 0)
        {
            return rrc;
        }
        if (fixed && (sqe.buf_index >= m_reg_buffer_count ||
                      !IoUringValidateFixedBufferRange(m_reg_buffers[sqe.buf_index], sqe.addr, sqe.len)))
        {
            return kIoUringErrFault;
        }
        if (fn == nullptr)
        {
            return kIoUringErrOpNotSupp;
        }
        return static_cast<i32>(fn(ops.ctx, fd, sqe.addr, sqe.len, sqe.off));
    }

    i32 ExecuteOneSqe(const IoUringSqe& sqe, const IoUringBackendOps& ops, ArmedRef* armed_out)
    {
        *armed_out = ArmedRef{};
        if ((sqe.flags & ~kIoSqeSupportedMask) != 0)
        {
            return kIoUringErrInval;
        }
        switch (sqe.opcode)
        {
        case kIoUringOpNop:
            return 0;

        case kIoUringOpRead:
            return ExecuteRw(sqe, ops, ops.read, false);
        case kIoUringOpWrite:
            return ExecuteRw(sqe, ops, ops.write, false);
        case kIoUringOpReadv:
            return ExecuteRw(sqe, ops, ops.readv, false);
        case kIoUringOpWritev:
            return ExecuteRw(sqe, ops, ops.writev, false);
        case kIoUringOpReadFixed:
            return ExecuteRw(sqe, ops, ops.read, true);
        case kIoUringOpWriteFixed:
            return ExecuteRw(sqe, ops, ops.write, true);

        case kIoUringOpFsync:
        {
            if ((sqe.op_flags & ~kIoUringFsyncDatasync) != 0)
            {
                return kIoUringErrInval;
            }
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, ops, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.fsync == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.fsync(ops.ctx, fd, sqe.op_flags));
        }

        case kIoUringOpPollAdd:
        {
            i32 fd = -1;
            const i32 rrc = ResolveFd(sqe, ops, &fd);
            if (rrc < 0)
            {
                return rrc;
            }
            if (ops.poll_probe == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            const u32 mask = sqe.op_flags;
            const i64 revents = ops.poll_probe(ops.ctx, fd, mask);
            if (revents != 0)
            {
                return static_cast<i32>(revents);
            }
            for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
            {
                if (!m_polls[i].active)
                {
                    m_polls[i] = IoUringPollReq{};
                    m_polls[i].active = true;
                    m_polls[i].fd = fd;
                    m_polls[i].events = mask;
                    m_polls[i].user_data = sqe.user_data;
                    armed_out->kind = kArmedPoll;
                    armed_out->index = static_cast<u8>(i);
                    return 0;
                }
            }
            return kIoUringErrNomem;
        }

        case kIoUringOpPollRemove:
        {
            const u64 target = sqe.addr;
            for (u32 i = 0; i < kIoUringMaxPendingPolls; ++i)
            {
                if (m_polls[i].active && m_polls[i].user_data == target)
                {
                    // The canceled poll's -ECANCELED also cancels any IO_LINK
                    // successors parked behind it.
                    CompletePoll(i, kIoUringErrCanceled, ops);
                    return 0;
                }
            }
            return kIoUringErrNoent;
        }

        case kIoUringOpTimeout:
        {
            if ((sqe.op_flags & ~kIoUringTimeoutAbs) != 0 || sqe.len != 1 || sqe.addr == 0)
            {
                return kIoUringErrInval;
            }
            if (ops.copy_timespec == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            IoUringTimespec ts{};
            if (!ops.copy_timespec(ops.ctx, sqe.addr, &ts))
            {
                return kIoUringErrFault;
            }
            const u64 now = (ops.now_ticks != nullptr) ? ops.now_ticks(ops.ctx) : 0ULL;
            u64 deadline = 0;
            if (!IoUringTimespecToTicks(ts, now, (sqe.op_flags & kIoUringTimeoutAbs) != 0, &deadline))
            {
                return kIoUringErrInval;
            }
            if (deadline <= now && sqe.off == 0)
            {
                return kIoUringErrTime;
            }
            for (u32 i = 0; i < kIoUringMaxPendingTimeouts; ++i)
            {
                if (!m_timeouts[i].active)
                {
                    m_timeouts[i] = IoUringTimeoutReq{};
                    m_timeouts[i].active = true;
                    m_timeouts[i].deadline_tick = deadline;
                    m_timeouts[i].target_cqe_total = (sqe.off > 0) ? (m_cqe_posted_total + sqe.off) : 0ULL;
                    m_timeouts[i].user_data = sqe.user_data;
                    armed_out->kind = kArmedTimeout;
                    armed_out->index = static_cast<u8>(i);
                    return 0;
                }
            }
            return kIoUringErrNomem;
        }

        case kIoUringOpOpenat:
        {
            if ((sqe.flags & kIoSqeFixedFile) != 0)
            {
                return kIoUringErrInval;
            }
            if (ops.openat == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.openat(ops.ctx, sqe.fd, sqe.addr, sqe.op_flags, sqe.len));
        }

        case kIoUringOpClose:
        {
            if ((sqe.flags & kIoSqeFixedFile) != 0)
            {
                return kIoUringErrInval;
            }
            if (ops.close_fd == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.close_fd(ops.ctx, sqe.fd));
        }

        case kIoUringOpStatx:
        {
            if ((sqe.flags & kIoSqeFixedFile) != 0)
            {
                return kIoUringErrInval;
            }
            if (ops.statx == nullptr)
            {
                return kIoUringErrOpNotSupp;
            }
            return static_cast<i32>(ops.statx(ops.ctx, sqe.fd, sqe.addr, sqe.op_flags, sqe.len, sqe.off));
        }

        default:
            return kIoUringErrInval;
        }
    }

    IoUringMemoryView m_mem{};
    u32 m_sq_entries = 0;
    u32 m_cq_entries = 0;
    IoUringIovec m_reg_buffers[kIoUringMaxRegBuffers]{};
    u32 m_reg_buffer_count = 0;
    i32 m_reg_files[kIoUringMaxRegFiles]{};
    u64 m_reg_file_ids[kIoUringMaxRegFiles]{};
    u32 m_reg_file_count = 0;
    IoUringPollReq m_polls[kIoUringMaxPendingPolls]{};
    IoUringTimeoutReq m_timeouts[kIoUringMaxPendingTimeouts]{};
    IoUringParkedSqe m_park[kIoUringMaxParkedSqes]{};
    u32 m_parked_count = 0;
    IoUringCqe m_backlog[kIoUringMaxBacklogCqes]{}; // FIFO ring of CQEs waiting for CQ room
    u32 m_backlog_head = 0;
    u32 m_backlog_count = 0;
    u32 m_offered = 0; // SQEs offered by earlier calls, left unconsumed by a drain / backpressure stop
    u64 m_cqe_posted_total = 0;
    u64 m_sqes_consumed = 0;
    bool m_link_failed = false; // the rest of the current in-ring chain is canceled
    bool m_submit_blocked = false;
};

} // namespace duetos::fs

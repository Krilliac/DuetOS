// SPDX-License-Identifier: MIT
//
// Host tests for the io_uring engine contract fixes (deep-pass Group E):
//   B12 — IORING_FEAT_NODROP: a full CQ stops submission; armed POLL_ADD /
//         TIMEOUT requests reserve nothing (an empty CQ never blocks, so a
//         POLL_REMOVE can always cancel); a deferred CQE that meets a full CQ
//         waits in the bounded backlog and is flushed in order.
//   B32 — IOSQE_IO_LINK successors of a deferred request run only after it
//         completes (canceled when it fails); IOSQE_IO_DRAIN waits for every
//         in-flight request and holds later SQEs while it is in flight.
//   B11 — IOSQE_FIXED_FILE re-checks descriptor identity: close+reopen at the
//         registered fd number fails with -EBADF instead of redirecting I/O.
//   B33 — GETEVENTS wait planning: an idle wait keeps waiting until the
//         timeout (-ETIME) or a signal; it never returns early.
//   B34 — IORING_SETUP_NO_MMAP publication: CQEs first, cq_tail last, and
//         user-owned sq_tail / cq_head / cq_flags never written.
//   U17 / B33 — io_uring_enter argument decoding in the Linux thunk
//         (kernel/subsystems/linux/io_uring_enter_args.h): EXT_ARG size, pad
//         and timespec validation, sigmask size and wait-only application.
//
// RED reproduction: the B12 / B32 tests use only the pre-fix engine API.
// Compile this file with -DW3BE_OLD_ENGINE_RED against the pre-fix
// kernel/fs/io_uring.h (engine still inline there) to watch them fail.

#include "host_test_helper.h"

#include "fs/io_uring.h"
#ifndef W3BE_OLD_ENGINE_RED
#include "fs/io_uring_engine.h"
#include "subsystems/linux/io_uring_enter_args.h"
#endif

#include <array>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <map>
#include <utility>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::fs;

struct Ring
{
    alignas(64) std::array<std::array<u8, kIoUringPageBytes>, kIoUringMaxRingPages> ring_bufs{};
    alignas(64) std::array<std::array<u8, kIoUringPageBytes>, kIoUringMaxSqePages> sqe_bufs{};
    IoUringEngine engine{};

    bool Init(u32 sq, u32 cq)
    {
        IoUringMemoryView view{};
        view.ring_page_count = IoUringRingPageCount(cq);
        for (u32 i = 0; i < view.ring_page_count; ++i)
        {
            view.ring_pages[i] = ring_bufs[i].data();
        }
        view.sqe_page_count = IoUringSqePageCount(sq);
        for (u32 i = 0; i < view.sqe_page_count; ++i)
        {
            view.sqe_pages[i] = sqe_bufs[i].data();
        }
        return engine.Init(sq, cq, view);
    }

    void Push(u8 opcode, u8 flags, i32 fd, u64 user_data, u64 addr = 0, u32 len = 0, u32 op_flags = 0)
    {
        IoUringSqe sqe{};
        sqe.opcode = opcode;
        sqe.flags = flags;
        sqe.fd = fd;
        sqe.user_data = user_data;
        sqe.addr = addr;
        sqe.len = len;
        sqe.op_flags = op_flags;
        IoUringRingHeader* hdr = engine.Header();
        const u32 idx = hdr->sq_tail & (engine.SqEntries() - 1u);
        *engine.SqeAt(idx) = sqe;
        engine.SqArray()[idx] = idx;
        hdr->sq_tail = hdr->sq_tail + 1u;
    }

    bool Pop(IoUringCqe* out)
    {
        IoUringRingHeader* hdr = engine.Header();
        if (hdr->cq_head == hdr->cq_tail)
        {
            return false;
        }
        *out = *engine.CqeAt(hdr->cq_head & (engine.CqEntries() - 1u));
        hdr->cq_head = hdr->cq_head + 1u;
        return true;
    }

    // Pop one CQE and check it (a missing CQE records a failure).
    void ExpectCqe(u64 user_data, i32 res)
    {
        IoUringCqe c{};
        EXPECT_TRUE(Pop(&c));
        EXPECT_EQ(c.user_data, user_data);
        EXPECT_EQ(c.res, res);
    }
};

struct Backend
{
    struct File
    {
        u32 generation = 1;
        u32 revents = 0;
        std::vector<u8> data;
    };
    std::map<i32, File> fds;
    std::vector<u64> writes; // backend write calls, in order (fd)
    u64 now = 1000;

    IoUringBackendOps Ops()
    {
        IoUringBackendOps ops{};
        ops.ctx = this;
        ops.write = &Write;
        ops.poll_probe = &Poll;
        ops.copy_timespec = &CopyTs;
        ops.now_ticks = &Now;
#ifndef W3BE_OLD_ENGINE_RED
        ops.fd_identity = &Identity;
#endif
        return ops;
    }

    static i64 Write(void* ctx, i32 fd, u64 addr, u32 len, u64 /*off*/)
    {
        auto* b = static_cast<Backend*>(ctx);
        auto it = b->fds.find(fd);
        if (it == b->fds.end())
        {
            return kIoUringErrBadf;
        }
        b->writes.push_back(static_cast<u64>(fd));
        const auto* src = reinterpret_cast<const u8*>(static_cast<uintptr_t>(addr));
        it->second.data.insert(it->second.data.end(), src, src + len);
        return static_cast<i64>(len);
    }

    static i64 Poll(void* ctx, i32 fd, u32 interest)
    {
        auto* b = static_cast<Backend*>(ctx);
        auto it = b->fds.find(fd);
        return (it == b->fds.end()) ? kIoUringErrBadf : static_cast<i64>(it->second.revents & interest);
    }

    static bool CopyTs(void*, u64 addr, IoUringTimespec* out)
    {
        std::memcpy(out, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), sizeof(*out));
        return true;
    }

    static u64 Now(void* ctx) { return static_cast<Backend*>(ctx)->now; }

#ifndef W3BE_OLD_ENGINE_RED
    static u64 Identity(void* ctx, i32 fd)
    {
        auto* b = static_cast<Backend*>(ctx);
        auto it = b->fds.find(fd);
        return (it == b->fds.end()) ? 0ULL : IoUringFdIdentityToken(it->second.generation, 2);
    }
#endif
};

constexpr u32 kPollIn = 0x1u;

// =========================================================================
// B12 — IORING_FEAT_NODROP (pre-fix engine API only)
// =========================================================================

void TestNodropFullCqStopsSubmission()
{
    Ring r{};
    EXPECT_TRUE(r.Init(4, 4));
    Backend b{};
    const auto ops = b.Ops();
    for (u32 i = 0; i < 4; ++i)
    {
        r.Push(kIoUringOpNop, 0, 0, i);
    }
    EXPECT_EQ(r.engine.DrainAndExecute(4, ops), 4u);
    for (u32 i = 0; i < 4; ++i)
    {
        r.Push(kIoUringOpNop, 0, 0, 10u + i);
    }
    // The CQ is full: nothing may be consumed, and nothing is dropped.
    EXPECT_EQ(r.engine.DrainAndExecute(4, ops), 0u);
    EXPECT_EQ(r.engine.Header()->cq_overflow, 0u);
    for (u32 i = 0; i < 4; ++i)
    {
        r.ExpectCqe(i, 0);
    }
    // Once there is room the offered SQEs run without another submit.
    (void)r.engine.PollPending(ops);
    for (u32 i = 0; i < 4; ++i)
    {
        r.ExpectCqe(10u + i, 0);
    }
    EXPECT_EQ(r.engine.Header()->cq_overflow, 0u);
}

// Armed requests must not hold CQ slots: with as many armed polls as the CQ
// has entries and an empty CQ, a POLL_REMOVE still runs (the reservation
// design returned -EBUSY here with nothing to reap).
void TestArmedPollsDoNotBlockCancel()
{
    Ring r{};
    EXPECT_TRUE(r.Init(4, 8));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    for (u32 batch = 0; batch < 2; ++batch)
    {
        for (u32 i = 0; i < 4; ++i)
        {
            r.Push(kIoUringOpPollAdd, 0, 5, 100u + batch * 4u + i, 0, 0, kPollIn);
        }
        EXPECT_EQ(r.engine.DrainAndExecute(4, ops), 4u);
    }
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    r.Push(kIoUringOpPollRemove, 0, 0, 900, /*addr=*/103);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    EXPECT_FALSE(r.engine.LastSubmitBlocked());
    r.ExpectCqe(103, kIoUringErrCanceled);
    r.ExpectCqe(900, 0);

    // Seven polls are still armed; synchronous SQEs keep running too.
    for (u32 i = 0; i < 4; ++i)
    {
        r.Push(kIoUringOpNop, 0, 0, 200u + i);
    }
    EXPECT_EQ(r.engine.DrainAndExecute(4, ops), 4u);
    // All seven fire with four CQ slots left: none is lost or reordered.
    b.fds[5].revents = kPollIn;
    (void)r.engine.PollPending(ops);
    EXPECT_EQ(r.engine.Header()->cq_overflow, 0u);
    for (u32 i = 0; i < 4; ++i)
    {
        r.ExpectCqe(200u + i, 0);
    }
    for (const u64 ud : {100u, 101u, 102u, 104u})
    {
        r.ExpectCqe(ud, 1);
    }
    (void)r.engine.PollPending(ops);
    for (const u64 ud : {105u, 106u, 107u})
    {
        r.ExpectCqe(ud, 1);
    }
    EXPECT_FALSE(r.engine.HasPendingPolls());
    EXPECT_EQ(r.engine.Header()->cq_overflow, 0u);
}

void TestDeferredCompletionBackloggedOnFullCq()
{
    Ring r{};
    EXPECT_TRUE(r.Init(4, 4));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    r.Push(kIoUringOpPollAdd, 0, 5, 300, 0, 0, kPollIn);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    for (u32 i = 0; i < 4; ++i)
    {
        EXPECT_TRUE(r.engine.PushCqe(400u + i, 0));
    }
    b.fds[5].revents = kPollIn;
    (void)r.engine.PollPending(ops);
    EXPECT_EQ(r.engine.Header()->cq_overflow, 0u);
#ifndef W3BE_OLD_ENGINE_RED
    EXPECT_FALSE(r.engine.HasPendingPolls()); // completed into the backlog
    EXPECT_EQ(r.engine.BacklogCount(), 1u);
    EXPECT_TRUE((r.engine.Header()->sq_flags & kIoUringSqCqOverflow) != 0);
#endif
    for (u32 i = 0; i < 4; ++i)
    {
        r.ExpectCqe(400u + i, 0);
    }
    (void)r.engine.PollPending(ops);
    r.ExpectCqe(300, 1);
#ifndef W3BE_OLD_ENGINE_RED
    EXPECT_EQ(r.engine.BacklogCount(), 0u);
    EXPECT_TRUE((r.engine.Header()->sq_flags & kIoUringSqCqOverflow) == 0);
#endif
}

// =========================================================================
// B32 — IO_LINK / IO_DRAIN ordering (pre-fix engine API only)
// =========================================================================

void TestLinkWaitsForDeferredPoll()
{
    Ring r{};
    EXPECT_TRUE(r.Init(8, 16));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    const u8 payload[3] = {1, 2, 3};
    r.Push(kIoUringOpPollAdd, kIoSqeIoLink, 5, 1, 0, 0, kPollIn);
    r.Push(kIoUringOpWrite, 0, 5, 2, reinterpret_cast<u64>(payload), 3);
    EXPECT_EQ(r.engine.DrainAndExecute(2, ops), 2u);
    EXPECT_TRUE(b.writes.empty());
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    // An independent SQE is not held behind the pending chain.
    r.Push(kIoUringOpNop, 0, 0, 3);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    r.ExpectCqe(3, 0);
    b.fds[5].revents = kPollIn;
    (void)r.engine.PollPending(ops);
    r.ExpectCqe(1, 1);
    r.ExpectCqe(2, 3);
    EXPECT_EQ(b.writes.size(), static_cast<size_t>(1));
}

void TestLinkCanceledWhenPredecessorFails()
{
    Ring r{};
    EXPECT_TRUE(r.Init(8, 16));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    const u8 payload[3] = {1, 2, 3};
    r.Push(kIoUringOpPollAdd, kIoSqeIoLink, 5, 10, 0, 0, kPollIn);
    r.Push(kIoUringOpWrite, 0, 5, 11, reinterpret_cast<u64>(payload), 3);
    EXPECT_EQ(r.engine.DrainAndExecute(2, ops), 2u);
    r.Push(kIoUringOpPollRemove, 0, 0, 12, /*addr=*/10);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    r.ExpectCqe(10, kIoUringErrCanceled);
    r.ExpectCqe(11, kIoUringErrCanceled);
    r.ExpectCqe(12, 0);
    EXPECT_TRUE(b.writes.empty());

    // An expired TIMEOUT (-ETIME) fails its IO_LINK chain; a HARDLINK chain runs.
    const IoUringTimespec ts{0, 50'000'000LL}; // 5 ticks
    r.Push(kIoUringOpTimeout, kIoSqeIoLink, 0, 20, reinterpret_cast<u64>(&ts), 1);
    r.Push(kIoUringOpNop, 0, 0, 21);
    EXPECT_EQ(r.engine.DrainAndExecute(2, ops), 2u);
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    b.now += 5;
    (void)r.engine.PollPending(ops);
    r.ExpectCqe(20, kIoUringErrTime);
    r.ExpectCqe(21, kIoUringErrCanceled);

    r.Push(kIoUringOpTimeout, kIoSqeIoHardlink, 0, 30, reinterpret_cast<u64>(&ts), 1);
    r.Push(kIoUringOpNop, 0, 0, 31);
    EXPECT_EQ(r.engine.DrainAndExecute(2, ops), 2u);
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    b.now += 5;
    (void)r.engine.PollPending(ops);
    r.ExpectCqe(30, kIoUringErrTime);
    r.ExpectCqe(31, 0);
}

void TestDrainWaitsForInFlightRequests()
{
    Ring r{};
    EXPECT_TRUE(r.Init(8, 16));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    r.Push(kIoUringOpPollAdd, 0, 5, 40, 0, 0, kPollIn);
    r.Push(kIoUringOpNop, kIoSqeIoDrain, 0, 41);
    r.Push(kIoUringOpNop, 0, 0, 42);
    EXPECT_EQ(r.engine.DrainAndExecute(3, ops), 1u);
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    EXPECT_EQ(r.engine.Header()->sq_tail - r.engine.Header()->sq_head, 2u); // still in the SQ ring
    b.fds[5].revents = kPollIn;
    (void)r.engine.PollPending(ops);
    r.ExpectCqe(40, 1);
    r.ExpectCqe(41, 0);
    r.ExpectCqe(42, 0);

    // While a drained request is in flight, later SQEs wait for it.
    const IoUringTimespec ts{0, 50'000'000LL};
    r.Push(kIoUringOpTimeout, kIoSqeIoDrain, 0, 50, reinterpret_cast<u64>(&ts), 1);
    r.Push(kIoUringOpNop, 0, 0, 51);
    EXPECT_EQ(r.engine.DrainAndExecute(2, ops), 1u);
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    b.now += 5;
    (void)r.engine.PollPending(ops);
    r.ExpectCqe(50, kIoUringErrTime);
    r.ExpectCqe(51, 0);
}

#ifndef W3BE_OLD_ENGINE_RED

// =========================================================================
// Engine state accessors + park limit
// =========================================================================

void TestOfferedAndParkAccounting()
{
    Ring r{};
    EXPECT_TRUE(r.Init(4, 4));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    for (u32 i = 0; i < 4; ++i)
    {
        r.Push(kIoUringOpNop, 0, 0, i);
    }
    EXPECT_EQ(r.engine.DrainAndExecute(4, ops), 4u);
    r.Push(kIoUringOpNop, 0, 0, 9);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 0u);
    EXPECT_TRUE(r.engine.LastSubmitBlocked());
    EXPECT_EQ(r.engine.OfferedCount(), 1u);
    EXPECT_EQ(r.engine.BacklogCount(), 0u); // the blocked SQE was not run
    EXPECT_FALSE(r.engine.CqHasRoom());
}

void TestChainLongerThanParkFailsWithNomem()
{
    Ring r{};
    EXPECT_TRUE(r.Init(32, 64));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    const u32 tail = kIoUringMaxParkedSqes + 1u;
    r.Push(kIoUringOpPollAdd, kIoSqeIoLink, 5, 1, 0, 0, kPollIn);
    for (u32 i = 0; i < tail; ++i)
    {
        r.Push(kIoUringOpNop, (i + 1u < tail) ? kIoSqeIoLink : static_cast<u8>(0), 0, 100u + i);
    }
    EXPECT_EQ(r.engine.DrainAndExecute(1u + tail, ops), 1u + tail);
    r.ExpectCqe(1, kIoUringErrNomem);
    for (u32 i = 0; i < tail; ++i)
    {
        r.ExpectCqe(100u + i, kIoUringErrCanceled);
    }
    EXPECT_FALSE(r.engine.HasPendingPolls());
    EXPECT_EQ(r.engine.ParkedCount(), 0u);

    // A chain that fits is parked; it reserves no CQ slot.
    r.Push(kIoUringOpPollAdd, kIoSqeIoLink, 5, 2, 0, 0, kPollIn);
    r.Push(kIoUringOpNop, kIoSqeIoLink, 0, 3);
    r.Push(kIoUringOpNop, 0, 0, 4);
    EXPECT_EQ(r.engine.DrainAndExecute(3, ops), 3u);
    EXPECT_EQ(r.engine.ParkedCount(), 2u);
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    EXPECT_TRUE(r.engine.CqHasRoom());
}

// The backlog holds every deferred completion at once: 16 polls and 8
// timeouts all fire against a 4-entry CQ, and every CQE arrives in order with
// nothing counted lost. Submission waits (on a non-empty CQ) until the
// backlog has drained, then the held SQE runs last.
void TestBacklogHoldsEveryDeferredCompletion()
{
    Ring r{};
    EXPECT_TRUE(r.Init(4, 4));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    const IoUringTimespec ts{0, 50'000'000LL}; // 5 ticks
    u64 next = 0;
    for (u32 batch = 0; batch < 6; ++batch)
    {
        for (u32 i = 0; i < 4; ++i, ++next)
        {
            if (next < kIoUringMaxPendingPolls)
            {
                r.Push(kIoUringOpPollAdd, 0, 5, 1000u + next, 0, 0, kPollIn);
            }
            else
            {
                r.Push(kIoUringOpTimeout, 0, 0, 1000u + next, reinterpret_cast<u64>(&ts), 1);
            }
        }
        EXPECT_EQ(r.engine.DrainAndExecute(4, ops), 4u);
    }
    EXPECT_EQ(r.engine.CqReadyCount(), 0u);
    b.fds[5].revents = kPollIn;
    b.now += 5;
    EXPECT_EQ(r.engine.PollPending(ops), 24u);
    EXPECT_EQ(r.engine.CqReadyCount(), 4u);
    EXPECT_EQ(r.engine.BacklogCount(), 20u);
    EXPECT_TRUE((r.engine.Header()->sq_flags & kIoUringSqCqOverflow) != 0);
    r.Push(kIoUringOpNop, 0, 0, 7);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 0u);
    EXPECT_TRUE(r.engine.LastSubmitBlocked());
    for (u64 ud = 1000; ud < 1024; ++ud)
    {
        r.ExpectCqe(ud, (ud < 1000u + kIoUringMaxPendingPolls) ? 1 : kIoUringErrTime);
        if (r.engine.CqReadyCount() == 0)
        {
            (void)r.engine.PollPending(ops);
        }
    }
    r.ExpectCqe(7, 0);
    EXPECT_EQ(r.engine.BacklogCount(), 0u);
    EXPECT_EQ(r.engine.Header()->cq_overflow, 0u);
    EXPECT_TRUE((r.engine.Header()->sq_flags & kIoUringSqCqOverflow) == 0);
}

// A drain's own completion sweep may fill the CQ; the drained SQE then waits
// (unconsumed) instead of starting while CQEs are backlogged.
void TestDrainSweepFillingCqWaits()
{
    Ring r{};
    EXPECT_TRUE(r.Init(4, 4));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    for (u32 i = 0; i < 4; ++i)
    {
        r.Push(kIoUringOpPollAdd, 0, 5, 10u + i, 0, 0, kPollIn);
    }
    EXPECT_EQ(r.engine.DrainAndExecute(4, ops), 4u);
    for (u32 i = 0; i < 3; ++i)
    {
        r.Push(kIoUringOpNop, 0, 0, 20u + i);
    }
    EXPECT_EQ(r.engine.DrainAndExecute(3, ops), 3u);
    b.fds[5].revents = kPollIn;
    r.Push(kIoUringOpNop, kIoSqeIoDrain, 0, 30);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 0u);
    EXPECT_TRUE(r.engine.LastSubmitBlocked());
    EXPECT_EQ(r.engine.BacklogCount(), 3u);
    for (u32 i = 0; i < 3; ++i)
    {
        r.ExpectCqe(20u + i, 0);
    }
    r.ExpectCqe(10, 1);
    (void)r.engine.PollPending(ops);
    for (u32 i = 1; i < 4; ++i)
    {
        r.ExpectCqe(10u + i, 1);
    }
    (void)r.engine.PollPending(ops);
    r.ExpectCqe(30, 0);
    EXPECT_EQ(r.engine.Header()->cq_overflow, 0u);
}

// =========================================================================
// B11 — fixed-file descriptor identity
// =========================================================================

void TestFixedFileIdentity()
{
    Ring r{};
    EXPECT_TRUE(r.Init(8, 16));
    Backend b{};
    b.fds[5] = {};
    const auto ops = b.Ops();
    const i32 fds[1] = {5};
    const u64 ids[1] = {Backend::Identity(&b, 5)};
    EXPECT_EQ(r.engine.RegisterFiles(fds, 1, ids), 0);
    const u8 payload[2] = {7, 8};
    r.Push(kIoUringOpWrite, kIoSqeFixedFile, /*fixed index=*/0, 1, reinterpret_cast<u64>(payload), 2);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    r.ExpectCqe(1, 2);

    // close(5) + open() landing on fd 5 again: a new descriptor generation.
    b.fds[5] = {};
    b.fds[5].generation = 2;
    r.Push(kIoUringOpWrite, kIoSqeFixedFile, 0, 2, reinterpret_cast<u64>(payload), 2);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    r.ExpectCqe(2, kIoUringErrBadf);
    EXPECT_TRUE(b.fds[5].data.empty());

    // Closed outright, and an identity with no checker, both fail closed.
    b.fds.erase(5);
    r.Push(kIoUringOpWrite, kIoSqeFixedFile, 0, 3, reinterpret_cast<u64>(payload), 2);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    r.ExpectCqe(3, kIoUringErrBadf);
    b.fds[5] = {};
    auto unchecked = ops;
    unchecked.fd_identity = nullptr;
    r.Push(kIoUringOpWrite, kIoSqeFixedFile, 0, 4, reinterpret_cast<u64>(payload), 2);
    EXPECT_EQ(r.engine.DrainAndExecute(1, unchecked), 1u);
    r.ExpectCqe(4, kIoUringErrBadf);
    EXPECT_EQ(IoUringFdIdentityToken(0, 2), 0u);
}

// =========================================================================
// B34 — NO_MMAP publication order
// =========================================================================

struct FakeUserRing
{
    std::vector<u8> mem = std::vector<u8>(kIoUringMaxRingPages * kIoUringPageBytes, 0);
    std::vector<std::pair<u64, u64>> writes; // (offset, len) in order

    static bool CopyOut(void* ctx, u64 off, const void* src, u64 len)
    {
        auto* u = static_cast<FakeUserRing*>(ctx);
        if (off + len > u->mem.size())
        {
            return false;
        }
        std::memcpy(u->mem.data() + off, src, static_cast<size_t>(len));
        u->writes.emplace_back(off, len);
        return true;
    }

    u32 Read32(u64 off) const
    {
        u32 v = 0;
        std::memcpy(&v, mem.data() + off, sizeof(v));
        return v;
    }

    void Write32(u64 off, u32 v) { std::memcpy(mem.data() + off, &v, sizeof(v)); }
};

void TestNoMmapPublicationOrder()
{
    Ring r{};
    EXPECT_TRUE(r.Init(4, 8));
    Backend b{};
    const auto ops = b.Ops();
    FakeUserRing user{};
    EXPECT_TRUE(r.engine.PublishToUser(&FakeUserRing::CopyOut, &user, /*full_header=*/true));
    EXPECT_EQ(user.Read32(8), 3u); // sq_ring_mask from the setup header

    // User space owns sq_tail (4), cq_head (24) and cq_flags (44).
    user.Write32(4, 0xAAAAu);
    user.Write32(24, 0xBBBBu);
    user.Write32(44, 0xCCCCu);
    user.writes.clear();
    r.Push(kIoUringOpNop, 0, 0, 77);
    EXPECT_EQ(r.engine.DrainAndExecute(1, ops), 1u);
    EXPECT_TRUE(r.engine.PublishToUser(&FakeUserRing::CopyOut, &user, /*full_header=*/false));

    EXPECT_EQ(user.Read32(4), 0xAAAAu);
    EXPECT_EQ(user.Read32(24), 0xBBBBu);
    EXPECT_EQ(user.Read32(44), 0xCCCCu);
    EXPECT_EQ(user.Read32(0), 1u);  // sq_head
    EXPECT_EQ(user.Read32(28), 1u); // cq_tail
    EXPECT_FALSE(user.writes.empty());
    EXPECT_EQ(user.writes.back().first, 28u); // cq_tail published last
    bool header_seen = false;
    bool cqe_after_header = false;
    for (const auto& w : user.writes)
    {
        header_seen = header_seen || w.first < kIoUringCqesOffset;
        cqe_after_header = cqe_after_header || (header_seen && w.first >= kIoUringCqesOffset);
        // No write may cover a user-owned field.
        for (const u64 owned : {4ULL, 24ULL, 44ULL})
        {
            EXPECT_FALSE(w.first <= owned && owned < w.first + w.second);
        }
    }
    EXPECT_FALSE(cqe_after_header);
    IoUringCqe cqe{};
    std::memcpy(&cqe, user.mem.data() + kIoUringCqesOffset, sizeof(cqe));
    EXPECT_EQ(cqe.user_data, 77u);
}

// =========================================================================
// B33 — GETEVENTS wait planning
// =========================================================================

void TestWaitPlan()
{
    IoUringWaitInputs in{};
    in.min_complete = 1;
    in.now = 100;
    in.has_deadline = true;
    in.deadline = 150; // ext-arg ts = 500 ms

    // Nothing in flight: keep waiting (the old loop returned at once).
    IoUringWaitPlan plan = IoUringPlanWait(in);
    EXPECT_TRUE(plan.action == IoUringWaitAction::Sleep);
    EXPECT_EQ(plan.ticks, kIoUringWaitRecheckTicks);
    in.now = 145;
    EXPECT_EQ(IoUringPlanWait(in).ticks, 5u);
    in.now = 150;
    EXPECT_TRUE(IoUringPlanWait(in).action == IoUringWaitAction::TimedOut);

    in.now = 100;
    in.ready = 1;
    EXPECT_TRUE(IoUringPlanWait(in).action == IoUringWaitAction::Done);
    in.ready = 0;
    in.interrupted = true;
    EXPECT_TRUE(IoUringPlanWait(in).action == IoUringWaitAction::Interrupted);
    in.interrupted = false;

    // No timeout at all: an idle wait never ends on its own.
    in.has_deadline = false;
    plan = IoUringPlanWait(in);
    EXPECT_TRUE(plan.action == IoUringWaitAction::Sleep);
    EXPECT_EQ(plan.ticks, kIoUringWaitRecheckTicks);
    // Armed polls are probed every tick; a due TIMEOUT re-sweeps at once.
    in.has_polls = true;
    EXPECT_EQ(IoUringPlanWait(in).ticks, 1u);
    in.has_polls = false;
    in.has_timeout = true;
    in.earliest_timeout = 103;
    EXPECT_EQ(IoUringPlanWait(in).ticks, 3u);
    in.earliest_timeout = 90;
    plan = IoUringPlanWait(in);
    EXPECT_TRUE(plan.action == IoUringWaitAction::Sleep);
    EXPECT_EQ(plan.ticks, 0u);
}

// =========================================================================
// U17 / B33 — io_uring_enter argument decoding (Linux thunk)
// =========================================================================

// A fake user address space: each region is a byte vector at a base address;
// a copy that leaves every region faults.
struct FakeUserMemory
{
    std::map<u64, std::vector<u8>> regions;

    template <typename T> u64 Place(u64 base, const T& value)
    {
        std::vector<u8> bytes(sizeof(T));
        std::memcpy(bytes.data(), &value, sizeof(T));
        regions[base] = bytes;
        return base;
    }

    static bool Copy(void* ctx, void* dst, u64 src, u64 len)
    {
        auto* m = static_cast<FakeUserMemory*>(ctx);
        for (const auto& [base, bytes] : m->regions)
        {
            if (src >= base && len <= bytes.size() && src - base <= bytes.size() - len)
            {
                std::memcpy(dst, bytes.data() + (src - base), static_cast<size_t>(len));
                return true;
            }
        }
        return false;
    }
};

void TestEnterArgDecoding()
{
    using subsystems::linux::internal::IoUringDecodeEnterArgs;
    using subsystems::linux::internal::IoUringEnterArgs;
    constexpr u64 kGet = kIoUringEnterGetEvents;
    constexpr u64 kExt = kIoUringEnterExtArg;
    FakeUserMemory mem{};
    IoUringEnterArgs out{};
    const u64 sigset = mem.Place(0x1000, u64{0x4000u});
    const auto decode = [&](u64 flags, u64 min_complete, u64 arg, u64 size)
    { return IoUringDecodeEnterArgs(flags, min_complete, arg, size, &FakeUserMemory::Copy, &mem, &out); };

    // Plain sigset: applied only when the call waits, and must be 8 bytes.
    EXPECT_EQ(decode(kGet, 1, sigset, 8), 0);
    EXPECT_TRUE(out.have_mask);
    EXPECT_EQ(out.wait_mask, 0x4000u);
    EXPECT_FALSE(out.have_ts);
    EXPECT_EQ(decode(0, 1, sigset, 16), 0); // no GETEVENTS: never read
    EXPECT_FALSE(out.have_mask);
    EXPECT_EQ(decode(kGet, 0, sigset, 16), 0); // min_complete 0: no wait
    EXPECT_FALSE(out.have_mask);
    EXPECT_EQ(decode(kGet, 1, sigset, 16), kIoUringErrInval);
    EXPECT_EQ(decode(kGet, 1, 0x9000, 8), kIoUringErrFault);

    // EXT_ARG: struct io_uring_getevents_arg, 24 bytes, pad must be zero.
    const u64 ts_ok = mem.Place(0x2000, IoUringTimespec{1, 500});
    const u64 ts_big = mem.Place(0x3000, IoUringTimespec{0, 1000000000LL});
    const u64 ts_neg = mem.Place(0x4000, IoUringTimespec{-1, 0});
    IoUringGeteventsArg ga{};
    ga.sigmask = sigset;
    ga.sigmask_sz = 8;
    ga.ts = ts_ok;
    const u64 ext = mem.Place(0x5000, ga);
    EXPECT_EQ(decode(kGet | kExt, 1, ext, sizeof(ga)), 0);
    EXPECT_TRUE(out.have_ts);
    EXPECT_EQ(out.wait_ts.tv_sec, 1);
    EXPECT_EQ(out.wait_ts.tv_nsec, 500);
    EXPECT_TRUE(out.have_mask);
    EXPECT_EQ(out.wait_mask, 0x4000u);
    EXPECT_EQ(decode(kGet | kExt, 1, ext, 16), kIoUringErrInval);
    EXPECT_EQ(decode(kGet | kExt, 1, 0x9000, sizeof(ga)), kIoUringErrFault);
    EXPECT_EQ(decode(kGet | kExt, 1, 0, 0), 0); // no arg at all
    EXPECT_FALSE(out.have_ts);
    EXPECT_FALSE(out.have_mask);

    IoUringGeteventsArg bad = ga;
    bad.pad = 1; // min_wait_usec without IORING_FEAT_MIN_TIMEOUT
    EXPECT_EQ(decode(kGet | kExt, 1, mem.Place(0x6000, bad), sizeof(bad)), kIoUringErrInval);
    bad = ga;
    bad.ts = ts_big;
    EXPECT_EQ(decode(kGet | kExt, 1, mem.Place(0x6000, bad), sizeof(bad)), kIoUringErrInval);
    bad.ts = ts_neg;
    EXPECT_EQ(decode(kGet | kExt, 1, mem.Place(0x6000, bad), sizeof(bad)), kIoUringErrInval);
    bad.ts = 0x9000;
    EXPECT_EQ(decode(kGet | kExt, 1, mem.Place(0x6000, bad), sizeof(bad)), kIoUringErrFault);
    bad = ga;
    bad.sigmask_sz = 4;
    EXPECT_EQ(decode(kGet | kExt, 1, mem.Place(0x6000, bad), sizeof(bad)), kIoUringErrInval);
    // The ext-arg timeout is decoded even when the call does not wait; the
    // sigmask is not.
    EXPECT_EQ(decode(kExt, 0, ext, sizeof(ga)), 0);
    EXPECT_TRUE(out.have_ts);
    EXPECT_FALSE(out.have_mask);
}

#endif // W3BE_OLD_ENGINE_RED

} // namespace

int main()
{
    TestNodropFullCqStopsSubmission();
    TestArmedPollsDoNotBlockCancel();
    TestDeferredCompletionBackloggedOnFullCq();
    TestLinkWaitsForDeferredPoll();
    TestLinkCanceledWhenPredecessorFails();
    TestDrainWaitsForInFlightRequests();
#ifndef W3BE_OLD_ENGINE_RED
    TestOfferedAndParkAccounting();
    TestChainLongerThanParkFailsWithNomem();
    TestBacklogHoldsEveryDeferredCompletion();
    TestDrainSweepFillingCqWaits();
    TestFixedFileIdentity();
    TestNoMmapPublicationOrder();
    TestWaitPlan();
    TestEnterArgDecoding();
#endif
    return duetos_host_test::finish_main("test_iouring_nodrop_link_w3be");
}

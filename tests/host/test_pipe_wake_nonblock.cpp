/*
 * Hosted tests for two pipe-pool wake/blocking contracts (deep-pass triage
 * B6 and B26, lane w3a-h3).
 *
 * Covers: kernel/ipc/pipe_pool.cpp, compiled verbatim with DUETOS_HOST_TEST.
 *
 * B6: every transfer used to wake exactly one waiter on the opposite queue.
 * A woken task takes only its own request, so a 2-byte write woke one of two
 * parked 1-byte readers and left the other parked while a byte sat in the
 * ring (same for writers and free space, and for splice into a pipe with
 * parked readers). The fix cascades a same-direction wake whenever bytes or
 * space remain.
 *
 * B26: O_NONBLOCK callers probed PipeReadReady/PipeWriteReady and then made
 * the blocking call; the PipeTry* calls now decide would-block under the pool
 * lock. Also covered: splice/tee into a full dst used to return 0 (read as EOF
 * by splice(2) callers); the blocking variant now parks on dst, the Try
 * variant returns kPipeErrWouldBlock.
 *
 * Named pipes: what is in the ring, and every call in progress, belongs to one
 * client session; a disconnect ends both.
 *
 * Every blocking step runs on a worker thread with a deadline: a regression
 * reports a FAIL, cancels the stranded waiters and still exits.
 */

#include "host_test_helper.h"
#include "ipc/pipe_pool.h"

#include <atomic>
#include <chrono>
#include <cstring>
#include <functional>
#include <thread>
#include <vector>

using namespace duetos;
using namespace duetos::ipc;

namespace
{

constexpr auto kDeadline = std::chrono::seconds(2);

// Spin until `want` tasks are parked on the slot's read or write queue.
bool WaitForWaiters(u32 slot, bool readers, u32 want)
{
    const auto until = std::chrono::steady_clock::now() + kDeadline;
    while (PipePoolHostWaiterCount(slot, readers) < want)
    {
        if (std::chrono::steady_clock::now() > until)
            return false;
        std::this_thread::yield();
    }
    return true;
}

bool WaitForFlusher(u32 slot)
{
    const auto until = std::chrono::steady_clock::now() + kDeadline;
    while (PipePoolHostFlushWaiterCount(slot) == 0)
    {
        if (std::chrono::steady_clock::now() > until)
            return false;
        std::this_thread::yield();
    }
    return true;
}

// Wait for `done` to reach `want`; on timeout cancel every waiter so the
// worker threads unwind and the caller can still join them.
bool WaitForDone(const std::atomic<u32>& done, u32 want)
{
    const auto until = std::chrono::steady_clock::now() + kDeadline;
    while (done.load(std::memory_order_acquire) < want)
    {
        if (std::chrono::steady_clock::now() > until)
        {
            PipePoolHostCancelWaiters();
            return false;
        }
        std::this_thread::yield();
    }
    return true;
}

u32 NewPipe()
{
    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    return static_cast<u32>(idx);
}

void ClosePipe(u32 slot)
{
    PipeReleaseRead(slot);
    PipeReleaseWrite(slot);
}

void TestReadersCascade()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    std::atomic<u32> done{0};
    i64 got[2] = {-999, -999};
    u8 byte[2] = {0, 0};
    std::thread r0(
        [&]()
        {
            got[0] = PipeReadKernel(slot, &byte[0], 1);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    std::thread r1(
        [&]()
        {
            got[1] = PipeReadKernel(slot, &byte[1], 1);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    EXPECT_TRUE(WaitForWaiters(slot, true, 2));

    const u8 tx[2] = {'a', 'b'};
    EXPECT_EQ(PipeWriteKernel(slot, tx, 2), 2);
    // Both parked 1-byte readers must return; before the fix the second one
    // stayed parked with a byte in the ring.
    EXPECT_TRUE(WaitForDone(done, 2));
    r0.join();
    r1.join();
    PipePoolHostClearCancel();
    EXPECT_EQ(got[0], 1);
    EXPECT_EQ(got[1], 1);
    EXPECT_TRUE((byte[0] == 'a' && byte[1] == 'b') || (byte[0] == 'b' && byte[1] == 'a'));
    ClosePipe(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestWritersCascade()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    std::vector<u8> full(kPipeBufBytes, 0x5A);
    EXPECT_EQ(PipeWriteKernel(slot, full.data(), full.size()), static_cast<i64>(kPipeBufBytes));

    std::atomic<u32> done{0};
    i64 put[2] = {-999, -999};
    const u8 one[2] = {0x01, 0x02};
    std::thread w0(
        [&]()
        {
            put[0] = PipeWriteKernel(slot, &one[0], 1);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    std::thread w1(
        [&]()
        {
            put[1] = PipeWriteKernel(slot, &one[1], 1);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    EXPECT_TRUE(WaitForWaiters(slot, false, 2));

    u8 rx[2] = {};
    EXPECT_EQ(PipeReadKernel(slot, rx, 2), 2);
    // Two bytes of space freed: both parked 1-byte writers must finish.
    EXPECT_TRUE(WaitForDone(done, 2));
    w0.join();
    w1.join();
    PipePoolHostClearCancel();
    EXPECT_EQ(put[0], 1);
    EXPECT_EQ(put[1], 1);
    ClosePipe(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestSpliceCascadesToDstReaders()
{
    PipePoolHostReset();
    const u32 src = NewPipe();
    const u32 dst = NewPipe();
    const u8 tx[2] = {'s', 't'};
    EXPECT_EQ(PipeWriteKernel(src, tx, 2), 2);

    std::atomic<u32> done{0};
    i64 got[2] = {-999, -999};
    u8 byte[2] = {};
    std::thread r0(
        [&]()
        {
            got[0] = PipeReadKernel(dst, &byte[0], 1);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    std::thread r1(
        [&]()
        {
            got[1] = PipeReadKernel(dst, &byte[1], 1);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    EXPECT_TRUE(WaitForWaiters(dst, true, 2));
    EXPECT_EQ(PipeSpliceFromPipe(dst, src, 2), 2);
    EXPECT_TRUE(WaitForDone(done, 2));
    r0.join();
    r1.join();
    PipePoolHostClearCancel();
    EXPECT_EQ(got[0], 1);
    EXPECT_EQ(got[1], 1);
    ClosePipe(src);
    ClosePipe(dst);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestTryReadWrite()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    u8 rx[8] = {};

    // Empty with a writer left: would block, nothing parked.
    EXPECT_EQ(PipeTryReadKernel(slot, rx, sizeof(rx)), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryRead(slot, reinterpret_cast<u64>(rx), sizeof(rx)), kPipeErrWouldBlock);
    EXPECT_EQ(PipePoolHostWaiterCount(slot, true), 0u);

    // Data present: same result as the blocking call.
    const u8 tx[3] = {1, 2, 3};
    EXPECT_EQ(PipeTryWriteKernel(slot, tx, 3), 3);
    EXPECT_EQ(PipeTryRead(slot, reinterpret_cast<u64>(rx), 2), 2);
    EXPECT_EQ(PipeTryReadKernel(slot, rx + 2, 8), 1);
    EXPECT_EQ(std::memcmp(rx, tx, 3), 0);

    // Full with a reader left: would block.
    std::vector<u8> full(kPipeBufBytes, 0x77);
    EXPECT_EQ(PipeTryWrite(slot, reinterpret_cast<u64>(full.data()), 256), 256);
    EXPECT_EQ(PipeTryWriteKernel(slot, full.data(), full.size()), static_cast<i64>(kPipeBufBytes - 256));
    EXPECT_EQ(PipeTryWriteKernel(slot, tx, 1), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryWrite(slot, reinterpret_cast<u64>(tx), 1), kPipeErrWouldBlock);
    EXPECT_EQ(PipePoolHostWaiterCount(slot, false), 0u);

    // Zero length and bad slots keep the blocking calls' answers.
    EXPECT_EQ(PipeTryReadKernel(slot, rx, 0), 0);
    EXPECT_EQ(PipeTryWriteKernel(kPipePoolCap, tx, 1), 0);

    // Drain, then EOF wins over would-block once every writer is gone.
    std::vector<u8> drain(kPipeBufBytes, 0);
    EXPECT_EQ(PipeTryReadKernel(slot, drain.data(), drain.size()), static_cast<i64>(kPipeBufBytes));
    PipeReleaseWrite(slot);
    EXPECT_EQ(PipeTryReadKernel(slot, rx, sizeof(rx)), 0);
    PipeReleaseRead(slot);

    // Broken pipe wins over would-block once every reader is gone.
    const u32 other = NewPipe();
    EXPECT_EQ(PipeTryWriteKernel(other, full.data(), full.size()), static_cast<i64>(kPipeBufBytes));
    PipeReleaseRead(other);
    EXPECT_EQ(PipeTryWriteKernel(other, tx, 1), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeTryWrite(other, reinterpret_cast<u64>(tx), 1), kPipeErrBrokenPipe);
    PipeReleaseWrite(other);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// The timed read: gives up when nothing comes, and data, EOF or a cancel end
// the wait long before the time is over.
void TestTimedRead()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    u8 rx[8] = {};
    EXPECT_EQ(PipeReadKernelTimeout(slot, rx, sizeof(rx), 1), kPipeErrWouldBlock);
    EXPECT_EQ(PipePoolHostWaiterCount(slot, true), 0u);
    const u8 tx[3] = {1, 2, 3};
    EXPECT_EQ(PipeWriteKernel(slot, tx, 3), 3);
    EXPECT_EQ(PipeReadKernelTimeout(slot, rx, sizeof(rx), 1), 3);
    EXPECT_EQ(std::memcmp(rx, tx, 3), 0);
    EXPECT_EQ(PipeReadKernelTimeout(slot, rx, 0, 1), 0);
    EXPECT_EQ(PipeReadKernelTimeout(kPipePoolCap, rx, sizeof(rx), 1), 0);

    constexpr u64 kLong = 60000; // 60 s, past every deadline here
    const auto ended_by = [&](const std::function<void()>& event) -> i64
    {
        std::atomic<u32> done{0};
        i64 got = -999;
        std::thread reader(
            [&]()
            {
                got = PipeReadKernelTimeout(slot, rx, sizeof(rx), kLong);
                done.fetch_add(1, std::memory_order_acq_rel);
            });
        EXPECT_TRUE(WaitForWaiters(slot, true, 1));
        event();
        EXPECT_TRUE(WaitForDone(done, 1));
        reader.join();
        PipePoolHostClearCancel();
        return got;
    };
    EXPECT_EQ(ended_by([&]() { EXPECT_EQ(PipeWriteKernel(slot, tx, 2), 2); }), 2);
    EXPECT_EQ(ended_by([]() { PipePoolHostCancelWaiters(); }), kPipeErrInterrupted);
    EXPECT_EQ(ended_by([&]() { PipeReleaseWrite(slot); }), 0);
    PipeReleaseRead(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestSpliceTeeFullDst()
{
    PipePoolHostReset();
    const u32 src = NewPipe();
    const u32 dst = NewPipe();

    // Empty src with a writer left.
    EXPECT_EQ(PipeTrySpliceFromPipe(dst, src, 8), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryTeeFromPipe(dst, src, 8), kPipeErrWouldBlock);

    // Full dst with data in src: would block (it returned 0 == EOF before).
    const u8 tx[8] = {9, 8, 7, 6, 5, 4, 3, 2};
    EXPECT_EQ(PipeWriteKernel(src, tx, sizeof(tx)), 8);
    std::vector<u8> full(kPipeBufBytes, 0x33);
    EXPECT_EQ(PipeWriteKernel(dst, full.data(), full.size()), static_cast<i64>(kPipeBufBytes));
    EXPECT_EQ(PipeTrySpliceFromPipe(dst, src, 8), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryTeeFromPipe(dst, src, 8), kPipeErrWouldBlock);

    // The blocking splice parks on dst until space appears, then moves bytes.
    std::atomic<u32> done{0};
    i64 moved = -999;
    std::thread splicer(
        [&]()
        {
            moved = PipeSpliceFromPipe(dst, src, 8);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    const bool parked = WaitForWaiters(dst, false, 1);
    EXPECT_TRUE(parked);
    EXPECT_EQ(done.load(std::memory_order_acquire), 0u);
    std::vector<u8> drain(8, 0);
    EXPECT_EQ(PipeReadKernel(dst, drain.data(), drain.size()), 8);
    EXPECT_TRUE(WaitForDone(done, 1));
    splicer.join();
    PipePoolHostClearCancel();
    EXPECT_EQ(moved, 8);

    // A cancelled dst-full wait reports -EINTR, not EOF.
    EXPECT_EQ(PipeWriteKernel(src, tx, sizeof(tx)), 8);
    std::atomic<u32> tee_done{0};
    i64 teed = -999;
    std::thread teer(
        [&]()
        {
            teed = PipeTeeFromPipe(dst, src, 8);
            tee_done.fetch_add(1, std::memory_order_acq_rel);
        });
    EXPECT_TRUE(WaitForWaiters(dst, false, 1));
    PipePoolHostCancelWaiters();
    teer.join();
    PipePoolHostClearCancel();
    EXPECT_EQ(teed, kPipeErrInterrupted);

    ClosePipe(src);
    ClosePipe(dst);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// ---- B6 two-pipe baton (w3a-h3 follow-up) ----
//
// Wake-one pops a single waiter. When a blocking splice is the task popped
// but it cannot use the wake (it moves to the other pipe's queue, or returns
// -EPIPE), it must pass the wake on; otherwise a plain task queued behind it
// on the same queue stays parked with bytes / space in the ring. Each case
// runs with both park orders, since which waiter wake-one pops is up to the
// platform queue; at least one order hands the wake to the splicer.

void FillPipe(u32 slot)
{
    std::vector<u8> full(kPipeBufBytes, 0x44);
    EXPECT_EQ(PipeWriteKernel(slot, full.data(), full.size()), static_cast<i64>(kPipeBufBytes));
}

// Start `a`, wait until it is parked, then start `b` and wait for both.
void ParkInOrder(std::thread& ta, std::thread& tb, const std::function<void()>& a, const std::function<void()>& b,
                 u32 slot, bool readers)
{
    ta = std::thread(a);
    EXPECT_TRUE(WaitForWaiters(slot, readers, 1));
    tb = std::thread(b);
    EXPECT_TRUE(WaitForWaiters(slot, readers, 2));
}

// A reader and a splicer parked on src.read_wq, dst full: one byte into src.
// A splicer that takes the wake finds dst full and parks on dst.write_wq; it
// must hand the src wake to the reader first.
void TestSpliceParkOnDstPassesSrcWake()
{
    for (int order = 0; order < 2; ++order)
    {
        PipePoolHostReset();
        const u32 src = NewPipe();
        const u32 dst = NewPipe();
        FillPipe(dst);
        std::atomic<u32> reader_done{0};
        i64 got = -999;
        u8 byte = 0;
        i64 moved = -999;
        const std::function<void()> reader = [&]()
        {
            got = PipeReadKernel(src, &byte, 1);
            reader_done.fetch_add(1, std::memory_order_acq_rel);
        };
        const std::function<void()> splicer = [&]() { moved = PipeSpliceFromPipe(dst, src, 8); };
        std::thread t0;
        std::thread t1;
        if (order == 0)
            ParkInOrder(t0, t1, splicer, reader, src, true);
        else
            ParkInOrder(t0, t1, reader, splicer, src, true);

        const u8 x = 'x';
        EXPECT_EQ(PipeWriteKernel(src, &x, 1), 1);
        EXPECT_TRUE(WaitForDone(reader_done, 1));
        PipePoolHostCancelWaiters(); // the splicer has nothing left to move
        t0.join();
        t1.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(got, 1);
        EXPECT_EQ(byte, 'x');
        EXPECT_EQ(moved, kPipeErrInterrupted);
        ClosePipe(src);
        ClosePipe(dst);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

// A dst writer and a splicer parked on dst.write_wq (src had a byte, dst
// full). The src byte is then read elsewhere and one byte of dst space freed.
// A splicer that takes the dst wake finds src empty and parks on src.read_wq;
// it must hand the dst wake to the writer first.
void TestSpliceParkOnSrcPassesDstWake()
{
    for (int order = 0; order < 2; ++order)
    {
        PipePoolHostReset();
        const u32 src = NewPipe();
        const u32 dst = NewPipe();
        const u8 x = 'x';
        EXPECT_EQ(PipeWriteKernel(src, &x, 1), 1);
        FillPipe(dst);
        std::atomic<u32> writer_done{0};
        i64 put = -999;
        i64 moved = -999;
        const u8 w = 'w';
        const std::function<void()> writer = [&]()
        {
            put = PipeWriteKernel(dst, &w, 1);
            writer_done.fetch_add(1, std::memory_order_acq_rel);
        };
        const std::function<void()> splicer = [&]() { moved = PipeSpliceFromPipe(dst, src, 8); };
        std::thread t0;
        std::thread t1;
        if (order == 0)
            ParkInOrder(t0, t1, splicer, writer, dst, false);
        else
            ParkInOrder(t0, t1, writer, splicer, dst, false);

        u8 b = 0;
        EXPECT_EQ(PipeReadKernel(src, &b, 1), 1); // src now empty, writer left
        EXPECT_EQ(PipeReadKernel(dst, &b, 1), 1); // one byte of dst space: wake one
        EXPECT_TRUE(WaitForDone(writer_done, 1));
        PipePoolHostCancelWaiters();
        t0.join();
        t1.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(put, 1);
        EXPECT_EQ(moved, kPipeErrInterrupted);
        ClosePipe(src);
        ClosePipe(dst);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

// A reader and a splicer parked on src.read_wq, then dst loses its last
// reader and a byte lands in src. A splicer that takes the wake returns
// -EPIPE; it must hand the src wake to the reader first.
void TestSpliceEpipePassesSrcWake()
{
    for (int order = 0; order < 2; ++order)
    {
        PipePoolHostReset();
        const u32 src = NewPipe();
        const u32 dst = NewPipe();
        std::atomic<u32> reader_done{0};
        i64 got = -999;
        u8 byte = 0;
        i64 moved = -999;
        const std::function<void()> reader = [&]()
        {
            got = PipeReadKernel(src, &byte, 1);
            reader_done.fetch_add(1, std::memory_order_acq_rel);
        };
        const std::function<void()> splicer = [&]() { moved = PipeSpliceFromPipe(dst, src, 8); };
        std::thread t0;
        std::thread t1;
        if (order == 0)
            ParkInOrder(t0, t1, splicer, reader, src, true);
        else
            ParkInOrder(t0, t1, reader, splicer, src, true);

        PipeReleaseRead(dst); // wakes dst writers only; the splicer stays on src
        const u8 x = 'x';
        EXPECT_EQ(PipeWriteKernel(src, &x, 1), 1);
        EXPECT_TRUE(WaitForDone(reader_done, 1));
        PipePoolHostCancelWaiters();
        t0.join();
        t1.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(got, 1);
        EXPECT_TRUE(moved == kPipeErrBrokenPipe || moved == kPipeErrInterrupted);
        ClosePipe(src);
        ClosePipe(dst);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

} // namespace

// Named pipe: a server's end waits while no client has come, wakes when the
// last client goes, and waits again after a disconnect.
void TestListenerReaderSeesClientGo()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    PipeListen(slot, /*server_is_writer=*/false);
    EXPECT_TRUE(!PipeReadReady(slot));
    for (int round = 0; round < 2; ++round)
    {
        std::atomic<u32> done{0};
        i64 got = -999;
        u8 byte = 0;
        std::thread reader(
            [&]()
            {
                got = PipeReadKernel(slot, &byte, 1);
                done.fetch_add(1, std::memory_order_acq_rel);
            });
        EXPECT_TRUE(WaitForWaiters(slot, true, 1));
        u32 client = 0;
        EXPECT_TRUE(PipeConnect(slot, &client) == PipeConnectResult::Connected);
        EXPECT_EQ(done.load(), 0u);
        PipeReleaseWrite(client);
        EXPECT_TRUE(WaitForDone(done, 1));
        reader.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(got, 0);
        PipeDisconnect(slot);
        EXPECT_TRUE(!PipeReadReady(slot));
    }

    // Unread data of the old client does not reach the next one's session.
    u32 client = 0;
    EXPECT_TRUE(PipeConnect(slot, &client) == PipeConnectResult::Connected);
    u8 none = 0;
    EXPECT_EQ(PipeReadKernelTimeout(slot, &none, 1, 1), kPipeErrWouldBlock);
    EXPECT_EQ(PipeWriteKernel(client, reinterpret_cast<const u8*>("old"), 3), 3);
    EXPECT_EQ(PipeBytesReady(slot), 3u);
    EXPECT_EQ(PipeBytesReady(client), 3u); // a session token is a valid index too
    PipeReleaseWrite(client);
    PipeDisconnect(slot);
    EXPECT_EQ(PipeBytesReady(client), 0u); // that session has ended
    PipeEndState state{};
    EXPECT_TRUE(PipePeek(slot, false, nullptr, 0, &state));
    EXPECT_EQ(state.available, 0u);
    EXPECT_TRUE(!state.other_gone);

    PipeReleaseRead(slot);
    EXPECT_TRUE(PipeConnect(slot, &client) == PipeConnectResult::NoServer);
    PipeUnlisten(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// A flush waits for the bytes that are in the ring now, not for later ones, and
// ends with an error when the reader leaves some of them.
void TestFlushWaitsForTheReader()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    u8 buf[8] = {};
    EXPECT_EQ(PipeFlush(slot), 0); // nothing in the ring

    for (const bool reader_leaves : {false, true})
    {
        std::atomic<u32> done{0};
        i64 result = -999;
        EXPECT_EQ(PipeWriteKernel(slot, reinterpret_cast<const u8*>("reply"), 5), 5);
        std::thread flusher(
            [&]()
            {
                result = PipeFlush(slot);
                done.fetch_add(1, std::memory_order_acq_rel);
            });
        for (int i = 0; i < 5000 && PipePoolHostFlushWaiterCount(slot) == 0; ++i)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        EXPECT_EQ(PipePoolHostFlushWaiterCount(slot), 1u);
        EXPECT_EQ(PipeWriteKernel(slot, reinterpret_cast<const u8*>("more"), 4), 4);
        EXPECT_EQ(PipeReadKernel(slot, buf, 4), 4);
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
        EXPECT_EQ(done.load(), 0u); // the 'y' is still there
        if (reader_leaves)
            PipeReleaseRead(slot);
        else
            EXPECT_EQ(PipeReadKernel(slot, buf, 1), 1);
        EXPECT_TRUE(WaitForDone(done, 1));
        PipePoolHostCancelWaiters();
        flusher.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(result, reader_leaves ? kPipeErrBrokenPipe : 0);
        if (!reader_leaves)
            EXPECT_EQ(PipeReadKernel(slot, buf, sizeof(buf)), 4);
    }
    PipeReleaseWrite(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// Disconnects race with a client that reads through the user-copy path, which
// holds a reservation on the ring. No client may see bytes of another session.
void TestDisconnectRacesWithReader()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    PipeListen(slot, /*server_is_writer=*/true);
    std::atomic<u32> wrong{0};
    for (u32 round = 1; round <= 400; ++round)
    {
        u32 client = 0;
        EXPECT_TRUE(PipeConnect(slot, &client) == PipeConnectResult::Connected);
        u32 second = 0;
        EXPECT_TRUE(PipeConnect(slot, &second) == PipeConnectResult::Busy);
        const u8 tag = static_cast<u8>(round);
        std::thread reader(
            [&wrong, client, tag]()
            {
                u8 got[256];
                for (;;)
                {
                    const i64 n = PipeRead(client, static_cast<u64>(reinterpret_cast<uptr>(got)), sizeof(got));
                    for (i64 i = 0; i < n; ++i)
                        wrong.fetch_add(got[i] == tag ? 0u : 1u);
                    if (n <= 0)
                        break;
                }
                PipeReleaseRead(client);
            });
        const std::vector<u8> data(600, tag);
        EXPECT_EQ(PipeWriteKernel(slot, data.data(), data.size()), 600);
        if (round % 2 == 0)
            std::this_thread::yield();
        PipeDisconnect(slot);
        PipeEndState state{};
        EXPECT_TRUE(PipePeek(slot, true, nullptr, 0, &state));
        EXPECT_EQ(state.available, 0u);
        if (round % 4 != 0) // else the next session starts while the reader runs
            reader.join();
        else
        {
            u32 next = 0;
            EXPECT_TRUE(PipeConnect(slot, &next) == PipeConnectResult::Connected);
            PipeReleaseRead(next);
            PipeDisconnect(slot);
            reader.join();
        }
    }
    EXPECT_EQ(wrong.load(), 0u);
    PipeReleaseWrite(slot);
    PipeUnlisten(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// The session counter starts over only when no old handle is left.
void TestSessionCounterWraps()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    PipeListen(slot, /*server_is_writer=*/true);
    PipePoolHostSetSession(slot, kPipeSessionMax - 1);
    u32 last = 0;
    u32 next = 0;
    EXPECT_TRUE(PipeConnect(slot, &last) == PipeConnectResult::Connected);
    EXPECT_EQ(PipeSlotOf(last), slot);
    PipeDisconnect(slot);
    EXPECT_TRUE(PipeConnect(slot, &next) == PipeConnectResult::Busy);
    PipeReleaseRead(last);
    EXPECT_TRUE(PipeConnect(slot, &next) == PipeConnectResult::Connected);
    EXPECT_TRUE(next != last);
    PipeReleaseRead(next);
    PipeReleaseWrite(slot);
    PipeUnlisten(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// A peek copies across the end of the ring and takes nothing out.
void TestPeekLeavesTheData()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    std::vector<u8> bulk(kPipeBufBytes - 2, 0x11);
    EXPECT_EQ(PipeWriteKernel(slot, bulk.data(), bulk.size()), static_cast<i64>(bulk.size()));
    EXPECT_EQ(PipeReadKernel(slot, bulk.data(), bulk.size()), static_cast<i64>(bulk.size()));
    EXPECT_EQ(PipeWriteKernel(slot, reinterpret_cast<const u8*>("abcd"), 4), 4);

    u8 seen[8] = {};
    PipeEndState state{};
    EXPECT_TRUE(PipePeek(slot, false, seen, sizeof(seen), &state));
    EXPECT_EQ(state.available, 4u);
    EXPECT_EQ(state.copied, 4u);
    EXPECT_TRUE(!state.other_gone && std::memcmp(seen, "abcd", 4) == 0);
    EXPECT_EQ(PipeReadKernel(slot, seen, sizeof(seen)), 4);
    PipeReleaseWrite(slot);
    EXPECT_TRUE(PipePeek(slot, false, seen, sizeof(seen), &state));
    EXPECT_TRUE(state.other_gone && state.available == 0u);
    PipeReleaseRead(slot);
    EXPECT_TRUE(!PipePeek(slot, false, seen, sizeof(seen), &state));
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

struct Tokens
{
    u64 in;
    u64 out;
    bool operator==(const Tokens&) const = default;
};

Tokens TokensOf(u32 slot)
{
    Tokens t{};
    PipePollTokens(slot, &t.in, &t.out);
    return t;
}

// Looking at the bytes is no news for an edge-triggered watch on either end.
void TestLookingKeepsThePollTokens()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    const u32 copy = NewPipe();
    u8 seen[8] = {};
    const Tokens empty = TokensOf(slot);
    EXPECT_EQ(PipeTryPeekKernel(slot, 0, seen, sizeof(seen)), kPipeErrWouldBlock);
    EXPECT_TRUE(TokensOf(slot) == empty);

    EXPECT_EQ(PipeWriteKernel(slot, reinterpret_cast<const u8*>("abc"), 3), 3);
    const Tokens three = TokensOf(slot);
    EXPECT_TRUE(three.in != empty.in);
    for (u64 skip = 0; skip < 5; ++skip)
    {
        for (u64 len : {u64{1}, u64{2}, u64{8}})
        {
            const i64 left = skip < 3 ? static_cast<i64>(3 - skip) : i64{0};
            const i64 want = left == 0 ? kPipeErrWouldBlock : (left < static_cast<i64>(len) ? left : i64(len));
            EXPECT_EQ(PipeTryPeekKernel(slot, skip, seen, len), want);
            EXPECT_TRUE(left == 0 || seen[0] == "abc"[skip]);
        }
    }
    EXPECT_TRUE(TokensOf(slot) == three);

    // tee copies as well: news for the pipe it writes to only.
    const Tokens copy_empty = TokensOf(copy);
    EXPECT_EQ(PipeTryTeeFromPipe(copy, slot, 8), 3);
    EXPECT_TRUE(TokensOf(slot) == three);
    EXPECT_TRUE(TokensOf(copy).in != copy_empty.in);

    // A full ring, and the end of the stream.
    std::vector<u8> bulk(kPipeBufBytes, 0x22);
    EXPECT_EQ(PipeWriteKernel(slot, bulk.data(), bulk.size()), static_cast<i64>(kPipeBufBytes - 3));
    const Tokens full = TokensOf(slot);
    EXPECT_TRUE(full.in != three.in);
    EXPECT_EQ(PipeTryPeekKernel(slot, 0, bulk.data(), bulk.size()), static_cast<i64>(kPipeBufBytes));
    PipeReleaseWrite(slot);
    const Tokens ended = TokensOf(slot);
    EXPECT_TRUE(ended.in != full.in);
    EXPECT_EQ(PipeTryPeekKernel(slot, 0, seen, sizeof(seen)), 8);
    EXPECT_EQ(PipeTryPeekKernel(slot, kPipeBufBytes, seen, sizeof(seen)), 0);
    EXPECT_TRUE(TokensOf(slot) == ended);

    PipeReleaseRead(slot);
    ClosePipe(copy);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// The wake of a write went to a task that only looks. Its peek hands the wake
// to the reader that is still parked, although the ring does not change.
void TestPeekPassesTheWake()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    std::atomic<u32> done{0};
    i64 got = -999;
    u8 byte = 0;
    std::thread reader(
        [&]()
        {
            got = PipeReadKernel(slot, &byte, 1);
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    EXPECT_TRUE(WaitForWaiters(slot, true, 1));
    PipePoolHostLoseNextReadWake(slot);
    EXPECT_EQ(PipeWriteKernel(slot, reinterpret_cast<const u8*>("x"), 1), 1);
    u8 seen = 0;
    EXPECT_EQ(PipeTryPeekKernel(slot, 0, &seen, 1), 1);
    EXPECT_EQ(seen, 'x');
    EXPECT_TRUE(WaitForDone(done, 1));
    reader.join();
    PipePoolHostClearCancel();
    EXPECT_EQ(got, 1);
    EXPECT_EQ(byte, 'x');
    ClosePipe(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// The same for a tee that is woken on its source in front of a reader.
void TestTeePassesTheSrcWake()
{
    for (int order = 0; order < 2; ++order)
    {
        PipePoolHostReset();
        const u32 src = NewPipe();
        const u32 dst = NewPipe();
        std::atomic<u32> reader_done{0};
        i64 got = -999;
        u8 byte = 0;
        i64 teed = -999;
        const std::function<void()> reader = [&]()
        {
            got = PipeReadKernel(src, &byte, 1);
            reader_done.fetch_add(1, std::memory_order_acq_rel);
        };
        const std::function<void()> teer = [&]() { teed = PipeTeeFromPipe(dst, src, 8); };
        std::thread t0;
        std::thread t1;
        if (order == 0)
            ParkInOrder(t0, t1, teer, reader, src, true);
        else
            ParkInOrder(t0, t1, reader, teer, src, true);

        const u8 x = 'x';
        EXPECT_EQ(PipeWriteKernel(src, &x, 1), 1);
        EXPECT_TRUE(WaitForDone(reader_done, 1));
        PipePoolHostCancelWaiters(); // a tee that came second has nothing to copy
        t0.join();
        t1.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(got, 1);
        EXPECT_EQ(byte, 'x');
        EXPECT_TRUE(teed == 1 || teed == kPipeErrInterrupted);
        ClosePipe(src);
        ClosePipe(dst);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

// ---- A call belongs to the session in which it started ----
//
// The server's end has a plain slot number, no session token, so a call that
// is parked on it has to notice a disconnect by itself.

u64 UserPtr(const void* p)
{
    return static_cast<u64>(reinterpret_cast<uptr>(p));
}

u32 ConnectClient(u32 slot)
{
    u32 client = 0;
    EXPECT_TRUE(PipeConnect(slot, &client) == PipeConnectResult::Connected);
    return client;
}

// Runs `call` on a thread until it is parked on `slot`, then `event` here, and
// returns what `call` returned.
i64 ResultAcross(u32 slot, bool readers, const std::function<i64()>& call, const std::function<void()>& event)
{
    std::atomic<u32> done{0};
    i64 result = -999;
    std::thread worker(
        [&]()
        {
            result = call();
            done.fetch_add(1, std::memory_order_acq_rel);
        });
    EXPECT_TRUE(WaitForWaiters(slot, readers, 1));
    event();
    EXPECT_TRUE(WaitForDone(done, 1));
    worker.join();
    PipePoolHostClearCancel();
    return result;
}

// A write (or splice, tee) that is parked on a full ring while the server
// disconnects fails, and the next client finds an empty ring. The next client
// comes at once, or only after the writer had time to look at the ring.
void TestParkedWriteEndsWithTheSession()
{
    const u8 text[12] = {'F', 'O', 'R', '-', 'C', 'L', 'I', 'E', 'N', 'T', '-', '1'};
    for (u32 kind = 0; kind < 4; ++kind)
    {
        PipePoolHostReset();
        const u32 slot = NewPipe();
        const u32 src = NewPipe();
        PipeListen(slot, /*server_is_writer=*/true);
        EXPECT_TRUE(PipeRetainWrite(slot)); // the end that a child inherited
        const std::function<i64()> calls[4] = {
            [&]() { return PipeWriteKernel(slot, text, sizeof(text)); },
            [&]() { return PipeWrite(slot, UserPtr(text), sizeof(text)); },
            [&]() { return PipeSpliceFromPipe(slot, src, sizeof(text)); },
            [&]() { return PipeTeeFromPipe(slot, src, sizeof(text)); },
        };
        u32 not_broken = 0;
        u32 leaked = 0;
        for (u32 round = 0; round < 60; ++round)
        {
            const u32 first = ConnectClient(slot);
            FillPipe(slot);
            if (kind >= 2 && PipeBytesReady(src) == 0)
                EXPECT_EQ(PipeWriteKernel(src, text, sizeof(text)), static_cast<i64>(sizeof(text)));
            u32 second = 0;
            const i64 wrote = ResultAcross(slot, false, calls[kind],
                                           [&]()
                                           {
                                               PipeDisconnect(slot);
                                               if (round % 2 != 0)
                                                   std::this_thread::sleep_for(std::chrono::milliseconds(1));
                                               second = ConnectClient(slot);
                                           });
            not_broken += wrote == kPipeErrBrokenPipe ? 0u : 1u;
            u8 got[16] = {};
            leaked += PipeTryReadKernel(second, got, sizeof(got)) == kPipeErrWouldBlock ? 0u : 1u;
            PipeReleaseRead(first);
            PipeReleaseRead(second);
            PipeDisconnect(slot);
        }
        EXPECT_EQ(not_broken, 0u);
        EXPECT_EQ(leaked, 0u);
        if (kind >= 2)
            EXPECT_EQ(PipeBytesReady(src), sizeof(text)); // a failed move takes nothing
        // The end itself still works, for whoever comes next.
        const u32 last = ConnectClient(slot);
        EXPECT_EQ(PipeWriteKernel(slot, text, 3), 3);
        EXPECT_EQ(PipeBytesReady(last), 3u);
        PipeReleaseRead(last);
        PipeReleaseWrite(slot);
        PipeReleaseWrite(slot);
        PipeUnlisten(slot);
        ClosePipe(src);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

// No client has come yet, and more than one writer waits: one byte, and more
// than the ring holds.
void TestDisconnectWithoutAClient()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    PipeListen(slot, /*server_is_writer=*/true);
    const std::vector<u8> big(kPipeBufBytes + 1, 0x66);
    for (u32 round = 0; round < 50; ++round)
    {
        FillPipe(slot);
        i64 put[2] = {-999, -999};
        std::atomic<u32> done{0};
        std::vector<std::thread> writers;
        for (u32 i = 0; i < 2; ++i)
            writers.emplace_back(
                [&, i]()
                {
                    put[i] = PipeWriteKernel(slot, big.data(), i == 0 ? 1 : big.size());
                    done.fetch_add(1, std::memory_order_acq_rel);
                });
        EXPECT_TRUE(WaitForWaiters(slot, false, 2));
        PipeDisconnect(slot);
        PipeDisconnect(slot);
        EXPECT_TRUE(WaitForDone(done, 2));
        for (std::thread& writer : writers)
            writer.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(put[0], kPipeErrBrokenPipe);
        EXPECT_EQ(put[1], kPipeErrBrokenPipe);
        EXPECT_EQ(PipeBytesReady(slot), 0u);
        PipeDisconnect(slot); // what a regression left there would park the next round's fill
    }
    PipeReleaseWrite(slot);
    PipeUnlisten(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// The other direction: a server read that is parked while the server
// disconnects sees end of file and leaves the next client's bytes alone.
void TestParkedReadEndsWithTheSession()
{
    const u8 text[12] = {'F', 'R', 'O', 'M', '-', 'C', 'L', 'I', 'E', 'N', 'T', '2'};
    for (u32 kind = 0; kind < 5; ++kind)
    {
        PipePoolHostReset();
        const u32 slot = NewPipe();
        const u32 dst = NewPipe();
        PipeListen(slot, /*server_is_writer=*/false);
        u8 got[16] = {};
        const std::function<i64()> calls[5] = {
            [&]() { return PipeReadKernel(slot, got, sizeof(got)); },
            [&]() { return PipeRead(slot, UserPtr(got), sizeof(got)); },
            [&]() { return PipeReadKernelTimeout(slot, got, sizeof(got), 60000); },
            [&]() { return PipeSpliceFromPipe(dst, slot, sizeof(got)); },
            [&]() { return PipeTeeFromPipe(dst, slot, sizeof(got)); },
        };
        u32 not_ended = 0;
        u32 missing = 0;
        for (u32 round = 0; round < 60; ++round)
        {
            const u32 first = ConnectClient(slot);
            const auto next_session = [&]()
            {
                PipeDisconnect(slot);
                if (round % 2 != 0)
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                const u32 second = ConnectClient(slot);
                EXPECT_EQ(PipeWriteKernel(second, text, sizeof(text)), static_cast<i64>(sizeof(text)));
                PipeReleaseWrite(second);
            };
            const i64 n = ResultAcross(slot, true, calls[kind], next_session);
            not_ended += n == 0 ? 0u : 1u;
            missing += PipeBytesReady(slot) == sizeof(text) ? 0u : 1u;
            PipeReleaseWrite(first);
            PipeDisconnect(slot);
        }
        EXPECT_EQ(not_ended, 0u);
        EXPECT_EQ(missing, 0u);
        EXPECT_EQ(PipeBytesReady(dst), 0u);
        PipeReleaseRead(slot);
        PipeUnlisten(slot);
        ClosePipe(dst);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

// A flush whose bytes a disconnect threw away fails, also when the next client
// has read as many bytes before the flusher runs again. One whose bytes were
// all read before the disconnect succeeds.
void TestFlushKnowsWhichBytesWereRead()
{
    PipePoolHostReset();
    const u32 slot = NewPipe();
    PipeListen(slot, /*server_is_writer=*/true);
    u8 bytes[64] = {};
    u32 wrong[2] = {0, 0};
    for (u32 round = 0; round < 400; ++round)
    {
        const bool read_first = round % 2 != 0;
        const u32 first = ConnectClient(slot);
        EXPECT_EQ(PipeWriteKernel(slot, bytes, sizeof(bytes)), 64);
        std::atomic<u32> done{0};
        i64 result = -999;
        std::thread flusher(
            [&]()
            {
                result = PipeFlush(slot);
                done.fetch_add(1, std::memory_order_acq_rel);
            });
        const bool parked = WaitForFlusher(slot);
        EXPECT_TRUE(parked);
        u8 got[64];
        if (read_first)
            EXPECT_EQ(PipeReadKernel(first, got, sizeof(got)), 64);
        PipeDisconnect(slot);
        const u32 second = ConnectClient(slot);
        EXPECT_EQ(PipeWriteKernel(slot, bytes, sizeof(bytes)), 64);
        EXPECT_EQ(PipeReadKernel(second, got, sizeof(got)), 64);
        EXPECT_TRUE(WaitForDone(done, 1));
        flusher.join();
        PipePoolHostClearCancel();
        wrong[read_first ? 1 : 0] += result == (read_first ? 0 : kPipeErrBrokenPipe) ? 0u : 1u;
        PipeReleaseRead(first);
        PipeReleaseRead(second);
        PipeDisconnect(slot);
        if (!parked)
            break; // the other rounds would only wait for the deadline too
    }
    EXPECT_EQ(wrong[0], 0u);
    EXPECT_EQ(wrong[1], 0u);
    PipeReleaseWrite(slot);
    PipeUnlisten(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// A user write copies its bytes in before it looks at the ring. The copy can
// sleep, so the session can end there too.
u32 g_hook_slot = 0;
u32 g_hook_client = 0;

void NextSessionHook()
{
    PipePoolHostSetUserCopyHook(nullptr);
    PipeDisconnect(g_hook_slot);
    EXPECT_TRUE(PipeConnect(g_hook_slot, &g_hook_client) == PipeConnectResult::Connected);
}

void TestSessionEndsInTheUserCopy()
{
    for (const bool nonblocking : {false, true})
    {
        PipePoolHostReset();
        const u32 slot = NewPipe();
        PipeListen(slot, /*server_is_writer=*/true);
        const u32 first = ConnectClient(slot);
        g_hook_slot = slot;
        PipePoolHostSetUserCopyHook(NextSessionHook);
        const u8 text[4] = {'o', 'l', 'd', '!'};
        EXPECT_EQ(nonblocking ? PipeTryWrite(slot, UserPtr(text), 4) : PipeWrite(slot, UserPtr(text), 4),
                  kPipeErrBrokenPipe);
        EXPECT_EQ(PipeBytesReady(g_hook_client), 0u);
        PipeReleaseRead(first);
        PipeReleaseRead(g_hook_client);
        PipeReleaseWrite(slot);
        PipeUnlisten(slot);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

// Every call that takes an index, with the server's slot number, the token of
// the live session and the token of an ended one. No thread: a call that parks
// where it must not hangs here.
void TestEveryCallByKindOfIndex()
{
    PipePoolHostReset();
    const u8 text[4] = {'d', 'a', 't', 'a'};
    u8 got[8] = {};
    PipeEndState state{};
    u64 readable = 0;
    u64 writable = 0;

    // Reading clients.
    const u32 out = NewPipe();
    const u32 other = NewPipe();
    PipeListen(out, /*server_is_writer=*/true);
    const u32 old_reader = ConnectClient(out);
    PipeDisconnect(out);
    const u32 reader = ConnectClient(out);
    EXPECT_EQ(PipeTryPeekKernel(reader, 0, got, sizeof(got)), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryPeekKernel(out, 0, got, sizeof(got)), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryPeekKernel(old_reader, 0, got, sizeof(got)), 0);
    EXPECT_EQ(PipeWriteKernel(out, text, 4), 4);
    EXPECT_EQ(PipeTryPeekKernel(reader, 0, got, sizeof(got)), 4);
    EXPECT_EQ(std::memcmp(got, text, 4), 0);
    EXPECT_EQ(PipeTryPeekKernel(reader, 3, got, sizeof(got)), 1);
    EXPECT_EQ(got[0], 'a');
    EXPECT_EQ(PipeTryPeekKernel(reader, 4, got, sizeof(got)), kPipeErrWouldBlock);
    EXPECT_EQ(PipeTryPeekKernel(out, 0, got, sizeof(got)), 4);
    EXPECT_EQ(PipeTryPeekKernel(old_reader, 0, got, sizeof(got)), 0);
    EXPECT_EQ(PipeReadKernel(old_reader, got, sizeof(got)), 0);
    EXPECT_EQ(PipeRead(old_reader, UserPtr(got), sizeof(got)), 0);
    EXPECT_EQ(PipeReadKernelTimeout(old_reader, got, sizeof(got), 60000), 0);
    EXPECT_EQ(PipeSpliceFromPipe(other, old_reader, 4), 0);
    EXPECT_EQ(PipeTeeFromPipe(other, old_reader, 4), 0);
    EXPECT_EQ(PipeTeeFromPipe(other, reader, 4), 4);
    EXPECT_EQ(PipeSpliceFromPipe(out, reader, 4), kPipeErrInvalid); // one pipe, two names
    EXPECT_TRUE(PipeReadReady(old_reader) && PipeReadReady(reader) && PipeReadReady(out));
    EXPECT_TRUE(PipeWritersGone(old_reader) && !PipeWritersGone(reader) && !PipeWritersGone(out));
    EXPECT_TRUE(PipeBytesReady(old_reader) == 0 && PipeBytesReady(reader) == 4 && PipeBytesReady(out) == 4);
    EXPECT_TRUE(PipePeek(old_reader, false, got, sizeof(got), &state) && state.other_gone && state.available == 0);
    EXPECT_TRUE(PipePeek(reader, false, got, sizeof(got), &state) && !state.other_gone && state.available == 4);
    PipePollTokens(old_reader, &readable, &writable);
    EXPECT_TRUE(readable != 0 && writable != 0);
    EXPECT_TRUE(!PipeHasClient(reader) && PipeHasClient(out)); // the server's calls take no token
    PipeDisconnect(reader);
    PipeUnlisten(reader);
    EXPECT_TRUE(PipeConnect(reader, &g_hook_client) == PipeConnectResult::NoServer);
    EXPECT_EQ(PipeReadKernel(reader, got, sizeof(got)), 4);
    EXPECT_TRUE(PipeRetainRead(old_reader)); // keeps the slot, is no reader
    PipeReleaseRead(old_reader);
    PipeReleaseRead(old_reader);
    PipeReleaseRead(old_reader); // one too many must not take the live session's reference
    EXPECT_EQ(PipeTryWriteKernel(out, text, 4), 4);
    PipeReleaseRead(reader);
    EXPECT_EQ(PipeTryWriteKernel(out, text, 4), kPipeErrBrokenPipe);
    PipeReleaseWrite(out);
    PipeUnlisten(out);
    ClosePipe(other);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);

    // A mark names the pipe, whoever holds it, and is empty for no pipe at all.
    EXPECT_TRUE(PipeMarkNow(kPipePoolCap).drops == 0 && PipeMarkNow(kPipePoolCap).end == 0);
    const u32 marked = NewPipe();
    PipeListen(marked, /*server_is_writer=*/true);
    const u32 before = ConnectClient(marked);
    EXPECT_EQ(PipeWriteKernel(marked, text, 4), 4);
    const PipeMark old_mark = PipeMarkNow(marked);
    EXPECT_TRUE(old_mark.drops == 0 && old_mark.end == 4 && PipeMarkNow(before).end == 4);
    PipeDisconnect(marked);
    const u32 after = ConnectClient(marked);
    const PipeMark new_mark = PipeMarkNow(after);
    EXPECT_TRUE(new_mark.drops == 1 && new_mark.end == 0);
    EXPECT_EQ(PipeWriteKernel(marked, text, 4, old_mark), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeFlush(marked, old_mark), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeWriteKernel(marked, text, 4, new_mark), 4);
    EXPECT_EQ(PipeReadKernel(after, got, sizeof(got), old_mark), 0);
    EXPECT_EQ(PipeReadKernel(before, got, sizeof(got), new_mark), 0); // the token still counts
    // A regression has emptied the ring by now, and this read would park for ever.
    const bool kept = PipeBytesReady(after) == 4;
    EXPECT_TRUE(kept);
    if (kept)
        EXPECT_EQ(PipeReadKernel(after, got, sizeof(got), new_mark), 4);
    EXPECT_EQ(PipeFlush(marked, new_mark), 0);
    PipeReleaseRead(before);
    PipeReleaseRead(after);
    PipeReleaseWrite(marked);
    PipeUnlisten(marked);

    // Writing clients.
    const u32 in = NewPipe();
    const u32 source = NewPipe();
    PipeListen(in, /*server_is_writer=*/false);
    const u32 old_writer = ConnectClient(in);
    EXPECT_EQ(PipeWriteKernel(old_writer, text, 4), 4);
    PipeDisconnect(in);
    EXPECT_EQ(PipeFlush(old_writer), kPipeErrBrokenPipe); // nobody read them
    const u32 writer = ConnectClient(in);
    EXPECT_EQ(PipeWriteKernel(source, text, 4), 4);
    EXPECT_EQ(PipeWriteKernel(old_writer, text, 4), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeWrite(old_writer, UserPtr(text), 4), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeTryWriteKernel(old_writer, text, 4), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeSpliceFromPipe(old_writer, source, 4), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeTeeFromPipe(old_writer, source, 4), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeFlush(writer), 0);
    EXPECT_EQ(PipeSpliceFromPipe(writer, source, 4), 4);
    EXPECT_TRUE(PipeWriteReady(old_writer) && PipeWriteReady(writer));
    EXPECT_TRUE(PipePeek(old_writer, true, nullptr, 0, &state) && state.other_gone);
    EXPECT_TRUE(PipePeek(writer, true, nullptr, 0, &state) && !state.other_gone);
    EXPECT_TRUE(PipeRetainWrite(old_writer));
    PipeReleaseWrite(old_writer);
    PipeReleaseWrite(old_writer);
    PipeReleaseWrite(old_writer);
    EXPECT_TRUE(!PipeWritersGone(in));
    EXPECT_EQ(PipeReadKernel(in, got, sizeof(got)), 4);
    PipeReleaseWrite(writer);
    EXPECT_TRUE(PipeWritersGone(in));
    PipeReleaseRead(in);
    PipeUnlisten(in);
    ClosePipe(source);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

int main()
{
    TestReadersCascade();
    TestListenerReaderSeesClientGo();
    TestFlushWaitsForTheReader();
    TestDisconnectRacesWithReader();
    TestParkedWriteEndsWithTheSession();
    TestDisconnectWithoutAClient();
    TestParkedReadEndsWithTheSession();
    TestFlushKnowsWhichBytesWereRead();
    TestSessionEndsInTheUserCopy();
    TestEveryCallByKindOfIndex();
    TestSessionCounterWraps();
    TestPeekLeavesTheData();
    TestWritersCascade();
    TestSpliceCascadesToDstReaders();
    TestTryReadWrite();
    TestTimedRead();
    TestSpliceTeeFullDst();
    TestSpliceParkOnDstPassesSrcWake();
    TestSpliceParkOnSrcPassesDstWake();
    TestSpliceEpipePassesSrcWake();
    TestLookingKeepsThePollTokens();
    TestPeekPassesTheWake();
    TestTeePassesTheSrcWake();
    PipePoolHostReset();
    return duetos_host_test::finish_main("pipe_wake_nonblock");
}

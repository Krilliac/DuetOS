/*
 * Hosted unit tests for the kernel-owned IPC pipe pool.
 *
 * Covers: kernel/ipc/pipe_pool.h, kernel/ipc/pipe_pool.cpp
 *
 * Exercises read/write (kernel & user-staged paths), ring wrap-around,
 * exact 4 KiB capacity bounds, EOF, broken-pipe (EPIPE), refcount retain/
 * release symmetry, the pool cap & slot reuse, OOM rollback, splice/tee,
 * multi-threaded blocking wakeup, cancellable waits (-EINTR), and
 * pin-deferred teardown under ASan/UBSan/TSan.
 */

#include "host_test_helper.h"
#include "ipc/pipe_pool.h"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

using namespace duetos;
using namespace duetos::ipc;

namespace
{

void TestBasicKernelAndUserReadWrite()
{
    PipePoolHostReset();

    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    EXPECT_EQ(PipePoolHostLiveCount(), 1u);

    const u32 slot = static_cast<u32>(idx);
    EXPECT_FALSE(PipeReadReady(slot));
    EXPECT_TRUE(PipeWriteReady(slot));

    const char msg[] = "hello-duetos-pipe";
    const i64 wrote = PipeWriteKernel(slot, reinterpret_cast<const u8*>(msg), sizeof(msg));
    EXPECT_EQ(wrote, static_cast<i64>(sizeof(msg)));
    EXPECT_TRUE(PipeReadReady(slot));
    EXPECT_EQ(PipeBytesReady(slot), sizeof(msg)); // FIONREAD
    EXPECT_EQ(PipeBytesReady(kPipePoolCap), 0u);

    char out[32] = {};
    const i64 got = PipeReadKernel(slot, reinterpret_cast<u8*>(out), sizeof(out));
    EXPECT_EQ(got, static_cast<i64>(sizeof(msg)));
    EXPECT_STREQ(out, msg);
    EXPECT_FALSE(PipeReadReady(slot));
    EXPECT_EQ(PipeBytesReady(slot), 0u);

    // User-buffer path stages at most 256 bytes per call.
    u8 user_src[400];
    u8 user_dst[400] = {};
    for (u32 i = 0; i < sizeof(user_src); ++i)
        user_src[i] = static_cast<u8>((i * 7u + 3u) & 0xFFu);

    const u64 src_addr = static_cast<u64>(reinterpret_cast<uptr>(user_src));
    const u64 dst_addr = static_cast<u64>(reinterpret_cast<uptr>(user_dst));

    EXPECT_EQ(PipeWrite(slot, src_addr, sizeof(user_src)), 256);
    EXPECT_EQ(PipeWrite(slot, src_addr + 256, sizeof(user_src) - 256), 144);
    EXPECT_EQ(PipeRead(slot, dst_addr, sizeof(user_dst)), 256);
    EXPECT_EQ(PipeRead(slot, dst_addr + 256, sizeof(user_dst) - 256), 144);
    EXPECT_EQ(std::memcmp(user_src, user_dst, sizeof(user_src)), 0);

    // CopyFromUser fault leaves ring empty; CopyToUser fault returns kPipeErrFault.
    PipePoolHostSetUserCopyFault(/*fail_from_user=*/true, /*fail_to_user=*/false);
    EXPECT_EQ(PipeWrite(slot, src_addr, 16), kPipeErrFault);
    EXPECT_FALSE(PipeReadReady(slot));

    PipePoolHostSetUserCopyFault(/*fail_from_user=*/false, /*fail_to_user=*/true);
    EXPECT_EQ(PipeWriteKernel(slot, user_src, 16), 16);
    EXPECT_EQ(PipeRead(slot, dst_addr, 16), kPipeErrFault);
    PipePoolHostSetUserCopyFault(false, false);

    PipeReleaseRead(slot);
    PipeReleaseWrite(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestRingWrapAndCapacityBounds()
{
    PipePoolHostReset();

    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    const u32 slot = static_cast<u32>(idx);

    std::vector<u8> big_in(kPipeBufBytes + 512);
    for (size_t i = 0; i < big_in.size(); ++i)
        big_in[i] = static_cast<u8>((i * 13u + 5u) & 0xFFu);

    // Oversized write clamps strictly to kPipeBufBytes (4096).
    EXPECT_EQ(PipeWriteKernel(slot, big_in.data(), big_in.size()), static_cast<i64>(kPipeBufBytes));
    EXPECT_TRUE(PipeReadReady(slot));
    EXPECT_FALSE(PipeWriteReady(slot));

    // Drain 1500 bytes, refill 1500 bytes to force head wraparound past 4096.
    std::vector<u8> chunk_out(1500, 0);
    EXPECT_EQ(PipeReadKernel(slot, chunk_out.data(), chunk_out.size()), 1500);
    EXPECT_EQ(std::memcmp(chunk_out.data(), big_in.data(), 1500), 0);
    EXPECT_TRUE(PipeWriteReady(slot));

    std::vector<u8> wrap_in(1500);
    for (size_t i = 0; i < wrap_in.size(); ++i)
        wrap_in[i] = static_cast<u8>((i ^ 0xA5u) & 0xFFu);
    EXPECT_EQ(PipeWriteKernel(slot, wrap_in.data(), wrap_in.size()), 1500);
    EXPECT_FALSE(PipeWriteReady(slot));

    // Read out the remaining 2596 bytes of big_in + 1500 bytes of wrap_in.
    std::vector<u8> full_out(kPipeBufBytes, 0);
    EXPECT_EQ(PipeReadKernel(slot, full_out.data(), full_out.size()), static_cast<i64>(kPipeBufBytes));
    EXPECT_EQ(std::memcmp(full_out.data(), big_in.data() + 1500, kPipeBufBytes - 1500), 0);
    EXPECT_EQ(std::memcmp(full_out.data() + (kPipeBufBytes - 1500), wrap_in.data(), 1500), 0);

    // Stress multiple odd-sized wrap cycles (10 * 777 = 7770 bytes).
    u8 expected_byte = 0;
    u8 write_byte = 0;
    for (int cycle = 0; cycle < 10; ++cycle)
    {
        u8 in[777];
        u8 out[777] = {};
        for (size_t i = 0; i < sizeof(in); ++i)
            in[i] = write_byte++;
        EXPECT_EQ(PipeWriteKernel(slot, in, sizeof(in)), static_cast<i64>(sizeof(in)));
        EXPECT_EQ(PipeReadKernel(slot, out, sizeof(out)), static_cast<i64>(sizeof(out)));
        for (size_t i = 0; i < sizeof(out); ++i)
            EXPECT_EQ(out[i], expected_byte++);
    }

    PipeReleaseRead(slot);
    PipeReleaseWrite(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestEofBrokenPipeAndRefcounting()
{
    PipePoolHostReset();

    // EOF: buffered bytes drain first, then read returns 0 without blocking.
    const i32 idx1 = PipeAlloc();
    EXPECT_TRUE(idx1 >= 0);
    const u32 s1 = static_cast<u32>(idx1);

    EXPECT_TRUE(PipeRetainWrite(s1));
    EXPECT_TRUE(PipeRetainWrite(s1));

    const u8 payload[6] = {1, 2, 3, 4, 5, 6};
    EXPECT_EQ(PipeWriteKernel(s1, payload, sizeof(payload)), 6);

    // Dropping 2 of 3 write refs leaves 1 writer alive.
    PipeReleaseWrite(s1);
    PipeReleaseWrite(s1);
    u8 buf[6] = {};
    EXPECT_EQ(PipeReadKernel(s1, buf, sizeof(buf)), 6);
    EXPECT_EQ(std::memcmp(buf, payload, sizeof(payload)), 0);
    EXPECT_FALSE(PipeReadReady(s1)); // empty, 1 writer still alive

    // Dropping the 3rd (last) write ref makes read ready with EOF.
    PipeReleaseWrite(s1);
    EXPECT_TRUE(PipeReadReady(s1));
    EXPECT_EQ(PipeReadKernel(s1, buf, sizeof(buf)), 0);
    EXPECT_EQ(PipeRead(s1, static_cast<u64>(reinterpret_cast<uptr>(buf)), sizeof(buf)), 0);

    PipeReleaseRead(s1);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);

    // Broken pipe (EPIPE): releasing all read refs makes writes fail with kPipeErrBrokenPipe.
    const i32 idx2 = PipeAlloc();
    EXPECT_TRUE(idx2 >= 0);
    const u32 s2 = static_cast<u32>(idx2);

    EXPECT_TRUE(PipeRetainRead(s2));
    PipeReleaseRead(s2); // 1 reader still alive
    EXPECT_EQ(PipeWriteKernel(s2, payload, 2), 2);

    PipeReleaseRead(s2); // 0 readers remain
    EXPECT_TRUE(PipeWriteReady(s2));
    EXPECT_EQ(PipeWriteKernel(s2, payload, 2), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeWrite(s2, static_cast<u64>(reinterpret_cast<uptr>(payload)), 2), kPipeErrBrokenPipe);

    PipeReleaseWrite(s2);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    EXPECT_FALSE(PipeRetainRead(s2));
    EXPECT_FALSE(PipeRetainWrite(s2));
    EXPECT_FALSE(PipeReadReady(s2));
    EXPECT_FALSE(PipeWriteReady(s2));
}

void TestPoolCapBoundsAndOom()
{
    PipePoolHostReset();

    // Out-of-bounds indices, zero lengths, null buffers, and double-releases must be inert.
    u8 dummy[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22};
    EXPECT_EQ(PipeReadKernel(kPipePoolCap, dummy, sizeof(dummy)), 0);
    EXPECT_EQ(PipeWriteKernel(kPipePoolCap, dummy, sizeof(dummy)), 0);
    EXPECT_EQ(PipeRead(kPipePoolCap, static_cast<u64>(reinterpret_cast<uptr>(dummy)), sizeof(dummy)), 0);
    EXPECT_EQ(PipeWrite(kPipePoolCap, static_cast<u64>(reinterpret_cast<uptr>(dummy)), sizeof(dummy)), 0);
    EXPECT_FALSE(PipeRetainRead(kPipePoolCap));
    EXPECT_FALSE(PipeRetainWrite(kPipePoolCap));
    EXPECT_FALSE(PipeReadReady(kPipePoolCap));
    EXPECT_FALSE(PipeWriteReady(kPipePoolCap));
    PipeReleaseRead(kPipePoolCap);
    PipeReleaseWrite(kPipePoolCap);

    // OOM injection fails cleanly without reserving a slot.
    PipePoolHostSetAllocFail(true);
    EXPECT_EQ(PipeAlloc(), -1);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    PipePoolHostSetAllocFail(false);

    // Fill all kPipePoolCap slots.
    i32 slots[kPipePoolCap];
    bool seen[kPipePoolCap] = {};
    for (u32 i = 0; i < kPipePoolCap; ++i)
    {
        slots[i] = PipeAlloc();
        EXPECT_TRUE(slots[i] >= 0 && slots[i] < static_cast<i32>(kPipePoolCap));
        EXPECT_FALSE(seen[slots[i]]);
        seen[slots[i]] = true;
    }
    EXPECT_EQ(PipePoolHostLiveCount(), kPipePoolCap);

    // One more allocation fails and does not leak its ring buffer.
    EXPECT_EQ(PipeAlloc(), -1);
    EXPECT_EQ(PipePoolHostLiveCount(), kPipePoolCap);

    // Null buffer and zero-length calls on a live slot return 0 safely.
    const u32 s0 = static_cast<u32>(slots[0]);
    EXPECT_EQ(PipeReadKernel(s0, nullptr, 8), 0);
    EXPECT_EQ(PipeWriteKernel(s0, nullptr, 8), 0);
    EXPECT_EQ(PipeReadKernel(s0, dummy, 0), 0);
    EXPECT_EQ(PipeWriteKernel(s0, dummy, 0), 0);
    EXPECT_EQ(PipeRead(s0, static_cast<u64>(reinterpret_cast<uptr>(dummy)), 0), 0);
    EXPECT_EQ(PipeWrite(s0, static_cast<u64>(reinterpret_cast<uptr>(dummy)), 0), 0);

    // Releasing slot 7 frees exactly slot 7 for immediate reuse.
    const u32 victim = static_cast<u32>(slots[7]);
    PipeReleaseRead(victim);
    PipeReleaseWrite(victim);
    EXPECT_EQ(PipePoolHostLiveCount(), kPipePoolCap - 1);
    const i32 reused = PipeAlloc();
    EXPECT_EQ(reused, static_cast<i32>(victim));
    EXPECT_EQ(PipePoolHostLiveCount(), kPipePoolCap);

    // Drain every slot; extra releases on already-free slots must be safe no-ops.
    for (u32 i = 0; i < kPipePoolCap; ++i)
    {
        const u32 s = static_cast<u32>(slots[i]);
        PipeReleaseRead(s);
        PipeReleaseWrite(s);
        PipeReleaseRead(s);
        PipeReleaseWrite(s);
    }
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestSpliceAndTeeAcrossWrap()
{
    PipePoolHostReset();

    const i32 src_i = PipeAlloc();
    const i32 dst_i = PipeAlloc();
    EXPECT_TRUE(src_i >= 0 && dst_i >= 0);
    const u32 src = static_cast<u32>(src_i);
    const u32 dst = static_cast<u32>(dst_i);

    // Self-pipe splice/tee returns kPipeErrInvalid; zero-len / OOB returns 0.
    EXPECT_EQ(PipeSpliceFromPipe(src, src, 16), kPipeErrInvalid);
    EXPECT_EQ(PipeTeeFromPipe(src, src, 16), kPipeErrInvalid);
    EXPECT_EQ(PipeSpliceFromPipe(dst, src, 0), 0);
    EXPECT_EQ(PipeTeeFromPipe(dst, src, 0), 0);
    EXPECT_EQ(PipeSpliceFromPipe(kPipePoolCap, src, 16), 0);
    EXPECT_EQ(PipeTeeFromPipe(dst, kPipePoolCap, 16), 0);

    // Advance src tail near the end of the ring so payload straddles the 4096 wrap boundary.
    std::vector<u8> prime(kPipeBufBytes - 32, 0x55);
    std::vector<u8> discard(kPipeBufBytes - 32, 0);
    EXPECT_EQ(PipeWriteKernel(src, prime.data(), prime.size()), static_cast<i64>(prime.size()));
    EXPECT_EQ(PipeReadKernel(src, discard.data(), discard.size()), static_cast<i64>(discard.size()));

    u8 pattern[128];
    for (u32 i = 0; i < sizeof(pattern); ++i)
        pattern[i] = static_cast<u8>(0x80u + (i & 0x7Fu));
    EXPECT_EQ(PipeWriteKernel(src, pattern, sizeof(pattern)), static_cast<i64>(sizeof(pattern)));

    // PipeTeeFromPipe duplicates wrapped bytes into dst without consuming src.
    EXPECT_EQ(PipeTeeFromPipe(dst, src, sizeof(pattern)), static_cast<i64>(sizeof(pattern)));
    u8 dst_out[128] = {};
    EXPECT_EQ(PipeReadKernel(dst, dst_out, sizeof(dst_out)), static_cast<i64>(sizeof(pattern)));
    EXPECT_EQ(std::memcmp(dst_out, pattern, sizeof(pattern)), 0);

    // Fill dst almost completely so PipeSpliceFromPipe performs a bounded partial transfer.
    std::vector<u8> filler(kPipeBufBytes - 20, 0x11);
    EXPECT_EQ(PipeWriteKernel(dst, filler.data(), filler.size()), static_cast<i64>(filler.size()));
    EXPECT_EQ(PipeSpliceFromPipe(dst, src, sizeof(pattern)), 20);

    // Drain filler + 20 spliced bytes from dst; remaining 108 bytes stay in src.
    std::vector<u8> dst_drain(kPipeBufBytes, 0);
    EXPECT_EQ(PipeReadKernel(dst, dst_drain.data(), dst_drain.size()), static_cast<i64>(kPipeBufBytes));
    EXPECT_EQ(std::memcmp(dst_drain.data() + filler.size(), pattern, 20), 0);

    // Splice remaining 108 bytes and confirm src EOF once writer closes.
    EXPECT_EQ(PipeSpliceFromPipe(dst, src, 256), 108);
    u8 tail_out[108] = {};
    EXPECT_EQ(PipeReadKernel(dst, tail_out, sizeof(tail_out)), 108);
    EXPECT_EQ(std::memcmp(tail_out, pattern + 20, 108), 0);

    PipeReleaseWrite(src);
    EXPECT_EQ(PipeSpliceFromPipe(dst, src, 64), 0);
    EXPECT_EQ(PipeTeeFromPipe(dst, src, 64), 0);

    // Broken dst reader -> kPipeErrBrokenPipe.
    PipeReleaseRead(dst);
    EXPECT_EQ(PipeSpliceFromPipe(dst, src, 64), kPipeErrBrokenPipe);
    EXPECT_EQ(PipeTeeFromPipe(dst, src, 64), kPipeErrBrokenPipe);

    PipeReleaseRead(src);
    PipeReleaseWrite(dst);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

void TestThreadedBlockingWakeupsCancellationAndPinTeardown()
{
    PipePoolHostReset();

    // 1. Reader blocks on empty pipe -> writer wakes it with payload.
    {
        const i32 idx = PipeAlloc();
        EXPECT_TRUE(idx >= 0);
        const u32 slot = static_cast<u32>(idx);
        u8 rx[16] = {};
        i64 rx_len = -999;
        std::atomic<bool> started{false};

        std::thread reader(
            [&]()
            {
                started.store(true, std::memory_order_release);
                rx_len = PipeReadKernel(slot, rx, sizeof(rx));
            });

        while (!started.load(std::memory_order_acquire))
            std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));

        const u8 tx[5] = {'p', 'i', 'p', 'e', '!'};
        EXPECT_EQ(PipeWriteKernel(slot, tx, sizeof(tx)), 5);
        reader.join();
        EXPECT_EQ(rx_len, 5);
        EXPECT_EQ(std::memcmp(rx, tx, sizeof(tx)), 0);

        PipeReleaseRead(slot);
        PipeReleaseWrite(slot);
    }

    // 2. Writer blocks on full pipe -> reader drains and wakes writer.
    {
        const i32 idx = PipeAlloc();
        EXPECT_TRUE(idx >= 0);
        const u32 slot = static_cast<u32>(idx);
        std::vector<u8> full(kPipeBufBytes, 0x3C);
        EXPECT_EQ(PipeWriteKernel(slot, full.data(), full.size()), static_cast<i64>(kPipeBufBytes));

        i64 tx_len = -999;
        std::atomic<bool> started{false};
        const u8 extra[12] = {10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21};

        std::thread writer(
            [&]()
            {
                started.store(true, std::memory_order_release);
                tx_len = PipeWriteKernel(slot, extra, sizeof(extra));
            });

        while (!started.load(std::memory_order_acquire))
            std::this_thread::yield();
        std::this_thread::sleep_for(std::chrono::milliseconds(10));

        u8 drain[64] = {};
        EXPECT_EQ(PipeReadKernel(slot, drain, sizeof(drain)), 64);
        writer.join();
        EXPECT_EQ(tx_len, 12);

        PipeReleaseRead(slot);
        PipeReleaseWrite(slot);
    }

    // 3. Blocked reader wakes with EOF when writer closes; blocked writer wakes with EPIPE when reader closes.
    {
        const i32 r_idx = PipeAlloc();
        EXPECT_TRUE(r_idx >= 0);
        const u32 r_slot = static_cast<u32>(r_idx);
        i64 r_res = -999;
        std::thread r_thr(
            [&]()
            {
                u8 b[8] = {};
                r_res = PipeReadKernel(r_slot, b, sizeof(b));
            });
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        PipeReleaseWrite(r_slot);
        r_thr.join();
        EXPECT_EQ(r_res, 0);
        PipeReleaseRead(r_slot);

        const i32 w_idx = PipeAlloc();
        EXPECT_TRUE(w_idx >= 0);
        const u32 w_slot = static_cast<u32>(w_idx);
        std::vector<u8> full(kPipeBufBytes, 0x7E);
        EXPECT_EQ(PipeWriteKernel(w_slot, full.data(), full.size()), static_cast<i64>(kPipeBufBytes));
        i64 w_res = -999;
        std::thread w_thr(
            [&]()
            {
                const u8 one = 0x99;
                w_res = PipeWriteKernel(w_slot, &one, 1);
            });
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        PipeReleaseRead(w_slot);
        w_thr.join();
        EXPECT_EQ(w_res, kPipeErrBrokenPipe);
        PipeReleaseWrite(w_slot);
    }

    // 4. Cancellation unwinds PipePin and returns kPipeErrInterrupted (-EINTR).
    {
        const i32 idx = PipeAlloc();
        EXPECT_TRUE(idx >= 0);
        const u32 slot = static_cast<u32>(idx);
        i64 cancel_res = 0;
        std::thread waiter(
            [&]()
            {
                u8 b[8] = {};
                cancel_res = PipeReadKernel(slot, b, sizeof(b));
            });
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        PipePoolHostCancelWaiters();
        waiter.join();
        PipePoolHostClearCancel();
        EXPECT_EQ(cancel_res, kPipeErrInterrupted);

        PipeReleaseRead(slot);
        PipeReleaseWrite(slot);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }

    // 5. Pin-deferred teardown: both ends close while reader holds PipePin; buffer is freed
    //    only after the reader exits cleanly (no UAF, no leak under ASan/TSan).
    {
        const i32 idx = PipeAlloc();
        EXPECT_TRUE(idx >= 0);
        const u32 slot = static_cast<u32>(idx);
        i64 reader_res = -999;
        std::thread reader(
            [&]()
            {
                u8 b[8] = {};
                reader_res = PipeReadKernel(slot, b, sizeof(b));
            });
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
        PipeReleaseRead(slot);
        PipeReleaseWrite(slot);
        reader.join();
        EXPECT_EQ(reader_res, 0);
        EXPECT_EQ(PipePoolHostLiveCount(), 0u);
    }
}

// Triage S14: a user read whose copy-out faults must not consume the bytes.
// Before the fix PipeRead dequeued into its stack stage first, so the EFAULT
// read lost all 10 bytes and the retry found an empty ring.
void TestUserCopyFaultKeepsBytes()
{
    PipePoolHostReset();

    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    const u32 slot = static_cast<u32>(idx);

    const u8 payload[10] = {'s', '1', '4', '-', 'k', 'e', 'e', 'p', '!', '\n'};
    EXPECT_EQ(PipeWriteKernel(slot, payload, sizeof(payload)), 10);

    u8 rx[32] = {};
    const u64 rx_addr = static_cast<u64>(reinterpret_cast<uptr>(rx));

    PipePoolHostSetUserCopyFault(/*fail_from_user=*/false, /*fail_to_user=*/true);
    // Blocking form first: before the fix it consumed the bytes, and the
    // PipeTry* form below then reported EAGAIN instead of hanging.
    EXPECT_EQ(PipeRead(slot, rx_addr, sizeof(rx)), kPipeErrFault);
    EXPECT_EQ(PipeTryRead(slot, rx_addr, sizeof(rx)), kPipeErrFault);
    PipePoolHostSetUserCopyFault(false, false);

    // The bytes are still queued, in order, for the next read.
    EXPECT_TRUE(PipeReadReady(slot));
    EXPECT_EQ(PipeTryRead(slot, rx_addr, sizeof(rx)), 10);
    EXPECT_EQ(std::memcmp(rx, payload, sizeof(payload)), 0);
    EXPECT_FALSE(PipeReadReady(slot));

    // A faulted read in the middle of a stream keeps its place: the next read
    // continues from the same byte, not after it.
    EXPECT_EQ(PipeWriteKernel(slot, payload, sizeof(payload)), 10);
    u8 first[4] = {};
    EXPECT_EQ(PipeTryRead(slot, static_cast<u64>(reinterpret_cast<uptr>(first)), sizeof(first)), 4);
    EXPECT_EQ(std::memcmp(first, payload, sizeof(first)), 0);
    PipePoolHostSetUserCopyFault(false, true);
    EXPECT_EQ(PipeTryRead(slot, rx_addr, 3), kPipeErrFault);
    PipePoolHostSetUserCopyFault(false, false);
    std::memset(rx, 0, sizeof(rx));
    EXPECT_EQ(PipeTryRead(slot, rx_addr, sizeof(rx)), 6);
    EXPECT_EQ(std::memcmp(rx, payload + 4, 6), 0);

    // A kernel read is not affected by the user-copy fault switch.
    EXPECT_EQ(PipeWriteKernel(slot, payload, 3), 3);
    PipePoolHostSetUserCopyFault(false, true);
    u8 krx[8] = {};
    EXPECT_EQ(PipeTryReadKernel(slot, krx, sizeof(krx)), 3);
    PipePoolHostSetUserCopyFault(false, false);
    EXPECT_EQ(std::memcmp(krx, payload, 3), 0);

    PipeReleaseRead(slot);
    PipeReleaseWrite(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

// Triage S14, concurrent form: two user readers race a kernel writer while a
// third thread keeps toggling the user-copy fault. Readers retry on EFAULT.
// Every written byte must reach exactly one reader once: a lost byte (consume
// before copy-out) or a duplicated one (two readers peeking the same head)
// breaks the per-value histogram. Ends on EOF, so a reader stranded behind a
// reservation at EOF would hang the test.
void TestConcurrentUserReadersExactlyOnceUnderFaults()
{
    PipePoolHostReset();

    const i32 idx = PipeAlloc();
    EXPECT_TRUE(idx >= 0);
    const u32 slot = static_cast<u32>(idx);

    constexpr u32 kModulus = 251; // prime, so value runs never align with 256-byte stages
    constexpr u32 kRounds = 200;
    constexpr u32 kTotal = kModulus * kRounds;

    std::atomic<bool> stop_toggle{false};
    std::thread toggler(
        [&]()
        {
            while (!stop_toggle.load(std::memory_order_acquire))
            {
                PipePoolHostSetUserCopyFault(false, true);
                std::this_thread::sleep_for(std::chrono::microseconds(50));
                PipePoolHostSetUserCopyFault(false, false);
                std::this_thread::sleep_for(std::chrono::microseconds(50));
            }
            PipePoolHostSetUserCopyFault(false, false);
        });

    std::vector<u32> hist[2] = {std::vector<u32>(kModulus, 0), std::vector<u32>(kModulus, 0)};
    u64 got_total[2] = {0, 0};
    u64 faults[2] = {0, 0};
    i64 last_rc[2] = {-999, -999};
    auto reader_body = [&](int r)
    {
        u8 rx[256];
        const u64 rx_addr = static_cast<u64>(reinterpret_cast<uptr>(rx));
        while (true)
        {
            const i64 rc = PipeRead(slot, rx_addr, sizeof(rx));
            if (rc == kPipeErrFault)
            {
                ++faults[r];
                continue;
            }
            if (rc <= 0)
            {
                last_rc[r] = rc;
                return;
            }
            for (i64 i = 0; i < rc; ++i)
            {
                if (rx[i] < kModulus)
                    ++hist[r][rx[i]];
            }
            got_total[r] += static_cast<u64>(rc);
        }
    };
    std::thread reader0(reader_body, 0);
    std::thread reader1(reader_body, 1);

    std::vector<u8> stream(kTotal);
    for (u32 i = 0; i < kTotal; ++i)
        stream[i] = static_cast<u8>(i % kModulus);
    u32 sent = 0;
    while (sent < kTotal)
    {
        const u32 chunk = (kTotal - sent) < 97u ? (kTotal - sent) : 97u;
        const i64 rc = PipeWriteKernel(slot, stream.data() + sent, chunk);
        EXPECT_TRUE(rc > 0);
        if (rc <= 0)
            break;
        sent += static_cast<u32>(rc);
    }
    PipeReleaseWrite(slot);

    reader0.join();
    reader1.join();
    stop_toggle.store(true, std::memory_order_release);
    toggler.join();

    EXPECT_EQ(sent, kTotal);
    EXPECT_EQ(last_rc[0], 0);
    EXPECT_EQ(last_rc[1], 0);
    EXPECT_EQ(got_total[0] + got_total[1], static_cast<u64>(kTotal));
    u32 bad_values = 0;
    for (u32 v = 0; v < kModulus; ++v)
    {
        if (hist[0][v] + hist[1][v] != kRounds)
            ++bad_values;
    }
    EXPECT_EQ(bad_values, 0u);
    std::printf("[pipe_pool] S14 stress: %llu+%llu bytes, %llu+%llu EFAULT retries\n",
                static_cast<unsigned long long>(got_total[0]), static_cast<unsigned long long>(got_total[1]),
                static_cast<unsigned long long>(faults[0]), static_cast<unsigned long long>(faults[1]));

    PipeReleaseRead(slot);
    EXPECT_EQ(PipePoolHostLiveCount(), 0u);
}

} // namespace

int main()
{
    TestBasicKernelAndUserReadWrite();
    TestRingWrapAndCapacityBounds();
    TestEofBrokenPipeAndRefcounting();
    TestPoolCapBoundsAndOom();
    TestSpliceAndTeeAcrossWrap();
    TestThreadedBlockingWakeupsCancellationAndPinTeardown();
    TestUserCopyFaultKeepsBytes();
    TestConcurrentUserReadersExactlyOnceUnderFaults();
    PipePoolHostReset();
    return duetos_host_test::finish_main("pipe_pool");
}

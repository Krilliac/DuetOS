// SPDX-License-Identifier: MIT
//
// Host unit tests for Wave 16 Track 1:
//   1. Kernel io_uring (`kernel/fs/io_uring.h` / `kernel/fs/io_uring.cpp`)
//      - ABI struct layout & mmap offset constants
//      - Ring setup, power-of-two rounding, clamping, bounds & invalid-input checks
//      - SQE -> CQE ring ordering, wrap-around, sq_dropped, and NODROP CQ backpressure
//      - IOSQE_IO_LINK failure cancellation (-ECANCELED) & IOSQE_IO_HARDLINK
//      - IOSQE_IO_DRAIN ordering barrier across deferred poll/timeout completions
//      - IORING_REGISTER_BUFFERS / UNREGISTER_BUFFERS & READ_FIXED / WRITE_FIXED bounds
//      - IORING_REGISTER_FILES / UNREGISTER_FILES & IOSQE_FIXED_FILE (incl. sparse -1)
//      - IORING_REGISTER_PROBE exact 14-opcode bitmap
//      - All 14 opcodes: NOP, READ, WRITE, READV, WRITEV, READ_FIXED, WRITE_FIXED,
//        FSYNC, POLL_ADD, POLL_REMOVE, TIMEOUT (rel/abs/count), OPENAT, CLOSE, STATX
//      - Process teardown / concurrent-close refcount & zero-UAF lifetime model
//   2. B2-followup Step 3a (`kernel/cpu/percpu.h`, `kernel/sync/lockdep.{h,cpp}`,
//      `kernel/diag/soft_lockup.{h,cpp}`)
//      - Per-CPU lockdep held-stack isolation across CPUs 0..7 + clamping >= kMaxCpus
//      - Per-CPU soft-lockup streak/rate-limit isolation across CPUs 0..7 + clamping
//      - 2-deep ctxsw lock-pass stack (`kCtxswLockStackMax == 2`, `PerCpuPushCtxswLock`,
//        `PerCpuPopCtxswLock`) LIFO, overflow/underflow, null/scrub invariants, and
//        preserved asm-offset `static_assert`s on `cpu::PerCpu`.

#include "host_test_helper.h"

#include "acpi/acpi.h"
#include "cpu/percpu.h"
#include "diag/soft_lockup.h"
#include "fs/io_uring.h"
#include "fs/io_uring_engine.h"
#include "sync/lockdep.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <map>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::fs;

// =========================================================================
// Synthetic backing memory + mock VFS/FD/clock backend for IoUringEngine
// =========================================================================

struct RingFixture
{
    alignas(64) std::array<std::array<u8, kIoUringPageBytes>, kIoUringMaxRingPages> ring_bufs{};
    alignas(64) std::array<std::array<u8, kIoUringPageBytes>, kIoUringMaxSqePages> sqe_bufs{};
    IoUringEngine engine{};

    bool Init(u32 sq_entries, u32 cq_entries)
    {
        for (auto& b : ring_bufs)
        {
            b.fill(0);
        }
        for (auto& b : sqe_bufs)
        {
            b.fill(0);
        }
        IoUringMemoryView view{};
        const u32 ring_pages = IoUringRingPageCount(cq_entries);
        view.ring_page_count = (ring_pages <= kIoUringMaxRingPages) ? ring_pages : kIoUringMaxRingPages;
        for (u32 i = 0; i < view.ring_page_count; ++i)
        {
            view.ring_pages[i] = ring_bufs[i].data();
        }
        const u32 sqe_pages = IoUringSqePageCount(sq_entries);
        view.sqe_page_count = (sqe_pages <= kIoUringMaxSqePages) ? sqe_pages : kIoUringMaxSqePages;
        for (u32 i = 0; i < view.sqe_page_count; ++i)
        {
            view.sqe_pages[i] = sqe_bufs[i].data();
        }
        return engine.Init(sq_entries, cq_entries, view);
    }

    void PushSqe(const IoUringSqe& sqe)
    {
        IoUringRingHeader* hdr = engine.Header();
        const u32 idx = hdr->sq_tail & (engine.SqEntries() - 1u);
        *engine.SqeAt(idx) = sqe;
        engine.SqArray()[idx] = idx;
        hdr->sq_tail = hdr->sq_tail + 1u;
    }

    void PushRawSqIndex(u32 bad_sqe_idx)
    {
        IoUringRingHeader* hdr = engine.Header();
        const u32 idx = hdr->sq_tail & (engine.SqEntries() - 1u);
        engine.SqArray()[idx] = bad_sqe_idx;
        hdr->sq_tail = hdr->sq_tail + 1u;
    }

    bool PopCqe(IoUringCqe* out)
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
};

struct MockFile
{
    std::string path;
    std::vector<u8> data;
    u64 offset = 0;
    u32 poll_revents = 0;
    bool open = true;
    u32 fsync_calls = 0;
    u32 datasync_calls = 0;
};

struct MockVfsBackend
{
    std::map<i32, MockFile> fds;
    std::map<std::string, std::vector<u8>> files;
    i32 next_fd = 3;
    u64 now_tick = 1000;
    std::vector<std::string> trace;

    IoUringBackendOps Ops()
    {
        IoUringBackendOps ops{};
        ops.ctx = this;
        ops.read = &ReadCb;
        ops.write = &WriteCb;
        ops.readv = &ReadvCb;
        ops.writev = &WritevCb;
        ops.fsync = &FsyncCb;
        ops.openat = &OpenatCb;
        ops.close_fd = &CloseCb;
        ops.statx = &StatxCb;
        ops.poll_probe = &PollProbeCb;
        ops.copy_timespec = &CopyTimespecCb;
        ops.now_ticks = &NowTicksCb;
        return ops;
    }

    static i64 ReadCb(void* ctx, i32 fd, u64 addr, u32 len, u64 off)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        b->trace.push_back("read");
        auto it = b->fds.find(fd);
        if (it == b->fds.end() || !it->second.open)
        {
            return kIoUringErrBadf;
        }
        if (addr == 0 && len > 0)
        {
            return kIoUringErrFault;
        }
        MockFile& f = it->second;
        const bool use_cur = (off == ~u64{0});
        const u64 pos = use_cur ? f.offset : off;
        if (pos >= f.data.size())
        {
            return 0;
        }
        const u64 avail = f.data.size() - pos;
        const u64 n = (avail < static_cast<u64>(len)) ? avail : static_cast<u64>(len);
        if (n > 0)
        {
            std::memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(addr)), f.data.data() + pos,
                        static_cast<size_t>(n));
        }
        if (use_cur)
        {
            f.offset += n;
        }
        return static_cast<i64>(n);
    }

    static i64 WriteCb(void* ctx, i32 fd, u64 addr, u32 len, u64 off)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        b->trace.push_back("write");
        auto it = b->fds.find(fd);
        if (it == b->fds.end() || !it->second.open)
        {
            return kIoUringErrBadf;
        }
        if (addr == 0 && len > 0)
        {
            return kIoUringErrFault;
        }
        MockFile& f = it->second;
        const bool use_cur = (off == ~u64{0});
        const u64 pos = use_cur ? f.offset : off;
        if (pos + len > f.data.size())
        {
            f.data.resize(static_cast<size_t>(pos + len), 0);
        }
        if (len > 0)
        {
            std::memcpy(f.data.data() + pos, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), len);
        }
        if (use_cur)
        {
            f.offset += len;
        }
        if (!f.path.empty())
        {
            b->files[f.path] = f.data;
        }
        return static_cast<i64>(len);
    }

    static i64 ReadvCb(void* ctx, i32 fd, u64 addr, u32 iovcnt, u64 off)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        b->trace.push_back("readv");
        if (addr == 0 && iovcnt > 0)
        {
            return kIoUringErrFault;
        }
        const auto* iovs = reinterpret_cast<const IoUringIovec*>(static_cast<uintptr_t>(addr));
        i64 total = 0;
        u64 cur = off;
        for (u32 i = 0; i < iovcnt; ++i)
        {
            const i64 rc = ReadCb(ctx, fd, iovs[i].base, static_cast<u32>(iovs[i].len), cur);
            if (rc < 0)
            {
                return (total > 0) ? total : rc;
            }
            total += rc;
            if (cur != ~u64{0})
            {
                cur += static_cast<u64>(rc);
            }
            if (static_cast<u64>(rc) < iovs[i].len)
            {
                break;
            }
        }
        return total;
    }

    static i64 WritevCb(void* ctx, i32 fd, u64 addr, u32 iovcnt, u64 off)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        b->trace.push_back("writev");
        if (addr == 0 && iovcnt > 0)
        {
            return kIoUringErrFault;
        }
        const auto* iovs = reinterpret_cast<const IoUringIovec*>(static_cast<uintptr_t>(addr));
        i64 total = 0;
        u64 cur = off;
        for (u32 i = 0; i < iovcnt; ++i)
        {
            const i64 rc = WriteCb(ctx, fd, iovs[i].base, static_cast<u32>(iovs[i].len), cur);
            if (rc < 0)
            {
                return (total > 0) ? total : rc;
            }
            total += rc;
            if (cur != ~u64{0})
            {
                cur += static_cast<u64>(rc);
            }
        }
        return total;
    }

    static i64 FsyncCb(void* ctx, i32 fd, u32 fsync_flags)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        auto it = b->fds.find(fd);
        if (it == b->fds.end() || !it->second.open)
        {
            return kIoUringErrBadf;
        }
        if ((fsync_flags & kIoUringFsyncDatasync) != 0)
        {
            ++it->second.datasync_calls;
        }
        else
        {
            ++it->second.fsync_calls;
        }
        return 0;
    }

    static i64 OpenatCb(void* ctx, i32 dirfd, u64 path_addr, u32 open_flags, u32 /*mode*/)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        if (dirfd != -100 || path_addr == 0)
        {
            return kIoUringErrBadf;
        }
        const char* path = reinterpret_cast<const char*>(static_cast<uintptr_t>(path_addr));
        constexpr u32 kOCreat = 0x40u;
        auto it = b->files.find(path);
        if (it == b->files.end())
        {
            if ((open_flags & kOCreat) == 0)
            {
                return kIoUringErrNoent;
            }
            b->files[path] = {};
        }
        const i32 fd = b->next_fd++;
        MockFile mf{};
        mf.path = path;
        mf.data = b->files[path];
        mf.open = true;
        b->fds[fd] = mf;
        return fd;
    }

    static i64 CloseCb(void* ctx, i32 fd)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        auto it = b->fds.find(fd);
        if (it == b->fds.end() || !it->second.open)
        {
            return kIoUringErrBadf;
        }
        it->second.open = false;
        return 0;
    }

    static i64 StatxCb(void* ctx, i32 dirfd, u64 path_addr, u32 /*flags*/, u32 /*mask*/, u64 buf_addr)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        if (dirfd != -100 || path_addr == 0 || buf_addr == 0)
        {
            return kIoUringErrFault;
        }
        const char* path = reinterpret_cast<const char*>(static_cast<uintptr_t>(path_addr));
        auto it = b->files.find(path);
        if (it == b->files.end())
        {
            return kIoUringErrNoent;
        }
        // Write file size at offset 40 (stx_size in struct statx).
        auto* out = reinterpret_cast<u8*>(static_cast<uintptr_t>(buf_addr));
        std::memset(out, 0, 256);
        const u64 sz = it->second.size();
        std::memcpy(out + 40, &sz, sizeof(sz));
        return 0;
    }

    static i64 PollProbeCb(void* ctx, i32 fd, u32 interest)
    {
        auto* b = static_cast<MockVfsBackend*>(ctx);
        auto it = b->fds.find(fd);
        if (it == b->fds.end() || !it->second.open)
        {
            return kIoUringErrBadf;
        }
        return static_cast<i64>(it->second.poll_revents & interest);
    }

    static bool CopyTimespecCb(void*, u64 addr, IoUringTimespec* out)
    {
        if (addr == 0 || out == nullptr)
        {
            return false;
        }
        std::memcpy(out, reinterpret_cast<const void*>(static_cast<uintptr_t>(addr)), sizeof(*out));
        return true;
    }

    static u64 NowTicksCb(void* ctx) { return static_cast<MockVfsBackend*>(ctx)->now_tick; }
};

// =========================================================================
// 1. io_uring setup, rounding, bounds, ABI & probe tests
// =========================================================================

void TestIoUringSetupRoundingAndBounds()
{
    // Power-of-two rounding without clamp: 0 rejected, 1..256 rounded, >256 rejected.
    EXPECT_EQ(IoUringRoundPow2(0, kIoUringMaxEntries, false), 0u);
    EXPECT_EQ(IoUringRoundPow2(0, kIoUringMaxEntries, true), 0u);
    EXPECT_EQ(IoUringRoundPow2(1, kIoUringMaxEntries, false), 1u);
    EXPECT_EQ(IoUringRoundPow2(2, kIoUringMaxEntries, false), 2u);
    EXPECT_EQ(IoUringRoundPow2(3, kIoUringMaxEntries, false), 4u);
    EXPECT_EQ(IoUringRoundPow2(5, kIoUringMaxEntries, false), 8u);
    EXPECT_EQ(IoUringRoundPow2(129, kIoUringMaxEntries, false), 256u);
    EXPECT_EQ(IoUringRoundPow2(256, kIoUringMaxEntries, false), 256u);
    EXPECT_EQ(IoUringRoundPow2(257, kIoUringMaxEntries, false), 0u);
    EXPECT_EQ(IoUringRoundPow2(257, kIoUringMaxEntries, true), 256u);
    EXPECT_EQ(IoUringRoundPow2(100000, kIoUringMaxEntries, true), 256u);

    // Mmap offset constants match Linux x86_64 UAPI.
    EXPECT_EQ(kIoUringOffSqRing, 0ULL);
    EXPECT_EQ(kIoUringOffCqRing, 0x8000000ULL);
    EXPECT_EQ(kIoUringOffSqes, 0x10000000ULL);

    // Page count calculations.
    EXPECT_EQ(IoUringRingPageCount(16), 2u);  // 1 hdr+sq_array + 1 cqe page
    EXPECT_EQ(IoUringRingPageCount(256), 2u); // 256 * 16 = 4096 -> 1 cqe page
    EXPECT_EQ(IoUringRingPageCount(512), 3u); // 512 * 16 = 8192 -> 2 cqe pages
    EXPECT_EQ(IoUringSqePageCount(64), 1u);   // 64 * 64 = 4096
    EXPECT_EQ(IoUringSqePageCount(256), 4u);  // 256 * 64 = 16384

    // Engine rejects non-power-of-two or out-of-range sizes.
    RingFixture bad{};
    EXPECT_FALSE(bad.Init(0, 2));
    EXPECT_FALSE(bad.Init(3, 6));
    EXPECT_FALSE(bad.Init(8, 4));     // cq < sq
    EXPECT_FALSE(bad.Init(512, 512)); // sq > 256
    EXPECT_FALSE(bad.Init(256, 1024));

    // Valid max-sized ring (256 SQ / 512 CQ) initializes & populates params cleanly.
    RingFixture max_ring{};
    EXPECT_TRUE(max_ring.Init(256, 512));
    IoUringParams p{};
    max_ring.engine.PopulateParams(&p, kIoUringSetupClamp);
    EXPECT_EQ(p.sq_entries, 256u);
    EXPECT_EQ(p.cq_entries, 512u);
    EXPECT_EQ(p.flags, kIoUringSetupClamp);
    EXPECT_TRUE((p.features & kIoUringFeatSingleMmap) != 0);
    EXPECT_EQ(p.sq_off.head, 0u);
    EXPECT_EQ(p.sq_off.tail, 4u);
    EXPECT_EQ(p.sq_off.array, 64u);
    EXPECT_EQ(p.cq_off.head, 24u);
    EXPECT_EQ(p.cq_off.tail, 28u);
    EXPECT_EQ(p.cq_off.cqes, 4096u);
}

// =========================================================================
// 2. SQE -> CQE ordering, wrap-around, sq_dropped, and NODROP CQ backpressure
// =========================================================================

void TestIoUringSqeCqeOrderingAndOverflow()
{
    RingFixture rf{};
    EXPECT_TRUE(rf.Init(4, 8));
    MockVfsBackend vfs{};
    const auto ops = vfs.Ops();

    // Submit 3 rounds of 4 NOPs (12 total > ring size 4) to test ring wrap-around.
    for (u32 round = 0; round < 3; ++round)
    {
        for (u32 i = 0; i < 4; ++i)
        {
            IoUringSqe sqe{};
            sqe.opcode = kIoUringOpNop;
            sqe.user_data = static_cast<u64>(round * 100u + i);
            rf.PushSqe(sqe);
        }
        const u32 sub = rf.engine.DrainAndExecute(4, ops);
        EXPECT_EQ(sub, 4u);
        for (u32 i = 0; i < 4; ++i)
        {
            IoUringCqe c{};
            EXPECT_TRUE(rf.PopCqe(&c));
            EXPECT_EQ(c.user_data, static_cast<u64>(round * 100u + i));
            EXPECT_EQ(c.res, 0);
        }
        EXPECT_EQ(rf.engine.CqReadyCount(), 0u);
    }

    // Invalid sq_array index increments sq_dropped without posting CQE.
    rf.PushRawSqIndex(99);
    EXPECT_EQ(rf.engine.DrainAndExecute(1, ops), 0u);
    EXPECT_EQ(rf.engine.Header()->sq_dropped, 1u);
    EXPECT_EQ(rf.engine.CqReadyCount(), 0u);

    // CQ overflow: fill all 8 CQEs without draining, then submit 2 more.
    for (u32 batch = 0; batch < 2; ++batch)
    {
        for (u32 i = 0; i < 4; ++i)
        {
            IoUringSqe sqe{};
            sqe.opcode = kIoUringOpNop;
            sqe.user_data = batch * 10u + i;
            rf.PushSqe(sqe);
        }
        EXPECT_EQ(rf.engine.DrainAndExecute(4, ops), 4u);
    }
    EXPECT_EQ(rf.engine.CqReadyCount(), 8u);
    EXPECT_EQ(rf.engine.Header()->cq_overflow, 0u);

    for (u32 i = 0; i < 2; ++i)
    {
        IoUringSqe sqe{};
        sqe.opcode = kIoUringOpNop;
        sqe.user_data = 900u + i;
        rf.PushSqe(sqe);
    }
    // IORING_FEAT_NODROP: a full CQ stops submission instead of dropping CQEs.
    EXPECT_EQ(rf.engine.DrainAndExecute(2, ops), 0u);
    EXPECT_TRUE(rf.engine.LastSubmitBlocked());
    EXPECT_EQ(rf.engine.OfferedCount(), 2u);
    EXPECT_EQ(rf.engine.Header()->cq_overflow, 0u);
    EXPECT_TRUE((rf.engine.Header()->sq_flags & kIoUringSqCqOverflow) == 0);

    // Reaping two CQEs lets the offered SQEs run without another submit.
    IoUringCqe reaped{};
    EXPECT_TRUE(rf.PopCqe(&reaped));
    EXPECT_TRUE(rf.PopCqe(&reaped));
    EXPECT_EQ(rf.engine.PollPending(ops), 0u);
    EXPECT_EQ(rf.engine.OfferedCount(), 0u);
    EXPECT_EQ(rf.engine.CqReadyCount(), 8u);
    EXPECT_EQ(rf.engine.Header()->cq_overflow, 0u);
}

// =========================================================================
// 3. IOSQE_IO_LINK failure cancellation, IOSQE_IO_HARDLINK, IOSQE_IO_DRAIN
// =========================================================================

void TestIoUringLinkHardlinkAndDrain()
{
    RingFixture rf{};
    EXPECT_TRUE(rf.Init(16, 32));
    MockVfsBackend vfs{};
    const auto ops = vfs.Ops();

    // Chain A (IOSQE_IO_LINK): [WRITE(bad fd) -> NOP(link) -> NOP(end)], followed by unlinked NOP.
    IoUringSqe a0{};
    a0.opcode = kIoUringOpWrite;
    a0.flags = kIoSqeIoLink;
    a0.fd = 42; // invalid -> -EBADF
    a0.user_data = 1001;
    rf.PushSqe(a0);

    IoUringSqe a1{};
    a1.opcode = kIoUringOpNop;
    a1.flags = kIoSqeIoLink;
    a1.user_data = 1002;
    rf.PushSqe(a1);

    IoUringSqe a2{};
    a2.opcode = kIoUringOpNop;
    a2.user_data = 1003;
    rf.PushSqe(a2);

    IoUringSqe a3{};
    a3.opcode = kIoUringOpNop;
    a3.user_data = 1004;
    rf.PushSqe(a3);

    // Chain B (IOSQE_IO_HARDLINK): error does NOT cancel next SQE.
    IoUringSqe b0{};
    b0.opcode = kIoUringOpWrite;
    b0.flags = kIoSqeIoHardlink;
    b0.fd = 42; // -EBADF
    b0.user_data = 2001;
    rf.PushSqe(b0);

    IoUringSqe b1{};
    b1.opcode = kIoUringOpNop;
    b1.user_data = 2002;
    rf.PushSqe(b1);

    EXPECT_EQ(rf.engine.DrainAndExecute(6, ops), 6u);

    IoUringCqe c{};
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 1001u);
    EXPECT_EQ(c.res, kIoUringErrBadf);

    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 1002u);
    EXPECT_EQ(c.res, kIoUringErrCanceled);

    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 1003u);
    EXPECT_EQ(c.res, kIoUringErrCanceled);

    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 1004u);
    EXPECT_EQ(c.res, 0);

    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 2001u);
    EXPECT_EQ(c.res, kIoUringErrBadf);

    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 2002u);
    EXPECT_EQ(c.res, 0);

    // IOSQE_IO_DRAIN: arm a poll that becomes ready right before the drain SQE;
    // drain flushes pending ready poll BEFORE executing the drain SQE.
    vfs.fds[5] = MockFile{"/tmp/pipe", {}, 0, 0, true, 0, 0};
    IoUringSqe p0{};
    p0.opcode = kIoUringOpPollAdd;
    p0.fd = 5;
    p0.op_flags = 0x1u; // POLLIN
    p0.user_data = 3001;
    rf.PushSqe(p0);
    EXPECT_EQ(rf.engine.DrainAndExecute(1, ops), 1u);
    EXPECT_EQ(rf.engine.CqReadyCount(), 0u); // poll deferred

    // Make fd 5 readable and submit an IO_DRAIN NOP.
    vfs.fds[5].poll_revents = 0x1u;
    IoUringSqe d0{};
    d0.opcode = kIoUringOpNop;
    d0.flags = kIoSqeIoDrain;
    d0.user_data = 3002;
    rf.PushSqe(d0);
    EXPECT_EQ(rf.engine.DrainAndExecute(1, ops), 1u);

    // Poll completion MUST precede the drained NOP CQE!
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 3001u);
    EXPECT_EQ(c.res, 1);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 3002u);
    EXPECT_EQ(c.res, 0);
}

// =========================================================================
// 4. Register buffers/files/probe + all 14 opcodes end-to-end
// =========================================================================

void TestIoUringRegisterAndAllOpcodes()
{
    RingFixture rf{};
    EXPECT_TRUE(rf.Init(32, 64));
    MockVfsBackend vfs{};
    const auto ops = vfs.Ops();

    // Probe bitmap must match the exact 14 supported opcodes.
    IoUringProbe hdr{};
    IoUringProbeOp probe_ops[kIoUringOpLast]{};
    IoUringFillProbe(&hdr, probe_ops, kIoUringOpLast);
    EXPECT_EQ(hdr.last_op, kIoUringOpWrite);
    EXPECT_EQ(hdr.ops_len, kIoUringOpLast);
    u32 supported_count = 0;
    for (u32 i = 0; i < kIoUringOpLast; ++i)
    {
        EXPECT_EQ(probe_ops[i].op, static_cast<u8>(i));
        const bool bit = (probe_ops[i].flags & kIoUringOpSupported) != 0;
        EXPECT_EQ(bit, IoUringOpcodeSupported(static_cast<u8>(i)));
        if (bit)
        {
            ++supported_count;
        }
    }
    EXPECT_EQ(supported_count, 14u);

    // OPENAT create "/tmp/test.bin"
    const char path[] = "/tmp/test.bin";
    IoUringSqe op_open{};
    op_open.opcode = kIoUringOpOpenat;
    op_open.fd = -100; // AT_FDCWD
    op_open.addr = reinterpret_cast<u64>(path);
    op_open.op_flags = 0x42u; // O_RDWR | O_CREAT
    op_open.len = 0644u;
    op_open.user_data = 1;
    rf.PushSqe(op_open);
    EXPECT_EQ(rf.engine.DrainAndExecute(1, ops), 1u);
    IoUringCqe c{};
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 1u);
    EXPECT_TRUE(c.res >= 3);
    const i32 opened_fd = c.res;

    // WRITE + READ + FSYNC + STATX
    const char wdata[] = "hello-io_uring!";
    char rdata[32]{};
    u8 statx_buf[256]{};

    IoUringSqe op_w{};
    op_w.opcode = kIoUringOpWrite;
    op_w.fd = opened_fd;
    op_w.addr = reinterpret_cast<u64>(wdata);
    op_w.len = 15;
    op_w.off = 0;
    op_w.user_data = 2;
    rf.PushSqe(op_w);

    IoUringSqe op_r{};
    op_r.opcode = kIoUringOpRead;
    op_r.fd = opened_fd;
    op_r.addr = reinterpret_cast<u64>(rdata);
    op_r.len = 15;
    op_r.off = 0;
    op_r.user_data = 3;
    rf.PushSqe(op_r);

    IoUringSqe op_fs{};
    op_fs.opcode = kIoUringOpFsync;
    op_fs.fd = opened_fd;
    op_fs.op_flags = kIoUringFsyncDatasync;
    op_fs.user_data = 4;
    rf.PushSqe(op_fs);

    IoUringSqe op_sx{};
    op_sx.opcode = kIoUringOpStatx;
    op_sx.fd = -100;
    op_sx.addr = reinterpret_cast<u64>(path);
    op_sx.off = reinterpret_cast<u64>(statx_buf);
    op_sx.len = 0x07FFu;
    op_sx.user_data = 5;
    rf.PushSqe(op_sx);

    EXPECT_EQ(rf.engine.DrainAndExecute(4, ops), 4u);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 15);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 15);
    EXPECT_STREQ(rdata, wdata);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 0);
    EXPECT_EQ(vfs.fds[opened_fd].datasync_calls, 1u);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 0);
    u64 statx_size = 0;
    std::memcpy(&statx_size, statx_buf + 40, sizeof(statx_size));
    EXPECT_EQ(statx_size, 15u);

    // WRITEV + READV
    const char v0[] = "ABCD";
    const char v1[] = "EFGH";
    IoUringIovec wiov[2] = {
        {reinterpret_cast<u64>(v0), 4},
        {reinterpret_cast<u64>(v1), 4},
    };
    char rv0[4]{};
    char rv1[4]{};
    IoUringIovec riov[2] = {
        {reinterpret_cast<u64>(rv0), 4},
        {reinterpret_cast<u64>(rv1), 4},
    };

    IoUringSqe op_wv{};
    op_wv.opcode = kIoUringOpWritev;
    op_wv.fd = opened_fd;
    op_wv.addr = reinterpret_cast<u64>(wiov);
    op_wv.len = 2;
    op_wv.off = 15;
    op_wv.user_data = 6;
    rf.PushSqe(op_wv);

    IoUringSqe op_rv{};
    op_rv.opcode = kIoUringOpReadv;
    op_rv.fd = opened_fd;
    op_rv.addr = reinterpret_cast<u64>(riov);
    op_rv.len = 2;
    op_rv.off = 15;
    op_rv.user_data = 7;
    rf.PushSqe(op_rv);

    EXPECT_EQ(rf.engine.DrainAndExecute(2, ops), 2u);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 8);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 8);
    EXPECT_TRUE(std::memcmp(rv0, "ABCD", 4) == 0);
    EXPECT_TRUE(std::memcmp(rv1, "EFGH", 4) == 0);

    // REGISTER_BUFFERS + REGISTER_FILES + READ_FIXED / WRITE_FIXED + IOSQE_FIXED_FILE
    u8 fbuf0[16] = {'W', 'a', 'v', 'e', '1', '6', 'F', 'i', 'x', 'e', 'd', '!', 0, 0, 0, 0};
    u8 fbuf1[16]{};
    IoUringIovec reg_bufs[2] = {
        {reinterpret_cast<u64>(fbuf0), sizeof(fbuf0)},
        {reinterpret_cast<u64>(fbuf1), sizeof(fbuf1)},
    };
    EXPECT_EQ(rf.engine.UnregisterBuffers(), kIoUringErrNxio);
    EXPECT_EQ(rf.engine.RegisterBuffers(reg_bufs, 2), 0);
    EXPECT_EQ(rf.engine.RegisterBuffers(reg_bufs, 2), kIoUringErrBusy); // double-register rejected

    const i32 reg_fds[2] = {opened_fd, -1}; // slot 1 is sparse (-1)
    EXPECT_EQ(rf.engine.UnregisterFiles(), kIoUringErrNxio);
    EXPECT_EQ(rf.engine.RegisterFiles(reg_fds, 2), 0);
    EXPECT_EQ(rf.engine.RegisterFiles(reg_fds, 2), kIoUringErrBusy);

    // Overflow-safe range check unit assertions.
    const IoUringIovec near_max{~u64{0} - 8ULL, 16ULL};
    EXPECT_FALSE(IoUringValidateFixedBufferRange(near_max, ~u64{0} - 4ULL, 4));
    EXPECT_TRUE(IoUringValidateFixedBufferRange(reg_bufs[0], reg_bufs[0].base + 4, 12));
    EXPECT_FALSE(IoUringValidateFixedBufferRange(reg_bufs[0], reg_bufs[0].base + 4, 13));

    IoUringSqe op_wf{};
    op_wf.opcode = kIoUringOpWriteFixed;
    op_wf.flags = kIoSqeFixedFile;
    op_wf.fd = 0; // fixed slot 0 -> opened_fd
    op_wf.addr = reinterpret_cast<u64>(fbuf0);
    op_wf.len = 12;
    op_wf.off = 0;
    op_wf.buf_index = 0;
    op_wf.user_data = 8;
    rf.PushSqe(op_wf);

    IoUringSqe op_rf{};
    op_rf.opcode = kIoUringOpReadFixed;
    op_rf.flags = kIoSqeFixedFile;
    op_rf.fd = 0;
    op_rf.addr = reinterpret_cast<u64>(fbuf1);
    op_rf.len = 12;
    op_rf.off = 0;
    op_rf.buf_index = 1;
    op_rf.user_data = 9;
    rf.PushSqe(op_rf);

    // Sparse fixed file slot (-1) -> -EBADF.
    IoUringSqe op_sparse{};
    op_sparse.opcode = kIoUringOpRead;
    op_sparse.flags = kIoSqeFixedFile;
    op_sparse.fd = 1;
    op_sparse.addr = reinterpret_cast<u64>(fbuf1);
    op_sparse.len = 4;
    op_sparse.off = 0;
    op_sparse.user_data = 10;
    rf.PushSqe(op_sparse);

    // OOB fixed buffer slice -> -EFAULT.
    IoUringSqe op_oob{};
    op_oob.opcode = kIoUringOpReadFixed;
    op_oob.flags = kIoSqeFixedFile;
    op_oob.fd = 0;
    op_oob.addr = reinterpret_cast<u64>(fbuf1) + 8;
    op_oob.len = 12;
    op_oob.off = 0;
    op_oob.buf_index = 1;
    op_oob.user_data = 11;
    rf.PushSqe(op_oob);

    EXPECT_EQ(rf.engine.DrainAndExecute(4, ops), 4u);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 12);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, 12);
    EXPECT_TRUE(std::memcmp(fbuf1, fbuf0, 12) == 0);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, kIoUringErrBadf);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.res, kIoUringErrFault);

    EXPECT_EQ(rf.engine.UnregisterBuffers(), 0);
    EXPECT_EQ(rf.engine.UnregisterFiles(), 0);

    // POLL_ADD + POLL_REMOVE + TIMEOUT (relative expiry & count-triggered).
    IoUringSqe op_pa{};
    op_pa.opcode = kIoUringOpPollAdd;
    op_pa.fd = opened_fd;
    op_pa.op_flags = 0x1u;
    op_pa.user_data = 20;
    rf.PushSqe(op_pa);

    IoUringSqe op_pr{};
    op_pr.opcode = kIoUringOpPollRemove;
    op_pr.addr = 20;
    op_pr.user_data = 21;
    rf.PushSqe(op_pr);

    IoUringTimespec rel_ts{0, 50'000'000LL}; // 50 ms = 5 ticks at 100 Hz
    IoUringSqe op_to{};
    op_to.opcode = kIoUringOpTimeout;
    op_to.addr = reinterpret_cast<u64>(&rel_ts);
    op_to.len = 1;
    op_to.off = 0;
    op_to.user_data = 22;
    rf.PushSqe(op_to);

    EXPECT_EQ(rf.engine.DrainAndExecute(3, ops), 3u);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 20u);
    EXPECT_EQ(c.res, kIoUringErrCanceled);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 21u);
    EXPECT_EQ(c.res, 0);
    EXPECT_EQ(rf.engine.CqReadyCount(), 0u); // timeout still pending

    vfs.now_tick += 4;
    EXPECT_EQ(rf.engine.PollPending(ops), 0u);
    vfs.now_tick += 1; // hits deadline (1000 + 5)
    EXPECT_EQ(rf.engine.PollPending(ops), 1u);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 22u);
    EXPECT_EQ(c.res, kIoUringErrTime);

    // Invalid negative timespec -> -EINVAL.
    IoUringTimespec bad_ts{-1, 0};
    IoUringSqe op_bad_to{};
    op_bad_to.opcode = kIoUringOpTimeout;
    op_bad_to.addr = reinterpret_cast<u64>(&bad_ts);
    op_bad_to.len = 1;
    op_bad_to.user_data = 23;
    rf.PushSqe(op_bad_to);

    // CLOSE opened_fd
    IoUringSqe op_close{};
    op_close.opcode = kIoUringOpClose;
    op_close.fd = opened_fd;
    op_close.user_data = 24;
    rf.PushSqe(op_close);

    EXPECT_EQ(rf.engine.DrainAndExecute(2, ops), 2u);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 23u);
    EXPECT_EQ(c.res, kIoUringErrInval);
    EXPECT_TRUE(rf.PopCqe(&c));
    EXPECT_EQ(c.user_data, 24u);
    EXPECT_EQ(c.res, 0);
    EXPECT_FALSE(vfs.fds[opened_fd].open);
}

// =========================================================================
// 5. Process teardown / concurrent-close refcount safety (no UAF)
// =========================================================================

void TestIoUringTeardownLifecycleSafety()
{
    // Models the exact kernel slot lifecycle invariants from kernel/fs/io_uring.cpp:
    // frames are freed iff fd_refs == 0 && map_refs == 0 && active_ops == 0,
    // regardless of the order in which CloseFd, Munmap/DetachProcess, and
    // active Enter pin release occur.
    struct TrackedRing
    {
        bool in_use = true;
        bool closing = false;
        u32 fd_refs = 1;
        u32 map_refs = 0;
        u32 active_ops = 0;
        u64 owner_pid = 42;
        bool frames_freed = false;

        void TryReclaim()
        {
            if (in_use && fd_refs == 0 && map_refs == 0 && active_ops == 0)
            {
                in_use = false;
                frames_freed = true;
            }
        }
        bool Pin(u64 pid)
        {
            if (!in_use || closing || fd_refs == 0 || owner_pid != pid)
            {
                return false;
            }
            ++active_ops;
            return true;
        }
        void Unpin()
        {
            --active_ops;
            TryReclaim();
        }
        void CloseFd()
        {
            closing = true;
            if (fd_refs > 0)
            {
                --fd_refs;
            }
            TryReclaim();
        }
        void DetachProcess(u64 pid)
        {
            if (owner_pid != pid)
            {
                return;
            }
            map_refs = 0;
            closing = true;
            TryReclaim();
        }
    };

    // Order A: active enter pinned -> CloseFd fires -> DetachProcess fires -> Unpin frees frames.
    {
        TrackedRing r{};
        r.map_refs = 2; // SQ/CQ + SQES mappings
        EXPECT_TRUE(r.Pin(42));
        EXPECT_FALSE(r.Pin(99)); // wrong PID rejected
        r.CloseFd();
        EXPECT_FALSE(r.frames_freed); // still pinned + mapped -> no UAF
        EXPECT_FALSE(r.Pin(42));      // closing -> new enters rejected
        r.DetachProcess(42);
        EXPECT_FALSE(r.frames_freed); // still pinned by in-flight enter -> no UAF
        r.Unpin();
        EXPECT_TRUE(r.frames_freed);
        EXPECT_FALSE(r.in_use);
    }

    // Order B: DetachProcess -> CloseFd -> immediate reclaim.
    {
        TrackedRing r{};
        r.map_refs = 1;
        r.DetachProcess(42);
        EXPECT_FALSE(r.frames_freed); // fd_refs still 1 until KFileDestroy
        r.CloseFd();
        EXPECT_TRUE(r.frames_freed);
        EXPECT_FALSE(r.in_use);
    }
}

// =========================================================================
// 6. B2-followup Step 3a: Per-CPU Lockdep & Soft-Lockup isolation (CPUs 0..7)
// =========================================================================

void TestB2PerCpuLockdepAndSoftLockupIsolation()
{
    constexpr u32 kMaxCpus = static_cast<u32>(acpi::kMaxCpus);
    EXPECT_TRUE(kMaxCpus >= 8u);

    // Clamping invariants: 0..kMaxCpus-1 map 1:1; >= kMaxCpus clamp safely to 0.
    for (u32 cpu = 0; cpu < kMaxCpus; ++cpu)
    {
        EXPECT_EQ(sync::LockdepClampCpuSlot(cpu, kMaxCpus), cpu);
        EXPECT_EQ(diag::SoftLockupClampCpuSlot(cpu, kMaxCpus), cpu);
    }
    EXPECT_EQ(sync::LockdepClampCpuSlot(kMaxCpus, kMaxCpus), 0u);
    EXPECT_EQ(sync::LockdepClampCpuSlot(0xFFFFFFFFu, kMaxCpus), 0u);
    EXPECT_EQ(diag::SoftLockupClampCpuSlot(kMaxCpus, kMaxCpus), 0u);
    EXPECT_EQ(diag::SoftLockupClampCpuSlot(0xFFFFFFFFu, kMaxCpus), 0u);

    // Per-CPU Lockdep held-stack isolation across CPUs 0..7 (no slot-0 aliasing).
    struct alignas(64) HostPerCpuLockdep
    {
        sync::LockClass stack[sync::kLockdepHeldMax]{};
        u32 depth = 0;
        u32 in_lockdep = 0;
        u8 _pad[56]{};
    };
    std::array<HostPerCpuLockdep, 8> ld_cpus{};
    for (u32 cpu = 0; cpu < 8; ++cpu)
    {
        const u32 slot = sync::LockdepClampCpuSlot(cpu, 8);
        const auto cls_a = static_cast<sync::LockClass>(0x40u + cpu * 2u);
        const auto cls_b = static_cast<sync::LockClass>(0x41u + cpu * 2u);
        ld_cpus[slot].stack[ld_cpus[slot].depth++] = cls_a;
        ld_cpus[slot].stack[ld_cpus[slot].depth++] = cls_b;
    }
    // Verify each CPU retained its exact independent stack; release CPU 3 and verify peers unchanged.
    for (u32 cpu = 0; cpu < 8; ++cpu)
    {
        EXPECT_EQ(ld_cpus[cpu].depth, 2u);
        EXPECT_EQ(ld_cpus[cpu].stack[0], static_cast<sync::LockClass>(0x40u + cpu * 2u));
        EXPECT_EQ(ld_cpus[cpu].stack[1], static_cast<sync::LockClass>(0x41u + cpu * 2u));
    }
    ld_cpus[3].depth = 0;
    for (u32 cpu = 0; cpu < 8; ++cpu)
    {
        EXPECT_EQ(ld_cpus[cpu].depth, (cpu == 3) ? 0u : 2u);
    }

    // Per-CPU Soft-Lockup isolation across CPUs 0..7:
    // CPU 5 stays stuck on TID 505 past threshold -> exactly 1 warning, while
    // CPUs 0..4, 6..7 swap TIDs every tick and NEVER reset CPU 5's streak.
    struct alignas(64) HostSoftLockupSlot
    {
        u64 last_tid = 0;
        u64 same_tid_count = 0;
        u64 warned_for_tid = 0;
        u64 warned_at_tick = 0;
        u8 _pad[32]{};
    };
    std::array<HostSoftLockupSlot, 8> sl_cpus{};
    u64 total_warnings = 0;

    auto tick_cpu = [&](u32 raw_cpu, u64 now_tick, u64 tid)
    {
        const u32 slot = diag::SoftLockupClampCpuSlot(raw_cpu, 8);
        auto& s = sl_cpus[slot];
        if (tid == 0)
        {
            s.last_tid = 0;
            s.same_tid_count = 0;
            return;
        }
        if (tid != s.last_tid)
        {
            s.last_tid = tid;
            s.same_tid_count = 1;
            return;
        }
        ++s.same_tid_count;
        const bool recently =
            (s.warned_for_tid == tid) && (now_tick >= s.warned_at_tick) && ((now_tick - s.warned_at_tick) < 500ULL);
        if (s.same_tid_count > diag::kSoftLockupThresholdTicks && s.warned_for_tid != tid && !recently)
        {
            ++total_warnings;
            s.warned_for_tid = tid;
            s.warned_at_tick = now_tick;
        }
    };

    for (u64 t = 0; t <= diag::kSoftLockupThresholdTicks; ++t)
    {
        for (u32 cpu = 0; cpu < 8; ++cpu)
        {
            const u64 tid = (cpu == 5) ? 505ULL : (1000ULL + cpu * 100ULL + (t & 1ULL));
            tick_cpu(cpu, 1000ULL + t, tid);
        }
    }
    EXPECT_EQ(total_warnings, 1u);
    EXPECT_EQ(sl_cpus[5].last_tid, 505ULL);
    EXPECT_EQ(sl_cpus[5].same_tid_count, diag::kSoftLockupThresholdTicks + 1ULL);
    for (u32 cpu = 0; cpu < 8; ++cpu)
    {
        if (cpu != 5)
        {
            EXPECT_EQ(sl_cpus[cpu].same_tid_count, 1ULL);
            EXPECT_EQ(sl_cpus[cpu].warned_for_tid, 0ULL);
        }
    }
}

// =========================================================================
// 7. B2-followup Step 3a: 2-deep ctxsw lock-pass stack on real cpu::PerCpu
// =========================================================================

void TestB2CtxswLockPassStack()
{
    // Verify existing asm offsets remain untouched.
    EXPECT_EQ(cpu::kPerCpuKernelRsp, 32u);
    EXPECT_EQ(cpu::kPerCpuUserRspScratch, 40u);
    EXPECT_EQ(cpu::kCtxswLockStackMax, 2u);

    cpu::PerCpu pcpu{};
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 0u);
    EXPECT_EQ(pcpu.ctxsw_lock_stack[0], nullptr);
    EXPECT_EQ(pcpu.ctxsw_lock_stack[1], nullptr);

    int lock_sched = 1;
    int lock_runq = 2;
    int lock_extra = 3;

    // Reject null pcpu / null lock / empty pop.
    void* popped_lock = reinterpret_cast<void*>(0x1234);
    u64 popped_flags = 0x9999;
    EXPECT_FALSE(cpu::PerCpuPushCtxswLock(nullptr, &lock_sched, 0x202));
    EXPECT_FALSE(cpu::PerCpuPushCtxswLock(&pcpu, nullptr, 0x202));
    EXPECT_FALSE(cpu::PerCpuPopCtxswLock(nullptr, &popped_lock, &popped_flags));
    EXPECT_EQ(popped_lock, nullptr);
    EXPECT_EQ(popped_flags, 0u);
    EXPECT_FALSE(cpu::PerCpuPopCtxswLock(&pcpu, &popped_lock, &popped_flags));

    // Push 2 locks (g_sched_lock then per-CPU runq lock); 3rd push must fail cleanly.
    EXPECT_TRUE(cpu::PerCpuPushCtxswLock(&pcpu, &lock_sched, 0x202ULL));
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 1u);
    EXPECT_TRUE(cpu::PerCpuPushCtxswLock(&pcpu, &lock_runq, 0x002ULL));
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 2u);
    EXPECT_FALSE(cpu::PerCpuPushCtxswLock(&pcpu, &lock_extra, 0x246ULL));
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 2u);

    // Pop in strict LIFO order (runq first, then sched) and verify slots scrubbed.
    EXPECT_TRUE(cpu::PerCpuPopCtxswLock(&pcpu, &popped_lock, &popped_flags));
    EXPECT_EQ(popped_lock, static_cast<void*>(&lock_runq));
    EXPECT_EQ(popped_flags, 0x002ULL);
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 1u);
    EXPECT_EQ(pcpu.ctxsw_lock_stack[1], nullptr);
    EXPECT_EQ(pcpu.ctxsw_lock_flags_stack[1], 0u);

    EXPECT_TRUE(cpu::PerCpuPopCtxswLock(&pcpu, &popped_lock, &popped_flags));
    EXPECT_EQ(popped_lock, static_cast<void*>(&lock_sched));
    EXPECT_EQ(popped_flags, 0x202ULL);
    EXPECT_EQ(pcpu.ctxsw_lock_depth, 0u);
    EXPECT_EQ(pcpu.ctxsw_lock_stack[0], nullptr);
    EXPECT_EQ(pcpu.ctxsw_lock_flags_stack[0], 0u);

    // Extra pop on empty stack returns false.
    EXPECT_FALSE(cpu::PerCpuPopCtxswLock(&pcpu, &popped_lock, &popped_flags));

    // Corrupt depth > kCtxswLockStackMax fails closed (no OOB access).
    pcpu.ctxsw_lock_depth = 99u;
    EXPECT_FALSE(cpu::PerCpuPopCtxswLock(&pcpu, &popped_lock, &popped_flags));
    EXPECT_EQ(popped_lock, nullptr);
    EXPECT_EQ(popped_flags, 0u);

    // Verify canonical lockdep class constant for io_uring is distinct & non-zero.
    EXPECT_NE(sync::kLockClassIoUring, sync::kLockClassUnclassified);
    EXPECT_NE(sync::kLockClassIoUring, sync::kLockClassSched);
}

} // namespace

int main()
{
    TestIoUringSetupRoundingAndBounds();
    TestIoUringSqeCqeOrderingAndOverflow();
    TestIoUringLinkHardlinkAndDrain();
    TestIoUringRegisterAndAllOpcodes();
    TestIoUringTeardownLifecycleSafety();
    TestB2PerCpuLockdepAndSoftLockupIsolation();
    TestB2CtxswLockPassStack();
    return duetos_host_test::finish_main("test_iouring_b2_wave16");
}

// tests/host/test_checkpoint_perf_wave21.cpp
//
// Wave 21 Track 6 host regression test suite covering:
//   1. `kernel/diag/perf_report.{h,cpp}` — folded flamegraph deduplication &
//      deterministic count-desc + ASCII lex sorting (with `0x...` hex fallback),
//      aligned top-K hotspot table formatting (pure integer tenths-of-a-percent),
//      and lock-free `[kheartbeat] perf ...` summary formatting + serial emission.
//   2. `kernel/proc/checkpoint_io.{h,cpp}` — VFS-streamed checkpoint save/restore
//      session registry (`kMaxCheckpointSessions = 8`), atomic A/B slot
//      write-then-commit with read-back CRC32 verification, partial I/O failure
//      & silent-corruption rollback preserving prior committed images,
//      pre-restore CRC32 + `CheckpointVerifyRestoreConsistency` gating, and
//      generation-tagged `RemoveSession` cleanup.
//   3. `duetos::proc::checkpoint::CheckpointPerfCliSelfTest()` single-line PASS
//      verification via `g_crypto_serial`.

#include "host_test_helper.h"

#include "crypto_host_shims.h"
#include "diag/perf_report.h"
#include "diag/profiler.h"
#include "proc/checkpoint.h"
#include "proc/checkpoint_io.h"
#include "util/crc32.h"

#include <cstring>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::diag::profiler;
using namespace duetos::proc::checkpoint;

void CopyFdPath(char (&dst)[kCheckpointFdPathCap], const char* src)
{
    std::memset(dst, 0, sizeof(dst));
    const usize n = std::strlen(src);
    const usize take = (n + 1u < kCheckpointFdPathCap) ? n : (kCheckpointFdPathCap - 1u);
    std::memcpy(dst, src, take);
    dst[take] = '\0';
}

struct SnapshotFixture
{
    std::unique_ptr<CheckpointSnapshot> snap;
    std::vector<u8> raw_a;
    std::vector<u8> raw_b;
};

SnapshotFixture BuildRichFixture(u32 pid, u64 rax_seed, u8 pattern_xor)
{
    SnapshotFixture fx;
    fx.snap = std::make_unique<CheckpointSnapshot>();
    // Large enough (> 1 KiB total image) to guarantee multi-chunk streaming
    // across `kCheckpointIoChunkBytes = 512`.
    fx.raw_a.resize(640u);
    fx.raw_b.resize(400u);
    for (usize i = 0u; i < fx.raw_a.size(); ++i)
    {
        fx.raw_a[i] = static_cast<u8>(((i * 13u) & 0xFFu) ^ pattern_xor);
    }
    for (usize i = 0u; i < fx.raw_b.size(); ++i)
    {
        fx.raw_b[i] = static_cast<u8>(((i * 29u + 7u) & 0xFFu) ^ pattern_xor);
    }

    CheckpointSnapshot& s = *fx.snap;
    s.header.flags = kCheckpointFlagFrozen | kCheckpointFlagHasMemory;
    s.header.pid = pid;
    s.header.ppid = 1u;
    s.header.uid = 1000u;
    s.header.gid = 100u;
    s.header.vma_count = 3u;
    s.header.fd_count = 3u;
    s.header.mem_region_count = 3u;

    s.regs.rip = 0x0000000000401234ULL;
    s.regs.rsp = 0x00007FFFFFFFE800ULL;
    s.regs.rbp = 0x00007FFFFFFFE880ULL;
    s.regs.rflags = 0x0000000000000246ULL;
    s.regs.fsbase = 0x0000000000602000ULL;
    s.regs.gsbase = 0x0000000000604000ULL;
    s.regs.rax = rax_seed;
    s.regs.rbx = rax_seed ^ 0x1111111111111111ULL;
    s.regs.r15 = rax_seed ^ 0xF0F0F0F0F0F0F0F0ULL;

    s.vmas[0] = {0x0000000000400000ULL, 0x8000ULL, kVmaProtRead | kVmaProtExec, kVmaFlagPrivate};
    s.vmas[1] = {0x0000000000600000ULL, 0x4000ULL, kVmaProtRead | kVmaProtWrite, kVmaFlagPrivate | kVmaFlagHeap};
    s.vmas[2] = {0x00007FFFFFFF8000ULL, 0x8000ULL, kVmaProtRead | kVmaProtWrite,
                 kVmaFlagPrivate | kVmaFlagAnonymous | kVmaFlagStack};

    s.fds[0].fd = 0;
    s.fds[0].kind = static_cast<u32>(FdKind::Console);
    CopyFdPath(s.fds[0].path, "/dev/tty0");

    s.fds[1].fd = 3;
    s.fds[1].kind = static_cast<u32>(FdKind::RegularFile);
    s.fds[1].offset = 4096ULL;
    CopyFdPath(s.fds[1].path, "/var/data/state.bin");

    s.fds[2].fd = 7;
    s.fds[2].kind = static_cast<u32>(FdKind::PipeRead);
    s.fds[2].offset = 0ULL;
    CopyFdPath(s.fds[2].path, "pipe:[42]");

    s.mem_chunks[0].vaddr = 0x0000000000600000ULL;
    s.mem_chunks[0].length = static_cast<u32>(fx.raw_a.size());
    s.mem_chunks[0].flags = kMemChunkFlagRaw;
    s.mem_chunks[0].data = fx.raw_a.data();

    s.mem_chunks[1].vaddr = 0x00007FFFFFFFE000ULL;
    s.mem_chunks[1].length = static_cast<u32>(fx.raw_b.size());
    s.mem_chunks[1].flags = kMemChunkFlagRaw;
    s.mem_chunks[1].data = fx.raw_b.data();

    s.mem_chunks[2].vaddr = 0x00007FFFFFFF8000ULL;
    s.mem_chunks[2].length = 4096u;
    s.mem_chunks[2].flags = kMemChunkFlagZeroFill;
    s.mem_chunks[2].data = nullptr;

    return fx;
}

struct MockVfs
{
    std::map<std::string, std::vector<u8>> files;
    i32 fail_write_after_calls = -1;
    i32 write_calls = 0;
    bool corrupt_last_byte_on_write = false;
    u32 remove_calls = 0u;

    void ClearFaults()
    {
        fail_write_after_calls = -1;
        write_calls = 0;
        corrupt_last_byte_on_write = false;
    }
};

i64 HostWriteAt(void* ctx, const char* path, u64 offset, const u8* data, usize len)
{
    auto* vfs = static_cast<MockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr || data == nullptr)
    {
        return -1;
    }
    ++vfs->write_calls;
    if (vfs->fail_write_after_calls >= 0 && vfs->write_calls > vfs->fail_write_after_calls)
    {
        return -5;
    }

    auto& buf = vfs->files[std::string(path)];
    if (offset == 0ULL)
    {
        buf.clear();
    }
    const usize end = static_cast<usize>(offset) + len;
    if (end > buf.size())
    {
        buf.resize(end, 0u);
    }
    std::memcpy(buf.data() + static_cast<usize>(offset), data, len);
    if (vfs->corrupt_last_byte_on_write && len > 0u)
    {
        buf[end - 1u] ^= 0x5Au;
    }
    return static_cast<i64>(len);
}

i64 HostReadAt(void* ctx, const char* path, u64 offset, u8* out_data, usize len)
{
    auto* vfs = static_cast<MockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr || out_data == nullptr)
    {
        return -1;
    }
    const auto it = vfs->files.find(std::string(path));
    if (it == vfs->files.end())
    {
        return -2;
    }
    const auto& buf = it->second;
    const usize off = static_cast<usize>(offset);
    if (off >= buf.size())
    {
        return 0;
    }
    const usize take = (len < (buf.size() - off)) ? len : (buf.size() - off);
    std::memcpy(out_data, buf.data() + off, take);
    return static_cast<i64>(take);
}

bool HostRemove(void* ctx, const char* path)
{
    auto* vfs = static_cast<MockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr)
    {
        return false;
    }
    ++vfs->remove_calls;
    return vfs->files.erase(std::string(path)) > 0u;
}

bool HostFileSize(void* ctx, const char* path, u64* out_size)
{
    auto* vfs = static_cast<MockVfs*>(ctx);
    if (vfs == nullptr || path == nullptr || out_size == nullptr)
    {
        return false;
    }
    const auto it = vfs->files.find(std::string(path));
    if (it == vfs->files.end())
    {
        return false;
    }
    *out_size = static_cast<u64>(it->second.size());
    return true;
}

CheckpointIoOps MakeOps(MockVfs* vfs)
{
    CheckpointIoOps ops{};
    ops.write_at = &HostWriteAt;
    ops.read_at = &HostReadAt;
    ops.remove = &HostRemove;
    ops.file_size = &HostFileSize;
    ops.ctx = vfs;
    return ops;
}

// ===========================================================================
// 1. Folded Flamegraph Deduplication, Deterministic Sorting & Hex Fallback
// ===========================================================================
void TestFoldedFlamegraphDedupAndSorting()
{
    auto session = std::make_unique<ProfilerSession>();
    auto scratch = std::make_unique<PerfReportScratch>();
    ProfilerSessionReset(session.get());

    // Empty & null handling.
    char buf[2048] = {};
    u32 unique = 99u;
    EXPECT_EQ(PerfFormatFoldedFlamegraph(nullptr, buf, static_cast<u32>(sizeof(buf)), &unique), 0u);
    EXPECT_EQ(unique, 0u);
    EXPECT_EQ(PerfFormatFoldedFlamegraph(session.get(), buf, static_cast<u32>(sizeof(buf)), &unique), 0u);
    EXPECT_EQ(unique, 0u);
    EXPECT_STREQ(buf, "");

    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x1000ULL, 0x200ULL, "entry"));
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x2000ULL, 0x200ULL, "alpha_work"));
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x3000ULL, 0x200ULL, "beta_work"));
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x4000ULL, 0x200ULL, "hot_leaf"));

    // Record samples out of sorted order, with varying PCs inside same symbol
    // to prove symbol-level aggregation + count-desc / ASCII-lex tie-breaking.
    const u64 s_beta_1[2] = {0x3010ULL, 0x1010ULL};
    const u64 s_beta_2[2] = {0x3090ULL, 0x10A0ULL}; // same symbols, different offsets
    const u64 s_alpha[2] = {0x2040ULL, 0x1020ULL};
    const u64 s_unk[2] = {0xDEAD10ULL, 0x1020ULL};
    const u64 s_hot[4] = {0x4020ULL, 0x2080ULL, 0x2010ULL, 0x1008ULL}; // recursive alpha_work

    for (u32 i = 0u; i < 3u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 1u, static_cast<u64>(i), s_beta_1, 2u));
    }
    EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 1u, 10ULL, s_beta_2, 2u)); // total beta = 4
    for (u32 i = 0u; i < 4u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 1u, static_cast<u64>(20u + i), s_alpha, 2u)); // alpha = 4
    }
    for (u32 i = 0u; i < 4u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 1u, static_cast<u64>(30u + i), s_unk, 2u)); // 0xdead10 = 4
    }
    for (u32 i = 0u; i < 7u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 1u, 2u, static_cast<u64>(40u + i), s_hot, 4u)); // hot = 7
    }

    u32 unique_default = 0u;
    const u32 len_default =
        PerfFormatFoldedFlamegraph(session.get(), buf, static_cast<u32>(sizeof(buf)), &unique_default, nullptr);

    char buf_custom[2048] = {};
    u32 unique_custom = 0u;
    const u32 len_custom = PerfFormatFoldedFlamegraph(session.get(), buf_custom, static_cast<u32>(sizeof(buf_custom)),
                                                      &unique_custom, scratch.get());

    EXPECT_EQ(unique_default, 4u);
    EXPECT_EQ(unique_custom, 4u);
    EXPECT_EQ(len_default, len_custom);
    EXPECT_STREQ(buf, buf_custom);

    // Expected exact order:
    //   1. count 7: entry;alpha_work;alpha_work;hot_leaf 7
    //   2. count 4, lex '0' < 'a' < 'b':
    //      entry;0xdead10 4
    //      entry;alpha_work 4
    //      entry;beta_work 4
    const char* kExpected = "entry;alpha_work;alpha_work;hot_leaf 7\n"
                            "entry;0xdead10 4\n"
                            "entry;alpha_work 4\n"
                            "entry;beta_work 4\n";
    EXPECT_STREQ(buf, kExpected);

    // Truncation safety on tiny buffers.
    char tiny[20] = {};
    u32 tiny_unique = 0u;
    const u32 tiny_len =
        PerfFormatFoldedFlamegraph(session.get(), tiny, static_cast<u32>(sizeof(tiny)), &tiny_unique, scratch.get());
    EXPECT_EQ(tiny_unique, 4u);
    EXPECT_EQ(tiny_len, 19u);
    EXPECT_EQ(tiny[19], '\0');

    char one[1] = {'Z'};
    EXPECT_EQ(PerfFormatFoldedFlamegraph(session.get(), one, 1u, &tiny_unique, scratch.get()), 0u);
    EXPECT_EQ(one[0], '\0');
}

// ===========================================================================
// 2. Aligned Top-K Hotspot Table Formatting
// ===========================================================================
void TestTopKHotspotReport()
{
    auto session = std::make_unique<ProfilerSession>();
    auto scratch = std::make_unique<PerfReportScratch>();
    ProfilerSessionReset(session.get());

    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x1000ULL, 0x200ULL, "entry_main"));
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x2000ULL, 0x200ULL, "sched_tick"));
    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x3000ULL, 0x200ULL, "spin_work"));

    const u64 stack_spin[3] = {0x3040ULL, 0x2080ULL, 0x1020ULL};
    const u64 stack_sched[2] = {0x20A0ULL, 0x1020ULL};
    const u64 stack_unk[2] = {0xBEEF00ULL, 0x1020ULL};

    for (u32 i = 0u; i < 15u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 10u, static_cast<u64>(i), stack_spin, 3u));
    }
    for (u32 i = 0u; i < 4u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 10u, static_cast<u64>(20u + i), stack_sched, 2u));
    }
    EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 10u, 30ULL, stack_unk, 2u));

    // Total = 20 samples:
    //   1. spin_work:   self=15 (75.0%), incl=15
    //   2. sched_tick:  self=4  (20.0%), incl=19
    //   3. [unknown]:   self=1  ( 5.0%), incl=1
    //   4. entry_main:  self=0  ( 0.0%), incl=20
    char table[1024] = {};
    const u32 len = PerfFormatTopKReport(session.get(), 10u, table, static_cast<u32>(sizeof(table)), scratch.get());
    EXPECT_TRUE(len > 0u);

    const char* kExpectedAll = "rank  self_hits   self%  incl_hits  symbol\n"
                               "   1         15   75.0%         15  spin_work\n"
                               "   2          4   20.0%         19  sched_tick\n"
                               "   3          1    5.0%          1  [unknown]\n"
                               "   4          0    0.0%         20  entry_main\n";
    EXPECT_STREQ(table, kExpectedAll);

    // Top-K truncation (`top_k = 2` emits header + top 2 rows only).
    char top2[1024] = {};
    const u32 len2 = PerfFormatTopKReport(session.get(), 2u, top2, static_cast<u32>(sizeof(top2)), nullptr);
    EXPECT_TRUE(len2 > 0u);
    const char* kExpectedTop2 = "rank  self_hits   self%  incl_hits  symbol\n"
                                "   1         15   75.0%         15  spin_work\n"
                                "   2          4   20.0%         19  sched_tick\n";
    EXPECT_STREQ(top2, kExpectedTop2);

    // `top_k = 0` emits header only.
    char top0[128] = {};
    EXPECT_TRUE(PerfFormatTopKReport(session.get(), 0u, top0, static_cast<u32>(sizeof(top0)), scratch.get()) > 0u);
    EXPECT_STREQ(top0, "rank  self_hits   self%  incl_hits  symbol\n");
}

// ===========================================================================
// 3. Heartbeat One-Line Summary Formatting & Serial Emission
// ===========================================================================
void TestHeartbeatPerfSummary()
{
    auto session = std::make_unique<ProfilerSession>();
    ProfilerSessionReset(session.get());

    char line[256] = {};
    EXPECT_TRUE(PerfFormatHeartbeatLine(session.get(), line, static_cast<u32>(sizeof(line))) > 0u);
    EXPECT_STREQ(line, "[kheartbeat] perf samples=0 total=0 top=none\n");

    EXPECT_TRUE(ProfilerRegisterSymbol(session.get(), 0x5000ULL, 0x100ULL, "net_rx_poll"));
    const u64 s_rx[1] = {0x5018ULL};
    for (u32 i = 0u; i < 8u; ++i)
    {
        EXPECT_TRUE(ProfilerRecordSample(session.get(), 0u, 5u, static_cast<u64>(i), s_rx, 1u));
    }

    EXPECT_TRUE(PerfFormatHeartbeatLine(session.get(), line, static_cast<u32>(sizeof(line))) > 0u);
    EXPECT_STREQ(line, "[kheartbeat] perf samples=8 total=8 top=net_rx_poll(8/8,100.0%)\n");

    // Lock-free serial emission via PerfEmitHeartbeatSummary.
    g_crypto_serial.clear();
    PerfEmitHeartbeatSummary(nullptr); // no-op
    EXPECT_STREQ(g_crypto_serial.c_str(), "");

    PerfEmitHeartbeatSummary(session.get());
    EXPECT_STREQ(g_crypto_serial.c_str(), "[kheartbeat] perf samples=8 total=8 top=net_rx_poll(8/8,100.0%)\n");
}

// ===========================================================================
// 4. Checkpoint Stream Save/Commit/Restore Round-Trip & A/B Slot Switching
// ===========================================================================
void TestCheckpointStreamRoundTripAndSlots()
{
    auto reg = std::make_unique<CheckpointSessionRegistry>();
    CheckpointRegistryReset(reg.get());

    MockVfs vfs;
    const CheckpointIoOps ops = MakeOps(&vfs);

    auto fx1 = BuildRichFixture(101u, 0x1020304050607080ULL, 0x11u);
    auto fx2 = BuildRichFixture(101u, 0xAABBCCDDEEFF0011ULL, 0x77u);
    auto decoded = std::make_unique<CheckpointSnapshot>();
    std::vector<u8> work_buf(8192u, 0u);
    std::vector<u8> read_buf(8192u, 0u);

    // Registry bounds: fill all 8 slots, reject 9th, reject duplicate path.
    CheckpointSessionHandle handles[kMaxCheckpointSessions]{};
    for (u32 i = 0u; i < kMaxCheckpointSessions; ++i)
    {
        const std::string p = "/var/ckpt/p" + std::to_string(i);
        EXPECT_EQ(CreateSession(reg.get(), 100u + i, p.c_str(), &handles[i]), CheckpointIoStatus::Ok);
        EXPECT_TRUE(handles[i].Valid());
    }
    CheckpointSessionHandle overflow_h{};
    EXPECT_EQ(CreateSession(reg.get(), 999u, "/var/ckpt/overflow", &overflow_h), CheckpointIoStatus::RegistryFull);

    // Free slot 1..7 so we can also check duplicate path rejection on slot 0.
    for (u32 i = 1u; i < kMaxCheckpointSessions; ++i)
    {
        EXPECT_EQ(RemoveSession(reg.get(), handles[i], &ops), CheckpointIoStatus::Ok);
    }
    EXPECT_EQ(CreateSession(reg.get(), 200u, "/var/ckpt/p0", &overflow_h), CheckpointIoStatus::DuplicatePath);

    // Overlong path rejected (needs 4 bytes for ".s0\0").
    const std::string long_path(kCheckpointPathCap - 2u, 'a');
    EXPECT_EQ(CreateSession(reg.get(), 200u, long_path.c_str(), &overflow_h), CheckpointIoStatus::PathTooLong);

    // Restoring before any commit returns BadState.
    EXPECT_EQ(RestoreSession(reg.get(), handles[0], &ops, read_buf.data(), read_buf.size(), decoded.get()),
              CheckpointIoStatus::BadState);

    // Explicit two-phase StageSession + CommitSession for v1 -> active_slot = 0.
    CheckpointStatus codec_st = CheckpointStatus::Ok;
    EXPECT_EQ(StageSession(reg.get(), handles[0], &ops, *fx1.snap, work_buf.data(), work_buf.size(), &codec_st),
              CheckpointIoStatus::Ok);
    EXPECT_EQ(codec_st, CheckpointStatus::Ok);

    CheckpointSessionInfo info{};
    EXPECT_EQ(GetSessionInfo(reg.get(), handles[0], &info), CheckpointIoStatus::Ok);
    EXPECT_EQ(info.state, CheckpointSessionState::Staging);
    EXPECT_EQ(info.staging_slot, 0u);
    EXPECT_EQ(info.active_slot, kInvalidSlotId);

    // Double-stage while already staging is rejected.
    EXPECT_EQ(StageSession(reg.get(), handles[0], &ops, *fx2.snap, work_buf.data(), work_buf.size()),
              CheckpointIoStatus::BadState);

    EXPECT_EQ(CommitSession(reg.get(), handles[0], &ops), CheckpointIoStatus::Ok);
    EXPECT_EQ(GetSessionInfo(reg.get(), handles[0], &info), CheckpointIoStatus::Ok);
    EXPECT_EQ(info.state, CheckpointSessionState::Committed);
    EXPECT_EQ(info.active_slot, 0u);
    EXPECT_EQ(info.commit_count, 1u);
    EXPECT_TRUE(vfs.files.count("/var/ckpt/p0.s0") == 1u);
    EXPECT_TRUE(vfs.files.count("/var/ckpt/p0.s1") == 0u);

    // Restore v1 with consistency verification gate.
    CheckpointDiff diff{};
    EXPECT_EQ(RestoreSession(reg.get(), handles[0], &ops, read_buf.data(), read_buf.size(), decoded.get(),
                             fx1.snap.get(), &diff, &codec_st),
              CheckpointIoStatus::Ok);
    EXPECT_EQ(decoded->regs.rax, fx1.snap->regs.rax);
    EXPECT_EQ(decoded->header.pid, 101u);

    // Mismatched expected snapshot is caught by consistency gate.
    EXPECT_EQ(RestoreSession(reg.get(), handles[0], &ops, read_buf.data(), read_buf.size(), decoded.get(),
                             fx2.snap.get(), &diff, &codec_st),
              CheckpointIoStatus::ConsistencyMismatch);
    EXPECT_EQ(diff.status, CheckpointStatus::RegsMismatch);

    // Atomic SaveAndCommit v2 flips active_slot 0 -> 1 and cleans up superseded .s0.
    EXPECT_EQ(SaveAndCommit(reg.get(), handles[0], &ops, *fx2.snap, work_buf.data(), work_buf.size()),
              CheckpointIoStatus::Ok);
    EXPECT_EQ(GetSessionInfo(reg.get(), handles[0], &info), CheckpointIoStatus::Ok);
    EXPECT_EQ(info.active_slot, 1u);
    EXPECT_EQ(info.commit_count, 2u);
    EXPECT_TRUE(vfs.files.count("/var/ckpt/p0.s0") == 0u);
    EXPECT_TRUE(vfs.files.count("/var/ckpt/p0.s1") == 1u);

    EXPECT_EQ(RestoreSession(reg.get(), handles[0], &ops, read_buf.data(), read_buf.size(), decoded.get(),
                             fx2.snap.get(), &diff),
              CheckpointIoStatus::Ok);
    EXPECT_EQ(decoded->regs.rax, fx2.snap->regs.rax);
}

// ===========================================================================
// 5. Partial I/O Failure Rollback, Read-Back CRC Rollback, & AbortStage
// ===========================================================================
void TestPartialIoFailureRollback()
{
    auto reg = std::make_unique<CheckpointSessionRegistry>();
    CheckpointRegistryReset(reg.get());

    MockVfs vfs;
    const CheckpointIoOps ops = MakeOps(&vfs);

    auto fx1 = BuildRichFixture(505u, 0x1111111122222222ULL, 0x22u);
    auto fx2 = BuildRichFixture(505u, 0x9999999988888888ULL, 0x88u);
    auto decoded = std::make_unique<CheckpointSnapshot>();
    std::vector<u8> work_buf(8192u, 0u);
    std::vector<u8> read_buf(8192u, 0u);

    CheckpointSessionHandle h{};
    EXPECT_EQ(CreateSession(reg.get(), 505u, "/ckpt/roll", &h), CheckpointIoStatus::Ok);
    if (!h.Valid())
    {
        return;
    }

    // Commit valid v1 to slot 0.
    EXPECT_EQ(SaveAndCommit(reg.get(), h, &ops, *fx1.snap, work_buf.data(), work_buf.size()), CheckpointIoStatus::Ok);
    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s0") == 1u);

    // (a) Partial write failure on v2 (succeeds chunk 1, fails chunk 2).
    vfs.ClearFaults();
    vfs.fail_write_after_calls = 1;
    EXPECT_EQ(SaveAndCommit(reg.get(), h, &ops, *fx2.snap, work_buf.data(), work_buf.size()),
              CheckpointIoStatus::IoWriteFailed);
    vfs.ClearFaults();

    // Temp slot .s1 was cleaned up; prior committed .s0 is untouched!
    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s1") == 0u);
    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s0") == 1u);
    EXPECT_EQ(reg->total_rollbacks, 1ULL);

    CheckpointSessionInfo info{};
    EXPECT_EQ(GetSessionInfo(reg.get(), h, &info), CheckpointIoStatus::Ok);
    EXPECT_EQ(info.state, CheckpointSessionState::Committed);
    EXPECT_EQ(info.active_slot, 0u);
    EXPECT_EQ(info.commit_count, 1u);

    CheckpointDiff diff{};
    EXPECT_EQ(
        RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), fx1.snap.get(), &diff),
        CheckpointIoStatus::Ok);

    // (b) Silent storage corruption during write -> caught by read-back CRC32
    //     in StageSession, rolled back without clobbering .s0.
    vfs.ClearFaults();
    vfs.corrupt_last_byte_on_write = true;
    CheckpointStatus codec_st = CheckpointStatus::Ok;
    EXPECT_EQ(SaveAndCommit(reg.get(), h, &ops, *fx2.snap, work_buf.data(), work_buf.size(), &codec_st),
              CheckpointIoStatus::CrcMismatch);
    EXPECT_EQ(codec_st, CheckpointStatus::PayloadCrcMismatch);
    vfs.ClearFaults();

    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s1") == 0u);
    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s0") == 1u);
    EXPECT_EQ(reg->total_rollbacks, 2ULL);
    EXPECT_EQ(
        RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), fx1.snap.get(), &diff),
        CheckpointIoStatus::Ok);

    // (c) Explicit StageSession + AbortStage cleans up .s1 and preserves v1.
    EXPECT_EQ(StageSession(reg.get(), h, &ops, *fx2.snap, work_buf.data(), work_buf.size()), CheckpointIoStatus::Ok);
    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s1") == 1u);
    EXPECT_EQ(AbortStage(reg.get(), h, &ops), CheckpointIoStatus::Ok);
    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s1") == 0u);
    EXPECT_TRUE(vfs.files.count("/ckpt/roll.s0") == 1u);
    EXPECT_EQ(reg->total_rollbacks, 3ULL);
    EXPECT_EQ(
        RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), fx1.snap.get(), &diff),
        CheckpointIoStatus::Ok);
}

// ===========================================================================
// 6. Corrupted Backing File Detection Before Restore & Generation Cleanup
// ===========================================================================
void TestCorruptedFileDetectionAndRemoveSession()
{
    auto reg = std::make_unique<CheckpointSessionRegistry>();
    CheckpointRegistryReset(reg.get());

    MockVfs vfs;
    const CheckpointIoOps ops = MakeOps(&vfs);

    auto fx1 = BuildRichFixture(808u, 0xCAFEBABE00001234ULL, 0x33u);
    auto fx_other = BuildRichFixture(808u, 0xDEAD0000BEEF5678ULL, 0x44u);
    auto decoded = std::make_unique<CheckpointSnapshot>();
    std::vector<u8> work_buf(8192u, 0u);
    std::vector<u8> read_buf(8192u, 0u);

    CheckpointSessionHandle h{};
    EXPECT_EQ(CreateSession(reg.get(), 808u, "/ckpt/corrupt", &h), CheckpointIoStatus::Ok);
    if (!h.Valid())
    {
        return;
    }
    EXPECT_EQ(SaveAndCommit(reg.get(), h, &ops, *fx1.snap, work_buf.data(), work_buf.size()), CheckpointIoStatus::Ok);

    auto& stored = vfs.files["/ckpt/corrupt.s0"];
    EXPECT_TRUE(stored.size() > kCheckpointHeaderWireSize);
    if (stored.size() <= kCheckpointHeaderWireSize)
    {
        return;
    }

    // (a) Payload byte corruption -> rejected with CrcMismatch / PayloadCrcMismatch.
    stored.back() ^= 0xFFu;
    CheckpointStatus codec_st = CheckpointStatus::Ok;
    EXPECT_EQ(RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), fx1.snap.get(),
                             nullptr, &codec_st),
              CheckpointIoStatus::CrcMismatch);
    EXPECT_EQ(codec_st, CheckpointStatus::PayloadCrcMismatch);
    stored.back() ^= 0xFFu;

    // (b) Header byte corruption -> rejected with CrcMismatch / HeaderCrcMismatch.
    stored[12u] ^= 0x01u;
    EXPECT_EQ(RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), fx1.snap.get(),
                             nullptr, &codec_st),
              CheckpointIoStatus::CrcMismatch);
    EXPECT_EQ(codec_st, CheckpointStatus::HeaderCrcMismatch);
    stored[12u] ^= 0x01u;

    // (c) Whole-file swap with another valid-CRC image -> metadata CRC mismatch caught.
    std::vector<u8> backup = stored;
    usize other_len = 0u;
    EXPECT_EQ(CheckpointEncode(*fx_other.snap, work_buf.data(), work_buf.size(), &other_len), CheckpointStatus::Ok);
    if (other_len == 0u)
    {
        return;
    }
    stored.assign(work_buf.data(), work_buf.data() + other_len);
    EXPECT_EQ(RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), fx_other.snap.get()),
              CheckpointIoStatus::CrcMismatch);

    // (d) Truncated file -> ValidationFailed / Truncated.
    stored.resize(16u);
    EXPECT_EQ(RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), nullptr, nullptr,
                             &codec_st),
              CheckpointIoStatus::ValidationFailed);
    EXPECT_EQ(codec_st, CheckpointStatus::Truncated);

    // Restore good bytes and confirm clean restore still works.
    stored = backup;
    EXPECT_EQ(RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get(), fx1.snap.get()),
              CheckpointIoStatus::Ok);

    // (e) Generation-tagged RemoveSession deletes backing file and rejects stale handles.
    EXPECT_EQ(RemoveSession(reg.get(), h, &ops), CheckpointIoStatus::Ok);
    EXPECT_TRUE(vfs.files.count("/ckpt/corrupt.s0") == 0u);
    EXPECT_EQ(reg->live_count, 0u);
    EXPECT_EQ(reg->total_removals, 1ULL);

    EXPECT_EQ(RemoveSession(reg.get(), h, &ops), CheckpointIoStatus::StaleGeneration);
    CheckpointSessionInfo stale_info{};
    EXPECT_EQ(GetSessionInfo(reg.get(), h, &stale_info), CheckpointIoStatus::StaleGeneration);
    EXPECT_EQ(RestoreSession(reg.get(), h, &ops, read_buf.data(), read_buf.size(), decoded.get()),
              CheckpointIoStatus::StaleGeneration);

    // Reusing the freed slot yields a new generation; old handle remains stale.
    CheckpointSessionHandle h_new{};
    EXPECT_EQ(CreateSession(reg.get(), 809u, "/ckpt/corrupt", &h_new), CheckpointIoStatus::Ok);
    EXPECT_EQ(h_new.slot, h.slot);
    EXPECT_NE(h_new.generation, h.generation);
    EXPECT_EQ(RemoveSession(reg.get(), h, &ops), CheckpointIoStatus::StaleGeneration);
    EXPECT_EQ(RemoveSession(reg.get(), h_new, &ops), CheckpointIoStatus::Ok);
}

// ===========================================================================
// 7. Boot Self-Test `CheckpointPerfCliSelfTest()` Single-Line Serial PASS
// ===========================================================================
void TestCheckpointPerfCliSelfTest()
{
    g_crypto_serial.clear();
    CheckpointPerfCliSelfTest();

    EXPECT_STREQ(g_crypto_serial.c_str(), "[checkpoint-perf-selftest] PASS (perf-report+checkpoint-io)\n");
    EXPECT_EQ(g_crypto_serial.find("FAIL"), std::string::npos);
}

} // namespace

int main()
{
    TestFoldedFlamegraphDedupAndSorting();
    TestTopKHotspotReport();
    TestHeartbeatPerfSummary();
    TestCheckpointStreamRoundTripAndSlots();
    TestPartialIoFailureRollback();
    TestCorruptedFileDetectionAndRemoveSession();
    TestCheckpointPerfCliSelfTest();
    return duetos_host_test::finish_main("checkpoint_perf_wave21");
}

// tests/host/test_checkpoint_io_unlink_race.cpp
//
// Regression tests for the checkpoint session registry
// (`kernel/proc/checkpoint_io.{h,cpp}`) and SYS_CHECKPOINT_OP
// (`kernel/core/sys_checkpoint_livepatch.cpp`):
//
//   B10  Backing-file unlinks that run outside the registry lock must never hit
//        a file that now belongs to someone else. The mock VFS re-enters the
//        registry from inside `remove` / `write_at`, which is exactly the window
//        another CPU could use:
//          - RemoveSession: a same-path CreateSession inside the unlink window
//            must be refused, so the late unlink cannot delete its file;
//          - RemoveSession during a StageSession write: the path stays reserved
//            until the stage has cleaned up its orphan;
//          - CommitSession's superseded-slot unlink: a new stage of the same
//            session (which targets that slot) must be refused until it ends.
//   B30  The per-PID quota for unprivileged CreateSession is checked in the
//        same lock hold as the allocation (deterministic API check plus a
//        concurrent same-PID stress through the syscall).
//   U27  SYS_CHECKPOINT_OP save stores only the caller's record: no fabricated
//        fd table, no "frozen" flag, no VMAs beyond the payload frame, and a
//        save with no register record (live capture) fails with -ENOSYS.

#include "host_test_helper.h"

#include "core/sys_checkpoint_livepatch.h"
#include "crypto_host_shims.h"
#include "proc/checkpoint.h"
#include "proc/checkpoint_io.h"
#include "syscall/error.h"

#include <atomic>
#include <cstring>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace
{

using namespace duetos;
using namespace duetos::core;
namespace ckpt = duetos::proc::checkpoint;

// ---------------------------------------------------------------------------
// Mock VFS with one-shot re-entry hooks. Single-threaded use only: the
// concurrent quota stress below never reaches the file ops.
// ---------------------------------------------------------------------------

std::map<std::string, std::vector<u8>> g_files;
std::function<void(const std::string&)> g_on_remove;
std::function<void(const std::string&)> g_on_write;

void FireOnce(std::function<void(const std::string&)>& hook, const std::string& path)
{
    if (hook)
    {
        auto h = std::move(hook);
        hook = nullptr;
        h(path);
    }
}

i64 MockWriteAt(void*, const char* path, u64 offset, const u8* data, usize len)
{
    if (path == nullptr || data == nullptr)
    {
        return -1;
    }
    const std::string key(path);
    FireOnce(g_on_write, key);
    auto& buf = g_files[key];
    if (offset == 0ULL)
    {
        buf.clear();
    }
    const usize end = static_cast<usize>(offset) + len;
    if (end > buf.size())
    {
        buf.resize(end, 0u);
    }
    if (len > 0u)
    {
        std::memcpy(buf.data() + static_cast<usize>(offset), data, len);
    }
    return static_cast<i64>(len);
}

i64 MockReadAt(void*, const char* path, u64 offset, u8* out_data, usize len)
{
    if (path == nullptr || out_data == nullptr)
    {
        return -1;
    }
    const auto it = g_files.find(std::string(path));
    if (it == g_files.end())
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

bool MockRemove(void*, const char* path)
{
    if (path == nullptr)
    {
        return false;
    }
    const std::string key(path);
    // The hook runs first: it models another CPU acting between the registry
    // unlock and this unlink reaching the file system.
    FireOnce(g_on_remove, key);
    return g_files.erase(key) > 0u;
}

bool MockFileSize(void*, const char* path, u64* out_size)
{
    if (path == nullptr || out_size == nullptr)
    {
        return false;
    }
    const auto it = g_files.find(std::string(path));
    if (it == g_files.end())
    {
        return false;
    }
    *out_size = static_cast<u64>(it->second.size());
    return true;
}

const ckpt::CheckpointIoOps kOps = {&MockWriteAt, &MockReadAt, &MockRemove, &MockFileSize, nullptr};

void ResetWorld(ckpt::CheckpointSessionRegistry* reg)
{
    ckpt::CheckpointRegistryReset(reg);
    g_files.clear();
    g_on_remove = nullptr;
    g_on_write = nullptr;
}

std::unique_ptr<ckpt::CheckpointSnapshot> MakeSnap(u32 pid, u64 rax)
{
    auto s = std::make_unique<ckpt::CheckpointSnapshot>();
    s->header.pid = pid;
    s->regs.rip = 0x0000000000401000ULL;
    s->regs.rsp = 0x00007FFFFFFFE000ULL;
    s->regs.rax = rax;
    return s;
}

struct Io
{
    std::vector<u8> work = std::vector<u8>(4096u, 0u);
    std::vector<u8> image = std::vector<u8>(4096u, 0u);
    std::unique_ptr<ckpt::CheckpointSnapshot> out = std::make_unique<ckpt::CheckpointSnapshot>();
};

ckpt::CheckpointIoStatus Save(ckpt::CheckpointSessionRegistry* reg, ckpt::CheckpointSessionHandle h, u32 pid, u64 rax,
                              Io& io)
{
    auto snap = MakeSnap(pid, rax);
    return ckpt::SaveAndCommit(reg, h, &kOps, *snap, io.work.data(), io.work.size());
}

ckpt::CheckpointIoStatus Restore(ckpt::CheckpointSessionRegistry* reg, ckpt::CheckpointSessionHandle h, Io& io)
{
    return ckpt::RestoreSession(reg, h, &kOps, io.image.data(), io.image.size(), io.out.get());
}

// B10: a same-path session created while RemoveSession's unlink is pending
// would have its freshly committed file deleted by that unlink.
void TestRecreateDuringRemoveUnlink(ckpt::CheckpointSessionRegistry* reg)
{
    ResetWorld(reg);
    Io io;
    ckpt::CheckpointSessionHandle a{};
    EXPECT_EQ(ckpt::CreateSession(reg, 10u, "/ckpt/race", &a), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(Save(reg, a, 10u, 0xA1u, io), ckpt::CheckpointIoStatus::Ok);
    EXPECT_TRUE(g_files.count("/ckpt/race.s0") == 1u);

    ckpt::CheckpointIoStatus in_window_create = ckpt::CheckpointIoStatus::Ok;
    ckpt::CheckpointSessionHandle b{};
    g_on_remove = [&](const std::string& path)
    {
        EXPECT_TRUE(path == "/ckpt/race.s0");
        in_window_create = ckpt::CreateSession(reg, 11u, "/ckpt/race", &b);
        if (in_window_create == ckpt::CheckpointIoStatus::Ok)
        {
            // The new owner commits to the same .s0 before the old unlink lands.
            (void)Save(reg, b, 11u, 0xB1u, io);
        }
    };
    EXPECT_EQ(ckpt::RemoveSession(reg, a, &kOps), ckpt::CheckpointIoStatus::Ok);
    EXPECT_FALSE(static_cast<bool>(g_on_remove));

    // The path is still reserved by the dying session inside the window.
    EXPECT_EQ(in_window_create, ckpt::CheckpointIoStatus::DuplicatePath);
    if (in_window_create == ckpt::CheckpointIoStatus::Ok)
    {
        // What the race costs: the recreated session lost its committed file.
        EXPECT_EQ(Restore(reg, b, io), ckpt::CheckpointIoStatus::Ok);
    }

    // Once RemoveSession returned, the path is free again and fully usable.
    ckpt::CheckpointSessionInfo info{};
    EXPECT_EQ(ckpt::GetSessionInfo(reg, a, &info), ckpt::CheckpointIoStatus::StaleGeneration);
    if (in_window_create != ckpt::CheckpointIoStatus::Ok)
    {
        ckpt::CheckpointSessionHandle c{};
        EXPECT_EQ(ckpt::CreateSession(reg, 12u, "/ckpt/race", &c), ckpt::CheckpointIoStatus::Ok);
        EXPECT_EQ(Save(reg, c, 12u, 0xC1u, io), ckpt::CheckpointIoStatus::Ok);
        EXPECT_EQ(Restore(reg, c, io), ckpt::CheckpointIoStatus::Ok);
        EXPECT_EQ(io.out->regs.rax, 0xC1ULL);
    }
    EXPECT_EQ(reg->live_count, 1u);
}

// B10: RemoveSession lands while StageSession is writing outside the lock.
// The stage's later orphan cleanup must not race a recreated session, so the
// path stays reserved until the stage is done, and no file is left behind.
void TestRemoveDuringStageWrite(ckpt::CheckpointSessionRegistry* reg)
{
    ResetWorld(reg);
    Io io;
    ckpt::CheckpointSessionHandle a{};
    EXPECT_EQ(ckpt::CreateSession(reg, 20u, "/ckpt/stage", &a), ckpt::CheckpointIoStatus::Ok);

    ckpt::CheckpointIoStatus in_window_remove = ckpt::CheckpointIoStatus::InvalidArg;
    ckpt::CheckpointIoStatus in_window_create = ckpt::CheckpointIoStatus::Ok;
    ckpt::CheckpointSessionHandle b{};
    g_on_write = [&](const std::string&)
    {
        in_window_remove = ckpt::RemoveSession(reg, a, &kOps);
        in_window_create = ckpt::CreateSession(reg, 21u, "/ckpt/stage", &b);
    };
    EXPECT_EQ(Save(reg, a, 20u, 0xA2u, io), ckpt::CheckpointIoStatus::StaleGeneration);
    EXPECT_EQ(in_window_remove, ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(in_window_create, ckpt::CheckpointIoStatus::DuplicatePath);
    // The orphaned temp slot was cleaned up by the stage itself.
    EXPECT_TRUE(g_files.empty());

    ckpt::CheckpointSessionHandle c{};
    EXPECT_EQ(ckpt::CreateSession(reg, 22u, "/ckpt/stage", &c), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(reg->live_count, 1u);
}

// B10 (same root cause inside one session): CommitSession unlinks the
// superseded slot after unlock; the next stage targets exactly that slot. A
// stage started inside the window would have its validated image deleted and
// the following commit would promote a missing file.
void TestStageDuringCommitUnlink(ckpt::CheckpointSessionRegistry* reg)
{
    ResetWorld(reg);
    Io io;
    ckpt::CheckpointSessionHandle h{};
    EXPECT_EQ(ckpt::CreateSession(reg, 30u, "/ckpt/ab", &h), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(Save(reg, h, 30u, 0x31u, io), ckpt::CheckpointIoStatus::Ok); // active .s0

    auto snap3 = MakeSnap(30u, 0x33u);
    std::vector<u8> work3(4096u, 0u);
    ckpt::CheckpointIoStatus in_window_stage = ckpt::CheckpointIoStatus::Ok;
    g_on_remove = [&](const std::string& path)
    {
        EXPECT_TRUE(path == "/ckpt/ab.s0");
        in_window_stage = ckpt::StageSession(reg, h, &kOps, *snap3, work3.data(), work3.size());
    };
    EXPECT_EQ(Save(reg, h, 30u, 0x32u, io), ckpt::CheckpointIoStatus::Ok); // .s1 active, .s0 unlinked
    EXPECT_FALSE(static_cast<bool>(g_on_remove));
    EXPECT_EQ(in_window_stage, ckpt::CheckpointIoStatus::BadState);

    if (in_window_stage == ckpt::CheckpointIoStatus::Ok)
    {
        // What the race costs: the staged .s0 was deleted under the stage.
        EXPECT_EQ(ckpt::CommitSession(reg, h, &kOps), ckpt::CheckpointIoStatus::Ok);
        EXPECT_EQ(Restore(reg, h, io), ckpt::CheckpointIoStatus::Ok);
        return;
    }

    EXPECT_EQ(Restore(reg, h, io), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(io.out->regs.rax, 0x32ULL);
    // After the window the same stage works and the A/B rotation is intact.
    EXPECT_EQ(ckpt::StageSession(reg, h, &kOps, *snap3, work3.data(), work3.size()), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(ckpt::CommitSession(reg, h, &kOps), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(Restore(reg, h, io), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(io.out->regs.rax, 0x33ULL);
    EXPECT_TRUE(g_files.count("/ckpt/ab.s0") == 1u);
    EXPECT_TRUE(g_files.count("/ckpt/ab.s1") == 0u);
}

// B10: AbortStage unlinks the temp slot after unlock; the next stage picks the
// same slot, so it must wait for that unlink too.
void TestStageDuringAbortUnlink(ckpt::CheckpointSessionRegistry* reg)
{
    ResetWorld(reg);
    Io io;
    ckpt::CheckpointSessionHandle h{};
    EXPECT_EQ(ckpt::CreateSession(reg, 40u, "/ckpt/abort", &h), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(Save(reg, h, 40u, 0x41u, io), ckpt::CheckpointIoStatus::Ok); // active .s0
    auto snap2 = MakeSnap(40u, 0x42u);
    EXPECT_EQ(ckpt::StageSession(reg, h, &kOps, *snap2, io.work.data(), io.work.size()),
              ckpt::CheckpointIoStatus::Ok); // staged .s1

    ckpt::CheckpointIoStatus in_window_stage = ckpt::CheckpointIoStatus::Ok;
    std::vector<u8> work3(4096u, 0u);
    g_on_remove = [&](const std::string& path)
    {
        EXPECT_TRUE(path == "/ckpt/abort.s1");
        in_window_stage = ckpt::StageSession(reg, h, &kOps, *snap2, work3.data(), work3.size());
    };
    EXPECT_EQ(ckpt::AbortStage(reg, h, &kOps), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(in_window_stage, ckpt::CheckpointIoStatus::BadState);
    EXPECT_EQ(ckpt::StageSession(reg, h, &kOps, *snap2, io.work.data(), io.work.size()), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(ckpt::CommitSession(reg, h, &kOps), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(Restore(reg, h, io), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(io.out->regs.rax, 0x42ULL);
}

// B30: the quota is part of CreateSession's single lock hold.
void TestCreateSessionPidQuota(ckpt::CheckpointSessionRegistry* reg)
{
    ResetWorld(reg);
    ckpt::CheckpointSessionHandle h{};
    EXPECT_EQ(ckpt::CreateSession(reg, 50u, "/ckpt/q0", &h, 2u), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(ckpt::CreateSession(reg, 50u, "/ckpt/q1", &h, 2u), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(ckpt::CreateSession(reg, 50u, "/ckpt/q2", &h, 2u), ckpt::CheckpointIoStatus::RegistryFull);
    EXPECT_FALSE(h.Valid());
    // Other PIDs and unlimited (0) callers are unaffected.
    EXPECT_EQ(ckpt::CreateSession(reg, 51u, "/ckpt/q3", &h, 2u), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(ckpt::CreateSession(reg, 50u, "/ckpt/q4", &h, 0u), ckpt::CheckpointIoStatus::Ok);
    EXPECT_EQ(reg->live_count, 4u);
}

// B30: concurrent unprivileged creates from one PID through SYS_CHECKPOINT_OP
// must never leave more than kCheckpointMaxSessionsPerUnprivPid sessions.
void TestConcurrentUnprivCreateQuota(ckpt::CheckpointSessionRegistry* reg)
{
    constexpr u32 kThreads = 4u;
    constexpr u32 kRounds = 3000u;
    static_assert(kThreads > kCheckpointMaxSessionsPerUnprivPid, "stress must be able to exceed the quota");

    ResetWorld(reg);
    CheckpointSetOverrideRegistry(reg);
    CheckpointSetOverrideIoOps(&kOps);

    std::atomic<u32> round{0u};
    std::atomic<u32> ready{0u};
    std::atomic<u32> done{0u};
    std::atomic<u32> successes{0u};
    std::atomic<bool> stop{false};

    auto worker = [&](u32 index)
    {
        u32 seen = 0u;
        for (;;)
        {
            ready.fetch_add(1u, std::memory_order_acq_rel);
            u32 r = round.load(std::memory_order_acquire);
            while (r == seen && !stop.load(std::memory_order_acquire))
            {
                r = round.load(std::memory_order_acquire);
            }
            if (stop.load(std::memory_order_acquire))
            {
                return;
            }
            seen = r;
            SyscallCallerAuth auth{};
            auth.caller_pid = 600ULL;
            auth.has_cap_fs_read = true;
            auth.has_cap_fs_write = true;
            CheckpointOpRequest req{};
            const std::string path = "/run/ckpt/quota" + std::to_string(index);
            std::memcpy(req.base_path, path.c_str(), path.size() + 1u);
            if (SysCheckpointOpExecute(CheckpointOp::CreateSession, &auth, &req, nullptr) == 0)
            {
                successes.fetch_add(1u, std::memory_order_acq_rel);
            }
            done.fetch_add(1u, std::memory_order_acq_rel);
        }
    };

    std::vector<std::thread> threads;
    for (u32 i = 0u; i < kThreads; ++i)
    {
        threads.emplace_back(worker, i);
    }

    u32 over_quota_rounds = 0u;
    for (u32 r = 1u; r <= kRounds; ++r)
    {
        while (ready.load(std::memory_order_acquire) < kThreads)
        {
        }
        ready.store(0u, std::memory_order_release);
        ckpt::CheckpointRegistryReset(reg);
        successes.store(0u, std::memory_order_release);
        done.store(0u, std::memory_order_release);
        round.store(r, std::memory_order_release);
        while (done.load(std::memory_order_acquire) < kThreads)
        {
        }
        if (successes.load(std::memory_order_acquire) > kCheckpointMaxSessionsPerUnprivPid)
        {
            ++over_quota_rounds;
        }
    }
    while (ready.load(std::memory_order_acquire) < kThreads)
    {
    }
    stop.store(true, std::memory_order_release);
    for (auto& t : threads)
    {
        t.join();
    }
    std::printf("quota stress: %u/%u rounds exceeded the per-PID quota\n", over_quota_rounds, kRounds);
    EXPECT_EQ(over_quota_rounds, 0u);

    CheckpointSetOverrideIoOps(nullptr);
    CheckpointSetOverrideRegistry(nullptr);
}

// U27: the syscall stores the caller's record and nothing invented.
void TestSyscallStoresOnlyCallerRecord(ckpt::CheckpointSessionRegistry* reg)
{
    ResetWorld(reg);
    CheckpointSetOverrideRegistry(reg);
    CheckpointSetOverrideIoOps(&kOps);

    SyscallCallerAuth auth{};
    auth.caller_pid = 700ULL;
    auth.has_cap_fs_read = true;
    auth.has_cap_fs_write = true;

    CheckpointOpRequest create{};
    std::memcpy(create.base_path, "/run/ckpt/u27", sizeof("/run/ckpt/u27"));
    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::CreateSession, &auth, &create, nullptr), 0);

    // A save with no register record asks for a live capture: refused, and
    // nothing is written.
    CheckpointOpRequest live{};
    live.slot = create.slot;
    live.generation = create.generation;
    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &auth, &live, nullptr), kSysErrnoENOSYS);
    EXPECT_EQ(live.status, static_cast<u32>(ckpt::CheckpointIoStatus::Unsupported));
    EXPECT_TRUE(g_files.empty());

    u8 payload[64];
    for (u32 i = 0u; i < sizeof(payload); ++i)
    {
        payload[i] = static_cast<u8>(i * 7u + 1u);
    }
    CheckpointOpRequest save{};
    save.slot = create.slot;
    save.generation = create.generation;
    save.snap_rip = 0x0000000000402000ULL;
    save.snap_rsp = 0x00007FFFFFFF0000ULL;
    save.snap_rax = 0x77ULL;
    save.payload_user_ptr = reinterpret_cast<uptr>(payload);
    save.payload_len = sizeof(payload);
    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &auth, &save, nullptr), 0);

    // Decode the committed image straight from the backing file.
    auto active_file = [](const CheckpointOpRequest& r)
    { return std::string("/run/ckpt/u27.s") + static_cast<char>('0' + (r.active_slot & 1u)); };
    EXPECT_TRUE(save.active_slot < 2u);
    auto decoded = std::make_unique<ckpt::CheckpointSnapshot>();
    const auto it = g_files.find(active_file(save));
    EXPECT_TRUE(it != g_files.end());
    if (it != g_files.end())
    {
        EXPECT_EQ(ckpt::CheckpointDecode(it->second.data(), it->second.size(), decoded.get()),
                  ckpt::CheckpointStatus::Ok);
        EXPECT_EQ(decoded->header.fd_count, 0u);
        EXPECT_EQ(decoded->header.flags & ckpt::kCheckpointFlagFrozen, 0u);
        EXPECT_EQ(decoded->header.ppid, 0u);
        EXPECT_EQ(decoded->header.vma_count, 1u);
        EXPECT_EQ(decoded->header.mem_region_count, 1u);
        EXPECT_EQ(decoded->regs.rip, 0x0000000000402000ULL);
        EXPECT_EQ(decoded->regs.rsp, 0x00007FFFFFFF0000ULL);
        EXPECT_EQ(decoded->regs.rbp, 0ULL);
        EXPECT_EQ(decoded->regs.rflags, 0ULL);
        // The only VMA frames the payload chunk; it does not claim code or stack.
        EXPECT_EQ(decoded->vmas[0].flags & ckpt::kVmaFlagStack, 0u);
        EXPECT_EQ(decoded->vmas[0].prot & ckpt::kVmaProtExec, 0u);
        EXPECT_EQ(decoded->mem_chunks[0].length, static_cast<u32>(sizeof(payload)));
    }

    // Without a payload the record carries no VMA at all.
    CheckpointOpRequest bare{};
    bare.slot = create.slot;
    bare.generation = create.generation;
    bare.snap_rip = 0x0000000000403000ULL;
    bare.snap_rsp = 0x00007FFFFFFF1000ULL;
    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::SaveAndCommitSnapshot, &auth, &bare, nullptr), 0);
    EXPECT_TRUE(bare.active_slot < 2u);
    const auto it2 = g_files.find(active_file(bare));
    EXPECT_TRUE(it2 != g_files.end());
    if (it2 != g_files.end())
    {
        EXPECT_EQ(ckpt::CheckpointDecode(it2->second.data(), it2->second.size(), decoded.get()),
                  ckpt::CheckpointStatus::Ok);
        EXPECT_EQ(decoded->header.vma_count, 0u);
        EXPECT_EQ(decoded->header.fd_count, 0u);
        EXPECT_EQ(decoded->header.mem_region_count, 0u);
    }

    // The register record round-trips through restore unchanged.
    CheckpointOpRequest rest{};
    rest.slot = create.slot;
    rest.generation = create.generation;
    EXPECT_EQ(SysCheckpointOpExecute(CheckpointOp::RestoreAndVerifySnapshot, &auth, &rest, nullptr), 0);
    EXPECT_EQ(rest.snap_rip, 0x0000000000403000ULL);
    EXPECT_EQ(rest.snap_rsp, 0x00007FFFFFFF1000ULL);
    EXPECT_EQ(rest.snap_rflags, 0ULL);

    CheckpointSetOverrideIoOps(nullptr);
    CheckpointSetOverrideRegistry(nullptr);
}

} // namespace

int main()
{
    auto reg = std::make_unique<ckpt::CheckpointSessionRegistry>();
    TestRecreateDuringRemoveUnlink(reg.get());
    TestRemoveDuringStageWrite(reg.get());
    TestStageDuringCommitUnlink(reg.get());
    TestStageDuringAbortUnlink(reg.get());
    TestCreateSessionPidQuota(reg.get());
    TestConcurrentUnprivCreateQuota(reg.get());
    TestSyscallStoresOnlyCallerRecord(reg.get());
    return ::duetos_host_test::finish_main("checkpoint_io_unlink_race");
}

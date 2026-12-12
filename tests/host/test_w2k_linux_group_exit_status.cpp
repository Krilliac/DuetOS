// Hosted ASan + UBSan test, wave-2 lane w2k: the Linux group exit status is
// write-once. The first group termination (exit_group, a fatal signal, or
// the final reap's fallback) wins; a thread-only exit(2) never overwrites it.
//
// Compiled verbatim (host_kernel_function): DoExitGroup / DoExit from
// kernel/subsystems/linux/syscall_proc.cpp and ProcessLinuxPublishGroupExit /
// ProcessLinuxRecordThreadExit / LinuxFinalizeGroupExit from
// kernel/proc/process.cpp.
//
// Before the fix DoExit wrote linux_exit_code and cleared linux_was_signaled
// for every thread, unsynchronised: a worker's exit(0) after main's
// exit_group(3) (or after a fatal signal) replaced the group status.
//
// Review: the status used to be a latch byte CAS followed by three plain
// stores, so a reader (the final reap) could see "latched" with the status
// still zero -- WIFEXITED(0) for a signal kill -- and the stores raced with
// it (UB). It is now one atomic word set by a single CAS; case 7 races
// publishers against a reader that must never see a published-but-empty
// or mixed status. Run under ASan and TSan.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "proc/process.h"
#include "sched/sched.h"

#include <atomic>
#include <thread>

#undef KLOG_INFO_V
#define KLOG_INFO_V(subsys, msg, value) ((void)(value))

namespace
{
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;

thread_local duetos::core::Process* t_current = nullptr;
std::atomic<u32> g_kills{0};
} // namespace

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::core
{
Process* CurrentProcess()
{
    return t_current;
}
#include "w2k_publish_group_exit.inc"
#include "w2k_record_thread_exit.inc"
#include "w2k_group_exit_status.inc"
namespace
{
#include "w2k_finalize_group_exit.inc"
} // namespace
} // namespace duetos::core

namespace duetos::sched
{
void SchedRequestCurrentExit(KillReason, u32) {}
u64 SchedKillByProcess(core::Process*, u32)
{
    g_kills.fetch_add(1, std::memory_order_relaxed);
    return 0;
}
} // namespace duetos::sched

namespace duetos::subsystems::linux::internal
{
void LinuxPidfdExitWake() {}
#include "w2k_do_exit_group.inc"
#include "w2k_do_exit.inc"
} // namespace duetos::subsystems::linux::internal

namespace
{
using duetos::core::Process;
namespace lx = duetos::subsystems::linux::internal;

void ResetProcess(Process& p)
{
    __atomic_store_n(&p.linux_group_exit, 0u, __ATOMIC_RELAXED);
    __atomic_store_n(&p.linux_thread_exit_code, 0u, __ATOMIC_RELAXED);
}

duetos::core::LinuxGroupExitStatus Reap(Process& p)
{
    duetos::core::LinuxFinalizeGroupExit(&p);
    return duetos::core::ProcessLinuxGroupExitStatus(&p);
}
} // namespace

int main()
{
    static Process proc{};
    t_current = &proc;
    duetos::core::LinuxGroupExitStatus st{};

    // 1. Main exit_group(3), then a worker's exit(0): status stays 3.
    ResetProcess(proc);
    lx::DoExitGroup(3);
    lx::DoExit(0);
    st = Reap(proc);
    EXPECT_EQ(st.exit_code, 3u);
    EXPECT_FALSE(st.was_signaled);

    // 2. Worker exit(0) first, then exit_group(3): still 3.
    ResetProcess(proc);
    lx::DoExit(0);
    lx::DoExitGroup(3);
    st = Reap(proc);
    EXPECT_EQ(st.exit_code, 3u);

    // 3. A fatal signal published first (signal_deliver / kill path), then a
    //    worker exit(0) and a late exit_group(5): the child was killed by 11.
    ResetProcess(proc);
    EXPECT_TRUE(duetos::core::ProcessLinuxPublishGroupExit(&proc, true, 11, 0));
    lx::DoExit(0);
    lx::DoExitGroup(5);
    st = Reap(proc);
    EXPECT_TRUE(st.was_signaled);
    EXPECT_EQ(st.exit_signal, 11u);
    EXPECT_EQ(st.exit_code, 0u);

    // 4. Only thread exits: the last thread's status is the process status.
    ResetProcess(proc);
    lx::DoExit(9);
    lx::DoExit(4);
    st = Reap(proc);
    EXPECT_EQ(st.exit_code, 4u);
    EXPECT_FALSE(st.was_signaled);

    // 5. Racing workers' exit(0) against main's exit_group(3), many rounds:
    //    the group status must be 3 every time.
    u32 wrong = 0;
    for (u32 round = 0; round < 200; ++round)
    {
        ResetProcess(proc);
        std::atomic<bool> go{false};
        std::thread workers[3];
        for (auto& w : workers)
        {
            w = std::thread(
                [&]
                {
                    t_current = &proc;
                    while (!go.load(std::memory_order_acquire))
                    {
                    }
                    lx::DoExit(0);
                });
        }
        go.store(true, std::memory_order_release);
        lx::DoExitGroup(3);
        for (auto& w : workers)
            w.join();
        st = Reap(proc);
        if (st.exit_code != 3u || st.was_signaled)
            ++wrong;
    }
    EXPECT_EQ(wrong, 0u);

    // 6. Racing group terminations: exactly one publisher wins.
    for (u32 round = 0; round < 200; ++round)
    {
        ResetProcess(proc);
        std::atomic<u32> winners{0};
        std::thread racers[4];
        for (u32 i = 0; i < 4; ++i)
        {
            racers[i] = std::thread(
                [&, i]
                {
                    if (duetos::core::ProcessLinuxPublishGroupExit(&proc, (i & 1) != 0, 9, 7))
                        winners.fetch_add(1);
                });
        }
        for (auto& r : racers)
            r.join();
        if (winners.load() != 1u)
            ++wrong;
    }
    EXPECT_EQ(wrong, 0u);

    // 7. A reader polls while a signal publisher (the kill path on the
    //    sender) and an exit_group publisher race. Once it sees "published"
    //    the status must be exactly one winner's: killed by 9, or exited 3.
    for (u32 round = 0; round < 500; ++round)
    {
        ResetProcess(proc);
        std::atomic<bool> go{false};
        duetos::core::LinuxGroupExitStatus seen{};
        std::thread reader(
            [&]
            {
                go.store(true, std::memory_order_release);
                do
                {
                    seen = duetos::core::ProcessLinuxGroupExitStatus(&proc);
                } while (!seen.published);
            });
        while (!go.load(std::memory_order_acquire))
        {
        }
        std::thread killer([&] { (void)duetos::core::ProcessLinuxPublishGroupExit(&proc, true, 9, 0); });
        lx::DoExitGroup(3);
        killer.join();
        reader.join();
        const bool killed = seen.was_signaled && seen.exit_signal == 9u && seen.exit_code == 0u;
        const bool exited = !seen.was_signaled && seen.exit_signal == 0u && seen.exit_code == 3u;
        if (!killed && !exited)
            ++wrong;
        const auto final_status = duetos::core::ProcessLinuxGroupExitStatus(&proc);
        if (final_status.was_signaled != seen.was_signaled || final_status.exit_code != seen.exit_code)
            ++wrong;
    }
    EXPECT_EQ(wrong, 0u);

    return duetos_host_test::finish_main("w2k_linux_group_exit_status");
}

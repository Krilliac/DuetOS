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
    p.linux_exit_code = 0;
    p.linux_was_signaled = false;
    p.linux_exit_signal = 0;
    p.linux_group_exit_latch = 0;
    p.linux_thread_exit_code = 0;
}

void Reap(Process& p)
{
    duetos::core::LinuxFinalizeGroupExit(&p);
}
} // namespace

int main()
{
    static Process proc{};
    t_current = &proc;

    // 1. Main exit_group(3), then a worker's exit(0): status stays 3.
    ResetProcess(proc);
    lx::DoExitGroup(3);
    lx::DoExit(0);
    Reap(proc);
    EXPECT_EQ(proc.linux_exit_code, 3u);
    EXPECT_FALSE(proc.linux_was_signaled);

    // 2. Worker exit(0) first, then exit_group(3): still 3.
    ResetProcess(proc);
    lx::DoExit(0);
    lx::DoExitGroup(3);
    Reap(proc);
    EXPECT_EQ(proc.linux_exit_code, 3u);

    // 3. A fatal signal published first (signal_deliver / kill path), then a
    //    worker exit(0) and a late exit_group(5): the child was killed by 11.
    ResetProcess(proc);
    EXPECT_TRUE(duetos::core::ProcessLinuxPublishGroupExit(&proc, true, 11, 0));
    lx::DoExit(0);
    lx::DoExitGroup(5);
    Reap(proc);
    EXPECT_TRUE(proc.linux_was_signaled);
    EXPECT_EQ(proc.linux_exit_signal, 11u);
    EXPECT_EQ(proc.linux_exit_code, 0u);

    // 4. Only thread exits: the last thread's status is the process status.
    ResetProcess(proc);
    lx::DoExit(9);
    lx::DoExit(4);
    Reap(proc);
    EXPECT_EQ(proc.linux_exit_code, 4u);
    EXPECT_FALSE(proc.linux_was_signaled);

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
        Reap(proc);
        if (proc.linux_exit_code != 3u || proc.linux_was_signaled)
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

    return duetos_host_test::finish_main("w2k_linux_group_exit_status");
}

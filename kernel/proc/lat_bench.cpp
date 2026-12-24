#include "proc/lat_bench.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "fs/ramfs.h"
#include "generated_dll_trim_smoke_pe.h"
#include "generated_lat_bench_linux_elf.h"
#include "generated_lat_bench_native.h"
#include "generated_windowed_hello.h"
#include "mm/address_space.h"
#include "proc/process.h"
#include "proc/spawn.h"
#include "sched/sched.h"
#include "util/cmdline.h"

namespace duetos::core
{

namespace
{

constexpr u64 kBringupPollTicks = 50;
constexpr u64 kSettleTicks = 1500;   // after bring-up: let the desktop and the background services settle
constexpr u64 kExitWaitTicks = 6000; // bound for one benchmark process
constexpr u64 kGuiRunTicks = 100;    // a launched window lives this long
constexpr u64 kExitReportTicks = 50; // an exited window's own report must not count for the next launch
constexpr u32 kGuiLaunches = 6;      // the first one is a warm-up for the script

// Wait until `pid` is gone; false when the bound ran out.
bool WaitForExit(u64 pid)
{
    for (u64 waited = 0; waited < kExitWaitTicks; waited += 5)
    {
        Process* process = sched::SchedFindProcessByPidRetained(pid);
        if (process == nullptr)
            return true;
        ProcessRelease(process);
        sched::SchedSleepTicks(5);
    }
    return false;
}

// Runs dll_trim_smoke over every DLL a launch may leave out, a few names per
// process because the Win32 command line holds 127 characters. Runs as a program
// the user starts (user-launch caps, sandbox root): there is no /lib in that
// root, and those programs have to reach the same DLLs.
void RunDllTrimSmoke()
{
    if (fs::generated::kBinDllTrimSmokeBytes_len == 0)
    {
        arch::SerialWrite("[lat-bench] dll-trim FAIL (built without mingw)\n");
        return;
    }
    constexpr u32 kMaxLine = 112;
    u64 row = 0;
    u32 programs = 0;
    u32 names = 0;
    while (row < kPreloadTableCount)
    {
        char line[128] = "dll-trim";
        u32 used = 8;
        bool any = false;
        for (; row < kPreloadTableCount; ++row)
        {
            const PreloadEntry& entry = kPreloadTable[row];
            if (entry.essential)
                continue;
            u32 length = 0;
            while (entry.name[length] != '\0')
                ++length;
            if (used + 1 + length > kMaxLine)
                break;
            line[used++] = ' ';
            for (u32 i = 0; i < length; ++i)
                line[used++] = entry.name[i];
            any = true;
            ++names;
        }
        line[used] = '\0';
        if (!any)
            break;
        ++programs;
        const u64 pid = SpawnPeFile(
            "dll-trim", fs::generated::kBinDllTrimSmokeBytes, fs::generated::kBinDllTrimSmokeBytes_len,
            CapSetUserLaunch(), fs::RamfsSandboxRoot(), mm::kFrameBudgetTrusted, kTickBudgetTrusted, CapSetUserLaunch(),
            /*origin_volume=*/0, /*origin_path=*/nullptr, /*origin_incarnation=*/0, nullptr, nullptr, line);
        if (pid == 0 || !WaitForExit(pid))
            arch::SerialWrite("[lat-bench] dll-trim FAIL (spawn or timeout)\n");
    }
    arch::SerialLineGuard guard;
    arch::SerialWrite("[lat-bench] dll-trim programs=");
    arch::SerialWriteHex(programs);
    arch::SerialWrite(" names=");
    arch::SerialWriteHex(names);
    arch::SerialWrite("\n");
}

void LatBenchTask(void*)
{
    using arch::SerialWrite;
    // The task is created in the middle of bring-up, whose self-tests take
    // minutes on a slow host, and one of them uses up the whole kernel heap.
    while (!arch::InitIsComplete())
        sched::SchedSleepTicks(kBringupPollTicks);
    sched::SchedSleepTicks(kSettleTicks);
    SerialWrite("[lat-bench] begin\n");
    const u64 native =
        SpawnElfFile("lat_bench", fs::generated::kBinLatBenchBytes, fs::generated::kBinLatBenchBytes_len,
                     CapSetTrusted(), fs::RamfsTrustedRoot(), mm::kFrameBudgetTrusted, kTickBudgetTrusted);
    if (native == 0 || !WaitForExit(native))
        SerialWrite("[lat-bench] native FAIL (spawn or timeout)\n");
    const u64 linux_pid = SpawnElfLinux("lat_bench_linux", fs::generated::kBinLatBenchLinuxBytes,
                                        fs::generated::kBinLatBenchLinuxBytes_len, CapSetTrusted(),
                                        fs::RamfsTrustedRoot(), mm::kFrameBudgetTrusted, kTickBudgetTrusted);
    if (linux_pid == 0 || !WaitForExit(linux_pid))
        SerialWrite("[lat-bench] linux FAIL (spawn or timeout)\n");
    for (u32 i = 0; i < kGuiLaunches; ++i)
    {
        sched::SchedSleepTicks(kExitReportTicks);
        SerialWrite("[lat-bench] launch begin\n"); // the script measures the log from here
        const u64 gui =
            SpawnPeFile("lat-gui", fs::generated::kBinWindowedHelloBytes, fs::generated::kBinWindowedHelloBytes_len,
                        CapSetTrusted(), fs::RamfsTrustedRoot(), mm::kFrameBudgetTrusted, kTickBudgetTrusted);
        if (gui == 0)
        {
            SerialWrite("[lat-bench] gui FAIL (spawn)\n");
            continue;
        }
        sched::SchedSleepTicks(kGuiRunTicks);
        (void)sched::SchedKillProcessByPid(gui);
        (void)WaitForExit(gui);
    }
    RunDllTrimSmoke();
    SerialWrite("[lat-bench] complete\n");
}

} // namespace

void LatBenchStartIfRequested(const char* cmdline)
{
    char value[4];
    if (CmdlineGet(cmdline, "lat-bench", value, sizeof(value)) && value[0] == '1' && value[1] == '\0')
        (void)sched::SchedCreate(LatBenchTask, nullptr, "lat-bench");
}

} // namespace duetos::core

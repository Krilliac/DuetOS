/*
 * DuetOS -- the task that saves the Win32 registry a little later.
 *
 * Registry changes only mark the hive as changed (RegistryHiveChanged); this
 * task runs RegistryHiveLazyStep, which holds the timing rules, and sleeps in
 * between, for good while nothing has changed. RegFlushKey and the shutdown
 * hook "registry-save" do not go through it: they save at once.
 *
 * Context: one kernel task; the wake callback runs in the task that made the
 * change, with no registry lock held.
 */

#include "log/klog.h"
#include "sched/sched.h"
#include "subsystems/win32/registry.h"
#include "time/timekeeper.h"

namespace duetos::subsystems::win32::registry
{

namespace
{

constinit sched::WaitQueue g_wait = {};
constinit u64 g_changes = 0; // moves before each wake

void Wake()
{
    __atomic_add_fetch(&g_changes, 1u, __ATOMIC_RELEASE);
    (void)sched::WaitQueueWakeOne(&g_wait);
}

[[noreturn]] void WriterTask(void*)
{
    sched::SchedExemptCurrentFromHungTask(); // parked for as long as nothing changes
    for (;;)
    {
        const u64 seen = __atomic_load_n(&g_changes, __ATOMIC_ACQUIRE);
        const u64 wait_ms = RegistryHiveLazyStep(time::MonotonicNs() / 1'000'000u);
        if (wait_ms == kHiveLazyIdle)
            (void)sched::WaitQueueBlockIfSequenceUnchanged(&g_wait, &g_changes, seen);
        else
            sched::SchedSleepTicks(wait_ms / 10u + 1u); // 100 Hz tick
    }
}

} // namespace

void RegistryHiveStartLazyWriter()
{
    if (sched::SchedCreate(&WriterTask, nullptr, "registry-writer") == nullptr)
    {
        KLOG_WARN("win32/reg-hive", "no writer task; every registry change is saved at once");
        return;
    }
    RegistryHiveSetLazyWriter(&Wake);
}

} // namespace duetos::subsystems::win32::registry

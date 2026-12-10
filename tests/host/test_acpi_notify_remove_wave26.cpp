// Hosted ASan + UBSan tests for the ACPI Notify consumer in
// kernel/acpi/acpi_notify.cpp (AcpiNotifyAddHandler / AcpiNotifyRemoveHandler
// / AcpiNotifyDrain / DispatchOne compiled verbatim via host_kernel_function,
// with the scheduler mutex and the leaf spinlock backed by std::mutex and
// real threads). Review K11: once AcpiNotifyRemoveHandler returns, the
// removed handler must not be running and must never be called again --
// its owner frees `ctx` right after -- even when a drain on another task
// had already picked the handler up, or another handler removed it earlier
// in the same event.

#include "host_test_helper.h"

#include "acpi/acpi_notify.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <mutex>
#include <thread>

namespace
{
std::mutex g_spin_backing;
std::mutex g_sleep_backing;
thread_local duetos::sched::Task* t_task = nullptr;
int g_task_a_tag = 0;
int g_task_b_tag = 0;

duetos::sched::Task* TaskTag(int* tag)
{
    return reinterpret_cast<duetos::sched::Task*>(tag); // identity only, never dereferenced
}
} // namespace

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_backing.lock();
    return IrqFlags{};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_backing.unlock();
}
} // namespace duetos::sync

namespace duetos::sched
{
Task* CurrentTask()
{
    return t_task;
}
void MutexLock(Mutex* m)
{
    g_sleep_backing.lock();
    __atomic_store_n(&m->owner, t_task, __ATOMIC_RELEASE);
}
void MutexUnlock(Mutex* m)
{
    __atomic_store_n(&m->owner, static_cast<Task*>(nullptr), __ATOMIC_RELEASE);
    g_sleep_backing.unlock();
}
} // namespace duetos::sched

namespace duetos::drivers::power
{
bool BacklightAcpiNotify(const char*, u32)
{
    return false;
}
} // namespace duetos::drivers::power

#define KLOG_WARN_V(subsystem, message, value) ((void)(value))

namespace duetos::acpi
{
namespace
{
struct HandlerSlot
{
    AcpiNotifyHandler fn;
    void* ctx;
};

sync::SpinLock g_handler_lock{};
[[maybe_unused]] sched::Mutex g_drain_mutex{};
constinit HandlerSlot g_handlers[kAcpiNotifyMaxHandlers] = {};
constinit u64 g_dispatched = 0;
constinit u64 g_backlight_consumed = 0;
constinit u64 g_last_reported_drops = 0;

// Shape of the pre-fix drain snapshot (unused by the fixed TU).
struct DrainCtx
{
    HandlerSlot handlers[kAcpiNotifyMaxHandlers];
    u32 handler_count;
};

#include "anr_dispatch_one.inc"
} // namespace

#include "anr_add_handler.inc"
#include "anr_remove_handler.inc"
#include "anr_drain.inc"

} // namespace duetos::acpi

namespace
{

using namespace duetos;
using namespace duetos::acpi;

std::atomic<bool> g_entered{false};
std::atomic<bool> g_running{false};
std::atomic<bool> g_release{false};
std::atomic<int> g_slow_calls{0};
int g_slow_ctx = 0;

bool SlowHandler(const char*, u32, void*)
{
    g_slow_calls.fetch_add(1);
    g_running.store(true);
    g_entered.store(true);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(300);
    while (!g_release.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    g_running.store(false);
    return true;
}

void TestRemoveWaitsForInFlightDispatch()
{
    t_task = TaskTag(&g_task_a_tag);
    EXPECT_TRUE(AcpiNotifyAddHandler(&SlowHandler, &g_slow_ctx));
    EXPECT_TRUE(AcpiNotifyEnqueue("\\_SB.PCI0.LID0", 0x02));
    std::thread drain([] {
        t_task = TaskTag(&g_task_b_tag);
        (void)AcpiNotifyDrain(4);
    });
    while (!g_entered.load())
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    AcpiNotifyRemoveHandler(&SlowHandler, &g_slow_ctx);
    // The owner frees ctx now: the handler must already be finished.
    const bool still_running = g_running.load();
    g_release.store(true);
    drain.join();
    EXPECT_FALSE(still_running);
    // And it is never called again.
    EXPECT_TRUE(AcpiNotifyEnqueue("\\_SB.PCI0.LID0", 0x02));
    (void)AcpiNotifyDrain(4);
    EXPECT_EQ(g_slow_calls.load(), 1);
}

int g_victim_ctx = 0;
int g_remover_ctx = 0;
int g_victim_calls = 0;

bool VictimHandler(const char*, u32, void*)
{
    ++g_victim_calls;
    return true;
}

bool RemoverHandler(const char*, u32, void*)
{
    // Removing another handler from inside a callback (same task as the
    // drain) must neither deadlock nor let the victim run afterwards.
    AcpiNotifyRemoveHandler(&VictimHandler, &g_victim_ctx);
    return true;
}

void TestHandlerRemovedMidEventIsNotCalled()
{
    t_task = TaskTag(&g_task_a_tag);
    EXPECT_TRUE(AcpiNotifyAddHandler(&RemoverHandler, &g_remover_ctx)); // slot before the victim
    EXPECT_TRUE(AcpiNotifyAddHandler(&VictimHandler, &g_victim_ctx));
    EXPECT_TRUE(AcpiNotifyEnqueue("\\_SB.PCI0.GFX0", 0x81));
    EXPECT_EQ(AcpiNotifyDrain(4), 1u);
    EXPECT_EQ(g_victim_calls, 0);
    AcpiNotifyRemoveHandler(&RemoverHandler, &g_remover_ctx);
}

} // namespace

int main()
{
    TestRemoveWaitsForInFlightDispatch();
    TestHandlerRemovedMidEventIsNotCalled();
    return duetos_host_test::finish_main("acpi_notify_remove_wave26");
}

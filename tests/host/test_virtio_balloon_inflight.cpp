// test_virtio_balloon_inflight.cpp -- hosted regression test for frame
// ownership across unacknowledged virtio-balloon PFN batches
// (kernel/drivers/virtio/virtio_balloon.cpp, C-S4).
//
// SubmitPfnBatch publishes descriptor 0 -> the PFN scratch page and spins a
// bounded number of iterations for the used ring. On timeout the inflate
// path used to FreeFrame every PFN it had just published, though the device
// may already have read the list and will discard those pages after the
// guest reallocates them; and because the balloon stayed up, the next
// reconcile reused descriptor 0 and the scratch page while the first batch
// could still be in flight. The fix: an unacknowledged batch keeps its
// frames held, the balloon stops, and frames go back to the allocator only
// after an acknowledged deflate or after VirtioBalloonQuiesce resets the
// device.
//
// Linked production kernel TU: kernel/drivers/virtio/virtio_balloon.cpp.
// The virtio transport, frame allocator, spinlock and IRQ table are fakes.

#include "host_test_helper.h"

#include "arch/x86_64/traps.h"
#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "sched/sched.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::usize;

namespace
{

enum class Ev : u8
{
    Free,
    Park,
};

struct Event
{
    Ev kind;
    u64 phys;
};

std::vector<Event> g_events;
std::vector<u64> g_live;
u64 g_next_phys = 0x100000ull;
alignas(4096) u8 g_pfn_page_host[4096];
u64 g_pfn_page_phys = 0;

u32 g_publishes = 0;
void (*g_publish_hook)() = nullptr;
// Frees are also counted atomically: the busy-wait test reads the count from
// the worker thread while the main thread runs Quiesce.
std::atomic<u32> g_frees_atomic{0};
bool g_device_completes = false;
bool g_park_acks = true; // VirtioPciParkUnclaimed: device acknowledged reset
u32 g_pending_completions = 0;

duetos::drivers::virtio::VirtqDesc g_desc[2][256];
u32 g_device_cfg[2] = {}; // num_pages, actual

bool IsLive(u64 phys)
{
    for (u64 p : g_live)
        if (p == phys)
            return true;
    return false;
}

u32 FreesSinceMark(usize mark)
{
    u32 n = 0;
    for (usize i = mark; i < g_events.size(); ++i)
        if (g_events[i].kind == Ev::Free)
            ++n;
    return n;
}

void Reset()
{
    g_events.clear();
    g_live.clear();
    g_publishes = 0;
    g_device_completes = false;
    g_park_acks = true;
    g_pending_completions = 0;
    g_pfn_page_phys = 0;
    g_device_cfg[0] = 0;
    g_device_cfg[1] = 0;
}

duetos::drivers::virtio::VirtioPciLayout MakeLayout()
{
    duetos::drivers::virtio::VirtioPciLayout l{};
    l.device_cfg = reinterpret_cast<volatile u8*>(g_device_cfg);
    l.device_cfg_length = sizeof(g_device_cfg);
    l.present = true;
    return l;
}

} // namespace

// --- Fakes for the services virtio_balloon.cpp links against ---------------

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::sync
{
IrqFlags SpinLockAcquire(SpinLock&)
{
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags) {}
} // namespace duetos::sync

// S27: the reconcile worker. SchedCreate records the entry so the test runs it
// inline; SchedSleepTicks is the loop's only pause, so the hook doubles as the
// "time passes, the host acts" seam and as the way out of the loop.
namespace duetos::sched
{
u32 g_creates = 0;
TaskEntry g_worker_entry = nullptr;
void* g_worker_arg = nullptr;
u32 g_sleeps = 0;
u64 g_last_sleep_ticks = 0;
void (*g_sleep_hook)(u32 call) = nullptr;

TaskCreateResult SchedCreate(TaskEntry entry, void* arg, const char*, TaskPriority)
{
    ++g_creates;
    g_worker_entry = entry;
    g_worker_arg = arg;
    return TaskCreateResult{true, g_creates};
}

void SchedSleepTicks(u64 ticks)
{
    g_last_sleep_ticks = ticks;
    const u32 call = ++g_sleeps;
    if (g_sleep_hook != nullptr)
        g_sleep_hook(call);
}

void (*g_yield_hook)() = nullptr;
void SchedYield()
{
    if (g_yield_hook != nullptr)
        g_yield_hook();
}
} // namespace duetos::sched

namespace duetos::arch
{
void IrqInstall(u8, IrqHandler) {}
void IrqFreeVector(u8) {}
} // namespace duetos::arch

namespace duetos::mm
{
core::Result<PhysAddr> AllocateFrame()
{
    const u64 p = g_next_phys;
    g_next_phys += 0x1000;
    g_live.push_back(p);
    return p;
}
core::Result<PhysAddr> AllocateUserFrame()
{
    return AllocateFrame();
}

void FreeFrame(PhysAddr frame)
{
    EXPECT_TRUE(IsLive(frame));
    for (usize i = 0; i < g_live.size(); ++i)
    {
        if (g_live[i] == frame)
        {
            g_live.erase(g_live.begin() + static_cast<std::ptrdiff_t>(i));
            break;
        }
    }
    g_events.push_back(Event{Ev::Free, frame});
    g_frees_atomic.fetch_add(1u);
}

void* PhysToVirt(PhysAddr phys)
{
    // Only the PFN scratch page is ever dereferenced by the driver.
    g_pfn_page_phys = phys;
    return g_pfn_page_host;
}

u64 TotalFrames()
{
    return 1ull << 20;
}

u64 FreeFramesCount()
{
    return 1ull << 20;
}
} // namespace duetos::mm

namespace duetos::drivers::virtio
{
bool VirtioNegotiate(VirtioPciLayout*, u64)
{
    return true;
}

bool VirtioQueueSetup(VirtioPciLayout*, VirtioQueue* q, u16 queue_index, u16 want_size)
{
    *q = {};
    q->up = true;
    q->queue_index = queue_index;
    q->queue_size = want_size;
    q->desc = g_desc[queue_index & 1u];
    return true;
}

void VirtioQueueTeardown(VirtioQueue* q)
{
    *q = {};
}

void VirtioQueuePublish(VirtioPciLayout*, VirtioQueue*, u16)
{
    if (g_publish_hook != nullptr)
        g_publish_hook();
    ++g_publishes;
    if (g_device_completes)
        ++g_pending_completions;
}

bool VirtioQueueTryPop(VirtioQueue*, u32* out_desc_head, u32* out_used_len)
{
    if (g_pending_completions == 0)
        return false;
    --g_pending_completions;
    *out_desc_head = 0;
    *out_used_len = 0;
    return true;
}

u8 VirtioBindQueuesMsix(VirtioPciLayout*, VirtioQueue* const*, u32, void (*)())
{
    return 0; // polling mode
}

void VirtioMarkDriverOk(VirtioPciLayout*) {}

bool VirtioPciParkUnclaimed(VirtioPciLayout*)
{
    g_events.push_back(Event{Ev::Park, 0});
    return g_park_acks;
}

bool VirtioPciDeviceGone(const VirtioPciLayout*)
{
    return false;
}

// virtio_queue.cpp's device-visible page helpers over the fake frame pool
// (MakeLayout has no DMA identity, so the real ones would do the same).
bool VirtioDmaAllocPage(const VirtioPciLayout*, u64* phys_out, void** virt_out)
{
    auto r = mm::AllocateFrame();
    if (!r)
        return false;
    *phys_out = r.value();
    *virt_out = mm::PhysToVirt(*phys_out);
    return true;
}

void VirtioDmaFreePage(const VirtioPciLayout*, u64 phys)
{
    if (phys != 0)
        mm::FreeFrame(phys);
}
} // namespace duetos::drivers::virtio

namespace
{

using namespace duetos::drivers::virtio;

// Inflate batch never completes: its frames stay held, nothing is reused.
void TestInflateTimeoutKeepsFramesHeld()
{
    Reset();
    g_device_cfg[0] = 16; // host target: 16 pages
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(g_publishes, 1u);
    // 16 balloon frames + the PFN scratch page, none returned.
    EXPECT_EQ(FreesSinceMark(0), 0u);
    EXPECT_EQ(static_cast<u32>(g_live.size()), 17u);
    // `actual` reports only acknowledged pages: none were.
    EXPECT_EQ(g_device_cfg[1], 0u);

    // Later reconciles (two in a row, the second after the host moved its
    // target) must not republish over the in-flight chain, and every
    // `actual` write keeps reporting only acknowledged pages.
    EXPECT_EQ(VirtioBalloonReconcile(), 16u);
    EXPECT_EQ(g_publishes, 1u);
    EXPECT_EQ(g_device_cfg[1], 0u);
    g_device_cfg[0] = 8;
    EXPECT_EQ(VirtioBalloonReconcile(), 16u);
    EXPECT_EQ(g_publishes, 1u);
    EXPECT_EQ(g_device_cfg[1], 0u);
    EXPECT_EQ(FreesSinceMark(0), 0u);

    // Teardown resets the device first, then returns every frame.
    const usize mark = g_events.size();
    VirtioBalloonQuiesce();
    EXPECT_TRUE(g_events.size() > mark);
    if (g_events.size() > mark)
        EXPECT_TRUE(g_events[mark].kind == Ev::Park);
    EXPECT_EQ(FreesSinceMark(mark), 17u);
    EXPECT_EQ(static_cast<u32>(g_live.size()), 0u);
}

// Inflate in flight AND the device never acknowledges the teardown reset:
// it may still discard pages from the PFN list it fetched, so nothing it
// could reference goes back to the allocator.
void TestUnacknowledgedResetKeepsFramesAllocated()
{
    Reset();
    g_device_cfg[0] = 16;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(static_cast<u32>(g_live.size()), 17u);

    g_park_acks = false;
    const usize mark = g_events.size();
    VirtioBalloonQuiesce();
    EXPECT_TRUE(g_events.size() > mark);
    if (g_events.size() > mark)
        EXPECT_TRUE(g_events[mark].kind == Ev::Park);
    EXPECT_EQ(FreesSinceMark(mark), 0u);
    EXPECT_EQ(static_cast<u32>(g_live.size()), 17u);

    // The driver detached cleanly: a new device can attach afresh.
    g_park_acks = true;
    g_device_cfg[0] = 0;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    VirtioBalloonQuiesce();
    // Only the new probe's scratch page came back; the 17 stay leaked.
    EXPECT_EQ(static_cast<u32>(g_live.size()), 17u);
    g_live.clear();
}

// Inflate acknowledged, deflate never completes: frames stay held and the
// in-flight deflate list is not overwritten by another submit.
void TestDeflateTimeoutKeepsFramesHeld()
{
    Reset();
    g_device_completes = true;
    g_device_cfg[0] = 16;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(g_publishes, 1u);
    EXPECT_EQ(g_device_cfg[1], 16u);

    g_device_completes = false;
    g_device_cfg[0] = 0; // host asks for everything back
    EXPECT_EQ(VirtioBalloonReconcile(), 16u);
    EXPECT_EQ(g_publishes, 2u);
    EXPECT_EQ(FreesSinceMark(0), 0u);
    EXPECT_EQ(g_device_cfg[1], 16u); // the deflate was never acknowledged

    EXPECT_EQ(VirtioBalloonReconcile(), 16u);
    EXPECT_EQ(g_publishes, 2u);
    EXPECT_EQ(FreesSinceMark(0), 0u);
    EXPECT_EQ(g_device_cfg[1], 16u);

    VirtioBalloonQuiesce();
    EXPECT_EQ(static_cast<u32>(g_live.size()), 0u);
}

// Healthy device: deflated frames return to the allocator after the ack.
void TestAckedDeflateReturnsFrames()
{
    Reset();
    g_device_completes = true;
    g_device_cfg[0] = 16;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(static_cast<u32>(g_live.size()), 17u);

    g_device_cfg[0] = 0;
    EXPECT_EQ(VirtioBalloonReconcile(), 0u);
    EXPECT_EQ(g_publishes, 2u);
    EXPECT_EQ(FreesSinceMark(0), 16u);
    EXPECT_EQ(g_device_cfg[1], 0u);
    EXPECT_TRUE(IsLive(g_pfn_page_phys));

    VirtioBalloonQuiesce();
    EXPECT_EQ(static_cast<u32>(g_live.size()), 0u);
}

void ResetWorker()
{
    duetos::sched::g_creates = 0;
    duetos::sched::g_worker_entry = nullptr;
    duetos::sched::g_worker_arg = nullptr;
    duetos::sched::g_sleeps = 0;
    duetos::sched::g_last_sleep_ticks = 0;
    duetos::sched::g_sleep_hook = nullptr;
    duetos::sched::g_yield_hook = nullptr;
}

void HostRaisesTargetThenDetaches(u32 call)
{
    if (call == 1)
        g_device_cfg[0] = 16; // the host asks for 16 pages after boot
    else if (call == 3)
        VirtioBalloonQuiesce(); // ends the worker
}

// S27: a target the host changes after probe is reconciled by the worker
// without any further call from the boot path.
void TestWorkerReconcilesLaterTargetChange()
{
    Reset();
    ResetWorker();
    g_device_completes = true;
    g_device_cfg[0] = 0;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(duetos::sched::g_creates, 1u);
    EXPECT_EQ(g_publishes, 0u);
    if (duetos::sched::g_worker_entry == nullptr)
    {
        VirtioBalloonQuiesce();
        return;
    }
    duetos::sched::g_sleep_hook = &HostRaisesTargetThenDetaches;
    duetos::sched::g_worker_entry(duetos::sched::g_worker_arg);
    EXPECT_TRUE(duetos::sched::g_sleeps >= 3u);
    // Reconciled between sleep 1 and the detach on sleep 3.
    EXPECT_EQ(g_publishes, 1u);
    EXPECT_EQ(g_device_cfg[1], 16u);
    EXPECT_TRUE(duetos::sched::g_last_sleep_ticks > 0u);
    // The detach inside the hook returned every frame.
    EXPECT_EQ(static_cast<u32>(g_live.size()), 0u);
    ResetWorker();
}

// A worker from an earlier attach must not touch the next incarnation.
void TestStaleWorkerExitsAfterReattach()
{
    Reset();
    ResetWorker();
    g_device_completes = true;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    duetos::sched::TaskEntry old_entry = duetos::sched::g_worker_entry;
    void* old_arg = duetos::sched::g_worker_arg;
    VirtioBalloonQuiesce();
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(duetos::sched::g_creates, 2u);
    g_device_cfg[0] = 16;
    const u32 publishes = g_publishes;
    const u32 sleeps = duetos::sched::g_sleeps;
    if (old_entry != nullptr)
        old_entry(old_arg);
    EXPECT_EQ(g_publishes, publishes);
    EXPECT_EQ(duetos::sched::g_sleeps, sleeps);
    VirtioBalloonQuiesce();
    EXPECT_EQ(static_cast<u32>(g_live.size()), 0u);
    ResetWorker();
}

// After a timed-out batch the balloon is stopped: the worker must not
// republish over the in-flight chain.
void TestWorkerIdlesWhileStopped()
{
    Reset();
    ResetWorker();
    g_device_completes = false;
    g_device_cfg[0] = 16;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(g_publishes, 1u); // timed out: balloon stopped, frames held
    if (duetos::sched::g_worker_entry != nullptr)
    {
        duetos::sched::g_sleep_hook = [](u32 call)
        {
            g_device_cfg[0] = 8;
            if (call == 2)
                VirtioBalloonQuiesce();
        };
        duetos::sched::g_worker_entry(duetos::sched::g_worker_arg);
    }
    EXPECT_EQ(g_publishes, 1u);
    EXPECT_EQ(FreesSinceMark(0), 17u); // returned only by the reset
    ResetWorker();
}

// Quiesce must wait for a reconcile pass that is mid-flight: the pass still
// owns the PFN page, the queues and held_frames. The worker runs on a real
// thread and parks inside its publish (reconcile_busy == 1); the main thread
// runs Quiesce, whose SchedYield is the only place it can be waiting. The
// worker leaves its publish only after it saw Quiesce yield, and checks then
// that nothing has been freed. Without the wait loop Quiesce frees at once and
// the worker (after its timeout) sees a non-zero free count.
std::atomic<bool> g_in_reconcile{false};
std::atomic<bool> g_yield_seen{false};
std::atomic<u32> g_frees_at_yield{0xFFFFFFFFu};
std::atomic<u32> g_frees_when_released{0xFFFFFFFFu};

void BusyPublishHook()
{
    g_in_reconcile.store(true);
    for (u32 i = 0; i < 3000 && !g_yield_seen.load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    g_frees_when_released.store(g_frees_atomic.load());
}

void BusyYieldHook()
{
    if (!g_yield_seen.load())
    {
        g_frees_at_yield.store(g_frees_atomic.load());
        g_yield_seen.store(true);
    }
    std::this_thread::yield();
}

void BusyWorkerSleepHook(u32 call)
{
    // Later loop iterations (after the pass) wait for the detach to land.
    if (call > 1)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

void TestQuiesceWaitsForReconcileInFlight()
{
    Reset();
    ResetWorker();
    g_in_reconcile.store(false);
    g_yield_seen.store(false);
    g_frees_at_yield.store(0xFFFFFFFFu);
    g_frees_when_released.store(0xFFFFFFFFu);
    g_frees_atomic.store(0u);
    g_device_completes = true;
    g_device_cfg[0] = 0;
    EXPECT_TRUE(VirtioBalloonProbe(MakeLayout()));
    EXPECT_EQ(duetos::sched::g_creates, 1u);
    if (duetos::sched::g_worker_entry == nullptr)
    {
        VirtioBalloonQuiesce();
        return;
    }
    g_device_cfg[0] = 16; // the worker's next pass inflates
    duetos::sched::g_sleep_hook = &BusyWorkerSleepHook;
    g_publish_hook = &BusyPublishHook;
    duetos::sched::TaskEntry entry = duetos::sched::g_worker_entry;
    void* arg = duetos::sched::g_worker_arg;
    std::thread worker([entry, arg] { entry(arg); });
    for (u32 i = 0; i < 3000 && !g_in_reconcile.load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    EXPECT_TRUE(g_in_reconcile.load());
    duetos::sched::g_yield_hook = &BusyYieldHook;
    VirtioBalloonQuiesce();
    worker.join();
    g_publish_hook = nullptr;
    duetos::sched::g_yield_hook = nullptr;
    EXPECT_TRUE(g_yield_seen.load());
    EXPECT_EQ(g_frees_at_yield.load(), 0u);
    EXPECT_EQ(g_frees_when_released.load(), 0u);
    EXPECT_EQ(g_publishes, 1u);
    // Every frame returned exactly once: the 16 balloon frames and the page.
    EXPECT_EQ(g_frees_atomic.load(), 17u);
    EXPECT_EQ(static_cast<u32>(g_live.size()), 0u);
    ResetWorker();
}

} // namespace

int main()
{
    TestAckedDeflateReturnsFrames();
    TestDeflateTimeoutKeepsFramesHeld();
    TestInflateTimeoutKeepsFramesHeld();
    TestUnacknowledgedResetKeepsFramesAllocated();
    TestWorkerReconcilesLaterTargetChange();
    TestStaleWorkerExitsAfterReattach();
    TestWorkerIdlesWhileStopped();
    TestQuiesceWaitsForReconcileInFlight();
    return finish_main("virtio_balloon_inflight");
}

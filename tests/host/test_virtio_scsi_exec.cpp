// test_virtio_scsi_exec.cpp -- hosted regression test for virtio-scsi
// command-slot ownership (kernel/drivers/virtio/virtio_scsi.cpp,
// drivers-misc:virtio-scsi-serialisation).
//
// VirtioScsiExecute owns one request slot: descriptor chain 0, the req/resp
// header area of the scratch page and the 4 KiB bounce page. It used to hold
// vq_lock only around build+publish, so a second caller could rewrite the
// headers and bounce page of a command still in flight; a timed-out command
// stayed device-owned while the next caller republished chain 0 over it; and
// Detach/Quiesce could free the pages under a polling Execute. These cases
// pin the fix (one owner for the whole command, quiesce on timeout):
//   1. A timed-out command stops the device (park) and the next Execute
//      fails closed without publishing over the in-flight slot.
//   2. A second caller does not publish while the first command is in
//      flight; both complete and each gets its own data.
//   3. A caller that waited while the owner timed out and quiesced fails
//      closed without probing the zeroed layout.
//   4. Detach never sleeps on an in-flight command and frees nothing under
//      it: it reports Busy at once (FL-l18-virtio-scsi-eject-blocks; the
//      Device Manager eject runs in UI dispatch), NotMine for another
//      address, and Detached once the command finished. VirtioScsiPresent
//      does not sleep either.
//
// Concurrency here is real (std::thread), but every case is ordered by
// explicit handshakes, not by sleeps racing each other: the fake device
// completes a gated command only when the test releases it.
//
// Linked production kernel TU: kernel/drivers/virtio/virtio_scsi.cpp.
// The virtio transport, DMA pages, spinlock, mutex, klog and serial are fakes.

#include "host_test_helper.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/traps.h"
#include "core/panic.h"
#include "debug/probes.h"
#include "drivers/virtio/virtio.h"
#include "drivers/virtio/virtio_pci.h"
#include "drivers/virtio/virtio_scsi.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "sync/adaptive_mutex.h"
#include "sync/spinlock.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>

using namespace duetos_host_test;
using duetos::u16;
using duetos::u32;
using duetos::u64;
using duetos::u8;

namespace
{

namespace sc = duetos::drivers::virtio::virtio_scsi_contract;

enum class DeviceMode : u8
{
    CompleteAtOnce, // every published command completes on the next poll
    Never,          // nothing ever completes (timeout path)
    Gated,          // a command completes only after Release()
};

constexpr u32 kPages = 4u;
constexpr u64 kPhysBase = 0x200000ull;
alignas(4096) u8 g_pages[kPages][4096];
bool g_page_live[kPages] = {};

duetos::drivers::virtio::VirtqDesc g_desc[3][256];
u8 g_device_cfg[64] = {};

std::mutex g_dev_mu;
std::condition_variable g_dev_cv;
DeviceMode g_mode = DeviceMode::CompleteAtOnce;
bool g_released = false;           // Gated: the test let the in-flight command finish
u32 g_outstanding = 0;             // published, not yet popped
u32 g_max_outstanding = 0;         // the property under test: never above 1
u32 g_publishes = 0;               // request-queue publishes
u32 g_parks = 0;                   // VirtioPciParkUnclaimed calls
u32 g_frees = 0;                   // VirtioDmaFreePage calls on a live page
u32 g_frees_while_outstanding = 0; // a page freed while the device owned the slot
u32 g_gone_on_zeroed_layout = 0;   // VirtioPciDeviceGone probed a zeroed layout
u32 g_completions = 0;             // completion n writes data byte 0xA0 + n

u8* g_scratch = nullptr; // first page the probe allocates (headers)
u8* g_data = nullptr;    // second page (bounce buffer)

int PageIndex(u64 phys)
{
    if (phys < kPhysBase)
        return -1;
    const u64 i = (phys - kPhysBase) / 4096u;
    return i < kPages ? static_cast<int>(i) : -1;
}

void Reset()
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    g_mode = DeviceMode::CompleteAtOnce;
    g_released = false;
    g_outstanding = 0;
    g_max_outstanding = 0;
    g_publishes = 0;
    g_parks = 0;
    g_frees = 0;
    g_frees_while_outstanding = 0;
    g_gone_on_zeroed_layout = 0;
    g_completions = 0;
}

void SetMode(DeviceMode m)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    g_mode = m;
}

void Release()
{
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        g_released = true;
    }
    g_dev_cv.notify_all();
}

u32 Publishes()
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    return g_publishes;
}

// Wait (bounded) until at least `n` request publishes happened.
bool WaitPublishes(u32 n)
{
    std::unique_lock<std::mutex> lk(g_dev_mu);
    return g_dev_cv.wait_for(lk, std::chrono::seconds(10), [n] { return g_publishes >= n; });
}

duetos::drivers::virtio::VirtioPciLayout MakeLayout()
{
    duetos::drivers::virtio::VirtioPciLayout l{};
    l.addr.bus = 0u;
    l.addr.device = 5u;
    l.addr.function = 0u;
    l.device_cfg = g_device_cfg;
    l.device_cfg_length = sizeof(g_device_cfg);
    l.num_queues = 3u;
    l.present = true;
    return l;
}

void FillValidConfig()
{
    std::memset(g_device_cfg, 0, sizeof(g_device_cfg));
    auto put32 = [](u32 off, u32 v) { std::memcpy(g_device_cfg + off, &v, 4); };
    auto put16 = [](u32 off, u16 v) { std::memcpy(g_device_cfg + off, &v, 2); };
    put32(0u, 1u);    // num_queues
    put32(4u, 128u);  // seg_max
    put32(8u, 1024u); // max_sectors
    put32(12u, 1u);   // cmd_per_lun
    put32(16u, sizeof(sc::EventRecord));
    put32(20u, sc::kDefaultSenseSize);
    put32(24u, sc::kDefaultCdbSize);
    put16(28u, 0u);   // max_channel
    put16(30u, 7u);   // max_target
    put32(32u, 255u); // max_lun
}

} // namespace

// --- Fakes for the services virtio_scsi.cpp links against -------------------

namespace duetos::core
{
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
void Panic(const char*, const char*)
{
    std::abort();
}
} // namespace duetos::core

namespace duetos::debug
{
void ProbeFire(ProbeId, u64, u64) {}
} // namespace duetos::debug

namespace duetos::arch
{
void SerialWrite(const char*) {}
void IrqFreeVector(u8) {}
} // namespace duetos::arch

namespace duetos::mm
{
void DmaDeviceDetach(DmaDevice*) {}
} // namespace duetos::mm

namespace duetos::sync
{
// vq_lock: the driver's IRQ handler never runs here (no MSI-X vector), so
// the spinlock only needs to be a real lock between the test's threads.
std::mutex g_spin_mu;
IrqFlags SpinLockAcquire(SpinLock&)
{
    g_spin_mu.lock();
    return IrqFlags{0};
}
void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_spin_mu.unlock();
}

// The exec gate: a real blocking mutex, so a second caller actually waits.
std::mutex g_adaptive_mu;
void AdaptiveMutexLock(AdaptiveMutex&)
{
    g_adaptive_mu.lock();
}
void AdaptiveMutexUnlock(AdaptiveMutex&)
{
    g_adaptive_mu.unlock();
}
bool AdaptiveMutexTryLock(AdaptiveMutex&)
{
    return g_adaptive_mu.try_lock();
}
} // namespace duetos::sync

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
    q->desc = g_desc[queue_index % 3u];
    return true;
}

void VirtioQueueTeardown(VirtioQueue* q)
{
    *q = {};
}

void VirtioQueuePublish(VirtioPciLayout*, VirtioQueue* q, u16)
{
    if (q->queue_index != sc::kQueueRequest)
        return; // event slots
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        ++g_publishes;
        ++g_outstanding;
        if (g_outstanding > g_max_outstanding)
            g_max_outstanding = g_outstanding;
    }
    g_dev_cv.notify_all();
}

bool VirtioQueueTryPop(VirtioQueue* q, u32* out_desc_head, u32* out_used_len)
{
    if (q->queue_index != sc::kQueueRequest)
        return false;
    std::unique_lock<std::mutex> lk(g_dev_mu);
    if (g_outstanding == 0)
        return false;
    if (g_mode == DeviceMode::Never)
        return false;
    // Gated and not released yet: still in flight. The poller is held in
    // VirtioPciDeviceGone instead (outside vq_lock), because waiting here
    // would hold the vq_lock fake and starve every other caller of it.
    if (g_mode == DeviceMode::Gated && !g_released)
        return false;
    // Complete the oldest command: response OK, status GOOD, and data byte
    // 0xA0 + n for the n-th completion, so each caller can tell its own data.
    --g_outstanding;
    const u8 fill = static_cast<u8>(0xA0u + (++g_completions));
    sc::CmdResp resp{};
    resp.response = sc::kRespOk;
    resp.status = sc::kScsiStatusGood;
    if (g_scratch != nullptr)
        std::memcpy(g_scratch + 64u, &resp, sizeof(resp));
    if (g_data != nullptr)
        std::memset(g_data, fill, 64u);
    *out_desc_head = 0;
    *out_used_len = static_cast<u32>(sizeof(sc::CmdResp)) + 36u;
    return true;
}

u8 VirtioBindQueuesMsix(VirtioPciLayout*, VirtioQueue* const*, u32, void (*)())
{
    return 0; // polling mode
}

void VirtioMarkDriverOk(VirtioPciLayout*) {}

bool VirtioPciParkUnclaimed(VirtioPciLayout*)
{
    std::lock_guard<std::mutex> lk(g_dev_mu);
    ++g_parks;
    // A confirmed reset ends whatever the device owned.
    g_outstanding = 0;
    return true;
}

bool VirtioPciDeviceGone(const VirtioPciLayout* l)
{
    if (l == nullptr || !l->present)
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        ++g_gone_on_zeroed_layout;
        return true;
    }
    // The poll loop probes this every 256 spins outside vq_lock: while a
    // gated command is in flight, hold the poller briefly so it does not burn
    // its spin budget before the test releases the command (bounded, so a
    // broken build cannot hang the test).
    std::unique_lock<std::mutex> lk(g_dev_mu);
    if (g_mode == DeviceMode::Gated && !g_released && g_outstanding != 0)
        g_dev_cv.wait_for(lk, std::chrono::milliseconds(5), [] { return g_released; });
    return false;
}

bool VirtioDmaAllocPage(const VirtioPciLayout*, u64* phys_out, void** virt_out)
{
    for (u32 i = 0; i < kPages; ++i)
    {
        if (!g_page_live[i])
        {
            g_page_live[i] = true;
            std::memset(g_pages[i], 0, sizeof(g_pages[i]));
            *phys_out = kPhysBase + 4096ull * i;
            *virt_out = g_pages[i];
            if (g_scratch == nullptr)
                g_scratch = g_pages[i];
            else if (g_data == nullptr)
                g_data = g_pages[i];
            return true;
        }
    }
    return false;
}

void VirtioDmaFreePage(const VirtioPciLayout*, u64 phys)
{
    const int i = PageIndex(phys);
    if (i < 0 || !g_page_live[i])
        return;
    g_page_live[i] = false;
    std::lock_guard<std::mutex> lk(g_dev_mu);
    ++g_frees;
    if (g_outstanding != 0)
        ++g_frees_while_outstanding;
}
} // namespace duetos::drivers::virtio

namespace
{

using namespace duetos::drivers::virtio;

// Every case starts from a fresh attach: whatever a previous case left
// behind (an adapter that stayed up after a timeout, held pages) is torn down
// first, so each case fails or passes on its own.
void Attach()
{
    SetMode(DeviceMode::CompleteAtOnce);
    VirtioScsiQuiesce();
    for (bool& live : g_page_live)
        live = false;
    Reset();
    g_scratch = nullptr;
    g_data = nullptr;
    FillValidConfig();
    EXPECT_TRUE(VirtioScsiProbe(MakeLayout()));
    EXPECT_TRUE(g_scratch != nullptr && g_data != nullptr);
}

bool Inquiry(u8 fill_expected, bool check_data)
{
    u8 cdb[6] = {0x12u, 0u, 0u, 0u, 36u, 0u};
    u8 buf[36] = {};
    sc::CmdResp resp{};
    const bool ok = VirtioScsiExecute(0u, 0u, cdb, sizeof(cdb), buf, sizeof(buf), sc::DataDirection::Read, &resp);
    if (ok && check_data)
    {
        for (u8 b : buf)
            if (b != fill_expected)
                return false;
    }
    return ok;
}

// Case 1: a timed-out command parks the device, and the next Execute fails
// closed instead of republishing chain 0 over the slot the device still owns.
void TestTimeoutQuiescesAndNextCallFailsClosed()
{
    Reset();
    Attach();
    SetMode(DeviceMode::Never);
    EXPECT_FALSE(Inquiry(0u, false));
    EXPECT_EQ(Publishes(), 1u);
    EXPECT_EQ(g_parks, 1u);
    EXPECT_FALSE(VirtioScsiPresent());

    EXPECT_FALSE(Inquiry(0u, false));
    EXPECT_EQ(Publishes(), 1u); // nothing published over the stale slot
    EXPECT_EQ(g_max_outstanding, 1u);
    EXPECT_EQ(g_gone_on_zeroed_layout, 0u);

    VirtioScsiQuiesce(); // already down: no second park, no double free
    EXPECT_EQ(g_parks, 1u);
}

// Case 2: two concurrent callers. The second must not publish while the
// first command is in flight; both then complete with their own data.
void TestSecondCallerWaitsForFirst()
{
    Reset();
    Attach();
    SetMode(DeviceMode::Gated);

    std::atomic<bool> a_ok{false};
    std::atomic<bool> b_ok{false};
    std::thread a([&] { a_ok = Inquiry(0xA1u, true); });
    EXPECT_TRUE(WaitPublishes(1u));

    std::atomic<bool> b_started{false};
    std::thread b(
        [&]
        {
            b_started = true;
            b_ok = Inquiry(0xA2u, true);
        });
    while (!b_started)
        std::this_thread::yield();
    // Give B every chance to (wrongly) publish while A owns the slot.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    EXPECT_EQ(Publishes(), 1u);
    EXPECT_EQ(g_max_outstanding, 1u);

    // Let A complete (data 0xA1); B then publishes and completes (data 0xA2).
    Release();
    a.join();
    b.join();

    EXPECT_TRUE(a_ok.load());
    EXPECT_TRUE(b_ok.load());
    EXPECT_EQ(Publishes(), 2u);
    EXPECT_EQ(g_max_outstanding, 1u);
    EXPECT_EQ(g_parks, 0u);

    VirtioScsiQuiesce();
    EXPECT_EQ(g_parks, 1u);
}

// Case 3: B waits while A times out and quiesces (layout zeroed, pages
// freed). B must re-check the adapter under the gate and fail closed, never
// probing the zeroed layout or publishing into freed pages.
void TestWaiterAfterTimeoutQuiesceFailsClosed()
{
    Reset();
    Attach();
    SetMode(DeviceMode::Gated);

    std::atomic<bool> a_ok{true};
    std::atomic<bool> b_ok{true};
    std::thread a([&] { a_ok = Inquiry(0u, false); });
    EXPECT_TRUE(WaitPublishes(1u));
    std::atomic<bool> b_started{false};
    std::thread b(
        [&]
        {
            b_started = true;
            b_ok = Inquiry(0u, false);
        });
    while (!b_started)
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));

    SetMode(DeviceMode::Never); // A's command never completes: A times out
    a.join();
    b.join();

    EXPECT_FALSE(a_ok.load());
    EXPECT_FALSE(b_ok.load());
    EXPECT_EQ(Publishes(), 1u);
    EXPECT_EQ(g_max_outstanding, 1u);
    EXPECT_EQ(g_parks, 1u);
    EXPECT_EQ(g_gone_on_zeroed_layout, 0u);
    EXPECT_FALSE(VirtioScsiPresent());
}

// Run `fn` on its own thread and wait (bounded) for it: false when it is
// still blocked after two seconds. The thread is handed back so the caller
// can unblock and join it (a pre-fix build sleeps on the exec gate).
template <typename Fn> bool ReturnsWithoutSleeping(Fn fn, std::thread* out_thread)
{
    auto done = std::make_shared<std::atomic<bool>>(false);
    *out_thread = std::thread(
        [fn, done]
        {
            fn();
            done->store(true);
        });
    for (u32 i = 0u; i < 200u && !done->load(); ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    return done->load();
}

// Case 4: Detach while a command is in flight returns Busy without sleeping
// and frees nothing; after the command it detaches. Pre-fix Detach (and
// VirtioScsiPresent) slept on the exec gate for the rest of the command.
void TestDetachIsBusyDuringInflightCommand()
{
    using duetos::drivers::virtio::VirtioDetachResult;
    Reset();
    Attach();
    SetMode(DeviceMode::Gated);

    std::atomic<bool> a_ok{false};
    std::thread a([&] { a_ok = Inquiry(0xA1u, true); });
    EXPECT_TRUE(WaitPublishes(1u));

    duetos::drivers::pci::DeviceAddress addr{};
    addr.bus = 0u;
    addr.device = 5u;
    addr.function = 0u;
    duetos::drivers::pci::DeviceAddress other = addr;
    other.device = 6u;

    std::atomic<VirtioDetachResult> mine{VirtioDetachResult::Detached};
    std::atomic<VirtioDetachResult> not_mine{VirtioDetachResult::Detached};
    std::atomic<bool> present{false};
    std::thread d;
    std::thread n;
    std::thread p;
    EXPECT_TRUE(ReturnsWithoutSleeping([&] { mine = VirtioScsiDetach(addr); }, &d));
    EXPECT_TRUE(ReturnsWithoutSleeping([&] { not_mine = VirtioScsiDetach(other); }, &n));
    EXPECT_TRUE(ReturnsWithoutSleeping([&] { present = VirtioScsiPresent(); }, &p));
    {
        std::lock_guard<std::mutex> lk(g_dev_mu);
        EXPECT_EQ(g_frees, 0u);
        EXPECT_EQ(g_parks, 0u); // the device was not stopped under the command
    }

    Release();
    a.join();
    d.join();
    n.join();
    p.join();

    EXPECT_TRUE(mine.load() == VirtioDetachResult::Busy);
    EXPECT_TRUE(not_mine.load() == VirtioDetachResult::NotMine);
    EXPECT_TRUE(present.load());
    EXPECT_TRUE(a_ok.load()); // the command finished with its own data
    EXPECT_EQ(g_frees_while_outstanding, 0u);

    // The retry after the command detaches.
    EXPECT_TRUE(VirtioScsiPresent());
    EXPECT_TRUE(VirtioScsiDetach(other) == VirtioDetachResult::NotMine);
    EXPECT_TRUE(VirtioScsiDetach(addr) == VirtioDetachResult::Detached);
    EXPECT_EQ(g_parks, 1u);
    EXPECT_FALSE(VirtioScsiPresent());
    EXPECT_TRUE(VirtioScsiDetach(addr) == VirtioDetachResult::NotMine);
}

} // namespace

int main()
{
    TestTimeoutQuiescesAndNextCallFailsClosed();
    TestSecondCallerWaitsForFirst();
    TestWaiterAfterTimeoutQuiesceFailsClosed();
    TestDetachIsBusyDuringInflightCommand();
    return finish_main("virtio_scsi_exec");
}

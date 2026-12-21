// Deep Pass FIX-dp-iommu-dma host test for gm:s27:00:
// DmaDeviceDetach racing with in-flight DmaMapRange and DmaUnmapRange across
// domain teardown and slot reuse (built under both ASan+UBSan and TSan).

#include "host_test_helper.h"

#include "core/panic.h"
#include "log/klog.h"
#include "mm/dma.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "mm/zone.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <mutex>
#include <thread>
#include <vector>

namespace duetos::core
{
void Panic(const char*, const char*)
{
    std::abort();
}
void PanicWithValue(const char*, const char*, u64)
{
    std::abort();
}
void Log(LogLevel, const char*, const char*, const char*, u32) {}
void LogWithValue(LogLevel, const char*, const char*, u64, const char*, u32) {}
void LogWithString(LogLevel, const char*, const char*, const char*, const char*, const char*, u32) {}
void LogWith2Values(LogLevel, const char*, const char*, const char*, u64, const char*, u64, const char*, u32) {}
} // namespace duetos::core

namespace duetos::arch
{
void SerialWrite(const char*) {}
void SerialWriteHex(u64) {}
} // namespace duetos::arch

namespace duetos::mm
{
::duetos::core::Result<PhysAddr> AllocateContiguousFramesInRange(u64, PhysAddr)
{
    return ::duetos::core::Err{::duetos::core::ErrorCode::Unsupported};
}
void FreeContiguousFrames(PhysAddr, u64) {}
void* PhysToVirt(PhysAddr p)
{
    return reinterpret_cast<void*>(p);
}
const char* ZoneName(Zone)
{
    return "zone";
}
u64 FreeFramesInRange(PhysAddr)
{
    return 0;
}
} // namespace duetos::mm

namespace
{

using namespace duetos;
using namespace duetos::mm;

struct Gate
{
    std::mutex mu;
    std::condition_variable cv;
    bool entered = false;
    bool release = false;

    void Reset()
    {
        std::lock_guard<std::mutex> lk(mu);
        entered = false;
        release = false;
    }

    void SignalEnteredAndWait()
    {
        std::unique_lock<std::mutex> lk(mu);
        entered = true;
        cv.notify_all();
        cv.wait(lk, [&]() { return release; });
    }

    void WaitUntilEntered()
    {
        std::unique_lock<std::mutex> lk(mu);
        cv.wait(lk, [&]() { return entered; });
    }

    void Release()
    {
        std::lock_guard<std::mutex> lk(mu);
        release = true;
        cv.notify_all();
    }
};

struct MockIommu
{
    std::mutex mu;
    u16 next_dom = 10u;
    std::atomic<bool> pause_map{false};
    std::atomic<bool> pause_unmap{false};
    std::atomic<bool> fail_unmap{false};
    std::atomic<u32> map_calls{0u};
    std::atomic<u32> unmap_calls{0u};
    std::atomic<u32> detach_calls{0u};
    std::atomic<u32> ops_after_detach{0u};
    std::atomic<u16> detached_dom{0u};
    Gate map_gate;
    Gate unmap_gate;

    void Reset()
    {
        std::lock_guard<std::mutex> lk(mu);
        next_dom = 10u;
        pause_map.store(false);
        pause_unmap.store(false);
        fail_unmap.store(false);
        map_calls.store(0u);
        unmap_calls.store(0u);
        detach_calls.store(0u);
        ops_after_detach.store(0u);
        detached_dom.store(0u);
        map_gate.Reset();
        unmap_gate.Reset();
    }
};

MockIommu g_mock;

::duetos::core::Result<u16> MockAttach(u16, u8, u8, u8, const char*)
{
    std::lock_guard<std::mutex> lk(g_mock.mu);
    return g_mock.next_dom++;
}

::duetos::core::Result<void> MockMap(u16 domain, u64, u64, bool)
{
    g_mock.map_calls.fetch_add(1u, std::memory_order_relaxed);
    if (g_mock.pause_map.exchange(false, std::memory_order_acq_rel))
        g_mock.map_gate.SignalEnteredAndWait();
    if (g_mock.detached_dom.load(std::memory_order_acquire) == domain)
        g_mock.ops_after_detach.fetch_add(1u, std::memory_order_relaxed);
    return {};
}

::duetos::core::Result<void> MockUnmap(u16 domain, u64, u64)
{
    g_mock.unmap_calls.fetch_add(1u, std::memory_order_relaxed);
    if (g_mock.pause_unmap.exchange(false, std::memory_order_acq_rel))
        g_mock.unmap_gate.SignalEnteredAndWait();
    if (g_mock.detached_dom.load(std::memory_order_acquire) == domain)
        g_mock.ops_after_detach.fetch_add(1u, std::memory_order_relaxed);
    if (g_mock.fail_unmap.load(std::memory_order_acquire))
        return ::duetos::core::Err{::duetos::core::ErrorCode::IoError};
    return {};
}

::duetos::core::Result<void> MockDetach(u16 domain)
{
    g_mock.detached_dom.store(domain, std::memory_order_release);
    g_mock.detach_calls.fetch_add(1u, std::memory_order_relaxed);
    return {};
}

const DmaIommuOps kMockOps = {
    &MockAttach,
    &MockMap,
    &MockUnmap,
    &MockDetach,
};

// 1. DmaDeviceDetach must wait for an in-flight DmaMapRange, which rolls back
//    its mapping cleanly before ops->detach runs and before slot reuse.
void TestDetachWaitsForInFlightMapAndRollsBack()
{
    DmaResetForHostTest();
    g_mock.Reset();
    DmaSetIommuOps(&kMockOps);

    auto dev_r = DmaDeviceAttach(0u, 0u, 1u, 0u, "dev-a");
    EXPECT_TRUE(dev_r.has_value());
    if (!dev_r.has_value())
        return;
    DmaDevice* dev = dev_r.value();

    constexpr PhysAddr kBuf = 0x10000000ULL;
    g_mock.pause_map.store(true, std::memory_order_release);

    ::duetos::core::Result<void> map_res{};
    std::thread mapper([&]() { map_res = DmaMapRange(*dev, kBuf, kPageSize, true); });
    g_mock.map_gate.WaitUntilEntered();

    std::atomic<bool> detach_done{false};
    std::thread detacher(
        [&]()
        {
            DmaDeviceDetach(dev);
            detach_done.store(true, std::memory_order_release);
        });

    // Give detacher time to reach the drain wait; it MUST NOT call ops->detach
    // or return while ops->map is still in flight.
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT_FALSE(detach_done.load(std::memory_order_acquire));
    EXPECT_EQ(g_mock.detach_calls.load(std::memory_order_acquire), 0u);

    g_mock.map_gate.Release();
    mapper.join();
    detacher.join();

    EXPECT_FALSE(map_res.has_value());
    if (!map_res.has_value())
        EXPECT_EQ(map_res.error(), core::ErrorCode::BadState);
    EXPECT_EQ(g_mock.detach_calls.load(), 1u);
    EXPECT_EQ(g_mock.unmap_calls.load(), 1u); // rollback ran BEFORE ops->detach
    EXPECT_EQ(g_mock.ops_after_detach.load(), 0u);

    // Slot reuse: a newly attached device in the same slot must NOT see any
    // leaked kRangeLive entry from the old mapper!
    auto dev2_r = DmaDeviceAttach(0u, 0u, 2u, 0u, "dev-b");
    EXPECT_TRUE(dev2_r.has_value());
    if (dev2_r.has_value())
    {
        EXPECT_EQ(dev2_r.value(), dev); // reused slot 0
        EXPECT_FALSE(DmaRangeIsMapped(*dev2_r.value(), kBuf, kPageSize));
        DmaDeviceDetach(dev2_r.value());
    }
}

// 2. If an in-flight map's detach-race rollback unmap FAILS, DmaDeviceDetach
//    must quarantine the slot instead of calling ops->detach or freeing it.
void TestDetachQuarantinesWhenInFlightMapRollbackFails()
{
    DmaResetForHostTest();
    g_mock.Reset();
    DmaSetIommuOps(&kMockOps);

    auto dev_r = DmaDeviceAttach(0u, 0u, 3u, 0u, "dev-c");
    EXPECT_TRUE(dev_r.has_value());
    if (!dev_r.has_value())
        return;
    DmaDevice* dev = dev_r.value();

    constexpr PhysAddr kBuf = 0x20000000ULL;
    g_mock.pause_map.store(true, std::memory_order_release);
    g_mock.fail_unmap.store(true, std::memory_order_release);

    ::duetos::core::Result<void> map_res{};
    std::thread mapper([&]() { map_res = DmaMapRange(*dev, kBuf, kPageSize, true); });
    g_mock.map_gate.WaitUntilEntered();

    std::thread detacher([&]() { DmaDeviceDetach(dev); });
    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    g_mock.map_gate.Release();
    mapper.join();
    detacher.join();

    EXPECT_FALSE(map_res.has_value());
    EXPECT_EQ(g_mock.detach_calls.load(), 0u); // MUST NOT tear down domain with stuck range!
    // Slot must be quarantined: re-attaching same BDF returns BadState.
    auto reattach = DmaDeviceAttach(0u, 0u, 3u, 0u, "dev-c");
    EXPECT_FALSE(reattach.has_value());
    if (!reattach.has_value())
        EXPECT_EQ(reattach.error(), core::ErrorCode::BadState);
}

// 3. DmaDeviceDetach must wait for an in-flight DmaUnmapRange before tearing
//    down the domain or releasing the slot for reuse.
void TestDetachWaitsForInFlightUnmap()
{
    DmaResetForHostTest();
    g_mock.Reset();
    DmaSetIommuOps(&kMockOps);

    auto dev_r = DmaDeviceAttach(0u, 0u, 4u, 0u, "dev-d");
    EXPECT_TRUE(dev_r.has_value());
    if (!dev_r.has_value())
        return;
    DmaDevice* dev = dev_r.value();

    constexpr PhysAddr kBuf = 0x30000000ULL;
    EXPECT_TRUE(DmaMapRange(*dev, kBuf, kPageSize, true).has_value());

    g_mock.pause_unmap.store(true, std::memory_order_release);
    ::duetos::core::Result<void> unmap_res{};
    std::thread unmapper([&]() { unmap_res = DmaUnmapRange(*dev, kBuf, kPageSize); });
    g_mock.unmap_gate.WaitUntilEntered();

    std::atomic<bool> detach_done{false};
    std::thread detacher(
        [&]()
        {
            DmaDeviceDetach(dev);
            detach_done.store(true, std::memory_order_release);
        });

    std::this_thread::sleep_for(std::chrono::milliseconds(15));
    EXPECT_FALSE(detach_done.load(std::memory_order_acquire));
    EXPECT_EQ(g_mock.detach_calls.load(std::memory_order_acquire), 0u);

    g_mock.unmap_gate.Release();
    unmapper.join();
    detacher.join();

    EXPECT_TRUE(unmap_res.has_value());
    EXPECT_EQ(g_mock.detach_calls.load(), 1u);
    EXPECT_EQ(g_mock.ops_after_detach.load(), 0u);
}

// 4. TSan stress: concurrent map + unmap + detach + reattach cycles.
void TestConcurrentMapUnmapDetachStress()
{
    DmaResetForHostTest();
    g_mock.Reset();
    DmaSetIommuOps(&kMockOps);

    for (u32 iter = 0u; iter < 60u; ++iter)
    {
        auto dev_r = DmaDeviceAttach(0u, 0u, 5u, 0u, "stress");
        EXPECT_TRUE(dev_r.has_value());
        if (!dev_r.has_value())
            return;
        DmaDevice* dev = dev_r.value();
        const PhysAddr base = 0x40000000ULL + static_cast<u64>(iter) * 0x10000ULL;

        std::thread t1(
            [&]()
            {
                for (u32 k = 0u; k < 4u; ++k)
                {
                    if (DmaMapRange(*dev, base + k * kPageSize, kPageSize, true).has_value())
                        (void)DmaUnmapRange(*dev, base + k * kPageSize, kPageSize);
                }
            });
        std::thread t2([&]() { DmaDeviceDetach(dev); });
        t1.join();
        t2.join();
    }
    EXPECT_EQ(g_mock.ops_after_detach.load(), 0u);
}

} // namespace

int main()
{
    TestDetachWaitsForInFlightMapAndRollsBack();
    TestDetachQuarantinesWhenInFlightMapRollbackFails();
    TestDetachWaitsForInFlightUnmap();
    TestConcurrentMapUnmapDetachStress();
    return ::duetos_host_test::finish_main("dp_dma_detach_race");
}

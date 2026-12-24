// test_win32_srw_and_xinput.cpp — hosted ASan+UBSan+TSan test for:
//   1. userland/libs/common/duet_srwlock.h (true multi-reader / single-writer
//      SRWLOCK + CONDITION_VARIABLE backed by WaitOnAddress/WakeByAddress*)
//   2. userland/libs/common/duet_xinput.h (XInputEnable mute latch +
//      XInputGetKeystroke VK_PAD_* edge detection, ring queue, XUSER_INDEX_ANY)

#include "host_test_helper.h"

#include "duet_srwlock.h"
#include "duet_xinput.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

namespace
{

// ---------------------------------------------------------------------------
// Hosted WaitOnAddress / WakeByAddressSingle / WakeByAddressAll oracle.
//
// Each distinct address gets its own mutex + condition_variable so
// WakeByAddressSingle strictly calls notify_one() (exposing any mixed-queue
// single-wake deadlock) and WakeByAddressAll calls notify_all(). Atomic loads
// under the per-address mutex keep the compare-and-park TSan-clean with zero
// lost wakeups.
// ---------------------------------------------------------------------------

class HostWaitTable
{
  public:
    struct Slot
    {
        std::mutex mu;
        std::condition_variable cv;
    };

    std::atomic<uint64_t> wait_calls{0};
    std::atomic<uint64_t> wake_single_calls{0};
    std::atomic<uint64_t> wake_all_calls{0};
    std::atomic<int> inject_spurious_remaining{0};

    DuetSrwOps Ops() { return DuetSrwOps{&WaitThunk, &WakeSingleThunk, &WakeAllThunk, this}; }

  private:
    std::mutex map_mu_;
    std::unordered_map<const void*, std::unique_ptr<Slot>> slots_;

    Slot* GetSlot(const void* addr)
    {
        std::lock_guard<std::mutex> g(map_mu_);
        auto it = slots_.find(addr);
        if (it != slots_.end())
            return it->second.get();
        auto slot = std::make_unique<Slot>();
        Slot* raw = slot.get();
        slots_.emplace(addr, std::move(slot));
        return raw;
    }

    static bool ValuesEqualAtomic(volatile void* addr, const void* cmp, size_t size)
    {
        switch (size)
        {
        case 1:
        {
            uint8_t expected = 0;
            std::memcpy(&expected, cmp, 1);
            auto* ptr = const_cast<uint8_t*>(reinterpret_cast<const volatile uint8_t*>(addr));
            return std::atomic_ref<uint8_t>(*ptr).load(std::memory_order_seq_cst) == expected;
        }
        case 2:
        {
            uint16_t expected = 0;
            std::memcpy(&expected, cmp, 2);
            auto* ptr = const_cast<uint16_t*>(reinterpret_cast<const volatile uint16_t*>(addr));
            return std::atomic_ref<uint16_t>(*ptr).load(std::memory_order_seq_cst) == expected;
        }
        case 4:
        {
            uint32_t expected = 0;
            std::memcpy(&expected, cmp, 4);
            auto* ptr = const_cast<uint32_t*>(reinterpret_cast<const volatile uint32_t*>(addr));
            return std::atomic_ref<uint32_t>(*ptr).load(std::memory_order_seq_cst) == expected;
        }
        case 8:
        {
            uint64_t expected = 0;
            std::memcpy(&expected, cmp, 8);
            auto* ptr = const_cast<uint64_t*>(reinterpret_cast<const volatile uint64_t*>(addr));
            return std::atomic_ref<uint64_t>(*ptr).load(std::memory_order_seq_cst) == expected;
        }
        default:
            return false;
        }
    }

    int Wait(volatile void* addr, const void* cmp, size_t size, uint32_t timeout_ms)
    {
        wait_calls.fetch_add(1, std::memory_order_relaxed);
        int rem = inject_spurious_remaining.load(std::memory_order_relaxed);
        while (rem > 0)
        {
            if (inject_spurious_remaining.compare_exchange_weak(rem, rem - 1, std::memory_order_relaxed))
                return 1; // Spurious wakeup allowed by Win32 WaitOnAddress
        }

        Slot* slot = GetSlot(const_cast<const void*>(addr));
        std::unique_lock<std::mutex> lk(slot->mu);
        if (!ValuesEqualAtomic(addr, cmp, size))
            return 1;
        if (timeout_ms == 0u)
            return 0;
        if (timeout_ms == DUET_SRW_INFINITE)
        {
            slot->cv.wait(lk);
            return 1;
        }
        const auto status = slot->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms));
        if (status == std::cv_status::timeout && ValuesEqualAtomic(addr, cmp, size))
            return 0;
        return 1;
    }

    void WakeSingle(void* addr)
    {
        wake_single_calls.fetch_add(1, std::memory_order_relaxed);
        Slot* slot = GetSlot(addr);
        std::lock_guard<std::mutex> lk(slot->mu);
        slot->cv.notify_one();
    }

    void WakeAll(void* addr)
    {
        wake_all_calls.fetch_add(1, std::memory_order_relaxed);
        Slot* slot = GetSlot(addr);
        std::lock_guard<std::mutex> lk(slot->mu);
        slot->cv.notify_all();
    }

    static int WaitThunk(volatile void* addr, const void* cmp, size_t size, uint32_t timeout_ms, void* ctx)
    {
        return static_cast<HostWaitTable*>(ctx)->Wait(addr, cmp, size, timeout_ms);
    }

    static void WakeSingleThunk(void* addr, void* ctx) { static_cast<HostWaitTable*>(ctx)->WakeSingle(addr); }

    static void WakeAllThunk(void* addr, void* ctx) { static_cast<HostWaitTable*>(ctx)->WakeAll(addr); }
};

// ---------------------------------------------------------------------------
// SRWLock + ConditionVariable tests
// ---------------------------------------------------------------------------

void TestSrwAbiAndFastPath()
{
    EXPECT_EQ(sizeof(DuetSrwLock), 8u);
    EXPECT_EQ(sizeof(DuetCondVar), 8u);

    HostWaitTable wt;
    const DuetSrwOps ops = wt.Ops();

    // Null safety.
    duet_srw_init(nullptr);
    EXPECT_EQ(duet_srw_try_acquire_exclusive(nullptr), 0);
    EXPECT_EQ(duet_srw_try_acquire_shared(nullptr), 0);
    duet_srw_acquire_exclusive(nullptr, &ops);
    duet_srw_release_exclusive(nullptr, &ops);
    duet_srw_acquire_shared(nullptr, &ops);
    duet_srw_release_shared(nullptr, &ops);
    duet_condvar_init(nullptr);
    duet_condvar_wake(nullptr, &ops);
    duet_condvar_wake_all(nullptr, &ops);
    EXPECT_EQ(duet_condvar_sleep_srw(nullptr, nullptr, 0, 0, &ops), 0);

    // Zero-initialized lock works immediately (SRWLOCK_INIT contract).
    DuetSrwLock lock{};
    EXPECT_EQ(lock.state, 0ULL);

    // Exclusive fast path.
    EXPECT_EQ(duet_srw_try_acquire_exclusive(&lock), 1);
    EXPECT_EQ(duet_srw_try_acquire_exclusive(&lock), 0);
    EXPECT_EQ(duet_srw_try_acquire_shared(&lock), 0);
    duet_srw_release_exclusive(&lock, &ops);
    EXPECT_EQ(lock.state, 0ULL);

    // Extra release on unlocked lock is a safe no-op (no underflow).
    duet_srw_release_exclusive(&lock, &ops);
    duet_srw_release_shared(&lock, &ops);
    EXPECT_EQ(lock.state, 0ULL);

    // Multi-shared fast path.
    EXPECT_EQ(duet_srw_try_acquire_shared(&lock), 1);
    EXPECT_EQ(duet_srw_try_acquire_shared(&lock), 1);
    EXPECT_EQ(duet_srw_try_acquire_shared(&lock), 1);
    EXPECT_EQ(duet_srw_try_acquire_exclusive(&lock), 0);
    EXPECT_EQ((lock.state & DUET_SRW_READER_MASK) >> DUET_SRW_READER_SHIFT, 3ULL);
    duet_srw_release_shared(&lock, &ops);
    duet_srw_release_shared(&lock, &ops);
    EXPECT_EQ(duet_srw_try_acquire_exclusive(&lock), 0);
    duet_srw_release_shared(&lock, &ops);
    EXPECT_EQ(lock.state, 0ULL);

    // Uncontended acquire/release must perform zero wait/wake syscalls.
    duet_srw_acquire_exclusive(&lock, &ops);
    duet_srw_release_exclusive(&lock, &ops);
    duet_srw_acquire_shared(&lock, &ops);
    duet_srw_release_shared(&lock, &ops);
    EXPECT_EQ(wt.wait_calls.load(), 0ULL);
    EXPECT_EQ(wt.wake_single_calls.load(), 0ULL);
    EXPECT_EQ(wt.wake_all_calls.load(), 0ULL);
}

void TestSrwConcurrentSharedReaders()
{
    HostWaitTable wt;
    const DuetSrwOps ops = wt.Ops();
    DuetSrwLock lock;
    duet_srw_init(&lock);

    constexpr int kReaders = 6;
    uint64_t shared_data = 0x123456789ABCDEF0ULL;
    std::atomic<int> inside{0};
    std::atomic<int> peak{0};
    std::atomic<int> passed_barrier{0};
    std::atomic<int> excl_try_failed{0};

    std::vector<std::thread> threads;
    threads.reserve(kReaders);
    for (int i = 0; i < kReaders; ++i)
    {
        threads.emplace_back(
            [&]()
            {
                duet_srw_acquire_shared(&lock, &ops);
                const int now = inside.fetch_add(1, std::memory_order_acq_rel) + 1;
                int prev_peak = peak.load(std::memory_order_relaxed);
                while (now > prev_peak && !peak.compare_exchange_weak(prev_peak, now, std::memory_order_relaxed))
                {
                }

                // Wait until ALL kReaders are simultaneously inside the shared lock.
                while (inside.load(std::memory_order_acquire) < kReaders)
                    std::this_thread::yield();

                EXPECT_EQ(shared_data, 0x123456789ABCDEF0ULL);
                if (duet_srw_try_acquire_exclusive(&lock) == 0)
                    excl_try_failed.fetch_add(1, std::memory_order_relaxed);

                passed_barrier.fetch_add(1, std::memory_order_acq_rel);
                while (passed_barrier.load(std::memory_order_acquire) < kReaders)
                    std::this_thread::yield();

                duet_srw_release_shared(&lock, &ops);
            });
    }

    for (auto& t : threads)
        t.join();

    EXPECT_EQ(peak.load(), kReaders);
    EXPECT_EQ(excl_try_failed.load(), kReaders);
    EXPECT_EQ(lock.state, 0ULL);
}

void TestSrwExclusiveMutualExclusion()
{
    HostWaitTable wt;
    const DuetSrwOps ops = wt.Ops();
    DuetSrwLock lock{};

    constexpr int kWriters = 4;
    constexpr int kIters = 500;
    std::atomic<int> active_writers{0};
    uint64_t counter_a = 0;
    uint64_t counter_b = 0;

    std::vector<std::thread> threads;
    threads.reserve(kWriters);
    for (int w = 0; w < kWriters; ++w)
    {
        threads.emplace_back(
            [&]()
            {
                for (int i = 0; i < kIters; ++i)
                {
                    duet_srw_acquire_exclusive(&lock, &ops);
                    EXPECT_EQ(active_writers.fetch_add(1, std::memory_order_acq_rel), 0);
                    const uint64_t a = counter_a + 1;
                    if ((i & 15) == 0)
                        std::this_thread::yield();
                    counter_a = a;
                    counter_b += 2;
                    EXPECT_EQ(counter_b, counter_a * 2);
                    EXPECT_EQ(active_writers.fetch_sub(1, std::memory_order_acq_rel), 1);
                    duet_srw_release_exclusive(&lock, &ops);
                }
            });
    }

    for (auto& t : threads)
        t.join();

    EXPECT_EQ(counter_a, static_cast<uint64_t>(kWriters * kIters));
    EXPECT_EQ(counter_b, static_cast<uint64_t>(kWriters * kIters * 2));
    EXPECT_EQ(lock.state, 0ULL);
}

void TestSrwMixedReadersAndWritersStress()
{
    HostWaitTable wt;
    const DuetSrwOps ops = wt.Ops();
    DuetSrwLock lock{};

    constexpr int kReaders = 4;
    constexpr int kWriters = 3;
    constexpr int kWriterIters = 300;
    constexpr int kReaderIters = 500;

    struct ProtectedPayload
    {
        uint64_t seq = 0;
        uint64_t checksum = 0x5A5A5A5A5A5A5A5AULL;
    } payload;

    std::atomic<int> active_readers{0};
    std::atomic<int> active_writers{0};

    std::vector<std::thread> threads;
    threads.reserve(kReaders + kWriters);

    for (int w = 0; w < kWriters; ++w)
    {
        threads.emplace_back(
            [&]()
            {
                for (int i = 0; i < kWriterIters; ++i)
                {
                    duet_srw_acquire_exclusive(&lock, &ops);
                    EXPECT_EQ(active_writers.fetch_add(1, std::memory_order_acq_rel), 0);
                    EXPECT_EQ(active_readers.load(std::memory_order_acquire), 0);

                    const uint64_t next_seq = payload.seq + 1u;
                    payload.seq = next_seq;
                    payload.checksum = (next_seq * 1337ULL) ^ 0x5A5A5A5A5A5A5A5AULL;

                    EXPECT_EQ(active_writers.fetch_sub(1, std::memory_order_acq_rel), 1);
                    duet_srw_release_exclusive(&lock, &ops);
                    if ((i & 7) == 0)
                        std::this_thread::yield();
                }
            });
    }

    for (int r = 0; r < kReaders; ++r)
    {
        threads.emplace_back(
            [&]()
            {
                for (int i = 0; i < kReaderIters; ++i)
                {
                    duet_srw_acquire_shared(&lock, &ops);
                    active_readers.fetch_add(1, std::memory_order_acq_rel);
                    EXPECT_EQ(active_writers.load(std::memory_order_acquire), 0);

                    const uint64_t s = payload.seq;
                    const uint64_t c = payload.checksum;
                    EXPECT_EQ(c, (s * 1337ULL) ^ 0x5A5A5A5A5A5A5A5AULL);

                    active_readers.fetch_sub(1, std::memory_order_acq_rel);
                    duet_srw_release_shared(&lock, &ops);
                    if ((i & 7) == 0)
                        std::this_thread::yield();
                }
            });
    }

    for (auto& t : threads)
        t.join();

    EXPECT_EQ(payload.seq, static_cast<uint64_t>(kWriters * kWriterIters));
    EXPECT_EQ(lock.state, 0ULL);
}

void TestSrwWriterFairnessNoStarvation()
{
    HostWaitTable wt;
    const DuetSrwOps ops = wt.Ops();
    DuetSrwLock lock{};

    // Hold shared lock on main thread so a waiting writer parks.
    duet_srw_acquire_shared(&lock, &ops);

    std::mutex order_mu;
    std::vector<int> order;
    constexpr int kWriterEnter = 1;
    constexpr int kWriterExit = 2;
    constexpr int kReader2Enter = 3;

    std::thread writer(
        [&]()
        {
            duet_srw_acquire_exclusive(&lock, &ops);
            {
                std::lock_guard<std::mutex> g(order_mu);
                order.push_back(kWriterEnter);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
            {
                std::lock_guard<std::mutex> g(order_mu);
                order.push_back(kWriterExit);
            }
            duet_srw_release_exclusive(&lock, &ops);
        });

    // Wait until writer has registered WRITER_WAITERS > 0.
    while ((std::atomic_ref<uint64_t>(lock.state).load(std::memory_order_acquire) & DUET_SRW_WWAIT_MASK) == 0ULL)
        std::this_thread::yield();

    // New shared try-acquire MUST fail while a writer is waiting (no starvation).
    EXPECT_EQ(duet_srw_try_acquire_shared(&lock), 0);

    // New blocking shared reader MUST park in READER_WAITERS behind the writer.
    std::thread reader2(
        [&]()
        {
            duet_srw_acquire_shared(&lock, &ops);
            {
                std::lock_guard<std::mutex> g(order_mu);
                order.push_back(kReader2Enter);
            }
            duet_srw_release_shared(&lock, &ops);
        });

    while ((std::atomic_ref<uint64_t>(lock.state).load(std::memory_order_acquire) & DUET_SRW_RWAIT_MASK) == 0ULL)
        std::this_thread::yield();

    // Both WRITER_WAITERS and READER_WAITERS are non-zero on the same address;
    // releasing reader 1 must wake the writer first without mixed-queue deadlock.
    duet_srw_release_shared(&lock, &ops);

    writer.join();
    reader2.join();

    EXPECT_EQ(order.size(), 3u);
    if (order.size() == 3u)
    {
        EXPECT_EQ(order[0], kWriterEnter);
        EXPECT_EQ(order[1], kWriterExit);
        EXPECT_EQ(order[2], kReader2Enter);
    }
    EXPECT_EQ(lock.state, 0ULL);
    EXPECT_TRUE(wt.wake_all_calls.load() >= 1ULL);
}

void TestSrwSpuriousWakeupResilience()
{
    HostWaitTable wt;
    wt.inject_spurious_remaining.store(4, std::memory_order_relaxed);
    const DuetSrwOps ops = wt.Ops();
    DuetSrwLock lock{};

    duet_srw_acquire_exclusive(&lock, &ops);

    std::atomic<int> writer_done{0};
    std::atomic<int> reader_done{0};

    std::thread w(
        [&]()
        {
            duet_srw_acquire_exclusive(&lock, &ops);
            writer_done.store(1, std::memory_order_release);
            duet_srw_release_exclusive(&lock, &ops);
        });
    std::thread r(
        [&]()
        {
            duet_srw_acquire_shared(&lock, &ops);
            reader_done.store(1, std::memory_order_release);
            duet_srw_release_shared(&lock, &ops);
        });

    while ((std::atomic_ref<uint64_t>(lock.state).load(std::memory_order_acquire) & DUET_SRW_WWAIT_MASK) == 0ULL ||
           (std::atomic_ref<uint64_t>(lock.state).load(std::memory_order_acquire) & DUET_SRW_RWAIT_MASK) == 0ULL)
    {
        std::this_thread::yield();
    }

    duet_srw_release_exclusive(&lock, &ops);
    w.join();
    r.join();

    EXPECT_EQ(writer_done.load(), 1);
    EXPECT_EQ(reader_done.load(), 1);
    EXPECT_EQ(lock.state, 0ULL);
}

void TestCondVarSrwExclusiveAndShared()
{
    HostWaitTable wt;
    const DuetSrwOps ops = wt.Ops();

    // 1. Exclusive mode producer/consumer.
    {
        DuetSrwLock lock{};
        DuetCondVar cv{};
        duet_condvar_init(&cv);

        int jobs = 0;
        int consumed = 0;
        std::atomic<int> waiters_ready{0};

        auto consumer = [&]()
        {
            duet_srw_acquire_exclusive(&lock, &ops);
            waiters_ready.fetch_add(1, std::memory_order_acq_rel);
            while (jobs == 0)
            {
                EXPECT_EQ(duet_condvar_sleep_srw(&cv, &lock, DUET_SRW_INFINITE, 0u, &ops), 1);
            }
            jobs -= 1;
            consumed += 1;
            duet_srw_release_exclusive(&lock, &ops);
        };

        std::thread c1(consumer);
        std::thread c2(consumer);

        while (waiters_ready.load(std::memory_order_acquire) < 2)
            std::this_thread::yield();

        duet_srw_acquire_exclusive(&lock, &ops);
        jobs = 2;
        duet_srw_release_exclusive(&lock, &ops);
        duet_condvar_wake(&cv, &ops);
        duet_condvar_wake(&cv, &ops);

        c1.join();
        c2.join();

        EXPECT_EQ(jobs, 0);
        EXPECT_EQ(consumed, 2);
        EXPECT_EQ(lock.state, 0ULL);
    }

    // 2. Shared mode (CONDITION_VARIABLE_LOCKMODE_SHARED): 4 readers wake and
    //    concurrently hold the SRWLock in shared mode.
    {
        DuetSrwLock lock{};
        DuetCondVar cv{};
        duet_condvar_init(&cv);

        constexpr int kReaders = 4;
        int phase = 0;
        uint64_t shared_payload = 0;
        std::atomic<int> entered_lock{0};
        std::atomic<int> concurrent_after_wake{0};
        std::atomic<int> passed_overlap{0};

        std::vector<std::thread> readers;
        readers.reserve(kReaders);
        for (int i = 0; i < kReaders; ++i)
        {
            readers.emplace_back(
                [&]()
                {
                    duet_srw_acquire_shared(&lock, &ops);
                    entered_lock.fetch_add(1, std::memory_order_acq_rel);
                    while (phase == 0)
                    {
                        EXPECT_EQ(
                            duet_condvar_sleep_srw(&cv, &lock, DUET_SRW_INFINITE, DUET_CONDVAR_LOCKMODE_SHARED, &ops),
                            1);
                    }

                    // All kReaders must concurrently re-acquire shared mode.
                    concurrent_after_wake.fetch_add(1, std::memory_order_acq_rel);
                    while (concurrent_after_wake.load(std::memory_order_acquire) < kReaders)
                        std::this_thread::yield();

                    EXPECT_EQ(shared_payload, 0xDEADBEEFCAFEBABEULL);
                    EXPECT_EQ(duet_srw_try_acquire_exclusive(&lock), 0);

                    passed_overlap.fetch_add(1, std::memory_order_acq_rel);
                    while (passed_overlap.load(std::memory_order_acquire) < kReaders)
                        std::this_thread::yield();

                    duet_srw_release_shared(&lock, &ops);
                });
        }

        while (entered_lock.load(std::memory_order_acquire) < kReaders)
            std::this_thread::yield();

        // Exclusive acquire waits until all 4 readers have released shared inside CV sleep.
        duet_srw_acquire_exclusive(&lock, &ops);
        shared_payload = 0xDEADBEEFCAFEBABEULL;
        phase = 1;
        duet_srw_release_exclusive(&lock, &ops);
        duet_condvar_wake_all(&cv, &ops);

        for (auto& t : readers)
            t.join();

        EXPECT_EQ(passed_overlap.load(), kReaders);
        EXPECT_EQ(lock.state, 0ULL);
    }

    // 3. Timeout re-acquires the lock in the exact requested mode.
    {
        DuetSrwLock lock{};
        DuetCondVar cv{};
        duet_condvar_init(&cv);

        duet_srw_acquire_shared(&lock, &ops);
        EXPECT_EQ(duet_condvar_sleep_srw(&cv, &lock, 10u, DUET_CONDVAR_LOCKMODE_SHARED, &ops), 0);
        EXPECT_EQ((lock.state & DUET_SRW_READER_MASK) >> DUET_SRW_READER_SHIFT, 1ULL);
        EXPECT_EQ(duet_srw_try_acquire_exclusive(&lock), 0);
        duet_srw_release_shared(&lock, &ops);
        EXPECT_EQ(lock.state, 0ULL);

        duet_srw_acquire_exclusive(&lock, &ops);
        EXPECT_EQ(duet_condvar_sleep_srw(&cv, &lock, 10u, 0u, &ops), 0);
        EXPECT_EQ(lock.state & DUET_SRW_EXCLUSIVE_BIT, DUET_SRW_EXCLUSIVE_BIT);
        EXPECT_EQ(duet_srw_try_acquire_shared(&lock), 0);
        duet_srw_release_exclusive(&lock, &ops);
        EXPECT_EQ(lock.state, 0ULL);
    }
}

// ---------------------------------------------------------------------------
// XInput 1.4 tests (XInputEnable + XInputGetKeystroke)
// ---------------------------------------------------------------------------

struct FakePadBank
{
    DuetGamepadWire slots[DUET_XINPUT_MAX_SLOTS]{};

    static int Query(uint32_t user_index, DuetGamepadWire* out, void* ctx)
    {
        auto* bank = static_cast<FakePadBank*>(ctx);
        if (user_index >= DUET_XINPUT_MAX_SLOTS)
            return 0;
        *out = bank->slots[user_index];
        return out->connected != 0u ? 1 : 0;
    }
};

void TestXInputEnableMuteLatch()
{
    // Zero-initialized context defaults to enabled (matches BSS /noentry DLL).
    DuetXInputContext ctx{};
    EXPECT_EQ(duet_xinput_is_enabled(&ctx), 1);

    DuetGamepadWire wire{};
    wire.connected = 1u;
    wire.connected_mask = 1u;
    wire.packet_number = 42u;
    wire.buttons = DUET_XINPUT_GAMEPAD_A | DUET_XINPUT_GAMEPAD_START;
    wire.left_trigger = 180u;
    wire.right_trigger = 90u;
    wire.thumb_lx = -25000;
    wire.thumb_ly = 30000;
    wire.thumb_rx = 15000;
    wire.thumb_ry = -12000;

    // Live state while enabled.
    DuetXInputState st{};
    EXPECT_EQ(duet_xinput_get_state(&ctx, &wire, &st), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(st.dwPacketNumber, 42u);
    EXPECT_EQ(st.Gamepad.wButtons, static_cast<uint16_t>(DUET_XINPUT_GAMEPAD_A | DUET_XINPUT_GAMEPAD_START));
    EXPECT_EQ(static_cast<unsigned>(st.Gamepad.bLeftTrigger), 180u);
    EXPECT_EQ(static_cast<unsigned>(st.Gamepad.bRightTrigger), 90u);
    EXPECT_EQ(static_cast<int>(st.Gamepad.sThumbLX), -25000);
    EXPECT_EQ(static_cast<int>(st.Gamepad.sThumbLY), 30000);

    // Muted via XInputEnable(FALSE): ERROR_SUCCESS + preserved packet_number + zeroed Gamepad.
    duet_xinput_enable(&ctx, 0);
    EXPECT_EQ(duet_xinput_is_enabled(&ctx), 0);
    std::memset(&st, 0xCC, sizeof(st));
    EXPECT_EQ(duet_xinput_get_state(&ctx, &wire, &st), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(st.dwPacketNumber, 42u);
    EXPECT_EQ(st.Gamepad.wButtons, 0u);
    EXPECT_EQ(static_cast<unsigned>(st.Gamepad.bLeftTrigger), 0u);
    EXPECT_EQ(static_cast<unsigned>(st.Gamepad.bRightTrigger), 0u);
    EXPECT_EQ(static_cast<int>(st.Gamepad.sThumbLX), 0);
    EXPECT_EQ(static_cast<int>(st.Gamepad.sThumbLY), 0);
    EXPECT_EQ(static_cast<int>(st.Gamepad.sThumbRX), 0);
    EXPECT_EQ(static_cast<int>(st.Gamepad.sThumbRY), 0);

    // Disconnected slot while muted still reports ERROR_DEVICE_NOT_CONNECTED.
    DuetGamepadWire disc{};
    EXPECT_EQ(duet_xinput_get_state(&ctx, &disc, &st), DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    EXPECT_EQ(st.dwPacketNumber, 0u);

    // Re-enabled via XInputEnable(TRUE): live inputs return immediately.
    duet_xinput_enable(&ctx, 1);
    EXPECT_EQ(duet_xinput_is_enabled(&ctx), 1);
    wire.packet_number = 43u;
    EXPECT_EQ(duet_xinput_get_state(&ctx, &wire, &st), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(st.dwPacketNumber, 43u);
    EXPECT_EQ(st.Gamepad.wButtons, static_cast<uint16_t>(DUET_XINPUT_GAMEPAD_A | DUET_XINPUT_GAMEPAD_START));
    EXPECT_EQ(static_cast<int>(st.Gamepad.sThumbLX), -25000);
}

void TestXInputKeystrokeButtonsTriggersAndSticks()
{
    EXPECT_EQ(sizeof(DuetXInputKeystroke), 8u);

    DuetXInputContext ctx{};
    FakePadBank bank{};
    bank.slots[0].connected = 1u;

    DuetXInputKeystroke ks{};

    // Idle connected pad -> ERROR_EMPTY.
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    // Press multiple buttons simultaneously: verify canonical VK_PAD_* values.
    bank.slots[0].buttons = DUET_XINPUT_GAMEPAD_A | DUET_XINPUT_GAMEPAD_RIGHT_SHOULDER |
                            DUET_XINPUT_GAMEPAD_LEFT_SHOULDER | DUET_XINPUT_GAMEPAD_START;

    const uint16_t expected_vks[4] = {
        DUET_VK_PAD_A,
        DUET_VK_PAD_RSHOULDER,
        DUET_VK_PAD_LSHOULDER,
        DUET_VK_PAD_START,
    };
    for (int i = 0; i < 4; ++i)
    {
        EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u),
                  DUET_XINPUT_ERROR_SUCCESS);
        EXPECT_EQ(ks.VirtualKey, expected_vks[i]);
        EXPECT_EQ(ks.Unicode, 0u);
        EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));
        EXPECT_EQ(static_cast<unsigned>(ks.UserIndex), 0u);
        EXPECT_EQ(static_cast<unsigned>(ks.HidCode), 0u);
    }
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    // Release A and Left Shoulder only.
    bank.slots[0].buttons = DUET_XINPUT_GAMEPAD_RIGHT_SHOULDER | DUET_XINPUT_GAMEPAD_START;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_A));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));

    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LSHOULDER));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));

    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    // Clear remaining buttons.
    bank.slots[0].buttons = 0u;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_RSHOULDER));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_START));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    // Trigger threshold checks (<= 30 stays neutral; >= 31 fires KEYDOWN).
    bank.slots[0].left_trigger = 30u;
    bank.slots[0].right_trigger = 30u;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    bank.slots[0].left_trigger = 31u;
    bank.slots[0].right_trigger = 255u;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTRIGGER));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_RTRIGGER));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));

    bank.slots[0].left_trigger = 0u;
    bank.slots[0].right_trigger = 0u;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTRIGGER));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_RTRIGGER));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));

    // Thumbstick deadzones, octant roll (KEYUP before KEYDOWN), and INT16_MIN (-32768) UB safety.
    bank.slots[0].thumb_lx = DUET_XINPUT_LEFT_THUMB_DEADZONE;
    bank.slots[0].thumb_ly = -DUET_XINPUT_LEFT_THUMB_DEADZONE;
    bank.slots[0].thumb_rx = DUET_XINPUT_RIGHT_THUMB_DEADZONE;
    bank.slots[0].thumb_ry = -DUET_XINPUT_RIGHT_THUMB_DEADZONE;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    // Left stick Up -> UpRight -> DownLeft (INT16_MIN) -> Neutral.
    bank.slots[0].thumb_lx = 0;
    bank.slots[0].thumb_ly = DUET_XINPUT_LEFT_THUMB_DEADZONE + 1;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTHUMB_UP));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));

    bank.slots[0].thumb_lx = 20000;
    bank.slots[0].thumb_ly = 20000;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTHUMB_UP));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTHUMB_UPRIGHT));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));

    bank.slots[0].thumb_lx = -32768;
    bank.slots[0].thumb_ly = -32768;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTHUMB_UPRIGHT));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTHUMB_DOWNLEFT));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));

    // Right stick DownRight, then both neutral.
    bank.slots[0].thumb_lx = 0;
    bank.slots[0].thumb_ly = 0;
    bank.slots[0].thumb_rx = DUET_XINPUT_RIGHT_THUMB_DEADZONE + 1;
    bank.slots[0].thumb_ry = -(DUET_XINPUT_RIGHT_THUMB_DEADZONE + 1);
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_LTHUMB_DOWNLEFT));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_RTHUMB_DOWNRIGHT));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));

    bank.slots[0].thumb_rx = 0;
    bank.slots[0].thumb_ry = 0;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_RTHUMB_DOWNRIGHT));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    // Muting while a button is held cleanly emits KEYUP and blocks new KEYDOWNs.
    bank.slots[0].buttons = DUET_XINPUT_GAMEPAD_B;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_B));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));

    duet_xinput_enable(&ctx, 0);
    bank.slots[0].buttons = DUET_XINPUT_GAMEPAD_B | DUET_XINPUT_GAMEPAD_X;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_B));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);

    bank.slots[0].buttons = 0u;
    duet_xinput_enable(&ctx, 1);
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);
}

// A held button repeats, as a held key does: after a delay, then at an interval.
void TestXInputKeystrokeRepeat()
{
    DuetXInputContext ctx{};
    FakePadBank bank{};
    bank.slots[0].connected = 1u;
    DuetXInputKeystroke ks{};
    const auto poll = [&](uint32_t now)
    {
        ks = DuetXInputKeystroke{};
        return duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, now);
    };
    constexpr uint16_t kRepeat = DUET_XINPUT_KEYSTROKE_KEYDOWN | DUET_XINPUT_KEYSTROKE_REPEAT;

    // Close to the 32-bit wrap of the clock, which happens after 49 days.
    const uint32_t t0 = 0xFFFFFF00u;
    bank.slots[0].buttons = DUET_XINPUT_GAMEPAD_DPAD_DOWN;
    EXPECT_EQ(poll(t0), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));
    EXPECT_EQ(poll(t0 + 10u), DUET_XINPUT_ERROR_EMPTY);
    EXPECT_EQ(poll(t0 + 1000u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_DPAD_DOWN));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(0x0005u));
    // One repeat, not all those missed while the program did not ask.
    EXPECT_EQ(poll(t0 + 1000u), DUET_XINPUT_ERROR_EMPTY);
    EXPECT_EQ(poll(t0 + 1500u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.Flags, kRepeat);

    // The button pressed last is the one that repeats.
    bank.slots[0].buttons = DUET_XINPUT_GAMEPAD_DPAD_DOWN | DUET_XINPUT_GAMEPAD_A;
    EXPECT_EQ(poll(t0 + 1510u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_A));
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));
    EXPECT_EQ(poll(t0 + 1520u), DUET_XINPUT_ERROR_EMPTY);
    EXPECT_EQ(poll(t0 + 3000u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_A));
    EXPECT_EQ(ks.Flags, kRepeat);

    // Letting it go ends the repeat.
    bank.slots[0].buttons = 0u;
    EXPECT_EQ(poll(t0 + 3010u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(poll(t0 + 3010u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(poll(t0 + 9000u), DUET_XINPUT_ERROR_EMPTY);

    // So does XInputEnable(FALSE), even with the button still down, and unplugging the pad.
    bank.slots[0].buttons = DUET_XINPUT_GAMEPAD_B;
    EXPECT_EQ(poll(t0 + 9010u), DUET_XINPUT_ERROR_SUCCESS);
    duet_xinput_enable(&ctx, 0);
    EXPECT_EQ(poll(t0 + 12000u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYUP));
    EXPECT_EQ(poll(t0 + 20000u), DUET_XINPUT_ERROR_EMPTY);
    duet_xinput_enable(&ctx, 1);
    EXPECT_EQ(poll(t0 + 20010u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));
    bank.slots[0].connected = 0u;
    EXPECT_EQ(poll(t0 + 30000u), DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    bank.slots[0].connected = 1u;
    EXPECT_EQ(poll(t0 + 30010u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(ks.Flags, static_cast<uint16_t>(DUET_XINPUT_KEYSTROKE_KEYDOWN));
}

void TestXInputKeystrokeAnySlotAndInvalidArgs()
{
    DuetXInputContext ctx{};
    FakePadBank bank{};
    DuetXInputKeystroke ks{};

    // Invalid parameters.
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, nullptr, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_BAD_ARGUMENTS);
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 4u, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_BAD_ARGUMENTS);
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0xFEu, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_BAD_ARGUMENTS);
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0x100u, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_BAD_ARGUMENTS);
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0xFFFFFFFFu, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_BAD_ARGUMENTS);

    // All slots disconnected -> XUSER_INDEX_ANY returns ERROR_DEVICE_NOT_CONNECTED.
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, DUET_XUSER_INDEX_ANY, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);

    // Connect slots 1 and 3.
    bank.slots[1].connected = 1u;
    bank.slots[3].connected = 1u;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, DUET_XUSER_INDEX_ANY, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_EMPTY);

    // Slot 1 queues 2 events, slot 3 queues 1 event -> round-robin ensures slot 3 is not starved.
    bank.slots[1].buttons = DUET_XINPUT_GAMEPAD_A | DUET_XINPUT_GAMEPAD_B;
    bank.slots[3].buttons = DUET_XINPUT_GAMEPAD_Y;

    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, DUET_XUSER_INDEX_ANY, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(static_cast<unsigned>(ks.UserIndex), 1u);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_A));

    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, DUET_XUSER_INDEX_ANY, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(static_cast<unsigned>(ks.UserIndex), 3u);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_Y));

    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, DUET_XUSER_INDEX_ANY, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(static_cast<unsigned>(ks.UserIndex), 1u);
    EXPECT_EQ(ks.VirtualKey, static_cast<uint16_t>(DUET_VK_PAD_B));

    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, DUET_XUSER_INDEX_ANY, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_EMPTY);
}

void TestXInputKeystrokeRingOverflowAndDisconnect()
{
    DuetXInputContext ctx{};
    FakePadBank bank{};
    bank.slots[0].connected = 1u;

    // Enqueue 40 events directly into slot 0's ring without popping to exercise
    // drop-oldest ring wraparound (capacity = 32 -> 8 overflow drops).
    // Each call to duet_xinput_get_keystroke pops 1, so queue batches of 10 buttons
    // across 5 polls: 5 * 10 = 50 pushed, 5 popped = 45 net -> saturates cap (32).
    const uint16_t kTenButtons = DUET_XINPUT_GAMEPAD_A | DUET_XINPUT_GAMEPAD_B | DUET_XINPUT_GAMEPAD_X |
                                 DUET_XINPUT_GAMEPAD_Y | DUET_XINPUT_GAMEPAD_DPAD_UP | DUET_XINPUT_GAMEPAD_DPAD_DOWN |
                                 DUET_XINPUT_GAMEPAD_DPAD_LEFT | DUET_XINPUT_GAMEPAD_DPAD_RIGHT |
                                 DUET_XINPUT_GAMEPAD_START | DUET_XINPUT_GAMEPAD_BACK;

    DuetXInputKeystroke ks{};
    for (int round = 0; round < 5; ++round)
    {
        bank.slots[0].buttons = (round % 2 == 0) ? kTenButtons : 0u;
        EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u),
                  DUET_XINPUT_ERROR_SUCCESS);
    }

    EXPECT_EQ(static_cast<unsigned>(ctx.slots[0].count), DUET_XINPUT_KEYSTROKE_QUEUE_CAP - 1u);
    EXPECT_TRUE(ctx.slots[0].overflow_drops > 0u);

    // Drain remaining queued events: must yield exact count then ERROR_EMPTY.
    uint32_t drained = 0;
    while (duet_xinput_get_keystroke(&ctx, 0u, 0u, &ks, &FakePadBank::Query, &bank, 0u) == DUET_XINPUT_ERROR_SUCCESS)
    {
        EXPECT_EQ(static_cast<unsigned>(ks.UserIndex), 0u);
        EXPECT_TRUE(ks.Flags == DUET_XINPUT_KEYSTROKE_KEYDOWN || ks.Flags == DUET_XINPUT_KEYSTROKE_KEYUP);
        ++drained;
    }
    EXPECT_EQ(drained, DUET_XINPUT_KEYSTROKE_QUEUE_CAP - 1u);
    EXPECT_EQ(static_cast<unsigned>(ctx.slots[0].count), 0u);

    // Disconnect must flush pending queued keystrokes and clear prev_mask.
    bank.slots[2].connected = 1u;
    bank.slots[2].buttons = DUET_XINPUT_GAMEPAD_A | DUET_XINPUT_GAMEPAD_B | DUET_XINPUT_GAMEPAD_X;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 2u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_SUCCESS);
    EXPECT_EQ(static_cast<unsigned>(ctx.slots[2].count), 2u);

    // Now disconnect slot 2: must return ERROR_DEVICE_NOT_CONNECTED and drop stale events.
    bank.slots[2].connected = 0u;
    bank.slots[2].buttons = 0u;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 2u, 0u, &ks, &FakePadBank::Query, &bank, 0u),
              DUET_XINPUT_ERROR_DEVICE_NOT_CONNECTED);
    EXPECT_EQ(static_cast<unsigned>(ctx.slots[2].count), 0u);

    // Reconnect slot 2 idle: must report ERROR_EMPTY (no leaked events from prior session).
    bank.slots[2].connected = 1u;
    EXPECT_EQ(duet_xinput_get_keystroke(&ctx, 2u, 0u, &ks, &FakePadBank::Query, &bank, 0u), DUET_XINPUT_ERROR_EMPTY);
}

void TestXInputConcurrentEnableAndPoll()
{
    DuetXInputContext ctx{};
    std::atomic<uint16_t> shared_buttons{0};
    std::atomic<bool> stop{false};

    auto query_atomic = [](uint32_t user_index, DuetGamepadWire* out, void* p) -> int
    {
        if (user_index != 0u)
            return 0;
        out->connected = 1u;
        out->connected_mask = 1u;
        out->packet_number = 7u;
        out->buttons = static_cast<std::atomic<uint16_t>*>(p)->load(std::memory_order_relaxed);
        return 1;
    };

    std::thread toggler(
        [&]()
        {
            for (int i = 0; i < 400; ++i)
            {
                duet_xinput_enable(&ctx, (i & 1) == 0 ? 1 : 0);
                shared_buttons.store((i & 2) ? DUET_XINPUT_GAMEPAD_A : 0u, std::memory_order_relaxed);
                if ((i & 15) == 0)
                    std::this_thread::yield();
            }
            stop.store(true, std::memory_order_release);
        });

    std::thread state_poller(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                DuetGamepadWire w{};
                query_atomic(0u, &w, &shared_buttons);
                DuetXInputState st{};
                EXPECT_EQ(duet_xinput_get_state(&ctx, &w, &st), DUET_XINPUT_ERROR_SUCCESS);
                EXPECT_EQ(st.dwPacketNumber, 7u);
            }
        });

    std::thread ks_poller(
        [&]()
        {
            while (!stop.load(std::memory_order_acquire))
            {
                DuetXInputKeystroke ks{};
                const uint32_t rc =
                    duet_xinput_get_keystroke(&ctx, DUET_XUSER_INDEX_ANY, 0u, &ks, query_atomic, &shared_buttons, 0u);
                EXPECT_TRUE(rc == DUET_XINPUT_ERROR_SUCCESS || rc == DUET_XINPUT_ERROR_EMPTY);
            }
        });

    toggler.join();
    state_poller.join();
    ks_poller.join();
}

} // namespace

int main()
{
    TestSrwAbiAndFastPath();
    TestSrwConcurrentSharedReaders();
    TestSrwExclusiveMutualExclusion();
    TestSrwMixedReadersAndWritersStress();
    TestSrwWriterFairnessNoStarvation();
    TestSrwSpuriousWakeupResilience();
    TestCondVarSrwExclusiveAndShared();

    TestXInputEnableMuteLatch();
    TestXInputKeystrokeButtonsTriggersAndSticks();
    TestXInputKeystrokeRepeat();
    TestXInputKeystrokeAnySlotAndInvalidArgs();
    TestXInputKeystrokeRingOverflowAndDisconnect();
    TestXInputConcurrentEnableAndPoll();

    return duetos_host_test::finish_main("win32_srw_and_xinput");
}

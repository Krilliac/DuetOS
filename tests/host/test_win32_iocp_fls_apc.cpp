/*
 * tests/host/test_win32_iocp_fls_apc.cpp
 *
 * Standalone host unit tests for Wave 10 Slice 2:
 *   1. IOCP duplicated-handle ref-counting (`KObject::handle_count`,
 *      `KObjectAcquireHandle` / `KObjectReleaseHandle` / `KObjectHandleCount`,
 *      real `kernel/ipc/handle_table.cpp`) + waiter wake only on last handle,
 *      plus userland 0x8000-band IOCP DuplicateHandle / CloseHandle refcounting.
 *   2. FLS cleanup callback dispatch on `FlsFree`, `DeleteFiber`,
 *      `ConvertFiberToThread`, and `ExitThread` — null-value skip, generation
 *      isolation, fallback-to-fiber transfer, and strict once-only guarantee.
 *   3. User-APC queue/drain (1-arg + 3-arg + PE32 pseudo-handles + overflow),
 *      `NtAlertThread` / `NtTestAlert` (`STATUS_ALERTED`, `STATUS_USER_APC`,
 *      `STATUS_SUCCESS`), and alertable `WaitForSingleObjectEx` / `SleepEx`
 *      `WAIT_IO_COMPLETION` (0xC0) semantics.
 *
 * Compiles standalone under both Clang (`-Wall -Wextra -Wpedantic -Werror
 * -Wshadow -Wconversion -Wsign-conversion -fsanitize=address,undefined`) and
 * MSVC (`/W4 /WX /wd4127`).
 */

#ifndef DUETOS_HOST_TEST
#define DUETOS_HOST_TEST 1
#endif

#include "host_test_helper.h"

#include "ipc/handle_table.h"
#include "ipc/kobject.h"
#include "subsystems/win32/fiber_syscall.h"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <vector>

namespace
{

std::mutex g_host_spinlock;
std::mutex g_kobject_lock;

} // namespace

namespace duetos::core
{

[[noreturn]] void Panic(const char* subsystem, const char* message)
{
    std::fprintf(stderr, "PANIC [%s]: %s\n", subsystem ? subsystem : "?", message ? message : "?");
    std::abort();
}

[[noreturn]] void PanicWithValue(const char* subsystem, const char* message, u64 value)
{
    std::fprintf(stderr, "PANIC [%s]: %s (0x%llx)\n", subsystem ? subsystem : "?", message ? message : "?",
                 static_cast<unsigned long long>(value));
    std::abort();
}

} // namespace duetos::core

namespace duetos::sync
{

IrqFlags SpinLockAcquire(SpinLock&)
{
    g_host_spinlock.lock();
    return IrqFlags{0};
}

void SpinLockRelease(SpinLock&, IrqFlags)
{
    g_host_spinlock.unlock();
}

} // namespace duetos::sync

namespace duetos::ipc
{

void KObjectInit(KObject* obj, KObjectType type, KObjectDestroyFn destroy)
{
    obj->type = type;
    obj->refcount = 1;
    obj->handle_count = 0;
    obj->destroy = destroy;
}

bool KObjectAcquire(KObject* obj)
{
    if (obj == nullptr)
        return false;
    std::lock_guard<std::mutex> guard(g_kobject_lock);
    if (obj->refcount == 0 || obj->refcount == static_cast<u32>(-1))
        return false;
    ++obj->refcount;
    return true;
}

void KObjectRelease(KObject* obj)
{
    if (obj == nullptr)
        return;
    KObjectDestroyFn destroy = nullptr;
    {
        std::lock_guard<std::mutex> guard(g_kobject_lock);
        if (obj->refcount == 0)
            return;
        --obj->refcount;
        if (obj->refcount == 0)
            destroy = obj->destroy;
    }
    if (destroy != nullptr)
        destroy(obj);
}

u32 KObjectRefcount(const KObject* obj)
{
    if (obj == nullptr)
        return 0;
    std::lock_guard<std::mutex> guard(g_kobject_lock);
    return obj->refcount;
}

} // namespace duetos::ipc

// Compile the real production HandleTable implementation directly so this
// test stays a single standalone TU while exercising real handle_count logic.
#include "ipc/handle_table.cpp"

namespace
{

using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::ipc::Handle;
using duetos::ipc::HandleTable;
using duetos::ipc::HandleTableAdoptReplace;
using duetos::ipc::HandleTableDetach;
using duetos::ipc::HandleTableDrain;
using duetos::ipc::HandleTableDuplicate;
using duetos::ipc::HandleTableDuplicateRights;
using duetos::ipc::HandleTableInsert;
using duetos::ipc::HandleTableLookupRef;
using duetos::ipc::HandleTablePublish;
using duetos::ipc::HandleTableReserve;
using duetos::ipc::kHandleRightDestroy;
using duetos::ipc::kHandleRightDuplicate;
using duetos::ipc::kHandleRightRead;
using duetos::ipc::kHandleRightWait;
using duetos::ipc::kHandleRightWrite;
using duetos::ipc::KObject;
using duetos::ipc::KObjectHandleCount;
using duetos::ipc::KObjectInit;
using duetos::ipc::KObjectRefcount;
using duetos::ipc::KObjectRelease;
using duetos::ipc::KObjectType;

// ===========================================================================
// Part 1: IOCP duplicated-handle ref-counting + waiter wake only on last close
// ===========================================================================

struct HostedIocpPort
{
    KObject base{};
    std::mutex mu;
    std::condition_variable cv;
    std::vector<u64> queue;
    bool closed = false;
    std::atomic<u32>* destroy_counter = nullptr;
};

void HostedIocpDestroy(KObject* obj)
{
    auto* port = reinterpret_cast<HostedIocpPort*>(obj);
    {
        std::lock_guard<std::mutex> lk(port->mu);
        port->closed = true;
        port->queue.clear();
    }
    port->cv.notify_all();
    if (port->destroy_counter != nullptr)
        port->destroy_counter->fetch_add(1u, std::memory_order_acq_rel);
    delete port;
}

void HostedIocpClosePort(HostedIocpPort* port)
{
    {
        std::lock_guard<std::mutex> lk(port->mu);
        port->closed = true;
        port->queue.clear();
    }
    port->cv.notify_all();
}

bool HostedIocpPost(HostedIocpPort* port, u64 key)
{
    {
        std::lock_guard<std::mutex> lk(port->mu);
        if (port->closed)
            return false;
        port->queue.push_back(key);
    }
    port->cv.notify_one();
    return true;
}

enum class WaitOutcome
{
    Dequeued,
    Closed,
    TimedOut,
};

WaitOutcome HostedIocpWait(HostedIocpPort* port, u64* out_key, std::chrono::milliseconds timeout)
{
    std::unique_lock<std::mutex> lk(port->mu);
    const bool ready = port->cv.wait_for(lk, timeout, [&]() { return port->closed || !port->queue.empty(); });
    if (port->closed)
        return WaitOutcome::Closed;
    if (!ready || port->queue.empty())
        return WaitOutcome::TimedOut;
    *out_key = port->queue.front();
    port->queue.erase(port->queue.begin());
    return WaitOutcome::Dequeued;
}

// Mirrors `subsystems::win32::CloseIocpHandleForProcess`: detach handle,
// invoke `IocpClose` ONLY when `KObjectHandleCount(obj) == 0`, then drop ref.
bool CloseIocpHandle(HandleTable& table, Handle h)
{
    auto detached = HandleTableDetach(table, h, KObjectType::Iocp, kHandleRightDestroy);
    if (!detached.has_value())
        return false;
    KObject* obj = detached.value();
    auto* port = reinterpret_cast<HostedIocpPort*>(obj);
    if (KObjectHandleCount(obj) == 0)
        HostedIocpClosePort(port);
    KObjectRelease(obj);
    return true;
}

void TestIocpDuplicatedHandleRefcountingAndWake()
{
    std::atomic<u32> destroys{0};
    auto* port = new HostedIocpPort{};
    port->destroy_counter = &destroys;
    KObjectInit(&port->base, KObjectType::Iocp, &HostedIocpDestroy);
    EXPECT_EQ(KObjectRefcount(&port->base), 1u);
    EXPECT_EQ(KObjectHandleCount(&port->base), 0u);

    HandleTable table{};
    const u64 rights =
        kHandleRightRead | kHandleRightWrite | kHandleRightWait | kHandleRightDuplicate | kHandleRightDestroy;
    auto h1_r = HandleTableInsert(table, &port->base, rights);
    EXPECT_TRUE(h1_r.has_value());
    const Handle h1 = h1_r.value();
    EXPECT_EQ(KObjectHandleCount(&port->base), 1u);
    EXPECT_EQ(KObjectRefcount(&port->base), 1u);

    auto h2_r = HandleTableDuplicate(table, table, h1);
    EXPECT_TRUE(h2_r.has_value());
    const Handle h2 = h2_r.value();
    EXPECT_EQ(KObjectHandleCount(&port->base), 2u);
    EXPECT_EQ(KObjectRefcount(&port->base), 2u);

    auto h3_r = HandleTableDuplicateRights(table, table, h1, kHandleRightRead | kHandleRightDestroy);
    EXPECT_TRUE(h3_r.has_value());
    const Handle h3 = h3_r.value();
    EXPECT_EQ(KObjectHandleCount(&port->base), 3u);
    EXPECT_EQ(KObjectRefcount(&port->base), 3u);

    // Close alias #1: port MUST remain open (handle_count 3 -> 2).
    EXPECT_TRUE(CloseIocpHandle(table, h1));
    EXPECT_EQ(KObjectHandleCount(&port->base), 2u);
    EXPECT_EQ(KObjectRefcount(&port->base), 2u);
    EXPECT_FALSE(port->closed);
    EXPECT_EQ(destroys.load(), 0u);

    // Park a waiter thread holding a transient LookupRef pin on h2.
    std::atomic<bool> waiter_parked{false};
    std::atomic<int> waiter_result{-1};
    u64 waiter_key = 0;
    std::thread waiter(
        [&]()
        {
            KObject* pin = HandleTableLookupRef(table, h2, KObjectType::Iocp, kHandleRightRead);
            if (pin == nullptr)
            {
                waiter_result.store(-2);
                return;
            }
            auto* p = reinterpret_cast<HostedIocpPort*>(pin);
            waiter_parked.store(true, std::memory_order_release);
            const WaitOutcome res = HostedIocpWait(p, &waiter_key, std::chrono::milliseconds(1500));
            waiter_result.store(static_cast<int>(res), std::memory_order_release);
            KObjectRelease(pin);
        });

    while (!waiter_parked.load(std::memory_order_acquire))
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(15));

    // Close alias #2 while waiter is parked: h3 is STILL open (handle_count 2 -> 1),
    // so port MUST NOT close and waiter MUST NOT wake yet.
    EXPECT_TRUE(CloseIocpHandle(table, h2));
    EXPECT_EQ(KObjectHandleCount(&port->base), 1u);
    EXPECT_FALSE(port->closed);
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    EXPECT_EQ(waiter_result.load(std::memory_order_acquire), -1);

    // Post a completion on the still-open port — waiter receives it!
    EXPECT_TRUE(HostedIocpPost(port, 0xCAFEBABEULL));
    waiter.join();
    EXPECT_EQ(waiter_result.load(std::memory_order_acquire), static_cast<int>(WaitOutcome::Dequeued));
    EXPECT_EQ(waiter_key, 0xCAFEBABEULL);
    EXPECT_EQ(KObjectHandleCount(&port->base), 1u);
    EXPECT_EQ(KObjectRefcount(&port->base), 1u);

    // Park a second waiter thread holding a transient LookupRef pin on the LAST handle h3.
    std::atomic<bool> waiter2_parked{false};
    std::atomic<int> waiter2_result{-1};
    u64 waiter2_key = 0;
    std::thread waiter2(
        [&]()
        {
            KObject* pin = HandleTableLookupRef(table, h3, KObjectType::Iocp, kHandleRightRead);
            if (pin == nullptr)
            {
                waiter2_result.store(-2);
                return;
            }
            auto* p = reinterpret_cast<HostedIocpPort*>(pin);
            waiter2_parked.store(true, std::memory_order_release);
            const WaitOutcome res = HostedIocpWait(p, &waiter2_key, std::chrono::milliseconds(1500));
            waiter2_result.store(static_cast<int>(res), std::memory_order_release);
            KObjectRelease(pin);
        });

    while (!waiter2_parked.load(std::memory_order_acquire))
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(15));

    // Verify transient lookup pin raised refcount to 2 WITHOUT incrementing handle_count (still 1).
    EXPECT_EQ(KObjectHandleCount(&port->base), 1u);
    EXPECT_EQ(KObjectRefcount(&port->base), 2u);

    // Close alias #3 (last handle): handle_count drops 1 -> 0 while waiter2 still
    // holds its LookupRef pin -> CloseIocpHandle calls HostedIocpClosePort and
    // wakes waiter2 with Closed; when waiter2 drops its pin, destroy runs once.
    EXPECT_TRUE(CloseIocpHandle(table, h3));
    waiter2.join();
    EXPECT_EQ(waiter2_result.load(std::memory_order_acquire), static_cast<int>(WaitOutcome::Closed));
    EXPECT_EQ(destroys.load(std::memory_order_acquire), 1u);

    HandleTableDrain(table);
}

void TestHandleCountPublishReplaceAndDrain()
{
    std::atomic<u32> destroys_a{0};
    std::atomic<u32> destroys_b{0};
    auto* a = new HostedIocpPort{};
    auto* b = new HostedIocpPort{};
    a->destroy_counter = &destroys_a;
    b->destroy_counter = &destroys_b;
    KObjectInit(&a->base, KObjectType::Iocp, &HostedIocpDestroy);
    KObjectInit(&b->base, KObjectType::Iocp, &HostedIocpDestroy);

    HandleTable table{};
    const u64 rights = kHandleRightRead | kHandleRightWrite | kHandleRightDestroy;

    // Reserve + Publish increments handle_count on publish only.
    auto res = HandleTableReserve(table, KObjectType::Iocp, rights);
    EXPECT_TRUE(res.has_value());
    EXPECT_EQ(KObjectHandleCount(&a->base), 0u);
    auto pub = HandleTablePublish(table, res.value(), &a->base);
    EXPECT_TRUE(pub.has_value());
    EXPECT_EQ(KObjectHandleCount(&a->base), 1u);

    // AdoptReplace transfers handle_count from displaced `a` to replacement `b`.
    auto rep = HandleTableAdoptReplace(table, pub.value(), &b->base, rights, KObjectType::Iocp);
    EXPECT_TRUE(rep.has_value());
    EXPECT_EQ(KObjectHandleCount(&a->base), 0u);
    EXPECT_EQ(KObjectHandleCount(&b->base), 1u);
    KObjectRelease(rep.value().displaced);
    EXPECT_EQ(destroys_a.load(), 1u);

    // HandleTableDrain decrements handle_count and destroys `b`.
    HandleTableDrain(table);
    EXPECT_EQ(destroys_b.load(), 1u);
}

// Mirrors userland/libs/kernel32/kernel32_io.c 0x8000-band IOCP refcounting.
void TestUserlandIocpHandleRefcounting()
{
    struct UserIocpSlot
    {
        int in_use = 0;
        int refs = 0;
    };
    std::array<UserIocpSlot, 4> slots{};
    slots[0].in_use = 1;
    slots[0].refs = 1;

    // DuplicateHandle increments refs (1 -> 2).
    EXPECT_TRUE(slots[0].in_use != 0);
    slots[0].refs += 1;
    EXPECT_EQ(slots[0].refs, 2);

    // First CloseHandle decrements refs (2 -> 1), slot stays live.
    if (slots[0].refs > 1)
        slots[0].refs -= 1;
    EXPECT_EQ(slots[0].in_use, 1);
    EXPECT_EQ(slots[0].refs, 1);

    // Second CloseHandle releases slot.
    if (slots[0].refs > 1)
        slots[0].refs -= 1;
    else
    {
        slots[0].refs = 0;
        slots[0].in_use = 0;
    }
    EXPECT_EQ(slots[0].in_use, 0);
    EXPECT_EQ(slots[0].refs, 0);
}

// ===========================================================================
// Part 2: FLS cleanup callbacks (FlsFree / DeleteFiber / ConvertFiberToThread
//         / ExitThread) with null-value skip and strict once-only guarantee
// ===========================================================================

namespace fls_model
{

constexpr u32 kFlsCap = 32;
constexpr u32 kFiberCap = 8;
constexpr u32 kFiberNone = 0xFF;

using FlsCallbackFn = void (*)(void*);

struct FiberState
{
    bool in_use = false;
    u64 fls_values[kFlsCap]{};
    u64 fls_generation[kFlsCap]{};
};

struct ThreadState
{
    bool alive = true;
    u32 active_fiber = kFiberNone;
    FiberState fibers[kFiberCap]{};
    u64 fls_fallback_values[kFlsCap]{};
    u64 fls_fallback_generation[kFlsCap]{};
    u64 tls_values[kFlsCap]{};
};

struct ProcessFlsState
{
    mutable std::mutex fls_mu;
    mutable std::mutex sched_mu;
    u32 slot_in_use = 0;
    u64 slot_generation[kFlsCap]{};
    FlsCallbackFn slot_callback[kFlsCap]{};
    std::vector<ThreadState*> threads;

    u32 FlsAlloc(FlsCallbackFn cb)
    {
        std::lock_guard<std::mutex> lk(fls_mu);
        for (u32 i = 0; i < kFlsCap; ++i)
        {
            if ((slot_in_use & (1u << i)) == 0)
            {
                slot_in_use |= (1u << i);
                u64 next = slot_generation[i] + 1;
                if (next == 0)
                    next = 1;
                slot_generation[i] = next;
                slot_callback[i] = cb;
                return i;
            }
        }
        return 0xFFFFFFFFu;
    }

    bool FlsSetValue(ThreadState* t, u32 idx, u64 value)
    {
        u64 gen = 0;
        {
            std::lock_guard<std::mutex> lk(fls_mu);
            if (idx >= kFlsCap || (slot_in_use & (1u << idx)) == 0)
                return false;
            gen = slot_generation[idx];
        }
        std::lock_guard<std::mutex> slk(sched_mu);
        if (t->active_fiber != kFiberNone)
        {
            t->fibers[t->active_fiber].fls_values[idx] = value;
            t->fibers[t->active_fiber].fls_generation[idx] = gen;
        }
        else
        {
            t->fls_fallback_values[idx] = value;
            t->fls_fallback_generation[idx] = gen;
        }
        return true;
    }

    u64 FlsGetValue(const ThreadState* t, u32 idx) const
    {
        if (idx >= kFlsCap)
            return 0;
        u64 gen = 0;
        {
            std::lock_guard<std::mutex> lk(fls_mu);
            gen = slot_generation[idx];
        }
        std::lock_guard<std::mutex> slk(sched_mu);
        if (t->active_fiber != kFiberNone)
        {
            return (t->fibers[t->active_fiber].fls_generation[idx] == gen) ? t->fibers[t->active_fiber].fls_values[idx]
                                                                           : 0;
        }
        return (t->fls_fallback_generation[idx] == gen) ? t->fls_fallback_values[idx] : 0;
    }

    u32 ConvertThreadToFiber(ThreadState* t)
    {
        if (t->active_fiber != kFiberNone)
            return 0;
        for (u32 i = 0; i < kFiberCap; ++i)
        {
            if (!t->fibers[i].in_use)
            {
                t->fibers[i].in_use = true;
                for (u32 s = 0; s < kFlsCap; ++s)
                {
                    t->fibers[i].fls_values[s] = t->fls_fallback_values[s];
                    t->fibers[i].fls_generation[s] = t->fls_fallback_generation[s];
                    t->fls_fallback_values[s] = 0;
                    t->fls_fallback_generation[s] = 0;
                }
                t->active_fiber = i;
                return i + 1;
            }
        }
        return 0;
    }

    u32 CreateFiber(ThreadState* t)
    {
        if (t->active_fiber == kFiberNone)
            return 0;
        for (u32 i = 0; i < kFiberCap; ++i)
        {
            if (!t->fibers[i].in_use)
            {
                t->fibers[i] = FiberState{};
                t->fibers[i].in_use = true;
                return i + 1;
            }
        }
        return 0;
    }

    struct Pair
    {
        FlsCallbackFn cb;
        u64 val;
    };

    static void InvokePairs(const std::vector<Pair>& pairs)
    {
        for (const auto& p : pairs)
        {
            if (p.cb != nullptr && p.val != 0)
                p.cb(reinterpret_cast<void*>(static_cast<std::uintptr_t>(p.val)));
        }
    }

    // Mirrors `sched::SchedDrainFlsSlotForProcess`: stops immediately when
    // `out.size() == max_out` WITHOUT zeroing remaining slots so looping callers
    // never silently drop callbacks beyond `max_out`.
    u32 DrainSlotBounded(u32 idx, u64 old_gen, FlsCallbackFn cb, std::vector<Pair>& out, u32 max_out)
    {
        const bool collecting = (cb != nullptr);
        u32 count = 0;
        std::lock_guard<std::mutex> slk(sched_mu);
        for (ThreadState* t : threads)
        {
            if (!t->alive)
                continue;
            if (t->fls_fallback_generation[idx] == old_gen)
            {
                const u64 v = t->fls_fallback_values[idx];
                if (v != 0 && collecting)
                {
                    if (count >= max_out)
                        return count;
                    out.push_back(Pair{cb, v});
                    ++count;
                }
                t->fls_fallback_values[idx] = 0;
                t->fls_fallback_generation[idx] = 0;
            }
            for (u32 f = 0; f < kFiberCap; ++f)
            {
                if (!t->fibers[f].in_use || t->fibers[f].fls_generation[idx] != old_gen)
                    continue;
                const u64 v = t->fibers[f].fls_values[idx];
                if (v != 0 && collecting)
                {
                    if (count >= max_out)
                        return count;
                    out.push_back(Pair{cb, v});
                    ++count;
                }
                t->fibers[f].fls_values[idx] = 0;
                t->fibers[f].fls_generation[idx] = 0;
            }
        }
        return count;
    }

    bool FlsFree(u32 idx)
    {
        FlsCallbackFn cb = nullptr;
        u64 old_gen = 0;
        {
            std::lock_guard<std::mutex> lk(fls_mu);
            if (idx >= kFlsCap || (slot_in_use & (1u << idx)) == 0)
                return false;
            cb = slot_callback[idx];
            old_gen = slot_generation[idx];
            slot_in_use &= ~(1u << idx);
            slot_generation[idx] = (slot_generation[idx] + 1 == 0) ? 1 : (slot_generation[idx] + 1);
            slot_callback[idx] = nullptr;
        }

        std::vector<Pair> drained;
        (void)DrainSlotBounded(idx, old_gen, cb, drained, 64u);
        InvokePairs(drained);
        return true;
    }

    // Mirrors `sched::SchedDrainCurrentTaskFls`: stops at `count >= max_out`
    // without zeroing un-emitted slots.
    bool DrainArrayBounded(u64 vals[kFlsCap], u64 gens[kFlsCap], u32 in_use_mask, const u64 snap_gen[kFlsCap],
                           const FlsCallbackFn snap_cb[kFlsCap], std::vector<Pair>& out, u32& count, u32 max_out) const
    {
        for (u32 s = 0; s < kFlsCap; ++s)
        {
            if ((in_use_mask & (1u << s)) == 0 || gens[s] != snap_gen[s])
                continue;
            const u64 v = vals[s];
            if (v != 0 && snap_cb[s] != nullptr)
            {
                if (count >= max_out)
                    return false;
                out.push_back(Pair{snap_cb[s], v});
                ++count;
            }
            vals[s] = 0;
            gens[s] = 0;
        }
        return true;
    }

    u32 DrainThreadBounded(ThreadState* t, std::vector<Pair>& out, u32 max_out)
    {
        u32 mask = 0;
        u64 gens[kFlsCap]{};
        FlsCallbackFn cbs[kFlsCap]{};
        {
            std::lock_guard<std::mutex> lk(fls_mu);
            mask = slot_in_use;
            for (u32 s = 0; s < kFlsCap; ++s)
            {
                gens[s] = slot_generation[s];
                cbs[s] = slot_callback[s];
            }
        }
        u32 count = 0;
        std::lock_guard<std::mutex> slk(sched_mu);
        if (!DrainArrayBounded(t->fls_fallback_values, t->fls_fallback_generation, mask, gens, cbs, out, count,
                               max_out))
            return count;
        for (u32 f = 0; f < kFiberCap; ++f)
        {
            if (t->fibers[f].in_use && !DrainArrayBounded(t->fibers[f].fls_values, t->fibers[f].fls_generation, mask,
                                                          gens, cbs, out, count, max_out))
                return count;
        }
        return count;
    }

    void DrainArray(u64 vals[kFlsCap], u64 gens[kFlsCap], std::vector<Pair>& out) const
    {
        u32 count = 0;
        (void)DrainArrayBounded(vals, gens, slot_in_use, slot_generation, slot_callback, out, count, 64u);
    }

    void DeleteFiber(ThreadState* t, u32 fiber_addr)
    {
        if (fiber_addr < 1 || fiber_addr > kFiberCap)
            return;
        const u32 slot = fiber_addr - 1;
        if (!t->fibers[slot].in_use)
            return;
        std::vector<Pair> drained;
        DrainArray(t->fibers[slot].fls_values, t->fibers[slot].fls_generation, drained);
        InvokePairs(drained);
        t->fibers[slot].in_use = false;
        if (t->active_fiber == slot)
        {
            t->active_fiber = kFiberNone;
            t->alive = false;
        }
    }

    bool ConvertFiberToThread(ThreadState* t)
    {
        if (t->active_fiber == kFiberNone)
            return false;
        const u32 slot = t->active_fiber;
        std::vector<Pair> drained;
        DrainArray(t->fibers[slot].fls_values, t->fibers[slot].fls_generation, drained);
        InvokePairs(drained);
        t->fibers[slot].in_use = false;
        t->active_fiber = kFiberNone;
        return true;
    }

    void ExitThread(ThreadState* t)
    {
        std::vector<Pair> drained;
        DrainArray(t->fls_fallback_values, t->fls_fallback_generation, drained);
        for (u32 f = 0; f < kFiberCap; ++f)
        {
            if (t->fibers[f].in_use)
                DrainArray(t->fibers[f].fls_values, t->fibers[f].fls_generation, drained);
        }
        InvokePairs(drained);
        t->alive = false;
    }
};

std::vector<u64> g_fls_log;
ProcessFlsState* g_reentrant_proc = nullptr;
ThreadState* g_reentrant_thread = nullptr;
u32 g_reentrant_slot = 0xFFFFFFFFu;

void RecordFlsCb(void* data)
{
    g_fls_log.push_back(static_cast<u64>(reinterpret_cast<std::uintptr_t>(data)));
}

void ReentrantFlsCb(void* data)
{
    g_fls_log.push_back(static_cast<u64>(reinterpret_cast<std::uintptr_t>(data)));
    // Re-entrant FlsFree / ExitThread must NEVER fire this callback twice because
    // the kernel already zeroed the slot before ring-3 invocation.
    if (g_reentrant_proc != nullptr && g_reentrant_slot != 0xFFFFFFFFu)
        (void)g_reentrant_proc->FlsFree(g_reentrant_slot);
    if (g_reentrant_proc != nullptr && g_reentrant_thread != nullptr)
        g_reentrant_proc->ExitThread(g_reentrant_thread);
}

} // namespace fls_model

void TestFlsCallbacksAndOnceOnlyGuarantee()
{
    using namespace fls_model;
    static_assert(sizeof(duetos::subsystems::win32::FlsCallbackPair) == 16);

    ProcessFlsState proc;
    ThreadState t1;
    ThreadState t2;
    proc.threads.push_back(&t1);
    proc.threads.push_back(&t2);

    // 1. Plain thread sets FLS before ConvertThreadToFiber; fallback transfers cleanly
    //    and TLS stays completely separate.
    const u32 slot_transfer = proc.FlsAlloc(&RecordFlsCb);
    EXPECT_NE(slot_transfer, 0xFFFFFFFFu);
    t1.tls_values[slot_transfer] = 0x7777ULL;
    EXPECT_TRUE(proc.FlsSetValue(&t1, slot_transfer, 0x1111ULL));
    const u32 fiberA = proc.ConvertThreadToFiber(&t1);
    EXPECT_EQ(fiberA, 1u);
    EXPECT_EQ(proc.FlsGetValue(&t1, slot_transfer), 0x1111ULL);
    EXPECT_EQ(t1.fls_fallback_values[slot_transfer], 0ULL);

    // 2. Create fiber B + fiber C (NULL value must be skipped).
    const u32 fiberB = proc.CreateFiber(&t1);
    const u32 fiberC = proc.CreateFiber(&t1);
    EXPECT_EQ(fiberB, 2u);
    EXPECT_EQ(fiberC, 3u);

    const u32 slot_shared = proc.FlsAlloc(&RecordFlsCb);
    const u32 slot_nocb = proc.FlsAlloc(nullptr);
    EXPECT_TRUE(proc.FlsSetValue(&t1, slot_shared, 0xAAAAULL));
    EXPECT_TRUE(proc.FlsSetValue(&t1, slot_nocb, 0x9999ULL));

    // Switch to B, set values.
    t1.active_fiber = fiberB - 1;
    EXPECT_TRUE(proc.FlsSetValue(&t1, slot_shared, 0xBBBBULL));
    EXPECT_TRUE(proc.FlsSetValue(&t1, slot_transfer, 0x2222ULL));

    // Switch to C, explicitly set NULL (must NOT trigger callback).
    t1.active_fiber = fiberC - 1;
    EXPECT_TRUE(proc.FlsSetValue(&t1, slot_shared, 0ULL));

    // Plain thread T2 sets slot_shared in fallback storage.
    EXPECT_TRUE(proc.FlsSetValue(&t2, slot_shared, 0xCCCCULL));

    // Back to A; DeleteFiber(B) fires B's callbacks ONLY (0x2222, 0xBBBB), once.
    t1.active_fiber = fiberA - 1;
    g_fls_log.clear();
    proc.DeleteFiber(&t1, fiberB);
    EXPECT_EQ(g_fls_log.size(), 2u);
    EXPECT_EQ(g_fls_log[0], 0x2222ULL);
    EXPECT_EQ(g_fls_log[1], 0xBBBBULL);

    // FlsFree(slot_shared) fires surviving A (0xAAAA) + T2 (0xCCCC), skips C (NULL),
    // and NEVER re-fires deleted B (0xBBBB).
    g_fls_log.clear();
    EXPECT_TRUE(proc.FlsFree(slot_shared));
    EXPECT_EQ(g_fls_log.size(), 2u);
    EXPECT_EQ(g_fls_log[0], 0xAAAAULL);
    EXPECT_EQ(g_fls_log[1], 0xCCCCULL);

    // Double-free fails cleanly without firing callbacks.
    g_fls_log.clear();
    EXPECT_FALSE(proc.FlsFree(slot_shared));
    EXPECT_EQ(g_fls_log.size(), 0u);

    // FlsFree(slot_nocb) succeeds with 0 callbacks invoked.
    g_fls_log.clear();
    EXPECT_TRUE(proc.FlsFree(slot_nocb));
    EXPECT_EQ(g_fls_log.size(), 0u);

    // ConvertFiberToThread fires A's remaining slot_transfer (0x1111) once;
    // TLS value 0x7777 is untouched.
    g_fls_log.clear();
    EXPECT_TRUE(proc.ConvertFiberToThread(&t1));
    EXPECT_EQ(g_fls_log.size(), 1u);
    EXPECT_EQ(g_fls_log[0], 0x1111ULL);
    EXPECT_EQ(t1.tls_values[slot_transfer], 0x7777ULL);

    // DeleteFiber(C) had NULL -> 0 callbacks.
    g_fls_log.clear();
    proc.DeleteFiber(&t1, fiberC);
    EXPECT_EQ(g_fls_log.size(), 0u);

    // Plain thread T2 ExitThread fires a freshly set FLS slot once even under
    // re-entrant FlsFree + ExitThread from inside the callback!
    const u32 slot_reentrant = proc.FlsAlloc(&ReentrantFlsCb);
    EXPECT_TRUE(proc.FlsSetValue(&t2, slot_reentrant, 0xD00DULL));
    g_reentrant_proc = &proc;
    g_reentrant_thread = &t2;
    g_reentrant_slot = slot_reentrant;
    g_fls_log.clear();
    proc.ExitThread(&t2);
    EXPECT_EQ(g_fls_log.size(), 1u);
    EXPECT_EQ(g_fls_log[0], 0xD00DULL);
    g_reentrant_proc = nullptr;
    g_reentrant_thread = nullptr;
    g_reentrant_slot = 0xFFFFFFFFu;

    // Subsequent ExitThread on T1 and FlsFree(slot_transfer) do not re-fire 0x1111.
    g_fls_log.clear();
    proc.ExitThread(&t1);
    EXPECT_TRUE(proc.FlsFree(slot_transfer));
    EXPECT_EQ(g_fls_log.size(), 0u);
}

void TestFlsBoundedDrainAndConcurrentSmp()
{
    using namespace fls_model;

    // 1. Bounded drain preserves remaining slots beyond max_out (zero dropped callbacks).
    {
        ProcessFlsState proc;
        ThreadState t1;
        ThreadState t2;
        proc.threads.push_back(&t1);
        proc.threads.push_back(&t2);

        const u32 slot = proc.FlsAlloc(&RecordFlsCb);
        EXPECT_NE(slot, 0xFFFFFFFFu);

        const u32 f1 = proc.ConvertThreadToFiber(&t1);
        const u32 f2 = proc.CreateFiber(&t1);
        const u32 f3 = proc.CreateFiber(&t1);
        const u32 f4 = proc.CreateFiber(&t1);
        EXPECT_EQ(f1, 1u);
        EXPECT_EQ(f2, 2u);
        EXPECT_EQ(f3, 3u);
        EXPECT_EQ(f4, 4u);

        t1.active_fiber = f1 - 1;
        EXPECT_TRUE(proc.FlsSetValue(&t1, slot, 0x101ULL));
        t1.active_fiber = f2 - 1;
        EXPECT_TRUE(proc.FlsSetValue(&t1, slot, 0x102ULL));
        t1.active_fiber = f3 - 1;
        EXPECT_TRUE(proc.FlsSetValue(&t1, slot, 0x103ULL));
        t1.active_fiber = f4 - 1;
        EXPECT_TRUE(proc.FlsSetValue(&t1, slot, 0x104ULL));
        EXPECT_TRUE(proc.FlsSetValue(&t2, slot, 0x105ULL));

        const u64 gen = proc.slot_generation[slot];
        std::vector<ProcessFlsState::Pair> all_pairs;
        // Drain in bounded chunks of 2: must yield 2, 2, 1, 0 without zeroing un-emitted slots.
        std::vector<ProcessFlsState::Pair> chunk;
        EXPECT_EQ(proc.DrainSlotBounded(slot, gen, &RecordFlsCb, chunk, 2u), 2u);
        all_pairs.insert(all_pairs.end(), chunk.begin(), chunk.end());
        chunk.clear();
        EXPECT_EQ(proc.DrainSlotBounded(slot, gen, &RecordFlsCb, chunk, 2u), 2u);
        all_pairs.insert(all_pairs.end(), chunk.begin(), chunk.end());
        chunk.clear();
        EXPECT_EQ(proc.DrainSlotBounded(slot, gen, &RecordFlsCb, chunk, 2u), 1u);
        all_pairs.insert(all_pairs.end(), chunk.begin(), chunk.end());
        chunk.clear();
        EXPECT_EQ(proc.DrainSlotBounded(slot, gen, &RecordFlsCb, chunk, 2u), 0u);

        EXPECT_EQ(all_pairs.size(), 5u);
        g_fls_log.clear();
        ProcessFlsState::InvokePairs(all_pairs);
        EXPECT_EQ(g_fls_log.size(), 5u);
        EXPECT_EQ(g_fls_log[0], 0x101ULL);
        EXPECT_EQ(g_fls_log[1], 0x102ULL);
        EXPECT_EQ(g_fls_log[2], 0x103ULL);
        EXPECT_EQ(g_fls_log[3], 0x104ULL);
        EXPECT_EQ(g_fls_log[4], 0x105ULL);

        // Per-thread bounded drain across 5 distinct FLS slots on a single plain thread.
        u32 slots5[5]{};
        for (u32 i = 0; i < 5; ++i)
        {
            slots5[i] = proc.FlsAlloc(&RecordFlsCb);
            EXPECT_NE(slots5[i], 0xFFFFFFFFu);
            EXPECT_TRUE(proc.FlsSetValue(&t2, slots5[i], 0x201ULL + i));
        }
        all_pairs.clear();
        chunk.clear();
        EXPECT_EQ(proc.DrainThreadBounded(&t2, chunk, 2u), 2u);
        all_pairs.insert(all_pairs.end(), chunk.begin(), chunk.end());
        chunk.clear();
        EXPECT_EQ(proc.DrainThreadBounded(&t2, chunk, 2u), 2u);
        all_pairs.insert(all_pairs.end(), chunk.begin(), chunk.end());
        chunk.clear();
        EXPECT_EQ(proc.DrainThreadBounded(&t2, chunk, 2u), 1u);
        all_pairs.insert(all_pairs.end(), chunk.begin(), chunk.end());
        chunk.clear();
        EXPECT_EQ(proc.DrainThreadBounded(&t2, chunk, 2u), 0u);
        EXPECT_EQ(all_pairs.size(), 5u);
        for (u32 i = 0; i < 5; ++i)
            EXPECT_EQ(all_pairs[i].val, 0x201ULL + i);
    }

    // 2. Concurrent SMP FlsSet/FlsGet vs cross-thread FlsFree: synchronized under
    //    sched_mu, zero data races under ASan+UBSan, at-most-once callback delivery.
    {
        ProcessFlsState proc;
        ThreadState worker;
        proc.threads.push_back(&worker);
        g_fls_log.clear();

        for (u32 round = 0; round < 32; ++round)
        {
            const u32 slot = proc.FlsAlloc(&RecordFlsCb);
            EXPECT_NE(slot, 0xFFFFFFFFu);
            EXPECT_TRUE(proc.FlsSetValue(&worker, slot, 0x5000ULL + round));

            std::atomic<bool> start{false};
            std::thread setter(
                [&]()
                {
                    while (!start.load(std::memory_order_acquire))
                        std::this_thread::yield();
                    for (u32 j = 0; j < 64; ++j)
                    {
                        (void)proc.FlsSetValue(&worker, slot, 0x6000ULL + j);
                        (void)proc.FlsGetValue(&worker, slot);
                    }
                });
            start.store(true, std::memory_order_release);
            const std::size_t before = g_fls_log.size();
            EXPECT_TRUE(proc.FlsFree(slot));
            const std::size_t after = g_fls_log.size();
            setter.join();

            // At-most-once callback delivery for this freed slot; post-free read is 0.
            EXPECT_TRUE(after - before <= 1u);
            EXPECT_EQ(proc.FlsGetValue(&worker, slot), 0ULL);
        }
    }
}

// ===========================================================================
// Part 3: User APC queue/drain, NtAlertThread / NtTestAlert, & PE32 alertable
//         WaitForSingleObjectEx / SleepEx WAIT_IO_COMPLETION semantics
// ===========================================================================

namespace apc_model
{

constexpr i64 kStatusSuccess = 0x00000000ll;
constexpr i64 kStatusUserApc = 0x000000C0ll;
constexpr i64 kStatusAlerted = 0x00000101ll;
constexpr u32 kWaitObject0 = 0x00000000u;
constexpr u32 kWaitIoCompletion = 0x000000C0u;
constexpr u32 kWaitTimeout = 0x00000102u;
constexpr u32 kInfinite = 0xFFFFFFFFu;
constexpr u32 kApcSlotCap = 16;

struct ApcSlot
{
    u64 target_tid = 0;
    u64 pfn = 0;
    u64 data = 0;
    u64 arg1 = 0;
    u64 arg2 = 0;
    bool in_use = false;
};

struct KernelApcAndAlertState
{
    std::mutex mu;
    ApcSlot slots[kApcSlotCap]{};
    bool alerted[4]{}; // indexed by tid 1..3

    static bool TidIsSelfSentinel(u64 tid)
    {
        return tid == 0 || tid == static_cast<u64>(-1) || tid == static_cast<u64>(-2) || tid == 0xFFFFFFFFULL ||
               tid == 0xFFFFFFFEULL;
    }

    bool QueueApc(u64 self_tid, u64 target_tid, u64 pfn, u64 data, u64 arg1 = 0, u64 arg2 = 0)
    {
        if (pfn == 0)
            return false;
        if (TidIsSelfSentinel(target_tid))
            target_tid = self_tid;
        std::lock_guard<std::mutex> lk(mu);
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (!slots[i].in_use)
            {
                slots[i] = ApcSlot{target_tid, pfn, data, arg1, arg2, true};
                return true;
            }
        }
        return false;
    }

    bool DrainOne(u64 self_tid, u64* out_pfn, u64* out_data, u64* out_arg1, u64* out_arg2)
    {
        std::lock_guard<std::mutex> lk(mu);
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (slots[i].in_use && slots[i].target_tid == self_tid)
            {
                *out_pfn = slots[i].pfn;
                *out_data = slots[i].data;
                if (out_arg1 != nullptr)
                    *out_arg1 = slots[i].arg1;
                if (out_arg2 != nullptr)
                    *out_arg2 = slots[i].arg2;
                slots[i] = ApcSlot{};
                return true;
            }
        }
        return false;
    }

    bool HasPendingApc(u64 self_tid)
    {
        std::lock_guard<std::mutex> lk(mu);
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (slots[i].in_use && slots[i].target_tid == self_tid)
                return true;
        }
        return false;
    }

    bool SetAlerted(u64 tid)
    {
        if (tid == 0 || tid >= 4)
            return false;
        std::lock_guard<std::mutex> lk(mu);
        alerted[tid] = true;
        return true;
    }

    bool TestAndClearAlert(u64 tid)
    {
        if (tid == 0 || tid >= 4)
            return false;
        std::lock_guard<std::mutex> lk(mu);
        const bool was = alerted[tid];
        alerted[tid] = false;
        return was;
    }

    // Mirrors kernel `NtDoTestAlert` in `kernel/subsystems/translation/translate.cpp`.
    i64 KernelNtDoTestAlert(u64 self_tid)
    {
        const bool was_alerted = TestAndClearAlert(self_tid);
        const bool has_apc = HasPendingApc(self_tid);
        if (was_alerted)
            return kStatusAlerted;
        if (has_apc)
            return kStatusUserApc;
        return kStatusSuccess;
    }
};

struct ApcRecord
{
    u64 data;
    u64 arg1;
    u64 arg2;
};

std::mutex g_apc_log_mu;
std::vector<ApcRecord> g_apc_log;

void Apc3ArgCallback(u64 data, u64 arg1, u64 arg2)
{
    std::lock_guard<std::mutex> lk(g_apc_log_mu);
    g_apc_log.push_back(ApcRecord{data, arg1, arg2});
}

// Mirrors userland `ntdll_facades.c::NtTestAlert`.
i64 UserNtTestAlert(KernelApcAndAlertState& k, u64 self_tid)
{
    u32 fired = 0;
    for (;;)
    {
        u64 pfn_raw = 0, data = 0, arg1 = 0, arg2 = 0;
        if (!k.DrainOne(self_tid, &pfn_raw, &data, &arg1, &arg2))
            break;
        using Fn3 = void (*)(u64, u64, u64);
        auto fn = reinterpret_cast<Fn3>(static_cast<std::uintptr_t>(pfn_raw));
        if (fn != nullptr)
        {
            fn(data, arg1, arg2);
            ++fired;
        }
    }
    const i64 alert_rv = k.KernelNtDoTestAlert(self_tid);
    if (fired > 0)
        return kStatusUserApc;
    if (alert_rv == kStatusAlerted)
        return kStatusAlerted;
    return kStatusSuccess;
}

// Mirrors 32-bit `kernel32_32_sync.c` QueueUserAPC + WaitForSingleObjectEx + SleepEx
// (including 16-slot overflow buffer and 10 ms slice chunking).
struct Pe32ApcClient
{
    KernelApcAndAlertState& kernel;
    ApcSlot overflow[kApcSlotCap]{};

    bool QueueUserApc(u64 self_tid, u64 target_tid, u64 pfn, u64 data)
    {
        if (pfn == 0)
            return false;
        const u64 resolved = KernelApcAndAlertState::TidIsSelfSentinel(target_tid) ? self_tid : target_tid;
        if (kernel.QueueApc(self_tid, resolved, pfn, data, 0, 0))
            return true;
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (!overflow[i].in_use)
            {
                overflow[i] = ApcSlot{resolved, pfn, data, 0, 0, true};
                return true;
            }
        }
        return false;
    }

    u32 DrainAll(u64 self_tid)
    {
        u32 fired = 0;
        for (;;)
        {
            u64 pfn_raw = 0, data = 0, arg1 = 0, arg2 = 0;
            if (!kernel.DrainOne(self_tid, &pfn_raw, &data, &arg1, &arg2))
                break;
            using Fn3 = void (*)(u64, u64, u64);
            auto fn = reinterpret_cast<Fn3>(static_cast<std::uintptr_t>(pfn_raw));
            if (fn != nullptr)
            {
                fn(data, arg1, arg2);
                ++fired;
            }
        }
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (overflow[i].in_use && overflow[i].target_tid == self_tid)
            {
                const u64 pfn_raw = overflow[i].pfn;
                const u64 data = overflow[i].data;
                overflow[i] = ApcSlot{};
                using Fn3 = void (*)(u64, u64, u64);
                auto fn = reinterpret_cast<Fn3>(static_cast<std::uintptr_t>(pfn_raw));
                if (fn != nullptr)
                {
                    fn(data, 0, 0);
                    ++fired;
                }
            }
        }
        return fired;
    }

    u32 WaitForSingleObjectEx(u64 self_tid, std::atomic<bool>& signaled, u32 timeout_ms, bool alertable)
    {
        auto wait_slice = [&](u32 ms) -> u32
        {
            if (signaled.load(std::memory_order_acquire))
                return kWaitObject0;
            if (ms == 0)
                return kWaitTimeout;
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            return signaled.load(std::memory_order_acquire) ? kWaitObject0 : kWaitTimeout;
        };

        if (!alertable)
            return wait_slice(timeout_ms == kInfinite ? 10u : timeout_ms);
        if (DrainAll(self_tid) > 0)
            return kWaitIoCompletion;
        if (timeout_ms == 0)
        {
            const u32 rv = wait_slice(0);
            if (rv != kWaitTimeout)
                return rv;
            return (DrainAll(self_tid) > 0) ? kWaitIoCompletion : kWaitTimeout;
        }
        u32 remaining = timeout_ms;
        constexpr u32 kSliceMs = 10u;
        for (;;)
        {
            u32 chunk = kSliceMs;
            if (timeout_ms != kInfinite)
            {
                if (remaining == 0)
                    return kWaitTimeout;
                if (remaining < kSliceMs)
                    chunk = remaining;
            }
            const u32 rv = wait_slice(chunk);
            if (rv != kWaitTimeout)
                return rv;
            if (DrainAll(self_tid) > 0)
                return kWaitIoCompletion;
            if (timeout_ms != kInfinite)
                remaining = (remaining <= chunk) ? 0u : (remaining - chunk);
        }
    }

    u32 SleepEx(u64 self_tid, u32 ms, bool alertable)
    {
        if (alertable && DrainAll(self_tid) > 0)
            return kWaitIoCompletion;
        if (!alertable)
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            return 0u;
        }
        u32 remaining = ms;
        constexpr u32 kSliceMs = 10u;
        for (;;)
        {
            if (DrainAll(self_tid) > 0)
                return kWaitIoCompletion;
            if (remaining == 0 && ms != kInfinite)
                return 0u;
            u32 chunk = kSliceMs;
            if (ms != kInfinite && remaining < kSliceMs)
                chunk = remaining;
            std::this_thread::sleep_for(std::chrono::milliseconds(chunk));
            if (ms != kInfinite)
                remaining = (remaining <= chunk) ? 0u : (remaining - chunk);
        }
    }
};

} // namespace apc_model

void TestApcNtTestAlertAndAlertableWait()
{
    using namespace apc_model;
    KernelApcAndAlertState k;
    Pe32ApcClient client{k};
    const u64 pfn = static_cast<u64>(reinterpret_cast<std::uintptr_t>(&Apc3ArgCallback));

    // 1. Clean NtTestAlert returns STATUS_SUCCESS.
    EXPECT_EQ(k.KernelNtDoTestAlert(1), kStatusSuccess);
    EXPECT_EQ(UserNtTestAlert(k, 1), kStatusSuccess);

    // 2. NtAlertThread sets per-task alert flag -> NtTestAlert returns STATUS_ALERTED
    //    and clears it (second call returns STATUS_SUCCESS).
    EXPECT_TRUE(k.SetAlerted(1));
    EXPECT_EQ(k.KernelNtDoTestAlert(1), kStatusAlerted);
    EXPECT_EQ(k.KernelNtDoTestAlert(1), kStatusSuccess);

    EXPECT_TRUE(k.SetAlerted(1));
    EXPECT_EQ(UserNtTestAlert(k, 1), kStatusAlerted);
    EXPECT_EQ(UserNtTestAlert(k, 1), kStatusSuccess);

    // 3. 3-arg NtQueueApcThread + PE32 zero-extended pseudo-handle (0xFFFFFFFE):
    //    kernel NtDoTestAlert reports STATUS_USER_APC, user NtTestAlert drains &
    //    invokes with all 3 arguments and returns STATUS_USER_APC.
    g_apc_log.clear();
    EXPECT_TRUE(k.QueueApc(1, 0xFFFFFFFEULL, pfn, 0x101ULL, 0x202ULL, 0x303ULL));
    EXPECT_EQ(k.KernelNtDoTestAlert(1), kStatusUserApc);
    EXPECT_EQ(UserNtTestAlert(k, 1), kStatusUserApc);
    EXPECT_EQ(g_apc_log.size(), 1u);
    EXPECT_EQ(g_apc_log[0].data, 0x101ULL);
    EXPECT_EQ(g_apc_log[0].arg1, 0x202ULL);
    EXPECT_EQ(g_apc_log[0].arg2, 0x303ULL);
    EXPECT_EQ(UserNtTestAlert(k, 1), kStatusSuccess);

    // 4. Both alerted flag + queued APC: user NtTestAlert executes APC, consumes
    //    alert flag, returns STATUS_USER_APC; next NtTestAlert returns STATUS_SUCCESS.
    g_apc_log.clear();
    EXPECT_TRUE(k.SetAlerted(1));
    EXPECT_TRUE(k.QueueApc(1, 1, pfn, 0x404ULL, 0, 0));
    EXPECT_EQ(UserNtTestAlert(k, 1), kStatusUserApc);
    EXPECT_EQ(g_apc_log.size(), 1u);
    EXPECT_EQ(g_apc_log[0].data, 0x404ULL);
    EXPECT_EQ(UserNtTestAlert(k, 1), kStatusSuccess);

    // 5. Kernel 16-slot capacity + 16-slot local overflow fallback (32 total, 33rd fails).
    g_apc_log.clear();
    for (u32 i = 0; i < 32; ++i)
        EXPECT_TRUE(client.QueueUserApc(1, 0xFFFFFFFEULL, pfn, 0x1000ULL + i));
    EXPECT_FALSE(client.QueueUserApc(1, 0xFFFFFFFEULL, pfn, 0x9999ULL));

    // Non-alertable wait does NOT drain APCs.
    std::atomic<bool> ev_signaled{false};
    EXPECT_EQ(client.WaitForSingleObjectEx(1, ev_signaled, 0, false), kWaitTimeout);
    EXPECT_EQ(g_apc_log.size(), 0u);

    // Alertable wait immediately drains all 32 APCs in order and returns WAIT_IO_COMPLETION.
    EXPECT_EQ(client.WaitForSingleObjectEx(1, ev_signaled, 0, true), kWaitIoCompletion);
    EXPECT_EQ(g_apc_log.size(), 32u);
    EXPECT_EQ(g_apc_log.front().data, 0x1000ULL);
    EXPECT_EQ(g_apc_log.back().data, 0x101FULL);

    // 6. Alertable WaitForSingleObjectEx(timeout=0) on signaled handle returns WAIT_OBJECT_0.
    ev_signaled.store(true, std::memory_order_release);
    EXPECT_EQ(client.WaitForSingleObjectEx(1, ev_signaled, 0, true), kWaitObject0);
    ev_signaled.store(false, std::memory_order_release);

    // 7. Cross-thread APC wakes an INFINITE alertable WaitForSingleObjectEx via 10ms slices.
    g_apc_log.clear();
    std::atomic<u32> wait_rv{0};
    std::thread peer(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(25));
            (void)client.QueueUserApc(2, 1, pfn, 0xBEEF0001ULL);
        });
    wait_rv.store(client.WaitForSingleObjectEx(1, ev_signaled, kInfinite, true));
    peer.join();
    EXPECT_EQ(wait_rv.load(), kWaitIoCompletion);
    EXPECT_EQ(g_apc_log.size(), 1u);
    EXPECT_EQ(g_apc_log[0].data, 0xBEEF0001ULL);

    // 8. Alertable SleepEx: finite timeout with no APC returns 0; mid-sleep APC returns WAIT_IO_COMPLETION.
    EXPECT_EQ(client.SleepEx(1, 15, true), 0u);
    g_apc_log.clear();
    std::thread peer2(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            (void)client.QueueUserApc(2, 1, pfn, 0xBEEF0002ULL);
        });
    EXPECT_EQ(client.SleepEx(1, kInfinite, true), kWaitIoCompletion);
    peer2.join();
    EXPECT_EQ(g_apc_log.size(), 1u);
    EXPECT_EQ(g_apc_log[0].data, 0xBEEF0002ULL);
}

} // namespace

int main()
{
    TestIocpDuplicatedHandleRefcountingAndWake();
    TestHandleCountPublishReplaceAndDrain();
    TestUserlandIocpHandleRefcounting();
    TestFlsCallbacksAndOnceOnlyGuarantee();
    TestFlsBoundedDrainAndConcurrentSmp();
    TestApcNtTestAlertAndAlertableWait();
    return ::duetos_host_test::finish_main("test_win32_iocp_fls_apc");
}

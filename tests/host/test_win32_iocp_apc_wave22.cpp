/*
 * tests/host/test_win32_iocp_apc_wave22.cpp
 *
 * Wave 22 Track 4 standalone host unit tests:
 *   1. IOCP duplicated-handle ref-counting (`HandleTableDuplicate` /
 *      `HandleTableDuplicateRights` / `HandleTableDetach` / `KObjectHandleCount`),
 *      type-safe `kWin32IocpBase` duplication guard, `SysIocpGetCount`, and
 *      bounded FIFO batch drain (`IocpDrainBoundedForProcess` contract).
 *   2. FLS callback ledger validation (`mm::IsUserAddressRangeForMode` for x64
 *      and PE32), unallocated-slot rejection on `FlsGetValue`/`FlsSetValue`,
 *      and ring-3 safe callback collection (`CollectFlsCallbacksForFree` /
 *      `CollectFlsCallbacksForTaskDrain`) with strict once-only delivery.
 *   3. User APC strict FIFO ordering across interleaved multi-thread enqueues
 *      and drains (compact-on-pop / append-at-tail), `win32_threads[]` handle
 *      resolution + closed/exited/foreign rejection, fail-fast out-pointer
 *      probing, `NtTestAlert` (`STATUS_USER_APC` / `STATUS_ALERTED` /
 *      `STATUS_SUCCESS`), and alertable `SleepEx` / `WaitForSingleObjectEx` /
 *      `WaitForMultipleObjectsEx` (`WAIT_IO_COMPLETION` = 0xC0).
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
#include "mm/uaccess_bounds.h"
#include "subsystems/win32/fiber_syscall.h"
#include "subsystems/win32/iocp_syscall.h"

#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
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

using duetos::i32;
using duetos::i64;
using duetos::u32;
using duetos::u64;
using duetos::u8;
using duetos::ipc::Handle;
using duetos::ipc::HandleDecodeTagged;
using duetos::ipc::HandleEncodeTagged;
using duetos::ipc::HandleTable;
using duetos::ipc::HandleTableDetach;
using duetos::ipc::HandleTableDrain;
using duetos::ipc::HandleTableDuplicate;
using duetos::ipc::HandleTableDuplicateRights;
using duetos::ipc::HandleTableInsert;
using duetos::ipc::HandleTableLookupRef;
using duetos::ipc::kHandleInvalid;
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
using duetos::mm::IsUserAddressRangeForMode;
using duetos::subsystems::win32::FlsCallbackPair;
using duetos::subsystems::win32::kFlsMaxDrainPairs;

// ===========================================================================
// Part 1: IOCP duplicated-handle ref-counting, type-safe dup, count & drain
// ===========================================================================

namespace iocp_w22
{

constexpr u32 kWin32IocpBase = 0xB00u;
constexpr u32 kIocpRingCap = 32u;

struct Packet
{
    u64 key = 0;
    u64 overlapped = 0;
    u64 bytes = 0;
    u32 status = 0;
};

struct Port
{
    KObject base{};
    std::mutex mu;
    std::condition_variable cv;
    std::array<Packet, kIocpRingCap> slots{};
    u32 head = 0;
    u32 tail = 0;
    u32 count = 0;
    bool closed = false;
    std::atomic<u32>* destroy_counter = nullptr;
};

struct DummyMutex
{
    KObject base{};
};

void DestroyPort(KObject* obj)
{
    auto* port = reinterpret_cast<Port*>(obj);
    {
        std::lock_guard<std::mutex> lk(port->mu);
        port->closed = true;
        port->count = 0;
    }
    port->cv.notify_all();
    if (port->destroy_counter != nullptr)
        port->destroy_counter->fetch_add(1u, std::memory_order_acq_rel);
    delete port;
}

void DestroyDummyMutex(KObject* obj)
{
    delete reinterpret_cast<DummyMutex*>(obj);
}

void ClosePort(Port* port)
{
    {
        std::lock_guard<std::mutex> lk(port->mu);
        port->closed = true;
        port->head = 0;
        port->tail = 0;
        port->count = 0;
    }
    port->cv.notify_all();
}

bool TryPost(Port* port, const Packet& p)
{
    std::lock_guard<std::mutex> lk(port->mu);
    if (port->closed || port->count >= kIocpRingCap)
        return false;
    port->slots[port->head] = p;
    port->head = (port->head + 1u) % kIocpRingCap;
    ++port->count;
    port->cv.notify_one();
    return true;
}

bool TryPop(Port* port, Packet* out)
{
    std::lock_guard<std::mutex> lk(port->mu);
    if (port->closed || port->count == 0)
        return false;
    *out = port->slots[port->tail];
    port->tail = (port->tail + 1u) % kIocpRingCap;
    --port->count;
    return true;
}

Handle DecodeWin32Iocp(u64 tagged)
{
    Handle decoded = kHandleInvalid;
    return HandleDecodeTagged(tagged, kWin32IocpBase, &decoded) ? decoded : kHandleInvalid;
}

// Mirrors `subsystems::win32::DuplicateIocpHandleForProcess`:
// pins & validates `KObjectType::Iocp` + `kHandleRightDuplicate` BEFORE calling
// `HandleTableDuplicate*`, preventing cross-type spoofing on the 0xB00 band.
i64 DuplicateIocpHandle(HandleTable& src, HandleTable& dst, u64 tagged, u64 requested_rights)
{
    const Handle ipc_h = DecodeWin32Iocp(tagged);
    if (ipc_h == kHandleInvalid)
        return -1;
    KObject* pin = HandleTableLookupRef(src, ipc_h, KObjectType::Iocp, kHandleRightDuplicate);
    if (pin == nullptr)
        return -1;
    auto dup_r = (requested_rights == 0) ? HandleTableDuplicate(src, dst, ipc_h)
                                         : HandleTableDuplicateRights(src, dst, ipc_h, requested_rights);
    KObjectRelease(pin);
    if (!dup_r.has_value())
        return -1;
    u64 out_tagged = 0;
    if (!HandleEncodeTagged(dup_r.value(), kWin32IocpBase, &out_tagged))
        return -1;
    return static_cast<i64>(out_tagged);
}

// Mirrors `subsystems::win32::CloseIocpHandleForProcess`.
bool CloseIocpHandle(HandleTable& table, u64 tagged)
{
    const Handle ipc_h = DecodeWin32Iocp(tagged);
    if (ipc_h == kHandleInvalid)
        return false;
    auto detached = HandleTableDetach(table, ipc_h, KObjectType::Iocp, kHandleRightDestroy);
    if (!detached.has_value() || detached.value() == nullptr)
        return false;
    KObject* obj = detached.value();
    if (KObjectHandleCount(obj) == 0)
        ClosePort(reinterpret_cast<Port*>(obj));
    KObjectRelease(obj);
    return true;
}

// Mirrors `subsystems::win32::SysIocpGetCount`.
i64 GetCount(HandleTable& table, u64 tagged)
{
    const Handle ipc_h = DecodeWin32Iocp(tagged);
    if (ipc_h == kHandleInvalid)
        return -1;
    KObject* pin = HandleTableLookupRef(table, ipc_h, KObjectType::Iocp, kHandleRightRead);
    if (pin == nullptr)
        return -1;
    auto* port = reinterpret_cast<Port*>(pin);
    bool is_closed = false;
    u32 count = 0;
    {
        std::lock_guard<std::mutex> lk(port->mu);
        is_closed = port->closed;
        count = port->count;
    }
    KObjectRelease(pin);
    return is_closed ? -1 : static_cast<i64>(count);
}

// Mirrors `subsystems::win32::IocpDrainBoundedForProcess`.
u32 DrainBounded(HandleTable& table, u64 tagged, Packet* out, u32 max_count)
{
    if (out == nullptr || max_count == 0)
        return 0;
    const Handle ipc_h = DecodeWin32Iocp(tagged);
    if (ipc_h == kHandleInvalid)
        return 0;
    KObject* pin = HandleTableLookupRef(table, ipc_h, KObjectType::Iocp, kHandleRightRead);
    if (pin == nullptr)
        return 0;
    auto* port = reinterpret_cast<Port*>(pin);
    const u32 cap = (max_count > kIocpRingCap) ? kIocpRingCap : max_count;
    u32 drained = 0;
    while (drained < cap)
    {
        if (!TryPop(port, &out[drained]))
            break;
        ++drained;
    }
    KObjectRelease(pin);
    return drained;
}

} // namespace iocp_w22

void TestIocpDuplicateTypeSafetyCountAndBoundedDrain()
{
    using namespace iocp_w22;

    HandleTable table{};
    std::atomic<u32> destroys{0};

    // 1. Insert a Mutex handle and verify forging a 0xB00 IOCP tag for its
    //    (slot, gen) is strictly refused by DuplicateIocpHandle / GetCount / Close.
    auto* mtx = new DummyMutex{};
    KObjectInit(&mtx->base, KObjectType::Mutex, &DestroyDummyMutex);
    auto mtx_h = HandleTableInsert(table, &mtx->base, kHandleRightDuplicate | kHandleRightDestroy | kHandleRightWait);
    EXPECT_TRUE(mtx_h.has_value());
    u64 forged_iocp_tag = 0;
    EXPECT_TRUE(HandleEncodeTagged(mtx_h.value(), kWin32IocpBase, &forged_iocp_tag));
    EXPECT_EQ(DuplicateIocpHandle(table, table, forged_iocp_tag, 0), -1);
    EXPECT_EQ(GetCount(table, forged_iocp_tag), -1);
    EXPECT_FALSE(CloseIocpHandle(table, forged_iocp_tag));

    // 2. Create real IOCP port, duplicate twice (full rights + read-only narrowed).
    auto* port = new Port{};
    port->destroy_counter = &destroys;
    KObjectInit(&port->base, KObjectType::Iocp, &DestroyPort);
    const u64 full_rights =
        kHandleRightRead | kHandleRightWrite | kHandleRightWait | kHandleRightDuplicate | kHandleRightDestroy;
    auto h1_raw = HandleTableInsert(table, &port->base, full_rights);
    EXPECT_TRUE(h1_raw.has_value());
    u64 h1 = 0;
    EXPECT_TRUE(HandleEncodeTagged(h1_raw.value(), kWin32IocpBase, &h1));

    const i64 h2_signed = DuplicateIocpHandle(table, table, h1, 0);
    EXPECT_TRUE(h2_signed > 0);
    const u64 h2 = static_cast<u64>(h2_signed);

    const i64 h3_signed = DuplicateIocpHandle(table, table, h1, kHandleRightRead | kHandleRightDestroy);
    EXPECT_TRUE(h3_signed > 0);
    const u64 h3 = static_cast<u64>(h3_signed);

    EXPECT_EQ(KObjectHandleCount(&port->base), 3u);
    EXPECT_EQ(KObjectRefcount(&port->base), 3u);

    // Narrowed handle h3 lacks kHandleRightDuplicate and kHandleRightWrite.
    EXPECT_EQ(DuplicateIocpHandle(table, table, h3, 0), -1);
    EXPECT_EQ(HandleTableLookupRef(table, DecodeWin32Iocp(h3), KObjectType::Iocp, kHandleRightWrite), nullptr);

    // 3. Post 5 completions, close h1, verify completions & GetCount stay intact!
    for (u64 i = 0; i < 5; ++i)
    {
        EXPECT_TRUE(TryPost(port, Packet{0x100ULL + i, 0x2000ULL + i, 64ULL + i, 0u}));
    }
    EXPECT_EQ(GetCount(table, h1), 5);
    EXPECT_TRUE(CloseIocpHandle(table, h1));
    EXPECT_EQ(KObjectHandleCount(&port->base), 2u);
    EXPECT_FALSE(port->closed);
    EXPECT_EQ(GetCount(table, h2), 5);
    EXPECT_EQ(GetCount(table, h3), 5);

    // 4. Bounded FIFO batch drain in chunks of 2, 2, 1, 0 (including cap > 32 clamp).
    Packet batch[4]{};
    EXPECT_EQ(DrainBounded(table, h3, batch, 2u), 2u);
    EXPECT_EQ(batch[0].key, 0x100ULL);
    EXPECT_EQ(batch[1].key, 0x101ULL);
    EXPECT_EQ(GetCount(table, h2), 3);

    EXPECT_EQ(DrainBounded(table, h2, batch, 2u), 2u);
    EXPECT_EQ(batch[0].key, 0x102ULL);
    EXPECT_EQ(batch[1].key, 0x103ULL);
    EXPECT_EQ(GetCount(table, h3), 1);

    Packet tail_batch[32]{};
    EXPECT_EQ(DrainBounded(table, h3, tail_batch, 100u), 1u); // clamps 100 -> 32 safely
    EXPECT_EQ(tail_batch[0].key, 0x104ULL);
    EXPECT_EQ(GetCount(table, h2), 0);
    EXPECT_EQ(DrainBounded(table, h2, tail_batch, 4u), 0u);

    // 5. Close h2 -> port stays open because h3 is still live.
    EXPECT_TRUE(CloseIocpHandle(table, h2));
    EXPECT_EQ(KObjectHandleCount(&port->base), 1u);
    EXPECT_FALSE(port->closed);
    EXPECT_TRUE(TryPost(port, Packet{0xBEEFULL, 0xCAFEULL, 128ULL, 0u}));
    EXPECT_EQ(GetCount(table, h3), 1);

    // 6. Take a transient lookup pin on h3 (simulating a parked IocpWait),
    //    close h3 (last handle): handle_count hits 0 -> port closes immediately,
    //    storage survives until pin releases -> destroy runs exactly once.
    KObject* wait_pin = HandleTableLookupRef(table, DecodeWin32Iocp(h3), KObjectType::Iocp, kHandleRightRead);
    EXPECT_EQ(wait_pin, &port->base);
    EXPECT_EQ(KObjectHandleCount(&port->base), 1u);
    EXPECT_EQ(KObjectRefcount(&port->base), 2u);

    EXPECT_TRUE(CloseIocpHandle(table, h3));
    EXPECT_EQ(KObjectHandleCount(&port->base), 0u);
    EXPECT_EQ(KObjectRefcount(&port->base), 1u);
    EXPECT_TRUE(port->closed);
    EXPECT_EQ(destroys.load(std::memory_order_acquire), 0u);

    KObjectRelease(wait_pin);
    EXPECT_EQ(destroys.load(std::memory_order_acquire), 1u);

    HandleTableDrain(table);
}

// Mirrors `subsystems::win32::IocpAdjustAssociationCount` safe unsigned negation.
void TestIocpAssociationCountInt32MinSafety()
{
    auto adjust = [](u32& assoc, i32 delta)
    {
        if (delta == 0)
            return;
        if (delta > 0)
        {
            const u32 add = static_cast<u32>(delta);
            if (assoc <= (~u32(0)) - add)
                assoc += add;
        }
        else
        {
            const u32 sub = static_cast<u32>(0u - static_cast<u32>(delta));
            assoc = (assoc > sub) ? (assoc - sub) : 0u;
        }
    };

    u32 assoc = 0u;
    adjust(assoc, 5);
    EXPECT_EQ(assoc, 5u);
    adjust(assoc, -3);
    EXPECT_EQ(assoc, 2u);

    // INT32_MIN (-2147483648) must NOT trigger signed-overflow UB on `-delta`.
    constexpr i32 kInt32Min = static_cast<i32>(0x80000000u);
    constexpr i32 kInt32Max = 0x7FFFFFFF;
    adjust(assoc, kInt32Min);
    EXPECT_EQ(assoc, 0u);

    // Large positive count followed by INT32_MIN reduces by exactly 2^31.
    assoc = 0x90000005u;
    adjust(assoc, kInt32Min);
    EXPECT_EQ(assoc, 0x10000005u);

    // Positive saturation guard: adding INT32_MAX when it would wrap leaves value intact.
    assoc = 0xFFFFFF00u;
    adjust(assoc, kInt32Max);
    EXPECT_EQ(assoc, 0xFFFFFF00u);
    adjust(assoc, 0);
    EXPECT_EQ(assoc, 0xFFFFFF00u);
}

// ===========================================================================
// Part 2: FLS callback validation, unallocated rejection & safe collection
// ===========================================================================

namespace fls_w22
{

constexpr u32 kFlsCap = 32u;
constexpr u32 kFiberCap = 8u;
constexpr u32 kFiberNone = 0xFFu;
constexpr u32 kErrSuccess = 0u;
constexpr u32 kErrNoMem = 8u;
constexpr u32 kErrInvalidParam = 87u;

struct Fiber
{
    bool in_use = false;
    u64 vals[kFlsCap]{};
    u64 gens[kFlsCap]{};
};

struct Task
{
    bool alive = true;
    u32 active_fiber = kFiberNone;
    Fiber fibers[kFiberCap]{};
    u64 fb_vals[kFlsCap]{};
    u64 fb_gens[kFlsCap]{};
    u32 last_error = 0;
};

struct FlsProcessLedger
{
    bool user_is_pe32 = false;
    u32 in_use_mask = 0;
    u64 slot_gen[kFlsCap]{};
    u64 slot_cb[kFlsCap]{};
    std::vector<Task*> tasks;

    i64 DoFlsAlloc(Task* self, u64 cleanup_cb)
    {
        if (cleanup_cb != 0 && !IsUserAddressRangeForMode(cleanup_cb, 1, user_is_pe32))
        {
            self->last_error = kErrInvalidParam;
            return -1;
        }
        u32 slot = kFlsCap;
        for (u32 i = 0; i < kFlsCap; ++i)
        {
            if ((in_use_mask & (1u << i)) == 0)
            {
                slot = i;
                break;
            }
        }
        if (slot == kFlsCap)
        {
            self->last_error = kErrNoMem;
            return -1;
        }
        in_use_mask |= (1u << slot);
        u64 next = slot_gen[slot] + 1;
        if (next == 0)
            next = 1;
        slot_gen[slot] = next;
        slot_cb[slot] = cleanup_cb;
        SetTaskSlot(self, slot, next, 0);
        return static_cast<i64>(slot);
    }

    static void SetTaskSlot(Task* t, u32 slot, u64 gen, u64 val)
    {
        if (t->active_fiber != kFiberNone)
        {
            t->fibers[t->active_fiber].vals[slot] = val;
            t->fibers[t->active_fiber].gens[slot] = gen;
        }
        else
        {
            t->fb_vals[slot] = val;
            t->fb_gens[slot] = gen;
        }
    }

    i64 DoFlsSet(Task* self, u32 idx, u64 val)
    {
        if (idx >= kFlsCap || (in_use_mask & (1u << idx)) == 0)
        {
            self->last_error = kErrInvalidParam;
            return -1;
        }
        SetTaskSlot(self, idx, slot_gen[idx], val);
        return 0;
    }

    u64 DoFlsGet(Task* self, u32 idx)
    {
        if (idx >= kFlsCap || (in_use_mask & (1u << idx)) == 0)
        {
            self->last_error = kErrInvalidParam;
            return 0;
        }
        const u64 gen = slot_gen[idx];
        self->last_error = kErrSuccess;
        if (self->active_fiber != kFiberNone)
        {
            const auto& f = self->fibers[self->active_fiber];
            return (f.gens[idx] == gen) ? f.vals[idx] : 0;
        }
        return (self->fb_gens[idx] == gen) ? self->fb_vals[idx] : 0;
    }

    // Mirrors `DoFlsFree` + `DrainFlsSlotChunk` multi-round contract:
    // keeps `in_use_mask` and `slot_gen[idx]` live while more pending callbacks
    // remain beyond `cap`; clears `in_use_mask` and advances `slot_gen[idx]`
    // ONLY once every matching fiber/thread value has been drained (`exhausted`).
    u32 CollectForFree(u32 idx, FlsCallbackPair* out, u32 max_out)
    {
        if (idx >= kFlsCap || (in_use_mask & (1u << idx)) == 0)
            return 0xFFFFFFFFu;
        const u64 cb = slot_cb[idx];
        const u64 cur_gen = slot_gen[idx];
        const bool wants = (out != nullptr && max_out != 0);
        if (!wants)
        {
            in_use_mask &= ~(1u << idx);
            slot_gen[idx] = (slot_gen[idx] + 1 == 0) ? 1 : (slot_gen[idx] + 1);
            slot_cb[idx] = 0;
            for (Task* t : tasks)
            {
                if (!t->alive)
                    continue;
                if (t->fb_gens[idx] == cur_gen)
                {
                    t->fb_vals[idx] = 0;
                    t->fb_gens[idx] = 0;
                }
                for (u32 f = 0; f < kFiberCap; ++f)
                {
                    if (t->fibers[f].in_use && t->fibers[f].gens[idx] == cur_gen)
                    {
                        t->fibers[f].vals[idx] = 0;
                        t->fibers[f].gens[idx] = 0;
                    }
                }
            }
            return 0;
        }

        const u32 cap = (max_out > kFlsMaxDrainPairs) ? kFlsMaxDrainPairs : max_out;
        constexpr u32 kChunk = 8u;
        u32 total_written = 0;
        bool all_drained = false;
        while (total_written < cap)
        {
            const u32 chunk = ((cap - total_written) > kChunk) ? kChunk : (cap - total_written);
            u32 raw_count = 0;
            bool hit_chunk_cap = false;
            for (Task* t : tasks)
            {
                if (!t->alive)
                    continue;
                if (t->fb_gens[idx] == cur_gen)
                {
                    const u64 v = t->fb_vals[idx];
                    if (v != 0 && cb != 0)
                    {
                        if (raw_count >= chunk)
                        {
                            hit_chunk_cap = true;
                            break;
                        }
                        if (IsUserAddressRangeForMode(cb, 1, user_is_pe32))
                            out[total_written++] = FlsCallbackPair{cb, v};
                        ++raw_count;
                    }
                    t->fb_vals[idx] = 0;
                    t->fb_gens[idx] = 0;
                }
                for (u32 f = 0; f < kFiberCap; ++f)
                {
                    if (!t->fibers[f].in_use || t->fibers[f].gens[idx] != cur_gen)
                        continue;
                    const u64 v = t->fibers[f].vals[idx];
                    if (v != 0 && cb != 0)
                    {
                        if (raw_count >= chunk)
                        {
                            hit_chunk_cap = true;
                            break;
                        }
                        if (IsUserAddressRangeForMode(cb, 1, user_is_pe32))
                            out[total_written++] = FlsCallbackPair{cb, v};
                        ++raw_count;
                    }
                    t->fibers[f].vals[idx] = 0;
                    t->fibers[f].gens[idx] = 0;
                }
                if (hit_chunk_cap)
                    break;
            }
            if (!hit_chunk_cap && raw_count < chunk)
            {
                all_drained = true;
                break;
            }
        }
        if (all_drained)
        {
            in_use_mask &= ~(1u << idx);
            slot_gen[idx] = (slot_gen[idx] + 1 == 0) ? 1 : (slot_gen[idx] + 1);
            slot_cb[idx] = 0;
        }
        return total_written;
    }

    // Mirrors `CollectFlsCallbacksForTaskDrain` for ExitThread / fiber teardown.
    u32 CollectForTaskDrain(Task* self, FlsCallbackPair* out, u32 max_out)
    {
        if (self == nullptr || out == nullptr || max_out == 0)
            return 0;
        const u32 cap = (max_out > kFlsMaxDrainPairs) ? kFlsMaxDrainPairs : max_out;
        u32 written = 0;
        auto drain_arr = [&](u64 vals[kFlsCap], u64 gens[kFlsCap]) -> bool
        {
            for (u32 s = 0; s < kFlsCap; ++s)
            {
                if ((in_use_mask & (1u << s)) == 0 || gens[s] != slot_gen[s])
                    continue;
                const u64 v = vals[s];
                const u64 cb = slot_cb[s];
                if (v != 0 && cb != 0 && IsUserAddressRangeForMode(cb, 1, user_is_pe32))
                {
                    if (written >= cap)
                        return false;
                    out[written++] = FlsCallbackPair{cb, v};
                }
                vals[s] = 0;
                gens[s] = 0;
            }
            return true;
        };
        if (!drain_arr(self->fb_vals, self->fb_gens))
            return written;
        for (u32 f = 0; f < kFiberCap; ++f)
        {
            if (self->fibers[f].in_use && !drain_arr(self->fibers[f].vals, self->fibers[f].gens))
                return written;
        }
        return written;
    }
};

} // namespace fls_w22

void TestFlsCallbackValidationAndCollection()
{
    using namespace fls_w22;
    static_assert(sizeof(FlsCallbackPair) == 16);

    // 1. x64 mode: kernel VA & non-canonical VA rejected; valid x64 user VA & NULL accepted.
    FlsProcessLedger x64_proc{};
    x64_proc.user_is_pe32 = false;
    Task t1{};
    Task t2{};
    x64_proc.tasks.push_back(&t1);
    x64_proc.tasks.push_back(&t2);

    EXPECT_EQ(x64_proc.DoFlsAlloc(&t1, 0xFFFF800000100000ULL), -1);
    EXPECT_EQ(t1.last_error, kErrInvalidParam);
    EXPECT_EQ(x64_proc.DoFlsAlloc(&t1, 0x0000800000001000ULL), -1);
    EXPECT_EQ(t1.last_error, kErrInvalidParam);
    EXPECT_EQ(x64_proc.in_use_mask, 0u);

    // NULL callback (fiber_smoke compatibility) succeeds.
    const i64 slot_null_cb = x64_proc.DoFlsAlloc(&t1, 0ULL);
    EXPECT_EQ(slot_null_cb, 0);

    // High canonical x64 user VA (>4 GiB) succeeds in x64 mode.
    constexpr u64 kHighUserCb = 0x0000000200004000ULL;
    const i64 slot_high = x64_proc.DoFlsAlloc(&t1, kHighUserCb);
    EXPECT_EQ(slot_high, 1);

    // 2. PE32 mode rejects >4 GiB callback VA, accepts low 32-bit user VA.
    FlsProcessLedger pe32_proc{};
    pe32_proc.user_is_pe32 = true;
    Task t32{};
    pe32_proc.tasks.push_back(&t32);
    EXPECT_EQ(pe32_proc.DoFlsAlloc(&t32, kHighUserCb), -1);
    EXPECT_EQ(t32.last_error, kErrInvalidParam);
    const i64 slot_pe32 = pe32_proc.DoFlsAlloc(&t32, 0x00401234ULL);
    EXPECT_EQ(slot_pe32, 0);

    // 3. Unallocated-slot rejection on FlsSetValue / FlsGetValue.
    EXPECT_EQ(x64_proc.DoFlsSet(&t1, 7u, 0xCAFEULL), -1);
    EXPECT_EQ(t1.last_error, kErrInvalidParam);
    EXPECT_EQ(x64_proc.DoFlsGet(&t1, 7u), 0ULL);
    EXPECT_EQ(t1.last_error, kErrInvalidParam);

    // Allocated slot with NULL value returns 0 with ERROR_SUCCESS.
    t1.last_error = kErrInvalidParam;
    EXPECT_EQ(x64_proc.DoFlsGet(&t1, static_cast<u32>(slot_high)), 0ULL);
    EXPECT_EQ(t1.last_error, kErrSuccess);

    // 4. Populate fiber + plain-thread values, collect on FlsFree, confirm once-only.
    t1.fibers[0].in_use = true;
    t1.fibers[1].in_use = true;
    t1.active_fiber = 0;
    EXPECT_EQ(x64_proc.DoFlsSet(&t1, static_cast<u32>(slot_high), 0xAAA1ULL), 0);
    t1.active_fiber = 1;
    EXPECT_EQ(x64_proc.DoFlsSet(&t1, static_cast<u32>(slot_high), 0ULL), 0); // NULL must skip
    EXPECT_EQ(x64_proc.DoFlsSet(&t2, static_cast<u32>(slot_high), 0xBBB2ULL), 0);

    FlsCallbackPair collected[8]{};
    const u32 n_free = x64_proc.CollectForFree(static_cast<u32>(slot_high), collected, 8u);
    EXPECT_EQ(n_free, 2u);
    EXPECT_EQ(collected[0].callback_va, kHighUserCb);
    EXPECT_EQ(collected[0].value, 0xAAA1ULL);
    EXPECT_EQ(collected[1].callback_va, kHighUserCb);
    EXPECT_EQ(collected[1].value, 0xBBB2ULL);

    // Freed slot now rejects FlsGet/FlsSet and double-free.
    EXPECT_EQ(x64_proc.DoFlsGet(&t1, static_cast<u32>(slot_high)), 0ULL);
    EXPECT_EQ(t1.last_error, kErrInvalidParam);
    EXPECT_EQ(x64_proc.DoFlsSet(&t1, static_cast<u32>(slot_high), 0x1234ULL), -1);
    EXPECT_EQ(x64_proc.CollectForFree(static_cast<u32>(slot_high), collected, 8u), 0xFFFFFFFFu);

    // 5. Thread-exit drain collects remaining active slots across fallback + fibers
    //    and leaves nothing to re-fire on a second drain.
    const i64 slot_exit = x64_proc.DoFlsAlloc(&t1, 0x00409000ULL);
    EXPECT_TRUE(slot_exit >= 0);
    t1.active_fiber = 0;
    EXPECT_EQ(x64_proc.DoFlsSet(&t1, static_cast<u32>(slot_exit), 0xE001ULL), 0);
    t1.active_fiber = 1;
    EXPECT_EQ(x64_proc.DoFlsSet(&t1, static_cast<u32>(slot_exit), 0xE002ULL), 0);

    const u32 n_exit = x64_proc.CollectForTaskDrain(&t1, collected, 8u);
    EXPECT_EQ(n_exit, 2u);
    EXPECT_EQ(collected[0].callback_va, 0x00409000ULL);
    EXPECT_EQ(collected[0].value, 0xE001ULL);
    EXPECT_EQ(collected[1].callback_va, 0x00409000ULL);
    EXPECT_EQ(collected[1].value, 0xE002ULL);
    EXPECT_EQ(x64_proc.CollectForTaskDrain(&t1, collected, 8u), 0u);

    // Legacy 1-arg free (null out buffer) still zeroes values cleanly.
    EXPECT_EQ(x64_proc.DoFlsSet(&t2, static_cast<u32>(slot_exit), 0xE003ULL), 0);
    EXPECT_EQ(x64_proc.CollectForFree(static_cast<u32>(slot_exit), nullptr, 0u), 0u);
    EXPECT_EQ(t2.fb_vals[static_cast<u32>(slot_exit)], 0ULL);
    EXPECT_EQ(x64_proc.CollectForFree(static_cast<u32>(slot_null_cb), nullptr, 0u), 0u);

    // 6. Exhaust all 32 slots -> 33rd fails with ERROR_NOT_ENOUGH_MEMORY.
    for (u32 i = 0; i < kFlsCap; ++i)
    {
        EXPECT_EQ(x64_proc.DoFlsAlloc(&t1, 0ULL), static_cast<i64>(i));
    }
    EXPECT_EQ(x64_proc.DoFlsAlloc(&t1, 0ULL), -1);
    EXPECT_EQ(t1.last_error, kErrNoMem);
}

// ===========================================================================
// Part 3: APC strict FIFO queue/drain, handle/TID validation, NtTestAlert,
//         and alertable SleepEx / WaitForSingleObjectEx / WaitForMultipleObjectsEx
// ===========================================================================

namespace apc_w22
{

constexpr u32 kApcSlotCap = 16u;
constexpr u64 kWin32ThreadBase = 0x400ULL;
constexpr u64 kWin32ThreadCap = 24ULL;
constexpr u32 kWaitObject0 = 0x00000000u;
constexpr u32 kWaitIoCompletion = 0x000000C0u;
constexpr u32 kWaitTimeout = 0x00000102u;
constexpr u32 kWaitFailed = 0xFFFFFFFFu;
constexpr u32 kInfinite = 0xFFFFFFFFu;
constexpr u32 kStatusSuccess = 0x00000000u;
constexpr u32 kStatusUserApc = 0x000000C0u;
constexpr u32 kStatusAlerted = 0x00000101u;

struct ApcSlot
{
    u64 target_tid = 0;
    u64 pfn = 0;
    u64 data = 0;
    u64 arg1 = 0;
    u64 arg2 = 0;
    u8 in_use = 0;
};

struct Win32ThreadRow
{
    bool in_use = false;
    bool creating = false;
    bool handle_open = false;
    bool exited = false;
    u64 tid = 0;
};

struct ProcessApcKernel
{
    bool user_is_pe32 = false;
    std::mutex mu;
    ApcSlot apc_slots[kApcSlotCap]{};
    Win32ThreadRow win32_threads[kWin32ThreadCap]{};
    std::vector<u64> live_same_proc_tids;
    std::array<bool, 16> alerted{}; // indexed by tid % 16

    static bool TidIsSelfSentinel(u64 tid)
    {
        return tid == 0 || tid == static_cast<u64>(-1) || tid == static_cast<u64>(-2) || tid == 0xFFFFFFFFULL ||
               tid == 0xFFFFFFFEULL;
    }

    bool BelongsToProcess(u64 tid) const
    {
        for (u64 live : live_same_proc_tids)
        {
            if (live == tid)
                return true;
        }
        return false;
    }

    // Mirrors `ResolveSameProcessTargetTid` in `kernel/subsystems/win32/apc_syscall.cpp`.
    bool ResolveTargetTid(u64 raw_target, u64 self_tid, u64* out_tid) const
    {
        if (out_tid == nullptr || self_tid == ~u64(0))
            return false;
        if (TidIsSelfSentinel(raw_target))
        {
            *out_tid = self_tid;
            return true;
        }
        if (raw_target >= kWin32ThreadBase && raw_target < kWin32ThreadBase + kWin32ThreadCap)
        {
            const u64 slot = raw_target - kWin32ThreadBase;
            const auto& h = win32_threads[slot];
            if (h.in_use)
            {
                if (!h.handle_open || h.creating || h.exited || h.tid == 0 || h.tid == ~u64(0))
                    return false;
                if (h.tid != self_tid && !BelongsToProcess(h.tid))
                    return false;
                *out_tid = h.tid;
                return true;
            }
        }
        if (raw_target == self_tid)
        {
            *out_tid = self_tid;
            return true;
        }
        if (raw_target == ~u64(0) || !BelongsToProcess(raw_target))
            return false;
        *out_tid = raw_target;
        return true;
    }

    u32 CompactLocked()
    {
        u32 write_idx = 0;
        for (u32 read_idx = 0; read_idx < kApcSlotCap; ++read_idx)
        {
            if (apc_slots[read_idx].in_use != 0)
            {
                if (write_idx != read_idx)
                {
                    apc_slots[write_idx] = apc_slots[read_idx];
                    apc_slots[read_idx] = ApcSlot{};
                }
                ++write_idx;
            }
        }
        return write_idx;
    }

    i64 DoQueueUserApc(u64 self_tid, u64 raw_target, u64 pfn, u64 data, u64 arg1 = 0, u64 arg2 = 0)
    {
        if (pfn == 0 || !IsUserAddressRangeForMode(pfn, 1, user_is_pe32))
            return -1;
        u64 target_tid = 0;
        if (!ResolveTargetTid(raw_target, self_tid, &target_tid))
            return -1;
        std::lock_guard<std::mutex> lk(mu);
        const u32 tail = CompactLocked();
        if (tail >= kApcSlotCap)
            return -1;
        apc_slots[tail] = ApcSlot{target_tid, pfn, data, arg1, arg2, 1u};
        return 0;
    }

    i64 DoDrainUserApc(u64 self_tid, u64* out_pfn, u64* out_data, u64* out_arg1, u64* out_arg2, bool probe_ok = true)
    {
        if (out_pfn == nullptr || out_data == nullptr || self_tid == ~u64(0) || !probe_ok)
            return -1;
        std::lock_guard<std::mutex> lk(mu);
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (apc_slots[i].in_use != 0 && apc_slots[i].target_tid == self_tid)
            {
                *out_pfn = apc_slots[i].pfn;
                *out_data = apc_slots[i].data;
                if (out_arg1 != nullptr)
                    *out_arg1 = apc_slots[i].arg1;
                if (out_arg2 != nullptr)
                    *out_arg2 = apc_slots[i].arg2;
                for (u32 j = i + 1u; j < kApcSlotCap; ++j)
                    apc_slots[j - 1u] = apc_slots[j];
                apc_slots[kApcSlotCap - 1u] = ApcSlot{};
                return 1;
            }
        }
        return 0;
    }

    u32 PendingCount(u64 self_tid)
    {
        std::lock_guard<std::mutex> lk(mu);
        u32 n = 0;
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (apc_slots[i].in_use != 0 && apc_slots[i].target_tid == self_tid)
                ++n;
        }
        return n;
    }

    void SetAlerted(u64 tid)
    {
        std::lock_guard<std::mutex> lk(mu);
        alerted[tid % alerted.size()] = true;
    }

    u32 NtDoTestAlert(u64 self_tid)
    {
        std::lock_guard<std::mutex> lk(mu);
        const bool was_alerted = alerted[self_tid % alerted.size()];
        alerted[self_tid % alerted.size()] = false;
        bool has_apc = false;
        for (u32 i = 0; i < kApcSlotCap; ++i)
        {
            if (apc_slots[i].in_use != 0 && apc_slots[i].target_tid == self_tid)
            {
                has_apc = true;
                break;
            }
        }
        if (was_alerted)
            return kStatusAlerted;
        if (has_apc)
            return kStatusUserApc;
        return kStatusSuccess;
    }
};

struct UserSyncClient
{
    explicit UserSyncClient(ProcessApcKernel& k_ref) : kernel(k_ref) {}

    ProcessApcKernel& kernel;
    std::mutex log_mu{};
    std::vector<u64> delivered_data{};

    u32 DrainUserApcs(u64 self_tid)
    {
        u32 fired = 0;
        for (u32 round = 0; round < 64u; ++round)
        {
            u64 pfn = 0;
            u64 data = 0;
            u64 arg1 = 0;
            u64 arg2 = 0;
            if (kernel.DoDrainUserApc(self_tid, &pfn, &data, &arg1, &arg2) != 1)
                break;
            if (pfn != 0)
            {
                std::lock_guard<std::mutex> lk(log_mu);
                delivered_data.push_back(data);
                ++fired;
            }
        }
        return fired;
    }

    // Mirrors `kernel32_sync.c::kernel32_test_alert`.
    u32 TestAlert(u64 self_tid)
    {
        u32 fired = DrainUserApcs(self_tid);
        const u32 alert_rv = kernel.NtDoTestAlert(self_tid);
        if (alert_rv == kStatusUserApc)
            fired += DrainUserApcs(self_tid);
        if (fired > 0)
            return kStatusUserApc;
        if (alert_rv == kStatusAlerted)
            return kStatusAlerted;
        return kStatusSuccess;
    }

    // Mirrors `kernel32_sync.c::WaitForSingleObjectEx` (including timeout==0 fix).
    u32 WaitForSingleObjectEx(u64 self_tid, std::atomic<bool>& signaled, u32 timeout_ms, bool alertable)
    {
        auto wait_once = [&](u32 ms) -> u32
        {
            if (signaled.load(std::memory_order_acquire))
                return kWaitObject0;
            if (ms == 0)
                return kWaitTimeout;
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            return signaled.load(std::memory_order_acquire) ? kWaitObject0 : kWaitTimeout;
        };
        if (!alertable)
            return wait_once(timeout_ms == kInfinite ? 10u : timeout_ms);
        if (DrainUserApcs(self_tid) > 0)
            return kWaitIoCompletion;
        if (timeout_ms == 0)
        {
            const u32 rv = wait_once(0);
            if (rv != kWaitTimeout)
                return rv;
            return (DrainUserApcs(self_tid) > 0) ? kWaitIoCompletion : kWaitTimeout;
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
            const u32 rv = wait_once(chunk);
            if (rv != kWaitTimeout)
                return rv;
            if (DrainUserApcs(self_tid) > 0)
                return kWaitIoCompletion;
            if (timeout_ms != kInfinite)
                remaining = (remaining <= chunk) ? 0u : (remaining - chunk);
        }
    }

    // Mirrors `kernel32_sync.c::kernel32_wait_multiple_objects_ex`.
    u32 WaitForMultipleObjectsEx(u64 self_tid, std::atomic<bool>* const* handles, u32 count, bool wait_all,
                                 u32 timeout_ms, bool alertable)
    {
        auto poll_multi = [&](u32 ms) -> u32
        {
            if (count == 0 || handles == nullptr)
                return kWaitFailed;
            auto check_now = [&]() -> u32
            {
                if (wait_all)
                {
                    for (u32 i = 0; i < count; ++i)
                    {
                        if (!handles[i]->load(std::memory_order_acquire))
                            return kWaitTimeout;
                    }
                    return kWaitObject0;
                }
                for (u32 i = 0; i < count; ++i)
                {
                    if (handles[i]->load(std::memory_order_acquire))
                        return kWaitObject0 + i;
                }
                return kWaitTimeout;
            };
            const u32 first = check_now();
            if (first != kWaitTimeout || ms == 0)
                return first;
            std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            return check_now();
        };

        if (!alertable || count == 0 || handles == nullptr)
            return poll_multi(timeout_ms == kInfinite ? 10u : timeout_ms);
        if (DrainUserApcs(self_tid) > 0)
            return kWaitIoCompletion;
        if (timeout_ms == 0)
        {
            const u32 rv = poll_multi(0);
            if (rv != kWaitTimeout)
                return rv;
            return (DrainUserApcs(self_tid) > 0) ? kWaitIoCompletion : kWaitTimeout;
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
            const u32 rv = poll_multi(chunk);
            if (rv != kWaitTimeout)
                return rv;
            if (DrainUserApcs(self_tid) > 0)
                return kWaitIoCompletion;
            if (timeout_ms != kInfinite)
                remaining = (remaining <= chunk) ? 0u : (remaining - chunk);
        }
    }

    // Mirrors `kernel32_sync.c::SleepEx`.
    u32 SleepEx(u64 self_tid, u32 ms, bool alertable)
    {
        if (alertable && DrainUserApcs(self_tid) > 0)
            return kWaitIoCompletion;
        if (!alertable)
        {
            if (ms > 0)
                std::this_thread::sleep_for(std::chrono::milliseconds(ms));
            return 0u;
        }
        if (ms == 0)
        {
            std::this_thread::yield();
            return (DrainUserApcs(self_tid) > 0) ? kWaitIoCompletion : 0u;
        }
        u32 remaining = ms;
        constexpr u32 kSliceMs = 10u;
        for (;;)
        {
            if (DrainUserApcs(self_tid) > 0)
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

} // namespace apc_w22

void TestApcFifoOrderingHandleValidationAndAlertableWaits()
{
    using namespace apc_w22;

    constexpr u64 kTidA = 10ULL;
    constexpr u64 kTidB = 11ULL;
    constexpr u64 kForeignTid = 99ULL;
    constexpr u64 kValidPfn = 0x00405000ULL;

    ProcessApcKernel k{};
    k.live_same_proc_tids = {kTidA, kTidB};
    // Slot 0 (handle 0x400): live open thread B.
    k.win32_threads[0] = Win32ThreadRow{true, false, true, false, kTidB};
    // Slot 1 (handle 0x401): closed thread handle for live thread B.
    k.win32_threads[1] = Win32ThreadRow{true, false, false, false, kTidB};
    // Slot 2 (handle 0x402): exited thread.
    k.win32_threads[2] = Win32ThreadRow{true, false, true, true, 12ULL};
    // Slot 3 (handle 0x403): half-constructed creating thread.
    k.win32_threads[3] = Win32ThreadRow{true, true, true, false, 13ULL};

    // 1. Strict target validation & pfn user-range validation.
    EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 0ULL, 0xFFFF800000001000ULL, 1ULL), -1); // kernel pfn
    EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 1ULL, kValidPfn, 1ULL), -1);             // closed handle
    EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 2ULL, kValidPfn, 1ULL), -1);             // exited thread
    EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 3ULL, kValidPfn, 1ULL), -1);             // creating thread
    EXPECT_EQ(k.DoQueueUserApc(kTidA, kForeignTid, kValidPfn, 1ULL), -1);                         // foreign process
    EXPECT_EQ(k.DoQueueUserApc(kTidA, ~u64(0), kValidPfn, 1ULL), 0); // -1 self pseudo-handle -> accepted for A
    u64 pfn = 0;
    u64 data = 0;
    EXPECT_EQ(k.DoDrainUserApc(kTidA, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 1ULL);

    // 2. Interleaved multi-thread FIFO test (regression test for slot-0 reuse inversion):
    //    Queue A1, B1 -> drain A1 (frees slot 0) -> queue B2, B3 via CreateThread handle 0x400.
    //    Draining B MUST produce [B1, B2, B3] in strict FIFO order!
    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0ULL, kValidPfn, 0xA001ULL), 0);
    EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 0ULL, kValidPfn, 0xB001ULL), 0);
    EXPECT_EQ(k.DoDrainUserApc(kTidA, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 0xA001ULL);

    EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 0ULL, kValidPfn, 0xB002ULL), 0);
    EXPECT_EQ(k.DoQueueUserApc(kTidA, kTidB, kValidPfn, 0xB003ULL), 0);
    EXPECT_EQ(k.PendingCount(kTidB), 3u);

    // Fail-fast bad user pointer probe MUST NOT drop B1!
    EXPECT_EQ(k.DoDrainUserApc(kTidB, &pfn, &data, nullptr, nullptr, /*probe_ok=*/false), -1);
    EXPECT_EQ(k.PendingCount(kTidB), 3u);

    EXPECT_EQ(k.DoDrainUserApc(kTidB, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 0xB001ULL);
    EXPECT_EQ(k.DoDrainUserApc(kTidB, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 0xB002ULL);
    EXPECT_EQ(k.DoDrainUserApc(kTidB, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 0xB003ULL);
    EXPECT_EQ(k.DoDrainUserApc(kTidB, &pfn, &data, nullptr, nullptr), 0);

    // 3. Single-thread interleaved FIFO: queue [A1, A2] -> drain A1 -> queue A3 -> must pop A2 then A3!
    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0xFFFFFFFEULL, kValidPfn, 0x101ULL), 0);
    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0xFFFFFFFEULL, kValidPfn, 0x102ULL), 0);
    EXPECT_EQ(k.DoDrainUserApc(kTidA, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 0x101ULL);
    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0xFFFFFFFEULL, kValidPfn, 0x103ULL), 0);
    EXPECT_EQ(k.DoDrainUserApc(kTidA, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 0x102ULL);
    EXPECT_EQ(k.DoDrainUserApc(kTidA, &pfn, &data, nullptr, nullptr), 1);
    EXPECT_EQ(data, 0x103ULL);

    // 4. kernel32_test_alert semantics (STATUS_SUCCESS, STATUS_ALERTED, STATUS_USER_APC).
    UserSyncClient client(k);
    EXPECT_EQ(client.TestAlert(kTidA), kStatusSuccess);
    k.SetAlerted(kTidA);
    EXPECT_EQ(client.TestAlert(kTidA), kStatusAlerted);
    EXPECT_EQ(client.TestAlert(kTidA), kStatusSuccess);

    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0ULL, kValidPfn, 0x555ULL), 0);
    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0ULL, kValidPfn, 0x666ULL), 0);
    k.SetAlerted(kTidA);
    client.delivered_data.clear();
    EXPECT_EQ(client.TestAlert(kTidA), kStatusUserApc);
    EXPECT_EQ(client.delivered_data.size(), 2u);
    EXPECT_EQ(client.delivered_data[0], 0x555ULL);
    EXPECT_EQ(client.delivered_data[1], 0x666ULL);
    EXPECT_EQ(client.TestAlert(kTidA), kStatusSuccess); // alert flag also cleared

    // 5. WaitForSingleObjectEx(signaled, 0, TRUE) regression check: returns WAIT_OBJECT_0!
    std::atomic<bool> ev1{true};
    EXPECT_EQ(client.WaitForSingleObjectEx(kTidA, ev1, 0u, true), kWaitObject0);
    ev1.store(false, std::memory_order_release);
    EXPECT_EQ(client.WaitForSingleObjectEx(kTidA, ev1, 0u, true), kWaitTimeout);

    // 6. WaitForMultipleObjectsEx alertable vs non-alertable + peer cross-thread delivery.
    std::atomic<bool> ev2{false};
    std::atomic<bool>* handles[2] = {&ev1, &ev2};

    client.delivered_data.clear();
    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0ULL, kValidPfn, 0x777ULL), 0);
    // Non-alertable wait MUST NOT drain APCs.
    EXPECT_EQ(client.WaitForMultipleObjectsEx(kTidA, handles, 2u, false, 0u, false), kWaitTimeout);
    EXPECT_EQ(client.delivered_data.size(), 0u);
    // Alertable wait drains APC and returns WAIT_IO_COMPLETION (0xC0).
    EXPECT_EQ(client.WaitForMultipleObjectsEx(kTidA, handles, 2u, false, 0u, true), kWaitIoCompletion);
    EXPECT_EQ(client.delivered_data.size(), 1u);
    EXPECT_EQ(client.delivered_data[0], 0x777ULL);

    // Signaled second handle with timeout == 0 & alertable == TRUE returns WAIT_OBJECT_0 + 1.
    ev2.store(true, std::memory_order_release);
    EXPECT_EQ(client.WaitForMultipleObjectsEx(kTidA, handles, 2u, false, 0u, true), kWaitObject0 + 1u);
    ev2.store(false, std::memory_order_release);

    // Peer thread queues APC via CreateThread handle 0x400 to break INFINITE WaitForMultipleObjectsEx on B!
    client.delivered_data.clear();
    std::thread peer_wfmo(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 0ULL, kValidPfn, 0x888ULL), 0);
        });
    EXPECT_EQ(client.WaitForMultipleObjectsEx(kTidB, handles, 2u, true, kInfinite, true), kWaitIoCompletion);
    peer_wfmo.join();
    EXPECT_EQ(client.delivered_data.size(), 1u);
    EXPECT_EQ(client.delivered_data[0], 0x888ULL);

    // 7. Alertable SleepEx(0, TRUE) and SleepEx(INFINITE, TRUE) peer wake.
    EXPECT_EQ(client.SleepEx(kTidA, 0u, true), 0u);
    client.delivered_data.clear();
    EXPECT_EQ(k.DoQueueUserApc(kTidA, 0ULL, kValidPfn, 0x999ULL), 0);
    EXPECT_EQ(client.SleepEx(kTidA, 0u, true), kWaitIoCompletion);
    EXPECT_EQ(client.delivered_data.size(), 1u);
    EXPECT_EQ(client.delivered_data[0], 0x999ULL);

    client.delivered_data.clear();
    std::thread peer_sleep(
        [&]()
        {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            EXPECT_EQ(k.DoQueueUserApc(kTidA, kWin32ThreadBase + 0ULL, kValidPfn, 0xAAAULL), 0);
        });
    EXPECT_EQ(client.SleepEx(kTidB, kInfinite, true), kWaitIoCompletion);
    peer_sleep.join();
    EXPECT_EQ(client.delivered_data.size(), 1u);
    EXPECT_EQ(client.delivered_data[0], 0xAAAULL);
}

void TestFlsMultiRoundFreeNeverDropsCallbacks()
{
    using namespace fls_w22;

    // Case A (non-multiple of cap): 13 live fiber/thread values across 2 tasks
    // drained with cap=4 -> rounds yield 4, 4, 4, 1; slot stays allocated until
    // round 4 so another thread's FlsAlloc cannot steal it mid-drain!
    {
        FlsProcessLedger proc{};
        Task t1{};
        Task t2{};
        proc.tasks.push_back(&t1);
        proc.tasks.push_back(&t2);

        constexpr u64 kCb = 0x0040ABCDULL;
        const i64 slot_i = proc.DoFlsAlloc(&t1, kCb);
        EXPECT_EQ(slot_i, 0);
        const u32 slot = static_cast<u32>(slot_i);

        // 1 plain-thread fallback on t1 + 8 fibers on t1 + 4 fibers on t2 = 13 values.
        EXPECT_EQ(proc.DoFlsSet(&t1, slot, 0x1000ULL), 0);
        for (u32 f = 0; f < kFiberCap; ++f)
        {
            t1.fibers[f].in_use = true;
            t1.active_fiber = f;
            EXPECT_EQ(proc.DoFlsSet(&t1, slot, 0x2000ULL + f), 0);
        }
        for (u32 f = 0; f < 4u; ++f)
        {
            t2.fibers[f].in_use = true;
            t2.active_fiber = f;
            EXPECT_EQ(proc.DoFlsSet(&t2, slot, 0x3000ULL + f), 0);
        }

        std::vector<u64> seen;
        FlsCallbackPair batch[4]{};
        // Round 1..3: full batches of 4; slot 0 MUST stay allocated!
        for (u32 r = 0; r < 3u; ++r)
        {
            const u32 n = proc.CollectForFree(slot, batch, 4u);
            EXPECT_EQ(n, 4u);
            EXPECT_TRUE((proc.in_use_mask & (1u << slot)) != 0u);
            for (u32 i = 0; i < n; ++i)
            {
                EXPECT_EQ(batch[i].callback_va, kCb);
                seen.push_back(batch[i].value);
            }
        }
        // Concurrent FlsAlloc while slot 0 is still draining MUST allocate slot 1, NOT 0!
        const i64 concurrent_slot = proc.DoFlsAlloc(&t2, 0ULL);
        EXPECT_EQ(concurrent_slot, 1);

        // Round 4: partial batch of 1 -> frees slot 0 and advances generation!
        const u32 n_last = proc.CollectForFree(slot, batch, 4u);
        EXPECT_EQ(n_last, 1u);
        EXPECT_TRUE((proc.in_use_mask & (1u << slot)) == 0u);
        seen.push_back(batch[0].value);

        // All 13 callbacks delivered with zero drops; double-free now fails.
        EXPECT_EQ(seen.size(), 13u);
        EXPECT_EQ(seen.front(), 0x1000ULL);
        EXPECT_EQ(seen.back(), 0x3003ULL);
        EXPECT_EQ(proc.CollectForFree(slot, batch, 4u), 0xFFFFFFFFu);
        EXPECT_EQ(proc.CollectForFree(static_cast<u32>(concurrent_slot), nullptr, 0u), 0u);
    }

    // Case B (exact multiple of cap): 8 values with cap=4 -> rounds yield 4, 4, 0;
    // slot frees on round 3 when 0 remaining values are observed!
    {
        FlsProcessLedger proc{};
        Task t1{};
        proc.tasks.push_back(&t1);

        constexpr u64 kCb = 0x0040EFEFULL;
        const i64 slot_i = proc.DoFlsAlloc(&t1, kCb);
        EXPECT_EQ(slot_i, 0);
        const u32 slot = static_cast<u32>(slot_i);

        for (u32 f = 0; f < kFiberCap; ++f)
        {
            t1.fibers[f].in_use = true;
            t1.active_fiber = f;
            EXPECT_EQ(proc.DoFlsSet(&t1, slot, 0x4000ULL + f), 0);
        }

        FlsCallbackPair batch[4]{};
        EXPECT_EQ(proc.CollectForFree(slot, batch, 4u), 4u);
        EXPECT_TRUE((proc.in_use_mask & (1u << slot)) != 0u);
        EXPECT_EQ(proc.CollectForFree(slot, batch, 4u), 4u);
        EXPECT_TRUE((proc.in_use_mask & (1u << slot)) != 0u);
        // Round 3 drains 0 (< 4) and releases slot 0 cleanly.
        EXPECT_EQ(proc.CollectForFree(slot, batch, 4u), 0u);
        EXPECT_TRUE((proc.in_use_mask & (1u << slot)) == 0u);
        EXPECT_EQ(proc.CollectForFree(slot, batch, 4u), 0xFFFFFFFFu);
    }
}

void TestApcNonSelfErrorCodeMapping()
{
    // Mirrors `kernel32_sync.c::win32_apc_errno_to_error`.
    auto map_err = [](i64 rv) -> u32
    {
        if (rv == -11 || rv == -12)
            return 8u; // ERROR_NOT_ENOUGH_MEMORY
        if (rv == -28)
            return 122u; // ERROR_INSUFFICIENT_BUFFER
        if (rv == -13)
            return 5u; // ERROR_ACCESS_DENIED
        if (rv == -22)
            return 87u; // ERROR_INVALID_PARAMETER
        return 6u;      // ERROR_INVALID_HANDLE
    };

    EXPECT_EQ(map_err(-11), 8u);
    EXPECT_EQ(map_err(-12), 8u);
    EXPECT_EQ(map_err(-28), 122u);
    EXPECT_EQ(map_err(-13), 5u);
    EXPECT_EQ(map_err(-22), 87u);
    EXPECT_EQ(map_err(-1), 6u);
}

} // namespace

int main()
{
    TestIocpDuplicateTypeSafetyCountAndBoundedDrain();
    TestIocpAssociationCountInt32MinSafety();
    TestFlsCallbackValidationAndCollection();
    TestFlsMultiRoundFreeNeverDropsCallbacks();
    TestApcFifoOrderingHandleValidationAndAlertableWaits();
    TestApcNonSelfErrorCodeMapping();
    return ::duetos_host_test::finish_main("test_win32_iocp_apc_wave22");
}

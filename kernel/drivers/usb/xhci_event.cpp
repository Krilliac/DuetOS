/*
 * DuetOS — xHCI driver: event-ring consumer + side cache.
 *
 * Sibling TU. Houses the one event-ring pop primitive every consumer
 * goes through (EventRingPopRouted), the synchronous waiters built on
 * it (WaitEvent, WaitControlTd, WaitCmdCompletion, XhciDisableSlot), and the
 * TU-private side cache that hands an event popped by one consumer
 * to the waiter that owns it.
 *
 * Two kinds of thread drain interrupter 0's ring concurrently: the
 * per-controller poll task (HidPollEntry) and any thread spinning in
 * WaitControlTd / WaitEvent for a control / command completion. Whoever pops an event
 * it does not own stashes it here — Transfer Events AND Command
 * Completion Events — while still holding evt_lock, so a waiter that
 * sees a later event in ring order always finds every earlier one
 * already in the cache (WaitControlTd relies on that to read the
 * Data Stage's short-packet residual after the Status Stage).
 *
 * Lock order: Runtime::evt_lock, then g_trb_event_cache_lock; and
 * Runtime::cmd_lock, then g_trb_event_cache_lock (SubmitCmd's purge of
 * a reused command TRB address). The cache lock is never held while
 * acquiring evt_lock or cmd_lock.
 *
 * TRB slots are reused once a ring wraps, so every submitter drops any
 * cached completion for the address it is about to hand the controller
 * before ringing the doorbell: a late completion from a timed-out
 * earlier user of that slot must not satisfy the new waiter. Rings
 * complete in order, so by the time a slot comes round again its old
 * completion is already in the cache (or was never posted).
 *
 * The cache is a fixed-size flat array shared by every controller
 * (TRB physical addresses are unique across controllers). When it is
 * full the OLDEST entry is evicted: a completion nobody claimed while
 * kTrbEventCacheSlots newer ones arrived is almost certainly an
 * orphan of a timed-out waiter.
 */

#include "drivers/usb/xhci_internal.h"

#include "log/klog.h"

#if defined(_MSC_VER)
#include <atomic>
#include <intrin.h>
#endif

namespace duetos::drivers::usb::xhci::internal
{

namespace
{

// One slot in the side cache. `type` is the TRB type of the original
// event (Transfer Event or Command Completion Event); `status` keeps
// the event's DWORD2 verbatim (completion code + residual / command
// completion parameter); `slot_id` is a Command Completion's slot
// field; `trb_len` is the caller-supplied wire length (transfer only).
// `seq` orders entries by insertion age for eviction.
struct TrbEventCacheEntry
{
    u64 trb_phys;
    u64 seq;
    u32 status;
    u32 trb_len;
    u8 type;
    u8 slot_id;
    bool valid;
};

constinit TrbEventCacheEntry g_trb_event_cache[kTrbEventCacheSlots] = {};
constinit XhciSpinLock g_trb_event_cache_lock = {};
constinit u64 g_trb_event_cache_seq = 0;
constinit volatile u64 g_isoch_orphan_drops = 0;

bool AtomicLoadBoolAcquire(const bool* ptr)
{
#if defined(_MSC_VER)
    return std::atomic_ref<const bool>(*ptr).load(std::memory_order_acquire);
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

u32 AtomicLoadU32Acquire(const volatile u32* ptr)
{
#if defined(_MSC_VER)
    const u32 v = static_cast<u32>(__iso_volatile_load32(reinterpret_cast<const volatile int*>(ptr)));
    std::atomic_thread_fence(std::memory_order_acquire);
    return v;
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

bool AtomicCasWeakU32AcqRel(volatile u32* ptr, u32* expected, u32 desired)
{
#if defined(_MSC_VER)
    static_assert(sizeof(long) == sizeof(u32));
    const long prev = _InterlockedCompareExchange(reinterpret_cast<volatile long*>(ptr), static_cast<long>(desired),
                                                  static_cast<long>(*expected));
    if (static_cast<u32>(prev) == *expected)
        return true;
    *expected = static_cast<u32>(prev);
    return false;
#else
    return __atomic_compare_exchange_n(ptr, expected, desired, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
#endif
}

void AtomicSubU32Release(volatile u32* ptr, u32 delta)
{
#if defined(_MSC_VER)
    static_assert(sizeof(long) == sizeof(u32));
    (void)_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(ptr), -static_cast<long>(delta));
#else
    (void)__atomic_fetch_sub(ptr, delta, __ATOMIC_RELEASE);
#endif
}

// Lock-free pin against FinalizeDrainedDeviceReset's ZeroBytes() pass: holds
// DeviceState::op_inflight while reading non-atomic fields (ctrlr_idx,
// slot_id, isoch_*). Bails immediately once kDeviceOpClosing is latched.
class DeviceEventReadPin
{
  public:
    explicit DeviceEventReadPin(DeviceState& d) : m_dev(nullptr)
    {
        u32 cur = AtomicLoadU32Acquire(&d.op_inflight);
        for (;;)
        {
            if ((cur & kDeviceOpClosing) != 0u || !AtomicLoadBoolAcquire(&d.in_use))
                return;
            if ((cur & ~kDeviceOpClosing) >= (kDeviceOpClosing - 1u))
                return;
            if (AtomicCasWeakU32AcqRel(&d.op_inflight, &cur, cur + 1u))
                break;
        }
        if (!AtomicLoadBoolAcquire(&d.in_use))
        {
            AtomicSubU32Release(&d.op_inflight, 1u);
            return;
        }
        m_dev = &d;
    }
    ~DeviceEventReadPin()
    {
        if (m_dev != nullptr)
            AtomicSubU32Release(&m_dev->op_inflight, 1u);
    }
    bool Held() const { return m_dev != nullptr; }
    DeviceEventReadPin(const DeviceEventReadPin&) = delete;
    DeviceEventReadPin& operator=(const DeviceEventReadPin&) = delete;

  private:
    DeviceState* m_dev;
};

void AtomicIncOrphanDrops()
{
#if defined(_MSC_VER)
    (void)_InterlockedIncrement64(reinterpret_cast<volatile long long*>(&g_isoch_orphan_drops));
#else
    (void)__atomic_add_fetch(&g_isoch_orphan_drops, 1ull, __ATOMIC_RELAXED);
#endif
}

u64 AtomicLoadOrphanDrops()
{
#if defined(_MSC_VER)
    return static_cast<u64>(_InterlockedOr64(reinterpret_cast<volatile long long*>(&g_isoch_orphan_drops), 0));
#else
    return __atomic_load_n(&g_isoch_orphan_drops, __ATOMIC_RELAXED);
#endif
}

bool IsochEndpointEventIsOrphan(IsochEndpoint& ep, XhciSpinLock& lock, u8 ep_id, u64 ptr)
{
    XhciSpinLockGuard guard(lock);
    if (!ep.ready || ep.dci != ep_id || ep.ring == nullptr || ep.ring_slots == 0u)
        return false;
    const u64 base = ep.ring_phys;
    const u64 span = static_cast<u64>(ep.ring_slots) * sizeof(Trb);
    if (ptr < base || ptr >= base + span || ((ptr - base) % sizeof(Trb)) != 0u)
        return true; // Pointer outside ring (Ring Underrun/Overrun or bogus pointer)
    const u32 idx = static_cast<u32>((ptr - base) / sizeof(Trb));
    return (ep.ring[idx].control & kTrbCtlIoc) == 0u;
}

// Caller holds g_trb_event_cache_lock.
void CacheStashLocked(u64 trb_phys, u32 type, u32 status, u32 trb_len, u8 slot_id)
{
    TrbEventCacheEntry* victim = &g_trb_event_cache[0];
    for (auto& e : g_trb_event_cache)
    {
        if (!e.valid)
        {
            victim = &e;
            break;
        }
        if (e.seq < victim->seq)
            victim = &e;
    }
    if (victim->valid)
    {
        // Full: the oldest unclaimed completion goes. Only an orphan
        // (its waiter timed out) should ever be this old, but if it
        // was live its waiter now times out — WARN on the first
        // eviction, DEBUG on every later one. `warned` is guarded by
        // g_trb_event_cache_lock, which the caller holds.
        static bool warned = false;
        if (!warned)
        {
            warned = true;
            KLOG_WARN_V("drivers/usb/xhci", "event side cache full — evicting oldest completion, trb",
                        victim->trb_phys);
        }
        else
        {
            KLOG_DEBUG_V("drivers/usb/xhci", "event side cache eviction, trb", victim->trb_phys);
        }
    }
    victim->trb_phys = trb_phys;
    victim->seq = ++g_trb_event_cache_seq;
    victim->status = status;
    victim->trb_len = trb_len;
    victim->type = u8(type);
    victim->slot_id = slot_id;
    victim->valid = true;
}

// Caller holds g_trb_event_cache_lock.
TrbEventCacheEntry* CacheFindLocked(u64 trb_phys, u32 type)
{
    for (auto& e : g_trb_event_cache)
    {
        if (e.valid && e.trb_phys == trb_phys && e.type == type)
            return &e;
    }
    return nullptr;
}

void CmdCompletionCacheStash(u64 cmd_phys, u32 status, u8 slot_id)
{
    XhciSpinLockGuard guard(g_trb_event_cache_lock);
    CacheStashLocked(cmd_phys, kTrbTypeCmdCompletion, status, /*trb_len=*/0, slot_id);
}

bool CmdCompletionCacheTake(u64 cmd_phys, u32* status, u8* slot_id)
{
    XhciSpinLockGuard guard(g_trb_event_cache_lock);
    TrbEventCacheEntry* e = CacheFindLocked(cmd_phys, kTrbTypeCmdCompletion);
    if (e == nullptr)
        return false;
    if (status != nullptr)
        *status = e->status;
    if (slot_id != nullptr)
        *slot_id = e->slot_id;
    e->valid = false;
    e->trb_phys = 0;
    return true;
}

} // namespace

void CmdCompletionCacheDiscard(u64 cmd_phys)
{
    // CmdCompletionCacheTake clears the entry it finds; the payload is
    // not wanted here.
    (void)CmdCompletionCacheTake(cmd_phys, nullptr, nullptr);
}

namespace
{

// Rebuild the event TRB a waiter expects from a cache entry.
bool TakeCachedEvent(u64 expect_phys, u32 expect_type, Trb* out)
{
    u32 status = 0;
    u32 control = expect_type << 10;
    if (expect_type == kTrbTypeTransferEvent)
    {
        u32 code = 0;
        u32 residual = 0;
        if (!TrbEventCacheTake(expect_phys, &code, &residual, nullptr))
            return false;
        status = (code << 24) | (residual & 0x00FFFFFFu);
    }
    else if (expect_type == kTrbTypeCmdCompletion)
    {
        u8 slot_id = 0;
        if (!CmdCompletionCacheTake(expect_phys, &status, &slot_id))
            return false;
        control |= u32(slot_id) << 24;
    }
    else
    {
        return false;
    }
    if (out != nullptr)
    {
        *out = Trb{};
        out->param_lo = u32(expect_phys);
        out->param_hi = u32(expect_phys >> 32);
        out->status = status;
        out->control = control;
    }
    return true;
}

struct ExpectedEvent
{
    u64 phys;
    u32 type;
};

bool ClaimExpectedEvent(const Trb& e, void* raw)
{
    const auto* want = static_cast<const ExpectedEvent*>(raw);
    const u32 type = (e.control >> 10) & 0x3F;
    const u64 ptr = (u64(e.param_hi) << 32) | u64(e.param_lo);
    return type == want->type && ptr == want->phys;
}

bool IsControlTdTrb(const ControlTd& td, u64 ptr)
{
    return ptr != 0u && (ptr == td.setup || ptr == td.data || ptr == td.status);
}

bool ClaimControlTdEvent(const Trb& e, void* raw)
{
    const u64 ptr = (u64(e.param_hi) << 32) | u64(e.param_lo);
    return ((e.control >> 10) & 0x3F) == kTrbTypeTransferEvent &&
           IsControlTdTrb(*static_cast<const ControlTd*>(raw), ptr);
}

// The oldest parked event of the transfer: its events must be seen in ring
// order, or a short data stage would be missed.
bool TakeCachedControlEvent(const ControlTd& td, u64* out_ptr, u32* out_status)
{
    XhciSpinLockGuard guard(g_trb_event_cache_lock);
    TrbEventCacheEntry* oldest = nullptr;
    for (auto& e : g_trb_event_cache)
    {
        if (e.valid && e.type == kTrbTypeTransferEvent && IsControlTdTrb(td, e.trb_phys) &&
            (oldest == nullptr || e.seq < oldest->seq))
            oldest = &e;
    }
    if (oldest == nullptr)
        return false;
    *out_ptr = oldest->trb_phys;
    *out_status = oldest->status;
    oldest->valid = false;
    oldest->trb_phys = 0;
    return true;
}

void CpuRelax()
{
#if defined(_MSC_VER)
    _mm_pause();
#elif !defined(DUETOS_HOST_TEST)
    asm volatile("pause" : : : "memory");
#endif
}

} // namespace

void TrbEventCacheStash(u64 trb_phys, u32 completion_code, u32 residual, u32 trb_len)
{
    // Isoch Ring Underrun / Overrun and pointer-less Missed Service events
    // (xHCI 1.2 §4.10.3.1-2) carry TRB pointer 0: no waiter can claim them, so
    // never let them evict a live entry from the shared side cache.
    if (trb_phys == 0u)
    {
        KLOG_DEBUG_V("drivers/usb/xhci", "dropped pointer-less transfer event, code", completion_code);
        return;
    }
    XhciSpinLockGuard guard(g_trb_event_cache_lock);
    CacheStashLocked(trb_phys, kTrbTypeTransferEvent, (completion_code << 24) | (residual & 0x00FFFFFFu), trb_len,
                     /*slot_id=*/0);
}

bool IsochEventIsOrphan(u32 ctrlr_idx, const Trb& ev)
{
    if (((ev.control >> 10u) & 0x3Fu) != kTrbTypeTransferEvent)
        return false;
    const u64 ptr = (static_cast<u64>(ev.param_hi) << 32u) | static_cast<u64>(ev.param_lo);
    if (ptr == 0u)
        return true;
    const u8 slot = static_cast<u8>((ev.control >> 24u) & 0xFFu);
    const u8 ep_id = static_cast<u8>((ev.control >> 16u) & 0x1Fu);
    if (slot == 0u || ep_id < 2u)
        return false;
    for (u32 i = 0u; i < kMaxDevicesTotal; ++i)
    {
        DeviceState& d = g_devices[i];
        DeviceEventReadPin pin(d);
        if (!pin.Held() || d.ctrlr_idx != ctrlr_idx || d.slot_id != slot)
            continue;
        if (IsochEndpointEventIsOrphan(d.isoch_out, d.isoch_out_lock, ep_id, ptr))
            return true;
        if (IsochEndpointEventIsOrphan(d.isoch_in, d.isoch_in_lock, ep_id, ptr))
            return true;
    }
    return false;
}

u64 XhciIsochOrphanDropCount()
{
    return AtomicLoadOrphanDrops();
}

bool TrbEventCacheTake(u64 trb_phys, u32* completion_code, u32* residual, u32* trb_len)
{
    XhciSpinLockGuard guard(g_trb_event_cache_lock);
    TrbEventCacheEntry* e = CacheFindLocked(trb_phys, kTrbTypeTransferEvent);
    if (e == nullptr)
        return false;
    if (completion_code != nullptr)
        *completion_code = (e->status >> 24) & 0xFFu;
    if (residual != nullptr)
        *residual = e->status & 0x00FFFFFFu;
    if (trb_len != nullptr)
        *trb_len = e->trb_len;
    e->valid = false;
    e->trb_phys = 0;
    return true;
}

EventRouteResult EventRingPopRouted(Runtime& rt, EventClaimFn claim, void* ctx, Trb* out)
{
    XhciSpinLockGuard evt_guard(rt.evt_lock);
    if (rt.evt_ring == nullptr || rt.evt_slots == 0 || rt.evt_idx >= rt.evt_slots)
        return EventRouteResult::Empty;
    // The controller writes the cycle bit last, so it must be read first. A
    // plain struct copy loads the pointer before it: caught mid-write, that
    // pairs last lap's pointer with a fresh cycle bit, the completion goes to
    // the wrong transfer and its waiter runs into the timeout.
    const Trb& slot = rt.evt_ring[rt.evt_idx];
    const u32 control = AtomicLoadU32Acquire(&slot.control);
    if ((control & 1u) != (rt.evt_cycle & 1u))
        return EventRouteResult::Empty;
    const Trb e = slot;
    AdvanceEventRing(rt);
    if (claim != nullptr && claim(e, ctx))
    {
        if (out != nullptr)
            *out = e;
        return EventRouteResult::Claimed;
    }
    // Not ours: park it for its owner BEFORE evt_lock drops (see the
    // ordering note at the top of the file).
    const u32 type = (e.control >> 10) & 0x3F;
    const u64 ptr = (u64(e.param_hi) << 32) | u64(e.param_lo);
    if (type == kTrbTypeTransferEvent)
    {
        if (ptr == 0u || IsochEventIsOrphan(ControllerIndexOf(rt), e))
        {
            AtomicIncOrphanDrops();
            KLOG_DEBUG_V("drivers/usb/xhci", "dropped orphan/pointer-less transfer event, code",
                         (e.status >> 24) & 0xFFu);
            return EventRouteResult::Dropped;
        }
        TrbEventCacheStash(ptr, (e.status >> 24) & 0xFFu, e.status & 0x00FFFFFFu, /*trb_len=*/0);
        return EventRouteResult::Cached;
    }
    if (type == kTrbTypeCmdCompletion)
    {
        CmdCompletionCacheStash(ptr, e.status, u8((e.control >> 24) & 0xFFu));
        return EventRouteResult::Cached;
    }
    // Port Status Change and other events carry no waiter; hotplug
    // reads PORTSC directly.
    return EventRouteResult::Dropped;
}

bool XhciRearmEventInterrupt(Runtime& rt)
{
    XhciSpinLockGuard evt_guard(rt.evt_lock);
    if (XhciIsControllerGone(rt) || rt.intr0 == nullptr || rt.evt_ring == nullptr || rt.evt_idx >= rt.evt_slots)
        return false;
    // Same dequeue pointer, EHB (bit 3) written as 1 to clear it.
    WriteMmio64(rt.intr0, /*kIntrErdpLo=*/0x18, (rt.evt_phys + u64(rt.evt_idx) * sizeof(Trb)) | (1ull << 3));
    const volatile u32* const control = &rt.evt_ring[rt.evt_idx].control;
    return (*control & 1u) == (rt.evt_cycle & 1u);
}

bool WaitEvent(Runtime& rt, u64 expect_phys, u32 expect_type, Trb* out, u64 iters)
{
    if (XhciIsControllerGone(rt) || rt.evt_ring == nullptr || rt.evt_slots == 0)
        return false;
    ExpectedEvent want{expect_phys, expect_type};
    for (u64 i = 0; i < iters; ++i)
    {
        // Another consumer (the poll task or a concurrent waiter) may
        // already have popped our event and parked it.
        if (TakeCachedEvent(expect_phys, expect_type, out))
            return true;
        Trb e{};
        const EventRouteResult r = EventRingPopRouted(rt, ClaimExpectedEvent, &want, &e);
        if (r == EventRouteResult::Claimed)
        {
            if (out != nullptr)
                *out = e;
            return true;
        }
        if (r == EventRouteResult::Empty)
        {
            if (XhciCheckControllerGone(rt, "wait-event"))
                return false;
            CpuRelax();
        }
    }
    return false;
}

ControlWait WaitControlTd(Runtime& rt, const DeviceState& dev, const ControlTd& td, u64 iters, ControlTdResult* out)
{
    *out = ControlTdResult{};
    if (XhciIsControllerGone(rt) || rt.evt_ring == nullptr || rt.evt_slots == 0)
        return ControlWait::Aborted;
    ControlTd want = td;
    for (u64 i = 0; i < iters; ++i)
    {
        if (XhciIsDeviceGone(dev))
            return ControlWait::Aborted;
        u64 ptr = 0;
        u32 status = 0;
        if (!TakeCachedControlEvent(td, &ptr, &status))
        {
            Trb e{};
            const EventRouteResult r = EventRingPopRouted(rt, ClaimControlTdEvent, &want, &e);
            if (r == EventRouteResult::Empty)
            {
                if (XhciCheckControllerGone(rt, "wait-control"))
                    return ControlWait::Aborted;
                CpuRelax();
            }
            if (r != EventRouteResult::Claimed)
                continue;
            ptr = (u64(e.param_hi) << 32) | u64(e.param_lo);
            status = e.status;
        }
        const u32 code = (status >> 24) & 0xFFu;
        if (ptr != td.status)
        {
            // Success / Short Packet: the transfer goes on to its Status Stage.
            if (code == kCompletionCodeSuccess || code == kCompletionCodeShortPacket)
            {
                if (ptr == td.data)
                {
                    out->data_event = true;
                    out->data_residual = status & 0x00FFFFFFu;
                }
                continue;
            }
            out->code = code;
            return ControlWait::Completed;
        }
        out->code = code;
        // Another consumer may have parked the data-stage event between our
        // look at the cache and our pop of the status event.
        u32 data_code = 0;
        u32 residual = 0;
        if (!out->data_event && td.data != 0u && TrbEventCacheTake(td.data, &data_code, &residual, nullptr))
        {
            out->data_event = true;
            out->data_residual = residual;
            if (data_code != kCompletionCodeSuccess && data_code != kCompletionCodeShortPacket)
                out->code = data_code;
        }
        return ControlWait::Completed;
    }
    return ControlWait::TimedOut;
}

bool WaitCmdCompletion(Runtime& rt, u64 expect_phys, u32* out_status, u8* out_slot_id)
{
    Trb e{};
    if (!WaitEvent(rt, expect_phys, kTrbTypeCmdCompletion, &e, 4'000'000))
        return false;
    if (out_status != nullptr)
        *out_status = e.status;
    if (out_slot_id != nullptr)
        *out_slot_id = u8((e.control >> 24) & 0xFF);
    return true;
}

namespace
{
// 0 = none, 1 = a controller restart is pending (XhciRequestControllerReset).
constinit volatile u32 g_reset_requested = 0;
// Last reason, diagnostic only (a static string).
constinit const char* volatile g_reset_reason = nullptr;

u32 ExchangeAcqRel(volatile u32* p, u32 v)
{
#if defined(_MSC_VER)
    return static_cast<u32>(_InterlockedExchange(reinterpret_cast<volatile long*>(p), static_cast<long>(v)));
#else
    return __atomic_exchange_n(p, v, __ATOMIC_ACQ_REL);
#endif
}
} // namespace

void XhciRequestControllerReset(const char* why)
{
    g_reset_reason = why;
    if (ExchangeAcqRel(&g_reset_requested, 1u) == 0u)
        KLOG_WARN_S("drivers/usb/xhci", "controller restart requested", "reason", why != nullptr ? why : "?");
}

bool XhciTakeControllerResetRequest(const char** out_why)
{
    if (ExchangeAcqRel(&g_reset_requested, 0u) == 0u)
        return false;
    if (out_why != nullptr)
        *out_why = g_reset_reason;
    return true;
}

bool XhciDisableSlot(Runtime& rt, u8 slot_id)
{
    if (slot_id == 0 || XhciIsControllerGone(rt) || rt.cmd_ring == nullptr || slot_id > rt.max_slots)
        return false;
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeDisableSlot, 0u, 0u, 0u, u32(slot_id) << 24u);
    u32 status = 0;
    u8 slot_out = 0;
    const bool completed = cmd_phys != 0 && WaitCmdCompletion(rt, cmd_phys, &status, &slot_out);
    const u32 code = (status >> 24) & 0xFFu;
    if (!completed || code != kCompletionCodeSuccess)
    {
        // The controller may still own the slot's contexts and rings.
        // Keep DCBAA[slot] pointing at them: zeroing it would let the
        // controller fetch an output context from physical address 0.
        // The slot is reclaimed by a bounded whole-driver restart (the
        // xhci-reset task, xhci_init.cpp): halting the controller retires
        // every slot at once.
        KLOG_WARN_2V("drivers/usb/xhci", "Disable Slot failed - contexts kept", "slot", static_cast<u64>(slot_id),
                     "code", completed ? static_cast<u64>(code) : u64(0xFFFFu));
        // A vanished controller is retired by surprise-removal handling, not
        // by restarting every controller.
        if (!XhciIsControllerGone(rt))
            XhciRequestControllerReset("disable-slot-failed");
        return false;
    }
    if (rt.dcbaa != nullptr)
        rt.dcbaa[slot_id] = 0u;
    return true;
}

} // namespace duetos::drivers::usb::xhci::internal

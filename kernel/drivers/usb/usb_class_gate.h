#pragma once

/*
 * DuetOS — binding gate for xHCI class drivers (CDC-ECM, RNDIS, btusb).
 *
 * A class driver talks to its device through xHCI calls keyed by slot
 * id. A slot id is reused: once XhciPortDetach (or an xHCI restart)
 * releases a slot, the next Enable Slot can hand the same id to a
 * different device. A driver that kept a bare slot id would then send
 * its control / bulk transfers to that newcomer.
 *
 * The gate binds the driver to one device incarnation:
 *   - `UsbClassGateOpen` records the slot id and the xHCI device token
 *     (xhci::XhciDeviceToken) taken at bring-up.
 *   - Every path that issues a transfer brackets it with
 *     `UsbClassGateEnter` / `UsbClassGateLeave`. Enter fails when the
 *     gate is closed or the slot's live token no longer matches (the
 *     device was reset under the driver, e.g. by an xHCI restart).
 *   - The detach callback runs `UsbClassGateCloseAndDrain`, which
 *     closes the gate and waits, for at most kUsbClassGateDrainTicks,
 *     until no caller is between Enter and Leave. After `Drained` no
 *     worker can start a new transfer on the old binding, so the driver
 *     may release its DMA buffers once the controller has dropped the
 *     slot. After `TimedOut` a worker is still inside (stuck in an
 *     upper-stack callback): the driver quarantines its buffers instead
 *     of freeing them, and a later bring-up first waits for the gate to
 *     go idle (`UsbClassGateWaitIdle`) and refuses to rebind until it
 *     does, so the straggler never sees a new binding's state.
 *
 * Enter increments `inflight` before it reads `open`; Close clears
 * `open` before it reads `inflight`. Both sides are sequentially
 * consistent, so a caller either sees the gate closed or is counted
 * by the drain.
 *
 * Ownership: one gate per class-driver instance (file-scope state in
 * the driver TU). Thread affinity: Enter/Leave from any task; Drain /
 * WaitIdle sleep (SchedSleepTicks) and therefore run in task context
 * only, never with a spinlock held. Both are bounded, so the detach
 * callback (heartbeat / hotplug task, under the driver's lifecycle
 * mutex) and a probe holding that mutex stall hotplug for at most the
 * bound plus their own bounded xHCI / stack-unbind timeouts.
 */

#include "drivers/usb/xhci.h"
#include "sched/sched.h"
#include "util/types.h"

#if defined(_MSC_VER)
#include <atomic>
#endif

namespace duetos::drivers::usb
{

struct UsbClassGate
{
    u32 open;         // 1 while the bound device incarnation is live
    u32 inflight;     // callers between Enter and Leave
    u32 slot_id;      // xHCI slot id of the bound device
    u64 device_token; // xhci::XhciDeviceToken(slot_id) captured at bind
};

namespace gate_detail
{

#if defined(_MSC_VER)
inline u32 Load(const u32& v)
{
    return std::atomic_ref<u32>(const_cast<u32&>(v)).load(std::memory_order_seq_cst);
}
inline u64 Load(const u64& v)
{
    return std::atomic_ref<u64>(const_cast<u64&>(v)).load(std::memory_order_seq_cst);
}
inline void Store(u32& v, u32 x)
{
    std::atomic_ref<u32>(v).store(x, std::memory_order_seq_cst);
}
inline void Store(u64& v, u64 x)
{
    std::atomic_ref<u64>(v).store(x, std::memory_order_seq_cst);
}
inline u32 Exchange(u32& v, u32 x)
{
    return std::atomic_ref<u32>(v).exchange(x, std::memory_order_seq_cst);
}
inline void Add(u32& v, u32 x)
{
    (void)std::atomic_ref<u32>(v).fetch_add(x, std::memory_order_seq_cst);
}
inline u32 SubFetch(u32& v, u32 x)
{
    return std::atomic_ref<u32>(v).fetch_sub(x, std::memory_order_seq_cst) - x;
}
inline void Sub(u32& v, u32 x)
{
    (void)SubFetch(v, x);
}
#else
inline u32 Load(const u32& v)
{
    return __atomic_load_n(&v, __ATOMIC_SEQ_CST);
}
inline u64 Load(const u64& v)
{
    return __atomic_load_n(&v, __ATOMIC_SEQ_CST);
}
inline void Store(u32& v, u32 x)
{
    __atomic_store_n(&v, x, __ATOMIC_SEQ_CST);
}
inline void Store(u64& v, u64 x)
{
    __atomic_store_n(&v, x, __ATOMIC_SEQ_CST);
}
inline u32 Exchange(u32& v, u32 x)
{
    return __atomic_exchange_n(&v, x, __ATOMIC_SEQ_CST);
}
inline void Add(u32& v, u32 x)
{
    (void)__atomic_add_fetch(&v, x, __ATOMIC_SEQ_CST);
}
inline u32 SubFetch(u32& v, u32 x)
{
    return __atomic_sub_fetch(&v, x, __ATOMIC_SEQ_CST);
}
inline void Sub(u32& v, u32 x)
{
    (void)SubFetch(v, x);
}
#endif

} // namespace gate_detail

/// Bind the gate to the device incarnation `device_token` in `slot_id`
/// and open it. Call only while the gate is closed and drained (bring-up).
inline void UsbClassGateOpen(UsbClassGate& g, u8 slot_id, u64 device_token)
{
    gate_detail::Store(g.slot_id, slot_id);
    gate_detail::Store(g.device_token, device_token);
    gate_detail::Store(g.open, 1u);
}

inline bool UsbClassGateIsOpen(const UsbClassGate& g)
{
    return gate_detail::Load(g.open) != 0u;
}

inline u64 UsbClassGateToken(const UsbClassGate& g)
{
    return gate_detail::Load(g.device_token);
}

/// Admit one transfer on the bound device. False (and nothing to
/// Leave) when the gate is closed or the slot now names a different
/// device incarnation. When `out_last_closed` is non-null and admission
/// is rejected, it is set to true if this caller's rollback decrement
/// transitioned `inflight` from 1 -> 0 while the gate was closed (so the
/// rejected caller does not swallow the final closed-gate wakeup).
inline bool UsbClassGateEnter(UsbClassGate& g, bool* out_last_closed = nullptr)
{
    if (out_last_closed != nullptr)
        *out_last_closed = false;
    gate_detail::Add(g.inflight, 1u);
    if (gate_detail::Load(g.open) == 0u ||
        xhci::XhciDeviceToken(static_cast<u8>(gate_detail::Load(g.slot_id))) != gate_detail::Load(g.device_token))
    {
        const u32 remaining = gate_detail::SubFetch(g.inflight, 1u);
        if (out_last_closed != nullptr)
            *out_last_closed = (remaining == 0u && gate_detail::Load(g.open) == 0u);
        return false;
    }
    return true;
}

/// Multi-controller-safe variant of UsbClassGateEnter: validates liveness by
/// globally unique device token instead of controller-local slot ID. Sets
/// `*out_last_closed = true` on rejection when the rollback decrement drops
/// `inflight` to 0 on an already-closed gate.
inline bool UsbClassGateEnterByToken(UsbClassGate& g, bool* out_last_closed = nullptr)
{
    if (out_last_closed != nullptr)
        *out_last_closed = false;
    gate_detail::Add(g.inflight, 1u);
    const u64 tok = gate_detail::Load(g.device_token);
    if (gate_detail::Load(g.open) == 0u || tok == 0u || !xhci::XhciDeviceIsAlive(tok))
    {
        const u32 remaining = gate_detail::SubFetch(g.inflight, 1u);
        if (out_last_closed != nullptr)
            *out_last_closed = (remaining == 0u && gate_detail::Load(g.open) == 0u);
        return false;
    }
    return true;
}

inline void UsbClassGateLeave(UsbClassGate& g)
{
    gate_detail::Sub(g.inflight, 1u);
}

/// Release one gate admission and report whether this caller was the last
/// active holder (`inflight` dropped to 0) on an already-closed gate. Callers
/// use this (outside any inner TX mutex) to trigger deferred retirement cleanup
/// immediately when a timed-out worker finally exits.
inline bool UsbClassGateLeaveAndCheckLastClosed(UsbClassGate& g)
{
    const u32 remaining = gate_detail::SubFetch(g.inflight, 1u);
    return remaining == 0u && gate_detail::Load(g.open) == 0u;
}

/// Ticks (100 Hz) a drain or idle wait allows. Far above every xHCI
/// transfer timeout a gate holder uses (<= 100 ms per step), so only a
/// holder stuck in an upper-stack callback reaches it.
inline constexpr u64 kUsbClassGateDrainTicks = 500;

/// True once no caller is between Enter and Leave, waiting at most
/// `max_ticks`. Task context only.
inline bool UsbClassGateWaitIdle(const UsbClassGate& g, u64 max_ticks = kUsbClassGateDrainTicks)
{
    for (u64 waited = 0u; gate_detail::Load(g.inflight) != 0u; ++waited)
    {
        if (waited >= max_ticks)
            return false;
        ::duetos::sched::SchedSleepTicks(1);
    }
    return true;
}

enum class UsbClassGateDrain : u8
{
    NotBound, // the gate was not open for `device_token`; nothing changed
    Drained,  // this call closed it and every holder left
    TimedOut, // this call closed it; a holder is still inside after the bound
};

/// Close the gate if it is open and bound to `device_token`, then wait
/// (bounded) until no caller is inside. Exactly one concurrent caller
/// gets Drained / TimedOut for a token. Task context only.
inline UsbClassGateDrain UsbClassGateCloseAndDrain(UsbClassGate& g, u64 device_token,
                                                   u64 max_ticks = kUsbClassGateDrainTicks)
{
    if (device_token == 0u || gate_detail::Load(g.device_token) != device_token)
        return UsbClassGateDrain::NotBound;
    if (gate_detail::Exchange(g.open, 0u) == 0u)
        return UsbClassGateDrain::NotBound;
    return UsbClassGateWaitIdle(g, max_ticks) ? UsbClassGateDrain::Drained : UsbClassGateDrain::TimedOut;
}

} // namespace duetos::drivers::usb

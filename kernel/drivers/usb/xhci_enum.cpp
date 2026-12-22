/*
 * DuetOS — xHCI driver: device enumeration pipeline.
 *
 * Sibling TU. Houses the slot-allocation + Address Device +
 * descriptor-fetch + HID-bring-up sequence that turns a freshly
 * reset port into a fully-configured HID device the poll task
 * (HidPollEntry, in xhci.cpp) can drive:
 *
 *   ZeroBytes             — small volatile-byte memset
 *   AllocDeviceSlot       — claim a g_devices entry
 *   AddressDevice         — Enable Slot + Address Device commands
 *   FetchDeviceDescriptor — GET_DESCRIPTOR(Device) on EP0
 *   FetchAndParseConfig   — two-phase Config-descriptor fetch + parse
 *   SetConfiguration      — USB SET_CONFIGURATION on EP0
 *   BringUpHidKeyboard    — Configure Endpoint + prime first IN TRB
 *
 * Cross-TU surface in xhci_internal.h. xhci.cpp's InitOne walks
 * each port and calls these in sequence.
 */

#include "drivers/usb/xhci.h"

#include "arch/x86_64/serial.h"
#include "log/klog.h"
#include "mm/frame_allocator.h"
#include "mm/page.h"
#include "time/timekeeper.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/msc_usb.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/usb/usb_audio_isoch.h"
#include "drivers/usb/usb_class_bind.h"
#include "drivers/input/hid_gamepad.h"
#include "drivers/input/keyboard_leds.h"

namespace duetos::drivers::usb::xhci::internal
{

// struct lowers to a memset call the linker can't resolve. Keep
// this local to the xHCI TU; a kernel-wide memset is a larger
// design decision than "reset my driver's per-device record".
constexpr u64 kDrainDeadlineNs = 500'000'000ULL; // 500 ms bounded teardown drain
constexpr u32 kDrainFallbackIters = 50'000'000u;

// Records whose teardown drain timed out while an EP0 / HID / int-OUT consumer
// was still inside: permanently quarantined so AllocDeviceSlot never reuses the
// slot and XhciPortDetach / XhciHotplugPoll never double-disable or double-free.
// `g_device_drain_quarantined_token[i]` preserves the original pre-bump device
// token passed to class drivers on detach so a later shutdown reclaim can
// deliver exact-token `(token, dma_released=true)` cleanup instead of leaking
// class-driver quarantine slots.
constinit bool g_device_drain_quarantined[kMaxDevicesTotal] = {};
constinit u64 g_device_drain_quarantined_token[kMaxDevicesTotal] = {};

bool DeviceIndexOf(const DeviceState& dev, u32* out_idx)
{
    const auto* base = g_devices;
    const auto* ptr = &dev;
    if (ptr < base || ptr >= base + kMaxDevicesTotal)
        return false;
    if (out_idx != nullptr)
        *out_idx = static_cast<u32>(ptr - base);
    return true;
}

bool IsDeviceDrainQuarantined(const DeviceState& dev)
{
    u32 idx = 0;
    return DeviceIndexOf(dev, &idx) && __atomic_load_n(&g_device_drain_quarantined[idx], __ATOMIC_ACQUIRE);
}

bool ControllerHasDrainQuarantinedDevice(u32 ctrlr_idx)
{
    if (ctrlr_idx >= kMaxControllers)
        return false;
    for (u32 i = 0u; i < kMaxDevicesTotal; ++i)
    {
        if (__atomic_load_n(&g_device_drain_quarantined[i], __ATOMIC_ACQUIRE) && g_devices[i].ctrlr_idx == ctrlr_idx)
            return true;
    }
    return false;
}

void MarkDeviceDrainQuarantined(const DeviceState& dev, u64 detached_token)
{
    u32 idx = 0;
    if (!DeviceIndexOf(dev, &idx))
        return;
    if (detached_token != 0u && __atomic_load_n(&g_device_drain_quarantined_token[idx], __ATOMIC_ACQUIRE) == 0u)
        __atomic_store_n(&g_device_drain_quarantined_token[idx], detached_token, __ATOMIC_RELEASE);
    __atomic_store_n(&g_device_drain_quarantined[idx], true, __ATOMIC_RELEASE);
}

void ZeroBytes(void* p, u64 n)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

namespace
{

// Every DMA page a DeviceState can own: device + input context, EP0
// ring, descriptor scratch, one ring + report buffer per HID endpoint,
// the bulk pair, the interrupt-IN ring (btusb events / hub status
// change), the interrupt-OUT ring + staging buffer, and the isoch IN/OUT rings.
constexpr u32 kMaxDevicePages = 4u + 2u * kMaxHidInterfacesPerPort + 7u;

u32 CollectDevicePages(const DeviceState& dev, mm::PhysAddr (&pages)[kMaxDevicePages])
{
    u32 n = 0u;
    auto take = [&](mm::PhysAddr p)
    {
        if (p != 0u && n < kMaxDevicePages)
            pages[n++] = p;
    };
    take(dev.device_ctx_phys);
    take(dev.input_ctx_phys);
    take(dev.ep0_ring_phys);
    take(dev.scratch_phys);
    for (u32 e = 0u; e < kMaxHidInterfacesPerPort; ++e)
    {
        take(dev.hid_eps[e].ring_phys);
        take(dev.hid_eps[e].buf_phys);
    }
    take(dev.bulk_in_ring_phys);
    take(dev.bulk_out_ring_phys);
    take(dev.evt_in_ring_phys);
    take(dev.int_out_ring_phys);
    take(dev.int_out_buf_phys);
    take(dev.isoch_in.ring_phys);
    take(dev.isoch_out.ring_phys);
    return n;
}

bool DrainAndHoldConsumersImpl(DeviceState& dev, bool allow_quarantined, bool non_blocking,
                               u64 detached_token_override = 0u)
{
    if (!allow_quarantined && IsDeviceDrainQuarantined(dev))
        return false;
    u32 dev_idx = 0u;
    const u64 pre_bump_token =
        (detached_token_override != 0u)
            ? detached_token_override
            : ((!allow_quarantined && DeviceIndexOf(dev, &dev_idx))
                   ? XhciMakeDeviceToken(dev_idx, __atomic_load_n(&dev.device_gen, __ATOMIC_ACQUIRE))
                   : 0u);
    __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
    for (u32 e = 0; e < kMaxHidInterfacesPerPort; ++e)
        __atomic_store_n(&dev.hid_eps[e].rumble.valid, false, __ATOMIC_RELEASE);
    // Advance the monotonic generation immediately (skipping 0 on wrap) so any
    // stale token or HidRumbleTransport snapshot fails fast even if reused.
    if (__atomic_add_fetch(&dev.device_gen, 1u, __ATOMIC_ACQ_REL) == 0u)
        (void)__atomic_add_fetch(&dev.device_gen, 1u, __ATOMIC_ACQ_REL);
    // Block new DeviceOpAcquire* pins before draining active bulk/control/
    // interrupt/recover operations; keep ring pointers intact until every
    // active consumer has exited so a timed-out drain never causes a UAF.
    (void)__atomic_fetch_or(&dev.op_inflight, kDeviceOpClosing, __ATOMIC_ACQ_REL);
    const u64 start_ns = non_blocking ? 0u : ::duetos::time::MonotonicNs();
    auto wait_op_drained = [&]() -> bool
    {
        if (non_blocking)
            return (__atomic_load_n(&dev.op_inflight, __ATOMIC_ACQUIRE) & ~kDeviceOpClosing) == 0u;
        for (u32 iter = 0; iter < kDrainFallbackIters; ++iter)
        {
            if ((__atomic_load_n(&dev.op_inflight, __ATOMIC_ACQUIRE) & ~kDeviceOpClosing) == 0u)
                return true;
            if ((iter & 0x3FFu) == 0x3FFu)
            {
                const u64 now_ns = ::duetos::time::MonotonicNs();
                if (now_ns > start_ns && (now_ns - start_ns) >= kDrainDeadlineNs)
                    return false;
            }
#if defined(__x86_64__) || defined(_M_X64)
            asm volatile("pause" : : : "memory");
#endif
        }
        return false;
    };
    auto acquire_bounded = [&](volatile u32& flag) -> bool
    {
        if (non_blocking)
            return __atomic_exchange_n(&flag, 1u, __ATOMIC_ACQUIRE) == 0u;
        for (u32 iter = 0; iter < kDrainFallbackIters; ++iter)
        {
            if (__atomic_exchange_n(&flag, 1u, __ATOMIC_ACQUIRE) == 0u)
                return true;
            if ((iter & 0x3FFu) == 0x3FFu)
            {
                const u64 now_ns = ::duetos::time::MonotonicNs();
                if (now_ns > start_ns && (now_ns - start_ns) >= kDrainDeadlineNs)
                    return false;
            }
#if defined(__x86_64__) || defined(_M_X64)
            asm volatile("pause" : : : "memory");
#endif
        }
        return false;
    };
    // No report of this incarnation is taken any more, so nobody else will
    // release the keys it holds. First, because the drain below may give up.
    if (acquire_bounded(dev.hid_busy))
    {
        for (u32 e = 0u; e < kMaxHidInterfacesPerPort; ++e)
            HidKeyboardReleaseAll(dev.hid_eps[e]);
        __atomic_store_n(&dev.hid_busy, 0u, __ATOMIC_RELEASE);
    }
    if (!wait_op_drained())
    {
        MarkDeviceDrainQuarantined(dev, pre_bump_token);
        return false;
    }
    if (!acquire_bounded(dev.ep0_in_use))
    {
        MarkDeviceDrainQuarantined(dev, pre_bump_token);
        return false;
    }
    if (!acquire_bounded(dev.int_out_busy))
    {
        __atomic_store_n(&dev.ep0_in_use, 0u, __ATOMIC_RELEASE);
        MarkDeviceDrainQuarantined(dev, pre_bump_token);
        return false;
    }
    // The HID poll task holds hid_busy across one report hand-off and TRB
    // re-queue (HidConsumerClaim). `gone` and the new generation are
    // already published, so once we own it no later claim on this
    // incarnation succeeds.
    if (!acquire_bounded(dev.hid_busy))
    {
        __atomic_store_n(&dev.int_out_busy, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&dev.ep0_in_use, 0u, __ATOMIC_RELEASE);
        MarkDeviceDrainQuarantined(dev, pre_bump_token);
        return false;
    }
    return true;
}

bool DrainAndHoldConsumers(DeviceState& dev, u64 detached_token_override = 0u)
{
    return DrainAndHoldConsumersImpl(dev, /*allow_quarantined=*/false, /*non_blocking=*/false, detached_token_override);
}

void FinalizeDrainedDeviceReset(DeviceState& dev, bool keep_gone, mm::PhysAddr (*out_pages)[kMaxDevicePages],
                                u32* out_page_count)
{
    // Collect DMA pages STRICTLY AFTER every in-flight consumer has exited and
    // while kDeviceOpClosing + ep0/int_out/hid locks prevent any concurrent
    // Configure*Endpoint from publishing a new ring.
    if (out_pages != nullptr && out_page_count != nullptr)
        *out_page_count = CollectDevicePages(dev, *out_pages);
    {
        XhciSpinLockGuard guard(dev.bulk_in_lock);
        dev.bulk_in_ready = false;
        dev.bulk_in_ring = nullptr;
        dev.bulk_in_ring_slots = 0;
    }
    {
        XhciSpinLockGuard guard(dev.bulk_out_lock);
        dev.bulk_out_ready = false;
        dev.bulk_out_ring = nullptr;
        dev.bulk_out_ring_slots = 0;
    }
    {
        XhciSpinLockGuard guard(dev.evt_in_lock);
        dev.evt_in_ready = false;
        dev.evt_in_ring = nullptr;
        dev.evt_in_ring_slots = 0;
    }
    {
        XhciSpinLockGuard guard(dev.int_out_lock);
        dev.int_out_ready = false;
        dev.int_out_ring = nullptr;
        dev.int_out_ring_slots = 0;
        dev.int_out_buf_virt = nullptr;
        dev.int_out_buf_phys = 0;
    }
    {
        XhciSpinLockGuard guard(dev.isoch_in_lock);
        dev.isoch_in.ready = false;
        dev.isoch_in.ring = nullptr;
        dev.isoch_in.ring_slots = 0;
    }
    {
        XhciSpinLockGuard guard(dev.isoch_out_lock);
        dev.isoch_out.ready = false;
        dev.isoch_out.ring = nullptr;
        dev.isoch_out.ring_slots = 0;
    }
    __atomic_store_n(&dev.in_use, false, __ATOMIC_RELEASE);
    ZeroBytes(&dev, __builtin_offsetof(DeviceState, ep0_in_use));
    if (keep_gone)
        __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.hid_busy, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.int_out_busy, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.ep0_in_use, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.op_inflight, 0u, __ATOMIC_RELEASE);
}

bool ResetDeviceStateCollecting(DeviceState& dev, bool keep_gone, mm::PhysAddr (*out_pages)[kMaxDevicePages],
                                u32* out_page_count, u64 detached_token_override = 0u)
{
    if (!DrainAndHoldConsumers(dev, detached_token_override))
        return false;
    FinalizeDrainedDeviceReset(dev, keep_gone, out_pages, out_page_count);
    return true;
}

constinit u64 g_quarantined_pages = 0;
constinit u64 g_quarantined_devices = 0;

// A page the controller may still reference (its Disable Slot / Configure
// Endpoint never completed, or the controller vanished mid-teardown) must
// not go back to the allocator: a recycled frame would take the late DMA.
// It is leaked on purpose and counted.
void QuarantinePages(u32 count, const char* why)
{
    if (count == 0u)
        return;
    const u64 total = __atomic_add_fetch(&g_quarantined_pages, static_cast<u64>(count), __ATOMIC_RELAXED);
    KLOG_WARN_2V("drivers/usb/xhci", why, "pages", static_cast<u64>(count), "total_quarantined", total);
}

// Account a timed-out drain WITHOUT walking mutable unlocked endpoint ring
// fields (a stalled Configure*Endpoint inside DeviceOpScope may still publish
// a ring address concurrently).
void QuarantineTimedOutDevice(const char* why)
{
    const u64 total = __atomic_add_fetch(&g_quarantined_devices, 1u, __ATOMIC_RELAXED);
    KLOG_WARN_V("drivers/usb/xhci", why, total);
}

} // namespace

bool DrainDeviceConsumers(DeviceState& dev)
{
    if (!DrainAndHoldConsumers(dev))
        return false;
    // All consumers exited while gone=true, bumped device_gen, and
    // kDeviceOpClosing stay latched so no new consumer can enter. Release the
    // busy flags so TeardownDeviceState -> ResetDeviceStateCollecting can
    // finalize cleanly after Disable Slot and class detach callbacks run.
    __atomic_store_n(&dev.hid_busy, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.int_out_busy, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.ep0_in_use, 0u, __ATOMIC_RELEASE);
    return true;
}

bool ResetDeviceState(DeviceState& dev, bool keep_gone)
{
    return ResetDeviceStateCollecting(dev, keep_gone, nullptr, nullptr);
}

bool HidConsumerClaim(DeviceState& dev, u32 expected_gen)
{
    // Try once: the only other holder is ResetDeviceState, and a record
    // under reset is a dying (or not yet live) incarnation whose
    // completion must be dropped anyway.
    if (__atomic_exchange_n(&dev.hid_busy, 1u, __ATOMIC_ACQUIRE) != 0u)
        return false;
    if (!__atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE) || __atomic_load_n(&dev.gone, __ATOMIC_ACQUIRE) ||
        __atomic_load_n(&dev.device_gen, __ATOMIC_ACQUIRE) != expected_gen)
    {
        __atomic_store_n(&dev.hid_busy, 0u, __ATOMIC_RELEASE);
        return false;
    }
    return true;
}

void HidConsumerRelease(DeviceState& dev)
{
    __atomic_store_n(&dev.hid_busy, 0u, __ATOMIC_RELEASE);
}

// Retire a device record. With `dma_released` (the slot was never handed
// to the controller, or its Disable Slot completed) every DMA page goes
// back to the frame allocator; otherwise the pages are quarantined.
bool TeardownDeviceState(DeviceState& dev, bool dma_released, bool keep_gone, u64 detached_token_override)
{
    if (IsDeviceDrainQuarantined(dev))
        return false;
    mm::PhysAddr pages[kMaxDevicePages]; // [0, n) filled after drain succeeds
    u32 n = 0u;
    const bool drained = ResetDeviceStateCollecting(dev, keep_gone, &pages, &n, detached_token_override);
    if (!drained)
    {
        QuarantineTimedOutDevice("device teardown drain timed out - record and DMA pages quarantined");
        return false;
    }
    if (!dma_released)
    {
        QuarantinePages(n, "device torn down while the controller may own its DMA pages - quarantined");
        return true;
    }
    for (u32 i = 0u; i < n; ++i)
        mm::FreeFrame(pages[i]);
    return true;
}

bool TryReclaimDrainQuarantinedDevice(DeviceState& dev, bool dma_released, bool keep_gone, u64* out_reclaimed_token)
{
    if (out_reclaimed_token != nullptr)
        *out_reclaimed_token = 0u;
    u32 idx = 0u;
    if (!DeviceIndexOf(dev, &idx))
        return false;
    if (!__atomic_load_n(&g_device_drain_quarantined[idx], __ATOMIC_ACQUIRE))
        return true;
    // Non-blocking quiescence check: only reclaim if every stalled consumer
    // has already exited since the earlier timeout. Never walk mutable ring
    // fields while any consumer remains inside.
    if (!DrainAndHoldConsumersImpl(dev, /*allow_quarantined=*/true, /*non_blocking=*/true))
        return false;
    const u64 saved_token = __atomic_exchange_n(&g_device_drain_quarantined_token[idx], 0u, __ATOMIC_ACQ_REL);
    mm::PhysAddr pages[kMaxDevicePages];
    u32 n = 0u;
    FinalizeDrainedDeviceReset(dev, keep_gone, &pages, &n);
    __atomic_store_n(&g_device_drain_quarantined[idx], false, __ATOMIC_RELEASE);
    if (out_reclaimed_token != nullptr)
        *out_reclaimed_token = saved_token;
    if (!dma_released)
    {
        QuarantinePages(n, "previously quarantined device quiesced without controller halt - DMA pages quarantined");
        return true;
    }
    for (u32 i = 0u; i < n; ++i)
        mm::FreeFrame(pages[i]);
    return true;
}

u64 XhciQuarantinedDevicesCount()
{
    return __atomic_load_n(&g_quarantined_devices, __ATOMIC_ACQUIRE);
}

namespace
{

// Park a record whose Address Device timed out or was refused. The
// controller has seen its device context and the slot is still Enabled,
// so its pages may be reused only once a Disable Slot for that slot
// completes. Publish `gone` BEFORE `in_use` so live readers never admit it
// while DisableSlotAndRetireParked or XhciPortDetach still find it.
void ParkDeviceRecord(DeviceState& dev)
{
    __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.in_use, true, __ATOMIC_RELEASE);
}

} // namespace

bool DisableSlotAndRetireParked(Runtime& rt, u8 slot_id)
{
    const bool released = XhciDisableSlot(rt, slot_id);
    const u8 ctrlr_idx = (rt.info != nullptr && rt.info >= g_controllers && rt.info < g_controllers + kMaxControllers)
                             ? u8(rt.info - g_controllers)
                             : u8(0);
    for (u32 i = 0u; i < kMaxDevicesTotal; ++i)
    {
        DeviceState& dev = g_devices[i];
        if (!IsDeviceDrainQuarantined(dev) && __atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE) && XhciIsDeviceGone(dev) &&
            dev.ctrlr_idx == ctrlr_idx && dev.slot_id == slot_id)
            (void)TeardownDeviceState(dev, released);
    }
    return released;
}

DeviceState* AllocDeviceSlot()
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (!g_devices[i].reserved && !__atomic_load_n(&g_devices[i].in_use, __ATOMIC_ACQUIRE) &&
            !IsDeviceDrainQuarantined(g_devices[i]))
        {
            if (!ResetDeviceState(g_devices[i], /*keep_gone=*/false))
                continue;
            // Reserve the record WITHOUT publishing in_use yet: callers fill
            // ctrlr_idx / slot_id / port_num / rings first and release-store
            // in_use once the record is ready.
            g_devices[i].reserved = true;
            if (i >= g_device_count)
                g_device_count = i + 1;
            return &g_devices[i];
        }
    }
    return nullptr;
}

// ---------------------------------------------------------------
// Bounded busy-wait + Slot Context topology + Port Reset helpers.
// ---------------------------------------------------------------

void XhciBusyWaitMs(u32 ms)
{
    if (ms == 0u)
        return;
    const u64 start_ns = ::duetos::time::MonotonicNs();
    const u64 target_ns = static_cast<u64>(ms) * 1'000'000ULL;
    const u64 max_iters = static_cast<u64>(ms) * 200'000ULL;
    for (u64 i = 0u; i < max_iters; ++i)
    {
        if (start_ns != 0u)
        {
            const u64 now = ::duetos::time::MonotonicNs();
            if (now >= start_ns && (now - start_ns) >= target_ns)
                return;
        }
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" : : : "memory");
#endif
    }
}

void PatchInputSlotContextTopology(void* input_ctx_virt, u32 ctx_bytes, const XhciSlotTopology& topo, u8 speed,
                                   u8 ctx_entries)
{
    if (input_ctx_virt == nullptr || (ctx_bytes != 32u && ctx_bytes != 64u))
        return;
    auto* base = static_cast<volatile u8*>(input_ctx_virt);
    volatile u32* slot = reinterpret_cast<volatile u32*>(base + static_cast<u64>(ctx_bytes));
    slot[0] = XhciSlotContextDw0(topo.route_string, speed, topo.mtt, topo.is_hub, ctx_entries);
    slot[1] = XhciSlotContextDw1(topo.root_port_num, topo.is_hub, topo.hub_num_ports);
    slot[2] = XhciSlotContextDw2(topo.parent_hub_slot_id, topo.parent_port_num, topo.is_hub, topo.hub_ttt);
}

bool ResetRootPortWithWarmFallback(Runtime& rt, u64 portsc_off, u32* out_portsc, bool* out_used_wpr)
{
    if (out_used_wpr != nullptr)
        *out_used_wpr = false;
    if (XhciIsControllerGone(rt) || rt.op == nullptr)
        return false;

    u32 portsc = ReadMmio32(rt.op, portsc_off);
    if (portsc == kXhciMmioGone)
    {
        XhciMarkControllerGone(rt, portsc, "port-reset");
        if (out_portsc != nullptr)
            *out_portsc = portsc;
        return false;
    }

    // Ensure Port Power (PP, bit 9) is asserted before resetting a cold port.
    if (!XhciPortIsPowered(portsc))
    {
        WriteMmio32(rt.op, portsc_off, XhciPortScAssertPowerValue(portsc));
        XhciBusyWaitMs(20u);
        portsc = ReadMmio32(rt.op, portsc_off);
        if (portsc == kXhciMmioGone)
        {
            XhciMarkControllerGone(rt, portsc, "port-power");
            if (out_portsc != nullptr)
                *out_portsc = portsc;
            return false;
        }
    }

    if ((portsc & kPortScPed) == 0u)
    {
        // If a SuperSpeed port is already wedged in Inactive or Compliance,
        // skip normal PR and go directly to Warm Port Reset (WPR).
        const bool immediate_wpr = XhciPortNeedsWarmReset(portsc, /*normal_reset_failed=*/false);
        if (!immediate_wpr && (portsc & kPortScCcs) != 0u)
        {
            const u32 wr = (portsc & ~kPortScRw1cMask) | kPortScPr;
            WriteMmio32(rt.op, portsc_off, wr);
            for (u64 j = 0u; j < 1'000'000u; ++j)
            {
                const u32 cur = ReadMmio32(rt.op, portsc_off);
                if (cur == kXhciMmioGone)
                {
                    XhciMarkControllerGone(rt, cur, "port-pr");
                    if (out_portsc != nullptr)
                        *out_portsc = cur;
                    return false;
                }
                if ((cur & kPortScPr) == 0u && (cur & kPortScPed) != 0u)
                {
                    portsc = cur;
                    break;
                }
#if !defined(DUETOS_HOST_TEST)
                asm volatile("pause" : : : "memory");
#endif
            }
            portsc = ReadMmio32(rt.op, portsc_off);
            if (portsc != kXhciMmioGone && (portsc & kPortScPrc) != 0u)
            {
                WriteMmio32(rt.op, portsc_off, XhciPortScAckResetChangesValue(portsc));
                portsc = ReadMmio32(rt.op, portsc_off);
            }
        }

        // SuperSpeed Warm Port Reset (WPR, bit 31, wait WRC bit 19) fallback
        // when normal PR fails and the link stays in RxDetect/Inactive/Compliance.
        if (portsc != kXhciMmioGone && (portsc & kPortScPed) == 0u &&
            XhciPortNeedsWarmReset(portsc, /*normal_reset_failed=*/true))
        {
            WriteMmio32(rt.op, portsc_off, XhciPortScWarmResetValue(portsc));
            for (u64 j = 0u; j < 1'000'000u; ++j)
            {
                const u32 cur = ReadMmio32(rt.op, portsc_off);
                if (cur == kXhciMmioGone)
                {
                    XhciMarkControllerGone(rt, cur, "port-wpr");
                    if (out_portsc != nullptr)
                        *out_portsc = cur;
                    return false;
                }
                if (XhciWarmResetComplete(cur))
                {
                    portsc = cur;
                    break;
                }
#if !defined(DUETOS_HOST_TEST)
                asm volatile("pause" : : : "memory");
#endif
            }
            portsc = ReadMmio32(rt.op, portsc_off);
            if (portsc != kXhciMmioGone && (portsc & (kPortScWrc | kPortScPrc)) != 0u)
            {
                WriteMmio32(rt.op, portsc_off, XhciPortScAckResetChangesValue(portsc));
                portsc = ReadMmio32(rt.op, portsc_off);
            }
            if (out_used_wpr != nullptr)
                *out_used_wpr = true;
        }
    }

    if (out_portsc != nullptr)
        *out_portsc = portsc;
    return portsc != kXhciMmioGone && (portsc & kPortScPed) != 0u;
}

// ---------------------------------------------------------------
// Device enumeration: Address Device + GET_DESCRIPTOR(Device).
// ---------------------------------------------------------------

bool AddressDeviceWithTopology(Runtime& rt, PortRecord& port, const XhciSlotTopology& topo)
{
    if (port.slot_id == 0 || port.slot_id > rt.max_slots || rt.dcbaa == nullptr)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "AddressDevice: slot_id out of max_slots",
                     static_cast<u64>(port.slot_id));
        return false;
    }
    DeviceState* dev = AllocDeviceSlot();
    if (dev == nullptr)
    {
        arch::SerialWrite("[xhci]   device table full, skipping port ");
        arch::SerialWriteHex(port.port_num);
        arch::SerialWrite("\n");
        return false;
    }
    dev->slot_id = port.slot_id;
    dev->port_num = topo.root_port_num;
    dev->speed = port.speed;
    dev->topology = topo;
    if (rt.info != nullptr && rt.info >= g_controllers && rt.info < g_controllers + kMaxControllers)
        dev->ctrlr_idx = u8(rt.info - g_controllers);
    else
        dev->ctrlr_idx = 0;

    // Device Context — sized ctx_bytes per entry, 32 entries, must
    // be 64-byte aligned. One 4 KiB page covers both 32B and 64B
    // contexts with room to spare.
    void* devctx_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &dev->device_ctx_phys, &devctx_virt))
    {
        TeardownDeviceState(*dev, /*dma_released=*/true);
        return false;
    }

    // Input Context — 1 control + 32 context slots.
    if (!AllocZeroPageForAc64(rt.ac64, &dev->input_ctx_phys, &dev->input_ctx_virt))
    {
        TeardownDeviceState(*dev, /*dma_released=*/true);
        return false;
    }

    // EP0 transfer ring — one page of Trb entries.
    void* ep0_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &dev->ep0_ring_phys, &ep0_virt))
    {
        TeardownDeviceState(*dev, /*dma_released=*/true);
        return false;
    }
    dev->ep0_ring = static_cast<Trb*>(ep0_virt);
    dev->ep0_slots = mm::kPageSize / sizeof(Trb);
    dev->ep0_idx = 0;
    dev->ep0_cycle = 1;
    // Install a trailing Link TRB so a future workload that fills
    // the ring doesn't crash — we don't expect to wrap during boot
    // but the structure should match spec.
    Trb& link = dev->ep0_ring[dev->ep0_slots - 1];
    link.param_lo = u32(dev->ep0_ring_phys);
    link.param_hi = u32(dev->ep0_ring_phys >> 32);
    link.status = 0;
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    // Scratch page for descriptor reads.
    void* scratch_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &dev->scratch_phys, &scratch_virt))
    {
        TeardownDeviceState(*dev, /*dma_released=*/true);
        return false;
    }
    dev->scratch_virt = static_cast<u8*>(scratch_virt);

    // Hand the device context to the controller via DCBAA[slot_id].
    rt.dcbaa[dev->slot_id] = dev->device_ctx_phys;

    // Build Input Context + apply hub/route topology + submit Address Device.
    const u32 mps0 = DefaultMaxPacketSize0(dev->speed);
    BuildAddressDeviceInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->topology.root_port_num, dev->speed, mps0,
                                   dev->ep0_ring_phys);
    PatchInputSlotContextTopology(dev->input_ctx_virt, rt.ctx_bytes, dev->topology, dev->speed, /*ctx_entries=*/1u);

    // Address Device TRB: param = input_ctx_phys, control extra =
    // (slot_id << 24). BSR (Block Set Address Request) bit 9 is 0 —
    // we want the controller to both enable the slot AND issue the
    // SET_ADDRESS request in one shot.
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeAddressDevice, u32(dev->input_ctx_phys), u32(dev->input_ctx_phys >> 32),
                                   0, u32(dev->slot_id) << 24);
    if (cmd_phys == 0)
    {
        // The command never reached the ring: nothing references the pages.
        rt.dcbaa[dev->slot_id] = 0;
        TeardownDeviceState(*dev, /*dma_released=*/true);
        return false;
    }
    u32 status = 0;
    u8 slot_out = 0;
    if (!WaitCmdCompletion(rt, cmd_phys, &status, &slot_out))
    {
        arch::SerialWrite("[xhci]   Address Device timed out for slot ");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite("\n");
        rt.dcbaa[dev->slot_id] = 0;
        // The controller may still be executing the command against the
        // input / device contexts: park the record until the caller's
        // Disable Slot (ordered after it on the command ring) settles it.
        ParkDeviceRecord(*dev);
        return false;
    }
    const u32 code = (status >> 24) & 0xFF;
    if (code != kCompletionCodeSuccess)
    {
        // xHCI Address Device command refused — device won't be
        // usable. Klog summary captures the completion code (pin
        // its hex value so the operator can look up the meaning),
        // serial keeps the rich completion-code-name + slot dump
        // for boot-time visibility.
        KLOG_ERROR_V("drivers/usb/xhci", "Address Device failed (completion code)", code);
        arch::SerialWrite("[xhci]   Address Device failed code=");
        arch::SerialWriteHex(code);
        arch::SerialWrite(" (");
        arch::SerialWrite(CompletionCodeName(code));
        arch::SerialWrite(") slot=");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite("\n");
        rt.dcbaa[dev->slot_id] = 0;
        // The slot stays Enabled after a refused Address Device and the
        // controller has seen the device context: park the record until the
        // caller's Disable Slot completes (or fails, which quarantines).
        ParkDeviceRecord(*dev);
        return false;
    }
    port.addressed = true;
    // Address Device published a slot context whose Context Entries
    // field names EP0 (DCI 1). Every later Configure Endpoint must
    // republish at least this much or it would disable EP0.
    dev->ctx_entries_high_water = 1;
    // Publish the initialized DeviceState record with release ordering now
    // that ctrlr_idx, slot_id, port_num, speed, rings, and DCBAA are live.
    __atomic_store_n(&dev->in_use, true, __ATOMIC_RELEASE);
    return true;
}

bool AddressDevice(Runtime& rt, PortRecord& port)
{
    return AddressDeviceWithTopology(rt, port, XhciRootPortTopology(port.port_num));
}


bool FetchDeviceDescriptor(Runtime& rt, PortRecord& port)
{
    DeviceState* dev = DeviceForControllerSlot(ControllerIndexOf(rt), port.slot_id);
    if (dev == nullptr)
        return false;

    for (u32 i = 0; i < kDeviceDescriptorBytes; ++i)
        dev->scratch_virt[i] = 0;

    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x80, kUsbReqGetDescriptor, kUsbDescriptorDevice, /*wIndex=*/0,
                     /*wLength=*/u16(kDeviceDescriptorBytes), "GET_DESCRIPTOR(Device)"))
        return false;

    const u8* d = dev->scratch_virt;
    port.max_packet_size_0 = d[7];
    port.vendor_id = u16(u32(d[8]) | (u32(d[9]) << 8));
    port.product_id = u16(u32(d[10]) | (u32(d[11]) << 8));
    port.device_class = d[4];
    port.device_subclass = d[5];
    port.device_protocol = d[6];
    port.descriptor_ok = true;
    __atomic_store_n(&dev->dev_class, port.device_class, __ATOMIC_RELEASE);
    __atomic_store_n(&dev->dev_subclass, port.device_subclass, __ATOMIC_RELEASE);
    __atomic_store_n(&dev->dev_protocol, port.device_protocol, __ATOMIC_RELEASE);
    return true;
}

// Fetch the Configuration descriptor in two phases: first the
// 9-byte header to learn wTotalLength, then the full
// wTotalLength-byte tree (capped by the scratch page size). Then
// parse for a HID boot keyboard. On success the port record is
// populated with hid_* fields.
bool FetchAndParseConfig(Runtime& rt, PortRecord& port)
{
    DeviceState* dev = DeviceForControllerSlot(ControllerIndexOf(rt), port.slot_id);
    if (dev == nullptr)
        return false;

    // Phase 1 — just the 9-byte header so we can read wTotalLength.
    for (u32 i = 0; i < kConfigDescriptorHeaderBytes; ++i)
        dev->scratch_virt[i] = 0;
    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x80, kUsbReqGetDescriptor, kUsbDescriptorConfig, /*wIndex=*/0,
                     /*wLength=*/u16(kConfigDescriptorHeaderBytes), "GET_DESCRIPTOR(Config,hdr)"))
        return false;
    const u16 total_len = u16(u32(dev->scratch_virt[2]) | (u32(dev->scratch_virt[3]) << 8));
    if (total_len < kConfigDescriptorHeaderBytes)
        return false;

    // Phase 2 — full tree. Cap at the scratch page so a pathological
    // device (wTotalLength > 4 KiB) doesn't overflow.
    u16 want = total_len;
    if (want > mm::kPageSize)
        want = u16(mm::kPageSize);
    for (u32 i = 0; i < want; ++i)
        dev->scratch_virt[i] = 0;
    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x80, kUsbReqGetDescriptor, kUsbDescriptorConfig, /*wIndex=*/0,
                     /*wLength=*/want, "GET_DESCRIPTOR(Config,full)"))
        return false;
    port.config_desc_ok = true;
    port.config_desc_bytes = want;

    // Best-effort USB Audio Class (UAC 1.0/2.0) registration if the
    // configuration exposes an Audio Control + Audio Streaming function.
    // Standalone audio devices (no HID interface) still need SET_CONFIGURATION
    // before the isochronous playback drain task configures their OUT endpoint.
    if (UsbAudioAttachFromConfig(port.slot_id, dev->scratch_virt, want))
    {
        if (EnsureConfigured(rt, dev, dev->scratch_virt[5]))
        {
            // During boot InitOne, g_poll_rt[ctrlr_idx] is not published yet;
            // InitOne starts usb-audio-isoch right after HidPollEntry spawns.
            // On runtime hotplug reattach, g_poll_rt is already live.
            if (dev->ctrlr_idx < kMaxControllers && g_poll_rt[dev->ctrlr_idx].cmd_ring != nullptr)
                UsbAudioIsochStartDrainTask();
        }
        else
        {
            (void)UsbAudioDetachSlot(port.slot_id);
        }
    }

    // Record Mass Storage Class (Bulk-Only Transport) readiness so
    // interface-level USB flash drives are discoverable by
    // XhciFindDeviceByClass(0x08, 0x06). The usb-msc worker
    // (msc_usb.cpp) binds slots with msc_ready set through
    // XhciSlotHasMassStorage and re-parses the configuration itself
    // (it also needs the config value and alternate setting).
    if (ParseConfigForMscBulk(dev->scratch_virt, want, port))
    {
        dev->msc_ready = true;
        dev->msc_iface_num = port.msc_iface_num;
        dev->msc_bulk_in_ep = port.msc_bulk_in_ep;
        dev->msc_bulk_in_mps = port.msc_bulk_in_mps;
        dev->msc_bulk_out_ep = port.msc_bulk_out_ep;
        dev->msc_bulk_out_mps = port.msc_bulk_out_mps;
        if (__atomic_load_n(&dev->dev_class, __ATOMIC_ACQUIRE) == 0u)
        {
            __atomic_store_n(&dev->dev_subclass, kIfaceSubclassScsi, __ATOMIC_RELEASE);
            __atomic_store_n(&dev->dev_protocol, kIfaceProtocolBbb, __ATOMIC_RELEASE);
            __atomic_store_n(&dev->dev_class, kIfaceClassMsc, __ATOMIC_RELEASE);
        }
    }

    // USB network and Bluetooth: XhciEnumerationFinished wakes the "usb-bind" task.
    const UsbClassDriver class_driver = UsbClassMatchConfig(port.device_class, dev->scratch_virt, want);
    __atomic_store_n(&dev->class_driver, static_cast<u8>(class_driver), __ATOMIC_RELEASE);

    return ParseConfigForHidBoot(dev->scratch_virt, want, port);
}

// ---------------------------------------------------------------
// HID Boot Keyboard / Mouse — SET_CONFIGURATION, optional Report
// descriptor fetch, Configure Endpoint.


bool SetConfiguration(Runtime& rt, DeviceState* dev, u8 config_value)
{
    return DoControlNoData(rt, dev, /*bmRequestType=*/0x00, kUsbReqSetConfiguration, /*wValue=*/u16(config_value),
                           /*wIndex=*/0, "SET_CONFIGURATION");
}

// A composite device brings up several HID interfaces off ONE
// Configuration. SET_CONFIGURATION is a device-level request, so it
// must be issued exactly once — re-issuing it after endpoints are
// configured resets the device's interface state.
bool EnsureConfigured(Runtime& rt, DeviceState* dev, u8 config_value)
{
    if (dev == nullptr)
        return false;
    if (dev->config_set)
        return true;
    if (!SetConfiguration(rt, dev, config_value))
        return false;
    dev->config_set = true;
    return true;
}

// Claim the next free per-device HID endpoint record. Returns
// nullptr once kMaxHidInterfacesPerPort endpoints are already live.
HidEndpoint* AllocHidEndpoint(DeviceState* dev)
{
    if (dev == nullptr || dev->hid_ep_count >= kMaxHidInterfacesPerPort)
        return nullptr;
    HidEndpoint* ep = &dev->hid_eps[dev->hid_ep_count];
    ZeroBytes(ep, sizeof(HidEndpoint));
    ++dev->hid_ep_count;
    return ep;
}

// Give back an endpoint record whose bring-up failed. Only the most
// recently claimed record can be released — that is the only one a
// failing bring-up can own, and it keeps the array contiguous so the
// poll loop's `i < hid_ep_count` walk never sees a hole. Without
// this a declined gamepad candidate would burn a slot on every
// interface of a composite device.
void ReleaseHidEndpoint(DeviceState* dev, HidEndpoint* ep)
{
    if (dev == nullptr || ep == nullptr || dev->hid_ep_count == 0)
        return;
    if (ep != &dev->hid_eps[dev->hid_ep_count - 1])
        return;
    ZeroBytes(ep, sizeof(HidEndpoint));
    --dev->hid_ep_count;
}

bool FetchHidMouseReportLayout(Runtime& rt, DeviceState* dev, const HidInterfaceRecord& iface, HidEndpoint* ep)
{
    if (dev == nullptr || ep == nullptr || iface.kind != HidIfaceKind::BootMouse || iface.report_desc_length == 0)
        return false;

    u16 reportLen = iface.report_desc_length;
    if (reportLen > mm::kPageSize)
        reportLen = u16(mm::kPageSize);
    for (u32 i = 0; i < reportLen; ++i)
        dev->scratch_virt[i] = 0;

    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x81, kUsbReqGetDescriptor, u16(u16(kDescTypeReport) << 8),
                     u16(iface.interface_num), reportLen, "GET_DESCRIPTOR(HID Report)"))
        return false;

    hid::HidMouseLayout layout{};
    if (!hid::HidExtractMouseLayout(dev->scratch_virt, reportLen, &layout))
        return false;

    ep->mouse_layout = layout;
    ep->mouse_layout_valid = true;
    arch::SerialWrite("[xhci]   HID mouse report layout: iface=");
    arch::SerialWriteHex(iface.interface_num);
    arch::SerialWrite(" bytes=");
    arch::SerialWriteHex(reportLen);
    arch::SerialWrite(" report_bits=");
    arch::SerialWriteHex(layout.report_size_bits);
    arch::SerialWrite("\n");
    return true;
}

// Take the report IDs and the Caps Lock light from the report descriptor.
// In boot protocol the light report is one byte without an ID, and only its
// presence comes from the descriptor; a keyboard that does not show one gets
// the benefit of the doubt.
void ApplyHidKeyboardLayout(HidEndpoint* ep, const hid::HidKeyboardLayout& layout, bool report_protocol)
{
    ep->is_nkro_kbd = report_protocol;
    HidKeyboardLight& light = ep->kbd_light;
    if (!layout.valid || !report_protocol)
    {
        light.present = !layout.valid || layout.led_present;
        light.bytes = 1u;
        light.caps_bit = 1u;
        return;
    }
    ep->kbd_has_report_id = layout.has_report_ids;
    ep->kbd_report_id = layout.key_report_id;
    if (!layout.led_present || layout.led_report_bytes >= kXhciMaxHidOutputReportBytes ||
        layout.caps_lock_bit / 8u >= layout.led_report_bytes) // XhciKeyboardsSetLeds sets that bit in its buffer
        return;
    light.present = true;
    light.report_id = layout.led_report_id;
    light.bytes = static_cast<u8>(layout.led_report_bytes);
    light.caps_bit = layout.caps_lock_bit;
}

bool FetchHidReportDescriptorRaw(Runtime& rt, DeviceState* dev, const HidInterfaceRecord& iface, u16* out_len);

// Who decodes the reports of a HID interrupt-IN endpoint.
enum class HidRoute : u8
{
    Keyboard,
    Mouse,
    Gamepad,
};

// Shared tail of every HID interrupt-IN bring-up (keyboard, mouse,
// gamepad): allocate the transfer ring + report buffer, build +
// submit the Configure Endpoint command, seed the first Normal TRB,
// mark the endpoint ready. `ep` is the per-interface endpoint record
// claimed by AllocHidEndpoint — a composite device runs several of
// these concurrently behind one slot, so nothing here may touch
// device-wide HID state. The per-controller polling task picks up
// from the primed TRB. `route` says who decodes its reports;
// `gamepad_slot` counts for a gamepad only.
bool ConfigureHidInterruptIn(Runtime& rt, DeviceState* dev, HidEndpoint* ep, const HidInterfaceRecord& iface,
                             HidRoute route, u32 gamepad_slot = 0)
{
    if (dev == nullptr || ep == nullptr || (iface.ep_addr & kEpAddrNumberMask) == 0u)
        return false;

    const u16 xfer_mps = XhciSanitizeInterruptMaxPacket(iface.ep_max_packet);
    if (xfer_mps == 0u)
        return false;

    // Allocate the transfer ring + report buffer. Nothing has been handed
    // to the controller yet, so a failure frees whatever was allocated.
    mm::PhysAddr ring_phys = 0;
    void* ring_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &ring_phys, &ring_virt))
    {
        return false;
    }
    mm::PhysAddr buf_phys = 0;
    void* buf_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &buf_phys, &buf_virt))
    {
        mm::FreeFrame(ring_phys);
        return false;
    }

    ep->ring_phys = ring_phys;
    ep->ring = static_cast<Trb*>(ring_virt);
    ep->ring_slots = mm::kPageSize / sizeof(Trb);
    ep->ring_idx = 0;
    ep->ring_cycle = 1;
    Trb& link = ep->ring[ep->ring_slots - 1];
    link.param_lo = u32(ring_phys);
    link.param_hi = u32(ring_phys >> 32);
    link.status = 0;
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    ep->buf_phys = buf_phys;
    ep->buf_virt = static_cast<u8*>(buf_virt);
    ep->ep_addr = iface.ep_addr;
    ep->ep_xhci_idx = EndpointDci(iface.ep_addr);
    ep->ep_max_packet = xfer_mps;
    ep->iface_num = iface.interface_num;

    // Configure Endpoint command — uses the command ring, not EP0.
    // Raise the slot's context-entries high-water first so adding a
    // low-DCI endpoint after a high-DCI one can't disable the latter.
    if (ep->ep_xhci_idx > dev->ctx_entries_high_water)
        dev->ctx_entries_high_water = ep->ep_xhci_idx;
    const u32 interval = HidXhciInterval(dev->speed, iface.ep_interval);
    BuildConfigureEndpointInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->topology.root_port_num, dev->speed,
                                       ep->ep_xhci_idx, kEpTypeInterruptIn, xfer_mps, interval, ep->ring_phys,
                                       dev->ctx_entries_high_water);
    PatchInputSlotContextTopology(dev->input_ctx_virt, rt.ctx_bytes, dev->topology, dev->speed,
                                  dev->ctx_entries_high_water);
    // The caller releases `ep` on failure (ReleaseHidEndpoint zeroes it),
    // so every failure below first settles the ring + buffer: freed when
    // the controller never accepted the endpoint, quarantined when it may
    // own them.
    auto drop_pages = [&](bool controller_may_own)
    {
        if (controller_may_own)
            QuarantinePages(2u, "HID endpoint abandoned while the controller may own its ring - quarantined");
        else
        {
            mm::FreeFrame(ep->ring_phys);
            mm::FreeFrame(ep->buf_phys);
        }
        ep->ring_phys = 0;
        ep->ring = nullptr;
        ep->buf_phys = 0;
        ep->buf_virt = nullptr;
    };
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeConfigureEndpoint, u32(dev->input_ctx_phys),
                                   u32(dev->input_ctx_phys >> 32), 0, u32(dev->slot_id) << 24);
    if (cmd_phys == 0)
    {
        drop_pages(/*controller_may_own=*/false);
        return false;
    }
    u32 cc = 0;
    u8 slot_out = 0;
    if (!WaitCmdCompletion(rt, cmd_phys, &cc, &slot_out))
    {
        arch::SerialWrite("[xhci]   Configure Endpoint timed out slot=");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite("\n");
        drop_pages(/*controller_may_own=*/true);
        return false;
    }
    const u32 code = (cc >> 24) & 0xFF;
    if (code != kCompletionCodeSuccess)
    {
        KLOG_ERROR_V("drivers/usb/xhci", "Configure Endpoint failed (completion code)", code);
        arch::SerialWrite("[xhci]   Configure Endpoint failed code=");
        arch::SerialWriteHex(code);
        arch::SerialWrite(" (");
        arch::SerialWrite(CompletionCodeName(code));
        arch::SerialWrite(") slot=");
        arch::SerialWriteHex(dev->slot_id);
        arch::SerialWrite(" ep=");
        arch::SerialWriteHex(iface.ep_addr);
        arch::SerialWrite("\n");
        drop_pages(/*controller_may_own=*/false);
        return false;
    }

    // Seed the first Normal TRB + ring doorbell so the endpoint
    // has a TRB to fill when the device has something to report.
    const u64 trb_phys = HidEnqueueNormalTrb(ep, ep->buf_phys, xfer_mps);
    if (trb_phys == 0)
    {
        // The endpoint is configured: the controller owns the ring until
        // the slot is disabled.
        drop_pages(/*controller_may_own=*/true);
        return false;
    }
    ep->outstanding_phys = trb_phys;
    for (u32 i = 0; i < 8; ++i)
        ep->prev[i] = 0;
    ep->held_keys = {};
    // The kind before `ready`: a report claimed with neither flag set is typed
    // as keyboard input. Only here, past the last failure: a teardown releases
    // the gamepad slot of an endpoint flagged as one, and on failure the
    // caller does that itself.
    ep->is_mouse = route == HidRoute::Mouse;
    ep->is_gamepad = route == HidRoute::Gamepad;
    ep->gamepad_slot = gamepad_slot;
    // Ready before the doorbell: a report that completes at once must find an
    // endpoint the poll task can claim, or it waits in the side cache.
    __atomic_store_n(&ep->ready, true, __ATOMIC_RELEASE);
    RingDoorbell(rt, dev->slot_id, ep->ep_xhci_idx);
    return true;
}

// Bring ONE HID Boot Keyboard / Mouse interface all the way up. The
// per-controller polling task picks up from ConfigureHidInterruptIn's
// primed TRB.
bool BringUpHidKeyboard(Runtime& rt, PortRecord& port, HidInterfaceRecord& iface)
{
    DeviceState* dev = DeviceForControllerSlot(ControllerIndexOf(rt), port.slot_id);
    if (dev == nullptr)
        return false;

    // SET_CONFIGURATION first so the HID interfaces are selected.
    // Idempotent: a composite calls this once per interface.
    if (!EnsureConfigured(rt, dev, port.hid_config_value))
        return false;

    HidEndpoint* ep = AllocHidEndpoint(dev);
    if (ep == nullptr)
    {
        arch::SerialWrite("[xhci]   HID endpoint table full, skipping iface=");
        arch::SerialWriteHex(iface.interface_num);
        arch::SerialWrite("\n");
        return false;
    }

    // HID SET_IDLE(0): report on change only (non-fatal if STALLed per
    // USB HID 1.11 §7.2.4, common on gaming peripherals).
    (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetIdle, /*wValue=*/0u, u16(iface.interface_num),
                          "HID SET_IDLE(0)");

    // Boot-protocol mice still work without a Report descriptor,
    // but high-DPI / extra-button / AC-Pan gaming mice need Report
    // protocol + the layout-aware path. Failure is non-fatal: the
    // polling loop falls back to HidMouseInjectN when
    // mouse_layout_valid remains false.
    if (iface.kind == HidIfaceKind::BootMouse)
    {
        (void)FetchHidMouseReportLayout(rt, dev, iface, ep);
        const u16 proto = ep->mouse_layout_valid ? kUsbHidProtocolReport : kUsbHidProtocolBoot;
        (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, proto, u16(iface.interface_num),
                              ep->mouse_layout_valid ? "HID SET_PROTOCOL(Report,mouse)"
                                                     : "HID SET_PROTOCOL(Boot,mouse)");
    }
    else if (iface.kind == HidIfaceKind::BootKeyboard)
    {
        hid::HidKeyboardLayout layout{};
        u16 report_len = 0u;
        if (FetchHidReportDescriptorRaw(rt, dev, iface, &report_len))
            (void)hid::HidExtractKeyboardLayout(dev->scratch_virt, report_len, &layout);
        bool report_protocol = true;
        // Large-packet gaming keyboards (NKRO) stay in Report protocol;
        // standard 8-byte boot keyboards request Boot protocol and fall
        // back to Report protocol if the device STALLs Boot mode.
        if (iface.ep_max_packet > 8u)
        {
            (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolReport,
                                  u16(iface.interface_num), "HID SET_PROTOCOL(Report,nkro-kbd)");
        }
        else if (!DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolBoot,
                                  u16(iface.interface_num), "HID SET_PROTOCOL(Boot,kbd)"))
        {
            (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolReport,
                                  u16(iface.interface_num), "HID SET_PROTOCOL(Report,kbd-fallback)");
        }
        else
        {
            report_protocol = false;
        }
        ApplyHidKeyboardLayout(ep, layout, report_protocol);
    }

    const HidRoute route = iface.kind == HidIfaceKind::BootMouse ? HidRoute::Mouse : HidRoute::Keyboard;
    if (!ConfigureHidInterruptIn(rt, dev, ep, iface, route))
    {
        ReleaseHidEndpoint(dev, ep);
        return false;
    }
    iface.bound = true;
    return true;
}

// Fetch the raw HID Report descriptor into `dev->scratch_virt[0..*out_len)`.
bool FetchHidReportDescriptorRaw(Runtime& rt, DeviceState* dev, const HidInterfaceRecord& iface, u16* out_len)
{
    if (dev == nullptr || out_len == nullptr || iface.report_desc_length == 0u)
        return false;

    u16 reportLen = iface.report_desc_length;
    if (reportLen > mm::kPageSize)
        reportLen = u16(mm::kPageSize);
    for (u32 i = 0u; i < reportLen; ++i)
        dev->scratch_virt[i] = 0u;

    if (!DoControlIn(rt, dev, /*bmRequestType=*/0x81u, kUsbReqGetDescriptor, u16(u16(kDescTypeReport) << 8),
                     u16(iface.interface_num), reportLen, "GET_DESCRIPTOR(HID Report)"))
        return false;

    *out_len = reportLen;
    return true;
}

// Bring a report-protocol HID candidate up. Many gaming keyboards and
// high-DPI mice expose their NKRO keyboard or 16-bit mouse report on a
// non-boot (subclass=0, protocol=0) HID interface alongside gamepads,
// consumer-control, and RGB interfaces. We parse the Report descriptor
// once and bind Gamepad, Report-Protocol Mouse, or NKRO Keyboard while
// cleanly declining unrelated HID interfaces.
bool BringUpHidGamepad(Runtime& rt, PortRecord& port, HidInterfaceRecord& iface)
{
    DeviceState* dev = DeviceForControllerSlot(ControllerIndexOf(rt), port.slot_id);
    if (dev == nullptr)
        return false;

    // A candidate without an interrupt-IN endpoint can never feed
    // reports; decline before touching the endpoint machinery
    // (EndpointDci(0) would alias the invalid DCI 0).
    if (iface.ep_addr == 0)
        return false;

    // SET_CONFIGURATION first so the HID interfaces are selected.
    // Idempotent: a composite calls this once per interface.
    if (!EnsureConfigured(rt, dev, port.hid_config_value))
        return false;

    // Best-effort SET_IDLE(0) so composite gaming interfaces don't stall
    // or flood idle repeats.
    (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetIdle, /*wValue=*/0u, u16(iface.interface_num),
                          "HID SET_IDLE(0,non-boot)");

    u16 reportLen = 0u;
    if (!FetchHidReportDescriptorRaw(rt, dev, iface, &reportLen))
    {
        arch::SerialWrite("[xhci]   HID non-boot candidate declined (report fetch) port=");
        arch::SerialWriteHex(port.port_num);
        arch::SerialWrite(" iface=");
        arch::SerialWriteHex(iface.interface_num);
        arch::SerialWrite("\n");
        return false;
    }

    input::HidGamepadLayout layout{};
    if (!input::GamepadExtractLayout(dev->scratch_virt, reportLen, &layout))
    {
        // Not a gamepad: check if this non-boot HID interface is a high-DPI
        // report-protocol gaming mouse or NKRO keyboard!
        hid::HidReportSummary summary{};
        if (hid::HidParseDescriptor(dev->scratch_virt, reportLen, &summary) && summary.parse_ok)
        {
            if (summary.primary_kind == hid::DeviceKind::Mouse)
            {
                hid::HidMouseLayout mouse_layout{};
                if (hid::HidExtractMouseLayout(dev->scratch_virt, reportLen, &mouse_layout) && mouse_layout.valid)
                {
                    HidEndpoint* ep = AllocHidEndpoint(dev);
                    if (ep == nullptr)
                        return false;
                    ep->mouse_layout = mouse_layout;
                    ep->mouse_layout_valid = true;
                    (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol,
                                          kUsbHidProtocolReport, u16(iface.interface_num),
                                          "HID SET_PROTOCOL(Report,non-boot-mouse)");
                    if (!ConfigureHidInterruptIn(rt, dev, ep, iface, HidRoute::Mouse))
                    {
                        ReleaseHidEndpoint(dev, ep);
                        return false;
                    }
                    iface.bound = true;
                    port.hid_mouse = true;
                    return true;
                }
            }
            else if (summary.primary_kind == hid::DeviceKind::Keyboard)
            {
                HidEndpoint* ep = AllocHidEndpoint(dev);
                if (ep == nullptr)
                    return false;
                hid::HidKeyboardLayout kbd_layout{};
                if (!hid::HidExtractKeyboardLayout(dev->scratch_virt, reportLen, &kbd_layout))
                {
                    // Keys in any report, and no light: nothing declared one.
                    kbd_layout.valid = true;
                    kbd_layout.has_report_ids = summary.report_id_count > 0u;
                }
                ApplyHidKeyboardLayout(ep, kbd_layout, /*report_protocol=*/true);
                (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolReport,
                                      u16(iface.interface_num), "HID SET_PROTOCOL(Report,nkro)");
                if (!ConfigureHidInterruptIn(rt, dev, ep, iface, HidRoute::Keyboard))
                {
                    ReleaseHidEndpoint(dev, ep);
                    return false;
                }
                iface.bound = true;
                port.hid_keyboard = true;
                return true;
            }
        }
        arch::SerialWrite("[xhci]   HID gamepad candidate declined (report descriptor) port=");
        arch::SerialWriteHex(port.port_num);
        arch::SerialWrite(" iface=");
        arch::SerialWriteHex(iface.interface_num);
        arch::SerialWrite("\n");
        return false;
    }

    const u32 slot = input::GamepadConnect(&layout);
    if (slot >= input::kGamepadMaxSlots)
    {
        arch::SerialWrite("[xhci]   gamepad slot table full, skipping port ");
        arch::SerialWriteHex(port.port_num);
        arch::SerialWrite("\n");
        return false;
    }

    HidEndpoint* ep = AllocHidEndpoint(dev);
    if (ep == nullptr)
    {
        input::GamepadDisconnect(slot);
        arch::SerialWrite("[xhci]   HID endpoint table full, skipping iface=");
        arch::SerialWriteHex(iface.interface_num);
        arch::SerialWrite("\n");
        return false;
    }

    // Configure the optional interrupt-OUT (rumble) endpoint BEFORE
    // the interrupt-IN ring is primed: Configure Endpoint completion
    // waiting consumes the shared event ring, and a pad that reports
    // right after its IN TRB is queued would have that Transfer Event
    // stashed away from the poll task, wedging the endpoint. A failed
    // configure just means output reports use HID SET_REPORT on EP0.
    const u32 dev_gen = __atomic_load_n(&dev->device_gen, __ATOMIC_ACQUIRE);
    u32 dev_idx = 0u;
    const u64 dev_token = DeviceIndexOf(*dev, &dev_idx) ? XhciMakeDeviceToken(dev_idx, dev_gen) : 0u;
    u8 rumble_out_ep = 0;
    if (iface.out_ep_addr != 0 && iface.out_ep_max_packet != 0)
    {
        const u8 out_interval = u8(HidXhciInterval(dev->speed, iface.out_ep_interval));
        const bool cfg_ok = dev_token != 0u ? XhciConfigureInterruptOutEndpointByToken(
                                                  dev_token, iface.out_ep_addr, iface.out_ep_max_packet, out_interval)
                                            : XhciConfigureInterruptOutEndpoint(dev->slot_id, iface.out_ep_addr,
                                                                                iface.out_ep_max_packet, out_interval);
        if (cfg_ok)
        {
            rumble_out_ep = iface.out_ep_addr;
        }
        else
        {
            arch::SerialWrite("[xhci]   interrupt-OUT configure failed, rumble falls back to SET_REPORT ep=");
            arch::SerialWriteHex(iface.out_ep_addr);
            arch::SerialWrite("\n");
        }
    }

    if (!ConfigureHidInterruptIn(rt, dev, ep, iface, HidRoute::Gamepad, slot))
    {
        // Roll back the input-driver registration so the connected
        // mask never advertises a pad whose endpoint isn't feeding it,
        // and hand the endpoint record back so a sibling interface on
        // the same composite can still use it.
        ReleaseHidEndpoint(dev, ep);
        input::GamepadDisconnect(slot);
        return false;
    }

    iface.bound = true;

    // Rumble transport: the interface's interrupt-OUT endpoint when
    // one was configured above, HID SET_REPORT on EP0 otherwise. Either
    // way the pad gets a sink, because every HID class device must
    // accept SET_REPORT.
    ep->rumble.slot_id = dev->slot_id;
    ep->rumble.interface_num = iface.interface_num;
    ep->rumble.int_out_ep = rumble_out_ep;
    ep->rumble.report_id = layout.rumble_present ? layout.rumble_report_id : u8(0);
    ep->rumble.device_gen = dev_gen;
    ep->rumble.device_token = dev_token;
    __atomic_store_n(&ep->rumble.valid, true, __ATOMIC_RELEASE);
    (void)input::GamepadBindRumbleSink(slot, HidGamepadRumbleSink, &ep->rumble);
    arch::SerialWrite("[xhci]   gamepad rumble transport: ");
    arch::SerialWrite(ep->rumble.int_out_ep != 0 ? "interrupt-OUT ep=" : "SET_REPORT iface=");
    arch::SerialWriteHex(ep->rumble.int_out_ep != 0 ? ep->rumble.int_out_ep : iface.interface_num);
    arch::SerialWrite("\n");
    arch::SerialWrite("[xhci]   HID gamepad layout: iface=");
    arch::SerialWriteHex(iface.interface_num);
    arch::SerialWrite(" report_bits=");
    arch::SerialWriteHex(layout.report_size_bits);
    arch::SerialWrite(" buttons=");
    arch::SerialWriteHex(layout.button_count);
    arch::SerialWrite(" pad_slot=");
    arch::SerialWriteHex(slot);
    arch::SerialWrite("\n");
    return true;
}

// ---------------------------------------------------------------
// Bounded USB Hub Cascade (depth 1..2) & Downstream Enumeration.
// ---------------------------------------------------------------

namespace
{

bool ConfigureHubSlotContext(Runtime& rt, DeviceState* hub_dev, u8 int_ep_addr, u16 int_mps, u8 int_interval)
{
    if (hub_dev == nullptr || hub_dev->input_ctx_virt == nullptr)
        return false;

    // The hub's status-change interrupt-IN ring. It is recorded in the
    // device's generic interrupt-IN slot (evt_in_*) once the controller
    // accepts the endpoint, so TeardownDeviceState frees it with the rest
    // of the device's pages.
    // GAP: the status-change endpoint is configured but never primed or
    // polled, so a device plugged into a downstream hub port after the
    // initial scan is not seen (a root-port detach still tears the whole
    // subtree down) — revisit with a per-route-string downstream detach /
    // reattach path and a QEMU `device_add` hub-port smoke.
    mm::PhysAddr ring_phys = 0;
    Trb* ring = nullptr;
    u8 dci = 0u;
    if ((int_ep_addr & kEpAddrNumberMask) != 0u && int_mps != 0u)
    {
        void* ring_virt = nullptr;
        if (!AllocZeroPageForAc64(rt.ac64, &ring_phys, &ring_virt))
        {
            return false;
        }
        ring = static_cast<Trb*>(ring_virt);
        const u32 ring_slots = mm::kPageSize / sizeof(Trb);
        Trb& link = ring[ring_slots - 1u];
        link.param_lo = u32(ring_phys);
        link.param_hi = u32(ring_phys >> 32);
        link.status = 0u;
        link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

        dci = EndpointDci(int_ep_addr);
        if (dci > hub_dev->ctx_entries_high_water)
            hub_dev->ctx_entries_high_water = dci;
        const u32 xhci_int = HidXhciInterval(hub_dev->speed, int_interval);
        BuildConfigureEndpointInputContext(hub_dev->input_ctx_virt, rt.ctx_bytes, hub_dev->topology.root_port_num,
                                           hub_dev->speed, dci, kEpTypeInterruptIn, int_mps, xhci_int, ring_phys,
                                           hub_dev->ctx_entries_high_water);
        PatchInputSlotContextTopology(hub_dev->input_ctx_virt, rt.ctx_bytes, hub_dev->topology, hub_dev->speed,
                                      hub_dev->ctx_entries_high_water);
    }
    else
    {
        auto* base = static_cast<volatile u8*>(hub_dev->input_ctx_virt);
        ZeroBytes(hub_dev->input_ctx_virt, static_cast<u64>(2u * rt.ctx_bytes));
        volatile u32* icc = reinterpret_cast<volatile u32*>(base);
        icc[1] = 1u << 0; // A0 only (update Slot Context Hub/NumPorts/MTT/TTT)
        PatchInputSlotContextTopology(hub_dev->input_ctx_virt, rt.ctx_bytes, hub_dev->topology, hub_dev->speed,
                                      hub_dev->ctx_entries_high_water);
    }

    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeConfigureEndpoint, u32(hub_dev->input_ctx_phys),
                                   u32(hub_dev->input_ctx_phys >> 32), 0u, u32(hub_dev->slot_id) << 24);
    if (cmd_phys == 0u)
    {
        if (ring_phys != 0u)
            mm::FreeFrame(ring_phys);
        return false;
    }
    u32 cc = 0u;
    u8 slot_out = 0u;
    if (!WaitCmdCompletion(rt, cmd_phys, &cc, &slot_out))
    {
        if (ring_phys != 0u)
            QuarantinePages(1u, "hub Configure Endpoint timed out - status-change ring quarantined");
        return false;
    }
    if (((cc >> 24) & 0xFFu) != kCompletionCodeSuccess)
    {
        if (ring_phys != 0u)
            mm::FreeFrame(ring_phys);
        return false;
    }
    if (ring_phys != 0u)
    {
        XhciSpinLockGuard guard(hub_dev->evt_in_lock);
        hub_dev->evt_in_ep_addr = int_ep_addr;
        hub_dev->evt_in_dci = dci;
        hub_dev->evt_in_mps = int_mps;
        hub_dev->evt_in_ring_phys = ring_phys;
        hub_dev->evt_in_ring = ring;
        hub_dev->evt_in_ring_slots = mm::kPageSize / sizeof(Trb);
        hub_dev->evt_in_ring_idx = 0u;
        hub_dev->evt_in_ring_cycle = 1u;
        hub_dev->evt_in_ready = true;
    }
    return true;
}

void BringUpEnumeratedHidInterfaces(Runtime& rt, ControllerInfo& info, PortRecord& rec)
{
    for (u8 f = 0u; f < rec.hid_iface_count && f < u8(kMaxHidInterfacesPerPort); ++f)
    {
        HidInterfaceRecord& iface = rec.hid_ifaces[f];
        if (iface.kind == HidIfaceKind::None)
            continue;
        const bool is_pad = (iface.kind == HidIfaceKind::GamepadCandidate);
        switch (iface.kind)
        {
        case HidIfaceKind::BootKeyboard:
            ++info.hid_keyboards_found;
            break;
        case HidIfaceKind::BootMouse:
            ++info.hid_mice_found;
            break;
        case HidIfaceKind::GamepadCandidate:
            ++info.hid_gamepads_found;
            break;
        case HidIfaceKind::None:
            break;
        }
        const bool bound = is_pad ? BringUpHidGamepad(rt, rec, iface) : BringUpHidKeyboard(rt, rec, iface);
        if (!bound)
            continue;
        if (iface.kind == HidIfaceKind::BootKeyboard)
            ++info.hid_keyboards_bound;
        else if (iface.kind == HidIfaceKind::BootMouse)
            ++info.hid_mice_bound;
        else if (iface.kind == HidIfaceKind::GamepadCandidate)
            ++info.hid_gamepads_bound;
    }
}

} // namespace

void EnumerateHubDownstream(Runtime& rt, ControllerInfo& info, PortRecord& hub_port, DeviceState* hub_dev, u8 depth)
{
    if (depth >= kXhciMaxHubDepth || hub_dev == nullptr || XhciIsControllerGone(rt))
        return;

    // Pull the hub's configuration descriptor to learn bConfigurationValue and
    // its status-change interrupt-IN endpoint (needed by xHCI Configure Endpoint).
    u8 hub_cfg_val = (hub_port.hid_config_value != 0u) ? hub_port.hid_config_value : 1u;
    u8 hub_int_ep = 0u;
    u16 hub_int_mps = 0u;
    u8 hub_int_interval = 0u;
    for (u32 i = 0u; i < kConfigDescriptorHeaderBytes; ++i)
        hub_dev->scratch_virt[i] = 0u;
    if (DoControlIn(rt, hub_dev, /*bmRequestType=*/0x80u, kUsbReqGetDescriptor, kUsbDescriptorConfig, /*wIndex=*/0u,
                    u16(kConfigDescriptorHeaderBytes), "HUB GET_DESCRIPTOR(Config,hdr)"))
    {
        u16 want = static_cast<u16>(static_cast<u16>(hub_dev->scratch_virt[2]) |
                                    static_cast<u16>(static_cast<u16>(hub_dev->scratch_virt[3]) << 8));
        if (want >= kConfigDescriptorHeaderBytes)
        {
            if (want > mm::kPageSize)
                want = u16(mm::kPageSize);
            for (u32 i = 0u; i < want; ++i)
                hub_dev->scratch_virt[i] = 0u;
            if (DoControlIn(rt, hub_dev, /*bmRequestType=*/0x80u, kUsbReqGetDescriptor, kUsbDescriptorConfig,
                            /*wIndex=*/0u, want, "HUB GET_DESCRIPTOR(Config,full)"))
            {
                (void)ParseConfigForHubInterruptIn(hub_dev->scratch_virt, want, &hub_cfg_val, &hub_int_ep, &hub_int_mps,
                                                   &hub_int_interval);
            }
        }
    }

    if (!EnsureConfigured(rt, hub_dev, hub_cfg_val))
        return;

    // Enable Multi-TT alternate setting on High-Speed MTT hubs (bDeviceProtocol=2).
    if (hub_dev->speed == 3u && hub_dev->dev_protocol == 2u)
    {
        if (DoControlNoData(rt, hub_dev, /*bmRequestType=*/0x01u, /*SET_INTERFACE=*/0x0Bu, /*wValue=*/1u,
                            /*wIndex=*/0u, "HUB SET_INTERFACE(MTT)"))
        {
            hub_dev->topology.mtt = true;
        }
    }

    // Query Hub Descriptor (0x29 for USB 2.0, 0x2A for SuperSpeed).
    const bool is_ss_hub = (hub_dev->speed >= 4u);
    const u16 hub_desc_wval = static_cast<u16>(static_cast<u16>(is_ss_hub ? kUsbDescTypeSsHub : kUsbDescTypeHub) << 8);
    const u16 hub_desc_len = is_ss_hub ? 12u : 9u;
    for (u32 i = 0u; i < hub_desc_len; ++i)
        hub_dev->scratch_virt[i] = 0u;
    if (!DoControlIn(rt, hub_dev, /*bmRequestType=*/0xA0u, kUsbHubReqGetDescriptor, hub_desc_wval, /*wIndex=*/0u,
                     hub_desc_len, "GET_DESCRIPTOR(Hub)"))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "hub descriptor read failed; slot",
                     static_cast<u64>(hub_dev->slot_id));
        return;
    }

    const XhciHubDescriptorInfo hub_info = XhciParseHubDescriptor(hub_dev->scratch_virt, hub_desc_len, is_ss_hub);
    if (!hub_info.valid)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "hub descriptor invalid; slot",
                     static_cast<u64>(hub_dev->slot_id));
        return;
    }

    if (is_ss_hub)
    {
        (void)DoControlNoData(rt, hub_dev, /*bmRequestType=*/0x20u, kUsbHubReqSetHubDepth, static_cast<u16>(depth),
                              /*wIndex=*/0u, "HUB SET_HUB_DEPTH");
    }

    // It answered its descriptor: an optional request it ignored before does not count.
    hub_dev->ep0_timeouts = 0u;
    hub_dev->topology.is_hub = true;
    hub_dev->topology.hub_num_ports = hub_info.num_ports;
    hub_dev->topology.hub_ttt = hub_info.tt_think_time;
    hub_port.is_hub = true;
    hub_port.hub_num_ports = hub_info.num_ports;

    if (!ConfigureHubSlotContext(rt, hub_dev, hub_int_ep, hub_int_mps, hub_int_interval))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "Configure Endpoint for hub slot failed; slot",
                     static_cast<u64>(hub_dev->slot_id));
        return;
    }

    arch::SerialWrite("[xhci]   hub online slot=");
    arch::SerialWriteHex(hub_dev->slot_id);
    arch::SerialWrite(" depth=");
    arch::SerialWriteHex(depth);
    arch::SerialWrite(" ports=");
    arch::SerialWriteHex(hub_info.num_ports);
    arch::SerialWrite(hub_dev->topology.mtt ? " mtt=1\n" : " mtt=0\n");

    // Power on all downstream hub ports, then wait bPwrOn2PwrGood once.
    for (u8 p = 1u; p <= hub_info.num_ports; ++p)
    {
        (void)DoControlNoData(rt, hub_dev, /*bmRequestType=*/0x23u, kUsbHubReqSetFeature, kUsbHubFeatPortPower,
                              static_cast<u16>(p), "HUB SET_FEATURE(PORT_POWER)");
    }
    if (Ep0GivenUp(*hub_dev))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "hub stopped answering, ports not scanned; slot",
                     static_cast<u64>(hub_dev->slot_id));
        return;
    }
    XhciBusyWaitMs(hub_info.power_on_good_ms);

    // Probe each downstream port, reset connected devices, and bring them up.
    for (u8 p = 1u; p <= hub_info.num_ports; ++p)
    {
        if (XhciIsControllerGone(rt) || XhciIsDeviceGone(*hub_dev) || Ep0GivenUp(*hub_dev))
            break;

        for (u32 b = 0u; b < 4u; ++b)
            hub_dev->scratch_virt[b] = 0u;
        if (!DoControlIn(rt, hub_dev, /*bmRequestType=*/0xA3u, kUsbHubReqGetStatus, /*wValue=*/0u, static_cast<u16>(p),
                         /*wLength=*/4u, "HUB GET_PORT_STATUS"))
            continue;

        XhciHubPortStatus ps = XhciDecodeHubPortStatus(hub_dev->speed, hub_dev->scratch_virt);
        if (!ps.connected)
            continue;

        if ((ps.change & kHubPortChangeConnection) != 0u)
        {
            (void)DoControlNoData(rt, hub_dev, /*bmRequestType=*/0x23u, kUsbHubReqClearFeature,
                                  kUsbHubFeatCPortConnection, static_cast<u16>(p),
                                  "HUB CLEAR_FEATURE(C_PORT_CONNECTION)");
        }

        if (!DoControlNoData(rt, hub_dev, /*bmRequestType=*/0x23u, kUsbHubReqSetFeature, kUsbHubFeatPortReset,
                             static_cast<u16>(p), "HUB SET_FEATURE(PORT_RESET)"))
            continue;

        // Wait up to ~100 ms for hub port reset to complete.
        bool reset_done = false;
        for (u32 poll = 0u; poll < 50u; ++poll)
        {
            XhciBusyWaitMs(2u);
            if (!DoControlIn(rt, hub_dev, /*bmRequestType=*/0xA3u, kUsbHubReqGetStatus, /*wValue=*/0u,
                             static_cast<u16>(p), /*wLength=*/4u, "HUB GET_PORT_STATUS(reset)"))
                break;
            ps = XhciDecodeHubPortStatus(hub_dev->speed, hub_dev->scratch_virt);
            if (!ps.connected)
                break;
            if (!ps.resetting && (ps.enabled || (ps.change & kHubPortChangeReset) != 0u))
            {
                reset_done = true;
                break;
            }
        }
        if (!reset_done || !ps.connected)
            continue;

        if ((ps.change & kHubPortChangeReset) != 0u)
        {
            (void)DoControlNoData(rt, hub_dev, /*bmRequestType=*/0x23u, kUsbHubReqClearFeature, kUsbHubFeatCPortReset,
                                  static_cast<u16>(p), "HUB CLEAR_FEATURE(C_PORT_RESET)");
        }
        if ((ps.change & kHubPortChangeEnable) != 0u)
        {
            (void)DoControlNoData(rt, hub_dev, /*bmRequestType=*/0x23u, kUsbHubReqClearFeature, kUsbHubFeatCPortEnable,
                                  static_cast<u16>(p), "HUB CLEAR_FEATURE(C_PORT_ENABLE)");
        }

        // Re-read final status to capture settled speed and enable state.
        if (!DoControlIn(rt, hub_dev, /*bmRequestType=*/0xA3u, kUsbHubReqGetStatus, /*wValue=*/0u, static_cast<u16>(p),
                         /*wLength=*/4u, "HUB GET_PORT_STATUS(post-reset)"))
            continue;
        ps = XhciDecodeHubPortStatus(hub_dev->speed, hub_dev->scratch_virt);
        if (!ps.connected || !ps.enabled || ps.xhci_speed == 0u)
            continue;

        // Enable Slot for downstream device.
        const u64 cmd_p = SubmitCmd(rt, kTrbTypeEnableSlot, 0u, 0u, 0u, 0u);
        u32 cs = 0u;
        u8 child_slot = 0u;
        if (cmd_p == 0u || !WaitCmdCompletion(rt, cmd_p, &cs, &child_slot))
            continue;
        if (((cs >> 24) & 0xFFu) != kCompletionCodeSuccess || child_slot == 0u || child_slot > rt.max_slots)
            continue;
        ++info.slots_enabled;

        PortRecord child_rec;
        ZeroBytes(&child_rec, sizeof(child_rec));
        child_rec.port_num = hub_dev->topology.root_port_num;
        child_rec.connected = true;
        child_rec.reset_ok = true;
        child_rec.slot_ok = true;
        child_rec.slot_id = child_slot;
        child_rec.speed = ps.xhci_speed;

        const XhciSlotTopology child_topo =
            XhciDeriveChildTopology(hub_dev->topology, hub_dev->slot_id, hub_dev->speed, p, ps.xhci_speed);

        if (!AddressDeviceWithTopology(rt, child_rec, child_topo))
        {
            // A slot whose Disable Slot failed stays enabled in the
            // controller and keeps counting against slots_enabled. The
            // record a timed-out / refused Address Device parked is retired
            // with that Disable Slot's result.
            if (DisableSlotAndRetireParked(rt, child_slot) && info.slots_enabled > 0u)
                --info.slots_enabled;
            continue;
        }
        ++info.devices_addressed;

        if (!FetchDeviceDescriptor(rt, child_rec))
            continue;
        ++info.descriptors_fetched;
        ++info.hub_devices_enumerated;
        ++hub_port.hub_downstream_enumerated;

        arch::SerialWrite("[xhci]   hub-dev route=");
        arch::SerialWriteHex(child_topo.route_string);
        arch::SerialWrite(" slot=");
        arch::SerialWriteHex(child_rec.slot_id);
        arch::SerialWrite(" speed=");
        arch::SerialWriteHex(child_rec.speed);
        arch::SerialWrite(" vid=");
        arch::SerialWriteHex(child_rec.vendor_id);
        arch::SerialWrite(" pid=");
        arch::SerialWriteHex(child_rec.product_id);
        arch::SerialWrite(" class=");
        arch::SerialWriteHex(child_rec.device_class);
        arch::SerialWrite("\n");

        if (FetchAndParseConfig(rt, child_rec))
            ++info.configs_parsed;
        if (child_rec.msc_present)
            ++info.msc_devices_found;

        BringUpEnumeratedHidInterfaces(rt, info, child_rec);

        if (child_rec.device_class == kIfaceClassHub && static_cast<u8>(depth + 1u) < kXhciMaxHubDepth)
        {
            ++info.hubs_enumerated;
            EnumerateHubDownstream(rt, info, child_rec,
                                   DeviceForControllerSlot(ControllerIndexOf(rt), child_rec.slot_id),
                                   static_cast<u8>(depth + 1u));
        }
    }
}

void XhciEnumerationFinished(u32 ctrlr_idx, u8 port_num)
{
    bool bindable = false;
    bool keyboard = false;
    for (DeviceState& dev : g_devices)
    {
        if (IsDeviceDrainQuarantined(dev) || !__atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE) ||
            dev.ctrlr_idx != ctrlr_idx || (port_num != 0u && dev.port_num != port_num))
            continue;
        __atomic_store_n(&dev.enumerated, true, __ATOMIC_RELEASE);
        bindable = bindable || dev.class_driver != static_cast<u8>(UsbClassDriver::None);
        for (const HidEndpoint& ep : dev.hid_eps)
            keyboard = keyboard || (__atomic_load_n(&ep.ready, __ATOMIC_ACQUIRE) && !ep.is_mouse && !ep.is_gamepad);
    }
    if (bindable)
        UsbClassBindArrived();
    if (keyboard)
        ::duetos::drivers::input::KeyboardLedsRefresh();
}

} // namespace duetos::drivers::usb::xhci::internal

namespace duetos::drivers::usb::xhci
{

namespace
{

constinit bool g_hotplug_primed[internal::kMaxControllers] = {};

void ClearPortRecord(PortRecord& rec, u8 port_num)
{
    internal::ZeroBytes(&rec, sizeof(rec));
    rec.port_num = port_num;
}

bool XhciPortDetachLocked(u32 ctrlr_idx, u8 port_num)
{
    using namespace internal;
    if (ctrlr_idx >= g_controller_count || ctrlr_idx >= kMaxControllers)
        return false;
    if (port_num == 0u || port_num > kMaxXhciPortsPerController)
        return false;

    ControllerInfo& info = g_controllers[ctrlr_idx];
    Runtime& rt = g_poll_rt[ctrlr_idx];
    PortRecord& rec = info.ports[port_num - 1u];

    bool any_dev_found = false;
    bool slot_disable_failed = false;
    for (u32 i = 0u; i < kMaxDevicesTotal; ++i)
    {
        if (IsDeviceDrainQuarantined(g_devices[i]) || !__atomic_load_n(&g_devices[i].in_use, __ATOMIC_ACQUIRE) ||
            g_devices[i].ctrlr_idx != ctrlr_idx || g_devices[i].port_num != port_num)
            continue;
        any_dev_found = true;
        DeviceState* dev = &g_devices[i];
        const u8 slot_id = dev->slot_id;
        const u64 device_token = XhciMakeDeviceToken(i, __atomic_load_n(&dev->device_gen, __ATOMIC_ACQUIRE));
        __atomic_store_n(&dev->gone, true, __ATOMIC_RELEASE);
        for (u32 e = 0u; e < kMaxHidInterfacesPerPort; ++e)
        {
            __atomic_store_n(&dev->hid_eps[e].rumble.valid, false, __ATOMIC_RELEASE);
            dev->hid_eps[e].ready = false;
            dev->hid_eps[e].outstanding_phys = 0u;
        }
        for (u32 e = 0u; e < dev->hid_ep_count && e < kMaxHidInterfacesPerPort; ++e)
        {
            if (dev->hid_eps[e].is_gamepad)
                drivers::input::GamepadDisconnect(dev->hid_eps[e].gamepad_slot);
        }
        if (slot_id != 0u)
            (void)UsbAudioDetachSlot(slot_id);
        // Close DeviceOpAcquire* admission and drain all in-flight xHCI
        // consumers BEFORE issuing Disable Slot. If a pinned caller stalls
        // past the drain deadline, leave the hardware slot reserved (skip
        // Disable Slot), request a controller reset, and quarantine the
        // device/pages so Enable Slot cannot hand the hardware slot to a
        // replacement while the stalled caller could still issue SubmitCmd.
        const bool consumers_drained = DrainDeviceConsumers(*dev);
        if (!consumers_drained)
        {
            slot_disable_failed = true;
            XhciRequestControllerReset("device-op-drain-timeout");
            (void)CdcEcmDetachDevice(device_token, /*dma_released=*/false);
            (void)RndisDetachDevice(device_token, /*dma_released=*/false);
            (void)BtusbDetachDevice(device_token, /*dma_released=*/false);
            (void)UsbAudioIsochDetachDevice(device_token, /*dma_released=*/false);
            (void)::duetos::drivers::usb::msc::MscDetachDevice(device_token, /*dma_released=*/false);
            QuarantineTimedOutDevice("device teardown drain timed out - hardware slot and DMA pages quarantined");
            continue;
        }
        bool dma_released = (slot_id == 0u);
        if (slot_id != 0u && !XhciIsControllerGone(rt) && rt.cmd_ring != nullptr && slot_id <= rt.max_slots)
        {
            if (XhciDisableSlot(rt, slot_id))
                dma_released = true;
            else
                slot_disable_failed = true;
        }
        (void)CdcEcmDetachDevice(device_token, dma_released);
        (void)RndisDetachDevice(device_token, dma_released);
        (void)BtusbDetachDevice(device_token, dma_released);
        (void)UsbAudioIsochDetachDevice(device_token, dma_released);
        (void)::duetos::drivers::usb::msc::MscDetachDevice(device_token, dma_released);
        (void)TeardownDeviceState(*dev, dma_released, /*keep_gone=*/false, device_token);
    }

    if (!any_dev_found && !rec.connected && !rec.slot_ok)
        return false;

    if (!any_dev_found && rec.slot_id != 0u)
    {
        (void)UsbAudioDetachSlot(rec.slot_id);
        if (!XhciIsControllerGone(rt) && rt.cmd_ring != nullptr && rec.slot_id <= rt.max_slots &&
            !XhciDisableSlot(rt, rec.slot_id))
            slot_disable_failed = true;
    }

    if (rec.slot_ok && !slot_disable_failed && info.slots_enabled > 0u)
        --info.slots_enabled;
    for (u8 f = 0u; f < rec.hid_iface_count && f < kMaxHidInterfacesPerPort; ++f)
    {
        const HidInterfaceRecord& iface = rec.hid_ifaces[f];
        if (!iface.bound)
            continue;
        if (iface.kind == HidIfaceKind::BootKeyboard && info.hid_keyboards_bound > 0u)
            --info.hid_keyboards_bound;
        else if (iface.kind == HidIfaceKind::BootMouse && info.hid_mice_bound > 0u)
            --info.hid_mice_bound;
        else if (iface.kind == HidIfaceKind::GamepadCandidate && info.hid_gamepads_bound > 0u)
            --info.hid_gamepads_bound;
    }

    ClearPortRecord(rec, port_num);

    if (!XhciIsControllerGone(rt) && rt.op != nullptr)
    {
        const u64 portsc_off = 0x400u + static_cast<u64>(port_num - 1u) * 0x10u;
        const u32 portsc = ReadMmio32(rt.op, portsc_off);
        if (portsc != kXhciMmioGone && (portsc & kPortScCsc) != 0u)
            WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
    }

    if (slot_disable_failed)
        KLOG_WARN_2V("drivers/usb/xhci", "port detached; Disable Slot failed, slot left enabled", "ctrlr",
                     static_cast<u64>(ctrlr_idx), "port", static_cast<u64>(port_num));
    else
        KLOG_INFO_2V("drivers/usb/xhci", "port detached cleanly", "ctrlr", static_cast<u64>(ctrlr_idx), "port",
                     static_cast<u64>(port_num));
    return true;
}

bool XhciPortReattachLocked(u32 ctrlr_idx, u8 port_num)
{
    using namespace internal;
    if (ctrlr_idx >= g_controller_count || ctrlr_idx >= kMaxControllers)
        return false;
    if (port_num == 0u || port_num > kMaxXhciPortsPerController)
        return false;

    ControllerInfo& info = g_controllers[ctrlr_idx];
    Runtime& rt = g_poll_rt[ctrlr_idx];
    if (!info.init_ok || XhciIsControllerGone(rt) || rt.op == nullptr)
        return false;
    // Do not enumerate replacement devices on a controller with a drain-
    // quarantined slot until controller reset/quiescence settles hardware state.
    if (ControllerHasDrainQuarantinedDevice(ctrlr_idx))
        return false;
    if (XhciCheckControllerGone(rt, "hotplug-reattach"))
        return false;

    const u64 portsc_off = 0x400u + static_cast<u64>(port_num - 1u) * 0x10u;
    u32 portsc = ReadMmio32(rt.op, portsc_off);
    if (portsc == kXhciMmioGone)
    {
        XhciMarkControllerGone(rt, portsc, "hotplug-reattach");
        return false;
    }
    if ((portsc & kPortScCcs) == 0u)
        return false;

    if ((portsc & kPortScCsc) != 0u)
    {
        WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
        portsc = ReadMmio32(rt.op, portsc_off);
    }

    bool used_wpr = false;
    if (!ResetRootPortWithWarmFallback(rt, portsc_off, &portsc, &used_wpr))
        return false;
    (void)used_wpr;

    PortRecord& rec = info.ports[port_num - 1u];
    ClearPortRecord(rec, port_num);

    const u64 cmd_p = SubmitCmd(rt, kTrbTypeEnableSlot, 0u, 0u, 0u, 0u);
    u32 cs = 0u;
    u8 slot_id = 0u;
    if (cmd_p == 0u || !WaitCmdCompletion(rt, cmd_p, &cs, &slot_id))
        return false;
    const u32 code = (cs >> 24u) & 0xFFu;
    if (code != kCompletionCodeSuccess || slot_id == 0u || slot_id > info.max_slots)
        return false;

    rec.connected = true;
    rec.reset_ok = true;
    rec.portsc_at_scan = portsc;
    rec.speed = static_cast<u8>((portsc >> 10u) & 0xFu);
    rec.slot_ok = true;
    rec.slot_id = slot_id;
    ++info.slots_enabled;

    if (!AddressDevice(rt, rec))
    {
        (void)XhciPortDetachLocked(ctrlr_idx, port_num);
        return false;
    }
    ++info.devices_addressed;

    if (!FetchDeviceDescriptor(rt, rec))
    {
        (void)XhciPortDetachLocked(ctrlr_idx, port_num);
        return false;
    }
    ++info.descriptors_fetched;

    if (FetchAndParseConfig(rt, rec))
        ++info.configs_parsed;
    if (rec.msc_present)
        ++info.msc_devices_found;

    for (u8 f = 0u; f < rec.hid_iface_count && f < kMaxHidInterfacesPerPort; ++f)
    {
        HidInterfaceRecord& iface = rec.hid_ifaces[f];
        if (iface.kind == HidIfaceKind::None)
            continue;
        const bool is_pad = (iface.kind == HidIfaceKind::GamepadCandidate);
        const bool bound = is_pad ? BringUpHidGamepad(rt, rec, iface) : BringUpHidKeyboard(rt, rec, iface);
        if (!bound)
            continue;
        if (iface.kind == HidIfaceKind::BootKeyboard)
            ++info.hid_keyboards_bound;
        else if (iface.kind == HidIfaceKind::BootMouse)
            ++info.hid_mice_bound;
        else if (iface.kind == HidIfaceKind::GamepadCandidate)
            ++info.hid_gamepads_bound;
    }

    if (rec.device_class == kIfaceClassHub)
    {
        ++info.hubs_enumerated;
        EnumerateHubDownstream(rt, info, rec, DeviceForControllerSlot(ctrlr_idx, rec.slot_id), /*depth=*/0u);
    }
    XhciEnumerationFinished(ctrlr_idx, port_num);

    KLOG_INFO_2V("drivers/usb/xhci", "port re-attached online", "port", static_cast<u64>(port_num), "slot",
                 static_cast<u64>(rec.slot_id));
    return true;
}

} // namespace

namespace internal
{

void XhciResetHotplugPrimed()
{
    for (u32 c = 0u; c < kMaxControllers; ++c)
        g_hotplug_primed[c] = false;
}

} // namespace internal

bool XhciPortDetach(u32 ctrlr_idx, u8 port_num)
{
    internal::XhciLifeLock life;
    return XhciPortDetachLocked(ctrlr_idx, port_num);
}

bool XhciPortReattach(u32 ctrlr_idx, u8 port_num)
{
    internal::XhciLifeLock life;
    return XhciPortReattachLocked(ctrlr_idx, port_num);
}

void XhciHotplugPoll()
{
    using namespace internal;
    XhciLifeLock life;
    for (u32 c = 0u; c < g_controller_count && c < kMaxControllers; ++c)
    {
        ControllerInfo& info = g_controllers[c];
        Runtime& rt = g_poll_rt[c];
        if (!info.init_ok || XhciIsControllerGone(rt) || rt.op == nullptr)
            continue;
        if (XhciCheckControllerGone(rt, "hotplug-poll"))
            continue;

        const bool first_poll = !g_hotplug_primed[c];
        g_hotplug_primed[c] = true;

        const u8 ports_to_scan = (info.max_ports < kMaxXhciPortsPerController)
                                     ? info.max_ports
                                     : static_cast<u8>(kMaxXhciPortsPerController);
        for (u8 p = 0u; p < ports_to_scan; ++p)
        {
            const u64 portsc_off = 0x400u + static_cast<u64>(p) * 0x10u;
            const u32 portsc = ReadMmio32(rt.op, portsc_off);
            if (portsc == kXhciMmioGone)
            {
                XhciMarkControllerGone(rt, portsc, "hotplug-portsc");
                break;
            }
            const PortRecord& rec = info.ports[p];
            const bool had_device = rec.connected || rec.slot_ok;
            // If XhciHealthPoll() already marked an in-use device record on
            // this port gone (e.g. disconnect+replug before the first hotplug
            // poll), never swallow CSC in the first-poll priming branch:
            // detach the stale incarnation and reattach if CCS is now set.
            bool any_gone_on_port = false;
            for (u32 d = 0u; d < kMaxDevicesTotal; ++d)
            {
                const DeviceState& dev = g_devices[d];
                if (!IsDeviceDrainQuarantined(dev) && __atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE) &&
                    dev.ctrlr_idx == c && dev.port_num == static_cast<u8>(p + 1u) && XhciIsDeviceGone(dev))
                {
                    any_gone_on_port = true;
                    break;
                }
            }

            if (first_poll && had_device && (portsc & kPortScCcs) != 0u && !any_gone_on_port)
            {
                if ((portsc & kPortScCsc) != 0u)
                    WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
                continue;
            }

            XhciHotplugAction action = XhciEvaluatePortHotplug(had_device, portsc);
            if (any_gone_on_port)
                action =
                    ((portsc & kPortScCcs) != 0u) ? XhciHotplugAction::DetachThenReattach : XhciHotplugAction::Detach;
            if (action == XhciHotplugAction::Detach)
            {
                (void)XhciPortDetachLocked(c, static_cast<u8>(p + 1u));
            }
            else if (action == XhciHotplugAction::Reattach)
            {
                (void)XhciPortReattachLocked(c, static_cast<u8>(p + 1u));
            }
            else if (action == XhciHotplugAction::DetachThenReattach)
            {
                (void)XhciPortDetachLocked(c, static_cast<u8>(p + 1u));
                (void)XhciPortReattachLocked(c, static_cast<u8>(p + 1u));
            }
            else if ((portsc & kPortScCsc) != 0u)
            {
                WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
            }
        }
    }
}

} // namespace duetos::drivers::usb::xhci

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
#include "drivers/usb/rndis.h"
#include "drivers/usb/usb_audio.h"
#include "drivers/input/hid_gamepad.h"

namespace duetos::drivers::usb::xhci::internal
{

// struct lowers to a memset call the linker can't resolve. Keep
// this local to the xHCI TU; a kernel-wide memset is a larger
// design decision than "reset my driver's per-device record".
void ZeroBytes(void* p, u64 n)
{
    auto* b = static_cast<volatile u8*>(p);
    for (u64 i = 0; i < n; ++i)
        b[i] = 0;
}

void ResetDeviceState(DeviceState& dev, bool keep_gone)
{
    __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.in_use, false, __ATOMIC_RELEASE);
    for (u32 e = 0; e < kMaxHidInterfacesPerPort; ++e)
        __atomic_store_n(&dev.hid_eps[e].rumble.valid, false, __ATOMIC_RELEASE);
    // Advance the monotonic generation immediately (skipping 0 on wrap) so any
    // stale HidRumbleTransport snapshot fails fast even if the slot is reused.
    if (__atomic_add_fetch(&dev.device_gen, 1u, __ATOMIC_ACQ_REL) == 0u)
        (void)__atomic_add_fetch(&dev.device_gen, 1u, __ATOMIC_ACQ_REL);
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
    while (__atomic_exchange_n(&dev.ep0_in_use, 1u, __ATOMIC_ACQUIRE) != 0u)
    {
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" : : : "memory");
#endif
    }
    while (__atomic_exchange_n(&dev.int_out_busy, 1u, __ATOMIC_ACQUIRE) != 0u)
    {
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" : : : "memory");
#endif
    }
    // The HID poll task holds hid_busy across one report hand-off and TRB
    // re-queue (HidConsumerClaim). `gone` and the new generation are
    // already published, so once we own it no later claim on this
    // incarnation succeeds.
    while (__atomic_exchange_n(&dev.hid_busy, 1u, __ATOMIC_ACQUIRE) != 0u)
    {
#if !defined(DUETOS_HOST_TEST)
        asm volatile("pause" : : : "memory");
#endif
    }
    ZeroBytes(&dev, __builtin_offsetof(DeviceState, ep0_in_use));
    if (keep_gone)
        __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.hid_busy, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.int_out_busy, 0u, __ATOMIC_RELEASE);
    __atomic_store_n(&dev.ep0_in_use, 0u, __ATOMIC_RELEASE);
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

namespace
{

// Every DMA page a DeviceState can own: device + input context, EP0
// ring, descriptor scratch, one ring + report buffer per HID endpoint,
// the bulk pair, the interrupt-IN ring (btusb events / hub status
// change) and the interrupt-OUT ring + staging buffer.
constexpr u32 kMaxDevicePages = 4u + 2u * kMaxHidInterfacesPerPort + 5u;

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
    return n;
}

constinit u64 g_quarantined_pages = 0;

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

} // namespace

// Retire a device record. With `dma_released` (the slot was never handed
// to the controller, or its Disable Slot completed) every DMA page goes
// back to the frame allocator; otherwise the pages are quarantined.
void TeardownDeviceState(DeviceState& dev, bool dma_released, bool keep_gone)
{
    mm::PhysAddr pages[kMaxDevicePages]; // [0, n) filled below; no aggregate init (no memset in the kernel)
    const u32 n = CollectDevicePages(dev, pages);
    // ResetDeviceState publishes `gone` and a new generation, nulls the
    // bulk / interrupt rings under their locks, drains the EP0 and
    // interrupt-OUT users (ep0_in_use / int_out_busy) and the HID poll
    // task (hid_busy, see HidConsumerClaim) before it wipes the record,
    // so no user of these pages is left when they are freed below.
    ResetDeviceState(dev, keep_gone);
    if (!dma_released)
    {
        QuarantinePages(n, "device torn down while the controller may own its DMA pages - quarantined");
        return;
    }
    for (u32 i = 0u; i < n; ++i)
        mm::FreeFrame(pages[i]);
}

namespace
{

// Park a record whose Address Device timed out or was refused. The
// controller has seen its device context and the slot is still Enabled,
// so its pages may be reused only once a Disable Slot for that slot
// completes. The record stays in_use but `gone`, which hides it from
// DeviceForSlot, the HID poll task and the class drivers, until
// DisableSlotAndRetireParked or XhciPortDetach (which finds it by port)
// tears it down with that Disable Slot's result.
void ParkDeviceRecord(DeviceState& dev)
{
    __atomic_store_n(&dev.gone, true, __ATOMIC_RELEASE);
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
        if (__atomic_load_n(&dev.in_use, __ATOMIC_ACQUIRE) && XhciIsDeviceGone(dev) && dev.ctrlr_idx == ctrlr_idx &&
            dev.slot_id == slot_id)
            TeardownDeviceState(dev, released);
    }
    return released;
}

DeviceState* AllocDeviceSlot()
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (!g_devices[i].in_use)
        {
            ResetDeviceState(g_devices[i], /*keep_gone=*/false);
            __atomic_store_n(&g_devices[i].in_use, true, __ATOMIC_RELEASE);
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
    if (!AllocZeroPage(&dev->device_ctx_phys, &devctx_virt) || !XhciPhysAddressAllowed(dev->device_ctx_phys, rt.ac64))
    {
        TeardownDeviceState(*dev, /*dma_released=*/true);
        return false;
    }

    // Input Context — 1 control + 32 context slots.
    if (!AllocZeroPage(&dev->input_ctx_phys, &dev->input_ctx_virt) ||
        !XhciPhysAddressAllowed(dev->input_ctx_phys, rt.ac64))
    {
        TeardownDeviceState(*dev, /*dma_released=*/true);
        return false;
    }

    // EP0 transfer ring — one page of Trb entries.
    void* ep0_virt = nullptr;
    if (!AllocZeroPage(&dev->ep0_ring_phys, &ep0_virt) || !XhciPhysAddressAllowed(dev->ep0_ring_phys, rt.ac64))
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
    if (!AllocZeroPage(&dev->scratch_phys, &scratch_virt) || !XhciPhysAddressAllowed(dev->scratch_phys, rt.ac64))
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
    return true;
}

bool AddressDevice(Runtime& rt, PortRecord& port)
{
    return AddressDeviceWithTopology(rt, port, XhciRootPortTopology(port.port_num));
}


bool FetchDeviceDescriptor(Runtime& rt, PortRecord& port)
{
    DeviceState* dev = DeviceForSlot(port.slot_id);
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
    dev->dev_class = port.device_class;
    dev->dev_subclass = port.device_subclass;
    dev->dev_protocol = port.device_protocol;
    return true;
}

// Fetch the Configuration descriptor in two phases: first the
// 9-byte header to learn wTotalLength, then the full
// wTotalLength-byte tree (capped by the scratch page size). Then
// parse for a HID boot keyboard. On success the port record is
// populated with hid_* fields.
bool FetchAndParseConfig(Runtime& rt, PortRecord& port)
{
    DeviceState* dev = DeviceForSlot(port.slot_id);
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
    (void)UsbAudioAttachFromConfig(port.slot_id, dev->scratch_virt, want);

    // Record Mass Storage Class (Bulk-Only Transport) readiness so
    // interface-level USB flash drives are immediately discoverable by
    // XhciFindDeviceByClass(0x08, 0x06) and MSC class drivers.
    if (ParseConfigForMscBulk(dev->scratch_virt, want, port))
    {
        dev->msc_ready = true;
        dev->msc_iface_num = port.msc_iface_num;
        dev->msc_bulk_in_ep = port.msc_bulk_in_ep;
        dev->msc_bulk_in_mps = port.msc_bulk_in_mps;
        dev->msc_bulk_out_ep = port.msc_bulk_out_ep;
        dev->msc_bulk_out_mps = port.msc_bulk_out_mps;
        if (dev->dev_class == 0u)
        {
            dev->dev_class = kIfaceClassMsc;
            dev->dev_subclass = kIfaceSubclassScsi;
            dev->dev_protocol = kIfaceProtocolBbb;
        }
    }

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


// Shared tail of every HID interrupt-IN bring-up (keyboard, mouse,
// gamepad): allocate the transfer ring + report buffer, build +
// submit the Configure Endpoint command, seed the first Normal TRB,
// mark the endpoint ready. `ep` is the per-interface endpoint record
// claimed by AllocHidEndpoint — a composite device runs several of
// these concurrently behind one slot, so nothing here may touch
// device-wide HID state. The per-controller polling task picks up
// from the primed TRB.
bool ConfigureHidInterruptIn(Runtime& rt, DeviceState* dev, HidEndpoint* ep, const HidInterfaceRecord& iface)
{
    if (dev == nullptr || ep == nullptr || iface.ep_addr == 0)
        return false;

    const u16 xfer_mps = XhciSanitizeInterruptMaxPacket(iface.ep_max_packet);
    if (xfer_mps == 0u)
        return false;

    // Allocate the transfer ring + report buffer. Nothing has been handed
    // to the controller yet, so a failure frees whatever was allocated.
    mm::PhysAddr ring_phys = 0;
    void* ring_virt = nullptr;
    if (!AllocZeroPage(&ring_phys, &ring_virt) || !XhciPhysAddressAllowed(ring_phys, rt.ac64))
    {
        if (ring_phys != 0)
            mm::FreeFrame(ring_phys);
        return false;
    }
    mm::PhysAddr buf_phys = 0;
    void* buf_virt = nullptr;
    if (!AllocZeroPage(&buf_phys, &buf_virt) || !XhciPhysAddressAllowed(buf_phys, rt.ac64))
    {
        mm::FreeFrame(ring_phys);
        if (buf_phys != 0)
            mm::FreeFrame(buf_phys);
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
    ep->is_mouse = (iface.kind == HidIfaceKind::BootMouse);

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
    RingDoorbell(rt, dev->slot_id, ep->ep_xhci_idx);

    ep->ready = true;
    return true;
}

// Bring ONE HID Boot Keyboard / Mouse interface all the way up. The
// per-controller polling task picks up from ConfigureHidInterruptIn's
// primed TRB.
bool BringUpHidKeyboard(Runtime& rt, PortRecord& port, HidInterfaceRecord& iface)
{
    DeviceState* dev = DeviceForSlot(port.slot_id);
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
        // Large-packet gaming keyboards (NKRO) stay in Report protocol;
        // standard 8-byte boot keyboards request Boot protocol and fall
        // back to Report protocol if the device STALLs Boot mode.
        if (iface.ep_max_packet > 8u)
        {
            (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolReport,
                                  u16(iface.interface_num), "HID SET_PROTOCOL(Report,nkro-kbd)");
            ep->is_nkro_kbd = true;
        }
        else if (!DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolBoot,
                                  u16(iface.interface_num), "HID SET_PROTOCOL(Boot,kbd)"))
        {
            (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolReport,
                                  u16(iface.interface_num), "HID SET_PROTOCOL(Report,kbd-fallback)");
            ep->is_nkro_kbd = true;
        }
    }

    if (!ConfigureHidInterruptIn(rt, dev, ep, iface))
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
                     u16(iface.interface_num), reportLen, "GET_DESCRIPTOR(HID Report, non-boot)"))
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
    DeviceState* dev = DeviceForSlot(port.slot_id);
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
                    if (!ConfigureHidInterruptIn(rt, dev, ep, iface))
                    {
                        ReleaseHidEndpoint(dev, ep);
                        return false;
                    }
                    ep->is_mouse = true;
                    ep->is_gamepad = false;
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
                ep->is_nkro_kbd = true;
                ep->kbd_has_report_id = (summary.report_id_count > 0u);
                ep->kbd_report_id = 0u;
                (void)DoControlNoData(rt, dev, /*bmRequestType=*/0x21u, kUsbHidReqSetProtocol, kUsbHidProtocolReport,
                                      u16(iface.interface_num), "HID SET_PROTOCOL(Report,nkro)");
                if (!ConfigureHidInterruptIn(rt, dev, ep, iface))
                {
                    ReleaseHidEndpoint(dev, ep);
                    return false;
                }
                ep->is_mouse = false;
                ep->is_gamepad = false;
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
    u8 rumble_out_ep = 0;
    if (iface.out_ep_addr != 0 && iface.out_ep_max_packet != 0)
    {
        const u8 out_interval = u8(HidXhciInterval(dev->speed, iface.out_ep_interval));
        if (XhciConfigureInterruptOutEndpoint(dev->slot_id, iface.out_ep_addr, iface.out_ep_max_packet, out_interval))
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

    if (!ConfigureHidInterruptIn(rt, dev, ep, iface))
    {
        // Roll back the input-driver registration so the connected
        // mask never advertises a pad whose endpoint isn't feeding it,
        // and hand the endpoint record back so a sibling interface on
        // the same composite can still use it.
        ReleaseHidEndpoint(dev, ep);
        input::GamepadDisconnect(slot);
        return false;
    }

    ep->is_gamepad = true;
    ep->gamepad_slot = slot;
    iface.bound = true;

    // Rumble transport: the interface's interrupt-OUT endpoint when
    // one was configured above, HID SET_REPORT on EP0 otherwise. Either
    // way the pad gets a sink, because every HID class device must
    // accept SET_REPORT.
    ep->rumble.slot_id = dev->slot_id;
    ep->rumble.interface_num = iface.interface_num;
    ep->rumble.int_out_ep = rumble_out_ep;
    ep->rumble.report_id = layout.rumble_present ? layout.rumble_report_id : u8(0);
    ep->rumble.device_gen = __atomic_load_n(&dev->device_gen, __ATOMIC_ACQUIRE);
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
    if (int_ep_addr != 0u && int_mps != 0u)
    {
        void* ring_virt = nullptr;
        if (!AllocZeroPage(&ring_phys, &ring_virt) || !XhciPhysAddressAllowed(ring_phys, rt.ac64))
        {
            if (ring_phys != 0u)
                mm::FreeFrame(ring_phys);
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
    XhciBusyWaitMs(hub_info.power_on_good_ms);

    // Probe each downstream port, reset connected devices, and bring them up.
    for (u8 p = 1u; p <= hub_info.num_ports; ++p)
    {
        if (XhciIsControllerGone(rt))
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
            EnumerateHubDownstream(rt, info, child_rec, DeviceForSlot(child_rec.slot_id), static_cast<u8>(depth + 1u));
        }
    }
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

} // namespace

bool XhciPortDetach(u32 ctrlr_idx, u8 port_num)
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
        if (!__atomic_load_n(&g_devices[i].in_use, __ATOMIC_ACQUIRE) || g_devices[i].ctrlr_idx != ctrlr_idx ||
            g_devices[i].port_num != port_num)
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
        // The device's DMA pages (and its class drivers' buffers) may be
        // reused only once the controller has dropped the slot: a slot that
        // was never enabled, or whose Disable Slot completed. A failed
        // Disable Slot or a vanished controller quarantines them instead.
        bool dma_released = (slot_id == 0u);
        if (slot_id != 0u && !XhciIsControllerGone(rt) && rt.cmd_ring != nullptr && slot_id <= rt.max_slots)
        {
            if (XhciDisableSlot(rt, slot_id))
                dma_released = true;
            else
                slot_disable_failed = true;
        }
        // Class drivers bound to this exact incarnation stop their workers,
        // unbind, and release (or quarantine) their buffers before the
        // record is reset and its slot id can be handed to a new device.
        (void)CdcEcmDetachDevice(device_token, dma_released);
        (void)RndisDetachDevice(device_token, dma_released);
        (void)BtusbDetachDevice(device_token, dma_released);
        TeardownDeviceState(*dev, dma_released);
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

    // A slot whose Disable Slot failed is still enabled in the controller.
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

    // Acknowledge PORTSC.CSC without disturbing PED/other RW1C bits.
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

bool XhciPortReattach(u32 ctrlr_idx, u8 port_num)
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

    // Acknowledge CSC before initiating port reset.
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

    // Enable Slot command before marking the port connected so a failed
    // EnableSlot leaves the port cleanly detached for subsequent hotplug retry.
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
        (void)XhciPortDetach(ctrlr_idx, port_num);
        return false;
    }
    ++info.devices_addressed;

    if (!FetchDeviceDescriptor(rt, rec))
    {
        (void)XhciPortDetach(ctrlr_idx, port_num);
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
        EnumerateHubDownstream(rt, info, rec, DeviceForSlot(rec.slot_id), /*depth=*/0u);
    }

    KLOG_INFO_2V("drivers/usb/xhci", "port re-attached online", "port", static_cast<u64>(port_num), "slot",
                 static_cast<u64>(rec.slot_id));
    return true;
}

void XhciHotplugPoll()
{
    using namespace internal;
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

            // On the first hotplug poll after boot, clear any initial power-on
            // CSC latch on already-enumerated devices without detaching them so
            // boot-time QEMU USB HID stays completely undisturbed.
            if (first_poll && had_device && (portsc & kPortScCcs) != 0u)
            {
                if ((portsc & kPortScCsc) != 0u)
                    WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
                continue;
            }

            const XhciHotplugAction action = XhciEvaluatePortHotplug(had_device, portsc);
            if (action == XhciHotplugAction::Detach)
            {
                (void)XhciPortDetach(c, static_cast<u8>(p + 1u));
            }
            else if (action == XhciHotplugAction::Reattach)
            {
                (void)XhciPortReattach(c, static_cast<u8>(p + 1u));
            }
            else if (action == XhciHotplugAction::DetachThenReattach)
            {
                (void)XhciPortDetach(c, static_cast<u8>(p + 1u));
                (void)XhciPortReattach(c, static_cast<u8>(p + 1u));
            }
            else if ((portsc & kPortScCsc) != 0u)
            {
                WriteMmio32(rt.op, portsc_off, (portsc & ~kPortScRw1cMask) | kPortScCsc);
            }
        }
    }
}

} // namespace duetos::drivers::usb::xhci

/*
 * DuetOS — xHCI driver: tiny public read-only accessors.
 *
 * Sibling TU. Houses the public Xhci* surface that does nothing
 * but inspect the driver's global tables — `g_controllers`,
 * `g_controller_count`, `g_devices`. None of these touch the
 * controller, the rings, or any TRB state, so they can live in
 * a separate TU once the tables are visible via xhci_internal.h.
 *
 *   XhciCount               — number of bound controllers
 *   XhciControllerAt        — bound-checked controller index
 *   XhciFindDeviceByClass   — first slot_id matching class/subclass
 *   XhciEnumerateDevices    — copy slot_ids out to a caller buffer
 *   XhciPauseEventConsumer  — compatibility no-op (routed-runtime
 *                             path doesn't need it; kept for
 *                             ABI stability)
 */

#include "drivers/usb/xhci.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "drivers/storage/ahci.h"
#include "drivers/storage/block.h"
#include "drivers/storage/nvme.h"
#include "drivers/usb/usb_class_bind.h"
#include "drivers/usb/xhci_internal.h"

namespace duetos::drivers::usb::xhci
{

using namespace internal;

u8 XhciFindDeviceByClass(u8 class_code, u8 subclass)
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        const u32 gen = __atomic_load_n(&g_devices[i].device_gen, __ATOMIC_ACQUIRE);
        DeviceOpScope pin(DeviceOpAcquireByToken(XhciMakeDeviceToken(i, gen)));
        const DeviceState* d = pin.Get();
        if (d == nullptr || d->slot_id == 0)
            continue;
        if (class_code != 0xFF && __atomic_load_n(&d->dev_class, __ATOMIC_ACQUIRE) != class_code)
            continue;
        if (subclass != 0xFF && __atomic_load_n(&d->dev_subclass, __ATOMIC_ACQUIRE) != subclass)
            continue;
        return d->slot_id;
    }
    return 0;
}

u64 XhciFindDeviceTokenByClass(u8 class_code, u8 subclass)
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        const u32 gen = __atomic_load_n(&g_devices[i].device_gen, __ATOMIC_ACQUIRE);
        const u64 tok = XhciMakeDeviceToken(i, gen);
        DeviceOpScope pin(DeviceOpAcquireByToken(tok));
        const DeviceState* d = pin.Get();
        if (d == nullptr || d->slot_id == 0)
            continue;
        if (class_code != 0xFF && __atomic_load_n(&d->dev_class, __ATOMIC_ACQUIRE) != class_code)
            continue;
        if (subclass != 0xFF && __atomic_load_n(&d->dev_subclass, __ATOMIC_ACQUIRE) != subclass)
            continue;
        return tok;
    }
    return 0;
}

void XhciPauseEventConsumer(bool pause)
{
    // Router-backed runtime path: HidPollEntry is the event-ring
    // owner and forwards non-HID completions into the side cache
    // for bulk waiters. Keep this API as a compatibility no-op so
    // existing class-driver call-sites stay source-compatible.
    (void)pause;
}

u32 XhciEnumerateDevices(u8* out, u32 max)
{
    u32 n = 0;
    for (u32 i = 0; i < kMaxDevicesTotal && n < max; ++i)
    {
        const u32 gen = __atomic_load_n(&g_devices[i].device_gen, __ATOMIC_ACQUIRE);
        DeviceOpScope pin(DeviceOpAcquireByToken(XhciMakeDeviceToken(i, gen)));
        const DeviceState* d = pin.Get();
        if (d == nullptr || d->slot_id == 0)
            continue;
        if (out != nullptr)
            out[n] = d->slot_id;
        ++n;
    }
    return n;
}

u32 XhciEnumerateDeviceTokens(u64* out, u32 max)
{
    u32 n = 0;
    for (u32 i = 0; i < kMaxDevicesTotal && n < max; ++i)
    {
        const u32 gen = __atomic_load_n(&g_devices[i].device_gen, __ATOMIC_ACQUIRE);
        const u64 tok = XhciMakeDeviceToken(i, gen);
        DeviceOpScope pin(DeviceOpAcquireByToken(tok));
        const DeviceState* d = pin.Get();
        if (d == nullptr || d->slot_id == 0)
            continue;
        if (out != nullptr)
            out[n] = tok;
        ++n;
    }
    return n;
}

UsbClassDriver XhciDeviceClassDriver(u64 token)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    const DeviceState* d = pin.Get();
    return d != nullptr && XhciIsEnumerated(*d)
               ? static_cast<UsbClassDriver>(__atomic_load_n(&d->class_driver, __ATOMIC_ACQUIRE))
               : UsbClassDriver::None;
}

bool XhciDeviceIsEnumerated(u64 token)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    const DeviceState* d = pin.Get();
    return d != nullptr && XhciIsEnumerated(*d);
}

u8 XhciSlotSpeed(u8 slot_id)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    const DeviceState* d = pin.Get();
    return d != nullptr ? d->speed : 0;
}

u32 XhciIntervalFromBInterval(u8 speed, u8 bInterval)
{
    return HidXhciInterval(speed, bInterval);
}

u32 XhciCount()
{
    return g_controller_count;
}

const ControllerInfo* XhciControllerAt(u32 i)
{
    if (i >= g_controller_count)
        return nullptr;
    return &g_controllers[i];
}

void HotplugRecoverySelfTest()
{
    using namespace duetos::drivers::storage;
    bool ok = true;

    // 1. Block-layer slot detach, generation bump, and re-attach reclamation.
    {
        static BlockSlotTable tbl{};
        tbl.Reset();
        static constexpr BlockOps dummy_ops{
            .read = [](void*, u64, u32, void*) -> i32 { return 0; },
            .write = nullptr,
            .flush = nullptr,
            .discard = nullptr,
        };
        BlockDesc desc{"hp0", &dummy_ops, nullptr, 512u, 128u};
        const u32 h0 = tbl.Register(desc);
        ok = ok && (h0 == 0u) && tbl.IsAlive(h0) && (tbl.Generation(h0) == 1u) && (tbl.AliveCount() == 1u);
        ok = ok && tbl.Unregister(h0) && !tbl.IsAlive(h0) && (tbl.Generation(h0) == 2u) && (tbl.AliveCount() == 0u);
        ok = ok && !tbl.Unregister(h0);
        const u32 h1 = tbl.Reattach(h0, desc);
        ok = ok && (h1 == h0) && tbl.IsAlive(h1) && (tbl.Generation(h1) == 3u) && (tbl.AliveCount() == 1u);
    }

    // 2. AHCI hot-unplug / re-attach transition predicates.
    ok = ok && (AhciEvaluateHotplugTransition(true, 0x00000133u, 0x00000101u) == AhciHotplugAction::None);
    ok = ok && (AhciEvaluateHotplugTransition(true, 0x00000000u, 0x00000101u) == AhciHotplugAction::Detach);
    ok = ok && (AhciEvaluateHotplugTransition(true, 0xFFFFFFFFu, 0xFFFFFFFFu) == AhciHotplugAction::Detach);
    ok = ok && (AhciEvaluateHotplugTransition(false, 0x00000133u, 0x00000101u) == AhciHotplugAction::Reattach);
    ok = ok && (AhciEvaluateHotplugTransition(false, 0x00000133u, 0xEB140101u) == AhciHotplugAction::None);
    ok = ok && (AhciEvaluateHotplugTransition(false, 0x00000133u, 0xFFFFFFFFu) == AhciHotplugAction::Reattach);

    // 3. NVMe hot-unplug / re-attach transition predicates.
    ok = ok && (NvmeEvaluateHotplugTransition(true, false, kNvmeCstsReady) == NvmeHotplugAction::None);
    ok = ok && (NvmeEvaluateHotplugTransition(true, false, kNvmeMmioGone) == NvmeHotplugAction::Detach);
    ok = ok && (NvmeEvaluateHotplugTransition(true, false, kNvmeCstsReady | kNvmeCstsCfs) == NvmeHotplugAction::Detach);
    ok = ok && (NvmeEvaluateHotplugTransition(false, true, kNvmeCstsReady) == NvmeHotplugAction::Reattach);
    ok = ok && (NvmeEvaluateHotplugTransition(false, false, kNvmeCstsReady) == NvmeHotplugAction::None);

    // 4. xHCI PORTSC.CCS / PORTSC.CSC hot-unplug / re-attach transition predicates.
    ok = ok && (XhciEvaluatePortHotplug(true, kXhciPortScCcs | kXhciPortScPed) == XhciHotplugAction::None);
    ok = ok && (XhciEvaluatePortHotplug(true, kXhciPortScCsc) == XhciHotplugAction::Detach);
    ok =
        ok && (XhciEvaluatePortHotplug(true, kXhciPortScCcs | kXhciPortScCsc) == XhciHotplugAction::DetachThenReattach);
    ok = ok && (XhciEvaluatePortHotplug(false, kXhciPortScCcs | kXhciPortScCsc) == XhciHotplugAction::Reattach);
    ok = ok && (XhciEvaluatePortHotplug(true, kXhciMmioGone) == XhciHotplugAction::Detach);
    ok = ok && (XhciEvaluatePortHotplug(false, kXhciMmioGone) == XhciHotplugAction::None);

    if (!ok)
    {
        arch::SerialWrite("[hotplug-recovery-selftest] FAIL\n");
        KBP_PROBE_V(::duetos::debug::ProbeId::kBootSelftestFail, 0x4079u);
    }
    else
    {
        arch::SerialWrite("[hotplug-recovery-selftest] PASS (block + AHCI + NVMe + xHCI detach/re-attach)\n");
    }
}

} // namespace duetos::drivers::usb::xhci

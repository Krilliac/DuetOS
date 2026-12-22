/*
 * DuetOS — xHCI driver: public transfer surface (control + bulk
 * + interrupt-IN).
 *
 * Sibling TU. Houses the public Xhci* surface that USB class
 * drivers (HID keyboard, MSC SCSI, CDC-ECM, RTL88xx, RNDIS, btusb)
 * call to issue control transfers on EP0, bulk IN/OUT transfers,
 * and interrupt-IN transfers on configured class endpoints. Plus
 * the three small accessor
 * helpers — DeviceForSlot, EndpointDci, HidEnqueueNormalTrb — that
 * cross both this TU and xhci.cpp via xhci_internal.h.
 *
 * All five publics delegate into the read-side primitives
 * (DoControlIn / DoControlNoData / ControlOutWithData,
 * BuildConfigureEndpointInputContext, SubmitCmd, EnqueueRingTrb,
 * RingDoorbell, WaitCmdCompletion, WaitEvent, TrbEventCacheTake)
 * already exposed in xhci_internal.h.
 */

#include "drivers/usb/xhci.h"

#include "arch/x86_64/serial.h"
#include "debug/probes.h"
#include "diag/cleanroom_trace.h"
#include "diag/fma/ereport.h"
#include "drivers/input/hid_gamepad.h"
#include "log/klog.h"
#if !defined(DUETOS_HOST_TEST)
#include "mm/frame_allocator.h"
#endif
#include "mm/page.h"
#include "sched/sched.h"
#include "drivers/usb/xhci_internal.h"
#include "drivers/usb/xhci_ep_recover.h"

#if defined(_MSC_VER)
#include <atomic>
#include <intrin.h>
#endif

namespace duetos::drivers::usb::xhci
{

using namespace internal;

namespace
{

u32 AtomicLoadAcquireU32(const volatile u32* ptr)
{
#if defined(_MSC_VER)
    const u32 value = static_cast<u32>(__iso_volatile_load32(reinterpret_cast<const volatile int*>(ptr)));
    std::atomic_thread_fence(std::memory_order_acquire);
    return value;
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

void AtomicStoreReleaseU32(volatile u32* ptr, u32 value)
{
#if defined(_MSC_VER)
    std::atomic_thread_fence(std::memory_order_release);
    __iso_volatile_store32(reinterpret_cast<volatile int*>(ptr), static_cast<int>(value));
#else
    __atomic_store_n(ptr, value, __ATOMIC_RELEASE);
#endif
}

u32 AtomicExchangeAcquireU32(volatile u32* ptr, u32 value)
{
#if defined(_MSC_VER)
    static_assert(sizeof(long) == sizeof(u32));
    return static_cast<u32>(_InterlockedExchange(reinterpret_cast<volatile long*>(ptr), static_cast<long>(value)));
#else
    return __atomic_exchange_n(ptr, value, __ATOMIC_ACQUIRE);
#endif
}

bool AtomicExchangeAcqRelBool(bool* ptr, bool value)
{
#if defined(_MSC_VER)
    return std::atomic_ref<bool>(*ptr).exchange(value, std::memory_order_acq_rel);
#else
    return __atomic_exchange_n(ptr, value, __ATOMIC_ACQ_REL);
#endif
}

void AtomicStoreReleaseBool(bool* ptr, bool value)
{
#if defined(_MSC_VER)
    std::atomic_ref<bool>(*ptr).store(value, std::memory_order_release);
#else
    __atomic_store_n(ptr, value, __ATOMIC_RELEASE);
#endif
}

bool AtomicLoadAcquireBool(const bool* ptr)
{
#if defined(_MSC_VER)
    return std::atomic_ref<const bool>(*ptr).load(std::memory_order_acquire);
#else
    return __atomic_load_n(ptr, __ATOMIC_ACQUIRE);
#endif
}

bool AtomicCompareExchangeWeakAcqRelU32(volatile u32* ptr, u32* expected, u32 desired)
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

u32 AtomicFetchSubReleaseU32(volatile u32* ptr, u32 delta)
{
#if defined(_MSC_VER)
    static_assert(sizeof(long) == sizeof(u32));
    return static_cast<u32>(_InterlockedExchangeAdd(reinterpret_cast<volatile long*>(ptr), -static_cast<long>(delta)));
#else
    return __atomic_fetch_sub(ptr, delta, __ATOMIC_RELEASE);
#endif
}

u32 AtomicFetchOrAcqRelU32(volatile u32* ptr, u32 mask)
{
#if defined(_MSC_VER)
    static_assert(sizeof(long) == sizeof(u32));
    return static_cast<u32>(_InterlockedOr(reinterpret_cast<volatile long*>(ptr), static_cast<long>(mask)));
#else
    return __atomic_fetch_or(ptr, mask, __ATOMIC_ACQ_REL);
#endif
}

u32 AtomicFetchAndAcqRelU32(volatile u32* ptr, u32 mask)
{
#if defined(_MSC_VER)
    static_assert(sizeof(long) == sizeof(u32));
    return static_cast<u32>(_InterlockedAnd(reinterpret_cast<volatile long*>(ptr), static_cast<long>(mask)));
#else
    return __atomic_fetch_and(ptr, mask, __ATOMIC_ACQ_REL);
#endif
}

void CpuPause()
{
#if defined(_MSC_VER)
    _mm_pause();
#elif !defined(DUETOS_HOST_TEST)
    asm volatile("pause" : : : "memory");
#endif
}

class Ep0Scope
{
  public:
    explicit Ep0Scope(DeviceState& dev) : m_dev(dev)
    {
        while (AtomicExchangeAcquireU32(&m_dev.ep0_in_use, 1u) != 0u)
        {
            CpuPause();
        }
    }
    ~Ep0Scope() { AtomicStoreReleaseU32(&m_dev.ep0_in_use, 0u); }

    Ep0Scope(const Ep0Scope&) = delete;
    Ep0Scope& operator=(const Ep0Scope&) = delete;

  private:
    DeviceState& m_dev;
};

} // namespace

namespace internal
{

void ReleaseFailedRing(mm::PhysAddr ring_phys)
{
#if !defined(DUETOS_HOST_TEST)
    if (ring_phys != 0)
        mm::FreeFrame(ring_phys);
#else
    (void)ring_phys;
#endif
}

// A Configure Endpoint whose completion never arrived may still have
// been accepted: the controller can then own an endpoint context that
// points at `ring_phys` and fetch TRBs from it at any time. Freeing the
// page would hand the controller a recycled frame, so it is leaked on
// purpose (one page per timed-out configure).
void KeepRingAfterTimedOutConfigure(mm::PhysAddr ring_phys)
{
    KLOG_WARN_V("drivers/usb/xhci", "Configure Endpoint timed out — transfer ring kept (controller may own it)",
                static_cast<u64>(ring_phys));
}

InputContextScope::InputContextScope(DeviceState& dev, const Runtime& rt) : m_dev(nullptr)
{
    while (AtomicExchangeAcquireU32(&dev.ctx_in_use, 1u) != 0u)
    {
        if (XhciIsDeviceGone(dev) || XhciIsControllerGone(rt))
            return;
        duetos::sched::SchedSleepTicks(1);
    }
    m_dev = &dev;
}

InputContextScope::~InputContextScope()
{
    if (m_dev != nullptr)
        AtomicStoreReleaseU32(&m_dev->ctx_in_use, 0u);
}

DeviceState* DeviceForSlot(u8 slot_id)
{
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (AtomicLoadAcquireBool(&g_devices[i].in_use) && !XhciIsDeviceGone(g_devices[i]) &&
            g_devices[i].slot_id == slot_id)
            return &g_devices[i];
    }
    return nullptr;
}

DeviceState* DeviceForControllerSlot(u32 ctrlr_idx, u8 slot_id)
{
    if (slot_id == 0u || ctrlr_idx >= kMaxControllers)
        return nullptr;
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        if (AtomicLoadAcquireBool(&g_devices[i].in_use) && !XhciIsDeviceGone(g_devices[i]) &&
            g_devices[i].ctrlr_idx == ctrlr_idx && g_devices[i].slot_id == slot_id)
            return &g_devices[i];
    }
    return nullptr;
}

DeviceState* DeviceForToken(u64 token)
{
    if (token == 0)
        return nullptr;
    const u32 idx_plus_1 = static_cast<u32>(token >> 32);
    if (idx_plus_1 == 0 || idx_plus_1 > kMaxDevicesTotal)
        return nullptr;
    const u32 idx = idx_plus_1 - 1u;
    const u32 gen = static_cast<u32>(token & 0xFFFFFFFFu);
    DeviceState& d = g_devices[idx];
    if (!AtomicLoadAcquireBool(&d.in_use) || XhciIsDeviceGone(d) || AtomicLoadAcquireU32(&d.device_gen) != gen)
        return nullptr;
    if (d.ctrlr_idx >= kMaxControllers || XhciIsControllerGone(g_poll_rt[d.ctrlr_idx]))
        return nullptr;
    return &d;
}

DeviceState* DeviceOpAcquireByToken(u64 token)
{
    if (token == 0u)
        return nullptr;
    const u32 idx_plus_1 = static_cast<u32>(token >> 32);
    if (idx_plus_1 == 0u || idx_plus_1 > kMaxDevicesTotal)
        return nullptr;
    const u32 idx = idx_plus_1 - 1u;
    const u32 gen = static_cast<u32>(token & 0xFFFFFFFFu);
    DeviceState& d = g_devices[idx];
    u32 cur = AtomicLoadAcquireU32(&d.op_inflight);
    for (;;)
    {
        if ((cur & kDeviceOpClosing) != 0u)
            return nullptr;
        if (!AtomicLoadAcquireBool(&d.in_use) || XhciIsDeviceGone(d) || AtomicLoadAcquireU32(&d.device_gen) != gen)
            return nullptr;
        if ((cur & ~kDeviceOpClosing) >= (kDeviceOpClosing - 1u))
            return nullptr;
        if (AtomicCompareExchangeWeakAcqRelU32(&d.op_inflight, &cur, cur + 1u))
            break;
    }
    if (!AtomicLoadAcquireBool(&d.in_use) || XhciIsDeviceGone(d) || AtomicLoadAcquireU32(&d.device_gen) != gen ||
        d.ctrlr_idx >= kMaxControllers || XhciIsControllerGone(g_poll_rt[d.ctrlr_idx]))
    {
        DeviceOpRelease(d);
        return nullptr;
    }
    return &d;
}

DeviceState* DeviceOpAcquireBySlot(u8 slot_id)
{
    if (slot_id == 0u)
        return nullptr;
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        DeviceState& d = g_devices[i];
        if (!AtomicLoadAcquireBool(&d.in_use) || XhciIsDeviceGone(d) || d.slot_id != slot_id)
            continue;
        const u32 gen = AtomicLoadAcquireU32(&d.device_gen);
        DeviceState* pinned = DeviceOpAcquireByToken(XhciMakeDeviceToken(i, gen));
        if (pinned != nullptr)
        {
            if (pinned->slot_id == slot_id)
                return pinned;
            DeviceOpRelease(*pinned);
        }
    }
    return nullptr;
}

void DeviceOpRelease(DeviceState& dev)
{
    (void)AtomicFetchSubReleaseU32(&dev.op_inflight, 1u);
}

void XhciMarkDeviceGone(DeviceState& dev, u32 portsc, const char* where)
{
    if (AtomicExchangeAcqRelBool(&dev.gone, true))
        return;
    for (u32 e = 0; e < kMaxHidInterfacesPerPort; ++e)
        AtomicStoreReleaseBool(&dev.hid_eps[e].rumble.valid, false);
    for (u32 e = 0; e < dev.hid_ep_count; ++e)
    {
        if (dev.hid_eps[e].is_gamepad)
            duetos::drivers::input::GamepadDisconnect(dev.hid_eps[e].gamepad_slot);
    }
    KLOG_WARN_2V("drivers/usb/xhci", "USB device vanished — marking offline (surprise-removal / disconnect)", "slot",
                 static_cast<u64>(dev.slot_id), "portsc", static_cast<u64>(portsc));
    KLOG_DEBUG_S("drivers/usb/xhci", "device-gone detected at", "where", where);
    KBP_PROBE_V(::duetos::debug::ProbeId::kProbeFail, portsc);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::DriverFault,
                                     ::duetos::diag::fma::EreportSeverity::Critical, dev.slot_id, portsc, 0,
                                     "drv.xhci.dev");
}

void XhciMarkControllerGone(Runtime& rt, u32 usbsts, const char* where)
{
    if (AtomicExchangeAcqRelBool(&rt.gone, true))
        return;
    u64 ctrlr_idx = 0;
    if (rt.info != nullptr && rt.info >= g_controllers && rt.info < g_controllers + kMaxControllers)
    {
        ctrlr_idx = static_cast<u64>(rt.info - g_controllers);
        for (u32 i = 0; i < kMaxDevicesTotal; ++i)
        {
            if (g_devices[i].in_use && !XhciIsDeviceGone(g_devices[i]) && g_devices[i].ctrlr_idx == ctrlr_idx)
                XhciMarkDeviceGone(g_devices[i], usbsts, where);
        }
    }
    KLOG_WARN_2V("drivers/usb/xhci", "controller vanished — marking offline (surprise-removal / fatal status)", "ctrlr",
                 ctrlr_idx, "USBSTS", static_cast<u64>(usbsts));
    KLOG_DEBUG_S("drivers/usb/xhci", "controller-gone detected at", "where", where);
    KBP_PROBE_V(::duetos::debug::ProbeId::kProbeFail, usbsts);
    ::duetos::diag::fma::EreportPost(::duetos::diag::fma::EreportClass::DriverFault,
                                     ::duetos::diag::fma::EreportSeverity::Critical, ctrlr_idx, usbsts, 0, "drv.xhci");
}

bool XhciCheckControllerGone(Runtime& rt, const char* where)
{
    if (XhciIsControllerGone(rt))
        return true;
    if (rt.op == nullptr)
        return false;
    const u32 usbsts = ReadMmio32(rt.op, kOpUsbSts);
    if (XhciStatusGone(usbsts))
    {
        XhciMarkControllerGone(rt, usbsts, where);
        return true;
    }
    return false;
}

// interrupt-IN transfer ring, periodic Normal TRB submission,
// report diff, KeyEvent injection.

// Translate a USB bEndpointAddress into the xHCI Device Context
// Index (DCI) used for both the input-context layout and the
// doorbell target. DCI = (ep_num * 2) + (direction==IN ? 1 : 0),
// with EP0 occupying DCI 1 regardless of direction.
u8 EndpointDci(u8 ep_addr)
{
    const u8 ep_num = static_cast<u8>(ep_addr & 0x0Fu);
    const bool is_in = (ep_addr & 0x80) != 0;
    return u8((ep_num * 2) + (is_in ? 1 : 0));
}

// See xhci_internal.h: installed by the kernel-only enum TU.
HidRecoverFn g_hid_recover_fn = nullptr;

// Enqueue one Normal TRB on ONE HID endpoint's transfer ring. The
// controller reads `len` bytes into the buffer at `buf_phys`; we set
// IOC so the completion lands as a Transfer Event the poll task can
// match against that endpoint's outstanding TRB. Callers ring the
// doorbell after this returns.
u64 HidEnqueueNormalTrb(HidEndpoint* ep, u64 buf_phys, u32 len)
{
    if (ep == nullptr || ep->ring == nullptr)
        return 0;
    const u64 trb_phys = EnqueueRingTrb(ep->ring, ep->ring_phys, ep->ring_slots, ep->ring_idx, ep->ring_cycle,
                                        kTrbTypeNormal, u32(buf_phys), u32(buf_phys >> 32), len, kTrbCtlIoc);
    // Reused ring slot: drop an orphan completion parked at this address
    // so the poll task's side-cache recovery can't take it for this TRB.
    if (trb_phys != 0)
        (void)TrbEventCacheTake(trb_phys, nullptr, nullptr, nullptr);
    return trb_phys;
}

} // namespace internal

namespace
{

bool ControlInActualForDevice(DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf,
                              u16 len, u16* out_actual)
{
    if (out_actual != nullptr)
        *out_actual = 0;
    if ((bmRequestType & 0x80) == 0 || len > mm::kPageSize)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlIn: bad direction or oversize, len",
                     static_cast<u64>(len));
        return false;
    }
    // A non-zero length with a null caller buffer is a caller bug —
    // we'd silently drop the device's IN data. Refuse so the bug
    // surfaces at the call site instead of as a missing read.
    if (buf == nullptr && len > 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlIn: null buf with non-zero len");
        return false;
    }
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
        return false;
    if (!XhciIsEnumerated(*dev)) // enumeration owns EP0 and the scratch page
        return false;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (XhciCheckControllerGone(rt, "control-in"))
        return false;
    Ep0Scope ep0_guard(*dev);
    if (XhciIsDeviceGone(*dev) || XhciIsControllerGone(rt) || dev->ep0_ring == nullptr ||
        (len > 0 && dev->scratch_virt == nullptr))
    {
        return false;
    }
    u16 actual = 0;
    if (!DoControlInActual(rt, dev, bmRequestType, bRequest, wValue, wIndex, len, "user-control-IN", &actual))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlIn: DoControlIn failed; slot",
                     static_cast<u64>(dev->slot_id));
        return false;
    }
    if (buf != nullptr && len > 0)
    {
        // Only the bytes the device sent are valid; the rest of the
        // scratch page still holds the previous transfer's data.
        auto* dst = static_cast<u8*>(buf);
        for (u16 i = 0; i < actual; ++i)
            dst[i] = dev->scratch_virt[i];
        for (u16 i = actual; i < len; ++i)
            dst[i] = 0;
    }
    if (out_actual != nullptr)
        *out_actual = actual;
    return true;
}

bool ControlOutForDevice(DeviceState* dev, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf,
                         u16 len, u32* out_code = nullptr)
{
    if ((bmRequestType & 0x80) != 0 || len > mm::kPageSize)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlOut: bad direction or oversize, len",
                     static_cast<u64>(len));
        return false;
    }
    // Symmetric to XhciControlIn: claim len bytes but supply no
    // buffer is a caller bug. Refuse rather than silently degrade
    // to the no-data SETUP path inside ControlOutWithData.
    if (buf == nullptr && len > 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlOut: null buf with non-zero len");
        return false;
    }
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
        return false;
    if (!XhciIsEnumerated(*dev)) // enumeration owns EP0 and the scratch page
        return false;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (XhciCheckControllerGone(rt, "control-out"))
        return false;
    Ep0Scope ep0_guard(*dev);
    if (XhciIsDeviceGone(*dev) || XhciIsControllerGone(rt) || dev->ep0_ring == nullptr ||
        (len > 0 && dev->scratch_virt == nullptr))
    {
        return false;
    }
    return ControlOutWithData(rt, dev, bmRequestType, bRequest, wValue, wIndex, buf, len, "user-control-OUT", out_code);
}

bool ConfigureBulkEndpointForDevice(DeviceState* dev, u8 ep_addr, u16 max_packet)
{
    KLOG_TRACE_SCOPE("drivers/usb/xhci", "XhciConfigureBulkEndpoint");
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || (ep_addr & 0x0Fu) == 0 || max_packet == 0)
        return false;
    const bool is_in = (ep_addr & 0x80) != 0;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    InputContextScope ctx(*dev, rt);
    if (!ctx.Held())
        return false;
    {
        XhciSpinLockGuard guard(is_in ? dev->bulk_in_lock : dev->bulk_out_lock);
        if (is_in && dev->bulk_in_ready)
            return ep_addr == dev->bulk_in_ep_addr;
        if (!is_in && dev->bulk_out_ready)
            return ep_addr == dev->bulk_out_ep_addr;
    }

    if (XhciCheckControllerGone(rt, "configure-bulk") || XhciIsDeviceGone(*dev) || dev->input_ctx_virt == nullptr)
        return false;

    const u8 slot_id = dev->slot_id;
    KLOG_INFO_A2V(::duetos::core::LogArea::USB, "drivers/usb/xhci", "configuring bulk endpoint", "slot",
                  static_cast<u64>(slot_id), "ep", static_cast<u64>(ep_addr));

    mm::PhysAddr ring_phys = 0;
    void* ring_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &ring_phys, &ring_virt))
    {
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "ConfigureBulkEndpoint: ring page allocation failed");
        return false;
    }

    auto* ring = static_cast<Trb*>(ring_virt);
    const u32 slots = static_cast<u32>(mm::kPageSize / sizeof(Trb));
    Trb& link = ring[slots - 1];
    link.param_lo = u32(ring_phys);
    link.param_hi = u32(ring_phys >> 32);
    link.status = 0;
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    const u8 dci = EndpointDci(ep_addr);
    const u32 ep_type = is_in ? kEpTypeBulkIn : kEpTypeBulkOut;
    const u32 interval = 0; // bulk endpoints don't use the interval field

    if (XhciCheckControllerGone(rt, "configure-bulk"))
    {
        ReleaseFailedRing(ring_phys);
        return false;
    }
    const u8 next_hw = dci > dev->ctx_entries_high_water ? dci : dev->ctx_entries_high_water;
    BuildConfigureEndpointInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->port_num, dev->speed, dci, ep_type,
                                       max_packet, interval, ring_phys, next_hw);
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeConfigureEndpoint, u32(dev->input_ctx_phys),
                                   u32(dev->input_ctx_phys >> 32), 0, u32(slot_id) << 24);
    if (cmd_phys == 0)
    {
        ReleaseFailedRing(ring_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureBulkEndpoint: SubmitCmd returned 0");
        return false;
    }
    u32 cc = 0;
    u8 sl = 0;
    if (!WaitCmdCompletion(rt, cmd_phys, &cc, &sl))
    {
        KeepRingAfterTimedOutConfigure(ring_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "ConfigureBulkEndpoint: WaitCmdCompletion timed out");
        return false;
    }
    const u32 code = (cc >> 24) & 0xFF;
    if (code != kCompletionCodeSuccess)
    {
        ReleaseFailedRing(ring_phys);
        KLOG_ERROR_2V("drivers/usb/xhci", "ConfigureBulkEndpoint: HW rejected", "code", static_cast<u64>(code), "slot",
                      static_cast<u64>(slot_id));
        arch::SerialWrite("[xhci] bulk-EP configure failed code=");
        arch::SerialWriteHex(code);
        arch::SerialWrite(" (");
        arch::SerialWrite(CompletionCodeName(code));
        arch::SerialWrite(") slot=");
        arch::SerialWriteHex(slot_id);
        arch::SerialWrite(" ep=");
        arch::SerialWriteHex(ep_addr);
        arch::SerialWrite("\n");
        return false;
    }

    dev->ctx_entries_high_water = next_hw;
    if (is_in)
    {
        XhciSpinLockGuard guard(dev->bulk_in_lock);
        dev->bulk_in_ep_addr = ep_addr;
        dev->bulk_in_dci = dci;
        dev->bulk_in_mps = max_packet;
        dev->bulk_in_ring_phys = ring_phys;
        dev->bulk_in_ring = ring;
        dev->bulk_in_ring_slots = slots;
        dev->bulk_in_ring_idx = 0;
        dev->bulk_in_ring_cycle = 1;
        dev->bulk_in_ready = true;
    }
    else
    {
        XhciSpinLockGuard guard(dev->bulk_out_lock);
        dev->bulk_out_ep_addr = ep_addr;
        dev->bulk_out_dci = dci;
        dev->bulk_out_mps = max_packet;
        dev->bulk_out_ring_phys = ring_phys;
        dev->bulk_out_ring = ring;
        dev->bulk_out_ring_slots = slots;
        dev->bulk_out_ring_idx = 0;
        dev->bulk_out_ring_cycle = 1;
        dev->bulk_out_ready = true;
    }
    return true;
}

u64 BulkSubmitForDevice(DeviceState* dev, u8 ep_addr, u64 buf_phys, u32 len)
{
    if (len == 0 || len > kMaxNormalTrbLen || buf_phys == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "BulkSubmit: invalid buf/len, len",
                     static_cast<u64>(len));
        return 0;
    }
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
        return 0;
    const bool is_in = (ep_addr & 0x80) != 0;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (!XhciPhysRangeAllowed(buf_phys, len, rt.ac64))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "BulkSubmit: buffer exceeds controller DMA address width, phys", buf_phys);
        return 0;
    }
    const u8 slot_id = dev->slot_id;
    if (XhciCheckControllerGone(rt, "bulk-submit") || rt.db_base == nullptr ||
        (rt.max_slots != 0 && slot_id > rt.max_slots))
        return 0;
    u64 trb_phys = 0;
    if (is_in)
    {
        XhciSpinLockGuard guard(dev->bulk_in_lock);
        if (!dev->bulk_in_ready || ep_addr != dev->bulk_in_ep_addr)
            return 0;
        trb_phys = EnqueueRingTrb(dev->bulk_in_ring, dev->bulk_in_ring_phys, dev->bulk_in_ring_slots,
                                  dev->bulk_in_ring_idx, dev->bulk_in_ring_cycle, kTrbTypeNormal, u32(buf_phys),
                                  u32(buf_phys >> 32), len & kMaxNormalTrbLen, kTrbCtlIoc);
        if (trb_phys != 0)
        {
            // Reused ring slot: drop an orphan completion a timed-out
            // earlier transfer left at this address in the side cache.
            (void)TrbEventCacheTake(trb_phys, nullptr, nullptr, nullptr);
            StoreFence();
            RingDoorbell(rt, slot_id, dev->bulk_in_dci);
        }
    }
    else
    {
        XhciSpinLockGuard guard(dev->bulk_out_lock);
        if (!dev->bulk_out_ready || ep_addr != dev->bulk_out_ep_addr)
            return 0;
        trb_phys = EnqueueRingTrb(dev->bulk_out_ring, dev->bulk_out_ring_phys, dev->bulk_out_ring_slots,
                                  dev->bulk_out_ring_idx, dev->bulk_out_ring_cycle, kTrbTypeNormal, u32(buf_phys),
                                  u32(buf_phys >> 32), len & kMaxNormalTrbLen, kTrbCtlIoc);
        if (trb_phys != 0)
        {
            // Reused ring slot: drop an orphan completion a timed-out
            // earlier transfer left at this address in the side cache.
            (void)TrbEventCacheTake(trb_phys, nullptr, nullptr, nullptr);
            StoreFence();
            RingDoorbell(rt, slot_id, dev->bulk_out_dci);
        }
    }
    return trb_phys;
}

// See XhciBulkSubmitChainByToken (xhci.h).
u64 BulkSubmitChainForDevice(DeviceState* dev, u8 ep_addr, const XhciBulkSegment* segs, u32 count, u32* out_len)
{
    if (out_len == nullptr)
        return 0;
    *out_len = 0;
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || segs == nullptr || count == 0)
        return 0;
    constexpr u64 kTrbBoundary = 0x10000;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    for (u32 i = 0; i < count; ++i)
    {
        const u64 phys = segs[i].phys;
        const u32 len = segs[i].len;
        if (phys == 0 || len == 0 || (phys & (kTrbBoundary - 1)) + len > kTrbBoundary ||
            !XhciPhysRangeAllowed(phys, len, rt.ac64))
        {
            KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "BulkSubmitChain: bad segment, phys", phys);
            return 0;
        }
    }
    const u8 slot_id = dev->slot_id;
    if (XhciCheckControllerGone(rt, "bulk-submit") || rt.db_base == nullptr ||
        (rt.max_slots != 0 && slot_id > rt.max_slots))
        return 0;

    const bool is_in = (ep_addr & 0x80) != 0;
    XhciSpinLockGuard guard(is_in ? dev->bulk_in_lock : dev->bulk_out_lock);
    const bool ready = is_in ? dev->bulk_in_ready : dev->bulk_out_ready;
    const u8 cfg_ep = is_in ? dev->bulk_in_ep_addr : dev->bulk_out_ep_addr;
    const u32 mps = is_in ? dev->bulk_in_mps : dev->bulk_out_mps;
    Trb* const ring = is_in ? dev->bulk_in_ring : dev->bulk_out_ring;
    const u64 ring_phys = is_in ? dev->bulk_in_ring_phys : dev->bulk_out_ring_phys;
    const u32 slots = is_in ? dev->bulk_in_ring_slots : dev->bulk_out_ring_slots;
    u32& idx = is_in ? dev->bulk_in_ring_idx : dev->bulk_out_ring_idx;
    u32& cycle = is_in ? dev->bulk_in_ring_cycle : dev->bulk_out_ring_cycle;
    if (!ready || ep_addr != cfg_ep || ring == nullptr || slots < 2 || idx >= slots || mps == 0)
        return 0;

    // The producer stands on the Link TRB: this transfer starts the next lap.
    const bool wraps = idx == slots - 1;
    const u32 first = wraps ? 0u : idx;
    const u32 lap_cycle = (wraps ? cycle ^ 1u : cycle) & 1u;
    // Stop short of the Link TRB. A TD may cross it only at a max-burst
    // boundary (xHCI 4.11.7.1), which page-sized pieces do not guarantee on a
    // SuperSpeed endpoint; ending the TD there costs one more doorbell per lap.
    const u32 room = slots - 1 - first;
    const u32 trbs = count < room ? count : room;
    u32 total = 0;
    for (u32 i = 0; i < trbs; ++i)
    {
        if (i + 1 < count && segs[i].len % mps != 0)
            return 0; // a short packet in the middle would end the transfer
        total += segs[i].len;
    }

    const u32 packets = (total + mps - 1) / mps;
    const auto status_of = [&](u32 i, u32 queued_through) -> u32
    {
        // TD Size (bits 21:17): packets left after this TRB, 0 on the last.
        const u32 left = (i + 1 == trbs) ? 0u : packets - queued_through / mps;
        return segs[i].len | ((left < 31u ? left : 31u) << 17);
    };
    const auto flags_of = [&](u32 i) -> u32
    {
        // Interrupt on every short IN piece: the event names the piece, so the
        // byte count is exact. Otherwise only the last one reports.
        return (is_in ? kTrbCtlIsp : 0u) | (i + 1 == trbs ? kTrbCtlIoc : kTrbCtlChain);
    };
    // Reused ring slots: drop orphan completions of earlier transfers.
    for (u32 i = 0; i < trbs; ++i)
        (void)TrbEventCacheTake(ring_phys + u64(first + i) * sizeof(Trb), nullptr, nullptr, nullptr);
    // Everything behind the head first. The controller cannot get past the
    // head while its cycle bit is stale, so it never sees half a transfer.
    u32 queued = segs[0].len;
    for (u32 i = 1; i < trbs; ++i)
    {
        queued += segs[i].len;
        Trb& t = ring[first + i];
        t.param_lo = u32(segs[i].phys);
        t.param_hi = u32(segs[i].phys >> 32);
        t.status = status_of(i, queued);
        t.control = (kTrbTypeNormal << 10) | flags_of(i) | lap_cycle;
    }
    const u64 head_phys = EnqueueRingTrb(ring, ring_phys, slots, idx, cycle, kTrbTypeNormal, u32(segs[0].phys),
                                         u32(segs[0].phys >> 32), status_of(0, segs[0].len), flags_of(0));
    if (head_phys == 0)
        return 0;
    idx = first + trbs;
    StoreFence();
    RingDoorbell(rt, slot_id, is_in ? dev->bulk_in_dci : dev->bulk_out_dci);
    *out_len = total;
    return head_phys + u64(trbs - 1) * sizeof(Trb);
}

// How many TRBs the transfer ending at `last_trb` has: the chained ones right
// before it on the ring (a TD never spans the Link TRB). Caller holds the
// endpoint lock. An address outside the ring counts as a single TRB.
u32 TdTrbCountLocked(const Trb* ring, u64 ring_phys, u32 slots, u64 last_trb)
{
    if (ring == nullptr || last_trb < ring_phys || (last_trb - ring_phys) / sizeof(Trb) >= slots)
        return 1;
    const u32 last = static_cast<u32>((last_trb - ring_phys) / sizeof(Trb));
    u32 first = last;
    while (first > 0 && (ring[first - 1].control & kTrbCtlChain) != 0)
        --first;
    return last - first + 1;
}

// Take the completion of the transfer whose last TRB is `last_trb`. A short
// packet or an error names the TRB it happened on, and a controller may post
// the last TRB's event as well. Events are cached in ring order, so once the
// last one is there every earlier one is too, and the earlier one is the truth.
bool TakeTdEvent(u64 last_trb, u32 trbs, u64* event_trb, u32* code, u32* residual)
{
    const bool last_seen = TrbEventCacheTake(last_trb, code, residual, nullptr);
    for (u32 back = trbs - 1; back > 0; --back)
    {
        const u64 trb = last_trb - u64(back) * sizeof(Trb);
        if (TrbEventCacheTake(trb, code, residual, nullptr))
        {
            *event_trb = trb;
            return true;
        }
    }
    *event_trb = last_trb;
    return last_seen;
}

// Compute bytes transferred from a TRB's programmed transfer length minus the
// Transfer Event residual. Caller MUST hold the matching endpoint spinlock.
// Returns 0 whenever the endpoint is not ready, ep_addr mismatches, or trb_phys
// falls outside the ring or is not 16-byte TRB aligned (never defaults to slot 0).
u32 ComputeTransferBytesLocked(bool ready, u8 configured_ep, u8 ep_addr, const Trb* ring, u64 ring_phys_base, u32 slots,
                               u64 trb_phys, u32 residual)
{
    if (!ready || configured_ep != ep_addr || ring == nullptr || slots == 0u)
        return 0u;
    if (trb_phys < ring_phys_base)
        return 0u;
    const u64 span = static_cast<u64>(slots) * sizeof(Trb);
    const u64 off = trb_phys - ring_phys_base;
    if (off >= span || (off % sizeof(Trb)) != 0u)
        return 0u;
    const u32 trb_idx = static_cast<u32>(off / sizeof(Trb));
    const u32 trb_len = ring[trb_idx].status & 0x0001FFFFu;
    return trb_len > residual ? trb_len - residual : 0u;
}

bool BulkPollForDevice(DeviceState* dev, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || trb_phys == 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "BulkPoll: unknown slot or null trb");
        return false;
    }

    const u32 expected_gen = AtomicLoadAcquireU32(&dev->device_gen);
    const bool is_in = (ep_addr & 0x80u) != 0u;
    XhciSpinLock& ep_lock = is_in ? dev->bulk_in_lock : dev->bulk_out_lock;
    u32 td_trbs = 1;
    {
        XhciSpinLockGuard guard(ep_lock);
        const bool ready = is_in ? dev->bulk_in_ready : dev->bulk_out_ready;
        const u8 cfg_ep = is_in ? dev->bulk_in_ep_addr : dev->bulk_out_ep_addr;
        const Trb* ring = is_in ? dev->bulk_in_ring : dev->bulk_out_ring;
        const u32 slots = is_in ? dev->bulk_in_ring_slots : dev->bulk_out_ring_slots;
        if (!ready || cfg_ep != ep_addr || ring == nullptr || slots == 0u)
        {
            KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "BulkPoll: endpoint not ready or mismatch");
            return false;
        }
        td_trbs = TdTrbCountLocked(ring, is_in ? dev->bulk_in_ring_phys : dev->bulk_out_ring_phys, slots, trb_phys);
    }

    // Helper to compute bytes-actually-transferred from the
    // residual byte count + the TRB length we enqueued under ep_lock,
    // plus the TRBs of the same transfer before the one the event names.
    auto compute_bytes = [&](u64 event_trb, u32 residual) -> u32
    {
        XhciSpinLockGuard guard(ep_lock);
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
            return 0u;
        const bool ready = is_in ? dev->bulk_in_ready : dev->bulk_out_ready;
        const u8 cfg_ep = is_in ? dev->bulk_in_ep_addr : dev->bulk_out_ep_addr;
        const Trb* ring = is_in ? dev->bulk_in_ring : dev->bulk_out_ring;
        const u32 slots = is_in ? dev->bulk_in_ring_slots : dev->bulk_out_ring_slots;
        const u64 ring_phys_base = is_in ? dev->bulk_in_ring_phys : dev->bulk_out_ring_phys;
        u32 bytes = 0;
        for (u64 trb = trb_phys - u64(td_trbs - 1) * sizeof(Trb); trb < event_trb; trb += sizeof(Trb))
            bytes += ComputeTransferBytesLocked(ready, cfg_ep, ep_addr, ring, ring_phys_base, slots, trb, 0);
        return bytes +
               ComputeTransferBytesLocked(ready, cfg_ep, ep_addr, ring, ring_phys_base, slots, event_trb, residual);
    };

    // Runtime event-ring ownership belongs to HidPollEntry; bulk
    // waiters poll for their completion in the transfer-event cache.
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    const u64 timeout_ticks = (timeout_us + 9'999) / 10'000; // 100 Hz kernel tick
    const u64 polls = timeout_ticks == 0 ? 1 : timeout_ticks;
    for (u64 i = 0; i < polls; ++i)
    {
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen || XhciIsDeviceGone(*dev) ||
            XhciCheckControllerGone(rt, "bulk-poll"))
            return false;
        u32 code = 0;
        u32 residual = 0;
        u64 event_trb = 0;
        if (TakeTdEvent(trb_phys, td_trbs, &event_trb, &code, &residual))
        {
            if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
                return false;
            if (out_bytes != nullptr)
                *out_bytes = compute_bytes(event_trb, residual);
            core::CleanroomTraceRecord("xhci", "bulk-cache-hit", event_trb, code, residual);
            return code == kCompletionCodeSuccess || code == 13 /* Short Packet */;
        }
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen || XhciIsDeviceGone(*dev) ||
            XhciCheckControllerGone(rt, "bulk-poll"))
            return false;
        if (timeout_ticks != 0)
            duetos::sched::SchedSleepTicks(1);
    }
    // A timeout is a normal outcome (USB-net RX polls an idle bulk-IN
    // endpoint every few ms); the caller's return-value handling is the
    // notification channel, so this stays at DEBUG.
    KLOG_DEBUG_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "BulkPoll: timeout, timeout_us", timeout_us);
    core::CleanroomTraceRecord("xhci", "bulk-timeout", trb_phys, timeout_us, 0);
    return false;
}

} // namespace

bool XhciControlInActual(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len,
                         u16* out_actual)
{
    if (out_actual != nullptr)
        *out_actual = 0;
    if ((bmRequestType & 0x80) == 0 || len > mm::kPageSize)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlIn: bad direction or oversize, len",
                     static_cast<u64>(len));
        return false;
    }
    if (buf == nullptr && len > 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlIn: null buf with non-zero len");
        return false;
    }
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    DeviceState* dev = pin.Get();
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlIn: unknown slot",
                     static_cast<u64>(slot_id));
        return false;
    }
    return ControlInActualForDevice(dev, bmRequestType, bRequest, wValue, wIndex, buf, len, out_actual);
}

bool XhciControlIn(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len)
{
    return XhciControlInActual(slot_id, bmRequestType, bRequest, wValue, wIndex, buf, len, nullptr);
}

bool XhciControlOut(u8 slot_id, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf, u16 len)
{
    if ((bmRequestType & 0x80) != 0 || len > mm::kPageSize)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlOut: bad direction or oversize, len",
                     static_cast<u64>(len));
        return false;
    }
    if (buf == nullptr && len > 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlOut: null buf with non-zero len");
        return false;
    }
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    DeviceState* dev = pin.Get();
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ControlOut: unknown slot",
                     static_cast<u64>(slot_id));
        return false;
    }
    return ControlOutForDevice(dev, bmRequestType, bRequest, wValue, wIndex, buf, len);
}

bool XhciConfigureBulkEndpoint(u8 slot_id, u8 ep_addr, u16 max_packet)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    DeviceState* dev = pin.Get();
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || (ep_addr & 0x0Fu) == 0 || max_packet == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureBulkEndpoint: bad slot/ep",
                     static_cast<u64>(slot_id));
        return false;
    }
    return ConfigureBulkEndpointForDevice(dev, ep_addr, max_packet);
}

u64 XhciDeviceToken(u8 slot_id)
{
    if (slot_id == 0)
        return 0;
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        const DeviceState& d = g_devices[i];
        if (!d.in_use || XhciIsDeviceGone(d) || d.slot_id != slot_id)
            continue;
        return XhciMakeDeviceToken(i, AtomicLoadAcquireU32(&d.device_gen));
    }
    return 0;
}

bool XhciDeviceDetachPending(u64 token)
{
    if (token == 0)
        return false;
    for (u32 i = 0; i < kMaxDevicesTotal; ++i)
    {
        const DeviceState& d = g_devices[i];
        if (!d.in_use || !XhciIsDeviceGone(d))
            continue;
        if (XhciMakeDeviceToken(i, AtomicLoadAcquireU32(&d.device_gen)) != token)
            continue;
        return d.ctrlr_idx < kMaxControllers && !XhciIsControllerGone(g_poll_rt[d.ctrlr_idx]);
    }
    return false;
}

bool XhciDeviceIsAlive(u64 token)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return pin.Get() != nullptr;
}

u8 XhciDeviceSlotId(u64 token)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return pin.Get() != nullptr ? pin.Get()->slot_id : 0u;
}

u8 XhciDeviceSlotSpeed(u64 token)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return pin.Get() != nullptr ? pin.Get()->speed : 0u;
}

bool XhciDeviceAllows64BitDma(u64 token)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    const DeviceState* dev = pin.Get();
    if (dev == nullptr)
        return false;
    return g_poll_rt[dev->ctrlr_idx].ac64;
}

bool XhciDeviceHasMassStorage(u64 token, bool* already_configured, u8* out_slot_id)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    const DeviceState* dev = pin.Get();
    if (dev == nullptr || !XhciIsEnumerated(*dev) || !dev->msc_ready)
        return false;
    if (already_configured != nullptr)
        *already_configured = dev->config_set;
    if (out_slot_id != nullptr)
        *out_slot_id = dev->slot_id;
    return true;
}

bool XhciSlotHasMassStorage(u8 slot_id, bool* already_configured)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    const DeviceState* dev = pin.Get();
    if (dev == nullptr || !XhciIsEnumerated(*dev) || !dev->msc_ready)
        return false;
    if (already_configured != nullptr)
        *already_configured = dev->config_set;
    return true;
}

u64 XhciBulkSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len)
{
    if (len == 0 || len > kMaxNormalTrbLen || buf_phys == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "BulkSubmit: invalid buf/len, len",
                     static_cast<u64>(len));
        return 0;
    }
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    DeviceState* dev = pin.Get();
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "BulkSubmit: unknown slot",
                     static_cast<u64>(slot_id));
        return 0;
    }
    return BulkSubmitForDevice(dev, ep_addr, buf_phys, len);
}

bool XhciBulkPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return BulkPollForDevice(pin.Get(), ep_addr, trb_phys, out_bytes, timeout_us);
}

bool XhciControlInActualByToken(u64 token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len,
                                u16* out_actual)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return ControlInActualForDevice(pin.Get(), bmRequestType, bRequest, wValue, wIndex, buf, len, out_actual);
}

bool XhciControlInByToken(u64 token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, void* buf, u16 len)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return ControlInActualForDevice(pin.Get(), bmRequestType, bRequest, wValue, wIndex, buf, len, nullptr);
}

bool XhciControlOutByToken(u64 token, u8 bmRequestType, u8 bRequest, u16 wValue, u16 wIndex, const void* buf, u16 len)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return ControlOutForDevice(pin.Get(), bmRequestType, bRequest, wValue, wIndex, buf, len);
}

bool XhciConfigureBulkEndpointByToken(u64 token, u8 ep_addr, u16 max_packet)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return ConfigureBulkEndpointForDevice(pin.Get(), ep_addr, max_packet);
}

u64 XhciBulkSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return BulkSubmitForDevice(pin.Get(), ep_addr, buf_phys, len);
}

u64 XhciBulkSubmitChainByToken(u64 token, u8 ep_addr, const XhciBulkSegment* segs, u32 count, u32* out_len)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return BulkSubmitChainForDevice(pin.Get(), ep_addr, segs, count, out_len);
}

bool XhciBulkPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return BulkPollForDevice(pin.Get(), ep_addr, trb_phys, out_bytes, timeout_us);
}

// ---------------------------------------------------------------------
// Interrupt-IN transfer surface. Structurally identical to the bulk
// trio (Normal TRBs on a per-endpoint transfer ring drained via the
// shared transfer-event cache) — the only differences are the EP
// Type (Interrupt IN vs Bulk IN) and a periodic Interval. Kept as a
// separate path on independent DeviceState fields so a btusb-style
// device with bulk-IN + bulk-OUT + interrupt-IN runs all three at
// once, and so no existing bulk/HID caller is perturbed.
// ---------------------------------------------------------------------

namespace
{

bool ConfigureInterruptInEndpointForDevice(DeviceState* dev, u8 ep_addr, u16 max_packet, u8 xhci_interval)
{
    KLOG_TRACE_SCOPE("drivers/usb/xhci", "XhciConfigureInterruptInEndpoint");
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || (ep_addr & 0x80) == 0 || (ep_addr & 0x0Fu) == 0 ||
        max_packet == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureInterruptIn: bad slot/ep",
                     static_cast<u64>(ep_addr));
        return false;
    }
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    InputContextScope ctx(*dev, rt);
    if (!ctx.Held())
        return false;
    {
        XhciSpinLockGuard guard(dev->evt_in_lock);
        if (dev->evt_in_ready)
            return dev->evt_in_ep_addr == ep_addr;
    }

    if (XhciCheckControllerGone(rt, "configure-intr-in") || XhciIsDeviceGone(*dev) || dev->input_ctx_virt == nullptr)
        return false;
    const u8 slot_id = dev->slot_id;

    mm::PhysAddr ring_phys = 0;
    void* ring_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &ring_phys, &ring_virt))
    {
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureInterruptIn: ring alloc failed");
        return false;
    }

    auto* ring = static_cast<Trb*>(ring_virt);
    const u32 slots = static_cast<u32>(mm::kPageSize / sizeof(Trb));
    Trb& link = ring[slots - 1];
    link.param_lo = u32(ring_phys);
    link.param_hi = u32(ring_phys >> 32);
    link.status = 0;
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    const u8 dci = EndpointDci(ep_addr);
    if (XhciCheckControllerGone(rt, "configure-intr-in"))
    {
        ReleaseFailedRing(ring_phys);
        return false;
    }
    const u8 next_hw = dci > dev->ctx_entries_high_water ? dci : dev->ctx_entries_high_water;
    BuildConfigureEndpointInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->port_num, dev->speed, dci,
                                       kEpTypeInterruptIn, max_packet, xhci_interval, ring_phys, next_hw);
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeConfigureEndpoint, u32(dev->input_ctx_phys),
                                   u32(dev->input_ctx_phys >> 32), 0, u32(slot_id) << 24);
    if (cmd_phys == 0)
    {
        ReleaseFailedRing(ring_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureInterruptIn: SubmitCmd returned 0");
        return false;
    }
    u32 cc = 0;
    u8 sl = 0;
    if (!WaitCmdCompletion(rt, cmd_phys, &cc, &sl))
    {
        KeepRingAfterTimedOutConfigure(ring_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "ConfigureInterruptIn: WaitCmdCompletion timeout");
        return false;
    }
    const u32 code = (cc >> 24) & 0xFF;
    if (code != kCompletionCodeSuccess)
    {
        ReleaseFailedRing(ring_phys);
        KLOG_ERROR_2V("drivers/usb/xhci", "ConfigureInterruptIn: HW rejected", "code", static_cast<u64>(code), "slot",
                      static_cast<u64>(slot_id));
        return false;
    }

    dev->ctx_entries_high_water = next_hw;
    {
        XhciSpinLockGuard guard(dev->evt_in_lock);
        dev->evt_in_ep_addr = ep_addr;
        dev->evt_in_dci = dci;
        dev->evt_in_mps = max_packet;
        dev->evt_in_ring_phys = ring_phys;
        dev->evt_in_ring = ring;
        dev->evt_in_ring_slots = slots;
        dev->evt_in_ring_idx = 0;
        dev->evt_in_ring_cycle = 1;
        dev->evt_in_ready = true;
    }
    return true;
}

u64 InterruptInSubmitForDevice(DeviceState* dev, u8 ep_addr, u64 buf_phys, u32 len)
{
    if (len == 0 || len > kMaxNormalTrbLen || buf_phys == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "InterruptInSubmit: invalid buf/len, len",
                     static_cast<u64>(len));
        return 0;
    }
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
        return 0;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (!XhciPhysRangeAllowed(buf_phys, len, rt.ac64))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "InterruptInSubmit: buffer exceeds controller DMA address width, phys", buf_phys);
        return 0;
    }
    const u8 slot_id = dev->slot_id;
    if (XhciCheckControllerGone(rt, "intr-in-submit") || rt.db_base == nullptr ||
        (rt.max_slots != 0 && slot_id > rt.max_slots))
        return 0;
    XhciSpinLockGuard guard(dev->evt_in_lock);
    if (!dev->evt_in_ready || ep_addr != dev->evt_in_ep_addr)
        return 0;
    const u64 trb_phys = EnqueueRingTrb(dev->evt_in_ring, dev->evt_in_ring_phys, dev->evt_in_ring_slots,
                                        dev->evt_in_ring_idx, dev->evt_in_ring_cycle, kTrbTypeNormal, u32(buf_phys),
                                        u32(buf_phys >> 32), len & kMaxNormalTrbLen, kTrbCtlIoc);
    if (trb_phys != 0)
    {
        // Reused ring slot: drop an orphan completion a timed-out
        // earlier transfer left at this address in the side cache.
        (void)TrbEventCacheTake(trb_phys, nullptr, nullptr, nullptr);
        StoreFence();
        RingDoorbell(rt, slot_id, dev->evt_in_dci);
    }
    return trb_phys;
}

bool InterruptInPollForDevice(DeviceState* dev, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || trb_phys == 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "InterruptInPoll: bad slot/ep/trb");
        return false;
    }

    const u32 expected_gen = AtomicLoadAcquireU32(&dev->device_gen);
    {
        XhciSpinLockGuard guard(dev->evt_in_lock);
        if (!dev->evt_in_ready || ep_addr != dev->evt_in_ep_addr || dev->evt_in_ring == nullptr ||
            dev->evt_in_ring_slots == 0u)
        {
            KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "InterruptInPoll: bad slot/ep/trb");
            return false;
        }
    }

    auto compute_bytes = [&](u32 residual) -> u32
    {
        XhciSpinLockGuard guard(dev->evt_in_lock);
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
            return 0u;
        return ComputeTransferBytesLocked(dev->evt_in_ready, dev->evt_in_ep_addr, ep_addr, dev->evt_in_ring,
                                          dev->evt_in_ring_phys, dev->evt_in_ring_slots, trb_phys, residual);
    };

    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    const u64 timeout_ticks = (timeout_us + 9'999) / 10'000;
    const u64 polls = timeout_ticks == 0 ? 1 : timeout_ticks;
    for (u64 i = 0; i < polls; ++i)
    {
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen || XhciIsDeviceGone(*dev) ||
            XhciCheckControllerGone(rt, "intr-in-poll"))
            return false;
        u32 code = 0;
        u32 residual = 0;
        u32 len_unused = 0;
        if (TrbEventCacheTake(trb_phys, &code, &residual, &len_unused))
        {
            if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
                return false;
            if (out_bytes != nullptr)
                *out_bytes = compute_bytes(residual);
            return code == kCompletionCodeSuccess || code == 13 /* Short Packet */;
        }
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen || XhciIsDeviceGone(*dev) ||
            XhciCheckControllerGone(rt, "intr-in-poll"))
            return false;
        if (timeout_ticks != 0)
            duetos::sched::SchedSleepTicks(1);
    }
    return false;
}

} // namespace

bool XhciConfigureInterruptInEndpoint(u8 slot_id, u8 ep_addr, u16 max_packet, u8 xhci_interval)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return ConfigureInterruptInEndpointForDevice(pin.Get(), ep_addr, max_packet, xhci_interval);
}

bool XhciConfigureInterruptInEndpointByToken(u64 token, u8 ep_addr, u16 max_packet, u8 xhci_interval)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return ConfigureInterruptInEndpointForDevice(pin.Get(), ep_addr, max_packet, xhci_interval);
}

u64 XhciInterruptInSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return InterruptInSubmitForDevice(pin.Get(), ep_addr, buf_phys, len);
}

u64 XhciInterruptInSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return InterruptInSubmitForDevice(pin.Get(), ep_addr, buf_phys, len);
}

bool XhciInterruptInPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return InterruptInPollForDevice(pin.Get(), ep_addr, trb_phys, out_bytes, timeout_us);
}

bool XhciInterruptInPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return InterruptInPollForDevice(pin.Get(), ep_addr, trb_phys, out_bytes, timeout_us);
}

// ---------------------------------------------------------------------
// Interrupt-OUT transfer surface + HID output reports (gamepad rumble).
// Same shape as the interrupt-IN trio above -- Normal TRBs on a
// per-endpoint ring, completions drained through the shared transfer-
// event cache -- with EP Type 3 (Interrupt OUT, xHCI section 6.2.3
// table 6-9) and a DMA staging page for the outgoing report. State
// lives in independent DeviceState fields so it can coexist with the
// bulk pair, the evt_in endpoint and the HID interrupt-IN rings.
// ---------------------------------------------------------------------

namespace
{

// Bounds for one XhciSendHidOutputReport call: how long to wait for the
// staging buffer held by a concurrent sender (ticks, 100 Hz) and how
// long to wait for the OUT transfer to complete (microseconds).
constexpr u32 kHidOutputBusyTicks = 50;
constexpr u64 kHidOutputTimeoutUs = 200'000;

// HID class SET_REPORT (HID 1.11 section 7.2.2): class request, host to
// device, recipient interface; report type Output = 2.
constexpr u8 kHidReqTypeSetReport = 0x21;
constexpr u8 kHidReqSetReport = 0x09;
constexpr u8 kHidReportTypeOutput = 0x02;

bool ConfigureInterruptOutEndpointPinned(DeviceState* dev, u8 ep_addr, u16 max_packet, u8 xhci_interval)
{
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || dev->slot_id == 0 || (ep_addr & 0x80) != 0 ||
        (ep_addr & 0x0Fu) == 0 || max_packet == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureInterruptOut: bad slot/ep",
                     static_cast<u64>(ep_addr));
        return false;
    }
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    InputContextScope ctx(*dev, rt);
    if (!ctx.Held())
        return false;
    {
        XhciSpinLockGuard guard(dev->int_out_lock);
        if (dev->int_out_ready)
            return dev->int_out_ep_addr == ep_addr;
    }

    const u8 slot_id = dev->slot_id;
    if (XhciCheckControllerGone(rt, "configure-intr-out") || XhciIsDeviceGone(*dev) || dev->input_ctx_virt == nullptr)
        return false;

    mm::PhysAddr ring_phys = 0;
    void* ring_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &ring_phys, &ring_virt))
    {
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureInterruptOut: ring alloc failed");
        return false;
    }
    mm::PhysAddr buf_phys = 0;
    void* buf_virt = nullptr;
    if (!AllocZeroPageForAc64(rt.ac64, &buf_phys, &buf_virt))
    {
        ReleaseFailedRing(ring_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureInterruptOut: buffer alloc failed");
        return false;
    }

    auto* ring = static_cast<Trb*>(ring_virt);
    const u32 slots = static_cast<u32>(mm::kPageSize / sizeof(Trb));
    Trb& link = ring[slots - 1];
    link.param_lo = u32(ring_phys);
    link.param_hi = u32(ring_phys >> 32);
    link.status = 0;
    link.control = (kTrbTypeLink << 10) | (1u << 1) | 1u;

    const u8 dci = EndpointDci(ep_addr);
    if (XhciCheckControllerGone(rt, "configure-intr-out"))
    {
        ReleaseFailedRing(ring_phys);
        ReleaseFailedRing(buf_phys);
        return false;
    }
    const u8 next_hw = dci > dev->ctx_entries_high_water ? dci : dev->ctx_entries_high_water;
    BuildConfigureEndpointInputContext(dev->input_ctx_virt, rt.ctx_bytes, dev->port_num, dev->speed, dci,
                                       kEpTypeInterruptOut, max_packet, xhci_interval, ring_phys, next_hw);
    const u64 cmd_phys = SubmitCmd(rt, kTrbTypeConfigureEndpoint, u32(dev->input_ctx_phys),
                                   u32(dev->input_ctx_phys >> 32), 0, u32(slot_id) << 24);
    if (cmd_phys == 0)
    {
        ReleaseFailedRing(ring_phys);
        ReleaseFailedRing(buf_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "ConfigureInterruptOut: SubmitCmd returned 0");
        return false;
    }
    u32 cc = 0;
    u8 sl = 0;
    if (!WaitCmdCompletion(rt, cmd_phys, &cc, &sl))
    {
        // No TRB references buf_phys yet, so only the ring must stay.
        KeepRingAfterTimedOutConfigure(ring_phys);
        ReleaseFailedRing(buf_phys);
        KLOG_ERROR_A(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "ConfigureInterruptOut: WaitCmdCompletion timeout");
        return false;
    }
    const u32 code = (cc >> 24) & 0xFF;
    if (code != kCompletionCodeSuccess)
    {
        ReleaseFailedRing(ring_phys);
        ReleaseFailedRing(buf_phys);
        KLOG_ERROR_2V("drivers/usb/xhci", "ConfigureInterruptOut: HW rejected", "code", static_cast<u64>(code), "slot",
                      static_cast<u64>(slot_id));
        return false;
    }

    dev->ctx_entries_high_water = next_hw;
    {
        XhciSpinLockGuard guard(dev->int_out_lock);
        dev->int_out_ep_addr = ep_addr;
        dev->int_out_dci = dci;
        dev->int_out_mps = max_packet;
        dev->int_out_ring_phys = ring_phys;
        dev->int_out_ring = ring;
        dev->int_out_ring_slots = slots;
        dev->int_out_ring_idx = 0;
        dev->int_out_ring_cycle = 1;
        dev->int_out_buf_phys = buf_phys;
        dev->int_out_buf_virt = static_cast<u8*>(buf_virt);
        dev->int_out_ready = true;
    }
    return true;
}

u64 InterruptOutSubmitPinned(DeviceState* dev, u8 ep_addr, u64 buf_phys, u32 len)
{
    if (len == 0 || len > kMaxNormalTrbLen || buf_phys == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "InterruptOutSubmit: invalid buf/len, len",
                     static_cast<u64>(len));
        return 0;
    }
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || dev->slot_id == 0)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "InterruptOutSubmit: invalid device/slot for ep, ep_addr", static_cast<u64>(ep_addr));
        return 0;
    }
    const u8 slot_id = dev->slot_id;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (!XhciPhysRangeAllowed(buf_phys, len, rt.ac64))
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci",
                     "InterruptOutSubmit: buffer exceeds controller DMA address width, phys", buf_phys);
        return 0;
    }
    if (XhciIsDeviceGone(*dev) || XhciCheckControllerGone(rt, "intr-out-submit") || rt.db_base == nullptr ||
        (rt.max_slots != 0 && slot_id > rt.max_slots))
        return 0;
    XhciSpinLockGuard guard(dev->int_out_lock);
    if (!dev->int_out_ready || ep_addr != dev->int_out_ep_addr)
        return 0;
    const u64 trb_phys = EnqueueRingTrb(dev->int_out_ring, dev->int_out_ring_phys, dev->int_out_ring_slots,
                                        dev->int_out_ring_idx, dev->int_out_ring_cycle, kTrbTypeNormal, u32(buf_phys),
                                        u32(buf_phys >> 32), len & kMaxNormalTrbLen, kTrbCtlIoc);
    if (trb_phys != 0)
    {
        // Reused ring slot: drop an orphan completion a timed-out
        // earlier transfer left at this address in the side cache.
        (void)TrbEventCacheTake(trb_phys, nullptr, nullptr, nullptr);
        StoreFence();
        RingDoorbell(rt, slot_id, dev->int_out_dci);
    }
    return trb_phys;
}

bool InterruptOutPollPinned(DeviceState* dev, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers || trb_phys == 0)
    {
        KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "InterruptOutPoll: bad slot/ep/trb");
        return false;
    }
    const u32 expected_gen = AtomicLoadAcquireU32(&dev->device_gen);
    {
        XhciSpinLockGuard guard(dev->int_out_lock);
        if (!dev->int_out_ready || ep_addr != dev->int_out_ep_addr || dev->int_out_ring == nullptr ||
            dev->int_out_ring_slots == 0u)
        {
            KLOG_WARN_A(::duetos::core::LogArea::USB, "drivers/usb/xhci", "InterruptOutPoll: bad slot/ep/trb");
            return false;
        }
    }

    auto compute_bytes = [&](u32 residual) -> u32
    {
        XhciSpinLockGuard guard(dev->int_out_lock);
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
            return 0u;
        return ComputeTransferBytesLocked(dev->int_out_ready, dev->int_out_ep_addr, ep_addr, dev->int_out_ring,
                                          dev->int_out_ring_phys, dev->int_out_ring_slots, trb_phys, residual);
    };

    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    const u64 timeout_ticks = (timeout_us + 9'999) / 10'000;
    const u64 polls = timeout_ticks == 0 ? 1 : timeout_ticks;
    for (u64 i = 0; i < polls; ++i)
    {
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen || XhciIsDeviceGone(*dev) ||
            XhciCheckControllerGone(rt, "intr-out-poll"))
            return false;
        u32 code = 0;
        u32 residual = 0;
        u32 len_unused = 0;
        if (TrbEventCacheTake(trb_phys, &code, &residual, &len_unused))
        {
            if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
                return false;
            if (out_bytes != nullptr)
                *out_bytes = compute_bytes(residual);
            return code == kCompletionCodeSuccess || code == 13 /* Short Packet */;
        }
        if (AtomicLoadAcquireU32(&dev->device_gen) != expected_gen || XhciIsDeviceGone(*dev) ||
            XhciCheckControllerGone(rt, "intr-out-poll"))
            return false;
        if (timeout_ticks != 0)
            duetos::sched::SchedSleepTicks(1);
    }
    KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "InterruptOutPoll: timeout, timeout_us", timeout_us);
    return false;
}

bool SendHidOutputReportPinned(DeviceState* dev, u32 expected_gen, u8 iface_num, u8 int_out_ep, u8 report_id,
                               const u8* data, u32 len, u32* out_code = nullptr)
{
    if (out_code != nullptr)
        *out_code = 0;
    if (dev == nullptr || dev->ctrlr_idx >= kMaxControllers)
        return false;
    if (expected_gen != 0 && AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
        return false;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (XhciIsDeviceGone(*dev) || XhciCheckControllerGone(rt, "hid-output"))
        return false;

    if (int_out_ep != 0)
    {
        bool try_int_out = false;
        {
            XhciSpinLockGuard guard(dev->int_out_lock);
            try_int_out = dev->int_out_ready && dev->int_out_ep_addr == int_out_ep && dev->int_out_buf_virt != nullptr;
        }
        if (try_int_out)
        {
            // Claim the single DMA staging page; ResetDeviceState drains
            // int_out_busy before ZeroBytes so buf_virt cannot vanish while held.
            u32 waited = 0;
            while (AtomicExchangeAcquireU32(&dev->int_out_busy, 1u) != 0u)
            {
                if (++waited > kHidOutputBusyTicks || XhciIsDeviceGone(*dev) || XhciIsControllerGone(rt))
                    return false;
                if (expected_gen != 0 && AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
                    return false;
                duetos::sched::SchedSleepTicks(1);
            }
            struct IntOutBusyGuard
            {
                volatile u32* flag;
                ~IntOutBusyGuard() { AtomicStoreReleaseU32(flag, 0u); }
            } busy_guard{&dev->int_out_busy};

            if (XhciIsDeviceGone(*dev) || XhciIsControllerGone(rt))
                return false;
            if (expected_gen != 0 && AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
                return false;

            u8* buf_virt = nullptr;
            mm::PhysAddr buf_phys = 0;
            bool ready_now = false;
            {
                XhciSpinLockGuard guard(dev->int_out_lock);
                if (dev->int_out_ready && dev->int_out_ep_addr == int_out_ep && dev->int_out_buf_virt != nullptr)
                {
                    buf_virt = dev->int_out_buf_virt;
                    buf_phys = dev->int_out_buf_phys;
                    ready_now = true;
                }
            }
            if (ready_now)
            {
                for (u32 i = 0; i < len; ++i)
                    buf_virt[i] = data[i];
                const u64 trb_phys = InterruptOutSubmitPinned(dev, int_out_ep, buf_phys, len);
                if (trb_phys == 0)
                    return false;
                const bool ok = InterruptOutPollPinned(dev, int_out_ep, trb_phys, nullptr, kHidOutputTimeoutUs);
                if (!ok)
                {
                    // After a timeout the Normal TRB referencing buf_phys may
                    // still be live on the HC ring. Latch int_out_ready off
                    // before releasing int_out_busy so the staging page is
                    // never overwritten mid-DMA; later writes use SET_REPORT.
                    XhciSpinLockGuard guard(dev->int_out_lock);
                    dev->int_out_ready = false;
                }
                return ok;
            }
            // Endpoint was latched off while waiting: busy_guard releases
            // int_out_busy here before falling through to EP0 SET_REPORT.
        }
    }

    if (XhciIsDeviceGone(*dev) || XhciCheckControllerGone(rt, "hid-output-ep0"))
        return false;
    if (expected_gen != 0 && AtomicLoadAcquireU32(&dev->device_gen) != expected_gen)
        return false;

    // No interrupt-OUT endpoint (or latched off): HID class SET_REPORT(Output)
    // on EP0 of the pinned device.
    const bool ok = ControlOutForDevice(dev, kHidReqTypeSetReport, kHidReqSetReport,
                                        u16(u16(u16(kHidReportTypeOutput) << 8) | u16(report_id)), u16(iface_num), data,
                                        u16(len), out_code);
    if (g_hid_recover_fn != nullptr)
        g_hid_recover_fn(rt);
    return ok;
}

} // namespace

bool XhciConfigureInterruptOutEndpoint(u8 slot_id, u8 ep_addr, u16 max_packet, u8 xhci_interval)
{
    KLOG_TRACE_SCOPE("drivers/usb/xhci", "XhciConfigureInterruptOutEndpoint");
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return ConfigureInterruptOutEndpointPinned(pin.Get(), ep_addr, max_packet, xhci_interval);
}

bool XhciConfigureInterruptOutEndpointByToken(u64 token, u8 ep_addr, u16 max_packet, u8 xhci_interval)
{
    KLOG_TRACE_SCOPE("drivers/usb/xhci", "XhciConfigureInterruptOutEndpointByToken");
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return ConfigureInterruptOutEndpointPinned(pin.Get(), ep_addr, max_packet, xhci_interval);
}

u64 XhciInterruptOutSubmit(u8 slot_id, u8 ep_addr, u64 buf_phys, u32 len)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return InterruptOutSubmitPinned(pin.Get(), ep_addr, buf_phys, len);
}

u64 XhciInterruptOutSubmitByToken(u64 token, u8 ep_addr, u64 buf_phys, u32 len)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return InterruptOutSubmitPinned(pin.Get(), ep_addr, buf_phys, len);
}

bool XhciInterruptOutPoll(u8 slot_id, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return InterruptOutPollPinned(pin.Get(), ep_addr, trb_phys, out_bytes, timeout_us);
}

bool XhciInterruptOutPollByToken(u64 token, u8 ep_addr, u64 trb_phys, u32* out_bytes, u64 timeout_us)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return InterruptOutPollPinned(pin.Get(), ep_addr, trb_phys, out_bytes, timeout_us);
}

namespace internal
{

bool XhciSendHidOutputReportByToken(u64 device_token, u8 iface_num, u8 int_out_ep, u8 report_id, const u8* data,
                                    u32 len, u32* out_code)
{
    if (out_code != nullptr)
        *out_code = 0;
    if (device_token == 0u || data == nullptr || len == 0 || len > kXhciMaxHidOutputReportBytes)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "SendHidOutputReportByToken: bad args, len",
                     static_cast<u64>(len));
        return false;
    }
    DeviceOpScope pin(DeviceOpAcquireByToken(device_token));
    return SendHidOutputReportPinned(pin.Get(), static_cast<u32>(device_token & 0xFFFFFFFFu), iface_num, int_out_ep,
                                     report_id, data, len, out_code);
}

bool XhciSendHidOutputReportChecked(u8 slot_id, u32 expected_gen, u8 iface_num, u8 int_out_ep, u8 report_id,
                                    const u8* data, u32 len)
{
    if (data == nullptr || len == 0 || len > kXhciMaxHidOutputReportBytes)
    {
        KLOG_WARN_AV(::duetos::core::LogArea::USB, "drivers/usb/xhci", "SendHidOutputReport: bad buf/len, len",
                     static_cast<u64>(len));
        return false;
    }
    // Pin the device across the HID output operation so teardown cannot free
    // its staging page or rings while in flight.
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    DeviceState* dev = pin.Get();
    if (dev == nullptr)
        return false;
    return SendHidOutputReportPinned(dev, expected_gen, iface_num, int_out_ep, report_id, data, len);
}

} // namespace internal

bool XhciSendHidOutputReport(u8 slot_id, u8 iface_num, u8 int_out_ep, u8 report_id, const u8* data, u32 len)
{
    return XhciSendHidOutputReportChecked(slot_id, /*expected_gen=*/0, iface_num, int_out_ep, report_id, data, len);
}

// ---------------------------------------------------------------------
// Endpoint reclaim (xhci_ep_recover.h): Stop / Reset Endpoint / Set TR
// Dequeue for a bulk or interrupt-IN endpoint whose transfer never
// completed or failed. The one reclaim primitive the class drivers use.
// ---------------------------------------------------------------------

static_assert(eprecover::kCcSuccess == kCompletionCodeSuccess, "completion code drift");

namespace
{

struct EpRecoverCtx
{
    Runtime* rt;
    u8 slot_id;
    u8 dci;
    u64 dequeue; // SetTrDequeueParam(...)
};

u32 IssueEpRecoverCmd(void* raw, eprecover::Cmd cmd)
{
    auto* c = static_cast<EpRecoverCtx*>(raw);
    const u32 ids = eprecover::EpCmdControl(c->slot_id, c->dci);
    u64 cmd_phys = 0;
    switch (cmd)
    {
    case eprecover::Cmd::StopEndpoint:
        cmd_phys = SubmitCmd(*c->rt, eprecover::kTrbTypeStopEndpoint, 0u, 0u, 0u, ids);
        break;
    case eprecover::Cmd::ResetEndpoint:
        cmd_phys = SubmitCmd(*c->rt, eprecover::kTrbTypeResetEndpoint, 0u, 0u, 0u, ids); // TSP=0
        break;
    case eprecover::Cmd::SetTrDequeue:
        cmd_phys = SubmitCmd(*c->rt, eprecover::kTrbTypeSetTrDequeue, u32(c->dequeue), u32(c->dequeue >> 32), 0u, ids);
        break;
    }
    if (cmd_phys == 0)
        return eprecover::kCmdNoCompletion;
    u32 status = 0;
    u8 slot_out = 0;
    if (!WaitCmdCompletion(*c->rt, cmd_phys, &status, &slot_out))
        return eprecover::kCmdNoCompletion;
    return (status >> 24) & 0xFFu;
}

// The next TRB the driver will write on the ring carrying `ep_addr`, with
// the producer cycle bit as DCS: Set TR Dequeue there skips every TD queued
// before it (the class drivers keep at most one in flight per endpoint).
bool EndpointRingEnqueue(DeviceState& dev, u8 ep_addr, u64* out_param)
{
    if ((ep_addr & 0x80u) != 0)
    {
        {
            XhciSpinLockGuard guard(dev.bulk_in_lock);
            if (dev.bulk_in_ready && dev.bulk_in_ep_addr == ep_addr)
            {
                *out_param =
                    eprecover::SetTrDequeueParam(dev.bulk_in_ring_phys, dev.bulk_in_ring_idx, dev.bulk_in_ring_cycle);
                return true;
            }
        }
        XhciSpinLockGuard guard(dev.evt_in_lock);
        if (dev.evt_in_ready && dev.evt_in_ep_addr == ep_addr)
        {
            *out_param = eprecover::SetTrDequeueParam(dev.evt_in_ring_phys, dev.evt_in_ring_idx, dev.evt_in_ring_cycle);
            return true;
        }
        return false;
    }
    XhciSpinLockGuard guard(dev.bulk_out_lock);
    if (!dev.bulk_out_ready || dev.bulk_out_ep_addr != ep_addr)
        return false;
    *out_param = eprecover::SetTrDequeueParam(dev.bulk_out_ring_phys, dev.bulk_out_ring_idx, dev.bulk_out_ring_cycle);
    return true;
}

bool EndpointRecoverForDevice(DeviceState* dev, u8 ep_addr, u64 stuck_trb, XhciEndpointRecoverResult* out)
{
    if (out != nullptr)
        *out = XhciEndpointRecoverResult{};
    if (dev == nullptr || (ep_addr & 0x0Fu) == 0 || dev->ctrlr_idx >= kMaxControllers)
        return false;
    Runtime& rt = g_poll_rt[dev->ctrlr_idx];
    if (XhciIsControllerGone(rt) || XhciIsDeviceGone(*dev))
        return false;
    const u8 slot_id = dev->slot_id;
    EpRecoverCtx ctx{&rt, slot_id, EndpointDci(ep_addr), 0};
    if (!EndpointRingEnqueue(*dev, ep_addr, &ctx.dequeue))
        return false;
    const u32 dci_bit = (ctx.dci < 32u) ? (1u << ctx.dci) : 0u;
    const eprecover::Outcome outcome = eprecover::Run(IssueEpRecoverCmd, &ctx);
    if (!eprecover::Succeeded(outcome))
    {
        const bool failed_after_halt_reset = (outcome == eprecover::Outcome::SetDequeueFailedWasHalted);
        if (failed_after_halt_reset && dci_bit != 0u)
            (void)AtomicFetchOrAcqRelU32(&dev->ep_halt_clear_pending_mask, dci_bit);
        if (out != nullptr)
        {
            switch (outcome)
            {
            case eprecover::Outcome::StopFailed:
                out->failed_stage = 1;
                break;
            case eprecover::Outcome::ResetFailed:
                out->failed_stage = 2;
                break;
            case eprecover::Outcome::SetDequeueFailed:
            case eprecover::Outcome::SetDequeueFailedWasHalted:
                out->failed_stage = 3;
                break;
            default:
                out->failed_stage = 0;
                break;
            }
            if (failed_after_halt_reset ||
                (dci_bit != 0u && (AtomicLoadAcquireU32(&dev->ep_halt_clear_pending_mask) & dci_bit) != 0u))
            {
                out->was_halted = true;
            }
        }
        // GAP: a reclaim whose command fails or times out leaves the endpoint
        // unrecovered (note: SetDequeueFailed can leave it Stopped after Stop
        // or Reset Endpoint succeeded); callers must keep recovery pending and
        // retry before submitting another TRB.
        KLOG_WARN_S("drivers/usb/xhci", "endpoint reclaim failed", "step", eprecover::OutcomeName(outcome));
        KLOG_DEBUG_V("drivers/usb/xhci", "endpoint reclaim failed, ep", ep_addr);
        return false;
    }
    // Stop Endpoint posts a Stopped event for the in-flight TD (ahead of its
    // own Command Completion, so it is parked by now), or the TD completed
    // meanwhile: either event is an orphan, and it may name any of its TRBs.
    if (stuck_trb != 0)
    {
        u32 td_trbs = 1;
        if ((ep_addr & 0x80u) != 0)
        {
            XhciSpinLockGuard guard(dev->bulk_in_lock);
            if (dev->bulk_in_ready && dev->bulk_in_ep_addr == ep_addr)
                td_trbs =
                    TdTrbCountLocked(dev->bulk_in_ring, dev->bulk_in_ring_phys, dev->bulk_in_ring_slots, stuck_trb);
        }
        else
        {
            XhciSpinLockGuard guard(dev->bulk_out_lock);
            td_trbs =
                TdTrbCountLocked(dev->bulk_out_ring, dev->bulk_out_ring_phys, dev->bulk_out_ring_slots, stuck_trb);
        }
        for (u32 back = 0; back < td_trbs; ++back)
            (void)TrbEventCacheTake(stuck_trb - u64(back) * sizeof(Trb), nullptr, nullptr, nullptr);
    }
    // Stop on an idle endpoint posts Stopped-Length-Invalid at the current
    // dequeue == the slot the next submit uses; it must not satisfy that poll.
    (void)TrbEventCacheTake(ctx.dequeue & ~0xFull, nullptr, nullptr, nullptr);
    const bool halt_clear_needed =
        (outcome == eprecover::Outcome::ReclaimedWasHalted) ||
        (dci_bit != 0u && (AtomicLoadAcquireU32(&dev->ep_halt_clear_pending_mask) & dci_bit) != 0u);
    if (halt_clear_needed)
    {
        if (dci_bit != 0u)
            (void)AtomicFetchOrAcqRelU32(&dev->ep_halt_clear_pending_mask, dci_bit);
        // USB 2.0 9.4.5: clear the device-side halt and data toggle too.
        const bool cleared = ControlOutForDevice(dev, /*bmRequestType=*/0x02, /*CLEAR_FEATURE=*/0x01,
                                                 /*ENDPOINT_HALT=*/0, u16(ep_addr), nullptr, 0);
        if (cleared && dci_bit != 0u)
            (void)AtomicFetchAndAcqRelU32(&dev->ep_halt_clear_pending_mask, ~dci_bit);
        if (!cleared)
            KLOG_DEBUG_V("drivers/usb/xhci", "CLEAR_FEATURE(ENDPOINT_HALT) failed, ep", ep_addr);
        if (out != nullptr)
        {
            out->was_halted = true;
            out->device_halt_cleared = cleared;
        }
    }
    KLOG_DEBUG_V("drivers/usb/xhci", "endpoint reclaimed, ep", ep_addr);
    return true;
}

} // namespace

// GAP: a full- or low-speed device behind a high-speed hub also needs
// CLEAR_TT_BUFFER on that hub after a failed control transfer (USB 2.0
// 11.24.2.3) - revisit when split transactions get their own recovery.
bool internal::Ep0Recover(Runtime& rt, DeviceState& dev)
{
    dev.ep0_recover_pending = true;
    if (XhciIsControllerGone(rt) || XhciIsDeviceGone(dev))
        return false; // the teardown waits for us; no command would be answered
    EpRecoverCtx ctx{&rt, dev.slot_id, /*dci=*/1,
                     eprecover::SetTrDequeueParam(dev.ep0_ring_phys, dev.ep0_idx, dev.ep0_cycle)};
    const eprecover::Outcome outcome = eprecover::Run(IssueEpRecoverCmd, &ctx);
    dev.ep0_recover_pending = !eprecover::Succeeded(outcome);
    if (dev.ep0_recover_pending)
    {
        KLOG_WARN_S("drivers/usb/xhci", "EP0 recovery failed", "step", eprecover::OutcomeName(outcome));
        KLOG_DEBUG_V("drivers/usb/xhci", "EP0 recovery failed, slot", dev.slot_id);
        return false;
    }
    // See EndpointRecoverForDevice: Stop on an idle endpoint posts an event at
    // the address the next transfer starts at.
    (void)TrbEventCacheTake(ctx.dequeue & ~0xFull, nullptr, nullptr, nullptr);
    return true;
}

bool XhciEndpointRecover(u8 slot_id, u8 ep_addr, u64 stuck_trb, XhciEndpointRecoverResult* out)
{
    DeviceOpScope pin(DeviceOpAcquireBySlot(slot_id));
    return EndpointRecoverForDevice(pin.Get(), ep_addr, stuck_trb, out);
}

bool XhciEndpointRecoverByToken(u64 token, u8 ep_addr, u64 stuck_trb, XhciEndpointRecoverResult* out)
{
    DeviceOpScope pin(DeviceOpAcquireByToken(token));
    return EndpointRecoverForDevice(pin.Get(), ep_addr, stuck_trb, out);
}

} // namespace duetos::drivers::usb::xhci

/*
 * DuetOS - the "usb-bind" task: brings USB network and Bluetooth drivers up
 * when a device they can run is enumerated. Contract in usb_class_bind.h.
 */

#include "drivers/usb/usb_class_bind.h"

#include "arch/x86_64/serial.h"
#include "arch/x86_64/timer.h"
#include "drivers/usb/btusb.h"
#include "drivers/usb/cdc_ecm.h"
#include "drivers/usb/rndis.h"
#include "drivers/usb/xhci.h"
#include "drivers/video/notify.h"
#include "drivers/video/widget.h"
#include "log/klog.h"
#include "sched/sched.h"
#include "security/login.h"

namespace duetos::drivers::usb
{

namespace
{

constexpr u32 kMaxPending = 16; // devices a class driver can run, not all devices
// Ticks (100 Hz).
constexpr u64 kBootPollTicks = 50;
constexpr u64 kRetryTicks = 100; // doubles per failure
constexpr u64 kBusyTicks = 500;
constexpr u8 kMaxAttempts = 5;

struct Pending
{
    u64 token; // 0 = free
    u64 due;
    u8 attempts;
    bool settled; // bound or given up: nothing to do until it is re-plugged
};

// Touched only by the bind task.
constinit Pending g_pending[kMaxPending] = {};

constinit sched::WaitQueue g_wait{};
constinit u64 g_arrivals = 0; // bumped before each wake
constinit u32 g_started = 0;

const char* DriverName(UsbClassDriver driver)
{
    switch (driver)
    {
    case UsbClassDriver::CdcEcm:
        return "cdc-ecm";
    case UsbClassDriver::Rndis:
        return "rndis";
    case UsbClassDriver::Bluetooth:
        return "btusb";
    case UsbClassDriver::None:
        break;
    }
    return "none";
}

UsbClassBindResult Bind(UsbClassDriver driver, u64 token)
{
    switch (driver)
    {
    case UsbClassDriver::CdcEcm:
        return CdcEcmProbeDevice(token);
    case UsbClassDriver::Rndis:
        return RndisProbeDevice(token);
    case UsbClassDriver::Bluetooth:
        return BtusbProbeDevice(token);
    case UsbClassDriver::None:
        break;
    }
    return UsbClassBindResult::Failed;
}

Pending* FindOrAdd(u64 token, u64 now)
{
    Pending* free_slot = nullptr;
    for (Pending& p : g_pending)
    {
        if (p.token == token)
            return &p;
        if (p.token == 0 && free_slot == nullptr)
            free_slot = &p;
    }
    if (free_slot != nullptr)
        *free_slot = Pending{.token = token, .due = now, .attempts = 0, .settled = false};
    return free_slot;
}

void Attempt(Pending& p, UsbClassDriver driver)
{
    const UsbClassBindResult result = Bind(driver, p.token);
    // The gap starts now: an attempt can wait for its device longer than that.
    const u64 now = sched::SchedNowTicks();
    switch (result)
    {
    case UsbClassBindResult::Bound:
    {
        p.settled = true;
        {
            arch::SerialLineGuard line;
            arch::SerialWrite("[usb-bind] ");
            arch::SerialWrite(DriverName(driver));
            arch::SerialWrite(" online\n");
        }
        video::CompositorLock();
        video::NotifyShow(driver == UsbClassDriver::Bluetooth ? "Bluetooth adapter ready"
                                                              : "USB network adapter ready");
        video::CompositorUnlock();
        return;
    }
    case UsbClassBindResult::Busy:
        // Another device has the driver; take over when it leaves.
        p.due = now + kBusyTicks;
        return;
    case UsbClassBindResult::Failed:
        break;
    }
    ++p.attempts;
    if (p.attempts >= kMaxAttempts)
    {
        p.settled = true;
        KLOG_WARN_S("drivers/usb/bind", "device not started - gave up until it is re-plugged", "driver",
                    DriverName(driver));
        return;
    }
    p.due = now + (kRetryTicks << (p.attempts - 1));
}

// One pass over the live devices. Returns the tick of the next pass, 0 when
// nothing is waiting.
u64 Scan(u64 now)
{
    u64 tokens[xhci::kMaxDeviceTokens];
    const u32 count = xhci::XhciEnumerateDeviceTokens(tokens, xhci::kMaxDeviceTokens);
    for (Pending& p : g_pending)
    {
        bool live = false;
        for (u32 i = 0; i < count; ++i)
            live = live || tokens[i] == p.token;
        if (!live)
            p = {};
    }
    u64 next = 0;
    for (u32 i = 0; i < count; ++i)
    {
        const UsbClassDriver driver = xhci::XhciDeviceClassDriver(tokens[i]);
        if (driver == UsbClassDriver::None)
            continue;
        Pending* p = FindOrAdd(tokens[i], now);
        if (p == nullptr || p->settled || ::duetos::core::LoginIsActive()) // UsbClassBindSignedIn wakes us
            continue;
        if (now >= p->due)
            Attempt(*p, driver);
        if (!p->settled && (next == 0 || p->due < next))
            next = p->due;
    }
    return next;
}

void BindTask(void*)
{
    sched::SchedExemptCurrentFromHungTask(); // waits for a device for as long as it takes
    // The boot self-tests use fixed interface slots (the simulated access point
    // has the slot a USB NIC would take), so leave the table to them until then.
    while (!arch::InitIsComplete())
        sched::SchedSleepTicks(kBootPollTicks);
    for (;;)
    {
        const u64 seen = __atomic_load_n(&g_arrivals, __ATOMIC_ACQUIRE);
        const u64 next = Scan(sched::SchedNowTicks());
        const u64 now = sched::SchedNowTicks();
        sched::WaitQueueBlockResult result;
        if (next == 0)
            result = sched::WaitQueueBlockIfSequenceUnchangedCancellable(&g_wait, &g_arrivals, seen);
        else
            result = sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&g_wait, &g_arrivals, seen,
                                                                                next > now ? next - now : 1);
        if (result == sched::WaitQueueBlockResult::Cancelled)
            return;
    }
}

} // namespace

void UsbClassBindArrived()
{
    __atomic_add_fetch(&g_arrivals, 1, __ATOMIC_RELEASE);
    if (__atomic_exchange_n(&g_started, 1u, __ATOMIC_ACQ_REL) == 0u)
    {
        if (!sched::SchedCreate(BindTask, nullptr, "usb-bind").created)
        {
            __atomic_store_n(&g_started, 0u, __ATOMIC_RELEASE); // the next arrival tries again
            KLOG_ERROR("drivers/usb/bind", "bind task create failed - USB network and Bluetooth need a manual probe");
        }
        return;
    }
    (void)sched::WaitQueueWakeOne(&g_wait);
}

void UsbClassBindSignedIn()
{
    __atomic_add_fetch(&g_arrivals, 1, __ATOMIC_RELEASE);
    (void)sched::WaitQueueWakeOne(&g_wait);
}

#if defined(DUETOS_HOST_TEST)
u64 UsbClassBindTestScan(u64 now)
{
    return Scan(now);
}

void UsbClassBindTestReset()
{
    for (Pending& p : g_pending)
        p = {};
    g_arrivals = 0;
    g_started = 0;
}
#endif

} // namespace duetos::drivers::usb

/*
 * DuetOS - the "kbd-cmd" task. Contract in keyboard_leds.h.
 */

#include "drivers/input/keyboard_leds.h"

#include "core/init.h"
#include "drivers/input/caps_lock.h"
#include "drivers/input/ps2kbd.h"
#include "drivers/usb/xhci.h"
#include "log/klog.h"
#include "sched/sched.h"

namespace duetos::drivers::input
{

namespace
{

constexpr u32 kNoTypematic = 0x100;
constexpr u32 kUsbRetries = 3; // a keyboard still being enumerated refuses the first report
constexpr u64 kRetryTicks = 50;

constinit sched::WaitQueue g_wait{};
constinit u64 g_requests = 0; // bumped before each wake
constinit u32 g_started = 0;
constinit u32 g_typematic = kNoTypematic;

// Touched only by the task.
constinit u32 g_usb_failures = 0;
constinit bool g_ps2_caps_shown = false;

// Returns true when a USB keyboard refused its report and is worth a retry.
bool Pass()
{
    const u32 typematic = __atomic_exchange_n(&g_typematic, kNoTypematic, __ATOMIC_ACQ_REL);
    if (typematic != kNoTypematic && !Ps2KeyboardSendTypematic(static_cast<u8>(typematic)))
        KLOG_WARN("drivers/kbd-cmd", "PS/2 keyboard did not take the repeat rate");

    const bool caps = CapsLockOn();
    // Off is the state after power-on: say so only to a keyboard that was told on.
    if ((caps || g_ps2_caps_shown) && Ps2KeyboardSendLeds(caps ? kPs2LedCapsLock : 0))
        g_ps2_caps_shown = caps;
    const bool usb_ok = usb::xhci::XhciKeyboardsSetLeds(caps ? kHidLedCapsLock : 0);
    g_usb_failures = usb_ok ? 0 : g_usb_failures + 1;
    return !usb_ok && g_usb_failures <= kUsbRetries;
}

void CommandTask(void*)
{
    sched::SchedExemptCurrentFromHungTask(); // waits for a device or a key for as long as it takes
    for (;;)
    {
        const u64 seen = __atomic_load_n(&g_requests, __ATOMIC_ACQUIRE);
        const bool again = Pass();
        const sched::WaitQueueBlockResult result =
            again ? sched::WaitQueueBlockIfSequenceUnchangedTimeoutCancellable(&g_wait, &g_requests, seen, kRetryTicks)
                  : sched::WaitQueueBlockIfSequenceUnchangedCancellable(&g_wait, &g_requests, seen);
        if (result == sched::WaitQueueBlockResult::Cancelled)
            return;
        if (result != sched::WaitQueueBlockResult::TimedOut)
            g_usb_failures = 0;
    }
}

void Request()
{
    __atomic_add_fetch(&g_requests, 1, __ATOMIC_RELEASE);
    if (__atomic_exchange_n(&g_started, 1u, __ATOMIC_ACQ_REL) != 0u)
    {
        (void)sched::WaitQueueWakeOne(&g_wait);
        return;
    }
    if (!sched::SchedCreate(CommandTask, nullptr, "kbd-cmd").created)
    {
        __atomic_store_n(&g_started, 0u, __ATOMIC_RELEASE); // the next request tries again
        KLOG_ERROR("drivers/kbd-cmd", "task create failed - keyboard lights stay as they are");
    }
}

::duetos::core::Result<void> RegisterCapsLockListener()
{
    CapsLockOnChange(&Request);
    return {};
}

} // namespace

void KeyboardLedsRefresh()
{
    if (CapsLockOn())
        Request();
}

void KeyboardRequestTypematic(u8 encoded)
{
    __atomic_store_n(&g_typematic, u32(encoded), __ATOMIC_RELEASE);
    Request();
}

#if defined(DUETOS_HOST_TEST)
bool KeyboardCommandsTestPass()
{
    return Pass();
}
#endif

KERNEL_INITCALL(Drivers, "drivers/input.caps-lock", RegisterCapsLockListener)

} // namespace duetos::drivers::input

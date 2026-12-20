#include "drivers/input/hid_console.h"

#include "sync/spinlock.h"

namespace duetos::drivers::input
{

namespace
{
constinit HidCaptureState g_state{};
constinit sync::SpinLock g_hid_capture_lock{};
} // namespace

void HidConsoleCaptureBegin()
{
    sync::SpinLockGuard guard(g_hid_capture_lock);
    g_state.Begin();
}

void HidConsoleCaptureEnd()
{
    sync::SpinLockGuard guard(g_hid_capture_lock);
    g_state.End();
}

bool HidConsoleOfferChar(char c)
{
    sync::SpinLockGuard guard(g_hid_capture_lock);
    return g_state.Offer(c);
}

char HidConsoleTryReadChar()
{
    sync::SpinLockGuard guard(g_hid_capture_lock);
    return g_state.TryRead();
}

bool HidConsolePending()
{
    sync::SpinLockGuard guard(g_hid_capture_lock);
    return g_state.Pending();
}

} // namespace duetos::drivers::input

#pragma once

/*
 * DuetOS - the machine's one Caps Lock latch.
 *
 * Every local keyboard (PS/2, USB, Bluetooth) toggles and reads the same
 * latch, so Caps Lock pressed on one applies to the letters of all of them
 * and every keyboard's light can show it (keyboard_leds.h). Remote sessions,
 * the on-screen keyboard and virtio-input keep their own.
 *
 * Context: any. Lock-free; the change hook runs in the toggling task (the
 * keyboard reader or a HID poll task) and must not block.
 */

#include "util/types.h"

namespace duetos::drivers::input
{

namespace caps_lock_detail
{
inline constinit bool g_on = false;
inline constinit void (*g_changed)() = nullptr;
} // namespace caps_lock_detail

inline bool CapsLockOn()
{
    return __atomic_load_n(&caps_lock_detail::g_on, __ATOMIC_ACQUIRE);
}

inline void CapsLockSet(bool on)
{
    __atomic_store_n(&caps_lock_detail::g_on, on, __ATOMIC_RELEASE);
}

/// A Caps Lock key went down. Each keyboard has one decoder task, so two
/// toggles race only when two keyboards are pressed in the same instant.
inline void CapsLockToggle()
{
    bool was = CapsLockOn();
    while (!__atomic_compare_exchange_n(&caps_lock_detail::g_on, &was, !was, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
    {
    }
    void (*const changed)() = __atomic_load_n(&caps_lock_detail::g_changed, __ATOMIC_ACQUIRE);
    if (changed != nullptr)
        changed();
}

/// The one listener: the keyboard command task (keyboard_leds.cpp).
inline void CapsLockOnChange(void (*changed)())
{
    __atomic_store_n(&caps_lock_detail::g_changed, changed, __ATOMIC_RELEASE);
}

} // namespace duetos::drivers::input

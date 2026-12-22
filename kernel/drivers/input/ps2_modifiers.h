#pragma once

#include "drivers/input/caps_lock.h"
#include "util/types.h"

/*
 * DuetOS - PS/2 keyboard modifier state, one bit per physical key.
 *
 * A PC keyboard has two Shift, two Ctrl, two Alt and two Meta keys. A
 * modifier is held while EITHER of its keys is down, so the driver has
 * to remember each key on its own: with one flag per modifier, releasing
 * the left key while the right one is still down cleared the modifier
 * (triage-C B43: LShift down, RShift down, LShift up, 'a' typed 'a').
 *
 * Pure value type: no globals, no allocation, safe from any context.
 * The owner (ps2kbd.cpp) keeps one instance and mutates it from the
 * single keyboard-reader task only.
 */

namespace duetos::drivers::input
{

enum Ps2ModKey : u8
{
    kPs2ModLShift = 1U << 0,
    kPs2ModRShift = 1U << 1,
    kPs2ModLCtrl = 1U << 2,
    kPs2ModRCtrl = 1U << 3,
    kPs2ModLAlt = 1U << 4,
    kPs2ModRAlt = 1U << 5,
    kPs2ModLMeta = 1U << 6,
    kPs2ModRMeta = 1U << 7,
};

struct Ps2ModifierState
{
    u8 held = 0; // bitmask of Ps2ModKey: the physical keys that are down

    /// Record a make (`down` = true) or break edge of one physical key.
    constexpr void Set(Ps2ModKey key, bool down)
    {
        held = down ? static_cast<u8>(held | key) : static_cast<u8>(held & static_cast<u8>(~key));
    }

    constexpr bool Shift() const { return (held & (kPs2ModLShift | kPs2ModRShift)) != 0; }
    constexpr bool Ctrl() const { return (held & (kPs2ModLCtrl | kPs2ModRCtrl)) != 0; }
    constexpr bool Alt() const { return (held & (kPs2ModLAlt | kPs2ModRAlt)) != 0; }
    constexpr bool LeftAlt() const { return (held & kPs2ModLAlt) != 0; }
    constexpr bool RightAlt() const { return (held & kPs2ModRAlt) != 0; }
    constexpr bool Meta() const { return (held & (kPs2ModLMeta | kPs2ModRMeta)) != 0; }
};

} // namespace duetos::drivers::input

#pragma once

#include "util/types.h"

/*
 * DuetOS -- which byte from the keyboard controller is the "any key" of the
 * panic screen.
 *
 * Interrupts are off from the start of a panic. A key hit on the frozen
 * desktop therefore waits in the controller, and a key that is held repeats
 * its make code. Taken at face value, both reboot the machine as soon as the
 * screen is painted, before anyone can read it. So:
 *
 *   - for the first two seconds no key counts;
 *   - after that a key counts when it goes down, not while it stays down.
 *
 * Pure: the caller brings the bytes (scancode set 1) and the time, so the
 * rule is host-tested (test_panic_screen_key).
 */

namespace duetos::diag
{

inline constexpr u64 kPanicKeySettleNs = 2'000'000'000ull;
/// Stands in for the two seconds when the clock stands still, as one that
/// counts timer interrupts does here. One look at the controller takes about
/// 1 us on a PC and 10 to 20 us in a VM.
inline constexpr u64 kPanicKeySettlePolls = 1'000'000;

/// Is the screen up long enough for a key press to be an answer to it?
inline constexpr bool PanicKeySettled(u64 start_ns, u64 now_ns, u64 polls)
{
    if (now_ns <= start_ns)
        return polls >= kPanicKeySettlePolls;
    return now_ns - start_ns >= kPanicKeySettleNs;
}

struct PanicKeys
{
    bool down[2][128]; // plain keys, keys with the 0xE0 prefix
    bool prefixed;     // the last byte was 0xE0
};

/// Take one byte. True when a key that was up went down. A press whose
/// release got lost is not seen again until that key is let go once more.
inline constexpr bool PanicKeyWentDown(PanicKeys& keys, u8 byte)
{
    if (byte == 0xE0u)
    {
        keys.prefixed = true;
        return false;
    }
    bool& down = keys.down[keys.prefixed ? 1 : 0][byte & 0x7Fu];
    keys.prefixed = false;
    // 0x00 is the controller's overrun code. Every other code that is no key
    // (0xFA, 0xFE, 0xFF, 0xE1) has the release bit set.
    const bool pressed = (byte & 0x80u) == 0u && byte != 0u;
    const bool went_down = pressed && !down;
    down = pressed;
    return went_down;
}

} // namespace duetos::diag

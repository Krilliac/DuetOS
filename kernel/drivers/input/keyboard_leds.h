#pragma once

/*
 * DuetOS - commands to local keyboards: the Caps Lock light and the PS/2
 * repeat rate.
 *
 * Talking to a keyboard means waiting: a PS/2 keyboard acknowledges each byte
 * through its interrupt, a USB keyboard completes a control transfer. The
 * "kbd-cmd" task does that waiting; the decoders only wake it. It is created
 * by the first request.
 *
 * Context: every function is safe from any task and does not block; none may
 * be called from an interrupt handler.
 */

#include "util/types.h"

namespace duetos::drivers::input
{

/// HID keyboard output report bit (HID 1.11 Appendix B.1). The PS/2 0xED
/// command has its own order: bit 2 is Caps Lock there.
inline constexpr u8 kHidLedCapsLock = 1u << 1;
inline constexpr u8 kPs2LedCapsLock = 1u << 2;

/// Show the current Caps Lock state on keyboards that lost it: one was just
/// plugged in, or the PS/2 controller came back from sleep. Their lights
/// start dark, so nothing is sent while Caps Lock is off.
void KeyboardLedsRefresh();

/// Hand the PS/2 repeat setting (the byte of command 0xF3) to the task.
void KeyboardRequestTypematic(u8 encoded);

#if defined(DUETOS_HOST_TEST)
/// One pass of the command task; true when it wants another one soon.
bool KeyboardCommandsTestPass();
#endif

} // namespace duetos::drivers::input

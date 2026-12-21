#pragma once

#include "util/types.h"

/*
 * DuetOS - keyboard layouts: scan code set 1 -> ASCII.
 *
 * One table per level: lower (no modifier), upper (Shift) and, on the layouts
 * whose keyboards have it, AltGr (right Alt). A table is indexed by the key's
 * set 1 make code, which names the physical key, so PS/2, USB HID, Bluetooth
 * HID and virtio keyboards share them. 0 means the key types nothing in ASCII
 * at that level (umlauts, accented letters, dead keys, the pound sign).
 *
 * Pure data and pure functions: any context, no locks.
 */

namespace duetos::drivers::input
{

inline constexpr u64 kKeymapSize = 128;

/// Selectable keyboard layouts. Values are ABI (Win32 layout records and
/// SESSION.CFG names map from them): append only.
enum class KeyboardLayout : u8
{
    US = 0,
    UK = 1,
    Dvorak = 2,
    DE = 3, // German QWERTZ, ASCII characters only (no umlauts)
    FR = 4, // French AZERTY, ASCII characters only (no accented letters)
    Colemak = 5,
    ES = 6, // Spanish, ASCII characters only
};

struct Keymap
{
    KeyboardLayout layout;
    const char* lower; // kKeymapSize entries each
    const char* upper;
    const char* altgr; // nullptr: right Alt is a second Alt key on this layout
};

/// The US layout, active until a layout is chosen.
extern const Keymap kKeymapDefault;

/// Tables of `layout`, or nullptr for an unknown id. Static rodata.
const Keymap* KeymapForLayout(KeyboardLayout layout);

/// Character the key `code` types with these modifiers held, or 0. Caps Lock
/// flips the case of letters only. With `altgr` on a layout that has the
/// level, Shift and Caps Lock do not matter.
constexpr char KeymapGlyph(const Keymap& map, u8 code, bool shift, bool altgr, bool caps)
{
    if (code >= kKeymapSize)
        return 0;
    if (altgr && map.altgr != nullptr)
        return map.altgr[code];
    const char lower = map.lower[code];
    const bool is_letter = (lower >= 'a' && lower <= 'z');
    const bool use_upper = is_letter ? (shift != caps) : shift;
    return use_upper ? map.upper[code] : lower;
}

} // namespace duetos::drivers::input

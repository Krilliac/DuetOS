// Link stubs for `fuzz_bt_hci`.
//
// Provides:
//   - `rust_eh_personality`: required by some `staticlib` panic=abort
//     Rust link steps when linked into C++ host binaries.
//   - Keyboard driver globals (`Ps2KeyboardActiveLowerMap`,
//     `Ps2KeyboardActiveUpperMap`, `KeyboardInjectEvent`) referenced by
//     `kernel/drivers/input/hid_keyboard.cpp` (which `hid.cpp` calls
//     via `HidKeyboardDiffAndInject`).

#include "drivers/input/ps2kbd.h"

extern "C" void rust_eh_personality() {}

namespace duetos::drivers::input
{

namespace
{
// 256-entry zero-filled keymap table so any HID->PS/2 keycode lookup stays
// safely in bounds under ASan without pulling in the PS/2 driver TU.
const char kFuzzKeyMap[256]{};
} // namespace

const char* Ps2KeyboardActiveLowerMap()
{
    return kFuzzKeyMap;
}

const char* Ps2KeyboardActiveUpperMap()
{
    return kFuzzKeyMap;
}
const Keymap& Ps2KeyboardActiveKeymap()
{
    static const Keymap map{KeyboardLayout::US, Ps2KeyboardActiveLowerMap(), Ps2KeyboardActiveUpperMap(), nullptr};
    return map;
}

void KeyboardInjectEvent(const KeyEvent&) {}

} // namespace duetos::drivers::input

/*
 * DuetOS - scan code set 1 -> ASCII tables of the selectable keyboard layouts.
 * See keymaps.h for the levels. Static rodata only.
 */

#include "drivers/input/keymaps.h"

namespace duetos::drivers::input
{

namespace
{

// NOTE: indexed by scan code (0..127); 0 means "no ASCII mapping —
// caller re-polls." Only keys in the main alphanumeric block are
// mapped; specials (Esc, F1..F12, numlock, numpad, arrows) are 0.
constexpr char kKeymapLowerUS[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7',  '8', '9', '0',  '-',  '=', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o',  'p', '[', ']',  '\n', 0,   'a',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0,   '\\', 'z',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'n', 'm', ',', '.', '/', 0,   '*', 0,    ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
};

constexpr char kKeymapUpperUS[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_',  '+', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\n', 0,   'A',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '"', '~', 0,   '|', 'Z',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', 'M', '<', '>', '?', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// UK QWERTY — differences from US:
//   `2` shifted is `"` not `@`
//   `3` shifted is `£` (no ASCII; we leave as 0)
//   `'` shifted is `@` not `"`
//   `\` shifted is `|` (same)
//   `#` is on the right of `'` (we don't have a separate key; leave US-ish)
// Lower row deltas from US shown explicitly — most chars match.
constexpr char kKeymapLowerUK[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7',  '8', '9', '0', '-',  '=', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'e', 'r', 't', 'y', 'u', 'i', 'o',  'p', '[', ']', '\n', 0,   'a',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k', 'l', ';', '\'', '`', 0,   '#', 'z',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'n', 'm', ',', '.', '/', 0,   '*', 0,    ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,   0,    0,   0,    0,
};

constexpr char kKeymapUpperUK[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '"', 0,   '$', '%', '^', '&', '*', '(', ')', '_',  '+', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', '{', '}', '\n', 0,   'A',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', ':', '@', '~', 0,   '~', 'Z',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', 'M', '<', '>', '?', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// Dvorak — re-orders the alphabetic keys; punctuation stays
// in the QWERTY positions (Programmer Dvorak diverges further;
// we ship classic Dvorak Simplified).
constexpr char kKeymapLowerDvorak[kKeymapSize] = {
    /* 0x00 */ 0,    0,   '1', '2', '3', '4', '5', '6', '7', '8', '9', '0',  '[',  ']', '\b', '\t',
    /* 0x10 */ '\'', ',', '.', 'p', 'y', 'f', 'g', 'c', 'r', 'l', '/', '=',  '\n', 0,   'a',  'o',
    /* 0x20 */ 'e',  'u', 'i', 'd', 'h', 't', 'n', 's', '-', '`', 0,   '\\', ';',  'q', 'j',  'k',
    /* 0x30 */ 'x',  'b', 'm', 'w', 'v', 'z', 0,   '*', 0,   ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
};

constexpr char kKeymapUpperDvorak[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '{',  '}', '\b', '\t',
    /* 0x10 */ '"', '<', '>', 'P', 'Y', 'F', 'G', 'C', 'R', 'L', '?', '+', '\n', 0,   'A',  'O',
    /* 0x20 */ 'E', 'U', 'I', 'D', 'H', 'T', 'N', 'S', '_', '~', 0,   '|', ':',  'Q', 'J',  'K',
    /* 0x30 */ 'X', 'B', 'M', 'W', 'V', 'Z', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// German QWERTZ — Y/Z swapped vs US, umlauts collapse to base
// ASCII (no Unicode dead-key support yet). Punctuation cluster
// reshuffled per the published Microsoft DE layout; ß / ä / ö /
// ü return 0 (caller re-polls — sees no insert).
constexpr char kKeymapLowerDE[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', 0,    '\'', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'e', 'r', 't', 'z', 'u', 'i', 'o', 'p', 0,   '+', '\n', 0,    'a',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k', 'l', 0,   0,   '^', 0,   '#', 'y',  'x',  'c',  'v',
    /* 0x30 */ 'b', 'n', 'm', ',', '.', '-', 0,   '*', 0,   ' ', 0,   0,   0,    0,    0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,    0,
};

constexpr char kKeymapUpperDE[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '"', 0,   '$', '%', '&', '/', '(', ')', '=',  '?',  '`', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'E', 'R', 'T', 'Z', 'U', 'I', 'O', 'P', 0,   '*',  '\n', 0,   'A',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', 0,   0,   0,   0,   '\'', 'Y',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', 'M', ';', ':', '_', 0,   '*', 0,   ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,    0,   0,    0,
};

// French AZERTY — top row swaps Q/A and W/Z; number row is
// shifted-letters-by-default. Diacritics return 0; the
// punctuation cluster matches Microsoft FR layout where
// ASCII has a counterpart, else 0.
constexpr char kKeymapLowerFR[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '&', 0,   '"', '\'', '(', '-', 0,   '_', 0,   0,   ')',  '=', '\b', '\t',
    /* 0x10 */ 'a', 'z', 'e', 'r', 't', 'y',  'u', 'i', 'o', 'p', '^', '$', '\n', 0,   'q',  's',
    /* 0x20 */ 'd', 'f', 'g', 'h', 'j', 'k',  'l', 'm', 0,   0,   0,   '*', 'w',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'n', ',', ';', ':', '!',  0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,    0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

constexpr char kKeymapUpperFR[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7', '8', '9', '0', 0,    '+', '\b', '\t',
    /* 0x10 */ 'A', 'Z', 'E', 'R', 'T', 'Y', 'U', 'I', 'O', 'P', 0,   0,   '\n', 0,   'Q',  'S',
    /* 0x20 */ 'D', 'F', 'G', 'H', 'J', 'K', 'L', 'M', '%', 0,   0,   '|', 'W',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'N', '?', '.', '/', 0,   0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

// Colemak — modern ergonomic ASCII-only layout. Reorders
// letters; punctuation matches QWERTY. Same physical-key
// scancodes as QWERTY (DK / SE / NO Colemak diverge on
// non-letters).
constexpr char kKeymapLowerColemak[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '1', '2', '3', '4', '5', '6', '7',  '8', '9', '0',  '-',  '=', '\b', '\t',
    /* 0x10 */ 'q', 'w', 'f', 'p', 'g', 'j', 'l', 'u', 'y',  ';', '[', ']',  '\n', 0,   'a',  'r',
    /* 0x20 */ 's', 't', 'd', 'h', 'n', 'e', 'i', 'o', '\'', '`', 0,   '\\', 'z',  'x', 'c',  'v',
    /* 0x30 */ 'b', 'k', 'm', ',', '.', '/', 0,   '*', 0,    ' ', 0,   0,    0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,   0,    0,    0,   0,    0,
};

constexpr char kKeymapUpperColemak[kKeymapSize] = {
    /* 0x00 */ 0,   0,   '!', '@', '#', '$', '%', '^', '&', '*', '(', ')', '_',  '+', '\b', '\t',
    /* 0x10 */ 'Q', 'W', 'F', 'P', 'G', 'J', 'L', 'U', 'Y', ':', '{', '}', '\n', 0,   'A',  'R',
    /* 0x20 */ 'S', 'T', 'D', 'H', 'N', 'E', 'I', 'O', '"', '~', 0,   '|', 'Z',  'X', 'C',  'V',
    /* 0x30 */ 'B', 'K', 'M', '<', '>', '?', 0,   '*', 0,   ' ', 0,   0,   0,    0,   0,    0,
    /* 0x40 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x50 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x60 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
    /* 0x70 */ 0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,   0,    0,   0,    0,
};

} // namespace

constinit const Keymap kKeymapDefault = {KeyboardLayout::US, kKeymapLowerUS, kKeymapUpperUS, nullptr};

namespace
{

constinit const Keymap kKeymaps[] = {
    {KeyboardLayout::UK, kKeymapLowerUK, kKeymapUpperUK, nullptr},
    {KeyboardLayout::Dvorak, kKeymapLowerDvorak, kKeymapUpperDvorak, nullptr},
    {KeyboardLayout::DE, kKeymapLowerDE, kKeymapUpperDE, nullptr},
    {KeyboardLayout::FR, kKeymapLowerFR, kKeymapUpperFR, nullptr},
    {KeyboardLayout::Colemak, kKeymapLowerColemak, kKeymapUpperColemak, nullptr},
};

} // namespace

const Keymap* KeymapForLayout(KeyboardLayout layout)
{
    if (layout == KeyboardLayout::US)
        return &kKeymapDefault;
    for (const Keymap& map : kKeymaps)
    {
        if (map.layout == layout)
            return &map;
    }
    return nullptr;
}

} // namespace duetos::drivers::input

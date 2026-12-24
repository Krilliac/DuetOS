#pragma once

#include "drivers/input/ps2kbd.h" // KeyCode
#include "util/types.h"

/*
 * DuetOS browser: what a page script sees of a key press, as KeyboardEvent
 * `key`, `code` and `keyCode` (UI Events; the legacy numbers are those that
 * other browsers report for a US keyboard).
 *
 * GAP: the desktop hands applications characters, not positions, so `code`
 * and `keyCode` assume a US layout -- revisit when KeyEvent carries scan codes.
 *
 * No state, no allocation.
 */

namespace duetos::apps::browser
{

struct PageKey
{
    char key[12] = {};  // "a", "Enter", "ArrowLeft"; empty: not a key pages hear about
    char code[14] = {}; // "KeyA", "Enter", "ArrowLeft"
    duetos::u32 keyCode = 0;
    bool shifted = false; // a capital or an upper symbol (Caps Lock looks the same)
};

namespace page_key_detail
{
constexpr void Put(char* out, const char* text)
{
    duetos::u32 i = 0;
    for (; text[i] != '\0'; ++i)
        out[i] = text[i];
    out[i] = '\0';
}

struct Named
{
    duetos::u16 key;
    const char* name; // `key` and `code` are the same word
    duetos::u8 keyCode;
};
inline constexpr Named kNamed[] = {
    {duetos::drivers::input::kKeyEsc, "Escape", 27},
    {duetos::drivers::input::kKeyBackspace, "Backspace", 8},
    {duetos::drivers::input::kKeyTab, "Tab", 9},
    {duetos::drivers::input::kKeyEnter, "Enter", 13},
    {duetos::drivers::input::kKeyArrowUp, "ArrowUp", 38},
    {duetos::drivers::input::kKeyArrowDown, "ArrowDown", 40},
    {duetos::drivers::input::kKeyArrowLeft, "ArrowLeft", 37},
    {duetos::drivers::input::kKeyArrowRight, "ArrowRight", 39},
    {duetos::drivers::input::kKeyHome, "Home", 36},
    {duetos::drivers::input::kKeyEnd, "End", 35},
    {duetos::drivers::input::kKeyPageUp, "PageUp", 33},
    {duetos::drivers::input::kKeyPageDown, "PageDown", 34},
    {duetos::drivers::input::kKeyInsert, "Insert", 45},
    {duetos::drivers::input::kKeyDelete, "Delete", 46},
};

struct Symbol
{
    char plain;
    char shifted;
    const char* code;
    duetos::u8 keyCode;
};
inline constexpr Symbol kSymbols[] = {
    {' ', ' ', "Space", 32},        {'1', '!', "Digit1", 49},      {'2', '@', "Digit2", 50},
    {'3', '#', "Digit3", 51},       {'4', '$', "Digit4", 52},      {'5', '%', "Digit5", 53},
    {'6', '^', "Digit6", 54},       {'7', '&', "Digit7", 55},      {'8', '*', "Digit8", 56},
    {'9', '(', "Digit9", 57},       {'0', ')', "Digit0", 48},      {';', ':', "Semicolon", 186},
    {'=', '+', "Equal", 187},       {',', '<', "Comma", 188},      {'-', '_', "Minus", 189},
    {'.', '>', "Period", 190},      {'/', '?', "Slash", 191},      {'`', '~', "Backquote", 192},
    {'[', '{', "BracketLeft", 219}, {'\\', '|', "Backslash", 220}, {']', '}', "BracketRight", 221},
    {'\'', '"', "Quote", 222},
};
} // namespace page_key_detail

/// `key` is a KeyCode or a printable ASCII character, as in KeyEvent::code.
constexpr PageKey PageKeyOf(duetos::u16 key)
{
    using namespace duetos::drivers::input;
    PageKey out;
    for (const page_key_detail::Named& n : page_key_detail::kNamed)
    {
        if (n.key == key)
        {
            page_key_detail::Put(out.key, n.name);
            page_key_detail::Put(out.code, n.name);
            out.keyCode = n.keyCode;
            return out;
        }
    }
    if (key >= kKeyF1 && key <= kKeyF12)
    {
        const duetos::u32 n = key - kKeyF1 + 1u;
        out.key[0] = 'F';
        out.key[1] = static_cast<char>('0' + (n >= 10 ? n / 10 : n));
        out.key[2] = n >= 10 ? static_cast<char>('0' + n % 10) : '\0';
        page_key_detail::Put(out.code, out.key);
        out.keyCode = 111u + n;
        return out;
    }
    if (key < 0x20 || key > 0x7E)
        return out;
    const char c = static_cast<char>(key);
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))
    {
        const char upper = c >= 'a' ? static_cast<char>(c - 'a' + 'A') : c;
        out.key[0] = c;
        page_key_detail::Put(out.code, "Key");
        out.code[3] = upper;
        out.keyCode = static_cast<duetos::u32>(upper);
        out.shifted = c == upper;
        return out;
    }
    for (const page_key_detail::Symbol& s : page_key_detail::kSymbols)
    {
        if (s.plain == c || s.shifted == c)
        {
            out.key[0] = c;
            page_key_detail::Put(out.code, s.code);
            out.keyCode = s.keyCode;
            out.shifted = s.plain != c;
            return out;
        }
    }
    return out;
}

} // namespace duetos::apps::browser

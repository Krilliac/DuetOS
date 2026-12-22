#pragma once

#include "drivers/input/ps2kbd.h"
#include "util/types.h"

/*
 * DuetOS - what each held key of one keyboard sent when it went down.
 *
 * Shift, AltGr, Caps Lock or the layout can change while a key is down, and
 * translating its release again would then name another code, or none: the key
 * that was pressed would stay held for every program. A release takes the
 * code of its press from here instead.
 *
 * `key` is the keyboard's own number for the key (PS/2 scan code, HID usage,
 * evdev code); 0 is no key. Zero-initialised is empty. One instance per
 * keyboard, owned by its decoder and used under whatever serialises that; no
 * allocation. A key past the table's size is not remembered, and its release
 * is translated as before.
 */

namespace duetos::drivers::input
{

struct HeldKeys
{
    static constexpr u32 kMaxKeys = 32;

    u8 key[kMaxKeys]; // 0 = free
    u16 code[kMaxKeys];

    /// The key sends `pressed` (a press, or its repeat). Returns kKeyNone, or
    /// the code it sent before when that is another key for the programs: the
    /// caller releases that one instead of sending the press, and the next
    /// repeat goes through. Only the case of a letter is not another key.
    constexpr u16 Press(u8 k, u16 pressed)
    {
        u32 slot = kMaxKeys;
        for (u32 i = 0; i < kMaxKeys; ++i)
        {
            if (key[i] == k)
            {
                slot = i;
                break;
            }
            if (key[i] == 0 && slot == kMaxKeys)
                slot = i;
        }
        if (k == 0 || slot == kMaxKeys)
            return kKeyNone;
        if (key[slot] == k && FoldCase(code[slot]) != FoldCase(pressed))
        {
            key[slot] = 0;
            return code[slot];
        }
        key[slot] = k;
        code[slot] = pressed;
        return kKeyNone;
    }

    /// The key went up. Returns the code its press sent and forgets it,
    /// kKeyNone when the press is not known.
    constexpr u16 Release(u8 k)
    {
        for (u32 i = 0; i < kMaxKeys && k != 0; ++i)
        {
            if (key[i] == k)
            {
                key[i] = 0;
                return code[i];
            }
        }
        return kKeyNone;
    }

    /// For a key that sends the same code on every edge (Enter, an arrow): the
    /// press is remembered and the release forgets it, so that ReleaseAny can
    /// send the release if the keyboard never does.
    constexpr void Track(u8 k, u16 sent, bool released)
    {
        if (released)
            (void)Release(k);
        else
            (void)Press(k, sent);
    }

    /// For a keyboard that goes away: forgets one key and returns the code its
    /// press sent, kKeyNone when no key is left.
    constexpr u16 ReleaseAny()
    {
        for (u32 i = 0; i < kMaxKeys; ++i)
        {
            if (key[i] != 0)
                return Release(key[i]);
        }
        return kKeyNone;
    }

  private:
    static constexpr u16 FoldCase(u16 c) { return c >= 'A' && c <= 'Z' ? static_cast<u16>(c + 0x20) : c; }
};

} // namespace duetos::drivers::input

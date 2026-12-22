#pragma once

#include "util/types.h"

/*
 * DuetOS - the keys whose press a program's window was told of.
 *
 * A program gets WM_KEYDOWN for a key that is typed into its window. It must
 * get the WM_KEYUP of that key, once, also when something of the shell's has
 * the keyboard by then; and it must not get the WM_KEYUP of any other key: the
 * release names the key, so a program that hears the releases can read what
 * the user types into the console or a dialog. The active window does not
 * change when an overlay opens, so "the active window" does not answer whose a
 * release is. This table does: who got the press.
 *
 * Context: owned by the keyboard reader task, no lock of its own. Windows are
 * named by their public handle, which goes stale when the window closes, so an
 * entry never reaches a window that took the slot over. No allocation.
 */

namespace duetos::drivers::video
{

struct WindowHeldKeys
{
    struct Key
    {
        u16 vk;     // as posted with the press
        u32 window; // public handle; 0: no key
    };
    static constexpr u32 kMax = 16;
    Key keys[kMax] = {};

    /// `window` was told that `vk` is down (again, on auto-repeat). Returns
    /// the key that is to be released now: the same one in the window that
    /// had it before, or the oldest one when the table is full.
    constexpr Key Press(u16 vk, u32 window) noexcept
    {
        Key out = Release(vk);
        if (out.window == window)
        {
            out = {};
        }
        if (keys[kMax - 1u].window != 0u)
        {
            out = TakeFirst();
        }
        for (Key& key : keys)
        {
            if (key.window == 0u)
            {
                key = {vk, window};
                break;
            }
        }
        return out;
    }

    /// `vk` came up: the key and the window that is owed the release, or no
    /// key when no window was told of the press.
    constexpr Key Release(u16 vk) noexcept
    {
        for (u32 i = 0; i < kMax; ++i)
        {
            if (keys[i].window != 0u && keys[i].vk == vk)
            {
                return Take(i);
            }
        }
        return {};
    }

    /// The oldest key, or no key.
    constexpr Key TakeFirst() noexcept { return Take(0u); }
    constexpr bool Any() const noexcept { return keys[0].window != 0u; }

  private:
    // Entries stay packed, oldest first.
    constexpr Key Take(u32 at) noexcept
    {
        const Key out = keys[at];
        for (u32 i = at; i + 1u < kMax; ++i)
        {
            keys[i] = keys[i + 1u];
        }
        keys[kMax - 1u] = {};
        return out;
    }
};

} // namespace duetos::drivers::video

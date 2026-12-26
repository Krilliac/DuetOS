#pragma once

#include "util/types.h"

/*
 * Full UTF-8 text behind the desktop clipboard.
 *
 * widget.cpp keeps the clipboard kernel apps use: printable ASCII, 1 KiB,
 * with a history ring. A Win32 program's text would lose its accents, line
 * breaks and length there, so the clipboard syscalls also store the original
 * here. Every other change of the active clipboard (a kernel app's copy, a
 * history rotate, the handover scrub) wipes this copy, so it is present only
 * while it describes the current clipboard.
 *
 * Bytes are kept as given: ring-3 readers must tolerate malformed UTF-8.
 * Locking: every member needs the compositor lock. No allocation.
 */

namespace duetos::drivers::video
{

constexpr u32 kClipboardUtf8Max = 32 * 1024; // bytes, terminator included

// Clipboard text may be a password: it must not stay in freed kernel memory or
// on a kernel stack. Volatile stores: the compiler may not drop them.
inline void ClipboardScrub(char* text, u32 len)
{
    volatile char* p = text;
    for (u32 i = 0; i < len; ++i)
        p[i] = '\0';
}

class ClipboardUtf8
{
  public:
    bool Present() const { return m_present; }
    u32 Length() const { return m_len; }

    // `len` must be below kClipboardUtf8Max; a longer text is not stored.
    void Set(const char* text, u32 len)
    {
        Wipe();
        if (text == nullptr || len >= kClipboardUtf8Max)
            return;
        for (u32 i = 0; i < len; ++i)
            m_text[i] = text[i];
        m_len = len;
        m_present = true;
    }

    // Copies the text, cut on a character boundary, and terminates it.
    // Returns the bytes copied without the terminator.
    u32 Get(char* dst, u32 cap) const
    {
        if (dst == nullptr || cap == 0)
            return 0;
        u32 n = m_len;
        if (n > cap - 1)
        {
            n = cap - 1;
            while (n > 0 && (static_cast<u8>(m_text[n]) & 0xC0u) == 0x80u)
                --n;
        }
        for (u32 i = 0; i < n; ++i)
            dst[i] = m_text[i];
        dst[n] = '\0';
        return n;
    }

    void Wipe()
    {
        ClipboardScrub(m_text, m_len);
        m_len = 0;
        m_present = false;
    }

  private:
    char m_text[kClipboardUtf8Max] = {};
    u32 m_len = 0;
    bool m_present = false;
};

inline constinit ClipboardUtf8 g_clipboard_utf8{};

// One '?' per character outside ASCII, for the kernel apps' copy.
constexpr void ClipboardAsciiFromUtf8(const char* utf8, char* dst, u32 cap)
{
    u32 n = 0;
    for (; *utf8 != '\0' && n + 1 < cap; ++utf8)
    {
        const u8 c = static_cast<u8>(*utf8);
        if ((c & 0xC0u) == 0x80u)
            continue; // continuation byte: its lead already gave the '?'
        dst[n++] = c < 0x80u ? *utf8 : '?';
    }
    dst[n] = '\0';
}

} // namespace duetos::drivers::video

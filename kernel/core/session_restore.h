#pragma once

#include "util/types.h"

/*
 * Session persistence — theme + per-app window positions across
 * logins / reboots. Backing store is `SESSION.CFG` on the FAT32
 * root volume; `SESSION.TMP` is the verified recovery copy used
 * during replacement. Format is plain ASCII `key=value\n` lines so it
 * can be read with `dmesg f` style streaming or hand-edited from
 * recovery.
 *
 * Hooks:
 *   - SessionRestoreApply() runs once at boot, after all apps
 *     are init'd and after FAT32 is probed. Applies the saved
 *     theme + each window's last-known x,y.
 *   - SessionRestoreSave() runs from the logout path (shell
 *     CmdLogout, settings logout button) and from the 1 Hz
 *     ui-ticker (autosave so a panic between logout cycles
 *     doesn't lose state).
 *
 * Format (line-oriented, 8.3-friendly):
 *   theme=DARK
 *   win.0.x=200       ; ThemeRole::Calculator
 *   win.0.y=120
 *   win.0.w=400       ; user-resized (e.g. ImageView zoom path)
 *   win.0.h=300
 *   win.1.x=300       ; ThemeRole::Notes
 *   win.1.y=80
 *   mouse.dblclick=50 ; WindowDoubleClickTicks
 *   mouse.sens=128    ; WindowMouseSensitivity (0..255, identity=128)
 *   kbd.rate=11       ; PS/2 typematic rate idx (0..31)
 *   kbd.delay=1       ; PS/2 typematic delay idx (0..3)
 *   kbd.layout=us     ; us / uk / dvorak / de / fr / colemak / es
 *   sound.cues=1      ; SoundCueIsEnabled (0|1)
 *   display.mode=1920x1080 ; resolution the user confirmed with Keep in
 *                          ; Settings > Display (only emitted once one was
 *                          ; kept); applied after boot when the mode list
 *                          ; offers it and a runtime-modeset backend exists
 *   tz.minutes=-330   ; signed UTC offset in minutes
 *   calc.mem=42       ; calculator M register (only emitted when set)
 *   calc.memset=1     ; matching memset flag
 *   imageview.last=PHOTO.BMP  ; last-loaded image: root name, or a
 *                             ; volume path ("/PICS/A.BMP") when it was
 *                             ; opened from a subdirectory
 *
 * Unknown / malformed lines are skipped silently — the file
 * format is meant to absorb future fields without breaking old
 * boots. Roles / knobs not present in the file keep whatever
 * default state init has assigned them.
 */

namespace duetos::core
{

/// Read SESSION.CFG when present; if the replacement crossed its delete-old
/// boundary and the final name is absent, recover from SESSION.TMP. Apply the
/// selected payload via ThemeSet + WindowMoveTo for every recognised line. A
/// recovered staging file is promoted back to SESSION.CFG after its payload is
/// applied. No-op if FAT32 isn't mounted or neither file exists.
/// Call AFTER every app's
/// initial WindowRegister and AFTER ThemeRegisterWindow has run
/// for each role — otherwise WindowMoveTo silently no-ops on
/// invalid handles. Idempotent — calling twice applies the same
/// state twice. When the payload changes the theme, the new palette is
/// published (ThemeApplyToAll) and one frame is composed, both under
/// CompositorLock: call without that lock.
void SessionRestoreApply();

/// Snapshot the current theme + every registered role-window's
/// bounds and write them to SESSION.CFG through a verified, flushed
/// SESSION.TMP staging copy. A pre-commit failure preserves the old final;
/// a post-delete failure preserves the staging copy for boot recovery.
/// Throttles internally:
/// if the resulting payload matches the last successful save
/// byte-for-byte, the FAT32 write is skipped (so the 1 Hz
/// autosave doesn't beat the FAT mirror). Safe to call when no
/// FAT32 volume is mounted (no-op).
/// While a resolution is on trial (Settings > Display, widget.h
/// DesktopLayoutHoldBegin) a save writes each window where it was before
/// the trial and everything else as it is now, so the save at power-off
/// keeps a setting changed during the trial.
void SessionRestoreSave();

/// Apply the window rectangles SESSION.CFG saved for the kept resolution.
///
/// `win.*` lines are written on the screen the user worked on. With a kept
/// resolution (`display.mode=`) larger than the boot mode, SessionRestoreApply
/// can only place the windows on the boot screen, clamped to it, and the
/// ui-ticker switches to the kept mode afterwards. So while Settings still
/// owes that switch (`SettingsDisplaySavedModeRestorePending`), the
/// rectangles from the file are held: SessionRestoreSave keeps writing them
/// (not the clamped live ones), and this function applies them, size first,
/// as soon as the switch happened or was given up for this boot.
///
/// Called by the ui-ticker every tick, right after
/// `SettingsDisplayRevertTick`, with CompositorLock held and outside a
/// compose pass. One atomic load when nothing is held. Takes no lock and
/// does no I/O.
void SessionRestoreApplyHeldWindows();

/// Boot self-test. Exercises the parser/formatter in memory without changing
/// SESSION.CFG. The FAT32 format self-test separately verifies stage-first
/// replacement failure on its private RAM-backed volume. Skipped if FAT32 is
/// unavailable. Prints PASS / FAIL / SKIP to COM1.
void SessionRestoreSelfTest();

// ---------------------------------------------------------------------
// Freestanding SESSION.CFG parsing & validation primitives.
// Shared verbatim between kernel/core/session_restore.cpp and
// tests/host/test_fs_ext4_ntfs_session_hardening.cpp.
// ---------------------------------------------------------------------

inline constexpr u32 kSessionLineCap = 96u;
inline constexpr u32 kSessionMaxImageNameLen = 63u;
inline constexpr i32 kSessionTzMinutesMin = -12 * 60;
inline constexpr i32 kSessionTzMinutesMax = 14 * 60;

/// Strict unsigned 32-bit decimal parser. Rejects empty strings, non-digits,
/// and ANY 32-bit overflow (including values >= 2^32 whose wrapped product
/// exceeds the previous accumulator, e.g. "5000000000").
[[nodiscard]] inline bool SessionParseU32(const char* s, u32 len, u32* out)
{
    if (s == nullptr || out == nullptr || len == 0u)
    {
        return false;
    }
    u32 v = 0u;
    for (u32 i = 0u; i < len; ++i)
    {
        const char c = s[i];
        if (c < '0' || c > '9')
        {
            return false;
        }
        const u32 digit = static_cast<u32>(c - '0');
        if (v > (0xFFFFFFFFu - digit) / 10u)
        {
            return false;
        }
        v = v * 10u + digit;
    }
    *out = v;
    return true;
}

/// Strict signed 32-bit decimal parser supporting [-2^31, 2^31 - 1].
[[nodiscard]] inline bool SessionParseI32(const char* s, u32 len, i32* out)
{
    if (s == nullptr || out == nullptr || len == 0u)
    {
        return false;
    }
    bool neg = false;
    u32 i = 0u;
    if (s[0] == '-')
    {
        neg = true;
        i = 1u;
    }
    else if (s[0] == '+')
    {
        i = 1u;
    }
    if (i >= len)
    {
        return false;
    }
    u32 mag = 0u;
    if (!SessionParseU32(s + i, len - i, &mag))
    {
        return false;
    }
    if (neg)
    {
        if (mag > 0x80000000u)
        {
            return false;
        }
        *out = (mag == 0x80000000u) ? static_cast<i32>(0x80000000u) : -static_cast<i32>(mag);
    }
    else
    {
        if (mag > 0x7FFFFFFFu)
        {
            return false;
        }
        *out = static_cast<i32>(mag);
    }
    return true;
}

/// Strict signed 64-bit decimal parser supporting [-2^63, 2^63 - 1].
/// Rejects ANY 64-bit multiply/add wraparound (e.g. "50000000000000000000").
[[nodiscard]] inline bool SessionParseI64(const char* s, u32 len, i64* out)
{
    if (s == nullptr || out == nullptr || len == 0u)
    {
        return false;
    }
    bool neg = false;
    u32 i = 0u;
    if (s[0] == '-')
    {
        neg = true;
        i = 1u;
    }
    else if (s[0] == '+')
    {
        i = 1u;
    }
    if (i >= len)
    {
        return false;
    }
    u64 v = 0ull;
    for (u32 j = i; j < len; ++j)
    {
        const char c = s[j];
        if (c < '0' || c > '9')
        {
            return false;
        }
        const u64 digit = static_cast<u64>(c - '0');
        if (v > (0xFFFFFFFFFFFFFFFFULL - digit) / 10ULL)
        {
            return false;
        }
        v = v * 10ULL + digit;
    }
    if (neg)
    {
        if (v > 0x8000000000000000ULL)
        {
            return false;
        }
        *out = (v == 0x8000000000000000ULL) ? static_cast<i64>(0x8000000000000000ULL) : -static_cast<i64>(v);
    }
    else
    {
        if (v > 0x7FFFFFFFFFFFFFFFULL)
        {
            return false;
        }
        *out = static_cast<i64>(v);
    }
    return true;
}

/// Parse the value of `display.mode=` ("1920x1080"): two strict decimal
/// numbers in 1..65535 joined by exactly one lowercase 'x', nothing else.
/// Whether the display can show the mode is the caller's question (the
/// Settings mode list), not this parser's.
[[nodiscard]] inline bool SessionParseDisplayMode(const char* val, u32* out_w, u32* out_h)
{
    if (val == nullptr || out_w == nullptr || out_h == nullptr)
    {
        return false;
    }
    u32 sep = 0u;
    while (val[sep] != '\0' && val[sep] != 'x')
    {
        ++sep;
    }
    if (val[sep] != 'x')
    {
        return false;
    }
    u32 tail = 0u;
    while (val[sep + 1u + tail] != '\0')
    {
        ++tail;
    }
    u32 w = 0u;
    u32 h = 0u;
    if (!SessionParseU32(val, sep, &w) || !SessionParseU32(val + sep + 1u, tail, &h))
    {
        return false;
    }
    if (w == 0u || h == 0u || w > 0xFFFFu || h > 0xFFFFu)
    {
        return false;
    }
    *out_w = w;
    *out_h = h;
    return true;
}

/// Parse a `win.<role>.<axis>` key (axis in {'x','y','w','h'}) with strict
/// overflow checking on `<role>` and upper bound `role_count`.
[[nodiscard]] inline bool SessionParseWinRoleKey(const char* key, u32 role_count, u32* out_role, char* out_axis)
{
    if (key == nullptr || out_role == nullptr || out_axis == nullptr)
    {
        return false;
    }
    if (key[0] != 'w' || key[1] != 'i' || key[2] != 'n' || key[3] != '.')
    {
        return false;
    }
    const char* p = key + 4;
    u32 digits = 0u;
    while (p[digits] >= '0' && p[digits] <= '9')
    {
        ++digits;
    }
    if (digits == 0u || p[digits] != '.')
    {
        return false;
    }
    u32 role = 0u;
    if (!SessionParseU32(p, digits, &role) || role >= role_count)
    {
        return false;
    }
    const char axis = p[digits + 1u];
    if ((axis != 'x' && axis != 'y' && axis != 'w' && axis != 'h') || p[digits + 2u] != '\0')
    {
        return false;
    }
    *out_role = role;
    *out_axis = axis;
    return true;
}

/// One window's rectangle as SESSION.CFG gave it, held back while the kept
/// resolution is not live yet (see SessionRestoreApplyHeldWindows). An axis
/// the file did not carry is not held. Plain data; zero means nothing held.
struct SessionHeldWinRect
{
    u32 x = 0u;
    u32 y = 0u;
    u32 w = 0u;
    u32 h = 0u;
    u8 have = 0u; // kSessionHeld* bits
};

inline constexpr u8 kSessionHeldX = 1u;
inline constexpr u8 kSessionHeldY = 2u;
inline constexpr u8 kSessionHeldW = 4u;
inline constexpr u8 kSessionHeldH = 8u;

/// Remember `value` for `axis` ('x', 'y', 'w' or 'h'; anything else is
/// ignored). A later line for the same axis replaces the earlier one, as it
/// does when the lines are applied directly.
constexpr void SessionHeldWinRecord(SessionHeldWinRect& r, char axis, u32 value)
{
    switch (axis)
    {
    case 'x':
        r.x = value;
        r.have |= kSessionHeldX;
        break;
    case 'y':
        r.y = value;
        r.have |= kSessionHeldY;
        break;
    case 'w':
        r.w = value;
        r.have |= kSessionHeldW;
        break;
    case 'h':
        r.h = value;
        r.have |= kSessionHeldH;
        break;
    default:
        break;
    }
}

/// Replace the live values of the held axes with the held ones: what a save
/// must write for this window while its rectangle is held.
constexpr void SessionHeldWinOverlay(const SessionHeldWinRect& r, u32* x, u32* y, u32* w, u32* h)
{
    if ((r.have & kSessionHeldX) != 0u && x != nullptr)
    {
        *x = r.x;
    }
    if ((r.have & kSessionHeldY) != 0u && y != nullptr)
    {
        *y = r.y;
    }
    if ((r.have & kSessionHeldW) != 0u && w != nullptr)
    {
        *w = r.w;
    }
    if ((r.have & kSessionHeldH) != 0u && h != nullptr)
    {
        *h = r.h;
    }
}

/// Validate a bare filename persisted in `imageview.last=`: printable ASCII
/// basename only — rejects empty, overlong, path separators, drive colons,
/// dot/dotdot traversal, and control characters.
[[nodiscard]] inline bool SessionImageNameValid(const char* name)
{
    if (name == nullptr || name[0] == '\0')
    {
        return false;
    }
    u32 len = 0u;
    while (name[len] != '\0')
    {
        const u8 c = static_cast<u8>(name[len]);
        if (len >= kSessionMaxImageNameLen || c < 0x20u || c >= 0x7Fu || c == '/' || c == '\\' || c == ':')
        {
            return false;
        }
        ++len;
    }
    if ((len == 1u && name[0] == '.') || (len == 2u && name[0] == '.' && name[1] == '.'))
    {
        return false;
    }
    return true;
}

/// Validate a volume path persisted in `imageview.last=` for an image that was
/// opened from a subdirectory (ImageViewCurrentName returns "/PICS/A.BMP"):
/// leading '/', shorter than kSessionMaxImageNameLen, every segment non-empty,
/// not "." / "..", printable ASCII without '\\' or ':'.
[[nodiscard]] inline bool SessionImagePathValid(const char* path)
{
    if (path == nullptr || path[0] != '/')
    {
        return false;
    }
    u32 seg_len = 0u;
    bool seg_dots_only = true;
    for (u32 i = 1u;; ++i)
    {
        if (i >= kSessionMaxImageNameLen)
        {
            return false;
        }
        const char c = path[i];
        if (c == '\0' || c == '/')
        {
            if (seg_len == 0u || (seg_dots_only && seg_len <= 2u))
            {
                return false;
            }
            if (c == '\0')
            {
                return true;
            }
            seg_len = 0u;
            seg_dots_only = true;
            continue;
        }
        const u8 uc = static_cast<u8>(c);
        if (uc < 0x20u || uc >= 0x7Fu || c == '\\' || c == ':')
        {
            return false;
        }
        if (c != '.')
        {
            seg_dots_only = false;
        }
        ++seg_len;
    }
}

/// Split a SESSION.CFG payload into `key=value` pairs and invoke `on_pair(key, val)`.
/// Overlong lines (>= kSessionLineCap bytes) and lines containing embedded NUL
/// or non-printable control characters are discarded completely rather than
/// silently truncated to a prefix.
template <typename Callback> inline void SessionForEachLine(const char* buf, u64 len, Callback&& on_pair)
{
    if (buf == nullptr || len == 0u)
    {
        return;
    }
    char line[kSessionLineCap];
    u64 lpos = 0u;
    bool line_invalid = false;
    for (u64 i = 0u; i <= len; ++i)
    {
        const char c = (i < len) ? buf[i] : '\n';
        if (c == '\n' || c == '\r')
        {
            if (lpos > 0u && !line_invalid)
            {
                line[lpos] = '\0';
                u64 eq = 0u;
                while (eq < lpos && line[eq] != '=')
                {
                    ++eq;
                }
                if (eq > 0u && eq < lpos)
                {
                    line[eq] = '\0';
                    on_pair(line, line + eq + 1u);
                }
            }
            lpos = 0u;
            line_invalid = false;
            continue;
        }
        const u8 byte = static_cast<u8>(c);
        if (byte < 0x20u || byte >= 0x7Fu)
        {
            line_invalid = true;
            continue;
        }
        if (lpos + 1u < sizeof(line))
        {
            line[lpos++] = c;
        }
        else
        {
            line_invalid = true;
        }
    }
}

} // namespace duetos::core

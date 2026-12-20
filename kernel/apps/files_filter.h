#pragma once

#include "util/types.h"
#include "util/wrap_arith.h"

/*
 * Pure freestanding search, incremental-filter, status-formatting, and
 * smooth mouse-wheel scroll math shared by DuetOS desktop daily-driver
 * apps (Files, Notes, Terminal, Task Manager, System Monitor) and
 * directly exercised by ASan+UBSan host unit tests.
 *
 * Zero heap allocation, zero standard-library headers, bounds-checked.
 */

namespace duetos::apps::ux
{

inline constexpr duetos::u32 kSmoothWheelRowsPerNotch = 3U;

inline constexpr char ToUpperAscii(char c)
{
    return (c >= 'a' && c <= 'z') ? static_cast<char>(c - ('a' - 'A')) : c;
}

inline constexpr bool IsPrintableAscii(char c)
{
    const duetos::u8 uc = static_cast<duetos::u8>(c);
    return uc >= 0x20U && uc <= 0x7EU;
}

inline duetos::u32 StrLenBounded(const char* s, duetos::u32 max_len)
{
    if (s == nullptr)
        return 0;
    duetos::u32 n = 0;
    while (n < max_len && s[n] != '\0')
        ++n;
    return n;
}

inline void AppendLiteral(char* dst, duetos::u32 cap, duetos::u32* offset, const char* s)
{
    if (dst == nullptr || offset == nullptr || s == nullptr || cap == 0)
        return;
    for (duetos::u32 i = 0; s[i] != '\0' && *offset + 1 < cap; ++i)
        dst[(*offset)++] = s[i];
    if (*offset < cap)
        dst[*offset] = '\0';
}

inline void AppendU32Dec(char* dst, duetos::u32 cap, duetos::u32* offset, duetos::u32 v)
{
    if (dst == nullptr || offset == nullptr || cap == 0)
        return;
    char tmp[16];
    duetos::u32 n = 0;
    if (v == 0)
    {
        tmp[n++] = '0';
    }
    else
    {
        while (v > 0 && n < sizeof(tmp))
        {
            tmp[n++] = static_cast<char>('0' + (v % 10U));
            v /= 10U;
        }
    }
    while (n > 0 && *offset + 1 < cap)
        dst[(*offset)++] = tmp[--n];
    if (*offset < cap)
        dst[*offset] = '\0';
}

/// Case-insensitive substring match. Empty/nullptr needle matches
/// everything (identity filter). nullptr haystack never matches a
/// non-empty needle.
inline bool ContainsCi(const char* haystack, const char* needle)
{
    if (needle == nullptr || needle[0] == '\0')
        return true;
    if (haystack == nullptr)
        return false;
    for (duetos::u32 i = 0; haystack[i] != '\0'; ++i)
    {
        duetos::u32 j = 0;
        while (needle[j] != '\0' && haystack[i + j] != '\0' && ToUpperAscii(haystack[i + j]) == ToUpperAscii(needle[j]))
        {
            ++j;
        }
        if (needle[j] == '\0')
            return true;
    }
    return false;
}

/// Fixed-capacity incremental query buffer used by Files, Task Manager,
/// and inline Find bars.
template <duetos::u32 Cap> struct QueryBuffer
{
    static_assert(Cap >= 2U, "QueryBuffer needs at least NUL + 1 char");
    char buf[Cap];
    duetos::u32 len;
    bool active;
    bool focused;

    void Clear()
    {
        len = 0;
        buf[0] = '\0';
        active = false;
        focused = false;
    }

    bool Append(char c)
    {
        if (!IsPrintableAscii(c))
            return false;
        if (len + 1U >= Cap)
            return false;
        buf[len++] = c;
        buf[len] = '\0';
        active = true;
        return true;
    }

    bool Backspace()
    {
        if (len == 0)
            return false;
        --len;
        buf[len] = '\0';
        return true;
    }

    void Set(const char* s)
    {
        len = 0;
        if (s != nullptr)
        {
            while (len + 1U < Cap && s[len] != '\0')
            {
                buf[len] = s[len];
                ++len;
            }
        }
        buf[len] = '\0';
        active = (len > 0);
    }
};

/// Clamp a list selection index into [0, count - 1], returning 0 when empty.
inline constexpr duetos::u32 ClampSelection(duetos::u32 sel, duetos::u32 count)
{
    if (count == 0)
        return 0;
    return (sel >= count) ? (count - 1U) : sel;
}

/// Unsigned magnitude of a signed wheel delta without signed overflow
/// when `dz == INT32_MIN`.
inline duetos::u32 AbsWheelNotches(duetos::i32 dz)
{
    return (dz >= 0) ? static_cast<duetos::u32>(dz) : duetos::util::NegatedMagnitude32(dz);
}

/// Smooth wheel navigation for list-selection apps (Files, Taskman).
/// `dz > 0` (wheel up) moves toward row 0; `dz < 0` (wheel down) moves
/// toward `count - 1`. `rows_per_notch` scales each detent (e.g. 3 for
/// normal scroll, 1 for Shift+wheel fine step).
inline duetos::u32 WheelStepSelection(duetos::u32 current, duetos::u32 count, duetos::i32 dz,
                                      duetos::u32 rows_per_notch = kSmoothWheelRowsPerNotch)
{
    if (count == 0 || dz == 0 || rows_per_notch == 0)
        return ClampSelection(current, count);
    const duetos::u32 cur = ClampSelection(current, count);
    const duetos::u32 notches = AbsWheelNotches(dz);
    const duetos::u64 delta = static_cast<duetos::u64>(notches) * rows_per_notch;
    if (dz > 0)
        return (delta >= cur) ? 0U : static_cast<duetos::u32>(cur - delta);
    const duetos::u32 last = count - 1U;
    const duetos::u64 next = static_cast<duetos::u64>(cur) + delta;
    return (next > last) ? last : static_cast<duetos::u32>(next);
}

/// Smooth wheel viewport scrolling where `view_top == 0` is top of
/// buffer and `max_top` is `total_rows > visible_rows ? total_rows - visible_rows : 0`.
/// `dz > 0` scrolls up toward 0; `dz < 0` scrolls down toward `max_top`.
inline duetos::u32 WheelStepViewTop(duetos::u32 view_top, duetos::u32 total_rows, duetos::u32 visible_rows,
                                    duetos::i32 dz, duetos::u32 rows_per_notch = kSmoothWheelRowsPerNotch)
{
    if (total_rows <= visible_rows)
        return 0;
    const duetos::u32 max_top = total_rows - visible_rows;
    duetos::u32 cur = (view_top > max_top) ? max_top : view_top;
    if (dz == 0 || rows_per_notch == 0)
        return cur;
    const duetos::u32 notches = AbsWheelNotches(dz);
    const duetos::u64 delta = static_cast<duetos::u64>(notches) * rows_per_notch;
    if (dz > 0)
        return (delta >= cur) ? 0U : static_cast<duetos::u32>(cur - delta);
    const duetos::u64 next = static_cast<duetos::u64>(cur) + delta;
    return (next > max_top) ? max_top : static_cast<duetos::u32>(next);
}

/// Smooth wheel offset where `offset == 0` is live bottom (Terminal
/// scrollback, Sysmon history ring): `dz > 0` increases offset toward
/// `max_offset`, `dz < 0` decreases toward 0.
inline duetos::u32 WheelStepBackOffset(duetos::u32 offset, duetos::u32 max_offset, duetos::i32 dz,
                                       duetos::u32 rows_per_notch = kSmoothWheelRowsPerNotch)
{
    duetos::u32 cur = (offset > max_offset) ? max_offset : offset;
    if (dz == 0 || rows_per_notch == 0)
        return cur;
    const duetos::u32 notches = AbsWheelNotches(dz);
    const duetos::u64 delta = static_cast<duetos::u64>(notches) * rows_per_notch;
    if (dz > 0)
    {
        const duetos::u64 next = static_cast<duetos::u64>(cur) + delta;
        return (next > max_offset) ? max_offset : static_cast<duetos::u32>(next);
    }
    return (delta >= cur) ? 0U : static_cast<duetos::u32>(cur - delta);
}

/// Find the first case-insensitive occurrence of `query[0..qlen)` in
/// `buf[from..len)`. Returns `static_cast<duetos::u32>(-1)` if absent.
inline duetos::u32 FindForwardCi(const char* buf, duetos::u32 len, duetos::u32 from, const char* query,
                                 duetos::u32 qlen)
{
    if (buf == nullptr || query == nullptr || qlen == 0 || len == 0 || qlen > len || from > len - qlen)
        return static_cast<duetos::u32>(-1);
    const duetos::u32 limit = len - qlen;
    for (duetos::u32 i = from; i <= limit; ++i)
    {
        bool match = true;
        for (duetos::u32 j = 0; j < qlen; ++j)
        {
            if (ToUpperAscii(buf[i + j]) != ToUpperAscii(query[j]))
            {
                match = false;
                break;
            }
        }
        if (match)
            return i;
    }
    return static_cast<duetos::u32>(-1);
}

/// Compute non-overlapping match count and 1-based ordinal of the match
/// starting at `active_head` (pass `static_cast<duetos::u32>(-1)` if none).
inline bool ComputeFindStats(const char* buf, duetos::u32 len, const char* query, duetos::u32 qlen,
                             duetos::u32 active_head, duetos::u32* total_out, duetos::u32* current_out)
{
    if (total_out != nullptr)
        *total_out = 0;
    if (current_out != nullptr)
        *current_out = 0;
    if (buf == nullptr || query == nullptr || qlen == 0 || len == 0 || qlen > len)
        return false;
    duetos::u32 total = 0;
    duetos::u32 current = 0;
    const duetos::u32 limit = len - qlen;
    for (duetos::u32 i = 0; i <= limit; ++i)
    {
        bool match = true;
        for (duetos::u32 j = 0; j < qlen; ++j)
        {
            if (ToUpperAscii(buf[i + j]) != ToUpperAscii(query[j]))
            {
                match = false;
                break;
            }
        }
        if (match)
        {
            ++total;
            if (i == active_head)
                current = total;
            i += qlen - 1U;
        }
    }
    if (total_out != nullptr)
        *total_out = total;
    if (current_out != nullptr)
        *current_out = current;
    return total > 0;
}

/// Format Notes status bar: "<file>[*]  Ln X, Col Y | N chars"
inline void FormatNotesStatus(char* dst, duetos::u32 cap, const char* filename, bool dirty, duetos::u32 line,
                              duetos::u32 col, duetos::u32 chars)
{
    if (dst == nullptr || cap == 0)
        return;
    dst[0] = '\0';
    duetos::u32 o = 0;
    if (filename != nullptr && filename[0] != '\0')
    {
        AppendLiteral(dst, cap, &o, filename);
        if (dirty)
            AppendLiteral(dst, cap, &o, "*");
        AppendLiteral(dst, cap, &o, "  ");
    }
    AppendLiteral(dst, cap, &o, "Ln ");
    AppendU32Dec(dst, cap, &o, line);
    AppendLiteral(dst, cap, &o, ", Col ");
    AppendU32Dec(dst, cap, &o, col);
    AppendLiteral(dst, cap, &o, " | ");
    AppendU32Dec(dst, cap, &o, chars);
    AppendLiteral(dst, cap, &o, (chars == 1U) ? " char" : " chars");
}

inline constexpr duetos::u32 kFilesNameMaxLen = 63U;

enum class RenameRejectReason : duetos::u8
{
    Ok = 0,
    Empty = 1,
    DotOrDotDot = 2,
    PathSeparator = 3,
    ControlChar = 4,
    InvalidChar = 5,
    LeadingOrTrailingDotSpace = 6,
    TooLong = 7,
    SameName = 8,
    Collision = 9,
    ReadOnlyFs = 10,
    IsDirectory = 11,
    CanaryBlocked = 12,
    PersistenceBlocked = 13,
    PathOverflow = 14,
};

inline const char* RenameRejectMessage(RenameRejectReason r)
{
    switch (r)
    {
    case RenameRejectReason::Ok:
        return "ok";
    case RenameRejectReason::Empty:
        return "rename: name cannot be empty";
    case RenameRejectReason::DotOrDotDot:
        return "rename: '.' and '..' are reserved";
    case RenameRejectReason::PathSeparator:
        return "rename: path separators not allowed";
    case RenameRejectReason::ControlChar:
        return "rename: control or non-ASCII chars not allowed";
    case RenameRejectReason::InvalidChar:
        return "rename: invalid filename character";
    case RenameRejectReason::LeadingOrTrailingDotSpace:
        return "rename: invalid leading/trailing dot or space";
    case RenameRejectReason::TooLong:
        return "rename: filename too long";
    case RenameRejectReason::SameName:
        return "rename: name unchanged";
    case RenameRejectReason::Collision:
        return "rename: target already exists";
    case RenameRejectReason::ReadOnlyFs:
        return "rename: filesystem is read-only";
    case RenameRejectReason::IsDirectory:
        return "rename: directory rename not supported";
    case RenameRejectReason::CanaryBlocked:
        return "rename: blocked (canary/suspicious target)";
    case RenameRejectReason::PersistenceBlocked:
        return "rename: blocked (protected persistence path)";
    case RenameRejectReason::PathOverflow:
        return "rename: path exceeds buffer limit";
    default:
        return "rename failed";
    }
}

/// Case-insensitive bounded ASCII string equality.
inline bool StrEqCi(const char* a, const char* b, duetos::u32 max_len = 4096U)
{
    if (a == nullptr || b == nullptr)
        return false;
    duetos::u32 i = 0;
    while (i < max_len && a[i] != '\0' && b[i] != '\0')
    {
        if (ToUpperAscii(a[i]) != ToUpperAscii(b[i]))
            return false;
        ++i;
    }
    if (i >= max_len)
        return false;
    return a[i] == '\0' && b[i] == '\0';
}

/// Strict single-component filename validator shared by Files rename
/// and ASan+UBSan host tests. Rejects empty/whitespace-only, `.`, `..`,
/// `/` or `\`, control / non-ASCII bytes, FAT/Win32-illegal punctuation
/// (`"*:<>?|`), leading/trailing whitespace or trailing `.`, and length
/// overflow past `max_len`.
inline RenameRejectReason ValidateNewFilename(const char* name, duetos::u32 max_len = kFilesNameMaxLen)
{
    if (name == nullptr || name[0] == '\0')
        return RenameRejectReason::Empty;
    if (max_len == 0)
        return RenameRejectReason::TooLong;

    duetos::u32 len = 0;
    bool all_spaces = true;
    while (name[len] != '\0')
    {
        const char ch = name[len];
        const duetos::u8 uc = static_cast<duetos::u8>(ch);
        if (uc < 0x20U || uc >= 0x7FU)
            return RenameRejectReason::ControlChar;
        if (ch == '/' || ch == '\\')
            return RenameRejectReason::PathSeparator;
        if (ch == '"' || ch == '*' || ch == ':' || ch == '<' || ch == '>' || ch == '?' || ch == '|')
            return RenameRejectReason::InvalidChar;
        if (ch != ' ')
            all_spaces = false;
        ++len;
        if (len > max_len)
            return RenameRejectReason::TooLong;
    }

    if (all_spaces)
        return RenameRejectReason::Empty;
    if ((len == 1U && name[0] == '.') || (len == 2U && name[0] == '.' && name[1] == '.'))
        return RenameRejectReason::DotOrDotDot;
    if (name[0] == ' ' || name[len - 1U] == ' ' || name[len - 1U] == '.')
        return RenameRejectReason::LeadingOrTrailingDotSpace;
    return RenameRejectReason::Ok;
}

/// Full policy + syntactic + collision validator for a Files rename request.
inline RenameRejectReason ValidateRenameRequest(const char* old_name, const char* new_name, const char* const* siblings,
                                                duetos::u32 sibling_count, bool read_only_fs, bool is_dir,
                                                bool canary_blocked, bool persistence_blocked,
                                                bool dst_exists_on_disk = false, duetos::u32 max_len = kFilesNameMaxLen)
{
    if (read_only_fs)
        return RenameRejectReason::ReadOnlyFs;
    if (is_dir)
        return RenameRejectReason::IsDirectory;
    if (canary_blocked)
        return RenameRejectReason::CanaryBlocked;
    if (persistence_blocked)
        return RenameRejectReason::PersistenceBlocked;

    const RenameRejectReason syn = ValidateNewFilename(new_name, max_len);
    if (syn != RenameRejectReason::Ok)
        return syn;

    if (old_name != nullptr && StrEqCi(old_name, new_name))
        return RenameRejectReason::SameName;

    if (siblings != nullptr)
    {
        for (duetos::u32 i = 0; i < sibling_count; ++i)
        {
            const char* sib = siblings[i];
            if (sib == nullptr || sib[0] == '\0')
                continue;
            if (old_name != nullptr && StrEqCi(sib, old_name))
                continue;
            if (StrEqCi(sib, new_name))
                return RenameRejectReason::Collision;
        }
    }
    if (dst_exists_on_disk)
        return RenameRejectReason::Collision;
    return RenameRejectReason::Ok;
}

/// Build an absolute volume-relative path `"/dir0/dir1/.../filename"` into
/// `out[0..out_cap-1]`. Fails closed (returns false and clears `out[0]`)
/// on invalid args or buffer overflow.
inline bool BuildScopedChildPath(const char* const* dir_parts, duetos::u32 dir_depth, const char* filename, char* out,
                                 duetos::u32 out_cap)
{
    if (out == nullptr || out_cap < 2U)
        return false;
    out[0] = '\0';
    if (filename == nullptr || filename[0] == '\0')
        return false;
    if (dir_depth > 0 && dir_parts == nullptr)
        return false;

    duetos::u32 pos = 0;
    out[pos++] = '/';
    for (duetos::u32 d = 0; d < dir_depth; ++d)
    {
        const char* seg = dir_parts[d];
        if (seg == nullptr || seg[0] == '\0')
        {
            out[0] = '\0';
            return false;
        }
        for (duetos::u32 i = 0; seg[i] != '\0'; ++i)
        {
            if (pos + 2U >= out_cap)
            {
                out[0] = '\0';
                return false;
            }
            out[pos++] = seg[i];
        }
        if (pos + 1U >= out_cap)
        {
            out[0] = '\0';
            return false;
        }
        out[pos++] = '/';
    }

    for (duetos::u32 i = 0; filename[i] != '\0'; ++i)
    {
        if (pos + 1U >= out_cap)
        {
            out[0] = '\0';
            return false;
        }
        out[pos++] = filename[i];
    }
    out[pos] = '\0';
    return true;
}

inline constexpr duetos::u32 kCrumbMaxSegments = 10U;

struct CrumbSegment
{
    duetos::u32 start;
    duetos::u32 len;
    duetos::u32 target_depth;
    duetos::u32 x0;
    duetos::u32 x1;
    bool clickable;
};

/// Parse a Files breadcrumb path (e.g. `"DISK:/SUB1/SUB2/"` or `"RAM:/etc/"`)
/// into ordered directory segments. Segment 0 is the root (`"DISK:/"`),
/// each subsequent segment is a child directory name, and parent segments
/// (`i + 1 < count`) are marked `clickable`.
inline duetos::u32 ParseCrumbSegments(const char* path, CrumbSegment* out_segs, duetos::u32 cap)
{
    if (path == nullptr || path[0] == '\0' || out_segs == nullptr || cap == 0)
        return 0;

    duetos::u32 pos = 0;
    while (path[pos] != '\0' && !(path[pos] == ':' && path[pos + 1U] == '/'))
        ++pos;
    if (path[pos] != ':')
        return 0;

    duetos::u32 count = 0;
    const duetos::u32 root_end = pos + 2U; // include ":/"
    out_segs[count++] = CrumbSegment{0U, root_end, 0U, 0U, 0U, false};

    duetos::u32 cur = root_end;
    duetos::u32 depth = 1U;
    while (path[cur] != '\0' && count < cap)
    {
        while (path[cur] == '/')
            ++cur;
        if (path[cur] == '\0')
            break;
        const duetos::u32 start = cur;
        while (path[cur] != '\0' && path[cur] != '/')
            ++cur;
        const duetos::u32 len = cur - start;
        if (len > 0)
            out_segs[count++] = CrumbSegment{start, len, depth++, 0U, 0U, false};
    }

    for (duetos::u32 i = 0; i + 1U < count; ++i)
        out_segs[i].clickable = true;
    return count;
}

/// Hit-test a horizontal pixel coordinate `x` against laid-out breadcrumb
/// segments. Returns the segment index if `x` falls on a clickable parent
/// segment (`seg.x0 <= x && x < seg.x1 && seg.clickable`), or `-1`.
inline duetos::i32 HitTestCrumbSegments(const CrumbSegment* segs, duetos::u32 count, duetos::u32 x)
{
    if (segs == nullptr)
        return -1;
    for (duetos::u32 i = 0; i < count; ++i)
    {
        if (segs[i].clickable && x >= segs[i].x0 && x < segs[i].x1)
            return static_cast<duetos::i32>(i);
    }
    return -1;
}

} // namespace duetos::apps::ux

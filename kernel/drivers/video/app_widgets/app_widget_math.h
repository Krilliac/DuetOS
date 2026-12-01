#pragma once

#include "util/types.h"

/*
 * Freestanding pure-math helpers for `AppScrollbar` and `AppInput`
 * (`kernel/drivers/video/app_widgets/`).
 *
 * Shared by the kernel widget implementations and host unit tests
 * (`tests/host/test_app_widget_math.cpp`).
 */

namespace duetos::drivers::video::app_widgets
{

inline constexpr u32 kAppScrollbarMinThumbExtent = 8u;

// Keycodes matching `drivers/input/ps2kbd.h` for cursor navigation in AppInput.
inline constexpr u16 kAppInputKeyBackspace = 0x08u;
inline constexpr u16 kAppInputKeyDelete = 0x7Fu;
inline constexpr u16 kAppInputKeyArrowLeft = 0x102u;
inline constexpr u16 kAppInputKeyArrowRight = 0x103u;
inline constexpr u16 kAppInputKeyHome = 0x104u;
inline constexpr u16 kAppInputKeyEnd = 0x105u;

struct AppScrollbarMetrics
{
    bool thumb_visible;
    u32 thumb_extent;
    u32 thumb_offset;
    u32 max_scroll_offset;
};

/// Compute clamped thumb extent, thumb offset, and maximum scroll offset
/// for a scrollbar track of length `track_extent`.
///
/// Guarantees:
/// - When `track_extent == 0`, `content_size == 0`, or `content_size <= viewport_size`,
///   `thumb_visible` is false and `max_scroll_offset` is 0.
/// - When `thumb_visible` is true, `thumb_extent` is at least
///   `min(kAppScrollbarMinThumbExtent, track_extent)` (never 0 px) and
///   `thumb_offset + thumb_extent <= track_extent` (never overflows track bounds).
constexpr AppScrollbarMetrics ComputeAppScrollbarMetrics(u32 track_extent, u32 content_size, u32 viewport_size,
                                                         u32 scroll_offset)
{
    if (track_extent == 0 || content_size == 0 || content_size <= viewport_size)
    {
        return {false, 0u, 0u, 0u};
    }

    const u32 max_scroll = content_size - viewport_size;
    const u64 raw_thumb = (static_cast<u64>(viewport_size) * static_cast<u64>(track_extent)) / content_size;
    const u32 min_thumb = (track_extent < kAppScrollbarMinThumbExtent) ? track_extent : kAppScrollbarMinThumbExtent;
    u32 thumb_extent = static_cast<u32>(raw_thumb);
    if (thumb_extent < min_thumb)
    {
        thumb_extent = min_thumb;
    }
    if (thumb_extent > track_extent)
    {
        thumb_extent = track_extent;
    }

    const u32 max_travel = track_extent - thumb_extent;
    const u32 clamped_scroll = (scroll_offset > max_scroll) ? max_scroll : scroll_offset;
    u32 thumb_offset = 0;
    if (max_scroll > 0 && max_travel > 0)
    {
        const u64 raw_off = (static_cast<u64>(clamped_scroll) * static_cast<u64>(max_travel)) / max_scroll;
        thumb_offset = (raw_off > max_travel) ? max_travel : static_cast<u32>(raw_off);
    }

    return {true, thumb_extent, thumb_offset, max_scroll};
}

/// Convert a relative click position `click_pos` (`0..track_extent`) inside
/// a scrollbar track into a clamped scroll offset in `[0, max_scroll_offset]`.
constexpr u32 ComputeAppScrollbarClickOffset(u32 click_pos, u32 track_extent, u32 content_size, u32 viewport_size)
{
    if (track_extent == 0 || content_size == 0 || content_size <= viewport_size)
    {
        return 0u;
    }
    const u32 max_scroll = content_size - viewport_size;
    const u32 clamped_click = (click_pos > track_extent) ? track_extent : click_pos;
    const u64 raw = (static_cast<u64>(clamped_click) * static_cast<u64>(content_size)) / track_extent;
    return (raw > max_scroll) ? max_scroll : static_cast<u32>(raw);
}

/// Process a `KeyDown` event on an `AppInput` buffer (`buf[0..buf_cap)`).
/// Returns true if the key was consumed by the input widget; writes
/// `*out_changed = true` iff the buffer contents were modified.
constexpr bool AppInputStepKey(char* buf, u32 buf_cap, u32* buf_len, u32* caret, u16 keycode, bool* out_changed)
{
    if (out_changed != nullptr)
    {
        *out_changed = false;
    }
    if (buf == nullptr || buf_cap == 0 || buf_len == nullptr || caret == nullptr)
    {
        return false;
    }

    if (*buf_len >= buf_cap)
    {
        *buf_len = buf_cap - 1u;
    }
    if (*caret > *buf_len)
    {
        *caret = *buf_len;
    }

    if (keycode == kAppInputKeyArrowLeft)
    {
        if (*caret > 0)
        {
            --(*caret);
        }
        return true;
    }
    if (keycode == kAppInputKeyArrowRight)
    {
        if (*caret < *buf_len)
        {
            ++(*caret);
        }
        return true;
    }
    if (keycode == kAppInputKeyHome)
    {
        *caret = 0;
        return true;
    }
    if (keycode == kAppInputKeyEnd)
    {
        *caret = *buf_len;
        return true;
    }

    if (keycode == kAppInputKeyBackspace)
    {
        if (*caret > 0 && *buf_len > 0)
        {
            const u32 del_idx = *caret - 1u;
            for (u32 i = del_idx; i + 1u < *buf_len; ++i)
            {
                buf[i] = buf[i + 1u];
            }
            --(*buf_len);
            --(*caret);
            buf[*buf_len] = '\0';
            if (out_changed != nullptr)
            {
                *out_changed = true;
            }
        }
        return true;
    }

    if (keycode == kAppInputKeyDelete)
    {
        if (*caret < *buf_len)
        {
            for (u32 i = *caret; i + 1u < *buf_len; ++i)
            {
                buf[i] = buf[i + 1u];
            }
            --(*buf_len);
            buf[*buf_len] = '\0';
            if (out_changed != nullptr)
            {
                *out_changed = true;
            }
        }
        return true;
    }

    if (keycode >= 0x20u && keycode < 0x7Fu)
    {
        if (*buf_len + 1u < buf_cap)
        {
            for (u32 i = *buf_len; i > *caret; --i)
            {
                buf[i] = buf[i - 1u];
            }
            buf[*caret] = static_cast<char>(keycode);
            ++(*buf_len);
            ++(*caret);
            buf[*buf_len] = '\0';
            if (out_changed != nullptr)
            {
                *out_changed = true;
            }
        }
        return true;
    }

    return false;
}

} // namespace duetos::drivers::video::app_widgets

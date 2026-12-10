/*
 * userland/libs/user32/user32_scroll_core.h
 *
 * Pure scrollbar thumb-geometry math for user32.dll, pinned by the
 * hosted test tests/host/test_user32_child_scroll_dlg.cpp.
 *
 * user32 child windows are userland-only handles (they never resolve to
 * a compositor window), so the kernel controls dispatcher rejects them.
 * Their scroll state lives in user32's local record and the thumb
 * geometry is computed here. The math mirrors the kernel's
 * ComputeScrollThumb (kernel/subsystems/win32/win32_controls.cpp) so a
 * child scrollbar and a top-level one report the same geometry for the
 * same SCROLLINFO.
 *
 * Ownership / threading: every function is reentrant and touches only
 * its arguments. Nothing allocates. No UB: all intermediate products
 * are done in 64 bits and the overflow-prone multiply is split.
 */
#pragma once

struct user32_scroll_geom
{
    int thumb_offset;   /* px from the track origin along the scroll axis */
    int thumb_size;     /* px along the scroll axis */
    int track_travel;   /* track_len - thumb_size */
    int max_scroll_pos; /* largest reachable nPos: nMax - max(nPage - 1, 0) */
    int clamped_pos;    /* nPos clamped into [nMin, max_scroll_pos] */
    int enabled;        /* 0 when the range is empty or the page covers it */
};

static inline long long user32_scroll_clamp64(long long v, long long lo, long long hi)
{
    if (v < lo)
        return lo;
    if (v > hi)
        return hi;
    return v;
}

/* Compute thumb geometry for a track `track_len` px long. A disabled
 * result (enabled == 0) reports a full-track thumb with the position
 * pinned at min_pos, exactly as the kernel does. */
static inline void user32_scroll_thumb_compute(int min_pos, int max_pos, unsigned int page_size, int pos, int track_len,
                                               int min_thumb_px, struct user32_scroll_geom* out)
{
    out->thumb_offset = 0;
    out->thumb_size = 0;
    out->track_travel = 0;
    out->max_scroll_pos = min_pos;
    out->clamped_pos = min_pos;
    out->enabled = 0;
    if (track_len <= 0)
        return;

    const long long span = (long long)max_pos - (long long)min_pos + 1;
    const long long page = (long long)page_size;
    const long long max_scroll = (page > 0) ? ((long long)max_pos - page + 1) : (long long)max_pos;
    const long long scrollable = max_scroll - (long long)min_pos;
    if (max_pos <= min_pos || (page > 0 && page >= span) || scrollable <= 0)
    {
        out->thumb_size = track_len;
        return;
    }

    const long long eff_min_thumb =
        user32_scroll_clamp64((min_thumb_px > 0) ? (long long)min_thumb_px : 1, 1, track_len);
    const long long numer_page = (page > 0) ? page : 1;
    const long long thumb_sz =
        user32_scroll_clamp64(((long long)track_len * numer_page) / span, eff_min_thumb, track_len);
    const long long travel = (long long)track_len - thumb_sz;
    const long long clamped = user32_scroll_clamp64((long long)pos, (long long)min_pos, max_scroll);
    long long offset = 0;
    if (travel > 0)
    {
        const long long delta = clamped - (long long)min_pos;
        if (delta <= (0x7FFFFFFFFFFFFFFFLL - (scrollable / 2)) / travel)
        {
            offset = (delta * travel + (scrollable / 2)) / scrollable;
        }
        else
        {
            const long long q = delta / scrollable;
            const long long r = delta % scrollable;
            offset = q * travel + (r * travel + (scrollable / 2)) / scrollable;
        }
        offset = user32_scroll_clamp64(offset, 0, travel);
    }

    out->enabled = 1;
    out->max_scroll_pos = (int)max_scroll;
    out->clamped_pos = (int)clamped;
    out->thumb_size = (int)thumb_sz;
    out->thumb_offset = (int)offset;
    out->track_travel = (int)travel;
}

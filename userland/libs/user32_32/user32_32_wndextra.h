/*
 * userland/libs/user32_32/user32_32_wndextra.h
 *
 * Pure freestanding per-window cbWndExtra byte-storage helper for i386
 * user32_32 (GetWindowLongA/W and SetWindowLongA/W at non-negative byte
 * offsets, supporting cbWndExtra > 4 up to USER32_WND_EXTRA_MAX bytes).
 *
 * Shared between userland/libs/user32_32/user32_32_util.c and host tests.
 */
#ifndef DUETOS_USER32_32_WNDEXTRA_H
#define DUETOS_USER32_32_WNDEXTRA_H

#define USER32_WND_EXTRA_MAX 256u

struct user32_wnd_extra_buf
{
    unsigned int cb_extra;
    unsigned char bytes[USER32_WND_EXTRA_MAX];
};

static inline unsigned int user32_clamp_cb_wnd_extra(int cb_wnd_extra)
{
    if (cb_wnd_extra <= 0)
        return 0u;
    if ((unsigned int)cb_wnd_extra > USER32_WND_EXTRA_MAX)
        return USER32_WND_EXTRA_MAX;
    return (unsigned int)cb_wnd_extra;
}

static inline void user32_wnd_extra_init(struct user32_wnd_extra_buf* buf, int cb_wnd_extra)
{
    if (!buf)
        return;
    buf->cb_extra = user32_clamp_cb_wnd_extra(cb_wnd_extra);
    for (unsigned int i = 0; i < USER32_WND_EXTRA_MAX; ++i)
        buf->bytes[i] = 0u;
}

/* Read a 32-bit little-endian LONG at byte offset `index >= 0`.
 * Returns 1 on success and writes `*out_val`, or 0 when out of bounds. */
static inline int user32_wnd_extra_get_long(const struct user32_wnd_extra_buf* buf, int index, unsigned int* out_val)
{
    if (!buf || !out_val || index < 0)
        return 0;
    const unsigned int off = (unsigned int)index;
    if (buf->cb_extra < 4u || off > buf->cb_extra - 4u)
        return 0;
    *out_val = (unsigned int)buf->bytes[off + 0u] | ((unsigned int)buf->bytes[off + 1u] << 8) |
               ((unsigned int)buf->bytes[off + 2u] << 16) | ((unsigned int)buf->bytes[off + 3u] << 24);
    return 1;
}

/* Write a 32-bit little-endian LONG at byte offset `index >= 0`.
 * Returns 1 on success (storing previous value in `*out_prev`), or 0 when OOB. */
static inline int user32_wnd_extra_set_long(struct user32_wnd_extra_buf* buf, int index, unsigned int value,
                                            unsigned int* out_prev)
{
    unsigned int prev = 0u;
    if (!user32_wnd_extra_get_long(buf, index, &prev))
        return 0;
    const unsigned int off = (unsigned int)index;
    buf->bytes[off + 0u] = (unsigned char)(value & 0xFFu);
    buf->bytes[off + 1u] = (unsigned char)((value >> 8) & 0xFFu);
    buf->bytes[off + 2u] = (unsigned char)((value >> 16) & 0xFFu);
    buf->bytes[off + 3u] = (unsigned char)((value >> 24) & 0xFFu);
    if (out_prev)
        *out_prev = prev;
    return 1;
}

#endif /* DUETOS_USER32_32_WNDEXTRA_H */

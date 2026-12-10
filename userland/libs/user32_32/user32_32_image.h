/*
 * userland/libs/user32_32/user32_32_image.h
 *
 * Pure image helpers behind LoadBitmap / LoadImage in the i386 (PE32)
 * user32 companion: the LoadImage size rules, a DIB view with a
 * scaling renderer (shared by RT_BITMAP resources and .bmp files),
 * the .bmp / .ico / .cur container parsers, and the LR_SHARED handle
 * cache. No syscalls and no globals, so
 * tests/host/test_user32_32_gap_closures.cpp runs the same code.
 *
 * Ownership / threading: every pointer is borrowed for the duration of
 * the call; a User32DibView / User32IcoImage points INTO the caller's
 * buffer and is only valid while that buffer is. Nothing allocates.
 * A User32LrSharedTable is caller-owned storage with no locking of its
 * own; user32_32_misc.c serialises access to the DLL's instance.
 *
 * Every parser fails closed (returns 0) on a truncated or unsupported
 * header and proves each offset against the buffer size in 64-bit
 * arithmetic before a byte is read.
 */

#ifndef DUETOS_USER32_32_IMAGE_H
#define DUETOS_USER32_32_IMAGE_H

#include "../common/pe_resources.h"

/* LoadImage uType / fuLoad values (winuser.h). */
#define USER32_32_IMAGE_BITMAP 0u
#define USER32_32_IMAGE_ICON 1u
#define USER32_32_IMAGE_CURSOR 2u
#define USER32_32_LR_LOADFROMFILE 0x0010u
#define USER32_32_LR_DEFAULTSIZE 0x0040u
#define USER32_32_LR_SHARED 0x8000u

/* The kernel refuses a GDI surface above this many pixels
 * (kMaxSurfacePixels in kernel/subsystems/win32/gdi_surface_math.h),
 * so there is no point decoding an image that could never be
 * uploaded. */
#define USER32_32_MAX_SURFACE_PIXELS (1024u * 1024u)

/* Largest icon / cursor image decoded. 256 is the largest size the
 * ICONDIRENTRY byte-wide dimension fields can express. */
#define USER32_32_ICON_MAX_DIM 256u

/* ------------------------------------------------------------------
 * LoadImage size rules
 * ------------------------------------------------------------------ */

/* Resolve one LoadImage axis. Returns the size the image must be
 * delivered at, or 0 for "the resource's own size":
 *   - an explicit positive cxDesired / cyDesired always wins;
 *   - zero with LR_DEFAULTSIZE means the system metric, but only for
 *     icons and cursors (the flag is documented for those two types;
 *     a bitmap keeps its own size);
 *   - zero without the flag means the resource's own size. */
static inline unsigned int user32_32_lr_axis(unsigned int type, int desired, unsigned int flags,
                                             unsigned int system_metric)
{
    if (desired > 0)
        return (unsigned int)desired;
    if ((flags & USER32_32_LR_DEFAULTSIZE) != 0u && (type == USER32_32_IMAGE_ICON || type == USER32_32_IMAGE_CURSOR))
        return system_metric;
    return 0u;
}

/* ------------------------------------------------------------------
 * DIB view + scaling renderer
 * ------------------------------------------------------------------ */

typedef struct
{
    unsigned int width;
    unsigned int height;
    unsigned int bpp;             /* 1, 4, 8, 24 or 32; BI_RGB */
    unsigned int palette_entries; /* 0 when bpp > 8 */
    int top_down;                 /* biHeight was negative */
    const unsigned char* palette; /* BGRX quads */
    const unsigned char* pixels;  /* DWORD-padded rows */
} User32DibView;

static inline unsigned int user32_32_dib_stride(unsigned int width, unsigned int bpp)
{
    return ((width * bpp + 31u) / 32u) * 4u;
}

/* Incremental floor(i * src / dst) for i = 0, 1, 2, ...: the source
 * index a nearest-neighbour resample reads for destination index i.
 * Stepped rather than computed so the freestanding i386 DLL needs no
 * 64-bit division helper. */
typedef struct
{
    unsigned int index;
    unsigned int rem;
    unsigned int whole; /* src / dst */
    unsigned int frac;  /* src % dst */
    unsigned int dst;
} User32ScaleStep;

static inline void user32_32_scale_step_init(User32ScaleStep* st, unsigned int src, unsigned int dst)
{
    st->index = 0u;
    st->rem = 0u;
    st->whole = src / dst;
    st->frac = src % dst;
    st->dst = dst;
}

static inline void user32_32_scale_step_next(User32ScaleStep* st)
{
    st->index += st->whole;
    st->rem += st->frac;
    if (st->rem >= st->dst)
    {
        st->rem -= st->dst;
        ++st->index;
    }
}

/* Copy one row of BGRA pixels, resampling `src_w` source pixels onto
 * `dst_w` destination pixels. */
static inline void user32_32_bgra_scale_row(const unsigned char* src_row, unsigned int src_w, unsigned char* dst_row,
                                            unsigned int dst_w)
{
    User32ScaleStep sx;
    unsigned int dx;
    user32_32_scale_step_init(&sx, src_w, dst_w);
    for (dx = 0; dx < dst_w; ++dx)
    {
        dst_row[dx * 4u + 0u] = src_row[sx.index * 4u + 0u];
        dst_row[dx * 4u + 1u] = src_row[sx.index * 4u + 1u];
        dst_row[dx * 4u + 2u] = src_row[sx.index * 4u + 2u];
        dst_row[dx * 4u + 3u] = src_row[sx.index * 4u + 3u];
        user32_32_scale_step_next(&sx);
    }
}

/* Render `dib` into `out` as `dst_w * dst_h` top-down opaque BGRA
 * pixels, nearest-neighbour resampled when the destination size
 * differs from the source (LoadImage's cxDesired / cyDesired stretch).
 * `row_tmp` must hold `dib->width * 4` bytes and `out` `dst_w * dst_h
 * * 4`; the caller bounds `dst_w * dst_h` (USER32_32_MAX_SURFACE_PIXELS)
 * so every offset fits 32 bits. Returns 0 on a zero dimension. */
static inline int user32_32_dib_render(const User32DibView* dib, unsigned char* row_tmp, unsigned char* out,
                                       unsigned int dst_w, unsigned int dst_h)
{
    User32ScaleStep sy;
    unsigned int stride;
    unsigned int dy;
    unsigned int cached_sy = 0xFFFFFFFFu;

    if (!dib || !row_tmp || !out || dib->width == 0u || dib->height == 0u || dst_w == 0u || dst_h == 0u)
        return 0;
    stride = user32_32_dib_stride(dib->width, dib->bpp);
    user32_32_scale_step_init(&sy, dib->height, dst_h);
    for (dy = 0; dy < dst_h; ++dy)
    {
        if (sy.index != cached_sy)
        {
            const unsigned int file_row = dib->top_down ? sy.index : dib->height - 1u - sy.index;
            duet_res_decode_dib_row(dib->pixels + file_row * stride, dib->palette, dib->palette_entries, dib->bpp,
                                    dib->width, 1, row_tmp);
            cached_sy = sy.index;
        }
        user32_32_bgra_scale_row(row_tmp, dib->width, out + dy * dst_w * 4u, dst_w);
        user32_32_scale_step_next(&sy);
    }
    return 1;
}

/* Nearest-neighbour resample of a top-down BGRA image (alpha is
 * carried through, so icon transparency survives). `src` and `dst`
 * must not overlap; both images are bounded by the caller so every
 * offset fits 32 bits. */
static inline int user32_32_bgra_scale(const unsigned char* src, unsigned int src_w, unsigned int src_h,
                                       unsigned char* dst, unsigned int dst_w, unsigned int dst_h)
{
    User32ScaleStep sy;
    unsigned int dy;
    if (!src || !dst || src_w == 0u || src_h == 0u || dst_w == 0u || dst_h == 0u)
        return 0;
    user32_32_scale_step_init(&sy, src_h, dst_h);
    for (dy = 0; dy < dst_h; ++dy)
    {
        user32_32_bgra_scale_row(src + sy.index * src_w * 4u, src_w, dst + dy * dst_w * 4u, dst_w);
        user32_32_scale_step_next(&sy);
    }
    return 1;
}

/* ------------------------------------------------------------------
 * .bmp file container
 * ------------------------------------------------------------------ */

#define USER32_32_BMP_FILE_HEADER_SIZE 14u

/* Total byte size a .bmp file claims to need, read from the first
 * `have` bytes (at least the 14-byte BITMAPFILEHEADER plus a 40-byte
 * BITMAPINFOHEADER). Used to size the read buffer before the pixel
 * data is fetched. Returns 0 when the header is not an uncompressed
 * 1/4/8/24/32-bpp Windows bitmap this decoder accepts. */
static inline unsigned long long user32_32_bmp_file_extent(const unsigned char* file, unsigned int have)
{
    unsigned int off_bits;
    unsigned int bih_size;
    unsigned int w;
    int h_raw;
    unsigned int h;
    unsigned int bpp;
    unsigned int palette_entries = 0u;
    unsigned long long min_off;

    if (!file || have < USER32_32_BMP_FILE_HEADER_SIZE + 40u || file[0] != 'B' || file[1] != 'M')
        return 0ull;
    off_bits = duet_res_u32(file + 10u);
    bih_size = duet_res_u32(file + 14u);
    if (bih_size < 40u || bih_size > 0x10000u)
        return 0ull;
    w = duet_res_u32(file + 18u);
    h_raw = (int)duet_res_u32(file + 22u);
    h = h_raw < 0 ? (unsigned int)(-(long long)h_raw) : (unsigned int)h_raw;
    bpp = duet_res_u16(file + 28u);
    if (w == 0u || h == 0u || w > DUET_RES_BITMAP_MAX_DIM || h > DUET_RES_BITMAP_MAX_DIM)
        return 0ull;
    if (bpp != 32u && bpp != 24u && bpp != 8u && bpp != 4u && bpp != 1u)
        return 0ull;
    if (duet_res_u32(file + 30u) != 0u) /* BI_RGB only */
        return 0ull;
    if (bpp <= 8u)
    {
        const unsigned int clr_used = duet_res_u32(file + 46u);
        palette_entries = clr_used != 0u ? clr_used : (1u << bpp);
        if (palette_entries > (1u << bpp))
            palette_entries = (1u << bpp);
    }
    min_off = (unsigned long long)USER32_32_BMP_FILE_HEADER_SIZE + bih_size + (unsigned long long)palette_entries * 4u;
    if ((unsigned long long)off_bits < min_off)
        return 0ull;
    return (unsigned long long)off_bits + (unsigned long long)user32_32_dib_stride(w, bpp) * h;
}

/* Parse a complete in-memory .bmp file into a DIB view. Returns 1 on
 * success; the view points into `file`. */
static inline int user32_32_bmp_file_view(const unsigned char* file, unsigned int size, User32DibView* out)
{
    const unsigned long long extent = user32_32_bmp_file_extent(file, size);
    unsigned int bih_size;
    int h_raw;

    if (!out || extent == 0ull || extent > (unsigned long long)size)
        return 0;
    bih_size = duet_res_u32(file + 14u);
    h_raw = (int)duet_res_u32(file + 22u);
    out->width = duet_res_u32(file + 18u);
    out->height = h_raw < 0 ? (unsigned int)(-(long long)h_raw) : (unsigned int)h_raw;
    out->top_down = h_raw < 0;
    out->bpp = duet_res_u16(file + 28u);
    out->palette_entries = 0u;
    if (out->bpp <= 8u)
    {
        const unsigned int clr_used = duet_res_u32(file + 46u);
        out->palette_entries = clr_used != 0u ? clr_used : (1u << out->bpp);
        if (out->palette_entries > (1u << out->bpp))
            out->palette_entries = (1u << out->bpp);
    }
    out->palette = file + USER32_32_BMP_FILE_HEADER_SIZE + bih_size;
    out->pixels = file + duet_res_u32(file + 10u);
    return 1;
}

/* ------------------------------------------------------------------
 * .ico / .cur file container
 * ------------------------------------------------------------------ */

typedef struct
{
    const unsigned char* dib; /* BITMAPINFOHEADER of the chosen image */
    unsigned int dib_size;
    unsigned int width;
    unsigned int height;
    unsigned int x_hot; /* cursors only; 0 for icons */
    unsigned int y_hot;
} User32IcoImage;

/* Choose the image in an in-memory .ico (`want_cursor` == 0) or .cur
 * (`want_cursor` != 0) file that best matches `want_w x want_h`:
 * exact size first, then the smallest image that is at least as
 * large, then the largest available; ties go to the higher bit depth.
 * The dimensions written are the ones in the image's own DIB header,
 * not the directory's byte-wide hint. Returns 1 on success. */
static inline int user32_32_ico_file_pick(const unsigned char* file, unsigned int size, int want_cursor,
                                          unsigned int want_w, unsigned int want_h, User32IcoImage* out)
{
    unsigned int count;
    unsigned int i;
    int best_score = -1;

    if (!file || !out || size < 6u)
        return 0;
    if (duet_res_u16(file) != 0u || duet_res_u16(file + 2u) != (want_cursor ? 2u : 1u))
        return 0;
    count = duet_res_u16(file + 4u);
    if (count == 0u || (unsigned long long)6u + (unsigned long long)count * 16u > (unsigned long long)size)
        return 0;
    for (i = 0; i < count; ++i)
    {
        const unsigned char* e = file + 6u + i * 16u;
        const unsigned int bytes = duet_res_u32(e + 8u);
        const unsigned int offset = duet_res_u32(e + 12u);
        const unsigned char* dib;
        unsigned int w;
        unsigned int h;
        unsigned int bits;
        int h_raw;
        int score;

        if (bytes < 40u || (unsigned long long)offset + (unsigned long long)bytes > (unsigned long long)size)
            continue;
        dib = file + offset;
        if (duet_res_u32(dib) < 40u || duet_res_u32(dib) > bytes)
            continue; /* a PNG-compressed entry, or a corrupt header */
        w = duet_res_u32(dib + 4u);
        h_raw = (int)duet_res_u32(dib + 8u);
        h = (h_raw < 0 ? (unsigned int)(-(long long)h_raw) : (unsigned int)h_raw) / 2u;
        bits = duet_res_u16(dib + 14u);
        if (w == 0u || h == 0u || w > USER32_32_ICON_MAX_DIM || h > USER32_32_ICON_MAX_DIM || bits > 32u)
            continue;
        if (w == want_w && h == want_h)
            score = 1000000 + (int)bits;
        else if (w >= want_w && h >= want_h)
            score = 500000 - (int)(w - want_w + h - want_h) + (int)bits;
        else
            score = (int)(w + h + bits);
        if (score > best_score)
        {
            best_score = score;
            out->dib = dib;
            out->dib_size = bytes;
            out->width = w;
            out->height = h;
            out->x_hot = want_cursor ? duet_res_u16(e + 4u) : 0u;
            out->y_hot = want_cursor ? duet_res_u16(e + 6u) : 0u;
        }
    }
    return best_score >= 0;
}

/* Decode an icon / cursor DIB (XOR colour bitmap followed by the 1-bpp
 * AND mask, both bottom-up) into `width * height` top-down BGRA
 * pixels. An AND-mask bit of 1 forces alpha to 0; 32-bpp per-pixel
 * alpha passes through. `out_bgra` must hold `max_pixels * 4` bytes.
 * Same pixel rules as duet_res_decode_icon, for a body that is not in
 * a `.rsrc` directory. */
static inline int user32_32_icon_dib_decode(const unsigned char* dib, unsigned int dib_size, unsigned int width,
                                            unsigned int height, unsigned char* out_bgra, unsigned int max_pixels)
{
    unsigned int bih_size;
    unsigned int bpp;
    unsigned int palette_entries = 0u;
    unsigned int xor_stride;
    unsigned int and_stride;
    unsigned long long xor_offset;
    unsigned long long and_offset;
    int h_raw;
    unsigned int y;

    if (!dib || !out_bgra || dib_size < 40u || width == 0u || height == 0u)
        return 0;
    if (width > USER32_32_ICON_MAX_DIM || height > USER32_32_ICON_MAX_DIM || width * height > max_pixels)
        return 0;
    bih_size = duet_res_u32(dib);
    if (bih_size < 40u || bih_size > dib_size)
        return 0;
    h_raw = (int)duet_res_u32(dib + 8u);
    if (duet_res_u32(dib + 4u) != width ||
        (h_raw < 0 ? (unsigned int)(-(long long)h_raw) : (unsigned int)h_raw) / 2u != height)
        return 0;
    bpp = duet_res_u16(dib + 14u);
    if (bpp != 32u && bpp != 24u && bpp != 8u && bpp != 4u && bpp != 1u)
        return 0;
    if (duet_res_u32(dib + 16u) != 0u) /* BI_RGB only */
        return 0;
    if (bpp <= 8u)
    {
        const unsigned int clr_used = duet_res_u32(dib + 32u);
        palette_entries = clr_used != 0u ? clr_used : (1u << bpp);
        if (palette_entries > (1u << bpp))
            palette_entries = (1u << bpp);
    }
    xor_stride = user32_32_dib_stride(width, bpp);
    and_stride = ((width + 31u) / 32u) * 4u;
    xor_offset = (unsigned long long)bih_size + (unsigned long long)palette_entries * 4u;
    and_offset = xor_offset + (unsigned long long)xor_stride * height;
    if (and_offset + (unsigned long long)and_stride * height > (unsigned long long)dib_size)
        return 0;

    for (y = 0; y < height; ++y)
    {
        unsigned char* dst_row = out_bgra + (height - 1u - y) * width * 4u;
        const unsigned char* xor_row = dib + (unsigned int)xor_offset + y * xor_stride;
        const unsigned char* and_row = dib + (unsigned int)and_offset + y * and_stride;
        unsigned int x;
        duet_res_decode_dib_row(xor_row, dib + bih_size, palette_entries, bpp, width, 0, dst_row);
        for (x = 0; x < width; ++x)
        {
            if ((((unsigned int)and_row[x / 8u] >> (7u - (x & 7u))) & 1u) != 0u)
                dst_row[x * 4u + 3u] = 0;
        }
    }
    return 1;
}

/* ------------------------------------------------------------------
 * LR_SHARED handle cache
 *
 * LoadImage with LR_SHARED returns the SAME handle for every request
 * naming the same module, type, resource and size, and that handle is
 * owned by the system: DestroyIcon / DestroyCursor on it must not free
 * it. The table records each shared load so both halves hold.
 * ------------------------------------------------------------------ */

#define USER32_32_LR_SHARED_CAP 16u
#define USER32_32_LR_NAME_MAX 255u

typedef struct
{
    int used;
    unsigned int module;
    unsigned int type;
    unsigned int width; /* resolved request size; 0 == resource's own */
    unsigned int height;
    int by_name;
    unsigned int id;
    unsigned int name_len;
    unsigned short name[USER32_32_LR_NAME_MAX];
    unsigned int handle;
} User32LrSharedEntry;

typedef struct
{
    User32LrSharedEntry entries[USER32_32_LR_SHARED_CAP];
    unsigned int next; /* round-robin replacement cursor */
} User32LrSharedTable;

static inline unsigned short user32_32_lr_fold(unsigned short c)
{
    return (c >= 'a' && c <= 'z') ? (unsigned short)(c - ('a' - 'A')) : c;
}

static inline int user32_32_lr_entry_matches(const User32LrSharedEntry* e, unsigned int module, unsigned int type,
                                             unsigned int width, unsigned int height, const DUET_RES_KEY* key)
{
    unsigned int i;
    if (!e->used || e->module != module || e->type != type || e->width != width || e->height != height)
        return 0;
    if ((e->by_name != 0) != (key->by_name != 0))
        return 0;
    if (!key->by_name)
        return e->id == key->id;
    if (e->name_len != key->name_len)
        return 0;
    /* Resource names compare ASCII case-insensitively, as the loader's
     * own directory walk does. */
    for (i = 0; i < e->name_len; ++i)
    {
        if (user32_32_lr_fold(e->name[i]) != user32_32_lr_fold(key->name[i]))
            return 0;
    }
    return 1;
}

/* The shared handle previously recorded for this request, or 0. */
static inline unsigned int user32_32_lr_shared_find(const User32LrSharedTable* tbl, unsigned int module,
                                                    unsigned int type, unsigned int width, unsigned int height,
                                                    const DUET_RES_KEY* key)
{
    unsigned int i;
    if (!tbl || !key)
        return 0u;
    for (i = 0; i < USER32_32_LR_SHARED_CAP; ++i)
    {
        if (user32_32_lr_entry_matches(&tbl->entries[i], module, type, width, height, key))
            return tbl->entries[i].handle;
    }
    return 0u;
}

/* Record `handle` as the shared image for this request. Takes a free
 * slot, else replaces the oldest entry round-robin. A replaced handle
 * stays valid -- it is simply no longer shared, so a later load of
 * that resource creates a fresh image and DestroyIcon on the old one
 * frees it like any private handle. Returns 0 (nothing recorded) for
 * a NULL handle or a name longer than USER32_32_LR_NAME_MAX. */
static inline int user32_32_lr_shared_insert(User32LrSharedTable* tbl, unsigned int module, unsigned int type,
                                             unsigned int width, unsigned int height, const DUET_RES_KEY* key,
                                             unsigned int handle)
{
    User32LrSharedEntry* slot = (User32LrSharedEntry*)0;
    unsigned int i;

    if (!tbl || !key || handle == 0u)
        return 0;
    if (key->by_name && (key->name_len > USER32_32_LR_NAME_MAX || key->name == (const unsigned short*)0))
        return 0;
    for (i = 0; i < USER32_32_LR_SHARED_CAP; ++i)
    {
        if (!tbl->entries[i].used)
        {
            slot = &tbl->entries[i];
            break;
        }
    }
    if (!slot)
    {
        slot = &tbl->entries[tbl->next % USER32_32_LR_SHARED_CAP];
        tbl->next = (tbl->next + 1u) % USER32_32_LR_SHARED_CAP;
    }
    slot->used = 1;
    slot->module = module;
    slot->type = type;
    slot->width = width;
    slot->height = height;
    slot->by_name = key->by_name ? 1 : 0;
    slot->id = key->by_name ? 0u : key->id;
    slot->name_len = key->by_name ? key->name_len : 0u;
    for (i = 0; i < slot->name_len; ++i)
        slot->name[i] = key->name[i];
    slot->handle = handle;
    return 1;
}

/* 1 when `handle` is a live LR_SHARED image of type `type`. */
static inline int user32_32_lr_shared_owns(const User32LrSharedTable* tbl, unsigned int type, unsigned int handle)
{
    unsigned int i;
    if (!tbl || handle == 0u)
        return 0;
    for (i = 0; i < USER32_32_LR_SHARED_CAP; ++i)
    {
        if (tbl->entries[i].used && tbl->entries[i].type == type && tbl->entries[i].handle == handle)
            return 1;
    }
    return 0;
}

#endif /* DUETOS_USER32_32_IMAGE_H */
